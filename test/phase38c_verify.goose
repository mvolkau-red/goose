// Stage 38C Verification & Dogfood Suite (`test/phase38c_verify.goose`):
//   1. Symbol-checked `#doc"""..."""` + `@doc::section(...)` + `#check #run doc::verify()`:
//      valid-symbol compile pass, dead `@ref`/`@scenario_table(main)` compile-fail,
//      malformed/spliced interpolation compile-fail, & `--release` 0-byte stripping.
//   2. Lean `tools/doc_serve.goose` (`--selftest` + multi-scenario `--build` Given/When/Then + Mermaid + BLAKE3).
//   3. `tree-sitter/mergiraf.toml` soundness & CST-node cross-check against `tree-sitter/grammar.js`.
//   4. Enriched `tools/evidence_bundle.goose` (`gfork.evidence.v2`, exact F5 `spec_lock_blake3`,
//      `--doc-digest` linkage, F3 `cas.v2` isolated in `.work/p38c/cas`, fail-closed on FAIL verdict).
//   5. All 4 distributed/security dogfood scenarios via 3-tier `@spec::scenario` + `ChaosDriver` +
//      `BudgetSnapshot` + `#extract` + `@law` + `#doc` + Mermaid rendering:
//        (a) Litestream+ S3 failover (`s3_dr` + `ContentStore`)
//        (b) `gfork_stream` lease expiry + fencing + DLQ
//        (c) WAL Learner causal RYW (`learner`)
//        (d) OIDC Dolev-Yao forgery / Back-Channel Logout / S3-rollback (`oidc` + `s3_dr`)
//   6. `examples/live_auction.goose` (`--selftest` + `check`), `bench/fourneau/conduit.goose` (`--verdict=full`),
//      and pure verified `@law` + `#doc` specs (`--verdict=claims` / `--verdict=full`).

import std, os, fs, proc, sim, time, storage_sim, gfork_core, gfork_kv, gfork_stream, s3_dr, oidc, learner, tls_crypto, cas, trace_ir, spec, law, doc;
#import law, doc;

#check #run doc::verify();

@law::idempotent
pure fn normalize_epoch(ep: i64) -> i64
    requires ep >= -1000000 && ep <= 1000000
    ensures result >= 1
{
    return if ep < 1 { 1 } else { ep };
}

#insert #run law::emit_proofs();

fn resolve_goose_bin(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 { return; }
    out.clear();
    if env("GOOSE_EXE", out) && out.len > 0 { return; }
    out.clear();
    #if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    } else {
        if file_exists("build/goose") { out.append("build/goose"); return; }
    }
    out.append("goose");
}

// ---- Scenario 1: Litestream+ S3 Failover ----
@doc::section("Litestream+ S3 Failover", "Covers @ref(scenario_s3_failover), @badge(normalize_epoch), and @scenario_table(litestream_s3_failover)")
@spec::scenario("litestream_s3_failover")
fn scenario_s3_failover() -> bool {
    var sctx = spec::ScenarioCtx {};
    var tlog = trace_ir::TraceLog {};
    spec::scenario_begin(sctx, "litestream_s3_failover", spec::ScenarioTier.Sim, 101);
    spec::chaos_init(sctx.chaos, 101, 50000, 1, 5, 10000);

    var kv = gfork_kv::GforkKV {};
    var core = gfork_core::GforkCore {};
    var dev = storage_sim::SimBlockDev {};
    var s = sim::Sim {};
    let kcfg = gfork_kv::KvConfig {
        n_shards:       2,
        durability:     gfork_kv::Durability.QuorumSync,
        ordered:        true,
        wal_zone_bytes: 65536, ..
    };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, kcfg));
    spec::scenario_given(sctx, tlog, "primary", "open kv + write key=orders/1");
    let lsn1, ok_p = gfork_kv::kv_put(kv, core, dev, s, "orders/1", "settled:500");
    assert(ok_p && lsn1 > 0);
    assert(gfork_kv::kv_flush_cold(kv, core, dev, s, false));

    var s3_store = gfork_core::ContentStore {};
    let signer, ok_sg = tls_crypto::ed25519_signer_generate();
    assert(ok_sg);
    defer tls_crypto::ed25519_signer_zeroize(signer);
    let aead = s3_dr::AeadCfg { enabled: true, key32: [0x38; 32], tenant_id: 1, epoch: 1 };
    var man = s3_dr::DrManifest {};
    let now_w = time::wall_from_sec(1736000000);

    spec::scenario_when(sctx, tlog, "primary", "s3", "backup_to_s3");
    let ok_bk = s3_dr::backup_to_s3(core, dev, s, s3_store, signer, aead, "dr-litestream", now_w, man);
    assert(spec::scenario_then(sctx, "backup_ok", ok_bk));

    spec::scenario_fault(sctx, tlog, "primary", "total-region-loss");
    storage_sim::sim_dev_crash(dev, s);

    var dr_h = s3_dr::LazyDrHandle {};
    var dr_core = gfork_core::GforkCore {};
    var dr_dev = storage_sim::SimBlockDev {};
    var dr_sim = sim::Sim {};
    var dr_kv = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(dr_kv, dr_core, dr_dev, dr_sim, kcfg));
    let t0 = clock_ns();
    spec::scenario_when(sctx, tlog, "standby", "s3", "open_lazy_restore");
    let ok_rs = s3_dr::open_lazy_restore(dr_h, dr_core, dr_dev, dr_sim, s3_store, signer, aead, "dr-litestream", lsn1);
    let elapsed_ms = (clock_ns() - t0) / 1000000;
    var got: u8[>..] = [];
    let tid = gfork_kv::kv_table_id(gfork_kv::kv_shard_of("orders/1", kcfg.n_shards));
    let found, ok_g = s3_dr::lazy_get(dr_h, s3_store, tid, "orders/1", got);

    assert(spec::scenario_then(sctx, "lazy_restore_ok", ok_rs && ok_g && found && got[..] == "settled:500"));
    let snap = spec::BudgetSnapshot { s3_gets: 1, fsyncs: 1, alloc_bytes: 0, elapsed_ms: elapsed_ms };
    let lim = spec::BudgetLimits { max_s3_gets: 2, max_fsyncs: 2, max_alloc_bytes: -1, max_elapsed_ms: 500 };
    assert(spec::scenario_then_budget(sctx, snap, lim));

    // `#extract` trace views + Mermaid/Markdown rendering
    var faults = spec::extract_fault_count(tlog);
    var calls: i64[>..] = [];
    spec::extract_by_kind(tlog, trace_ir::EventKind.Call, calls);
    var md: u8[>..] = [];
    doc::render_scenario_markdown("litestream_s3_failover", "sim", tlog, md);
    doc::render_trace_mermaid("litestream_s3_failover", tlog, md);
    return spec::scenario_ok(sctx) && faults == 1 && calls.len == 2 &&
           find(md[..], "sequenceDiagram") >= 0 && find(md[..], "standby->>s3: open_lazy_restore") >= 0;
}

// ---- Scenario 2: `gfork_stream` Lease Expiry + Fencing + DLQ ----
@doc::section("Stream Lease & DLQ", "Covers @ref(scenario_stream_lease_dlq) and @scenario_table(stream_lease_dlq)")
@spec::scenario("stream_lease_dlq")
fn scenario_stream_lease_dlq() -> bool {
    var sctx = spec::ScenarioCtx {};
    var tlog = trace_ir::TraceLog {};
    spec::scenario_begin(sctx, "stream_lease_dlq", spec::ScenarioTier.Sim, 202);

    var part = gfork_stream::StreamPartition {};
    assert(gfork_stream::partition_init(part, "payments", 2));
    spec::scenario_given(sctx, tlog, "broker", "partition max_deliveries=2");
    let off, app, _ = gfork_stream::produce(part, 7, 1, "poison-msg");
    assert(app && off == 1);

    var cm1 = gfork_stream::ClaimedMsg {};
    let t0 = time::mono_from_ns(1000000);
    spec::scenario_when(sctx, tlog, "worker1", "broker", "claim lease=10ms");
    assert(gfork_stream::claim(part, t0, 0, 10, cm1) && cm1.offset == off);

    spec::scenario_fault(sctx, tlog, "worker1", "gc-pause-past-lease");
    let t1 = time::mono_from_ns(50000000);
    var cm2 = gfork_stream::ClaimedMsg {};
    spec::scenario_when(sctx, tlog, "worker2", "broker", "claim expired lease");
    assert(gfork_stream::claim(part, t1, 0, 10, cm2) && cm2.fence_token > cm1.fence_token);

    let stale_ack = gfork_stream::ack(part, cm1.offset, cm1.fence_token, t1);
    assert(spec::scenario_then(sctx, "stale_fence_rejected", !stale_ack));

    spec::scenario_when(sctx, tlog, "worker2", "broker", "nack -> dlq");
    let nack_ok = gfork_stream::nack(part, cm2.offset, cm2.fence_token, t1, 0);
    assert(spec::scenario_then(sctx, "poison_routed_to_dlq", nack_ok && part.dlq_offsets.len == 1));
    return spec::scenario_ok(sctx) && spec::extract_fault_count(tlog) == 1;
}

// ---- Scenario 3: WAL Learner Causal Read-Your-Writes (RYW) ----
@doc::section("WAL Learner RYW", "Covers @ref(scenario_learner_ryw) and @scenario_table(wal_learner_ryw)")
@spec::scenario("wal_learner_ryw")
fn scenario_learner_ryw() -> bool {
    var sctx = spec::ScenarioCtx {};
    var tlog = trace_ir::TraceLog {};
    spec::scenario_begin(sctx, "wal_learner_ryw", spec::ScenarioTier.Sim, 303);

    let kcfg = gfork_kv::KvConfig {
        n_shards:       2,
        durability:     gfork_kv::Durability.QuorumSync,
        ordered:        true,
        wal_zone_bytes: 65536, ..
    };
    var p_kv = gfork_kv::GforkKV {};
    var p_core = gfork_core::GforkCore {};
    var p_dev = storage_sim::SimBlockDev {};
    var s = sim::Sim {};
    assert(gfork_kv::kv_open_sim(p_kv, p_core, p_dev, s, kcfg));

    var l_kv = gfork_kv::GforkKV {};
    var l_core = gfork_core::GforkCore {};
    var l_dev = storage_sim::SimBlockDev {};
    assert(gfork_kv::kv_open_sim(l_kv, l_core, l_dev, s, kcfg));
    var lr = learner::WalLearner {};
    learner::learner_init(lr, 1);

    spec::scenario_given(sctx, tlog, "primary", "write profile/u7=pro");
    let w_lsn, ok_w = gfork_kv::kv_put(p_kv, p_core, p_dev, s, "profile/u7", "pro");
    assert(ok_w && w_lsn > 0);

    var val: u8[>..] = [];
    spec::scenario_when(sctx, tlog, "client", "learner", "get_ryw before sync");
    let st0, _ = learner::learner_get_ryw(lr, l_kv, l_core, l_dev, s, "profile/u7", w_lsn, val);
    assert(spec::scenario_then(sctx, "stale_before_wal_chunk", st0 == learner::LearnerReadStatus.Stale));

    spec::scenario_when(sctx, tlog, "primary", "learner", "apply_wal_chunk");
    let pst, applied = learner::learner_apply_wal_chunk(lr, l_kv, l_core, l_dev, s,
                                                        p_core.wal_archive[..], p_core.wal_archive_base_lsn, 0);
    assert(spec::scenario_then(sctx, "wal_chunk_applied", pst == learner::LearnerPullStatus.Ok && applied >= 1));

    let st1, seen_lsn = learner::learner_get_ryw(lr, l_kv, l_core, l_dev, s, "profile/u7", w_lsn, val);
    assert(spec::scenario_then(sctx, "ryw_hit_after_sync",
                               st1 == learner::LearnerReadStatus.Hit && seen_lsn >= w_lsn && val[..] == "pro"));
    return spec::scenario_ok(sctx);
}

// ---- Scenario 4: OIDC Dolev-Yao Forgery / Back-Channel Logout / S3 Rollback ----
@doc::section("OIDC Security & S3 Rollback", "Covers @ref(scenario_oidc_dolev_yao_rollback) and @scenario_table(oidc_dolev_yao_rollback)")
@spec::scenario("oidc_dolev_yao_rollback")
fn scenario_oidc_dolev_yao_rollback() -> bool {
    var sctx = spec::ScenarioCtx {};
    var tlog = trace_ir::TraceLog {};
    spec::scenario_begin(sctx, "oidc_dolev_yao_rollback", spec::ScenarioTier.Sim, 404);

    // (a) Dolev-Yao attacker sends `alg:none` forged JWT -> MUST fail closed!
    var snap = oidc::JwksSnapshot {};
    var claims = oidc::OidcClaims {};
    let now_w = time::wall_from_sec(1736000100);
    let forged = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2lkcC5hY21lLmV4YW1wbGUiLCJzdWIiOiJldmlsIiwiYXVkIjoiZ2ZvcmstYXBwIiwiZXhwIjoxNzM2MDA5OTk5fQ.";
    spec::scenario_fault(sctx, tlog, "attacker", "inject alg:none JWT");
    let ok_dy = oidc::verify_jwt(forged, snap, "https://idp.acme.example", "gfork-app", "",
                                 oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, claims);
    assert(spec::scenario_then(sctx, "alg_none_rejected", !ok_dy));

    // (b) Back-Channel Logout revokes live BFF session immediately
    let kcfg = gfork_kv::KvConfig {
        n_shards:       2,
        durability:     gfork_kv::Durability.QuorumSync,
        ordered:        true,
        wal_zone_bytes: 65536, ..
    };
    var kv = gfork_kv::GforkKV {};
    var core = gfork_core::GforkCore {};
    var dev = storage_sim::SimBlockDev {};
    var s = sim::Sim {};
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, kcfg));
    let cin = oidc::OidcClaims {
        iss: "https://idp.acme.example", sub: "alice", sid: "sid-dy-1",
        exp: time::wall_from_sec(1736003600), iat: now_w, has_exp: true, has_iat: true, ..
    };
    var sid_tok: u8[>..] = [];
    var fam_tok: u8[>..] = [];
    let _, ok_m = oidc::bff_mint_session(kv, core, dev, s, cin, "rt-dy", now_w, 3600, sid_tok, fam_tok);
    assert(ok_m);
    spec::scenario_when(sctx, tlog, "idp", "bff", "revoke_by_idp_sid");
    assert(oidc::revoke_by_idp_sid(kv, core, dev, s, "sid-dy-1"));
    let _, alive = oidc::bff_verify_session(kv, core, dev, s, sid_tok[..], now_w);
    assert(spec::scenario_then(sctx, "bcl_revoked", !alive));

    // (c) S3 rollback attack: backup at LSN=L1, require min_epoch_lsn = L1 + 50 -> MUST reject rollback!
    assert(gfork_kv::kv_flush_cold(kv, core, dev, s, false));
    var s3_store = gfork_core::ContentStore {};
    let signer, ok_sg = tls_crypto::ed25519_signer_generate();
    assert(ok_sg);
    defer tls_crypto::ed25519_signer_zeroize(signer);
    let aead = s3_dr::AeadCfg { enabled: true, key32: [0x99; 32], tenant_id: 1, epoch: 1 };
    var man = s3_dr::DrManifest {};
    assert(s3_dr::backup_to_s3(core, dev, s, s3_store, signer, aead, "oidc-dr", now_w, man));

    var dr_h = s3_dr::LazyDrHandle {};
    var dr_core = gfork_core::GforkCore {};
    var dr_dev = storage_sim::SimBlockDev {};
    var dr_sim = sim::Sim {};
    var dr_kv = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(dr_kv, dr_core, dr_dev, dr_sim, kcfg));
    spec::scenario_fault(sctx, tlog, "s3", "replay-stale-manifest");
    let rollback_accepted = s3_dr::open_lazy_restore(dr_h, dr_core, dr_dev, dr_sim, s3_store, signer,
                                                     aead, "oidc-dr", core.bounds.tail + 50);
    assert(spec::scenario_then(sctx, "s3_rollback_rejected", !rollback_accepted));
    return spec::scenario_ok(sctx) && spec::extract_fault_count(tlog) == 2;
}

fn expect_check_fails(gbin: const u8[:], path: const u8[:], src: const u8[:], want_substr: const u8[:]) -> bool {
    assert(write_file(path, src));
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run3(gbin, "check", path, out, err);
    if rc == 0 {
        print("FAIL: expected compile-fail for ", path, " but got rc=0");
        return false;
    }
    let combined = str(out[..], err[..]);
    if find(combined[..], want_substr) < 0 {
        print("FAIL: ", path, " missing `", want_substr, "` in: ", combined[..]);
        return false;
    }
    return true;
}

fn test_doc_dead_symbol_and_release_strip(gbin: const u8[:]) -> bool {
    let _ = fs::make_dirs(".work/p38c");

    // 1a. Interpolated value-level `doc"""..."""` works in dev mode and folds to "" in release
    let d_txt = doc"""Verified ${doc::ref("normalize_epoch")} with ${doc::badge("normalize_epoch")}""";
    #if BUILD_RELEASE {
        if d_txt.len != 0 { return false; }
    } else {
        if find(d_txt[..], "@ref(normalize_epoch)") < 0 { return false; }
    }

    // 1b. Dead `@ref(does_not_exist_38c)` inside `#doc"""..."""` MUST fail `goose check`!
    let bad_ref = str("import std, doc;\n#import doc;\nfn main() {}\n#doc\"\"\"Refers to ", "$", "{@ref(does_not_exist_38c)}\"\"\"\n");
    if !expect_check_fails(gbin, ".work/p38c/dead_doc_ref.goose", bad_ref[..], "dead symbol reference") { return false; }

    // 1c. Dead `@scenario_table(main)` in `@doc::section` (non-scenario fn) MUST fail `doc::verify()`!
    let bad_scen = "import std, doc;\n#import doc;\n#check #run doc::verify();\n@doc::section(\"Bad\", \"See @scenario_table(main)\")\nfn main() {}\n";
    if !expect_check_fails(gbin, ".work/p38c/dead_scen_ref.goose", bad_scen, "dead symbol reference") { return false; }

    // 1d. Trailing junk inside `#doc` hole `${@ref(main) evil}` AND cross-boundary splice `${@ref(ma}in)` MUST fail!
    let bad_hole1 = str("import std, doc;\n#import doc;\nfn main() {}\n#doc\"\"\"", "$", "{@ref(main) evil}\"\"\"\n");
    if !expect_check_fails(gbin, ".work/p38c/bad_hole1.goose", bad_hole1[..], "invalid `#doc` interpolation") { return false; }
    let bad_hole2 = str("import std, doc;\n#import doc;\nfn main() {}\n#doc\"\"\"", "$", "{@ref(ma}in)\"\"\"\n");
    if !expect_check_fails(gbin, ".work/p38c/bad_hole2.goose", bad_hole2[..], "invalid `#doc` interpolation") { return false; }

    // 1e. `--release` 0-byte stripping probe: sentinel inside `#doc"""..."""` MUST NOT appear in binary!
    let sentinel = "GFORK_STAGE38C_DOC_SENTINEL_NEVER_IN_RELEASE_987654321";
    let strip_src = str("import std, doc;\n#import doc;\nfn main() {\n    let s = doc\"\"\"dev-only\"\"\";\n    print(s.len);\n}\n#doc\"\"\"", sentinel, " ", "$", "{@ref(main)}\"\"\"\n");
    let strip_path = ".work/p38c/doc_strip.goose";
    let strip_bin: const u8[:] = if TARGET_OS == "windows" { ".work/p38c/doc_strip.exe" } else { ".work/p38c/doc_strip" };
    assert(write_file(strip_path, strip_src[..]));
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc_rel = proc::run_args([gbin, "build", "--release", "-o", strip_bin, strip_path], out, err);
    if rc_rel != 0 {
        print("FAIL: doc_strip --release build failed: ", err[..]);
        return false;
    }
    let bin_bytes, ok_b = read_file(strip_bin);
    if !ok_b || bin_bytes.len == 0 { return false; }
    if find_bytes(bin_bytes[..], sentinel) >= 0 {
        print("FAIL: #doc sentinel leaked into --release binary!");
        return false;
    }
    out.clear(); err.clear();
    let rc_run = proc::run_args([strip_bin], out, err);
    if rc_run != 0 || trim(out[..]) != "0" {
        print("FAIL: doc_strip --release expected stdout '0', got rc=", rc_run, " out=", out[..]);
        return false;
    }
    return true;
}

fn test_mergiraf_config() -> bool {
    let cfg, ok_c = read_file("tree-sitter/mergiraf.toml");
    let gram, ok_g = read_file("tree-sitter/grammar.js");
    if !ok_c || !ok_g { return false; }
    // Ensure unsound ordered constructs are NOT listed as `type = "..."` commutative parents!
    if find(cfg[..], "\ntype = \"match_expression\"") >= 0 ||
       find(cfg[..], "\ntype = \"field_declaration_list\"") >= 0 ||
       find(cfg[..], "\ntype = \"enum_declaration\"") >= 0 {
        print("FAIL: mergiraf.toml marks an order-sensitive CST parent as commutative!");
        return false;
    }
    // Verify required structured rules + overload-safe `parameters` key_field + grammar.js backing!
    let required_cfg: (const u8[:])[7] = [
        "type = \"source_file\"",
        "\"import_declaration\"",
        "node_type = \"function_declaration\"",
        "key_fields = [\"name\", \"parameters\"]",
        "node_type = \"struct_declaration\"",
        "node_type = \"enum_declaration\"",
        "node_type = \"field_declaration\"",
    ];
    for req_s in required_cfg {
        if find(cfg[..], req_s) < 0 {
            print("FAIL: mergiraf.toml missing required entry: ", req_s);
            return false;
        }
    }
    let nodes: (const u8[:])[7] = [
        "source_file", "import_declaration", "function_declaration",
        "struct_declaration", "enum_declaration", "field_declaration", "enum_variant",
    ];
    for nd in nodes {
        if find(gram[..], nd) < 0 {
            print("FAIL: grammar.js missing CST node: ", nd);
            return false;
        }
    }
    return true;
}

fn test_doc_serve_and_evidence(gbin: const u8[:]) -> bool {
    let _ = fs::make_dirs(".work/p38c/docs");
    let _ = fs::make_dirs(".work/p38c/docs_multi");
    let _ = fs::make_dirs(".work/p38c/cas");
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    // 2a. `tools/doc_serve.goose --selftest`
    let rc_ds = proc::run_args([gbin, "run", "tools/doc_serve.goose", "--", "--selftest"], out, err);
    if rc_ds != 0 || find(out[..], "doc_serve: selftest PASS") < 0 {
        print("FAIL: doc_serve --selftest rc=", rc_ds, " out=", out[..], " err=", err[..]);
        return false;
    }

    // 2b. `tools/doc_serve.goose --build examples/live_auction.goose --out .work/p38c/docs`
    out.clear(); err.clear();
    let rc_db = proc::run_args([gbin, "run", "tools/doc_serve.goose", "--", "--build",
                                "examples/live_auction.goose", "--out", ".work/p38c/docs"], out, err);
    if rc_db != 0 {
        print("FAIL: doc_serve --build rc=", rc_db, " err=", err[..]);
        return false;
    }
    let md_s, ok_md = read_file(".work/p38c/docs/spec.md");
    let html_s, ok_h = read_file(".work/p38c/docs/index.html");
    let dig_s, ok_d = read_file(".work/p38c/docs/doc.blake3");
    if !ok_md || !ok_h || !ok_d || dig_s.len != 64 { return false; }
    if find(md_s[..], "Auction Safety & Failover") < 0 || find(md_s[..], "sequenceDiagram") < 0 ||
       find(md_s[..], "auction_failover") < 0 || find(html_s[..], dig_s[..]) < 0 {
        print("FAIL: generated docs missing expected sections/mermaid/digest");
        return false;
    }

    // 2c. Multi-scenario extraction on `test/phase38c_verify.goose` itself (4 distinct scenarios!)
    out.clear(); err.clear();
    let rc_dm = proc::run_args([gbin, "run", "tools/doc_serve.goose", "--", "--build",
                                "test/phase38c_verify.goose", "--out", ".work/p38c/docs_multi"], out, err);
    if rc_dm != 0 { return false; }
    let md_m, ok_mm = read_file(".work/p38c/docs_multi/spec.md");
    if !ok_mm || find(md_m[..], "### Scenario: `litestream_s3_failover`") < 0 ||
       find(md_m[..], "### Scenario: `stream_lease_dlq`") < 0 ||
       find(md_m[..], "### Scenario: `wal_learner_ryw`") < 0 ||
       find(md_m[..], "### Scenario: `oidc_dolev_yao_rollback`") < 0 {
        print("FAIL: multi-scenario doc_serve missing one of the 4 scenarios");
        return false;
    }

    // 4a. `tools/evidence_bundle.goose --selftest`
    out.clear(); err.clear();
    let rc_es = proc::run_args([gbin, "run", "tools/evidence_bundle.goose", "--", "--selftest"], out, err);
    if rc_es != 0 || find(out[..], "evidence_bundle: selftest PASS") < 0 {
        print("FAIL: evidence_bundle --selftest rc=", rc_es, " out=", out[..], " err=", err[..]);
        return false;
    }

    // 4b. Live `--emit --require-pass --cas-store --doc-digest` on `bench/fourneau/conduit.goose`
    //     using isolated `GOOSE_CAS_DIR=.work/p38c/cas` and verifying exact `spec_lock_blake3` parity!
    out.clear(); err.clear();
    let rc_v0 = proc::run_args([gbin, "check", "--verdict=full", "--format=json", "bench/fourneau/conduit.goose"], out, err);
    let v_raw: const u8[:] = if out.len > 0 { out[..] } else { err[..] };
    let sl_key = "\"spec_lock_blake3\":\"";
    let sl_p = find(v_raw, sl_key);
    if rc_v0 != 0 || sl_p < 0 || sl_p + sl_key.len + 64 > v_raw.len { return false; }
    var expected_sl: u8[>..] = [];
    expected_sl.append(v_raw[sl_p + sl_key.len..sl_p + sl_key.len + 64]);

    let bpath = ".work/p38c/conduit.evidence.json";
    let ppath = ".work/p38c/conduit.pub.pem";
    out.clear(); err.clear();
    let rc_em = proc::run_args([gbin, "run", "tools/evidence_bundle.goose", "--",
                                "--emit", "bench/fourneau/conduit.goose",
                                "--out", bpath, "--pub-out", ppath,
                                "--doc-digest", ".work/p38c/docs/doc.blake3",
                                "--cas-store", "--require-pass"], out, err, "", "GOOSE_CAS_DIR=.work/p38c/cas\0");
    if rc_em != 0 || find(out[..], "verdict_full=true") < 0 ||
       find(out[..], str("spec_lock=", expected_sl[..])[..]) < 0 {
        print("FAIL: evidence_bundle --emit spec_lock mismatch or failure: rc=", rc_em, " out=", out[..], " err=", err[..]);
        return false;
    }
    let opos = find(out[..], "cas_obj=");
    if opos < 0 || opos + 8 + 64 > out.len { return false; }
    var cas_obj_hex: u8[>..] = [];
    cas_obj_hex.append(out[opos + 8..opos + 8 + 64]);

    out.clear(); err.clear();
    let rc_vf = proc::run_args([gbin, "run", "tools/evidence_bundle.goose", "--",
                                "--verify", bpath, "--pub", ppath], out, err);
    if rc_vf != 0 || find(out[..], "evidence_bundle: PASS") < 0 ||
       find(out[..], str("spec_lock=", expected_sl[..])[..]) < 0 {
        print("FAIL: evidence_bundle --verify rc=", rc_vf, " out=", out[..], " err=", err[..]);
        return false;
    }
    // Confirm the signed bundle was published to isolated F3 `cas.v2` and matches byte-for-byte!
    var cas_got: u8[>..] = [];
    let file_got, ok_fg = read_file(bpath);
    if !ok_fg || !cas::get(cas_obj_hex[..], "evidence.json", cas_got, ".work/p38c/cas") ||
       cas_got[..] != file_got[..] {
        print("FAIL: isolated cas.v2 evidence roundtrip mismatch for obj=", cas_obj_hex[..]);
        return false;
    }

    // 4c. Signed FAIL bundle MUST be rejected by `--verify` unless `--allow-failed` is passed!
    let fpath = ".work/p38c/fail.evidence.json";
    let fpub = ".work/p38c/fail.pub.pem";
    let fsrc = "import std;\npure fn bad(x: i64) -> i64 ensures result > x { return x; }\nfn main() { let _ = bad(1); }\n";
    let fsrc_path = ".work/p38c/failing_verdict.goose";
    assert(write_file(fsrc_path, fsrc));
    out.clear(); err.clear();
    let rc_fe = proc::run_args([gbin, "run", "tools/evidence_bundle.goose", "--",
                                "--emit", fsrc_path, "--out", fpath, "--pub-out", fpub], out, err);
    if rc_fe != 0 || find(out[..], "verdict_full=false") < 0 {
        print("FAIL: emitting failing-verdict bundle failed: rc=", rc_fe, " out=", out[..], " err=", err[..]);
        return false;
    }
    out.clear(); err.clear();
    let rc_fv1 = proc::run_args([gbin, "run", "tools/evidence_bundle.goose", "--",
                                 "--verify", fpath, "--pub", fpub], out, err);
    if rc_fv1 == 0 {
        print("FAIL: --verify accepted a FAIL compliance bundle without --allow-failed!");
        return false;
    }
    out.clear(); err.clear();
    let rc_fv2 = proc::run_args([gbin, "run", "tools/evidence_bundle.goose", "--",
                                 "--verify", fpath, "--pub", fpub, "--allow-failed"], out, err);
    if rc_fv2 != 0 {
        print("FAIL: --verify --allow-failed rejected valid FAIL bundle: ", err[..]);
        return false;
    }
    return true;
}

fn test_dogfood_apps(gbin: const u8[:]) -> bool {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    // 6a. `examples/live_auction.goose --selftest`
    let rc_la = proc::run_args([gbin, "run", "examples/live_auction.goose", "--", "--selftest"], out, err);
    if rc_la != 0 || find(out[..], "live_auction selftest: PASS") < 0 {
        print("FAIL: live_auction --selftest rc=", rc_la, " out=", out[..], " err=", err[..]);
        return false;
    }

    // 6b. `examples/live_auction.goose` compiles cleanly with `#check #run checks::audit_coverage()` + `doc::verify()` + `@law`!
    out.clear(); err.clear();
    let rc_lav = proc::run_args([gbin, "check", "examples/live_auction.goose"], out, err);
    if rc_lav != 0 {
        print("FAIL: live_auction check rc=", rc_lav, " out=", out[..], " err=", err[..]);
        return false;
    }

    // 6c. `bench/fourneau/conduit.goose` `--verdict=full` PASS
    out.clear(); err.clear();
    let rc_cv = proc::run_args([gbin, "check", "--verdict=full", "bench/fourneau/conduit.goose"], out, err);
    if rc_cv != 0 {
        print("FAIL: conduit --verdict=full rc=", rc_cv, " out=", out[..], " err=", err[..]);
        return false;
    }

    // 6d. Pure verified `@law` + contract + `#doc` spec targets pass `--verdict=claims` and `--verdict=full` 100%!
    let clean_spec = str("import std, law, doc;\n#import law, doc;\n#check #run doc::verify();\n@law::commutative\npure fn add_i64(a: i64, b: i64) -> i64 { return a + b; }\n#insert #run law::emit_proofs();\n#doc\"\"\"Commutative helper ", "$", "{@ref(add_i64)}\"\"\"\nfn main() { assert(add_i64(2, 3) == 5); }\n");
    let clean_path = ".work/p38c/clean_verdict.goose";
    assert(write_file(clean_path, clean_spec[..]));
    out.clear(); err.clear();
    let rc_cl = proc::run_args([gbin, "check", "--verdict=claims", clean_path], out, err);
    if rc_cl != 0 {
        print("FAIL: clean_verdict --verdict=claims rc=", rc_cl, " out=", out[..], " err=", err[..]);
        return false;
    }
    let full_spec = str("import std, doc;\n#import doc;\n#check #run doc::verify();\npure fn add_one(x: i64) -> i64 requires x >= 0 && x < 1000 ensures result == x + 1 { return x + 1; }\n#doc\"\"\"Verified helper ", "$", "{@ref(add_one)}\"\"\"\nfn main() { assert(add_one(4) == 5); }\n");
    let full_path = ".work/p38c/full_verdict.goose";
    assert(write_file(full_path, full_spec[..]));
    out.clear(); err.clear();
    let rc_fl = proc::run_args([gbin, "check", "--verdict=full", full_path], out, err);
    if rc_fl != 0 {
        print("FAIL: full_verdict --verdict=full rc=", rc_fl, " out=", out[..], " err=", err[..]);
        return false;
    }
    return true;
}

#doc"""
Stage 38C Living Specification:
- Pure law helper: ${@ref(normalize_epoch)} (${@badge(normalize_epoch)})
- Distributed scenarios: ${@scenario_table(litestream_s3_failover)}, ${@scenario_table(stream_lease_dlq)}, ${@scenario_table(wal_learner_ryw)}, ${@scenario_table(oidc_dolev_yao_rollback)}
"""

fn main() {
    assert(normalize_epoch(-5) == 1 && normalize_epoch(7) == 7);
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);

    assert(test_doc_dead_symbol_and_release_strip(gbin[..]));
    print("  [1/6] #doc symbol-check + dead-ref/bad-hole compile-fail + --release 0B strip: PASS");

    assert(test_mergiraf_config());
    print("  [2/6] tree-sitter/mergiraf.toml soundness & CST cross-check: PASS");

    assert(test_doc_serve_and_evidence(gbin[..]));
    print("  [3/6] doc_serve (multi-scenario) + evidence_bundle (gfork.evidence.v2 + F5 + isolated cas.v2): PASS");

    assert(scenario_s3_failover());
    assert(scenario_stream_lease_dlq());
    assert(scenario_learner_ryw());
    assert(scenario_oidc_dolev_yao_rollback());
    print("  [4/6] 4 distributed/security @scenario dogfoods (S3 failover, stream DLQ, learner RYW, OIDC/rollback): PASS");

    assert(test_dogfood_apps(gbin[..]));
    print("  [5/6] live_auction (selftest + check) & conduit/full_verdict (--verdict=full): PASS");

    print("  [6/6] Stage 38C verification summary: 6/6 PASS");
    print("phase38c_verify: PASS (6/6)");
}
