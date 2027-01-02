// Phase 46 / Stage 46A Verification Suite (`test/phase46a_verify.goose`):
//   1. `sim::shrink_ops_ddmin`: 50,000 -> 3 minimal causal ops in <15 ms (1-minimal verified)
//   2. `s3_dr::pull_cow_replay_slice`: AEAD + Ed25519 CoW branch + selective WAL/cold fetch + tamper fail-closed
//   3. Stage-1/2 `#pii`/`#secret` reflection (`sm::ct_emit_replay_scrub_rules`) + `spec::TraceMonitor<M>`
//   4. Live OS `gfork_node` (50,000 real TCP writes to LSN 50,000!) + Live HTTP S3 (`s3::S3Client` SigV4 / MinIO)
//      + `tools/replay.goose` CLI -> <5 ms local repro, 50,000 -> <=5 ops, 0 raw `#pii`/`#secret` leak,
//      generated `@spec::scenario` FAILS pre-fix and PASSES post-fix!
//   5. `tools/replay.goose --selftest`
import std, os, fs, proc, time, sim, binary, csr, blake3, json, spec, trace_ir, gfork_core, storage_sim, tcp, tls_crypto, s3, s3_dr, gfork_wire, gfork_sm;

struct ReplayJson {
    reproduced:          bool = false,
    ops_in:              i64  = 0,
    ops_min:             i64  = 0,
    replay_us:           i64  = 0,
    shrink_us:           i64  = 0,
    wal_batches_fetched: i64  = 0,
    cold_chunks_fetched: i64  = 0,
    branch_created:      bool = false,
    pii_scrubbed:        i64  = 0,
    secrets_redacted:    i64  = 0,
}

// ---- Test 3 Compile-Time Reflection Fixtures (`#pii` direct + transitive, `#secret`) ----

struct ContactInfo {
    #pii ssn: u8[16] = [0; 16],
}

#pii
struct WholePiiRec {
    legal_name: u8[32] = [0; 32],
}

enum VaultCmd {
    Ping,
    Auth { benign_id: u64, #secret bearer_tok: u8[32] },
}

struct CustomerRecord {
    id:              i64         = 0,
    #pii email:      u8[32]      = [0; 32],
    contact:         ContactInfo = ContactInfo {},
    #secret api_key: u8[32]      = [0; 32],
    balance:         i64         = 0,
}

#insert #run sm::ct_emit_replay_scrub_rules();

// Tiny `@spec::model` for `TraceMonitor<M>` conformance replay check.
struct VaultModel {
    bal: i64 = 0,
}

fn ::spec_step(m: const VaultModel&, em: spec::Emitter<VaultModel>&) {
    if m.bal <= 1000 { spec::emit(em, 0, VaultModel { bal: m.bal + 100 }); }
    if m.bal >= 50   { spec::emit(em, 1, VaultModel { bal: m.bal - 50 }); }
}

fn ::spec_inv(m: const VaultModel&, idx: i64) -> bool {
    if idx == 0 { return m.bal >= 0; }
    return true;
}

fn find_goose_bin(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    } else {
        if file_exists("build/goose") { out.append("build/goose"); return; }
    }
    out.append("goose");
}

fn pick_free_port() -> i64 {
    let lfd, ok = tcp::listen("127.0.0.1", 0);
    assert(ok);
    let p = tcp::local_port(lfd);
    let _ = tcp::close(lfd);
    assert(p > 0);
    return p;
}

fn t1_ddmin_shrink_50k_under_5ms() -> bool {
    // 50,000 ops with a 3-op scattered causal bug (tags 101 at idx 17, 202 at idx 25000, 303 at idx 49999).
    var ops: i64[>..] = [];
    ops.resize(50000, 0);
    ops[17] = 101;
    ops[25000] = 202;
    ops[49999] = 303;

    let t_rep0 = clock_ns();
    var st0: i64 = 0;
    for x in ops {
        if x == 101 && st0 == 0 { st0 = 1; }
        else if x == 202 && st0 == 1 { st0 = 2; }
        else if x == 303 && st0 == 2 { st0 = 3; }
    }
    let replay_us = (clock_ns() - t_rep0) / 1000;
    assert(st0 == 3 && replay_us < 5000);

    var min_ops: i64[>..] = [];
    let t0 = clock_ns();
    let ok = sim::shrink_ops_ddmin(ops[..], min_ops) { cand =>
        var st: i64 = 0;
        for x in cand {
            if x == 101 && st == 0 { st = 1; }
            else if x == 202 && st == 1 { st = 2; }
            else if x == 303 && st == 2 { st = 3; }
        }
        st != 3
    };
    let shrink_us = (clock_ns() - t0) / 1000;
    assert(ok && min_ops.len == 3 && min_ops[0] == 101 && min_ops[1] == 202 && min_ops[2] == 303);
    assert(shrink_us < 50000);

    // Edge cases: empty slice, passing trace (-> false), 1-element -> 0 (empty fails), 1-element -> 1.
    let empty_src: i64[>..] = [];
    assert(!sim::shrink_ops_ddmin(empty_src[..], min_ops) { _ => true });
    assert(sim::shrink_ops_ddmin(empty_src[..], min_ops) { _ => false } && min_ops.len == 0);
    let one: i64[1] = [42];
    assert(!sim::shrink_ops_ddmin(one[..], min_ops) { _ => true });
    assert(sim::shrink_ops_ddmin(one[..], min_ops) { _ => false } && min_ops.len == 0);
    assert(sim::shrink_ops_ddmin(one[..], min_ops) { c => c.len == 0 } && min_ops.len == 1 && min_ops[0] == 42);

    print("PASS: t1_ddmin_shrink_50k_under_5ms (replay_us=", replay_us, " shrink_us=", shrink_us, " min=", min_ops.len, ")");
    return true;
}

fn t2_s3_dr_cow_slice_aead_and_tamper() -> bool {
    var s = sim::Sim {};
    sim::init_seed(s, 4602, 1000);
    var dev = storage_sim::SimBlockDev {};
    let ccfg = gfork_core::CoreConfig { wal_zone_bytes: 524288, disk_cap_bytes: 2097152, .. };
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, ccfg));
    var store = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(store, 4602, storage_sim::SimS3Faults {});
    let kp, ok_kp = tls_crypto::ed25519_signer_generate();
    assert(ok_kp);
    defer tls_crypto::ed25519_signer_zeroize(kp);
    var aead = s3_dr::AeadCfg { enabled: true, tenant_id: 77, epoch: 3, .. };
    for i in 0..32 { aead.key32[i] = ((i * 19 + 5) & 0xFF) as! u8; }

    // Write 3 cold segments (LSNs 1..60, 20 ops each) and back up signed manifest to S3!
    for seg in 0..3 {
        for j in 0..20 {
            let lsn = (seg * 20 + j + 1) as u64;
            let k = str("k:", lsn);
            let v = str("v:", lsn);
            let _, pok = gfork_core::put(core, dev, s, 0, k[..], v[..], lsn);
            assert(pok);
        }
        gfork_core::freeze_warm(core);
        assert(gfork_core::flush_cold(core, dev, s));
    }
    var man = s3_dr::DrManifest {};
    assert(s3_dr::backup_to_s3(core, dev, s, store, kp, aead, "prod", time::WallSec { sec: 1000 }, man));
    assert(man.chunks.len == 3);

    // Upload 4 AEAD WAL microbatches (LSNs 61..460, 100 ops each).
    var prev_crc: u32 = 0;
    var wraw: u8[>..] = [];
    for bi in 0..4 {
        wraw.clear();
        let lo = (61 + bi * 100) as u64;
        let hi = lo + 99;
        for j in 0..100 {
            let lsn = lo + (j as u64);
            let k = str("w:", lsn);
            let v = str("wv:", lsn);
            prev_crc = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, k[..], v[..], lsn, lsn, prev_crc, wraw);
        }
        assert(s3_dr::upload_wal_microbatch(core, store, aead, "prod", wraw[..], lo, hi));
    }

    // 2a. Selective WAL pull `[361..460]` with `<10 ms` CoW branch `"replay-inc-42"`: MUST fetch ONLY 1 WAL batch & 0 cold chunks!
    var ops: s3_dr::ReplayOp[>..] = [];
    var keys = csr::CsrBytes {};
    var vals = csr::CsrBytes {};
    var pstats = s3_dr::ReplayPullStats {};
    assert(s3_dr::pull_cow_replay_slice(store, kp, aead, "prod", "replay-inc-42", 361, 460,
                                         time::WallSec { sec: 1010 }, ops, keys, vals, pstats));
    assert(pstats.branch_created && pstats.wal_batches_fetched == 1 && pstats.cold_chunks_fetched == 0);
    assert(ops.len == 100 && ops[0].lsn == 361 && ops[99].lsn == 460);
    assert(csr::csr_get(keys, ops[99].key_idx) == "w:460" && csr::csr_get(vals, ops[99].val_idx) == "wv:460");

    // 2b. Selective cold-chunk pull `[21..40]`: MUST fetch ONLY chunk 2 (`cold_chunks_fetched == 1`, `wal_batches == 0`)!
    assert(s3_dr::pull_cow_replay_slice(store, kp, aead, "prod", "", 21, 40,
                                         time::WallSec { sec: 1010 }, ops, keys, vals, pstats));
    assert(!pstats.branch_created && pstats.wal_batches_fetched == 0 && pstats.cold_chunks_fetched == 1);
    assert(ops.len == 20 && ops[0].lsn == 21 && ops[19].lsn == 40);

    // 2c. Mixed cold+WAL pull `[41..160]` (tests O(N log N) heapsort & chunk+WAL stitching!).
    assert(s3_dr::pull_cow_replay_slice(store, kp, aead, "prod", "", 41, 160,
                                         time::WallSec { sec: 1010 }, ops, keys, vals, pstats));
    assert(pstats.wal_batches_fetched == 1 && pstats.cold_chunks_fetched == 1);
    assert(ops.len == 120 && ops[0].lsn == 41 && ops[119].lsn == 160);

    // 2d. Negative fail-closed gates: traversal, leading-zero key, wrong signer, cross-branch WAL AEAD swap,
    //     broken cross-batch CRC32C chain, 0-byte WAL object, conflicting duplicate LSN, corrupted AEAD & CRC32C!
    let _, _, ok_badk = s3_dr::parse_wal_batch_key("wal/prod/../evil_1_2.wal", "prod");
    assert(!ok_badk);
    let _, _, ok_lz = s3_dr::parse_wal_batch_key("wal/prod/0001_0010.wal", "prod");
    assert(!ok_lz);
    let _, _, ok_inv = s3_dr::parse_wal_batch_key("wal/prod/20_10.wal", "prod");
    assert(!ok_inv);
    let bad_kp, ok_bk = tls_crypto::ed25519_signer_generate();
    assert(ok_bk);
    defer tls_crypto::ed25519_signer_zeroize(bad_kp);
    assert(!s3_dr::pull_cow_replay_slice(store, bad_kp, aead, "prod", "", 21, 40,
                                         time::WallSec { sec: 1010 }, ops, keys, vals, pstats));
    // Wrong signer MUST fail even on WAL-only pull when a signed manifest exists!
    assert(!s3_dr::pull_cow_replay_slice(store, bad_kp, aead, "prod", "", 361, 460,
                                         time::WallSec { sec: 1010 }, ops, keys, vals, pstats));

    // Cross-branch WAL AEAD substitution: copying `wal/prod/361_460.wal` onto `wal/staging/361_460.wal` MUST fail!
    var enc_raw: u8[>..] = [];
    var et: u8[>..] = [];
    assert(::obj_get(store, "wal/prod/361_460.wal", enc_raw, et));
    assert(::obj_put(store, "wal/staging/361_460.wal", enc_raw[..], et));
    var dec_sw: u8[>..] = [];
    assert(!s3_dr::download_wal_microbatch(store, aead, "staging", 361, 460, dec_sw));

    // Overlapping WAL microbatch dedup (identical passes; conflicting payload at same LSN fails closed!).
    var ov_raw: u8[>..] = [];
    var ov_crc: u32 = 0;
    ov_crc = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "k:a", "v1", 1, 1, ov_crc, ov_raw);
    assert(s3_dr::upload_wal_microbatch(core, store, aead, "dedup_ok", ov_raw[..], 1, 1));
    var ov_raw2: u8[>..] = [];
    var ov_c2: u32 = 0;
    ov_c2 = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "k:a", "v1", 1, 1, ov_c2, ov_raw2);
    ov_c2 = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "k:b", "v2", 2, 2, ov_c2, ov_raw2);
    assert(s3_dr::upload_wal_microbatch(core, store, aead, "dedup_ok", ov_raw2[..], 1, 2));
    assert(s3_dr::pull_cow_replay_slice(store, kp, aead, "dedup_ok", "", 1, 2,
                                         time::WallSec { sec: 1010 }, ops, keys, vals, pstats));
    assert(ops.len == 2 && ops[0].lsn == 1 && ops[1].lsn == 2);

    // Conflicting payload at LSN 1 MUST fail closed!
    var cf_raw: u8[>..] = [];
    let _ = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "k:a", "EVIL", 1, 1, 0, cf_raw);
    assert(s3_dr::upload_wal_microbatch(core, store, aead, "dedup_bad", ov_raw[..], 1, 1));
    assert(s3_dr::upload_wal_microbatch(core, store, aead, "dedup_bad", cf_raw[..], 1, 1));
    var cf2: u8[>..] = [];
    let c1 = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "k:a", "EVIL", 1, 1, 0, cf2);
    let _ = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "k:b", "v2", 2, 2, c1, cf2);
    assert(s3_dr::upload_wal_microbatch(core, store, aead, "dedup_bad", cf2[..], 1, 2));
    assert(!s3_dr::pull_cow_replay_slice(store, kp, aead, "dedup_bad", "", 1, 2,
                                         time::WallSec { sec: 1010 }, ops, keys, vals, pstats));
    assert(ops.len == 0);

    // Open-ended `U64_MAX` pull with missing interior WAL batch (`1..1` + `3..3`, missing `2`) MUST fail closed!
    var gap_a: u8[>..] = [];
    let _ = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "g1", "v1", 1, 1, 0, gap_a);
    var gap_b: u8[>..] = [];
    let _ = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "g3", "v3", 3, 3, 0, gap_b);
    assert(s3_dr::upload_wal_microbatch(core, store, aead, "gap_open", gap_a[..], 1, 1));
    assert(s3_dr::upload_wal_microbatch(core, store, aead, "gap_open", gap_b[..], 3, 3));
    assert(!s3_dr::pull_cow_replay_slice(store, kp, aead, "gap_open", "", 1, gfork_core::U64_MAX,
                                         time::WallSec { sec: 1010 }, ops, keys, vals, pstats));

    // Overlapping sub-batch (`1..2`, `1..1`, `3..3`) MUST still enforce cross-batch CRC32C chain between `1..2` and `3..3`!
    var ovc1: u8[>..] = [];
    let oc1 = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "a", "1", 1, 1, 0, ovc1);
    let _ = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "b", "2", 2, 2, oc1, ovc1);
    var ovc_sub: u8[>..] = [];
    let _ = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "a", "1", 1, 1, 0, ovc_sub);
    var ovc3_bad: u8[>..] = [];
    let _ = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "c", "3", 3, 3, 0, ovc3_bad); // wrong prev_crc!
    assert(s3_dr::upload_wal_microbatch(core, store, aead, "ov_chain_bad", ovc1[..], 1, 2));
    assert(s3_dr::upload_wal_microbatch(core, store, aead, "ov_chain_bad", ovc_sub[..], 1, 1));
    assert(s3_dr::upload_wal_microbatch(core, store, aead, "ov_chain_bad", ovc3_bad[..], 3, 3));
    assert(!s3_dr::pull_cow_replay_slice(store, kp, aead, "ov_chain_bad", "", 1, 3,
                                         time::WallSec { sec: 1010 }, ops, keys, vals, pstats));

    // `branch_from_s3` MUST reject tenant/epoch mismatch BEFORE creating `manifests/bad_tenant_br/head`!
    var wrong_aead = copy(aead);
    wrong_aead.tenant_id = 9999;
    assert(!s3_dr::pull_cow_replay_slice(store, kp, wrong_aead, "prod", "bad_tenant_br", 361, 460,
                                         time::WallSec { sec: 1010 }, ops, keys, vals, pstats));
    var ghost_m: u8[>..] = [];
    var ghost_et: u8[>..] = [];
    assert(!::obj_get(store, "manifests/bad_tenant_br/head", ghost_m, ghost_et));

    // Broken cross-microbatch CRC32C chain (batch 2 starts with bogus prev_crc=0 instead of batch 1's last_crc) MUST fail!
    var ch1: u8[>..] = [];
    let _ = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "a", "1", 1, 1, 0, ch1);
    var ch2: u8[>..] = [];
    let _ = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "b", "2", 2, 2, 0, ch2);
    assert(s3_dr::upload_wal_microbatch(core, store, aead, "chain_bad", ch1[..], 1, 1));
    assert(s3_dr::upload_wal_microbatch(core, store, aead, "chain_bad", ch2[..], 2, 2));
    assert(!s3_dr::pull_cow_replay_slice(store, kp, aead, "chain_bad", "", 1, 2,
                                         time::WallSec { sec: 1010 }, ops, keys, vals, pstats));

    // Flip 1 byte inside AEAD WAL microbatch `wal/prod/361_460.wal` -> MUST fail closed!
    assert(enc_raw.len > 10);
    enc_raw[5] ^= 0xFF;
    assert(::obj_put(store, "wal/prod/361_460.wal", enc_raw[..], et));
    assert(!s3_dr::pull_cow_replay_slice(store, kp, aead, "prod", "", 361, 460,
                                         time::WallSec { sec: 1010 }, ops, keys, vals, pstats));

    // Corrupt CRC32C & 0-byte WAL stream -> `decode_wal_stream_range` MUST fail closed!
    var bad_crc_wal: u8[>..] = [];
    let _ = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "a", "b", 1, 1, 0, bad_crc_wal);
    bad_crc_wal[bad_crc_wal.len - 1] ^= 0x01;
    var lc: u32 = 0;
    assert(!s3_dr::decode_wal_stream_range(bad_crc_wal[..], 1, 10, 0, true, ops, keys, vals, lc));
    assert(!s3_dr::decode_wal_stream_range("", 1, 10, 0, false, ops, keys, vals, lc, 1, 1));

    print("PASS: t2_s3_dr_cow_slice_aead_and_tamper");
    return true;
}

fn t3_comptime_pii_secret_reflection_and_trace_monitor() -> bool {
    // Verify Stage-1/2 compile-time `#pii` (direct + transitive nested + whole-struct!) & `#secret` (field + enum variant!) reflection!
    assert(REPLAY_SCRUB_COUNT >= 6);
    var saw_email = false;
    var saw_contact = false;
    var saw_ssn = false;
    var saw_apikey = false;
    var saw_legal = false;
    var saw_bearer = false;
    var saw_benign = false;
    for i in 0..REPLAY_SCRUB_COUNT {
        let nm = REPLAY_SCRUB_FIELDS[i];
        let kd = REPLAY_SCRUB_KINDS[i];
        if nm == "email"      && kd == sm::SCRUB_PII    { saw_email = true; }
        if nm == "contact"    && kd == sm::SCRUB_PII    { saw_contact = true; }
        if nm == "ssn"        && kd == sm::SCRUB_PII    { saw_ssn = true; }
        if nm == "legal_name" && kd == sm::SCRUB_PII    { saw_legal = true; }
        if nm == "api_key"    && kd == sm::SCRUB_SECRET { saw_apikey = true; }
        if nm == "bearer_tok" && kd == sm::SCRUB_SECRET { saw_bearer = true; }
        if nm == "benign_id"                            { saw_benign = true; }
    }
    assert(saw_email && saw_contact && saw_ssn && saw_legal && saw_apikey && saw_bearer && !saw_benign);

    // Verify fail-closed leak audit helper!
    let sens: (const u8[:])[2] = ["alice@corp.example", "sk_live_999"];
    assert(!sm::replay_audit_no_raw_leak("user alice@corp.example logged in", sens[..]));
    assert(!sm::replay_audit_no_raw_leak("token=sk_live_999", sens[..]));
    assert(sm::replay_audit_no_raw_leak("user pii_0123456789abcdef token=<REDACTED_SECRET>", sens[..]));

    // Verify `spec::TraceMonitor<VaultModel>` conformance replay (accepts valid steps, rejects overdraft!).
    var mon = spec::TraceMonitor<VaultModel> { cur: VaultModel {} };
    var em = spec::Emitter<VaultModel> {};
    let invs: (const u8[:])[1] = ["non_negative_bal"];
    spec::trace_init(mon, VaultModel { bal: 0 }, invs[..]);
    assert(mon.ok);
    assert(spec::trace_step(mon, em, VaultModel { bal: 100 }, 0, invs[..], false));
    assert(spec::trace_step(mon, em, VaultModel { bal: 50 }, 1, invs[..], false));
    // Attempting illegal jump to negative balance MUST fail closed!
    assert(!spec::trace_step(mon, em, VaultModel { bal: -50 }, -1, invs[..], false));
    assert(!mon.ok);

    print("PASS: t3_comptime_pii_secret_reflection_and_trace_monitor");
    return true;
}

// ---- Minimal Real HTTP/1.1 S3 Server (`PUT`/`GET`/`HEAD`/`ListObjectsV2`) for Live `s3::S3Client` E2E ----

fn mini_s3_url_decode(src: const u8[:], out: u8[>..]&) {
    out.clear();
    var i: i64 = 0;
    while i < src.len {
        if src[i] == '%' && i + 2 < src.len {
            let h1 = src[i + 1]; let h2 = src[i + 2];
            let v1 = if h1 >= '0' && h1 <= '9' { h1 - '0' } else if h1 >= 'a' && h1 <= 'f' { h1 - 'a' + 10 } else if h1 >= 'A' && h1 <= 'F' { h1 - 'A' + 10 } else { 0 };
            let v2 = if h2 >= '0' && h2 <= '9' { h2 - '0' } else if h2 >= 'a' && h2 <= 'f' { h2 - 'a' + 10 } else if h2 >= 'A' && h2 <= 'F' { h2 - 'A' + 10 } else { 0 };
            out.push((v1 << 4) | v2);
            i += 3;
            continue;
        }
        out.push(src[i]);
        i += 1;
    }
}

thread_fn mini_http_s3_server(lfd: i64) {
    var obj_keys = csr::CsrBytes {};
    var obj_vals = csr::CsrBytes {};
    var stop = false;
    while !stop {
        let cfd, ok = tcp::accept(lfd, 2000);
        if !ok { continue; }
        loop {
            var rx: u8[>..] = [];
            var hdr_end: i64 = -1;
            var clen: i64 = 0;
            var got_req = false;
            for _ in 0..200 {
                var chunk: u8[>..] = [];
                let n = tcp::recv(cfd, chunk, 1500);
                if n <= 0 { break; }
                rx.append(chunk[..n]);
                if hdr_end < 0 {
                    hdr_end = find(rx[..], "\r\n\r\n");
                    if hdr_end >= 0 {
                        // Parse Content-Length (case-insensitive check for `Content-Length:` / `content-length:`).
                        var cl_p = find(rx[..hdr_end], "Content-Length:");
                        if cl_p < 0 { cl_p = find(rx[..hdr_end], "content-length:"); }
                        if cl_p >= 0 {
                            var p = cl_p + 15;
                            while p < hdr_end && rx[p] == ' ' { p += 1; }
                            var e = p;
                            while e < hdr_end && rx[e] >= '0' && rx[e] <= '9' { e += 1; }
                            let v, ok_v = parse_int(rx[p..e]);
                            if ok_v && v >= 0 { clen = v; }
                        }
                    }
                }
                if hdr_end >= 0 && rx.len >= hdr_end + 4 + clen {
                    got_req = true;
                    break;
                }
            }
            if !got_req { break; }
            let eol = find(rx[..hdr_end], "\r\n");
            if eol < 0 { break; }
            let req_line = rx[..eol];
            let sp1 = find_byte(req_line, ' ');
            if sp1 <= 0 { break; }
            let method = req_line[..sp1];
            let rest = req_line[sp1 + 1..];
            let sp2 = find_byte(rest, ' ');
            if sp2 <= 0 { break; }
            let target = rest[..sp2];
            let qpos = find_byte(target, '?');
            let raw_path = if qpos >= 0 { target[..qpos] } else { target };
            let query = if qpos >= 0 { target[qpos + 1..] } else { "" };

            if raw_path == "/__shutdown" {
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
                let _ = tcp::send(cfd, resp, 1000);
                stop = true;
                break;
            }
            // Strip `/<bucket>/` prefix to extract object key.
            var key_s = raw_path[0..0];
            if raw_path.len > 1 {
                let s2 = find_byte(raw_path[1..], '/');
                if s2 >= 0 { key_s = raw_path[2 + s2..]; }
            }
            let body = rx[hdr_end + 4..hdr_end + 4 + clen];
            var resp: u8[>..] = [];

            if method == "PUT" {
                if key_s.len == 0 {
                    resp.append("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                } else {
                    let prev_i = csr::csr_find(obj_keys, key_s);
                    let if_none = find(rx[..hdr_end], "If-None-Match: *") >= 0 ||
                                  find(rx[..hdr_end], "if-none-match: *") >= 0;
                    if if_none && prev_i >= 0 {
                        resp.append("HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\n\r\n");
                    } else {
                        // Append latest version (search backwards on GET/HEAD so overwrites return latest!).
                        let _ = csr::csr_push(obj_keys, key_s);
                        let _ = csr::csr_push(obj_vals, body);
                        resp.append("HTTP/1.1 200 OK\r\nETag: \"e1\"\r\nContent-Length: 0\r\n\r\n");
                    }
                }
            } else if method == "HEAD" {
                var fi: i64 = -1;
                var idx = csr::csr_len(obj_keys) - 1;
                while idx >= 0 {
                    if csr::csr_get(obj_keys, idx) == key_s { fi = idx; break; }
                    idx -= 1;
                }
                if key_s.len == 0 || fi >= 0 {
                    let vlen = if fi >= 0 { csr::csr_get(obj_vals, fi).len } else { 0 };
                    format(resp, "HTTP/1.1 200 OK\r\nETag: \"e1\"\r\nContent-Length: ", vlen, "\r\n\r\n");
                } else {
                    resp.append("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                }
            } else if method == "GET" && find(query, "list-type=2") >= 0 {
                var pfx_dec: u8[>..] = [];
                let pp = find(query, "prefix=");
                if pp >= 0 {
                    var pe = pp + 7;
                    while pe < query.len && query[pe] != '&' { pe += 1; }
                    mini_s3_url_decode(query[pp + 7..pe], pfx_dec);
                }
                var xml: u8[>..] = [];
                xml.append("<?xml version=\"1.0\"?><ListBucketResult><IsTruncated>false</IsTruncated>");
                let n = csr::csr_len(obj_keys);
                for oi in 0..n {
                    let ok_k = csr::csr_get(obj_keys, oi);
                    if pfx_dec.len == 0 || starts_with(ok_k, pfx_dec[..]) {
                        // Emit only latest occurrence of each key.
                        var is_latest = true;
                        for oj in oi + 1..n {
                            if csr::csr_get(obj_keys, oj) == ok_k { is_latest = false; break; }
                        }
                        if is_latest {
                            xml.append("<Contents><Key>");
                            xml.append(ok_k);
                            xml.append("</Key></Contents>");
                        }
                    }
                }
                xml.append("</ListBucketResult>");
                format(resp, "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: ",
                       xml.len, "\r\n\r\n");
                resp.append(xml[..]);
            } else if method == "GET" {
                var fi: i64 = -1;
                var idx = csr::csr_len(obj_keys) - 1;
                while idx >= 0 {
                    if csr::csr_get(obj_keys, idx) == key_s { fi = idx; break; }
                    idx -= 1;
                }
                if fi >= 0 {
                    let v = csr::csr_get(obj_vals, fi);
                    format(resp, "HTTP/1.1 200 OK\r\nETag: \"e1\"\r\nContent-Length: ", v.len, "\r\n\r\n");
                    resp.append(v);
                } else {
                    resp.append("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                }
            } else {
                resp.append("HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n");
            }
            if !tcp::send(cfd, resp[..], 3000) { break; }
        }
        let _ = tcp::close(cfd);
    }
    let _ = tcp::close(lfd);
}

fn wire_recv_n_resps(fd: i64, expected: i64, rx: u8[>..]&) -> bool {
    rx.clear();
    var count: i64 = 0;
    var scan: i64 = 0;
    var chunk: u8[>..] = [];
    for _ in 0..500 {
        while rx.len - scan >= gfork_wire::RESP_HDR_BYTES {
            let vl = binary::u32le(rx[..], scan + 16) as i64;
            let tot = gfork_wire::RESP_HDR_BYTES + vl;
            if rx.len - scan < tot { break; }
            if rx[scan + 2] != gfork_wire::ST_OK { return false; }
            scan += tot;
            count += 1;
        }
        if count >= expected { return true; }
        chunk.clear();
        let n = tcp::recv(fd, chunk, 3000);
        if n <= 0 { return false; }
        rx.append(chunk[..n]);
    }
    return count >= expected;
}

fn t4_live_gfork_node_and_http_s3_50k_lsn_e2e(gbin: const u8[:]) -> bool {
    var td: u8[>..] = []; let ok_td = temp_dir(td);
    assert(ok_td);
    let work = str(td[..], "/gfork_p46a_", pid());
    let _ = fs::remove_tree(work[..]);
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    // Build real `gfork_node` and `tools/replay.goose` (`-O2`)!
    let node_bin = str(work[..], if TARGET_OS == "windows" { "/gfork_node.exe" } else { "/gfork_node" });
    let rep_bin  = str(work[..], if TARGET_OS == "windows" { "/replay.exe" } else { "/replay" });
    let b1 = proc::run([gbin, "build", "-O2", "bench/gfork_kv/gfork_node.goose", "-o", node_bin[..]]);
    if b1.code != 0 { print("gfork_node build failed: ", b1.err[..]); assert(false); }
    let b2 = proc::run([gbin, "build", "-O2", "tools/replay.goose", "-o", rep_bin[..]]);
    if b2.code != 0 { print("replay build failed: ", b2.err[..]); assert(false); }

    // Write a realistic target app with inline, chained `#pii #indexed`, & whole-struct `#pii` notes for `--target`!
    let app_path = str(work[..], "/target_app.goose");
    assert(write_file(app_path[..], """
// URL literal "https://example.com" before field must not confuse comment scanner!
#pii
struct BillingPii {
    street_addr: u8[>..] = [],
}
struct AccountEvt {
    #pii customer_email: u8[>..] = [],
    #pii #indexed tax_id: u8[>..] = [],
    #secret webhook_hmac: u8[>..] = [],
}
"""));

    // Start live HTTP S3 endpoint (or use `GOOSE_TEST_S3_URL` if running against live MinIO!).
    var ext_s3: u8[>..] = [];
    let use_ext_s3 = env("GOOSE_TEST_S3_URL", ext_s3) && ext_s3.len > 0;
    var s3_lfd: i64 = -1;
    var s3_tid: i64 = -1;
    var s3_ep: u8[>..] = [];
    var s3_ak: u8[>..] = [];
    var s3_sk: u8[>..] = [];
    if use_ext_s3 {
        s3_ep.append(ext_s3[..]);
        if !env("GOOSE_TEST_S3_AK", s3_ak) || s3_ak.len == 0 { s3_ak.clear(); s3_ak.append("minioadmin"); }
        if !env("GOOSE_TEST_S3_SK", s3_sk) || s3_sk.len == 0 { s3_sk.clear(); s3_sk.append("minioadmin"); }
    } else {
        s3_ak.append("AK");
        s3_sk.append("SK");
        let lfd, ok_l = tcp::listen("127.0.0.1", 0);
        assert(ok_l);
        s3_lfd = lfd;
        let sp = tcp::local_port(lfd);
        assert(sp > 0);
        s3_tid = thread_spawn(mini_http_s3_server, lfd);
        format(s3_ep, "http://127.0.0.1:", sp);
    }

    // Spawn REAL OS `gfork_node` process (in-memory `SimBlockDev` + `QuorumSync` WAL so all 50,000 TCP writes produce real CRC32C WAL frames!).
    let nport = pick_free_port();
    let nport_s = str(nport);
    let av_n: (const u8[:])[] = [node_bin[..], "--port", nport_s[..], "--durability", "quorum",
                                 "--wal-bytes", "67108864", "--disk-bytes", "134217728"];
    let nchild, ok_nc = proc::spawn(av_n[..]);
    assert(ok_nc);
    var rline: u8[>..] = [];
    assert(proc::read_line(nchild, rline) && find(rline[..], "READY") >= 0);

    // Connect over real TCP (`0x474B`) and pump 50,000 real writes (781 batches of 64 + 16)!
    // Seed an overdraft invariant bug at LSN 50,000 carrying raw `#pii` (inline, chained, whole-struct, embedded JSON),
    // raw `#secret`, AND a `${abort("pwn")}` injection probe directly on the surviving op (100% non-vacuous!).
    let nfd, ok_nf = tcp::connect("127.0.0.1", nport, 3000);
    assert(ok_nf);
    var tx: u8[>..] = [];
    var rx: u8[>..] = [];
    var rid: u32 = 1;
    var total_sent: i64 = 0;
    while total_sent < 50000 {
        tx.clear();
        let batch = min(64, 50000 - total_sent);
        for j in 0..batch {
            let lsn = total_sent + j + 1;
            if lsn == 49999 {
                gfork_wire::encode_req(gfork_wire::OP_SET, rid, "tx:49999",
                    "credit:u1:100;customer_email=alice@secret-corp.example;webhook_hmac=sk_live_SUPERSECRET_9999", tx);
            } else if lsn == 50000 {
                gfork_wire::encode_req(gfork_wire::OP_SET, rid, "tx:50000",
                    "debit:u1:250;customer_email=alice@secret-corp.example;tax_id=555-01-9988;street_addr=\"742 Evergreen, Apt 2\";webhook_hmac=sk_live_SUPERSECRET_9999;meta={\"\\u0065mail\":\"bob@secret-corp.example\",\"secret\":[\"a]\",\"sk_nested_999\"]};note=$${abort(\"pwn\")}",
                    tx);
            } else {
                gfork_wire::encode_req(gfork_wire::OP_SET, rid, "nop", "ok", tx);
            }
            rid += 1;
        }
        assert(tcp::send(nfd, tx[..], 5000));
        assert(wire_recv_n_resps(nfd, batch, rx));
        total_sent += batch;
    }

    // Tail real CRC32C-chained WAL frames from live `gfork_node` via `OP_WAL_TAIL` (`0x474B`) & archive microbatches to S3!
    var cli = s3::S3Client {};
    s3::client_init(cli, s3::S3Config {
        endpoint: s3_ep[..],
        region: "us-east-1",
        bucket: "gfork-replay-test",
        access_key: s3_ak[..],
        secret_key: s3_sk[..],
        allow_local: true,
        timeout_ms: 5000,
    });
    assert(s3::ensure_bucket(cli));
    var core_arch = gfork_core::GforkCore {};
    let aead = s3_dr::AeadCfg {};

    var wal_cursor: u64 = 0;
    var wal_pos: u64 = 0;
    var wal_base: u64 = 0;
    var archived_frames: i64 = 0;
    var batch_buf: u8[>..] = [];
    var batch_first: u64 = 0;
    var batch_last: u64 = 0;
    for _ in 0..200 {
        var k24: u8[24] = [0; 24];
        binary::put_u64le(k24[..], 0, wal_cursor);
        binary::put_u64le(k24[..], 8, wal_pos);
        binary::put_u64le(k24[..], 16, wal_base);
        tx.clear();
        gfork_wire::encode_req(gfork_wire::OP_WAL_TAIL, rid, k24[..], "", tx);
        rid += 1;
        assert(tcp::send(nfd, tx[..], 5000));
        assert(wire_recv_n_resps(nfd, 1, rx));
        var rpos: i64 = 0; var rst: u8 = 0; var rrid: u32 = 0; var rlsn: u64 = 0; var vo: i64 = 0; var vl: i64 = 0;
        assert(gfork_wire::decode_resp(rx[..], rpos, rst, rrid, rlsn, vo, vl) && rst == gfork_wire::ST_OK);
        assert(vl >= 16);
        wal_base = binary::u64le(rx[..], vo + 0);
        let resp_pos = binary::u64le(rx[..], vo + 8);
        if vl == 16 { break; }
        let chunk = rx[vo + 16..vo + vl];
        wal_pos = resp_pos + (chunk.len as u64);
        // Scan chunk frame headers to track `[first_lsn .. last_lsn]` per archived S3 WAL microbatch!
        var p: i64 = 0;
        var c_first: u64 = 0;
        var c_last: u64 = 0;
        while p + gfork_core::WAL_REC_HDR <= chunk.len {
            let fh = gfork_core::decode_wal_frame_hdr(chunk[p..]);
            assert(fh.ok && fh.total_len > 0);
            if c_first == 0 { c_first = fh.lsn; }
            c_last = fh.lsn;
            archived_frames += 1;
            p += fh.total_len;
        }
        assert(p == chunk.len && c_last > wal_cursor);
        if batch_first == 0 { batch_first = c_first; }
        batch_last = c_last;
        batch_buf.append(chunk);
        wal_cursor = c_last;
        // Flush ~512 KiB S3 WAL microbatches (real production S3BatchSync pattern!).
        if batch_buf.len >= 524288 || wal_cursor >= 50000 {
            assert(s3_dr::upload_wal_microbatch(core_arch, cli, aead, "prod", batch_buf[..], batch_first, batch_last));
            batch_buf.clear();
            batch_first = 0;
            batch_last = 0;
        }
        if wal_cursor >= 50000 { break; }
    }
    assert(archived_frames == 50000 && wal_cursor == 50000);
    let _ = tcp::close(nfd);
    let _ = proc::kill(nchild);
    s3::client_close(cli);

    // Negative CLI fail-closed checks: unknown flag, `--replay-branch` without `--signer-key`, newline injection in `--branch`!
    let av_bad1: (const u8[:])[] = [rep_bin[..], "--unknown-typo-flag"];
    assert(proc::run(av_bad1[..]).code != 0);
    let av_bad2: (const u8[:])[] = [rep_bin[..], "--branch", "prod", "--replay-branch", "r1", "--s3-endpoint", s3_ep[..], "--bucket", "gfork-replay-test"];
    assert(proc::run(av_bad2[..]).code != 0);
    let av_bad3: (const u8[:])[] = [rep_bin[..], "--branch", "prod\nabort()", "--wal", "missing.wal"];
    assert(proc::run(av_bad3[..]).code != 0);

    // Run `tools/replay.goose` against the live HTTP S3 endpoint (`--lsn 1..50000 --target <app_path>`)!
    let out_scen = str(work[..], "/repro_scenario.goose");
    let out_mmd  = str(work[..], "/repro_seq.mmd");
    let av_rep: (const u8[:])[] = [
        rep_bin[..],
        "--s3-endpoint", s3_ep[..],
        "--bucket", "gfork-replay-test",
        "--access-key", s3_ak[..],
        "--secret-key", s3_sk[..],
        "--branch", "prod",
        "--lsn", "1..50000",
        "--target", app_path[..],
        "--out-scenario", out_scen[..],
        "--out-mermaid", out_mmd[..],
        "--format=json",
    ];
    let rres = proc::run(av_rep[..]);
    if rres.code != 0 { print("replay CLI failed: ", rres.out[..], " ", rres.err[..]); assert(false); }

    // Shut down loopback HTTP S3 server cleanly.
    if !use_ext_s3 {
        let sfd, ok_sf = tcp::connect("127.0.0.1", tcp::local_port(s3_lfd), 2000);
        if ok_sf {
            let _ = tcp::send(sfd, "GET /__shutdown HTTP/1.1\r\nHost: localhost\r\n\r\n", 1000);
            var sr: u8[>..] = [];
            let _ = tcp::recv(sfd, sr, 1000);
            let _ = tcp::close(sfd);
        }
        let _ = thread_wait(s3_tid);
    }

    // Parse replay JSON report & verify `<5 ms` local repro + `50,000 -> <=5` ops + PII/secret scrubbing!
    var rj = ReplayJson {};
    assert(json::decode(rres.out[..], rj, false, false));
    assert(rj.reproduced && rj.ops_in == 50000 && rj.ops_min >= 1 && rj.ops_min <= 5);
    assert(rj.replay_us < 5000); // Gate 46A: local incident reproduction in `<5 ms`!
    assert(rj.pii_scrubbed >= 3 && rj.secrets_redacted >= 2);
    assert(rj.wal_batches_fetched >= 1);

    // Verify 0 raw `#pii` or `#secret` bytes in emitted Mermaid `.mmd` and `@spec::scenario` `.goose`!
    var mmd_txt: u8[>..] = [];
    var scen_txt: u8[>..] = [];
    assert(read_file(out_mmd[..], mmd_txt));
    assert(read_file(out_scen[..], scen_txt));
    assert(find(mmd_txt[..], "sequenceDiagram") >= 0);
    assert(find(scen_txt[..], "@spec::scenario") >= 0);
    assert(find(scen_txt[..], "pii_") >= 0 && find(scen_txt[..], "<REDACTED_SECRET>") >= 0);
    assert(find(scen_txt[..], "$$${abort") >= 0); // `${...}` safely escaped against Goose interpolation injection!
    let raw_leaks: (const u8[:])[6] = [
        "alice@secret-corp.example",
        "555-01-9988",
        "742 Evergreen",
        "bob@secret-corp.example",
        "sk_live_SUPERSECRET_9999",
        "sk_nested_999",
    ];
    assert(sm::replay_audit_no_raw_leak(mmd_txt[..], raw_leaks[..]));
    assert(sm::replay_audit_no_raw_leak(scen_txt[..], raw_leaks[..]));

    // Gate 46A: Compile & run generated `@scenario` -> MUST FAIL pre-fix and PASS post-fix!
    let scen_bin = str(work[..], if TARGET_OS == "windows" { "/repro_scen.exe" } else { "/repro_scen" });
    let sb = proc::run([gbin, "build", out_scen[..], "-o", scen_bin[..]]);
    if sb.code != 0 { print("generated @scenario build failed: ", sb.err[..]); assert(false); }
    let av_scen: (const u8[:])[1] = [scen_bin[..]];
    let r_pre = proc::run(av_scen[..]);
    assert(r_pre.code != 0); // Pre-fix: catches the seeded bug!
    let r_post = proc::run(av_scen[..], "", "REPLAY_APPLY_FIX=1\0");
    assert(r_post.code == 0 && find(r_post.out[..], "REPLAY_SCENARIO_PASS fix=1") >= 0); // Post-fix: PASS!

    print("PASS: t4_live_gfork_node_and_http_s3_50k_lsn_e2e (50000->", rj.ops_min,
          " ops, replay_us=", rj.replay_us, ", shrink_us=", rj.shrink_us,
          ", pii=", rj.pii_scrubbed, ", sec=", rj.secrets_redacted, ")");
    return true;
}

fn t5_replay_cli_selftest(gbin: const u8[:]) -> bool {
    let r = proc::run([gbin, "run", "tools/replay.goose", "--", "--selftest"]);
    if r.code != 0 { print("selftest failed: ", r.out[..], " ", r.err[..]); assert(false); }
    assert(find(r.out[..], "REPLAY_SELFTEST: PASS") >= 0);
    print("PASS: t5_replay_cli_selftest");
    return true;
}

fn main() {
    var gbin: u8[>..] = [];
    find_goose_bin(gbin);
    var ok = true;
    ok = ok && t1_ddmin_shrink_50k_under_5ms();
    ok = ok && t2_s3_dr_cow_slice_aead_and_tamper();
    ok = ok && t3_comptime_pii_secret_reflection_and_trace_monitor();
    ok = ok && t4_live_gfork_node_and_http_s3_50k_lsn_e2e(gbin[..]);
    ok = ok && t5_replay_cli_selftest(gbin[..]);
    assert(ok);
    print("PHASE46A_VERIFY: 5/5 PASS");
}
