// Phase 37 / Stage 37C — BEDD, S3 Presign, SharedPage WAL Learner, Evidence Bundles, Keycloak 26 & Dogfoods:
//   [1] Protocol-agnostic `sse::signals<T>` (GET `?datastar=`/`?dmax=` + POST JSON), `sse::patch_elements` custom
//       `event_name`, `sse::patch_signals<T>`, `sse::dmax_trigger<T>`, + compile-fail `#secret` SSE barriers!
//   [2] `web_rt::sse<F>` (H1 chunked & H2 DATA), `web_rt::signals<T>`, & typed `web::Route` URL helpers.
//   [3] `s3::presign_get` & `s3::presign_put` (official AWS SigV4 Query String Auth vector + signed `content-length`
//       + `1..604800 s` bounds + host-pinning + session token!).
//   [4] In-process O(Delta) `SharedPage<u8>` WAL Learner (`learner_broadcast_shared` + `learner_drain_shared` across
//       4 real worker threads, causal `min_lsn` RYW, & tamper rejection!).
//   [5] `tools/evidence_bundle.goose` (Ed25519 + BLAKE3 sign/verify/tamper) + `test/auth/keycloak_realm.json`
//       validation + `oidc::KeycloakOrg` claim mapping.
//   [6] Dogfoods: `examples/live_auction.goose --selftest`, `examples/wasm_edge_policy/policy.goose`, and
//       4-worker `conduit_gfork` `SharedPage` WAL delta sync!
import std, os, sim, time, json, http, sse, web_routes, web_rt, s3, oidc, gfork_core, gfork_kv, storage_sim, learner, test;

struct BidSig {
    lot_id: i64     = 0,
    amount: i64     = 0,
    tag:    u8[>..] = [],
}

fn resolve_goose_bin() -> u8[>..] {
    var p: u8[>..] = [];
    if env("GOOSE_BIN", p) && p.len > 0 { return p; }
    if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { p.append("build_win/goose.exe"); return p; }
        p.append("build/goose.exe");
    } else {
        if file_exists("build/goose") { p.append("build/goose"); return p; }
        if file_exists("/home/dadhi/goose_wsl_unity/goose") { p.append("/home/dadhi/goose_wsl_unity/goose"); return p; }
        p.append("goose");
    }
    return p;
}

fn run_cmd_capture(argv: const u8[:], out_all: u8[>..]&) -> i64 {
    out_all.clear();
    var out_s: u8[>..] = [];
    var err_s: u8[>..] = [];
    let rc = exec_raw(argv, "", "", 60000, out_s, err_s);
    out_all.append(out_s[..]);
    if err_s.len > 0 {
        if out_all.len > 0 { out_all.push('\n'); }
        out_all.append(err_s[..]);
    }
    return rc;
}

fn run_goose_check(goose_bin: const u8[:], tmp_dir: const u8[:], name: const u8[:],
                   src: const u8[:], out_err: u8[>..]&) -> i64 {
    let p = str(tmp_dir, "/", name, ".goose");
    assert(write_file(p[..], src));
    defer { let _ = delete_file(p[..]); }
    var argv: u8[>..] = [];
    argv.append(goose_bin); argv.push(0);
    argv.append("check"); argv.push(0);
    argv.append(p[..]); argv.push(0);
    return run_cmd_capture(argv[..], out_err);
}

struct LearnerWorkerCfg {
    wid:          i64 = 0,
    expected_lsn: u64 = 0,
    reply_tid:    i64 = 0,
}

thread_fn learner_worker(id: i64) {
    let _ = id;
    let cfg = mget<LearnerWorkerCfg>();
    var s = sim::Sim {};
    sim::init_seed(s, (9000 + cfg.wid) as! u64, 100000);
    var kv = gfork_kv::GforkKV {};
    var core = gfork_core::GforkCore {};
    var dev = storage_sim::SimBlockDev {};
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig {
        n_shards: 2, durability: gfork_kv::Durability.AsyncWal, wal_zone_bytes: 131072, ..
    }));
    var lr = learner::WalLearner {};
    learner::learner_init(lr, cfg.wid);
    var applied: i64 = 0;
    for _ in 0..2000 {
        let st, n = learner::learner_drain_shared(lr, kv, core, dev, s, 16);
        assert(st == learner::LearnerPullStatus.Ok);
        applied += n;
        if lr.applied_lsn >= cfg.expected_lsn { break; }
        sleep_ms(1);
    }
    var got: u8[>..] = [];
    let rst, rlsn = learner::learner_get_ryw(lr, kv, core, dev, s, "k:9", cfg.expected_lsn, got);
    let ok_w = (rst == learner::LearnerReadStatus.Hit && rlsn >= cfg.expected_lsn && got[..] == "v:9" && applied == 10);
    let _ = mput(cfg.reply_tid, if ok_w { cfg.wid + 1 } else { -1 });
}

fn main() {
    var t = test::begin(20261217);
    let goose_bin = resolve_goose_bin();
    var tmp_dir: u8[>..] = [];
    assert(temp_dir(tmp_dir));
    let sub = str(tmp_dir[..], "/gfork_37c_bedd_", pid());
    assert(make_dir(sub[..]));
    defer { let _ = delete_dir(sub[..]); }

    // -------------------------------------------------------------------------
    // Test 1: Protocol-agnostic BEDD `sse::signals<T>`, `patch_elements`, `patch_signals<T>`,
    //         `dmax_trigger<T>`, and compile-fail `#secret` SSE barriers!
    // -------------------------------------------------------------------------
    {
        var scratch: u8[>..] = [];
        var sig1 = BidSig {};
        let ok_get = sse::signals<BidSig>("GET", "datastar=%7B%22lot_id%22%3A7%2C%22amount%22%3A500%2C%22tag%22%3A%22gold%22%7D",
                                          "", sig1, scratch, "datastar", true);
        var sig2 = BidSig {};
        let ok_dmax = sse::signals<BidSig>("GET", "dmax=%7B%22lot_id%22%3A9%2C%22amount%22%3A800%2C%22tag%22%3A%22vip%22%7D",
                                           "", sig2, scratch, "dmax", true);
        var sig3 = BidSig {};
        let ok_post = sse::signals<BidSig>("POST", "", "{\"lot_id\":11,\"amount\":1200,\"tag\":\"pro\"}",
                                           sig3, scratch, "datastar", true);
        var sig_bad = BidSig {};
        let bad_unk = sse::signals<BidSig>("POST", "", "{\"lot_id\":1,\"amount\":2,\"tag\":\"x\",\"extra\":99}",
                                           sig_bad, scratch, "datastar", true);
        let ok_non_strict = sse::signals<BidSig>("POST", "", "{\"lot_id\":1,\"amount\":2,\"tag\":\"x\",\"extra\":99}",
                                                 sig_bad, scratch, "datastar", false);

        var ev_out: u8[>..] = [];
        sse::patch_elements(ev_out, "<p>a\rb\r\nc</p>", "#slot", "morph", 42, "dmax-patch-elements");
        sse::patch_signals<BidSig>(ev_out, sig3, true, "dmax-patch-signals");
        sse::dmax_trigger<BidSig>(ev_out, "lot-updated", sig3);
        let sse_fmt_ok = find(ev_out[..], "event: dmax-patch-elements\nid: 42\n") >= 0 &&
                         find(ev_out[..], "data: elements <p>a\ndata: elements b\ndata: elements c</p>\n\n") >= 0 &&
                         find(ev_out[..], "event: dmax-patch-signals\ndata: onlyIfMissing true\ndata: signals {\"lot_id\":11,\"amount\":1200,\"tag\":\"pro\"}\n\n") >= 0 &&
                         find(ev_out[..], "event: dmax-trigger\ndata: {\"event\":\"lot-updated\",\"detail\":{\"lot_id\":11,\"amount\":1200,\"tag\":\"pro\"}}\n\n") >= 0;

        // Compile-fail barriers: `#secret` structs MUST fail on BOTH `patch_signals<T>` AND `dmax_trigger<T>`!
        let bad_ps = "import std, sse;\n#secret struct Tok { s: u8[] = \"x\" }\nfn main() { var o: u8[>..] = []; let tok = Tok {}; sse::patch_signals<Tok>(o, tok); }\n";
        let bad_dt = "import std, sse;\n#secret struct Tok { s: u8[] = \"x\" }\nfn main() { var o: u8[>..] = []; let tok = Tok {}; sse::dmax_trigger<Tok>(o, \"ev\", tok); }\n";
        var e1: u8[>..] = []; var e2: u8[>..] = [];
        let r1 = run_goose_check(goose_bin[..], sub[..], "bad_ps_secret", bad_ps, e1);
        let r2 = run_goose_check(goose_bin[..], sub[..], "bad_dt_secret", bad_dt, e2);
        let sec_ok = r1 != 0 && find(e1[..], "sse::patch_signals refuses") >= 0 &&
                     r2 != 0 && find(e2[..], "sse::dmax_trigger refuses") >= 0;

        test::check(t, "bedd_sse_signals_patch_trigger_and_secret_compile_fail",
                    ok_get && sig1.lot_id == 7 && sig1.tag[..] == "gold" &&
                    ok_dmax && sig2.amount == 800 && ok_post && sig3.lot_id == 11 &&
                    !bad_unk && ok_non_strict && sse_fmt_ok && sec_ok,
                    str("get=", ok_get, " dmax=", ok_dmax, " post=", ok_post, " unk=", !bad_unk,
                        " ns=", ok_non_strict, " fmt=", sse_fmt_ok, " sec=", sec_ok, " r1=", r1, " r2=", r2,
                        "\n  e1=", e1[..], "\n  e2=", e2[..]));
    }

    // -------------------------------------------------------------------------
    // Test 2: `web_rt::sse<F>` (H1 chunked + H2 DATA), `web_rt::signals<T>`, & typed `web::Route` helpers
    // -------------------------------------------------------------------------
    {
        var c = web_rt::Ctx {};
        c.m_off = 0;  c.m_len = 4;
        c.p_off = 5;  c.p_len = 5;
        c.q_off = 0;  c.q_len = 0;
        c.b_off = 11; c.b_len = 36;
        c.rbuf.append("POST /bids {\"lot_id\":5,\"amount\":900,\"tag\":\"ok\"}");
        var ws = BidSig {};
        let sig_ok = web_rt::signals<BidSig>(c, ws, "datastar", true) && ws.lot_id == 5 && ws.amount == 900;

        // HTTP/1.1 chunked `r.sse<F>` with causal `X-Gfork-LSN`
        c.wbuf.clear();
        c.is_h2 = false;
        c.gfork_lsn = 77;
        let port1 = http::open_response(0);
        let r1 = web_rt::open_res(c, port1);
        web_rt::sse(r1) { out =>
            sse::patch_signals<BidSig>(out, ws);
        };
        let h1_ok = find(c.wbuf[..], "Content-Type: text/event-stream") >= 0 &&
                    find(c.wbuf[..], "X-Gfork-LSN: 77\r\n") >= 0 &&
                    find(c.wbuf[..], "event: datastar-patch-signals") >= 0 &&
                    find(c.wbuf[..], "\r\n0\r\n\r\n") >= 0;

        // HTTP/2 `r.sse<F>` with `cache-control: no-cache` + `x-gfork-lsn`
        c.wbuf.clear();
        c.is_h2 = true;
        c.h2_sid = 3;
        c.h2_flow_on = false;
        let port2 = http::open_response(0);
        let r2 = web_rt::open_res(c, port2);
        web_rt::sse(r2) { out =>
            sse::dmax_trigger<BidSig>(out, "h2-ev", ws);
        };
        let h2_ok = find(c.h2_body[..], "event: dmax-trigger") >= 0 &&
                    find(c.h2_hblk[..], "no-cache") >= 0 &&
                    find(c.h2_hblk[..], "x-gfork-lsn") >= 0 && c.wbuf.len > 18;

        // Typed `web::Route` URL helpers (dot-segment traversal protection, mid-segment `:`, existing `?`)
        let rt = web::get("/v1/lots:export/:id/stream");
        var u1: u8[>..] = [];
        web::route_with_param(rt, "lot 42/a", u1);
        var u_dot: u8[>..] = [];
        web::route_with_param(rt, "..", u_dot);
        var u2: u8[>..] = [];
        web::route_url_query(web::get("/events"), "dmax", "{\"x\":1}", u2);
        var u3: u8[>..] = [];
        web::route_url_query(web::get("/events?v=1"), "dmax", "2", u3);
        let rt_ok = web::route_path(rt) == "/v1/lots:export/:id/stream" &&
                    u1[..] == "/v1/lots:export/lot%2042%2Fa/stream" &&
                    u_dot[..] == "/v1/lots:export/%2E%2E/stream" &&
                    u2[..] == "/events?dmax=%7B%22x%22%3A1%7D" &&
                    u3[..] == "/events?v=1&dmax=2";

        test::check(t, "web_rt_sse_h1_h2_signals_and_typed_route_helpers",
                    sig_ok && h1_ok && h2_ok && rt_ok,
                    str("sig=", sig_ok, " h1=", h1_ok, " h2=", h2_ok, " rt=", rt_ok));
    }

    // -------------------------------------------------------------------------
    // Test 3: `s3::presign_get` & `s3::presign_put` (Official AWS SigV4 Query Vector + Security Guards)
    // -------------------------------------------------------------------------
    {
        // Official AWS S3 SigV4 Query-String Auth test vector (2013-05-24T00:00:00Z = 1369353600):
        // GET https://s3.amazonaws.com/examplebucket/test.txt (Expires=86400, us-east-1)
        let aws_cfg = s3::S3Config {
            endpoint:   "https://s3.amazonaws.com",
            bucket:     "examplebucket",
            region:     "us-east-1",
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", ..
        };
        let t_aws = time::wall_from_sec(1369353600);
        var url_get: u8[>..] = [];
        let ok_g = s3::presign_get(aws_cfg, "test.txt", t_aws, 86400, url_get);
        // Verify exact independently computed AWS SigV4 Query-String HMAC-SHA256 signature!
        let has_fields = ok_g &&
                         starts_with(url_get[..], "https://s3.amazonaws.com/examplebucket/test.txt?") &&
                         find(url_get[..], "X-Amz-Algorithm=AWS4-HMAC-SHA256") >= 0 &&
                         find(url_get[..], "X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request") >= 0 &&
                         find(url_get[..], "X-Amz-Date=20130524T000000Z") >= 0 &&
                         find(url_get[..], "X-Amz-Expires=86400") >= 0 &&
                         find(url_get[..], "X-Amz-SignedHeaders=host") >= 0 &&
                         ends_with(url_get[..], "&X-Amz-Signature=733255ef022bec3f2a8701cd61d4b371f3f28c9f193a1f02279211d48d5193d7");

        // Uppercase endpoint host must produce the exact same canonical lowercase-host signature!
        let aws_up = s3::S3Config {
            endpoint:   "https://S3.AMAZONAWS.COM",
            bucket:     "examplebucket",
            region:     "us-east-1",
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", ..
        };
        var url_up: u8[>..] = [];
        let ok_up = s3::presign_get(aws_up, "test.txt", t_aws, 86400, url_up) &&
                    ends_with(url_up[..], "&X-Amz-Signature=733255ef022bec3f2a8701cd61d4b371f3f28c9f193a1f02279211d48d5193d7");

        // `presign_put` with signed `content-length` + `session_token`
        let put_cfg = s3::S3Config {
            endpoint:      "https://minio.internal:9000",
            bucket:        "uploads",
            region:        "us-east-1",
            access_key:    "minioadmin",
            secret_key:    "miniosecret",
            session_token: "tok+1/2=", ..
        };
        var url_put: u8[>..] = [];
        let ok_p = s3::presign_put(put_cfg, "blobs/big.bin", t_aws, 900, 15728640, url_put);
        let sig_p_idx = find(url_put[..], "&X-Amz-Signature=");
        let put_ok = ok_p && sig_p_idx > 0 && url_put.len - (sig_p_idx + 17) == 64 &&
                     starts_with(url_put[..], "https://minio.internal:9000/uploads/blobs/big.bin?") &&
                     find(url_put[..], "X-Amz-Security-Token=tok%2B1%2F2%3D") >= 0 &&
                     find(url_put[..], "X-Amz-SignedHeaders=content-length%3Bhost") >= 0;

        // Fail-closed guards: expires out of `1..604800`, bad endpoint/method, CRLF/dot-segment key, neg cl/wall
        var bad_u: u8[>..] = [];
        let r_exp0   = s3::presign_get(aws_cfg, "a", t_aws, 0, bad_u);
        let r_expbig = s3::presign_get(aws_cfg, "a", t_aws, 604801, bad_u);
        let r_negcl  = s3::presign_put(aws_cfg, "a", t_aws, 60, -1, bad_u);
        let r_crlf   = s3::presign_get(aws_cfg, "a\r\nb", t_aws, 60, bad_u);
        let r_dot    = s3::presign_get(aws_cfg, "a/../b", t_aws, 60, bad_u);
        let r_meth   = s3::presign_url(aws_cfg, "TRACE", "a", t_aws, 60, 0, bad_u);
        let r_negw   = s3::presign_get(aws_cfg, "a", time::wall_from_sec(-1), 60, bad_u);
        let bad_ep = s3::S3Config { endpoint: "https://evil.test/extra", bucket: "b", region: "r", access_key: "k", secret_key: "s", .. };
        let r_ep     = s3::presign_get(bad_ep, "a", t_aws, 60, bad_u);

        test::check(t, "s3_presign_get_put_signed_content_length_and_guards",
                    has_fields && ok_up && put_ok && !r_exp0 && !r_expbig && !r_negcl &&
                    !r_crlf && !r_dot && !r_meth && !r_negw && !r_ep,
                    str("get=", has_fields, " up=", ok_up, " put=", put_ok,
                        " guards=", !r_exp0 && !r_expbig && !r_negcl && !r_crlf && !r_dot && !r_meth && !r_negw && !r_ep));
    }

    // -------------------------------------------------------------------------
    // Test 4: In-process O(Delta) `SharedPage<u8>` WAL Learner across 4 real worker threads!
    // -------------------------------------------------------------------------
    {
        var ps = sim::Sim {};
        sim::init_seed(ps, 37304, 100000);
        var p_kv = gfork_kv::GforkKV {}; var p_core = gfork_core::GforkCore {}; var p_dev = storage_sim::SimBlockDev {};
        assert(gfork_kv::kv_open_sim(p_kv, p_core, p_dev, ps, gfork_kv::KvConfig {
            n_shards: 2, durability: gfork_kv::Durability.QuorumSync, wal_zone_bytes: 131072, ..
        }));
        var last_lsn: u64 = 0;
        for i in 0..10 {
            let lsn, ok = gfork_kv::kv_put(p_kv, p_core, p_dev, ps, str("k:", i)[..], str("v:", i)[..]);
            assert(ok);
            last_lsn = lsn;
        }

        let me = worker_id();
        var tids: i64[>..] = [];
        for w in 0..4 {
            let wid = thread_spawn(learner_worker, w);
            let _ = mput(wid, LearnerWorkerCfg { wid: w, expected_lsn: last_lsn, reply_tid: me });
            tids.push(wid);
        }
        var from_base: u64 = p_core.wal_archive_base_lsn;
        var from_pos: i64 = 0;
        let delivered = learner::learner_broadcast_shared(p_core, from_base, from_pos, tids[..]);
        var ok_cnt: i64 = 0;
        for _ in 0..4 {
            let res = mget<i64>();
            if res > 0 { ok_cnt += 1; }
        }
        for wid in tids { let _ = thread_wait(wid); }

        // Also test overlapping superset retry (partial broadcast + intervening write) & corrupt SharedPage rejection!
        var bad_lr = learner::WalLearner {};
        var b_kv = gfork_kv::GforkKV {}; var b_core = gfork_core::GforkCore {}; var b_dev = storage_sim::SimBlockDev {};
        assert(gfork_kv::kv_open_sim(b_kv, b_core, b_dev, ps, gfork_kv::KvConfig {
            n_shards: 2, durability: gfork_kv::Durability.AsyncWal, wal_zone_bytes: 131072, ..
        }));
        let pg_first, ok_pf = learner::learner_pack_shared_chunk(p_core.wal_archive[..], p_core.wal_archive_base_lsn, 0);
        let st_p1, n_p1 = learner::learner_apply_shared_page(bad_lr, b_kv, b_core, b_dev, ps, pg_first);
        let _, ok_extra = gfork_kv::kv_put(p_kv, p_core, p_dev, ps, "k:extra", "v:extra");
        assert(ok_extra);
        // Overlapping superset `[0..new_end]` MUST slice & apply ONLY the 1 new frame cleanly!
        let pg_sup, ok_ps = learner::learner_pack_shared_chunk(p_core.wal_archive[..], p_core.wal_archive_base_lsn, 0);
        let st_sup, n_sup = learner::learner_apply_shared_page(bad_lr, b_kv, b_core, b_dev, ps, pg_sup);

        var raw_bad: u8[>..] = [];
        raw_bad.append(p_core.wal_archive[from_pos..]);
        raw_bad[raw_bad.len - 1] ^= 0xFF;
        let bad_pg, ok_pk = learner::learner_pack_shared_chunk(raw_bad[..], p_core.wal_archive_base_lsn, from_pos);
        var bad_lr2 = learner::WalLearner {};
        var b2_kv = gfork_kv::GforkKV {}; var b2_core = gfork_core::GforkCore {}; var b2_dev = storage_sim::SimBlockDev {};
        assert(gfork_kv::kv_open_sim(b2_kv, b2_core, b2_dev, ps, gfork_kv::KvConfig {
            n_shards: 2, durability: gfork_kv::Durability.AsyncWal, wal_zone_bytes: 131072, ..
        }));
        let pg_bad0, _ = learner::learner_pack_shared_chunk(raw_bad[..], p_core.wal_archive_base_lsn, 0);
        let bad_st, bad_n = learner::learner_apply_shared_page(bad_lr2, b2_kv, b2_core, b2_dev, ps, pg_bad0);
        shared_release(bad_pg);

        test::check(t, "shared_page_wal_learner_4_workers_and_crc_tamper",
                    delivered == 4 && ok_cnt == 4 &&
                    ok_pf && st_p1 == learner::LearnerPullStatus.Ok && n_p1 == 10 &&
                    ok_ps && st_sup == learner::LearnerPullStatus.Ok && n_sup == 1 &&
                    ok_pk && bad_st == learner::LearnerPullStatus.CrcErr && bad_n == 0,
                    str("deliv=", delivered, " ok_cnt=", ok_cnt, " sup=", n_sup, " bad_n=", bad_n));
    }

    // -------------------------------------------------------------------------
    // Test 5: `tools/evidence_bundle.goose` + `test/auth/keycloak_realm.json` + `KeycloakOrg`
    // -------------------------------------------------------------------------
    {
        var ev_argv: u8[>..] = [];
        ev_argv.append(goose_bin[..]); ev_argv.push(0);
        ev_argv.append("run"); ev_argv.push(0);
        ev_argv.append("tools/evidence_bundle.goose"); ev_argv.push(0);
        ev_argv.append("--"); ev_argv.push(0);
        ev_argv.append("--selftest"); ev_argv.push(0);
        var ev_out: u8[>..] = [];
        let ev_rc = run_cmd_capture(ev_argv[..], ev_out);

        let realm_raw, ok_rr = read_file("test/auth/keycloak_realm.json");
        var r_json = json::reader(realm_raw[..]);
        json::skip(r_json);
        let realm_ok = ok_rr && json::finish(r_json) &&
                       find(realm_raw[..], "\"organizationsEnabled\": true") >= 0 &&
                       find(realm_raw[..], "\"fullScopeAllowed\": false") >= 0 &&
                       find(realm_raw[..], "\"pkce.code.challenge.method\": \"S256\"") >= 0 &&
                       find(realm_raw[..], "\"require.pushed.authorization.requests\": \"true\"") >= 0 &&
                       find(realm_raw[..], "\"backchannel.logout.url\"") >= 0;

        // Exercise `oidc::IdpAdapter.KeycloakOrg` claim mapping matching `keycloak_realm.json`!
        let kc_tok = "{\"iss\":\"https://idp.acme.example/realms/gfork-oidc-26\",\"sub\":\"alice\",\"aud\":\"gfork-bff\",\"exp\":1735003600,\"iat\":1735000000,\"organization\":{\"acme-corp\":{\"id\":\"org-1\"}},\"realm_access\":{\"roles\":[\"viewer\",\"admin\"]},\"resource_access\":{\"gfork-bff\":{\"roles\":[\"lot:bid\"]}}}";
        var kc_claims = oidc::OidcClaims {};
        let kc_ok = oidc::parse_claims_json(kc_tok, "gfork-bff", oidc::IdpAdapter.KeycloakOrg, "gfork-bff", kc_claims) &&
                    kc_claims.org_id[..] == "acme-corp" && kc_claims.sub[..] == "alice" &&
                    (kc_claims.roles_mask & oidc::role_bit_from_name("admin")) != 0;

        test::check(t, "evidence_bundle_ed25519_blake3_and_keycloak26_realm",
                    ev_rc == 0 && find(ev_out[..], "selftest PASS") >= 0 && realm_ok && kc_ok,
                    str("ev_rc=", ev_rc, " realm=", realm_ok, " kc=", kc_ok, " out=", ev_out[..]));
    }

    // -------------------------------------------------------------------------
    // Test 6: Dogfoods — `live_auction.goose`, `wasm_edge_policy/policy.goose`, & 4-worker `conduit_gfork` WAL sync
    // -------------------------------------------------------------------------
    {
        var a_argv: u8[>..] = [];
        a_argv.append(goose_bin[..]); a_argv.push(0);
        a_argv.append("run"); a_argv.push(0);
        a_argv.append("examples/live_auction.goose"); a_argv.push(0);
        a_argv.append("--"); a_argv.push(0);
        a_argv.append("--selftest"); a_argv.push(0);
        var a_out: u8[>..] = [];
        let a_rc = run_cmd_capture(a_argv[..], a_out);

        var w_argv: u8[>..] = [];
        w_argv.append(goose_bin[..]); w_argv.push(0);
        w_argv.append("run"); w_argv.push(0);
        w_argv.append("examples/wasm_edge_policy/policy.goose"); w_argv.push(0);
        var w_out: u8[>..] = [];
        let w_rc = run_cmd_capture(w_argv[..], w_out);

        // Live 4-worker `conduit_gfork` O(Delta) `SharedPage<u8>` WAL sync test (article + favorite + comment + CRC tamper!)
        let cg_src, ok_cg = read_file("bench/fourneau/conduit_gfork.goose");
        assert(ok_cg);
        let cg_copy = str(sub[..], "/conduit_gfork.goose");
        let cg_drv  = str(sub[..], "/test_conduit_wal.goose");
        assert(write_file(cg_copy[..], cg_src[..]));
        defer { let _ = delete_file(cg_copy[..]); let _ = delete_file(cg_drv[..]); }
        let drv_src = str(
            "import std, os, conduit_gfork, gfork_records;\n",
            "fn seed_user() {\n",
            "    conduit_gfork::reset();\n",
            "    let uh = gfork_records::arena_put(conduit_gfork::G_HOT_ARENA, \"alice\");\n",
            "    let bh = gfork_records::arena_put(conduit_gfork::G_HOT_ARENA, \"bio\");\n",
            "    let th = gfork_records::arena_put(conduit_gfork::G_HOT_ARENA, \"tok1\");\n",
            "    conduit_gfork::G_USERS.push(conduit_gfork::UserHotRow { id: 1, username_h: uh, bio_h: bh, image_h: gfork_records::arena_null(), token_h: th });\n",
            "    gfork_records::i64_idx_put(conduit_gfork::G_USER_BY_ID, 1, 0);\n",
            "    gfork_records::str_idx_put(conduit_gfork::G_USER_BY_TOK, conduit_gfork::G_HOT_ARENA, th, 0);\n",
            "    conduit_gfork::G_LOADED = true;\n",
            "}\n",
            "thread_fn w_replica(reply: i64) {\n",
            "    seed_user();\n",
            "    var applied: i64 = 0;\n",
            "    for _ in 0..2000 {\n",
            "        let n, ok = conduit_gfork::wal_drain_shared(16);\n",
            "        assert(ok);\n",
            "        applied += n;\n",
            "        if conduit_gfork::G_WAL.lsn >= 3 { break; }\n",
            "        sleep_ms(1);\n",
            "    }\n",
            "    var out: u8[>..] = [];\n",
            "    let st = conduit_gfork::render_get(\"new-slug\", \"tok1\", out);\n",
            "    let ok_r = (st == 200 && applied == 3 && conduit_gfork::G_COMMENTS.len == 1 &&\n",
            "                find(out[..], \"\\\"favorited\\\":true\") >= 0 &&\n",
            "                gfork_records::arena_view(conduit_gfork::G_HOT_ARENA, conduit_gfork::G_COMMENTS[0].created_h) == \"2026-06-01T12:00:00.000Z\");\n",
            "    let _ = mput(reply, if ok_r { 1 } else { 0 });\n",
            "}\n",
            "fn main() {\n",
            "    seed_user();\n",
            "    let me = worker_id();\n",
            "    var tids: i64[>..] = [];\n",
            "    for _ in 0..4 { tids.push(thread_spawn(w_replica, me)); }\n",
            "    var out: u8[>..] = [];\n",
            "    assert(conduit_gfork::exec_create_article(\"new-slug\", \"Title\", \"Desc\", \"Body\", 1, out) == 201);\n",
            "    out.clear(); assert(conduit_gfork::exec_favorite(\"new-slug\", \"tok1\", out) == 200);\n",
            "    out.clear(); assert(conduit_gfork::exec_comment(\"new-slug\", \"tok1\", \"nice!\", \"2026-06-01T12:00:00.000Z\", out) == 200);\n",
            "    var ep: u64 = 0; var off: i64 = 0; var crc: u32 = 0;\n",
            "    assert(conduit_gfork::wal_broadcast_shared(ep, off, crc, tids[..]) == 4);\n",
            "    var ok_w: i64 = 0;\n",
            "    for _ in 0..4 { ok_w += mget<i64>(); }\n",
            "    for tid in tids { let _ = thread_wait(tid); }\n",
            "    // Idempotent duplicate page on primary (applied=0, ok=true), overlapping superset retry, & CRC tamper rejection!\n",
            "    let dup_pg, ok_dp = conduit_gfork::wal_pack_shared(0, 0);\n",
            "    assert(ok_dp);\n",
            "    let dn, dok = conduit_gfork::wal_apply_shared_page(dup_pg);\n",
            "    assert(dok && dn == 0 && conduit_gfork::G_WAL.last_crc == crc);\n",
            "    // Overlapping superset: append 4th frame on primary, apply full `[0..end]` on replica already at LSN 3!\n",
            "    out.clear(); assert(conduit_gfork::exec_comment(\"new-slug\", \"tok1\", \"c2\", \"2026-06-02T00:00:00.000Z\", out) == 200);\n",
            "    let sup_pg, ok_sp = conduit_gfork::wal_pack_shared(0, 0);\n",
            "    assert(ok_sp);\n",
            "    var bad_raw: u8[>..] = [];\n",
            "    bad_raw.append(conduit_gfork::G_WAL.frames[..]);\n",
            "    bad_raw[bad_raw.len - 1] ^= 0xFF;\n",
            "    // Replay first 3 frames on fresh state, then apply overlapping 4-frame superset -> applies ONLY frame 4!\n",
            "    var full_frames: u8[>..] = [];\n",
            "    full_frames.append(conduit_gfork::G_WAL.frames[..]);\n",
            "    seed_user();\n",
            "    conduit_gfork::G_WAL.frames.append(full_frames[..off]);\n",
            "    let p3, _ = conduit_gfork::wal_pack_shared(0, 0);\n",
            "    conduit_gfork::G_WAL.frames.clear();\n",
            "    let n3, ok3 = conduit_gfork::wal_apply_shared_page(p3);\n",
            "    assert(ok3 && n3 == 3);\n",
            "    let n4, ok4 = conduit_gfork::wal_apply_shared_page(sup_pg);\n",
            "    assert(ok4 && n4 == 1 && conduit_gfork::G_COMMENTS.len == 2);\n",
            "    // Corrupt 1-bit flipped SharedPage MUST be rejected fail-closed!\n",
            "    seed_user();\n",
            "    conduit_gfork::G_WAL.frames.append(bad_raw[..]);\n",
            "    let bad_pg, _ = conduit_gfork::wal_pack_shared(0, 0);\n",
            "    conduit_gfork::G_WAL.frames.clear();\n",
            "    let bn, bok = conduit_gfork::wal_apply_shared_page(bad_pg);\n",
            "    assert(!bok && bn == 0 && conduit_gfork::G_ARTICLES.len == 0);\n",
            "    assert(ok_w == 4);\n",
            "    print(\"conduit_wal_4w: PASS\");\n",
            "}\n");
        assert(write_file(cg_drv[..], drv_src[..]));
        var c_argv: u8[>..] = [];
        c_argv.append(goose_bin[..]); c_argv.push(0);
        c_argv.append("run"); c_argv.push(0);
        c_argv.append(cg_drv[..]); c_argv.push(0);
        var c_out: u8[>..] = [];
        let c_rc = run_cmd_capture(c_argv[..], c_out);

        test::check(t, "dogfoods_live_auction_wasm_edge_policy_and_conduit_4w_wal",
                    a_rc == 0 && find(a_out[..], "live_auction selftest: PASS") >= 0 &&
                    w_rc == 0 && find(w_out[..], "wasm_edge_policy: 5/5 PASS") >= 0 &&
                    c_rc == 0 && find(c_out[..], "conduit_wal_4w: PASS") >= 0,
                    str("auction=", a_rc, " wasm=", w_rc, " conduit=", c_rc,
                        "\n  a=", a_out[..], "\n  w=", w_out[..], "\n  c=", c_out[..]));
    }

    let rc = test::finish(t, "phase37c_bedd_verify");
    if rc != 0 { exit(rc); }
}
