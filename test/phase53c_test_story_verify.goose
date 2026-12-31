// Stage 53C (`53C-TEST-STORY-WEB-AUTH`): Comprehensive Verification Suite
//   1. Unified `stdlib/platform/web.goose` `entry_test` (`ns::test_*`, CLI filter, `:memory:` DB, `@spec::scenario`)
//   2. `stdlib/web_routes.goose` 1/2/3-param `X-Gfork-LSN` RYW hooks + `oidc::p()` 0-collision arity fix
//   3. Socket-free `web_rt::test_call` / `test_call_ctx` + `inject_h2_ctx` (H1 + H2, cookies, Bearer/DPoP/LSN, JSON, narration)
//   4. Real-crypto `oidc::TestIdp` (Ed25519 + ES256, `verify_bearer_viewer`, DPoP pair + replay reject, BCL logout)
//   5. Race-free `web_rt` live server (`ready_port_tid` + `wait_live_server_ready` + `stop_live_server`)
//   6. Zero-WireMock `http_client::request_with_transport<F>` + `request_with_transport_cb` on `time::SimClock`
import std, os, fs, proc, time, http, web_rt, oidc, http_client, gfork_core, gfork_kv, storage_sim, sim, spec, ilp, json;

struct PingJson {
    ok:    bool = false,
    count: i64  = 0,
}

fn demo_handler(c: web_rt::Ctx&) {
    let port = http::open_response(c.conn_fd);
    let p = web_rt::path(c);
    let m = web_rt::method(c);
    if p == "/login" && m == "POST" {
        http::abort_response(port);
        c.wbuf.append("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: sid=sess-42; HttpOnly; Path=/\r\nSet-Cookie: theme=dark; Path=/\r\nX-Gfork-LSN: 77\r\nContent-Length: 21\r\n\r\n{\"ok\":true,\"count\":1}");
        c.last_status = 200;
        return;
    }
    if p == "/logout" && m == "POST" {
        http::abort_response(port);
        c.wbuf.append("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: sid=; Max-Age=0; Path=/\r\nContent-Length: 3\r\n\r\nbye");
        c.last_status = 200;
        return;
    }
    if p == "/sse" && m == "GET" {
        http::abort_response(port);
        c.wbuf.append("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n11\r\ndata: hello-sse\n\n\r\n");
        c.last_status = 200;
        return;
    }
    if p == "/head_me" && m == "HEAD" {
        web_rt::send_bytes(c, port, c.wbuf, 200, "text/plain", "head-body-len");
        return;
    }
    if p == "/csrf_check" && m == "POST" {
        if !web_rt::check_mutating_csrf(c) {
            web_rt::send_bytes(c, port, c.wbuf, 403, "text/plain", "csrf");
            return;
        }
        web_rt::send_bytes(c, port, c.wbuf, 200, "text/plain", "csrf-ok");
        return;
    }
    if p == "/me" && m == "GET" {
        let ck = web_rt::req_header(c, "cookie");
        let auth = web_rt::req_header(c, "authorization");
        let lsn = web_rt::req_gfork_lsn(c);
        if find_bytes(ck, "sid=sess-42") < 0 && find_bytes(auth, "Bearer ") < 0 && find_bytes(auth, "DPoP ") < 0 {
            web_rt::send_bytes(c, port, c.wbuf, 401, "text/plain", "unauth");
            return;
        }
        var b: u8[>..] = [];
        format(b, "{\"ok\":true,\"count\":", lsn, "}");
        web_rt::send_bytes(c, port, c.wbuf, 200, "application/json", b[..]);
        return;
    }
    if p == "/echo" && m == "POST" {
        web_rt::send_bytes(c, port, c.wbuf, 200, "application/json", web_rt::body(c));
        return;
    }
    web_rt::send_bytes(c, port, c.wbuf, 404, "text/plain", "not-found");
}

thread_fn live_ping_server(ready_tid: i64) {
    web_rt::serve_worker_proactor<false>(0, -1, "127.0.0.1", 0, -1, "", false, false, 0, 10, 0, 32,
                                         "", "", "", [], false, false, 1, ready_tid) { c =>
        let port = http::open_response(c.conn_fd);
        if web_rt::path(c) == "/ping" {
            web_rt::send_bytes(c, port, c.wbuf, 200, "text/plain", "live-pong");
        } else {
            web_rt::send_bytes(c, port, c.wbuf, 404, "text/plain", "miss");
        }
    };
}

fn test_1_web_entry_test_and_routes_seams(gbin: const u8[:], tmp_dir: const u8[:]) {
    // 1a. `#platform web(db = true)` under `goose test`: discovers `ns::test_*`, runs `:memory:` DB,
    //     honors `argv[1]` filter, and auto-wires & runs `@spec::scenario`!
    let f_web = str(tmp_dir, "/seam_web_test.goose");
    let src_web = str(
        "#platform web(db = true);\n",
        "namespace sub;\n",
        "import spec;\n",
        "var g_db_inited: bool = false;\n",
        "#init_db fn my_init(db: i64) { assert(db != 0); g_db_inited = true; }\n",
        "@public #web::get(\"/ok\") fn ok_ep(r: linear WebRes) { web_rt::text(r, 200, \"ok\"); }\n",
        "fn test_ns_visible() { assert(g_db_inited); print(\"RAN_NS_TEST\"); }\n",
        "fn test_other() { print(\"RAN_OTHER_TEST\"); }\n",
        "@spec::scenario(\"web_scen\", \"sim\", 2)\n",
        "fn scen_web(ctx: spec::ScenarioCtx&) {\n",
        "    let _ = spec::scenario_always(ctx, \"db_ready\", g_db_inited);\n",
        "}\n");
    assert(write_file(f_web[..], src_web[..]));
    let r_all = proc::run([gbin, "test", f_web[..]]);
    assert(r_all.code == 0);
    assert(find_bytes(r_all.out[..], "RAN_NS_TEST") >= 0);
    assert(find_bytes(r_all.out[..], "RAN_OTHER_TEST") >= 0);
    assert(find_bytes(r_all.out[..], "web entry_test: 3 passed") >= 0);
    // Filter `argv[1] = "sub::test_ns"` via `--` runs ONLY `sub::test_ns_visible`!
    let r_flt = proc::run([gbin, "test", f_web[..], "--", "sub::test_ns"]);
    assert(r_flt.code == 0);
    assert(find_bytes(r_flt.out[..], "RAN_NS_TEST") >= 0);
    assert(find_bytes(r_flt.out[..], "RAN_OTHER_TEST") < 0);

    // 1b. `app::wire([web::p(), oidc::p()])` 0-collision arity fix + 1/2/3-param `X-Gfork-LSN` RYW hooks!
    let f_ryw = str(tmp_dir, "/seam_ryw_oidc.goose");
    let src_ryw = str(
        "import std, time, app, http, web_routes, web_rt, oidc;\n",
        "#insert #run app::wire([web::p(), oidc::p()], \"run\");\n",
        "var g_waits: i64 = 0;\n",
        "var g_last_wait: u64 = 0;\n",
        "var g_jwks = oidc::JwksSnapshot {};\n",
        "fn web_ryw_wait_lsn(lsn: u64) { g_waits += 1; g_last_wait = lsn; }\n",
        "fn web_current_lsn() -> u64 { return 555; }\n",
        "fn oidc_extract_viewer(ctx: web_rt::Ctx&) -> oidc::VerifiedViewer, bool {\n",
        "    return oidc::verify_bearer_viewer(web_rt::req_header(ctx, \"authorization\"), g_jwks, \"https://idp.test\", \"aud1\", time::wall_from_sec(1735000000));\n",
        "}\n",
        "@public #web::get(\"/p1\") fn ep1(r: linear WebRes) { web_rt::text(r, 200, \"p1\"); }\n",
        "@audit #web::post(\"/p2\") fn ep2(r: linear WebRes, v: oidc::VerifiedViewer) { let _ = v; web_rt::text(r, 200, \"p2\"); }\n",
        "@public #web::get(\"/p3\") fn ep3(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) { web_rt::send_bytes(ctx, port, w, 200, \"text/plain\", \"p3\"); }\n",
        "fn main() {\n",
        "    var idp = oidc::TestIdp {}; assert(oidc::test_idp_new(idp)); defer oidc::test_idp_zeroize(idp);\n",
        "    g_jwks = idp.jwks;\n",
        "    var jwt: u8[>..] = []; assert(oidc::test_idp_mint_jwt(idp, \"u1\", \"aud1\", 1735000000, jwt));\n",
        "    var tc = web_rt::TestClient {}; web_rt::test_client_init(tc);\n",
        "    web_rt::test_client_same_origin(tc);\n",
        "    web_rt::test_client_set_lsn(tc, 101);\n",
        "    var res = web_rt::TestRes {};\n",
        "    assert(web_rt::test_call(tc, \"GET\", \"/p1\", res) { c => __web_dispatch(c); });\n",
        "    assert(res.status == 200 && g_waits == 1 && g_last_wait == 101 && tc.last_ctx_lsn == 555);\n",
        "    web_rt::test_client_set_lsn(tc, 202);\n",
        "    assert(web_rt::test_call(tc, \"GET\", \"/p3\", res) { c => __web_dispatch(c); });\n",
        "    assert(res.status == 200 && g_waits == 2 && g_last_wait == 202 && tc.last_ctx_lsn == 555);\n",
        "    web_rt::test_client_set_lsn(tc, 303);\n",
        "    assert(web_rt::test_call(tc, \"POST\", \"/p2\", res) { c => __web_dispatch(c); } && res.status == 401);\n",
        "    web_rt::test_client_set_bearer(tc, jwt[..]);\n",
        "    assert(web_rt::test_call(tc, \"POST\", \"/p2\", res) { c => __web_dispatch(c); });\n",
        "    assert(res.status == 200 && g_waits == 3 && g_last_wait == 303 && tc.last_ctx_lsn == 555);\n",
        "}\n");
    assert(write_file(f_ryw[..], src_ryw[..]));
    let r_ryw = proc::run([gbin, "run", f_ryw[..]]);
    assert(r_ryw.code == 0);
    print("[53C-TS 1/5] platform/web entry_test + web_routes 1/2/3-param RYW + oidc::p() arity PASS\n"); flush_stdout();
}

fn test_2_socket_free_h1_h2_test_client() {
    var sc = spec::ScenarioCtx {};
    spec::scenario_begin(sc, "http_h2_story", spec::ScenarioTier.Sim, 1);

    // 2a. HTTP/1.1 TestClient: unauth 401 -> login captures Set-Cookie & X-Gfork-LSN -> /me 200 with JSON!
    var c1 = web_rt::TestClient {}; web_rt::test_client_init(c1, "api.local", false);
    var res = web_rt::TestRes {};
    assert(web_rt::test_call_ctx(sc, c1, "GET", "/me", res) { c => demo_handler(c); });
    assert(res.status == 401);

    assert(web_rt::test_call_ctx(sc, c1, "POST", "/login", res) { c => demo_handler(c); });
    assert(res.status == 200 && find_bytes(c1.cookie[..], "sid=sess-42") >= 0 && find_bytes(c1.cookie[..], "theme=dark") >= 0 && c1.gfork_lsn == 77);
    var pj = PingJson {};
    assert(web_rt::test_res_json(res, pj) && pj.ok && pj.count == 1);

    assert(web_rt::test_call_ctx(sc, c1, "GET", "/me", res) { c => demo_handler(c); });
    assert(res.status == 200);
    assert(web_rt::test_res_json(res, pj) && pj.ok && pj.count == 77);

    // 2a-ii. Logout `Max-Age=0` clears `sid` while preserving `theme=dark`; H1 `HEAD` & chunked SSE parse cleanly; CRLF smuggling fails closed!
    assert(web_rt::test_call(c1, "POST", "/logout", res) { c => demo_handler(c); });
    assert(res.status == 200 && find_bytes(c1.cookie[..], "sid=") < 0 && c1.cookie[..] == "theme=dark");
    assert(web_rt::test_call(c1, "GET", "/me", res) { c => demo_handler(c); } && res.status == 401);
    assert(web_rt::test_call(c1, "HEAD", "/head_me", res) { c => demo_handler(c); } && res.status == 200 && res.body.len == 0);
    assert(web_rt::test_call(c1, "GET", "/sse", res) { c => demo_handler(c); } && res.status == 200 && res.body[..] == "data: hello-sse\n\n");
    assert(!web_rt::test_call(c1, "GET", "/me", res, "", "", "X-Evil: 1\r\n\r\nGET /admin HTTP/1.1") { c => demo_handler(c); });
    assert(!web_rt::test_call(c1, "GET", "/me", res, "", "", "X-Evil: 1\rX-Smuggled: 2") { c => demo_handler(c); });
    assert(!web_rt::test_call(c1, "GET", "/me", res, "", "", "MalformedNoColon") { c => demo_handler(c); });
    assert(!web_rt::test_call(c1, "GET", "/me\r\nEvil: 1", res) { c => demo_handler(c); });
    assert(web_rt::test_call(c1, "GET", "/me", res, "", "", "Host: alt.local") { c => demo_handler(c); } && res.status == 401);
    assert(!web_rt::test_call(c1, "GET", "/me", res, "", "", "Host: a.local\r\nHost: b.local") { c => demo_handler(c); });

    // 2b. HTTP/2 `inject_h2_ctx` via `TestClient(use_h2 = true)` including `:authority` CSRF check!
    var c2 = web_rt::TestClient {}; web_rt::test_client_init(c2, "api.local", true);
    web_rt::test_client_same_origin(c2);
    assert(web_rt::test_call_ctx(sc, c2, "GET", "/me", res) { c => demo_handler(c); });
    assert(res.status == 401);
    web_rt::test_client_set_bearer(c2, "tok-h2");
    web_rt::test_client_set_lsn(c2, 88);
    assert(web_rt::test_call_ctx(sc, c2, "GET", "/me", res) { c => demo_handler(c); });
    assert(res.status == 200 && web_rt::test_res_json(res, pj) && pj.ok && pj.count == 88);
    assert(web_rt::test_call_ctx(sc, c2, "POST", "/echo", res, "{\"ok\":true,\"count\":99}", "application/json") { c => demo_handler(c); });
    assert(res.status == 200 && web_rt::test_res_json(res, pj) && pj.ok && pj.count == 99 && res.raw.len > 0);
    assert(web_rt::test_call(c2, "POST", "/csrf_check", res) { c => demo_handler(c); } && res.status == 200 && res.body[..] == "csrf-ok");

    // Verify `test_call_ctx` auto-narrated all 6 calls onto `ScenarioCtx`!
    assert(sc.events.len == 6);
    print("[53C-TS 2/5] Socket-free web_rt::test_call / test_call_ctx (H1 + H2, cookies, LSN, JSON, narration) PASS\n"); flush_stdout();
}

fn test_3_real_crypto_oidc_test_idp() {
    let now_s: i64 = 1735000000;
    let now_w = time::wall_from_sec(now_s);
    let now_m = time::MonoNs { ns: 1000 * time::NS_PER_MS };

    // 3a. Ed25519 TestIdp: real JWT -> unmodified `verify_bearer_viewer` + `jwks_json` round-trip + tamper/expired/wrong-aud reject!
    var idp_ed = oidc::TestIdp {};
    assert(oidc::test_idp_new(idp_ed, "https://idp.ed.test", "ed-1", oidc::JwksKeyKind.Ed25519));
    defer oidc::test_idp_zeroize(idp_ed);
    var parsed_jwks = oidc::JwksSnapshot {};
    assert(oidc::parse_jwks_json(idp_ed.jwks_json[..], now_m, parsed_jwks) && parsed_jwks.n_keys == 1);

    var jwt: u8[>..] = [];
    assert(oidc::test_idp_mint_jwt(idp_ed, "alice", "shop-api", now_s, jwt, 3600, "", "sid-a", "acme"));
    var bearer: u8[>..] = [];
    format(bearer, "Bearer ", jwt[..]);
    let v, ok_v = oidc::verify_bearer_viewer(bearer[..], parsed_jwks, "https://idp.ed.test", "shop-api", now_w);
    assert(ok_v && oidc::viewer_sub(v) == "alice" && oidc::viewer_org_id(v) == "acme" && oidc::viewer_session_id(v) == "sid-a");

    // Negative: `ed25519_pub_raw32_from_pem` MUST reject private-key PEM & non-Ed25519 SPKI!
    var dummy32: u8[32] = [0; 32];
    assert(!oidc::ed25519_pub_raw32_from_pem(idp_ed.priv_pem[..], dummy32));

    // Negative: wrong audience, expired clock, and 1-byte tampered signature MUST fail closed!
    let _, ok_aud = oidc::verify_bearer_viewer(bearer[..], idp_ed.jwks, "https://idp.ed.test", "other-api", now_w);
    assert(!ok_aud);
    let _, ok_exp = oidc::verify_bearer_viewer(bearer[..], idp_ed.jwks, "https://idp.ed.test", "shop-api", time::wall_from_sec(now_s + 7200));
    assert(!ok_exp);
    var bad_jwt: u8[>..] = []; bad_jwt.append(jwt[..]);
    bad_jwt[bad_jwt.len - 2] = if bad_jwt[bad_jwt.len - 2] == 'A' { 'B' } else { 'A' };
    let _, ok_tamper = oidc::verify_bearer_viewer(bad_jwt[..], idp_ed.jwks, "https://idp.ed.test", "shop-api", now_w);
    assert(!ok_tamper);

    // 3b. ES256 TestIdp also verifies through unmodified `verify_bearer_viewer`, and rejects Ed25519 raw32 extractor!
    var idp_ec = oidc::TestIdp {};
    assert(oidc::test_idp_new(idp_ec, "https://idp.ec.test", "ec-1", oidc::JwksKeyKind.Es256));
    defer oidc::test_idp_zeroize(idp_ec);
    assert(!oidc::ed25519_pub_raw32_from_pem(idp_ec.pub_pem[..], dummy32));
    var ec_jwt: u8[>..] = [];
    assert(oidc::test_idp_mint_jwt(idp_ec, "bob", "ec-api", now_s, ec_jwt));
    let vec, ok_ec = oidc::verify_bearer_viewer(ec_jwt[..], idp_ec.jwks, "https://idp.ec.test", "ec-api", now_w);
    assert(ok_ec && oidc::viewer_sub(vec) == "bob");

    // 3c. Real DPoP pair -> `verify_dpop_bound_access_token` PASS once, replay FAIL, wrong `htu` FAIL, AND plain `verify_bearer_viewer` MUST reject sender-constrained `cnf.jkt` token!
    var at_jwt: u8[>..] = []; var dp_jwt: u8[>..] = [];
    assert(oidc::test_idp_mint_dpop_pair(idp_ed, "alice", "shop-api", "POST", "https://api.test/orders", now_s, at_jwt, dp_jwt));
    let _, ok_cnf_bearer = oidc::verify_bearer_viewer(at_jwt[..], idp_ed.jwks, "https://idp.ed.test", "shop-api", now_w);
    assert(!ok_cnf_bearer);
    var replay = oidc::dpop_replay_new();
    var dp_cl = oidc::OidcClaims {};
    assert(!oidc::verify_dpop_bound_access_token(at_jwt[..], dp_jwt[..], idp_ed.jwks, "https://idp.ed.test", "shop-api",
                                                 "POST", "https://api.test/other", oidc::IdpAdapter.StandardOidc,
                                                 oidc::ALG_FAPI20_MASK, now_w, now_m, 60, 300, replay, dp_cl));
    assert(oidc::verify_dpop_bound_access_token(at_jwt[..], dp_jwt[..], idp_ed.jwks, "https://idp.ed.test", "shop-api",
                                                "POST", "https://api.test/orders", oidc::IdpAdapter.StandardOidc,
                                                oidc::ALG_FAPI20_MASK, now_w, now_m, 60, 300, replay, dp_cl));
    assert(dp_cl.sub[..] == "alice");
    // Replay MUST fail closed!
    assert(!oidc::verify_dpop_bound_access_token(at_jwt[..], dp_jwt[..], idp_ed.jwks, "https://idp.ed.test", "shop-api",
                                                 "POST", "https://api.test/orders", oidc::IdpAdapter.StandardOidc,
                                                 oidc::ALG_FAPI20_MASK, now_w, now_m, 60, 300, replay, dp_cl));

    // 3d. Real Back-Channel Logout token -> `handle_backchannel_logout` revokes live BFF session!
    var kv = gfork_kv::GforkKV {}; var core = gfork_core::GforkCore {}; var dev = storage_sim::SimBlockDev {}; var s = sim::Sim {};
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { ordered: true, .. }));
    var sid_tok: u8[>..] = []; var fam_tok: u8[>..] = [];
    let cl_bff = oidc::OidcClaims { iss: "https://idp.ed.test", sub: "alice", sid: "sid-bcl-1", org_id: "acme",
                                    exp: time::wall_from_sec(now_s + 3600), iat: now_w, has_exp: true, has_iat: true, .. };
    let _, ok_m = oidc::bff_mint_session(kv, core, dev, s, cl_bff, "rt-1", now_w, 3600, sid_tok, fam_tok);
    assert(ok_m);
    var bcl_jwt: u8[>..] = [];
    assert(oidc::test_idp_mint_bcl_logout(idp_ed, "shop-api", "alice", "sid-bcl-1", now_s, bcl_jwt));
    var jwks_c = oidc::jwks_cache_new();
    assert(oidc::jwks_publish(jwks_c, idp_ed.jwks) >= 1);
    var jti_seen = ilp::RollingSet {};
    ilp::rolling_set_init(jti_seen, 64, 60000000000, now_m);
    assert(oidc::handle_backchannel_logout(kv, core, dev, s, jwks_c, jti_seen, bcl_jwt[..],
                                           "https://idp.ed.test", "shop-api", oidc::ALG_FAPI20_MASK, now_w, now_m));
    let _, still_alive = oidc::bff_verify_session(kv, core, dev, s, sid_tok[..], now_w);
    assert(!still_alive);
    print("[53C-TS 3/5] Real-crypto oidc::TestIdp (Ed25519+ES256, verify_bearer_viewer, DPoP, BCL logout) PASS\n"); flush_stdout();
}

fn test_4_race_free_live_server() {
    let srv = thread_spawn(live_ping_server, -1);
    let ready, ok_r = web_rt::wait_live_server_ready(5000);
    assert(ok_r && ready.port > 0);

    var opts = http_client::RequestOpts { allow_local: true, timeout_ms: 3000, .. };
    var cache = http_client::DnsCache {};
    var resp = http_client::Response {};
    let no_hdrs: http_client::Header[0] = [];
    let u = str("http://127.0.0.1:", ready.port, "/ping");
    http_client::request("GET", u[..], no_hdrs[..], "", opts, cache, resp);
    assert(resp.ok && resp.status == 200 && resp.body[..] == "live-pong");

    web_rt::stop_live_server(ready);
    thread_wait(srv);
    print("[53C-TS 4/5] Race-free live server (127.0.0.1:0 ready_port_tid + stop_live_server) PASS\n"); flush_stdout();
}

fn test_5_zero_wiremock_transport_and_simclock() {
    let opts = http_client::RequestOpts { allow_local: true, max_redirects: 3, .. };
    var resp = http_client::Response {};

    // 5a. Redirect 303 POST->GET + cross-origin Authorization/Cookie/Content-Type strip + `final_url`!
    var saw_auth_or_ct_on_b = false;
    var saw_meth_on_b: u8[>..] = [];
    let hdrs: http_client::Header[3] = [
        http_client::Header { name: "Authorization", value: "Bearer secret-tok" },
        http_client::Header { name: "Cookie", value: "sid=s1" },
        http_client::Header { name: "Content-Type", value: "application/json" },
    ];
    http_client::request_with_transport("POST", "https://origin-a.test/start", hdrs[..], "payload", opts, resp) { m, u, hs, b, r =>
        let _ = b;
        if u == "https://origin-a.test/start" {
            r.ok = true; r.status = 303;
            r.headers.append("Location: https://origin-b.test/final\r\n");
        } else {
            saw_meth_on_b.clear(); saw_meth_on_b.append(m);
            for h in hs {
                if eq_ignore_ascii_case(h.name, "authorization") ||
                   eq_ignore_ascii_case(h.name, "cookie") ||
                   eq_ignore_ascii_case(h.name, "content-type") {
                    saw_auth_or_ct_on_b = true;
                }
            }
            r.ok = true; r.status = 200; r.body.append("reached-b");
        }
    };
    assert(resp.ok && resp.status == 200 && resp.body[..] == "reached-b" && resp.final_url[..] == "https://origin-b.test/final");
    assert(saw_meth_on_b[..] == "GET" && !saw_auth_or_ct_on_b);

    let no_hdrs: http_client::Header[0] = [];
    // 5b. Negative: HTTPS -> HTTP downgrade redirect MUST be blocked!
    http_client::request_with_transport("GET", "https://secure.test/go", no_hdrs[..], "", opts, resp) { _m, _u, _hs, _b, r =>
        r.ok = true; r.status = 302;
        r.headers.append("Location: http://secure.test/plain\r\n");
    };
    assert(!resp.ok && find_bytes(resp.err[..], "downgrade") >= 0);

    // 5c. Negative: public -> local SSRF redirect MUST be blocked even when `allow_local == true`!
    http_client::request_with_transport("GET", "https://example.com/go", no_hdrs[..], "", opts, resp) { _m, _u, _hs, _b, r =>
        r.ok = true; r.status = 302;
        r.headers.append("Location: https://127.0.0.1/admin\r\n");
    };
    assert(!resp.ok && find_bytes(resp.err[..], "public-to-local") >= 0);

    // 5c-ii. Negative parity checks: `allow_local: false` loopback block, `max_redirects`, `307` cross-origin body refusal, & framing-header override block!
    let strict_opts = http_client::RequestOpts { allow_local: false, max_redirects: 1, .. };
    http_client::request_with_transport("GET", "http://127.0.0.1/secret", no_hdrs[..], "", strict_opts, resp) { _m, _u, _hs, _b, r =>
        r.ok = true; r.status = 200;
    };
    assert(!resp.ok && resp.body.len == 0);
    let loop_opts = http_client::RequestOpts { allow_local: true, max_redirects: 1, .. };
    http_client::request_with_transport("GET", "https://loop.test/a", no_hdrs[..], "", loop_opts, resp) { _m, _u, _hs, _b, r =>
        r.ok = true; r.status = 302; r.headers.append("Location: https://loop.test/a\r\n");
    };
    assert(!resp.ok && find_bytes(resp.err[..], "too many redirects") >= 0);
    http_client::request_with_transport("POST", "https://origin-a.test/go", no_hdrs[..], "secret-body", opts, resp) { _m, _u, _hs, _b, r =>
        r.ok = true; r.status = 307; r.headers.append("Location: https://origin-b.test/eat\r\n");
    };
    assert(!resp.ok && find_bytes(resp.err[..], "cross-origin body") >= 0);
    let bad_hdrs: http_client::Header[1] = [http_client::Header { name: "Host", value: "evil.test" }];
    http_client::request_with_transport("GET", "https://origin-a.test/ok", bad_hdrs[..], "", opts, resp) { _m, _u, _hs, _b, r =>
        r.ok = true; r.status = 200;
    };
    assert(!resp.ok && find_bytes(resp.err[..], "framing header") >= 0);

    // 5d. Deterministic CircuitBreaker on `time::SimClock` (`0` real sleeps, `0` sockets)!
    var sc = time::sim_clock_init(1000 * time::NS_PER_MS, 1735000000);
    var cb = http_client::CircuitBreaker { fail_threshold: 2, cooldown_ms: 5000, .. };
    var calls: i64 = 0;
    for _ in 0..2 {
        let _ = http_client::request_with_transport_cb(cb, time::clock_mono(sc), "GET", "https://svc.test/x", no_hdrs[..], "", opts, resp) { _m, _u, _hs, _b, r =>
            calls += 1; r.ok = true; r.status = 503;
        };
    }
    assert(calls == 2);
    // Breaker is now OPEN: 3rd call MUST fail fast without invoking transport!
    let ok_open = http_client::request_with_transport_cb(cb, time::clock_mono(sc), "GET", "https://svc.test/x", no_hdrs[..], "", opts, resp) { _m, _u, _hs, _b, r =>
        calls += 1; r.ok = true; r.status = 200;
    };
    assert(!ok_open && calls == 2 && find_bytes(resp.err[..], "circuit breaker") >= 0);
    // Advance SimClock by 6000 ms (0 real wall sleep!) -> 2 half-open probes close the breaker (`success_threshold = 2`)!
    time::sim_clock_advance_ms(sc, 6000);
    let ok_rec1 = http_client::request_with_transport_cb(cb, time::clock_mono(sc), "GET", "https://svc.test/x", no_hdrs[..], "", opts, resp) { _m, _u, _hs, _b, r =>
        calls += 1; r.ok = true; r.status = 200; r.body.append("recovered");
    };
    let ok_rec2 = http_client::request_with_transport_cb(cb, time::clock_mono(sc), "GET", "https://svc.test/x", no_hdrs[..], "", opts, resp) { _m, _u, _hs, _b, r =>
        calls += 1; r.ok = true; r.status = 200; r.body.append("closed");
    };
    assert(ok_rec1 && ok_rec2 && calls == 4 && resp.status == 200 && resp.body[..] == "closed" && cb.state == http_client::CbState.Closed);
    print("[53C-TS 5/5] Zero-WireMock http_client::request_with_transport + SimClock CircuitBreaker PASS\n"); flush_stdout();
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var tmp: u8[>..] = [];
    assert(fs::make_temp_dir("gfork_53c_ts", tmp));
    defer { let _ = fs::remove_tree(tmp[..]); };

    test_1_web_entry_test_and_routes_seams(gbin[..], tmp[..]);
    test_2_socket_free_h1_h2_test_client();
    test_3_real_crypto_oidc_test_idp();
    test_4_race_free_live_server();
    test_5_zero_wiremock_transport_and_simclock();
    print("ALL 5/5 PHASE 53C-TEST-STORY-WEB-AUTH CHECKS PASSED!\n");
}
