// Stage 34C Track 3 Verification Suite (`test/phase34c_track3_verify.goose`):
//   1. `search::scan_fast` + all 9 pre-baked nibble LUTs + 5 consolidated byte scanners (`html`, `json`, `csv`, `http`, `url`)
//   2. 3-tier `Accept-Encoding` (`zstd` -> `br` -> `gzip` -> identity), `;q=0`, `X-Gfork-LSN`, `503 Service Unavailable`
//   3. Datastar `sse::SharedStream` (`1 ZstdStream + 1 BrotliStream` + `GzipStream`), `sealed struct SubRing` eviction,
//      bit-exact streaming decode & Z3 `--contracts=prove` refusal on viewer-dependent `prove_shared_view(false)`
//   4. Live Fourneau server: `/healthz`, `/readyz`, 3-tier `--gzip` (`zstd`/`br`/`gzip`) decompression parity,
//      `GforkKV` session/revocation + `X-Gfork-LSN` RYW header!
//   5. Showcases #1 (`examples/live_auction.goose`), #2 (`examples/live_grid.goose`), & `tools/gfork_dash.goose` (`snap_as_of`)
import std, test, os, fs, proc, tcp, search, html, json, csv, url, http, sse, zstd, gzip;

fn parse_status(resp: const u8[:]) -> i64 {
    let sp = find_byte(resp, ' ');
    if sp < 0 || sp + 4 > resp.len { return -1; }
    let v, ok = parse_int(resp[sp + 1..sp + 4]);
    return if ok { v } else { -1 };
}

fn response_headers(resp: const u8[:]) -> const u8[:] {
    let sep = find_bytes(resp, "\r\n\r\n");
    if sep < 0 { return resp; }
    return resp[..sep];
}

fn response_body(resp: const u8[:]) -> const u8[:] {
    let sep = find_bytes(resp, "\r\n\r\n");
    if sep < 0 { return resp[0..0]; }
    return resp[sep + 4..];
}

fn http_req(port: i64, req: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    let fd = tcp::connect("127.0.0.1", port, 3000);
    if fd < 0 { return out; }
    defer tcp::close(fd);
    if !tcp::send(fd, req, 3000) { return out; }
    loop {
        let n = tcp::recv(fd, out, 3000);
        if n <= 0 { break; }
    }
    return out;
}

fn wait_ready(port: i64) -> bool {
    for _ in 0..80 {
        let r = http_req(port, "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        if parse_status(r[..]) == 200 { return true; }
        sleep_ms(50);
    }
    return false;
}

fn find_goose_bin() -> u8[>..] {
    var p: u8[>..] = [];
    let av = args();
    var i: i64 = 1;
    while i < av.len {
        if av[i] == "--exe" && i + 1 < av.len { p.append(av[i + 1]); return p; }
        i += 1;
    }
    if TARGET_OS == "windows" && file_exists("build_win/goose.exe") {
        p.append("build_win/goose.exe");
        return p;
    }
    p.append("build/goose");
    return p;
}

fn test_1_scan_fast_and_5_byte_scanners(s: test::Suite&) {
    test::check(s, "all_9_nibble_luts_0_255", search::verify_all_luts());

    // HTML escape: short (<16 B) + long (>=16 B SIMD)
    var ho: u8[>..] = [];
    html::escape(ho, "a<b>&\"'c");
    test::eq_str(s, "html_short", ho[..], "a&lt;b&gt;&amp;&quot;&#39;c");
    ho.clear();
    html::escape(ho, "0123456789abcdef0123456789<script>alert(1)</script>");
    test::eq_str(s, "html_long_simd", ho[..], "0123456789abcdef0123456789&lt;script&gt;alert(1)&lt;/script&gt;");

    // JSON escape: short + long SIMD
    var jo: u8[>..] = [];
    json::format_escaped(jo, "hi\"\\\n\t");
    test::eq_str(s, "json_short", jo[..], "hi\\\"\\\\\\n\\t");
    jo.clear();
    json::format_escaped(jo, "0123456789abcdefghijklmnopqrstuvwxyz\"end");
    test::eq_str(s, "json_long_simd", jo[..], "0123456789abcdefghijklmnopqrstuvwxyz\\\"end");

    // CSV format_field (`,` LUT + custom `;` SWAR)
    var co: u8[>..] = [];
    csv::format_field(co, "clean_long_field_without_specials_1234567890");
    test::eq_str(s, "csv_plain_long", co[..], "clean_long_field_without_specials_1234567890");
    co.clear();
    csv::format_field(co, "hello, \"world\"!");
    test::eq_str(s, "csv_quoted", co[..], "\"hello, \"\"world\"\"!\"");
    co.clear();
    csv::format_field(co, "a;b", ';');
    test::eq_str(s, "csv_custom_sep", co[..], "\"a;b\"");

    // HTTP header name space rejection past 24 B (`LUT_HTTP_TCHAR`) + `url_decode`
    var req = http::Req { .. };
    let bad_hdr = "GET / HTTP/1.1\r\nHost: localhost\r\nX-Very-Long-Header-Name-With Space: ok\r\n\r\n";
    test::eq_i64(s, "http_long_hdr_space_rejected", http::parse_request(bad_hdr, req), http::PARSE_ERR_BAD_REQ);
    let good_hdr = "GET / HTTP/1.1\r\nHost: localhost\r\nX-Very-Long-Header-Name-No-Space: ok\r\n\r\n";
    test::check(s, "http_long_hdr_ok", http::parse_request(good_hdr, req) > 0);
    var uo: u8[>..] = [];
    http::url_decode("0123456789abcdef+hello%20world%21", uo);
    test::eq_str(s, "http_url_decode", uo[..], "0123456789abcdef hello world!");

    // URL encode_component bulk SIMD copy (`LUT_URL_ENC`)
    var eo: u8[>..] = [];
    url::encode_component(eo, "abcDEF0123456789-_.~ hello/world?x=1");
    test::eq_str(s, "url_encode_simd", eo[..], "abcDEF0123456789-_.~%20hello%2Fworld%3Fx%3D1");
}

fn test_2_accept_encoding_and_headers(s: test::Suite&) {
    test::eq_i64(s, "ae_zstd_first", http::negotiate_encoding("gzip, deflate, br, zstd"), http::ENC_ZSTD);
    test::eq_i64(s, "ae_safari_br", http::negotiate_encoding("gzip, deflate, br"), http::ENC_BR);
    test::eq_i64(s, "ae_legacy_gzip", http::negotiate_encoding("gzip, deflate"), http::ENC_GZIP);
    test::eq_i64(s, "ae_q0_zstd_falls_to_br", http::negotiate_encoding("zstd;q=0, br;q=0.8, gzip;q=0.8"), http::ENC_BR);
    test::eq_i64(s, "ae_implicit_q1_gzip_beats_br08", http::negotiate_encoding("zstd;q=0, br;q=0.8, gzip"), http::ENC_GZIP);
    test::eq_i64(s, "ae_q0_all_none", http::negotiate_encoding("zstd;q=0.000, br;q=0, gzip;q=0.0"), http::ENC_NONE);
    test::eq_i64(s, "ae_token_boundary", http::negotiate_encoding("myzstd, brotli, xgzip"), http::ENC_NONE);
    // RFC 9110 §12.5.3 `*` wildcard, q-weight preference, later `;q=0`, `x-gzip`, malformed `q=`, & `accepts_gzip`
    test::eq_i64(s, "ae_star_zstd", http::negotiate_encoding("*"), http::ENC_ZSTD);
    test::eq_i64(s, "ae_star_minus_zstd", http::negotiate_encoding("zstd;q=0, *"), http::ENC_BR);
    test::eq_i64(s, "ae_later_q0_wins", http::negotiate_encoding("zstd, zstd;q=0, br"), http::ENC_BR);
    test::eq_i64(s, "ae_q_weight_br_over_zstd", http::negotiate_encoding("zstd;q=0.1, br;q=0.9"), http::ENC_BR);
    test::eq_i64(s, "ae_xgzip_alias", http::negotiate_encoding("x-gzip"), http::ENC_GZIP);
    test::eq_i64(s, "ae_malformed_q_ignored", http::negotiate_encoding("zstd;q=abc, br;q=-1, gzip;q=, br;q=0.5"), http::ENC_BR);
    var br_req = http::Req { .. };
    let br_raw = "GET / HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br, gzip;q=0\r\n\r\n";
    let _ = http::parse_request(br_raw, br_req);
    test::check(s, "accepts_gzip_false_on_br_only", !http::accepts_gzip(br_raw, br_req));
    test::eq_str(s, "status_503", http::status_reason(503), "Service Unavailable");

    var hdrs: u8[>..] = [];
    http::write_sse_headers_ext(hdrs, http::ENC_BR, 777);
    test::check(s, "sse_hdr_br", test::contains(hdrs[..], "Content-Encoding: br\r\n"));
    test::check(s, "sse_hdr_vary", test::contains(hdrs[..], "Vary: Accept-Encoding\r\n"));
    test::check(s, "sse_hdr_lsn", test::contains(hdrs[..], "X-Gfork-LSN: 777\r\n"));
}

fn test_3_shared_stream_sse_and_policy_gate(s: test::Suite&) {
    // 0-byte sealed `SharedViewProof` witness
    test::eq_i64(s, "shared_proof_0_bytes", sizeof<sse::SharedViewProof>, 0);

    var ss = sse::SharedStream {};
    let sl0, e0 = sse::shared_subscribe(ss, "zstd, br, gzip", 256); // Slow tab (evicted!)
    let sl1, e1 = sse::shared_subscribe(ss, "zstd, br, gzip", 65536);
    let sl2, e2 = sse::shared_subscribe(ss, "br, gzip", 65536);
    let sl3, e3 = sse::shared_subscribe(ss, "gzip", 65536);
    test::eq_i64(s, "sub0_zstd", e0, http::ENC_ZSTD);
    test::eq_i64(s, "sub1_zstd", e1, http::ENC_ZSTD);
    test::eq_i64(s, "sub2_br", e2, http::ENC_BR);
    test::eq_i64(s, "sub3_gz", e3, http::ENC_GZIP);
    let _ = sl0;

    var raw_all: u8[>..] = [];
    var zst_wire: u8[>..] = [];
    var gz_wire: u8[>..] = [];
    zst_wire.append(ss.zst_hdr[..]);
    gz_wire.append(ss.gz_hdr[..]);

    var ev: u8[>..] = [];
    for k in 1..13 {
        ev.clear();
        let frag = str("<div id=\"board\">tick=", k, " item-alpha item-beta item-gamma item-delta item-epsilon</div>");
        sse::datastar_patch_elements_lsn(ev, frag[..], "#board", "outer", k as! u64);
        raw_all.append(ev[..]);
        let _ = sse::shared_broadcast(ss, sse::prove_shared_view(true), ev[..], k as! u64);
        zst_wire.append(ss.zst_frame[..]);
        gz_wire.append(ss.gz_frame[..]);
        sse::shared_ack(ss, sl1, 65536);
        sse::shared_ack(ss, sl2, 65536);
        sse::shared_ack(ss, sl3, 65536);
    }
    var zt: u8[>..] = [];
    var bt: u8[>..] = [];
    var gt: u8[>..] = [];
    sse::shared_finish(ss, zt, bt, gt);
    zst_wire.append(zt[..]);
    gz_wire.append(gt[..]);

    var dec_z: u8[>..] = [];
    let ok_z = zstd::decompress(zst_wire[..], dec_z);
    test::check(s, "shared_zstd_roundtrip", ok_z && dec_z[..] == raw_all[..]);
    var dec_g: u8[>..] = [];
    let ok_g = gzip::decompress(gz_wire[..], dec_g);
    test::check(s, "shared_gzip_roundtrip", ok_g && dec_g[..] == raw_all[..]);
    test::eq_i64(s, "shared_slow_evicted", ss.evicted, 1);
    test::eq_i64(s, "shared_active_3", sse::shared_active_count(ss), 3);
    // Verify `shared_unsubscribe`, O(1) slot reuse via `live_bits`, empty broadcast no-op, & cohort reset!
    test::eq_i64(s, "shared_empty_noop", sse::shared_broadcast(ss, sse::prove_shared_view(true), "", 99), 0);
    test::check(s, "shared_unsub_sl1", sse::shared_unsubscribe(ss, sl1));
    test::check(s, "shared_unsub_dup_false", !sse::shared_unsubscribe(ss, sl1));
    test::check(s, "shared_zst_reset_on_zero", !ss.zst_inited && ss.n_zst == 0);
    let reused_slot, _ = sse::shared_subscribe(ss, "zstd", 65536);
    test::check(s, "shared_slot_reused", reused_slot == sl0 || reused_slot == sl1);

    // Negative Z3 compile-time gate: `prove_shared_view(false)` MUST fail `--contracts=prove`!
    let gbin = find_goose_bin();
    let gbin_s: const u8[:] = gbin[..];
    var td: u8[>..] = []; let ok_td = temp_dir(td);
    test::check(s, "td3_ok", ok_td);
    let base = fs::join(td[..], str("gfork_t3_pol_", pid())[..]);
    let _ = fs::make_dirs(base[..]);
    defer { let _ = fs::remove_tree(base[..]); };
    let neg_f = fs::join(base[..], "neg_shared_sse.goose");
    let _ = write_file(neg_f[..], "import sse;\nfn main() { let _ = sse::prove_shared_view(false); }\n");
    let av_n: (const u8[:])[4] = [gbin_s, "check", "--contracts=prove", neg_f[..]];
    let rn = proc::run(av_n[..], "", "");
    test::check(s, "z3_refutes_unsafe_shared_view",
                rn.code != 0 && (test::contains(rn.err[..], "requires") || test::contains(rn.err[..], "contract") || test::contains(rn.err[..], "prove")),
                rn.err[..]);
}

fn test_4_live_probes_3tier_compression_and_kv_dogfood(s: test::Suite&) {
    let gbin = find_goose_bin();
    let gbin_s: const u8[:] = gbin[..];
    var td: u8[>..] = []; let ok_td = temp_dir(td);
    test::check(s, "td4_ok", ok_td);
    let base = fs::join(td[..], str("gfork_t3_srv_", pid())[..]);
    let _ = fs::make_dirs(base[..]);
    defer { let _ = fs::remove_tree(base[..]); };

    let srv_bin = fs::join(base[..], if TARGET_OS == "windows" { "srv_t3.exe" } else { "srv_t3" });
    let av_b: (const u8[:])[6] = [gbin_s, "build", "--fast", "bench/fourneau/server.goose", "-o", srv_bin[..]];
    let rb = proc::run(av_b[..], "", "");
    test::eq_i64(s, "build_fourneau_t3", rb.code, 0);
    if rb.code != 0 { print(rb.err[..]); return; }

    let db_path = fs::join(base[..], "t3.sqlite");
    let port: i64 = 19400 + (pid() % 400);
    let ps = str(port);
    let argv: (const u8[:])[11] = [srv_bin[..], "--port", ps[..], "--workers", "1",
                                   "--db", db_path[..], "--db-engine", "gfork", "--gzip", "--allow-quit"];
    let h, ok_sp = proc::spawn(argv[..]);
    test::check(s, "spawn_srv_t3", ok_sp);
    var quit_ok = false;
    if ok_sp {
        let rdy = wait_ready(port);
        test::check(s, "srv_t3_ready", rdy);
        if rdy {
            // 1. Built-in `/healthz` & `/readyz`
            let rh = http_req(port, "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "healthz_200", parse_status(rh[..]), 200);
            test::eq_str(s, "healthz_body", response_body(rh[..]), "ok");
            let rr = http_req(port, "GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "readyz_200", parse_status(rr[..]), 200);
            test::eq_str(s, "readyz_body", response_body(rr[..]), "ready");

            // 2. 3-Tier `Accept-Encoding` (`zstd` -> `br` -> `gzip`) on 8,700 B `/catalog`!
            let r_raw = http_req(port, "GET /catalog HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let raw_cat = response_body(r_raw[..]);
            test::eq_i64(s, "cat_raw_8700", raw_cat.len, 8700);

            let r_zst = http_req(port, "GET /catalog HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip, br, zstd\r\nConnection: close\r\n\r\n");
            test::check(s, "cat_hdr_zstd", test::contains(response_headers(r_zst[..]), "Content-Encoding: zstd"));
            test::check(s, "cat_hdr_zstd_vary", test::contains(response_headers(r_zst[..]), "Vary: Accept-Encoding"));
            var dec_z: u8[>..] = [];
            let ok_dz = zstd::decompress(response_body(r_zst[..]), dec_z);
            test::check(s, "cat_zstd_exact", ok_dz && dec_z[..] == raw_cat);

            let r_br = http_req(port, "GET /catalog HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip, br\r\nConnection: close\r\n\r\n");
            test::check(s, "cat_hdr_br", test::contains(response_headers(r_br[..]), "Content-Encoding: br"));
            test::check(s, "cat_hdr_br_vary", test::contains(response_headers(r_br[..]), "Vary: Accept-Encoding"));
            test::check(s, "cat_br_smaller", response_body(r_br[..]).len > 0 && response_body(r_br[..]).len < raw_cat.len);

            let r_gz = http_req(port, "GET /catalog HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n");
            test::check(s, "cat_hdr_gz", test::contains(response_headers(r_gz[..]), "Content-Encoding: gzip"));
            var dec_g: u8[>..] = [];
            let ok_dg = gzip::decompress(response_body(r_gz[..]), dec_g);
            test::check(s, "cat_gz_exact", ok_dg && dec_g[..] == raw_cat);

            // Small response (<512 B) must NOT be compressed even when client accepts zstd!
            let r_small = http_req(port, "GET /healthz HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: zstd, br, gzip\r\nConnection: close\r\n\r\n");
            test::check(s, "small_body_uncompressed", !test::contains(response_headers(r_small[..]), "Content-Encoding:"));

            // 3. Fourneau `GforkKV` session + revocation dogfood + `X-Gfork-LSN` RYW header + 401 enforcement!
            let r_reg = http_req(port, "POST /api/users HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "reg_201", parse_status(r_reg[..]), 201);
            test::check(s, "reg_has_lsn_hdr", test::contains(response_headers(r_reg[..]), "X-Gfork-LSN: 1"));

            let r_rev1 = http_req(port, "POST /api/users?revoke=1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token demo-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "revoke_200", parse_status(r_rev1[..]), 200);
            test::check(s, "revoke_has_lsn2", test::contains(response_headers(r_rev1[..]), "X-Gfork-LSN: 2"));
            test::check(s, "revoke_body_true", test::contains(response_body(r_rev1[..]), "\"revoked\":true"));

            let r_rev2 = http_req(port, "POST /api/users?revoke=1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token demo-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "revoke_idem_400", parse_status(r_rev2[..]), 400);

            // Revoked `demo-token` MUST be rejected with 401 on BOTH writes and authenticated reads!
            let r_rej = http_req(port, "POST /api/articles/first-post/favorite HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token demo-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "revoked_tok_rejected_401", parse_status(r_rej[..]), 401);
            test::check(s, "revoked_tok_msg", test::contains(response_body(r_rej[..]), "token revoked"));
            let r_rej_get = http_req(port, "GET /api/articles/first-post HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token demo-token\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "revoked_tok_read_401", parse_status(r_rej_get[..]), 401);

            let rq = http_req(port, "GET /quit HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            quit_ok = parse_status(rq[..]) == 200;
        }
    }
    if quit_ok || !ok_sp { let _ = proc::wait(h); } else { let _ = proc::kill(h); }

    // 4. Direct unit verification of `bench/fourneau/conduit_kv.goose` (`rate_allow` 1st-window + limit + distinct keys + CRC32C WAL)!
    let kv_copy, ok_kvr = read_file("bench/fourneau/conduit_kv.goose");
    test::check(s, "read_conduit_kv", ok_kvr);
    if ok_kvr {
        let _ = write_file(fs::join(base[..], "conduit_kv.goose")[..], kv_copy[..]);
        let kv_test_f = fs::join(base[..], "kv_unit.goose");
        let kv_src = "import std, conduit_kv;\nfn main() {\n    assert(!conduit_kv::rate_allow(\"ip1\", 0));\n    assert(conduit_kv::rate_allow(\"ip1\", 3));\n    assert(conduit_kv::rate_allow(\"ip1\", 3));\n    assert(conduit_kv::rate_allow(\"ip1\", 3));\n    assert(!conduit_kv::rate_allow(\"ip1\", 3));\n    assert(conduit_kv::rate_allow(\"ip2\", 3));\n    let l1 = conduit_kv::record_session(\"tokA\");\n    assert(l1 == 1 && conduit_kv::wal_frames_len() == 13 + 4 + 4);\n    let l2, ok2 = conduit_kv::revoke_token(\"tokA\");\n    assert(ok2 && l2 == 2 && conduit_kv::is_token_revoked(\"tokA\"));\n    assert(conduit_kv::audit_cursor_lsn() == 2);\n    let _, ok_empty = conduit_kv::revoke_token(\"\");\n    assert(!ok_empty && conduit_kv::dlq_count() == 1);\n    print(\"CONDUIT_KV_UNIT_PASS\");\n}\n";
        let _ = write_file(kv_test_f[..], kv_src);
        let av_kv: (const u8[:])[3] = [gbin_s, "run", kv_test_f[..]];
        let rkv = proc::run(av_kv[..], "", "");
        test::check(s, "conduit_kv_rate_and_wal_unit", rkv.code == 0 && test::contains(rkv.out[..], "CONDUIT_KV_UNIT_PASS"), str(rkv.out[..], rkv.err[..]));
    }
}

fn test_5_showcases_and_gfork_dash_scrubber(s: test::Suite&) {
    let gbin = find_goose_bin();
    let gbin_s: const u8[:] = gbin[..];

    // 1. `examples/gfork_dash.goose --selftest` (incl. `snap_as_of` scrubber!)
    let av_d: (const u8[:])[5] = [gbin_s, "run", "examples/gfork_dash.goose", "--", "--selftest"];
    let rd = proc::run(av_d[..], "", "");
    test::eq_i64(s, "gfork_dash_exit0", rd.code, 0);
    test::check(s, "gfork_dash_pass", test::contains(rd.out[..], "gfork_dash selftest: PASS"), str(rd.out[..], rd.err[..]));

    // 2. `examples/live_auction.goose` (`--selftest`, `--tui`, `--watch-jsonl`)
    let av_a: (const u8[:])[5] = [gbin_s, "run", "examples/live_auction.goose", "--", "--selftest"];
    let ra = proc::run(av_a[..], "", "");
    test::eq_i64(s, "live_auction_exit0", ra.code, 0);
    test::check(s, "live_auction_pass", test::contains(ra.out[..], "live_auction selftest: PASS"), str(ra.out[..], ra.err[..]));

    let av_at: (const u8[:])[5] = [gbin_s, "run", "examples/live_auction.goose", "--", "--tui"];
    let rat = proc::run(av_at[..], "", "");
    test::check(s, "live_auction_tui", rat.code == 0 && test::contains(rat.out[..], "[TUI] LSN="), rat.err[..]);

    let av_aj: (const u8[:])[5] = [gbin_s, "run", "examples/live_auction.goose", "--", "--watch-jsonl"];
    let raj = proc::run(av_aj[..], "", "");
    test::check(s, "live_auction_jsonl", raj.code == 0 && test::contains(raj.out[..], "\"highest_bid\":80000"), raj.err[..]);

    // 3. `examples/live_grid.goose` (2,000 mixed tabs x 20 ticks)
    let av_g: (const u8[:])[8] = [gbin_s, "run", "examples/live_grid.goose", "--", "--tabs", "2000", "--ticks", "20"];
    let rg = proc::run(av_g[..], "", "");
    test::eq_i64(s, "live_grid_exit0", rg.code, 0);
    test::check(s, "live_grid_pass", test::contains(rg.out[..], "live_grid: PASS tabs=2000"), str(rg.out[..], rg.err[..]));
}

fn main() {
    var s = test::begin();
    test_1_scan_fast_and_5_byte_scanners(s);
    test_2_accept_encoding_and_headers(s);
    test_3_shared_stream_sse_and_policy_gate(s);
    test_4_live_probes_3tier_compression_and_kv_dogfood(s);
    test_5_showcases_and_gfork_dash_scrubber(s);
    let rc = test::finish(s, "phase34c_track3");
    if rc != 0 { exit(1); }
}
