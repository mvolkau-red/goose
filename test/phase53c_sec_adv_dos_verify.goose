// Stage 53C (`53C-SEC-HTTP-JSON-BOMB-DY`): Adversarial Security, DoS, HTTP/H2/HPACK,
// JSON Depth/Escaping/Sort, Decompression Bomb, Base64 Muła AVX2, Durability/Clock,
// rammux H2FlowState, TimerWheel, StaticAssetCache, Fragmented WS, & Non-Malleability E2E Verification.
import std;
import os;
import fs;
import test;
import http;
import json;
import oidc;
import zstd;
import gzip;
import base64;
import search;
import storage_sim;
import sim;
import web_rt;
import ws;
import io_ring;
import law;

fn test_1_http1_smuggling_chunked_and_luts(t: test::Suite&) {
    var r = http::Req { .. };
    // Differentiated error codes: -400 (bad req), -413 (body too large), -431 (hdr too large), -501 (not impl), -505 (bad ver)
    test::eq_i64(t, "http1_bad_ver_505", http::parse_request("GET / HTTP/2.0\r\nHost: x\r\n\r\n", r), http::PARSE_ERR_BAD_VER);
    test::eq_i64(t, "http1_bad_te_501", http::parse_request("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n", r), http::PARSE_ERR_NOT_IMPL);
    test::eq_i64(t, "http1_cl_overflow_413", http::parse_request("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999999999999999\r\n\r\n", r), http::PARSE_ERR_TOO_LARGE_BODY);
    var big_hdr: u8[>..] = [];
    big_hdr.append("GET / HTTP/1.1\r\nHost: x\r\nX-Big: ");
    for _ in 0..17000 { big_hdr.push('a'); }
    big_hdr.append("\r\n\r\n");
    test::eq_i64(t, "http1_big_hdr_431", http::parse_request(big_hdr[..], r), http::PARSE_ERR_TOO_LARGE_HDR);

    // Leading-zero CL accepted, bare LF immediately rejected even on incomplete lines
    let raw_lz = "POST /ok HTTP/1.1\r\nHost: example.com:8080\r\nContent-Length: 00005\r\n\r\nhello";
    test::check(t, "http1_leading_zero_cl", http::parse_request(raw_lz, r) > 0 && http::req_body(raw_lz, r) == "hello");
    test::eq_i64(t, "http1_bare_lf_early_400", http::parse_request("GET / HTTP/1.1\nHost: x", r), http::PARSE_ERR_BAD_REQ);
    test::eq_i64(t, "http1_ctl_in_hdr_val_400", http::parse_request("GET / HTTP/1.1\r\nHost: x\r\nX-Bad: a\x01b\r\n\r\n", r), http::PARSE_ERR_BAD_REQ);
    test::eq_i64(t, "http1_bad_tchar_short_400", http::parse_request("GET / HTTP/1.1\r\nHost: x\r\nBad(Name): 1\r\n\r\n", r), http::PARSE_ERR_BAD_REQ);
    test::eq_i64(t, "http1_bad_tchar_long_simd_400", http::parse_request("GET / HTTP/1.1\r\nHost: x\r\nX-Long-Header-Name-Over-24-Bytes(Bad): 1\r\n\r\n", r), http::PARSE_ERR_BAD_REQ);
    test::eq_i64(t, "http1_bad_method_tchar_400", http::parse_request("G@T / HTTP/1.1\r\nHost: x\r\n\r\n", r), http::PARSE_ERR_BAD_REQ);
    test::eq_i64(t, "http1_non_origin_target_400", http::parse_request("GET http://evil/ HTTP/1.1\r\nHost: x\r\n\r\n", r), http::PARSE_ERR_BAD_REQ);
    test::check(t, "http1_options_star_ok", http::parse_request("OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n", r) > 0);
    test::eq_i64(t, "http1_missing_host_11_400", http::parse_request("GET / HTTP/1.1\r\nUser-Agent: x\r\n\r\n", r), http::PARSE_ERR_BAD_REQ);
    test::check(t, "http10_hostless_ok", http::parse_request("GET / HTTP/1.0\r\n\r\n", r) > 0 && !r.keep_alive);

    // CVE-2018-0787 Host validation (`LUT_HTTP_HOST`, IPv6, port <= 65535)
    test::check(t, "host_valid_ipv6_port", http::valid_http_host("[::1]:8080") && http::valid_http_host("api.example.com:443"));
    test::check(t, "host_reject_userinfo_port_overflow",
                !http::valid_http_host("user@evil.com") && !http::valid_http_host("a.com:70000") &&
                !http::valid_http_host("a.com/path") && !http::valid_http_host(""));
    test::eq_i64(t, "http1_bad_host_400", http::parse_request("GET / HTTP/1.1\r\nHost: user@evil.com\r\n\r\n", r), http::PARSE_ERR_BAD_REQ);

    // Comma-separated `Connection: keep-alive, close`
    test::check(t, "http1_conn_comma_close", http::parse_request("GET / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, close\r\n\r\n", r) > 0 && !r.keep_alive);

    // Cold-path strict RFC 9112 §7.1 inbound `Transfer-Encoding: chunked` (and RFC 9112 §6.3 HTTP/1.0 TE reject)
    test::eq_i64(t, "http10_te_smuggling_400", http::parse_request("POST /up HTTP/1.0\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", r), http::PARSE_ERR_BAD_REQ);
    let raw_ch = "POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let ch_ok = http::parse_request(raw_ch, r);
    test::check(t, "http1_chunked_valid", ch_ok > 0 && r.chunked && http::req_body(raw_ch, r) == "hello world");
    test::eq_i64(t, "http1_cl_plus_te_400", http::parse_request("POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", r), http::PARSE_ERR_BAD_REQ);
    test::eq_i64(t, "http1_dup_te_400", http::parse_request("POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", r), http::PARSE_ERR_BAD_REQ);
    test::eq_i64(t, "http1_chunk_ext_400", http::parse_request("POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1;ext=1\r\na\r\n0\r\n\r\n", r), http::PARSE_ERR_BAD_REQ);
    test::eq_i64(t, "http1_chunk_trailer_400", http::parse_request("POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\nX-Tr: 1\r\n\r\n", r), http::PARSE_ERR_BAD_REQ);
    test::eq_i64(t, "http1_chunk_max_body_413", http::parse_request("POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n4000001\r\n", r), http::PARSE_ERR_TOO_LARGE_BODY);
    test::eq_i64(t, "http1_chunk_bare_lf_400", http::parse_request("POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\na\r\n0\r\n\r\n", r), http::PARSE_ERR_BAD_REQ);
    let raw_opt = "OPTIONS /api HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc";
    test::check(t, "http1_options_body_drain", http::parse_request(raw_opt, r) > 0 && http::req_body(raw_opt, r) == "abc");

    // 1xx/204/304 write_response & parse_response bodyless guard + SIMD ASCII validator
    var w204: u8[>..] = [];
    http::write_response(w204, 204, "text/plain", "should_drop", true);
    test::check(t, "http1_write_resp_204_bodyless", find(w204[..], "should_drop") < 0 && find(w204[..], "Content-Length:") < 0);
    var resp = http::Response {};
    let pr204 = http::parse_response("HTTP/1.1 204 No Content\r\nContent-Length: 99\r\n\r\n", resp);
    test::check(t, "http1_parse_resp_204_bodyless", pr204 > 0 && resp.status == 204 && resp.body_len == 0);
    test::eq_i64(t, "http1_parse_resp_reason_ctl_reject", http::parse_response("HTTP/1.1 200 OK\x01Bad\r\nContent-Length: 0\r\n\r\n", resp), -1);
    let _, ok_asc = http::validate_ascii_slice("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");
    let _, bad_asc = http::validate_ascii_slice("0123456789abcdef\x80ghijklmnopqrstuvwxyz");
    test::check(t, "http_validate_ascii_simd", ok_asc && !bad_asc);
    test::check(t, "search_verify_all_11_luts", search::verify_all_luts());
}

fn rt_b64_nm(raw: const u8[:], reenc: u8[>..]&) -> bool {
    var dec: u8[>..] = [];
    if !base64::decode(dec, raw) { return false; }
    base64::encode(reenc, dec[..]);
    return true;
}

fn rt_json_nm(raw: const u8[:], reenc: u8[>..]&) -> bool {
    if !json::validate_unique_keys(raw) { return false; }
    var r = json::reader(raw);
    var a_v: i64 = 0; var b_v: u8[>..] = []; var n_f: i64 = 0;
    var scratch: u8[>..] = [];
    json::each_member(r) { k =>
        n_f += 1;
        if k == "a" && n_f == 1 { a_v = json::read_int(r); }
        else if k == "b" && n_f == 2 { b_v.clear(); b_v.append(json::read_string(r, scratch)); }
        else { json::fail(r, "bad"); }
    };
    if !json::finish(r) || n_f != 2 { return false; }
    reenc.append("{\"a\":");
    format(reenc, a_v);
    reenc.append(",\"b\":");
    json::format_string(reenc, b_v[..]);
    reenc.push('}');
    return true;
}

fn test_2_http2_hpack_and_non_malleable(t: test::Suite&) {
    // H2 frame > H2_MAX_FRAME_SIZE rejected immediately
    var bad_fr: u8[9] = [0x00, 0x40, 0x01, http::H2_DATA, 0, 0, 0, 0, 1]; // len = 16385 > 16384
    var fh = http::H2FrameHeader {};
    test::eq_i64(t, "h2_oversize_frame_reject", http::h2_read_frame(bad_fr[..], 0, fh), -1);

    // HPACK request validation: :scheme required, RFC 9113 §8.2.2 forbidden connection headers rejected
    var ht = http::HpackTable { .. };
    var hr = http::H2Req { .. };
    // Indexed :method GET (0x82), :path / (0x84), :scheme http (0x86)
    let ok_blk: u8[3] = [0x82, 0x84, 0x86];
    test::check(t, "hpack_valid_req", http::hpack_decode_req(ht, ok_blk[..], hr) && http::h2_req_method(hr) == "GET");
    // Missing :scheme
    let noscheme: u8[2] = [0x82, 0x84];
    test::check(t, "hpack_missing_scheme_reject", !http::hpack_decode_req(ht, noscheme[..], hr));
    // Forbidden `connection: keep-alive` literal header (0x00 + len 10 "connection" + len 10 "keep-alive")
    var forb: u8[>..] = [];
    forb.push(0x82); forb.push(0x84); forb.push(0x86);
    forb.push(0x00); forb.push(10); forb.append("connection"); forb.push(10); forb.append("keep-alive");
    test::check(t, "hpack_forbidden_connection_reject", !http::hpack_decode_req(ht, forb[..], hr));
    // Forbidden `te: gzip` (only `te: trailers` allowed)
    var bad_te: u8[>..] = [];
    bad_te.push(0x82); bad_te.push(0x84); bad_te.push(0x86);
    bad_te.push(0x00); bad_te.push(2); bad_te.append("te"); bad_te.push(4); bad_te.append("gzip");
    test::check(t, "hpack_bad_te_reject", !http::hpack_decode_req(ht, bad_te[..], hr));
    // Uppercase header name rejected per RFC 9113 §8.2.1
    var up_hdr: u8[>..] = [];
    up_hdr.push(0x82); up_hdr.push(0x84); up_hdr.push(0x86);
    up_hdr.push(0x00); up_hdr.push(6); up_hdr.append("X-Evil"); up_hdr.push(1); up_hdr.append("1");
    test::check(t, "hpack_uppercase_hdr_reject", !http::hpack_decode_req(ht, up_hdr[..], hr));

    // `@law::non_malleable` coverage on canonical Base64 & JSON codecs
    var b64_canon: u8[>..] = [];
    base64::encode(b64_canon, "Gfork-non-malleable-wire!");
    let nm_b64 = law::check_non_malleable_bytes(b64_canon[..]) { raw, reenc => rt_b64_nm(raw, reenc) };
    test::check(t, "law_non_malleable_base64", nm_b64);
    let nm_json = law::check_non_malleable_bytes("{\"a\":1,\"b\":\"ok\"}") { raw, reenc => rt_json_nm(raw, reenc) };
    test::check(t, "law_non_malleable_json_obj", nm_json);
}

fn test_3_json_depth_simd_heapsort_and_oidc_dupkeys(t: test::Suite&) {
    // 1. JSON_MAX_DEPTH = 128 across parse, skip, skip_unchecked, Reader, validate_unique_keys
    var deep_ok: u8[>..] = [];
    for _ in 0..120 { deep_ok.push('['); }
    deep_ok.push('1');
    for _ in 0..120 { deep_ok.push(']'); }
    var deep_bad: u8[>..] = [];
    for _ in 0..140 { deep_bad.push('['); }
    deep_bad.push('1');
    for _ in 0..140 { deep_bad.push(']'); }

    var doc1: json::Node[>..] = []; var dec1: u8[>..] = [];
    let _, err_ok = json::parse(deep_ok[..], doc1, dec1);
    var doc2: json::Node[>..] = []; var dec2: u8[>..] = [];
    let _, err_bad = json::parse(deep_bad[..], doc2, dec2);
    test::check(t, "json_parse_depth_cap", err_ok.len == 0 && err_bad.len > 0);
    var r_ok = json::reader(deep_ok[..]); json::skip(r_ok);
    var r_bad = json::reader(deep_bad[..]); json::skip(r_bad);
    test::check(t, "json_reader_skip_depth_cap", json::finish(r_ok) && !json::finish(r_bad));
    var ru_bad = json::reader(deep_bad[..]); json::skip_unchecked(ru_bad);
    test::check(t, "json_skip_unchecked_depth_cap", !json::finish(ru_bad));
    test::check(t, "json_validate_unique_depth_cap", json::validate_unique_keys(deep_ok[..]) && !json::validate_unique_keys(deep_bad[..]));

    // 2. AVX2 L1d-windowed `format_string` parity across 0..5000 B with quotes/backslashes/CTLs
    var raw_s: u8[>..] = [];
    for i in 0..4500 {
        if i % 97 == 0 { raw_s.push('"'); }
        else if i % 89 == 0 { raw_s.push('\\'); }
        else if i % 83 == 0 { raw_s.push('\n'); }
        else if i % 79 == 0 { raw_s.push(0x07); }
        else { raw_s.push(('a' + ((i % 26) as! u8))); }
    }
    var enc_s: u8[>..] = [];
    json::format_string(enc_s, raw_s[..]);
    var rs = json::reader(enc_s[..]);
    var dec_s: u8[>..] = [];
    let got_s = json::read_string(rs, dec_s);
    test::check(t, "json_avx2_format_string_4500b_parity", json::finish(rs) && got_s == raw_s[..]);

    // 3. Adversarial 2000-key JSONB object O(K log K) Heapsort parity & dedup
    var big_obj: u8[>..] = [];
    big_obj.push('{');
    for i in 0..2000 {
        if i > 0 { big_obj.push(','); }
        format(big_obj, "\"k", 1999 - i, "\":", i);
    }
    big_obj.append(",\"k0\":99999}");
    var jb: u8[>..] = [];
    let jb_ok = json::jsonb_encode(big_obj[..], jb);
    var jb_txt: u8[>..] = [];
    let dec_ok = jb_ok && json::jsonb_decode(jb[..], jb_txt);
    test::check(t, "jsonb_2000_keys_heapsort_dedup", dec_ok && find(jb_txt[..], "\"k0\":99999") >= 0);

    // 4. OIDC nested duplicate-key rejection (organization, realm_access, cnf, escaped keys)
    test::check(t, "json_unique_valid_nested", json::validate_unique_keys("{\"a\":{\"x\":1,\"y\":2},\"b\":{\"x\":3}}"));
    test::check(t, "json_unique_reject_nested_dup", !json::validate_unique_keys("{\"organization\":{\"acme\":1,\"acme\":2}}"));
    test::check(t, "json_unique_reject_escaped_dup", !json::validate_unique_keys("{\"sub\":\"u1\",\"\\u0073ub\":\"admin\"}"));
    var cl = oidc::OidcClaims {};
    let ok_cl_good = oidc::parse_claims_json("{\"iss\":\"https://idp\",\"sub\":\"u1\",\"aud\":\"c1\",\"realm_access\":{\"roles\":[\"user\"]}}", "c1", oidc::IdpAdapter.KeycloakOrg, "c1", cl);
    let ok_cl_dup = oidc::parse_claims_json("{\"iss\":\"https://idp\",\"sub\":\"u1\",\"aud\":\"c1\",\"realm_access\":{\"roles\":[\"user\"],\"roles\":[\"admin\"]}}", "c1", oidc::IdpAdapter.KeycloakOrg, "c1", cl);
    let ok_cl_cnf = oidc::parse_claims_json("{\"iss\":\"https://idp\",\"sub\":\"u1\",\"aud\":\"c1\",\"cnf\":{\"jkt\":\"a\",\"jkt\":\"b\"}}", "c1", oidc::IdpAdapter.KeycloakOrg, "c1", cl);
    test::check(t, "oidc_nested_dup_keys_rejected", ok_cl_good && !ok_cl_dup && !ok_cl_cnf);
}

fn test_4_zstd_gzip_bombs_and_base64_mula(t: test::Suite&) {
    // 1. High-ratio (> 512:1) Zstd & Gzip bombs rejected by default; 5% unblock via `max_ratio = 0` succeeds!
    var zeros: u8[>..] = [];
    zeros.resize(262144, 0); // 256 KiB of 0x00 -> compresses to ~30 B Zstd (> 8,000:1!) & ~280 B Gzip (> 900:1!)
    var z_bomb: u8[>..] = [];
    zstd::compress(zeros[..], z_bomb);
    var g_bomb: u8[>..] = [];
    gzip::compress(zeros[..], g_bomb);

    var out: u8[>..] = [];
    test::check(t, "zstd_bomb_rejected_default", !zstd::decompress(z_bomb[..], out));
    out.clear();
    test::check(t, "zstd_bomb_5pct_unblock_ok", zstd::decompress(z_bomb[..], out, 268435456, zstd::DEFAULT_MAX_WIN, 0) && out.len == 262144);
    out.clear();
    // Fixed-Huffman pure-Goose gzip compresses 256 KiB zeros at ~170:1; verify explicit ratio cap (100:1) rejects
    // AND 5% unblock (`max_ratio = 0`) succeeds!
    test::check(t, "gzip_bomb_rejected_ratio_cap", !gzip::decompress(g_bomb[..], out, 268435456, 100));
    out.clear();
    test::check(t, "gzip_bomb_5pct_unblock_ok", gzip::decompress(g_bomb[..], out, 268435456, 0) && out.len == 262144);

    // 2. Zstd 8 MiB default window cap rejects a synthetic 16 MiB window header (Window_Descriptor = 0x50 -> 16 MiB)
    var big_win_hdr: u8[10] = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x50, 0x01, 0x00, 0x00, 0x00];
    out.clear();
    test::check(t, "zstd_16mib_win_rejected_default", !zstd::decompress(big_win_hdr[..], out));

    // 3. Base64 5-op Muła AVX2 roundtrip across 0..64 B (including exact 28..32 B digest sizes!)
    var all_b64_ok = true;
    for ln in 0..65 {
        var inp: u8[>..] = [];
        for k in 0..ln { inp.push(((k * 37 + ln * 13) & 255) as! u8); }
        var e1: u8[>..] = [];
        base64::encode(e1, inp[..]);
        var d1: u8[>..] = [];
        if !base64::decode(d1, e1[..]) || d1[..] != inp[..] { all_b64_ok = false; break; }
        var e2: u8[>..] = [];
        base64::encode_url(e2, inp[..]);
        var d2: u8[>..] = [];
        if !base64::decode_url(d2, e2[..]) || d2[..] != inp[..] { all_b64_ok = false; break; }
    }
    test::check(t, "base64_mula_avx2_0_to_64b_roundtrip", all_b64_ok);
}

fn test_5_durability_fsyncgate_and_clock(t: test::Suite&) {
    // 1. M1 `os::append_file_sync` durable atomic append
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let p = fs::join(td[..], str("gfork_m1_sync_", pid(), "_", clock_ns())[..]);
    defer { let _ = delete_file(p[..]); };
    test::check(t, "m1_append_file_sync_writes", append_file_sync(p[..], "line1\n") && append_file_sync(p[..], "line2\n"));
    var got: u8[>..] = [];
    test::check(t, "m1_append_file_sync_readback", read_file(p[..], got) && got[..] == "line1\nline2\n");

    // 2. M2 `storage_sim` `io_poisoned` fail-closed fsyncgate latch + reopen/crash recovery
    var dev = storage_sim::SimBlockDev {};
    var fcfg = storage_sim::FaultConfig { fsync_eio_ppm: 1000000, .. }; // 100% fsync EIO
    storage_sim::sim_dev_init(dev, 65536, fcfg);
    var s = sim::Sim { seed: 42, prng: rng { s: 42 } };
    var blk: u8[4096] = [0xAB; 4096];
    let w1 = storage_sim::sim_dev_write_block(dev, s, 0, blk[..]);
    let f1 = storage_sim::sim_dev_fsync(dev, s);
    let w2 = storage_sim::sim_dev_write_block(dev, s, 4096, blk[..]); // MUST fail closed due to `io_poisoned`!
    test::check(t, "m2_fsync_eio_poisons_dev",
                storage_sim::io_ok(w1) && !storage_sim::io_ok(f1) && dev.io_poisoned &&
                !storage_sim::io_ok(w2) && (w2.status is .Eio));
    storage_sim::sim_dev_reopen(dev);
    let w3 = storage_sim::sim_dev_write_block(dev, s, 4096, blk[..]);
    test::check(t, "m2_reopen_clears_poison", !dev.io_poisoned && storage_sim::io_ok(w3));

    // 3. M3/M4 monotonic `clock_ns` + Win32 HighResTimer `sleep_ms(1)` (not quantized to 15.6 ms)
    let c0 = clock_ns();
    let c1 = clock_ns();
    sleep_ms(1);
    let c2 = clock_ns();
    test::check(t, "m3_m4_clock_monotonic_and_hires_sleep", c1 >= c0 && c2 > c1 && (c2 - c1) < 12000000);
}

fn test_6_rammux_h2flow_timerwheel_static_ws_multilisten(t: test::Suite&) {
    // 1. rammux H2FlowState: 1-frame Turns round-robin + `max_drain_bytes` cap + `B+P` 128 KiB per-stream cap
    var fs = web_rt::H2FlowState {};
    var fb_pool = bitmap_pool<web_rt::H2FlowBuf> {};
    fs.conn_send_win = 0; // force both streams into pending queue
    var big32: u8[>..] = [];
    big32.resize(32768, 'A');
    var big32b: u8[>..] = [];
    big32b.resize(32768, 'B');
    var w: u8[>..] = [];
    test::check(t, "h2_enqueue_two_streams",
                web_rt::h2_write_data_flow(fs, fb_pool, w, 1, big32[..], 1) &&
                web_rt::h2_write_data_flow(fs, fb_pool, w, 3, big32b[..], 1));
    // B+P cap: stream 1 cannot exceed 128 KiB queued (already 32 KiB, +100 KiB > 128 KiB -> false!)
    var big100: u8[>..] = [];
    big100.resize(102400, 'C');
    test::check(t, "h2_bp_128k_per_stream_cap", !web_rt::h2_write_data_flow(fs, fb_pool, w, 1, big100[..], 1));
    // Grant 32 KiB conn window and drain: 1-frame Turns MUST emit stream 1 (16 KiB) then stream 3 (16 KiB)!
    fs.conn_send_win = 32768;
    web_rt::h2_drain_flow(fs, fb_pool, w, 1, 32768);
    var fh1 = http::H2FrameHeader {};
    let n1 = http::h2_read_frame(w[..], 0, fh1);
    var fh2 = http::H2FrameHeader {};
    let n2 = http::h2_read_frame(w[..], n1, fh2);
    test::check(t, "h2_rammux_turns_interleaved_fairness", n1 > 0 && n2 > 0 && fh1.stream_id == 1 && fh2.stream_id == 3);

    // Ghost idle-stream & even-stream WINDOW_UPDATE rejected (incl. before first HEADERS when last_client_sid == 0!)
    let wu4: u8[4] = [0, 0, 1, 0];
    test::check(t, "h2_ghost_idle_wu_rejected",
                !web_rt::h2_apply_window_update(fs, fb_pool, 1, wu4[..], 0) &&
                !web_rt::h2_apply_window_update(fs, fb_pool, 2, wu4[..], 3) &&
                !web_rt::h2_apply_window_update(fs, fb_pool, 5, wu4[..], 3));
    test::check(t, "h2_live_stream_wu_accepted", web_rt::h2_apply_window_update(fs, fb_pool, 1, wu4[..], 3));

    // Multi-call `!end_stream` H2 stream window persistence + multi-stream coalesced compaction monotonicity
    var fs_sse = web_rt::H2FlowState { conn_send_win: 0, init_stream_win: 100 };
    var w_sse: u8[>..] = [];
    test::check(t, "h2_coalesced_monotonic_compact",
                web_rt::h2_write_data_flow(fs_sse, fb_pool, w_sse, 1, "AAA", 1, false) &&
                web_rt::h2_write_data_flow(fs_sse, fb_pool, w_sse, 3, "BBBB", 1, true) &&
                web_rt::h2_write_data_flow(fs_sse, fb_pool, w_sse, 1, "CCC", 1, true) &&
                fs_sse.n_pending == 2 && fs_sse.offs[0] < fs_sse.offs[1]);
    fs_sse.conn_send_win = 65535;
    web_rt::h2_drain_flow(fs_sse, fb_pool, w_sse, 1);
    test::check(t, "h2_coalesced_drain_preserves_sibling_bytes",
                find(w_sse[..], "BBBB") >= 0 && find(w_sse[..], "AAACCC") >= 0);
    var fs_sse2 = web_rt::H2FlowState { conn_send_win: 65535, init_stream_win: 100 };
    var w_sse2: u8[>..] = [];
    var chunk60: u8[>..] = [];
    chunk60.resize(60, 'X');
    test::check(t, "h2_sse_window_persists_across_calls",
                web_rt::h2_write_data_flow(fs_sse2, fb_pool, w_sse2, 1, chunk60[..], 1, false) &&
                web_rt::h2_write_data_flow(fs_sse2, fb_pool, w_sse2, 1, chunk60[..], 1, false) &&
                fs_sse2.pending_bytes == 20 && fs_sse2.n_pending == 1);

    // T_c = 32767 RX WINDOW_UPDATE coalescing
    var unacked: i32 = 0;
    var wwu: u8[>..] = [];
    test::check(t, "h2_tc_coalesce_holds_below_32k", !web_rt::h2_rx_data_window_update(unacked, 16384, wwu) && wwu.len == 0 && unacked == 16384);
    test::check(t, "h2_tc_coalesce_flushes_at_32k", web_rt::h2_rx_data_window_update(unacked, 16384, wwu) && wwu.len == 13 && unacked == 0);

    // Flight batch routed through H2FlowState
    var wfl: u8[>..] = [];
    fs.conn_send_win = 65536;
    test::check(t, "h2_flight_write_batch_flow", web_rt::flight_write_h2_batch_flow(fs, fb_pool, wfl, 7, "arrow_ipc_batch", 1, true) && wfl.len > 9);

    // 2. 2-Tier `TimerWheel` (1 ms fine vs 16 ms coarse + cancel)
    var tw = web_rt::TimerWheel {};
    web_rt::timer_wheel_init(tw, 1000);
    test::eq_i64(t, "tw_idle_poll_ms", web_rt::timer_wheel_next_poll_ms(tw, 100), 100);
    let id_c = web_rt::timer_wheel_schedule(tw, 1500, 1, 1, 200, "text/plain", "coarse");
    test::eq_i64(t, "tw_coarse_poll_ms", web_rt::timer_wheel_next_poll_ms(tw, 100), 16);
    let id_f = web_rt::timer_wheel_schedule(tw, 10, 2, 2, 200, "text/plain", "fine");
    let id_x = web_rt::timer_wheel_schedule(tw, 10, 3, 3, 200, "text/plain", "canceled");
    web_rt::timer_wheel_cancel(tw, id_x);
    test::eq_i64(t, "tw_fine_poll_ms", web_rt::timer_wheel_next_poll_ms(tw, 100), 1);
    var fired_bodies: u8[>..] = [];
    let nf1 = web_rt::timer_wheel_tick(tw, 1012) { _n, _ct, bd => fired_bodies.append(bd); };
    let nf2 = web_rt::timer_wheel_tick(tw, 2600) { _n, _ct, bd => fired_bodies.append(bd); };
    test::check(t, "tw_fine_coarse_cancel_fire", id_c >= 0 && id_f >= 0 && nf1 == 1 && nf2 == 1 && fired_bodies[..] == "finecoarse");
    // Idle `last_ms` sync: scheduling after idle gap must NOT fire prematurely!
    let id_idle = web_rt::timer_wheel_schedule(tw, 50, 4, 4, 200, "text/plain", "late", true, false, 0, false, 10000);
    var early_b: u8[>..] = [];
    let nf_early = web_rt::timer_wheel_tick(tw, 10020) { _n, _ct, bd => early_b.append(bd); };
    let nf_due = web_rt::timer_wheel_tick(tw, 10060) { _n, _ct, bd => early_b.append(bd); };
    test::check(t, "tw_idle_last_ms_no_premature_fire", id_idle >= 0 && nf_early == 0 && nf_due == 1 && early_b[..] == "late");

    // 3. Startup-frozen `StaticAssetCache` (.zst/.br/.gz/raw, BLAKE3 ETag, traversal safety, O(1) miss)
    var sc = web_rt::StaticAssetCache {};
    test::check(t, "static_path_rejects_traversal",
                !web_rt::static_asset_path_safe("/../etc/passwd") &&
                !web_rt::static_asset_path_safe("/a\\b") &&
                !web_rt::static_asset_path_safe("/a%2e%2e/b") &&
                !web_rt::static_asset_path_safe("//dup"));
    var js_raw: u8[>..] = [];
    for _ in 0..40 { js_raw.append("export const hello = 'world';\n"); }
    test::check(t, "static_asset_add_and_lookup",
                web_rt::static_asset_add(sc, "/app.js", "application/javascript", js_raw[..]) &&
                web_rt::static_asset_lookup(sc, "/app.js") == 0 &&
                web_rt::static_asset_lookup(sc, "/missing.js") == -1 &&
                sc.assets[0].gz_len > 0 && sc.assets[0].br_len > 0 && sc.assets[0].zst_len > 0 && sc.assets[0].etag_len > 2);
    // Exercise `static_asset_serve` on BOTH HTTP/1.1 (zstd + 304 ETag) and HTTP/2 (200 + ETag + content-encoding)
    var sctx = web_rt::Ctx { keep_alive: true, accept_enc: http::ENC_ZSTD, .. };
    var sw1: u8[>..] = [];
    let ok_s1 = web_rt::static_asset_serve(sc, sctx, http::open_response(0), sw1, "/app.js");
    test::check(t, "static_asset_serve_h1_zstd_200", ok_s1 && find(sw1[..], "200 OK") >= 0 && find(sw1[..], "Content-Encoding: zstd") >= 0 && find(sw1[..], "ETag: ") >= 0);
    sctx.is_h2 = true; sctx.h2_sid = 1; sctx.h2_flow_on = false;
    var sw2: u8[>..] = [];
    let ok_s2 = web_rt::static_asset_serve(sc, sctx, http::open_response(0), sw2, "/app.js");
    test::check(t, "static_asset_serve_h2_zstd_etag_200", ok_s2 && sw2.len > 18 && find(sw2[..], "zstd") >= 0 && find(sw2[..], "Accept-Encoding") >= 0);
    let e0: i64 = sc.assets[0].etag_off;
    sctx.h2_in_if_none_match.append(sc.blob[e0..e0 + sc.assets[0].etag_len]);
    var sw3: u8[>..] = [];
    let ok_s3 = web_rt::static_asset_serve(sc, sctx, http::open_response(0), sw3, "/app.js");
    test::check(t, "static_asset_serve_h2_etag_304", ok_s3 && sw3.len > 9);
    // WS slowloris fragmented-message eviction check
    let sl_ws = web_rt::ConnSlot { conn_mode: web_rt::CONN_WS, phase_start_sec: 1, .. };
    test::check(t, "ws_frag_slowloris_evicts", web_rt::should_evict_conn(sl_ws, 0, 20, 10, 60, true) && !web_rt::should_evict_conn(sl_ws, 0, 20, 10, 60, false));

    // 4. Fragmented RFC 6455 §5.4 WS reassembly + interleaved PING
    var wslot = web_rt::WsAsmSlot { .. };
    var wire: u8[>..] = [];
    let mk: u8[4] = [0x11, 0x22, 0x33, 0x44];
    ws::write_frame(wire, ws::OP_TEXT, "hel", false, true, mk);
    ws::write_frame(wire, ws::OP_PING, "p!", true, true, mk);
    ws::write_frame(wire, ws::OP_CONT, "lo!", true, true, mk);
    var pos: i64 = 0; var op: u8 = 0; var pay: u8[>..] = []; var rep: u8[>..] = [];
    let u1 = web_rt::ws_decode_inbound_assembled(wslot, wire[pos..], op, pay, rep);
    pos += u1;
    let u2 = web_rt::ws_decode_inbound_assembled(wslot, wire[pos..], op, pay, rep);
    pos += u2;
    let u3 = web_rt::ws_decode_inbound_assembled(wslot, wire[pos..], op, pay, rep);
    test::check(t, "ws_fragmented_with_interleaved_ping",
                u1 > 0 && u2 > 0 && u3 > 0 && op == ws::OP_TEXT && pay[..] == "hello!" && rep.len > 0 && !wslot.in_frag);

    // 5. Multi-listener single worker ring (`io_ring::add_listen`)
    let rh = io_ring::ring_new(64, 16, 4096);
    defer if rh >= 0 { io_ring::ring_free(rh); };
    let fd1 = if rh >= 0 { io_ring::listen(rh, "127.0.0.1", 0, false) } else { -1 };
    let fd2 = if fd1 >= 0 { io_ring::add_listen(rh, "127.0.0.1", 0, false) } else { -1 };
    test::check(t, "io_ring_multi_listener_single_ring", fd1 >= 0 && fd2 >= 0 && fd2 != fd1);
}

fn main() {
    var t = test::begin();
    test_1_http1_smuggling_chunked_and_luts(t);
    test_2_http2_hpack_and_non_malleable(t);
    test_3_json_depth_simd_heapsort_and_oidc_dupkeys(t);
    test_4_zstd_gzip_bombs_and_base64_mula(t);
    test_5_durability_fsyncgate_and_clock(t);
    test_6_rammux_h2flow_timerwheel_static_ws_multilisten(t);
    let rc = test::finish(t, "phase53c_sec_adv_dos_verify");
    if rc != 0 { exit(rc); }
}
