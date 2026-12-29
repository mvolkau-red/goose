// Phase 22 verification:
//   22A: Comma imports, compiler speedups, LSP effect modifier & checkfree-gated BCE
//   22B: eprint, returning os/fs/proc APIs, each_line, os::{stat,pid,is_tty,on_signal,File,Mmap}, proc::spawn Child
//   22C: ring_buffer, time, crc32, lz4, gzip, crypto (Sha256/HKDF/UUID/ChaCha20-Poly1305), url, http, ws, log, str_pool, set
import std, os, fs, proc, test;
import ring_buffer, time, crc32, lz4, gzip, crypto, url, http, ws, log, str_pool, set;

// Regression: standalone function whose ONLY stack-using op is `eprint` (verifies `codegen_frames.h` needssp).
fn standalone_eprint_only() { eprint(""); }

fn main() {
    var r = test::begin();

    // ---- 22A: Comma imports verified simply by compiling this file! ----
    test::check(r, "22A_comma_imports", true);

    // ---- 22B: eprint, each_line, returning os/fs/proc, stat, pid, is_tty, signal, linear File & Mmap ----
    var lines_cnt: i64 = 0;
    var lines_ok = true;
    each_line("alpha\r\nbeta\ngamma\n") { l =>
        lines_cnt += 1;
        if lines_cnt == 1 && l != "alpha" { lines_ok = false; }
        if lines_cnt == 2 && l != "beta" { lines_ok = false; }
        if lines_cnt == 3 && l != "gamma" { lines_ok = false; }
    };
    test::check(r, "22B_each_line_crlf_and_lf", lines_ok && lines_cnt == 3);

    var td: u8[>..] = []; let td_ok = temp_dir(td);
    let cd, cd_ok = cwd();
    test::check(r, "22B_returning_temp_dir_and_cwd", td_ok && td.len > 0 && cd_ok && cd.len > 0);
    test::check(r, "22B_pid_and_signal", pid() > 0 && signal_fired() == 0);
    on_signal();
    test::check(r, "22B_signal_init_clean", signal_fired() == 0);
    let _ = is_tty(1); // callable without error in both tty and pipe contexts

    let joined = fs::join("a/b/", "/c.txt");
    test::eq_str(r, "22B_fs_join_returning", joined, "a/b/c.txt");

    var work_dir: u8[>..] = [];
    let mk_ok = fs::make_temp_dir("goose_p22", work_dir);
    assert(mk_ok);
    let fpath = fs::join(work_dir, "hello.txt");

    // linear File write -> flush -> close -> stat -> returning read_file -> linear Mmap -> munmap
    let wf, wf_ok = open_file(fpath, FILE_WRITE);
    let nw = file_write(wf, "hello zero-copy\nsecond line");
    let fl_ok = file_flush(wf);
    let cl_ok = close_file(wf);
    test::check(r, "22B_linear_file_write_flush_close", wf_ok && nw == 27 && fl_ok && cl_ok);

    let st, st_ok = stat(fpath);
    test::check(r, "22B_os_stat", st_ok && st.is_file && !st.is_dir && st.size == 27 && st.mtime_ns > 0);

    let rf, rf_ok = open_file(fpath, FILE_READ);
    var fchunk: u8[>..] = [];
    let nr = file_read(rf, fchunk, 5);
    let _ = close_file(rf);
    test::check(r, "22B_linear_file_read", rf_ok && nr == 5 && fchunk == "hello");

    let content, rd_ok = read_file(fpath);
    test::check(r, "22B_read_file_direct_returning", rd_ok && content == "hello zero-copy\nsecond line");

    let mm, mm_ok = mmap_ro(fpath);
    var mm_buf: u8[>..] = [];
    let mm_n = mmap_read(mm, 0, mmap_len(mm), mm_buf);
    let mm_match = mm_ok && mm_n == 27 && mm_buf == "hello zero-copy\nsecond line";
    munmap(mm);
    test::check(r, "22B_linear_mmap_ro", mm_match);

    var matched_files: i64 = 0;
    let ef_ok = fs::each_file(work_dir, "*.txt") { p =>
        if fs::base(p) == "hello.txt" { matched_files += 1; }
    };
    test::check(r, "22B_fs_each_file", ef_ok && matched_files == 1);

    // proc::run returning Out + eprint in a child process (via goose version)
    let av = args();
    // Run `goose version` via build_win/goose.exe if available, else skip child test gracefully
    var goose_bin: u8[>..] = [];
    if file_exists("build_win/goose.exe") { goose_bin.append("build_win/goose.exe"); }
    else if file_exists("/tmp/goose_wsl_unity/goose") { goose_bin.append("/tmp/goose_wsl_unity/goose"); }
    else { goose_bin.append(av[0]); }
    let bin_s: const u8[:] = goose_bin[..];
    let pout = proc::run([bin_s, "version"]);
    test::check(r, "22B_proc_run_returning_out", pout.code == 0 && find(pout.out, "goose") >= 0);

    // proc::spawn linear Child streaming stdout via read_line + wait
    let ch, sp_ok = proc::spawn([bin_s, "version"]);
    var first_line: u8[>..] = [];
    let rl_ok = proc::read_line(ch, first_line);
    let wcode = proc::wait(ch);
    test::check(r, "22B_proc_spawn_linear_child", sp_ok && rl_ok && find(first_line, "goose") >= 0 && wcode == 0);

    let _ = fs::remove_tree(work_dir);

    // ---- 22C-1: ring_buffer (power-of-2 + wrap-around readable_slices) ----
    var rb = ring_buffer::Ring<u8> {};
    ring_buffer::init(rb, 8, 0);
    let w1 = ring_buffer::write_bytes(rb, "abcdef");
    ring_buffer::consume(rb, 4); // head=4, tail=6
    let w2 = ring_buffer::write_bytes(rb, "123456"); // wraps around 8-byte ring!
    let s1, s2 = ring_buffer::readable_slices(rb);
    var rb_out: u8[>..] = [];
    let rcnt = ring_buffer::read_bytes(rb, rb_out, 16);
    test::check(r, "22C_ring_buffer_wrap_and_slices",
                w1 == 6 && w2 == 6 && s1 == "ef12" && s2 == "3456" && rcnt == 8 && rb_out == "ef123456" && ring_buffer::is_empty(rb));

    // ---- 22C-2: time (Hinnant civil calendar, ISO-8601, HTTP-date) ----
    let dt_epoch = time::from_unix_ns(0);
    test::check(r, "22C_time_epoch", dt_epoch.year == 1970 && dt_epoch.month == 1 && dt_epoch.day == 1 && dt_epoch.wday == 4);
    // 1994-11-06T08:49:37Z = RFC 9110 example ("Sun, 06 Nov 1994 08:49:37 GMT")
    let t_ns, tok = time::parse_iso8601("1994-11-06T08:49:37Z");
    var iso: u8[>..] = [];
    time::format_iso8601(iso, t_ns);
    var hdate: u8[>..] = [];
    time::format_http_date(hdate, t_ns);
    let t_tz, tzok = time::parse_iso8601("1994-11-06T10:49:37+02:00");
    test::check(r, "22C_time_iso8601_and_http_date",
                tok && tzok && t_ns == t_tz && iso == "1994-11-06T08:49:37Z" && hdate == "Sun, 06 Nov 1994 08:49:37 GMT");

    // ---- 22C-3: crc32 (IEEE slice-by-8) & adler32 ----
    // Standard check value: CRC32("123456789") == 0xCBF43926, Adler32("Wikipedia") == 0x11E60398
    let c32 = crc32::checksum("123456789");
    let c32_stream = crc32::update(crc32::update(0, "1234"), "56789");
    let adl = crc32::adler32("Wikipedia");
    test::check(r, "22C_crc32_and_adler32_vectors", c32 == 0xCBF43926 && c32_stream == 0xCBF43926 && adl == 0x11E60398);

    // ---- 22C-4: LZ4 & GZIP roundtrips (compressible + incompressible) ----
    var corpus: u8[>..] = [];
    for k in 0..80 { format(corpus, "row=", k, ",name=goose_phase22_fast_compression_test\n"); }
    var lz_comp: u8[>..] = [];
    lz4::compress_block(corpus, lz_comp);
    var lz_dec: u8[>..] = [];
    let lz_ok = lz4::decompress_block(lz_comp, lz_dec);
    test::check(r, "22C_lz4_roundtrip_and_ratio", lz_ok && lz_dec == corpus && lz_comp.len < corpus.len / 4);

    var gz_comp: u8[>..] = [];
    gzip::compress(corpus, gz_comp);
    var gz_dec: u8[>..] = [];
    let gz_ok = gzip::decompress(gz_comp, gz_dec);
    // Corrupt one byte of CRC trailer -> must fail
    gz_comp[gz_comp.len - 1] ^= 1;
    var gz_bad: u8[>..] = [];
    let gz_bad_ok = gzip::decompress(gz_comp, gz_bad);
    test::check(r, "22C_gzip_roundtrip_ratio_and_crc_check",
                gz_ok && gz_dec == corpus && gz_comp.len < corpus.len / 5 && !gz_bad_ok);

    // ---- 22C-5: crypto (streaming Sha256, HKDF-SHA256 RFC 5869 TC1, UUID v4/v7, ChaCha20-Poly1305 RFC 8439) ----
    var st256 = crypto::sha256_init();
    crypto::sha256_update(st256, "abc");
    let d_stream = crypto::sha256_final(st256);
    let d_oneshot = crypto::sha256("abc");
    var st256_big = crypto::sha256_init();
    crypto::sha256_update(st256_big, corpus[0..37]);
    crypto::sha256_update(st256_big, corpus[37..211]);
    crypto::sha256_update(st256_big, corpus[211..]);
    test::check(r, "22C_crypto_streaming_sha256", d_stream == d_oneshot && crypto::sha256_final(st256_big) == crypto::sha256(corpus));

    // HKDF-SHA256 RFC 5869 Test Case 1
    let ikm:  u8[22] = [0x0b; 22];
    let salt: u8[13] = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c];
    let info: u8[10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
    var okm: u8[>..] = [];
    let hk_ok = crypto::hkdf_sha256(salt[..], ikm[..], info[..], 42, okm);
    var okm_hex: u8[>..] = [];
    crypto::to_hex(okm, okm_hex);
    test::check(r, "22C_crypto_hkdf_rfc5869_tc1",
                hk_ok && okm_hex == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

    var u4: u8[>..] = [];
    var u7: u8[>..] = [];
    let u4_ok = crypto::uuid_v4(u4);
    let u7_ok = crypto::uuid_v7(1700000000000, u7);
    test::check(r, "22C_crypto_uuid_v4_v7", u4_ok && u4.len == 36 && u4[14] == '4' && u7_ok && u7.len == 36 && u7[14] == '7');

    // ChaCha20-Poly1305 RFC 8439 §2.8.2 test vector
    let cc_key: u8[32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
    ];
    let cc_nonce: u8[12] = [0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
    let cc_aad:   u8[12] = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
    let cc_pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    var cc_ct: u8[>..] = [];
    let s_ok = crypto::chacha20_poly1305_seal(cc_key[..], cc_nonce[..], cc_aad[..], cc_pt, cc_ct);
    var tag_hex: u8[>..] = [];
    crypto::to_hex(cc_ct[cc_ct.len - 16..], tag_hex);
    var cc_dec: u8[>..] = [];
    let o_ok = crypto::chacha20_poly1305_open(cc_key[..], cc_nonce[..], cc_aad[..], cc_ct, cc_dec);
    cc_ct[0] ^= 1;
    var cc_bad: u8[>..] = [];
    let o_bad = crypto::chacha20_poly1305_open(cc_key[..], cc_nonce[..], cc_aad[..], cc_ct, cc_bad);
    test::check(r, "22C_chacha20_poly1305_rfc8439_vector",
                s_ok && tag_hex == "1ae10b594f09e26a7e902ecbd0600691" && o_ok && cc_dec == cc_pt && !o_bad);

    // ---- 22C-6: url, http client/cookie/mime, ws, log, str_pool, set ----
    let u, uok = url::parse("https://user:pw@example.com:8443/a/b?k=1#frag");
    test::check(r, "22C_url_parse",
                uok && u.scheme == "https" && u.userinfo == "user:pw" && u.host == "example.com" && u.port == 8443 && u.path == "/a/b" && u.query == "k=1" && u.fragment == "frag");
    var ue: u8[>..] = [];
    url::encode_component(ue, "a b/c?d");
    var ud: u8[>..] = [];
    let ud_ok = url::decode_component(ud, ue);
    test::check(r, "22C_url_percent_codec", ud_ok && ue == "a%20b%2Fc%3Fd" && ud == "a b/c?d");

    var hreq: u8[>..] = [];
    http::write_request(hreq, "POST", "/echo", "localhost", "hello", "text/plain");
    test::check(r, "22C_http_write_request", find(hreq, "POST /echo HTTP/1.1\r\n") == 0 && ends_with(hreq, "\r\n\r\nhello"));
    var hresp = http::Response {};
    let raw_resp = "HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nworld";
    let hcons = http::parse_response(raw_resp, hresp);
    test::check(r, "22C_http_parse_response",
                hcons == raw_resp.len && hresp.status == 201 && raw_resp[hresp.body_off..hresp.body_off + hresp.body_len] == "world");
    let ck, ckok = http::parse_cookie("a=1; session=xyz123; theme=dark", "session");
    test::check(r, "22C_http_cookie_and_mime", ckok && ck == "xyz123" && http::mime_for_ext(".wasm") == "application/wasm");

    // RFC 6455 §1.3 official Sec-WebSocket-Accept test vector
    var ws_acc: u8[>..] = [];
    ws::accept_key("dGhlIHNhbXBsZSBub25jZQ==", ws_acc);
    var ws_wire: u8[>..] = [];
    let ws_mask: u8[4] = [0x37, 0xfa, 0x21, 0x3d];
    ws::write_frame(ws_wire, ws::OP_TEXT, "Hello WebSocket SWAR!", true, true, ws_mask);
    let wf2, wcons = ws::parse_frame(ws_wire);
    ws::mask_payload(ws_wire[wf2.pay_off..wf2.pay_off + wf2.pay_len], wf2.mask);
    test::check(r, "22C_ws_rfc6455_handshake_and_swar_frame",
                ws_acc == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" && wcons == ws_wire.len && wf2.opcode == ws::OP_TEXT && ws_wire[wf2.pay_off..wf2.pay_off + wf2.pay_len] == "Hello WebSocket SWAR!");

    log::set_level(log::LEVEL_ERROR + 1); // silence during test while verifying compilation
    log::info("phase22", src_file(), src_line());

    var sp = str_pool::StrPool {};
    let id0 = str_pool::intern(sp, "alpha");
    let id1 = str_pool::intern(sp, "beta");
    let id0b = str_pool::intern(sp, "alpha");
    test::check(r, "22C_str_pool_intern", id0 == 0 && id1 == 1 && id0b == 0 && str_pool::get(sp, 1) == "beta" && str_pool::find(sp, "missing") == -1);

    var st_set = set<i64> {};
    let _ = st_set.insert(10);
    let _ = st_set.insert(20);
    let dup = st_set.insert(10);
    let rem = st_set.remove(10);
    test::check(r, "22C_set_swisstable", !dup && rem && !st_set.contains(10) && st_set.contains(20) && st_set.len() == 1);

    // ---- Round 1 P0 Regression Tests ----
    standalone_eprint_only();
    test::check(r, "22R1_eprint_standalone_needssp", true);

    // Pre-1970 negative Unix timestamps + invalid ISO-8601 calendar dates / i64 overflow
    let dt_m1 = time::from_unix_ns(-1);
    let dt_m1s = time::from_unix_ns(-1000000000);
    let _, bad_leap = time::parse_iso8601("2023-02-29T00:00:00Z");
    let _, bad_apr = time::parse_iso8601("2024-04-31T00:00:00Z");
    let _, bad_yr = time::parse_iso8601("9999-12-31T23:59:59Z");
    let _, ok_leap = time::parse_iso8601("2024-02-29T00:00:00Z");
    test::check(r, "22R1_time_pre1970_and_validation",
                dt_m1.year == 1969 && dt_m1.month == 12 && dt_m1.day == 31 && dt_m1.hour == 23 && dt_m1.min == 59 && dt_m1.sec == 59 && dt_m1.nsec == 999999999 &&
                dt_m1s.year == 1969 && dt_m1s.month == 12 && dt_m1s.day == 31 && dt_m1s.hour == 23 && dt_m1s.min == 59 && dt_m1s.sec == 59 && dt_m1s.nsec == 0 &&
                !bad_leap && !bad_apr && !bad_yr && ok_leap);

    // Malformed GZIP (FEXTRA OOB, reserved flag bits, empty) & LZ4 (offset=0, truncated)
    var bad_out: u8[>..] = [];
    let bad_fextra:   u8[20] = [0x1F, 0x8B, 8, 12, 0, 0, 0, 0, 0, 0, 0xFF, 0x7F, 0, 0, 0, 0, 0, 0, 0, 0];
    let bad_flg:      u8[18] = [0x1F, 0x8B, 8, 0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let bad_lz4_off0: u8[5]  = [0x10, 0x41, 0x00, 0x00, 0x00];
    test::check(r, "22R1_gzip_and_lz4_malformed",
                !gzip::decompress(bad_fextra[..], bad_out) &&
                !gzip::decompress(bad_flg[..], bad_out) &&
                !gzip::decompress("", bad_out) &&
                !lz4::decompress_block(bad_lz4_off0[..], bad_out));

    // Malformed WebSocket frames (64-bit plen overflow, fragmented ctrl, ctrl>125, reserved op, non-minimal 126)
    let ws_huge:      u8[10] = [0x82, 127, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
    let ws_frag_ping: u8[2]  = [0x09, 0x00];
    let ws_big_ping:  u8[4]  = [0x89, 126, 0x00, 126];
    let ws_res_op:    u8[2]  = [0x83, 0x00];
    let ws_nonmin:    u8[4]  = [0x82, 126, 0x00, 10];
    let _, w1 = ws::parse_frame(ws_huge[..]);
    let _, w2 = ws::parse_frame(ws_frag_ping[..]);
    let _, w3 = ws::parse_frame(ws_big_ping[..]);
    let _, w4 = ws::parse_frame(ws_res_op[..]);
    let _, w5 = ws::parse_frame(ws_nonmin[..]);
    test::check(r, "22R1_ws_rfc6455_malformed", w1 == 0 && w2 == -1 && w3 == -1 && w4 == -1 && w5 == -1);

    // Malformed HTTP responses (huge CL, duplicate CL, chunked TE, bad status) + resp_header/resp_body
    var bad_resp = http::Response {};
    let hr1 = http::parse_response("HTTP/1.1 200 OK\r\nContent-Length: 9223372036854775800\r\n\r\n", bad_resp);
    let hr1b = http::parse_response("HTTP/1.1 200 OK\r\nContent-Length: 999999999999999999\r\n\r\n", bad_resp);
    let hr2 = http::parse_response("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab", bad_resp);
    let hr3 = http::parse_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", bad_resp);
    let hr4 = http::parse_response("HTTP/1.1 200X OK\r\n\r\n", bad_resp);
    let good_raw = "HTTP/1.1 201 Created\r\nX-Test: ok\r\nContent-Length: 2\r\n\r\nhi";
    let hr5 = http::parse_response(good_raw, bad_resp);
    let xhdr, xok = http::resp_header(good_raw, bad_resp, "x-test");
    test::check(r, "22R1_http_parse_response_hardening",
                hr1 == -1 && hr1b == 0 && hr2 == -1 && hr3 == -1 && hr4 == -1 &&
                hr5 == good_raw.len && xok && xhdr == "ok" && http::resp_body(good_raw, bad_resp) == "hi");

    // Malformed URL edge cases (relative ://, bare ://, multiple @, +80 port)
    let u_rel, urok = url::parse("/redirect/http://evil.com");
    let _, ubare = url::parse("://host/path");
    let u_at, uatok = url::parse("http://a@b@evil.com/x");
    let _, uplus = url::parse("http://example.com:+80/");
    test::check(r, "22R1_url_smuggling_hardening",
                urok && u_rel.scheme == "" && u_rel.path == "/redirect/http://evil.com" &&
                !ubare && uatok && u_at.userinfo == "a@b" && u_at.host == "evil.com" && !uplus);

    // Set resize + tombstone churn
    var churn = set<i64> {};
    for i in 0..200 { let _ = churn.insert(i); }
    for i in 0..150 { let _ = churn.remove(i); }
    for i in 0..50 { let _ = churn.insert(i); }
    test::check(r, "22R1_set_resize_tombstone_churn",
                churn.len() == 100 && churn.contains(0) && !churn.contains(100) && churn.contains(199));

    // Linear handle failure-path safe cleanup
    let bad_f, bf_ok = open_file("/nonexistent_goose_phase22_path_xyz", FILE_READ);
    let _ = close_file(bad_f);
    let bad_m, bm_ok = mmap_ro("/nonexistent_goose_phase22_path_xyz");
    munmap(bad_m);
    test::check(r, "22R1_linear_error_cleanup", !bf_ok && !bm_ok);

    test::finish(r, "phase22");
}
