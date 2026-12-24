// Phase 0 verification:
//   0A: Compiler bug regressions (C typedef vs local shadowing; global/arg/mailbox SoA & dictionary across threads)
//   0B: Fast-path Lemire/Sep/SwissTable/SWAR defaults edge-case & differential checks
import std;
import os;
import test;
import dictionary;
import ordered_dictionary;
import base64;
import csv;
import json;
import dust;
import http;
import html;
import crypto;
import bits;
import binary;
import sse;

soa struct SoaPoint {
    x: i64,
    y: i64,
}

var g_dict = dictionary<u64, i64> {};
var g_pts: SoaPoint[>..] = [];

fn test_typedef_local_shadowing() {
    var rng = rng { s: 42 };
    let v1 = rand_u64(rng);
    let v2 = rand_u64(rng);
    assert(v1 != v2);
    fn inner() -> u64 {
        var rng: u64 = 99;
        var r2 = rng { s: rng };
        return rand_u64(r2);
    }
    assert(inner() != 0);
}

fn recv_pts_direct() -> SoaPoint[>..] {
    return mget<SoaPoint[>..]>();
}

thread_fn soa_worker(arg_dict: dictionary<u64, i64>, arg_pts: SoaPoint[>..]) {
    var sum: i64 = 0;
    let gv = g_dict.get(10);
    if gv { sum += gv; }
    let av = arg_dict.get(20);
    if av { sum += av; }
    for i in 0..g_pts.len { sum += g_pts[i].x + g_pts[i].y; }
    for i in 0..arg_pts.len { sum += arg_pts[i].x * 10 + arg_pts[i].y; }
    let _ = g_dict.insert(99, 777);
    let gv2 = g_dict.get(99);
    if gv2 { sum += gv2; }
    g_pts.push(SoaPoint { x: 3, y: 4 });
    sum += g_pts[g_pts.len - 1].x + g_pts[g_pts.len - 1].y;
    let mdict = mget<dictionary<u64, i64>>();
    let mv = mdict.get(30);
    if mv { sum += mv; }
    // Exercise direct-return bare SoA from mget (hdr.empty() unpack path) + mpoll miss.
    let mpts = recv_pts_direct();
    for i in 0..mpts.len { sum += mpts[i].x + mpts[i].y; }
    let _, miss = mpoll<SoaPoint[>..]>();
    if miss { sum += 10000; }
    var reply = dictionary<u64, i64> {};
    let _ = reply.insert(1, sum);
    let _ = mput(-1, reply);
    let _ = mput(-1, copy(g_pts));
}

// Reference scalar UTF-8 validator for differential verification of Keiser-Lemire `valid_utf8`.
fn ref_valid_utf8(s: const u8[:]) -> bool {
    var i: i64 = 0;
    while i < s.len {
        let c = s[i];
        if c < 0x80 { i += 1; continue; }
        var k:  i64 = 0;
        var lo: u8  = 0x80;
        var hi: u8  = 0xBF;
        if c >= 0xC2 && c <= 0xDF { k = 2; }
        else if c >= 0xE0 && c <= 0xEF { k = 3; if c == 0xE0 { lo = 0xA0; } else if c == 0xED { hi = 0x9F; } }
        else if c >= 0xF0 && c <= 0xF4 { k = 4; if c == 0xF0 { lo = 0x90; } else if c == 0xF4 { hi = 0x8F; } }
        else { return false; }
        if i + k > s.len { return false; }
        if s[i + 1] < lo || s[i + 1] > hi { return false; }
        for j in 2..k { if s[i + j] < 0x80 || s[i + j] > 0xBF { return false; } }
        i += k;
    }
    return true;
}

fn check_utf8_case(s: const u8[:]) -> bool {
    return valid_utf8(s) == ref_valid_utf8(s);
}

fn main() {
    var r = test::begin();

    // ---- 0A: Compiler bug regressions ----
    test_typedef_local_shadowing();
    test::check(r, "0A_typedef_local_shadowing", true);

    g_dict.clear();
    let _ = g_dict.insert(10, 100);
    g_pts.clear();
    g_pts.push(SoaPoint { x: 1, y: 2 });
    var ad = dictionary<u64, i64> {};
    let _ = ad.insert(20, 200);
    var ap: SoaPoint[>..] = [];
    ap.push(SoaPoint { x: 5, y: 6 });
    let wid = thread_spawn(soa_worker, copy(ad), copy(ap));
    var md = dictionary<u64, i64> {};
    let _ = md.insert(30, 300);
    let _ = mput(wid, copy(md));
    var mp: SoaPoint[>..] = [];
    mp.push(SoaPoint { x: 8, y: 9 });
    let _ = mput(wid, copy(mp));
    let rep = mget<dictionary<u64, i64>>();
    thread_wait(wid);
    let back_pts, got_pts = mpoll<SoaPoint[>..]>();
    let rv = rep.get(1);
    test::eq_i64(r, "0A_soa_and_dict_across_threads_and_mailboxes", if rv { rv } else { -1 }, 1460);
    test::check(r, "0A_mpoll_bare_soa_hit", got_pts && back_pts.len == 2 && back_pts[1].x == 3 && back_pts[1].y == 4);
    test::check(r, "0A_global_dict_isolated_across_thread", !g_dict.get(99));

    // ---- 0B-1: Numbers & IEEE-754 bit assembly ----
    let u1, uok1 = parse_uint("1234567890123456789");
    let u2, uok2 = parse_uint("18446744073709551615");
    let _, ubad = parse_uint("18446744073709551616");
    let _, ubad2 = parse_uint("1234567x");
    test::check(r, "0B_parse_uint_swar_and_bounds", uok1 && u1 == 1234567890123456789 && uok2 && u2 == 18446744073709551615 && !ubad && !ubad2);

    let i1, iok1 = parse_int("-123456789012345678");
    let i2, iok2 = parse_int("-9223372036854775808");
    let _, ibad = parse_int("9223372036854775808");
    test::check(r, "0B_parse_int_swar_and_bounds", iok1 && i1 == -123456789012345678 && iok2 && i2 == (-9223372036854775807 - 1) && !ibad);

    let f1, fok1 = parse_flt("3.141592653589793");
    let f2, fok2 = parse_flt("1.23456789012345e-17");
    let f3, fok3 = parse_flt("-9.87654321098765e+42");
    test::check(r, "0B_eisel_lemire_f64_from_bits", fok1 && abs(f1 - 3.141592653589793) < 1e-15 && fok2 && abs(f2 - 1.23456789012345e-17) < 1e-31 && fok3 && abs(f3 + 9.87654321098765e+42) < 1e+28);

    var hx: u8[>..] = [];
    format_uint(hx, 0xDEADBEEF, 16);
    test::eq_str(r, "0B_format_uint_hex", hx, "deadbeef");

    // ---- 0B-2: Keiser-Lemire SIMD UTF-8 across 16-byte chunk boundaries ----
    var utf_ok = true;
    // Test valid & invalid sequences shifted across all offsets 0..31 (crossing 16B SIMD edges!)
    let bad_seqs: (const u8[:])[11] = [
        "\x80",                 // stray continuation
        "\xC0\x80",             // overlong 2-byte
        "\xC1\xBF",             // overlong 2-byte
        "\xE0\x80\x80",         // overlong 3-byte
        "\xE0\x9F\xBF",         // overlong 3-byte
        "\xED\xA0\x80",         // UTF-16 high surrogate
        "\xED\xBF\xBF",         // UTF-16 low surrogate
        "\xF0\x8F\xBF\xBF",     // overlong 4-byte
        "\xF4\x90\x80\x80",     // > U+10FFFF
        "\xF5\x80\x80\x80",     // invalid lead F5
        "\xE2\x82",             // truncated 3-byte
    ];
    let good_seqs: (const u8[:])[5] = [
        "Hello, ASCII world 0123456789!",
        "café naïve résumé",
        "日本語テスト 東京 世界",
        "🚀🔥🎉✨",
        "\xF4\x8F\xBF\xBF",     // U+10FFFF max valid scalar
    ];
    var probe: u8[>..] = [];
    for plen in 0..24 {
        for gs in good_seqs {
            probe.clear();
            for _ in 0..plen { probe.push('a'); }
            probe.append(gs);
            if !valid_utf8(probe) || !check_utf8_case(probe) { utf_ok = false; }
            for _ in 0..5 { probe.push('z'); }
            if !valid_utf8(probe) || !check_utf8_case(probe) { utf_ok = false; }
        }
        for bs in bad_seqs {
            probe.clear();
            for _ in 0..plen { probe.push('a'); }
            probe.append(bs);
            if valid_utf8(probe) || !check_utf8_case(probe) { utf_ok = false; }
            probe.append("tail0123456789abcd");
            if valid_utf8(probe) || !check_utf8_case(probe) { utf_ok = false; }
        }
    }
    test::check(r, "0B_keiser_lemire_utf8_boundaries", utf_ok);

    // ---- 0B-3: Single-pass SIMD Base64URL ----
    var b64_ok = true;
    var b_in:  u8[>..] = [];
    var b_enc: u8[>..] = [];
    var b_dec: u8[>..] = [];
    for n in 0..70 {
        b_in.clear();
        for k in 0..n { b_in.push((k * 17 + 0xFB) as! u8); }
        b_enc.clear();
        base64::encode_url(b_enc, b_in);
        b_dec.clear();
        let ok = base64::decode_url(b_dec, b_enc);
        if !ok || b_dec != b_in { b64_ok = false; }
        if find_byte(b_enc, '+') >= 0 || find_byte(b_enc, '/') >= 0 || find_byte(b_enc, '=') >= 0 { b64_ok = false; }
    }
    // RFC 4648 §3.5 non-canonical trailing bits must fail
    b_dec.clear();
    if base64::decode_url(b_dec, "AB") { b64_ok = false; }   // low 4 bits of 'B'(1) != 0
    if base64::decode_url(b_dec, "AAB") { b64_ok = false; }  // low 2 bits of 'B'(1) != 0
    if base64::decode_url(b_dec, "A") { b64_ok = false; }    // len % 4 == 1
    test::check(r, "0B_base64_url_single_pass_and_rfc4648", b64_ok);

    // ---- 0B-4: CSV persistent 64B each_record & single-pass scan_tape ----
    var cbuf: u8[>..] = [];
    for k in 0..30 { format(cbuf, "r", k, ",a,b,\"c,d\",e\r\n"); }
    var rows_seen: i64 = 0;
    var cols_seen: i64 = 0;
    let csv_err = csv::each_record(cbuf) { fs =>
        rows_seen += 1;
        cols_seen += fs.len;
        assert(fs.len == 5 && fs[3] == "c,d" && fs[4] == "e");
    };
    test::check(r, "0B_csv_each_record_persistent_64b", csv_err == -1 && rows_seen == 30 && cols_seen == 150);
    var tape: u32[>..] = [];
    csv::scan_tape(cbuf, ',', tape);
    test::eq_i64(r, "0B_csv_scan_tape_quoted_count", tape.len, 150);

    // ---- 0B-5: JSON Stage-1 structural scanner (with odd/even backslashes across 64B boundary) + DUST ----
    let jtxt = "   { \"k\": \"val\\\\\\\"still_str{[:,]}\", \"n\": 12.3456789012, \"t\": true, \"f\": false, \"z\": null, \"pad\": \"0123456789abcdef0123456789abcdef\" }";
    var st_off: u32[>..] = [];
    json::scan_structural(jtxt, st_off);
    // Expected structural chars outside strings: { : , : , : , : , : , : } = 13
    test::eq_i64(r, "0B_json_scan_structural_odd_backslash", st_off.len, 13);
    var jdoc: json::Node[>..] = [];
    var jdec: u8[>..]         = [];
    let jroot, jerr = json::parse(jtxt, jdoc, jdec);
    test::check(r, "0B_json_parse_swar_frac_and_literals", jroot != null && jerr.len == 0);

    var ddoc: json::Node[>..] = [];
    var ddec: u8[>..]         = [];
    let droot, derr = dust::parse("{ name alpha_long_word count 123456789 ratio -3.14159265 ok true flag false empty null }", ddoc, ddec);
    test::check(r, "0B_dust_single_parse_and_swar", droot != null && derr.len == 0 && ddoc.len == 7);

    // ---- 0B-6: SwissTable ordered_dictionary (5B/slot SoA) ----
    var od = ordered_dictionary<i64, i64> {};
    for k in 0..1000 { let _ = od.insert(k * 3, k); }
    var od_ok = od.len() == 1000;
    for k in 0..500 { if !od.remove(k * 6) { od_ok = false; } }
    if od.len() != 500 { od_ok = false; }
    for k in 0..1000 {
        let v = od.get(k * 3);
        if (k & 1) == 0 { if v != null { od_ok = false; } }
        else { if !v || v != k { od_ok = false; } }
    }
    test::check(r, "0B_ordered_dictionary_swisstable", od_ok);

    // Mixed insert + get_or_insert_hashed + remove + reserve tombstone reclaim.
    var odm = ordered_dictionary<i64, i64> {};
    let _ = odm.insert(1, 10);
    let _ = odm.get_or_insert_hashed(0x1111222233334444, 2, 20) { k => k == 2 };
    let _ = odm.insert(3, 30);
    let _ = odm.get_or_insert_hashed(0x5555666677778888, 4, 40) { k => k == 4 };
    var odm_ok = odm.len() == 4 && odm.remove(1); // swap-moves custom-hashed key 4 into slot 0
    odm.reserve(64);                              // rehash must use preserved hashes for ALL keys
    let h2i = odm.find_hashed(0x1111222233334444) { k => k == 2 };
    let h4i = odm.find_hashed(0x5555666677778888) { k => k == 4 };
    let v3 = odm.get(3);
    if h2i < 0 || h4i < 0 || !v3 || v3 != 30 { odm_ok = false; }
    // Tombstone reclaim via reserve without growing capacity
    for k in 10..40 { let _ = odm.insert(k, k); }
    for k in 10..35 { let _ = odm.remove(k); }
    odm.reserve(10);
    if odm.growth_left < 2 { odm_ok = false; }
    test::check(r, "0B_ordered_dictionary_mixed_hashed_and_reserve", odm_ok);

    // ---- 0B-7: find/rfind SIMD, to_lower/to_upper, radix_sort_i32/i64, crypto, bits, html, binary, sse ----
    let hay = "0123456789abcdef_needle_0123456789abcdef_needle_end";
    test::eq_i64(r, "0B_find_u8_simd", find(hay, "needle"), 17);
    test::eq_i64(r, "0B_rfind_u8_simd", rfind(hay, "needle"), 41);
    test::eq_i64(r, "0B_rfind_byte_simd", rfind_byte(hay, '_'), 47);

    var cs: u8[>..] = [];
    cs.append("Hello, World! 123 XYZ");
    to_lower(cs);
    test::eq_str(r, "0B_to_lower_simd", cs, "hello, world! 123 xyz");
    to_upper(cs);
    test::eq_str(r, "0B_to_upper_simd", cs, "HELLO, WORLD! 123 XYZ");

    var si32: i32[6] = [42, -100, 0, 2147483647, -2147483647 - 1, -1];
    radix_sort_i32(si32[..]);
    test::check(r, "0B_radix_sort_i32", si32[0] == (-2147483647 - 1) && si32[1] == -100 && si32[2] == -1 && si32[3] == 0 && si32[4] == 42 && si32[5] == 2147483647);

    var si64: i64[5] = [100, -50, 0, -9223372036854775807 - 1, 9223372036854775807];
    radix_sort_i64(si64[..]);
    test::check(r, "0B_radix_sort_i64", si64[0] == (-9223372036854775807 - 1) && si64[1] == -50 && si64[2] == 0 && si64[3] == 100 && si64[4] == 9223372036854775807);

    var hbuf: u8[>..] = [];
    html::escape(hbuf, "short<tag>&\"'");
    test::eq_str(r, "0B_html_escape_8b_swar", hbuf, "short&lt;tag&gt;&amp;&quot;&#39;");

    var bin: u8[>..] = [];
    binary::write_u32le(bin, 0x04030201);
    binary::write_u64be(bin, 0x0102030405060708);
    var br = binary::reader(bin);
    let bu32, bok1 = binary::read_u32le(br);
    let bu64, bok2 = binary::read_u64be(br);
    test::check(r, "0B_binary_batched_writes", bok1 && bu32 == 0x04030201 && bok2 && bu64 == 0x0102030405060708);

    var hub = sse::Hub { max_pending_bytes: 100 };
    let s0 = sse::hub_subscribe(hub, 1);
    let s1 = sse::hub_subscribe(hub, 2);
    let _ = sse::hub_publish(hub, 60);
    sse::hub_ack_flushed(hub, s0, 60);
    let ok2 = sse::hub_publish(hub, 60); // s1 evicted, s0 kept
    let s2 = sse::hub_subscribe(hub, 3); // reuses s1's slot via bitmap ctz!
    test::check(r, "0B_sse_hub_bitmap_reuse", ok2 == 1 && hub.evicted == 1 && s2 == s1 && sse::hub_active_count(hub) == 2);

    var bm = bits::from("a1b2c3d4e5f6g7h8") { it >= '0' && it <= '9' };
    var bc: u8[>..] = [];
    bits::compress(bm, "a1b2c3d4e5f6g7h8", bc);
    test::eq_str(r, "0B_bits_compress_u8_direct", bc, "12345678");

    test::finish(r, "phase0");
}
