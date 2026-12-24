// Phase 17 verification & benchmark suite (Fourneau & Stdlib Mechanical-Sympathy Turbo):
//   1. RFC 7541 Appendix B HPACK Huffman codec (256-symbol exhaustive {==} + 8 official RFC C.4/C.6 vectors)
//   2. `stdlib/http.goose` SWAR eq_ci, parse_dec_i64, url_decode, soa ReqHeader, 9B h2_write_frame + req/s bench
//   3. `stdlib/csv.goose` nietras/Sep `byte_mask64` + `scan_tape` + RFC 4180 + MB/s bench
//   4. `stdlib/json.goose` SWAR `plain`, `format_escaped`, `scan_string`, 8-digit `scan_number` + MB/s bench
//   5. `stdlib/slot_pool.goose` 2-level 64-way `bitmap_pool<T>` (O(1) lowest-slot alloc + O(live) sweep)
//   6. `stdlib/string_dictionary.goose` SwissTable `soa` + `match_byte16` + bench
//   7. `stdlib/html.goose` zero-alloc streaming `html::render`
import std;
import os;
import http;
import csv;
import json;
import html;
import slot_pool;
import string_dictionary;
import test;

fn hex_to_bytes(hex: const u8[:], out: u8[>..]&) {
    out.clear();
    var i: i64 = 0;
    while i + 1 < hex.len {
        let hi = ascii::hex_value(hex[i]);
        let lo = ascii::hex_value(hex[i + 1]);
        if hi >= 0 && lo >= 0 {
            out.push(((hi << 4) | lo) as! u8);
            i += 2;
        } else {
            i += 1;
        }
    }
}

fn test_hpack_huffman_and_http(t: test::Suite&) {
    // 1. Exhaustive 256-symbol {==} round-trip (every byte 0..255!)
    var all_ok = true;
    var raw1: u8[1] = [0];
    var enc: u8[>..] = [];
    var dec: u8[>..] = [];
    for b in 0..256 {
        raw1[0] = b as! u8;
        enc.clear();
        http::hpack_huffman_encode(raw1[..], enc);
        if !http::hpack_huffman_decode(enc, dec) || dec.len != 1 || dec[0] != raw1[0] {
            all_ok = false;
            break;
        }
    }
    test::check(t, "hpack_huffman_exhaustive_256_roundtrip", all_ok);

    // 2. Official RFC 7541 Appendix C.4 & C.6 wire vectors!
    let vecs: (const u8[:])[16] = [
        "f1e3c2e5f23a6ba0ab90f4ff", "www.example.com",
        "a8eb10649cbf", "no-cache",
        "25a849e95ba97d7f", "custom-key",
        "25a849e95bb8e8b4bf", "custom-value",
        "6402", "302",
        "aec3771a4b", "private",
        "d07abe941054d444a8200595040b8166e082a62d1bff", "Mon, 21 Oct 2013 20:13:21 GMT",
        "9d29ad171863c78f0b97c8e9ae82ae43d3", "https://www.example.com",
    ];
    var rfc_ok = true;
    var vi: i64 = 0;
    while vi < 16 {
        hex_to_bytes(vecs[vi], enc);
        if !http::hpack_huffman_decode(enc, dec) || dec != vecs[vi + 1] {
            print("  huffman mismatch on ", vecs[vi + 1], " got=", dec);
            rfc_ok = false;
        }
        // Also verify our encoder produces the exact RFC bytes!
        var reenc: u8[>..] = [];
        http::hpack_huffman_encode(vecs[vi + 1], reenc);
        if reenc != enc {
            print("  huffman encode mismatch on ", vecs[vi + 1]);
            rfc_ok = false;
        }
        vi += 2;
    }
    test::check(t, "hpack_huffman_rfc7541_8_official_vectors", rfc_ok);

    // 3. Reject invalid non-1s padding (RFC 7541 §5.2): "no-cache" ends with 0xbf; 0xbe violates all-1s EOS padding.
    hex_to_bytes("a8eb10649cbe", enc);
    test::check(t, "hpack_huffman_rejects_bad_eos_padding", !http::hpack_huffman_decode(enc, dec));

    // 4. Full HPACK block with Huffman-encoded literal header (`:path` -> `/api/articles`)
    var hblk: u8[>..] = [];
    hblk.push(0x82); // :method GET
    http::hpack_encode_int(hblk, 4, 4, 0); // literal :path
    http::hpack_encode_str_huffman(hblk, "/api/articles?tag=goose");
    var htab = http::HpackTable { .. };
    var ob: u8[>..] = [];
    var no: i64[>..] = []; var nl: i64[>..] = []; var vo: i64[>..] = []; var vl: i64[>..] = [];
    let hok = http::hpack_decode_block(htab, hblk, ob, no, nl, vo, vl);
    test::check(t, "hpack_decode_block_with_huffman",
                hok && no.len == 2 && ob[vo[1]..vo[1] + vl[1]] == "/api/articles?tag=goose");

    // 5. SWAR HTTP/1.1 parse + soa ReqHeader + url_decode + benchmark
    let sample_req = "POST /api/articles/hello%20world+fast?limit=123456789 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: GooseBench/1.0\r\nContent-Type: application/json\r\nContent-Length: 16\r\nConnection: keep-alive\r\n\r\n{\"title\":\"fast\"}";
    var r = http::Req { .. };
    let n = http::parse_request(sample_req, r);
    test::eq_i64(t, "http1_swar_parse_len", n, sample_req.len);
    test::eq_str(t, "http1_swar_method", http::req_method(sample_req, r), "POST");
    test::eq_str(t, "http1_swar_ct_header", http::req_header(sample_req, r, "CONTENT-TYPE"), "application/json");
    var decoded_path: u8[>..] = [];
    http::url_decode("/api/articles/a_very_long_clean_segment_without_escapes/hello%20world+fast", decoded_path);
    test::eq_str(t, "http1_swar_url_decode", decoded_path, "/api/articles/a_very_long_clean_segment_without_escapes/hello world fast");
    let big_n, big_ok = http::parse_dec_i64("1234567890123456");
    test::check(t, "http1_swar_parse_dec_16_digits", big_ok && big_n == 1234567890123456);

    let t0 = clock();
    let iters: i64 = 100000;
    var ok_sum: i64 = 0;
    for k in 0..iters { ok_sum += http::parse_request(sample_req, r); }
    let dt = clock() - t0;
    let rps = if dt > 0.0 { (iters / dt) as! i64 } else { 0 };
    test::eq_i64(t, "http1_bench_exact", ok_sum, iters * sample_req.len);
    print("  [bench] http::parse_request (SWAR+soa): ", rps, " req/s (", (dt * 1000.0) as! i64, " ms for 100K)");
}

fn test_csv_sep_engine(t: test::Suite&) {
    let sample = "id,name,note\r\n1,alpha,\"hello, \"\"world\"\"\"\r\n2,beta,plain\n";
    var rows: i64 = 0;
    var last_f2: u8[>..] = [];
    let err = csv::each_record(sample) { fs =>
        rows += 1;
        if rows == 2 { last_f2.clear(); last_f2.append(fs[2]); }
    };
    test::check(t, "csv_rfc4180_quoted_and_crlf", err == -1 && rows == 3 && last_f2 == "hello, \"\"world\"\"");
    test::eq_i64(t, "csv_rejects_bare_quote", csv::each_record("a,b\"c,d\n") { _ => }, 3);

    // Build a 1 MB unquoted + occasional quoted CSV for `scan_tape` + `each_record` benchmark
    var big: u8[>..] = [];
    for i in 0..20000 {
        format(big, i, ",sku-", 10000 + i, ",widget_fast_column_value,1999,true\n");
    }
    var tape: u32[>..] = [];
    let t0 = clock();
    for k in 0..10 {
        tape.clear();
        csv::scan_tape(big, ',', tape);
    }
    let dt = clock() - t0;
    let mbps = if dt > 0.0 { ((big.len * 10) / (1048576.0 * dt)) as! i64 } else { 0 };
    test::eq_i64(t, "csv_scan_tape_field_count", tape.len, 20000 * 5);
    print("  [bench] csv::scan_tape (nietras/Sep, 10x", big.len / 1024, " KB): ", mbps, " MB/s");

    // Quoted comma inside `scan_tape`
    tape.clear();
    csv::scan_tape("a,\"b,c\",d\n", ',', tape);
    test::eq_i64(t, "csv_scan_tape_quoted_comma_ignored", tape.len, 3);
}

fn test_json_swar(t: test::Suite&) {
    var out: u8[>..] = [];
    json::format_string(out, "a_clean_long_string_without_any_escapes_0123456789");
    test::eq_str(t, "json_swar_plain_string", out, "\"a_clean_long_string_without_any_escapes_0123456789\"");
    out.clear();
    json::format_string(out, "hello_long_prefix\n\"quoted\"\\end");
    test::eq_str(t, "json_swar_escaped_string", out, "\"hello_long_prefix\\n\\\"quoted\\\"\\\\end\"");
    let end_q, has_esc = json::scan_string("\"clean_long_0123456789_abc\"", 1);
    test::check(t, "json_swar_scan_string_clean", end_q == 26 && !has_esc);
    let end_e, has_e2 = json::scan_string("\"prefix_0123456789\\\"tail\"", 1);
    test::check(t, "json_swar_scan_string_escaped", end_e == 24 && has_e2);
    let num = json::scan_number("987654321012345", 0);
    test::check(t, "json_swar_scan_number_15_digits", num.is_int && num.int == 987654321012345 && num.end == 15);

    // Benchmark JSON string escaping throughput
    var payload: u8[>..] = [];
    for i in 0..2000 { payload.append("normal_json_field_text_0123456789 "); }
    let t0 = clock();
    for k in 0..50 {
        out.clear();
        json::format_string(out, payload);
    }
    let dt = clock() - t0;
    let mbps = if dt > 0.0 { ((payload.len * 50) / (1048576.0 * dt)) as! i64 } else { 0 };
    print("  [bench] json::format_string (SWAR plain): ", mbps, " MB/s");
}

struct RenderArgs { x: const u8[:] }

fn test_bitmap_pool_and_string_dict(t: test::Suite&) {
    var bp = bitmap_pool<i64> {};
    for i in 0..200 {
        let s = bp_alloc(bp, i * 10);
        assert(s == i);
    }
    // Free holes across word 0 (slot 5), word 1 (slot 70), word 2 (slot 130)
    bp_free(bp, 130);
    bp_free(bp, 70);
    bp_free(bp, 5);
    bp_free(bp, 5); // idempotent double-free guard
    test::eq_i64(t, "bitmap_pool_live_count", bp.live, 197);
    test::check(t, "bitmap_pool_is_live_false_on_freed", !bp_is_live(bp, 70) && bp_is_live(bp, 71));
    // Lowest free slot (5) must be allocated first!
    let r0 = bp_alloc(bp, 555);
    test::eq_i64(t, "bitmap_pool_lowest_slot_reuse", r0, 5);
    var visited: i64 = 0;
    bp_each_live(bp) { slot, val => visited += 1; }
    test::eq_i64(t, "bitmap_pool_each_live_exact", visited, 198);

    // SwissTable `string_dictionary` stress test (2000 keys + remove + re-insert)
    var sd = string_dictionary<i64> {};
    for i in 0..2000 {
        var k: u8[>..] = []; format(k, "route:/api/v1/items/", i);
        assert(sd.insert(k, i * 3));
    }
    test::eq_i64(t, "string_dict_2000_len", sd.len(), 2000);
    var hits: i64 = 0;
    for i in 0..2000 {
        var k: u8[>..] = []; format(k, "route:/api/v1/items/", i);
        let v = sd.get(k);
        if v != null && v == i * 3 { hits += 1; }
    }
    test::eq_i64(t, "string_dict_2000_hits", hits, 2000);
    var rm_ok = true;
    for i in 0..500 {
        var k: u8[>..] = []; format(k, "route:/api/v1/items/", i * 2);
        if !sd.remove(k) { rm_ok = false; break; }
    }
    test::check(t, "string_dict_remove_500", rm_ok && sd.len() == 1500);
    test::check(t, "string_dict_removed_absent", !sd.contains("route:/api/v1/items/100"));
    test::check(t, "string_dict_kept_present", sd.contains("route:/api/v1/items/101"));

    // Streaming `html::render` into reusable buffer
    var hb: u8[>..] = [];
    hb.append("prefix:");
    html::render(hb, ["<b>", "</b>"], RenderArgs { x: "<safe&fast>" });
    test::eq_str(t, "html_streaming_render", hb, "prefix:<b>&lt;safe&amp;fast&gt;</b>");
}

fn main() {
    var t = test::begin();
    test_hpack_huffman_and_http(t);
    test_csv_sep_engine(t);
    test_json_swar(t);
    test_bitmap_pool_and_string_dict(t);
    let rc = test::finish(t, "phase17");
    if rc != 0 { exit(rc); }
}
