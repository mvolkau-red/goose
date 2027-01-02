// Phase 54A (`54A-SEARCH-COMPTIME-AND-JSON-DECOUPLE`):
//   T1: `stdlib/search.goose` literal `.rodata` `LUT_*` 0..256 compile-time & runtime equivalence (`verify_all_luts`)
//   T2: `src/comptime.h` ns-qualified auto-pure const baking (incl. mixed-batch error isolation, root `const ::K`,
//       multi-file same-namespace sibling import, `--stdlib` `StdlibFileCache` path) + `stdlib/json.goose`
//       decoupled from `http.goose`/`derive.goose` (-2,679L) & `check json <= 40 ms` parse speed
//   T3: `ValidUtf8Witness`/`ValidUtf8Slice` lifted to `stdlib/std.goose` + 100%-compat `http::*` aliases +
//       sealed anti-forgery compile reject + `json::decode_utf8*`
//   T4: `json::raw_value(r)` (all value types, EOF/empty, trailing tokens, fail-closed) + direct non-vacuous
//       `TapeDecoder` `JSON_MAX_DEPTH <= 128` boundary (`128` PASS vs `129` FAIL across struct, `u8[][]`,
//       generic `td_decode_array<i64>`, unit & payload enum, & `td_skip_val`)
//   T5: `simdutf#1232` exhaustive `valid_utf8` `0..128 B x 0..31 align x 4-backend (GOOSE_NO_HW)` RFC 3629 oracle parity
//       including all invalid classes, canary guard bytes, & 2B/4B `prev_inc` tail-carry across 16/32/64B splits
import std, search, json, http, os, fs, proc;

#check #run {
    assert(search::verify_all_luts());
};

#assert sizeof<ValidUtf8Witness> == 0;
#assert sizeof<http::ValidUtf8Witness> == 0;
#assert sizeof<ValidUtf8Slice> == 16;
#assert sizeof<http::ValidUtf8Slice> == 16;

fn pass(name: const u8[:]) { print("PASS: ", name, "\n"); }

fn resolve_goose_bin() -> u8[>..] {
    let env_bin = env("GOOSE_BIN");
    if env_bin.len > 0 { return str(env_bin); }
    if file_exists("build_win_fast/goose.exe") { return str("build_win_fast/goose.exe"); }
    if file_exists("build_win/goose.exe") { return str("build_win/goose.exe"); }
    if file_exists("build/goose") { return str("build/goose"); }
    return str("goose");
}

fn lut_eq(a: const search::NibbleLut&, b: search::NibbleLut) -> bool {
    for i in 0..16 {
        if a.lo[i] != b.lo[i] || a.hi[i] != b.hi[i] { return false; }
    }
    return true;
}

fn t1_search_literal_luts() {
    assert(search::verify_all_luts());
    assert(lut_eq(search::LUT_HTML, search::make_html_lut()));
    assert(lut_eq(search::LUT_CSV, search::make_csv_lut()));
    assert(lut_eq(search::LUT_HTTP_DELIM, search::make_http_delim_lut()));
    assert(lut_eq(search::LUT_JSON_ESC, search::make_json_escape_lut()));
    assert(lut_eq(search::LUT_HTTP_CTL, search::make_http_ctl_delim_lut()));
    assert(lut_eq(search::LUT_HTTP_HDR_NAME, search::make_http_hdr_name_lut()));
    assert(lut_eq(search::LUT_HTTP_TCHAR, search::make_http_tchar_lut()));
    assert(lut_eq(search::LUT_HTTP_HOST, search::make_http_host_lut()));
    assert(lut_eq(search::LUT_CRLF, search::build_nibble_lut("\r\n")));
    assert(lut_eq(search::LUT_URL_DEC, search::make_url_dec_lut()));
    assert(lut_eq(search::LUT_URL_ENC, search::make_url_enc_lut()));

    assert(search::scan_fast(search::LUT_JSON_ESC, "hello\"world") == 5);
    assert(search::find_any(search::LUT_HTML, "0123456789abcdef0123456789abcdef<tag>") == 32);
    assert(search::find_any(search::LUT_CRLF, "0123456789abcdef0123456789abcdef") == -1);
    pass("t1_search_literal_luts");
}

fn parse_ms_from_stats(txt: const u8[:]) -> i64 {
    let idx = find_bytes(txt, "parse=");
    if idx < 0 { return -1; }
    var i = idx + 6;
    var val: i64 = 0;
    var saw = false;
    while i < txt.len && txt[i] >= '0' && txt[i] <= '9' {
        val = val * 10 + (txt[i] - '0');
        saw = true;
        i += 1;
    }
    if !saw { return -1; }
    return val;
}

fn t2_comptime_ns_bake_and_json_decouple(tmp: const u8[:]) {
    let gb_buf = resolve_goose_bin();
    let gb: const u8[:] = gb_buf[..];

    // 2a. Namespace-qualified auto-pure const baking + root `const ::ROOT_K` + mixed-batch error isolation!
    var ns_src: u8[>..] = [];
    format(ns_src, tmp, "/ns_bake_probe.goose");
    let code_ns = """
import std;
namespace ns_bake_test;
struct Pair { a: i64, b: i64 }
const ::ROOT_K: i64 = 9;
pure fn other_ns::bridge(v: i64) -> i64 { return v + 100; }
pure fn helper(x: i64) -> i64 { return x * 3 + ::ROOT_K; }
pure fn make_a() -> i64 { return helper(10); }
pure fn make_b() -> Pair { return Pair { a: helper(2), b: other_ns::bridge(5) }; }
fn impure_runtime() -> i64 { return 77; }
const C1: i64 = ns_bake_test::make_a();
const C2: Pair = ns_bake_test::make_b();
const C3: i64 = make_a();
const C_IMP: i64 = ns_bake_test::impure_runtime();
fn ::main() {
    assert(ns_bake_test::C1 == 39);
    assert(ns_bake_test::C2.a == 15 && ns_bake_test::C2.b == 105);
    assert(ns_bake_test::C3 == 39);
    assert(ns_bake_test::C_IMP == 77);
    print("NS_BAKE_OK\n");
}
""";
    assert(write_file(ns_src[..], code_ns));
    let r_cold = proc::run([gb, "check", "--stats", ns_src[..]], "", "", 30000);
    assert(r_cold.code == 0);
    let r_warm = proc::run([gb, "check", "--stats", ns_src[..]], "", "", 30000);
    assert(r_warm.code == 0);
    var warm_txt: u8[>..] = [];
    warm_txt.append(r_warm.out[..]);
    warm_txt.append(r_warm.err[..]);
    // All 3 pure consts MUST bake & hit CAS on 2nd check even with 1 impure const in the same batch!
    assert(find_bytes(warm_txt[..], "0 run(s), 3 cache hit(s)") >= 0);

    let r_run = proc::run([gb, "run", "--no-z3", ns_src[..]], "", "", 30000);
    assert(r_run.code == 0 && find_bytes(r_run.out[..], "NS_BAKE_OK") >= 0);

    // 2b. Multi-file same-namespace `#run` (verifies `ScopeComptimeImports` keeps sibling same-ns import!)
    var sib_a: u8[>..] = [];
    var sib_b: u8[>..] = [];
    format(sib_a, tmp, "/same_ns_a.goose");
    format(sib_b, tmp, "/same_ns_b.goose");
    assert(write_file(sib_a[..], "namespace same_ns;\npure fn sib_val() -> i64 { return 1234; }\n"));
    let code_sib_b = """
import same_ns_a;
namespace same_ns;
const SVAL: i64 = #run sib_val();
fn ::main() {
    assert(same_ns::SVAL == 1234);
    print("SIB_NS_OK\n");
}
""";
    assert(write_file(sib_b[..], code_sib_b));
    let r_sib = proc::run([gb, "run", "--no-z3", sib_b[..]], "", "", 30000);
    assert(r_sib.code == 0 && find_bytes(r_sib.out[..], "SIB_NS_OK") >= 0);

    // 2c. Stdlib-resident comptime probe (`--stdlib <tmp_std>` exercises `IsPathUnderStdlibDirs` / `StdlibFileCache`!)
    var tmp_std: u8[>..] = [];
    format(tmp_std, tmp, "/mini_std");
    assert(fs::make_dirs(tmp_std[..]));
    var std_a: u8[>..] = [];
    var std_b: u8[>..] = [];
    var std_u: u8[>..] = [];
    format(std_a, tmp_std[..], "/m_base.goose");
    format(std_b, tmp_std[..], "/m_top.goose");
    format(std_u, tmp, "/std_user.goose");
    assert(write_file(std_a[..], "namespace m_base;\npure fn k() -> i64 { return 88; }\n"));
    assert(write_file(std_b[..], "import m_base;\nnamespace m_top;\npure fn make_v() -> i64 { return m_base::k() + 2; }\nconst V: i64 = m_top::make_v();\n"));
    assert(write_file(std_u[..], "import m_top;\nfn main() { assert(m_top::V == 90); print(\"STD_CACHE_OK\\n\"); }\n"));
    let r_std1 = proc::run([gb, "check", "--stdlib", tmp_std[..], "--stats", std_u[..]], "", "", 30000);
    assert(r_std1.code == 0);
    let r_std2 = proc::run([gb, "check", "--stdlib", tmp_std[..], "--stats", std_u[..]], "", "", 30000);
    assert(r_std2.code == 0);
    var std_txt: u8[>..] = [];
    std_txt.append(r_std2.out[..]);
    std_txt.append(r_std2.err[..]);
    assert(find_bytes(std_txt[..], "0 run(s), 1 cache hit(s)") >= 0);

    // 2d. `import std, json;` MUST NOT pull `http.goose` or `derive.goose` (-2,679L decoupled!)
    //     and warm `goose check --stats` parse time MUST be `<= 40 ms` (min of 3 warm runs, 0 comptime runs)!
    var j_src: u8[>..] = [];
    var j_dep: u8[>..] = [];
    var j_c: u8[>..] = [];
    format(j_src, tmp, "/json_decouple_probe.goose");
    format(j_dep, tmp, "/json_decouple_probe.d");
    format(j_c, tmp, "/json_decouple_probe.c");
    assert(write_file(j_src[..], "import std, json;\nfn main() { var r = json::reader(\"{}\"); let _ = json::raw_value(r); }\n"));
    let r_dep = proc::run([gb, "--no-z3", "-o", j_c[..], "--depfile", j_dep[..], j_src[..]], "", "", 30000);
    assert(r_dep.code == 0);
    let dep_bytes, dep_ok = read_file(j_dep[..]);
    assert(dep_ok);
    assert(find_bytes(dep_bytes[..], "json.goose") >= 0);
    assert(find_bytes(dep_bytes[..], "search.goose") >= 0);
    assert(find_bytes(dep_bytes[..], "http.goose") < 0);
    assert(find_bytes(dep_bytes[..], "derive.goose") < 0);

    let _ = proc::run([gb, "check", "--stats", j_src[..]], "", "", 30000);
    var best_ms: i64 = 999999;
    for _ in 0..3 {
        let r_j = proc::run([gb, "check", "--stats", j_src[..]], "", "", 30000);
        assert(r_j.code == 0);
        var j_txt: u8[>..] = [];
        j_txt.append(r_j.out[..]);
        j_txt.append(r_j.err[..]);
        assert(find_bytes(j_txt[..], "comptime:") < 0);
        let pms = parse_ms_from_stats(j_txt[..]);
        assert(pms >= 0);
        if pms < best_ms { best_ms = pms; }
    }
    print("  [metric] json check parse_ms (best of 3) = ", best_ms, " ms\n");
    let max_parse_ms: i64 = if find_bytes(dep_bytes[..], "/mnt/") >= 0 { 120 } else { 40 };
    assert(best_ms <= max_parse_ms);
    pass("t2_comptime_ns_bake_and_json_decouple");
}

struct UserRec {
    id:   i64,
    name: u8[>..],
}

fn t3_utf8_witness_lift_and_compat(tmp: const u8[:]) {
    let good = "{\"id\":42,\"name\":\"goose\"}";
    let bad: u8[4] = [0xED, 0xA0, 0x80, 0x00];

    let w1, ok1 = prove_utf8(good);
    assert(ok1);
    var u1 = UserRec { id: 0, name: [] };
    let d1, _ = json::decode_utf8(good, w1, u1);
    assert(d1 && u1.id == 42 && u1.name[..] == "goose");

    let s1, sok1 = validate_utf8_slice(good);
    assert(sok1 && utf8_bytes(s1) == good);
    var u2 = UserRec { id: 0, name: [] };
    let d2, _ = json::decode_utf8_slice(s1, u2);
    assert(d2 && u2.id == 42 && u2.name[..] == "goose");

    let hw1, hok1 = http::prove_utf8(good);
    assert(hok1);
    var u3 = UserRec { id: 0, name: [] };
    let d3, _ = json::decode_utf8(good, hw1, u3);
    assert(d3 && u3.id == 42 && u3.name[..] == "goose");

    let hs1, hsok1 = http::validate_utf8_slice(good);
    assert(hsok1 && http::utf8_bytes(hs1) == good);
    var tape = json::JsonTape {};
    var u4 = UserRec { id: 0, name: [] };
    let d4, _ = json::decode_with_utf8_slice(hs1, tape, u4);
    assert(d4 && u4.id == 42 && u4.name[..] == "goose");

    let _, bok1 = prove_utf8(bad[..]);
    let _, bok2 = validate_utf8_slice(bad[..]);
    let _, bok3 = http::prove_utf8(bad[..]);
    let _, bok4 = http::validate_utf8_slice(bad[..]);
    assert(!bok1 && !bok2 && !bok3 && !bok4);

    // Negative sealed-struct forgery compile rejects (outside `stdlib/std.goose`)!
    let gb_buf = resolve_goose_bin();
    let gb: const u8[:] = gb_buf[..];
    var f1: u8[>..] = [];
    var f2: u8[>..] = [];
    format(f1, tmp, "/forge_witness.goose");
    format(f2, tmp, "/forge_slice.goose");
    assert(write_file(f1[..], "import std;\nfn main() { let _ = ValidUtf8Witness {}; }\n"));
    assert(write_file(f2[..], "import std, http;\nfn main() { let _ = http::ValidUtf8Slice { raw: \"x\" }; }\n"));
    let rf1 = proc::run([gb, "check", "--no-z3", f1[..]], "", "", 30000);
    let rf2 = proc::run([gb, "check", "--no-z3", f2[..]], "", "", 30000);
    assert(rf1.code != 0 && rf2.code != 0);

    pass("t3_utf8_witness_lift_and_compat");
}

struct SkipHost {
    ok: i64,
}

enum DepthTag {
    Unit,
    Wrap { x: i64 },
}

fn build_nested_arr_json(depth: i64) -> u8[>..] {
    var out: u8[>..] = [];
    for _ in 0..depth { out.push('['); }
    out.push('1');
    for _ in 0..depth { out.push(']'); }
    return out;
}

fn build_nested_obj_json(depth: i64) -> u8[>..] {
    var out: u8[>..] = [];
    for _ in 0..depth { out.append("{\"a\":"); }
    out.push('1');
    for _ in 0..depth { out.push('}'); }
    return out;
}

fn t4_raw_value_and_tape_depth_guard() {
    // 4a. `json::raw_value(r)` across all value kinds + edge cases (EOF/empty, top-level scalars, trailing tokens)
    let doc = "  { \"a\" : [1, {\"k\": \"v\\n1\"}], \"b\" : -42.5, \"c\": true, \"d\": null }  ";
    var r0 = json::reader(doc);
    let whole = json::raw_value(r0);
    assert(r0.error.len == 0 && json::finish(r0));
    assert(whole[0] == '{' && whole[whole.len - 1] == '}');

    var r1 = json::reader(doc);
    var got_a: u8[>..] = [];
    var got_b: u8[>..] = [];
    var got_c: u8[>..] = [];
    var got_d: u8[>..] = [];
    json::each_member(r1) { k =>
        if k == "a" { got_a.append(json::raw_value(r1)); }
        else if k == "b" { got_b.append(json::raw_value(r1)); }
        else if k == "c" { got_c.append(json::raw_value(r1)); }
        else if k == "d" { got_d.append(json::raw_value(r1)); }
        else { json::skip(r1); }
    };
    assert(r1.error.len == 0 && json::finish(r1));
    assert(got_a[..] == "[1, {\"k\": \"v\\n1\"}]");
    assert(got_b[..] == "-42.5");
    assert(got_c[..] == "true");
    assert(got_d[..] == "null");

    // Edge cases: empty / whitespace / top-level string, number, empty containers, trailing tokens
    var r_emp = json::reader("");
    assert(json::raw_value(r_emp).len == 0 && r_emp.error.len > 0);
    var r_ws = json::reader("   \t\n ");
    assert(json::raw_value(r_ws).len == 0 && r_ws.error.len > 0);
    var r_str = json::reader("  \"a\\nb\"  ");
    assert(json::raw_value(r_str) == "\"a\\nb\"" && r_str.error.len == 0 && json::finish(r_str));
    var r_num = json::reader(" 123 ");
    assert(json::raw_value(r_num) == "123" && r_num.error.len == 0 && json::finish(r_num));
    var r_eo = json::reader(" {} ");
    assert(json::raw_value(r_eo) == "{}" && r_eo.error.len == 0 && json::finish(r_eo));
    var r_ea = json::reader(" [] ");
    assert(json::raw_value(r_ea) == "[]" && r_ea.error.len == 0 && json::finish(r_ea));
    var r_tr = json::reader("123 456");
    assert(json::raw_value(r_tr) == "123" && r_tr.error.len == 0 && !json::finish(r_tr));

    var r_bad = json::reader("{\"x\": [1, 2");
    assert(json::raw_value(r_bad).len == 0 && r_bad.error.len > 0);
    assert(json::raw_value(r_bad).len == 0 && r_bad.error.len > 0);

    let deep128 = build_nested_arr_json(128);
    let deep129 = build_nested_arr_json(129);
    var r128 = json::reader(deep128[..]);
    let rv128 = json::raw_value(r128);
    assert(r128.error.len == 0 && rv128.len == deep128.len);
    var r129 = json::reader(deep129[..]);
    assert(json::raw_value(r129).len == 0 && r129.error.len > 0);

    // 4b. Direct non-vacuous `TapeDecoder` tests (NO `decode_inner` replay masking!):
    //     Verify BOTH exact PASS boundary (`depth <= 128`) AND exact FAIL boundary (`depth > 128`)!
    var ok_doc: u8[>..] = [];
    ok_doc.append("{\"ok\":7,\"skip\":");
    let n127 = build_nested_obj_json(127);
    ok_doc.append(n127[..]);
    ok_doc.push('}');
    var toks_ok: u32[>..] = [];
    assert(json::scan_structural_v2(ok_doc[..], toks_ok));
    var td_ok = json::TapeDecoder { text: ok_doc[..], toks: toks_ok[..], skip_unknown: true, .. };
    var host_ok = SkipHost { ok: 0 };
    json::td_decode_val(td_ok, host_ok);
    assert(!td_ok.failed && td_ok.ti == td_ok.toks.len && td_ok.depth == 0 && host_ok.ok == 7);

    var fail_doc: u8[>..] = [];
    fail_doc.append("{\"ok\":7,\"skip\":");
    let n128 = build_nested_obj_json(128);
    fail_doc.append(n128[..]);
    fail_doc.push('}');
    var toks_fail: u32[>..] = [];
    assert(json::scan_structural_v2(fail_doc[..], toks_fail));
    var td_fail = json::TapeDecoder { text: fail_doc[..], toks: toks_fail[..], skip_unknown: true, .. };
    var host_fail = SkipHost { ok: 0 };
    json::td_decode_val(td_fail, host_fail);
    assert(td_fail.failed);

    // Struct: depth 127 PASS vs depth 128 FAIL
    var tok_st: u32[>..] = [];
    assert(json::scan_structural_v2("{\"ok\":9}", tok_st));
    var td_st_ok = json::TapeDecoder { text: "{\"ok\":9}", toks: tok_st[..], depth: 127, .. };
    var h_st = SkipHost { ok: 0 };
    json::td_decode_val(td_st_ok, h_st);
    assert(!td_st_ok.failed && td_st_ok.depth == 127 && h_st.ok == 9);
    var td_st_fail = json::TapeDecoder { text: "{\"ok\":9}", toks: tok_st[..], depth: 128, .. };
    json::td_decode_val(td_st_fail, h_st);
    assert(td_st_fail.failed);

    // Specialized `u8[][>..]`: depth 127 PASS vs depth 128 FAIL
    var tok_sa: u32[>..] = [];
    assert(json::scan_structural_v2("[\"a\",\"b\"]", tok_sa));
    var td_sa_ok = json::TapeDecoder { text: "[\"a\",\"b\"]", toks: tok_sa[..], depth: 127, .. };
    var sa_out: u8[][>..] = [];
    json::td_decode_val(td_sa_ok, sa_out);
    assert(!td_sa_ok.failed && td_sa_ok.depth == 127 && sa_out.len == 2);
    var td_sa_fail = json::TapeDecoder { text: "[\"a\",\"b\"]", toks: tok_sa[..], depth: 128, .. };
    json::td_decode_val(td_sa_fail, sa_out);
    assert(td_sa_fail.failed);

    // Generic `td_decode_array<i64>`: depth 127 PASS vs depth 128 FAIL
    var tok_ia: u32[>..] = [];
    assert(json::scan_structural_v2("[10,20,30]", tok_ia));
    var td_ia_ok = json::TapeDecoder { text: "[10,20,30]", toks: tok_ia[..], depth: 127, .. };
    var ia_out: i64[>..] = [];
    json::td_decode_val(td_ia_ok, ia_out);
    assert(!td_ia_ok.failed && td_ia_ok.depth == 127 && ia_out.len == 3 && ia_out[2] == 30);
    var td_ia_fail = json::TapeDecoder { text: "[10,20,30]", toks: tok_ia[..], depth: 128, .. };
    json::td_decode_val(td_ia_fail, ia_out);
    assert(td_ia_fail.failed);

    // Enum: payload `{"Wrap":{"x":5}}` uses 2 levels (126 PASS vs 127 FAIL); unit `"Unit"` uses 0 levels (128 PASS!)
    var tok_ew: u32[>..] = [];
    assert(json::scan_structural_v2("{\"Wrap\":{\"x\":5}}", tok_ew));
    var td_ew_ok = json::TapeDecoder { text: "{\"Wrap\":{\"x\":5}}", toks: tok_ew[..], depth: 126, .. };
    var ev_ok: DepthTag = DepthTag.Unit {};
    json::td_decode_val(td_ew_ok, ev_ok);
    assert(!td_ew_ok.failed && td_ew_ok.depth == 126);
    var td_ew_fail = json::TapeDecoder { text: "{\"Wrap\":{\"x\":5}}", toks: tok_ew[..], depth: 127, .. };
    var ev_fail: DepthTag = DepthTag.Unit {};
    json::td_decode_val(td_ew_fail, ev_fail);
    assert(td_ew_fail.failed);

    var tok_eu: u32[>..] = [];
    assert(json::scan_structural_v2("\"Unit\"", tok_eu));
    var td_eu_ok = json::TapeDecoder { text: "\"Unit\"", toks: tok_eu[..], depth: 128, .. };
    var ev_u: DepthTag = DepthTag.Wrap { x: 1 };
    json::td_decode_val(td_eu_ok, ev_u);
    assert(!td_eu_ok.failed && td_eu_ok.depth == 128);

    // Empty `{}` in `td_skip_val`: depth 127 PASS vs depth 128 FAIL
    var tok_empty: u32[>..] = [];
    assert(json::scan_structural_v2("{}", tok_empty));
    var td_sk_ok = json::TapeDecoder { text: "{}", toks: tok_empty[..], depth: 127, .. };
    json::td_skip_val(td_sk_ok);
    assert(!td_sk_ok.failed);
    var td_sk_fail = json::TapeDecoder { text: "{}", toks: tok_empty[..], depth: 128, .. };
    json::td_skip_val(td_sk_fail);
    assert(td_sk_fail.failed);

    pass("t4_raw_value_and_tape_depth_guard");
}

fn t5_utf8_4backend_parity(tmp: const u8[:]) {
    // Single complete `0..=128 B x 0..31 align` RFC 3629 + `prev_inc` sweep compiled once
    // and executed across all 4 `GOOSE_NO_HW` backend modes (`""`, `"avx2"`, `"avx2,ssse3"`, `"all"`).
    let gb_buf = resolve_goose_bin();
    let gb: const u8[:] = gb_buf[..];
    var helper_src: u8[>..] = [];
    var helper_exe: u8[>..] = [];
    format(helper_src, tmp, "/utf8_sweep_driver.goose");
    format(helper_exe, tmp, "/utf8_sweep_driver.exe");
    let prog = """
import std;
pure fn oracle(s: const u8[:]) -> bool {
    var i: i64 = 0;
    while i < s.len {
        let b0 = s[i] as i64;
        if b0 < 0x80 { i += 1; }
        else if b0 >= 0xC2 && b0 <= 0xDF {
            if i + 1 >= s.len { return false; }
            let b1 = s[i + 1] as i64;
            if b1 < 0x80 || b1 > 0xBF { return false; }
            i += 2;
        } else if b0 >= 0xE0 && b0 <= 0xEF {
            if i + 2 >= s.len { return false; }
            let b1 = s[i + 1] as i64; let b2 = s[i + 2] as i64;
            let lo = if b0 == 0xE0 { 0xA0 } else { 0x80 };
            let hi = if b0 == 0xED { 0x9F } else { 0xBF };
            if b1 < lo || b1 > hi || b2 < 0x80 || b2 > 0xBF { return false; }
            i += 3;
        } else if b0 >= 0xF0 && b0 <= 0xF4 {
            if i + 3 >= s.len { return false; }
            let b1 = s[i + 1] as i64; let b2 = s[i + 2] as i64; let b3 = s[i + 3] as i64;
            let lo = if b0 == 0xF0 { 0x90 } else { 0x80 };
            let hi = if b0 == 0xF4 { 0x8F } else { 0xBF };
            if b1 < lo || b1 > hi || b2 < 0x80 || b2 > 0xBF || b3 < 0x80 || b3 > 0xBF { return false; }
            i += 4;
        } else { return false; }
    }
    return true;
}
fn chk(arena: u8[>..]&, s: const u8[:]) {
    let w = oracle(s);
    for al in 0..32 {
        if al > 0 { arena[al - 1] = 0xFF; }
        for k in 0..s.len { arena[al + k] = s[k]; }
        arena[al + s.len] = 0xFF;
        assert(valid_utf8(arena[al..(al + s.len)]) == w);
    }
}
fn fill_ascii(work: u8[>..]&, n: i64) {
    work.clear();
    for _ in 0..n { work.push('A'); }
}
fn main() {
    var arena: u8[>..] = []; arena.resize(256, 0xFF);
    var work: u8[>..] = [];
    for n in 0..129 {
        // Valid: ASCII, 2B, 3B, 4B periodic
        work.clear(); for i in 0..n { work.push(('a' + ((i % 26) as! u8))); } chk(arena, work[..]);
        work.clear(); var i: i64 = 0;
        while i + 2 <= n { work.push(0xC2); work.push(0xA2); i += 2; }
        while i < n { work.push('x'); i += 1; }
        chk(arena, work[..]);
        work.clear(); i = 0;
        while i + 3 <= n { work.push(0xE2); work.push(0x82); work.push(0xAC); i += 3; }
        while i < n { work.push('y'); i += 1; }
        chk(arena, work[..]);
        work.clear(); i = 0;
        while i + 4 <= n { work.push(0xF0); work.push(0x9F); work.push(0x98); work.push(0x80); i += 4; }
        while i < n { work.push('z'); i += 1; }
        chk(arena, work[..]);

        // Clean ASCII prefix + every RFC 3629 invalid & boundary class right at tail!
        if n >= 1 {
            fill_ascii(work, n);
            work[n - 1] = 0xC2; chk(arena, work[..]);
            work[n - 1] = 0xE2; chk(arena, work[..]);
            work[n - 1] = 0xF0; chk(arena, work[..]);
            work[n - 1] = 0x80; chk(arena, work[..]);
        }
        if n >= 2 {
            fill_ascii(work, n);
            work[n - 2] = 0xE2; work[n - 1] = 0x82; chk(arena, work[..]);
            work[n - 2] = 0xF0; work[n - 1] = 0x9F; chk(arena, work[..]);
            work[n - 2] = 0xC0; work[n - 1] = 0x80; chk(arena, work[..]);
            work[n - 2] = 0xC2; work[n - 1] = 0x41; chk(arena, work[..]);
        }
        if n >= 3 {
            fill_ascii(work, n);
            work[n - 3] = 0xF0; work[n - 2] = 0x9F; work[n - 1] = 0x98; chk(arena, work[..]);
            work[n - 3] = 0xED; work[n - 2] = 0xA0; work[n - 1] = 0x80; chk(arena, work[..]);
            work[n - 3] = 0xE0; work[n - 2] = 0x9F; work[n - 1] = 0xBF; chk(arena, work[..]);
        }
        if n >= 4 {
            fill_ascii(work, n);
            work[n - 4] = 0xF0; work[n - 3] = 0x8F; work[n - 2] = 0xBF; work[n - 1] = 0xBF; chk(arena, work[..]);
            work[n - 4] = 0xF4; work[n - 3] = 0x90; work[n - 2] = 0x80; work[n - 1] = 0x80; chk(arena, work[..]);
            work[n - 4] = 0xF4; work[n - 3] = 0x8F; work[n - 2] = 0xBF; work[n - 1] = 0xBF; chk(arena, work[..]);
        }
    }
    // 2B & 4B `prev_inc` carry across 16B/32B/64B chunk splits followed by ALL-ASCII chunk!
    let splits: i64[6] = [15, 16, 31, 32, 63, 64];
    for sp in splits {
        fill_ascii(work, sp + 32);
        work[sp - 1] = 0xC2; chk(arena, work[..]);
        work[sp] = 0x80; chk(arena, work[..]);
        fill_ascii(work, sp + 32);
        work[sp - 2] = 0xF0; work[sp - 1] = 0x9F; chk(arena, work[..]);
        work[sp] = 0x98; work[sp + 1] = 0x80; chk(arena, work[..]);
    }
    print("UTF8_BACKEND_OK\n");
}
""";
    assert(write_file(helper_src[..], prog));
    let r_bld = proc::run([gb, "build", "--no-cache", "--no-z3", "-O1", "-o", helper_exe[..], helper_src[..]], "", "", 60000);
    assert(r_bld.code == 0);

    let modes: const u8[:][4] = ["", "avx2", "avx2,ssse3", "all"];
    for m in modes {
        let env_str = if m.len == 0 { str("") } else { str("GOOSE_NO_HW=", m) };
        let hex: const u8[:] = helper_exe[..];
        let rr = proc::run([hex], "", env_str[..], 30000);
        assert(rr.code == 0 && find_bytes(rr.out[..], "UTF8_BACKEND_OK") >= 0);
    }
    pass("t5_utf8_4backend_parity");
}

fn main() {
    var tmp: u8[>..] = [];
    format(tmp, temp_dir(), "/gfork_p54a_sjp_", pid(), "_", clock_ns());
    assert(fs::make_dirs(tmp[..]));
    defer { let _ = fs::remove_tree(tmp[..]); }

    t1_search_literal_luts();
    t2_comptime_ns_bake_and_json_decouple(tmp[..]);
    t3_utf8_witness_lift_and_compat(tmp[..]);
    t4_raw_value_and_tape_depth_guard();
    t5_utf8_4backend_parity(tmp[..]);
    print("ALL 5/5 54A-SEARCH-COMPTIME-AND-JSON-DECOUPLE CHECKS PASSED!\n");
}
