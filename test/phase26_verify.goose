#!/usr/bin/env -S goose run
// Phase 26 end-to-end verification suite:
//   26.1: `extern fn` requires/ensures in BCE + Z3, Z3->BCE closure (Dot/Slice/Pop/PopN/Assert), root-class disjointness
//   26.2: `--verdict --format=sarif|json`, cached LSP verdict badges, `--bce-hot`, `--z3-bounds=hot`, `--contracts-prop` shrinking
//   26.3: 0-byte `sealed struct` witnesses, coro frame `decl_layouts` + `checks::max_coro_frame`, `linear sqlite::Tx`, `with_entry`/`with_existing`
//   26.4: AVX2 32B `search.goose` wired across `html`/`csv`/`json`/`http` + exhaustive 0..256 LUT `#assert`
//   26.5: Closed-loop `web::entry_sim` deterministic replay with `:memory:` SQLite & JSONL trace
import std;
import os;
import fs;
import proc;
import test;
import html;
import http;
import csv;
import json;
import search;
import dictionary;
import ordered_dictionary;
import sqlite;

// ---- 26.3a: Zero-byte sealed structs ----
#assert sizeof<http::ResponsePort> == 0, "ResponsePort must be 0 bytes";
#assert sizeof<http::StreamPort> == 0, "StreamPort must be 0 bytes";
#assert sizeof<http::ValidUtf8Witness> == 0, "ValidUtf8Witness must be 0 bytes";
#assert sizeof<html::SafeHtmlWitness> == 0, "SafeHtmlWitness must be 0 bytes";

struct PackedWithWitness {
    w: http::ValidUtf8Witness,
    x: i64,
}
#assert sizeof<PackedWithWitness> == 8 && offsetof<PackedWithWitness, x> == 0, "0-byte witness adds 0 bytes";

// ---- 26.1a: BCE checkfree powered by stdlib `extern fn ... ensures` ----
checkfree fn first_byte_after_find(s: const u8[:], needle: u8) -> u8 {
    let idx = find_byte(s, needle);
    if idx >= 0 {
        return s[idx];
    }
    return 0;
}

checkfree fn crlf_pair_ok(s: const u8[:]) -> bool {
    let pos = http::find_crlf(s);
    if pos >= 0 {
        return s[pos] == '\r';
    }
    return false;
}

checkfree fn popcount_table_lookup(x: u64, lut: const u8[65]&) -> u8 {
    let c = popcount(x);
    return lut[c];
}

// ---- 26.1b: Z3->BCE closure on field-rooted arrays, SliceExpr, pop_n, assert, root-class disjointness ----
struct BufHolder { data: i64[>..] }

fn z3_field_slice_pop(h: BufHolder&, n: i64) -> i64
    requires n >= 2 && h.data.len >= n
    ensures result >= 0
{
    let sub = h.data[0..n];
    assert(sub.len == n);
    let last = h.data[n - 1];
    h.data.pop_n(2);
    return if last >= 0 { last } else { 0 };
}

fn z3_disjoint_copy(src: const i64[:], dst: i64[>..]&)
    requires src.len >= 4
    ensures dst.len >= 2
{
    dst.push(src[0]);
    dst.push(src[3]);
}

@monoid(0)
pure fn add_monoid(a: i64, b: i64) -> i64 { return a + b; }

fn has_str(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if hay.len < needle.len { return false; }
    var i: i64 = 0;
    while i + needle.len <= hay.len {
        if hay[i..i + needle.len] == needle { return true; }
        i += 1;
    }
    return false;
}

fn main() {
    var exe: u8[>..] = [];
    if arg_count() >= 2 { arg(1, exe); } else { exe.append("build_win/goose.exe"); }

    let exe_s: const u8[:] = exe[..];
    var r = test::begin(20261211);
    var tmp: u8[>..] = [];
    assert(fs::make_temp_dir("goose_p26", tmp));

    // 1. 26.1a: extern fn ensures in BCE checkfree + Z3 (including empty slice edge case)
    var lut65: u8[65] = [0; 65];
    for i in 0..65 { lut65[i] = i as! u8; }
    let b1 = first_byte_after_find("hello world", 'w');
    let b1_empty = first_byte_after_find("", 'w');
    let b2 = crlf_pair_ok("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    let b2_empty = crlf_pair_ok("");
    let b3 = popcount_table_lookup(0xF0F0F0F0, lut65);
    test::check(r, "26.1a_extern_ensures_checkfree",
                b1 == 'w' && b1_empty == 0 && b2 && !b2_empty && b3 == 16, "extern ensures");

    // 2. 26.1b: Z3->BCE closure (field arrays, SliceExpr, pop_n, assert, root-class disjointness)
    var bh = BufHolder { data: [10, 20, 30, 40] };
    let zv = z3_field_slice_pop(bh, 3);
    let src4: i64[4] = [7, 8, 9, 10];
    var dst: i64[>..] = [];
    z3_disjoint_copy(src4, dst);
    test::check(r, "26.1b_z3_field_slice_pop_disjoint",
                zv == 30 && bh.data.len == 2 && dst.len == 2 && dst[0] == 7 && dst[1] == 10 && add_monoid(3, 4) == 7,
                "z3 closure");

    // 3. 26.2a: --verdict --format=sarif & --format=json + cached LSP badge file
    var p_sarif: u8[>..] = [];
    fs::join(p_sarif, tmp, "verdict_ok.goose");
    assert(write_file(p_sarif, """
@monoid(0)
pure fn add_m(a: i64, b: i64) -> i64 { return a + b; }
fn clamp_pos(x: i64) -> i64
    ensures result >= 0
{
    return if x >= 0 { x } else { 0 };
}
fn main() { let _ = add_m(clamp_pos(-3), 1); }
"""));
    var o_sarif: u8[>..] = [];
    var e_sarif: u8[>..] = [];
    let rc_sarif = proc::run_args([exe_s, "check", "--verdict", "--format=sarif", p_sarif[..]], o_sarif, e_sarif);
    var o_json: u8[>..] = [];
    var e_json: u8[>..] = [];
    let rc_json = proc::run_args([exe_s, "check", "--verdict", "--format=json", p_sarif[..]], o_json, e_json);
    let no_z3 = has_str(e_sarif, "built without Z3 support");
    test::check(r, "26.2a_verdict_sarif_and_json",
                no_z3 || (rc_sarif == 0 && rc_json == 0 &&
                has_str(e_sarif, "\"version\":\"2.1.0\"") &&
                has_str(e_sarif, "\"verdict\":\"PASS\"") &&
                has_str(e_sarif, "goose/law/associative") &&
                has_str(e_json, "\"verdict\":\"PASS\"")),
                str(o_sarif, " | ", e_sarif));

    // 4. 26.2b: --bce-hot loop-depth ranking + --z3-bounds=hot
    var p_hot: u8[>..] = [];
    fs::join(p_hot, tmp, "bce_hot.goose");
    assert(write_file(p_hot, """
import os;
fn hot_and_cold(a: const i64[:], idx: i64) -> i64 {
    var acc: i64 = a[idx];
    for i in 0..4 {
        for j in 0..4 {
            acc += a[idx + i + j];
        }
    }
    return acc;
}
fn main() {
    let arr: i64[16] = [1; 16];
    let _ = hot_and_cold(arr[..], arg_count());
}
"""));
    var o_hot: u8[>..] = [];
    var e_hot: u8[>..] = [];
    let rc_hot = proc::run_args([exe_s, "check", "--bce-hot", "--z3-bounds=hot", p_hot[..]], o_hot, e_hot);
    test::check(r, "26.2b_bce_hot_and_z3_bounds_hot",
                rc_hot == 0 && has_str(e_hot, "bce-hot: depth=2") && has_str(e_hot, "bce-hot: depth=0"),
                str(o_hot, " | ", e_hot));

    // 5. 26.2c: --contracts-prop counterexample shrinking to exact minimum (x = 10)
    var p_prop: u8[>..] = [];
    fs::join(p_prop, tmp, "prop_shrink.goose");
    assert(write_file(p_prop, """
fn buggy(x: i64) -> i64
    requires x >= 0
    ensures result < 10
{
    return x;
}
fn main() {}
"""));
    var o_prop: u8[>..] = [];
    var e_prop: u8[>..] = [];
    let rc_prop = proc::run_args([exe_s, "run", "--contracts-prop", "--seed", "1", p_prop[..]], o_prop, e_prop);
    test::check(r, "26.2c_prop_counterexample_shrink",
                rc_prop != 0 && has_str(o_prop, "x = 10 [shrunk in "),
                str(o_prop, " | ", e_prop));

    // 6. 26.3a: Negative compile tests for forging 0-byte sealed struct (literal & default<T>)
    var p_neg_seal: u8[>..] = [];
    fs::join(p_neg_seal, tmp, "neg_seal.goose");
    assert(write_file(p_neg_seal, "import html;\nfn main() { let _ = html::SafeHtmlWitness {}; }\n"));
    var o_ns: u8[>..] = [];
    var e_ns: u8[>..] = [];
    let rc_ns = proc::run3(exe, "check", p_neg_seal, o_ns, e_ns);
    var p_neg_def: u8[>..] = [];
    fs::join(p_neg_def, tmp, "neg_seal_def.goose");
    assert(write_file(p_neg_def, "import html;\nfn main() { let _ = default<html::SafeHtmlWitness>(); }\n"));
    var o_nd: u8[>..] = [];
    var e_nd: u8[>..] = [];
    let rc_nd = proc::run3(exe, "check", p_neg_def, o_nd, e_nd);
    test::check(r, "26.3a_sealed_struct_unforgeable",
                rc_ns != 0 && rc_nd != 0 && has_str(e_ns, "sealed") && has_str(e_nd, "sealed"),
                str(e_ns, " | ", e_nd));

    // 7. 26.3b: Coro frame layout reflection & checks::max_coro_frame(64)
    var p_coro_ok: u8[>..] = [];
    fs::join(p_coro_ok, tmp, "coro_ok.goose");
    assert(write_file(p_coro_ok, """
#import checks;
coro fn small_gen(n: i64) yield i64 {
    for i in 0..n { yield i; }
}
#check #run checks::max_coro_frame(64);
fn main() {
    var g = small_gen { n: 2 };
    let _ = g.resume();
}
"""));
    var o_co: u8[>..] = [];
    var e_co: u8[>..] = [];
    let rc_co = proc::run3(exe, "check", p_coro_ok, o_co, e_co);

    var p_coro_big: u8[>..] = [];
    fs::join(p_coro_big, tmp, "coro_big.goose");
    assert(write_file(p_coro_big, """
#import checks;
coro fn big_gen() yield i64 {
    var buf: i64[16] = [1; 16];
    yield buf[0];
    yield buf[15];
}
#check #run checks::max_coro_frame(64);
fn main() {
    var g = big_gen {};
    let _ = g.resume();
}
"""));
    var o_cb: u8[>..] = [];
    var e_cb: u8[>..] = [];
    let rc_cb = proc::run3(exe, "check", p_coro_big, o_cb, e_cb);
    test::check(r, "26.3b_max_coro_frame_check",
                rc_co == 0 && rc_cb != 0 && has_str(e_cb, "max_coro_frame(64)"),
                str(e_co, " | ", e_cb));

    // 8. 26.3c: linear sqlite::Tx commit/rollback + negative leak & double-commit tests
    let db = sqlite::open(":memory:");
    assert(db != 0);
    assert(sqlite::exec(db, "CREATE TABLE kv (k INTEGER PRIMARY KEY, v INTEGER)"));
    let tx1, ok1 = sqlite::begin_tx(db);
    assert(ok1);
    assert(sqlite::exec(sqlite::tx_db(tx1), "INSERT INTO kv VALUES (1, 100)"));
    assert(sqlite::commit(tx1));
    let tx2, ok2 = sqlite::begin_tx(db);
    assert(ok2);
    assert(sqlite::exec(sqlite::tx_db(tx2), "INSERT INTO kv VALUES (2, 200)"));
    sqlite::rollback(tx2);
    let st = sqlite::prepare(db, "SELECT COUNT(*) FROM kv");
    assert(sqlite::step(st) == 1);
    let cnt = sqlite::col_i64(st, 0);
    sqlite::stmt_reset(st);
    sqlite::close(db);

    var p_tx_leak: u8[>..] = [];
    fs::join(p_tx_leak, tmp, "tx_leak.goose");
    assert(write_file(p_tx_leak, """
import sqlite;
fn main() {
    let db = sqlite::open(":memory:");
    let tx, _ = sqlite::begin_tx(db);
    let _ = sqlite::tx_db(tx);
}
"""));
    var o_tl: u8[>..] = [];
    var e_tl: u8[>..] = [];
    let rc_tl = proc::run3(exe, "check", p_tx_leak, o_tl, e_tl);
    var p_tx_dbl: u8[>..] = [];
    fs::join(p_tx_dbl, tmp, "tx_double.goose");
    assert(write_file(p_tx_dbl, """
import sqlite;
fn main() {
    let db = sqlite::open(":memory:");
    let tx, _ = sqlite::begin_tx(db);
    let _ = sqlite::commit(tx);
    let _ = sqlite::commit(tx);
}
"""));
    var o_td: u8[>..] = [];
    var e_td: u8[>..] = [];
    let rc_td = proc::run3(exe, "check", p_tx_dbl, o_td, e_td);
    test::check(r, "26.3c_linear_sqlite_tx",
                cnt == 1 && rc_tl != 0 && rc_td != 0 &&
                (has_str(e_tl, "linear") || has_str(e_tl, "consumed")) &&
                (has_str(e_td, "linear") || has_str(e_td, "moved") || has_str(e_td, "consumed")),
                str("cnt=", cnt, " leak=", e_tl, " dbl=", e_td));

    // 9. 26.3d: Hylo-style with_entry & with_existing on dictionary + ordered_dictionary
    var d = dictionary<i64, i64> {};
    let d_empty = d.with_existing(1) { v => v += 1; };
    var seen_new: i64 = 0;
    var seen_old: i64 = 0;
    d.with_entry(42, 10) { v, is_new =>
        if is_new { seen_new += 1; } else { seen_old += 1; }
        v += 5;
    };
    d.with_entry(42, 10) { v, is_new =>
        if is_new { seen_new += 1; } else { seen_old += 1; }
        v += 1;
    };
    let hit1 = d.with_existing(42) { v => v *= 2; };
    let hit0 = d.with_existing(99) { v => v += 1; };
    let dv = d.get(42);

    var od = ordered_dictionary<i64, i64> {};
    let od_empty = od.with_existing(7) { v => v += 1; };
    var od_new: i64 = 0;
    od.with_entry(7, 3) { v, is_new => if is_new { od_new += 1; } v += 4; };
    od.with_entry(7, 3) { v, is_new => if is_new { od_new += 1; } v += 1; };
    let ohit = od.with_existing(7) { v => v *= 10; };
    let omiss = od.with_existing(99) { v => v += 1; };
    let ov = od.get(7);
    test::check(r, "26.3d_with_entry_projection_lens",
                !d_empty && seen_new == 1 && seen_old == 1 && hit1 && !hit0 && dv != null && dv == 32 &&
                !od_empty && od_new == 1 && ohit && !omiss && ov != null && ov == 80,
                "with_entry");

    // 10. 26.4: AVX2 32B search.goose wired across html/csv/json/http
    var long_clean: u8[>..] = [];
    for _ in 0..80 { long_clean.push('a'); }
    long_clean.push('<');
    long_clean.append("tag>");
    var html_out: u8[>..] = [];
    html::escape(html_out, long_clean[..]);
    var csv_out: u8[>..] = [];
    var csv_in: u8[>..] = [];
    for _ in 0..70 { csv_in.push('x'); }
    csv::format_field(csv_out, csv_in[..]);
    csv_in.push(',');
    var csv_dirty: u8[>..] = [];
    csv::format_field(csv_dirty, csv_in[..]);
    var csv_semi: u8[>..] = [];
    csv::format_field(csv_semi, "hello;world", ';');
    var json_out: u8[>..] = [];
    var json_in: u8[>..] = [];
    for _ in 0..70 { json_in.push('k'); }
    json_in.push('"');
    json_in.push(0xC3); json_in.push(0xA9); // UTF-8 high-bit bytes >= 0x80
    json::format_string(json_out, json_in[..]);
    let s_end, s_esc = json::scan_string(json_out[..], 1);
    let s_short, _ = json::scan_string("\"id\":1", 1);
    let s_ctl, _ = json::scan_string("\"ab\x05cd\"", 1);
    var bad_req = http::Req {};
    let bad_hdr_rc = http::parse_request("GET / HTTP/1.1\r\nBad\x01Hdr: val\r\n\r\n", bad_req);
    let good_hdr_rc = http::parse_request("GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n", bad_req);
    var p_lut: u8[>..] = [];
    fs::join(p_lut, tmp, "lut_comptime.goose");
    assert(write_file(p_lut, "#import search;\nconst OK: u8 = #run search::assert_all_luts();\nfn main() { assert(OK == 1); }\n"));
    var o_lut: u8[>..] = [];
    var e_lut: u8[>..] = [];
    let rc_lut = proc::run3(exe, "check", p_lut, o_lut, e_lut);
    test::check(r, "26.4_avx2_search_wired_stdlib",
                rc_lut == 0 && search::verify_all_luts() &&
                has_str(html_out, "&lt;tag&gt;") &&
                csv_out.len == 70 && csv_dirty[0] == '"' && csv_semi[0] == '"' &&
                s_end == json_out.len - 1 && s_esc && s_short == 3 && s_ctl < 0 &&
                bad_hdr_rc < 0 && good_hdr_rc > 0,
                str("lut_rc=", rc_lut, " ", e_lut));

    // 11. 26.5: Closed-loop web::entry_sim deterministic replay with :memory: SQLite & JSONL trace
    var p_web: u8[>..] = [];
    fs::join(p_web, tmp, "sim_web.goose");
    assert(write_file(p_web, """
#platform web(db = true);

@init_db
fn setup_db(db: i64) {
    assert(sqlite::exec(db, "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)"));
    assert(sqlite::exec(db, "INSERT INTO items VALUES (1, 'alpha')"));
}

@route("GET /health")
fn handle_health(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) {
    web_rt::send_bytes(ctx, port, w, 200, "text/plain", "ok");
}

@route("GET /item")
fn handle_item(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) {
    let st = sqlite::prepare(ctx.rdb_handle, "SELECT name FROM items WHERE id = 1");
    var name: u8[>..] = [];
    if st != 0 {
        if sqlite::step(st) == 1 { sqlite::col_text(st, 0, name); }
        sqlite::stmt_reset(st);
    }
    web_rt::send_bytes(ctx, port, w, 200, "text/plain", name[..]);
}
"""));
    var p_trace: u8[>..] = [];
    fs::join(p_trace, tmp, "sim_trace.jsonl");
    var o_sim1: u8[>..] = [];
    var e_sim1: u8[>..] = [];
    var o_sim2: u8[>..] = [];
    var e_sim2: u8[>..] = [];
    let rc_sim1 = proc::run_args([exe_s, "sim", "--seed", "42", "--steps", "30", "--trace", p_trace[..], p_web[..]], o_sim1, e_sim1);
    let rc_sim2 = proc::run_args([exe_s, "sim", "--seed", "42", "--steps", "30", p_web[..]], o_sim2, e_sim2);
    var trace_txt: u8[>..] = [];
    let got_trace = read_file(p_trace[..], trace_txt);
    test::check(r, "26.5_web_entry_sim_deterministic_replay",
                rc_sim1 == 0 && rc_sim2 == 0 &&
                has_str(o_sim1, "web entry_sim: seed=42 steps=30 routes=2 digest=") &&
                o_sim1 == o_sim2 && got_trace && has_str(trace_txt, "\"step\":30"),
                str(o_sim1, " vs ", o_sim2, " | ", e_sim1));

    let _ = fs::remove_tree(tmp);
    let code = test::finish(r, "phase26_verify");
    if code != 0 { exit(code); }
}
