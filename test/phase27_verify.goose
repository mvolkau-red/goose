#!/usr/bin/env -S goose run
// Phase 27 end-to-end verification suite:
//   27A: --stats stage timings + Peak RSS, canonical TypeExpr interning, Slim AST/LazyVec, Linux TCC_OUTPUT_EXE direct link
//   27B.1: linear WebRes (8-byte 1-reg, leak/double-consume compile-fail), @!web::static_text/route KA/close + H2,
//          #html @{ ... } + html_append hooks, sqlite::exec_ok/tx, json::write_obj, Query::each<T>
//   27B.2: optional semicolons at newline (with multi-line continuations & newline-guarded (/[/return/break),
//          single-expression `fn = expr` (value + void), const type inference, struct-literal punning, bare `_ = expr`,
//          and `goose format --check` idempotency on semicolon-free code.
import std
import os
import fs
import proc
import test
import html
import json
import sqlite
import web_rt

const P27_MSG = "hello-tier2"
const P27_NUMS = [10, 20, 30, 40]
const P27_WORDS = ["alpha", "beta", "gamma"]

struct Pt { x: i64, y: i64, z: i64 = 7 }
struct TagVal { v: i64 }

fn html_append(w: u8[>..]&, t: TagVal) {
    w.append("<b>")
    format(w, t.v)
    w.append("</b>")
}

fn sq(n: i64) -> i64 = n * n

fn bump_impl(out: i64&, d: i64) { out += d }

fn bump(out: i64&, d: i64) = bump_impl(out, d)

fn make_pt(x: i64, y: i64) -> Pt = Pt { x, y }

fn make_pt_default(x: i64) -> Pt = Pt { x, .. }

fn make_pt_from(x: i64, base: Pt) -> Pt = Pt { x, ..base }

fn make_pt_pos_default(x: i64) -> Pt = Pt { x, 5, .. }

fn try_nl_helper(ok: bool) -> i64, bool {
    if !ok { return 0, false }
    return 41, true
}

fn try_nl_caller(ok: bool) -> i64, bool {
    let v = try_nl_helper(ok)?
    return v + 1, true
}

fn tx_early_return(db: i64) {
    sqlite::tx(db) {
        sqlite::exec_ok(db, "INSERT INTO t VALUES (99, 'rolled_back');")
        return
    }
}

fn early_void(flag: bool, out: i64&) {
    if flag {
        return
    }
    out += 1
}

fn newline_guards(xs: const i64[:]) -> i64 {
    var acc: i64 = 0
    let a = 10
    _ = (acc + a)
    acc += a
    early_void(true, acc)
    var i: i64 = 0
    while i < xs.len {
        if xs[i] == 30 {
            break
        }
        acc += xs[i]
        i += 1
    }
    let multi = 1
        + 2
        + 3
    return acc + multi
}

fn canonical_type_eq(a: const i64[:], b: const i64[:], c: i64[4]&) -> i64 {
    return a.len + b.len + c[0]
}

fn has_str(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true }
    if hay.len < needle.len { return false }
    var i: i64 = 0
    while i + needle.len <= hay.len {
        if hay[i..i + needle.len] == needle { return true }
        i += 1
    }
    return false
}

fn main() {
    var exe: u8[>..] = []
    if arg_count() >= 2 { arg(1, exe) } else if !env("GOOSE_BIN", exe) { exe.append("build_win/goose.exe") }
    let exe_s: const u8[:] = exe[..]

    var r = test::begin(20261211)
    var tmp: u8[>..] = []
    assert(fs::make_temp_dir("goose_p27", tmp))

    // 1. 27B.2: const inference, single-expr fn (= value & = void), punning, bare `_ = expr`, newline guards
    var acc: i64 = 5
    bump(acc, sq(4))
    _ = sq(9)
    let p1 = make_pt(1, 2)
    let p2 = make_pt_default(3)
    let p3 = make_pt_from(9, p1)
    let p4 = make_pt_pos_default(4)
    let tv, tok = try_nl_caller(true)
    let tv0, tok0 = try_nl_caller(false)
    let ng = newline_guards(P27_NUMS[..])
    var arr4: i64[4] = [4, 5, 6, 7]
    let ceq = canonical_type_eq(P27_NUMS[..], arr4[..], arr4)
    test::check(r, "27b2_tier2_syntax_and_types",
                P27_MSG == "hello-tier2" && P27_NUMS.len == 4 && P27_WORDS[1] == "beta" &&
                acc == 21 && p1.x == 1 && p1.y == 2 && p1.z == 7 &&
                p2.x == 3 && p2.y == 0 && p2.z == 7 &&
                p3.x == 9 && p3.y == 2 && p3.z == 7 &&
                p4.x == 4 && p4.y == 5 && p4.z == 7 &&
                tv == 42 && tok && tv0 == 0 && !tok0 &&
                ng == 46 && ceq == 12,
                str("acc=", acc, " ng=", ng, " ceq=", ceq, " tv=", tv))

    // 2. 27B.1: #html @{ ... } + extensible html_append hook + json::write_obj + sqlite::exec_ok/tx
    var w: u8[>..] = []
    #html"""
<div>
@for i in 0..3 {
    @{ let doubled = (i + 1) * 2 }
<span>${TagVal { v: doubled }}</span>
}</div>
"""
    var jo: u8[>..] = []
    json::write_obj(jo, Pt { x: 11, y: 22, z: 33 })
    let db = sqlite::open(":memory:")
    assert(db != 0)
    sqlite::exec_ok(db, "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT) STRICT;")
    sqlite::tx(db) {
        sqlite::exec_ok(db, "INSERT INTO t VALUES (1, 'one');")
        sqlite::exec_ok(db, "INSERT INTO t VALUES (2, 'two');")
    }
    tx_early_return(db)
    let st = sqlite::prepare(db, "SELECT COUNT(*) FROM t")
    assert(sqlite::step(st) == 1)
    let row_cnt = sqlite::col_i64(st, 0)
    sqlite::stmt_reset(st)
    sqlite::close(db)
    test::check(r, "27b1_html_let_hook_json_sqlite_tx",
                w[..] == "<div>\n<span><b>2</b></span>\n<span><b>4</b></span>\n<span><b>6</b></span>\n</div>" &&
                jo[..] == "{\"x\":11,\"y\":22,\"z\":33}" && row_cnt == 2,
                str("html=[", w, "] json=[", jo, "] cnt=", row_cnt))

    // 3. 27A: --stats stage telemetry + Peak RSS
    var p_stat: u8[>..] = []
    fs::join(p_stat, tmp, "stat_prog.goose")
    assert(write_file(p_stat, "fn add(a: i64, b: i64) -> i64 = a + b\nfn main() { assert(add(2, 3) == 5) }\n"))
    var o_st: u8[>..] = []
    var e_st: u8[>..] = []
    let rc_st = proc::run_args([exe_s, "check", "--stats", "--no-z3", p_stat[..]], o_st, e_st)
    test::check(r, "27a_stats_stage_telemetry_and_rss",
                rc_st == 0 && has_str(e_st, "stages: parse=") && has_str(e_st, "tc=") && has_str(e_st, "rss="),
                str(o_st, " | ", e_st))

    // 4. 27A: --fast build + execute (exercises Linux TCC_OUTPUT_EXE in-process linking on WSL2/Linux)
    var p_bin: u8[>..] = []
    fs::join(p_bin, tmp, "fast_out")
    var o_fb: u8[>..] = []
    var e_fb: u8[>..] = []
    let rc_fb = proc::run_args([exe_s, "build", "--fast", "--no-z3", "--stats", p_stat[..], "-o", p_bin[..]], o_fb, e_fb)
    var o_run: u8[>..] = []
    var e_run: u8[>..] = []
    let p_bin_s: const u8[:] = p_bin[..]
    let rc_run = if rc_fb == 0 { proc::run_args([p_bin_s], o_run, e_run) } else { -1 }
    test::check(r, "27a_fast_build_and_link",
                rc_fb == 0 && rc_run == 0 &&
                (has_str(o_fb, "stages: parse=") || has_str(e_fb, "stages: parse=")) &&
                (has_str(o_fb, "link=") || has_str(e_fb, "link=")),
                str("rc_fb=", rc_fb, " rc_run=", rc_run, " | ", o_fb, " | ", e_fb))

    // 5. 27B.1: #platform web with linear WebRes + @!web::static_text (sim pass + compile-fail leak & double-consume)
    var p_web_ok: u8[>..] = []
    fs::join(p_web_ok, tmp, "web_tier1.goose")
    assert(write_file(p_web_ok, """
#platform web(db = false)
@!web::static_text("/ping", "pong")
@!web::static_route("GET", "/ok", "application/json", "{\"ok\":true}")
@!web::static_text("/bye", "bye", true)
@web::post("/echo") fn handle_echo(r: linear WebRes) = r.echo_body()
@web::get("/hi") fn handle_hi(r: linear WebRes) = r.text(200, "hi")
"""))
    var o_ws: u8[>..] = []
    var e_ws: u8[>..] = []
    let rc_ws = proc::run_args([exe_s, "sim", "--seed", "7", "--steps", "25", p_web_ok[..]], o_ws, e_ws)

    var p_web_leak: u8[>..] = []
    fs::join(p_web_leak, tmp, "web_leak.goose")
    assert(write_file(p_web_leak, """
#platform web(db = false)
@web::get("/leak") fn handle_leak(r: linear WebRes) {
    let _ = r.path()
}
"""))
    var o_wl: u8[>..] = []
    var e_wl: u8[>..] = []
    let rc_wl = proc::run_args([exe_s, "check", "--no-z3", p_web_leak[..]], o_wl, e_wl)

    var p_web_dbl: u8[>..] = []
    fs::join(p_web_dbl, tmp, "web_dbl.goose")
    assert(write_file(p_web_dbl, """
#platform web(db = false)
@web::get("/dbl") fn handle_dbl(r: linear WebRes) {
    r.text(200, "a")
    r.text(200, "b")
}
"""))
    var o_wd: u8[>..] = []
    var e_wd: u8[>..] = []
    let rc_wd = proc::run_args([exe_s, "check", "--no-z3", p_web_dbl[..]], o_wd, e_wd)

    test::check(r, "27b1_linear_webres_and_static_route",
                rc_ws == 0 && has_str(o_ws, "routes=5") &&
                rc_wl != 0 && (has_str(e_wl, "linear") || has_str(e_wl, "consumed")) &&
                rc_wd != 0 && (has_str(e_wd, "linear") || has_str(e_wd, "consumed")),
                str("sim=", o_ws, " leak=", e_wl, " dbl=", e_wd))

    // 6. 27B.2: goose format --check idempotency on semicolon-free code & Fourneau server
    var o_fmt: u8[>..] = []
    var e_fmt: u8[>..] = []
    let rc_fmt = proc::run_args([exe_s, "format", "--check", "bench/fourneau/server.goose"], o_fmt, e_fmt)
    var p_fmt: u8[>..] = []
    fs::join(p_fmt, tmp, "fmt_tier2.goose")
    assert(write_file(p_fmt, """
const MSG = "ok"
struct Pair { a: i64, b: i64 }
fn add(a: i64, b: i64) -> i64 = a + b
fn mk(a: i64, b: i64) -> Pair = Pair { a, b }
fn main() {
    let p = mk(1, 2)
    _ = add(p.a, p.b)
}
"""))
    var o_f1: u8[>..] = []
    var e_f1: u8[>..] = []
    let rc_f1 = proc::run_args([exe_s, "format", "--verify", p_fmt[..]], o_f1, e_f1)
    test::check(r, "27b2_formatter_semicolon_free_roundtrip",
                rc_fmt == 0 && rc_f1 == 0,
                str("fourneau=", rc_fmt, " ", e_fmt, " tier2=", rc_f1, " ", e_f1))

    _ = fs::remove_tree(tmp)
    let code = test::finish(r, "phase27_verify")
    if code != 0 { exit(code) }
}
