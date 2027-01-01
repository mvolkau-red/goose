// Phase 27C Verification Suite:
//   P1: Anonymous & target-typed structural records `.{ ... }` + inline `struct { ... }` type
//   P2: Typed/structural comptime `#expr` & standalone `#!expr` notes + `typename<T>` + `notes<T>()` + `pure fn` partials
//   P3: Newtype/tuple structs `struct T(U)` / `.0`, pattern `is` (explicit param types per §7.1 untyped params)
//   P4: Unified `stdlib/template.goose` (`$do { ... }` universal escape), `#template`, `#html`, Fourneau dogfood
import std, os, fs, proc, test, json, html, template;

struct Pt { x: i64, y: i64 }
struct Kr(i64);
struct Pair<A, B>(A, B);
struct TextBuf(u8[>..]);

enum Maybe { None, Some { v: i64 } }

pure fn origin() -> Pt = .{ x: 1, y: 2 }
pure fn sum3(a: i64, b: i64, c: i64) -> i64 = a + b + c
pure fn pick_len(a: const u8[:], b: const u8[:], bonus: i64 = 1) -> i64 = a.len + b.len + bonus
pure fn read_rec(r: struct { id: i64, name: const u8[:] }) -> i64 = r.id + r.name.len
pure fn unbox_anon<T>(r: struct { x: T }) -> T = r.x
pure fn unbox_anon2<T>(r: struct { x: T }) -> T = r.x
pure fn early_is(m: Maybe) -> i64 {
    if m is .Some(s) && s.v > 10 && s.v < 20 { return s.v }
    return 0
}

const TARGET_PTS: Pt[2] = [.{ x: 10, y: 20 }, .{ x: 30, y: 40 }]
const ANON_ITEMS = [.{ k: "a", v: 1 }, .{ k: "b", v: 2 }, .{ k: "c", v: 3 }]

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
    var r = test::begin(20261211)
    var exe: u8[>..] = []
    let a = args()
    if a.len > 1 { exe.append(a[1]) }
    else if !env("GOOSE_BIN", exe) || exe.len == 0 { exe.clear(); exe.append("build/goose") }
    let exe_s: const u8[:] = exe[..]
    var td: u8[>..] = []; let ok_td = temp_dir(td);
    assert(ok_td)
    var tmp: u8[>..] = []
    fs::join(tmp, td[..], str("goose_p27c_", pid())[..])
    let _ = fs::remove_tree(tmp[..])
    assert(fs::make_dirs(tmp[..]))

    // 1. P1: Target-typed `.{ ... }`, anonymous structural records, field punning, update, inline `struct { ... }`, json::write_obj
    let o = origin()
    let id:   i64         = 7
    let name: const u8[:] = "goose"
    let pun = .{ id, name }
    let r1: struct { id: i64, name: const u8[:] } = .{ id: 10, name: "hi" }
    let r2 = .{ id: 20, ..r1 }
    var anon_sum: i64 = 0
    for it in ANON_ITEMS { anon_sum += it.v + it.k.len }
    var jo: u8[>..] = []
    let jrec = .{ id: 99, slug: "hello", ok: true }
    json::encode(jo, jrec)
    test::check(r, "p1_structural_records_and_inline_struct_type",
                o.x == 1 && o.y == 2 &&
                TARGET_PTS[0].x == 10 && TARGET_PTS[1].y == 40 &&
                pun.id == 7 && pun.name == "goose" &&
                read_rec(pun) == 12 && read_rec(.{ id: 3, name: "ab" }) == 5 &&
                r2.id == 20 && r2.name == "hi" &&
                anon_sum == 9 &&
                jo[..] == "{\"id\":99,\"slug\":\"hello\",\"ok\":true}",
                str("jo=", jo, " anon_sum=", anon_sum))

    // 2. P3: Grouped params, newtype/tuple structs + `.0`/`.1` (fixed & non-fixed), pattern `is` + chained `&&` + `_` + early-return
    let kr = Kr(1250)
    let pr = Pair<i64, const u8[:]>(42, "ok")
    var tb_raw: u8[>..] = []
    tb_raw.append("dyn")
    let tb = TextBuf(copy(tb_raw))
    let m1: Maybe = Maybe.Some { v: 15 }
    let m0: Maybe = Maybe.None
    var got_v: i64 = 0
    if m1 is .Some(s) && s.v > 10 && s.v < 20 { got_v = s.v }
    let val_expr = if m1 is .Some(s) { s.v * 2 } else { -1 }
    let none_expr = if m0 is .Some(s) { s.v } else { -1 }
    let is_none = m0 is .None
    let is_some = m1 is .Some
    let is_wild = m1 is _
    var wild_hit: i64 = 0
    if m1 is _ { wild_hit = 1 }
    let is_rng = (5 as i64) is 1..10
    let a10: struct { buf: u8[4] } = .{ buf: [1, 2, 3, 4] }
    let a20: struct { buf: u8[2] } = .{ buf: [5, 6] }
    let is:  i64                   = 77
    let ub = unbox_anon(.{ x: 314 }) + unbox_anon2(.{ x: 1 })
    test::check(r, "p3_grouped_params_newtypes_and_pattern_is",
                sum3(10, 20, 30) == 60 && pick_len("hi", "bye") == 6 && pick_len("hi", "bye", 5) == 10 &&
                kr.0 == 1250 && pr.0 == 42 && pr.1 == "ok" && tb.0[..] == "dyn" &&
                got_v == 15 && early_is(m1) == 15 && early_is(m0) == 0 && val_expr == 30 && none_expr == -1 &&
                is_none && is_some && is_wild && wild_hit == 1 && is_rng && !(m0 is .Some) &&
                a10.buf.len == 4 && a20.buf.len == 2 && is == 77 && ub == 315,
                str("kr=", kr.0, " got_v=", got_v, " val=", val_expr, " ub=", ub))

    // 3. P2a: `typename<T>` compile-time type name query
    test::check(r, "p2a_typename_query",
                typename<i64> == "i64" && typename<Pt> == "Pt" && typename<const u8[:]> == "const u8[:]",
                str("t=", typename<Pt>))

    // 4. P2b: Typed `#expr`, standalone `#!expr` (incl. EOF), same-file `pure fn` partials, structural `#.{ ... }` & computed `#limit(64 * 1024)`
    var p_notes: u8[>..] = []
    fs::join(p_notes, tmp, "typed_notes.goose")
    assert(write_file(p_notes, """
#platform web(db = false)
pure fn api_v1(p: const u8[:]) -> web::Route = web::get(p)

#!web::static_text("/ping", "pong")
#api_v1("/v1/hello") fn handle_v1(r: linear WebRes) = r.text(200, "v1")
#web::post("/echo") fn handle_echo(r: linear WebRes) = r.echo_body()
#!web::static_text("/eof_route", "eof", true)
"""))
    var o_nt: u8[>..] = []
    var e_nt: u8[>..] = []
    let rc_nt = proc::run_args([exe_s, "sim", "--seed", "9", "--steps", "30", p_notes[..]], o_nt, e_nt)

    // Structural `#.{ ... }` & computed `#limit(64 * 1024)` read in `#insert #run` via `decl_note_vals` / `decl_note_fields`.
    var p_struct_note: u8[>..] = []
    fs::join(p_struct_note, tmp, "struct_note_gen.goose")
    assert(write_file(p_struct_note, """
import std, comptime;
fn gen_note_consts() {
    let pool = decl_pool();
    let vals = decl_note_vals();
    let flds = decl_note_fields();
    var cache_s: i64 = 0;
    var lim: i64 = 0;
    var tag_len: i64 = 0;
    for nv in vals {
        let nm = decl_str(pool, nv.name);
        if nm == "limit" { lim = nv.ival; }
        else if nv.kind == NT_STRUCT {
            cache_s = note_field_i64(pool, flds, nv, "cache_s", 0);
            tag_len = note_field_str(pool, flds, nv, "tag", "").len;
        }
    }
    emit(str("const GEN_CACHE_S: i64 = ", cache_s, ";\n"));
    emit(str("const GEN_LIMIT: i64 = ", lim, ";\n"));
    emit(str("const GEN_TAG_LEN: i64 = ", tag_len, ";\n"));
}
"""))
    var p_sn_main: u8[>..] = []
    fs::join(p_sn_main, tmp, "struct_note_main.goose")
    assert(write_file(p_sn_main, """
import std;
#import .struct_note_gen;

#.{ cache_s: 45, tag: "edge" }
#limit(64 * 1024)
struct Req { x: i64 }

#insert #run gen_note_consts();

fn main() {
    assert(GEN_CACHE_S == 45);
    assert(GEN_LIMIT == 65536);
    assert(GEN_TAG_LEN == 4);
    print("SN_OK");
}
"""))
    var o_sn: u8[>..] = []
    var e_sn: u8[>..] = []
    let rc_sn = proc::run_args([exe_s, "run", "--no-z3", p_sn_main[..]], o_sn, e_sn)
    test::check(r, "p2b_typed_standalone_partial_and_structural_notes",
                rc_nt == 0 && has_str(o_nt, "routes=4") &&
                rc_sn == 0 && has_str(o_sn, "SN_OK"),
                str("nt_rc=", rc_nt, " ", o_nt, " | ", e_nt, " || sn_rc=", rc_sn, " ", o_sn, " | ", e_sn))

    // 5. P4: Unified `stdlib/template.goose` (`#template` + `#html` with universal `$do { ... }` escape, comments, inline spacing, literal `$100` & `@if`)
    var tw: u8[>..] = []
    {
        let w .= tw
        #template"""
Items:$for i in 0..3 {
    $do { // } don't confuse brace scanner
       let sq = (i + 1) * (i + 1);
       let lbl = if sq > 4 { "big" } else { "sm" } }
 [${lbl}:${sq}]
}
"""
    }
    var hw: u8[>..] = []
    {
        let w .= hw
        #html"""
<ul>$for i in 0..2 {
    $do { let txt = if i == 0 { "a & b" } else { "<c>" } }
<li>${txt}</li>}</ul>Hello $do { let z = 1 }
    $do { let q = 2 }world @if literal $$100
"""
    }
    test::check(r, "p4_unified_template_and_html_code_escape",
                tw[..] == "Items: [sm:1]\n [sm:4]\n [big:9]\n" &&
                hw[..] == "<ul><li>a &amp; b</li><li>&lt;c&gt;</li></ul>Hello \n    world @if literal $100",
                str("tw=[", tw, "] hw=[", hw, "]"))

    // 6. Formatter idempotency across all P1-P3 syntax (incl. compact `#.{x:1}` reformatting) + Fourneau server + bad-route compile-fail
    var p_fmt: u8[>..] = []
    fs::join(p_fmt, tmp, "fmt_p27c.goose")
    assert(write_file(p_fmt, """
struct Kr(i64)
enum Opt { None, Some { v: i64 } }
pure fn add2(a: i64, b: i64) -> i64 = a + b
#!web::static_text("/hi", "ok")
#.{x:1,y:2}
fn check_it(x: Opt) -> i64 {
    let p = .{ a: 1, b: 2 }
    if x is .Some(s) && s.v > 0 { return Kr(s.v).0 + p.a }
    return add2(p.a, p.b)
}
"""))
    var p_bad_rt: u8[>..] = []
    fs::join(p_bad_rt, tmp, "bad_rt.goose")
    assert(write_file(p_bad_rt, """
#platform web(db = false)
#!web::static_route("GET", "/bad\r\nX: 1", "text/plain", "nope")
"""))
    var o_br: u8[>..] = []
    var e_br: u8[>..] = []
    let rc_br = proc::run_args([exe_s, "check", "--no-z3", p_bad_rt[..]], o_br, e_br)
    var o_f1: u8[>..] = []
    var e_f1: u8[>..] = []
    let rc_f1 = proc::run_args([exe_s, "format", p_fmt[..]], o_f1, e_f1)
    var o_f2: u8[>..] = []
    var e_f2: u8[>..] = []
    let rc_f2 = proc::run_args([exe_s, "format", "--check", p_fmt[..]], o_f2, e_f2)
    var o_f3: u8[>..] = []
    var e_f3: u8[>..] = []
    let rc_f3 = proc::run_args([exe_s, "format", "--check", "bench/fourneau/server.goose"], o_f3, e_f3)
    var ftxt: u8[>..] = []
    let _ = read_file(p_fmt[..], ftxt)
    test::check(r, "p1_p3_format_idempotency_and_spacing",
                rc_f1 == 0 && rc_f2 == 0 && rc_f3 == 0 && rc_br != 0 &&
                has_str(ftxt, "#!web::static_text") && has_str(ftxt, "#.{ x: 1, y: 2 }") && has_str(ftxt, "if x is .Some(s)"),
                str("f1=", rc_f1, " f2=", rc_f2, " f3=", rc_f3, " br=", rc_br, " ftxt=[", ftxt, "] ", e_f1, e_f2, e_f3))

    let _ = fs::remove_tree(tmp[..])
    let code = test::finish(r, "phase27c_verify")
    if code != 0 { exit(code) }
}
