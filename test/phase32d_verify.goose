// Phase 32D Verification Suite: Unified Zero-Overhead Pattern Matching Core,
// O(1) StrPat Prefix-Trie + `gs_pm_le64`, Multi-Scrutinee `match`, 6-Site Irrefutable Destructuring,
// Multi-Arg Case Functions, `#extract`, `#bits`, and Jai-style `#match_expansion`.
import std, os, fs, proc, test, http;

struct Point { x: i64 = 0, y: i64 = 0 }
struct Kr(i64);
struct Date { y: i64 = 0, m: i64 = 0, d: i64 = 0 }
struct User { id: i64 = 0, active: bool = false, role: i64 = 0 }
struct RectBox { origin: Point, size: i64[2] }

enum OptUser { None, Some { u: User } }
enum Method { GET, POST, HEAD, DELETE }
struct Req { method: Method = Method.GET, path: const u8[:] = "", auth: OptUser = OptUser.None }

enum Shape {
    Dot,
    Circle { r: i64 },
    Rect { origin: Point, size: i64[2] },
}

enum Tok {
    Num { v: i64 },
    Str { len: i64 },
}

struct RespToken { code: i64 = 0 }
trusted fn make_resp(code: i64) -> linear RespToken { return RespToken { code: code }; }
trusted fn finish_resp(r: linear RespToken, code: i64) -> i64 {
    let _ = r.code;
    return code;
}

// ---- Test 1 helpers: O(1) StrPat trie + typed captures + ranges ----

pure fn route_str(p: const u8[:]) -> i64 {
    return match p {
        "/health" => 1,
        "/users" => 2,
        "/articles" => 3,
        "/lots" => 4,
        "/ping" => 5,
        "/pong" => 6,
        "/meta" => 7,
        "/data" => 8,
        "/lots/${id: i64}/bid" => 1000 + id,
        "/ports/${port: 1024..=65535}" => 20000 + port,
        "/flag/${ok: bool}" => if ok { 30001 } else { 30000 },
        "/skip/${_}/tail/${k}" => 40000 + k.len,
        "/legacy/{slug}" => 50000 + slug.len,
        "/esc/$$ok" => 60000,
        _ => -1,
    };
}

// ---- Test 2 helpers: Multi-scrutinee `match` (incl. O(1) Enum+StrPat & linear resource) ----

fn route_req(m: Method, path: const u8[:], tok: linear RespToken) -> i64 {
    return match m, path {
        .GET, "/health" => finish_resp(tok, 200),
        .GET | .HEAD, "/ping" => finish_resp(tok, 204),
        .GET, "/lots/${id: i64}" => finish_resp(tok, 1000 + id),
        .POST, "/lots/${id: i64}/bid" => finish_resp(tok, 2000 + id),
        .DELETE, "/lots/${id: i64}" => finish_resp(tok, 3000 + id),
        _, _ => finish_resp(tok, 404),
    };
}

pure fn match_in_loop(xs: const i64[:], flag: bool) -> i64 {
    var acc: i64 = 0;
    var i:   i64 = 0;
    while i < xs.len {
        let v = xs[i];
        i += 1;
        // User `break` inside lowered multi-scrutinee match arm must exit the `while`, NOT `pm_block`!
        let add = match v, flag {
            99, true => { break; },
            0..=10, true => v * 2,
            _, _ => v,
        };
        acc += add;
    }
    return acc;
}

// ---- Test 3 helpers: Recursive composition (string -> struct/slice, struct/slice -> string/range) ----

pure fn parse_date(s: const u8[:]) -> Date, bool {
    // Expects "YYYY-MM-DD"
    match s {
        "${y: i64}-${m: i64}-${d: i64}" => { return Date { y: y, m: m, d: d }, true; },
        _ => { return Date { .. }, false; },
    };
}

fn split_slash(s: const u8[:]) -> (const u8[:])[>..] {
    var parts: (const u8[:])[>..] = [];
    var p:     i64                = 0;
    while p <= s.len {
        let hit = find_byte(s[p..], '/');
        if hit < 0 {
            parts.push(s[p..]);
            break;
        }
        parts.push(s[p..p + hit]);
        p += hit + 1;
    }
    return parts;
}

fn match_deep_path(path: const u8[:]) -> i64 {
    return match path {
        "/events/${Date { y: 2026, m, d }: parse_date}" => m * 100 + d,
        "/files/${[dir, ..rest]: split_slash}" if dir == "docs" => 700 + rest.len,
        "/lots/${id: 1..=100}/bid" => 8000 + id,
        _ => -1,
    };
}

pure fn match_deep_req(r: Req) -> i64 {
    return match r {
        Req { method: .POST, path: "/lots/${id: i64}/bid", auth: .Some(OptUser_u) } => {
            match OptUser_u {
                .{ u: User { id: uid, active: true, .. } } => id * 100 + uid,
                _ => -2,
            }
        },
        _ => -1,
    };
}

pure fn match_cli(argv: const (const u8[:])[:]) -> i64 {
    return match argv {
        ["--bind", "${host}:${port: 1024..=65535}", ..rest] => port * 10 + host.len + rest.len,
        ["-o", out, ..rest] => 9000 + out.len + rest.len,
        [..head, last] if last == "--help" => 5000 + head.len,
        [] => 0,
        _ => -1,
    };
}

// ---- Test 4 helpers: 6-site irrefutable destructuring & multi-arg Case Functions ----

pure fn area(Shape.Dot) -> i64 = 0;
pure fn area(Shape.Circle { r }) -> i64 requires r >= 0 = r * r * 3;
pure fn area(Shape.Rect { origin: Point { x, y }, size: [w, h] }) -> i64 = w * h + x + y;

pure fn dist_pt(Point { x, y }) -> i64 = x + y;
pure fn unwrap_kr(Kr(v)) -> i64 = v;

// Multi-arg (2D) Case-Function dispatch (2x2 = 4 cases -> flat O(1) switch)!
pure fn combine_tok(a: Tok.Num, b: Tok.Num) -> i64 = a.v + b.v;
pure fn combine_tok(a: Tok.Num, b: Tok.Str) -> i64 = a.v * 10 + b.len;
pure fn combine_tok(a: Tok.Str, b: Tok.Num) -> i64 = a.len * 100 + b.v;
pure fn combine_tok(a: Tok.Str, b: Tok.Str) -> i64 = a.len + b.len + 1000;

fn apply_pt<F>(p: Point) -> i64 { return F(p); }
fn apply_arr<F>(a: i64[2]) -> i64 { return F(a); }

// ---- Test 5 helpers: `#extract` & `#bits` ----

#extract
pure fn divmod_pos(x: i64) -> i64, i64, bool {
    if x <= 0 { return 0, 0, false; }
    return x / 10, x % 10, true;
}

pure fn test_extract(x: i64) -> i64 {
    return match x {
        divmod_pos(q, r) => q * 100 + r,
        _ => -1,
    };
}

pure fn parse_frame(buf: const u8[:]) -> i64 {
    return match buf {
        #bits(ver: u4, kind: u4, len: u16be, body: bytes(len) is "/rpc/${op}", ..rest) =>
            (ver as i64) * 10000 + (kind as i64) * 1000 + op.len * 10 + rest.len,
        #bits(magic: u32le == 0x4746574C, flags: u8, seq: u64le) =>
            (flags as i64) * 1000 + (seq as! i64),
        _ => -1,
    };
}

// ---- Test 7 helpers: Round 1 & Round 2 audit regression coverage ----

const ZERO: i64 = 0;

pure fn test_strpat_edge(s: const u8[:]) -> u64 {
    return match s {
        "/u64/${v: u64}" => v,
        "/u8/${v: u8}" => (v as u64) + 1000,
        "/small/${v: 0..=5}" => (v as! u64) + 100,
        "/g/${x}" if str(x, "!") == "ok!" => 777,
        "${all}" if all.len == 0 => 555,
        _ => 0,
    };
}

pure fn test_r2_is_const_shadow(opt: OptUser, p: Point, m: Method, path: const u8[:]) -> i64 {
    let is_none = if opt is .None { 1 } else { 0 };
    let is_qnone = opt is OptUser.None;
    let c_hit = match p {
        Point { x: ZERO, y: ZERO } => 10,
        _ => 0,
    };
    let sh_hit = match m, path {
        .GET, "/a" => 100,
        _, "/a" => 200,
        _, _ => 300,
    };
    return is_none + (if is_qnone { 2 } else { 0 }) + c_hit + sh_hit;
}

pure fn test_r2_bits_or(buf: const u8[:]) -> i64 {
    return match buf {
        #bits(len: u8, body: bytes(len) is "a" | "bb", tag: u16be) => (body.len) * 10000 + tag,
        _ => -1,
    };
}

pure fn test_r2_gen_destr<T>(Point { x, y }, _tag: T) -> i64 = x * 100 + y;

pure fn test_r3_regress(opt: OptUser, s: const u8[:], flag: bool&) -> i64 {
    let u = if opt is None { 1 } else { 0 };
    let esc = match s {
        "/$${id}" => 10,
        _ => 0,
    };
    let rb = RectBox { origin: Point { x: 1, y: 2 }, size: [3, 4] };
    let rv = match (RectBox { origin: rb.origin, size: [5, 6] }).size {
        [a, b] => a * 10 + b,
    };
    let bf = match flag {
        true => 100,
        false => 200,
    };
    return u + esc + rv + bf;
}

pure fn test_r3_contract(Point { x, y }) -> i64
    requires x >= 0
    ensures result >= y
{
    return x + y;
}

pure fn test_arm_scope_and_or(p: Point) -> i64 {
    let x: i64 = 100;
    let r1 = match p {
        Point { x, y: 99 } => x,
        Point { x, y: 1 } | Point { x, y: 2 } => x + 10,
        _ => x,
    };
    return r1;
}

pure fn test_guard_struct(p: Point) -> i64 {
    guard p is Point { x, y } else { return -1; }
    return x * 10 + y;
}

pure fn test_bits_after_bytes(buf: const u8[:]) -> i64 {
    return match buf {
        #bits(len: u8, body: bytes(len), tag: u16be) => (body.len) * 10000 + tag,
        _ => -1,
    };
}

enum VNode {
    Leaf { v: i64 },
    Tag { data: u8[] },
}

pure fn combine_vref(a: VNode.Leaf&, b: VNode.Leaf&) -> i64 = a.v + b.v;
pure fn combine_vref(a: VNode.Leaf&, b: VNode.Tag&) -> i64 = a.v + b.data.len;
pure fn combine_vref(a: VNode.Tag&, b: VNode.Leaf&) -> i64 = a.data.len * 10 + b.v;
pure fn combine_vref(a: VNode.Tag&, b: VNode.Tag&) -> i64 = a.data.len + b.data.len + 100;

// ---- Test 6 helper: Jai-style `#match_expansion` tested via `#import` subprocess in main() ----

fn main() {
    var t = test::begin(20261217);

    // 1. O(1) StrPat trie + typed captures + ranges + `http::mime_for_ext` dogfood
    let s1_ok = route_str("/health") == 1 && route_str("/users") == 2 && route_str("/articles") == 3
        && route_str("/lots") == 4 && route_str("/ping") == 5 && route_str("/pong") == 6
        && route_str("/meta") == 7 && route_str("/data") == 8
        && route_str("/lots/42/bid") == 1042 && route_str("/lots/abc/bid") == -1
        && route_str("/ports/8080") == 28080 && route_str("/ports/80") == -1
        && route_str("/flag/true") == 30001 && route_str("/flag/false") == 30000 && route_str("/flag/yes") == -1
        && route_str("/skip/anything/tail/xyz") == 40003
        && route_str("/legacy/hello") == 50005
        && route_str("/esc/$ok") == 60000
        && route_str("/nope") == -1
        && http::mime_for_ext(".HTML") == "text/html; charset=utf-8"
        && http::mime_for_ext("wasm") == "application/wasm"
        && http::mime_for_ext("bin") == "application/octet-stream";
    test::check(t, "1_o1_strpat_trie_typed_caps_and_mime_dogfood", s1_ok);

    // 2. Multi-scrutinee `match` (O(1) Enum+StrPat + linear RespToken + user `break` inside lowered match)
    let r200 = route_req(Method.GET, "/health", make_resp(1));
    let r204a = route_req(Method.GET, "/ping", make_resp(2));
    let r204b = route_req(Method.HEAD, "/ping", make_resp(3));
    let r1007 = route_req(Method.GET, "/lots/7", make_resp(4));
    let r2009 = route_req(Method.POST, "/lots/9/bid", make_resp(5));
    let r3005 = route_req(Method.DELETE, "/lots/5", make_resp(6));
    let r404 = route_req(Method.POST, "/health", make_resp(7));
    let arr_l: i64[5] = [3, 5, 99, 100, 200];
    let loop_brk = match_in_loop(arr_l[..], true); // 6 + 10 = 16 (breaks on 99!)
    test::check(t, "2_multi_scrutinee_enum_strpat_linear_and_loop_break",
        r200 == 200 && r204a == 204 && r204b == 204 && r1007 == 1007
        && r2009 == 2009 && r3005 == 3005 && r404 == 404 && loop_brk == 16);

    // 3. Recursive composition (`StrPat` -> struct/slice/range, struct/slice -> `StrPat`/enum/range, `is`)
    let dp1 = match_deep_path("/events/2026-12-14");
    let dp2 = match_deep_path("/events/2025-12-14");
    let dp3 = match_deep_path("/files/docs/a/b");
    let dp4 = match_deep_path("/lots/50/bid");
    let dp5 = match_deep_path("/lots/500/bid");
    let dr1 = match_deep_req(Req {
        method: Method.POST, path: "/lots/7/bid",
        auth:   OptUser.Some { u: User { id: 33, active: true, role: 1 } },
    });
    let dr2 = match_deep_req(Req {
        method: Method.POST, path: "/lots/7/bid",
        auth:   OptUser.Some { u: User { id: 33, active: false, role: 1 } },
    });
    let cli1: (const u8[:])[4] = ["--bind", "127.0.0.1:8080", "-v", "-q"];
    let cli2: (const u8[:])[3] = ["-o", "out.bin", "in.go"];
    let cli3: (const u8[:])[3] = ["cmd", "sub", "--help"];
    let c1 = match_cli(cli1[..]); // 8080*10 + 9 + 2 = 80811
    let c2 = match_cli(cli2[..]); // 9000 + 7 + 1 = 9008
    let c3 = match_cli(cli3[..]); // 5000 + 2 = 5002
    var is_ok = false;
    let p_is = Point { x: 7, y: 11 };
    if p_is is Point { x, y } && x + y == 18 { is_ok = true; }
    var is_sl = false;
    if cli2[..] is ["-o", fname, ..tail] && fname == "out.bin" && tail.len == 1 { is_sl = true; }
    test::check(t, "3_recursive_composition_struct_slice_strpat_and_is",
        dp1 == 1214 && dp2 == -1 && dp3 == 702 && dp4 == 8050 && dp5 == -1
        && dr1 == 733 && dr2 == -2 && c1 == 80811 && c2 == 9008 && c3 == 5002 && is_ok && is_sl);

    // 4. 6-site irrefutable destructuring + Case-Function headers + 2D multi-arg Case Functions
    var p4 = Point { x: 3, y: 4 };
    let Point { x: px, y: py } = p4;
    let .{ id: rid, slug: rslug } = .{ id: 9, slug: "hi" };
    let Kr(cents) = Kr(250);
    let [lo, hi] = [10, 20];
    let RectBox { origin: Point { x: rx, y: ry }, size: [rw, rh] } = RectBox {
        origin: Point { x: 1, y: 2 }, size: [5, 6],
    };
    let Point { x: rx_ref, .. } .= p4;
    rx_ref += 10; // mutates p4.x -> 13!
    var pts:     Point[2] = [Point { x: 1, y: 2 }, Point { x: 3, y: 4 }];
    var for_sum: i64      = 0;
    for Point { x, y }, idx in pts { for_sum += x + y + idx; } // (1+2+0) + (3+4+1) = 11
    for &Point { x, .. } in pts { x += 10; }
    let a0 = area(Shape.Dot);
    let a1 = area(Shape.Circle { r: 4 });
    let a2 = area(Shape.Rect { origin: Point { x: 1, y: 2 }, size: [3, 4] });
    let cl1 = apply_pt(Point { x: 2, y: 5 }) { Point { x, y } => x * 10 + y };
    let cl2 = apply_arr([3, 7]) { [a, b] => a * b };
    let t_num = Tok.Num { v: 4 };
    let t_str = Tok.Str { len: 6 };
    let m2d = combine_tok(t_num, t_num) == 8 && combine_tok(t_num, t_str) == 46
        && combine_tok(t_str, t_num) == 604 && combine_tok(t_str, t_str) == 1012;
    test::check(t, "4_six_site_destructuring_and_multi_arg_case_fns",
        px == 3 && py == 4 && rid == 9 && rslug == "hi" && cents == 250 && lo == 10 && hi == 20
        && rx == 1 && ry == 2 && rw == 5 && rh == 6 && p4.x == 13
        && for_sum == 11 && pts[0].x == 11 && pts[1].x == 13
        && a0 == 0 && a1 == 48 && a2 == 15 && dist_pt(Point { x: 6, y: 7 }) == 13 && unwrap_kr(Kr(88)) == 88
        && cl1 == 25 && cl2 == 21 && m2d);

    // 5. `#extract`, `#bits`, and Jai-style `#match_expansion`
    let ex_ok = test_extract(37) == 307 && test_extract(-5) == -1;
    // Frame 1: ver=2, kind=5 -> 0x25, len=8 (u16be: 0x00, 0x08), "/rpc/put", tail="XY"
    let f1: u8[13] = [0x25, 0x00, 0x08, '/', 'r', 'p', 'c', '/', 'p', 'u', 't', 'X', 'Y'];
    // Frame 2: magic=0x4746574C LE ("LWFG"), flags=3, seq=42 LE
    let f2:    u8[13] = [0x4C, 0x57, 0x46, 0x47, 0x03, 42, 0, 0, 0, 0, 0, 0, 0];
    let f_bad: u8[2]  = [0x01, 0x02];
    let bits_ok = parse_frame(f1[..]) == 25032 && parse_frame(f2[..]) == 3042 && parse_frame(f_bad[..]) == -1;

    var exe: u8[>..] = [];
    let av = args();
    if av.len > 1 { exe.append(av[1]); }
    else if !env("GOOSE_BIN", exe) || exe.len == 0 { exe.clear(); exe.append("build/goose"); }
    let exe_s: const u8[:] = exe[..];
    let root = str(".work/p32d_verify_tmp");
    let _ = make_dir(".work");
    let _ = fs::remove_tree(root[..]);
    let _ = make_dir(root[..]);

    let mexp_gen = str(root[..], "/mexp_gen.goose");
    let _ = write_file(mexp_gen[..], """
import std, comptime;
fn expand_range_dispatch(sc: const u8[:], pats: (const u8[:])[:]) {
    var out: u8[>..] = [];
    out.append("block {\n");
    for p, idx in pats {
        if p == "_" {
            format(out, "    break #body(", idx, ");\n");
        } else {
            format(out, "    if (", sc, ") == ", p, " { break #body(", idx, "); }\n");
        }
    }
    out.append("}\n");
    emit(out[..]);
}
""");
    let mexp_main = str(root[..], "/mexp_main.goose");
    let _ = write_file(mexp_main[..], """
import std;
#import .mexp_gen;
fn run_mexp(code: i64, mult: i64) -> i64 {
    return match #expand_range_dispatch(code) {
        10 => 100 * mult,
        20 => { return 999 + mult; },
        _  => -1,
    };
}
fn main() {
    assert(run_mexp(10, 7) == 700);
    assert(run_mexp(20, 7) == 1006);
    assert(run_mexp(99, 7) == -1);
    print("MEXP_OK");
}
""");
    let r_mexp = proc::run([exe_s, "run", "--no-z3", mexp_main[..]]);
    let me_ok = r_mexp.code == 0 && find_bytes(r_mexp.out[..], "MEXP_OK") >= 0;
    if !me_ok { print("mexp debug code=", r_mexp.code, " out=", r_mexp.out[..], " err=", r_mexp.err[..]); }
    test::check(t, "5_extract_bits_and_match_expansion", ex_ok && bits_ok && me_ok);

    // 6. Negative & warning compile checks (refutable `let`, shadowed StrPat warning, format roundtrip)

    let bad_let = str(root[..], "/bad_let.goose");
    let _ = write_file(bad_let[..], "fn f(xs: const i64[:]) -> i64 { let [a, b] = xs; return a + b; }\nfn main() { let _ = f([1, 2][..]); }\n");
    let r_bad_let = proc::run([exe_s, "check", bad_let[..]]);

    let sh_warn = str(root[..], "/sh_warn.goose");
    let _ = write_file(sh_warn[..], "fn f(s: const u8[:]) -> i64 { return match s { \"/lots/$${id}\" => id.len, \"/lots/new\" => 1, _ => 0 }; }\nfn main() { let _ = f(\"/lots/new\"); }\n");
    let r_warn = proc::run([exe_s, "check", sh_warn[..]]);

    let bad_dup = str(root[..], "/bad_dup.goose");
    let _ = write_file(bad_dup[..], "struct P { x: i64, y: i64 }\nfn f(p: P) -> i64 { return match p { P { x, y: x } => x, _ => 0 }; }\nfn main() { let _ = f(P { x: 1, y: 2 }); }\n");
    let r_dup = proc::run([exe_s, "check", bad_dup[..]]);

    let r_fmt = proc::run([exe_s, "format", "--verify", "test/phase32d_verify.goose"]);
    let neg_ok = r_bad_let.code != 0 && find_bytes(r_bad_let.err[..], "dynamic slice") >= 0
        && r_warn.code == 0 && find_bytes(r_warn.err[..], "shadowed") >= 0
        && r_dup.code != 0 && find_bytes(r_dup.err[..], "duplicate") >= 0
        && r_fmt.code == 0;
    if !neg_ok {
        print("neg debug bad_let=", r_bad_let.code, " ", r_bad_let.err[..],
              " warn=", r_warn.code, " ", r_warn.err[..], " dup=", r_dup.code, " ", r_dup.err[..],
              " fmt=", r_fmt.code, " ", r_fmt.err[..]);
    }
    test::check(t, "6_negative_guards_shadow_warn_and_format_verify", neg_ok);

    // 7. Round 1 & Round 2 audit regressions: u64 > INT64_MAX, u8/i64 ranges, empty slice, stack-alloc guard,
    //    failed-arm scope isolation, RP_OR body cloning, guard/if struct & qualified `is`, #bits after bytes + RP_OR,
    //    const global in struct pat, Enum+Str wildcard shadowing, `for Point { &x, y }`, generic FnDecl pat cloning, varmode 2D Case Fn.
    var empty_buf: u8[>..] = [];
    let big_u64: u64 = 10000000000000000000;
    let e_u64 = test_strpat_edge("/u64/10000000000000000000") == big_u64
        && test_strpat_edge("/u8/255") == 1255 && test_strpat_edge("/u8/256") == 0;
    let e_rng = test_strpat_edge("/small/5") == 105 && test_strpat_edge("/small/9") == 0;
    let e_grd = test_strpat_edge("/g/ok") == 777 && test_strpat_edge("/g/no") == 0;
    let e_emp = test_strpat_edge(empty_buf[..]) == 555;
    let e_scp = test_arm_scope_and_or(Point { x: 7, y: 5 }) == 100
        && test_arm_scope_and_or(Point { x: 7, y: 1 }) == 17
        && test_arm_scope_and_or(Point { x: 7, y: 2 }) == 17
        && test_arm_scope_and_or(Point { x: 7, y: 99 }) == 7;
    let e_gs = test_guard_struct(Point { x: 4, y: 9 }) == 49;
    let b_ok:    u8[5] = [2, 'a', 'b', 0x01, 0x02];
    let b_trail: u8[6] = [2, 'a', 'b', 0x01, 0x02, 0xFF];
    let b_or1:   u8[4] = [1, 'a', 0x00, 0x07];
    let b_or2:   u8[5] = [2, 'b', 'b', 0x00, 0x09];
    let e_bits = test_bits_after_bytes(b_ok[..]) == 20258 && test_bits_after_bytes(b_trail[..]) == -1
        && test_r2_bits_or(b_or1[..]) == 10007 && test_r2_bits_or(b_or2[..]) == 20009;
    let e_r2 = test_r2_is_const_shadow(OptUser.None, Point { x: 0, y: 0 }, Method.GET, "/a") == 113
        && test_r2_is_const_shadow(OptUser.None, Point { x: 1, y: 0 }, Method.POST, "/a") == 203
        && test_r2_is_const_shadow(OptUser.None, Point { x: 1, y: 0 }, Method.POST, "/b") == 303
        && test_r2_gen_destr(Point { x: 5, y: 9 }, true) == 509
        && test_r2_gen_destr(Point { x: 3, y: 4 }, 123) == 304;
    var r2_pts: Point[2] = [Point { x: 1, y: 10 }, Point { x: 2, y: 20 }];
    for Point { &x, y } in r2_pts { x += y; }
    let e_for_ref = r2_pts[0].x == 11 && r2_pts[1].x == 22;
    var r3_flag = true;
    let e_r3 = test_r3_regress(OptUser.None, "/$${id}", r3_flag) == 167
        && test_r3_regress(OptUser.None, "/$foo", r3_flag) == 157
        && test_r3_contract(Point { x: 3, y: 7 }) == 10;
    let cf_k: i64 = 40;
    let Point { x: cfx, y: cfy } = Point { x: cf_k, y: 2 };
    let e_cf = (match cfx, cfy { 40, 2 => cf_k + 2, _, _ => 0 }) == 42;
    let vn1: VNode.. = VNode.Leaf { v: 6 };
    let vn2: VNode.. = VNode.Tag { data: ['x', 'y', 'z'] };
    let e_vr = combine_vref(vn1, vn1) == 12 && combine_vref(vn1, vn2) == 9
        && combine_vref(vn2, vn1) == 36 && combine_vref(vn2, vn2) == 106;
    test::check(t, "7_audit_edge_cases_u64_scope_or_bits_and_varmode_2d",
        e_u64 && e_rng && e_grd && e_emp && e_scp && e_gs && e_bits && e_r2 && e_for_ref && e_r3 && e_cf && e_vr);

    let _ = fs::remove_tree(root[..]);
    exit(test::finish(t, "phase32d_verify"));
}
