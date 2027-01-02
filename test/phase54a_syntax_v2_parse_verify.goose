// Phase 54A (`54A-SYNTAX-V2-PARSE-RESOLVE`) Verification Suite:
//   T1. Prelude `str` (`const u8[:]`) & `buf` (`u8[>..]`) types + fail-closed shadowing by
//       param names (`fn f(str: i64)`), user `struct str` / `type buf`, & generic `<str>`.
//   T2. `ResolveTypeNames` machine-applicable `ActionFix` suggestions in `--diagnostics json`
//       (foreign aliases `string`/`int`/`double`/`boolean`, typo `Poit`->`Point`, tie suppression).
//   T3. `fn f(x: i64) = expr` inferred return + void `fn = expr` + newline-terminated `match` arms.
//   T4. `goose format --strip-semis` AST-verified semicolon strip: removes safe line-ending `;`,
//       keeps `;` before `(`, `[`, `{`, `-`, `&`, `is`, `upto`, `par\nfor`, `[0; 4]`, same-line `;`,
//       & last expr before `}`; default `goose format` preserves `;` (`test/format.py` non-regression).
//   T5. `HasDefault` fail-closed guards: rejects `sealed struct ... invariant` (`default<Pos>()`,
//       `Wrap { .. }`, `var g: Pos;`, `default<Pos[2]>()`) even inside its declaring file, rejects
//       non-emptyable `linear`, while allowing explicit `Pos { x: 5 }`, `default<linear Tok?>()`,
//       and `root struct` / growable linear arrays.
import std, os, fs, proc, json, test;

fn get_goose_bin() -> u8[>..] {
    var p: u8[>..] = [];
    if env("GOOSE_BIN", p) && p.len > 0 { return p; }
    p.clear();
    resolve_goose_bin(p);
    return p;
}

fn run_g(gbin: const u8[:], args: (const u8[:])[:], out_all: u8[>..]&) -> i64 {
    out_all.clear();
    var av: (const u8[:])[>..] = [];
    av.push(gbin);
    for a in args { av.push(a); }
    let r = proc::run(av[..]);
    out_all.append(r.out[..]);
    out_all.append(r.err[..]);
    return r.code;
}

fn main() {
    var st = test::begin();
    let gbin = get_goose_bin();
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let root = str(td[..], "/gfork_54a_sv2p_", pid(), "_", clock_ns());
    assert(fs::make_dirs(root[..]));
    defer { let _ = fs::remove_tree(root[..]); }

    // ---- T1: Prelude `str`/`buf` + shadowing + fail-closed invalid forms ----
    {
        let p_ok = str(root[..], "/t1_str_buf.goose");
        assert(write_file(p_ok[..], """
import std;
struct Pair { label: str, data: buf }
fn greet(name: str, out: buf&) -> str {
    out.append("hi ");
    out.append(name);
    return out[..];
}
fn shadow_param(str: i64, buf: i64) -> i64 { return str + buf; }
fn shadow_generic<str>(x: str) -> str { return x; }
fn main() {
    var b: buf = [];
    let g: str = greet("goose", b);
    assert(g == "hi goose");
    let parts: str[2] = ["a", "b"];
    assert(parts[0] == "a" && parts[1] == "b");
    let s2 = str("v=", 42);
    assert(s2[..] == "v=42");
    assert(shadow_param(10, 32) == 42);
    assert(shadow_generic<i64>(7) == 7);
    let p = Pair { label: "ok", data: [] };
    assert(p.label == "ok" && p.data.len == 0);
    print("T1_OK\n");
}
"""));
        var o_ok: u8[>..] = [];
        var a1: (const u8[:])[4] = ["run", "--no-z3", "--no-cache", p_ok[..]];
        let rc_ok = run_g(gbin[..], a1[..], o_ok);

        // User-declared `struct str` & `type buf` MUST shadow prelude `str`/`buf`!
        let p_sh = str(root[..], "/t1_user_shadow.goose");
        assert(write_file(p_sh[..], """
import std;
struct str { v: i64 }
type buf = i64;
fn main() {
    let a: str = str { v: 19 };
    let b: buf = 23;
    assert(a.v + b == 42);
    print("T1_SHADOW_OK\n");
}
"""));
        var o_sh: u8[>..] = [];
        var a2: (const u8[:])[4] = ["run", "--no-z3", "--no-cache", p_sh[..]];
        let rc_sh = run_g(gbin[..], a2[..], o_sh);

        // Fail-closed: `str<i64>` and `buf..` rejected!
        let p_bad1 = str(root[..], "/t1_bad_targ.goose");
        assert(write_file(p_bad1[..], "fn main() { let x: str<i64> = \"\"; let _ = x; }\n"));
        var o_b1: u8[>..] = [];
        var a3: (const u8[:])[3] = ["check", "--no-z3", p_bad1[..]];
        let rc_b1 = run_g(gbin[..], a3[..], o_b1);

        let p_bad2 = str(root[..], "/t1_bad_var.goose");
        assert(write_file(p_bad2[..], "fn main() { var b: buf.. = []; let _ = b; }\n"));
        var o_b2: u8[>..] = [];
        var a4: (const u8[:])[3] = ["check", "--no-z3", p_bad2[..]];
        let rc_b2 = run_g(gbin[..], a4[..], o_b2);

        let p_bad3 = str(root[..], "/t1_bad_qual.goose");
        assert(write_file(p_bad3[..], "fn main() { let x: badns::str = \"\"; let _ = x; }\n"));
        var o_b3: u8[>..] = [];
        var a5: (const u8[:])[3] = ["check", "--no-z3", p_bad3[..]];
        let rc_b3 = run_g(gbin[..], a5[..], o_b3);

        test::check(st, "T1_str_buf_prelude_and_shadowing",
                    rc_ok == 0 && find(o_ok[..], "T1_OK") >= 0 &&
                    rc_sh == 0 && find(o_sh[..], "T1_SHADOW_OK") >= 0 &&
                    rc_b1 != 0 && find(o_b1[..], "takes no type arguments") >= 0 &&
                    rc_b2 != 0 && find(o_b2[..], "requires an ADT type") >= 0 &&
                    rc_b3 != 0 && find(o_b3[..], "unknown type: badns::str") >= 0,
                    str("ok=", rc_ok, " ", o_ok[..], " sh=", rc_sh, " ", o_sh[..],
                        " b1=", rc_b1, " ", o_b1[..], " b2=", rc_b2, " ", o_b2[..],
                        " b3=", rc_b3, " ", o_b3[..]));
    }

    // ---- T2: `ResolveTypeNames` & `ValidateType` machine-applicable `ActionFix` in `--diagnostics json` ----
    {
        let p_geo = str(root[..], "/geo.goose");
        assert(write_file(p_geo[..], "namespace geo;\nstruct Vec2 { x: i64, y: i64 }\n"));
        let p_fix = str(root[..], "/t2_fixes.goose");
        assert(write_file(p_fix[..], """
import .geo;
struct Point { x: i64, y: i64 }
struct FooA { v: i64 }
struct FooB { v: i64 }
struct BadHolder {
    a: string,
    b: int,
    c: double,
    d: boolean,
    e: Poit,
    f: geo::Ve2,
    g: ::Poit,
    h: FooC,
}
fn main() {}
"""));
        var oj: u8[>..] = [];
        var a1: (const u8[:])[5] = ["check", "--no-z3", "--diagnostics", "json", p_fix[..]];
        let rc = run_g(gbin[..], a1[..], oj);
        var jt = json::JsonTape {};
        let j_ok = json::tape_parse(oj[..], jt);
        let fooc_pos = find(oj[..], "unknown type: FooC");
        let tie_no_fix = fooc_pos >= 0 && find(oj[fooc_pos..], "\"fixes\"") < 0;
        let has_spans = find(oj[..], "\"class\": \"compiles\"") >= 0 &&
                        find(oj[..], "\"line\": 6") >= 0 &&
                        find(oj[..], "\"col\": 8") >= 0 &&
                        find(oj[..], "\"endCol\": 14") >= 0 &&
                        find(oj[..], "\"endCol\": 12") >= 0;

        // Function-param & local unknown type MUST also emit `ActionFix` via `TypeCheck::ValidateType`!
        let p_fnfix = str(root[..], "/t2_fn_fix.goose");
        assert(write_file(p_fnfix[..], "fn greet(s: string) -> i64 { let _ = s; return 0; }\nfn main() {}\n"));
        var ojf: u8[>..] = [];
        var a2: (const u8[:])[5] = ["check", "--no-z3", "--diagnostics", "json", p_fnfix[..]];
        let rcf = run_g(gbin[..], a2[..], ojf);
        var jtf = json::JsonTape {};
        let jf_ok = json::tape_parse(ojf[..], jtf);

        test::check(st, "T2_resolve_type_names_action_fixes",
                    rc != 0 && j_ok && has_spans &&
                    find(oj[..], "\"replacement\": \"str\"") >= 0 &&
                    find(oj[..], "\"replacement\": \"i64\"") >= 0 &&
                    find(oj[..], "\"replacement\": \"f64\"") >= 0 &&
                    find(oj[..], "\"replacement\": \"bool\"") >= 0 &&
                    find(oj[..], "\"replacement\": \"Point\"") >= 0 &&
                    find(oj[..], "\"replacement\": \"geo::Vec2\"") >= 0 &&
                    find(oj[..], "\"replacement\": \"::Point\"") >= 0 &&
                    tie_no_fix &&
                    rcf != 0 && jf_ok &&
                    find(ojf[..], "\"class\": \"compiles\"") >= 0 &&
                    find(ojf[..], "\"replacement\": \"str\"") >= 0,
                    str("struct=", oj[..], "\nfn=", ojf[..]));
    }

    // ---- T3: `fn f(x) = expr` (inferred/void/requires/ensures) + newline `match` arms + format ----
    {
        let p_fn = str(root[..], "/t3_fn_expr_match.goose");
        assert(write_file(p_fn[..], """
import std;
struct Pt { x: i64 }
enum Tag { Foo, Bar }
var g_cnt: i64 = 0;
fn bump() { g_cnt += 1; }
fn bump_checked() ensures g_cnt > 0 = bump();
fn dbl(x: i64) = x * 2;
fn add_explicit(a: i64, b: i64) -> i64 = a + b;
fn req_no_semi(x: i64) -> i64 requires x >= 0 = x + 1
fn req_struct(x: i64) -> Pt requires x > 0 = Pt { x: x }
fn req_if(x: i64) -> i64 requires x >= 0 = if x > 10 { 10 } else { x }
fn check_pos(x: i64) = assert(x > 0);
fn classify(k: i64) -> i64 {
    return match k {
        1 => 10
        -1 => 20
        2 => 30
        _ => 40
    };
}
fn tag_num(t: Tag) -> i64 {
    return match t {
        .Foo => 1
        .Bar => 2
    };
}
fn main() {
    bump_checked();
    assert(g_cnt == 1);
    assert(dbl(21) == 42);
    assert(add_explicit(20, 22) == 42);
    assert(req_no_semi(41) == 42);
    assert(req_struct(7).x == 7);
    assert(req_if(15) == 10 && req_if(4) == 4);
    check_pos(1);
    assert(classify(1) == 10 && classify(-1) == 20 && classify(2) == 30 && classify(9) == 40);
    assert(tag_num(Tag.Foo) == 1 && tag_num(Tag.Bar) == 2);
    print("T3_OK\n");
}
"""));
        var o3: u8[>..] = [];
        var a1: (const u8[:])[4] = ["run", "--no-z3", "--no-cache", p_fn[..]];
        let rc3 = run_g(gbin[..], a1[..], o3);
        var o3f: u8[>..] = [];
        var a2: (const u8[:])[3] = ["format", "--verify", p_fn[..]];
        let rc3f = run_g(gbin[..], a2[..], o3f);

        // Fail-closed: `requires x = 1 { ... }` MUST still reject `=` vs `==`!
        let p_req_bad = str(root[..], "/t3_req_assign.goose");
        assert(write_file(p_req_bad[..], "fn bad(x: i64) -> i64 requires x = 1 { return x; }\nfn main() {}\n"));
        var o3b: u8[>..] = [];
        var a3: (const u8[:])[3] = ["check", "--no-z3", p_req_bad[..]];
        let rc3b = run_g(gbin[..], a3[..], o3b);

        // Formatter re-indents mis-indented newline-terminated `match` arms without spurious trailing comma!
        let p_mfmt = str(root[..], "/t3_match_fmt.goose");
        assert(write_file(p_mfmt[..], "fn f(k: i64) -> i64 {\n    return match k {\n        1 => 10\n            -1 => 20\n        _ => 30\n    };\n}\n"));
        var o3m: u8[>..] = [];
        var a4: (const u8[:])[2] = ["format", p_mfmt[..]];
        let rc3m = run_g(gbin[..], a4[..], o3m);
        var mbuf: u8[>..] = [];
        assert(read_file(p_mfmt[..], mbuf));
        let mfmt_ok = rc3m == 0 &&
                      find(mbuf[..], "        1 => 10\n        -1 => 20\n        _ => 30\n") >= 0;

        test::check(st, "T3_fn_eq_expr_and_newline_match_arms",
                    rc3 == 0 && find(o3[..], "T3_OK") >= 0 && rc3f == 0 &&
                    rc3b != 0 && find(o3b[..], "compares with ==, not =") >= 0 &&
                    mfmt_ok,
                    str("run=", rc3, " ", o3[..], " fmt=", rc3f, " ", o3f[..],
                        " reqbad=", rc3b, " ", o3b[..], " mfmt=", mfmt_ok, " buf=\n", mbuf[..]));
    }

    // ---- T4: `goose format --strip-semis` & ASI hazard preservation + default non-regression ----
    {
        let p_fmt = str(root[..], "/t4_semis.goose");
        let orig_src = """
import std;
fn g() -> i64 { return 7; }
fn f() -> i64 { return 3; }
fn side(x: i64) { let _ = x; }
fn main() {
    var a: i64 = 0;
    let b: i64 = 1; // keep comment
    a = f();
    (g());
    let arr: i64[4] = [0; 4];
    let x = 1; let y = 2;
    a = f();
    -x;
    a = f();
    [0, 1][0];
    var is: i64 = 1;
    a = f();
    is = 2;
    let _ = &x;
    a = f();
    &x;
    side(a);
    {
        let z = 1;
        let _ = z;
    }
    let par = 1;
    a = par;
    for _ in 0..1 { a += 1; }
    var upto: i64 = 0;
    var u_val: u32;
    upto = 1;
    u_val = 0;
    assert(a + b + y + arr[0] + is + upto + (u_val as i64) > 0);
    side(a);
}
""";
        assert(write_file(p_fmt[..], orig_src));
        // 1. Default `goose format` MUST keep `;` (`test/format.py` non-regression)!
        let p_def = str(root[..], "/t4_def.goose");
        assert(write_file(p_def[..], orig_src));
        var o_def: u8[>..] = [];
        var f_def: (const u8[:])[2] = ["format", p_def[..]];
        let rc_def = run_g(gbin[..], f_def[..], o_def);
        var buf_def: u8[>..] = [];
        let ok_rd_def = read_file(p_def[..], buf_def);
        let def_keeps_semi = rc_def == 0 && ok_rd_def &&
                             find(buf_def[..], "import std;") >= 0 &&
                             find(buf_def[..], "var a: i64 = 0;") >= 0;

        // 2. `goose format --strip-semis --verify` MUST pass AST-equivalence + idempotency!
        var o_sv: u8[>..] = [];
        var f_sv: (const u8[:])[4] = ["format", "--strip-semis", "--verify", p_fmt[..]];
        let rc_sv = run_g(gbin[..], f_sv[..], o_sv);

        // 3. `goose format --strip-semis <file>` strips safe `;` while keeping ALL hazards, `[0; 4]`, & last expr before `}`!
        let p_stripped = str(root[..], "/t4_stripped_run.goose");
        assert(write_file(p_stripped[..], orig_src));
        var o_st: u8[>..] = [];
        var f_st: (const u8[:])[3] = ["format", "--strip-semis", p_stripped[..]];
        let rc_st = run_g(gbin[..], f_st[..], o_st);
        var buf_st: u8[>..] = [];
        assert(read_file(p_stripped[..], buf_st));
        let out_st = buf_st[..];
        var o_sr: u8[>..] = [];
        var a_sr: (const u8[:])[4] = ["run", "--no-z3", "--no-cache", p_stripped[..]];
        let rc_sr = run_g(gbin[..], a_sr[..], o_sr);

        let stripped_safe = find(out_st, "import std\n") >= 0 &&
                            find(out_st, "var a: i64 = 0\n") >= 0 &&
                            find(out_st, "let b: i64 = 1 // keep comment\n") >= 0;
        let kept_hazards = find(out_st, "a = f();\n    (g())") >= 0 &&
                           find(out_st, "a = f();\n    -x") >= 0 &&
                           find(out_st, "a = f();\n    [0, 1][0]") >= 0 &&
                           find(out_st, "a = f();\n    is = 2") >= 0 &&
                           find(out_st, "a = f();\n    &x") >= 0 &&
                           find(out_st, "side(a);\n    {") >= 0 &&
                           find(out_st, "a = par;\n    for") >= 0 &&
                           find(out_st, "var u_val: u32;\n    upto = 1") >= 0 &&
                           find(out_st, "[0; 4]") >= 0 &&
                           find(out_st, "let x = 1; let y = 2\n") >= 0 &&
                           find(out_st, "side(a);\n}") >= 0;
        test::check(st, "T4_format_strip_semis_and_asi_hazards",
                    def_keeps_semi && rc_sv == 0 && rc_st == 0 && rc_sr == 0 &&
                    stripped_safe && kept_hazards,
                    str("def=", def_keeps_semi, " sv=", rc_sv, " ", o_sv[..],
                        " st=", rc_st, " ", o_st[..], " sr=", rc_sr, " ", o_sr[..], " out=\n", out_st));
    }

    // ---- T5: `HasDefault` rejects `sealed struct ... invariant` & non-emptyable `linear` ----
    {
        // 1. `default<Pos>()` inside Pos's OWN file MUST fail!
        let p_def = str(root[..], "/t5_inv_default.goose");
        assert(write_file(p_def[..], """
sealed struct Pos invariant self.x > 0 { x: i64 }
fn main() { let p = default<Pos>(); let _ = p.x; }
"""));
        var o1: u8[>..] = [];
        var c1: (const u8[:])[3] = ["check", "--no-z3", p_def[..]];
        let rc1 = run_g(gbin[..], c1[..], o1);

        // 2. `Wrap { .. }` containing `Pos` inside Pos's OWN file MUST fail (`HasDefault(Pos)` == false)!
        let p_dot = str(root[..], "/t5_inv_dotdot.goose");
        assert(write_file(p_dot[..], """
sealed struct Pos invariant self.x > 0 { x: i64 }
struct Wrap { p: Pos }
fn main() { let w = Wrap { .. }; let _ = w.p.x; }
"""));
        var o2: u8[>..] = [];
        var c2: (const u8[:])[3] = ["check", "--no-z3", p_dot[..]];
        let rc2 = run_g(gbin[..], c2[..], o2);

        // 3. Global uninitialized `var g: Pos;` MUST fail!
        let p_glb = str(root[..], "/t5_inv_global.goose");
        assert(write_file(p_glb[..], """
sealed struct Pos invariant self.x > 0 { x: i64 }
var g: Pos;
fn main() { let _ = g.x; }
"""));
        var o3: u8[>..] = [];
        var c3: (const u8[:])[3] = ["check", "--no-z3", p_glb[..]];
        let rc3 = run_g(gbin[..], c3[..], o3);

        // 4. Non-emptyable `linear` `default<linear Tok>()` & `default<Pos[2]>()` MUST fail!
        let p_lin = str(root[..], "/t5_lin_default.goose");
        assert(write_file(p_lin[..], """
struct Tok { v: i64 }
trusted fn drop_tok(t: linear Tok) { let _ = t.v; }
fn main() { drop_tok(default<linear Tok>()); }
"""));
        var o4: u8[>..] = [];
        var c4: (const u8[:])[3] = ["check", "--no-z3", p_lin[..]];
        let rc4 = run_g(gbin[..], c4[..], o4);

        let p_arr = str(root[..], "/t5_inv_arr.goose");
        assert(write_file(p_arr[..], """
sealed struct Pos invariant self.x > 0 { x: i64 }
fn main() { let a = default<Pos[2]>(); let _ = a[0].x; }
"""));
        var o4b: u8[>..] = [];
        var c4b: (const u8[:])[3] = ["check", "--no-z3", p_arr[..]];
        let rc4b = run_g(gbin[..], c4b[..], o4b);

        // 5. Explicit `Pos { x: 5 }`, `default<linear Tok?>()`, & `root struct` growable linear array MUST pass!
        let p_ok = str(root[..], "/t5_ok.goose");
        assert(write_file(p_ok[..], """
import std;
sealed struct Pos invariant self.x > 0 { x: i64 }
struct Tok { v: i64 }
root struct LinPool { items: (linear Tok)[>..] }
var g_lp: LinPool;
fn main() {
    let p = Pos { x: 5 };
    let lt = default<linear Tok?>();
    let lp = LinPool { .. };
    assert(p.x == 5 && lt == null && lp.items.len == 0 && g_lp.items.len == 0);
    print("T5_OK\n");
}
"""));
        var o5: u8[>..] = [];
        var c5: (const u8[:])[4] = ["run", "--no-z3", "--no-cache", p_ok[..]];
        let rc5 = run_g(gbin[..], c5[..], o5);

        test::check(st, "T5_has_default_rejects_sealed_invariant_and_linear",
                    rc1 != 0 && find(o1[..], "has invariants") >= 0 &&
                    rc2 != 0 && find(o2[..], "has invariants") >= 0 &&
                    rc3 != 0 && find(o3[..], "has invariants") >= 0 &&
                    rc4 != 0 && find(o4[..], "linear") >= 0 &&
                    rc4b != 0 && find(o4b[..], "has invariants") >= 0 &&
                    rc5 == 0 && find(o5[..], "T5_OK") >= 0,
                    str("rc=", rc1, "/", rc2, "/", rc3, "/", rc4, "/", rc4b, "/", rc5,
                        " o1=", o1[..], " o2=", o2[..], " o3=", o3[..], " o4=", o4[..],
                        " o4b=", o4b[..], " o5=", o5[..]));
    }

    exit(test::finish(st, "phase54a_syntax_v2_parse_verify"));
}
