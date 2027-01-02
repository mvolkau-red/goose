// Phase 54A (`54A-SYNTAX-V2-CORE`) Verification Suite:
//   T1. 2-pass `ArrayLit` join (`p01`): `[b[..], "run"]`, `[b, "run"]`, mixed `T[:]`/`const T[:]`,
//       mixed `T&`/`const T&`, & fail-closed constness preservation.
//   T2. `param_hint` for `.{ ... }` & `[]`/`[..cap]` (`p02`) + generic anon-struct preservation
//       & overload ambiguity safety.
//   T3. `PendingArray` user-fn completion (`p03`): `var b = []; fill(b);`, UFCS `c.fill()`,
//       `fs::join(out, ...)`, & fail-closed overload disagreement rejection.
//   T4. Multi-value tail forwarding (`p05`): `fn outer() -> i64, bool { inner() }` & inferred
//       `fn outer_inf() = inner();` + arity mismatch rejection.
//   T5. `G0019` static-empty `var s: str = ""` rebind (`p06`): rebinding to local `b[..]` & back
//       to `""` while preserving dangling-return rejection & non-empty static depth rejection.
//   T6. Odin zero-init & `UninitOK` (`q08`/`q09`): `var b: buf;`, `var xs: i64[>..];`, defaulted
//       structs, & fail-closed rejection of `sealed invariant`, non-emptyable `linear`, `root struct`,
//       and uninitialized plain fixed structs (`fill_field` non-regression).
//   T7. 13 global-stdlib `os::`/`math::`/`std::` aliases (`p10`, fn + global const + fn-val) with
//       strict stem filtering + `_ = ...` discarded-failure warning fix.
//   T8. `G0028` bare `return`-in-closure warning (`q07`): non-blocking warning (`rc=0`) with
//       machine-applicable `from <fn>` `ActionFix`, suppressed by explicit `from <fn>` & `#compat upstream`.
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
    let root = str(td[..], "/gfork_54a_sv2c_", pid(), "_", clock_ns());
    assert(fs::make_dirs(root[..]));
    defer { let _ = fs::remove_tree(root[..]); }

    // ---- T1: 2-pass `ArrayLit` join (`p01`) ----
    {
        let p_ok = str(root[..], "/t1_arr_join.goose");
        assert(write_file(p_ok[..], """
import std;
fn main() {
    var b: buf = [];
    b.append("go");
    let a1 = [b[..], "run"];
    let a2 = [b, "run"];
    let a3 = ["run", b[..]];
    assert(a1[0] == "go" && a1[1] == "run");
    assert(a2[0] == "go" && a2[1] == "run");
    assert(a3[0] == "run" && a3[1] == "go");
    var x: i64 = 10;
    const y: i64 = 32;
    let refs = [&x, &y];
    assert(refs[0] + refs[1] == 42);
    let opts1 = [&x, null];
    let opts2 = [null, &x];
    assert(opts1[0] != null && opts1[1] == null && opts2[0] == null && opts2[1] != null);
    print("T1_OK\n");
}
"""));
        var o_ok: u8[>..] = [];
        var a1: (const u8[:])[4] = ["run", "--no-z3", "--no-cache", p_ok[..]];
        let rc_ok = run_g(gbin[..], a1[..], o_ok);
        // Verify zero spurious `redundant &` warnings on `[&x, &y]` const ref join!
        var o_chk: u8[>..] = [];
        var a1c: (const u8[:])[3] = ["check", "--no-z3", p_ok[..]];
        let rc_chk = run_g(gbin[..], a1c[..], o_chk);

        // Fail-closed 1: joined `[b[..], "run"]` MUST be `const u8[:]` (writing through `a[0][0]` fails!).
        let p_bad = str(root[..], "/t1_arr_const_fail.goose");
        assert(write_file(p_bad[..], """
fn main() {
    var b: buf = [];
    b.append("go");
    let a = [b[..], "run"];
    a[0][0] = 65;
}
"""));
        var o_bad: u8[>..] = [];
        var a2: (const u8[:])[3] = ["check", "--no-z3", p_bad[..]];
        let rc_bad = run_g(gbin[..], a2[..], o_bad);

        // Fail-closed 2: joined `[&x, &y]` with `const y` MUST be `const i64&` (writing `refs[0] = 99` fails!).
        let p_bad_ref = str(root[..], "/t1_ref_const_fail.goose");
        assert(write_file(p_bad_ref[..], """
fn main() {
    var x: i64 = 10;
    const y: i64 = 32;
    let refs = [&x, &y];
    refs[0] = 99;
}
"""));
        var o_br: u8[>..] = [];
        var a3: (const u8[:])[3] = ["check", "--no-z3", p_bad_ref[..]];
        let rc_br = run_g(gbin[..], a3[..], o_br);

        // Fail-closed 3: 2-pass join MUST NOT strip `linear` (`lq`) from linear slices!
        let p_lin = str(root[..], "/t1_lin_slice.goose");
        assert(write_file(p_lin[..], """
trusted fn drop_ls(s: linear u8[:]) { let _ = s.len; }
fn main() {
    let s1: linear u8[:] = [];
    let s2: linear u8[:] = [];
    let arr = [s1, s2];
    drop_ls(arr[0]);
    drop_ls(arr[1]);
}
"""));
        var o_lin: u8[>..] = [];
        var a4: (const u8[:])[3] = ["check", "--no-z3", p_lin[..]];
        let rc_lin = run_g(gbin[..], a4[..], o_lin);

        test::check(st, "T1_arraylit_2pass_join_p01",
                    rc_ok == 0 && find(o_ok[..], "T1_OK") >= 0 &&
                    rc_chk == 0 && find(o_chk[..], "redundant &") < 0 &&
                    rc_bad != 0 && find(o_bad[..], "const") >= 0 &&
                    rc_br != 0 && find(o_br[..], "non-writable") >= 0 &&
                    rc_lin != 0 && find(o_lin[..], "linear u8[:]") >= 0,
                    str("ok=", rc_ok, " ", o_ok[..], " chk=", o_chk[..],
                        " bad=", rc_bad, " ", o_bad[..], " br=", rc_br, " ", o_br[..],
                        " lin=", rc_lin, " ", o_lin[..]));
    }

    // ---- T2: `param_hint` for `.{ ... }` & `[]` (`p02`) ----
    {
        let p_ok = str(root[..], "/t2_param_hint.goose");
        assert(write_file(p_ok[..], """
import std;
struct Pt { x: i64, y: i64 = 10 }
fn take_pt(p: Pt) -> i64 { return p.x + p.y; }
fn with_pt<F>(p: Pt) -> i64 { return F(p.x + p.y); }
fn take_arr(xs: i64[>..]) -> i64 { return xs.len; }
fn take_lim(xs: i64[..]) -> i64 { return xs.cap; }
fn id_gen<T>(v: T) -> T { return v; }
fn main() {
    assert(take_pt(.{ x: 32 }) == 42);
    assert(with_pt(.{ x: 32 }) { v => v } == 42);
    assert(take_arr([]) == 0);
    assert(take_lim([..4]) == 4);
    let anon = id_gen(.{ a: 7, b: 35 });
    assert(anon.a + anon.b == 42);
    print("T2_OK\n");
}
"""));
        var o_ok: u8[>..] = [];
        var a1: (const u8[:])[4] = ["run", "--no-z3", "--no-cache", p_ok[..]];
        let rc_ok = run_g(gbin[..], a1[..], o_ok);

        // Fail-closed: conflicting struct overloads MUST NOT guess a wrong hint.
        let p_amb = str(root[..], "/t2_ambig_struct.goose");
        assert(write_file(p_amb[..], """
struct A { x: i64 }
struct B { x: i64 }
fn ov(v: A) -> i64 { return v.x; }
fn ov(v: B) -> i64 { return v.x; }
fn main() { let _ = ov(.{ x: 1 }); }
"""));
        var o_amb: u8[>..] = [];
        var a2: (const u8[:])[3] = ["check", "--no-z3", p_amb[..]];
        let rc_amb = run_g(gbin[..], a2[..], o_amb);

        // Fail-closed 2 (R2 P0-2): untrusted code MUST NOT forge a `linear` struct via `.{ ... }`!
        let p_lin_forge = str(root[..], "/t2_linear_forge_fail.goose");
        assert(write_file(p_lin_forge[..], """
struct Tok { id: i64 }
trusted fn consume(t: linear Tok) { let _ = t.id; }
fn main() { consume(.{ id: 1 }); }
"""));
        var o_lf: u8[>..] = [];
        var a3: (const u8[:])[3] = ["check", "--no-z3", p_lin_forge[..]];
        let rc_lf = run_g(gbin[..], a3[..], o_lf);

        test::check(st, "T2_param_hint_struct_and_arr_p02",
                    rc_ok == 0 && find(o_ok[..], "T2_OK") >= 0 &&
                    rc_amb != 0 && find(o_amb[..], "no matching overload") >= 0 &&
                    rc_lf != 0 && find(o_lf[..], "linear") >= 0,
                    str("ok=", rc_ok, " ", o_ok[..], " amb=", rc_amb, " ", o_amb[..],
                        " lf=", rc_lf, " ", o_lf[..]));
    }

    // ---- T3: `PendingArray` user-fn completion (`p03`) ----
    {
        let p_ok = str(root[..], "/t3_pending_user_fn.goose");
        assert(write_file(p_ok[..], """
import std, fs;
fn fill_buf(out: buf&) { out.append("hello"); }
fn fill_with<F>(out: buf&) { out.append(F()); }
fn push_num(out: i64[>..]& , n: i64) { out.push(n); }
fn main() {
    var b = [];
    fill_buf(b);
    var c = [];
    c.fill_buf();
    var tb = [];
    fill_with(tb) { "trail" };
    var nums = [];
    nums.push_num(42);
    var joined = [];
    fs::join(joined, "dir", "file");
    assert(b[..] == "hello" && c[..] == "hello" && tb[..] == "trail" &&
           nums[0] == 42 && find(joined[..], "file") >= 0);
    print("T3_OK\n");
}
"""));
        var o_ok: u8[>..] = [];
        var a1: (const u8[:])[4] = ["run", "--no-z3", "--no-cache", p_ok[..]];
        let rc_ok = run_g(gbin[..], a1[..], o_ok);

        // Fail-closed: overloads with disagreeing element types MUST fail with RequireComplete!
        let p_bad = str(root[..], "/t3_pending_ambig.goose");
        assert(write_file(p_bad[..], """
fn amb(x: i64[>..]&) { x.push(1); }
fn amb(x: u8[>..]&) { x.push(1); }
fn main() { var u = []; amb(u); }
"""));
        var o_bad: u8[>..] = [];
        var a2: (const u8[:])[3] = ["check", "--no-z3", p_bad[..]];
        let rc_bad = run_g(gbin[..], a2[..], o_bad);

        test::check(st, "T3_pending_array_user_fn_p03",
                    rc_ok == 0 && find(o_ok[..], "T3_OK") >= 0 &&
                    rc_bad != 0 && find(o_bad[..], "not known yet") >= 0,
                    str("ok=", rc_ok, " ", o_ok[..], " bad=", rc_bad, " ", o_bad[..]));
    }

    // ---- T4: Multi-value tail forwarding (`p05`) ----
    {
        let p_ok = str(root[..], "/t4_multi_tail.goose");
        assert(write_file(p_ok[..], """
import std;
struct Pt { x: i64, y: i64 }
struct Tok { id: i64 }
trusted fn mk_lin(k: i64) -> linear Tok, i64 { return Tok { id: k }, k + 1; }
trusted fn drop_lin(t: linear Tok) -> i64 { return t.id; }
fn fwd_lin(k: i64) -> linear Tok, i64 { mk_lin(k) }
fn inner(k: i64) -> i64, bool { return k * 2, k > 0; }
fn inner_buf(k: i64) -> buf, Pt {
    var b: buf = [];
    b.append("ok");
    return b, Pt { x: k, y: k + 1 };
}
fn outer(k: i64) -> i64, bool { inner(k) }
fn outer_inf(k: i64) = inner(k);
fn outer_buf(k: i64) -> buf, Pt { inner_buf(k) }
fn outer_buf_inf(k: i64) = inner_buf(k);
fn main() {
    let a, ok1 = outer(21);
    let b, ok2 = outer_inf(21);
    let s1, p1 = outer_buf(7);
    let s2, p2 = outer_buf_inf(9);
    let tok, n = fwd_lin(41);
    assert(drop_lin(tok) == 41 && n == 42);
    assert(a == 42 && ok1 && b == 42 && ok2);
    assert(s1[..] == "ok" && p1.x == 7 && p1.y == 8);
    assert(s2[..] == "ok" && p2.x == 9 && p2.y == 10);
    print("T4_OK\n");
}
"""));
        var o_ok: u8[>..] = [];
        var a1: (const u8[:])[4] = ["run", "--no-z3", "--no-cache", p_ok[..]];
        let rc_ok = run_g(gbin[..], a1[..], o_ok);

        // Fail-closed 1: mismatched multi-value tail arity MUST fail.
        let p_bad = str(root[..], "/t4_multi_tail_bad.goose");
        assert(write_file(p_bad[..], """
fn inner() -> i64, bool { return 1, true; }
fn bad() -> i64, bool, i64 { inner() }
fn main() { let a, b, c = bad(); let _ = a; let _ = b; let _ = c; }
"""));
        var o_bad: u8[>..] = [];
        var a2: (const u8[:])[3] = ["check", "--no-z3", p_bad[..]];
        let rc_bad = run_g(gbin[..], a2[..], o_bad);

        // Fail-closed 2: multi-value tail MUST NOT drop a fresh `linear` result!
        let p_lin = str(root[..], "/t4_multi_tail_lin_drop.goose");
        assert(write_file(p_lin[..], """
struct Tok { id: i64 }
trusted fn mk() -> i64, linear Tok { return 1, Tok { id: 7 }; }
fn leak() -> i64, Tok { mk() }
fn main() { let a, b = leak(); let _ = a; let _ = b.id; }
"""));
        var o_lin: u8[>..] = [];
        var a3: (const u8[:])[3] = ["check", "--no-z3", p_lin[..]];
        let rc_lin = run_g(gbin[..], a3[..], o_lin);

        // Fail-closed 3: `defer` shrinking a returned slice on multi-value tail MUST fail!
        let p_def = str(root[..], "/t4_multi_tail_defer_shrink.goose");
        assert(write_file(p_def[..], """
fn helper(b: u8[]&) -> str, bool { return b[..], true; }
fn bad(b: u8[]&) -> str, bool {
    defer { b.clear(); }
    helper(b)
}
fn main() { var b: u8[] = []; b.push(65); let s, _ = bad(b); let _ = s; }
"""));
        var o_def: u8[>..] = [];
        var a4: (const u8[:])[3] = ["check", "--no-z3", p_def[..]];
        let rc_def = run_g(gbin[..], a4[..], o_def);

        test::check(st, "T4_multi_value_tail_p05",
                    rc_ok == 0 && find(o_ok[..], "T4_OK") >= 0 &&
                    rc_bad != 0 && find(o_bad[..], "returning 2 value(s)") >= 0 &&
                    rc_lin != 0 && find(o_lin[..], "linear") >= 0 &&
                    rc_def != 0 && find(o_def[..], "defer") >= 0,
                    str("ok=", rc_ok, " ", o_ok[..], " bad=", rc_bad, " ", o_bad[..],
                        " lin=", rc_lin, " ", o_lin[..], " def=", rc_def, " ", o_def[..]));
    }

    // ---- T5: `G0019` static-empty `var s: str = ""` rebind (`p06`) ----
    {
        let p_ok = str(root[..], "/t5_empty_rebind.goose");
        assert(write_file(p_ok[..], """
import std;
fn empty_only() -> str {
    var s: str = "";
    return s;
}
fn main() {
    var b: buf = [];
    b.append("hello");
    var s: str = "";
    if b.len > 0 { s = b[..]; }
    assert(s == "hello");
    s = "";
    assert(s.len == 0 && empty_only().len == 0);
    print("T5_OK\n");
}
"""));
        var o_ok: u8[>..] = [];
        var a1: (const u8[:])[4] = ["run", "--no-z3", "--no-cache", p_ok[..]];
        let rc_ok = run_g(gbin[..], a1[..], o_ok);

        // Fail-closed 1: returning `s` after rebinding to local `b[..]` MUST still fail (dangling escape!).
        let p_esc = str(root[..], "/t5_escape_fail.goose");
        assert(write_file(p_esc[..], """
fn bad() -> str {
    var b: buf = [];
    b.append("hi");
    var s: str = "";
    if true { s = b[..]; }
    return s;
}
fn main() { let _ = bad(); }
"""));
        var o_esc: u8[>..] = [];
        var a2: (const u8[:])[3] = ["check", "--no-z3", p_esc[..]];
        let rc_esc = run_g(gbin[..], a2[..], o_esc);

        // Fail-closed 2: non-empty static literal `"abc"` MUST still reject rebind to local `b[..]`.
        let p_ne = str(root[..], "/t5_nonempty_fail.goose");
        assert(write_file(p_ne[..], """
fn main() {
    var b: buf = [];
    b.append("hi");
    var s: str = "abc";
    if true { s = b[..]; }
    let _ = s;
}
"""));
        var o_ne: u8[>..] = [];
        var a3: (const u8[:])[3] = ["check", "--no-z3", p_ne[..]];
        let rc_ne = run_g(gbin[..], a3[..], o_ne);

        // Fail-closed 3 (P0-1): indirect `&s` rebind MUST still reject dangling return!
        let p_ind = str(root[..], "/t5_indirect_escape_fail.goose");
        assert(write_file(p_ind[..], """
fn bad_ref() -> str {
    var b: buf = [];
    b.append("boom");
    var s: str = "";
    let r: str& = &s;
    r = b[..];
    return s;
}
fn main() { let _ = bad_ref(); }
"""));
        var o_ind: u8[>..] = [];
        var a4: (const u8[:])[3] = ["check", "--no-z3", p_ind[..]];
        let rc_ind = run_g(gbin[..], a4[..], o_ind);

        // Fail-closed 4 (P0-1): callee out-param rebind MUST still reject dangling return!
        let p_cal = str(root[..], "/t5_callee_escape_fail.goose");
        assert(write_file(p_cal[..], """
fn put(out: str&, v: str) { out = v; }
fn bad_callee() -> str {
    var b: buf = [];
    b.append("boom");
    var s: str = "";
    put(s, b[..]);
    return s;
}
fn main() { let _ = bad_callee(); }
"""));
        var o_cal: u8[>..] = [];
        var a5: (const u8[:])[3] = ["check", "--no-z3", p_cal[..]];
        let rc_cal = run_g(gbin[..], a5[..], o_cal);

        // Fail-closed 5: cross-depth inner block rebind & grow-shrink invalidation MUST still fail!
        let p_xd = str(root[..], "/t5_cross_depth_fail.goose");
        assert(write_file(p_xd[..], """
fn main() {
    var b1: buf = [];
    var s: str = "";
    s = b1[..];
    {
        var b2: buf = [];
        s = b2[..];
    }
    let _ = s;
}
"""));
        var o_xd: u8[>..] = [];
        var a6: (const u8[:])[3] = ["check", "--no-z3", p_xd[..]];
        let rc_xd = run_g(gbin[..], a6[..], o_xd);

        // Fail-closed 6: grow-shrink `u8[]` mutation after `s = gs[..]` MUST still invalidate `s`!
        let p_gs = str(root[..], "/t5_grow_shrink_fail.goose");
        assert(write_file(p_gs[..], """
fn main() {
    var gs: u8[] = [];
    gs.push(65);
    var s: str = "";
    s = gs[..];
    gs.clear();
    let _ = s.len;
}
"""));
        var o_gs: u8[>..] = [];
        var a7: (const u8[:])[3] = ["check", "--no-z3", p_gs[..]];
        let rc_gs = run_g(gbin[..], a7[..], o_gs);

        test::check(st, "T5_static_empty_str_rebind_p06",
                    rc_ok == 0 && find(o_ok[..], "T5_OK") >= 0 &&
                    rc_esc != 0 && find(o_esc[..], "dies with this function") >= 0 &&
                    rc_ne != 0 && find(o_ne[..], "different scope depth") >= 0 &&
                    rc_ind != 0 &&
                    rc_cal != 0 &&
                    rc_xd != 0 && find(o_xd[..], "does not outlive") >= 0 &&
                    rc_gs != 0 && find(o_gs[..], "gs") >= 0,
                    str("ok=", rc_ok, " ", o_ok[..], " esc=", rc_esc, " ", o_esc[..],
                        " ne=", rc_ne, " ", o_ne[..], " ind=", rc_ind, " ", o_ind[..],
                        " cal=", rc_cal, " ", o_cal[..], " xd=", rc_xd, " ", o_xd[..],
                        " gs=", rc_gs, " ", o_gs[..]));
    }

    // ---- T6: Odin zero-init & `UninitOK` fail-closed guards (`q08`/`q09`) ----
    {
        let p_ok = str(root[..], "/t6_odin_zero_init.goose");
        assert(write_file(p_ok[..], """
import std;
struct Cfg { port: i64 = 8080, data: buf }
struct FixCfg { port: i64 = 42, flag: bool }
struct PartialFix { x: i64 = 1, r: i64& }
fn main() {
    var b: buf;
    var xs: i64[>..];
    var c: Cfg;
    var fc: FixCfg;
    var v: i64 = 99;
    var pf: PartialFix;
    pf = PartialFix { r: v };
    b.append("ok");
    xs.push(9);
    assert(b[..] == "ok" && xs[0] == 9 && c.port == 8080 && c.data.len == 0 &&
           fc.port == 42 && !fc.flag && pf.x == 1 && pf.r == 99);
    print("T6_OK\n");
}
"""));
        var o_ok: u8[>..] = [];
        var a1: (const u8[:])[4] = ["run", "--no-z3", "--no-cache", p_ok[..]];
        let rc_ok = run_g(gbin[..], a1[..], o_ok);

        // Fail-closed 1: `sealed struct ... invariant` with resizable field MUST fail!
        let p_inv = str(root[..], "/t6_inv_fail.goose");
        assert(write_file(p_inv[..], """
sealed struct PosBuf invariant self.x > 0 { x: i64, data: buf }
fn main() { var p: PosBuf; let _ = p.x; }
"""));
        var o_inv: u8[>..] = [];
        var a2: (const u8[:])[3] = ["check", "--no-z3", p_inv[..]];
        let rc_inv = run_g(gbin[..], a2[..], o_inv);

        // Fail-closed 2: struct with non-emptyable `linear` field MUST fail!
        let p_lin = str(root[..], "/t6_lin_fail.goose");
        assert(write_file(p_lin[..], """
struct Tok { v: i64 }
struct LinBuf { t: linear Tok, data: buf }
fn main() { var lb: LinBuf; let _ = lb.data.len; }
"""));
        var o_lin: u8[>..] = [];
        var a3: (const u8[:])[3] = ["check", "--no-z3", p_lin[..]];
        let rc_lin = run_g(gbin[..], a3[..], o_lin);

        // Fail-closed 3: `root struct` MUST still require explicit construction!
        let p_root = str(root[..], "/t6_root_fail.goose");
        assert(write_file(p_root[..], """
root struct RS { n: i64 }
fn main() { var r: RS; }
"""));
        var o_root: u8[>..] = [];
        var a4: (const u8[:])[3] = ["check", "--no-z3", p_root[..]];
        let rc_root = run_g(gbin[..], a4[..], o_root);

        // Fail-closed 4: plain fixed struct without defaults MUST remain unassigned (`fill_field`)!
        let p_plain = str(root[..], "/t6_plain_uninit.goose");
        assert(write_file(p_plain[..], """
struct Plain { x: i64, y: i64 }
fn main() { var p: Plain; p.x = 1; let _ = p.y; }
"""));
        var o_plain: u8[>..] = [];
        var a5: (const u8[:])[3] = ["check", "--no-z3", p_plain[..]];
        let rc_plain = run_g(gbin[..], a5[..], o_plain);

        // Fail-closed 5: `let b: buf;` (immutable) MUST fail, & fixed `sealed invariant` with default stays unassigned!
        let p_let = str(root[..], "/t6_let_buf_fail.goose");
        assert(write_file(p_let[..], "fn main() { let b: buf; let _ = b.len; }\n"));
        var o_let: u8[>..] = [];
        var a6: (const u8[:])[3] = ["check", "--no-z3", p_let[..]];
        let rc_let = run_g(gbin[..], a6[..], o_let);

        let p_finv = str(root[..], "/t6_fix_inv_uninit.goose");
        assert(write_file(p_finv[..], """
sealed struct FixInv invariant self.x > 0 { x: i64 = 1 }
fn main() { var p: FixInv; let _ = p.x; }
"""));
        var o_finv: u8[>..] = [];
        var a7: (const u8[:])[3] = ["check", "--no-z3", p_finv[..]];
        let rc_finv = run_g(gbin[..], a7[..], o_finv);

        test::check(st, "T6_odin_zero_init_and_uninit_guards_q08_q09",
                    rc_ok == 0 && find(o_ok[..], "T6_OK") >= 0 &&
                    rc_inv != 0 && find(o_inv[..], "has invariants") >= 0 &&
                    rc_lin != 0 && find(o_lin[..], "linear") >= 0 &&
                    rc_root != 0 && find(o_root[..], "must be constructed at its declaration") >= 0 &&
                    rc_plain != 0 && find(o_plain[..], "may be used before it is assigned") >= 0 &&
                    rc_let != 0 && find(o_let[..], "must be constructed at its declaration") >= 0 &&
                    rc_finv != 0 && find(o_finv[..], "may be used before it is assigned") >= 0,
                    str("rc=", rc_ok, "/", rc_inv, "/", rc_lin, "/", rc_root, "/", rc_plain, "/", rc_let, "/", rc_finv,
                        " ok=", o_ok[..], " inv=", o_inv[..], " lin=", o_lin[..],
                        " root=", o_root[..], " plain=", o_plain[..], " let=", o_let[..], " finv=", o_finv[..]));
    }

    // ---- T7: 13 global-stdlib aliases (`p10`) + `_ = ...` discard warning ----
    {
        let p_ok = str(root[..], "/t7_stdlib_aliases.goose");
        assert(write_file(p_ok[..], """
import std, os, math;
fn apply_f64<F>(x: f64) -> f64 { return F(x); }
fn main() {
    let p = os::pid();
    let t = os::clock_ns();
    let s = math::sin(0.0);
    let s2 = apply_f64(0.0, math::sin);
    let idx = std::find("hello", "ll");
    let PI: i64 = 3;
    assert(p > 0 && t > 0 && s == 0.0 && s2 == 0.0 && PI == 3 && math::PI > 3.14 && idx == 2);
    print("T7_OK\n");
}
"""));
        var o_ok: u8[>..] = [];
        var a1: (const u8[:])[4] = ["run", "--no-z3", "--no-cache", p_ok[..]];
        let rc_ok = run_g(gbin[..], a1[..], o_ok);

        // Fail-closed: wrong module stem (`os::sin`, `os::PI`) & unimported `os::pid()` MUST fail!
        let p_wfn = str(root[..], "/t7_wrong_fn.goose");
        assert(write_file(p_wfn[..], "import os, math;\nfn main() { let _ = os::sin(0.0); }\n"));
        var o_wfn: u8[>..] = [];
        var a2: (const u8[:])[3] = ["check", "--no-z3", p_wfn[..]];
        let rc_wfn = run_g(gbin[..], a2[..], o_wfn);

        let p_wvar = str(root[..], "/t7_wrong_var.goose");
        assert(write_file(p_wvar[..], "import os, math;\nfn main() { let _ = os::PI; }\n"));
        var o_wvar: u8[>..] = [];
        var a3: (const u8[:])[3] = ["check", "--no-z3", p_wvar[..]];
        let rc_wvar = run_g(gbin[..], a3[..], o_wvar);

        let p_unimp = str(root[..], "/t7_unimported_os.goose");
        assert(write_file(p_unimp[..], "fn main() { let _ = os::pid(); }\n"));
        var o_unimp: u8[>..] = [];
        var a3b: (const u8[:])[3] = ["check", "--no-z3", p_unimp[..]];
        let rc_unimp = run_g(gbin[..], a3b[..], o_unimp);

        // User `namespace os;` MUST shadow stdlib `os::pid`!
        let p_user_os = str(root[..], "/user_os.goose");
        assert(write_file(p_user_os[..], "namespace os;\nfn pid() -> i64 { return 999; }\n"));
        let p_ush = str(root[..], "/t7_user_os_shadow.goose");
        assert(write_file(p_ush[..], "import std, os, .user_os;\nfn main() { assert(os::pid() == 999); }\n"));
        var o_ush: u8[>..] = [];
        var a3c: (const u8[:])[4] = ["run", "--no-z3", "--no-cache", p_ush[..]];
        let rc_ush = run_g(gbin[..], a3c[..], o_ush);

        // Discarded failure warning MUST recommend `_ = ...` (NOT `let _ = ...`)!
        let p_disc = str(root[..], "/t7_discard_warn.goose");
        assert(write_file(p_disc[..], "fn try_op() -> i64, bool { return 1, true; }\nfn main() { try_op(); }\n"));
        var o_disc: u8[>..] = [];
        var a4: (const u8[:])[3] = ["check", "--no-z3", p_disc[..]];
        let rc_disc = run_g(gbin[..], a4[..], o_disc);

        test::check(st, "T7_global_stdlib_aliases_and_discard_diag_p10",
                    rc_ok == 0 && find(o_ok[..], "T7_OK") >= 0 &&
                    rc_wfn != 0 && find(o_wfn[..], "unknown function: os::sin") >= 0 &&
                    rc_wvar != 0 && find(o_wvar[..], "unknown identifier: os::PI") >= 0 &&
                    rc_unimp != 0 && find(o_unimp[..], "unknown function: os::pid") >= 0 &&
                    rc_ush == 0 &&
                    rc_disc == 0 && find(o_disc[..], "`_ = ...`") >= 0 &&
                    find(o_disc[..], "`let _ = ...`") < 0,
                    str("ok=", rc_ok, " ", o_ok[..], " wfn=", rc_wfn, " ", o_wfn[..],
                        " wvar=", rc_wvar, " ", o_wvar[..], " unimp=", rc_unimp, " ", o_unimp[..],
                        " ush=", rc_ush, " ", o_ush[..], " disc=", rc_disc, " ", o_disc[..]));
    }

    // ---- T8: `G0028` bare `return`-in-closure warning + `ActionFix` + suppression (`q07`) ----
    {
        let p_warn = str(root[..], "/t8_g0028_warn.goose");
        assert(write_file(p_warn[..], """
// prose mention: do not enable #compat upstream here
import std;
fn find_a() -> i64 {
    each_split("a,b", 44) { ln => if ln == "a" { return 99; } };
    return 0;
}
fn run_void() {
    each_split("a,b", 44) { ln => if ln == "a" { return; } };
}
fn main() {
    assert(find_a() == 99);
    run_void();
    print("T8_OK\n");
}
"""));
        var oj: u8[>..] = [];
        var a1: (const u8[:])[5] = ["check", "--no-z3", "--diagnostics", "json", p_warn[..]];
        let rc_j = run_g(gbin[..], a1[..], oj);
        var jt = json::JsonTape {};
        let j_ok = json::tape_parse(oj[..], jt);
        var o_run: u8[>..] = [];
        var a2: (const u8[:])[4] = ["run", "--no-z3", "--no-cache", p_warn[..]];
        let rc_run = run_g(gbin[..], a2[..], o_run);

        // Explicit `return 99 from find_a;` & `?` (`TRY_PROP`) inside closure MUST emit 0 `G0028` warnings!
        let p_expl = str(root[..], "/t8_explicit_from.goose");
        assert(write_file(p_expl[..], """
import std;
fn parse_one(s: str) -> i64, bool { return s.len, s.len > 0; }
fn find_a() -> i64, bool {
    each_split("a,b", 44) { ln =>
        let _ = parse_one(ln)?;
        if ln == "a" { return 99, true from find_a; }
    };
    return 0, true;
}
fn main() { let v, ok = find_a(); assert(ok && v == 99); }
"""));
        var o_expl: u8[>..] = [];
        var a3: (const u8[:])[3] = ["check", "--no-z3", p_expl[..]];
        let rc_expl = run_g(gbin[..], a3[..], o_expl);

        // `#compat upstream` header MUST suppress `G0028` warnings!
        let p_compat = str(root[..], "/t8_compat_upstream.goose");
        assert(write_file(p_compat[..], """
// #compat upstream
import std;
fn find_a() -> i64 {
    each_split("a,b", 44) { ln => if ln == "a" { return 99; } };
    return 0;
}
fn main() { assert(find_a() == 99); }
"""));
        var o_compat: u8[>..] = [];
        var a4: (const u8[:])[3] = ["check", "--no-z3", p_compat[..]];
        let rc_compat = run_g(gbin[..], a4[..], o_compat);

        let fix_pos = find(oj[..], "\"replacement\": \" from find_a\"");
        let fix_span_ok = fix_pos >= 0 &&
                          find(oj[fix_pos..], "\"line\": 4, \"col\": 59, \"endLine\": 4, \"endCol\": 59") >= 0;
        let void_fix_ok = find(oj[..], "\"replacement\": \" from run_void\"") >= 0;
        test::check(st, "T8_g0028_closure_return_warning_and_compat_q07",
                    rc_j == 0 && j_ok && fix_span_ok && void_fix_ok &&
                    find(oj[..], "\"severity\": \"warning\"") >= 0 &&
                    find(oj[..], "\"code\": \"G0028\"") >= 0 &&
                    find(oj[..], "\"class\": \"compiles\"") >= 0 &&
                    rc_run == 0 && find(o_run[..], "T8_OK") >= 0 &&
                    rc_expl == 0 && find(o_expl[..], "G0028") < 0 &&
                    rc_compat == 0 && find(o_compat[..], "G0028") < 0,
                    str("j=", rc_j, " ", oj[..], " run=", rc_run, " ", o_run[..],
                        " expl=", rc_expl, " ", o_expl[..], " compat=", rc_compat, " ", o_compat[..]));
    }

    exit(test::finish(st, "phase54a_syntax_v2_core_verify"));
}
