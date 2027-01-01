// 54A-CG-SPMD-BCE-SPEC Verification Suite:
//   T1: `par for` over `soa struct` (both blocked float-reduction AND non-blocked per-element `par for i, p in pts`)
//   T2: `par simd for p in pts` & `par simd for i in 0..pts.len` over `soa struct`
//   T3: Non-reduction `simd for` SOA: `pts[i].f`, `pts.f[i]`, in-place col write, SOA gather (`pts[idx[i]].y` & `pts.y[idx[i]]`), & nested-struct SOA (`s[i].sub.a`)
//   T4: Fail-closed SOA guards: Light-branch empty SOA (`len==0`, `base==NULL`) `ColPtr(k>=1)` on `empty[i].y` & `empty.y[i]`, whole-row SOA read+write decline, direct 0-byte field access, & body-local SOA col-slice write
//   T5: Generalized `ProbeExpr` BCE load speculation: positive `?:` (`spec_yes`, `spec_yes_par_ro`), negative `i==a.len`, `len==0`, `par`-written `buf[i]`, `--debug` signed overflow (`i32.max+1`), div-by-zero, & optional narrowing
import std, os, proc;

struct EmptyTag {}

struct Inner {
    a: i32 = 0,
    b: i32 = 0,
}

soa struct Pt {
    x: i32 = 0,
    y: i32 = 0,
    w: f64 = 0.0,
}

soa struct PtZ {
    x:   i32 = 0,
    tag: EmptyTag = EmptyTag {},
    y:   i32 = 0,
}

soa struct NestedSoa {
    sub: Inner = Inner {},
    y:   i32 = 0,
}

fn fill_pts(n: i64, pts: Pt[>..]&) {
    pts.clear();
    for i in 0..n {
        pts.push(Pt { x: (i * 3 + 1) as! i32, y: (i * 7 + 100) as! i32, w: i * 0.5 + 1.25 });
    }
}

fn test_t1_par_for_soa() {
    var pts: Pt[>..] = [];
    fill_pts(256, pts);
    var seq_x: i64 = 0;
    var seq_y: i64 = 0;
    var seq_w: f64 = 0.0;
    for p in pts {
        seq_x += p.x;
        seq_y += p.y;
        seq_w += p.w;
    }
    // 1a. Blocked float-reduction `par for p in pts`.
    var par_x: i64 = 0;
    var par_y: i64 = 0;
    reduce var par_w: f64 = 0.0;
    par for p in pts {
        par_x += p.x;
        par_y += p.y;
        par_w += p.w;
    }
    assert(par_x == seq_x);
    assert(par_y == seq_y);
    let diff = if par_w > seq_w { par_w - seq_w } else { seq_w - par_w };
    assert(diff < 1e-6);

    // 1b. Non-blocked per-element `par for p, i in pts` (catches any row permutation across chunks).
    var out: i32[>..] = [];
    out.resize(pts.len, 0);
    par for p, i in pts {
        out[i] = p.x + p.y + (p.w as! i32);
    }
    for i in 0..pts.len {
        assert(out[i] == pts[i].x + pts[i].y + (pts[i].w as! i32));
    }
    print("T1 PASS: par for p in soa_arr (blocked & per-element) exact parity (x=", par_x, " y=", par_y, ")");
}

fn test_t2_par_simd_soa() {
    var pts: Pt[>..] = [];
    fill_pts(128, pts);
    var ps_x: i64 = 0;
    var ps_y: i64 = 0;
    par simd for p in pts {
        ps_x += p.x;
        ps_y += p.y;
    }
    var out: i32[>..] = [];
    out.resize(pts.len, 0);
    par simd for i in 0..pts.len {
        out[i] = pts[i].x + pts[i].y;
    }
    var sum_x: i64 = 0;
    var sum_y: i64 = 0;
    for i in 0..pts.len {
        sum_x += pts[i].x;
        sum_y += pts[i].y;
        assert(out[i] == pts[i].x + pts[i].y);
    }
    assert(ps_x == sum_x && ps_y == sum_y);
    print("T2 PASS: par simd for (elem & indexed) over soa_arr exact parity");
}

fn test_t3_simd_soa_non_reduction() {
    var pts: Pt[>..] = [];
    fill_pts(64, pts);
    var exp: i32[>..] = [];
    exp.resize(64, 0);
    for i in 0..64 { exp[i] = pts[i].x + pts[i].y; }

    // 3a. Non-reduction `pts[i].x + pts[i].y`.
    var out1: i32[>..] = [];
    out1.resize(64, 0);
    simd for i in 0..pts.len {
        out1[i] = pts[i].x + pts[i].y;
    }
    for i in 0..64 { assert(out1[i] == exp[i]); }

    // 3b. Non-reduction column-slice projection `pts.x[i] + pts.y[i]`.
    var out2: i32[>..] = [];
    out2.resize(64, 0);
    simd for i in 0..pts.len {
        out2[i] = pts.x[i] + pts.y[i];
    }
    for i in 0..64 { assert(out2[i] == exp[i]); }

    // 3c. Non-monotone SOA gather (`pts[idx[i]].y` & `pts.y[idx[i]]`).
    var idx: i32[>..] = [];
    for i in 0..64 { idx.push(((i * 19 + 7) & 63) as! i32); }
    var gout1: i32[>..] = []; gout1.resize(64, 0);
    var gout2: i32[>..] = []; gout2.resize(64, 0);
    simd for i in 0..idx.len {
        let j = idx[i] as i64;
        if j >= 0 && j < pts.len {
            gout1[i] = pts[j].y;
            gout2[i] = pts.y[j];
        }
    }
    for i in 0..64 {
        let j = idx[i] as i64;
        assert(gout1[i] == pts[j].y && gout2[i] == pts[j].y);
    }

    // 3d. Nested struct inside SOA column (`s[i].sub.a + s[i].sub.b + s[i].y`, `s.sub[i].a`, in-place write).
    var ns: NestedSoa[>..] = [];
    for i in 0..64 {
        ns.push(NestedSoa { sub: Inner { a: (i * 2 + 1) as! i32, b: (i * 5 + 3) as! i32 }, y: (i * 9) as! i32 });
    }
    var nout: i32[>..] = []; nout.resize(64, 0);
    var nout2: i32[>..] = []; nout2.resize(64, 0);
    simd for i in 0..ns.len {
        nout[i] = ns[i].sub.a + ns[i].sub.b + ns[i].y;
        ns[i].sub.a = ns[i].sub.a + 10;
    }
    simd for i in 0..ns.len {
        nout2[i] = ns.sub[i].a + ns.y[i];
    }
    for i in 0..64 {
        let orig_a = (i * 2 + 1) as! i32;
        let orig_b = (i * 5 + 3) as! i32;
        let orig_y = (i * 9) as! i32;
        assert(nout[i] == orig_a + orig_b + orig_y);
        assert(ns[i].sub.a == orig_a + 10);
        assert(nout2[i] == orig_a + 10 + orig_y);
    }

    // 3e. In-place SOA column write `pts[i].x` and `pts[i].y` inside `simd for`.
    simd for i in 0..pts.len {
        let nx = pts[i].x * 2 + 1;
        pts[i].x = nx;
        pts[i].y = pts[i].y + nx;
    }
    for i in 0..64 {
        let orig_x = (i * 3 + 1) as! i32;
        let orig_y = (i * 7 + 100) as! i32;
        let nx = orig_x * 2 + 1;
        assert(pts[i].x == nx && pts[i].y == orig_y + nx);
    }
    print("T3 PASS: non-reduction simd for SOA (pts[i].f, pts.f[i], gather, nested-struct, in-place write) 64/64 exact");
}

fn test_t4_soa_empty_whole_and_zero_field() {
    // 4a. Empty SOA (`len == 0`, `base == NULL`): Light-branch `empty[i].y = 1` write & `empty.y[i]` read
    //     genuinely execute `MemPlace`/`GenColumn` at runtime (no `gs_vany` skip) and MUST NOT deref `NULL - 8k`!
    var empty: Pt[>..] = [];
    let cy = empty.y;
    assert(cy.len == 0);
    var out: i32[>..] = [];
    out.resize(16, 7);
    simd for i in 0..out.len {
        if i < empty.len {
            empty[i].y = 1;
        }
    }
    simd for i in 0..out.len {
        if i < empty.len {
            out[i] = empty[i].y + empty.y[i];
        }
    }
    for i in 0..16 { assert(out[i] == 7); }

    // 4b. Whole-row SOA read AND whole-row SOA write inside `simd for` decline cleanly and run scalar exact.
    var pts: Pt[>..] = [];
    fill_pts(32, pts);
    var wout: i32[>..] = [];
    wout.resize(32, 0);
    simd for i in 0..pts.len {
        let row = pts[i];
        wout[i] = row.x + row.y;
    }
    for i in 0..32 { assert(wout[i] == pts[i].x + pts[i].y); }
    simd for i in 0..pts.len {
        pts[i] = Pt { x: (i + 1) as! i32, y: (i + 2) as! i32, w: 3.0 };
    }
    for i in 0..32 { assert(pts[i].x == (i + 1) as! i32 && pts[i].y == (i + 2) as! i32); }

    // 4c. SOA struct with 0-byte `EmptyTag` field: data cols lower, direct `.tag` access declines cleanly.
    var ptz: PtZ[>..] = [];
    for i in 0..32 { ptz.push(PtZ { x: (i + 5) as! i32, tag: EmptyTag {}, y: (i * 11) as! i32 }); }
    var zout: i32[>..] = [];
    zout.resize(32, 0);
    simd for i in 0..ptz.len {
        zout[i] = ptz[i].x + ptz[i].y;
    }
    for i in 0..32 { assert(zout[i] == ptz[i].x + ptz[i].y); }
    simd for i in 0..ptz.len {
        let _t = ptz[i].tag;
        ptz[i].tag = EmptyTag {};
        zout[i] = ptz[i].x;
    }
    for i in 0..32 { assert(zout[i] == ptz[i].x); }
    // 4d. Nested `for p in pts` over SOA array inside `simd for` declines cleanly (no AoS cast miscompile!).
    var small: Pt[>..] = [];
    fill_pts(8, small);
    var nest_out: i32[>..] = [];
    nest_out.resize(16, 0);
    simd for i in 0..nest_out.len {
        var acc: i32 = 0;
        for p in small {
            acc += p.x + p.y + (i as! i32);
        }
        nest_out[i] = acc;
    }
    var base_sum: i32 = 0;
    for j in 0..8 { base_sum += small[j].x + small[j].y; }
    for i in 0..16 { assert(nest_out[i] == base_sum + 8 * (i as! i32)); }
    print("T4 PASS: empty SOA len==0 Light-branch, whole-row R/W decline, 0-byte .tag, & nested for-in-SOA safe");
}

fn spec_branchless_sum(flags: const u8[:], a: const i32[:], b: const i32[:]) -> i64
    requires flags.len == a.len && a.len == b.len
{
    var acc: i64 = 0;
    for i in 0..a.len {
        let v = if flags[i] != 0 { a[i] } else { b[i] };
        acc += v;
    }
    return acc;
}

fn guarded_oob_sum(a: const i32[:]) -> i64 {
    var acc: i64 = 0;
    for i in 0..(a.len + 1) {
        let v = if i < a.len { a[i] } else { 99 as! i32 };
        acc += v;
    }
    return acc;
}

fn guarded_div_sum(a: const i32[:], d: const i32[:]) -> i64
    requires a.len == d.len
{
    var acc: i64 = 0;
    for i in 0..a.len {
        let v = if d[i] != 0 { a[i] / d[i] } else { 0 as! i32 };
        acc += v;
    }
    return acc;
}

fn guarded_opt_sum(p: const i32&?, a: const i32[:]) -> i64 {
    var acc: i64 = 0;
    for i in 0..a.len {
        let v = if p != null { p + a[i] } else { a[i] };
        acc += v;
    }
    return acc;
}

fn check_c_fn(code_sec: const u8[:], sig: const u8[:], want_ternary: bool) {
    let p = find_bytes(code_sec, sig);
    assert(p >= 0);
    let e = find_bytes(code_sec[p..], "\n}\n");
    assert(e > 0);
    let body = code_sec[p..p + e];
    if want_ternary {
        assert(find_bytes(body, " ? ") >= 0);
    } else {
        assert(find_bytes(body, " ? ") < 0);
        assert(find_bytes(body, "if (") >= 0);
    }
}

fn run_par_ro_check(fl: const u8[:], a: const i32[:], b: const i32[:], out: distinct i32[:])
    requires fl.len == a.len && a.len == b.len && b.len == out.len
{
    par for i in 0..out.len {
        out[i] = if fl[i] != 0 { a[i] } else { b[i] };
    }
}

fn run_par_write_check(fl: const u8[:], buf: distinct i32[:]) requires fl.len == buf.len {
    par for i in 0..buf.len {
        let v = if fl[i] != 0 { buf[i] } else { 0 as! i32 };
        buf[i] = v + 1;
    }
}

fn count_occ(hay: const u8[:], needle: const u8[:]) -> i64 {
    var c: i64 = 0;
    var pos: i64 = 0;
    while pos + needle.len <= hay.len {
        let f = find_bytes(hay[pos..], needle);
        if f < 0 { break; }
        c += 1;
        pos += f + needle.len;
    }
    return c;
}

fn test_t5_bce_probe_expr_and_cli_gates() {
    var flags: u8[>..] = [];
    var a: i32[>..] = [];
    var b: i32[>..] = [];
    var divs: i32[>..] = [];
    var exp: i64 = 0;
    for i in 0..64 {
        let f: u8 = if (i & 1) == 0 { 1 } else { 0 };
        flags.push(f);
        a.push((i * 2 + 3) as! i32);
        b.push((i * 5 + 11) as! i32);
        divs.push(if (i & 1) == 0 { 0 } else { 3 });
        exp += (if f != 0 { (i * 2 + 3) } else { (i * 5 + 11) });
    }
    assert(spec_branchless_sum(flags[..], a[..], b[..]) == exp);

    // Negative runtime controls: `i == a.len`, `len == 0`, div-by-zero, optional null, & `par` runtime parity.
    var exp_oob: i64 = 99;
    for i in 0..a.len { exp_oob += a[i]; }
    assert(guarded_oob_sum(a[..]) == exp_oob);
    var empty: i32[>..] = [];
    assert(guarded_oob_sum(empty[..]) == 99);
    var exp_div: i64 = 0;
    for i in 0..a.len { if divs[i] != 0 { exp_div += a[i] / divs[i]; } }
    assert(guarded_div_sum(a[..], divs[..]) == exp_div);
    assert(guarded_opt_sum(null, a[..]) == exp_oob - 99);
    let ten: i32 = 10;
    assert(guarded_opt_sum(ten, a[..]) == (exp_oob - 99) + 64 * 10);

    var par_out: i32[>..] = []; par_out.resize(64, 0);
    run_par_ro_check(flags[..], a[..], b[..], par_out[..]);
    for i in 0..64 { assert(par_out[i] == (if flags[i] != 0 { a[i] } else { b[i] })); }
    var par_buf: i32[>..] = [];
    for i in 0..64 { par_buf.push((i + 5) as! i32); }
    run_par_write_check(flags[..], par_buf[..]);
    for i in 0..64 { assert(par_buf[i] == (if flags[i] != 0 { (i + 6) as! i32 } else { 1 as! i32 })); }

    // CLI gates: `--simd-report` (no `lane by lane`, no `not under clang`), emitted C inspection, & `--debug` overflow safety.
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var td = temp_dir();
    if td.len == 0 { td.append("."); }
    var probe_src: u8[>..] = []; format(probe_src, td[..], "/gfork_54a_spmd_probe_", pid(), ".goose");
    var probe_c: u8[>..] = []; format(probe_c, td[..], "/gfork_54a_spmd_probe_", pid(), ".c");
    var dbg_src: u8[>..] = []; format(dbg_src, td[..], "/gfork_54a_dbg_ovf_", pid(), ".goose");
    defer {
        let _ = delete_file(probe_src[..]);
        let _ = delete_file(probe_c[..]);
        let _ = delete_file(dbg_src[..]);
    }
    let probe_code = """
import std;
struct In { a: i32 = 0, b: i32 = 0 }
soa struct P { x: i32 = 0, y: i32 = 0 }
soa struct NS { sub: In = In {}, y: i32 = 0 }
fn soa_add(pts: const P[>..]&, out: distinct i32[:]) requires pts.len == out.len {
    simd for i in 0..pts.len { out[i] = pts[i].x + pts[i].y; }
}
fn soa_col_add(pts: const P[>..]&, out: distinct i32[:]) requires pts.len == out.len {
    simd for i in 0..pts.len { out[i] = pts.x[i] + pts.y[i]; }
}
fn soa_gather(pts: const P[>..]&, idx: const i32[:], out: distinct i32[:]) requires idx.len == out.len {
    simd for i in 0..idx.len {
        let j = idx[i] as i64;
        if j >= 0 && j < pts.len { out[i] = pts[j].y; }
    }
}
fn soa_nested(ns: const NS[>..]&, out: distinct i32[:]) requires ns.len == out.len {
    simd for i in 0..ns.len { out[i] = ns[i].sub.a + ns[i].y; }
}
fn soa_empty_wr(pts: P[>..]&, n: i64) {
    simd for i in 0..n { if i < pts.len { pts[i].y = 1; } }
}
export fn spec_yes(fl: const u8[:], a: const i32[:], b: const i32[:]) -> i64 requires fl.len == a.len && a.len == b.len {
    var s: i64 = 0;
    for i in 0..a.len { let v = if fl[i] != 0 { a[i] } else { b[i] }; s += v; }
    return s;
}
export fn spec_no_oob(a: const i32[:]) -> i64 {
    var s: i64 = 0;
    for i in 0..(a.len + 1) { let v = if i < a.len { a[i] } else { 0 as! i32 }; s += v; }
    return s;
}
export fn spec_no_ovf(fl: const u8[:], a: const i32[:]) -> i64 requires fl.len == a.len {
    var s: i64 = 0;
    for i in 0..a.len { let v = if fl[i] != 0 { a[i] + 1 } else { 0 as! i32 }; s += v; }
    return s;
}
export fn spec_no_div(a: const i32[:], d: const i32[:]) -> i64 requires a.len == d.len {
    var s: i64 = 0;
    for i in 0..a.len { let v = if d[i] != 0 { a[i] / d[i] } else { 0 as! i32 }; s += v; }
    return s;
}
export fn spec_no_opt(use_p: bool, x: i32, a: const i32[:]) -> i64 {
    let p: const i32&? = if use_p { x } else { null };
    var s: i64 = 0;
    for i in 0..a.len { let v = if p != null { p + a[i] } else { a[i] }; s += v; }
    return s;
}
export fn spec_no_par_write(fl: const u8[:], buf: distinct i32[:]) requires fl.len == buf.len {
    par for i in 0..buf.len {
        let v = if fl[i] != 0 { buf[i] } else { 0 as! i32 };
        buf[i] = v + 1;
    }
}
export fn spec_no_par_indir(fl: const u8[:], pts: const In[:], idx: distinct i64[:], out: distinct i32[:])
    requires fl.len == idx.len && idx.len == out.len && pts.len > 0
{
    par for i in 0..out.len {
        idx[i] = 0;
        let v = if fl[i] != 0 { pts[idx[i] & 0].a } else { 0 as! i32 };
        out[i] = v;
    }
}
export fn spec_yes_par_ro(fl: const u8[:], a: const i32[:], b: const i32[:], out: distinct i32[:])
    requires fl.len == a.len && a.len == b.len && b.len == out.len
{
    par for i in 0..out.len {
        out[i] = if fl[i] != 0 { a[i] } else { b[i] };
    }
}
fn main() {
    var pts: P[>..] = []; pts.push(P { x: 1, y: 2 });
    var ns: NS[>..] = []; ns.push(NS { sub: In { a: 1, b: 2 }, y: 3 });
    var idx: i32[>..] = [0];
    var out: i32[>..] = [0];
    soa_add(pts, out[..]);
    soa_col_add(pts, out[..]);
    soa_gather(pts, idx[..], out[..]);
    soa_nested(ns, out[..]);
    soa_empty_wr(pts, 1);
}
""";
    assert(write_file(probe_src[..], probe_code));
    var sout: u8[>..] = []; var serr: u8[>..] = [];
    let sav: (const u8[:])[4] = [gbin[..], "check", "--simd-report", probe_src[..]];
    let s_rc = proc::run_args(sav[..], sout, serr);
    if s_rc != 0 { eprint("simd-report err: ", serr[..]); exit(1); }
    // All 5 SOA SIMD loops MUST lower cleanly with zero `not lowered`, zero `lane by lane`, zero `not under clang`!
    assert(count_occ(serr[..], ": simd for: lowered") == 5);
    assert(find_bytes(serr[..], "not lowered") < 0);
    assert(find_bytes(serr[..], "lane by lane") < 0);
    assert(find_bytes(serr[..], "not under clang") < 0);

    // Emit C and verify positive vs negative speculation + guarded `ColPtr(k >= 1)` + `#if GS_SPMD`.
    sout.clear(); serr.clear();
    let cav: (const u8[:])[5] = [gbin[..], "--no-z3", probe_src[..], "-o", probe_c[..]];
    assert(proc::run_args(cav[..], sout, serr) == 0);
    var csrc: u8[>..] = [];
    assert(read_file(probe_c[..], csrc));
    let code_pos = find_bytes(csrc[..], "/* ---- code ---- */");
    assert(code_pos >= 0);
    let code_sec = csrc[code_pos..];
    // Verify `#if GS_SPMD` (without `!GS_SPMD_CLANG`) and `> 0) ?` null-safe ColPtr(k>=1) guard are emitted!
    assert(find_bytes(code_sec, "#if GS_SPMD\n") >= 0);
    assert(find_bytes(code_sec, "> 0) ? (gs_i32 *)") >= 0);

    check_c_fn(code_sec, "static gs_i64 spec_yes_g(", true);
    check_c_fn(code_sec, "static void spec_yes_par_ro_par_g(", true);
    check_c_fn(code_sec, "static gs_i64 spec_no_oob_g(", false);
    check_c_fn(code_sec, "static gs_i64 spec_no_ovf_g(", false);
    check_c_fn(code_sec, "static gs_i64 spec_no_div_g(", false);
    check_c_fn(code_sec, "static gs_i64 spec_no_opt_g(", false);
    check_c_fn(code_sec, "static void spec_no_par_write_par_g(", false);
    check_c_fn(code_sec, "static void spec_no_par_indir_par_g(", false);

    // Verify whole-row SOA, 0-byte SOA field, & nested `for p in soa` decline cleanly with exact diagnostic reasons.
    sout.clear(); serr.clear();
    let dav_dec: (const u8[:])[4] = [gbin[..], "check", "--simd-report", "test/phase54a_cg_spmd_bce_verify.goose"];
    assert(proc::run_args(dav_dec[..], sout, serr) == 0);
    assert(find_bytes(serr[..], "a whole row of an soa array") >= 0);
    assert(find_bytes(serr[..], "a loop over a sequence that differs between iterations") >= 0);

    // Run `--debug` signed overflow negative control (`i32.max + 1` on untaken arm MUST NOT trap!).
    assert(write_file(dbg_src[..], """
import std;
fn check_ovf(fl: const u8[:], a: const i32[:]) -> i64 requires fl.len == a.len {
    var s: i64 = 0;
    for i in 0..a.len { let v = if fl[i] != 0 { a[i] + 1 } else { 0 as! i32 }; s += v; }
    return s;
}
fn main() {
    var fl: u8[>..] = [0, 1];
    var a: i32[>..] = [2147483647, 5];
    assert(check_ovf(fl[..], a[..]) == 6);
}
"""));
    sout.clear(); serr.clear();
    let dav: (const u8[:])[5] = [gbin[..], "run", "--no-z3", "--debug", dbg_src[..]];
    assert(proc::run_args(dav[..], sout, serr) == 0);
    print("T5 PASS: ProbeExpr ?: on safe flow & blocked on OOB/ovf(--debug)/div0/opt/par-write + 5/5 SOA SIMD lowered");
}

fn main() {
    test_t1_par_for_soa();
    test_t2_par_simd_soa();
    test_t3_simd_soa_non_reduction();
    test_t4_soa_empty_whole_and_zero_field();
    test_t5_bce_probe_expr_and_cli_gates();
    print("54A-CG-SPMD-BCE-SPEC ALL 5/5 PASS!");
}
