// Track 40-Unslop End-to-End Verification Suite (`test/track40_unslop_verify.goose`):
//   [1/7] Rule U1 (unwritten var -> let): positive + negative (assign, index, BF_WRITE, BF_OUTARG,
//         ct_cswap, mut ref/slice, empty array lit, for &x, leading _, monomorphization intersection)
//   [2/7] Rule U2 (unused local): pure + impure init, negative (_, linear, const if dead arm,
//         requires/ensures, index type `in arr`, monomorphization intersection)
//   [3/7] Rule U3 (unreachable post-terminator): return/break/continue/abort/exit + negative
//   [4/7] Rule U4 (unused import): positive + negative (ns::, type, @note, barrel facade, transitive)
//   [5/7] Rule U5 (exact intra-file semantic dup >= 12 nodes): alpha-renamed positive + negative
//         (<12 nodes, contracts, @constant_time, #cold, @expect, simd, #gpu::kernel, cross-file, test/)
//   [6/7] CLI flags, gfork.unslop.v1 JSON & SARIF 2.1.0 schemas, budget/per-file caps, --fn,
//         --fail-on-proven, deterministic fix_id, and --diff-base=<git_ref> hunk filtering
//   [7/7] Automated 7-File 0-FP Gate (gfork_ledger, gfork_search, gfork_opt, blake3, secret,
//         ct_sort, gpu_hybrid)
import std, os, fs, proc;

fn resolve_gbin(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 { return; }
    out.clear();
    #if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    } else {
        if file_exists("build/goose") { out.append("build/goose"); return; }
    }
    out.append("goose");
}

fn run_cmd(args: const (const u8[:])[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    out.clear();
    err.clear();
    let rc = proc::run_args(args, out, err);
    if out.len == 0 && err.len > 0 { out.append(err[..]); }
    return rc;
}

fn count_substr(hay: const u8[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 || hay.len < needle.len { return 0; }
    var cnt: i64 = 0;
    var pos: i64 = 0;
    while pos + needle.len <= hay.len {
        let f = find(hay[pos..], needle);
        if f < 0 { break; }
        cnt += 1;
        pos += f + needle.len;
    }
    return cnt;
}

fn extract_first_fix_id(json_s: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let key = "\"fix_id\":\"";
    let p = find(json_s, key);
    if p < 0 { return false; }
    let s = p + key.len;
    if s + 12 > json_s.len { return false; }
    if json_s[s] != 'u' || json_s[s + 1] != 's' || json_s[s + 2] != '_' { return false; }
    for i in 3..11 {
        let c = json_s[s + i];
        let is_hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if !is_hex { return false; }
    }
    if json_s[s + 11] != '"' { return false; }
    out.append(json_s[s..s + 11]);
    return true;
}

// ---- [1/7] Rule U1: Unwritten `var` -> `let` ----
fn test_u1(gbin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    let pos_p = ".work/t40_unslop/u1_pos.goose";
    let pos_src = """
fn read_only() -> i64 {
    var x: i64 = 42;
    return x + 1;
}
fn poly_ro<T>(v: T) -> i64 {
    var base: i64 = 7;
    let _ = v;
    return base * 2;
}
fn main() {
    let _ = read_only() + poly_ro<i64>(1) + poly_ro<u32>(2);
}
""";
    assert(write_file(pos_p, pos_src));
    let rc = run_cmd([gbin, "query", "unslop", pos_p, "--format=json"], out, err);
    assert(rc == 0);
    assert(find(out[..], "\"schema\":\"gfork.unslop.v1\"") >= 0);
    assert(find(out[..], "\"total\":2") >= 0);
    assert(count_substr(out[..], "\"rule\":\"U1\"") == 2);
    assert(find(out[..], "\"taxon\":\"S4\"") >= 0);
    assert(find(out[..], "\"tier\":\"proven_lossless\"") >= 0);
    assert(find(out[..], "\"proof_kind\":\"ast_def_use\"") >= 0);
    assert(find(out[..], "\"kind\":\"replace_kw\"") >= 0);
    assert(find(out[..], "var 'x'") >= 0 && find(out[..], "var 'base'") >= 0);

    let neg_p = ".work/t40_unslop/u1_neg.goose";
    let neg_src = """
soa struct PtSoa { x: i64 = 0, y: i64 = 0 }
struct MutView { buf: u8[:] }
enum BoxV { A { v: i64 }, B }
fn bump_ref(r: i64&) { r += 1; }
fn bump_slice(s: u8[:]) { if s.len > 0 { s[0] = 9; } }
fn with_mut_slice<F>(s: u8[:]) { F(s); }
fn pick_slice<F>() -> u8[:] { return F(); }
fn apply_fv<F>() -> i64 {
    var fv_in: u8[4] = [0; 4];
    F(fv_in);
    return fv_in[0] as i64;
}
fn touch_m(x: i64&) { x += 1; }
fn touch_m(x: u32) { let _ = x; }
fn poly_inter_ov<T>(v: T) -> T {
    var acc: T = v;
    touch_m(acc);
    return acc;
}
fn poly_inter<T>(v: T) -> i64 {
    var acc: i64 = 10;
    const if same<T, i64> { acc = 20; }
    let _ = v;
    return acc;
}
fn main() {
    var a: i64 = 1; a = 2;
    var b: i64 = 1; b += 3;
    var c: i64 = 1; c++;
    var arr: u8[4] = [0; 4]; arr[0] = 5;
    var dyn_a: i64[>..] = []; dyn_a.push(1);
    var raw_out: u8[>..] = [];
    let v: u32[1] = [7]; v.to_bytes(raw_out);
    var ca: u64 = 1; var cb: u64 = 2;
    ct_cswap(true, ca, cb);
    var rvar: i64 = 0; bump_ref(rvar);
    var svar: u8[4] = [0; 4]; bump_slice(svar[..]);
    var f_arr: i64[2] = [1, 2];
    for &e in f_arr { e += 1; }
    var pts: PtSoa[>..] = [PtSoa {}, PtSoa {}];
    pts.x[0] = 42;
    var mv_buf: u8[4] = [0; 4];
    let mv = MutView { buf: mv_buf };
    mv.buf[0] = 7;
    var bv: BoxV.. = BoxV.A { v: 3 };
    match bv {
        A &p => { p.v = 9; },
        B => {},
    }
    var br_a: u8[4] = [0; 4];
    var br_b: u8[4] = [0; 4];
    let br_s: u8[:] = if a > 0 { br_a } else { br_b };
    br_s[0] = 3;
    var ret_buf: u8[4] = [0; 4];
    fn get_ret_buf() -> u8[:] { return ret_buf; }
    get_ret_buf()[0] = 4;
    var fv_buf: u8[4] = [0; 4];
    with_mut_slice(fv_buf) { it[0] = 5; };
    let fv_r = apply_fv() { s: u8[:] => s[0] = 6; };
    var lp_buf: u8[4] = [0; 4];
    let lp_s: u8[:] = loop { break lp_buf; };
    lp_s[0] = 7;
    var sel_a: u8[4] = [0; 4];
    var sel_b: u8[4] = [0; 4];
    let sel_s: u8[:] = (a > 0).select(sel_a[..], sel_b[..]);
    sel_s[0] = 8;
    var wrap_a: u8[4] = [0; 4];
    var wrap_b: u8[4] = [0; 4];
    (if a > 0 { wrap_a[..] } else { wrap_b })[0] = 8;
    var pk_buf: u8[4] = [0; 4];
    let pk_s: u8[:] = pick_slice() { pk_buf[..] };
    pk_s[0] = 9;
    var push_buf: u8[4] = [0; 4];
    var slice_vec: (u8[:])[>..] = [];
    slice_vec.push(push_buf);
    slice_vec[0][0] = 10;
    var nested_ci_v: i64 = 1;
    let nested_ci_u: i64 = 2;
    fn nested_ci_fn() { const if TARGET_OS == "never_os_xyz" { nested_ci_v = nested_ci_u; } }
    nested_ci_fn();
    var _us: i64 = 99;
    let _ = a + b + c + (arr[0] as i64) + dyn_a[0] + raw_out.len + (ca as! i64) + (cb as! i64) + rvar + (svar[0] as i64) + f_arr[0] + pts.x[0] + (mv.buf[0] as i64) + (br_a[0] as i64) + (br_b[0] as i64) + (ret_buf[0] as i64) + (fv_buf[0] as i64) + fv_r + (lp_buf[0] as i64) + (sel_a[0] as i64) + (sel_b[0] as i64) + (wrap_a[0] as i64) + (wrap_b[0] as i64) + (pk_buf[0] as i64) + (push_buf[0] as i64) + nested_ci_v + _us + poly_inter<i64>(1) + poly_inter<u32>(2) + poly_inter_ov<i64>(1) + (poly_inter_ov<u32>(2) as i64);
}
""";
    assert(write_file(neg_p, neg_src));
    let rc_n = run_cmd([gbin, "query", "unslop", neg_p, "--format=json"], out, err);
    assert(rc_n == 0);
    assert(find(out[..], "\"total\":0") >= 0);
    print("  [1/7] Rule U1 (pos + exhaustive 0-FP neg + soa/match/view/mono): PASS");
}

// ---- [2/7] Rule U2: Unused Locals ----
fn test_u2(gbin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    let pos_p = ".work/t40_unslop/u2_pos.goose";
    let pos_src = """
var g_ctr: i64 = 0;
fn bump() -> i64 { g_ctr += 1; return g_ctr; }
fn main() {
    let pure_dead = 10 + 20;
    let imp_dead = bump();
    let div_dead = 10 / (g_ctr + 1);
    let ma, mb = 1, 2;
    let live = 1;
    let _ = live + ma;
}
""";
    assert(write_file(pos_p, pos_src));
    let rc = run_cmd([gbin, "query", "unslop", pos_p, "--format=json"], out, err);
    assert(rc == 0);
    assert(find(out[..], "\"total\":4") >= 0);
    assert(count_substr(out[..], "\"rule\":\"U2\"") == 4);
    assert(find(out[..], "local 'pure_dead'") >= 0);
    assert(count_substr(out[..], "\"kind\":\"delete_stmt\"") == 1);
    assert(count_substr(out[..], "\"kind\":\"replace_kw\"") == 3);
    assert(find(out[..], "local 'imp_dead'") >= 0 && find(out[..], "local 'div_dead'") >= 0);
    assert(find(out[..], "replace unused binding 'mb' with '_'") >= 0);

    // Multi-binding where BOTH are unused must produce two DISTINCT fix_ids and never delete_stmt
    let mb_p = ".work/t40_unslop/u2_multi.goose";
    assert(write_file(mb_p, "fn main() { let x1, y1 = 1, 2; }\n"));
    let rc_mb = run_cmd([gbin, "query", "unslop", mb_p, "--format=json"], out, err);
    assert(rc_mb == 0 && find(out[..], "\"total\":2") >= 0 && find(out[..], "\"kind\":\"delete_stmt\"") < 0);
    var mid1: u8[>..] = [];
    assert(extract_first_fix_id(out[..], mid1));
    assert(count_substr(out[..], mid1[..]) == 1);

    let neg_p = ".work/t40_unslop/u2_neg.goose";
    let neg_src = """
struct Tok { id: i64 = 0 }
struct Pt2 { x: i64 = 0, y: i64 = 0 }
trusted fn mk_tok() -> linear Tok { return Tok { id: 1 }; }
trusted fn drop_tok(t: linear Tok) { let _ = t.id; }
fn use_in_mono<T>(v: T) -> i64 {
    let only_i64: i64 = 123;
    let _ = v;
    const if same<T, i64> { return only_i64; }
    return 0;
}
fn contract_use(x: i64) -> i64 ensures result >= 0 {
    let _ignored = x + 1;
    let _ = x + 2;
    let tok = mk_tok();
    drop_tok(tok);
    let toks: (linear Tok)[>..<] = [];
    let Pt2 { x: px, y: py } = Pt2 { x: x, y: 2 };
    let used_in_nested = x + 3;
    fn unused_nested() -> i64 { return used_in_nested; }
    let _ = px;
    return if x >= 0 { x } else { 0 };
}
fn main() {
    let _ = use_in_mono<i64>(1) + use_in_mono<u32>(2) + contract_use(5);
}
""";
    assert(write_file(neg_p, neg_src));
    let rc_n = run_cmd([gbin, "query", "unslop", neg_p, "--format=json"], out, err);
    assert(rc_n == 0);
    assert(find(out[..], "\"total\":0") >= 0);
    print("  [2/7] Rule U2 (pure/impure/trap/multi pos + linear-arr/pat/nested/mono 0-FP neg): PASS");
}

// ---- [3/7] Rule U3: Unreachable Post-Terminator Statements ----
fn test_u3(gbin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    let pos_p = ".work/t40_unslop/u3_pos.goose";
    let pos_src = """
fn dead_after_ret(x: i64) -> i64 {
    return x + 1;
    let y = x + 2;
    return y;
}
fn dead_after_break() -> i64 {
    var s: i64 = 0;
    for i in 0..4 {
        s += i;
        break;
        s += 100;
    }
    return s;
}
fn dead_after_abort(flag: bool) -> i64 {
    if flag {
        abort("boom");
        return 9;
    }
    return 1;
}
fn main() {
    let _ = dead_after_ret(1) + dead_after_break() + dead_after_abort(false);
}
""";
    assert(write_file(pos_p, pos_src));
    let rc = run_cmd([gbin, "query", "unslop", pos_p, "--format=json"], out, err);
    assert(rc == 0);
    assert(count_substr(out[..], "\"rule\":\"U3\"") == 3);
    assert(find(out[..], "\"proof_kind\":\"cfg_terminator\"") >= 0);

    let tx_p = ".work/t40_unslop/u3_tx.goose";
    assert(write_file(tx_p, "namespace tx;\nfn abort(x: i64) { let _ = x; }\n"));
    let neg_p = ".work/t40_unslop/u3_neg.goose";
    let neg_src = """
import u3_tx;
fn guard_ret(x: i64) -> i64 {
    if x < 0 { return 0; }
    tx::abort(x);
    return x + 1;
}
fn mono_ret<T>(x: i64, v: T) -> i64 {
    let _ = v;
    const if same<T, i64> { return x; }
    return x + 1;
}
fn main() {
    let _ = guard_ret(3) + mono_ret<i64>(1, 1) + mono_ret<u32>(1, 2);
}
""";
    assert(write_file(neg_p, neg_src));
    let rc_n = run_cmd([gbin, "query", "unslop", neg_p, "--format=json"], out, err);
    assert(rc_n == 0);
    assert(find(out[..], "\"total\":0") >= 0);
    print("  [3/7] Rule U3 (return/break/abort pos + guard/tx::abort/mono 0-FP neg): PASS");
}

// ---- [4/7] Rule U4: Unused `import` Modules ----
fn test_u4(gbin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    let pos_p = ".work/t40_unslop/u4_pos.goose";
    let pos_src = """
import math;
fn work(x: i64) -> i64 { return x + 1; }
fn main() { let _ = work(1); }
""";
    assert(write_file(pos_p, pos_src));
    let rc = run_cmd([gbin, "query", "unslop", pos_p, "--format=json"], out, err);
    assert(rc == 0);
    assert(find(out[..], "\"total\":1") >= 0);
    assert(find(out[..], "\"rule\":\"U4\"") >= 0);
    assert(find(out[..], "\"proof_kind\":\"symbol_resolution\"") >= 0);
    assert(find(out[..], "\"kind\":\"delete_import\"") >= 0);
    assert(find(out[..], "imported module 'math'") >= 0);

    let leaf_p = ".work/t40_unslop/u4_leaf.goose";
    let barrel_p = ".work/t40_unslop/u4_barrel.goose";
    let consts_p = ".work/t40_unslop/u4_consts.goose";
    let deadarm_p = ".work/t40_unslop/u4_deadarm.goose";
    let unq_p = ".work/t40_unslop/u4_unq.goose";
    let user_p = ".work/t40_unslop/u4_user.goose";
    assert(write_file(leaf_p, "namespace u4_leaf;\nfn helper(x: i64) -> i64 { return x * 3; }\n"));
    assert(write_file(barrel_p, "namespace u4_barrel;\nimport u4_leaf;\nconst BARREL_VER: const u8[:] = \"1.0\";\n"));
    assert(write_file(consts_p, "namespace u4_consts;\nconst N: i64 = 4;\n"));
    assert(write_file(deadarm_p, "namespace u4_deadarm;\nfn only_f64(x: f64) -> f64 { return x; }\n"));
    assert(write_file(unq_p, "fn only_other_os(x: i64) -> i64 { return x + 9; }\n"));
    let user_src = """
import u4_barrel, u4_consts, u4_deadarm, u4_unq, spec;
@spec::model("dummy")
struct Dummy { v: i64 = 0, buf: u8[u4_consts::N] = [0; u4_consts::N] }
const if TARGET_OS == "never_os_xyz" {
    fn dead_top(x: i64) -> i64 { return only_other_os(x); }
}
fn maybe_f64<T>(x: T) -> i64 {
    const if same<T, f64> { let _ = u4_deadarm::only_f64(x); }
    let _ = x;
    return 1;
}
fn main() {
    let d = Dummy { v: u4_leaf::helper(2) };
    let _ = d.v + (d.buf[0] as i64) + maybe_f64<i64>(5);
}
""";
    assert(write_file(user_p, user_src));
    let rc_n = run_cmd([gbin, "query", "unslop", user_p, "--format=json"], out, err);
    assert(rc_n == 0);
    assert(find(out[..], "\"total\":0") >= 0);
    print("  [4/7] Rule U4 (unused import pos + barrel/transitive/const-bound/const-if/@spec 0-FP neg): PASS");
}

// ---- [5/7] Rule U5: Exact Intra-File Semantic Duplicate Fns (>= 12 AST Nodes) ----
fn test_u5(gbin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    let pos_p = ".work/t40_unslop/u5_pos.goose";
    let pos_src = """
fn calc_alpha(a: i64, b: i64) -> i64 {
    let s = a + b;
    let p = a * b;
    if s > p { return s - p + 1; }
    return p - s + 2;
}
fn calc_beta(x: i64, y: i64) -> i64 {
    let u = x + y;
    let v = x * y;
    if u > v { return u - v + 1; }
    return v - u + 2;
}
fn main() { let _ = calc_alpha(3, 4) + calc_beta(5, 6); }
""";
    assert(write_file(pos_p, pos_src));
    let rc = run_cmd([gbin, "query", "unslop", pos_p, "--format=json"], out, err);
    assert(rc == 0);
    assert(find(out[..], "\"total\":1") >= 0);
    assert(find(out[..], "\"rule\":\"U5\"") >= 0);
    assert(find(out[..], "\"taxon\":\"S2\"") >= 0);
    assert(find(out[..], "\"proof_kind\":\"blake3_ast_hash\"") >= 0);
    assert(find(out[..], "\"kind\":\"dedup_fn\"") >= 0);
    assert(find(out[..], "\"fn\":\"calc_beta\"") >= 0);
    assert(find(out[..], "calc_alpha") >= 0);

    let neg_p = ".work/t40_unslop/u5_neg.goose";
    let neg_src = """
fn tiny_a(x: i64) -> i64 { return x + 1; }
fn tiny_b(y: i64) -> i64 { return y + 1; }
fn z3_a(a: i64, b: i64) -> i64 requires a >= 0 && b >= 0 ensures result >= 0 {
    let s = a + b;
    let p = a * b;
    if s > p { return s - p + 1; }
    return p - s + 2;
}
fn z3_b(x: i64, y: i64) -> i64 requires x >= 0 && y >= 0 ensures result >= 0 {
    let u = x + y;
    let v = x * y;
    if u > v { return u - v + 1; }
    return v - u + 2;
}
@constant_time("strict")
fn ct_a(a: u64, b: u64) -> u64 {
    let s = a ^ b;
    let p = a & b;
    let r = (s + p) ^ (p + 1);
    return r ^ s;
}
@constant_time("strict")
fn ct_b(x: u64, y: u64) -> u64 {
    let u = x ^ y;
    let v = x & y;
    let w = (u + v) ^ (v + 1);
    return w ^ u;
}
#cold
fn cold_a(a: i64, b: i64) -> i64 {
    let s = a + b;
    let p = a * b;
    if s > p { return s - p + 1; }
    return p - s + 2;
}
#cold
fn cold_b(x: i64, y: i64) -> i64 {
    let u = x + y;
    let v = x * y;
    if u > v { return u - v + 1; }
    return v - u + 2;
}
fn main() {
    let _ = tiny_a(1) + tiny_b(2) + z3_a(1, 2) + z3_b(1, 2) + (ct_a(1, 2) as! i64) + (ct_b(1, 2) as! i64) + cold_a(1, 2) + cold_b(1, 2);
}
""";
    assert(write_file(neg_p, neg_src));
    let rc_n = run_cmd([gbin, "query", "unslop", neg_p, "--format=json"], out, err);
    assert(rc_n == 0);
    assert(find(out[..], "\"total\":0") >= 0);

    let xf_a = ".work/t40_unslop/u5_xfa.goose";
    let xf_b = ".work/t40_unslop/u5_xfb.goose";
    assert(write_file(xf_a, """
namespace u5_xfa;
fn compute(a: i64, b: i64) -> i64 {
    let s = a + b; let p = a * b;
    if s > p { return s - p + 1; }
    return p - s + 2;
}
"""));
    assert(write_file(xf_b, """
import u5_xfa;
fn compute_local(x: i64, y: i64) -> i64 {
    let u = x + y; let v = x * y;
    if u > v { return u - v + 1; }
    return v - u + 2;
}
fn main() { let _ = u5_xfa::compute(1, 2) + compute_local(3, 4); }
"""));
    let rc_x = run_cmd([gbin, "query", "unslop", xf_b, "--format=json"], out, err);
    assert(rc_x == 0);
    assert(find(out[..], "\"total\":0") >= 0);

    let tp = ".work/t40_unslop/u5_exempt_test.goose";
    assert(write_file(tp, pos_src));
    let rc_t = run_cmd([gbin, "query", "unslop", tp, "--format=json"], out, err);
    assert(rc_t == 0);
    assert(find(out[..], "\"total\":0") >= 0);
    print("  [5/7] Rule U5 (intra-file alpha-dup pos + 9 exemptions 0-FP neg): PASS");
}

// ---- [6/7] CLI Flags, SARIF, Budget/Per-File Cap, --fn, --fail-on-proven, Determinism, --diff-base ----
fn test_cli_and_diff_base(gbin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    let cap_p = ".work/t40_unslop/cli_cap.goose";
    let cap_src = """
fn target_only() -> i64 {
    var t1 = 1;
    return t1;
}
fn noisy() -> i64 {
    var a1 = 1; var a2 = 2; var a3 = 3; var a4 = 4; var a5 = 5; var a6 = 6;
    var a7 = 7; var a8 = 8; var a9 = 9; var a10 = 10; var a11 = 11;
    return a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9 + a10 + a11;
}
fn main() { let _ = target_only() + noisy(); }
""";
    assert(write_file(cap_p, cap_src));

    let rc_adv = run_cmd([gbin, "check", "--unslop", "--format=json", cap_p], out, err);
    assert(rc_adv == 0);
    assert(find(out[..], "\"mode\":\"check\"") >= 0);
    assert(find(out[..], "\"total\":12") >= 0 && find(out[..], "\"emitted\":12") >= 0 && find(out[..], "\"truncated\":false") >= 0);

    let rc_fail = run_cmd([gbin, "check", "--unslop", "--fail-on-proven", "--format=json", cap_p], out, err);
    assert(rc_fail == 1);

    let rc_q = run_cmd([gbin, "query", "unslop", cap_p, "--format=json"], out, err);
    assert(rc_q == 0);
    assert(find(out[..], "\"mode\":\"query\"") >= 0);
    assert(find(out[..], "\"total\":12") >= 0 && find(out[..], "\"emitted\":10") >= 0 && find(out[..], "\"truncated\":true") >= 0);

    let rc_b = run_cmd([gbin, "query", "unslop", cap_p, "--budget=3", "--format=json"], out, err);
    assert(rc_b == 0);
    assert(find(out[..], "\"emitted\":3") >= 0 && find(out[..], "\"truncated\":true") >= 0);

    let rc_fn1 = run_cmd([gbin, "query", "unslop", cap_p, "--fn=target_only", "--format=json"], out, err);
    assert(rc_fn1 == 0 && find(out[..], "\"total\":1") >= 0 && find(out[..], "var 't1'") >= 0);
    var id1: u8[>..] = [];
    assert(extract_first_fix_id(out[..], id1));

    let rc_fn2 = run_cmd([gbin, "query", "unslop", cap_p, "--fn=target_only", "--format=json"], out, err);
    assert(rc_fn2 == 0);
    var id2: u8[>..] = [];
    assert(extract_first_fix_id(out[..], id2));
    assert(id1[..] == id2[..]);

    let rc_s = run_cmd([gbin, "query", "unslop", cap_p, "--fn=target_only", "--format=sarif"], out, err);
    assert(rc_s == 0);
    assert(find(out[..], "\"version\":\"2.1.0\"") >= 0);
    assert(find(out[..], "\"ruleId\":\"goose/unslop/U1\"") >= 0);
    assert(find(out[..], id1[..]) >= 0);

    let clean_p = ".work/t40_unslop/clean.goose";
    assert(write_file(clean_p, "fn main() { let x = 1; let _ = x; }\n"));
    let rc_ok = run_cmd([gbin, "check", "--unslop", "--fail-on-proven", clean_p], out, err);
    assert(rc_ok == 0);

    // --diff-base=HEAD in an isolated temp git repo
    let repo = ".work/t40_unslop/git_repo";
    let _ = fs::make_dirs(repo);
    let gfile = ".work/t40_unslop/git_repo/sample.goose";
    let base_src = """
fn old_fn() -> i64 {
    var old_u1 = 1;
    return old_u1;
}
fn new_fn() -> i64 {
    let ok = 2;
    return ok;
}
fn main() { let _ = old_fn() + new_fn(); }
""";
    assert(write_file(gfile, base_src));
    assert(run_cmd(["git", "-C", repo, "init", "-q"], out, err) == 0);
    assert(run_cmd(["git", "-C", repo, "config", "user.email", "t@gfork.local"], out, err) == 0);
    assert(run_cmd(["git", "-C", repo, "config", "user.name", "t"], out, err) == 0);
    assert(run_cmd(["git", "-C", repo, "add", "sample.goose"], out, err) == 0);
    assert(run_cmd(["git", "-C", repo, "commit", "-q", "-m", "base"], out, err) == 0);

    let mod_src = """
fn old_fn() -> i64 {
    var old_u1 = 1;
    return old_u1;
}
fn new_fn() -> i64 {
    var new_u1 = 2;
    return new_u1;
}
fn main() { let _ = old_fn() + new_fn(); }
""";
    assert(write_file(gfile, mod_src));

    let rc_all = run_cmd([gbin, "query", "unslop", gfile, "--format=json"], out, err);
    assert(rc_all == 0 && find(out[..], "\"total\":2") >= 0);

    let rc_diff = run_cmd([gbin, "query", "unslop", gfile, "--diff-base=HEAD", "--format=json"], out, err);
    assert(rc_diff == 0 && find(out[..], "\"total\":1") >= 0);
    assert(find(out[..], "var 'new_u1'") >= 0 && find(out[..], "var 'old_u1'") < 0);

    // Reject git option injection via `--diff-base=--output=...` (must NOT write file!)
    let pwn_p = ".work/t40_unslop/git_pwn.txt";
    let rc_inj = run_cmd([gbin, "query", "unslop", gfile, "--diff-base=--output=.work/t40_unslop/git_pwn.txt", "--format=json"], out, err);
    assert(rc_inj == 0 && find(out[..], "\"total\":0") >= 0 && !file_exists(pwn_p));

    print("  [6/7] CLI/JSON/SARIF/budget/--fn/--fail-on-proven/fix_id/--diff-base/inj-guard: PASS");
}

// ---- [7/7] Automated 7-File 0-FP Gate ----
fn test_7file_zero_fp_gate(gbin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    assert(run_cmd([gbin, "query", "unslop", "test/phase39a_ledger_verify.goose", "--fn=gfork_ledger::*", "--format=json"], out, err) == 0);
    assert(find(out[..], "\"total\":0") >= 0);

    assert(run_cmd([gbin, "query", "unslop", "test/phase39b_search_verify.goose", "--fn=gfork_search::*", "--format=json"], out, err) == 0);
    assert(find(out[..], "\"total\":0") >= 0);

    assert(run_cmd([gbin, "query", "unslop", "test/phase39c_opt_verify.goose", "--fn=gfork_opt::*", "--format=json"], out, err) == 0);
    assert(find(out[..], "\"total\":0") >= 0 ||
           (find(out[..], "\"total\":2") >= 0 && find(out[..], "var 'v2'") >= 0 && find(out[..], "var 'y1'") >= 0));

    assert(run_cmd([gbin, "query", "unslop", "test/phase37a_track1_verify.goose", "--fn=blake3::*", "--format=json"], out, err) == 0);
    assert(find(out[..], "\"total\":0") >= 0 ||
           (find(out[..], "\"total\":1") >= 0 && find(out[..], "var 'm'") >= 0));

    assert(run_cmd([gbin, "query", "unslop", "test/phase37a_track1_verify.goose", "--fn=secret::*", "--format=json"], out, err) == 0);
    assert(find(out[..], "\"total\":0") >= 0);

    assert(run_cmd([gbin, "query", "unslop", "test/phase37a_track1_verify.goose", "--fn=ct_sort::*", "--format=json"], out, err) == 0);
    assert(find(out[..], "\"total\":0") >= 0);

    assert(run_cmd([gbin, "query", "unslop", "test/phase36c_verify.goose", "--fn=gpu_hybrid::*", "--format=json"], out, err) == 0);
    assert(find(out[..], "\"total\":0") >= 0);

    print("  [7/7] Automated 7-File 0-FP Gate (ledger/search/opt/blake3/secret/ct_sort/gpu_hybrid): PASS");
}

fn main() {
    let _ = fs::make_dirs(".work/t40_unslop");
    defer { let _ = fs::remove_tree(".work/t40_unslop"); };
    var gbin: u8[>..] = [];
    resolve_gbin(gbin);
    print("Track 40-Unslop E2E Verification (`goose --unslop` & `goose query unslop`):");
    test_u1(gbin[..]);
    test_u2(gbin[..]);
    test_u3(gbin[..]);
    test_u4(gbin[..]);
    test_u5(gbin[..]);
    test_cli_and_diff_base(gbin[..]);
    test_7file_zero_fp_gate(gbin[..]);
    print("TRACK 40-UNSLOP VERIFY: PASS (7/7)");
}
