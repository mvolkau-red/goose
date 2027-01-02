// Stage 54A (`54A-PROVER-ARRAY-HULL-AND-CROSSCHECK`):
// End-to-end verification of:
//   T1: Quantifier-free ArrayValHull Z3 proofs (plain arrays, slices, struct fields, if/else join +
//       tighter-bound rejection, wide i64/u64 shrink, inline helpers, & ML-KEM-768 mont/barrett/NTT/INTT/csubq hulls)
//   T2: 17 fail-closed negative ArrayValHull hazards (partial loop, non-zero start, break, continue,
//       conditional write, cross-index clobber, alias write after/inside loop, single overwrite, unproved assert,
//       post-loop incdec, dynamic array push, defer in loop/if/scalar, unproved loop invariant, local arr assign alias)
//   T3: C2SP CCTV ML-KEM-768 vectors (modulus boundary sweep, OpenSSL 3.5.5 pinned 64-round SHAKE-128 accumulated
//       stream, exhaustive 65,536-input barrett_reduce & mont_reduce bounds, NTT/INTT & basemul vs schoolbook)
//   T4: `tools/verify_claims.goose --cross-check` multi-solver differential soundness check + `--manifest` + fail-closed guards
//   T5: `test/compiler_laws_fuzz.goose --family 8` Prover-Alias Fuzz (0 unknown, 0 prover_bug)
import std, os, fs, proc, test;
import gfork_cluster.ml_kem768;

fn bin_ext() -> const u8[:] {
    #if TARGET_OS == "windows" { return ".exe"; }
    return "";
}

fn find_goose(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    if env("GOOSE_EXE", out) && out.len > 0 && file_exists(out[..]) { return; }
    #if TARGET_OS == "windows" {
        if file_exists("build_win_fast/goose.exe") { out.append("build_win_fast/goose.exe"); return; }
        out.append("build_win/goose.exe");
    } else {
        if file_exists("/home/dadhi/goose_wsl_mod/goose") { out.append("/home/dadhi/goose_wsl_mod/goose"); return; }
        out.append("build/goose");
    }
}

fn write_src(dir: const u8[:], name: const u8[:], body: const u8[:], path_out: u8[>..]&) {
    path_out.clear();
    fs::join(path_out, dir, name);
    assert(write_file(path_out[..], body));
}

fn check_prove(goose: const u8[:], src_path: const u8[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    out.clear(); err.clear();
    return proc::run_args([goose, "check", "--no-cache", "--contracts=prove", "--verdict=claims", src_path],
                          out, err, "", "", 45000);
}

fn build_mock_solver_ex(goose: const u8[:], dir: const u8[:], name: const u8[:], body: const u8[:], bin_out: u8[>..]&) {
    var spath: u8[>..] = [];
    write_src(dir, str(name, ".goose"), body, spath);
    bin_out.clear();
    fs::join(bin_out, dir, str(name, bin_ext()));
    let sp: const u8[:] = spath[..];
    let bp: const u8[:] = bin_out[..];
    var bo: u8[>..] = [];
    var be: u8[>..] = [];
    var cas_dir: u8[>..] = [];
    fs::join(cas_dir, dir, "cas");
    var env_buf: u8[>..] = [];
    env_buf.append("GOOSE_CAS_DIR=");
    env_buf.append(cas_dir[..]);
    env_buf.push(0);
    let rc = proc::run_args([goose, "build", "--fast", "--no-cache", "--no-z3", "--no-bce", sp, "-o", bp], bo, be, "", env_buf[..], 60000);
    if rc != 0 { eprint("build_mock_solver_ex failed: rc=", rc, " sp=", sp, " bp=", bp, " out=", bo[..], " err=", be[..]); }
    assert(rc == 0);
}

fn build_mock_solver(goose: const u8[:], dir: const u8[:], name: const u8[:], verdict: const u8[:], bin_out: u8[>..]&) {
    var src: u8[>..] = [];
    format(src, "import std;\nfn main() { print(\"", verdict, "\"); }\n");
    build_mock_solver_ex(goose, dir, name, src[..], bin_out);
}

fn test_t1_positive_array_hulls(t: test::Suite&, goose: const u8[:], tmp_dir: const u8[:]) {
    var src_path: u8[>..] = [];
    let pos_code = """
import std;
import gfork_cluster.ml_kem768;
struct Box16 { c: i16[32] = [0; 32], }
pure inline fn clamp_inline(x: i16) -> i16 {
    if x < -50 { return -50; }
    if x > 77 { return 77; }
    return x;
}
fn hull_const_plain(a: i16[16]&, k: i64) -> i16 requires k >= 0 && k < 16 ensures result == 7 {
    for i in 0..16 { a[i] = 7; }
    return a[k];
}
fn hull_inline_clamp(b: Box16&, k: i64) -> i16 requires k >= 0 && k < 32 ensures result >= -50 && result <= 77 {
    for i in 0..32 { b.c[i] = clamp_inline(b.c[i]); }
    return b.c[k];
}
fn hull_slice_dyn_wide_i64(s: i64[:], n: i64, k: i64) -> i64 requires s.len == n && n > 0 && k >= 0 && k < n ensures result >= 50000 && result <= 51023 {
    for i in 0..n { s[i] = (s[i] & 1023) + 50000; }
    return s[k];
}
fn hull_u64_lo_hi(u: u64[:], k: i64) -> u64 requires u.len > 0 && k >= 0 && k < u.len ensures result >= 1000 && result <= 1127 {
    for i in 0..u.len { u[i] = (u[i] & 127) + 1000; }
    return u[k];
}
fn hull_if_join(a: i16[16]&, flag: bool, k: i64) -> i16 requires k >= 0 && k < 16 ensures result >= -10 && result <= 31 {
    if flag {
        for i in 0..16 { a[i] = (((a[i] as i64) & 15) - 10) as! i16; }
    } else {
        for i in 0..16 { a[i] = ((a[i] as i64) & 31) as! i16; }
    }
    return a[k];
}
fn main() {
    var p = ml_kem768::Poly {};
    var uo: u16[256] = [0; 256];
    let m0 = ml_kem768::prove_mont_range(0);
    let b0 = ml_kem768::prove_barrett_range(3329);
    let c0 = ml_kem768::prove_csubq_range(-1);
    let n0 = ml_kem768::prove_ntt_barrett_hull(p, 7);
    let in0 = ml_kem768::prove_inv_ntt_mont_hull(p, 13);
    let ch0 = ml_kem768::prove_csubq_hull(p, uo, 5);
    var a16: i16[16] = [0; 16];
    var bx = Box16 {};
    var s64: i64[8] = [1000; 8];
    var u64a: u64[8] = [5000; 8];
    let r1 = hull_const_plain(a16, 3);
    let r2 = hull_inline_clamp(bx, 11);
    let r3 = hull_slice_dyn_wide_i64(s64[..], 8, 2);
    let r4 = hull_u64_lo_hi(u64a[..], 4);
    let r5a = hull_if_join(a16, true, 9);
    let r5b = hull_if_join(a16, false, 9);
    print(m0, b0, c0, n0, in0, ch0, r1, r2, r3, r4, r5a, r5b);
}
""";
    write_src(tmp_dir, "pos_hulls.goose", pos_code, src_path);
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = check_prove(goose, src_path[..], out, err);
    let comb = str(out[..], err[..]);
    let ok = rc == 0 && test::contains(comb[..], "verdict: PASS") &&
             test::contains(comb[..], "0 vacuous, 0 kept, 0 unknown");
    test::check(t, "T1a_positive_array_hulls_and_mlkem_ntt", ok,
                str("rc=", rc, " out=", out[..], " err=", err[..]));

    // Anti-vacuity: `if/else` join `[-10, 5] U [0, 31] = [-10, 31]` MUST reject tighter `<= 20`.
    let tight_fail = """
fn hull_if_join_too_tight(a: i16[16]&, flag: bool, k: i64) -> i16 requires k >= 0 && k < 16 ensures result >= -10 && result <= 20 {
    if flag {
        for i in 0..16 { a[i] = (((a[i] as i64) & 15) - 10) as! i16; }
    } else {
        for i in 0..16 { a[i] = ((a[i] as i64) & 31) as! i16; }
    }
    return a[k];
}
fn main() { var a: i16[16] = [0; 16]; let _ = hull_if_join_too_tight(a, true, 0); let _ = hull_if_join_too_tight(a, false, 0); }
""";
    write_src(tmp_dir, "neg_if_join_tight.goose", tight_fail, src_path);
    let rc_t = check_prove(goose, src_path[..], out, err);
    let comb_t = str(out[..], err[..]);
    test::check(t, "T1b_if_join_rejects_overly_tight_bound",
                rc_t != 0 && test::contains(comb_t[..], "verdict: FAIL"),
                str("rc=", rc_t, " out=", out[..], " err=", err[..]));
}

fn test_t2_negative_fail_closed_hazards(t: test::Suite&, goose: const u8[:], tmp_dir: const u8[:]) {
    let names: (const u8[:])[17] = [
        "neg_01_partial_hi",
        "neg_02_nonzero_lo",
        "neg_03_break",
        "neg_04_continue",
        "neg_05_cond_write",
        "neg_06_cross_idx_clobber",
        "neg_07_alias_after_loop",
        "neg_08_post_single_overwrite",
        "neg_09_alias_inside_loop",
        "neg_10_unproved_assert_taint",
        "neg_11_post_incdec",
        "neg_12_post_push_grow",
        "neg_13_defer_in_loop",
        "neg_14_unproved_loop_inv",
        "neg_15_defer_in_if_branch",
        "neg_16_local_arr_assign_slice_alias",
        "neg_17_defer_scalar_into_loop_hull",
    ];
    let bodies: (const u8[:])[17] = [
        // 1: partial loop 0..128 on i16[256]
        "import std;\nfn f(a: i16[256]&, k: i64) -> i16 requires k >= 0 && k < 256 ensures result >= 0 && result <= 10 {\n    for i in 0..128 { a[i] = 5; }\n    return a[k];\n}\nfn main() { var a: i16[256] = [0; 256]; print(f(a, 0)); }\n",
        // 2: non-zero start 1..256 on i16[256]
        "import std;\nfn f(a: i16[256]&, k: i64) -> i16 requires k >= 0 && k < 256 ensures result >= 0 && result <= 10 {\n    for i in 1..256 { a[i] = 5; }\n    return a[k];\n}\nfn main() { var a: i16[256] = [0; 256]; print(f(a, 0)); }\n",
        // 3: break inside 0..256 loop
        "import std;\nfn f(a: i16[256]&, lim: i64, k: i64) -> i16 requires k >= 0 && k < 256 ensures result >= 0 && result <= 10 {\n    for i in 0..256 { if i == lim { break; } a[i] = 5; }\n    return a[k];\n}\nfn main() { var a: i16[256] = [0; 256]; print(f(a, 5, 0)); }\n",
        // 4: continue inside 0..256 loop
        "import std;\nfn f(a: i16[256]&, skip: i64, k: i64) -> i16 requires k >= 0 && k < 256 ensures result >= 0 && result <= 10 {\n    for i in 0..256 { if i == skip { continue; } a[i] = 5; }\n    return a[k];\n}\nfn main() { var a: i16[256] = [0; 256]; print(f(a, 5, 0)); }\n",
        // 5: conditional write inside loop (branch skips writing a[i])
        "import std;\nfn f(a: i16[256]&, k: i64) -> i16 requires k >= 0 && k < 256 ensures result >= 0 && result <= 10 {\n    for i in 0..256 { if i > 0 { a[i] = 5; } }\n    return a[k];\n}\nfn main() { var a: i16[256] = [0; 256]; print(f(a, 0)); }\n",
        // 6: cross-index clobber inside loop (a[0] = 9999 after a[i] = 5)
        "import std;\nfn f(a: i16[256]&, k: i64) -> i16 requires k >= 0 && k < 256 ensures result >= 0 && result <= 10 {\n    for i in 0..256 { a[i] = 5; a[0] = 9999; }\n    return a[k];\n}\nfn main() { var a: i16[256] = [0; 256]; print(f(a, 0)); }\n",
        // 7: mutable slice alias write AFTER loop
        "import std;\nfn f(a: i16[:], b: i16[:], k: i64) -> i16 requires a.len == 16 && b.len == 16 && k >= 0 && k < 16 ensures result >= 0 && result <= 10 {\n    for i in 0..a.len { a[i] = 5; }\n    b[0] = 9999;\n    return a[k];\n}\nfn main() { var a: i16[16] = [0; 16]; print(f(a[..], a[..], 0)); }\n",
        // 8: single-element overwrite AFTER full Barrett loop on Poly.c
        "import std;\nimport gfork_cluster.ml_kem768;\nfn f(r: ml_kem768::Poly&, k: i64) -> i16 requires k >= 0 && k < 256 ensures result >= -1664 && result <= 1664 {\n    for i in 0..256 { r.c[i] = ml_kem768::barrett_reduce(r.c[i]); }\n    r.c[0] = 30000;\n    return r.c[k];\n}\nfn main() { var r = ml_kem768::Poly {}; print(f(r, 0)); }\n",
        // 9: shifted-slice alias write INSIDE loop
        "import std;\nfn f(a: i16[:], b: i16[:], k: i64) -> i16 requires a.len == 16 && b.len == 16 && k >= 0 && k < 16 ensures result >= 0 && result <= 10 {\n    for i in 0..a.len { a[i] = 5; b[i] = 9999; }\n    return a[k];\n}\nfn main() { var a: i16[16] = [0; 16]; print(f(a[..], a[..], 0)); }\n",
        // 10: unproved assert inside loop must NOT synthesize an untainted hull
        "import std;\nimport os;\nfn f(a: i16[16]&, x: i16, k: i64) -> i16 requires k >= 0 && k < 16 ensures result >= 0 && result <= 10 {\n    for i in 0..16 { assert(x >= 0 && x <= 10); a[i] = x; }\n    return a[k];\n}\nfn main() { var a: i16[16] = [0; 16]; let x = (args().len as! i16); print(f(a, x, 0)); }\n",
        // 11: post-loop IncDec (`a[0]++`) invalidates hull
        "import std;\nfn f(a: i16[16]&, k: i64) -> i16 requires k >= 0 && k < 16 ensures result >= 0 && result <= 5 {\n    for i in 0..16 { a[i] = 5; }\n    a[0]++;\n    return a[k];\n}\nfn main() { var a: i16[16] = [0; 16]; print(f(a, 0)); }\n",
        // 12: post-loop dynamic array `push(9999)` invalidates hull
        "import std;\nfn f(v: i16[>..]&, k: i64) -> i16 requires v.len == 4 && k >= 0 && k < 5 ensures result >= 0 && result <= 10 {\n    for i in 0..v.len { v[i] = 5; }\n    v.push(9999);\n    return v[k];\n}\nfn main() { var v: i16[>..] = [0, 0, 0, 0]; print(f(v, 4)); }\n",
        // 13: `defer` inside loop writes out-of-hull value after `a[i] = 5`
        "import std;\nfn f(a: i16[16]&, k: i64) -> i16 requires k >= 0 && k < 16 ensures result >= 0 && result <= 10 {\n    for i in 0..16 { defer { a[i] = 9999; } a[i] = 5; }\n    return a[k];\n}\nfn main() { var a: i16[16] = [0; 16]; print(f(a, 0)); }\n",
        // 14: unproved loop `invariant` must NOT leak into `ArrayValHull`
        "import std;\nimport os;\nfn f(a: i16[16]&, x: i16, k: i64) -> i16 requires k >= 0 && k < 16 ensures result >= 0 && result <= 10 {\n    for i in 0..16 invariant x >= 0 && x <= 10 { a[i] = x; }\n    return a[k];\n}\nfn main() { var a: i16[16] = [0; 16]; let x = (args().len as! i16); print(f(a, x, 0)); }\n",
        // 15: `defer` inside `if` branch runs at branch exit after loop hull
        "import std;\nimport os;\nfn f(a: i16[16]&, fl: bool, k: i64) -> i16 requires k >= 0 && k < 16 ensures result >= 0 && result <= 10 {\n    if fl { defer { a[0] = 9999; } for i in 0..16 { a[i] = 5; } } else { for i in 0..16 { a[i] = 5; } }\n    return a[k];\n}\nfn main() { var a: i16[16] = [0; 16]; print(f(a, args().len > 1, 0)); }\n",
        // 16: whole-var assign to local array `a = b` invalidates aliasing slice `s = a[..]`
        "import std;\nfn f(k: i64) -> i16 requires k >= 0 && k < 16 ensures result >= 0 && result <= 10 {\n    var a: i16[16] = [0; 16];\n    let s: i16[:] = a[..];\n    for i in 0..16 { s[i] = 5; }\n    var b: i16[16] = [9999; 16];\n    a = b;\n    return s[k];\n}\nfn main() { print(f(0)); }\n",
        // 17: `defer` mutating scalar inside prior `if` block must invalidate before subsequent loop hull
        "import std;\nimport os;\nfn f(a: i16[16]&, fl: bool, k: i64) -> i16 requires k >= 0 && k < 16 ensures result >= 0 && result <= 10 {\n    var x: i16 = 5;\n    if fl { defer { x = 9999; } x = 5; }\n    for i in 0..16 { a[i] = x; }\n    return a[k];\n}\nfn main() { var a: i16[16] = [0; 16]; print(f(a, args().len > 1, 0)); }\n",
    ];
    var spath: u8[>..] = [];
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    for ni in 0..17 {
        write_src(tmp_dir, str(names[ni], ".goose"), bodies[ni], spath);
        let rc = check_prove(goose, spath[..], out, err);
        let comb = str(out[..], err[..]);
        var rejected = rc != 0 && test::contains(comb[..], "verdict: FAIL") && !test::contains(comb[..], "verdict: PASS");
        if ni == 13 {
            // Anti-vacuity for unproved loop invariant: BOTH the false invariant AND the downstream ensures must stay kept (0/2 proved).
            rejected = rejected && test::contains(comb[..], "contracts: 0/2 proved");
        }
        test::check(t, str("T2_", names[ni]), rejected,
                    str("UNSOUND or parse error: rc=", rc, " out=", out[..], " err=", err[..]));
    }
}

// Streaming SHAKE-128 sponge for C2SP CCTV accumulated ML-KEM-768 test vector verification.
struct Shake128Stream {
    st: u64[25] = [0; 25],
    buf: u8[168] = [0; 168],
    pos: i64 = 0,
    squeezing: bool = false,
}

fn shake128_absorb_block(s: Shake128Stream&) {
    for wi in 0..21 {
        let b0 = wi * 8;
        let w = s.buf[b0]
              | ((s.buf[b0 + 1] as u64) << 8)
              | ((s.buf[b0 + 2] as u64) << 16)
              | ((s.buf[b0 + 3] as u64) << 24)
              | ((s.buf[b0 + 4] as u64) << 32)
              | ((s.buf[b0 + 5] as u64) << 40)
              | ((s.buf[b0 + 6] as u64) << 48)
              | ((s.buf[b0 + 7] as u64) << 56);
        s.st[wi] ^= w;
    }
    ml_kem768::keccak_f1600(s.st);
    s.pos = 0;
}

fn shake128_absorb(s: Shake128Stream&, data: const u8[:]) {
    assert(!s.squeezing);
    var p: i64 = 0;
    while p < data.len {
        let take = min(168 - s.pos, data.len - p);
        for i in 0..take { s.buf[s.pos + i] = data[p + i]; }
        s.pos += take;
        p += take;
        if s.pos == 168 { shake128_absorb_block(s); }
    }
}

fn shake128_squeeze(s: Shake128Stream&, out: u8[:]) {
    if !s.squeezing {
        for i in s.pos..168 { s.buf[i] = 0; }
        s.buf[s.pos] ^= 0x1F;
        s.buf[167] ^= 0x80;
        shake128_absorb_block(s);
        s.squeezing = true;
    }
    var p: i64 = 0;
    while p < out.len {
        if s.pos == 168 {
            ml_kem768::keccak_f1600(s.st);
            s.pos = 0;
        }
        let wi = s.pos >> 3;
        let sh = ((s.pos & 7) * 8) as! u64;
        out[p] = ((s.st[wi] >> sh) & 0xFF) as! u8;
        s.pos += 1;
        p += 1;
    }
}

fn test_t3_c2sp_cctv_mlkem_and_algebra(t: test::Suite&) {
    // 3a. Exhaustive verification of `barrett_reduce` over all 65,536 `i16` values + `mont_reduce` extreme bounds.
    var red_ok = true;
    for raw in -32768..32768 {
        let a = raw as! i16;
        let br = ml_kem768::barrett_reduce(a);
        if br < -1664 || br > 1664 { red_ok = false; break; }
        let rem_a = ((raw % 3329) + 3329) % 3329;
        let rem_b = (((br as i64) % 3329) + 3329) % 3329;
        if rem_a != rem_b { red_ok = false; break; }
    }
    let m_probes: i32[7] = [-109084671, -54525952, -3329, 0, 3329, 54525952, 109084671];
    for mi in 0..7 {
        let mr = ml_kem768::mont_reduce(m_probes[mi]);
        if mr < -3328 || mr > 3328 { red_ok = false; }
        let lhs = (((mr as i64) * 65536) % 3329 + 3329) % 3329;
        let rhs = (((m_probes[mi] as i64) % 3329) + 3329) % 3329;
        if lhs != rhs { red_ok = false; }
    }
    test::check(t, "T3a_exhaustive_barrett_and_mont_bounds", red_ok, "barrett_reduce or mont_reduce bound/congruence failed");

    // 3b. NTT/INTT round-trip & `poly_basemul_mont` vs schoolbook negacyclic multiplication mod (X^256 + 1, 3329).
    var p = ml_kem768::Poly {};
    var q = ml_kem768::Poly {};
    for i in 0..256 {
        p.c[i] = (((i * 37 + 19) % 3329) as! i16);
        q.c[i] = (((i * 53 + 11) % 3329) as! i16);
    }
    var school: i64[256] = [0; 256];
    for i in 0..256 {
        for j in 0..256 {
            let prod = (p.c[i] as i64) * q.c[j];
            if i + j < 256 { school[i + j] += prod; }
            else { school[i + j - 256] -= prod; }
        }
    }
    var p_ntt = p;
    var q_ntt = q;
    ml_kem768::ntt_poly(p_ntt);
    ml_kem768::ntt_poly(q_ntt);
    var ntt_rng_ok = true;
    for i in 0..256 {
        if p_ntt.c[i] < -1664 || p_ntt.c[i] > 1664 { ntt_rng_ok = false; }
    }
    var prod_ntt = ml_kem768::Poly {};
    ml_kem768::poly_basemul_mont(p_ntt, q_ntt, prod_ntt);
    ml_kem768::poly_tomont(prod_ntt);
    ml_kem768::inv_ntt_poly(prod_ntt);
    var rt = p_ntt;
    ml_kem768::inv_ntt_poly(rt);
    var alg_ok = ntt_rng_ok;
    for i in 0..256 {
        let got_p = ml_kem768::csubq_pos(ml_kem768::mont_reduce(rt.c[i])) as i64;
        if got_p != p.c[i] { alg_ok = false; break; }
        let exp_m = ((school[i] % 3329) + 3329) % 3329;
        let got_m = ml_kem768::csubq_pos(ml_kem768::mont_reduce(prod_ntt.c[i])) as i64;
        if got_m != exp_m { alg_ok = false; break; }
    }
    test::check(t, "T3b_ntt_intt_and_basemul_schoolbook_parity", alg_ok, "NTT/INTT or basemul schoolbook mismatch");

    // 3c. C2SP CCTV `modulus.txt` boundary sweep (3328 valid vs 3329/3330/3584/4095 invalid across all 3 polys, even+odd slots).
    var ek0: u8[>..] = []; var dk0: u8[>..] = [];
    let seed0: u8[64] = [0x42; 64];
    assert(ml_kem768::keygen_from_seed(seed0[..], ek0, dk0));
    var cctv_mod_ok = ml_kem768::validate_ek(ek0[..]);
    let bvals: i64[5] = [3328, 3329, 3330, 3584, 4095];
    let slots: i64[6] = [0, 1, 255, 256, 512, 767];
    var ct_t: u8[>..] = []; var ss_t: u8[>..] = [];
    let m_t: u8[32] = [0x11; 32];
    for si in 0..6 {
        let coeff = slots[si];
        let pair_off = (coeff / 2) * 3;
        let odd = (coeff & 1) == 1;
        for vi in 0..5 {
            var ek_m: u8[>..] = [];
            ek_m.append(ek0[..]);
            let v = bvals[vi];
            if !odd {
                ek_m[pair_off] = (v & 0xFF) as! u8;
                ek_m[pair_off + 1] = (ek_m[pair_off + 1] & 0xF0) | (((v >> 8) & 0x0F) as! u8);
            } else {
                ek_m[pair_off + 1] = (ek_m[pair_off + 1] & 0x0F) | (((v & 0x0F) << 4) as! u8);
                ek_m[pair_off + 2] = ((v >> 4) & 0xFF) as! u8;
            }
            let want_ok = v < 3329;
            if ml_kem768::validate_ek(ek_m[..]) != want_ok { cctv_mod_ok = false; }
            if !want_ok && ml_kem768::encaps(ek_m[..], m_t[..], ct_t, ss_t) { cctv_mod_ok = false; }
        }
    }
    test::check(t, "T3c_c2sp_cctv_modulus_boundary_sweep", cctv_mod_ok, "C2SP CCTV modulus boundary failed");

    // 3d. C2SP CCTV deterministic SHAKE-128 accumulated stream (64 rounds: keygen/encaps/decaps/implicit-reject),
    // pinned byte-for-byte against independent OpenSSL 3.5.5 (`EVP_PKEY` ML-KEM-768) digest!
    var rng = Shake128Stream {};
    var acc = Shake128Stream {};
    var d32: u8[32] = [0; 32];
    var z32: u8[32] = [0; 32];
    var msg: u8[32] = [0; 32];
    var ct_bad: u8[1088] = [0; 1088];
    var ek: u8[>..] = []; var dk: u8[>..] = [];
    var ct: u8[>..] = []; var ss_e: u8[>..] = [];
    var ss_d: u8[>..] = []; var ss_bad: u8[>..] = [];
    var acc_ok = true;
    for _ in 0..64 {
        shake128_squeeze(rng, d32[..]);
        shake128_squeeze(rng, z32[..]);
        shake128_squeeze(rng, msg[..]);
        shake128_squeeze(rng, ct_bad[..]);
        if !ml_kem768::keygen(d32[..], z32[..], ek, dk) { acc_ok = false; break; }
        if !ml_kem768::encaps(ek[..], msg[..], ct, ss_e) { acc_ok = false; break; }
        if !ml_kem768::decaps(dk[..], ct[..], ss_d) || ss_e[..] != ss_d[..] { acc_ok = false; break; }
        if !ml_kem768::decaps(dk[..], ct_bad[..], ss_bad) || ss_bad[..] == ss_e[..] { acc_ok = false; break; }
        var rej_in: u8[1120] = [0; 1120];
        rej_in[0..32].copy_from(z32[..]);
        rej_in[32..1120].copy_from(ct_bad[..]);
        var exp_rej: u8[32] = [0; 32];
        ml_kem768::shake256(rej_in[..], exp_rej[..]);
        if ss_bad[..] != exp_rej[..] { acc_ok = false; break; }
        shake128_absorb(acc, ek[..]);
        shake128_absorb(acc, dk[..]);
        shake128_absorb(acc, ct[..]);
        shake128_absorb(acc, ss_e[..]);
        shake128_absorb(acc, ss_bad[..]);
    }
    var dig16: u8[16] = [0; 16];
    shake128_squeeze(acc, dig16[..]);
    // Independent OpenSSL 3.5.5 FIPS 203 ML-KEM-768 64-round accumulated digest: `990b8a16d20e373cdc6d5065a0d267ff`
    let exp_ossl: u8[16] = [0x99, 0x0b, 0x8a, 0x16, 0xd2, 0x0e, 0x37, 0x3c,
                            0xdc, 0x6d, 0x50, 0x65, 0xa0, 0xd2, 0x67, 0xff];
    test::check(t, "T3d_c2sp_cctv_accumulated_openssl355_pinned", acc_ok && dig16[..] == exp_ossl[..],
                "C2SP CCTV 64-round accumulated digest mismatch vs OpenSSL 3.5.5");
}

fn test_t4_verify_claims_cross_check(t: test::Suite&, goose: const u8[:], tmp_dir: const u8[:]) {
    var smt_dir: u8[>..] = [];
    fs::join(smt_dir, tmp_dir, "smt_xc");
    assert(fs::make_dirs(smt_dir[..]));
    var empty_dir: u8[>..] = [];
    fs::join(empty_dir, tmp_dir, "smt_empty");
    assert(fs::make_dirs(empty_dir[..]));

    var vc_src: u8[>..] = [];
    let xc_code = """
fn bound_ok(a: i64[16]&, k: i64) -> i64 requires k >= 0 && k < 16 ensures result >= 0 && result <= 255 {
    for i in 0..16 { a[i] = a[i] & 255; }
    return a[k];
}
fn main() { var a: i64[16] = [0; 16]; let _ = bound_ok(a, 1); }
""";
    write_src(tmp_dir, "xc_fixture.goose", xc_code, vc_src);
    var mf_path: u8[>..] = [];
    fs::join(mf_path, tmp_dir, "xc_manifest.json");
    var bad_mf_path: u8[>..] = [];
    fs::join(bad_mf_path, tmp_dir, "xc_manifest_bad.json");
    var mo: u8[>..] = [];
    var me: u8[>..] = [];
    let dump_flag = str("--dump-smt=", smt_dir[..]);
    let drc = proc::run_args([goose, "check", "--no-cache", "--contracts=prove", "--verdict=full",
                              "--format=json", dump_flag[..], vc_src[..]], mo, me, "", "", 45000);
    let mf_bytes: const u8[:] = if mo.len > 0 { mo[..] } else { me[..] };
    assert(drc == 0 && mf_bytes.len > 0);
    assert(write_file(mf_path[..], mf_bytes));
    // Tamper `smt_hash` in manifest to verify `--cross-check --manifest` fails closed.
    var bad_mf: u8[>..] = [];
    bad_mf.append(mf_bytes);
    let hpos = find_bytes(bad_mf[..], "\"smt_hash\":\"");
    assert(hpos >= 0 && hpos + 13 < bad_mf.len);
    bad_mf[hpos + 12] = if bad_mf[hpos + 12] == 'a' { 'b' } else { 'a' };
    assert(write_file(bad_mf_path[..], bad_mf[..]));

    // Use `-O2` (never `--fast` TCC `-O0`, which lacks tail-call opt on recursive JSON parser).
    var vc_bin: u8[>..] = [];
    fs::join(vc_bin, tmp_dir, str("verify_claims_bin", bin_ext()));
    var bo: u8[>..] = [];
    var be: u8[>..] = [];
    var cas_dir: u8[>..] = [];
    fs::join(cas_dir, tmp_dir, "cas");
    var env_buf: u8[>..] = [];
    env_buf.append("GOOSE_CAS_DIR=");
    env_buf.append(cas_dir[..]);
    env_buf.push(0);
    let brc = proc::run_args([goose, "build", "-O2", "--no-cache", "--no-z3", "--no-bce", "tools/verify_claims.goose", "-o", vc_bin[..]],
                             bo, be, "", env_buf[..], 60000);
    assert(brc == 0);

    var m_unsat_a: u8[>..] = [];
    var m_unsat_b: u8[>..] = [];
    var m_sat_a: u8[>..] = [];
    var m_sat_b: u8[>..] = [];
    var m_unk: u8[>..] = [];
    var m_mixed: u8[>..] = [];
    var m_err_sat: u8[>..] = [];
    build_mock_solver(goose, tmp_dir, "mock_unsat_a", "unsat", m_unsat_a);
    build_mock_solver(goose, tmp_dir, "mock_unsat_b", "unsat", m_unsat_b);
    build_mock_solver(goose, tmp_dir, "mock_sat_a", "sat", m_sat_a);
    build_mock_solver(goose, tmp_dir, "mock_sat_b", "sat", m_sat_b);
    build_mock_solver(goose, tmp_dir, "mock_unk", "unknown", m_unk);
    build_mock_solver_ex(goose, tmp_dir, "mock_mixed", "import std;\nfn main() { print(\"sat\\nunsat\"); }\n", m_mixed);
    build_mock_solver_ex(goose, tmp_dir, "mock_err_sat", "import std, os;\nfn main() { print(\"sat\"); exit(1); }\n", m_err_sat);

    let vcb: const u8[:] = vc_bin[..];
    let sdir: const u8[:] = smt_dir[..];
    let edir: const u8[:] = empty_dir[..];
    let mfp: const u8[:] = mf_path[..];
    let bmfp: const u8[:] = bad_mf_path[..];
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    // 4a. Distinct unsat + unsat + --manifest -> PASS (clashes=0, bound_z3>0)
    out.clear(); err.clear();
    let s_uu = str(m_unsat_a[..], ",", m_unsat_b[..]);
    let rc_uu = proc::run_args([vcb, "--cross-check", sdir, "--solvers", s_uu[..], "--manifest", mfp, "--json"],
                               out, err, "", "", 30000);
    test::check(t, "T4a_cross_check_unsat_unsat_manifest_pass",
                rc_uu == 0 && test::contains(out[..], "\"ok\":true") && test::contains(out[..], "\"clashes\":0") &&
                !test::contains(out[..], "\"bound_z3\":0"),
                str("rc=", rc_uu, " out=", out[..], " err=", err[..]));

    // 4b. unsat + unknown -> PASS (fail ONLY on strict sat/unsat clash!)
    out.clear(); err.clear();
    let s_uk = str(m_unsat_a[..], ",", m_unk[..]);
    let rc_uk = proc::run_args([vcb, "--cross-check", sdir, "--solvers", s_uk[..], "--json"],
                               out, err, "", "", 30000);
    test::check(t, "T4b_cross_check_unsat_unknown_no_clash_pass",
                rc_uk == 0 && test::contains(out[..], "\"ok\":true") && test::contains(out[..], "\"clashes\":0") &&
                !test::contains(out[..], "\"unknown_partial\":0"),
                str("rc=", rc_uk, " out=", out[..], " err=", err[..]));

    // 4c. Distinct sat + sat -> PASS (agreement, 0 clashes)
    out.clear(); err.clear();
    let s_ss = str(m_sat_a[..], ",", m_sat_b[..]);
    let rc_ss = proc::run_args([vcb, "--cross-check", sdir, "--solvers", s_ss[..], "--json"],
                               out, err, "", "", 30000);
    test::check(t, "T4c_cross_check_sat_sat_no_clash_pass",
                rc_ss == 0 && test::contains(out[..], "\"ok\":true") && test::contains(out[..], "\"clashes\":0") &&
                !test::contains(out[..], "\"agreed_sat\":0"),
                str("rc=", rc_ss, " out=", out[..], " err=", err[..]));

    // 4d. unsat + sat -> FAIL (strict SOUNDNESS CLASH, rc=1, clashes>0)
    out.clear(); err.clear();
    let rc_us = proc::run_args([vcb, "--cross-check", sdir, "--solver", m_unsat_a[..], "--solver", m_sat_a[..]],
                               out, err, "", "", 30000);
    test::check(t, "T4d_cross_check_unsat_sat_clash_fail",
                rc_us == 1 && test::contains(err[..], "SOUNDNESS CLASH"),
                str("rc=", rc_us, " out=", out[..], " err=", err[..]));

    // 4e. Fail-closed CLI guards: <2 solvers, duplicate solver, empty --solvers, & missing binary -> ALL rc=2
    out.clear(); err.clear();
    let rc_1 = proc::run_args([vcb, "--cross-check", sdir, "--solvers", m_unsat_a[..]], out, err, "", "", 30000);
    var out_d: u8[>..] = []; var err_d: u8[>..] = [];
    let s_dup = str(m_unsat_a[..], ",", m_unsat_a[..]);
    let rc_dup = proc::run_args([vcb, "--cross-check", sdir, "--solvers", s_dup[..]], out_d, err_d, "", "", 30000);
    var out_e: u8[>..] = []; var err_e: u8[>..] = [];
    let rc_emp = proc::run_args([vcb, "--cross-check", sdir, "--solvers", ""], out_e, err_e, "", "", 30000);
    var out_n: u8[>..] = []; var err_n: u8[>..] = [];
    let s_no = str(m_unsat_a[..], ",/nonexistent_solver_54a_missing");
    let rc_no = proc::run_args([vcb, "--cross-check", sdir, "--solvers", s_no[..]], out_n, err_n, "", "", 30000);
    test::check(t, "T4e_cross_check_fail_closed_cli_guards",
                rc_1 == 2 && rc_dup == 2 && rc_emp == 2 && rc_no == 2 &&
                test::contains(err_n[..], "cannot execute solver"),
                str("rc_1=", rc_1, " rc_dup=", rc_dup, " rc_emp=", rc_emp, " rc_no=", rc_no, " err_n=", err_n[..]));

    // 4f. Tampered --manifest, empty smt dir, & strict sat parsing (sat\nunsat & rc=1 sat not treated as strict sat)
    out.clear(); err.clear();
    let rc_tmf = proc::run_args([vcb, "--cross-check", sdir, "--solvers", s_uu[..], "--manifest", bmfp, "--json"],
                                out, err, "", "", 30000);
    var out_ed: u8[>..] = []; var err_ed: u8[>..] = [];
    let rc_ed = proc::run_args([vcb, "--cross-check", edir, "--solvers", s_uu[..], "--json"], out_ed, err_ed, "", "", 30000);
    var out_mx: u8[>..] = []; var err_mx: u8[>..] = [];
    let s_mx = str(m_unsat_a[..], ",", m_mixed[..]);
    let rc_mx = proc::run_args([vcb, "--cross-check", sdir, "--solvers", s_mx[..], "--json"], out_mx, err_mx, "", "", 30000);
    var out_es: u8[>..] = []; var err_es: u8[>..] = [];
    let s_es = str(m_unsat_a[..], ",", m_err_sat[..]);
    let rc_es = proc::run_args([vcb, "--cross-check", sdir, "--solvers", s_es[..], "--json"], out_es, err_es, "", "", 30000);
    test::check(t, "T4f_cross_check_manifest_tamper_empty_and_strict_sat",
                rc_tmf == 1 && rc_ed == 1 &&
                rc_mx == 0 && test::contains(out_mx[..], "\"clashes\":0") && !test::contains(out_mx[..], "\"unknown_partial\":0") &&
                rc_es == 0 && test::contains(out_es[..], "\"clashes\":0") && !test::contains(out_es[..], "\"unknown_partial\":0"),
                str("rc_tmf=", rc_tmf, " rc_ed=", rc_ed, " rc_mx=", rc_mx, " mx=", out_mx[..], " rc_es=", rc_es, " es=", out_es[..]));
}

fn test_t5_prover_alias_fuzz_family(t: test::Suite&, goose: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args([goose, "run", "--no-z3", "--no-bce", "test/compiler_laws_fuzz.goose", "--",
                             goose, "--family", "8", "3", "--seed", "20270101"],
                            out, err, "", "", 120000);
    let ok = rc == 0 && test::contains(out[..], "PASS");
    test::check(t, "T5_compiler_laws_fuzz_family8_prover_alias", ok,
                str("rc=", rc, " out=", out[..], " err=", err[..]));
}

fn main() {
    var goose: u8[>..] = [];
    find_goose(goose);
    var tmp_dir: u8[>..] = [];
    assert(fs::make_temp_dir("gfork_54a_arr_hull_", tmp_dir));
    defer { let _ = fs::remove_tree(tmp_dir[..]); }

    var t = test::begin();
    test_t1_positive_array_hulls(t, goose[..], tmp_dir[..]);
    test_t2_negative_fail_closed_hazards(t, goose[..], tmp_dir[..]);
    test_t3_c2sp_cctv_mlkem_and_algebra(t);
    test_t4_verify_claims_cross_check(t, goose[..], tmp_dir[..]);
    test_t5_prover_alias_fuzz_family(t, goose[..]);
    let rc = test::finish(t, "54A-PROVER-ARRAY-HULL-AND-CROSSCHECK");
    if rc != 0 { exit(rc); }
}
