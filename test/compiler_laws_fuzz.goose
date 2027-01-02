// Stage 36B Track 2 + Stage 37A Track 4 + Stage 38A V2/V3/V4: 9-Oracle Differential Compiler-Law Fuzzer.
// Deterministically generates programs across 9 targeted bug-class families:
//   [0] `#554` multi-return + inlining + narrow `u8`/`u16` widening + Z3 contracts
//   [1] recursive call-cycle & container reference stores (aliasing/provenance)
//   [2] `linear` + `defer` + `replace` + move + early return ownership
//   [3] `coro fn` generators + growing arrays + sub-slices + guarded `match`
//   [4] wrapping `u64` bitwise masks + Euclidean signed `%` + `select` + `par for` reduction + Z3
//   [5] Stage 38A V2: `vsimd` FMA (`fma_f32x8`) + `i16x16`/`i8x32` widening/dot + WASM `v128` bit-exact parity
//   [6] `53C-RELATIONAL-TVAL` IssueMut mined historical bug motifs
//   [7] `53C-RELATIONAL-TVAL` EMI++ Worsen-Then-Optimize + Proof-Quaking
//   [8] `54A-PROVER-ARRAY-HULL-AND-CROSSCHECK` Prover-Alias & quantifier-free ArrayValHull fuzzing
//
// Runs EVERY generated program through all 9 soundness oracles:
//   (1) TinyCC JIT (`goose run --no-cache`)
//   (2) `--profile checked` (debug overflow + runtime checks)
//   (3) `-O2 --no-bce --contracts=check` (un-elided bounds & runtime contracts)
//   (4) `--release` (optimized native AOT)
//   (5) `--release --lto=thin` (ThinLTO cross-unit native AOT)
//   (6) Z3 + BCE `--verdict=claims --format=json` cross-check + Stage 38A V3 `tools/verify_claims.goose`!
//   (7) WebAssembly (`--release --target wasm32-wasi` + `wasm64-wasi` when toolchain provides libc) via wasmtime/node:wasi
//   (8) Stage 38A V2: `-O2 -DGS_GROW_CHECK=1` pre-write stack-growth guard parity
//   (9) Stage 38A V4: TinyCC `@expect` comptime vs `--release` AOT parity oracle (embedded in families 0/4/5)
//
// Usage:
//   goose run test/compiler_laws_fuzz.goose -- [<goose_exe>] [cases]
//       [--seed <u64>] [--family <0..8>] [--keep-fail <dir>] [--check-file <path>]
import std;
import os;
import proc;
import fs;
import test;
import blake3;
import dictionary;

fn rng_next(st: u64&) -> u64 {
    st += 0x9e3779b97f4a7c15;
    var z = st;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
    return z ^ (z >> 31);
}

fn parse_u64_arg(s: const u8[:]) -> u64, bool {
    var tmp: u8[>..] = [];
    tmp.append(s);
    return parse_uint(tmp[..], 10);
}

// Family 0: `#554` multi-return + inlining + unsigned narrow widening (`u8`/`u16` vs `i64`) + Z3 contracts.
fn gen_family_multiret(seed: u64, out: u8[>..]&) {
    var r = seed;
    let a = ((rng_next(r) % 80) as! i64) + 130;     // [130..209]: high bit set in u8 (guards sign-ext bug)
    let w16 = ((rng_next(r) % 20000) as! i64) + 33000; // [33000..52999]: high bit set in u16
    let b = ((rng_next(r) % 19) as! i64) + 3;
    let n = ((rng_next(r) % 16) as! i64) + 6;
    let k = ((rng_next(r) % 11) as! i64) + 1;

    out.clear();
    format(out, "// Family 0 (#554 multi-return + narrow u8/u16 widening + Z3) seed=", seed, "\n");
    out.append("import std, os;\n\n");
    out.append("pure fn narrow_byte(x: i64) -> u8\n");
    out.append("    requires x >= 0 && x <= 255\n");
    out.append("    ensures result == x\n");
    out.append("{\n    return x as u8;\n}\n\n");
    out.append("pure fn narrow_u16(x: i64) -> u16\n");
    out.append("    requires x >= 0 && x <= 65535\n");
    out.append("    ensures result == x\n");
    out.append("{\n    return x as u16;\n}\n\n");
    out.append("pure fn divmod_pair(x: i64, d: i64) -> i64, i64, bool\n");
    out.append("    requires d > 0 && d <= 64 && x >= -10000 && x <= 10000\n");
    out.append("{\n    let q = x / d;\n    let rem = x % d;\n    return q, rem, (rem == 0);\n}\n\n");
    out.append("fn step_triple(x: i64, y: i64, d: i64) -> i64, i64\n");
    out.append("    requires d > 0 && d <= 64 && x >= -5000 && x <= 5000 && y >= -5000 && y <= 5000\n");
    out.append("{\n");
    out.append("    let q1, r1, z1 = divmod_pair(x, d);\n");
    out.append("    let q2, r2, _ = divmod_pair(y, d);\n");
    out.append("    if z1 { return q1 + q2, r1 + r2 + 1; }\n");
    out.append("    return q1 - q2, r1 * 3 + r2;\n");
    out.append("}\n\n");
    out.append("fn main() {\n");
    format(out, "    let base: i64 = if arg_count() > 999 { ", a - 10, " } else { ", a, " };\n");
    format(out, "    let wide: i64 = if arg_count() > 999 { ", w16 - 10, " } else { ", w16, " };\n");
    out.append("    assert(narrow_byte(base) == base);\n");
    out.append("    assert(narrow_u16(wide) == wide);\n");
    format(out, "    let d: i64 = ", b, ";\n");
    format(out, "    let n: i64 = ", n, ";\n");
    format(out, "    let k: i64 = ", k, ";\n");
    out.append("    var acc_a: i64 = 0;\n    var acc_b: i64 = 0;\n");
    out.append("    for i in 0..n {\n");
    out.append("        let x = (i * 17 - 120) + k;\n");
    out.append("        let y = (i * 13 + 7) - k * 2;\n");
    out.append("        let u, v = step_triple(x, y, d);\n");
    out.append("        acc_a += u;\n        acc_b += v;\n");
    out.append("    }\n");
    out.append("    print(acc_a, \":\", acc_b, \":\", narrow_byte(base), \":\", narrow_u16(wide));\n}\n");
}

// Family 1: Recursive call-cycle & container reference stores (provenance & aliasing).
fn gen_family_cycle_stores(seed: u64, out: u8[>..]&) {
    var r = seed;
    let depth = ((rng_next(r) % 6) as! i64) + 4;
    let mult = ((rng_next(r) % 9) as! i64) + 2;
    let bias = ((rng_next(r) % 15) as! i64) + 1;

    out.clear();
    format(out, "// Family 1 (recursive call-cycle & container ref stores) seed=", seed, "\n");
    out.append("import std;\n\n");
    out.append("struct Box { a: i64, b: i64 }\n\n");
    out.append("pure fn clamp_idx(i: i64, n: i64) -> i64\n");
    out.append("    requires n == 8\n");
    out.append("    ensures result >= 0 && result < n\n");
    out.append("{\n    return i & 7;\n}\n\n");
    out.append("recursive fn cycle_a(xs: Box[8]&, d: i64, m: i64) -> i64 {\n");
    out.append("    if d <= 0 { return xs[0].a + xs[7].b; }\n");
    out.append("    let idx = clamp_idx(d * m, 8);\n");
    out.append("    let slot .= xs[idx];\n");
    out.append("    slot.a = (slot.a + d * 3 + 1) % 997;\n");
    out.append("    return slot.a + cycle_b(xs, d - 1, m);\n");
    out.append("}\n\n");
    out.append("recursive fn cycle_b(xs: Box[8]&, d: i64, m: i64) -> i64 {\n");
    out.append("    if d <= 0 { return xs[1].b; }\n");
    out.append("    let idx = clamp_idx(d + m, 8);\n");
    out.append("    xs[idx].b = (xs[idx].b + xs[idx].a + d) % 991;\n");
    out.append("    return xs[idx].b + cycle_a(xs, d - 1, m);\n");
    out.append("}\n\n");
    out.append("fn main() {\n");
    out.append("    var arr: Box[8] = [Box { a: 1, b: 2 }; 8];\n");
    format(out, "    for i in 0..8 { arr[i].a = i + ", bias, "; arr[i].b = i * 2 + 1; }\n");
    format(out, "    let r = cycle_a(arr, ", depth, ", ", mult, ");\n");
    out.append("    var chk: i64 = 0;\n");
    out.append("    for i in 0..8 { chk += arr[i].a * 7 + arr[i].b; }\n");
    out.append("    print(r, \":\", chk);\n}\n");
}

// Family 2: `linear` + `defer` + `replace` + move + early return ownership.
fn gen_family_linear_defer(seed: u64, out: u8[>..]&) {
    var r = seed;
    let n = ((rng_next(r) % 12) as! i64) + 5;
    let base = ((rng_next(r) % 50) as! i64) + 10;
    let thr = ((rng_next(r) % 6) as! i64) + 2;

    out.clear();
    format(out, "// Family 2 (linear + defer + replace + move + early return) seed=", seed, "\n");
    out.append("import std;\n\n");
    out.append("sealed struct Ticket { id: i64, weight: i64 }\n");
    out.append("trusted fn mint_ticket(id: i64, w: i64) -> linear Ticket { return Ticket { id: id, weight: w }; }\n");
    out.append("trusted fn burn_ticket(t: linear Ticket, log: i64&) { log += t.id * 11 + t.weight; }\n\n");
    out.append("pure fn bounded_w(i: i64) -> i64\n");
    out.append("    requires i >= 0 && i <= 100\n");
    out.append("    ensures result >= 1 && result <= 301\n");
    out.append("{\n    return i * 3 + 1;\n}\n\n");
    out.append("fn process_one(i: i64, thr: i64, log: i64&) -> i64\n");
    out.append("    requires i >= 0 && i <= 100\n");
    out.append("{\n");
    out.append("    let w = bounded_w(i);\n");
    out.append("    let t = mint_ticket(i, w);\n");
    out.append("    defer burn_ticket(t, log);\n");
    out.append("    if i % thr == 0 {\n");
    out.append("        var r = mint_ticket(i + 50, w);\n");
    out.append("        let old = replace(r, mint_ticket(i + 100, w));\n");
    out.append("        burn_ticket(old, log);\n");
    out.append("        burn_ticket(r, log);\n");
    out.append("        return i * 5;\n");
    out.append("    }\n");
    out.append("    let t2 = mint_ticket(i + 200, w);\n");
    out.append("    burn_ticket(t2, log);\n");
    out.append("    return i * 2 + 1;\n");
    out.append("}\n\n");
    out.append("fn main() {\n");
    format(out, "    var log: i64 = ", base, ";\n");
    out.append("    var ret_sum: i64 = 0;\n");
    format(out, "    for i in 0..", n, " { ret_sum += process_one(i, ", thr, ", log); }\n");
    out.append("    print(log, \":\", ret_sum);\n}\n");
}

// Family 3: `coro fn` + growing arrays + sub-slices + guarded `match`.
fn gen_family_coro_grow(seed: u64, out: u8[>..]&) {
    var r = seed;
    let cnt = ((rng_next(r) % 18) as! i64) + 6;
    let step = ((rng_next(r) % 13) as! i64) + 2;
    let bias = ((rng_next(r) % 11) as! i64) - 5;

    out.clear();
    format(out, "// Family 3 (coro fn + growing arrays + sub-slices + match guards) seed=", seed, "\n");
    out.append("import std;\n\n");
    out.append("coro fn seq_gen(n: i64, step: i64) -> i64 {\n");
    out.append("    var x: i64 = 3;\n");
    out.append("    for i in 0..n {\n");
    out.append("        yield x;\n");
    out.append("        if i % 2 == 0 { x = (x * 5 + step) % 509; }\n");
    out.append("        else { x = (x + i * 7 + 1) % 509; }\n");
    out.append("    }\n");
    out.append("    return x;\n");
    out.append("}\n\n");
    out.append("pure fn classify(x: i64) -> i64\n");
    out.append("    requires x >= -1000 && x <= 1000\n");
    out.append("    ensures result >= 0\n");
    out.append("{\n");
    out.append("    return match x {\n");
    out.append("        0..=20 if x % 2 == 0 => x * 2,\n");
    out.append("        0..=20 => x + 7,\n");
    out.append("        21..=200 => x - 5,\n");
    out.append("        _ if x < 0 => -x,\n");
    out.append("        _ => x % 97,\n");
    out.append("    };\n");
    out.append("}\n\n");
    out.append("fn sum_slice(s: const i64[:]) -> i64 {\n");
    out.append("    var acc: i64 = 0;\n");
    out.append("    for i in 0..s.len { acc = (acc * 31 + s[i]) % 1000003; }\n");
    out.append("    return acc;\n");
    out.append("}\n\n");
    out.append("fn main() {\n");
    format(out, "    var g = seq_gen { n: ", cnt, ", step: ", step, " };\n");
    out.append("    var xs: i64[>..] = [];\n");
    out.append("    loop {\n");
    out.append("        let v, ok = resume(g);\n");
    out.append("        if !ok { break; }\n");
    format(out, "        if v >= -500 && v <= 500 { xs.push(classify(v + ", bias, ")); }\n");
    out.append("    }\n");
    out.append("    let mid = xs.len / 2;\n");
    out.append("    let h1 = sum_slice(xs[0..mid]);\n");
    out.append("    let h2 = sum_slice(xs[mid..xs.len]);\n");
    out.append("    print(xs.len, \":\", h1, \":\", h2);\n}\n");
}

// Family 4: Wrapping `u64` bitwise masks + Euclidean signed `%` + `select` + `par for` reduction + Z3.
fn gen_family_u64_par(seed: u64, out: u8[>..]&) {
    var r = seed;
    let n = ((rng_next(r) % 32) as! i64) + 16;
    let a = ((rng_next(r) % 29) as! i64) + 3;
    let k = ((rng_next(r) % 15) as! i64) + 1;
    let mask_seed = rng_next(r);

    out.clear();
    format(out, "// Family 4 (wrapping u64 + Euclidean % + select + par for + Z3) seed=", seed, "\n");
    out.append("import std;\n\n");
    out.append("pure fn mix_u64(x: u64, c: u64) -> u64 {\n");
    out.append("    var v = x * 0x9e3779b97f4a7c15 + c;\n");
    out.append("    v = (v ^ (v >> 29)) * 0xbf58476d1ce4e5b9;\n");
    out.append("    return v ^ (v >> 31);\n");
    out.append("}\n\n");
    out.append("pure fn euclid_bucket(x: i64, m: i64) -> i64\n");
    out.append("    requires m > 0 && m <= 64 && x >= -100000 && x <= 100000\n");
    out.append("    ensures result >= 0 && result < m\n");
    out.append("{\n    return x % m;\n}\n\n");
    out.append("fn main() {\n");
    format(out, "    let n: i64 = ", n, ";\n");
    format(out, "    let a: i64 = ", a, ";\n");
    format(out, "    let k: i64 = ", k, ";\n");
    format(out, "    var h: u64 = ", mask_seed, ";\n");
    out.append("    var arr: i64[>..] = [];\n");
    out.append("    for i in 0..n {\n");
    out.append("        h = mix_u64(h, (i as! u64) + 1);\n");
    out.append("        let neg = ((i * a) - 500);\n");
    out.append("        let b = euclid_bucket(neg, a);\n");
    out.append("        let picked = select((h & 1) == 0, b + k, b * 2 + 1);\n");
    out.append("        arr.push(picked);\n");
    out.append("    }\n");
    out.append("    #if TARGET_ARCH == \"wasm32\" || TARGET_ARCH == \"wasm64\" {\n");
    out.append("        var psum: i64 = 0;\n");
    out.append("        for i in 0..n { psum += arr[i] + k; }\n");
    out.append("        print(psum, \":\", h & 0xFFFFFFFF);\n");
    out.append("    } else {\n");
    out.append("        var psum: i64 = 0;\n");
    out.append("        par for i in 0..n { psum += arr[i] + k; }\n");
    out.append("        print(psum, \":\", h & 0xFFFFFFFF);\n");
    out.append("    }\n}\n");
}

// Family 5 (Stage 38A V2 + V4): `vsimd` FMA + `i16x16`/`i8x32` widening/dot + `@expect` TinyCC vs `--release` AOT parity.
fn gen_family_vsimd_expect(seed: u64, out: u8[>..]&) {
    var r = seed;
    let s0 = ((rng_next(r) % 50) as! i64) + 1;
    let s1 = ((rng_next(r) % 40) as! i64) + 3;
    let bias = ((rng_next(r) % 12) as! i64) + 1;

    out.clear();
    format(out, "// Family 5 (vsimd FMA + i16x16/i8x32 + @expect TinyCC vs AOT parity) seed=", seed, "\n");
    out.append("import std, vsimd;\n\n");
    out.append("pure fn scalar_expect_kernel(a: i64, b: i64) -> i64\n");
    out.append("    requires b > 0 && b <= 64 && a >= -10000 && a <= 10000\n");
    out.append("    ensures result >= 0\n");
    out.append("{\n    let m = a % b;\n    return m * m + (a & 15);\n}\n\n");
    format(out, "@expect(scalar_expect_kernel(", -s0 * 7 - bias, ", ", s1, ") == ",
           ((-s0 * 7 - bias) % s1) * ((-s0 * 7 - bias) % s1) + ((-s0 * 7 - bias) & 15), ")\n");
    out.append("simd fn eval_i16_dot(a: vsimd::u8x16, b: vsimd::u8x16) -> i32 {\n");
    out.append("    let wa = vsimd::cvtepi8_i16x16(a);\n");
    out.append("    let wb = vsimd::cvtepi8_i16x16(b);\n");
    out.append("    let sum = vsimd::add_i16x16(wa, wb);\n");
    out.append("    return vsimd::hsum_i16x16(sum);\n");
    out.append("}\n\n");
    out.append("simd fn eval_fma_f32(a: vsimd::f32x8, b: vsimd::f32x8, c: vsimd::f32x8) -> i64 {\n");
    out.append("    let r = vsimd::fma_f32x8(a, b, c);\n");
    out.append("    var acc: i64 = 0;\n");
    out.append("    for i in 0..8 { acc += (r.v[i] * 16.0) as! i64; }\n");
    out.append("    return acc;\n");
    out.append("}\n\n");
    out.append("fn main() {\n");
    out.append("    var u1 = vsimd::u8x16 { v: [0; 16] };\n");
    out.append("    var u2 = vsimd::u8x16 { v: [0; 16] };\n");
    format(out, "    for i in 0..16 { u1.v[i] = ((i * ", s0, " + ", bias, ") & 255) as! u8; u2.v[i] = ((i * ", s1, " + 129) & 255) as! u8; }\n");
    out.append("    let d1 = eval_i16_dot(u1, u2);\n");
    out.append("    var ua = vsimd::u8x32 { v: [0; 32] };\n");
    out.append("    var ib = vsimd::u8x32 { v: [0; 32] };\n");
    format(out, "    for i in 0..32 { ua.v[i] = ((i * ", s0, " + 7) & 255) as! u8; ib.v[i] = ((i * ", s1, " + 131) & 255) as! u8; }\n");
    out.append("    let mub = vsimd::maddubs_u8_i8(ua, ib);\n");
    out.append("    let sgn = vsimd::sign_i8x32(ua, ib);\n");
    format(out, "    var fa = vsimd::f32x8 { v: [", (s0 % 7) + 1, ".0, 1.0, 1.5, 2.0, -0.5, -1.0, 2.5, 3.0] };\n");
    format(out, "    var fb = vsimd::f32x8 { v: [2.0, ", (s1 % 5) + 1, ".0, 4.0, 1.5, 2.0, 3.0, 0.5, 1.0] };\n");
    format(out, "    var fc = vsimd::f32x8 { v: [1.0, 2.0, 0.5, -1.0, 4.0, 5.0, 0.25, ", (bias % 4) + 1, ".0] };\n");
    out.append("    let ff = eval_fma_f32(fa, fb, fc);\n");
    format(out, "    let ex = scalar_expect_kernel(", -s0 * 7 - bias, ", ", s1, ");\n");
    out.append("    print(d1, \":\", mub.v[0], \":\", sgn.v[3], \":\", ff, \":\", ex);\n");
    out.append("}\n");
}

// Family 6 (`53C-RELATIONAL-TVAL` IssueMut): Mined historical bug motifs (uniform urem under continue,
// narrow i8/u8 shift sign-ext boundary, -0.0 sign-bit preservation, Z3 contract guards).
fn gen_family_issuemut(seed: u64, out: u8[>..]&) {
    var st = seed ^ 0xA55A123456789ABC;
    let k_u: i64 = (rng_next(st) % 13) as! i64 + 1;
    let k_s: i64 = (rng_next(st) % 4) as! i64 + 1;
    let lim: i64 = (rng_next(st) % 6) as! i64 + 6;
    out.clear();
    out.append("import std;\n");
    out.append("pure fn narrow_shift_probe(v: u8) -> i64 requires v <= 200 ensures result >= 0 {\n");
    format(out, "    let w: i64 = ((v as i64) << ", k_s, ") >> ", k_s, ";\n");
    out.append("    return w;\n}\n");
    out.append("fn urem_continue_probe(a: const i64[:], k: u64) -> i64 requires a.len == 8 {\n");
    out.append("    var acc: i64 = 0;\n");
    format(out, "    for i in 0..", lim, " {\n");
    out.append("        if (i & 1) == 1 { continue; }\n");
    out.append("        let idx = ((k + (i as! u64)) % 8) as! i64;\n");
    out.append("        acc += a[idx];\n");
    out.append("    }\n    return acc;\n}\n");
    out.append("fn main() {\n");
    out.append("    let a: i64[8] = [3, 7, 11, 13, 17, 19, 23, 29];\n");
    format(out, "    let r1 = narrow_shift_probe(", (k_u * 13) % 199, ");\n");
    format(out, "    let r2 = urem_continue_probe(a[..], ", k_u * 97, ");\n");
    out.append("    let z_neg: f64 = -0.0;\n");
    out.append("    let z_ok: i64 = if (1.0 / z_neg) < 0.0 && (z_neg + 0.0) == 0.0 { 1 } else { 0 };\n");
    out.append("    print(r1, \":\", r2, \":\", z_ok);\n}\n");
}

// Family 7 (`53C-RELATIONAL-TVAL` EMI++): Worsen-Then-Optimize (`Pessimize -> Optimize -> Diff` + Proof-Quaking).
fn gen_family_emi_pessimize(seed: u64, out: u8[>..]&) {
    var st = seed ^ 0x55AA9876543210EF;
    let xk: i64 = (rng_next(st) % 31) as! i64 + 1;
    let a0: i64 = (rng_next(st) % 40) as! i64 + 3;
    let b0: i64 = (rng_next(st) % 40) as! i64 + 5;
    out.clear();
    out.append("import std;\n");
    out.append("pure fn base_k(x: i64, y: i64) -> i64 requires x >= 0 && x <= 1000 && y >= 0 && y <= 1000 ensures result >= 0 {\n");
    out.append("    return x * 4 + y * 2;\n}\n");
    out.append("pure fn pess_k(x: i64, y: i64) -> i64 requires x >= 0 && x <= 1000 && y >= 0 && y <= 1000 ensures result == x * 4 + y * 2 {\n");
    format(out, "    let xp = (x ^ ", xk, ") ^ ", xk, ";\n");
    out.append("    var d: i64 = 0;\n");
    out.append("    if xp < 0 && xp > 0 { d = 777; }\n");
    out.append("    let t1 = xp + xp;\n");
    out.append("    let t2 = t1 + t1;\n");
    out.append("    let r = if (y | 1) != 0 { t2 + (y + y) + d } else { 0 };\n");
    out.append("    return r;\n}\n");
    out.append("fn main() {\n");
    format(out, "    let b = base_k(", a0, ", ", b0, ");\n");
    format(out, "    let p = pess_k(", a0, ", ", b0, ");\n");
    out.append("    assert(b == p);\n");
    out.append("    print(b, \":\", p);\n}\n");
}

// Family 8 (`54A-PROVER-ARRAY-HULL-AND-CROSSCHECK`): Prover-Alias & Quantifier-Free ArrayValHull
// fuzzing (0..len plain & struct-field hulls, mutable slice aliasing invalidation, `.=` rebind, 0 unknown vacuity).
fn gen_family_prover_alias(seed: u64, out: u8[>..]&) {
    var st = seed ^ 0xCAFEBABE13572468;
    let m_sel = rng_next(st) % 3;
    let mask: i64 = if m_sel == 0 { 0x7F } else if m_sel == 1 { 0xFF } else { 0x3F };
    let bias: i64 = (rng_next(st) % 50) as! i64 - 25;
    let lo_b: i64 = bias;
    let hi_b: i64 = bias + mask;
    let k_idx: i64 = (rng_next(st) % 16) as! i64;
    let mut_idx: i64 = (rng_next(st) % 16) as! i64;
    let big_v: i64 = 4000 + (rng_next(st) % 500) as! i64;
    let seed_v: i64 = (rng_next(st) % 900) as! i64 + 17;
    out.clear();
    out.append("import std;\n");
    out.append("struct HullBox { c: i16[16] = [0; 16], }\n");
    format(out, "fn sweep_box(b: HullBox&, k: i64) -> i16 requires k >= 0 && k < 16 ensures result >= ", lo_b,
           " && result <= ", hi_b, " {\n");
    out.append("    for i in 0..16 {\n");
    format(out, "        let v = (((b.c[i] as i64) & ", mask, ") + ", bias, ") as! i16;\n");
    out.append("        b.c[i] = v;\n");
    out.append("    }\n");
    out.append("    return b.c[k];\n}\n");
    format(out, "fn sweep_plain(a: i16[16]&, k: i64) -> i16 requires k >= 0 && k < 16 ensures result >= ", lo_b,
           " && result <= ", hi_b, " {\n");
    out.append("    for i in 0..16 {\n");
    format(out, "        a[i] = (((a[i] as i64) & ", mask, ") + ", bias, ") as! i16;\n");
    out.append("    }\n");
    out.append("    return a[k];\n}\n");
    // Mutable slice aliasing: sweep `p` into `[lo_b, hi_b]`, then write `q[idx] = big_v` (may alias `p`!),
    // probing `if p[idx] > hi_b` so any stale hull mis-elision immediately diverges between oracles.
    out.append("fn alias_clobber(p: i16[:], q: i16[:], idx: i64, big: i16) -> i64 requires p.len == 16 && q.len == 16 && idx >= 0 && idx < 16 {\n");
    out.append("    for i in 0..p.len {\n");
    format(out, "        p[i] = (((p[i] as i64) & ", mask, ") + ", bias, ") as! i16;\n");
    out.append("    }\n");
    out.append("    q[idx] = big;\n");
    format(out, "    let over: i64 = if (p[idx] as i64) > ", hi_b, " { 1 } else { 0 };\n");
    out.append("    return (p[idx] as i64) + (q[idx] as i64) + over * 100000;\n}\n");
    out.append("fn main() {\n");
    out.append("    var b = HullBox {};\n");
    out.append("    var a: i16[16] = [0; 16];\n");
    out.append("    var p: i16[16] = [0; 16];\n");
    out.append("    var q: i16[16] = [0; 16];\n");
    out.append("    for i in 0..16 {\n");
    format(out, "        let x = ((i * 73 + ", seed_v, ") & 0x3FFF) as! i16;\n");
    out.append("        b.c[i] = x; a[i] = x; p[i] = x; q[i] = x;\n");
    out.append("    }\n");
    format(out, "    let r1 = sweep_box(b, ", k_idx, ");\n");
    format(out, "    let r2 = sweep_plain(a, ", k_idx, ");\n");
    format(out, "    let r3 = alias_clobber(p[..], p[..], ", mut_idx, ", ", big_v, " as! i16);\n");
    format(out, "    let r4 = alias_clobber(p[..], q[..], ", mut_idx, ", ", big_v, " as! i16);\n");
    out.append("    for i in 0..16 { b.c[i] = (((b.c[i] as i64) & 31) as! i16); }\n");
    out.append("    let r_alias .= b;\n");
    format(out, "    b.c[", mut_idx, "] = ", big_v, " as! i16;\n");
    format(out, "    let r5 = (r_alias.c[", mut_idx, "] as i64) + (if (r_alias.c[", mut_idx, "] as i64) > 31 { 100000 } else { 0 });\n");
    out.append("    print(r1, \":\", r2, \":\", r3, \":\", r4, \":\", r5);\n}\n");
}

fn gen_program(family: i64, seed: u64, out: u8[>..]&) {
    let f = family % 9;
    if f == 0 { gen_family_multiret(seed, out); return; }
    if f == 1 { gen_family_cycle_stores(seed, out); return; }
    if f == 2 { gen_family_linear_defer(seed, out); return; }
    if f == 3 { gen_family_coro_grow(seed, out); return; }
    if f == 4 { gen_family_u64_par(seed, out); return; }
    if f == 5 { gen_family_vsimd_expect(seed, out); return; }
    if f == 6 { gen_family_issuemut(seed, out); return; }
    if f == 7 { gen_family_emi_pessimize(seed, out); return; }
    gen_family_prover_alias(seed, out);
}

fn bin_ext() -> const u8[:] {
    #if TARGET_OS == "windows" { return ".exe"; }
    return "";
}

fn probe_wasm_runner() -> i64 {
    // Returns: 0 = unavailable, 1 = wasmtime (wasm32 + wasm64), 2 = node:wasi (wasm32).
    var zo: u8[>..] = [];
    var ze: u8[>..] = [];
    if proc::run_args(["zig", "version"], zo, ze) != 0 { return 0; }
    var wo: u8[>..] = [];
    var we: u8[>..] = [];
    if proc::run_args(["wasmtime", "--version"], wo, we) == 0 { return 1; }
    var no: u8[>..] = [];
    var ne: u8[>..] = [];
    if proc::run_args(["node", "--version"], no, ne) == 0 { return 2; }
    return 0;
}

fn run_wasm_file(runner: i64, wasm_path: const u8[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    if runner == 1 {
        return proc::run_args(["wasmtime", wasm_path], out, err);
    }
    let js = "import { WASI } from 'node:wasi'; import { readFile } from 'node:fs/promises'; const p = process.argv[1]; const wasi = new WASI({ version: 'preview1', args: [p] }); const m = await WebAssembly.compile(await readFile(p)); const i = await WebAssembly.instantiate(m, wasi.getImportObject()); process.exitCode = wasi.start(i) ?? 0;";
    return proc::run_args(["node", "--no-warnings", "--input-type=module", "-e", js, "--", wasm_path], out, err);
}

// Returns: 0 = all active oracles (1..8 + V3 verify_claims + V4 @expect parity) passed,
// 1 = genuine soundness failure, 3 = uniform front-end syntax/type error.
fn run_six_oracles(goose_s: const u8[:], fpath: const u8[:], tmp_dir: const u8[:],
                   wasm_runner: i64, verify_claims_bin: const u8[:], diag_out: u8[>..]&) -> i64 {
    diag_out.clear();
    let ext = bin_ext();

    // Oracle 1: TinyCC JIT (`goose run --no-cache`)
    var out_jit: u8[>..] = [];
    var err_jit: u8[>..] = [];
    let c_jit = proc::run_args([goose_s, "run", "--no-cache", fpath], out_jit, err_jit);

    // Oracle 1b (`53C-RELATIONAL-TVAL`): Zero-C++ Translation Validation (`--opt-limit 0 -O0` unoptimized baseline)
    var bin_o0: u8[>..] = [];
    fs::join(bin_o0, tmp_dir, str("oracle_o0", ext));
    let bo0_s: const u8[:] = bin_o0;
    var bo_o0: u8[>..] = [];
    var be_o0: u8[>..] = [];
    let b_o0 = proc::run_args([goose_s, "build", "--opt-limit", "0", "-O0", fpath, "-o", bo0_s], bo_o0, be_o0);
    var out_o0: u8[>..] = [];
    var err_o0: u8[>..] = [];
    let c_o0 = if b_o0 == 0 { proc::run_args([bo0_s], out_o0, err_o0) } else { b_o0 };

    // Oracle 2: `--profile checked` (reuses fixed binary path to avoid disk accumulation)
    var bin_chk: u8[>..] = [];
    fs::join(bin_chk, tmp_dir, str("oracle_chk", ext));
    let bchk_s: const u8[:] = bin_chk;
    var bo_chk: u8[>..] = [];
    var be_chk: u8[>..] = [];
    let b_chk = proc::run_args([goose_s, "build", "--profile", "checked", fpath, "-o", bchk_s], bo_chk, be_chk);
    var out_chk: u8[>..] = [];
    var err_chk: u8[>..] = [];
    let c_chk = if b_chk == 0 { proc::run_args([bchk_s], out_chk, err_chk) } else { b_chk };

    // Oracle 3: `-O2 --no-bce --contracts=check`
    var bin_nb: u8[>..] = [];
    fs::join(bin_nb, tmp_dir, str("oracle_nobce", ext));
    let bnb_s: const u8[:] = bin_nb;
    var bo_nb: u8[>..] = [];
    var be_nb: u8[>..] = [];
    let b_nb = proc::run_args([goose_s, "build", "-O2", "--no-bce", "--contracts=check", fpath, "-o", bnb_s], bo_nb, be_nb);
    var out_nb: u8[>..] = [];
    var err_nb: u8[>..] = [];
    let c_nb = if b_nb == 0 { proc::run_args([bnb_s], out_nb, err_nb) } else { b_nb };

    // Oracle 4: `--release`
    var bin_rel: u8[>..] = [];
    fs::join(bin_rel, tmp_dir, str("oracle_rel", ext));
    let brel_s: const u8[:] = bin_rel;
    var bo_rel: u8[>..] = [];
    var be_rel: u8[>..] = [];
    let b_rel = proc::run_args([goose_s, "build", "--release", fpath, "-o", brel_s], bo_rel, be_rel);
    var out_rel: u8[>..] = [];
    var err_rel: u8[>..] = [];
    let c_rel = if b_rel == 0 { proc::run_args([brel_s], out_rel, err_rel) } else { b_rel };

    // Oracle 5: `--release --lto=thin`
    var bin_lto: u8[>..] = [];
    fs::join(bin_lto, tmp_dir, str("oracle_lto", ext));
    let blto_s: const u8[:] = bin_lto;
    var bo_lto: u8[>..] = [];
    var be_lto: u8[>..] = [];
    let b_lto = proc::run_args([goose_s, "build", "--release", "--lto=thin", fpath, "-o", blto_s], bo_lto, be_lto);
    var out_lto: u8[>..] = [];
    var err_lto: u8[>..] = [];
    let c_lto = if b_lto == 0 { proc::run_args([blto_s], out_lto, err_lto) } else { b_lto };

    // Oracle 6 + Stage 38A V3: Z3+BCE `--verdict=claims --format=json` + independent `verify_claims.goose`!
    var out_v: u8[>..] = [];
    var err_v: u8[>..] = [];
    let c_ver = proc::run_args([goose_s, "check", "--verdict=claims", "--format=json", fpath], out_v, err_v);
    var ver_all: u8[>..] = [];
    ver_all.append(out_v[..]);
    ver_all.append(err_v[..]);
    let z3_pass = c_ver == 0 && test::contains(ver_all[..], "\"verdict\":\"PASS\"");
    let z3_fail = test::contains(ver_all[..], "\"verdict\":\"FAIL\"");
    var claims_ok = true;
    var claims_diag: u8[>..] = [];
    if z3_pass && verify_claims_bin.len > 0 {
        var man_path: u8[>..] = [];
        fs::join(man_path, tmp_dir, "oracle_verdict_claims.json");
        let _ = write_file(man_path[..], ver_all[..]);
        var vc_out: u8[>..] = [];
        var vc_err: u8[>..] = [];
        let c_vc = proc::run_args([verify_claims_bin, man_path[..]], vc_out, vc_err);
        if c_vc != 0 {
            claims_ok = false;
            format(claims_diag, " verify_claims_rc=", c_vc, " ", vc_out[..], " ", vc_err[..]);
        }
    }

    // Oracle 8 (Stage 38A V2): `-O2 -DGS_GROW_CHECK=1` pre-write stack-growth guard parity!
    var bin_gc: u8[>..] = [];
    fs::join(bin_gc, tmp_dir, str("oracle_growchk", ext));
    let bgc_s: const u8[:] = bin_gc;
    var bo_gc: u8[>..] = [];
    var be_gc: u8[>..] = [];
    let b_gc = proc::run_args([goose_s, "build", "--standalone", "-O2", "-DGS_GROW_CHECK=1", fpath, "-o", bgc_s], bo_gc, be_gc);
    var out_gc: u8[>..] = [];
    var err_gc: u8[>..] = [];
    let c_gc = if b_gc == 0 { proc::run_args([bgc_s], out_gc, err_gc) } else { b_gc };
    let grow_ok = b_gc == 0 && c_gc == 0 && out_gc == out_jit;

    // Oracle 7: WebAssembly (`wasm32-wasi` + `wasm64-wasi` on wasmtime) bit-exact parity vs native
    var wasm_ok = true;
    var wasm_diag: u8[>..] = [];
    if wasm_runner > 0 {
        var bin_w32: u8[>..] = [];
        fs::join(bin_w32, tmp_dir, "oracle_w32.wasm");
        let bw32_s: const u8[:] = bin_w32;
        var bo_w32: u8[>..] = [];
        var be_w32: u8[>..] = [];
        let b_w32 = proc::run_args([goose_s, "build", "--release", "--target", "wasm32-wasi", fpath, "-o", bw32_s], bo_w32, be_w32);
        let non_wasm = b_w32 != 0 && test::contains(be_w32, "not supported on WebAssembly");
        if !non_wasm {
            var out_w32: u8[>..] = [];
            var err_w32: u8[>..] = [];
            let c_w32 = if b_w32 == 0 { run_wasm_file(wasm_runner, bw32_s, out_w32, err_w32) } else { b_w32 };
            if b_w32 != 0 || c_w32 != 0 || out_w32 != out_jit {
                wasm_ok = false;
                format(wasm_diag, " w32=", b_w32, "/", c_w32, ":", out_w32);
                if be_w32.len > 0 { wasm_diag.append(" be_w32="); wasm_diag.append(be_w32); }
                if err_w32.len > 0 { wasm_diag.append(" err_w32="); wasm_diag.append(err_w32); }
            }
            if wasm_runner == 1 {
                var bin_w64: u8[>..] = [];
                fs::join(bin_w64, tmp_dir, "oracle_w64.wasm");
                let bw64_s: const u8[:] = bin_w64;
                var bo_w64: u8[>..] = [];
                var be_w64: u8[>..] = [];
                let b_w64 = proc::run_args([goose_s, "build", "--target", "wasm64-wasi", fpath, "-o", bw64_s], bo_w64, be_w64);
                let no_w64_libc = b_w64 != 0 && (test::contains(be_w64, "'string.h' file not found") ||
                                                 test::contains(be_w64, "unable to find or provide libc"));
                if !no_w64_libc {
                    var out_w64: u8[>..] = [];
                    var err_w64: u8[>..] = [];
                    let c_w64 = if b_w64 == 0 { run_wasm_file(wasm_runner, bw64_s, out_w64, err_w64) } else { b_w64 };
                    if b_w64 != 0 || c_w64 != 0 || out_w64 != out_jit {
                        wasm_ok = false;
                        format(wasm_diag, " w64=", b_w64, "/", c_w64, ":", out_w64);
                        if be_w64.len > 0 { wasm_diag.append(" be_w64="); wasm_diag.append(be_w64); }
                        if err_w64.len > 0 { wasm_diag.append(" err_w64="); wasm_diag.append(err_w64); }
                    }
                }
            }
        }
    }

    let exec_ok = c_jit == 0 && b_o0 == 0 && c_o0 == 0 && b_chk == 0 && c_chk == 0 && b_nb == 0 && c_nb == 0 &&
                  b_rel == 0 && c_rel == 0 && b_lto == 0 && c_lto == 0 &&
                  out_jit == out_o0 && out_o0 == out_chk && out_chk == out_nb && out_nb == out_rel && out_rel == out_lto &&
                  wasm_ok && grow_ok;
    let prover_bug = z3_pass && ((b_chk == 0 && c_chk != 0) || (b_nb == 0 && c_nb != 0));
    if exec_ok && z3_pass && claims_ok && !prover_bug { return 0; }

    let all_compile_failed = c_jit != 0 && b_o0 != 0 && b_chk != 0 && b_nb != 0 && b_rel != 0 && b_lto != 0 &&
                             !z3_pass && !z3_fail;

    format(diag_out,
           "prover_bug=", prover_bug,
           " z3_rc=", c_ver,
           " jit=", c_jit, ":", out_jit,
           " o0=", b_o0, "/", c_o0, ":", out_o0,
           " chk=", b_chk, "/", c_chk, ":", out_chk,
           " nobce=", b_nb, "/", c_nb, ":", out_nb,
           " rel=", b_rel, "/", c_rel, ":", out_rel,
           " lto=", b_lto, "/", c_lto, ":", out_lto,
           " grow=", b_gc, "/", c_gc, ":", out_gc);
    if claims_diag.len > 0 { diag_out.append(claims_diag); }
    if wasm_diag.len > 0 { diag_out.append(wasm_diag); }
    if err_jit.len > 0 { diag_out.append(" err_jit="); diag_out.append(err_jit); }
    if be_o0.len > 0 { diag_out.append(" be_o0="); diag_out.append(be_o0); }
    if err_o0.len > 0 { diag_out.append(" err_o0="); diag_out.append(err_o0); }
    if be_chk.len > 0 { diag_out.append(" be_chk="); diag_out.append(be_chk); }
    if err_chk.len > 0 { diag_out.append(" err_chk="); diag_out.append(err_chk); }
    if be_nb.len > 0 { diag_out.append(" be_nb="); diag_out.append(be_nb); }
    if err_nb.len > 0 { diag_out.append(" err_nb="); diag_out.append(err_nb); }
    if be_rel.len > 0 { diag_out.append(" be_rel="); diag_out.append(be_rel); }
    if err_rel.len > 0 { diag_out.append(" err_rel="); diag_out.append(err_rel); }
    if be_lto.len > 0 { diag_out.append(" be_lto="); diag_out.append(be_lto); }
    if err_lto.len > 0 { diag_out.append(" err_lto="); diag_out.append(err_lto); }
    if be_gc.len > 0 { diag_out.append(" be_gc="); diag_out.append(be_gc); }
    if err_gc.len > 0 { diag_out.append(" err_gc="); diag_out.append(err_gc); }
    if err_v.len > 0 { diag_out.append(" err_v="); diag_out.append(err_v); }
    return if all_compile_failed { 3 } else { 1 };
}

fn main() {
    let av = args();
    var goose: u8[>..] = [];
    var i: i64 = 1;
    if av.len > 1 && av[1].len > 0 && av[1][0] != '-' {
        goose.append(av[1]);
        i = 2;
    } else if env("GOOSE_BIN", goose) && goose.len > 0 && file_exists(goose[..]) {
    } else if env("GOOSE_EXE", goose) && goose.len > 0 && file_exists(goose[..]) {
    } else {
        goose.clear();
        #if TARGET_OS == "windows" { goose.append("build_win/goose.exe"); }
        else { goose.append("build/goose"); }
    }
    var cases: i64 = 12;
    var base_seed: u64 = 20261216;
    var only_family: i64 = -1;
    var keep_fail: u8[>..] = [];
    var check_file: u8[>..] = [];
    var sand_mode = false;
    var san_goose: u8[>..] = [];
    while i < av.len {
        if av[i] == "--seed" && i + 1 < av.len {
            let v, ok = parse_u64_arg(av[i + 1]);
            if !ok { eprint("error: invalid --seed ", av[i + 1]); exit(2); }
            base_seed = v;
            i += 2;
        } else if av[i] == "--family" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if !ok || v < 0 || v >= 9 { eprint("error: invalid --family ", av[i + 1]); exit(2); }
            only_family = v;
            i += 2;
        } else if av[i] == "--keep-fail" && i + 1 < av.len {
            keep_fail.clear();
            keep_fail.append(av[i + 1]);
            i += 2;
        } else if av[i] == "--check-file" && i + 1 < av.len {
            check_file.clear();
            check_file.append(av[i + 1]);
            i += 2;
        } else if av[i] == "--sand" {
            sand_mode = true;
            i += 1;
        } else if av[i] == "--san-goose" && i + 1 < av.len {
            san_goose.clear();
            san_goose.append(av[i + 1]);
            i += 2;
        } else if av[i].len > 0 && av[i][0] == '-' {
            eprint("error: unknown option ", av[i]);
            exit(2);
        } else {
            let v, ok = parse_int(av[i]);
            if !ok || v <= 0 { eprint("error: invalid case count ", av[i]); exit(2); }
            cases = v;
            i += 1;
        }
    }

    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var tmp_dir: u8[>..] = [];
    fs::join(tmp_dir, td, str("goose_l5_6oracle_", pid()));
    let _ = fs::remove_tree(tmp_dir);
    assert(fs::make_dirs(tmp_dir));

    let g_s: const u8[:] = goose;
    var wasm_runner: i64 = 0;
    var vc_bin: u8[>..] = [];
    if !sand_mode || check_file.len > 0 {
        wasm_runner = probe_wasm_runner();
        // Build `tools/verify_claims.goose` once per run for Oracle 6 (V3); fail closed on build error!
        if file_exists("tools/verify_claims.goose") {
            fs::join(vc_bin, tmp_dir, str("verify_claims", bin_ext()));
            var vbo: u8[>..] = []; var vbe: u8[>..] = [];
            if proc::run_args([g_s, "build", "--fast", "tools/verify_claims.goose", "-o", vc_bin[..]], vbo, vbe) != 0 {
                eprint("error: failed to build tools/verify_claims.goose:\n", vbe[..]);
                let _ = fs::remove_tree(tmp_dir);
                exit(2);
            }
        }
    }
    let vc_s: const u8[:] = vc_bin[..];
    var diag: u8[>..] = [];

    if check_file.len > 0 {
        let cf_s: const u8[:] = check_file;
        let rc = run_six_oracles(g_s, cf_s, tmp_dir, wasm_runner, vc_s, diag);
        let _ = fs::remove_tree(tmp_dir);
        if rc != 0 { eprint(diag); }
        exit(rc);
    }

    var t = test::begin(20261216);
    var src: u8[>..] = [];

    if sand_mode {
        // `53C-RELATIONAL-TVAL` (SAND, ICSE '25): Decoupled fast-sieve -> sanitizer escalation!
        // Runs every seed through fast `goose run --no-cache` + `--verdict`; escalates ONLY novel behavioral
        // signatures (by family + rc + verdict class) or failures to `--san-goose` (or `--profile checked`).
        let san_s: const u8[:] = if san_goose.len > 0 { san_goose[..] } else { g_s };
        var seen_sigs = dictionary<u64, u8> {};
        var sand_fast_only: i64 = 0;
        var sand_escalated: i64 = 0;
        var sand_unique_sigs: i64 = 0;
        let ext = bin_ext();
        for ci in 0..cases {
            let fam = if only_family >= 0 { only_family } else { ci % 9 };
            let seed: u64 = base_seed + (ci as! u64) * 7919;
            gen_program(fam, seed, src);
            var fpath: u8[>..] = [];
            fs::join(fpath, tmp_dir, str("sand_f", fam, ".goose"));
            assert(write_file(fpath, src));

            var out_f: u8[>..] = []; var err_f: u8[>..] = [];
            let c_fast = proc::run_args([g_s, "run", "--no-cache", "--no-z3", fpath[..]], out_f, err_f);
            var out_v: u8[>..] = []; var err_v: u8[>..] = [];
            let c_ver = proc::run_args([g_s, "check", "--verdict", fpath[..]], out_v, err_v);
            var sig_pre: u8[>..] = [];
            format(sig_pre, fam, "|", c_fast, "|", c_ver, "|", if out_f.len > 0 { 1 } else { 0 });
            let d = blake3::hash(sig_pre[..]);
            let sig_k = load_le64(d[..], 0);
            let is_novel = (seen_sigs.get(sig_k) ?? 0) == 0;
            if is_novel {
                let _ = insert(seen_sigs, sig_k, 1);
                sand_unique_sigs += 1;
            }

            var ok = c_fast == 0 && c_ver == 0;
            diag.clear();
            if is_novel || !ok {
                sand_escalated += 1;
                var bin_s: u8[>..] = [];
                fs::join(bin_s, tmp_dir, str("sand_chk", ext));
                let bs_s: const u8[:] = bin_s[..];
                var sbo: u8[>..] = []; var sbe: u8[>..] = [];
                let b_s = proc::run_args([san_s, "build", "--profile", "checked", fpath[..], "-o", bs_s], sbo, sbe);
                var so_s: u8[>..] = []; var se_s: u8[>..] = [];
                let c_s = if b_s == 0 { proc::run_args([bs_s], so_s, se_s) } else { b_s };
                ok = ok && b_s == 0 && c_s == 0 && so_s[..] == out_f[..];
                if !ok {
                    format(diag, "sand_fail fast=", c_fast, " ver=", c_ver, " san=", b_s, "/", c_s,
                           " out_f=", out_f[..], " so_s=", so_s[..], " err_f=", err_f[..], " err_v=", err_v[..],
                           " sbe=", sbe[..], " se_s=", se_s[..]);
                }
            } else {
                sand_fast_only += 1;
            }
            if !ok && keep_fail.len > 0 && fs::make_dirs(keep_fail) {
                var saved: u8[>..] = [];
                fs::join(saved, keep_fail, str("fail_f", fam, "_seed_", seed, ".goose"));
                let _ = write_file(saved, src);
            }
            test::check(t, str("sand_fam", fam, "_seed_", seed), ok, diag);
        }
        print("SAND: total=", cases, " fast_only=", sand_fast_only, " escalated=", sand_escalated,
              " unique_sigs=", sand_unique_sigs);
    } else {
        for ci in 0..cases {
            let fam = if only_family >= 0 { only_family } else { ci % 9 };
            let seed: u64 = base_seed + (ci as! u64) * 7919;
            gen_program(fam, seed, src);
            var fpath: u8[>..] = [];
            fs::join(fpath, tmp_dir, str("fuzz_f", fam, ".goose"));
            assert(write_file(fpath, src));

            let ok = run_six_oracles(g_s, fpath, tmp_dir, wasm_runner, vc_s, diag) == 0;
            if !ok && keep_fail.len > 0 {
                if fs::make_dirs(keep_fail) {
                    var saved: u8[>..] = [];
                    fs::join(saved, keep_fail, str("fail_f", fam, "_seed_", seed, ".goose"));
                    if !write_file(saved, src) {
                        eprint("warning: failed to write reproducer ", saved);
                    }
                }
            }
            test::check(t, str("6oracle_fam", fam, "_seed_", seed), ok, diag);
        }
    }

    let _ = fs::remove_tree(tmp_dir);
    let rc = test::finish(t, "compiler_laws_fuzz");
    if rc != 0 { exit(rc); }
}
