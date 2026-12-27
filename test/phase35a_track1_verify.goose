// Phase 35 / Stage 35A Track 1 Verification Suite:
//   1. Tier B Typed Portable SIMD Vectors (`u8x16`/`u8x32`/`u32x8`/`u64x4`/`f32x8`/`f64x4`),
//      elementwise `+ - * & | ^ ~`, `pshufb`/`movemask`/`permd`/`blendv`/`store_nt`,
//      `clmul64` (with Z3 QF_BV proof `clmul64(w, ~0) == prefix_xor64(w)`), `pext_u64`/`pdep_u64`
//   2. Auto 4x CPU ILP `@monoid` (commutative 4-acc + non-commutative associative-only balanced tree)
//   3. Pure `U128` (`add`/`sub`/`mul`/`shl`/`shr`/`cmp`/checked/LE bytes, parity vs `add_carry`/`sub_borrow`)
//   4. `Sep` float refinements: single-rounding `parse_f32` (double-rounding traps!), pure-bit `round_exact`,
//      4-digit SWAR fraction, cold `inf`/`nan`, `parse_flt_prefix`
//   5. Unsigned IEEE-754 `totalOrder` Z3 BV round-trip proof + fused single-scratch `radix_sort_{i32,i64,f32,f64}`
//   6. Shared `mask_to_indices_u32` (sparse + dense 2 KiB LUT) & opt-in `stdlib/sort_simd.goose`
//      (`compact_*`, `sort_net_u32` N<=32, 4-way block sort N=2048, `select_kth`/`median`/`topk`/`argtopk`/`argsort`/`sort_kv`)
//   7. O(N) `prof::summarize` exact parity vs full sort!
import std, test, vsimd, sort_simd, prof;

// ---- Z3 QF_BV Proofs ----
pure fn prove_clmul_prefix_xor(w: u64) -> bool
ensures result == true {
    // Prefix XOR in GF(2) is identical to carryless multiplication by ~0ULL!
    let c = vsimd::clmul64(w, ~0 as u64);
    var p = w;
    p ^= p << 1;
    p ^= p << 2;
    p ^= p << 4;
    p ^= p << 8;
    p ^= p << 16;
    p ^= p << 32;
    return c == p;
}

pure fn prove_f32_total_order_bijection(b: u32) -> bool
ensures result == true {
    return sortable_to_f32_bits(f32_bits_to_sortable(b)) == b;
}

pure fn prove_f64_total_order_bijection(b: u64) -> bool
ensures result == true {
    return sortable_to_f64_bits(f64_bits_to_sortable(b)) == b;
}

// ---- Z3-proved @monoid (commutative) & @associative (non-commutative) for Auto 4x CPU ILP ----
@monoid(0)
pure fn monoid_sum_u64(a: u64, b: u64) -> u64 { return a + b; }

@monoid(0)
pure fn monoid_xor_u64(a: u64, b: u64) -> u64 { return a ^ b; }

@monoid(0xFFFFFFFFFFFFFFFF)
pure fn monoid_and_u64(a: u64, b: u64) -> u64 { return a & b; }

// Non-commutative associative combiner: saturating affine/mask composition or last-wins non-zero!
@monoid(0)
pure fn monoid_last_nonzero_u64(a: u64, b: u64) -> u64 {
    return if b != 0 { b } else { a };
}

// Checked signed `+` is NOT a total monoid (`53B-COMP-VERIF-P0` S6); stays sequential in debug mode!
pure fn monoid_sum_i64(a: i64, b: i64) -> i64 { return a + b; }

fn sum_signed_ilp_loop(xs: const i64[:]) -> i64 {
    var acc: i64 = 0;
    for x in xs {
        acc = monoid_sum_i64(acc, x);
    }
    return acc;
}

@associative
pure fn assoc_first_nonzero_u64(a: u64, b: u64) -> u64 {
    return if a != 0 { a } else { b };
}

fn sum_ilp_loop(xs: const u64[:]) -> u64 {
    var acc: u64 = 0;
    for x in xs {
        acc = monoid_sum_u64(acc, x);
    }
    return acc;
}

fn xor_ilp_loop(xs: const u64[:]) -> u64 {
    var acc: u64 = 0;
    for x in xs {
        acc = monoid_xor_u64(acc, x);
    }
    return acc;
}

fn and_ilp_loop(xs: const u64[:]) -> u64 {
    var acc: u64 = ~0 as u64;
    for x in xs {
        acc = monoid_and_u64(acc, x);
    }
    return acc;
}

fn noncomm_fwd_loop(xs: const u64[:]) -> u64 {
    var acc: u64 = 0;
    for x in xs {
        acc = monoid_last_nonzero_u64(acc, x);
    }
    return acc;
}

fn noncomm_rev_loop(xs: const u64[:]) -> u64 {
    var acc: u64 = 0;
    for x in xs {
        acc = monoid_last_nonzero_u64(x, acc);
    }
    return acc;
}

fn assoc_only_loop(xs: const u64[:]) -> u64 {
    var acc: u64 = 0;
    for x in xs {
        acc = assoc_first_nonzero_u64(acc, x);
    }
    return acc;
}

// ---- SIMD kernel exercised under `simd fn` (GS_SIMD_*_MODE = hw) ----
simd fn simd_dot_and_ops(s: test::Suite&) {
    // 1. u8x32 arithmetic + bitwise + cmpeq + movemask + pshufb + store_nt
    var raw_a: u8[32] = [0; 32];
    var raw_b: u8[32] = [0; 32];
    var dst_nt: u8[64] = [0; 64];
    for i in 0..32 {
        raw_a[i] = (i * 3 + 5) as! u8;
        raw_b[i] = (i * 2 + 1) as! u8;
    }
    let va = vsimd::load_u8x32(raw_a[..], 0);
    let vb = vsimd::load_u8x32(raw_b[..], 0);
    let vsum = va + vb;
    let vxor = va ^ vb;
    let vand = va & vb;
    let vor  = va | vb;
    let vnot = ~va;
    var ok_vec = true;
    for i in 0..32 {
        if vsum.v[i] != raw_a[i] + raw_b[i] { ok_vec = false; }
        if vxor.v[i] != (raw_a[i] ^ raw_b[i]) { ok_vec = false; }
        if vand.v[i] != (raw_a[i] & raw_b[i]) { ok_vec = false; }
        if vor.v[i]  != (raw_a[i] | raw_b[i]) { ok_vec = false; }
        if vnot.v[i] != (~raw_a[i]) { ok_vec = false; }
    }
    test::check(s, "u8x32_elemwise_arith_bit", ok_vec);

    let eqm = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(va, vsimd::splat_u8x32(11)));
    // i*3+5 == 11 => i == 2
    test::eq_i64(s, "u8x32_cmpeq_movemask", eqm, 1 << 2);

    // pshufb_u8x32 in-lane lookup + high-bit zeroing
    var tbl32: u8[32] = [0; 32];
    var idx32: u8[32] = [0; 32];
    for i in 0..16 {
        tbl32[i] = (100 + i) as! u8;
        tbl32[16 + i] = (200 + i) as! u8;
        idx32[i] = if i == 5 { 0x80 } else { (15 - i) as! u8 };
        idx32[16 + i] = if i == 3 { 0xFF } else { i as! u8 };
    }
    let shuf = vsimd::pshufb_u8x32(vsimd::load_u8x32(tbl32[..], 0), vsimd::load_u8x32(idx32[..], 0));
    test::eq_i64(s, "pshufb32_lo0", shuf.v[0], 115);
    test::eq_i64(s, "pshufb32_lo5_zero", shuf.v[5], 0);
    test::eq_i64(s, "pshufb32_hi3_zero", shuf.v[19], 0);
    test::eq_i64(s, "pshufb32_hi7", shuf.v[23], 207);

    // store_nt + sfence
    vsimd::store_nt_u8x32(dst_nt[..], 0, vsum);
    vsimd::sfence();
    var ok_nt = true;
    for i in 0..32 { if dst_nt[i] != vsum.v[i] { ok_nt = false; } }
    test::check(s, "u8x32_store_nt", ok_nt);

    // 2. u32x8 + f32x8 + u64x4 + f64x4
    let u32a = vsimd::u32x8 { v: [10, 20, 30, 40, 50, 60, 70, 80] };
    let u32b = vsimd::u32x8 { v: [15, 20, 25, 45, 50, 55, 75, 70] };
    let u32min = vsimd::min_u32x8(u32a, u32b);
    let u32max = vsimd::max_u32x8(u32a, u32b);
    test::eq_i64(s, "u32x8_min_sum", vsimd::hsum_u32x8(u32min), 10 + 20 + 25 + 40 + 50 + 55 + 70 + 70);
    test::eq_i64(s, "u32x8_max_sum", vsimd::hsum_u32x8(u32max), 15 + 20 + 30 + 45 + 50 + 60 + 75 + 80);
    test::eq_i64(s, "u32x8_cmpgt_mask", vsimd::movemask_u32x8(vsimd::cmpgt_u32x8(u32a, u32b)), (1 << 2) | (1 << 5) | (1 << 7));

    let f32a = vsimd::f32x8 { v: [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0] };
    let f32b = vsimd::splat_f32x8(4.5);
    test::eq_i64(s, "f32x8_cmplt_mask", vsimd::movemask_f32x8(vsimd::cmplt_f32x8(f32a, f32b)), 0x0F);

    let u64a = vsimd::u64x4 { v: [1, 0x9000_0000_0000_0000, 100, 50] };
    let u64b = vsimd::u64x4 { v: [2, 0x7000_0000_0000_0000, 100, 40] };
    test::eq_i64(s, "u64x4_cmpgt_u64", vsimd::movemask_u64x4(vsimd::cmpgt_u64x4(u64a, u64b)), (1 << 1) | (1 << 3));

    let f64a = vsimd::f64x4 { v: [1.5, 2.5, 3.5, 4.5] };
    let f64b = vsimd::f64x4 { v: [2.0, 2.5, 3.0, 5.0] };
    test::eq_i64(s, "f64x4_cmple", vsimd::movemask_f64x4(vsimd::cmple_f64x4(f64a, f64b)), 1 | 2 | 8);

    // 3. clmul64, pext_u64, pdep_u64 parity vs pure reference
    var rng: u64 = 0x9E3779B97F4A7C15;
    var ok_bits = true;
    for _ in 0..256 {
        rng = rng * 6364136223846793005 + 1442695040888963407;
        let a = rng;
        rng = rng * 6364136223846793005 + 1442695040888963407;
        let b = rng;
        if vsimd::clmul64(a, b) != vsimd::clmul64_ref(a, b) { ok_bits = false; }
        if vsimd::pext_u64(a, b) != vsimd::pext_u64_ref(a, b) { ok_bits = false; }
        if vsimd::pdep_u64(a, b) != vsimd::pdep_u64_ref(a, b) { ok_bits = false; }
    }
    test::check(s, "clmul64_pext_pdep_256_parity", ok_bits);
    test::check(s, "z3_clmul64_prefix_xor", prove_clmul_prefix_xor(0xA5A5_5A5A_1234_5678));
}

fn test_u128(s: test::Suite&) {
    var rng: u64 = 0x123456789ABCDEF0;
    var ok = true;
    for _ in 0..200 {
        rng = rng * 6364136223846793005 + 1; let a_lo = rng;
        rng = rng * 6364136223846793005 + 1; let a_hi = rng & 0x7FFF_FFFF_FFFF_FFFF;
        rng = rng * 6364136223846793005 + 1; let b_lo = rng;
        rng = rng * 6364136223846793005 + 1; let b_hi = rng & 0x7FFF_FFFF_FFFF_FFFF;
        let a = U128 { lo: a_lo, hi: a_hi };
        let b = U128 { lo: b_lo, hi: b_hi };
        let sum = u128_add(a, b);
        let slo, c1 = add_carry(a_lo, b_lo, 0);
        let shi, _  = add_carry(a_hi, b_hi, c1);
        if sum.lo != slo || sum.hi != shi { ok = false; }
        let back = u128_sub(sum, b);
        if !u128_eq(back, a) { ok = false; }
        let dlo, bw1 = sub_borrow(sum.lo, b.lo, 0);
        let dhi, _   = sub_borrow(sum.hi, b.hi, bw1);
        if dlo != a.lo || dhi != a.hi { ok = false; }
    }
    test::check(s, "u128_add_sub_vs_add_carry_sub_borrow", ok);

    let max128 = U128 { lo: ~0 as u64, hi: ~0 as u64 };
    let _, ov_ok = u128_add_checked(max128, u128_from(1));
    test::check(s, "u128_add_checked_overflow", !ov_ok);
    let _, uv_ok = u128_sub_checked(u128_from(5), u128_from(6));
    test::check(s, "u128_sub_checked_underflow", !uv_ok);

    let p = u128_mul(u128_from(1000000000000), u128_from(1000000000000));
    // 10^24 = 0x0000_D3C2_1BCE_CCED_A100_0000
    test::eq_i64(s, "u128_mul_hi", p.hi as! i64, 0xD3C2);
    test::check(s, "u128_mul_lo", p.lo == 0x1BCECCEDA1000000);

    var buf: u8[16] = [0; 16];
    u128_to_le_bytes(buf[..], 0, p);
    test::check(s, "u128_le_roundtrip", u128_eq(u128_from_le_bytes(buf[..], 0), p));

    // Shift edge cases: 0, 1, 63, 64, 65, 127, 128, -1
    let one = u128_from(1);
    test::check(s, "u128_shl_0_neg", u128_eq(u128_shl(one, 0), one) && u128_eq(u128_shl(one, -1), one));
    test::check(s, "u128_shl_63", u128_shl(one, 63).lo == (1 as u64 << 63) && u128_shl(one, 63).hi == 0);
    test::check(s, "u128_shl_64", u128_shl(one, 64).lo == 0 && u128_shl(one, 64).hi == 1);
    test::check(s, "u128_shl_65", u128_shl(one, 65).lo == 0 && u128_shl(one, 65).hi == 2);
    let top = u128_shl(one, 127);
    test::check(s, "u128_shl_127_128", top.hi == (1 as u64 << 63) && u128_eq(u128_shl(one, 128), u128_zero()));
    test::check(s, "u128_shr_0_neg", u128_eq(u128_shr(top, 0), top) && u128_eq(u128_shr(top, -1), top));
    test::check(s, "u128_shr_63_64_127_128",
                u128_shr(top, 63).hi == 1 && u128_shr(top, 64).lo == (1 as u64 << 63) &&
                u128_eq(u128_shr(top, 127), one) && u128_eq(u128_shr(top, 128), u128_zero()));
}

fn test_auto_4x_ilp_monoid(s: test::Suite&) {
    var xs: u64[>..] = [];
    var exp_sum: u64 = 0;
    var exp_xor: u64 = 0;
    var exp_and: u64 = ~0 as u64;
    for i in 0..1003 {
        let v = ((i * 2654435761) as! u64) | 0x0F0F_0000_0000_000F;
        xs.push(v);
        exp_sum += v;
        exp_xor ^= v;
        exp_and &= v;
    }
    test::check(s, "monoid_4x_sum_u64", sum_ilp_loop(xs[..]) == exp_sum);
    test::check(s, "monoid_4x_xor_u64", xor_ilp_loop(xs[..]) == exp_xor);
    test::check(s, "monoid_4x_and_u64", and_ilp_loop(xs[..]) == exp_and);

    // Non-commutative order preservation: both forward acc=K(acc,x) and reverse acc=K(x,acc)!
    var nc: u64[>..] = [0, 0, 11, 0, 22, 33, 0, 44, 0, 55, 0, 0, 66, 0, 0];
    test::eq_i64(s, "monoid_noncomm_fwd_last", noncomm_fwd_loop(nc[..]) as! i64, 66);
    test::eq_i64(s, "monoid_noncomm_rev_first", noncomm_rev_loop(nc[..]) as! i64, 11);
    test::eq_i64(s, "assoc_only_first", assoc_only_loop(nc[..]) as! i64, 11);

    // Signed @monoid debug-safe overflow test: sequential stays <= INT64_MAX; naive lane0 would overflow!
    var sxs: i64[>..] = [9223372036854775805, -5, 4, 0, 3, 0, 0, 0];
    test::eq_i64(s, "monoid_signed_debug_safe", sum_signed_ilp_loop(sxs[..]), 9223372036854775807);
}

fn test_sep_floats(s: test::Suite&) {
    // Classic binary32 double-rounding traps where `(parse_flt(str) as f32)` gives the WRONG bit!
    // 1. 7.038531e-26: exact f64 rounds up to midpoint, double-rounding pushes f32 up by 1 ULP
    //    (0x15AE43FE); true single-rounded binary32 bits = 0x15AE43FD!
    let f1, ok1 = parse_f32("7.038531e-26");
    test::check(s, "parse_f32_ok1", ok1);
    test::eq_i64(s, "parse_f32_double_round_trap1", float_text::f32_to_bits(f1), 0x15AE43FD);

    // 2. 16777217.0 (2^24 + 1 -> ties-to-even -> 16777216.0 = 0x4B800000)
    let f2, ok2 = parse_f32("16777217.0");
    test::check(s, "parse_f32_ok2", ok2);
    test::eq_i64(s, "parse_f32_tie_even", float_text::f32_to_bits(f2), 0x4B800000);

    // 3. 16777217.00000000000000001 (just above midpoint -> 16777218.0 = 0x4B800001!)
    //    Notice f64 rounds this to 16777217.0, then (f64 as f32) ties-to-even DOWN to 0x4B800000 (WRONG)!
    //    Single-rounding parse_f32 MUST return 0x4B800001!
    let f3, ok3 = parse_f32("16777217.00000000000000001");
    test::check(s, "parse_f32_ok3", ok3);
    test::eq_i64(s, "parse_f32_single_round_beats_cast", float_text::f32_to_bits(f3), 0x4B800001);

    // 4. Binary32 subnormal (1.401298464324817e-45 = 0x00000001) & overflow & inf/nan
    let f4, ok4 = parse_f32("1.401298464324817e-45");
    test::check(s, "parse_f32_subnormal", ok4 && float_text::f32_to_bits(f4) == 1);
    let f5, ok5 = parse_f32("-inf");
    test::check(s, "parse_f32_ninf", ok5 && float_text::f32_to_bits(f5) == 0xFF800000);
    let f6, ok6 = parse_f32("nan");
    test::check(s, "parse_f32_nan", ok6 && (f6 != f6));
    let f7, ok7 = parse_f32("-0.0");
    test::check(s, "parse_f32_neg_zero", ok7 && float_text::f32_to_bits(f7) == 0x80000000);
    let f8, ok8 = parse_f32("+inf");
    test::check(s, "parse_f32_pinf", ok8 && float_text::f32_to_bits(f8) == 0x7F800000);
    let _, ok9 = parse_f32("");
    test::check(s, "parse_f32_empty_fail", !ok9);
    let f10a, ok10a = parse_f32("3.4028235677973366e38");
    let f10b, ok10b = parse_f32("3.4028235677973367e38");
    test::check(s, "parse_f32_flt_max_to_inf_tie",
                ok10a && float_text::f32_to_bits(f10a) == 0x7F7FFFFF &&
                ok10b && float_text::f32_to_bits(f10b) == 0x7F800000);
    let f11, ok11 = parse_f32("0.0000000000000000000125");
    test::check(s, "parse_f32_leading_zeros_gt19", ok11 && f11 == 1.25e-20);

    // 5. Pure-bit round_exact on f64 subnormal & huge exact decimal (0 libm frexp/ldexp!)
    let d_sub, ok_sub = parse_flt("5e-324");
    test::check(s, "parse_flt_subnormal_pure_bit", ok_sub && float_text::f64_to_bits(d_sub) == 1);
    let d_max, ok_max = parse_flt("1.7976931348623157e308");
    test::check(s, "parse_flt_max_pure_bit", ok_max && float_text::f64_to_bits(d_max) == 0x7FEFFFFFFFFFFFFF);
    let d_4dig, ok_4dig = parse_flt("123.4567");
    test::check(s, "parse_flt_4dig_swar", ok_4dig && d_4dig == 123.4567);

    // 6. parse_flt_prefix (1-pass AWK prefix parser)
    let pv1, pc1, pok1 = parse_flt_prefix("-42.1250xyz");
    test::check(s, "parse_flt_prefix_num", pok1 && pc1 == 8 && pv1 == -42.125);
    let pv2, pc2, pok2 = parse_flt_prefix("12e+foo");
    test::check(s, "parse_flt_prefix_bad_exp_rewind", pok2 && pc2 == 2 && pv2 == 12.0);
    let _, pok3 = parse_flt("12e+");
    test::check(s, "parse_flt_rejects_trailing_e", !pok3);
}

fn test_total_order_radix_and_sort_simd(s: test::Suite&) {
    test::check(s, "z3_f32_bijection", prove_f32_total_order_bijection(0xBF800000));
    test::check(s, "z3_f64_bijection", prove_f64_total_order_bijection(0xBFF0000000000000));

    // IEEE-754 totalOrder: -NaN < -Inf < -1.5 < -0.0 < +0.0 < +1.5 < +Inf < +NaN
    var fs: f64[>..] = [
        float_text::f64_from_bits(0x7FF8000000000001), // +NaN
        0.0,
        -1.5,
        float_text::f64_from_bits(0xFFF0000000000000), // -Inf
        float_text::f64_from_bits(0x8000000000000000), // -0.0
        1.5,
        float_text::f64_from_bits(0xFFF8000000000001), // -NaN
        float_text::f64_from_bits(0x7FF0000000000000)  // +Inf
    ];
    radix_sort_f64(fs[..]);
    test::check(s, "radix_f64_0_neg_nan", float_text::f64_to_bits(fs[0]) == 0xFFF8000000000001);
    test::check(s, "radix_f64_1_neg_inf", float_text::f64_to_bits(fs[1]) == 0xFFF0000000000000);
    test::check(s, "radix_f64_2_neg15",   fs[2] == -1.5);
    test::check(s, "radix_f64_3_neg0",    float_text::f64_to_bits(fs[3]) == 0x8000000000000000);
    test::check(s, "radix_f64_4_pos0",    float_text::f64_to_bits(fs[4]) == 0x0000000000000000);
    test::check(s, "radix_f64_5_pos15",   fs[5] == 1.5);
    test::check(s, "radix_f64_6_pos_inf", float_text::f64_to_bits(fs[6]) == 0x7FF0000000000000);
    test::check(s, "radix_f64_7_pos_nan", float_text::f64_to_bits(fs[7]) == 0x7FF8000000000001);

    // Fused single-scratch radix_sort_i32 & radix_sort_f32
    var i32s: i32[>..] = [100, -2147483648, 0, -1, 2147483647, -50, 42];
    radix_sort_i32(i32s[..]);
    test::eq_i64(s, "radix_i32_min", i32s[0], -2147483648);
    test::eq_i64(s, "radix_i32_max", i32s[6], 2147483647);

    var f32s: f32[>..] = [
        float_text::f32_from_bits(0x7FC00001),
        0.0,
        float_text::f32_from_bits(0x80000000),
        -3.5,
        float_text::f32_from_bits(0xFFC00001),
        2.25
    ];
    radix_sort_f32(f32s[..]);
    test::check(s, "radix_f32_neg_nan", float_text::f32_to_bits(f32s[0]) == 0xFFC00001);
    test::check(s, "radix_f32_neg0_before_pos0",
                float_text::f32_to_bits(f32s[2]) == 0x80000000 && float_text::f32_to_bits(f32s[3]) == 0);
    test::check(s, "radix_f32_pos_nan", float_text::f32_to_bits(f32s[5]) == 0x7FC00001);

    // mask_to_indices_u32 (exact 64-entry buffer, sparse <8 and dense >=8)
    var idx_buf: u32[64] = [0; 64];
    let sp_mask: u64 = 0x8000_0000_0002_0008;
    let sp_n = vsimd::mask_to_indices_u32(sp_mask, 100, idx_buf[..]);
    test::eq_i64(s, "mask_to_idx_sparse_cnt", sp_n, 3);
    test::check(s, "mask_to_idx_sparse_vals", idx_buf[0] == 103 && idx_buf[1] == 117 && idx_buf[2] == 163);
    let dn_mask: u64 = 0xAA55_0F0F_F0F0_55AA;
    let dn_n = vsimd::mask_to_indices_u32(dn_mask, 1000, idx_buf[..]);
    test::eq_i64(s, "mask_to_idx_dense_cnt", dn_n, popcount(dn_mask));
    var dn_ok = true;
    var k: i64 = 0;
    for b in 0..64 {
        if ((dn_mask >> (b as! u64)) & 1) != 0 {
            if idx_buf[k] != (1000 + b) as! u32 { dn_ok = false; }
            k += 1;
        }
    }
    test::check(s, "mask_to_idx_dense_exact", dn_ok);

    // Zero-pext compact_u32 / compact_f32 / compact_u32_gt / compact_u64
    var csrc: u32[>..] = [];
    var cmask: u64[>..] = [];
    cmask.resize(4, 0);
    var cexp: u32[>..] = [];
    for i in 0..205 {
        let v = (i * 17 + 3) as! u32;
        csrc.push(v);
        if (i % 3 == 0) || (i % 5 == 1) {
            cmask[i >> 6] |= (1 as u64) << ((i & 63) as! u64);
            cexp.push(v);
        }
    }
    var cdst: u32[>..] = [];
    cdst.resize(205, 0);
    let cn = sort_simd::compact_u32(csrc[..], cmask[..], cdst[..]);
    test::eq_i64(s, "compact_u32_len", cn, cexp.len);
    var cok = true;
    for i in 0..cn { if cdst[i] != cexp[i] { cok = false; } }
    test::check(s, "compact_u32_exact", cok);

    let gtn = sort_simd::compact_u32_gt(csrc[..], 1700, cdst[..]);
    var gtexp: i64 = 0;
    var gtok = true;
    for x in csrc {
        if x > 1700 {
            if gtexp >= gtn || cdst[gtexp] != x { gtok = false; }
            gtexp += 1;
        }
    }
    test::check(s, "compact_u32_gt_exact", gtok && gtn == gtexp);

    // SIMD comparator network N=1..32 + 4-way block sort N=2048
    var net_ok = true;
    var rng: u64 = 0xCAFEBABE12345678;
    for sz in 1..33 {
        var a: u32[>..] = [];
        var b: u32[>..] = [];
        for _ in 0..sz {
            rng = rng * 6364136223846793005 + 1;
            let v = (rng >> 32) as! u32;
            a.push(v);
            b.push(v);
        }
        sort_simd::sort_net_u32(a[..]);
        sort(b[..]);
        for i in 0..sz { if a[i] != b[i] { net_ok = false; } }
    }
    test::check(s, "sort_net_u32_all_sizes_1_to_32", net_ok);

    // Small block sort (32 < N <= 128 -> `sort_block_u32_rec` + `merge_two_u32`)
    var sm_u32: u32[>..] = [];
    var sm_u32_ref: u32[>..] = [];
    var sm_i32: i32[>..] = [];
    var sm_i32_ref: i32[>..] = [];
    var sm_f32: f32[>..] = [];
    var sm_f32_ref: f32[>..] = [];
    for i in 0..100 {
        rng = rng * 6364136223846793005 + 1;
        let v = (rng >> 32) as! u32;
        sm_u32.push(v); sm_u32_ref.push(v);
        let iv = (v as! i32);
        sm_i32.push(iv); sm_i32_ref.push(iv);
        let fv: f32 = ((i % 37) - 18) * 1.25;
        sm_f32.push(fv); sm_f32_ref.push(fv);
    }
    sort_simd::sort_u32(sm_u32[..]); sort(sm_u32_ref[..]);
    sort_simd::sort_i32(sm_i32[..]); sort(sm_i32_ref[..]);
    sort_simd::sort_f32(sm_f32[..]); sort(sm_f32_ref[..]);
    var sm_ok = true;
    for i in 0..100 {
        if sm_u32[i] != sm_u32_ref[i] || sm_i32[i] != sm_i32_ref[i] || sm_f32[i] != sm_f32_ref[i] { sm_ok = false; }
    }
    test::check(s, "sort_simd_block_100_u32_i32_f32", sm_ok);

    // 2,048-row GforkColumns block sort (u32, i32, f32)
    var blk_u32: u32[>..] = [];
    var ref_u32: u32[>..] = [];
    for _ in 0..2048 {
        rng = rng * 6364136223846793005 + 1;
        let v = (rng >> 32) as! u32;
        blk_u32.push(v);
        ref_u32.push(v);
    }
    sort_simd::sort_u32(blk_u32[..]);
    sort(ref_u32[..]);
    var blk_ok = true;
    for i in 0..2048 { if blk_u32[i] != ref_u32[i] { blk_ok = false; } }
    test::check(s, "sort_simd_block_2048_exact", blk_ok);

    // select_kth, median, topk_desc, argtopk_desc, argsort, sort_kv
    var sel: i64[>..] = [];
    var sel_ref: i64[>..] = [];
    for i in 0..250 {
        rng = rng * 6364136223846793005 + 1;
        let v = ((rng >> 40) % 77) as! i64 - 30; // deliberate duplicates
        sel.push(v);
        sel_ref.push(v);
    }
    sort(sel_ref[..]);
    test::eq_i64(s, "select_kth_0", sort_simd::select_kth(sel[..], 0), sel_ref[0]);
    test::eq_i64(s, "median_exact", sort_simd::median(sel[..]), sel_ref[124]);
    test::eq_i64(s, "select_kth_249", sort_simd::select_kth(sel[..], 249), sel_ref[249]);

    var tk: i64[>..] = [];
    sort_simd::topk_desc(sel[..], 5, tk);
    test::check(s, "topk_desc_5",
                tk.len == 5 && tk[0] == sel_ref[249] && tk[1] == sel_ref[248] &&
                tk[2] == sel_ref[247] && tk[3] == sel_ref[246] && tk[4] == sel_ref[245]);

    var atk: i64[>..] = [];
    sort_simd::argtopk_desc(sel[..], 5, atk);
    test::check(s, "argtopk_desc_5",
                atk.len == 5 && sel[atk[0]] == tk[0] && sel[atk[4]] == tk[4]);

    var kv_k: i64[>..] = [40, 10, 30, 10, 20];
    var kv_v: i64[>..] = [400, 101, 300, 102, 200];
    sort_simd::sort_kv(kv_k[..], kv_v[..]);
    test::check(s, "sort_kv_stable",
                kv_k[0] == 10 && kv_v[0] == 101 && kv_k[1] == 10 && kv_v[1] == 102 && kv_k[4] == 40 && kv_v[4] == 400);

    // O(N) prof::summarize parity vs full sort on 300 samples + caller immutability + edge cases
    var samples: f64[>..] = [];
    var sref: f64[>..] = [];
    var orig0: f64 = 0.0;
    for i in 0..300 {
        rng = rng * 6364136223846793005 + 1;
        let fv = ((rng >> 32) % 10000) as f64 / 100.0;
        if i == 0 { orig0 = fv; }
        samples.push(fv);
        sref.push(fv);
    }
    sort(sref[..]);
    let st = prof::summarize(samples[..]);
    test::check(s, "prof_summarize_on_exact",
                st.count == 300 && st.min_val == sref[0] && st.max_val == sref[299] &&
                st.p50_val == sref[149] && st.p95_val == sref[284] && st.p99_val == sref[296] &&
                samples[0] == orig0);

    // Additional edge cases: bitonic_schedule, 0xFFFFFFFF in sort_net_u32, short dst/mask compact,
    // odd active radix byte pass, all-equal select_kth, prof::summarize n=0,1,2,3,64,NaN.
    let sched8 = sort_simd::bitonic_schedule(8);
    let sched0 = sort_simd::bitonic_schedule(0);
    test::check(s, "bitonic_schedule_8_0", sched8.len == 6 && sched0.len == 0);

    var max_arr: u32[5] = [0xFFFFFFFF, 10, 0xFFFFFFFF, 0, 5];
    sort_simd::sort_net_u32(max_arr[..]);
    test::check(s, "sort_net_u32_with_u32max",
                max_arr[0] == 0 && max_arr[1] == 5 && max_arr[2] == 10 &&
                max_arr[3] == 0xFFFFFFFF && max_arr[4] == 0xFFFFFFFF);

    var short_dst: u32[3] = [0; 3];
    let scn = sort_simd::compact_u32(csrc[..], cmask[0..1], short_dst[..]);
    test::check(s, "compact_u32_short_dst_mask", scn == 3 && short_dst[0] == cexp[0] && short_dst[2] == cexp[2]);

    // Odd active byte pass in radix_sort_u32 (only byte 0 varies -> 1 active pass -> copy back to a)
    var odd_r: u32[>..] = [0x12345609, 0x12345601, 0x12345607, 0x12345602, 0x12345605];
    radix_sort_u32(odd_r[..]);
    test::check(s, "radix_u32_odd_pass_copyback",
                odd_r[0] == 0x12345601 && odd_r[1] == 0x12345602 && odd_r[4] == 0x12345609);

    var eq_arr: i64[>..] = [];
    for _ in 0..100 { eq_arr.push(42); }
    test::eq_i64(s, "select_kth_all_equal", sort_simd::select_kth(eq_arr[..], 50), 42);

    var empty_s: f64[>..] = [];
    test::eq_i64(s, "prof_summarize_n0", prof::summarize(empty_s[..]).count, 0);
    var s1: f64[1] = [7.5];
    let st1 = prof::summarize(s1[..]);
    test::check(s, "prof_summarize_n1", st1.count == 1 && st1.min_val == 7.5 && st1.p99_val == 7.5);
    var s64: f64[64] = [0.0; 64];
    for i in 0..64 { s64[i] = 63 - i; }
    let st64 = prof::summarize(s64[..]);
    test::check(s, "prof_summarize_n64", st64.count == 64 && st64.min_val == 0.0 && st64.max_val == 63.0);
    var snan: f64[>..] = [];
    snan.push(float_text::f64_from_bits(0x7FF8000000000001)); // +NaN -> sorts at max_val
    for i in 1..100 { snan.push(i); }
    let stn = prof::summarize(snan[..]);
    test::check(s, "prof_summarize_nan_total_order",
                stn.count == 100 && stn.min_val == 1.0 && stn.p50_val == 50.0 && (stn.max_val != stn.max_val));
}

fn main() {
    var s = test::begin();
    simd_dot_and_ops(s);
    test_u128(s);
    test_auto_4x_ilp_monoid(s);
    test_sep_floats(s);
    test_total_order_radix_and_sort_simd(s);
    if test::finish(s, "phase35a_track1") != 0 { exit(1); }
}
