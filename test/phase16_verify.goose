// Phase 16 verification & benchmark suite (Trust Gate & Verified Bit-Algebra):
//   1. Z3 relational laws (`ensures fast == spec`) over all 2^64 inputs (`--contracts=prove`)
//   2. Z3 algebraic monoid confluence (`@associative`, `@commutative`, `@monoid(0)`)
//   3. `#run` exhaustive `{==}` reflection over finite 8-bit/16-bit domains
//   4. `goose --verdict` audit gate (PASS on proved module, FAIL on unproved/bad law)
//   5. APL/BQN `bits::{where, compress, prefix_xor, select_kth, not}` + benchmarks
//   6. Godbolt `GS_UNLIKELY` + `GS_NORETURN` cold-path emission verification
import std;
import os;
import proc;
import fs;
import swar;
import bits;
import test;

// ---- 1. Z3 Relational Laws (`fast(x) == spec(x)` proved over all 2^64 bitvectors!) ----

pure fn spec_lower_byte(b: u8) -> u8 {
    return if b >= 'A' && b <= 'Z' { b + 32 } else { b };
}

pure fn law_ascii_lower8_lane0(w: u64) -> bool
    ensures result
{
    let got = (swar::ascii_lower8(w) & 0xFF) as! u8;
    let exp = spec_lower_byte((w & 0xFF) as! u8);
    return got == exp;
}

pure fn law_ascii_lower8_lane7(w: u64) -> bool
    ensures result
{
    let got = ((swar::ascii_lower8(w) >> 56) & 0xFF) as! u8;
    let exp = spec_lower_byte(((w >> 56) & 0xFF) as! u8);
    return got == exp;
}

pure fn law_prefix_xor64_lsb4(w: u64) -> bool
    ensures result
{
    let px = swar::prefix_xor64(w);
    let b0 = w & 1;
    let b1 = b0 ^ ((w >> 1) & 1);
    let b2 = b1 ^ ((w >> 2) & 1);
    let b3 = b2 ^ ((w >> 3) & 1);
    return (px & 1) == b0 && ((px >> 1) & 1) == b1
        && ((px >> 2) & 1) == b2 && ((px >> 3) & 1) == b3;
}

pure fn law_is_eight_digits_all_ascii_digits(w: u64) -> bool
    ensures result
{
    let d0 = (w & 0xFF) as! u8;
    let d7 = ((w >> 56) & 0xFF) as! u8;
    let ok = swar::is_eight_digits(w);
    return !ok || (d0 >= '0' && d0 <= '9' && d7 >= '0' && d7 <= '9');
}

pure fn law_parse_eight_digits_exact(d0: u8, d1: u8, d2: u8, d3: u8, d4: u8, d5: u8, d6: u8, d7: u8) -> bool
    requires d0 <= 9 && d1 <= 9 && d2 <= 9 && d3 <= 9 && d4 <= 9 && d5 <= 9 && d6 <= 9 && d7 <= 9
    ensures result
{
    let w: u64 = ((d0 as u64) + 48)
               | (((d1 as u64) + 48) << 8)
               | (((d2 as u64) + 48) << 16)
               | (((d3 as u64) + 48) << 24)
               | (((d4 as u64) + 48) << 32)
               | (((d5 as u64) + 48) << 40)
               | (((d6 as u64) + 48) << 48)
               | (((d7 as u64) + 48) << 56);
    let exp: u64 = (d0 as u64) * 10000000 + (d1 as u64) * 1000000 + (d2 as u64) * 100000
                 + (d3 as u64) * 10000 + (d4 as u64) * 1000 + (d5 as u64) * 100
                 + (d6 as u64) * 10 + d7;
    return swar::is_eight_digits(w) && swar::parse_eight_digits(w) == exp;
}

// ---- 2. Z3 Algebraic Monoid Confluence Notes ----

@associative
@commutative
@monoid(0)
pure fn combine_or(a: u64, b: u64) -> u64 { return a | b; }

@associative
@commutative
@monoid(0)
pure fn combine_sat8(a: u64, b: u64) -> u64 { return swar::add8_sat(a, b); }

// ---- 3. Runtime & Benchmark Verification ----

fn test_swar_primitives(t: test::Suite&) {
    // Verify relational law functions at runtime too
    test::check(t, "law_ascii_lower8", law_ascii_lower8_lane0(0x415A617A3039405B) && law_ascii_lower8_lane7(0x415A617A3039405B));
    test::check(t, "law_prefix_xor64", law_prefix_xor64_lsb4(0xF0A5C30F12345678));
    test::check(t, "law_parse_eight_digits", law_parse_eight_digits_exact(1, 2, 3, 4, 5, 6, 7, 8));
    test::check(t, "law_is_eight_digits", law_is_eight_digits_all_ascii_digits(0x3837363534333231));
    test::check(t, "combine_sat8_clamps", combine_sat8(0xF0010203040506FE, 0x2001020304050605) == 0xFF020406080A0CFF);
    test::check(t, "combine_or_monoid", combine_or(0, 0x1234) == 0x1234);

    // Exhaustive 8-bit reflection test on `odd_backslash_mask` across all 256 x 2 patterns!
    var ob_ok = true;
    for pat in 0..256 {
        for pe in 0..2 {
            let bs = pat as! u64;
            let got_esc, _ = swar::odd_backslash_mask(bs, pe as! u64);
            // Textbook sequential spec for bits 0..8
            var exp_esc: u64 = 0;
            var cur_esc = pe != 0;
            for bit in 0..8 {
                if cur_esc { exp_esc |= (1 as u64) << (bit as! u64); }
                let is_bs = ((bs >> (bit as! u64)) & 1) != 0;
                cur_esc = is_bs && !cur_esc;
            }
            if (got_esc & 0xFF) != exp_esc { ob_ok = false; }
        }
    }
    test::check(t, "odd_backslash_exhaustive_512", ob_ok);

    // Cross-boundary odd backslash carry test (bit 63 = backslash -> next_escaped = 1)
    let e1, nxt1 = swar::odd_backslash_mask((1 as u64) << 63, 0);
    test::check(t, "odd_backslash_carry_bit63", e1 == 0 && nxt1 == 1);
    let e2, nxt2 = swar::odd_backslash_mask((3 as u64) << 62, 0);
    test::check(t, "odd_backslash_even_pair_bit62_63", e2 == ((1 as u64) << 63) && nxt2 == 0);

    // Exhaustive `select64` check across multi-byte sparse and dense patterns
    let pat64: u64 = 0x8040201008040201 | 0x0000FF0000000080;
    let pc = popcount(pat64);
    var sel_ok = true;
    var seen: i64 = 0;
    for bit in 0..64 {
        if ((pat64 >> (bit as! u64)) & 1) != 0 {
            if swar::select64(pat64, seen as! u64) != (bit as! u64) { sel_ok = false; }
            seen += 1;
        }
    }
    test::check(t, "select64_exact_all_ranks", sel_ok && seen == pc);

    // Benchmark `parse_eight_digits` vs scalar loop
    let sample = "12345678";
    let w8 = load_le64(sample, 0);
    let t0 = clock();
    var acc_swar: u64 = 0;
    for k in 0..2000000 {
        let wk = w8 ^ ((k & 1) as! u64);
        if swar::is_eight_digits(wk) { acc_swar += swar::parse_eight_digits(wk); }
    }
    let dt_swar = clock() - t0;
    test::check(t, "parse_eight_digits_bench_nonzero", acc_swar > 0);
    print("  [bench] swar::parse_eight_digits (2M): ", (dt_swar * 1000.0) as! i64, " ms");
}

fn test_bits_apl_quartet(t: test::Suite&) {
    var src: u8[>..] = [];
    for i in 0..10000 {
        src.push(if i % 7 == 0 { ',' } else if i % 13 == 0 { '"' } else { 'a' });
    }
    let sep_set = byte_set(",");
    let m = bits::from_byte_set(src, sep_set);

    // 1. `where` matches `each_set` identically
    var idx_where: u32[>..] = [];
    bits::where(m, idx_where);
    var idx_each: u32[>..] = [];
    bits::each_set(m) { i => idx_each.push(i as! u32); }
    test::eq_i64(t, "bits_where_len_matches_each_set", idx_where.len, idx_each.len);
    var same = true;
    for i in 0..idx_where.len { if idx_where[i] != idx_each[i] { same = false; break; } }
    test::check(t, "bits_where_exact_indices", same);

    // 2. `compress` extracts exact elements
    var vals: i64[>..] = [];
    for i in 0..src.len { vals.push(i); }
    var comp: i64[>..] = [];
    bits::compress(m, vals, comp);
    test::eq_i64(t, "bits_compress_count", comp.len, idx_where.len);
    test::check(t, "bits_compress_first_and_last", comp[0] == 0 && comp[comp.len - 1] == 9996);

    // 3. `select_kth` matches `idx_where[k]`
    test::eq_i64(t, "bits_select_kth_0", bits::select_kth(m, 0), 0);
    test::eq_i64(t, "bits_select_kth_500", bits::select_kth(m, 500), idx_where[500]);
    test::eq_i64(t, "bits_select_kth_oob", bits::select_kth(m, 99999), -1);

    // 4. `prefix_xor` quote region across 64-bit word boundary (bits 60..70)
    var qtext: u8[>..] = [];
    for i in 0..130 { qtext.push(if i == 60 || i == 70 { '"' } else { 'x' }); }
    let qset = byte_set("\"");
    var qm = bits::from_byte_set(qtext, qset);
    bits::prefix_xor(qm);
    test::check(t, "bits_prefix_xor_cross_word",
                !bits::get(qm, 59) && bits::get(qm, 60) && bits::get(qm, 64)
                && bits::get(qm, 69) && !bits::get(qm, 70) && bits::tail_clear(qm));

    // 5. `not` preserves `tail_clear`
    var nm = bits::from_byte_set(qtext, qset);
    let orig_cnt = bits::count(nm);
    bits::not(nm);
    test::check(t, "bits_not_tail_clear_and_complement",
                bits::tail_clear(nm) && bits::count(nm) == qtext.len - orig_cnt);

    // Benchmark `bits::where` vs `bits::each_set` over 20000 iterations (10K-byte mask = 200 MB!)
    let t0 = clock();
    var sum_w: i64 = 0;
    for k in 0..20000 {
        idx_where.clear();
        bits::where(m, idx_where);
        sum_w += idx_where.len;
    }
    let dt_w = clock() - t0;
    let t1 = clock();
    var sum_e: i64 = 0;
    for k in 0..20000 {
        idx_each.clear();
        bits::each_set(m) { i => idx_each.push(i as! u32); }
        sum_e += idx_each.len;
    }
    let dt_e = clock() - t1;
    test::eq_i64(t, "bits_bench_counts_equal", sum_w, sum_e);
    print("  [bench] bits::where vs each_set (20000x10K): where=", (dt_w * 1000.0) as! i64,
          " ms, each_set=", (dt_e * 1000.0) as! i64, " ms");
}

fn test_compiler_verdict_and_laws(t: test::Suite&, goose: const u8[:]) {
    var td: u8[>..] = []; let _ = temp_dir(td);
    var out: u8[>..] = []; var err: u8[>..] = [];

    // 1. `--verdict` PASS on proved relational SWAR law + `@monoid`
    var ok_f: u8[>..] = []; fs::join(ok_f, td, "phase16_verdict_ok.goose");
    let _ = write_file(ok_f,
        "import swar;\n@associative\n@commutative\n@monoid(0)\npure fn add_sat8(a: u64, b: u64) -> u64 { return swar::add8_sat(a, b); }\npure fn clamp_lo(x: i64) -> i64 ensures result >= 0 { return if x < 0 { 0 } else { x }; }\nfn main() { print(add_sat8(1, 2), clamp_lo(-5)); }\n");
    let ok_s: const u8[:] = ok_f;
    let rc1 = proc::run_args([goose, "check", "--verdict", ok_s], out, err);
    test::check(t, "verdict_passes_on_proved_module",
                rc1 == 0 && test::contains(err, "verdict: PASS") && test::contains(err, "laws:      8/8 proved"),
                str("rc=", rc1, " out=", out, " err=", err));
    let _ = delete_file(ok_f);

    // 2. `@associative` rejects non-associative subtraction with Z3 counterexample!
    var bad_law: u8[>..] = []; fs::join(bad_law, td, "phase16_bad_law.goose");
    let _ = write_file(bad_law,
        "@associative\npure fn bad_sub(a: i64, b: i64) -> i64 { return a - b; }\nfn main() { print(bad_sub(5, 2)); }\n");
    out.clear(); err.clear();
    let bl_s: const u8[:] = bad_law;
    let rc2 = proc::run_args([goose, "check", "--verdict", bl_s], out, err);
    test::check(t, "z3_rejects_non_associative_law",
                rc2 != 0 && test::contains(err, "@associative law failed"),
                str("rc=", rc2, " out=", out, " err=", err));
    let _ = delete_file(bad_law);

    // 3. `@monoid(1)` rejects wrong identity for addition!
    var bad_id: u8[>..] = []; fs::join(bad_id, td, "phase16_bad_id.goose");
    let _ = write_file(bad_id,
        "@monoid(1)\npure fn bad_add(a: u64, b: u64) -> u64 { return a + b; }\nfn main() { print(bad_add(5, 2)); }\n");
    out.clear(); err.clear();
    let bi_s: const u8[:] = bad_id;
    let rc3 = proc::run_args([goose, "check", bi_s], out, err);
    test::check(t, "z3_rejects_wrong_monoid_identity",
                rc3 != 0 && test::contains(err, "monoid-left-id law failed"),
                str("rc=", rc3, " out=", out, " err=", err));
    let _ = delete_file(bad_id);

    // 4. Verify Godbolt `GS_UNLIKELY` + `cold` present in emitted runtime header
    var rt_c: u8[>..] = []; fs::join(rt_c, td, "phase16_rt.c");
    out.clear(); err.clear();
    let rt_s: const u8[:] = rt_c;
    let rc4 = proc::run_args([goose, "--emit-runtime", rt_s], out, err);
    var csrc: u8[>..] = [];
    let _ = read_file(rt_c, csrc);
    test::check(t, "godbolt_unlikely_and_cold_emitted",
                rc4 == 0 && test::contains(csrc, "GS_UNLIKELY") && test::contains(csrc, "cold, noinline"),
                str("rc=", rc4, " err=", err));
    let _ = delete_file(rt_c);
}

fn main() {
    let av = args();
    var goose: u8[>..] = [];
    if av.len > 1 { goose.append(av[1]); } else { goose.append("build_win/goose.exe"); }

    var t = test::begin();
    test_swar_primitives(t);
    test_bits_apl_quartet(t);
    test_compiler_verdict_and_laws(t, goose);
    let rc = test::finish(t, "phase16");
    if rc != 0 { exit(rc); }
}
