// Track 39B-F* Z3 Verification Target (`test/track39b_z3_proofs.goose`):
// Verified via `goose check --contracts=prove --verdict=claims --z3-stats --z3-quake=3 test/track39b_z3_proofs.goose`.
// Proves:
//   1. `@law::non_malleable` emitted Z3 theorem (`#insert #run law::emit_proofs()`).
//   2. `merkle_log::largest_pow2_lt` O(1) `clz` postcondition (`1 <= k < n`, pow2, `n - k <= k`).
//   3. Branchless HACL*/BearSSL 64-bit borrow-mask exactness (`borrow_lt_mask(a, b) == (a < b ? ~0 : 0)`).
//   4. `@z3::opaque` contract modularity + POD struct `Contract` return fields + `gs_mul_hi` + `u128_mul`.
//   5. Defensive unproved `assert` produces 0 false positives (`admitted_by_assert == 0`).
import std, time, law, merkle_log;
#import law;

@law::non_malleable("decode_u64_tag")
pure fn encode_u64_tag(x: u64) -> u64 {
    return x ^ 0xA5A5A5A55A5A5A5A;
}

pure fn decode_u64_tag(raw: u64) -> u64 {
    return raw ^ 0xA5A5A5A55A5A5A5A;
}

struct DecodedU64 { val: u64 = 0, ok: bool = false }

@law::non_malleable("decode_even_tag")
pure fn encode_even_tag(x: u64) -> u64
    requires x < 0x8000000000000000
{
    return x << 1;
}

pure fn decode_even_tag(raw: u64) -> DecodedU64 {
    return DecodedU64 {
        val: if (raw & 1) == 0 { raw >> 1 } else { 0 },
        ok:  (raw & 1) == 0,
    };
}

#insert #run law::emit_proofs();

#cold pure fn z3_prove_ct_lt_borrow_exact(a: u64, b: u64) -> bool
    ensures result
{
    let d = a - b;
    let borrow = ((a ^ ((a ^ b) | (d ^ b))) >> 63) & 1;
    let mask = 0 - borrow;
    let expected: u64 = if a < b { 0xFFFFFFFFFFFFFFFF } else { 0 };
    return mask == expected;
}

#cold pure fn z3_prove_ct_nz_mask_exact(x: u64) -> bool
    ensures result
{
    let nz = (x | (0 - x)) >> 63;
    let mask = 0 - nz;
    let expected: u64 = if x != 0 { 0xFFFFFFFFFFFFFFFF } else { 0 };
    return mask == expected;
}

@z3::opaque pure fn opaque_step(x: i64) -> i64
    requires x >= 0 && x < 1000
    ensures result > x
{
    return x + 17;
}

struct BoundsPair { lo: i64 = 0, hi: i64 = 0 }

#cold pure fn make_bounds(x: i64) -> BoundsPair
    requires x >= 0 && x < 1000
    ensures result.lo == x && result.hi == x + 1
{
    return BoundsPair { lo: x, hi: x + 1 };
}

#cold pure fn z3_prove_modular_opaque_and_mulhi(xi: i64, x: u64, y: u64) -> bool
    requires xi >= 0 && xi < 1000 && x < 1000 && y < 1000
    ensures result
{
    let o = opaque_step(xi);
    let bp = make_bounds(xi);
    let hi = mul_hi(x, y);
    let m = u128_mul(u128_from(x), u128_from(y));
    return o > xi && bp.lo == xi && bp.hi == xi + 1 &&
           hi == 0 && m.hi == 0 && m.lo == x * y;
}

#cold fn defensive_assert_no_false_admit(x: i64, y: i64) -> i64
    requires x >= 0 && x < 100
    ensures result == x + 1
{
    assert(y >= 0);
    return x + 1;
}

fn main() {
    let t = clock_ns() as! u64;
    let n = ((t & 0xFFFF) as i64) + 2;
    let _ = merkle_log::largest_pow2_lt(n);
    let _ = z3_prove_ct_lt_borrow_exact(t, t ^ 0x123456789ABCDEF0);
    let _ = z3_prove_ct_nz_mask_exact(t);
    let _ = z3_prove_modular_opaque_and_mulhi((t & 511) as i64, t & 511, (t >> 10) & 511);
    let _ = defensive_assert_no_false_admit((t & 63) as i64, ((t >> 8) & 63) as i64);
    let _ = law_z3_0_encode_u64_tag(t);
    let _ = law_z3_1_encode_u64_tag_rt(t);
    let _ = law_z3_2_encode_even_tag(t);
    let _ = law_z3_3_encode_even_tag_rt(t & 0x7FFFFFFFFFFFFFFF);
    assert(LAW_Z3_PROOFS == 4);
}
