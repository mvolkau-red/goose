// Mechanical Sympathy Tier B — Typed Portable SIMD Vectors, `clmul64`, `pext`/`pdep`,
// Non-Temporal Vector Stores & Shared Zero-`pext` `mask_to_indices_u32` (Stage 35A).
//
// Value types (`u8x16`, `u8x32`, `i16x16`, `u16x16`, `u32x8`, `u64x4`, `f32x8`, `f64x4`) lower `+`, `-`, `*`,
// `&`, `|`, `^`, `~` natively via `GS_VEC` (vector_size) and dispatch intrinsics via
// `GS_SIMD_*_MODE` (AVX2/BMI2/PCLMUL inside `simd fn` or `--cpu=native`, bit-exact
// portable fallback on TinyCC/WASM/baseline).
namespace vsimd;
import std;

#align(16) struct u8x16 { v: u8[16] }
#align(16) struct u32x4 { v: u32[4] }
#align(32) struct u8x32 { v: u8[32] }
#align(32) struct i16x16 { v: i16[16] }
#align(32) struct u16x16 { v: u16[16] }
#align(32) struct u32x8 { v: u32[8] }
#align(32) struct u64x4 { v: u64[4] }
#align(32) struct f32x8 { v: f32[8] }
#align(32) struct f64x4 { v: f64[4] }

// ---- Raw runtime_ext.h / runtime.h bindings (static GS_INLINE, 0 ABI/JIT symbol overhead) ----
@verify::shadow("vsimd::clmul64_ref")
pure extern fn clmul64(a: u64, b: u64) -> u64 = "gs_clmul64";
@verify::shadow("vsimd::pext_u64_ref")
pure extern fn pext_u64(a: u64, mask: u64) -> u64 = "gs_pext_u64";
@verify::shadow("vsimd::pdep_u64_ref")
pure extern fn pdep_u64(a: u64, mask: u64) -> u64 = "gs_pdep_u64";
pure extern fn caps() -> u64 = "gs_hw_caps";
extern fn sfence() = "gs_sfence";

const CAP_SSSE3:   u64 = 1 << 0;
const CAP_SSE42:   u64 = 1 << 1;
const CAP_PCLMUL:  u64 = 1 << 2;
const CAP_POPCNT:  u64 = 1 << 3;
const CAP_FMA:     u64 = 1 << 4;
const CAP_AVX2:    u64 = 1 << 5;
const CAP_BMI12:   u64 = 1 << 6;
const CAP_LZCNT:   u64 = 1 << 7;
const CAP_AVX512:  u64 = 1 << 8;
const CAP_RDTSCP:  u64 = 1 << 9;
const CAP_NEON:    u64 = 1 << 10;
const CAP_WASM128: u64 = 1 << 11;
const CAP_NT:      u64 = 1 << 12;

// Pure reference implementations (used with `@verify::shadow` and Z3 BV proofs).
pure fn clmul64_ref(a: u64, b: u64) -> u64 {
    var r: u64 = 0;
    for i in 0..64 {
        if ((b >> (i as! u64)) & 1) != 0 { r ^= a << (i as! u64); }
    }
    return r;
}
pure fn pext_u64_ref(a: u64, mask: u64) -> u64 {
    var m = mask;
    var res: u64 = 0;
    var bit: u64 = 1;
    while m != 0 {
        let lsb: u64 = m & (0 - m);
        if (a & lsb) != 0 { res |= bit; }
        bit <<= 1;
        m &= m - 1;
    }
    return res;
}
pure fn pdep_u64_ref(a: u64, mask: u64) -> u64 {
    var m = mask;
    var res: u64 = 0;
    var bit: u64 = 1;
    while m != 0 {
        let lsb: u64 = m & (0 - m);
        if (a & bit) != 0 { res |= lsb; }
        bit <<= 1;
        m &= m - 1;
    }
    return res;
}

extern fn simd_raw::copy16_u8_in(src: const u8&, dst: u8x16&) = "gs_v16_copy";
extern fn simd_raw::copy16_u8_out(src: const u8x16&, dst: u8&) = "gs_v16_copy";
extern fn simd_raw::copy16_u32_in(src: const u32&, dst: u32x4&) = "gs_v16_copy";
extern fn simd_raw::copy16_u32_out(src: const u32x4&, dst: u32&) = "gs_v16_copy";
extern fn simd_raw::copy16_u8_to_u32x4(src: const u8&, dst: u32x4&) = "gs_v16_copy";
extern fn simd_raw::copy16_u32x4_to_u8(src: const u32x4&, dst: u8&) = "gs_v16_copy";
extern fn simd_raw::cast16_u32_to_u8(src: const u32x4&, dst: u8x16&) = "gs_v16_copy";
extern fn simd_raw::cast16_u8_to_u32(src: const u8x16&, dst: u32x4&) = "gs_v16_copy";
extern fn simd_raw::copy32_u8_in(src: const u8&, dst: u8x32&) = "gs_v32_copy";
extern fn simd_raw::copy32_u8_out(src: const u8x32&, dst: u8&) = "gs_v32_copy";
extern fn simd_raw::copy32_u8_to_u32x8(src: const u8&, dst: u32x8&) = "gs_v32_copy";
extern fn simd_raw::copy32_u32x8_to_u8(src: const u32x8&, dst: u8&) = "gs_v32_copy";
extern fn simd_raw::cast32_u32_to_u8(src: const u32x8&, dst: u8x32&) = "gs_v32_copy";
extern fn simd_raw::cast32_u8_to_u32(src: const u8x32&, dst: u32x8&) = "gs_v32_copy";
extern fn simd_raw::cast32_u32_to_u64(src: const u32x8&, dst: u64x4&) = "gs_v32_copy";
extern fn simd_raw::store_nt_u8(dst: u8&, src: const u8x32&) = "gs_v32_store_nt";
extern fn simd_raw::copy32_i16_in(src: const i16&, dst: i16x16&) = "gs_v32_copy";
extern fn simd_raw::copy32_i16_out(src: const i16x16&, dst: i16&) = "gs_v32_copy";
extern fn simd_raw::copy32_u16_in(src: const u16&, dst: u16x16&) = "gs_v32_copy";
extern fn simd_raw::copy32_u16_out(src: const u16x16&, dst: u16&) = "gs_v32_copy";
extern fn simd_raw::copy32_u32_in(src: const u32&, dst: u32x8&) = "gs_v32_copy";
extern fn simd_raw::copy32_u32_out(src: const u32x8&, dst: u32&) = "gs_v32_copy";
extern fn simd_raw::store_nt_u32(dst: u32&, src: const u32x8&) = "gs_v32_store_nt";
extern fn simd_raw::copy32_u64_in(src: const u64&, dst: u64x4&) = "gs_v32_copy";
extern fn simd_raw::copy32_u64_out(src: const u64x4&, dst: u64&) = "gs_v32_copy";
extern fn simd_raw::copy32_f32_in(src: const f32&, dst: f32x8&) = "gs_v32_copy";
extern fn simd_raw::copy32_f32_out(src: const f32x8&, dst: f32&) = "gs_v32_copy";
extern fn simd_raw::copy32_f64_in(src: const f64&, dst: f64x4&) = "gs_v32_copy";
extern fn simd_raw::copy32_f64_out(src: const f64x4&, dst: f64&) = "gs_v32_copy";

extern fn simd_raw::v16_pshufb(t: const u8x16&, i: const u8x16&, o: u8x16&) = "gs_v16_pshufb";
extern fn simd_raw::v32_pshufb(t: const u8x32&, i: const u8x32&, o: u8x32&) = "gs_v32_pshufb";
extern fn simd_raw::v16_cmpeq_u8(a: const u8x16&, b: const u8x16&, o: u8x16&) = "gs_v16_cmpeq_u8";
extern fn simd_raw::v32_cmpeq_u8(a: const u8x32&, b: const u8x32&, o: u8x32&) = "gs_v32_cmpeq_u8";
extern fn simd_raw::v16_movemask_u8(a: const u8x16&) -> u32 = "gs_v16_movemask_u8";
extern fn simd_raw::v32_movemask_u8(a: const u8x32&) -> u32 = "gs_v32_movemask_u8";
extern fn simd_raw::v32_min_u8(a: const u8x32&, b: const u8x32&, o: u8x32&) = "gs_v32_min_u8";
extern fn simd_raw::v32_max_u8(a: const u8x32&, b: const u8x32&, o: u8x32&) = "gs_v32_max_u8";
extern fn simd_raw::v32_shr4_u8(a: const u8x32&, o: u8x32&) = "gs_v32_shr4_u8";
extern fn simd_raw::v32_broadcast16_u8(a: const u8x16&, o: u8x32&) = "gs_v32_broadcast16_u8";
extern fn simd_raw::v32_xor_u8(a: const u8x32&, b: const u8x32&, o: u8x32&) = "gs_v32_xor_u8";
extern fn simd_raw::v32_and_u8(a: const u8x32&, b: const u8x32&, o: u8x32&) = "gs_v32_and_u8";

extern fn simd_raw::v32_add_u32(a: const u32x8&, b: const u32x8&, o: u32x8&) = "gs_v32_add_u32";
extern fn simd_raw::v32_sub_u32(a: const u32x8&, b: const u32x8&, o: u32x8&) = "gs_v32_sub_u32";
extern fn simd_raw::v32_cmpeq_u32(a: const u32x8&, b: const u32x8&, o: u32x8&) = "gs_v32_cmpeq_u32";
extern fn simd_raw::v32_cmpgt_i32(a: const u32x8&, b: const u32x8&, o: u32x8&) = "gs_v32_cmpgt_i32";
extern fn simd_raw::v32_cmpgt_u32(a: const u32x8&, b: const u32x8&, o: u32x8&) = "gs_v32_cmpgt_u32";
extern fn simd_raw::v32_min_u32(a: const u32x8&, b: const u32x8&, o: u32x8&) = "gs_v32_min_u32";
extern fn simd_raw::v32_max_u32(a: const u32x8&, b: const u32x8&, o: u32x8&) = "gs_v32_max_u32";
extern fn simd_raw::v32_min_i32(a: const u32x8&, b: const u32x8&, o: u32x8&) = "gs_v32_min_i32";
extern fn simd_raw::v32_max_i32(a: const u32x8&, b: const u32x8&, o: u32x8&) = "gs_v32_max_i32";
extern fn simd_raw::v32_permd_u32(s: const u32x8&, i: const u32x8&, o: u32x8&) = "gs_v32_permd_u32";
extern fn simd_raw::v32_permd_f32(s: const f32x8&, i: const u32x8&, o: f32x8&) = "gs_v32_permd_u32";
extern fn simd_raw::v32_pmovzxbd(s: const u8&, o: u32x8&) = "gs_v32_pmovzxbd";
extern fn simd_raw::v32_movemask_u32(a: const u32x8&) -> u32 = "gs_v32_movemask_32";
extern fn simd_raw::v32_blendv_u32(a: const u32x8&, b: const u32x8&, m: const u32x8&, o: u32x8&) = "gs_v32_blendv_32";

extern fn simd_raw::v32_cmplt_f32(a: const f32x8&, b: const f32x8&, o: f32x8&) = "gs_v32_cmplt_f32";
extern fn simd_raw::v32_cmple_f32(a: const f32x8&, b: const f32x8&, o: f32x8&) = "gs_v32_cmple_f32";
extern fn simd_raw::v32_cmpeq_f32(a: const f32x8&, b: const f32x8&, o: f32x8&) = "gs_v32_cmpeq_f32";
extern fn simd_raw::v32_min_f32(a: const f32x8&, b: const f32x8&, o: f32x8&) = "gs_v32_min_f32";
extern fn simd_raw::v32_max_f32(a: const f32x8&, b: const f32x8&, o: f32x8&) = "gs_v32_max_f32";
extern fn simd_raw::v32_blendv_f32(a: const f32x8&, b: const f32x8&, m: const f32x8&, o: f32x8&) = "gs_v32_blendv_32";
extern fn simd_raw::v32_movemask_f32(a: const f32x8&) -> u32 = "gs_v32_movemask_32";
pure extern fn simd_raw::v32_cmpgt_mask8_f32_bytes(b: const u8[:], boff: i64, thresh: f32) -> u32 = "gs_v32_cmpgt_mask8_f32_bytes";

extern fn simd_raw::v32_cmpeq_u64(a: const u64x4&, b: const u64x4&, o: u64x4&) = "gs_v32_cmpeq_u64";
extern fn simd_raw::v32_cmpgt_i64(a: const u64x4&, b: const u64x4&, o: u64x4&) = "gs_v32_cmpgt_i64";
extern fn simd_raw::v32_cmpgt_u64(a: const u64x4&, b: const u64x4&, o: u64x4&) = "gs_v32_cmpgt_u64";
extern fn simd_raw::v32_min_u64(a: const u64x4&, b: const u64x4&, o: u64x4&) = "gs_v32_min_u64";
extern fn simd_raw::v32_max_u64(a: const u64x4&, b: const u64x4&, o: u64x4&) = "gs_v32_max_u64";
extern fn simd_raw::v32_movemask_u64(a: const u64x4&) -> u32 = "gs_v32_movemask_64";
extern fn simd_raw::v32_cmplt_f64(a: const f64x4&, b: const f64x4&, o: f64x4&) = "gs_v32_cmplt_f64";
extern fn simd_raw::v32_cmple_f64(a: const f64x4&, b: const f64x4&, o: f64x4&) = "gs_v32_cmple_f64";
extern fn simd_raw::v32_cmpeq_f64(a: const f64x4&, b: const f64x4&, o: f64x4&) = "gs_v32_cmpeq_f64";
extern fn simd_raw::v32_min_f64(a: const f64x4&, b: const f64x4&, o: f64x4&) = "gs_v32_min_f64";
extern fn simd_raw::v32_max_f64(a: const f64x4&, b: const f64x4&, o: f64x4&) = "gs_v32_max_f64";
extern fn simd_raw::v32_blendv_f64(a: const f64x4&, b: const f64x4&, m: const f64x4&, o: f64x4&) = "gs_v32_blendv_64";
extern fn simd_raw::v32_movemask_f64(a: const f64x4&) -> u32 = "gs_v32_movemask_64";
extern fn simd_raw::v32_fma_f32(a: const f32x8&, b: const f32x8&, c: const f32x8&, o: f32x8&) = "gs_v32_fma_f32";
extern fn simd_raw::v32_fma_f64(a: const f64x4&, b: const f64x4&, c: const f64x4&, o: f64x4&) = "gs_v32_fma_f64";
extern fn simd_raw::v32_add_i16(a: const i16x16&, b: const i16x16&, o: i16x16&) = "gs_v32_add_i16";
extern fn simd_raw::v32_cvtepi8_i16(a: const u8x16&, o: i16x16&) = "gs_v32_cvtepi8_i16";
extern fn simd_raw::v32_madd_i16(a: const i16x16&, b: const i16x16&, o: u32x8&) = "gs_v32_madd_i16";
extern fn simd_raw::v32_maddubs_u8_i8(a: const u8x32&, b: const u8x32&, o: i16x16&) = "gs_v32_maddubs_u8_i8";
extern fn simd_raw::v32_sign_i8(a: const u8x32&, b: const u8x32&, o: u8x32&) = "gs_v32_sign_i8";
extern fn simd_raw::v32_mulhi_u16(a: const u32x8&, b: const u32x8&, o: u32x8&) = "gs_v32_mulhi_u16";
extern fn simd_raw::v32_mullo_i16(a: const u32x8&, b: const u32x8&, o: u32x8&) = "gs_v32_mullo_i16";
extern fn simd_raw::v32_unpacklo_u32(a: const u32x8&, b: const u32x8&, o: u32x8&) = "gs_v32_unpacklo_u32";
extern fn simd_raw::v32_unpackhi_u32(a: const u32x8&, b: const u32x8&, o: u32x8&) = "gs_v32_unpackhi_u32";
extern fn simd_raw::v32_unpacklo_u64(a: const u32x8&, b: const u32x8&, o: u32x8&) = "gs_v32_unpacklo_u64";
extern fn simd_raw::v32_unpackhi_u64(a: const u32x8&, b: const u32x8&, o: u32x8&) = "gs_v32_unpackhi_u64";
extern fn simd_raw::v32_perm2x128_lo(a: const u32x8&, b: const u32x8&, o: u32x8&) = "gs_v32_perm2x128_lo";
extern fn simd_raw::v32_perm2x128_hi(a: const u32x8&, b: const u32x8&, o: u32x8&) = "gs_v32_perm2x128_hi";
extern fn simd_raw::v32_rotr_u32(a: const u32x8&, r: i64, o: u32x8&) = "gs_v32_rotr_u32";
extern fn simd_raw::v16_rotr_u32(a: const u32x4&, r: i64, o: u32x4&) = "gs_v16_rotr_u32";

// ---- Splats ----
pure inline fn splat_u8x16(x: u8) -> u8x16 { return u8x16 { v: [x; 16] }; }
pure inline fn splat_u32x4(x: u32) -> u32x4 { return u32x4 { v: [x; 4] }; }
pure inline fn splat_u8x32(x: u8) -> u8x32 { return u8x32 { v: [x; 32] }; }
pure inline fn splat_i16x16(x: i16) -> i16x16 { return i16x16 { v: [x; 16] }; }
pure inline fn splat_u16x16(x: u16) -> u16x16 { return u16x16 { v: [x; 16] }; }
pure inline fn splat_u32x8(x: u32) -> u32x8 { return u32x8 { v: [x; 8] }; }
pure inline fn splat_u64x4(x: u64) -> u64x4 { return u64x4 { v: [x; 4] }; }
pure inline fn splat_f32x8(x: f32) -> f32x8 { return f32x8 { v: [x; 8] }; }
pure inline fn splat_f64x4(x: f64) -> f64x4 { return f64x4 { v: [x; 4] }; }

// Pure AVX2/SIMD128 8-wide float `>` movemask usable directly inside `par for` workers (`CP-123a`).
pure inline fn cmpgt_mask8_f32_pure(s: const f32[:], off: i64, thresh: f32) -> u32
requires off >= 0 && off <= s.len - 8 {
    assert(off >= 0 && off <= s.len - 8);
    return simd_raw::v32_cmpgt_mask8_f32_bytes(bytes_of(s), off * 4, thresh);
}

// ---- Slice-bounded safe loads / stores (bounds elided by BCE in loops; CP-189a: pure for `par for`) ----
pure inline fn load_u8x16(s: const u8[:], off: i64) -> u8x16
requires off >= 0 && off <= s.len - 16 {
    assert(off >= 0 && off <= s.len - 16);
    var o = u8x16 { v: [0; 16] };
    simd_raw::copy16_u8_in(s[off], o);
    return o;
}
inline fn store_u8x16(dst: u8[:], off: i64, v: u8x16)
requires off >= 0 && off <= dst.len - 16 {
    assert(off >= 0 && off <= dst.len - 16);
    simd_raw::copy16_u8_out(v, dst[off]);
}
pure inline fn load_u8x32(s: const u8[:], off: i64) -> u8x32
requires off >= 0 && off <= s.len - 32 {
    assert(off >= 0 && off <= s.len - 32);
    var o = u8x32 { v: [0; 32] };
    simd_raw::copy32_u8_in(s[off], o);
    return o;
}
inline fn store_u8x32(dst: u8[:], off: i64, v: u8x32)
requires off >= 0 && off <= dst.len - 32 {
    assert(off >= 0 && off <= dst.len - 32);
    simd_raw::copy32_u8_out(v, dst[off]);
}
inline fn store_nt_u8x32(dst: u8[:], off: i64, v: u8x32)
requires off >= 0 && off <= dst.len - 32 {
    assert(off >= 0 && off <= dst.len - 32);
    simd_raw::store_nt_u8(dst[off], v);
}
pure inline fn load_u32x8(s: const u32[:], off: i64) -> u32x8
requires off >= 0 && off <= s.len - 8 {
    assert(off >= 0 && off <= s.len - 8);
    var o = u32x8 { v: [0; 8] };
    simd_raw::copy32_u32_in(s[off], o);
    return o;
}
inline fn store_u32x8(dst: u32[:], off: i64, v: u32x8)
requires off >= 0 && off <= dst.len - 8 {
    assert(off >= 0 && off <= dst.len - 8);
    simd_raw::copy32_u32_out(v, dst[off]);
}
inline fn store_nt_u32x8(dst: u32[:], off: i64, v: u32x8)
requires off >= 0 && off <= dst.len - 8 {
    assert(off >= 0 && off <= dst.len - 8);
    simd_raw::store_nt_u32(dst[off], v);
}
pure inline fn load_u64x4(s: const u64[:], off: i64) -> u64x4
requires off >= 0 && off <= s.len - 4 {
    assert(off >= 0 && off <= s.len - 4);
    var o = u64x4 { v: [0; 4] };
    simd_raw::copy32_u64_in(s[off], o);
    return o;
}
inline fn store_u64x4(dst: u64[:], off: i64, v: u64x4)
requires off >= 0 && off <= dst.len - 4 {
    assert(off >= 0 && off <= dst.len - 4);
    simd_raw::copy32_u64_out(v, dst[off]);
}
pure inline fn load_f32x8(s: const f32[:], off: i64) -> f32x8
requires off >= 0 && off <= s.len - 8 {
    assert(off >= 0 && off <= s.len - 8);
    var o = f32x8 { v: [0.0; 8] };
    simd_raw::copy32_f32_in(s[off], o);
    return o;
}
inline fn store_f32x8(dst: f32[:], off: i64, v: f32x8)
requires off >= 0 && off <= dst.len - 8 {
    assert(off >= 0 && off <= dst.len - 8);
    simd_raw::copy32_f32_out(v, dst[off]);
}
pure inline fn load_f64x4(s: const f64[:], off: i64) -> f64x4
requires off >= 0 && off <= s.len - 4 {
    assert(off >= 0 && off <= s.len - 4);
    var o = f64x4 { v: [0.0; 4] };
    simd_raw::copy32_f64_in(s[off], o);
    return o;
}
inline fn store_f64x4(dst: f64[:], off: i64, v: f64x4)
requires off >= 0 && off <= dst.len - 4 {
    assert(off >= 0 && off <= dst.len - 4);
    simd_raw::copy32_f64_out(v, dst[off]);
}
pure inline fn load_i16x16(s: const i16[:], off: i64) -> i16x16
requires off >= 0 && off <= s.len - 16 {
    assert(off >= 0 && off <= s.len - 16);
    var o = i16x16 { v: [0; 16] };
    simd_raw::copy32_i16_in(s[off], o);
    return o;
}
inline fn store_i16x16(dst: i16[:], off: i64, v: i16x16)
requires off >= 0 && off <= dst.len - 16 {
    assert(off >= 0 && off <= dst.len - 16);
    simd_raw::copy32_i16_out(v, dst[off]);
}
pure inline fn load_u16x16(s: const u16[:], off: i64) -> u16x16
requires off >= 0 && off <= s.len - 16 {
    assert(off >= 0 && off <= s.len - 16);
    var o = u16x16 { v: [0; 16] };
    simd_raw::copy32_u16_in(s[off], o);
    return o;
}
inline fn store_u16x16(dst: u16[:], off: i64, v: u16x16)
requires off >= 0 && off <= dst.len - 16 {
    assert(off >= 0 && off <= dst.len - 16);
    simd_raw::copy32_u16_out(v, dst[off]);
}
pure inline fn load_u32x4(s: const u32[:], off: i64) -> u32x4
requires off >= 0 && off <= s.len - 4 {
    assert(off >= 0 && off <= s.len - 4);
    var o = u32x4 { v: [0; 4] };
    simd_raw::copy16_u32_in(s[off], o);
    return o;
}
inline fn store_u32x4(dst: u32[:], off: i64, v: u32x4)
requires off >= 0 && off <= dst.len - 4 {
    assert(off >= 0 && off <= dst.len - 4);
    simd_raw::copy16_u32_out(v, dst[off]);
}
pure inline fn load_u32x4_le(s: const u8[:], off: i64) -> u32x4
requires off >= 0 && off <= s.len - 16 {
    assert(off >= 0 && off <= s.len - 16);
    var o = u32x4 { v: [0; 4] };
    simd_raw::copy16_u8_to_u32x4(s[off], o);
    return o;
}
inline fn store_u32x4_le(dst: u8[:], off: i64, v: u32x4)
requires off >= 0 && off <= dst.len - 16 {
    assert(off >= 0 && off <= dst.len - 16);
    simd_raw::copy16_u32x4_to_u8(v, dst[off]);
}
pure inline fn load_u32x8_le(s: const u8[:], off: i64) -> u32x8
requires off >= 0 && off <= s.len - 32 {
    assert(off >= 0 && off <= s.len - 32);
    var o = u32x8 { v: [0; 8] };
    simd_raw::copy32_u8_to_u32x8(s[off], o);
    return o;
}
inline fn store_u32x8_le(dst: u8[:], off: i64, v: u32x8)
requires off >= 0 && off <= dst.len - 32 {
    assert(off >= 0 && off <= dst.len - 32);
    simd_raw::copy32_u32x8_to_u8(v, dst[off]);
}
pure inline fn u32x8_as_u8x32(a: u32x8) -> u8x32 { var o = u8x32 { v: [0; 32] }; simd_raw::cast32_u32_to_u8(a, o); return o; }
pure inline fn u8x32_as_u32x8(a: u8x32) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::cast32_u8_to_u32(a, o); return o; }
pure inline fn u32x8_as_u64x4(a: u32x8) -> u64x4 { var o = u64x4 { v: [0; 4] }; simd_raw::cast32_u32_to_u64(a, o); return o; }
pure inline fn u32x4_as_u8x16(a: u32x4) -> u8x16 { var o = u8x16 { v: [0; 16] }; simd_raw::cast16_u32_to_u8(a, o); return o; }
pure inline fn u8x16_as_u32x4(a: u8x16) -> u32x4 { var o = u32x4 { v: [0; 4] }; simd_raw::cast16_u8_to_u32(a, o); return o; }
pure inline fn pmovzxbd_u8x8(s: const u8[:], off: i64) -> u32x8
requires off >= 0 && off <= s.len - 8 {
    assert(off >= 0 && off <= s.len - 8);
    var o = u32x8 { v: [0; 8] };
    simd_raw::v32_pmovzxbd(s[off], o);
    return o;
}

// ---- Value-returning portable vector operations (CP-189a: all pure for `par for`) ----
pure inline fn pshufb_u8x16(t: u8x16, idx: u8x16) -> u8x16 { var o = u8x16 { v: [0; 16] }; simd_raw::v16_pshufb(t, idx, o); return o; }
pure inline fn pshufb_u8x32(t: u8x32, idx: u8x32) -> u8x32 { var o = u8x32 { v: [0; 32] }; simd_raw::v32_pshufb(t, idx, o); return o; }
pure inline fn cmpeq_u8x16(a: u8x16, b: u8x16) -> u8x16 { var o = u8x16 { v: [0; 16] }; simd_raw::v16_cmpeq_u8(a, b, o); return o; }
pure inline fn cmpeq_u8x32(a: u8x32, b: u8x32) -> u8x32 { var o = u8x32 { v: [0; 32] }; simd_raw::v32_cmpeq_u8(a, b, o); return o; }
pure inline fn movemask_u8x16(a: u8x16) -> u32 { return simd_raw::v16_movemask_u8(a); }
pure inline fn movemask_u8x32(a: u8x32) -> u32 { return simd_raw::v32_movemask_u8(a); }
pure inline fn min_u8x32(a: u8x32, b: u8x32) -> u8x32 { var o = u8x32 { v: [0; 32] }; simd_raw::v32_min_u8(a, b, o); return o; }
pure inline fn max_u8x32(a: u8x32, b: u8x32) -> u8x32 { var o = u8x32 { v: [0; 32] }; simd_raw::v32_max_u8(a, b, o); return o; }
@verify::shadow("vsimd::shr4_u8x32_ref")
pure inline fn shr4_u8x32(a: u8x32) -> u8x32 { var o = u8x32 { v: [0; 32] }; simd_raw::v32_shr4_u8(a, o); return o; }
@verify::shadow("vsimd::broadcast16_u8x32_ref")
pure inline fn broadcast16_u8x32(a: u8x16) -> u8x32 { var o = u8x32 { v: [0; 32] }; simd_raw::v32_broadcast16_u8(a, o); return o; }
pure inline fn xor_u8x32(a: u8x32, b: u8x32) -> u8x32 { var o = u8x32 { v: [0; 32] }; simd_raw::v32_xor_u8(a, b, o); return o; }
pure inline fn and_u8x32(a: u8x32, b: u8x32) -> u8x32 { var o = u8x32 { v: [0; 32] }; simd_raw::v32_and_u8(a, b, o); return o; }
pure fn shr4_u8x32_ref(a: u8x32) -> u8x32 {
    var o = u8x32 { v: [0; 32] };
    for i in 0..32 { o.v[i] = a.v[i] >> 4; }
    return o;
}
pure fn broadcast16_u8x32_ref(a: u8x16) -> u8x32 {
    var o = u8x32 { v: [0; 32] };
    for i in 0..16 {
        o.v[i] = a.v[i];
        o.v[16 + i] = a.v[i];
    }
    return o;
}

pure inline fn add_u32x8(a: u32x8, b: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_add_u32(a, b, o); return o; }
pure inline fn sub_u32x8(a: u32x8, b: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_sub_u32(a, b, o); return o; }
pure inline fn cmpeq_u32x8(a: u32x8, b: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_cmpeq_u32(a, b, o); return o; }
pure inline fn cmpgt_i32x8(a: u32x8, b: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_cmpgt_i32(a, b, o); return o; }
pure inline fn cmpgt_u32x8(a: u32x8, b: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_cmpgt_u32(a, b, o); return o; }
pure inline fn min_u32x8(a: u32x8, b: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_min_u32(a, b, o); return o; }
pure inline fn max_u32x8(a: u32x8, b: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_max_u32(a, b, o); return o; }
pure inline fn min_i32x8(a: u32x8, b: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_min_i32(a, b, o); return o; }
pure inline fn max_i32x8(a: u32x8, b: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_max_i32(a, b, o); return o; }
pure inline fn permd_u32x8(s: u32x8, idx: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_permd_u32(s, idx, o); return o; }
pure inline fn permd_f32x8(s: f32x8, idx: u32x8) -> f32x8 { var o = f32x8 { v: [0.0; 8] }; simd_raw::v32_permd_f32(s, idx, o); return o; }
pure inline fn movemask_u32x8(a: u32x8) -> u32 { return simd_raw::v32_movemask_u32(a); }
pure inline fn blendv_u32x8(a: u32x8, b: u32x8, mask: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_blendv_u32(a, b, mask, o); return o; }
pure inline fn unpacklo_u32x8(a: u32x8, b: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_unpacklo_u32(a, b, o); return o; }
pure inline fn unpackhi_u32x8(a: u32x8, b: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_unpackhi_u32(a, b, o); return o; }
pure inline fn unpacklo_u64_u32x8(a: u32x8, b: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_unpacklo_u64(a, b, o); return o; }
pure inline fn unpackhi_u64_u32x8(a: u32x8, b: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_unpackhi_u64(a, b, o); return o; }
pure inline fn perm2x128_lo_u32x8(a: u32x8, b: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_perm2x128_lo(a, b, o); return o; }
pure inline fn perm2x128_hi_u32x8(a: u32x8, b: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_perm2x128_hi(a, b, o); return o; }
pure inline fn rotr_u32x8(a: u32x8, r: i64) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_rotr_u32(a, r, o); return o; }
pure inline fn rotr_u32x4(a: u32x4, r: i64) -> u32x4 { var o = u32x4 { v: [0; 4] }; simd_raw::v16_rotr_u32(a, r, o); return o; }

pure inline fn cmplt_f32x8(a: f32x8, b: f32x8) -> f32x8 { var o = f32x8 { v: [0.0; 8] }; simd_raw::v32_cmplt_f32(a, b, o); return o; }
pure inline fn cmple_f32x8(a: f32x8, b: f32x8) -> f32x8 { var o = f32x8 { v: [0.0; 8] }; simd_raw::v32_cmple_f32(a, b, o); return o; }
pure inline fn cmpeq_f32x8(a: f32x8, b: f32x8) -> f32x8 { var o = f32x8 { v: [0.0; 8] }; simd_raw::v32_cmpeq_f32(a, b, o); return o; }
pure inline fn min_f32x8(a: f32x8, b: f32x8) -> f32x8 { var o = f32x8 { v: [0.0; 8] }; simd_raw::v32_min_f32(a, b, o); return o; }
pure inline fn max_f32x8(a: f32x8, b: f32x8) -> f32x8 { var o = f32x8 { v: [0.0; 8] }; simd_raw::v32_max_f32(a, b, o); return o; }
pure inline fn blendv_f32x8(a: f32x8, b: f32x8, mask: f32x8) -> f32x8 { var o = f32x8 { v: [0.0; 8] }; simd_raw::v32_blendv_f32(a, b, mask, o); return o; }
pure inline fn movemask_f32x8(a: f32x8) -> u32 { return simd_raw::v32_movemask_f32(a); }

pure inline fn cmpeq_u64x4(a: u64x4, b: u64x4) -> u64x4 { var o = u64x4 { v: [0; 4] }; simd_raw::v32_cmpeq_u64(a, b, o); return o; }
pure inline fn cmpgt_i64x4(a: u64x4, b: u64x4) -> u64x4 { var o = u64x4 { v: [0; 4] }; simd_raw::v32_cmpgt_i64(a, b, o); return o; }
pure inline fn cmpgt_u64x4(a: u64x4, b: u64x4) -> u64x4 { var o = u64x4 { v: [0; 4] }; simd_raw::v32_cmpgt_u64(a, b, o); return o; }
pure inline fn min_u64x4(a: u64x4, b: u64x4) -> u64x4 { var o = u64x4 { v: [0; 4] }; simd_raw::v32_min_u64(a, b, o); return o; }
pure inline fn max_u64x4(a: u64x4, b: u64x4) -> u64x4 { var o = u64x4 { v: [0; 4] }; simd_raw::v32_max_u64(a, b, o); return o; }
pure inline fn movemask_u64x4(a: u64x4) -> u32 { return simd_raw::v32_movemask_u64(a); }
pure inline fn cmplt_f64x4(a: f64x4, b: f64x4) -> f64x4 { var o = f64x4 { v: [0.0; 4] }; simd_raw::v32_cmplt_f64(a, b, o); return o; }
pure inline fn cmple_f64x4(a: f64x4, b: f64x4) -> f64x4 { var o = f64x4 { v: [0.0; 4] }; simd_raw::v32_cmple_f64(a, b, o); return o; }
pure inline fn cmpeq_f64x4(a: f64x4, b: f64x4) -> f64x4 { var o = f64x4 { v: [0.0; 4] }; simd_raw::v32_cmpeq_f64(a, b, o); return o; }
pure inline fn min_f64x4(a: f64x4, b: f64x4) -> f64x4 { var o = f64x4 { v: [0.0; 4] }; simd_raw::v32_min_f64(a, b, o); return o; }
pure inline fn max_f64x4(a: f64x4, b: f64x4) -> f64x4 { var o = f64x4 { v: [0.0; 4] }; simd_raw::v32_max_f64(a, b, o); return o; }
pure inline fn blendv_f64x4(a: f64x4, b: f64x4, mask: f64x4) -> f64x4 { var o = f64x4 { v: [0.0; 4] }; simd_raw::v32_blendv_f64(a, b, mask, o); return o; }
pure inline fn movemask_f64x4(a: f64x4) -> u32 { return simd_raw::v32_movemask_f64(a); }

// CP-189a: Shared AVX2 + PCLMULQDQ 64-byte quote/escape prefix-XOR string masker (4.14x vs scalar!).
// Given 64-bit masks `bs` (backslash) and `qt` (quote) plus carry state `(prev_escaped, prev_in_str)`,
// returns `(in_str_mask, unescaped_qt_mask, next_escaped, next_in_str)`.
pure inline fn prefix_xor_u64(m: u64) -> u64 {
    return clmul64(m, 0xFFFFFFFFFFFFFFFF);
}
pure inline fn quote_escape_mask64(bs: u64, qt: u64, prev_escaped: u64, prev_in_str: u64) -> u64, u64, u64, u64 {
    let bs_eff = bs & ~prev_escaped;
    let starts = bs_eff & ~(bs_eff << 1);
    let even_starts = starts & 0x5555555555555555;
    let odd_starts = starts & 0xAAAAAAAAAAAAAAAA;
    let even_c = (even_starts + bs_eff) & ~bs_eff;
    let odd_sum = odd_starts + bs_eff;
    let odd_c = odd_sum & ~bs_eff;
    let escaped = (even_c & 0xAAAAAAAAAAAAAAAA) | (odd_c & 0x5555555555555555) | prev_escaped;
    let next_escaped: u64 = if odd_sum < odd_starts { 1 } else { 0 };
    let unesc_qt = qt & ~escaped;
    let in_str = prefix_xor_u64(unesc_qt) ^ prev_in_str;
    let next_in_str: u64 = if (in_str & 0x8000000000000000) != 0 { 0xFFFFFFFFFFFFFFFF } else { 0 };
    return in_str, unesc_qt, next_escaped, next_in_str;
}
pure inline fn scan_quote_escape64(buf: const u8[:], off: i64, quote_ch: u8,
                                   prev_escaped: u64, prev_in_str: u64) -> u64, u64, u64, u64
requires off >= 0 && off <= buf.len - 64 {
    assert(off >= 0 && off <= buf.len - 64);
    let vq = splat_u8x32(quote_ch);
    let vb = splat_u8x32('\\');
    let lo = load_u8x32(buf, off);
    let hi = load_u8x32(buf, off + 32);
    let qt: u64 = movemask_u8x32(cmpeq_u8x32(lo, vq)) | ((movemask_u8x32(cmpeq_u8x32(hi, vq)) as u64) << 32);
    let bs: u64 = movemask_u8x32(cmpeq_u8x32(lo, vb)) | ((movemask_u8x32(cmpeq_u8x32(hi, vb)) as u64) << 32);
    return quote_escape_mask64(bs, qt, prev_escaped, prev_in_str);
}

// ---- Track 37C-Perf-3: FMA (fused 1-rounding when HW FMA is active, a*b+c otherwise;
//      <= 0.5 ULP of |a*b|+|c|, <= 1 ULP on same-sign operands) + 5 bit-exact i16x16/u16x16/i8x32 ops ----
@verify::shadow("vsimd::fma_f32x8_ref")
pure inline fn fma_f32x8(a: f32x8, b: f32x8, c: f32x8) -> f32x8 { var o = f32x8 { v: [0.0; 8] }; simd_raw::v32_fma_f32(a, b, c, o); return o; }
@verify::shadow("vsimd::fma_f64x4_ref")
pure inline fn fma_f64x4(a: f64x4, b: f64x4, c: f64x4) -> f64x4 { var o = f64x4 { v: [0.0; 4] }; simd_raw::v32_fma_f64(a, b, c, o); return o; }
@verify::shadow("vsimd::add_i16x16_ref")
pure inline fn add_i16x16(a: i16x16, b: i16x16) -> i16x16 { var o = i16x16 { v: [0; 16] }; simd_raw::v32_add_i16(a, b, o); return o; }
@verify::shadow("vsimd::cvtepi8_i16x16_ref")
pure inline fn cvtepi8_i16x16(a: u8x16) -> i16x16 { var o = i16x16 { v: [0; 16] }; simd_raw::v32_cvtepi8_i16(a, o); return o; }
@verify::shadow("vsimd::madd_i16_ref")
pure inline fn madd_i16(a: i16x16, b: i16x16) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_madd_i16(a, b, o); return o; }
@verify::shadow("vsimd::maddubs_u8_i8_ref")
pure inline fn maddubs_u8_i8(a: u8x32, b: u8x32) -> i16x16 { var o = i16x16 { v: [0; 16] }; simd_raw::v32_maddubs_u8_i8(a, b, o); return o; }
@verify::shadow("vsimd::sign_i8x32_ref")
pure inline fn sign_i8x32(a: u8x32, b: u8x32) -> u8x32 { var o = u8x32 { v: [0; 32] }; simd_raw::v32_sign_i8(a, b, o); return o; }
@verify::shadow("vsimd::mulhi_u16_u32x8_ref")
pure inline fn mulhi_u16_u32x8(a: u32x8, b: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_mulhi_u16(a, b, o); return o; }
@verify::shadow("vsimd::mullo_i16_u32x8_ref")
pure inline fn mullo_i16_u32x8(a: u32x8, b: u32x8) -> u32x8 { var o = u32x8 { v: [0; 8] }; simd_raw::v32_mullo_i16(a, b, o); return o; }
pure inline fn load_u8x32_pair(s: const u8[:], off0: i64, off1: i64) -> u8x32
    requires off0 >= 0 && off0 <= s.len - 16 && off1 >= 0 && off1 <= s.len - 16
{
    var o = u8x32 { v: [0; 32] };
    for i in 0..16 { o.v[i] = s[off0 + i]; o.v[16 + i] = s[off1 + i]; }
    return o;
}
pure fn mulhi_u16_u32x8_ref(a: u32x8, b: u32x8) -> u32x8 {
    var o = u32x8 { v: [0; 8] };
    for i in 0..8 {
        let lo = ((a.v[i] & 0xFFFF) * (b.v[i] & 0xFFFF)) >> 16;
        let hi = ((a.v[i] >> 16) * (b.v[i] >> 16)) >> 16;
        o.v[i] = (hi << 16) | (lo & 0xFFFF);
    }
    return o;
}
pure fn mullo_i16_u32x8_ref(a: u32x8, b: u32x8) -> u32x8 {
    var o = u32x8 { v: [0; 8] };
    for i in 0..8 {
        let lo = ((a.v[i] & 0xFFFF) * (b.v[i] & 0xFFFF)) & 0xFFFF;
        let hi = ((a.v[i] >> 16) * (b.v[i] >> 16)) & 0xFFFF;
        o.v[i] = (hi << 16) | lo;
    }
    return o;
}

// Pure reference implementations (used with `@verify::shadow` and Z3 `QF_BV` equivalence proofs).
pure fn fma_f32x8_ref(a: f32x8, b: f32x8, c: f32x8) -> f32x8 {
    var o = f32x8 { v: [0.0; 8] };
    for i in 0..8 { o.v[i] = a.v[i] * b.v[i] + c.v[i]; }
    return o;
}
pure fn fma_f64x4_ref(a: f64x4, b: f64x4, c: f64x4) -> f64x4 {
    var o = f64x4 { v: [0.0; 4] };
    for i in 0..4 { o.v[i] = a.v[i] * b.v[i] + c.v[i]; }
    return o;
}
pure fn add_i16x16_ref(a: i16x16, b: i16x16) -> i16x16 {
    var o = i16x16 { v: [0; 16] };
    for i in 0..16 {
        let ua: u16 = a.v[i] as! u16;
        let ub: u16 = b.v[i] as! u16;
        o.v[i] = (ua + ub) as! i16;
    }
    return o;
}
pure fn cvtepi8_i16x16_ref(a: u8x16) -> i16x16 {
    var o = i16x16 { v: [0; 16] };
    for i in 0..16 {
        let s: i8 = a.v[i] as! i8;
        o.v[i] = s;
    }
    return o;
}
pure fn madd_i16_ref(a: i16x16, b: i16x16) -> u32x8 {
    var o = u32x8 { v: [0; 8] };
    for i in 0..8 {
        let p0: i32 = (a.v[2 * i] as i32) * b.v[2 * i];
        let p1: i32 = (a.v[2 * i + 1] as i32) * b.v[2 * i + 1];
        o.v[i] = (p0 as! u32) + (p1 as! u32);
    }
    return o;
}
pure fn maddubs_u8_i8_ref(a: u8x32, b: u8x32) -> i16x16 {
    var o = i16x16 { v: [0; 16] };
    for i in 0..16 {
        let a0: i32 = a.v[2 * i];
        let b0: i32 = b.v[2 * i] as! i8;
        let a1: i32 = a.v[2 * i + 1];
        let b1: i32 = b.v[2 * i + 1] as! i8;
        let s = a0 * b0 + a1 * b1;
        o.v[i] = clamp(s, -32768, 32767) as! i16;
    }
    return o;
}
pure fn sign_i8x32_ref(a: u8x32, b: u8x32) -> u8x32 {
    var o = u8x32 { v: [0; 32] };
    for i in 0..32 {
        let sb: i8 = b.v[i] as! i8;
        if sb < 0 { o.v[i] = 0 - a.v[i]; }
        else if sb == 0 { o.v[i] = 0; }
        else { o.v[i] = a.v[i]; }
    }
    return o;
}

pure inline fn hsum_i16x16(a: i16x16) -> i32 {
    var s: i32 = 0;
    for i in 0..16 { s += a.v[i]; }
    return s;
}

pure inline fn hsum_u32x8(a: u32x8) -> u32 {
    return a.v[0] + a.v[1] + a.v[2] + a.v[3] + a.v[4] + a.v[5] + a.v[6] + a.v[7];
}
pure inline fn hsum_u64x4(a: u64x4) -> u64 {
    return a.v[0] + a.v[1] + a.v[2] + a.v[3];
}
pure inline fn hsum_f32x8(a: f32x8) -> f32 {
    return (a.v[0] + a.v[1]) + (a.v[2] + a.v[3]) + (a.v[4] + a.v[5]) + (a.v[6] + a.v[7]);
}
pure inline fn hsum_f64x4(a: f64x4) -> f64 {
    return (a.v[0] + a.v[1]) + (a.v[2] + a.v[3]);
}

// Carry-Save Adder (`2*hi + lo == a + b + c`) for AVX2 Harley-Seal popcount (`S1`, 0 AVX-512!).
pure inline fn csa_u8x32(a: u8x32, b: u8x32, c: u8x32) -> u8x32, u8x32 {
    let u = a ^ b;
    return (a & b) | (u & c), u ^ c;
}

// Pure portable AVX2 Harley-Seal + `vpshufb` nibble-LUT popcount over `u64` bitsets (512 B/iter!).
pure inline fn popcnt_u64_avx2_in(w: const u64[:]) -> i64 {
    if w.len < 64 {
        var s: i64 = 0;
        for x in w { s += popcount(x); }
        return s;
    }
    let b = bytes_of(w);
    let lim = (w.len / 64) * 512;
    let v_0f = splat_u8x32(0x0F);
    let ones_u8 = splat_u8x32(1);
    let ones_i16 = splat_i16x16(1);
    let pop_lut = u8x32 { v: [
        0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4,
        0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4,
    ] };
    var ones   = splat_u8x32(0);
    var twos   = splat_u8x32(0);
    var fours  = splat_u8x32(0);
    var eights = splat_u8x32(0);
    var total16: i64 = 0;
    var off: i64 = 0;
    while off < lim {
        var blk_end = off + 524288;
        if blk_end > lim { blk_end = lim; }
        var acc16 = splat_i16x16(0);
        while off < blk_end {
            let tA, o1  = csa_u8x32(ones, load_u8x32(b, off),       load_u8x32(b, off + 32));
            let tB, o2  = csa_u8x32(o1,   load_u8x32(b, off + 64),  load_u8x32(b, off + 96));
            let fA, tw1 = csa_u8x32(twos, tA, tB);
            let tC, o3  = csa_u8x32(o2,   load_u8x32(b, off + 128), load_u8x32(b, off + 160));
            let tD, o4  = csa_u8x32(o3,   load_u8x32(b, off + 192), load_u8x32(b, off + 224));
            let fB, tw2 = csa_u8x32(tw1,  tC, tD);
            let eA, fo1 = csa_u8x32(fours, fA, fB);
            let tE, o5  = csa_u8x32(o4,   load_u8x32(b, off + 256), load_u8x32(b, off + 288));
            let tF, o6  = csa_u8x32(o5,   load_u8x32(b, off + 320), load_u8x32(b, off + 352));
            let fC, tw3 = csa_u8x32(tw2,  tE, tF);
            let tG, o7  = csa_u8x32(o6,   load_u8x32(b, off + 384), load_u8x32(b, off + 416));
            let tH, o8  = csa_u8x32(o7,   load_u8x32(b, off + 448), load_u8x32(b, off + 480));
            ones = o8;
            let fD, tw4 = csa_u8x32(tw3,  tG, tH);
            twos = tw4;
            let eB, fo2 = csa_u8x32(fo1,  fC, fD);
            fours = fo2;
            let sixteens, ei = csa_u8x32(eights, eA, eB);
            eights = ei;
            let p16 = pshufb_u8x32(pop_lut, sixteens & v_0f) + pshufb_u8x32(pop_lut, shr4_u8x32(sixteens));
            acc16 = add_i16x16(acc16, maddubs_u8_i8(p16, ones_u8));
            off += 512;
        }
        let s16: i64 = hsum_u32x8(madd_i16(acc16, ones_i16));
        total16 += s16;
    }
    let p8 = pshufb_u8x32(pop_lut, eights & v_0f) + pshufb_u8x32(pop_lut, shr4_u8x32(eights));
    let p4 = pshufb_u8x32(pop_lut, fours  & v_0f) + pshufb_u8x32(pop_lut, shr4_u8x32(fours));
    let p2 = pshufb_u8x32(pop_lut, twos   & v_0f) + pshufb_u8x32(pop_lut, shr4_u8x32(twos));
    let p1 = pshufb_u8x32(pop_lut, ones   & v_0f) + pshufb_u8x32(pop_lut, shr4_u8x32(ones));
    let s8: i64 = hsum_u32x8(madd_i16(maddubs_u8_i8(p8, ones_u8), ones_i16));
    let s4: i64 = hsum_u32x8(madd_i16(maddubs_u8_i8(p4, ones_u8), ones_i16));
    let s2: i64 = hsum_u32x8(madd_i16(maddubs_u8_i8(p2, ones_u8), ones_i16));
    let s1: i64 = hsum_u32x8(madd_i16(maddubs_u8_i8(p1, ones_u8), ones_i16));
    var total = total16 * 16 + s8 * 8 + s4 * 4 + s2 * 2 + s1;
    var wi = lim >> 3;
    while wi < w.len {
        total += popcount(w[wi]);
        wi += 1;
    }
    return total;
}

pure simd fn popcnt_u64_avx2(w: const u64[:]) -> i64 {
    return popcnt_u64_avx2_in(w);
}

// ---- Shared Zero-`pext` 2 KiB L1D Compaction LUT + `mask_to_indices_u32` ----
// Reused by `sort_simd::compact_*`, `GforkColumns`, and Stage 35C `csv`/`json`/`gawk`.
const COMPACT_LUT_8: u8[2048] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
    2, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0,
    3, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 1, 3, 0, 0, 0, 0, 0, 0, 0, 1, 3, 0, 0, 0, 0, 0,
    2, 3, 0, 0, 0, 0, 0, 0, 0, 2, 3, 0, 0, 0, 0, 0, 1, 2, 3, 0, 0, 0, 0, 0, 0, 1, 2, 3, 0, 0, 0, 0,
    4, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 1, 4, 0, 0, 0, 0, 0, 0, 0, 1, 4, 0, 0, 0, 0, 0,
    2, 4, 0, 0, 0, 0, 0, 0, 0, 2, 4, 0, 0, 0, 0, 0, 1, 2, 4, 0, 0, 0, 0, 0, 0, 1, 2, 4, 0, 0, 0, 0,
    3, 4, 0, 0, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0, 0, 0, 1, 3, 4, 0, 0, 0, 0, 0, 0, 1, 3, 4, 0, 0, 0, 0,
    2, 3, 4, 0, 0, 0, 0, 0, 0, 2, 3, 4, 0, 0, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0, 0, 1, 2, 3, 4, 0, 0, 0,
    5, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 1, 5, 0, 0, 0, 0, 0, 0, 0, 1, 5, 0, 0, 0, 0, 0,
    2, 5, 0, 0, 0, 0, 0, 0, 0, 2, 5, 0, 0, 0, 0, 0, 1, 2, 5, 0, 0, 0, 0, 0, 0, 1, 2, 5, 0, 0, 0, 0,
    3, 5, 0, 0, 0, 0, 0, 0, 0, 3, 5, 0, 0, 0, 0, 0, 1, 3, 5, 0, 0, 0, 0, 0, 0, 1, 3, 5, 0, 0, 0, 0,
    2, 3, 5, 0, 0, 0, 0, 0, 0, 2, 3, 5, 0, 0, 0, 0, 1, 2, 3, 5, 0, 0, 0, 0, 0, 1, 2, 3, 5, 0, 0, 0,
    4, 5, 0, 0, 0, 0, 0, 0, 0, 4, 5, 0, 0, 0, 0, 0, 1, 4, 5, 0, 0, 0, 0, 0, 0, 1, 4, 5, 0, 0, 0, 0,
    2, 4, 5, 0, 0, 0, 0, 0, 0, 2, 4, 5, 0, 0, 0, 0, 1, 2, 4, 5, 0, 0, 0, 0, 0, 1, 2, 4, 5, 0, 0, 0,
    3, 4, 5, 0, 0, 0, 0, 0, 0, 3, 4, 5, 0, 0, 0, 0, 1, 3, 4, 5, 0, 0, 0, 0, 0, 1, 3, 4, 5, 0, 0, 0,
    2, 3, 4, 5, 0, 0, 0, 0, 0, 2, 3, 4, 5, 0, 0, 0, 1, 2, 3, 4, 5, 0, 0, 0, 0, 1, 2, 3, 4, 5, 0, 0,
    6, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 1, 6, 0, 0, 0, 0, 0, 0, 0, 1, 6, 0, 0, 0, 0, 0,
    2, 6, 0, 0, 0, 0, 0, 0, 0, 2, 6, 0, 0, 0, 0, 0, 1, 2, 6, 0, 0, 0, 0, 0, 0, 1, 2, 6, 0, 0, 0, 0,
    3, 6, 0, 0, 0, 0, 0, 0, 0, 3, 6, 0, 0, 0, 0, 0, 1, 3, 6, 0, 0, 0, 0, 0, 0, 1, 3, 6, 0, 0, 0, 0,
    2, 3, 6, 0, 0, 0, 0, 0, 0, 2, 3, 6, 0, 0, 0, 0, 1, 2, 3, 6, 0, 0, 0, 0, 0, 1, 2, 3, 6, 0, 0, 0,
    4, 6, 0, 0, 0, 0, 0, 0, 0, 4, 6, 0, 0, 0, 0, 0, 1, 4, 6, 0, 0, 0, 0, 0, 0, 1, 4, 6, 0, 0, 0, 0,
    2, 4, 6, 0, 0, 0, 0, 0, 0, 2, 4, 6, 0, 0, 0, 0, 1, 2, 4, 6, 0, 0, 0, 0, 0, 1, 2, 4, 6, 0, 0, 0,
    3, 4, 6, 0, 0, 0, 0, 0, 0, 3, 4, 6, 0, 0, 0, 0, 1, 3, 4, 6, 0, 0, 0, 0, 0, 1, 3, 4, 6, 0, 0, 0,
    2, 3, 4, 6, 0, 0, 0, 0, 0, 2, 3, 4, 6, 0, 0, 0, 1, 2, 3, 4, 6, 0, 0, 0, 0, 1, 2, 3, 4, 6, 0, 0,
    5, 6, 0, 0, 0, 0, 0, 0, 0, 5, 6, 0, 0, 0, 0, 0, 1, 5, 6, 0, 0, 0, 0, 0, 0, 1, 5, 6, 0, 0, 0, 0,
    2, 5, 6, 0, 0, 0, 0, 0, 0, 2, 5, 6, 0, 0, 0, 0, 1, 2, 5, 6, 0, 0, 0, 0, 0, 1, 2, 5, 6, 0, 0, 0,
    3, 5, 6, 0, 0, 0, 0, 0, 0, 3, 5, 6, 0, 0, 0, 0, 1, 3, 5, 6, 0, 0, 0, 0, 0, 1, 3, 5, 6, 0, 0, 0,
    2, 3, 5, 6, 0, 0, 0, 0, 0, 2, 3, 5, 6, 0, 0, 0, 1, 2, 3, 5, 6, 0, 0, 0, 0, 1, 2, 3, 5, 6, 0, 0,
    4, 5, 6, 0, 0, 0, 0, 0, 0, 4, 5, 6, 0, 0, 0, 0, 1, 4, 5, 6, 0, 0, 0, 0, 0, 1, 4, 5, 6, 0, 0, 0,
    2, 4, 5, 6, 0, 0, 0, 0, 0, 2, 4, 5, 6, 0, 0, 0, 1, 2, 4, 5, 6, 0, 0, 0, 0, 1, 2, 4, 5, 6, 0, 0,
    3, 4, 5, 6, 0, 0, 0, 0, 0, 3, 4, 5, 6, 0, 0, 0, 1, 3, 4, 5, 6, 0, 0, 0, 0, 1, 3, 4, 5, 6, 0, 0,
    2, 3, 4, 5, 6, 0, 0, 0, 0, 2, 3, 4, 5, 6, 0, 0, 1, 2, 3, 4, 5, 6, 0, 0, 0, 1, 2, 3, 4, 5, 6, 0,
    7, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0, 0, 0, 0,
    2, 7, 0, 0, 0, 0, 0, 0, 0, 2, 7, 0, 0, 0, 0, 0, 1, 2, 7, 0, 0, 0, 0, 0, 0, 1, 2, 7, 0, 0, 0, 0,
    3, 7, 0, 0, 0, 0, 0, 0, 0, 3, 7, 0, 0, 0, 0, 0, 1, 3, 7, 0, 0, 0, 0, 0, 0, 1, 3, 7, 0, 0, 0, 0,
    2, 3, 7, 0, 0, 0, 0, 0, 0, 2, 3, 7, 0, 0, 0, 0, 1, 2, 3, 7, 0, 0, 0, 0, 0, 1, 2, 3, 7, 0, 0, 0,
    4, 7, 0, 0, 0, 0, 0, 0, 0, 4, 7, 0, 0, 0, 0, 0, 1, 4, 7, 0, 0, 0, 0, 0, 0, 1, 4, 7, 0, 0, 0, 0,
    2, 4, 7, 0, 0, 0, 0, 0, 0, 2, 4, 7, 0, 0, 0, 0, 1, 2, 4, 7, 0, 0, 0, 0, 0, 1, 2, 4, 7, 0, 0, 0,
    3, 4, 7, 0, 0, 0, 0, 0, 0, 3, 4, 7, 0, 0, 0, 0, 1, 3, 4, 7, 0, 0, 0, 0, 0, 1, 3, 4, 7, 0, 0, 0,
    2, 3, 4, 7, 0, 0, 0, 0, 0, 2, 3, 4, 7, 0, 0, 0, 1, 2, 3, 4, 7, 0, 0, 0, 0, 1, 2, 3, 4, 7, 0, 0,
    5, 7, 0, 0, 0, 0, 0, 0, 0, 5, 7, 0, 0, 0, 0, 0, 1, 5, 7, 0, 0, 0, 0, 0, 0, 1, 5, 7, 0, 0, 0, 0,
    2, 5, 7, 0, 0, 0, 0, 0, 0, 2, 5, 7, 0, 0, 0, 0, 1, 2, 5, 7, 0, 0, 0, 0, 0, 1, 2, 5, 7, 0, 0, 0,
    3, 5, 7, 0, 0, 0, 0, 0, 0, 3, 5, 7, 0, 0, 0, 0, 1, 3, 5, 7, 0, 0, 0, 0, 0, 1, 3, 5, 7, 0, 0, 0,
    2, 3, 5, 7, 0, 0, 0, 0, 0, 2, 3, 5, 7, 0, 0, 0, 1, 2, 3, 5, 7, 0, 0, 0, 0, 1, 2, 3, 5, 7, 0, 0,
    4, 5, 7, 0, 0, 0, 0, 0, 0, 4, 5, 7, 0, 0, 0, 0, 1, 4, 5, 7, 0, 0, 0, 0, 0, 1, 4, 5, 7, 0, 0, 0,
    2, 4, 5, 7, 0, 0, 0, 0, 0, 2, 4, 5, 7, 0, 0, 0, 1, 2, 4, 5, 7, 0, 0, 0, 0, 1, 2, 4, 5, 7, 0, 0,
    3, 4, 5, 7, 0, 0, 0, 0, 0, 3, 4, 5, 7, 0, 0, 0, 1, 3, 4, 5, 7, 0, 0, 0, 0, 1, 3, 4, 5, 7, 0, 0,
    2, 3, 4, 5, 7, 0, 0, 0, 0, 2, 3, 4, 5, 7, 0, 0, 1, 2, 3, 4, 5, 7, 0, 0, 0, 1, 2, 3, 4, 5, 7, 0,
    6, 7, 0, 0, 0, 0, 0, 0, 0, 6, 7, 0, 0, 0, 0, 0, 1, 6, 7, 0, 0, 0, 0, 0, 0, 1, 6, 7, 0, 0, 0, 0,
    2, 6, 7, 0, 0, 0, 0, 0, 0, 2, 6, 7, 0, 0, 0, 0, 1, 2, 6, 7, 0, 0, 0, 0, 0, 1, 2, 6, 7, 0, 0, 0,
    3, 6, 7, 0, 0, 0, 0, 0, 0, 3, 6, 7, 0, 0, 0, 0, 1, 3, 6, 7, 0, 0, 0, 0, 0, 1, 3, 6, 7, 0, 0, 0,
    2, 3, 6, 7, 0, 0, 0, 0, 0, 2, 3, 6, 7, 0, 0, 0, 1, 2, 3, 6, 7, 0, 0, 0, 0, 1, 2, 3, 6, 7, 0, 0,
    4, 6, 7, 0, 0, 0, 0, 0, 0, 4, 6, 7, 0, 0, 0, 0, 1, 4, 6, 7, 0, 0, 0, 0, 0, 1, 4, 6, 7, 0, 0, 0,
    2, 4, 6, 7, 0, 0, 0, 0, 0, 2, 4, 6, 7, 0, 0, 0, 1, 2, 4, 6, 7, 0, 0, 0, 0, 1, 2, 4, 6, 7, 0, 0,
    3, 4, 6, 7, 0, 0, 0, 0, 0, 3, 4, 6, 7, 0, 0, 0, 1, 3, 4, 6, 7, 0, 0, 0, 0, 1, 3, 4, 6, 7, 0, 0,
    2, 3, 4, 6, 7, 0, 0, 0, 0, 2, 3, 4, 6, 7, 0, 0, 1, 2, 3, 4, 6, 7, 0, 0, 0, 1, 2, 3, 4, 6, 7, 0,
    5, 6, 7, 0, 0, 0, 0, 0, 0, 5, 6, 7, 0, 0, 0, 0, 1, 5, 6, 7, 0, 0, 0, 0, 0, 1, 5, 6, 7, 0, 0, 0,
    2, 5, 6, 7, 0, 0, 0, 0, 0, 2, 5, 6, 7, 0, 0, 0, 1, 2, 5, 6, 7, 0, 0, 0, 0, 1, 2, 5, 6, 7, 0, 0,
    3, 5, 6, 7, 0, 0, 0, 0, 0, 3, 5, 6, 7, 0, 0, 0, 1, 3, 5, 6, 7, 0, 0, 0, 0, 1, 3, 5, 6, 7, 0, 0,
    2, 3, 5, 6, 7, 0, 0, 0, 0, 2, 3, 5, 6, 7, 0, 0, 1, 2, 3, 5, 6, 7, 0, 0, 0, 1, 2, 3, 5, 6, 7, 0,
    4, 5, 6, 7, 0, 0, 0, 0, 0, 4, 5, 6, 7, 0, 0, 0, 1, 4, 5, 6, 7, 0, 0, 0, 0, 1, 4, 5, 6, 7, 0, 0,
    2, 4, 5, 6, 7, 0, 0, 0, 0, 2, 4, 5, 6, 7, 0, 0, 1, 2, 4, 5, 6, 7, 0, 0, 0, 1, 2, 4, 5, 6, 7, 0,
    3, 4, 5, 6, 7, 0, 0, 0, 0, 3, 4, 5, 6, 7, 0, 0, 1, 3, 4, 5, 6, 7, 0, 0, 0, 1, 3, 4, 5, 6, 7, 0,
    2, 3, 4, 5, 6, 7, 0, 0, 0, 2, 3, 4, 5, 6, 7, 0, 1, 2, 3, 4, 5, 6, 7, 0, 0, 1, 2, 3, 4, 5, 6, 7
];

inline fn compact_lut_u32x8(mask8: i64) -> u32x8
requires mask8 >= 0 && mask8 < 256 {
    assert(mask8 >= 0 && mask8 < 256);
    var o = u32x8 { v: [0; 8] };
    simd_raw::v32_pmovzxbd(COMPACT_LUT_8[mask8 * 8], o);
    return o;
}

// Inline-callable variant so `simd fn` callers stay inside AVX2/BMI2 without losing target attrs.
inline fn mask_to_indices_u32_in(mask: u64, base: u32, out: u32[:]) -> i64
requires out.len >= 64 {
    if mask == 0 { return 0; }
    let total = popcount(mask);
    if total < 8 {
        var m = mask;
        var n: i64 = 0;
        while m != 0 {
            out[n] = base + (ctz(m) as! u32);
            n += 1;
            m &= m - 1;
        }
        return n;
    }
    var n: i64 = 0;
    for byte_i in 0..8 {
        let b = ((mask >> ((byte_i * 8) as! u64)) & 255) as! i64;
        if b != 0 {
            let idx = compact_lut_u32x8(b) + splat_u32x8(base + ((byte_i * 8) as! u32));
            store_u32x8(out, n, idx);
            n += popcount(b as! u64);
        }
    }
    return n;
}

// Expands a 64-bit mask into `base + bit_pos` indices in `out` (requires `out.len >= 64`;
// before the final byte `n <= 56`, so every 8-lane SIMD store stays within `out[0..64)`).
// Sparse (<8 bits): tzcnt/blsr; dense (>=8): 2 KiB LUT.
simd fn mask_to_indices_u32(mask: u64, base: u32, out: u32[:]) -> i64
requires out.len >= 64 {
    return mask_to_indices_u32_in(mask, base, out);
}

// CP-200 (`S3a`): Branchless AVX2 `cmpgt_u32x8 + permd_u32x8 + COMPACT_LUT_8` value filter (`0` `pextq`!).
// Beats both `if` (`12.58x` @50%) and scalar branchless (`2.20x`) across all selectivities 1%..95%.
simd fn filter_gt_compact_u32(src: const u32[:], thresh: u32, out: u32[>..]&) -> i64 {
    let n = src.len;
    if n == 0 { return 0; }
    let base = out.len;
    out.resize(base + n + 8, 0);
    let vt = splat_u32x8(thresh);
    var w = base;
    var i: i64 = 0;
    while i + 8 <= n {
        let v = load_u32x8(src, i);
        let m8 = (movemask_u32x8(cmpgt_u32x8(v, vt)) & 255) as! i64;
        if m8 != 0 {
            let perm = compact_lut_u32x8(m8);
            store_u32x8(out[..], w, permd_u32x8(v, perm));
            w += popcount(m8 as! u64);
        }
        i += 8;
    }
    while i < n {
        if src[i] > thresh { out[w] = src[i]; w += 1; }
        i += 1;
    }
    out.resize(w);
    return w - base;
}

// CP-200 (`S3b`): Stage-1 64 B AVX2 structural bitmask tokenizer helper (`2.41x` vs byte switch!).
// Classifies 64 bytes in parallel via 4-bit nibble `pshufb` LUTs (`delim_lo` & `delim_hi`):
// bit `k` is 1 iff `(delim_lo[b & 0x0F] & delim_hi[b >> 4]) != 0`.
pure inline fn structural_mask64_avx2(buf: const u8[:], off: i64, delim_lo: u8x32, delim_hi: u8x32) -> u64
requires off >= 0 && off + 64 <= buf.len {
    let v_0f = splat_u8x32(0x0F);
    let v_zero = splat_u8x32(0);
    let v0 = load_u8x32(buf, off);
    let v1 = load_u8x32(buf, off + 32);
    let s0 = and_u8x32(pshufb_u8x32(delim_lo, and_u8x32(v0, v_0f)), pshufb_u8x32(delim_hi, shr4_u8x32(v0)));
    let s1 = and_u8x32(pshufb_u8x32(delim_lo, and_u8x32(v1, v_0f)), pshufb_u8x32(delim_hi, shr4_u8x32(v1)));
    let m0 = (~movemask_u8x32(cmpeq_u8x32(s0, v_zero))) as u64;
    let m1 = (~movemask_u8x32(cmpeq_u8x32(s1, v_zero))) as u64;
    return m0 | (m1 << 32);
}

pure extern fn avx2_count_byte(s: const u8[:], target: u8) -> i64 = "gs_avx2_count_byte";
extern fn avx2_fastscan32_lut4_acc(lut32: const u8[:], packed: const u8[:], cbytes: i64, totals32: u32&) = "gs_avx2_fastscan32_lut4_acc";

// Hardware AVX2/SSE2/NEON byte occurrence counter (64 bytes/iter via 2x `u8x32` + `popcount`).
simd fn count_byte(s: const u8[:], target: u8) -> i64
ensures result >= 0 && result <= s.len {
    #if !BUILD_RELEASE && TARGET_OS != "wasi" {
        if s.len >= 32 {
            let r = avx2_count_byte(s, target);
            if r >= 0 && r <= s.len { return r; }
        }
    }
    let vt = splat_u8x32(target);
    var cnt: i64 = 0;
    var off: i64 = 0;
    while off + 64 <= s.len {
        let m0 = movemask_u8x32(cmpeq_u8x32(load_u8x32(s, off), vt));
        let m1 = movemask_u8x32(cmpeq_u8x32(load_u8x32(s, off + 32), vt)) as u64;
        cnt += popcount(m0 | (m1 << 32));
        off += 64;
    }
    if off + 32 <= s.len {
        let m = movemask_u8x32(cmpeq_u8x32(load_u8x32(s, off), vt)) as u64;
        cnt += popcount(m);
        off += 32;
    }
    while off < s.len {
        if s[off] == target { cnt += 1; }
        off += 1;
    }
    return cnt;
}

// Shared Stage 40C AVX2 `pshufb` + `maddubs_u8_i8` 4-bit FastScan accumulator over a transposed 32-row block.
// Reused across `gfork_search` (RaBitQ 1-bit/4-bit), `gfork_columns` (quantized analytical scan), and `gfork_records`
// (SoA quantized scoring) with zero duplication!
// Preconditions (enforced by caller LUT builders such as `prepare_fastscan_query`):
//   - `0 <= cbytes <= 16_777_216` and `cbytes` is even (`(cbytes & 1) == 0`).
//   - Every byte in `lut32[0..cbytes*64]` is `<= 60` so 4-nibble `u8x32` sums (`4 * 60 = 240 <= 255`)
//     never wrap and 256-byte `i16x16` chunks (`128 * 240 = 30,720 <= 32,767`) never overflow `i16`!
inline fn fastscan32_lut4_acc_in(lut32: const u8[:], packed_blk: const u8[:], cbytes: i64, totals_out: u32[:]) {
    assert(cbytes >= 0 && cbytes <= 16777216 && (cbytes & 1) == 0);
    assert(totals_out.len >= 32 && packed_blk.len / 32 >= cbytes && lut32.len / 64 >= cbytes);
    for k in 0..32 { totals_out[k] = 0; }
    if cbytes == 0 { return; }

    let mask_lo = splat_u8x32(15);
    let mask_even = u8x32 { v: [1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0,
                                1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0] };
    let mask_odd  = u8x32 { v: [0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1,
                                0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1] };
    var b: i64 = 0;
    while b < cbytes {
        var b_end = b + 256;
        if b_end > cbytes { b_end = cbytes; }
        var acc_even = splat_i16x16(0);
        var acc_odd  = splat_i16x16(0);
        while b < b_end {
            let c0 = load_u8x32(packed_blk, b * 32);
            let c1 = load_u8x32(packed_blk, (b + 1) * 32);
            let lut_base = b * 64;
            let s0 = pshufb_u8x32(load_u8x32(lut32, lut_base),      c0 & mask_lo);
            let s1 = pshufb_u8x32(load_u8x32(lut32, lut_base + 32), shr4_u8x32(c0));
            let s2 = pshufb_u8x32(load_u8x32(lut32, lut_base + 64), c1 & mask_lo);
            let s3 = pshufb_u8x32(load_u8x32(lut32, lut_base + 96), shr4_u8x32(c1));
            let acc_u8 = (s0 + s1) + (s2 + s3);
            acc_even = add_i16x16(acc_even, maddubs_u8_i8(acc_u8, mask_even));
            acc_odd  = add_i16x16(acc_odd,  maddubs_u8_i8(acc_u8, mask_odd));
            b += 2;
        }
        for k in 0..16 {
            totals_out[k * 2]     += acc_even.v[k] as! u32;
            totals_out[k * 2 + 1] += acc_odd.v[k] as! u32;
        }
    }
}

simd fn fastscan32_lut4_acc(lut32: const u8[:], packed_blk: const u8[:], cbytes: i64, totals_out: u32[:]) {
    #if !BUILD_RELEASE && TARGET_OS != "wasi" {
        assert(cbytes >= 0 && cbytes <= 16777216 && (cbytes & 1) == 0);
        assert(totals_out.len >= 32 && packed_blk.len / 32 >= cbytes && lut32.len / 64 >= cbytes);
        avx2_fastscan32_lut4_acc(lut32, packed_blk, cbytes, totals_out[0]);
        return;
    }
    fastscan32_lut4_acc_in(lut32, packed_blk, cbytes, totals_out);
}

// ---- Stage 44A (`CP-203`): Bias-Shifted 32-Row Transposed `T-MAC` GEMV + Deterministic `par for` ----
// Shifts signed quantized LUT entries by `-min_g` into unsigned `[0, 60]` so signed Q4/Q2/1.58b GEMV
// reuses `fastscan32_lut4_acc_in`'s 4-lookup/op AVX2 `u8x32` inner loop + 1 precomputed `bias_corr`
// addition per row (up to 4x faster than widening signed `i8` per lookup!).
#align(32) struct TmacBlock32 {
    v: i32[32] = [0; 32],
}

// Bias-shifts `2 * cbytes` signed 16-entry LUT groups into duplicated 32B AVX2 `lut32_out` lanes.
// Returns `(bias_corr, true)` iff every group's dynamic range `mx - mn <= 60` (prevents `u8`/`i16` overflow).
fn tmac_shift_lut4_i8(lut_i8: const i8[:], cbytes: i64, lut32_out: u8[:]) -> i32, bool {
    if cbytes < 0 || cbytes > 16777216 || (cbytes & 1) != 0 { return 0, false; }
    let ng = cbytes * 2;
    if lut_i8.len < ng * 16 || lut32_out.len < ng * 32 { return 0, false; }
    var bias_sum: i64 = 0;
    var max_sum: i64 = 0;
    for g in 0..ng {
        let go = g * 16;
        var mn: i32 = lut_i8[go];
        var mx: i32 = mn;
        for k in 1..16 {
            let v: i32 = lut_i8[go + k];
            if v < mn { mn = v; }
            if v > mx { mx = v; }
        }
        if mx - mn > 60 { return 0, false; }
        let dst = g * 32;
        for k in 0..16 {
            let shifted = (lut_i8[go + k] - mn) as! u8;
            lut32_out[dst + k]      = shifted;
            lut32_out[dst + 16 + k] = shifted;
        }
        bias_sum += mn;
        max_sum += mx;
    }
    if bias_sum < -2147483648 || bias_sum > 2147483647 || max_sum < -2147483648 || max_sum > 2147483647 {
        return 0, false;
    }
    return bias_sum as! i32, true;
}

// Single 32-row transposed block bias-shifted T-MAC GEMV (`AVX2` `pshufb` + `maddubs_u8_i8`).
simd fn tmac_gemv32_i8(lut32: const u8[:], packed_blk: const u8[:], cbytes: i64,
                       bias_corr: i32, out_i32: i32[:]) {
    assert(out_i32.len >= 32);
    var tot: u32[32] = [0; 32];
    fastscan32_lut4_acc_in(lut32, packed_blk, cbytes, tot[..]);
    for r in 0..32 {
        out_i32[r] = (tot[r] as! i32) + bias_corr;
    }
}

// CP-201: Pure AVX2 32-row block T-MAC GEMV (`pure simd fn` using local stack accumulators
// directly inside `par for`, curing the 21.66x scalar regression at `rows > 256`!).
pure simd fn tmac_gemv32_blk_pure(lut32: const u8[:], packed_blks: const u8[:], blk: i64,
                                  cbytes: i64, bias_corr: i32) -> TmacBlock32 {
    let blk_bytes = cbytes * 32;
    let blk_off = blk * blk_bytes;
    var tot: u32[32] = [0; 32];
    if cbytes > 0 {
        let mask_lo = splat_u8x32(15);
        let mask_even = u8x32 { v: [1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0,
                                    1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0] };
        let mask_odd  = u8x32 { v: [0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1,
                                    0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1] };
        var b: i64 = 0;
        while b < cbytes {
            var b_end = b + 256;
            if b_end > cbytes { b_end = cbytes; }
            var acc_even = splat_i16x16(0);
            var acc_odd  = splat_i16x16(0);
            while b + 2 <= b_end {
                let p0 = blk_off + b * 32;
                let c0 = load_u8x32(packed_blks, p0);
                let c1 = load_u8x32(packed_blks, p0 + 32);
                let lut_base = b * 64;
                let s0 = pshufb_u8x32(load_u8x32(lut32, lut_base),      c0 & mask_lo);
                let s1 = pshufb_u8x32(load_u8x32(lut32, lut_base + 32), shr4_u8x32(c0));
                let s2 = pshufb_u8x32(load_u8x32(lut32, lut_base + 64), c1 & mask_lo);
                let s3 = pshufb_u8x32(load_u8x32(lut32, lut_base + 96), shr4_u8x32(c1));
                let acc_u8 = (s0 + s1) + (s2 + s3);
                acc_even = add_i16x16(acc_even, maddubs_u8_i8(acc_u8, mask_even));
                acc_odd  = add_i16x16(acc_odd,  maddubs_u8_i8(acc_u8, mask_odd));
                b += 2;
            }
            if b < b_end {
                let p0 = blk_off + b * 32;
                let c0 = load_u8x32(packed_blks, p0);
                let lut_base = b * 64;
                let s0 = pshufb_u8x32(load_u8x32(lut32, lut_base),      c0 & mask_lo);
                let s1 = pshufb_u8x32(load_u8x32(lut32, lut_base + 32), shr4_u8x32(c0));
                let acc_u8 = s0 + s1;
                acc_even = add_i16x16(acc_even, maddubs_u8_i8(acc_u8, mask_even));
                acc_odd  = add_i16x16(acc_odd,  maddubs_u8_i8(acc_u8, mask_odd));
                b += 1;
            }
            for k in 0..16 {
                tot[k * 2]     += acc_even.v[k] as! u32;
                tot[k * 2 + 1] += acc_odd.v[k] as! u32;
            }
        }
    }
    var res: i32[32] = [0; 32];
    for r in 0..32 {
        res[r] = (tot[r] as! i32) + bias_corr;
    }
    return TmacBlock32 { v: res };
}

// Deterministic multi-block bias-shifted T-MAC GEMV (`100%` bit-exact 1T vs multi-thread across Win11/WSL2).
fn tmac_gemv32_i8_par(lut32: const u8[:], packed_blks: const u8[:], n_rows: i64, cbytes: i64,
                      bias_corr: i32, out_i32: i32[:]) {
    if n_rows <= 0 { return; }
    assert(cbytes >= 0 && cbytes <= 16777216 && (cbytes & 1) == 0);
    let nblks = (n_rows + 31) / 32;
    let blk_bytes = cbytes * 32;
    assert(out_i32.len >= n_rows && packed_blks.len >= nblks * blk_bytes && lut32.len >= cbytes * 64);
    if nblks <= 8 {
        var tmp: i32[32] = [0; 32];
        for blk in 0..nblks {
            let off = blk * blk_bytes;
            tmac_gemv32_i8(lut32, packed_blks[off..off + blk_bytes], cbytes, bias_corr, tmp[..]);
            let r0 = blk * 32;
            var r1 = r0 + 32;
            if r1 > n_rows { r1 = n_rows; }
            for r in r0..r1 { out_i32[r] = tmp[r - r0]; }
        }
        return;
    }
    var blks: TmacBlock32[>..] = [];
    blks.resize(nblks, TmacBlock32 {});
    par for blk in 0..nblks {
        blks[blk] = tmac_gemv32_blk_pure(lut32, packed_blks, blk, cbytes, bias_corr);
    }
    for blk in 0..nblks {
        let r0 = blk * 32;
        var r1 = r0 + 32;
        if r1 > n_rows { r1 = n_rows; }
        for r in r0..r1 { out_i32[r] = blks[blk].v[r - r0]; }
    }
}

// Hardware AVX2/SSE2/NEON 64-byte dual-byte match bitmask (`a` or `b`).
inline fn mask64_pair(s: const u8[:], off: i64, a: u8, b: u8) -> u64 {
    let va = splat_u8x32(a);
    let vb = splat_u8x32(b);
    let v0 = load_u8x32(s, off);
    let v1 = load_u8x32(s, off + 32);
    let m0 = movemask_u8x32(cmpeq_u8x32(v0, va) | cmpeq_u8x32(v0, vb));
    let m1 = movemask_u8x32(cmpeq_u8x32(v1, va) | cmpeq_u8x32(v1, vb)) as u64;
    return m0 | (m1 << 32);
}

// Inline 8-lane AVX2/FMA `f32` dot product (callable inside `simd fn` without dispatch/vzeroupper).
inline fn dot_f32_in(a: const f32[:], b: const f32[:]) -> f32 {
    let n = if a.len < b.len { a.len } else { b.len };
    var acc0 = splat_f32x8(0.0);
    var acc1 = splat_f32x8(0.0);
    var i: i64 = 0;
    while i + 16 <= n {
        acc0 = fma_f32x8(load_f32x8(a, i),     load_f32x8(b, i),     acc0);
        acc1 = fma_f32x8(load_f32x8(a, i + 8), load_f32x8(b, i + 8), acc1);
        i += 16;
    }
    while i + 8 <= n {
        acc0 = fma_f32x8(load_f32x8(a, i), load_f32x8(b, i), acc0);
        i += 8;
    }
    var sum = hsum_f32x8(acc0 + acc1);
    while i < n {
        sum += a[i] * b[i];
        i += 1;
    }
    return sum;
}

simd fn dot_f32(a: const f32[:], b: const f32[:]) -> f32 {
    return dot_f32_in(a, b);
}

// Inline 8-lane AVX2/FMA `f32` squared L2 norm.
inline fn norm_sq_f32_in(a: const f32[:]) -> f32 {
    let n = a.len;
    var acc0 = splat_f32x8(0.0);
    var acc1 = splat_f32x8(0.0);
    var i: i64 = 0;
    while i + 16 <= n {
        let v0 = load_f32x8(a, i);
        let v1 = load_f32x8(a, i + 8);
        acc0 = fma_f32x8(v0, v0, acc0);
        acc1 = fma_f32x8(v1, v1, acc1);
        i += 16;
    }
    while i + 8 <= n {
        let v0 = load_f32x8(a, i);
        acc0 = fma_f32x8(v0, v0, acc0);
        i += 8;
    }
    var sum = hsum_f32x8(acc0 + acc1);
    while i < n {
        sum += a[i] * a[i];
        i += 1;
    }
    return sum;
}

simd fn norm_sq_f32(a: const f32[:]) -> f32 {
    return norm_sq_f32_in(a);
}

// Z3 QF_BV equivalence proof: carry-less multiply by `~0` equals 6-step inclusive prefix-XOR.
pure fn verify_clmul_prefix_xor(w: u64) -> bool
ensures result {
    var x = w;
    x ^= x << 1;
    x ^= x << 2;
    x ^= x << 4;
    x ^= x << 8;
    x ^= x << 16;
    x ^= x << 32;
    return clmul64_ref(w, 0xFFFFFFFFFFFFFFFF) == x;
}

// ---- Stage 49A (`CP-182`): 64-Byte AVX2/SWAR ASCII Class & 2-Byte Delimiter Scanners ----
// Strictly bounds-safe (zero page-over-read past `s.len`); shared by `code_features.goose`,
// `gfork_mem`, and `50A` `tla_text.goose`.

// Returns a 64-bit mask where bit `k` is 1 iff `off + k < s.len` and `s[off + k] == target`.
inline fn match_byte64_in(s: const u8[:], off: i64, target: u8) -> u64 {
    if off < 0 || off >= s.len { return 0; }
    if off + 64 <= s.len {
        let vt = splat_u8x32(target);
        let m0 = movemask_u8x32(cmpeq_u8x32(load_u8x32(s, off), vt)) as u64;
        let m1 = movemask_u8x32(cmpeq_u8x32(load_u8x32(s, off + 32), vt)) as u64;
        return m0 | (m1 << 32);
    }
    var mask: u64 = 0;
    let lim = min(64, s.len - off);
    for k in 0..lim {
        if s[off + k] == target { mask |= (1 as u64) << (k as! u64); }
    }
    return mask;
}

simd fn match_byte64(s: const u8[:], off: i64, target: u8) -> u64 {
    return match_byte64_in(s, off, target);
}

// Classifies up to 64 ASCII bytes at `s[off..off+64]` against a 2x16B replicated nibble-LUT
// (`lo32`, `hi32` where lanes `16..31` duplicate `0..15` and `mask_bit` selects a class plane `1..255`).
// Returns a 64-bit mask where bit `k` is 1 iff `off + k < s.len` and `((lo[b&15] & hi[b>>4]) & mask_bit) != 0`.
inline fn classify_ascii64_in(s: const u8[:], off: i64, lo32: u8x32, hi32: u8x32, mask_bit: u8) -> u64 {
    if off < 0 || off >= s.len { return 0; }
    if off + 64 <= s.len {
        let v0f = splat_u8x32(0x0F);
        let vmb = splat_u8x32(mask_bit);
        let vz  = splat_u8x32(0);
        let a0 = load_u8x32(s, off);
        let c0 = (pshufb_u8x32(lo32, a0 & v0f) & pshufb_u8x32(hi32, shr4_u8x32(a0))) & vmb;
        let m0 = (~movemask_u8x32(cmpeq_u8x32(c0, vz))) as u64;
        let a1 = load_u8x32(s, off + 32);
        let c1 = (pshufb_u8x32(lo32, a1 & v0f) & pshufb_u8x32(hi32, shr4_u8x32(a1))) & vmb;
        let m1 = (~movemask_u8x32(cmpeq_u8x32(c1, vz))) as u64;
        return m0 | (m1 << 32);
    }
    var mask: u64 = 0;
    let lim = min(64, s.len - off);
    for k in 0..lim {
        let b = s[off + k];
        if ((lo32.v[(b & 15) as i64] & hi32.v[(b >> 4) as i64]) & mask_bit) != 0 {
            mask |= (1 as u64) << (k as! u64);
        }
    }
    return mask;
}

// CP-202 Law 2: Always prefer `COMPACT_LUT_8` + `permd` when `pext_cyc > 10.0` (AMD Zen 1/2 106.7-cyc cliff!).
pure fn use_compact_lut8(pext_cyc: f64) -> bool {
    return !(pext_cyc == pext_cyc && pext_cyc - pext_cyc == 0.0) || pext_cyc > 10.0;
}

simd fn classify_ascii64(s: const u8[:], off: i64, lo32: u8x32, hi32: u8x32, mask_bit: u8) -> u64 {
    return classify_ascii64_in(s, off, lo32, hi32, mask_bit);
}

// Scans 64 bytes/iter from `start` for the first adjacent 2-byte delimiter `(c0, c1)` (e.g. `*/` or `*)`).
// Returns the index `p >= start` where `s[p] == c0 && s[p+1] == c1`, or `s.len` if absent.
simd fn skip_pair64(s: const u8[:], start: i64, c0: u8, c1: u8) -> i64
    ensures result >= 0 && result <= s.len
{
    if start < 0 || start + 1 >= s.len { return s.len; }
    let v0 = splat_u8x32(c0);
    let v1 = splat_u8x32(c1);
    var p = start;
    // Process 64 bytes per iteration safely (`p + 65 <= s.len` guarantees `p + 1 + 64 <= s.len`!).
    while p + 65 <= s.len {
        let a0 = movemask_u8x32(cmpeq_u8x32(load_u8x32(s, p), v0)) as u64;
        let a1 = movemask_u8x32(cmpeq_u8x32(load_u8x32(s, p + 32), v0)) as u64;
        let m0 = a0 | (a1 << 32);
        if m0 != 0 {
            let b0 = movemask_u8x32(cmpeq_u8x32(load_u8x32(s, p + 1), v1)) as u64;
            let b1 = movemask_u8x32(cmpeq_u8x32(load_u8x32(s, p + 33), v1)) as u64;
            let hit = m0 & (b0 | (b1 << 32));
            if hit != 0 { return p + ctz(hit); }
        }
        p += 64;
    }
    while p + 1 < s.len {
        if s[p] == c0 && s[p + 1] == c1 { return p; }
        p += 1;
    }
    return s.len;
}
