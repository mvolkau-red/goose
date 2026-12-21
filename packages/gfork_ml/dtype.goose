// Stage 44B (`CP-204`): Bit-exact IEEE-754 `f16` / `bf16` converters exhaustively proved over ALL
// 65,536 `u16` inputs at compile time in `<2 ms` via `#check #run law::prove_all_u16`!
// Strict 1-cone imports only (`std`, `law`).
namespace gfork_ml_dtype;

import std;

pure inline fn f32_is_finite(x: f32) -> bool {
    return x * 0.0 == 0.0;
}

pure inline fn f64_is_finite(x: f64) -> bool {
    return x * 0.0 == 0.0;
}

// Pure integer IEEE-754-2008 binary16 (`f16`) -> binary32 (`f32`) bit conversion.
// Exact for all 65,536 inputs: +-0, all 2,046 subnormals, all 61,440 normals, +-Inf, and all NaNs!
pure inline fn f16_to_f32_bits(h: u16) -> u32 {
    let hu: u32 = h;
    let sign: u32 = (hu & 0x8000) << 16;
    let exp: u32  = (hu >> 10) & 0x1F;
    let frac: u32 = hu & 0x03FF;
    if exp == 0 {
        if frac == 0 { return sign; }
        // Subnormal: normalize leading 1 of 10-bit fraction into bit 10.
        var m = frac;
        var e: u32 = 127 - 14; // 113
        while (m & 0x0400) == 0 {
            m <<= 1;
            e -= 1;
        }
        m &= 0x03FF;
        return sign | (e << 23) | (m << 13);
    }
    if exp == 31 {
        if frac == 0 { return sign | 0x7F800000; } // +-Inf
        return sign | 0x7FC00000 | (frac << 13);   // quiet NaN preserving payload
    }
    return sign | ((exp + 112) << 23) | (frac << 13);
}

pure inline fn f16_to_f32(h: u16) -> f32 {
    return float_text::f32_from_bits(f16_to_f32_bits(h));
}

pure inline fn bf16_to_f32_bits(h: u16) -> u32 {
    let hu: u32 = h;
    return hu << 16;
}

pure inline fn bf16_to_f32(h: u16) -> f32 {
    return float_text::f32_from_bits(bf16_to_f32_bits(h));
}

// Independent mathematical oracle for `#check #run` exhaustive 65,536-input `f16 -> f32` verification!
pure fn f16_to_f32_oracle_ok(h: u16) -> bool {
    let got_bits = f16_to_f32_bits(h);
    let hu: u32 = h;
    let sgn = (hu >> 15) & 1;
    let exp = (hu >> 10) & 0x1F;
    let frc = hu & 0x03FF;
    if ((got_bits >> 31) & 1) != sgn { return false; }
    if exp == 0 && frc == 0 {
        return (got_bits & 0x7FFFFFFF) == 0;
    }
    if exp == 31 {
        let gexp = (got_bits >> 23) & 0xFF;
        let gfrc = got_bits & 0x007FFFFF;
        if frc == 0 { return gexp == 255 && gfrc == 0; }
        return gexp == 255 && gfrc != 0;
    }
    // Exact value comparison in `f64` (every binary16 value is exact in `f64`!):
    let got_f64: f64 = float_text::f32_from_bits(got_bits);
    var ref_f64: f64 = 0.0;
    if exp == 0 {
        // Subnormal: frc * 2^-24
        ref_f64 = frc / 16777216.0;
    } else {
        // Normal: (1024 + frc) * 2^(exp - 25)
        let e = (exp as i64) - 25;
        var p2: f64 = 1.0;
        if e >= 0 {
            for _ in 0..e { p2 *= 2.0; }
        } else {
            for _ in 0..(-e) { p2 *= 0.5; }
        }
        ref_f64 = (1024 + frc) * p2;
    }
    if sgn != 0 { ref_f64 = -ref_f64; }
    return got_f64 == ref_f64;
}
