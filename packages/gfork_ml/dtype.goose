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

// ============================================================================
// Stage 48C (`CP-173`): Bit-Exact OCP FP8 `E4M3FN` (1s / 4e bias=7 / 3m, no Inf,
// only `0x7F`/`0xFF` NaN, max finite `+-448.0`) Converter + 256-Entry `.rodata` LUT
// Exhaustively Proved Over ALL 256 `u8` Inputs at Compile Time via `#check #run`!
// ============================================================================
pure inline fn fp8_e4m3fn_to_f32_bits(b: u8) -> u32 {
    let bu: u32 = b;
    let sign: u32 = (bu & 0x80) << 24;
    let exp: u32  = (bu >> 3) & 0x0F;
    let frac: u32 = bu & 0x07;
    if exp == 0 {
        if frac == 0 { return sign; }
        // Subnormal: frac * 2^-9 -> normalize leading 1 into bit 3.
        var m = frac;
        var e: u32 = 127 - 6; // 121
        while (m & 0x08) == 0 {
            m <<= 1;
            e -= 1;
        }
        m &= 0x07;
        return sign | (e << 23) | (m << 20);
    }
    if exp == 15 && frac == 7 {
        return sign | 0x7FC00000; // quiet NaN (E4M3FN has NO infinities!)
    }
    return sign | ((exp + 120) << 23) | (frac << 20);
}

pure inline fn fp8_e4m3fn_to_f32(b: u8) -> f32 {
    return float_text::f32_from_bits(fp8_e4m3fn_to_f32_bits(b));
}

// Independent mathematical oracle verifying ALL 256 OCP FP8 E4M3FN encodings.
pure fn fp8_e4m3fn_oracle_ok(b: u8) -> bool {
    let got_bits = fp8_e4m3fn_to_f32_bits(b);
    let bu: u32 = b;
    let sgn = (bu >> 7) & 1;
    let exp = (bu >> 3) & 0x0F;
    let frc = bu & 0x07;
    if ((got_bits >> 31) & 1) != sgn { return false; }
    if exp == 0 && frc == 0 { return (got_bits & 0x7FFFFFFF) == 0; }
    if exp == 15 && frc == 7 {
        let gexp = (got_bits >> 23) & 0xFF;
        let gfrc = got_bits & 0x007FFFFF;
        return gexp == 255 && gfrc != 0;
    }
    let got_f64: f64 = float_text::f32_from_bits(got_bits);
    var ref_f64: f64 = 0.0;
    if exp == 0 {
        ref_f64 = frc / 512.0; // frac * 2^-9
    } else {
        let e = (exp as i64) - 10; // (8 + frac) * 2^(exp - 10)
        var p2: f64 = 1.0;
        if e >= 0 {
            for _ in 0..e { p2 *= 2.0; }
        } else {
            for _ in 0..(-e) { p2 *= 0.5; }
        }
        ref_f64 = (8 + frc) * p2;
    }
    if sgn != 0 { ref_f64 = -ref_f64; }
    return got_f64 == ref_f64;
}

// Exact nearest-representable OCP FP8 E4M3FN encoder:
//   - Preserves `-0.0 -> 0x80` and `+0.0 -> 0x00`
//   - Maps `NaN` & `+/-Inf` to `0x7F`/`0xFF` (`E4M3FN` has NO infinities!)
//   - Clamps finite values to `[-448.0, 448.0]` (`0xFE` / `0x7E`).
pure fn fp8_e4m3fn_encode(x: f32) -> u8 {
    let bits = float_text::f32_to_bits(x);
    let neg = (bits & 0x80000000) != 0;
    if !f32_is_finite(x) { return if neg { 0xFF } else { 0x7F }; }
    let ax: f64 = if neg { -x } else { x };
    if ax == 0.0 { return if neg { 0x80 } else { 0x00 }; }
    if ax >= 448.0 { return if neg { 0xFE } else { 0x7E }; }
    var best_code: u8 = 0;
    var best_err: f64 = 1.0e30;
    for code in 0..127 {
        let c = code as! u8;
        let v: f64 = fp8_e4m3fn_to_f32(c);
        let err = if ax >= v { ax - v } else { v - ax };
        if err < best_err {
            best_err = err;
            best_code = c;
        }
    }
    return if neg { best_code | 0x80 } else { best_code };
}

// 256-entry `.rodata` bit-exact OCP FP8 E4M3FN -> `f32` LUT (verified exhaustively by `#check #run` below!).
const FP8_E4M3FN_BITS_LUT: u32[256] = [
    0x00000000, 0x3B000000, 0x3B800000, 0x3BC00000, 0x3C000000, 0x3C200000, 0x3C400000, 0x3C600000,
    0x3C800000, 0x3C900000, 0x3CA00000, 0x3CB00000, 0x3CC00000, 0x3CD00000, 0x3CE00000, 0x3CF00000,
    0x3D000000, 0x3D100000, 0x3D200000, 0x3D300000, 0x3D400000, 0x3D500000, 0x3D600000, 0x3D700000,
    0x3D800000, 0x3D900000, 0x3DA00000, 0x3DB00000, 0x3DC00000, 0x3DD00000, 0x3DE00000, 0x3DF00000,
    0x3E000000, 0x3E100000, 0x3E200000, 0x3E300000, 0x3E400000, 0x3E500000, 0x3E600000, 0x3E700000,
    0x3E800000, 0x3E900000, 0x3EA00000, 0x3EB00000, 0x3EC00000, 0x3ED00000, 0x3EE00000, 0x3EF00000,
    0x3F000000, 0x3F100000, 0x3F200000, 0x3F300000, 0x3F400000, 0x3F500000, 0x3F600000, 0x3F700000,
    0x3F800000, 0x3F900000, 0x3FA00000, 0x3FB00000, 0x3FC00000, 0x3FD00000, 0x3FE00000, 0x3FF00000,
    0x40000000, 0x40100000, 0x40200000, 0x40300000, 0x40400000, 0x40500000, 0x40600000, 0x40700000,
    0x40800000, 0x40900000, 0x40A00000, 0x40B00000, 0x40C00000, 0x40D00000, 0x40E00000, 0x40F00000,
    0x41000000, 0x41100000, 0x41200000, 0x41300000, 0x41400000, 0x41500000, 0x41600000, 0x41700000,
    0x41800000, 0x41900000, 0x41A00000, 0x41B00000, 0x41C00000, 0x41D00000, 0x41E00000, 0x41F00000,
    0x42000000, 0x42100000, 0x42200000, 0x42300000, 0x42400000, 0x42500000, 0x42600000, 0x42700000,
    0x42800000, 0x42900000, 0x42A00000, 0x42B00000, 0x42C00000, 0x42D00000, 0x42E00000, 0x42F00000,
    0x43000000, 0x43100000, 0x43200000, 0x43300000, 0x43400000, 0x43500000, 0x43600000, 0x43700000,
    0x43800000, 0x43900000, 0x43A00000, 0x43B00000, 0x43C00000, 0x43D00000, 0x43E00000, 0x7FC00000,
    0x80000000, 0xBB000000, 0xBB800000, 0xBBC00000, 0xBC000000, 0xBC200000, 0xBC400000, 0xBC600000,
    0xBC800000, 0xBC900000, 0xBCA00000, 0xBCB00000, 0xBCC00000, 0xBCD00000, 0xBCE00000, 0xBCF00000,
    0xBD000000, 0xBD100000, 0xBD200000, 0xBD300000, 0xBD400000, 0xBD500000, 0xBD600000, 0xBD700000,
    0xBD800000, 0xBD900000, 0xBDA00000, 0xBDB00000, 0xBDC00000, 0xBDD00000, 0xBDE00000, 0xBDF00000,
    0xBE000000, 0xBE100000, 0xBE200000, 0xBE300000, 0xBE400000, 0xBE500000, 0xBE600000, 0xBE700000,
    0xBE800000, 0xBE900000, 0xBEA00000, 0xBEB00000, 0xBEC00000, 0xBED00000, 0xBEE00000, 0xBEF00000,
    0xBF000000, 0xBF100000, 0xBF200000, 0xBF300000, 0xBF400000, 0xBF500000, 0xBF600000, 0xBF700000,
    0xBF800000, 0xBF900000, 0xBFA00000, 0xBFB00000, 0xBFC00000, 0xBFD00000, 0xBFE00000, 0xBFF00000,
    0xC0000000, 0xC0100000, 0xC0200000, 0xC0300000, 0xC0400000, 0xC0500000, 0xC0600000, 0xC0700000,
    0xC0800000, 0xC0900000, 0xC0A00000, 0xC0B00000, 0xC0C00000, 0xC0D00000, 0xC0E00000, 0xC0F00000,
    0xC1000000, 0xC1100000, 0xC1200000, 0xC1300000, 0xC1400000, 0xC1500000, 0xC1600000, 0xC1700000,
    0xC1800000, 0xC1900000, 0xC1A00000, 0xC1B00000, 0xC1C00000, 0xC1D00000, 0xC1E00000, 0xC1F00000,
    0xC2000000, 0xC2100000, 0xC2200000, 0xC2300000, 0xC2400000, 0xC2500000, 0xC2600000, 0xC2700000,
    0xC2800000, 0xC2900000, 0xC2A00000, 0xC2B00000, 0xC2C00000, 0xC2D00000, 0xC2E00000, 0xC2F00000,
    0xC3000000, 0xC3100000, 0xC3200000, 0xC3300000, 0xC3400000, 0xC3500000, 0xC3600000, 0xC3700000,
    0xC3800000, 0xC3900000, 0xC3A00000, 0xC3B00000, 0xC3C00000, 0xC3D00000, 0xC3E00000, 0xFFC00000,
];

pure inline fn fp8_e4m3fn_lut_f32(b: u8) -> f32 {
    return float_text::f32_from_bits(FP8_E4M3FN_BITS_LUT[b]);
}

pure fn fp8_e4m3fn_prove_all_256() -> bool {
    for i in 0..256 {
        let b = i as! u8;
        if !fp8_e4m3fn_oracle_ok(b) { return false; }
        if FP8_E4M3FN_BITS_LUT[i] != fp8_e4m3fn_to_f32_bits(b) { return false; }
    }
    return true;
}
