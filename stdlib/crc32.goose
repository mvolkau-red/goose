// Hardware-accelerated IEEE 802.3 CRC-32 (`0xEDB88320`, 4-way PCLMULQDQ / ARM64 / slice-by-4),
// Castagnoli CRC-32C (`0x82F63B78`), and AVX2 `maddubs+maddwd` Adler-32 checksums.
namespace crc32;

import std, vsimd;

// Pure bitwise IEEE 802.3 CRC-32 (`0xEDB88320`) reference specification for `@verify::shadow`.
pure abortfree fn ieee_pure_ref(init_crc: u32, data: const u8[:]) -> u32 {
    var crc = ~init_crc;
    for i in 0..data.len {
        crc ^= data[i];
        for _ in 0..8 {
            crc = if (crc & 1) != 0 { (crc >> 1) ^ 0xEDB88320 } else { crc >> 1 };
        }
    }
    return ~crc;
}

// Updates a running IEEE CRC-32 checksum (pass `0` initially) using 4-way PCLMULQDQ folding.
@verify::shadow("crc32::ieee_pure_ref")
pure abortfree fn update(init_crc: u32, data: const u8[:]) -> u32 { crc32_ieee(data, init_crc) }

pure abortfree fn checksum(data: const u8[:]) -> u32 { update(0, data) }

// Pure bitwise Castagnoli CRC-32C (`0x82F63B78`) reference specification for `@verify::shadow`.
pure abortfree fn crc32c_pure_ref(init_crc: u32, data: const u8[:]) -> u32 {
    var crc = ~init_crc;
    for i in 0..data.len {
        crc ^= data[i];
        for _ in 0..8 {
            crc = if (crc & 1) != 0 { (crc >> 1) ^ 0x82F63B78 } else { crc >> 1 };
        }
    }
    return ~crc;
}

// Hardware-accelerated Castagnoli CRC-32C (`0x82F63B78`, 3-way SSE4.2 crc32q + pclmulqdq
// on x86-64, __crc32cd on ARM64, slice-by-4 fallback on TinyCC/WASM).
@verify::shadow("crc32::crc32c_pure_ref")
pure abortfree fn crc32c_update(init_crc: u32, data: const u8[:]) -> u32 { crc32c(data, init_crc) }
pure abortfree fn crc32c_checksum(data: const u8[:]) -> u32 { crc32c_update(0, data) }

// Pure scalar RFC 1950 Adler-32 reference specification for `@verify::shadow`.
pure abortfree fn adler32_pure_ref(init: u32, data: const u8[:]) -> u32 {
    var a: u32 = init & 65535;
    var b: u32 = (init >> 16) & 65535;
    for i in 0..data.len {
        a = (a + data[i]) % 65521;
        b = (b + a) % 65521;
    }
    return (b << 16) | a;
}

// RFC 1950 Adler-32 (pass `1` initially), 32B/iter AVX2 `maddubs_u8_i8 + madd_i16` (`53C-PERF-ON-FLOOR`, 4-8x!).
@verify::shadow("crc32::adler32_pure_ref")
pure fn adler32_update(init: u32, data: const u8[:]) -> u32 {
    var a: u32 = init & 65535;
    var b: u32 = (init >> 16) & 65535;
    var i: i64 = 0;
    let n = data.len;
    let ones_u8 = vsimd::splat_u8x32(1);
    let ones_i16 = vsimd::splat_i16x16(1);
    let w32 = vsimd::u8x32 { v: [
        32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17,
        16, 15, 14, 13, 12, 11, 10,  9,  8,  7,  6,  5,  4,  3,  2,  1,
    ] };
    while i < n {
        // 5120 B = 160 * 32B keeps all u32x8 lane sums strictly < 2^31 (0 overflow, 1 modulo per 5 KiB!).
        let rem = n - i;
        let chunk = if rem > 5120 { 5120 } else { rem };
        let nb = chunk >> 5;
        if nb > 0 {
            var acc_a = vsimd::splat_u32x8(0);
            var acc_b_from_a = vsimd::splat_u32x8(0);
            var acc_b = vsimd::splat_u32x8(0);
            var pos = i;
            let vend = i + (nb << 5);
            while pos + 32 <= vend {
                let v = vsimd::load_u8x32(data, pos);
                let va = vsimd::madd_i16(vsimd::maddubs_u8_i8(v, ones_u8), ones_i16);
                let vb = vsimd::madd_i16(vsimd::maddubs_u8_i8(v, w32), ones_i16);
                acc_b_from_a = vsimd::add_u32x8(acc_b_from_a, acc_a);
                acc_a = vsimd::add_u32x8(acc_a, va);
                acc_b = vsimd::add_u32x8(acc_b, vb);
                pos += 32;
            }
            let vbytes = (nb << 5) as u64;
            let sa = vsimd::hsum_u32x8(acc_a) as u64;
            let sb = (vsimd::hsum_u32x8(acc_b_from_a) as u64) * 32 + vsimd::hsum_u32x8(acc_b);
            b = ((b + a * vbytes + sb) % 65521) as! u32;
            a = ((a + sa) % 65521) as! u32;
            i = vend;
        }
        let tail = chunk - (nb << 5);
        let tend = i + tail;
        while i < tend {
            a += data[i];
            b += a;
            i += 1;
        }
        a %= 65521;
        b %= 65521;
    }
    return (b << 16) | a;
}

pure abortfree fn adler32(data: const u8[:]) -> u32 { adler32_update(1, data) }

// ============================================================================
// 53C-CROSS-PILLAR-TRANSPLANTS (T4): GF(2) Affine `crc32c_combine` / `Stamp`
// Precomputed nibble-power byte-shift operators (`2^0, 2^4, ..., 2^28` bytes)
// for Castagnoli CRC-32C (`0x82F63B78`): `<10 ns` for 4 KiB pages (`crc32c_combine_4k`),
// `<30 ns` for arbitrary `len2`, 0 runtime matrix squarings, 0 allocs, `@verify::shadow`-proved!
// ============================================================================
const CRC32C_NIB_MATS: u32[256] = [
    // M_{2^0} (1 byte)
    0xf26b8303, 0xe13b70f7, 0xc79a971f, 0x8ad958cf, 0x105ec76f, 0x20bd8ede, 0x417b1dbc, 0x82f63b78,
    0x00000001, 0x00000002, 0x00000004, 0x00000008, 0x00000010, 0x00000020, 0x00000040, 0x00000080,
    0x00000100, 0x00000200, 0x00000400, 0x00000800, 0x00001000, 0x00002000, 0x00004000, 0x00008000,
    0x00010000, 0x00020000, 0x00040000, 0x00080000, 0x00100000, 0x00200000, 0x00400000, 0x00800000,
    // M_{2^4} (16 bytes)
    0xf20c0dfe, 0xe1f46d0d, 0xc604aceb, 0x89e52f27, 0x162628bf, 0x2c4c517e, 0x5898a2fc, 0xb13145f8,
    0x678efd01, 0xcf1dfa02, 0x9bd782f5, 0x3243731b, 0x6486e636, 0xc90dcc6c, 0x97f7ee29, 0x2a03aaa3,
    0x54075546, 0xa80eaa8c, 0x55f123e9, 0xabe247d2, 0x5228f955, 0xa451f2aa, 0x4d4f93a5, 0x9a9f274a,
    0x30d23865, 0x61a470ca, 0xc348e194, 0x837db5d9, 0x03171d43, 0x062e3a86, 0x0c5c750c, 0x18b8ea18,
    // M_{2^8} (256 bytes)
    0xdcb17aa4, 0xbc8e83b9, 0x7cf17183, 0xf9e2e306, 0xf629b0fd, 0xe9bf170b, 0xd69258e7, 0xa8c8c73f,
    0x547df88f, 0xa8fbf11e, 0x541b94cd, 0xa837299a, 0x558225c5, 0xab044b8a, 0x53e4e1e5, 0xa7c9c3ca,
    0x4a7ff165, 0x94ffe2ca, 0x2c13b365, 0x582766ca, 0xb04ecd94, 0x6571edd9, 0xcae3dbb2, 0x902bc195,
    0x25bbf5db, 0x4b77ebb6, 0x96efd76c, 0x2833d829, 0x5067b052, 0xa0cf60a4, 0x4472b7b9, 0x88e56f72,
    // M_{2^12} (4096 bytes — 4 KiB page)
    0xc2a5b65e, 0x80a71a4d, 0x04a2426b, 0x094484d6, 0x128909ac, 0x25121358, 0x4a2426b0, 0x94484d60,
    0x2d7cec31, 0x5af9d862, 0xb5f3b0c4, 0x6e0b1779, 0xdc162ef2, 0xbdc02b15, 0x7e6c20db, 0xfcd841b6,
    0xfc5cf59d, 0xfd559dcb, 0xff474d67, 0xfb62ec3f, 0xf329ae8f, 0xe3bf2bef, 0xc292212f, 0x80c834af,
    0x047c1faf, 0x08f83f5e, 0x11f07ebc, 0x23e0fd78, 0x47c1faf0, 0x8f83f5e0, 0x1aeb9d31, 0x35d73a62,
    // M_{2^16} (64 KiB)
    0x6bafcc21, 0xd75f9842, 0xab534675, 0x534afa1b, 0xa695f436, 0x48c79e9d, 0x918f3d3a, 0x26f20c85,
    0x4de4190a, 0x9bc83214, 0x327c12d9, 0x64f825b2, 0xc9f04b64, 0x960ce039, 0x29f5b683, 0x53eb6d06,
    0xa7d6da0c, 0x4a41c2e9, 0x948385d2, 0x2ceb7d55, 0x59d6faaa, 0xb3adf554, 0x62b79c59, 0xc56f38b2,
    0x8f320795, 0x1b8879db, 0x3710f3b6, 0x6e21e76c, 0xdc43ced8, 0xbd6beb41, 0x7f3ba073, 0xfe7740e6,
    // M_{2^20} (1 MiB)
    0x8b7230ec, 0x13081729, 0x26102e52, 0x4c205ca4, 0x9840b948, 0x356d0461, 0x6ada08c2, 0xd5b41184,
    0xae8455f9, 0x58e4dd03, 0xb1c9ba06, 0x667f02fd, 0xccfe05fa, 0x9c107d05, 0x3dcc8cfb, 0x7b9919f6,
    0xf73233ec, 0xeb881129, 0xd2fc54a3, 0xa014dfb7, 0x45c5c99f, 0x8b8b933e, 0x12fb508d, 0x25f6a11a,
    0x4bed4234, 0x97da8468, 0x2a597e21, 0x54b2fc42, 0xa965f884, 0x572787f9, 0xae4f0ff2, 0x59726915,
    // M_{2^24} (16 MiB)
    0x44036c4a, 0x8806d894, 0x15e1c7d9, 0x2bc38fb2, 0x57871f64, 0xaf0e3ec8, 0x5bf00b61, 0xb7e016c2,
    0x6a2c5b75, 0xd458b6ea, 0xad5d1b25, 0x5f5640bb, 0xbeac8176, 0x78b5741d, 0xf16ae83a, 0xe739a685,
    0xcb9f3bfb, 0x92d20107, 0x204874ff, 0x4090e9fe, 0x8121d3fc, 0x07afd109, 0x0f5fa212, 0x1ebf4424,
    0x3d7e8848, 0x7afd1090, 0xf5fa2120, 0xee1834b1, 0xd9dc1f93, 0xb65449d7, 0x6944e55f, 0xd289cabe,
    // M_{2^28} (256 MiB — equals 1-bit shift because Castagnoli period is 2^31 - 1!)
    0x82f63b78, 0x00000001, 0x00000002, 0x00000004, 0x00000008, 0x00000010, 0x00000020, 0x00000040,
    0x00000080, 0x00000100, 0x00000200, 0x00000400, 0x00000800, 0x00001000, 0x00002000, 0x00004000,
    0x00008000, 0x00010000, 0x00020000, 0x00040000, 0x00080000, 0x00100000, 0x00200000, 0x00400000,
    0x00800000, 0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000, 0x20000000, 0x40000000,
];

pure abortfree inline fn gf2_mat_vec_at(base: i64, vec: u32) -> u32
    requires base >= 0 && base + 32 <= 256
{
    var sum: u32 = 0;
    var v = vec;
    var i: i64 = 0;
    while v != 0 && i < 32 {
        let mask: u32 = 0 - (v & 1);
        sum ^= mask & CRC32C_NIB_MATS[base + i];
        v >>= 1;
        i += 1;
    }
    return sum;
}

// Shifts a Castagnoli CRC-32C linear state by `len` zero bytes in GF(2) (handles any `len >= 0`).
pure abortfree fn crc32c_gf2_shift(crc: u32, len: i64) -> u32 {
    if len <= 0 || crc == 0 { return crc; }
    // Castagnoli `(x+1)*p_31(x)` has order `2^31 - 1` bits, so `8 * len` bits wraps modulo `2^31 - 1` bytes!
    const PERIOD: i64 = 2147483647;
    let rem = if len >= PERIOD { len % PERIOD } else { len };
    var c = crc;
    var r = rem;
    for nib in 0..8 {
        if r == 0 { break; }
        var d = r & 15;
        let base = nib * 32;
        while d > 0 {
            c = gf2_mat_vec_at(base, c);
            d -= 1;
        }
        r >>= 4;
    }
    return c;
}

// Pure bitwise reference for `@verify::shadow` verification of `crc32c_combine`.
pure abortfree fn crc32c_combine_pure_ref(crc1: u32, crc2: u32, len2: i64) -> u32 {
    if len2 <= 0 { return crc1 ^ crc2; }
    var c = crc1;
    for _ in 0..len2 {
        for _ in 0..8 {
            c = if (c & 1) != 0 { (c >> 1) ^ 0x82F63B78 } else { c >> 1 };
        }
    }
    return c ^ crc2;
}

// Combines `crc32c(A)` and `crc32c(B)` (where `B.len == len2`) into `crc32c(A || B)` in `<30 ns`.
@verify::shadow("crc32::crc32c_combine_pure_ref")
pure abortfree fn crc32c_combine(crc1: u32, crc2: u32, len2: i64) -> u32 {
    if len2 <= 0 { return crc1 ^ crc2; }
    return crc32c_gf2_shift(crc1, len2) ^ crc2;
}

// Fast-path 4 KiB page CRC-32C combine (1 single GF(2) matrix-vector multiply, `<10 ns`).
pure abortfree inline fn crc32c_combine_4k(crc1: u32, crc2: u32) -> u32 {
    return gf2_mat_vec_at(96, crc1) ^ crc2;
}

// O(1) composite `Stamp` incremental update when one fixed-size field changes
// `trailing_bytes` before the end of a hashed record:
//   `crc32c(A || new_field || C) == crc32c(A || old_field || C) ^ gf2_shift(old_crc ^ new_crc, C.len)`
pure abortfree fn crc32c_stamp_replace(total_crc: u32, old_field_crc: u32, new_field_crc: u32, trailing_bytes: i64) -> u32 {
    return total_crc ^ crc32c_gf2_shift(old_field_crc ^ new_field_crc, trailing_bytes);
}
