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

pure fn adler32(data: const u8[:]) -> u32 { adler32_update(1, data) }
