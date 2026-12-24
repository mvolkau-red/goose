// Hardware-accelerated IEEE 802.3 CRC-32 (`0xEDB88320`, 4-way PCLMULQDQ / ARM64 / slice-by-4),
// Castagnoli CRC-32C (`0x82F63B78`), and Adler-32 checksums.
namespace crc32;

import std;

// Pure bitwise IEEE 802.3 CRC-32 (`0xEDB88320`) reference specification for `@verify::shadow`.
pure fn ieee_pure_ref(init_crc: u32, data: const u8[:]) -> u32 {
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
pure fn update(init_crc: u32, data: const u8[:]) -> u32 { crc32_ieee(data, init_crc) }

pure fn checksum(data: const u8[:]) -> u32 { update(0, data) }

// Pure bitwise Castagnoli CRC-32C (`0x82F63B78`) reference specification for `@verify::shadow`.
pure fn crc32c_pure_ref(init_crc: u32, data: const u8[:]) -> u32 {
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
pure fn crc32c_update(init_crc: u32, data: const u8[:]) -> u32 { crc32c(data, init_crc) }
pure fn crc32c_checksum(data: const u8[:]) -> u32 { crc32c_update(0, data) }

// RFC 1950 Adler-32 (pass `1` initially), SIMD-accelerated via 8-lane weighted sums.
pure fn adler32_update(init: u32, data: const u8[:]) -> u32 {
    var a: u32 = init & 65535;
    var b: u32 = (init >> 16) & 65535;
    var i: i64 = 0;
    let n = data.len;
    while i < n {
        // Max 2776 bytes per chunk (= 347 * 8) keeps weighted sum <= 983M < 2^31 (0 u32 overflow).
        let rem = n - i;
        let chunk = if rem > 2776 { 2776 } else { rem };
        let iters = chunk >> 3;
        if iters >= 4 {
            let vbytes = iters << 3;
            let base = i;
            var acc_a: u32[8] = [0; 8];
            var acc_b: u32[8] = [0; 8];
            simd for lane in 0..8 {
                var la: u32 = 0;
                var lb: u32 = 0;
                var w: u32 = (vbytes - lane) as! u32;
                var t: i64 = 0;
                while t < iters {
                    let x: u32 = data[base + (t << 3) + lane];
                    la += x;
                    lb += x * w;
                    w -= 8;
                    t += 1;
                }
                acc_a[lane] = la;
                acc_b[lane] = lb;
            }
            var sa: u32 = 0;
            var sb: u32 = 0;
            for l in 0..8 {
                sa += acc_a[l];
                sb += acc_b[l];
            }
            b = (b + a * (vbytes as! u32) + sb) % 65521;
            a = (a + sa) % 65521;
            i += vbytes;
        }
        let end = min(n, i + (chunk - (if iters >= 4 { iters << 3 } else { 0 })));
        while i < end {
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
