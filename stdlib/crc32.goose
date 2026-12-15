// Slice-by-8 IEEE 802.3 CRC-32 (`0xEDB88320`) and Adler-32 checksums.
namespace crc32;

import std;

pure fn build_tables() -> u32[2048] {
    var tbl: u32[2048] = [0; 2048];
    for i in 0..256 {
        var c = i as! u32;
        for _ in 0..8 {
            c = if (c & 1) != 0 { (c >> 1) ^ 0xEDB88320 } else { c >> 1 };
        }
        tbl[i] = c;
    }
    for t in 1..8 {
        let base = t * 256;
        let prev = (t - 1) * 256;
        for i in 0..256 {
            let v = tbl[prev + i];
            tbl[base + i] = tbl[(v & 255) as i64] ^ (v >> 8);
        }
    }
    return tbl;
}

let CRC_TBL: u32[2048] = crc32::build_tables();

// Updates a running IEEE CRC-32 checksum (pass `0` initially) using slice-by-8 SWAR.
pure fn update(init_crc: u32, data: const u8[:]) -> u32 {
    var crc = ~init_crc;
    var i: i64 = 0;
    while i + 8 <= data.len {
        let lo = (load_le32(data, i) as! u32) ^ crc;
        let hi = load_le32(data, i + 4) as! u32;
        crc = CRC_TBL[1792 + ((lo & 255) as i64)]
            ^ CRC_TBL[1536 + (((lo >> 8) & 255) as i64)]
            ^ CRC_TBL[1280 + (((lo >> 16) & 255) as i64)]
            ^ CRC_TBL[1024 + (((lo >> 24) & 255) as i64)]
            ^ CRC_TBL[768 + ((hi & 255) as i64)]
            ^ CRC_TBL[512 + (((hi >> 8) & 255) as i64)]
            ^ CRC_TBL[256 + (((hi >> 16) & 255) as i64)]
            ^ CRC_TBL[((hi >> 24) & 255) as i64];
        i += 8;
    }
    while i < data.len {
        crc = CRC_TBL[((crc ^ data[i]) & 255) as i64] ^ (crc >> 8);
        i += 1;
    }
    return ~crc;
}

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

// RFC 1950 Adler-32 (pass `1` initially).
pure fn adler32_update(init: u32, data: const u8[:]) -> u32 {
    var a: u32 = init & 65535;
    var b: u32 = (init >> 16) & 65535;
    var i: i64 = 0;
    while i < data.len {
        let chunk = min(data.len - i, 5552);
        let end = i + chunk;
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
