// Apache Parquet v1/v2 Zero-ETL Reader & Writer for GforkColumns (Phase 35 / Phase 43A).
// Implements exact PAR1 framing, Thrift TCompactProtocol (with full unknown-field skip),
// multi-page DataPage V1 + V2 & DictionaryPageHeader (numeric + Str dicts + PLAIN fallback),
// `>2048`-row morseling, UNCOMPRESSED / SNAPPY / GZIP / LZ4 / LZ4_RAW / ZSTD codecs,
// nullable def_levels (max_def=1), ColumnMetaData Statistics, zero-copy `bytes_of` bulk writes,
// zero-copy `mmap_open_shared` file opener, and generic `<C>` S3 projected range reader!
import std;
import os;
import binary;
import compress_core;
import zstd;
import gzip;
import lz4;
import gfork_columns;
import sort_simd;

namespace parquet;

const CT_BOOL_TRUE:  u8 = 1;
const CT_BOOL_FALSE: u8 = 2;
const CT_I8:         u8 = 3;
const CT_I16:        u8 = 4;
const CT_I32:        u8 = 5;
const CT_I64:        u8 = 6;
const CT_DOUBLE:     u8 = 7;
const CT_BINARY:     u8 = 8;
const CT_LIST:       u8 = 9;
const CT_SET:        u8 = 10;
const CT_MAP:        u8 = 11;
const CT_STRUCT:     u8 = 12;

const PT_BOOLEAN:    i32 = 0;
const PT_INT32:      i32 = 1;
const PT_INT64:      i32 = 2;
const PT_FLOAT:      i32 = 4;
const PT_DOUBLE:     i32 = 5;
const PT_BYTE_ARRAY: i32 = 6;
const PT_FLBA:       i32 = 7;

const CONV_NONE:             i32 = -1;
const CONV_UTF8:             i32 = 0;
const CONV_DECIMAL:          i32 = 5;
const CONV_DATE:             i32 = 6;
const CONV_TIMESTAMP_MILLIS: i32 = 9;
const CONV_TIMESTAMP_MICROS: i32 = 10;
const CONV_UINT_8:           i32 = 11;
const CONV_UINT_16:          i32 = 12;
const CONV_UINT_32:          i32 = 13;
const CONV_UINT_64:          i32 = 14;
const CONV_INT_8:            i32 = 15;
const CONV_INT_16:           i32 = 16;

const ENC_PLAIN:             i32 = 0;
const ENC_PLAIN_DICTIONARY:  i32 = 2;
const ENC_RLE:               i32 = 3;
const ENC_RLE_DICTIONARY:    i32 = 8;
const ENC_BYTE_STREAM_SPLIT: i32 = 9;
const CODEC_UNCOMPRESSED:   i32 = 0;
const CODEC_SNAPPY:         i32 = 1;
const CODEC_GZIP:           i32 = 2;
const CODEC_LZ4:            i32 = 5;
const CODEC_ZSTD:           i32 = 6;
const CODEC_LZ4_RAW:        i32 = 7;
const PAGE_DATA_V1:         i32 = 0;
const PAGE_DICTIONARY:      i32 = 2;
const PAGE_DATA_V2:         i32 = 3;
const REP_REQUIRED:         i32 = 0;
const REP_OPTIONAL:         i32 = 1;
const MAX_PAGE_UNCOMP:      i64 = 67108864; // 64 MiB untrusted page decompression cap
const MAX_STREAM_CHUNK_VALS: i64 = 67108864; // 64M values untrusted OOM cap

pure fn zz_encode(v: i64) -> u64 { return ((v as! u64) << 1) ^ ((v >> 63) as! u64); }
pure fn zz_decode(u: u64) -> i64 { return ((u >> 1) as! i64) ^ -((u & 1) as! i64); }

inline fn tc_field_hdr(out: u8[>..]&, last_id: i64&, id: i64, ctype: u8) {
    let delta = id - last_id;
    if delta > 0 && delta <= 15 {
        out.push(((delta as! u8) << 4) | (ctype & 0x0F));
    } else {
        out.push(ctype & 0x0F);
        gfork_columns::put_uleb128(out, zz_encode(id));
    }
    last_id = id;
}
inline fn tc_i32(out: u8[>..]&, last_id: i64&, id: i64, v: i32) {
    tc_field_hdr(out, last_id, id, CT_I32);
    gfork_columns::put_uleb128(out, zz_encode(v));
}
inline fn tc_i64(out: u8[>..]&, last_id: i64&, id: i64, v: i64) {
    tc_field_hdr(out, last_id, id, CT_I64);
    gfork_columns::put_uleb128(out, zz_encode(v));
}
inline fn tc_bool(out: u8[>..]&, last_id: i64&, id: i64, v: bool) {
    tc_field_hdr(out, last_id, id, if v { CT_BOOL_TRUE } else { CT_BOOL_FALSE });
}
inline fn tc_bin(out: u8[>..]&, last_id: i64&, id: i64, s: const u8[:]) {
    tc_field_hdr(out, last_id, id, CT_BINARY);
    gfork_columns::put_uleb128(out, s.len as! u64);
    out.append(s);
}
inline fn tc_list_hdr(out: u8[>..]&, last_id: i64&, id: i64, elem_type: u8, n: i64) {
    tc_field_hdr(out, last_id, id, CT_LIST);
    if n < 15 {
        out.push(((n as! u8) << 4) | (elem_type & 0x0F));
    } else {
        out.push(0xF0 | (elem_type & 0x0F));
        gfork_columns::put_uleb128(out, n as! u64);
    }
}

inline fn tc_read_field(buf: const u8[:], pos: i64&, last_id: i64&) -> i64, u8, bool {
    if pos >= buf.len { return 0, 0, false; }
    let b = buf[pos];
    pos += 1;
    if b == 0 { return 0, 0, true; }
    let ftype = b & 0x0F;
    let delta = (b >> 4) as i64;
    if delta != 0 {
        last_id += delta;
    } else {
        let u, ok = gfork_columns::read_uleb128(buf, pos);
        if !ok { return 0, 0, false; }
        last_id = zz_decode(u);
    }
    return last_id, ftype, true;
}
inline fn tc_read_i64(buf: const u8[:], pos: i64&) -> i64, bool {
    let u, ok = gfork_columns::read_uleb128(buf, pos);
    if !ok { return 0, false; }
    return zz_decode(u), true;
}
inline fn tc_read_bin(buf: const u8[:], pos: i64&) -> const u8[:], bool {
    let n_u, ok = gfork_columns::read_uleb128(buf, pos);
    if !ok { return "", false; }
    let n = n_u as! i64;
    if n < 0 || n > buf.len - pos { return "", false; }
    let s = buf[pos..pos + n];
    pos += n;
    return s, true;
}
inline fn tc_read_list_hdr(buf: const u8[:], pos: i64&) -> u8, i64, bool {
    if pos >= buf.len { return 0, 0, false; }
    let b = buf[pos];
    pos += 1;
    let etype = b & 0x0F;
    let hi = (b >> 4) as i64;
    if hi < 15 { return etype, hi, true; }
    let n_u, ok = gfork_columns::read_uleb128(buf, pos);
    if !ok { return 0, 0, false; }
    return etype, n_u as! i64, true;
}

recursive fn tc_skip(buf: const u8[:], pos: i64&, ftype: u8, depth: i64 = 0) -> bool {
    if depth > 32 { return false; }
    if ftype == CT_BOOL_TRUE || ftype == CT_BOOL_FALSE { return true; }
    if ftype == CT_I8 { if pos >= buf.len { return false; } pos += 1; return true; }
    if ftype == CT_I16 || ftype == CT_I32 || ftype == CT_I64 {
        let _, ok = gfork_columns::read_uleb128(buf, pos);
        return ok;
    }
    if ftype == CT_DOUBLE { if 8 > buf.len - pos { return false; } pos += 8; return true; }
    if ftype == CT_BINARY { let _, ok = tc_read_bin(buf, pos); return ok; }
    if ftype == CT_LIST || ftype == CT_SET {
        let et, n, ok = tc_read_list_hdr(buf, pos);
        if !ok || n < 0 || n > buf.len - pos { return false; }
        if et == CT_BOOL_TRUE || et == CT_BOOL_FALSE { pos += n; return true; }
        for _ in 0..n { if !tc_skip(buf, pos, et, depth + 1) { return false; } }
        return true;
    }
    if ftype == CT_MAP {
        let sz_u, ok = gfork_columns::read_uleb128(buf, pos);
        if !ok { return false; }
        let sz = sz_u as! i64;
        if sz < 0 { return false; }
        if sz == 0 { return true; }
        if pos >= buf.len { return false; }
        let kv = buf[pos];
        pos += 1;
        if sz > (buf.len - pos) / 2 { return false; }
        let kt = kv >> 4;
        let vt = kv & 0x0F;
        for _ in 0..sz {
            if kt == CT_BOOL_TRUE || kt == CT_BOOL_FALSE {
                if pos >= buf.len { return false; }
                pos += 1;
            } else if !tc_skip(buf, pos, kt, depth + 1) { return false; }
            if vt == CT_BOOL_TRUE || vt == CT_BOOL_FALSE {
                if pos >= buf.len { return false; }
                pos += 1;
            } else if !tc_skip(buf, pos, vt, depth + 1) { return false; }
        }
        return true;
    }
    if ftype == CT_STRUCT {
        var lid: i64 = 0;
        loop {
            let _, ft, ok = tc_read_field(buf, pos, lid);
            if !ok { return false; }
            if ft == 0 { return true; }
            if !tc_skip(buf, pos, ft, depth + 1) { return false; }
        }
    }
    return false;
}

fn col_type_to_parquet(t: gfork_columns::ColType) -> i32, i32, i32 {
    match t {
        .Bool   => { return PT_BOOLEAN, CONV_NONE, 0; },
        .I32    => { return PT_INT32, CONV_NONE, 0; },
        .U32    => { return PT_INT32, CONV_UINT_32, 0; },
        .I64    => { return PT_INT64, CONV_NONE, 0; },
        .U64    => { return PT_INT64, CONV_UINT_64, 0; },
        .F32    => { return PT_FLOAT, CONV_NONE, 0; },
        .F64    => { return PT_DOUBLE, CONV_NONE, 0; },
        .Str    => { return PT_BYTE_ARRAY, CONV_UTF8, 0; },
        .Jsonb  => { return PT_BYTE_ARRAY, CONV_NONE, 0; },
        .Dec128 => { return PT_FLBA, CONV_NONE, 16; },
    }
    return PT_INT64, CONV_NONE, 0;
}

fn parquet_to_col_type(pt: i32, conv: i32, tlen: i32) -> gfork_columns::ColType, bool {
    if pt == PT_BOOLEAN { return gfork_columns::ColType.Bool, true; }
    if pt == PT_INT32 {
        if conv == CONV_UINT_8 || conv == CONV_UINT_16 || conv == CONV_UINT_32 {
            return gfork_columns::ColType.U32, true;
        }
        return gfork_columns::ColType.I32, true;
    }
    if pt == PT_INT64 {
        return if conv == CONV_UINT_64 { gfork_columns::ColType.U64 } else { gfork_columns::ColType.I64 }, true;
    }
    if pt == PT_FLOAT { return gfork_columns::ColType.F32, true; }
    if pt == PT_DOUBLE { return gfork_columns::ColType.F64, true; }
    if pt == PT_BYTE_ARRAY { return gfork_columns::ColType.Str, true; }
    if pt == PT_FLBA && tlen >= 1 && tlen <= 16 { return gfork_columns::ColType.Dec128, true; }
    return gfork_columns::ColType.I64, false;
}

// Pure-Goose Snappy block decompressor (Parquet default codec `CODEC_SNAPPY = 1`).
fn snappy_decompress(src: const u8[:], out: u8[>..]&, max_out: i64) -> bool {
    let start = out.len;
    if max_out < 0 || src.len == 0 { return false; }
    var ip: i64 = 0;
    let ulen_u, ok_u = gfork_columns::read_uleb128(src, ip);
    if !ok_u { return false; }
    let ulen = ulen_u as! i64;
    if ulen < 0 || ulen > max_out { return false; }
    if ulen == 0 { return ip == src.len; }
    out.resize(start + ulen + 16, 0);
    var op = start;
    let end_op = start + ulen;
    while ip < src.len {
        let tag = src[ip];
        ip += 1;
        let ttype = tag & 3;
        if ttype == 0 {
            let l = (tag >> 2) as i64;
            var lit_len: i64 = 0;
            if l < 60 {
                lit_len = l + 1;
            } else {
                let nb = l - 59;
                if nb > src.len - ip { out.resize(start, 0); return false; }
                var v: i64 = 0;
                for k in 0..nb { v |= (src[ip + k] as i64) << ((k * 8) as! u64); }
                ip += nb;
                lit_len = v + 1;
            }
            if lit_len <= 0 || lit_len > src.len - ip || lit_len > end_op - op {
                out.resize(start, 0);
                return false;
            }
            if lit_len <= 16 && ip + 16 <= src.len {
                // Fast inline `<= 16 B` literal copy (`out` has +16 B tail slack!).
                binary::put_u64le(out[..], op, binary::u64le(src, ip));
                if lit_len > 8 {
                    binary::put_u64le(out[..], op + 8, binary::u64le(src, ip + 8));
                }
            } else {
                out[op..op + lit_len].copy_from(src[ip..ip + lit_len]);
            }
            ip += lit_len;
            op += lit_len;
        } else {
            var mlen: i64 = 0;
            var off: i64 = 0;
            if ttype == 1 {
                if ip >= src.len { out.resize(start, 0); return false; }
                mlen = (((tag >> 2) & 7) as i64) + 4;
                off = (((tag & 0xE0) as i64) << 3) | src[ip];
                ip += 1;
            } else if ttype == 2 {
                if 2 > src.len - ip { out.resize(start, 0); return false; }
                mlen = ((tag >> 2) as i64) + 1;
                off = binary::u16le(src, ip);
                ip += 2;
            } else {
                if 4 > src.len - ip { out.resize(start, 0); return false; }
                mlen = ((tag >> 2) as i64) + 1;
                off = binary::u32le(src, ip);
                ip += 4;
            }
            if off <= 0 || off > (op - start) || mlen > end_op - op {
                out.resize(start, 0);
                return false;
            }
            compress_core::wildcopy16(out[..], op, op - off, mlen);
            op += mlen;
        }
    }
    if op != end_op { out.resize(start, 0); return false; }
    out.resize(op, 0);
    return true;
}

// Hadoop LZ4 block stream decompressor (legacy Parquet `CODEC_LZ4 = 5` non-frame format).
fn hadoop_lz4_decompress(raw: const u8[:], out: u8[>..]&, max_out: i64) -> bool {
    let start = out.len;
    var pos: i64 = 0;
    var total: i64 = 0;
    while pos < raw.len {
        if 4 > raw.len - pos { out.resize(start, 0); return false; }
        let blk_uncomp = binary::u32be(raw, pos) as i64;
        pos += 4;
        if blk_uncomp < 0 || blk_uncomp > max_out - total { out.resize(start, 0); return false; }
        var blk_got: i64 = 0;
        while blk_got < blk_uncomp {
            if 4 > raw.len - pos { out.resize(start, 0); return false; }
            let sub_comp = binary::u32be(raw, pos) as i64;
            pos += 4;
            if sub_comp < 0 || sub_comp > raw.len - pos { out.resize(start, 0); return false; }
            let before = out.len;
            if !lz4::decompress_block(raw[pos..pos + sub_comp], out, blk_uncomp - blk_got) {
                out.resize(start, 0);
                return false;
            }
            pos += sub_comp;
            blk_got += out.len - before;
        }
        total += blk_got;
    }
    return true;
}

fn decompress_page_payload(raw: const u8[:], codec: i32, uncomp_len: i64, out: u8[>..]&) -> bool {
    out.clear();
    if uncomp_len < 0 || uncomp_len > MAX_PAGE_UNCOMP { return false; }
    if codec == CODEC_UNCOMPRESSED {
        if raw.len != uncomp_len { return false; }
        out.append(raw);
        return true;
    }
    if raw.len == 0 && uncomp_len == 0 { return true; }
    if codec == CODEC_ZSTD {
        if !zstd::decompress(raw, out, uncomp_len) { return false; }
        return out.len == uncomp_len;
    }
    if codec == CODEC_SNAPPY {
        if !snappy_decompress(raw, out, uncomp_len) { return false; }
        return out.len == uncomp_len;
    }
    if codec == CODEC_GZIP {
        if !gzip::decompress(raw, out, uncomp_len) { return false; }
        return out.len == uncomp_len;
    }
    if codec == CODEC_LZ4_RAW {
        if !lz4::decompress_block(raw, out, uncomp_len) { return false; }
        return out.len == uncomp_len;
    }
    if codec == CODEC_LZ4 {
        // Sniff standard LZ4 Frame magic `0x184D2204` vs Hadoop LZ4 framing (Parquet `LZ4=5` compat).
        if raw.len >= 4 && binary::u32le(raw, 0) == 0x184D2204 {
            if !lz4::decompress_frame(raw, out, uncomp_len) { return false; }
            return out.len == uncomp_len;
        }
        if !hadoop_lz4_decompress(raw, out, uncomp_len) { return false; }
        return out.len == uncomp_len;
    }
    return false;
}

// Plain fixed-size struct (0 heap fields) for flat `[rg_i * ncols + ci]` metadata table.
struct WrittenColMeta {
    pt:             i32   = 0,
    codec:          i32   = 0,
    enc:            i32   = 0,
    has_dict:       bool  = false,
    num_values:     i64   = 0,
    uncomp_size:    i64   = 0,
    comp_size:      i64   = 0,
    dict_page_off:  i64   = 0,
    data_page_off:  i64   = 0,
    null_count:     i64   = 0,
    minmax_len:     i64   = 0,
    min_bytes:      u8[8] = [0; 8],
    max_bytes:      u8[8] = [0; 8],
    has_var_stats:  bool  = false,
    min_off:        i64   = 0,
    min_len:        i64   = 0,
    max_off:        i64   = 0,
    max_len:        i64   = 0,
}

fn encode_chunk_str_stats(tbl: const gfork_columns::Table&, cm: const gfork_columns::ChunkMeta&,
                          m: WrittenColMeta&, stat_pool: u8[>..]&, s_scratch: u8[>..]&) {
    if cm.col_type != gfork_columns::ColType.Str || cm.zone.non_null_count == 0 { return; }
    var have = false;
    var lo_buf: u8[>..] = [];
    var hi_buf: u8[>..] = [];
    for r in 0..cm.len {
        if !gfork_columns::chunk_is_valid(tbl, cm, r) { continue; }
        let sv = gfork_columns::str_get_scratch(tbl, cm, r, s_scratch);
        if !have {
            lo_buf.append(sv);
            hi_buf.append(sv);
            have = true;
        } else {
            if compare(sv, lo_buf[..]) < 0 { lo_buf.clear(); lo_buf.append(sv); }
            if compare(sv, hi_buf[..]) > 0 { hi_buf.clear(); hi_buf.append(sv); }
        }
    }
    if have {
        m.has_var_stats = true;
        m.min_off = stat_pool.len;
        m.min_len = lo_buf.len;
        stat_pool.append(lo_buf[..]);
        m.max_off = stat_pool.len;
        m.max_len = hi_buf.len;
        stat_pool.append(hi_buf[..]);
    }
}

fn encode_chunk_stats(cm: const gfork_columns::ChunkMeta&, m: WrittenColMeta&) {
    m.null_count = cm.zone.null_count;
    if cm.zone.non_null_count == 0 || cm.zone.has_nan { return; }
    match cm.col_type {
        .I32 => {
            binary::put_u32le(m.min_bytes[..], 0, (cm.zone.min_u64 as! u32) ^ 0x80000000);
            binary::put_u32le(m.max_bytes[..], 0, (cm.zone.max_u64 as! u32) ^ 0x80000000);
            m.minmax_len = 4;
        },
        .U32 => {
            binary::put_u32le(m.min_bytes[..], 0, cm.zone.min_u64 as! u32);
            binary::put_u32le(m.max_bytes[..], 0, cm.zone.max_u64 as! u32);
            m.minmax_len = 4;
        },
        .I64 => {
            binary::put_u64le(m.min_bytes[..], 0, cm.zone.min_u64 ^ 0x8000000000000000);
            binary::put_u64le(m.max_bytes[..], 0, cm.zone.max_u64 ^ 0x8000000000000000);
            m.minmax_len = 8;
        },
        .U64 => {
            binary::put_u64le(m.min_bytes[..], 0, cm.zone.min_u64);
            binary::put_u64le(m.max_bytes[..], 0, cm.zone.max_u64);
            m.minmax_len = 8;
        },
        .F32 => {
            var lo_b = binary::bits_of_f32(sortable_u32_to_f32(cm.zone.min_u64 as! u32));
            var hi_b = binary::bits_of_f32(sortable_u32_to_f32(cm.zone.max_u64 as! u32));
            if lo_b == 0 { lo_b = 0x80000000; } // PARQUET-1222: min +0.0 -> -0.0
            if hi_b == 0x80000000 { hi_b = 0; } // PARQUET-1222: max -0.0 -> +0.0
            binary::put_u32le(m.min_bytes[..], 0, lo_b);
            binary::put_u32le(m.max_bytes[..], 0, hi_b);
            m.minmax_len = 4;
        },
        .F64 => {
            var lo_b = binary::bits_of_f64(sortable_u64_to_f64(cm.zone.min_u64));
            var hi_b = binary::bits_of_f64(sortable_u64_to_f64(cm.zone.max_u64));
            if lo_b == 0 { lo_b = 0x8000000000000000; } // PARQUET-1222: min +0.0 -> -0.0
            if hi_b == 0x8000000000000000 { hi_b = 0; } // PARQUET-1222: max -0.0 -> +0.0
            binary::put_u64le(m.min_bytes[..], 0, lo_b);
            binary::put_u64le(m.max_bytes[..], 0, hi_b);
            m.minmax_len = 8;
        },
        _ => {},
    }
}

// Shared fail-closed Parquet `ENC_BYTE_STREAM_SPLIT` encoder/decoder helpers (0 per-page allocs!).
fn maybe_bss_encode(raw_vals: const u8[:], pt: i32, use_zstd: bool, use_bss: bool,
                    bss_vals: u8[>..]&, enc: i32&) -> bool {
    if !use_zstd || !use_bss || raw_vals.len < 32 { return false; }
    if pt == PT_FLOAT {
        bss_vals.resize(raw_vals.len, 0);
        if compress_core::byte_stream_split_4(raw_vals, bss_vals[..]) {
            enc = ENC_BYTE_STREAM_SPLIT;
            return true;
        }
    } else if pt == PT_DOUBLE {
        bss_vals.resize(raw_vals.len, 0);
        if compress_core::byte_stream_split_8(raw_vals, bss_vals[..]) {
            enc = ENC_BYTE_STREAM_SPLIT;
            return true;
        }
    }
    return false;
}

fn bss_unsplit_page(vraw: const u8[:], stride: i64, nn_count: i64, dst: u8[>..]&) -> bool {
    if (stride != 4 && stride != 8) || nn_count < 0 { return false; }
    if (vraw.len % stride) != 0 || (vraw.len / stride) != nn_count { return false; }
    dst.resize(vraw.len, 0);
    return if stride == 4 { compress_core::byte_stream_unsplit_4(vraw, dst[..]) }
           else { compress_core::byte_stream_unsplit_8(vraw, dst[..]) };
}

fn write_dict_page(out: u8[>..]&, tbl: const gfork_columns::Table&,
                   cm: const gfork_columns::ChunkMeta&, use_zstd: bool,
                   zenc: zstd::ZstdEncoder&, raw: u8[>..]&, payload: u8[>..]&) -> i64, i64 {
    raw.clear();
    for d in 0..cm.dict_count {
        let sv = gfork_columns::dict_entry(tbl, cm, d);
        binary::write_u32le(raw, sv.len as! u32);
        raw.append(sv);
    }
    payload.clear();
    if use_zstd && raw.len > 0 { zstd::compress_with_enc(zenc, raw[..], payload); }
    else { payload.append(raw[..]); }
    let hdr_start = out.len;
    var lid: i64 = 0;
    tc_i32(out, lid, 1, PAGE_DICTIONARY);
    tc_i32(out, lid, 2, raw.len as! i32);
    tc_i32(out, lid, 3, payload.len as! i32);
    tc_field_hdr(out, lid, 7, CT_STRUCT);
    var dlid: i64 = 0;
    tc_i32(out, dlid, 1, cm.dict_count as! i32);
    tc_i32(out, dlid, 2, ENC_PLAIN);
    out.push(0);
    out.push(0);
    let hdr_len = out.len - hdr_start;
    out.append(payload[..]);
    return hdr_len + raw.len, hdr_len + payload.len;
}

// Bulk zero-copy or SIMD-compacted numeric column appender for `parquet::write_table`.
fn append_compact_col<T>(raw_vals: u8[>..]&, src: const T[:], valid_words: const u64[:],
                         has_null: bool, valid_off: i64, scratch: T[>..]&) {
    if !has_null || valid_off < 0 {
        raw_vals.append(bytes_of(src));
    } else {
        scratch.resize(src.len, default<T>());
        let nc = sort_simd::compact_by_mask<T>(src, valid_words[valid_off..], scratch[..]);
        raw_vals.append(bytes_of(scratch[..nc]));
    }
}

fn write_table(tbl: const gfork_columns::Table&, use_zstd: bool = true, use_bss: bool = true) -> u8[>..] {
    var out: u8[>..] = [];
    out.append("PAR1");

    let ncols = tbl.schema.len;
    let nrg = tbl.rg_rows.len;
    var col_opt: u8[>..] = [];
    col_opt.resize(ncols, 0);
    for ci in 0..ncols { if tbl.schema[ci].nullable { col_opt[ci] = 1; } }
    for rg_i in 0..nrg {
        for ci in 0..ncols {
            if gfork_columns::chunk_at(tbl, rg_i, ci).has_null { col_opt[ci] = 1; }
        }
    }
    var all_metas: WrittenColMeta[>..] = [];
    // Hoist all scratch buffers + ZstdEncoder outside RG/col loops (10-30x faster bulk writes!).
    var def_bytes: u8[>..] = [];
    var defs: u32[>..] = [];
    var raw_vals: u8[>..] = [];
    var bss_vals: u8[>..] = [];
    var comp_vals: u8[>..] = [];
    var nn_codes: u32[>..] = [];
    var dict_raw: u8[>..] = [];
    var dict_payload: u8[>..] = [];
    var stat_pool: u8[>..] = [];
    var mat_bools: u8[>..] = [];
    var mat_u32s: u32[>..] = [];
    var mat_i64s: i64[>..] = [];
    var mat_f64s: f64[>..] = [];
    var cmp_i32s: i32[>..] = [];
    var cmp_u32s: u32[>..] = [];
    var cmp_i64s: i64[>..] = [];
    var cmp_u64s: u64[>..] = [];
    var cmp_f32s: f32[>..] = [];
    var cmp_f64s: f64[>..] = [];
    var s_scratch: u8[>..] = [];
    var zenc = zstd::ZstdEncoder {};

    for rg_i in 0..nrg {
        let nrows = tbl.rg_rows[rg_i];
        for ci in 0..ncols {
            let spec = tbl.schema[ci];
            let c = gfork_columns::chunk_at(tbl, rg_i, ci);
            let pt, _, _ = col_type_to_parquet(spec.col_type);
            var cm = WrittenColMeta {
                pt: pt,
                codec: if use_zstd { CODEC_ZSTD } else { CODEC_UNCOMPRESSED },
                num_values: nrows,
            };
            encode_chunk_stats(c, cm);
            if spec.col_type == gfork_columns::ColType.Str {
                encode_chunk_str_stats(tbl, c, cm, stat_pool, s_scratch);
            }

            let use_dict = (spec.col_type == gfork_columns::ColType.Str &&
                            (c.codec == gfork_columns::Codec.Dict || c.codec == gfork_columns::Codec.FastLanesDict) &&
                            c.dict_count > 0);
            if use_dict {
                cm.has_dict = true;
                cm.dict_page_off = out.len;
                let du, dc = write_dict_page(out, tbl, c, use_zstd, zenc, dict_raw, dict_payload);
                cm.uncomp_size += du;
                cm.comp_size += dc;
            }
            cm.data_page_off = out.len;

            def_bytes.clear();
            var num_nulls: i64 = 0;
            if col_opt[ci] != 0 {
                defs.resize(nrows, 0);
                if !c.has_null {
                    for r in 0..nrows { defs[r] = 1; }
                } else {
                    for r in 0..nrows {
                        if gfork_columns::chunk_is_valid(tbl, c, r) { defs[r] = 1; }
                        else { defs[r] = 0; num_nulls += 1; }
                    }
                }
                gfork_columns::encode_rle_hybrid(defs[..], 1, def_bytes);
            }
            cm.null_count = num_nulls;

            raw_vals.clear();
            if use_dict {
                cm.enc = ENC_RLE_DICTIONARY;
                nn_codes.clear();
                var max_code: u32 = 0;
                if c.codec == gfork_columns::Codec.FastLanesDict {
                    for r in 0..nrows {
                        if !c.has_null || gfork_columns::chunk_is_valid(tbl, c, r) {
                            let code: u32 = tbl.ts_slab[c.off + r];
                            nn_codes.push(code);
                            if code > max_code { max_code = code; }
                        }
                    }
                } else if !c.has_null || c.valid_off < 0 {
                    nn_codes.append(tbl.u32s[c.off..c.off + nrows]);
                    for code in nn_codes { if code > max_code { max_code = code; } }
                } else {
                    nn_codes.resize(nrows, 0);
                    let nc = sort_simd::compact_by_mask<u32>(tbl.u32s[c.off..c.off + nrows], tbl.valid_words[c.valid_off..], nn_codes[..]);
                    nn_codes.resize(nc, 0);
                    for code in nn_codes { if code > max_code { max_code = code; } }
                }
                let bw = gfork_columns::bit_width_u64(max_code);
                raw_vals.push(bw as! u8);
                gfork_columns::encode_rle_hybrid(nn_codes[..], bw, raw_vals);
            } else {
                cm.enc = ENC_PLAIN;
                match spec.col_type {
                    .Bool => {
                        let ok_b = gfork_columns::chunk_materialize_bools(tbl, c, mat_bools);
                        assert(ok_b);
                        var b_acc: u8 = 0;
                        var b_cnt: u8 = 0;
                        for r in 0..nrows {
                            if gfork_columns::chunk_is_valid(tbl, c, r) {
                                if mat_bools[r] != 0 { b_acc |= (1 as u8) << b_cnt; }
                                b_cnt += 1;
                                if b_cnt == 8 { raw_vals.push(b_acc); b_acc = 0; b_cnt = 0; }
                            }
                        }
                        if b_cnt > 0 { raw_vals.push(b_acc); }
                    },
                    .I32 => {
                        append_compact_col<i32>(raw_vals, tbl.i32s[c.off..c.off + nrows], tbl.valid_words[..], c.has_null, c.valid_off, cmp_i32s);
                    },
                    .U32 => {
                        if c.codec == gfork_columns::Codec.Plain {
                            append_compact_col<u32>(raw_vals, tbl.u32s[c.off..c.off + nrows], tbl.valid_words[..], c.has_null, c.valid_off, cmp_u32s);
                        } else {
                            let ok_u = gfork_columns::chunk_materialize_u32(tbl, c, mat_u32s);
                            assert(ok_u);
                            append_compact_col<u32>(raw_vals, mat_u32s[..nrows], tbl.valid_words[..], c.has_null, c.valid_off, cmp_u32s);
                        }
                    },
                    .I64 => {
                        if c.codec == gfork_columns::Codec.Plain {
                            append_compact_col<i64>(raw_vals, tbl.i64s[c.off..c.off + nrows], tbl.valid_words[..], c.has_null, c.valid_off, cmp_i64s);
                        } else {
                            let ok_i = gfork_columns::chunk_materialize_i64(tbl, c, mat_i64s);
                            assert(ok_i);
                            append_compact_col<i64>(raw_vals, mat_i64s[..nrows], tbl.valid_words[..], c.has_null, c.valid_off, cmp_i64s);
                        }
                    },
                    .U64 => {
                        append_compact_col<u64>(raw_vals, tbl.u64s[c.off..c.off + nrows], tbl.valid_words[..], c.has_null, c.valid_off, cmp_u64s);
                    },
                    .F32 => {
                        append_compact_col<f32>(raw_vals, tbl.f32s[c.off..c.off + nrows], tbl.valid_words[..], c.has_null, c.valid_off, cmp_f32s);
                    },
                    .F64 => {
                        if c.codec == gfork_columns::Codec.Plain {
                            append_compact_col<f64>(raw_vals, tbl.f64s[c.off..c.off + nrows], tbl.valid_words[..], c.has_null, c.valid_off, cmp_f64s);
                        } else {
                            let ok_f = gfork_columns::chunk_materialize_f64(tbl, c, mat_f64s);
                            assert(ok_f);
                            append_compact_col<f64>(raw_vals, mat_f64s[..nrows], tbl.valid_words[..], c.has_null, c.valid_off, cmp_f64s);
                        }
                    },
                    .Str, .Jsonb => {
                        for r in 0..nrows {
                            if gfork_columns::chunk_is_valid(tbl, c, r) {
                                let sv = gfork_columns::str_get_scratch(tbl, c, r, s_scratch);
                                binary::write_u32le(raw_vals, sv.len as! u32);
                                raw_vals.append(sv);
                            }
                        }
                    },
                    .Dec128 => {
                        if !c.has_null {
                            raw_vals.append(bytes_of(tbl.decs[c.off..c.off + nrows]));
                        } else {
                            var tmp16: u8[16] = [0; 16];
                            for r in 0..nrows {
                                if gfork_columns::chunk_is_valid(tbl, c, r) {
                                    u128_to_le_bytes(tmp16[..], 0, tbl.decs[c.off + r]);
                                    raw_vals.append(tmp16[..]);
                                }
                            }
                        }
                    },
                }
            }

            comp_vals.clear();
            let used_bss = !use_dict && maybe_bss_encode(raw_vals[..], pt, use_zstd, use_bss, bss_vals, cm.enc);
            let page_src = if used_bss { bss_vals[..] } else { raw_vals[..] };
            let is_comp = use_zstd && page_src.len > 0;
            if is_comp { zstd::compress_with_enc(zenc, page_src, comp_vals); }
            else { comp_vals.append(page_src); }

            let hdr_start = out.len;
            var lid: i64 = 0;
            tc_i32(out, lid, 1, PAGE_DATA_V2);
            tc_i32(out, lid, 2, (def_bytes.len + raw_vals.len) as! i32);
            tc_i32(out, lid, 3, (def_bytes.len + comp_vals.len) as! i32);
            tc_field_hdr(out, lid, 8, CT_STRUCT);
            var v2lid: i64 = 0;
            tc_i32(out, v2lid, 1, nrows as! i32);
            tc_i32(out, v2lid, 2, num_nulls as! i32);
            tc_i32(out, v2lid, 3, nrows as! i32);
            tc_i32(out, v2lid, 4, cm.enc);
            tc_i32(out, v2lid, 5, def_bytes.len as! i32);
            tc_i32(out, v2lid, 6, 0);
            tc_bool(out, v2lid, 7, is_comp);
            if cm.minmax_len > 0 || cm.has_var_stats {
                tc_field_hdr(out, v2lid, 8, CT_STRUCT);
                var pslid: i64 = 0;
                tc_i64(out, pslid, 3, cm.null_count);
                if cm.has_var_stats {
                    tc_bin(out, pslid, 5, stat_pool[cm.max_off..cm.max_off + cm.max_len]);
                    tc_bin(out, pslid, 6, stat_pool[cm.min_off..cm.min_off + cm.min_len]);
                } else {
                    tc_bin(out, pslid, 5, cm.max_bytes[..cm.minmax_len]);
                    tc_bin(out, pslid, 6, cm.min_bytes[..cm.minmax_len]);
                }
                out.push(0);
            }
            out.push(0);
            out.push(0);
            let hdr_len = out.len - hdr_start;
            out.append(def_bytes[..]);
            out.append(comp_vals[..]);
            cm.uncomp_size += hdr_len + def_bytes.len + raw_vals.len;
            cm.comp_size += hdr_len + def_bytes.len + comp_vals.len;
            all_metas.push(cm);
        }
    }

    let footer_start = out.len;
    var flid: i64 = 0;
    tc_i32(out, flid, 1, 2);
    tc_list_hdr(out, flid, 2, CT_STRUCT, ncols + 1);
    var rlid: i64 = 0;
    tc_bin(out, rlid, 4, "schema");
    tc_i32(out, rlid, 5, ncols as! i32);
    out.push(0);
    for ci in 0..ncols {
        let spec = tbl.schema[ci];
        let pt, conv, tlen = col_type_to_parquet(spec.col_type);
        var slid: i64 = 0;
        tc_i32(out, slid, 1, pt);
        if tlen > 0 { tc_i32(out, slid, 2, tlen); }
        tc_i32(out, slid, 3, if col_opt[ci] != 0 { REP_OPTIONAL } else { REP_REQUIRED });
        tc_bin(out, slid, 4, gfork_columns::col_name(tbl, ci));
        if conv != CONV_NONE { tc_i32(out, slid, 6, conv); }
        out.push(0);
    }
    tc_i64(out, flid, 3, tbl.total_rows);
    tc_list_hdr(out, flid, 4, CT_STRUCT, nrg);
    for rg_i in 0..nrg {
        let nrows = tbl.rg_rows[rg_i];
        var glid: i64 = 0;
        tc_list_hdr(out, glid, 1, CT_STRUCT, ncols);
        var rg_uncomp: i64 = 0;
        for ci in 0..ncols {
            let cm = all_metas[rg_i * ncols + ci];
            rg_uncomp += cm.uncomp_size;
            var clid: i64 = 0;
            let first_off = if cm.has_dict { cm.dict_page_off } else { cm.data_page_off };
            tc_i64(out, clid, 2, first_off);
            tc_field_hdr(out, clid, 3, CT_STRUCT);
            var mlid: i64 = 0;
            tc_i32(out, mlid, 1, cm.pt);
            let nenc = if cm.has_dict { 3 } else { 2 };
            tc_list_hdr(out, mlid, 2, CT_I32, nenc);
            gfork_columns::put_uleb128(out, zz_encode(cm.enc));
            gfork_columns::put_uleb128(out, zz_encode(ENC_RLE));
            if cm.has_dict { gfork_columns::put_uleb128(out, zz_encode(ENC_PLAIN)); }
            tc_list_hdr(out, mlid, 3, CT_BINARY, 1);
            let cname = gfork_columns::col_name(tbl, ci);
            gfork_columns::put_uleb128(out, cname.len as! u64);
            out.append(cname);
            tc_i32(out, mlid, 4, cm.codec);
            tc_i64(out, mlid, 5, cm.num_values);
            tc_i64(out, mlid, 6, cm.uncomp_size);
            tc_i64(out, mlid, 7, cm.comp_size);
            tc_i64(out, mlid, 9, cm.data_page_off);
            if cm.has_dict { tc_i64(out, mlid, 11, cm.dict_page_off); }
            tc_field_hdr(out, mlid, 12, CT_STRUCT);
            var stlid: i64 = 0;
            tc_i64(out, stlid, 3, cm.null_count);
            if cm.has_var_stats {
                tc_bin(out, stlid, 5, stat_pool[cm.max_off..cm.max_off + cm.max_len]);
                tc_bin(out, stlid, 6, stat_pool[cm.min_off..cm.min_off + cm.min_len]);
            } else if cm.minmax_len > 0 {
                tc_bin(out, stlid, 5, cm.max_bytes[..cm.minmax_len]);
                tc_bin(out, stlid, 6, cm.min_bytes[..cm.minmax_len]);
            }
            out.push(0);
            out.push(0);
            out.push(0);
        }
        tc_i64(out, glid, 2, rg_uncomp);
        tc_i64(out, glid, 3, nrows);
        out.push(0);
    }
    tc_bin(out, flid, 6, "gfork-parquet-v2");
    out.push(0);

    let footer_len = out.len - footer_start;
    binary::write_u32le(out, footer_len as! u32);
    out.append("PAR1");
    return out;
}

// Shared Thrift Compact single-row-group Parquet v2 footer emitter for `write_soa` / `write_cols`.
fn write_flat_parquet_footer(out: u8[>..]&, nrows: i64, col_names: const (const u8[:])[:],
                             col_convs: const i32[:], col_tlens: const i32[:],
                             metas: const WrittenColMeta[:]) {
    let ncols = metas.len;
    let footer_start = out.len;
    var flid: i64 = 0;
    tc_i32(out, flid, 1, 2);
    tc_list_hdr(out, flid, 2, CT_STRUCT, ncols + 1);
    var rlid: i64 = 0;
    tc_bin(out, rlid, 4, "schema");
    tc_i32(out, rlid, 5, ncols as! i32);
    out.push(0);
    for ci in 0..ncols {
        var slid: i64 = 0;
        tc_i32(out, slid, 1, metas[ci].pt);
        if col_tlens[ci] > 0 { tc_i32(out, slid, 2, col_tlens[ci]); }
        tc_i32(out, slid, 3, REP_REQUIRED);
        tc_bin(out, slid, 4, col_names[ci]);
        if col_convs[ci] != CONV_NONE { tc_i32(out, slid, 6, col_convs[ci]); }
        out.push(0);
    }
    tc_i64(out, flid, 3, nrows);
    tc_list_hdr(out, flid, 4, CT_STRUCT, 1);
    var glid: i64 = 0;
    tc_list_hdr(out, glid, 1, CT_STRUCT, ncols);
    var rg_uncomp: i64 = 0;
    for ci in 0..ncols {
        let cm = metas[ci];
        rg_uncomp += cm.uncomp_size;
        var clid: i64 = 0;
        tc_i64(out, clid, 2, cm.data_page_off);
        tc_field_hdr(out, clid, 3, CT_STRUCT);
        var mlid: i64 = 0;
        tc_i32(out, mlid, 1, cm.pt);
        tc_list_hdr(out, mlid, 2, CT_I32, 2);
        gfork_columns::put_uleb128(out, zz_encode(cm.enc));
        gfork_columns::put_uleb128(out, zz_encode(ENC_RLE));
        tc_list_hdr(out, mlid, 3, CT_BINARY, 1);
        gfork_columns::put_uleb128(out, col_names[ci].len as! u64);
        out.append(col_names[ci]);
        tc_i32(out, mlid, 4, cm.codec);
        tc_i64(out, mlid, 5, cm.num_values);
        tc_i64(out, mlid, 6, cm.uncomp_size);
        tc_i64(out, mlid, 7, cm.comp_size);
        tc_i64(out, mlid, 9, cm.data_page_off);
        tc_field_hdr(out, mlid, 12, CT_STRUCT);
        var stlid: i64 = 0;
        tc_i64(out, stlid, 3, 0);
        if cm.minmax_len > 0 {
            tc_bin(out, stlid, 5, cm.max_bytes[..cm.minmax_len]);
            tc_bin(out, stlid, 6, cm.min_bytes[..cm.minmax_len]);
        }
        out.push(0);
        out.push(0);
        out.push(0);
    }
    tc_i64(out, glid, 2, rg_uncomp);
    tc_i64(out, glid, 3, nrows);
    out.push(0);
    tc_bin(out, flid, 6, "gfork-parquet-v2");
    out.push(0);
    let footer_len = out.len - footer_start;
    binary::write_u32le(out, footer_len as! u32);
    out.append("PAR1");
}

fn emit_flat_v2_page(out: u8[>..]&, raw_vals: const u8[:], nrows: i64, use_zstd: bool, use_bss: bool,
                     zenc: zstd::ZstdEncoder&, bss_vals: u8[>..]&, comp_vals: u8[>..]&, cm: WrittenColMeta&) {
    cm.data_page_off = out.len;
    comp_vals.clear();
    let used_bss = maybe_bss_encode(raw_vals, cm.pt, use_zstd, use_bss, bss_vals, cm.enc);
    let page_src = if used_bss { bss_vals[..] } else { raw_vals };
    let is_comp = use_zstd && page_src.len > 0;
    if is_comp { zstd::compress_with_enc(zenc, page_src, comp_vals); }
    else { comp_vals.append(page_src); }
    let hdr_start = out.len;
    var lid: i64 = 0;
    tc_i32(out, lid, 1, PAGE_DATA_V2);
    tc_i32(out, lid, 2, page_src.len as! i32);
    tc_i32(out, lid, 3, comp_vals.len as! i32);
    tc_field_hdr(out, lid, 8, CT_STRUCT);
    var v2lid: i64 = 0;
    tc_i32(out, v2lid, 1, nrows as! i32);
    tc_i32(out, v2lid, 2, 0);
    tc_i32(out, v2lid, 3, nrows as! i32);
    tc_i32(out, v2lid, 4, cm.enc);
    tc_i32(out, v2lid, 5, 0);
    tc_i32(out, v2lid, 6, 0);
    tc_bool(out, v2lid, 7, is_comp);
    out.push(0);
    out.push(0);
    let hdr_len = out.len - hdr_start;
    out.append(comp_vals[..]);
    cm.uncomp_size = hdr_len + page_src.len;
    cm.comp_size = hdr_len + comp_vals.len;
}

// Stage 43E (`CP-216`): Zero-copy `const for` Parquet v2 writer directly from a `soa struct`
// (or AoS struct) array with 0 intermediate `gfork_columns::Table`!
fn write_soa<R>(rows: const R[>..]&, use_zstd: bool = true, use_bss: bool = true) -> u8[>..]
    #requires is_struct<R>, "parquet::write_soa requires a struct type" {
    var out: u8[>..] = [];
    out.append("PAR1");
    let nrows = rows.len;
    var col_names: (const u8[:])[>..] = [];
    var col_convs: i32[>..] = [];
    var col_tlens: i32[>..] = [];
    var metas: WrittenColMeta[>..] = [];
    var raw_vals: u8[>..] = [];
    var bss_vals: u8[>..] = [];
    var comp_vals: u8[>..] = [];
    var zenc = zstd::ZstdEncoder {};

    const for <N, A, FTy> in fields<R> {
        raw_vals.clear();
        var pt: i32 = PT_INT64;
        var conv: i32 = CONV_NONE;
        var tlen: i32 = 0;
        var cm = WrittenColMeta {
            pt: PT_INT64,
            codec: if use_zstd { CODEC_ZSTD } else { CODEC_UNCOMPRESSED },
            enc: ENC_PLAIN,
            num_values: nrows,
        };
        const if same<FTy, bool> {
            pt = PT_BOOLEAN;
            var acc: u8 = 0;
            var cnt: u8 = 0;
            for r in 0..nrows {
                if rows[r].A { acc |= (1 as u8) << cnt; }
                cnt += 1;
                if cnt == 8 { raw_vals.push(acc); acc = 0; cnt = 0; }
            }
            if cnt > 0 { raw_vals.push(acc); }
        } else const if same<FTy, i32> {
            pt = PT_INT32;
            var lo: i32 = 2147483647;
            var hi: i32 = -2147483648;
            raw_vals.resize(nrows * 4, 0);
            for r in 0..nrows {
                let v = rows[r].A;
                store_le32(raw_vals[..], r * 4, v as! u32);
                if v < lo { lo = v; }
                if v > hi { hi = v; }
            }
            if nrows > 0 {
                binary::put_u32le(cm.min_bytes[..], 0, lo as! u32);
                binary::put_u32le(cm.max_bytes[..], 0, hi as! u32);
                cm.minmax_len = 4;
            }
        } else const if same<FTy, u32> {
            pt = PT_INT32; conv = CONV_UINT_32;
            var lo: u32 = 4294967295;
            var hi: u32 = 0;
            raw_vals.resize(nrows * 4, 0);
            for r in 0..nrows {
                let v = rows[r].A;
                store_le32(raw_vals[..], r * 4, v);
                if v < lo { lo = v; }
                if v > hi { hi = v; }
            }
            if nrows > 0 {
                binary::put_u32le(cm.min_bytes[..], 0, lo);
                binary::put_u32le(cm.max_bytes[..], 0, hi);
                cm.minmax_len = 4;
            }
        } else const if same<FTy, i64> {
            pt = PT_INT64;
            var lo: i64 = 9223372036854775807;
            var hi: i64 = -9223372036854775807 - 1;
            raw_vals.resize(nrows * 8, 0);
            for r in 0..nrows {
                let v = rows[r].A;
                store_le64(raw_vals[..], r * 8, v as! u64);
                if v < lo { lo = v; }
                if v > hi { hi = v; }
            }
            if nrows > 0 {
                binary::put_u64le(cm.min_bytes[..], 0, lo as! u64);
                binary::put_u64le(cm.max_bytes[..], 0, hi as! u64);
                cm.minmax_len = 8;
            }
        } else const if same<FTy, u64> {
            pt = PT_INT64; conv = CONV_UINT_64;
            var lo: u64 = 0xFFFFFFFFFFFFFFFF;
            var hi: u64 = 0;
            raw_vals.resize(nrows * 8, 0);
            for r in 0..nrows {
                let v = rows[r].A;
                store_le64(raw_vals[..], r * 8, v);
                if v < lo { lo = v; }
                if v > hi { hi = v; }
            }
            if nrows > 0 {
                binary::put_u64le(cm.min_bytes[..], 0, lo);
                binary::put_u64le(cm.max_bytes[..], 0, hi);
                cm.minmax_len = 8;
            }
        } else const if same<FTy, f32> {
            pt = PT_FLOAT;
            raw_vals.resize(nrows * 4, 0);
            for r in 0..nrows { store_le32(raw_vals[..], r * 4, binary::bits_of_f32(rows[r].A)); }
        } else const if same<FTy, f64> {
            pt = PT_DOUBLE;
            raw_vals.resize(nrows * 8, 0);
            for r in 0..nrows { store_le64(raw_vals[..], r * 8, binary::bits_of_f64(rows[r].A)); }
        } else const if same<FTy, U128> {
            pt = PT_FLBA; tlen = 16;
            raw_vals.resize(nrows * 16, 0);
            for r in 0..nrows { u128_to_le_bytes(raw_vals[..], r * 16, rows[r].A); }
        } else const if same<FTy, const u8[:]> {
            pt = PT_BYTE_ARRAY; conv = CONV_UTF8;
            for r in 0..nrows {
                let sv = rows[r].A;
                binary::write_u32le(raw_vals, sv.len as! u32);
                raw_vals.append(sv);
            }
        } else {
            #assert false, "parquet::write_soa<R>: unsupported field type";
        }
        cm.pt = pt;
        emit_flat_v2_page(out, raw_vals[..], nrows, use_zstd, use_bss, zenc, bss_vals, comp_vals, cm);
        col_names.push(N);
        col_convs.push(conv);
        col_tlens.push(tlen);
        metas.push(cm);
    }
    write_flat_parquet_footer(out, nrows, col_names[..], col_convs[..], col_tlens[..], metas[..]);
    return out;
}

// Stage 43E (`CP-216`): Zero-copy `const for` Parquet v2 writer directly from a column-bundle
// struct `S` (each field is a contiguous numeric slice/array `i32[>..]`, `i64[:]`, `f64[>..]`, etc.).
fn write_cols<S>(cols: const S&, use_zstd: bool = true, use_bss: bool = true) -> u8[>..]
    #requires is_struct<S>, "parquet::write_cols requires a struct of column slices/arrays" {
    var out: u8[>..] = [];
    out.append("PAR1");
    var nrows: i64 = -1;
    var col_names: (const u8[:])[>..] = [];
    var col_convs: i32[>..] = [];
    var col_tlens: i32[>..] = [];
    var metas: WrittenColMeta[>..] = [];
    var bss_vals: u8[>..] = [];
    var comp_vals: u8[>..] = [];
    var bool_raw: u8[>..] = [];
    var zenc = zstd::ZstdEncoder {};

    const for <N, A, FTy> in fields<S> {
        let clen = cols.A.len;
        if nrows < 0 { nrows = clen; } else { assert(clen == nrows); }
        var pt: i32 = PT_INT64;
        var conv: i32 = CONV_NONE;
        var tlen: i32 = 0;
        var cm = WrittenColMeta {
            pt: PT_INT64,
            codec: if use_zstd { CODEC_ZSTD } else { CODEC_UNCOMPRESSED },
            enc: ENC_PLAIN,
            num_values: clen,
        };
        const if same<FTy, bool[>..]> || same<FTy, const bool[:]> || same<FTy, bool[:]> {
            pt = PT_BOOLEAN;
            bool_raw.clear();
            var acc: u8 = 0;
            var cnt: u8 = 0;
            for r in 0..clen {
                if cols.A[r] { acc |= (1 as u8) << cnt; }
                cnt += 1;
                if cnt == 8 { bool_raw.push(acc); acc = 0; cnt = 0; }
            }
            if cnt > 0 { bool_raw.push(acc); }
            cm.pt = pt;
            emit_flat_v2_page(out, bool_raw[..], clen, use_zstd, use_bss, zenc, bss_vals, comp_vals, cm);
        } else {
            const if same<FTy, i32[>..]> || same<FTy, const i32[:]> || same<FTy, i32[:]> {
                pt = PT_INT32;
            } else const if same<FTy, u32[>..]> || same<FTy, const u32[:]> || same<FTy, u32[:]> {
                pt = PT_INT32; conv = CONV_UINT_32;
            } else const if same<FTy, i64[>..]> || same<FTy, const i64[:]> || same<FTy, i64[:]> {
                pt = PT_INT64;
            } else const if same<FTy, u64[>..]> || same<FTy, const u64[:]> || same<FTy, u64[:]> {
                pt = PT_INT64; conv = CONV_UINT_64;
            } else const if same<FTy, f32[>..]> || same<FTy, const f32[:]> || same<FTy, f32[:]> {
                pt = PT_FLOAT;
            } else const if same<FTy, f64[>..]> || same<FTy, const f64[:]> || same<FTy, f64[:]> {
                pt = PT_DOUBLE;
            } else const if same<FTy, U128[>..]> || same<FTy, const U128[:]> || same<FTy, U128[:]> {
                pt = PT_FLBA; tlen = 16;
            } else {
                #assert false, "parquet::write_cols<S>: unsupported column type";
            }
            cm.pt = pt;
            emit_flat_v2_page(out, bytes_of(cols.A[..]), clen, use_zstd, use_bss, zenc, bss_vals, comp_vals, cm);
        }
        col_names.push(N);
        col_convs.push(conv);
        col_tlens.push(tlen);
        metas.push(cm);
    }
    if nrows < 0 { nrows = 0; }
    write_flat_parquet_footer(out, nrows, col_names[..], col_convs[..], col_tlens[..], metas[..]);
    return out;
}

// ---- Parquet v1/v2 Reader & Streaming Zero-I/O Metadata/Page API ----
// Stage 53B (95/5): Default `PruneMode.Safe` enables RG + V1/V2 page statistics pruning (PARQUET-686 safe);
// `PruneMode.Off` is the explicit 5% unblock bypassing stats pruning for oracle parity & untrusted stats.
enum PruneMode { Safe, Off }

struct ReadColChunkMeta {
    pt:                 i32   = 0,
    codec:              i32   = 0,
    num_values:         i64   = 0,
    total_uncomp_size:  i64   = 0,
    total_comp_size:    i64   = 0,
    data_page_off:      i64   = 0,
    has_dict_off:       bool  = false,
    dict_page_off:      i64   = 0,
    has_stats:          bool  = false,
    null_count:         i64   = 0,
    has_min_max:        bool  = false, // True ONLY for modern `min_value`/`max_value` (fields 5/6)
    minmax_len:         i64   = 0,     // Non-zero when fixed-width equal-len `<= 8 B`
    min_bytes:          u8[8] = [0; 8],
    max_bytes:          u8[8] = [0; 8],
    min_off:            i64   = 0,     // Arbitrary-length slice into `ParquetFileMeta.stat_bytes`
    min_len:            i64   = 0,
    max_off:            i64   = 0,
    max_len:            i64   = 0,
}

struct ReadRgDesc {
    num_rows:  i64 = 0,
    col_start: i64 = 0,
    col_count: i64 = 0,
}

struct MetaColSchema {
    name_off:      i64                    = 0,
    name_len:      i64                    = 0,
    col_type:      gfork_columns::ColType = .I64,
    nullable:      bool                   = false,
    is_decimal_be: bool                   = false, // Parquet DECIMAL FLBA(1..16) is BE vs Gfork CONV_NONE LE
    flba_len:      i32                    = 16,
}

root struct ParquetFileMeta {
    total_rows: i64                     = 0,
    name_pool:  u8[>..]                 = [],
    stat_bytes: u8[>..]                 = [],
    schema:     MetaColSchema[>..]      = [],
    rgs:        ReadRgDesc[>..]         = [],
    cols:       ReadColChunkMeta[>..]   = [],
}

// Parses Thrift `Statistics` struct (PARQUET-686 compliant: modern fields 5/6 ONLY, arbitrary length!).
fn parse_thrift_statistics(buf: const u8[:], pos: i64&, stat_pool: u8[>..]&,
                           null_count_out: i64&, has_mm_out: bool&,
                           min_off_out: i64&, min_len_out: i64&,
                           max_off_out: i64&, max_len_out: i64&) -> bool {
    var has_min_v = false;
    var has_max_v = false;
    var lo_off: i64 = 0; var lo_len: i64 = 0;
    var hi_off: i64 = 0; var hi_len: i64 = 0;
    var slid: i64 = 0;
    loop {
        let sfid, sft, sok = tc_read_field(buf, pos, slid);
        if !sok { return false; }
        if sft == 0 { break; }
        if sfid == 3 && sft == CT_I64 {
            let v, vok = tc_read_i64(buf, pos); if !vok { return false; }
            null_count_out = v;
        } else if sfid == 5 && sft == CT_BINARY {
            let bs, bok = tc_read_bin(buf, pos); if !bok { return false; }
            if bs.len <= 65536 {
                hi_off = stat_pool.len;
                hi_len = bs.len;
                stat_pool.append(bs);
                has_max_v = true;
            }
        } else if sfid == 6 && sft == CT_BINARY {
            let bs, bok = tc_read_bin(buf, pos); if !bok { return false; }
            if bs.len <= 65536 {
                lo_off = stat_pool.len;
                lo_len = bs.len;
                stat_pool.append(bs);
                has_min_v = true;
            }
        } else {
            // Per Apache Parquet PARQUET-686: skip deprecated signed `min`/`max` (fields 1/2)
            // so unsigned columns (`UINT_32`/`UINT_64`) and `BYTE_ARRAY` can never suffer false pruning.
            if !tc_skip(buf, pos, sft) { return false; }
        }
    }
    if has_min_v && has_max_v {
        has_mm_out = true;
        min_off_out = lo_off; min_len_out = lo_len;
        max_off_out = hi_off; max_len_out = hi_len;
    }
    return true;
}

fn parse_col_meta(buf: const u8[:], pos: i64&, stat_pool: u8[>..]&) -> ReadColChunkMeta, bool {
    var m = ReadColChunkMeta {};
    var lid: i64 = 0;
    loop {
        let fid, ft, ok = tc_read_field(buf, pos, lid);
        if !ok { return m, false; }
        if ft == 0 { return m, true; }
        if fid == 1 && ft == CT_I32 {
            let v, vok = tc_read_i64(buf, pos); if !vok { return m, false; } m.pt = v as! i32;
        } else if fid == 4 && ft == CT_I32 {
            let v, vok = tc_read_i64(buf, pos); if !vok { return m, false; } m.codec = v as! i32;
        } else if fid == 5 && ft == CT_I64 {
            let v, vok = tc_read_i64(buf, pos); if !vok { return m, false; } m.num_values = v;
        } else if fid == 6 && ft == CT_I64 {
            let v, vok = tc_read_i64(buf, pos); if !vok { return m, false; } m.total_uncomp_size = v;
        } else if fid == 7 && ft == CT_I64 {
            let v, vok = tc_read_i64(buf, pos); if !vok { return m, false; } m.total_comp_size = v;
        } else if fid == 9 && ft == CT_I64 {
            let v, vok = tc_read_i64(buf, pos); if !vok { return m, false; } m.data_page_off = v;
        } else if fid == 11 && ft == CT_I64 {
            let v, vok = tc_read_i64(buf, pos); if !vok { return m, false; } m.dict_page_off = v; m.has_dict_off = true;
        } else if fid == 12 && ft == CT_STRUCT {
            m.has_stats = true;
            if !parse_thrift_statistics(buf, pos, stat_pool, m.null_count, m.has_min_max,
                                        m.min_off, m.min_len, m.max_off, m.max_len) {
                return m, false;
            }
            if m.has_min_max && m.min_len == m.max_len && m.min_len > 0 && m.min_len <= 8 {
                m.minmax_len = m.min_len;
                for k in 0..m.min_len {
                    m.min_bytes[k] = stat_pool[m.min_off + k];
                    m.max_bytes[k] = stat_pool[m.max_off + k];
                }
            }
        } else {
            if !tc_skip(buf, pos, ft) { return m, false; }
        }
    }
    return m, true;
}

// Pure zero-I/O Thrift `FileMetaData` parser (accepts either a raw footer slice from a
// `DirectIoRing`/S3 tail read OR a full `PAR1...PAR1` Parquet file buffer).
fn parse_footer_meta(bytes: const u8[:], meta: ParquetFileMeta&) -> bool {
    meta.total_rows = 0;
    meta.name_pool.clear();
    meta.stat_bytes.clear();
    meta.schema.clear();
    meta.rgs.clear();
    meta.cols.clear();
    if bytes.len == 0 { return false; }

    var fslice = bytes;
    if bytes.len >= 12 &&
       bytes[bytes.len - 4] == 'P' && bytes[bytes.len - 3] == 'A' &&
       bytes[bytes.len - 2] == 'R' && bytes[bytes.len - 1] == '1' {
        let flen = binary::u32le(bytes, bytes.len - 8) as i64;
        if flen <= 0 || flen > bytes.len - 8 { return false; }
        fslice = bytes[bytes.len - 8 - flen..bytes.len - 8];
    }

    var pos: i64 = 0;
    var lid: i64 = 0;
    loop {
        if pos >= fslice.len { return false; }
        let fid, ft, ok = tc_read_field(fslice, pos, lid);
        if !ok { return false; }
        if ft == 0 { break; }
        if fid == 2 && ft == CT_LIST {
            let et, cnt, lok = tc_read_list_hdr(fslice, pos);
            if !lok || et != CT_STRUCT || cnt < 1 || cnt > fslice.len - pos { return false; }
            for si in 0..cnt {
                var pt: i32 = -1;
                var tlen: i32 = 0;
                var rep: i32 = REP_REQUIRED;
                var conv: i32 = CONV_NONE;
                var is_dec_be = false;
                var sname: const u8[:] = fslice[0..0];
                var slid: i64 = 0;
                loop {
                    let sfid, sft, sok = tc_read_field(fslice, pos, slid);
                    if !sok { return false; }
                    if sft == 0 { break; }
                    if sfid == 1 && sft == CT_I32 {
                        let v, vok = tc_read_i64(fslice, pos); if !vok { return false; } pt = v as! i32;
                    } else if sfid == 2 && sft == CT_I32 {
                        let v, vok = tc_read_i64(fslice, pos); if !vok { return false; } tlen = v as! i32;
                    } else if sfid == 3 && sft == CT_I32 {
                        let v, vok = tc_read_i64(fslice, pos); if !vok { return false; } rep = v as! i32;
                    } else if sfid == 4 && sft == CT_BINARY {
                        let bs, bok = tc_read_bin(fslice, pos); if !bok { return false; } sname = bs;
                    } else if sfid == 6 && sft == CT_I32 {
                        let v, vok = tc_read_i64(fslice, pos); if !vok { return false; } conv = v as! i32;
                        if conv == CONV_DECIMAL { is_dec_be = true; }
                    } else if sfid == 10 && sft == CT_STRUCT {
                        var ltlid: i64 = 0;
                        loop {
                            let lfid, lft, lok2 = tc_read_field(fslice, pos, ltlid);
                            if !lok2 { return false; }
                            if lft == 0 { break; }
                            if lfid == 5 && lft == CT_STRUCT {
                                is_dec_be = true;
                                if !tc_skip(fslice, pos, lft) { return false; }
                            } else if lfid == 10 && lft == CT_STRUCT {
                                var bw: i64 = 0;
                                var is_signed = true;
                                var ilid: i64 = 0;
                                loop {
                                    let ifid, ift, iok = tc_read_field(fslice, pos, ilid);
                                    if !iok { return false; }
                                    if ift == 0 { break; }
                                    if ifid == 1 && ift == CT_I8 {
                                        if pos >= fslice.len { return false; }
                                        bw = fslice[pos];
                                        pos += 1;
                                    } else if ifid == 2 && (ift == CT_BOOL_TRUE || ift == CT_BOOL_FALSE) {
                                        is_signed = (ift == CT_BOOL_TRUE);
                                    } else {
                                        if !tc_skip(fslice, pos, ift) { return false; }
                                    }
                                }
                                if conv == CONV_NONE && !is_signed {
                                    if bw == 8 || bw == 16 || bw == 32 { conv = CONV_UINT_32; }
                                    else if bw == 64 { conv = CONV_UINT_64; }
                                }
                            } else {
                                if !tc_skip(fslice, pos, lft) { return false; }
                            }
                        }
                    } else {
                        if !tc_skip(fslice, pos, sft) { return false; }
                    }
                }
                if si > 0 {
                    let ct, ctok = parquet_to_col_type(pt, conv, tlen);
                    if !ctok { return false; }
                    let noff = meta.name_pool.len;
                    meta.name_pool.append(sname);
                    meta.schema.push(MetaColSchema {
                        name_off: noff, name_len: sname.len, col_type: ct,
                        nullable: rep == REP_OPTIONAL, is_decimal_be: is_dec_be,
                        flba_len: if tlen > 0 { tlen } else { 16 },
                    });
                }
            }
        } else if fid == 3 && ft == CT_I64 {
            let v, vok = tc_read_i64(fslice, pos); if !vok { return false; } meta.total_rows = v;
        } else if fid == 4 && ft == CT_LIST {
            let et, cnt, lok = tc_read_list_hdr(fslice, pos);
            if !lok || et != CT_STRUCT || cnt < 0 || cnt > fslice.len - pos { return false; }
            for _ in 0..cnt {
                var rgd = ReadRgDesc { col_start: meta.cols.len };
                var glid: i64 = 0;
                loop {
                    let gfid, gft, gok = tc_read_field(fslice, pos, glid);
                    if !gok { return false; }
                    if gft == 0 { break; }
                    if gfid == 1 && gft == CT_LIST {
                        let cet, ccnt, clok = tc_read_list_hdr(fslice, pos);
                        if !clok || cet != CT_STRUCT || ccnt < 0 || ccnt > fslice.len - pos { return false; }
                        for _ in 0..ccnt {
                            var cm = ReadColChunkMeta {};
                            var clid: i64 = 0;
                            loop {
                                let cfid, cft, cok = tc_read_field(fslice, pos, clid);
                                if !cok { return false; }
                                if cft == 0 { break; }
                                if cfid == 3 && cft == CT_STRUCT {
                                    let parsed, pok = parse_col_meta(fslice, pos, meta.stat_bytes);
                                    if !pok { return false; }
                                    cm = parsed;
                                } else {
                                    if !tc_skip(fslice, pos, cft) { return false; }
                                }
                            }
                            meta.cols.push(cm);
                            rgd.col_count += 1;
                        }
                    } else if gfid == 3 && gft == CT_I64 {
                        let v, vok = tc_read_i64(fslice, pos); if !vok { return false; } rgd.num_rows = v;
                    } else {
                        if !tc_skip(fslice, pos, gft) { return false; }
                    }
                }
                meta.rgs.push(rgd);
            }
        } else {
            if !tc_skip(fslice, pos, ft) { return false; }
        }
    }
    return meta.schema.len > 0;
}

pure fn meta_col_index(meta: const ParquetFileMeta&, name: const u8[:]) -> i64 {
    for ci in 0..meta.schema.len {
        let sc = meta.schema[ci];
        if sc.name_len == name.len {
            if meta.name_pool[sc.name_off..sc.name_off + sc.name_len] == name { return ci; }
        }
    }
    return -1;
}

pure fn meta_col_byte_span(meta: const ParquetFileMeta&, rg_idx: i64, col_idx: i64) -> i64, i64 {
    if rg_idx < 0 || rg_idx >= meta.rgs.len { return 0, 0; }
    let rg = meta.rgs[rg_idx];
    if col_idx < 0 || col_idx >= rg.col_count { return 0, 0; }
    let cm = meta.cols[rg.col_start + col_idx];
    if cm.data_page_off < 0 || cm.total_comp_size < 0 { return 0, 0; }
    var start_off = cm.data_page_off;
    if cm.has_dict_off && cm.dict_page_off >= 0 && cm.dict_page_off < start_off {
        start_off = cm.dict_page_off;
    }
    return start_off, cm.total_comp_size;
}

// Zero-I/O Parquet Statistics row-group predicate pushdown (`col > thresh`).
pure fn meta_rg_may_match_u32_gt(meta: const ParquetFileMeta&, rg_idx: i64, col_idx: i64, thresh: u32) -> bool {
    if rg_idx < 0 || rg_idx >= meta.rgs.len { return true; }
    let rg = meta.rgs[rg_idx];
    if col_idx < 0 || col_idx >= rg.col_count || col_idx >= meta.schema.len { return true; }
    let sc = meta.schema[col_idx];
    let cm = meta.cols[rg.col_start + col_idx];
    if cm.has_stats && cm.null_count >= rg.num_rows && rg.num_rows > 0 { return false; }
    if !cm.has_min_max || cm.minmax_len != 4 { return true; }
    if sc.col_type == gfork_columns::ColType.U32 {
        let hi = binary::u32le(cm.max_bytes[..], 0);
        return hi > thresh;
    }
    if sc.col_type == gfork_columns::ColType.I32 {
        let lo = binary::u32le(cm.min_bytes[..], 0) as! i32;
        let hi = binary::u32le(cm.max_bytes[..], 0) as! i32;
        if lo >= 0 && thresh <= 0x7fffffff { return hi > (thresh as! i32); }
    }
    return true;
}

// Arbitrary-length `BYTE_ARRAY` / `Dec128` RG Statistics pruning (`PruneMode.Safe` default; `PruneMode.Off` 5% unblock).
pure fn meta_rg_may_match_bytes(meta: const ParquetFileMeta&, rg_idx: i64, col_idx: i64,
                                op: i32, needle: const u8[:],
                                prune_mode: PruneMode = PruneMode.Safe) -> bool {
    if prune_mode == PruneMode.Off { return true; }
    if rg_idx < 0 || rg_idx >= meta.rgs.len { return true; }
    let rg = meta.rgs[rg_idx];
    if col_idx < 0 || col_idx >= rg.col_count || col_idx >= meta.schema.len { return true; }
    let cm = meta.cols[rg.col_start + col_idx];
    if cm.has_stats && cm.null_count >= rg.num_rows && rg.num_rows > 0 { return false; }
    if !cm.has_min_max { return true; }
    let min_b = meta.stat_bytes[cm.min_off..cm.min_off + cm.min_len];
    let max_b = meta.stat_bytes[cm.max_off..cm.max_off + cm.max_len];
    return gfork_columns::byte_range_may_match(min_b, max_b, op, needle);
}

// Shared Thrift PageHeader parser (now captures V1 `f1 == 5` and V2 `f2 == 8` `Statistics`!).
struct PageHdr {
    ptype:       i32  = -1,
    uncomp_sz:   i64  = 0,
    comp_sz:     i64  = 0,
    v1_nvals:    i64  = -1,
    v1_enc:      i32  = ENC_PLAIN,
    v2_nvals:    i64  = -1,
    v2_enc:      i32  = ENC_PLAIN,
    v2_def_len:  i64  = 0,
    v2_rep_len:  i64  = 0,
    v2_is_comp:  bool = true,
    d_nvals:     i64  = 0,
    has_stats:   bool = false,
    null_count:  i64  = 0,
    has_min_max: bool = false,
    min_off:     i64  = 0,
    min_len:     i64  = 0,
    max_off:     i64  = 0,
    max_len:     i64  = 0,
}

fn parse_page_header_stats(buf: const u8[:], pos: i64&, h: PageHdr&, pstat_pool: u8[>..]&) -> bool {
    h = PageHdr {};
    pstat_pool.clear();
    var plid: i64 = 0;
    loop {
        let pfid, pft, pok = tc_read_field(buf, pos, plid);
        if !pok { return false; }
        if pft == 0 { return true; }
        if pfid == 1 && pft == CT_I32 { let v, ok = tc_read_i64(buf, pos); if !ok { return false; } h.ptype = v as! i32; }
        else if pfid == 2 && pft == CT_I32 { let v, ok = tc_read_i64(buf, pos); if !ok { return false; } h.uncomp_sz = v; }
        else if pfid == 3 && pft == CT_I32 { let v, ok = tc_read_i64(buf, pos); if !ok { return false; } h.comp_sz = v; }
        else if pfid == 5 && pft == CT_STRUCT {
            var v1l: i64 = 0;
            loop {
                let f1, t1, o1 = tc_read_field(buf, pos, v1l);
                if !o1 { return false; }
                if t1 == 0 { break; }
                if f1 == 1 && t1 == CT_I32 { let v, ok = tc_read_i64(buf, pos); if !ok { return false; } h.v1_nvals = v; }
                else if f1 == 2 && t1 == CT_I32 { let v, ok = tc_read_i64(buf, pos); if !ok { return false; } h.v1_enc = v as! i32; }
                else if f1 == 5 && t1 == CT_STRUCT {
                    h.has_stats = true;
                    if !parse_thrift_statistics(buf, pos, pstat_pool, h.null_count, h.has_min_max,
                                                h.min_off, h.min_len, h.max_off, h.max_len) { return false; }
                } else { if !tc_skip(buf, pos, t1) { return false; } }
            }
        } else if pfid == 7 && pft == CT_STRUCT {
            var dl: i64 = 0;
            loop {
                let fd, td, od = tc_read_field(buf, pos, dl);
                if !od { return false; }
                if td == 0 { break; }
                if fd == 1 && td == CT_I32 { let v, ok = tc_read_i64(buf, pos); if !ok { return false; } h.d_nvals = v; }
                else { if !tc_skip(buf, pos, td) { return false; } }
            }
        } else if pfid == 8 && pft == CT_STRUCT {
            var v2l: i64 = 0;
            loop {
                let f2, t2, o2 = tc_read_field(buf, pos, v2l);
                if !o2 { return false; }
                if t2 == 0 { break; }
                if f2 == 1 && t2 == CT_I32 { let v, ok = tc_read_i64(buf, pos); if !ok { return false; } h.v2_nvals = v; }
                else if f2 == 4 && t2 == CT_I32 { let v, ok = tc_read_i64(buf, pos); if !ok { return false; } h.v2_enc = v as! i32; }
                else if f2 == 5 && t2 == CT_I32 { let v, ok = tc_read_i64(buf, pos); if !ok { return false; } h.v2_def_len = v; }
                else if f2 == 6 && t2 == CT_I32 { let v, ok = tc_read_i64(buf, pos); if !ok { return false; } h.v2_rep_len = v; }
                else if f2 == 7 && (t2 == CT_BOOL_TRUE || t2 == CT_BOOL_FALSE) { h.v2_is_comp = (t2 == CT_BOOL_TRUE); }
                else if f2 == 8 && t2 == CT_STRUCT {
                    h.has_stats = true;
                    if !parse_thrift_statistics(buf, pos, pstat_pool, h.null_count, h.has_min_max,
                                                h.min_off, h.min_len, h.max_off, h.max_len) { return false; }
                } else { if !tc_skip(buf, pos, t2) { return false; } }
            }
        } else { if !tc_skip(buf, pos, pft) { return false; } }
    }
    return true;
}

fn parse_page_header(buf: const u8[:], pos: i64&, h: PageHdr&) -> bool {
    var tmp_stats: u8[>..] = [];
    return parse_page_header_stats(buf, pos, h, tmp_stats);
}

pure fn page_may_match_bytes(pstat_pool: const u8[:], ph: const PageHdr&, page_nvals: i64,
                             op: i32, needle: const u8[:], prune_mode: PruneMode = PruneMode.Safe) -> bool {
    if prune_mode == PruneMode.Off { return true; }
    if ph.has_stats && ph.null_count >= page_nvals && page_nvals > 0 { return false; }
    if !ph.has_min_max { return true; }
    return gfork_columns::byte_range_may_match(
        pstat_pool[ph.min_off..ph.min_off + ph.min_len],
        pstat_pool[ph.max_off..ph.max_off + ph.max_len], op, needle);
}

// Helper for decoding Parquet RLE_DICTIONARY indices (supports `bw == 0` empty tail when dict has 1 entry!).
fn decode_dict_indices(vbuf: const u8[:], nn_count: i64, codes: u32[>..]&) -> bool {
    codes.resize(nn_count, 0);
    if nn_count == 0 { return true; }
    if vbuf.len < 1 { return false; }
    let bw = vbuf[0] as i64;
    if bw == 0 {
        for i in 0..nn_count { codes[i] = 0; }
        return true;
    }
    return gfork_columns::decode_rle_hybrid(vbuf[1..], bw, nn_count, codes[..]);
}

// Pure streaming multi-page column chunk decoder for u32 / i32 physical columns (used by `parquet_par`).
fn decode_u32_col_chunk(chunk_bytes: const u8[:], cm: const ReadColChunkMeta&,
                        nullable: bool, out_vals: u32[>..]&) -> bool {
    out_vals.clear();
    if cm.num_values < 0 || cm.num_values > MAX_STREAM_CHUNK_VALS { return false; }
    if cm.num_values == 0 { return true; }
    if cm.pt != PT_INT32 { return false; }

    var dict_vals: u32[>..] = [];
    var has_dict = false;
    var tmp_page: u8[>..] = [];
    var bss_buf: u8[>..] = [];
    var defs: u32[>..] = [];
    var codes: u32[>..] = [];
    var ph = PageHdr {};
    var pos: i64 = 0;

    while out_vals.len < cm.num_values {
        if pos >= chunk_bytes.len { return false; }
        if !parse_page_header(chunk_bytes, pos, ph) { return false; }
        if ph.comp_sz < 0 || ph.comp_sz > chunk_bytes.len - pos { return false; }
        let payload = chunk_bytes[pos..pos + ph.comp_sz];
        pos += ph.comp_sz;

        if ph.ptype == PAGE_DICTIONARY {
            if !decompress_page_payload(payload, cm.codec, ph.uncomp_sz, tmp_page) { return false; }
            if ph.d_nvals < 0 || ph.d_nvals > tmp_page.len / 4 { return false; }
            dict_vals.clear();
            for k in 0..ph.d_nvals { dict_vals.push(binary::u32le(tmp_page[..], k * 4)); }
            has_dict = true;
            continue;
        }

        var page_nvals: i64 = 0;
        var enc: i32 = ENC_PLAIN;
        var has_defs = false;
        var nn_count: i64 = 0;
        var val_off: i64 = 0;
        let rem_vals = cm.num_values - out_vals.len;
        let max_page_vals = MAX_PAGE_UNCOMP / 4;
        if ph.ptype == PAGE_DATA_V2 {
            if ph.v2_nvals < 0 || ph.v2_nvals > rem_vals || ph.v2_nvals > max_page_vals ||
               ph.v2_rep_len != 0 || ph.v2_def_len < 0 || ph.v2_def_len > ph.comp_sz || ph.v2_def_len > ph.uncomp_sz {
                return false;
            }
            page_nvals = ph.v2_nvals;
            enc = ph.v2_enc;
            if ph.v2_def_len > 0 {
                has_defs = true;
                defs.resize(page_nvals, 0);
                if !gfork_columns::decode_rle_hybrid(payload[0..ph.v2_def_len], 1, page_nvals, defs[..]) { return false; }
                nn_count = 0;
                for r in 0..page_nvals { if defs[r] != 0 { nn_count += 1; } }
            } else {
                nn_count = page_nvals;
            }
            let vc = if ph.v2_is_comp { cm.codec } else { CODEC_UNCOMPRESSED };
            if !decompress_page_payload(payload[ph.v2_def_len..ph.comp_sz], vc, ph.uncomp_sz - ph.v2_def_len, tmp_page) {
                return false;
            }
            val_off = 0;
        } else if ph.ptype == PAGE_DATA_V1 {
            if ph.v1_nvals < 0 || ph.v1_nvals > rem_vals || ph.v1_nvals > max_page_vals { return false; }
            page_nvals = ph.v1_nvals;
            enc = ph.v1_enc;
            if !decompress_page_payload(payload, cm.codec, ph.uncomp_sz, tmp_page) { return false; }
            val_off = 0;
            if nullable {
                if 4 > tmp_page.len { return false; }
                let dlen = binary::u32le(tmp_page[..], 0) as i64;
                if dlen < 0 || dlen > tmp_page.len - 4 { return false; }
                has_defs = true;
                defs.resize(page_nvals, 0);
                if !gfork_columns::decode_rle_hybrid(tmp_page[4..4 + dlen], 1, page_nvals, defs[..]) { return false; }
                nn_count = 0;
                for r in 0..page_nvals { if defs[r] != 0 { nn_count += 1; } }
                val_off = 4 + dlen;
            } else {
                nn_count = page_nvals;
            }
        } else {
            return false;
        }

        if enc == ENC_PLAIN || enc == ENC_BYTE_STREAM_SPLIT {
            let vraw = tmp_page[val_off..];
            if enc == ENC_BYTE_STREAM_SPLIT {
                if !bss_unsplit_page(vraw, 4, nn_count, bss_buf) { return false; }
            } else {
                if nn_count > vraw.len / 4 { return false; }
            }
            let vsrc = if enc == ENC_BYTE_STREAM_SPLIT { bss_buf[..] } else { vraw };
            var vp: i64 = 0;
            let base_out = out_vals.len;
            out_vals.resize(base_out + page_nvals, 0);
            if !has_defs {
                for r in 0..page_nvals {
                    out_vals[base_out + r] = binary::u32le(vsrc, vp);
                    vp += 4;
                }
            } else {
                for r in 0..page_nvals {
                    if defs[r] != 0 {
                        out_vals[base_out + r] = binary::u32le(vsrc, vp);
                        vp += 4;
                    }
                }
            }
        } else if (enc == ENC_RLE_DICTIONARY || enc == ENC_PLAIN_DICTIONARY) && has_dict {
            if !decode_dict_indices(tmp_page[val_off..], nn_count, codes) { return false; }
            let base_out = out_vals.len;
            out_vals.resize(base_out + page_nvals, 0);
            var ci_idx: i64 = 0;
            if !has_defs {
                for r in 0..page_nvals {
                    let c = codes[ci_idx] as i64;
                    if c < 0 || c >= dict_vals.len { return false; }
                    out_vals[base_out + r] = dict_vals[c];
                    ci_idx += 1;
                }
            } else {
                for r in 0..page_nvals {
                    if defs[r] != 0 {
                        let c = codes[ci_idx] as i64;
                        if c < 0 || c >= dict_vals.len { return false; }
                        out_vals[base_out + r] = dict_vals[c];
                        ci_idx += 1;
                    }
                }
            }
        } else {
            return false;
        }
    }
    return out_vals.len == cm.num_values;
}

// ---- Unified Multi-Page, V1+V2, Dict+Fallback, `>2048`-Row Morseling Column Chunk Decoder ----
// Reused by BOTH `read_table` AND generic `<C>` `open_parquet_s3_projected`!
pure fn u128_from_be_bytes(b: const u8[:], off: i64) -> U128 {
    let hi = binary::u64be(b, off);
    let lo = binary::u64be(b, off + 8);
    return U128 { lo: lo, hi: hi };
}

pure fn u128_from_be_n(b: const u8[:], off: i64, n: i64) -> U128 {
    if n == 16 { return u128_from_be_bytes(b, off); }
    let fill: u8 = if n > 0 && (b[off] & 0x80) != 0 { 0xFF } else { 0 };
    var be16: u8[16] = [fill; 16];
    let dst0 = 16 - n;
    for i in 0..n { be16[dst0 + i] = b[off + i]; }
    return u128_from_be_bytes(be16[..], 0);
}

root struct MorselStage {
    len:            i64       = 0,
    has_null:       bool      = false,
    vmask:          u64[32],
    bools:          u8[>..]   = [],
    i32s:           i32[>..]  = [],
    u32s:           u32[>..]  = [],
    i64s:           i64[>..]  = [],
    u64s:           u64[>..]  = [],
    f32s:           f32[>..]  = [],
    f64s:           f64[>..]  = [],
    decs:           U128[>..] = [],
    str_offs:       u32[>..]  = [],
    str_data:       u8[>..]   = [],
    dict_active:    bool      = false,
    dict_use_u8:    bool      = false,
    dict_off:       i64       = 0,
    dict_count:     i64       = 0,
    dict_str_base:  i64       = 0,
    dict_fuse_idx:  i32       = -1,
    dict_codes_u32: u32[>..]  = [],
    dict_codes_u8:  u8[>..]   = [],
}

fn morsel_reset(st: MorselStage&, ct: gfork_columns::ColType) {
    st.len = 0;
    st.has_null = false;
    for w in 0..32 { st.vmask[w] = 0; }
    st.dict_active = false;
    st.dict_codes_u32.clear();
    st.dict_codes_u8.clear();
    match ct {
        .Bool   => { st.bools.clear(); },
        .I32    => { st.i32s.clear(); },
        .U32    => { st.u32s.clear(); },
        .I64    => { st.i64s.clear(); },
        .U64    => { st.u64s.clear(); },
        .F32    => { st.f32s.clear(); },
        .F64    => { st.f64s.clear(); },
        .Dec128 => { st.decs.clear(); },
        .Str, .Jsonb => { st.str_offs.clear(); st.str_offs.push(0); st.str_data.clear(); },
    }
}

// Materializes a partial dict-staged morsel to raw strings if a later page falls back to `ENC_PLAIN`!
// Enforces `MAX_PAGE_UNCOMP` (`chunk_str_bytes`) zip-bomb cap fail-closed!
fn morsel_bail_dict_to_raw(st: MorselStage&, d_str_offs: const u32[:], d_str_data: const u8[:],
                           chunk_str_bytes: i64&) -> bool {
    if !st.dict_active { return true; }
    st.str_offs.clear();
    st.str_offs.push(0);
    st.str_data.clear();
    for r in 0..st.len {
        let valid = ((st.vmask[r >> 6] >> ((r & 63) as! u64)) & 1) != 0;
        if valid {
            let c: i64 = if st.dict_use_u8 { st.dict_codes_u8[r] } else { st.dict_codes_u32[r] };
            if c < 0 || c + 1 >= d_str_offs.len { return false; }
            let s = d_str_offs[c] as i64;
            let e = d_str_offs[c + 1] as i64;
            if e < s || e > d_str_data.len || e - s > MAX_PAGE_UNCOMP - chunk_str_bytes { return false; }
            chunk_str_bytes += e - s;
            st.str_data.append(d_str_data[s..e]);
        }
        st.str_offs.push(st.str_data.len as! u32);
    }
    st.dict_active = false;
    st.dict_codes_u32.clear();
    st.dict_codes_u8.clear();
    return true;
}

fn morsel_flush(st: MorselStage&, ct: gfork_columns::ColType, tbl: gfork_columns::Table&,
                chunk_base: i64, ncols: i64, out_ci: i64, morsel_i: i64&) {
    match ct {
        .Bool   => { gfork_columns::append_bool_chunk(tbl, st.bools[..], st.vmask[..], st.has_null); },
        .I32    => { gfork_columns::append_i32_chunk(tbl, st.i32s[..], st.vmask[..], st.has_null); },
        .U32    => { gfork_columns::append_u32_chunk(tbl, st.u32s[..], st.vmask[..], st.has_null); },
        .I64    => { gfork_columns::append_i64_chunk(tbl, st.i64s[..], st.vmask[..], st.has_null); },
        .U64    => { gfork_columns::append_u64_chunk(tbl, st.u64s[..], st.vmask[..], st.has_null); },
        .F32    => { gfork_columns::append_f32_chunk(tbl, st.f32s[..], st.vmask[..], st.has_null); },
        .F64    => { gfork_columns::append_f64_chunk(tbl, st.f64s[..], st.vmask[..], st.has_null); },
        .Dec128 => { gfork_columns::append_dec128_chunk(tbl, st.decs[..], st.vmask[..], st.has_null); },
        .Str, .Jsonb => {
            if st.dict_active && ct == gfork_columns::ColType.Str {
                if st.dict_use_u8 {
                    gfork_columns::append_dict_fastlanes_u8_chunk_shared(
                        tbl, st.dict_codes_u8[..], st.dict_off, st.dict_count,
                        st.dict_str_base, st.dict_fuse_idx, st.vmask[..], st.has_null);
                } else {
                    gfork_columns::append_dict_str_chunk_shared(
                        tbl, st.dict_codes_u32[..], st.dict_off, st.dict_count,
                        st.dict_str_base, st.dict_fuse_idx, st.vmask[..], st.has_null);
                }
            } else {
                var arr: const u8[:][>..] = [];
                for r in 0..st.len {
                    let s = st.str_offs[r] as i64;
                    let e = st.str_offs[r + 1] as i64;
                    arr.push(st.str_data[s..e]);
                }
                gfork_columns::append_str_chunk(tbl, arr[..], st.vmask[..], st.has_null);
            }
        },
    }
    let cm = tbl.chunks[tbl.chunks.len - 1];
    tbl.chunks.pop();
    tbl.chunks[chunk_base + morsel_i * ncols + out_ci] = cm;
    morsel_i += 1;
    morsel_reset(st, ct);
}

inline fn morsel_mark_valid(st: MorselStage&, valid: bool) {
    if valid {
        st.vmask[st.len >> 6] |= (1 as u64) << ((st.len & 63) as! u64);
    } else {
        st.has_null = true;
    }
    st.len += 1;
}

fn decode_col_chunk_morsels(chunk_bytes: const u8[:], cm: const ReadColChunkMeta&,
                            sc: const MetaColSchema&, rg_rows: i64,
                            tbl: gfork_columns::Table&, chunk_base: i64,
                            ncols: i64, out_ci: i64) -> bool {
    if rg_rows < 0 || rg_rows > MAX_STREAM_CHUNK_VALS { return false; }
    let ct = sc.col_type;
    var st = MorselStage { .. };
    morsel_reset(st, ct);
    var morsel_i: i64 = 0;
    if rg_rows == 0 {
        morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i);
        return true;
    }

    // Per-column-chunk dictionary buffers (supports Str AND numeric/Dec128 dictionaries!).
    var has_dict = false;
    var shared_dict_ready = false;
    var d_str_offs: u32[>..] = [];
    var d_str_data: u8[>..] = [];
    var d_u32: u32[>..] = [];
    var d_u64: u64[>..] = [];
    var d_dec: U128[>..] = [];

    var vbuf: u8[>..] = [];
    var bss_buf: u8[>..] = [];
    var defs: u32[>..] = [];
    var codes: u32[>..] = [];
    var nn_bools: u32[>..] = [];
    var ph = PageHdr {};
    var pos: i64 = 0;
    var total_rows: i64 = 0;
    var chunk_str_bytes: i64 = 0;

    while total_rows < rg_rows {
        if pos >= chunk_bytes.len { return false; }
        if !parse_page_header(chunk_bytes, pos, ph) { return false; }
        if ph.comp_sz < 0 || ph.comp_sz > chunk_bytes.len - pos { return false; }
        let payload = chunk_bytes[pos..pos + ph.comp_sz];
        pos += ph.comp_sz;

        if ph.ptype == PAGE_DICTIONARY {
            if has_dict { return false; } // Reject duplicate dictionary page per Parquet spec!
            if !decompress_page_payload(payload, cm.codec, ph.uncomp_sz, vbuf) { return false; }
            if ph.d_nvals < 0 { return false; }
            d_str_offs.clear(); d_str_data.clear(); d_u32.clear(); d_u64.clear(); d_dec.clear();
            if ct == gfork_columns::ColType.Str {
                if ph.d_nvals > vbuf.len / 4 { return false; }
                d_str_offs.push(0);
                var p: i64 = 0;
                for _ in 0..ph.d_nvals {
                    if 4 > vbuf.len - p { return false; }
                    let slen = binary::u32le(vbuf[..], p) as i64;
                    p += 4;
                    if slen < 0 || slen > vbuf.len - p { return false; }
                    d_str_data.append(vbuf[p..p + slen]);
                    p += slen;
                    d_str_offs.push(d_str_data.len as! u32);
                }
            } else if ct == gfork_columns::ColType.I32 || ct == gfork_columns::ColType.U32 || ct == gfork_columns::ColType.F32 {
                if ph.d_nvals > vbuf.len / 4 { return false; }
                for k in 0..ph.d_nvals { d_u32.push(binary::u32le(vbuf[..], k * 4)); }
            } else if ct == gfork_columns::ColType.I64 || ct == gfork_columns::ColType.U64 || ct == gfork_columns::ColType.F64 {
                if ph.d_nvals > vbuf.len / 8 { return false; }
                for k in 0..ph.d_nvals { d_u64.push(binary::u64le(vbuf[..], k * 8)); }
            } else if ct == gfork_columns::ColType.Dec128 {
                let flen = if sc.flba_len >= 1 && sc.flba_len <= 16 { sc.flba_len as i64 } else { 16 };
                if ph.d_nvals > vbuf.len / flen { return false; }
                for k in 0..ph.d_nvals {
                    let v = if sc.is_decimal_be { u128_from_be_n(vbuf[..], k * flen, flen) }
                            else if flen == 16 { u128_from_le_bytes(vbuf[..], k * 16) }
                            else { u128_from_be_n(vbuf[..], k * flen, flen) };
                    d_dec.push(v);
                }
            }
            has_dict = true;
            continue;
        }

        var page_nvals: i64 = 0;
        var enc: i32 = ENC_PLAIN;
        var has_defs = false;
        var nn_count: i64 = 0;
        var val_off: i64 = 0;
        let rem_rows = rg_rows - total_rows;
        let max_page_vals = MAX_PAGE_UNCOMP / 4;
        if ph.ptype == PAGE_DATA_V2 {
            if ph.v2_nvals < 0 || ph.v2_nvals > rem_rows || ph.v2_nvals > max_page_vals ||
               ph.v2_rep_len != 0 || ph.v2_def_len < 0 || ph.v2_def_len > ph.comp_sz || ph.v2_def_len > ph.uncomp_sz {
                return false;
            }
            page_nvals = ph.v2_nvals;
            enc = ph.v2_enc;
            if ph.v2_def_len > 0 {
                has_defs = true;
                defs.resize(page_nvals, 0);
                if !gfork_columns::decode_rle_hybrid(payload[0..ph.v2_def_len], 1, page_nvals, defs[..]) { return false; }
                nn_count = 0;
                for r in 0..page_nvals { if defs[r] != 0 { nn_count += 1; } }
            } else {
                nn_count = page_nvals;
            }
            let vc = if ph.v2_is_comp { cm.codec } else { CODEC_UNCOMPRESSED };
            if !decompress_page_payload(payload[ph.v2_def_len..ph.comp_sz], vc, ph.uncomp_sz - ph.v2_def_len, vbuf) {
                return false;
            }
            val_off = 0;
        } else if ph.ptype == PAGE_DATA_V1 {
            if ph.v1_nvals < 0 || ph.v1_nvals > rem_rows || ph.v1_nvals > max_page_vals { return false; }
            page_nvals = ph.v1_nvals;
            enc = ph.v1_enc;
            if !decompress_page_payload(payload, cm.codec, ph.uncomp_sz, vbuf) { return false; }
            val_off = 0;
            if sc.nullable {
                if 4 > vbuf.len { return false; }
                let dlen = binary::u32le(vbuf[..], 0) as i64;
                if dlen < 0 || dlen > vbuf.len - 4 { return false; }
                has_defs = true;
                defs.resize(page_nvals, 0);
                if !gfork_columns::decode_rle_hybrid(vbuf[4..4 + dlen], 1, page_nvals, defs[..]) { return false; }
                nn_count = 0;
                for r in 0..page_nvals { if defs[r] != 0 { nn_count += 1; } }
                val_off = 4 + dlen;
            } else {
                nn_count = page_nvals;
            }
        } else {
            return false;
        }

        let is_dict_page = (enc == ENC_RLE_DICTIONARY || enc == ENC_PLAIN_DICTIONARY);
        if is_dict_page {
            if !has_dict { return false; }
            // Stage 53B (Part B): Multi-morsel RG-shared dictionary + `BinaryFuse8` preservation!
            // Fixes dead `rg_rows <= 2048` gate, auto-selects `FastLanesDict u8` when `|D| <= 256`,
            // and streams codes via zero-materialization `RleRunIter` (0 intermediate `u32[nn_count]` buffer!).
            if ct == gfork_columns::ColType.Str && d_str_offs.len >= 1 && (st.len == 0 || st.dict_active) {
                let nd = d_str_offs.len - 1;
                if !shared_dict_ready {
                    let doff, dcnt, sbase, fidx = gfork_columns::register_shared_dict(tbl, d_str_offs[..], d_str_data[..]);
                    st.dict_off = doff;
                    st.dict_count = dcnt;
                    st.dict_str_base = sbase;
                    st.dict_fuse_idx = fidx;
                    st.dict_use_u8 = (nd <= 256);
                    shared_dict_ready = true;
                }
                let dict_slice = vbuf[val_off..];
                var bw: i64 = 0;
                if nn_count > 0 {
                    if dict_slice.len < 1 { return false; }
                    bw = dict_slice[0];
                    if bw < 0 || bw > 32 { return false; }
                }
                let rle_src = if dict_slice.len > 1 { dict_slice[1..] } else { dict_slice[0..0] };
                var it = gfork_columns::rle_iter_init(bw, nn_count);
                var is_rle = false;
                var rle_val: u32 = 0;
                var run_cnt: i64 = 0;
                var bp8: u32[8] = [0; 8];
                var bp_i: i64 = 0;
                var rle_rem: i64 = 0;
                var r: i64 = 0;
                while r < page_nvals {
                    st.dict_active = true;
                    let valid = !has_defs || defs[r] != 0;
                    if !valid {
                        if st.dict_use_u8 { st.dict_codes_u8.push(0); }
                        else { st.dict_codes_u32.push(0); }
                        morsel_mark_valid(st, false);
                        if st.len == gfork_columns::RG_ROWS {
                            morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i);
                        }
                        r += 1;
                        continue;
                    }
                    // Fast path: non-nullable constant RLE run!
                    if bw == 0 {
                        if nd <= 0 { return false; }
                        let take = min(page_nvals - r, gfork_columns::RG_ROWS - st.len);
                        if !has_defs {
                            if st.dict_use_u8 { st.dict_codes_u8.resize(st.dict_codes_u8.len + take, 0); }
                            else { st.dict_codes_u32.resize(st.dict_codes_u32.len + take, 0); }
                            gfork_columns::bitset_set_range(st.vmask[..], st.len, take);
                            st.len += take;
                            if st.len == gfork_columns::RG_ROWS {
                                morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i);
                            }
                            r += take;
                            continue;
                        }
                        if st.dict_use_u8 { st.dict_codes_u8.push(0); }
                        else { st.dict_codes_u32.push(0); }
                        morsel_mark_valid(st, true);
                        if st.len == gfork_columns::RG_ROWS {
                            morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i);
                        }
                        r += 1;
                        continue;
                    }
                    if rle_rem == 0 && bp_i >= run_cnt {
                        if !gfork_columns::rle_iter_next(rle_src, it, is_rle, rle_val, run_cnt, bp8) { return false; }
                        if is_rle {
                            if rle_val >= nd { return false; }
                            rle_rem = run_cnt;
                            run_cnt = 0;
                            bp_i = 0;
                        } else {
                            bp_i = 0;
                        }
                    }
                    if rle_rem > 0 {
                        if !has_defs {
                            let take = min(rle_rem, min(page_nvals - r, gfork_columns::RG_ROWS - st.len));
                            if st.dict_use_u8 { st.dict_codes_u8.resize(st.dict_codes_u8.len + take, rle_val as! u8); }
                            else { st.dict_codes_u32.resize(st.dict_codes_u32.len + take, rle_val); }
                            gfork_columns::bitset_set_range(st.vmask[..], st.len, take);
                            st.len += take;
                            rle_rem -= take;
                            r += take;
                            if st.len == gfork_columns::RG_ROWS {
                                morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i);
                            }
                            continue;
                        }
                        if st.dict_use_u8 { st.dict_codes_u8.push(rle_val as! u8); }
                        else { st.dict_codes_u32.push(rle_val); }
                        rle_rem -= 1;
                        morsel_mark_valid(st, true);
                        if st.len == gfork_columns::RG_ROWS {
                            morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i);
                        }
                        r += 1;
                        continue;
                    }
                    let code = bp8[bp_i];
                    bp_i += 1;
                    if code >= nd { return false; }
                    if st.dict_use_u8 { st.dict_codes_u8.push(code as! u8); }
                    else { st.dict_codes_u32.push(code); }
                    morsel_mark_valid(st, true);
                    if st.len == gfork_columns::RG_ROWS {
                        morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i);
                    }
                    r += 1;
                }
                if bw > 0 && (it.err || it.rem != 0 || rle_rem != 0 || bp_i != run_cnt) { return false; }
                total_rows += page_nvals;
                continue;
            }
            if !decode_dict_indices(vbuf[val_off..], nn_count, codes) { return false; }
            var ni: i64 = 0;
            for r in 0..page_nvals {
                let valid = !has_defs || defs[r] != 0;
                match ct {
                    .I32 => {
                        var v: i32 = 0;
                        if valid {
                            let c = codes[ni] as i64; if c >= d_u32.len { return false; }
                            v = d_u32[c] as! i32; ni += 1;
                        }
                        st.i32s.push(v);
                    },
                    .U32 => {
                        var v: u32 = 0;
                        if valid {
                            let c = codes[ni] as i64; if c >= d_u32.len { return false; }
                            v = d_u32[c]; ni += 1;
                        }
                        st.u32s.push(v);
                    },
                    .F32 => {
                        var v: f32 = 0.0;
                        if valid {
                            let c = codes[ni] as i64; if c >= d_u32.len { return false; }
                            v = binary::f32_of_bits(d_u32[c]); ni += 1;
                        }
                        st.f32s.push(v);
                    },
                    .I64 => {
                        var v: i64 = 0;
                        if valid {
                            let c = codes[ni] as i64; if c >= d_u64.len { return false; }
                            v = d_u64[c] as! i64; ni += 1;
                        }
                        st.i64s.push(v);
                    },
                    .U64 => {
                        var v: u64 = 0;
                        if valid {
                            let c = codes[ni] as i64; if c >= d_u64.len { return false; }
                            v = d_u64[c]; ni += 1;
                        }
                        st.u64s.push(v);
                    },
                    .F64 => {
                        var v: f64 = 0.0;
                        if valid {
                            let c = codes[ni] as i64; if c >= d_u64.len { return false; }
                            v = binary::f64_of_bits(d_u64[c]); ni += 1;
                        }
                        st.f64s.push(v);
                    },
                    .Dec128 => {
                        var v = u128_zero();
                        if valid {
                            let c = codes[ni] as i64; if c >= d_dec.len { return false; }
                            v = d_dec[c]; ni += 1;
                        }
                        st.decs.push(v);
                    },
                    .Str, .Jsonb => {
                        if valid {
                            let c = codes[ni] as i64;
                            if c + 1 >= d_str_offs.len { return false; }
                            let s = d_str_offs[c] as i64;
                            let e = d_str_offs[c + 1] as i64;
                            if e - s > MAX_PAGE_UNCOMP - chunk_str_bytes { return false; }
                            chunk_str_bytes += e - s;
                            st.str_data.append(d_str_data[s..e]);
                            ni += 1;
                        }
                        st.str_offs.push(st.str_data.len as! u32);
                    },
                    .Bool => { return false; },
                }
                morsel_mark_valid(st, valid);
                if st.len == gfork_columns::RG_ROWS {
                    morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i);
                }
            }
        } else {
            if ct == gfork_columns::ColType.Str && st.dict_active {
                if !morsel_bail_dict_to_raw(st, d_str_offs[..], d_str_data[..], chunk_str_bytes) { return false; }
            }
            if ct == gfork_columns::ColType.Bool {
                if enc != ENC_PLAIN && enc != ENC_RLE { return false; }
            } else if enc == ENC_BYTE_STREAM_SPLIT {
                if ct != gfork_columns::ColType.I32 && ct != gfork_columns::ColType.U32 &&
                   ct != gfork_columns::ColType.F32 && ct != gfork_columns::ColType.I64 &&
                   ct != gfork_columns::ColType.U64 && ct != gfork_columns::ColType.F64 {
                    return false;
                }
            } else if enc != ENC_PLAIN {
                return false;
            }
            let vslice_raw = vbuf[val_off..];
            if enc == ENC_BYTE_STREAM_SPLIT {
                let stride: i64 = if ct == gfork_columns::ColType.I32 || ct == gfork_columns::ColType.U32 || ct == gfork_columns::ColType.F32 { 4 } else { 8 };
                if !bss_unsplit_page(vslice_raw, stride, nn_count, bss_buf) { return false; }
            }
            let vslice = if enc == ENC_BYTE_STREAM_SPLIT { bss_buf[..] } else { vslice_raw };
            var vp: i64 = 0;
            match ct {
                .Bool => {
                    if enc == ENC_RLE {
                        nn_bools.resize(nn_count, 0);
                        if nn_count > 0 {
                            if 4 > vslice.len { return false; }
                            let rle_len = binary::u32le(vslice, 0) as i64;
                            if rle_len < 0 || rle_len > vslice.len - 4 { return false; }
                            if !gfork_columns::decode_rle_hybrid(vslice[4..4 + rle_len], 1, nn_count, nn_bools[..]) { return false; }
                        }
                        var bi: i64 = 0;
                        for r in 0..page_nvals {
                            let valid = !has_defs || defs[r] != 0;
                            var b: u8 = 0;
                            if valid { b = if nn_bools[bi] != 0 { 1 } else { 0 }; bi += 1; }
                            st.bools.push(b);
                            morsel_mark_valid(st, valid);
                            if st.len == gfork_columns::RG_ROWS { morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i); }
                        }
                    } else {
                        if ((nn_count + 7) >> 3) > vslice.len { return false; }
                        var bi: i64 = 0;
                        for r in 0..page_nvals {
                            let valid = !has_defs || defs[r] != 0;
                            var b: u8 = 0;
                            if valid { b = if ((vslice[bi >> 3] >> ((bi & 7) as! u8)) & 1) != 0 { 1 } else { 0 }; bi += 1; }
                            st.bools.push(b);
                            morsel_mark_valid(st, valid);
                            if st.len == gfork_columns::RG_ROWS { morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i); }
                        }
                    }
                },
                .I32 => {
                    if nn_count * 4 > vslice.len { return false; }
                    for r in 0..page_nvals {
                        let valid = !has_defs || defs[r] != 0;
                        var v: i32 = 0;
                        if valid { v = binary::u32le(vslice, vp) as! i32; vp += 4; }
                        st.i32s.push(v);
                        morsel_mark_valid(st, valid);
                        if st.len == gfork_columns::RG_ROWS { morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i); }
                    }
                },
                .U32 => {
                    if nn_count * 4 > vslice.len { return false; }
                    for r in 0..page_nvals {
                        let valid = !has_defs || defs[r] != 0;
                        var v: u32 = 0;
                        if valid { v = binary::u32le(vslice, vp); vp += 4; }
                        st.u32s.push(v);
                        morsel_mark_valid(st, valid);
                        if st.len == gfork_columns::RG_ROWS { morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i); }
                    }
                },
                .I64 => {
                    if nn_count * 8 > vslice.len { return false; }
                    for r in 0..page_nvals {
                        let valid = !has_defs || defs[r] != 0;
                        var v: i64 = 0;
                        if valid { v = binary::u64le(vslice, vp) as! i64; vp += 8; }
                        st.i64s.push(v);
                        morsel_mark_valid(st, valid);
                        if st.len == gfork_columns::RG_ROWS { morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i); }
                    }
                },
                .U64 => {
                    if nn_count * 8 > vslice.len { return false; }
                    for r in 0..page_nvals {
                        let valid = !has_defs || defs[r] != 0;
                        var v: u64 = 0;
                        if valid { v = binary::u64le(vslice, vp); vp += 8; }
                        st.u64s.push(v);
                        morsel_mark_valid(st, valid);
                        if st.len == gfork_columns::RG_ROWS { morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i); }
                    }
                },
                .F32 => {
                    if nn_count * 4 > vslice.len { return false; }
                    for r in 0..page_nvals {
                        let valid = !has_defs || defs[r] != 0;
                        var v: f32 = 0.0;
                        if valid { v = binary::f32_of_bits(binary::u32le(vslice, vp)); vp += 4; }
                        st.f32s.push(v);
                        morsel_mark_valid(st, valid);
                        if st.len == gfork_columns::RG_ROWS { morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i); }
                    }
                },
                .F64 => {
                    if nn_count * 8 > vslice.len { return false; }
                    for r in 0..page_nvals {
                        let valid = !has_defs || defs[r] != 0;
                        var v: f64 = 0.0;
                        if valid { v = binary::f64_of_bits(binary::u64le(vslice, vp)); vp += 8; }
                        st.f64s.push(v);
                        morsel_mark_valid(st, valid);
                        if st.len == gfork_columns::RG_ROWS { morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i); }
                    }
                },
                .Str, .Jsonb => {
                    for r in 0..page_nvals {
                        let valid = !has_defs || defs[r] != 0;
                        if valid {
                            if 4 > vslice.len - vp { return false; }
                            let slen = binary::u32le(vslice, vp) as i64;
                            vp += 4;
                            if slen < 0 || slen > vslice.len - vp || slen > MAX_PAGE_UNCOMP - chunk_str_bytes { return false; }
                            chunk_str_bytes += slen;
                            st.str_data.append(vslice[vp..vp + slen]);
                            vp += slen;
                        }
                        st.str_offs.push(st.str_data.len as! u32);
                        morsel_mark_valid(st, valid);
                        if st.len == gfork_columns::RG_ROWS { morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i); }
                    }
                },
                .Dec128 => {
                    let flen = if sc.flba_len >= 1 && sc.flba_len <= 16 { sc.flba_len as i64 } else { 16 };
                    if nn_count * flen > vslice.len { return false; }
                    for r in 0..page_nvals {
                        let valid = !has_defs || defs[r] != 0;
                        var v = u128_zero();
                        if valid {
                            v = if sc.is_decimal_be { u128_from_be_n(vslice, vp, flen) }
                                else if flen == 16 { u128_from_le_bytes(vslice, vp) }
                                else { u128_from_be_n(vslice, vp, flen) };
                            vp += flen;
                        }
                        st.decs.push(v);
                        morsel_mark_valid(st, valid);
                        if st.len == gfork_columns::RG_ROWS { morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i); }
                    }
                },
            }
        }
        total_rows += page_nvals;
    }
    if st.len > 0 {
        morsel_flush(st, ct, tbl, chunk_base, ncols, out_ci, morsel_i);
    }
    return total_rows == rg_rows;
}

// Projected zero-copy buffer reader: decodes ONLY `proj_cols` (empty = all columns)!
fn read_table_projected(bytes: const u8[:], proj_cols: const u8[:][:], tbl: gfork_columns::Table&) -> bool {
    if bytes.len < 12 { gfork_columns::table_reset(tbl); return false; }
    if bytes[0] != 'P' || bytes[1] != 'A' || bytes[2] != 'R' || bytes[3] != '1' {
        gfork_columns::table_reset(tbl);
        return false;
    }
    let n = bytes.len;
    if bytes[n - 4] != 'P' || bytes[n - 3] != 'A' || bytes[n - 2] != 'R' || bytes[n - 1] != '1' {
        gfork_columns::table_reset(tbl);
        return false;
    }
    let flen = binary::u32le(bytes, n - 8) as i64;
    if flen <= 0 || flen > n - 12 { gfork_columns::table_reset(tbl); return false; }
    let footer_end = n - 8;
    let footer_start = footer_end - flen;

    var meta = ParquetFileMeta {};
    if !parse_footer_meta(bytes[footer_start..footer_end], meta) { gfork_columns::table_reset(tbl); return false; }
    var orig_idxs: i64[>..] = [];
    if proj_cols.len == 0 {
        for ci in 0..meta.schema.len { orig_idxs.push(ci); }
    } else {
        for pname in proj_cols {
            let ci = meta_col_index(meta, pname);
            if ci < 0 { gfork_columns::table_reset(tbl); return false; }
            orig_idxs.push(ci);
        }
    }
    gfork_columns::table_reset(tbl);
    let out_ncols = orig_idxs.len;
    for oi in orig_idxs {
        let sc = meta.schema[oi];
        gfork_columns::table_add_col(tbl, meta.name_pool[sc.name_off..sc.name_off + sc.name_len],
                                     sc.col_type, sc.nullable);
    }

    for rg_i in 0..meta.rgs.len {
        let rgd = meta.rgs[rg_i];
        if rgd.col_count != meta.schema.len || rgd.num_rows < 0 || rgd.num_rows > MAX_STREAM_CHUNK_VALS { return false; }
        let morsels = if rgd.num_rows == 0 { 1 } else { (rgd.num_rows + gfork_columns::RG_ROWS - 1) / gfork_columns::RG_ROWS };
        let chunk_base = tbl.chunks.len;
        if rgd.num_rows == 0 {
            gfork_columns::push_rg_header(tbl, 0);
        } else {
            var r0: i64 = 0;
            while r0 < rgd.num_rows {
                let take = min(gfork_columns::RG_ROWS, rgd.num_rows - r0);
                gfork_columns::push_rg_header(tbl, take);
                r0 += take;
            }
        }
        tbl.chunks.resize(chunk_base + morsels * out_ncols, gfork_columns::ChunkMeta {});
        for out_ci in 0..out_ncols {
            let orig_ci = orig_idxs[out_ci];
            let cm = meta.cols[rgd.col_start + orig_ci];
            let sc = meta.schema[orig_ci];
            if rgd.num_rows == 0 {
                if !decode_col_chunk_morsels(bytes[0..0], cm, sc, 0, tbl, chunk_base, out_ncols, out_ci) {
                    return false;
                }
                continue;
            }
            let off, clen = meta_col_byte_span(meta, rg_i, orig_ci);
            if off < 4 || clen < 0 || off > footer_start || clen > footer_start - off { return false; }
            if !decode_col_chunk_morsels(bytes[off..off + clen], cm, sc, rgd.num_rows, tbl, chunk_base, out_ncols, out_ci) {
                return false;
            }
        }
    }
    return true;
}

fn read_table(bytes: const u8[:], tbl: gfork_columns::Table&) -> bool {
    return read_table_projected(bytes, [], tbl);
}

// Late-materialization telemetry for `scan_parquet_str_eq_sum_f64`.
struct LateMatStats {
    rgs_pruned:            i64 = 0,
    filter_pages_pruned:   i64 = 0,
    measure_pages_skipped: i64 = 0,
    rle_dict_pages:        i64 = 0,
}

// Stage 53B (Parts A+B): Zero-materialization late-mat Parquet `SUM(val_col) WHERE filter_col == needle`!
// Combines RG `BYTE_ARRAY` stats pruning + V1/V2 PageHdr `Statistics` pruning (`PruneMode.Safe` / `Off`)
// + `RleRunIter` dict-run pushdown + skipping measure-page decompression whenever `SelMask == 0`!
fn scan_parquet_str_eq_sum_f64(bytes: const u8[:], filter_col_name: const u8[:], needle: const u8[:],
                               val_col_name: const u8[:], prune_mode: PruneMode,
                               stats_out: LateMatStats&) -> f64, i64, bool {
    stats_out = LateMatStats {};
    if bytes.len < 12 { return 0.0, 0, false; }
    let n = bytes.len;
    if bytes[0] != 'P' || bytes[1] != 'A' || bytes[2] != 'R' || bytes[3] != '1' ||
       bytes[n - 4] != 'P' || bytes[n - 3] != 'A' || bytes[n - 2] != 'R' || bytes[n - 1] != '1' {
        return 0.0, 0, false;
    }
    let flen = binary::u32le(bytes, n - 8) as i64;
    if flen <= 0 || flen > n - 12 { return 0.0, 0, false; }
    let footer_end = n - 8;
    let footer_start = footer_end - flen;
    var meta = ParquetFileMeta {};
    if !parse_footer_meta(bytes[footer_start..footer_end], meta) { return 0.0, 0, false; }
    let fci = meta_col_index(meta, filter_col_name);
    let vci = meta_col_index(meta, val_col_name);
    if fci < 0 || vci < 0 { return 0.0, 0, false; }
    let fsc = meta.schema[fci];
    let vsc = meta.schema[vci];
    if fsc.col_type != gfork_columns::ColType.Str || vsc.col_type != gfork_columns::ColType.F64 {
        return 0.0, 0, false;
    }

    var total_sum: f64 = 0.0;
    var total_cnt: i64 = 0;
    var pstat_pool: u8[>..] = [];
    var vbuf: u8[>..] = [];
    var bss_buf: u8[>..] = [];
    var defs: u32[>..] = [];
    var sel_words: u64[>..] = [];
    var hit_mask: u64[>..] = [];
    var d_str_offs: u32[>..] = [];
    var d_str_data: u8[>..] = [];
    var page_sel: u64[>..] = [];
    var page_obs: u64[>..] = [];

    let max_page_vals = MAX_PAGE_UNCOMP / 4;
    for rg_i in 0..meta.rgs.len {
        let rgd = meta.rgs[rg_i];
        if rgd.col_count != meta.schema.len || rgd.num_rows < 0 || rgd.num_rows > MAX_STREAM_CHUNK_VALS {
            return 0.0, 0, false;
        }
        if rgd.num_rows == 0 { continue; }
        if !meta_rg_may_match_bytes(meta, rg_i, fci, 0, needle, prune_mode) {
            stats_out.rgs_pruned += 1;
            continue;
        }
        if rgd.col_start < 0 || rgd.col_start > meta.cols.len - rgd.col_count { return 0.0, 0, false; }
        let fcm = meta.cols[rgd.col_start + fci];
        let vcm = meta.cols[rgd.col_start + vci];
        let foff, fclen = meta_col_byte_span(meta, rg_i, fci);
        let voff, vclen = meta_col_byte_span(meta, rg_i, vci);
        if foff < 4 || fclen < 0 || foff > footer_start || fclen > footer_start - foff { return 0.0, 0, false; }
        if voff < 4 || vclen < 0 || voff > footer_start || vclen > footer_start - voff { return 0.0, 0, false; }
        let fchunk = bytes[foff..foff + fclen];
        let vchunk = bytes[voff..voff + vclen];

        // 1. Evaluate filter column into `sel_words` (page-stats prune + zero-mat `RleRunIter` dict pushdown!)
        let nw_rg = (rgd.num_rows + 63) >> 6;
        sel_words.clear();
        sel_words.resize(nw_rg, 0);
        var rg_sel_cnt: i64 = 0;
        var has_dict = false;
        d_str_offs.clear(); d_str_data.clear(); hit_mask.clear();
        var dict_any_hit = false;
        var pos: i64 = 0;
        var row0: i64 = 0;
        var ph = PageHdr {};
        while row0 < rgd.num_rows {
            if pos >= fchunk.len || !parse_page_header_stats(fchunk, pos, ph, pstat_pool) { return 0.0, 0, false; }
            if ph.comp_sz < 0 || ph.comp_sz > fchunk.len - pos { return 0.0, 0, false; }
            let payload = fchunk[pos..pos + ph.comp_sz];
            pos += ph.comp_sz;
            if ph.ptype == PAGE_DICTIONARY {
                if has_dict { return 0.0, 0, false; }
                if !decompress_page_payload(payload, fcm.codec, ph.uncomp_sz, vbuf) { return 0.0, 0, false; }
                if ph.d_nvals < 0 || ph.d_nvals > vbuf.len / 4 { return 0.0, 0, false; }
                d_str_offs.clear(); d_str_data.clear(); d_str_offs.push(0);
                hit_mask.clear(); hit_mask.resize((ph.d_nvals + 63) >> 6, 0);
                dict_any_hit = false;
                var p: i64 = 0;
                for di in 0..ph.d_nvals {
                    if 4 > vbuf.len - p { return 0.0, 0, false; }
                    let slen = binary::u32le(vbuf[..], p) as i64;
                    p += 4;
                    if slen < 0 || slen > vbuf.len - p { return 0.0, 0, false; }
                    let sv = vbuf[p..p + slen];
                    if sv.len == needle.len && compare(sv, needle) == 0 {
                        hit_mask[di >> 6] |= (1 as u64) << ((di & 63) as! u64);
                        dict_any_hit = true;
                    }
                    d_str_data.append(sv);
                    p += slen;
                    d_str_offs.push(d_str_data.len as! u32);
                }
                has_dict = true;
                continue;
            }
            let page_nvals = if ph.ptype == PAGE_DATA_V2 { ph.v2_nvals } else if ph.ptype == PAGE_DATA_V1 { ph.v1_nvals } else { -1 };
            let enc = if ph.ptype == PAGE_DATA_V2 { ph.v2_enc } else { ph.v1_enc };
            if page_nvals < 0 || page_nvals > rgd.num_rows - row0 || page_nvals > max_page_vals { return 0.0, 0, false; }
            // Page-level `Statistics` prune BEFORE decompression!
            if !page_may_match_bytes(pstat_pool[..], ph, page_nvals, 0, needle, prune_mode) {
                stats_out.filter_pages_pruned += 1;
                row0 += page_nvals;
                continue;
            }
            let is_dict_page = (enc == ENC_RLE_DICTIONARY || enc == ENC_PLAIN_DICTIONARY);
            if is_dict_page && has_dict && !dict_any_hit {
                // Zero matching entries in dictionary -> skip page decompression completely!
                stats_out.filter_pages_pruned += 1;
                row0 += page_nvals;
                continue;
            }
            var has_defs = false;
            var nn_count: i64 = page_nvals;
            var val_off: i64 = 0;
            if ph.ptype == PAGE_DATA_V2 {
                if ph.v2_rep_len != 0 || ph.v2_def_len < 0 || ph.v2_def_len > ph.comp_sz || ph.v2_def_len > ph.uncomp_sz { return 0.0, 0, false; }
                if ph.v2_def_len > 0 {
                    has_defs = true;
                    defs.resize(page_nvals, 0);
                    if !gfork_columns::decode_rle_hybrid(payload[0..ph.v2_def_len], 1, page_nvals, defs[..]) { return 0.0, 0, false; }
                    nn_count = 0;
                    for r in 0..page_nvals { if defs[r] != 0 { nn_count += 1; } }
                }
                let vc = if ph.v2_is_comp { fcm.codec } else { CODEC_UNCOMPRESSED };
                if !decompress_page_payload(payload[ph.v2_def_len..ph.comp_sz], vc, ph.uncomp_sz - ph.v2_def_len, vbuf) { return 0.0, 0, false; }
            } else {
                if !decompress_page_payload(payload, fcm.codec, ph.uncomp_sz, vbuf) { return 0.0, 0, false; }
                if fsc.nullable {
                    if 4 > vbuf.len { return 0.0, 0, false; }
                    let dlen = binary::u32le(vbuf[..], 0) as i64;
                    if dlen < 0 || dlen > vbuf.len - 4 { return 0.0, 0, false; }
                    has_defs = true;
                    defs.resize(page_nvals, 0);
                    if !gfork_columns::decode_rle_hybrid(vbuf[4..4 + dlen], 1, page_nvals, defs[..]) { return 0.0, 0, false; }
                    nn_count = 0;
                    for r in 0..page_nvals { if defs[r] != 0 { nn_count += 1; } }
                    val_off = 4 + dlen;
                }
            }
            if is_dict_page {
                if !has_dict { return 0.0, 0, false; }
                stats_out.rle_dict_pages += 1;
                let nd = d_str_offs.len - 1;
                let ds = vbuf[val_off..];
                if nn_count > 0 {
                    if ds.len < 1 { return 0.0, 0, false; }
                    let bw = ds[0] as i64;
                    if bw == 0 {
                        if nd <= 0 { return 0.0, 0, false; }
                        if (hit_mask[0] & 1) != 0 {
                            if !has_defs {
                                gfork_columns::bitset_set_range(sel_words[..], row0, page_nvals);
                                rg_sel_cnt += page_nvals;
                            } else {
                                for r in 0..page_nvals {
                                    if defs[r] != 0 {
                                        let gr = row0 + r;
                                        sel_words[gr >> 6] |= (1 as u64) << ((gr & 63) as! u64);
                                        rg_sel_cnt += 1;
                                    }
                                }
                            }
                        }
                    } else {
                        let mcnt, ok_p = gfork_columns::rle_dict_filter_pushdown(
                            ds[1..], bw, nn_count, nd, hit_mask[..], page_sel, page_obs);
                        if !ok_p { return 0.0, 0, false; }
                        if mcnt > 0 {
                            if !has_defs {
                                for r in 0..page_nvals {
                                    if ((page_sel[r >> 6] >> ((r & 63) as! u64)) & 1) != 0 {
                                        let gr = row0 + r;
                                        sel_words[gr >> 6] |= (1 as u64) << ((gr & 63) as! u64);
                                        rg_sel_cnt += 1;
                                    }
                                }
                            } else {
                                var ni: i64 = 0;
                                for r in 0..page_nvals {
                                    if defs[r] != 0 {
                                        if ((page_sel[ni >> 6] >> ((ni & 63) as! u64)) & 1) != 0 {
                                            let gr = row0 + r;
                                            sel_words[gr >> 6] |= (1 as u64) << ((gr & 63) as! u64);
                                            rg_sel_cnt += 1;
                                        }
                                        ni += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            } else if enc == ENC_PLAIN {
                let vslice = vbuf[val_off..];
                var vp: i64 = 0;
                for r in 0..page_nvals {
                    if !has_defs || defs[r] != 0 {
                        if 4 > vslice.len - vp { return 0.0, 0, false; }
                        let slen = binary::u32le(vslice, vp) as i64;
                        vp += 4;
                        if slen < 0 || slen > vslice.len - vp { return 0.0, 0, false; }
                        if slen == needle.len && compare(vslice[vp..vp + slen], needle) == 0 {
                            let gr = row0 + r;
                            sel_words[gr >> 6] |= (1 as u64) << ((gr & 63) as! u64);
                            rg_sel_cnt += 1;
                        }
                        vp += slen;
                    }
                }
            } else {
                return 0.0, 0, false;
            }
            row0 += page_nvals;
        }
        if rg_sel_cnt == 0 {
            // Skip measure column completely for this RG!
            var vpos: i64 = 0;
            var vrow0: i64 = 0;
            while vrow0 < rgd.num_rows && vpos < vchunk.len {
                if !parse_page_header_stats(vchunk, vpos, ph, pstat_pool) { return 0.0, 0, false; }
                if ph.comp_sz < 0 || ph.comp_sz > vchunk.len - vpos { return 0.0, 0, false; }
                vpos += ph.comp_sz;
                if ph.ptype == PAGE_DICTIONARY { continue; }
                let pn = if ph.ptype == PAGE_DATA_V2 { ph.v2_nvals } else if ph.ptype == PAGE_DATA_V1 { ph.v1_nvals } else { -1 };
                if pn < 0 || pn > rgd.num_rows - vrow0 || pn > max_page_vals { return 0.0, 0, false; }
                vrow0 += pn;
                stats_out.measure_pages_skipped += 1;
            }
            if vrow0 != rgd.num_rows { return 0.0, 0, false; }
            continue;
        }

        // 2. Late-materialize measure column: skip decompressing any measure page with 0 selected rows!
        var vpos: i64 = 0;
        var vrow0: i64 = 0;
        var vd_u64: u64[>..] = [];
        var has_vdict = false;
        var vcodes: u32[>..] = [];
        while vrow0 < rgd.num_rows {
            if vpos >= vchunk.len || !parse_page_header_stats(vchunk, vpos, ph, pstat_pool) { return 0.0, 0, false; }
            if ph.comp_sz < 0 || ph.comp_sz > vchunk.len - vpos { return 0.0, 0, false; }
            let payload = vchunk[vpos..vpos + ph.comp_sz];
            vpos += ph.comp_sz;
            if ph.ptype == PAGE_DICTIONARY {
                if has_vdict { return 0.0, 0, false; }
                if !decompress_page_payload(payload, vcm.codec, ph.uncomp_sz, vbuf) { return 0.0, 0, false; }
                if ph.d_nvals < 0 || ph.d_nvals > vbuf.len / 8 { return 0.0, 0, false; }
                vd_u64.clear();
                for k in 0..ph.d_nvals { vd_u64.push(binary::u64le(vbuf[..], k * 8)); }
                has_vdict = true;
                continue;
            }
            let page_nvals = if ph.ptype == PAGE_DATA_V2 { ph.v2_nvals } else if ph.ptype == PAGE_DATA_V1 { ph.v1_nvals } else { -1 };
            let enc = if ph.ptype == PAGE_DATA_V2 { ph.v2_enc } else { ph.v1_enc };
            if page_nvals < 0 || page_nvals > rgd.num_rows - vrow0 || page_nvals > max_page_vals { return 0.0, 0, false; }
            var any_sel = false;
            for r in 0..page_nvals {
                let gr = vrow0 + r;
                if ((sel_words[gr >> 6] >> ((gr & 63) as! u64)) & 1) != 0 { any_sel = true; break; }
            }
            if !any_sel {
                stats_out.measure_pages_skipped += 1;
                vrow0 += page_nvals;
                continue;
            }
            var has_defs = false;
            var nn_count: i64 = page_nvals;
            var val_off: i64 = 0;
            if ph.ptype == PAGE_DATA_V2 {
                if ph.v2_rep_len != 0 || ph.v2_def_len < 0 || ph.v2_def_len > ph.comp_sz || ph.v2_def_len > ph.uncomp_sz { return 0.0, 0, false; }
                if ph.v2_def_len > 0 {
                    has_defs = true;
                    defs.resize(page_nvals, 0);
                    if !gfork_columns::decode_rle_hybrid(payload[0..ph.v2_def_len], 1, page_nvals, defs[..]) { return 0.0, 0, false; }
                    nn_count = 0;
                    for r in 0..page_nvals { if defs[r] != 0 { nn_count += 1; } }
                }
                let vc = if ph.v2_is_comp { vcm.codec } else { CODEC_UNCOMPRESSED };
                if !decompress_page_payload(payload[ph.v2_def_len..ph.comp_sz], vc, ph.uncomp_sz - ph.v2_def_len, vbuf) { return 0.0, 0, false; }
            } else {
                if !decompress_page_payload(payload, vcm.codec, ph.uncomp_sz, vbuf) { return 0.0, 0, false; }
                if vsc.nullable {
                    if 4 > vbuf.len { return 0.0, 0, false; }
                    let dlen = binary::u32le(vbuf[..], 0) as i64;
                    if dlen < 0 || dlen > vbuf.len - 4 { return 0.0, 0, false; }
                    has_defs = true;
                    defs.resize(page_nvals, 0);
                    if !gfork_columns::decode_rle_hybrid(vbuf[4..4 + dlen], 1, page_nvals, defs[..]) { return 0.0, 0, false; }
                    nn_count = 0;
                    for r in 0..page_nvals { if defs[r] != 0 { nn_count += 1; } }
                    val_off = 4 + dlen;
                }
            }
            if enc == ENC_RLE_DICTIONARY || enc == ENC_PLAIN_DICTIONARY {
                if !has_vdict || !decode_dict_indices(vbuf[val_off..], nn_count, vcodes) { return 0.0, 0, false; }
                var ni: i64 = 0;
                for r in 0..page_nvals {
                    let valid = !has_defs || defs[r] != 0;
                    if valid {
                        let gr = vrow0 + r;
                        if ((sel_words[gr >> 6] >> ((gr & 63) as! u64)) & 1) != 0 {
                            let c = vcodes[ni] as i64;
                            if c >= vd_u64.len { return 0.0, 0, false; }
                            let fv = binary::f64_of_bits(vd_u64[c]);
                            if fv == fv { total_sum += fv; total_cnt += 1; }
                        }
                        ni += 1;
                    }
                }
            } else if enc == ENC_PLAIN || enc == ENC_BYTE_STREAM_SPLIT {
                let vraw = vbuf[val_off..];
                if enc == ENC_BYTE_STREAM_SPLIT {
                    if !bss_unsplit_page(vraw, 8, nn_count, bss_buf) { return 0.0, 0, false; }
                } else {
                    if nn_count * 8 > vraw.len { return 0.0, 0, false; }
                }
                let vslice = if enc == ENC_BYTE_STREAM_SPLIT { bss_buf[..] } else { vraw };
                var ni: i64 = 0;
                for r in 0..page_nvals {
                    let valid = !has_defs || defs[r] != 0;
                    if valid {
                        let gr = vrow0 + r;
                        if ((sel_words[gr >> 6] >> ((gr & 63) as! u64)) & 1) != 0 {
                            let fv = binary::f64_of_bits(binary::u64le(vslice, ni * 8));
                            if fv == fv { total_sum += fv; total_cnt += 1; }
                        }
                        ni += 1;
                    }
                }
            } else {
                return 0.0, 0, false;
            }
            vrow0 += page_nvals;
        }
    }
    return total_sum, total_cnt, true;
}

// Generic zero-dependency `<C>` S3 / `SimS3` / `ContentStore` projected Parquet reader:
// Fetches the tail footer in 1 RTT (`::obj_get_suffix`), then reads ONLY the exact byte spans
// of requested `proj_cols` via `::obj_get_range` (<15% bytes fetched on 1-of-10 column projection!).
fn open_parquet_s3_projected<C>(store: C&, key: const u8[:], proj_cols: const u8[:][:],
                                tbl: gfork_columns::Table&, tail_hint: i64 = 4096) -> bool {
    gfork_columns::table_reset(tbl);
    let hint = if tail_hint < 64 { 64 } else { tail_hint };
    var tail: u8[>..] = [];
    var total_size: i64 = 0;
    if !::obj_get_suffix(store, key, hint, tail, total_size) { return false; }
    if total_size < 12 || tail.len < 8 { return false; }
    let tn = tail.len;
    if tail[tn - 4] != 'P' || tail[tn - 3] != 'A' || tail[tn - 2] != 'R' || tail[tn - 1] != '1' {
        return false;
    }
    let flen = binary::u32le(tail[..], tn - 8) as i64;
    if flen <= 0 || flen > total_size - 12 || flen > MAX_PAGE_UNCOMP { return false; }

    var meta = ParquetFileMeta {};
    var footer_buf: u8[>..] = [];
    if flen + 8 <= tn {
        if !parse_footer_meta(tail[tn - 8 - flen..tn - 8], meta) { return false; }
    } else {
        if !::obj_get_range(store, key, total_size - 8 - flen, flen, footer_buf) { return false; }
        if footer_buf.len != flen { return false; }
        if !parse_footer_meta(footer_buf[..], meta) { return false; }
    }

    var orig_idxs: i64[>..] = [];
    if proj_cols.len == 0 {
        for ci in 0..meta.schema.len { orig_idxs.push(ci); }
    } else {
        for pname in proj_cols {
            let ci = meta_col_index(meta, pname);
            if ci < 0 { return false; }
            orig_idxs.push(ci);
        }
    }
    let out_ncols = orig_idxs.len;
    for oi in orig_idxs {
        let sc = meta.schema[oi];
        gfork_columns::table_add_col(tbl, meta.name_pool[sc.name_off..sc.name_off + sc.name_len],
                                     sc.col_type, sc.nullable);
    }

    var raw_chunk: u8[>..] = [];
    let footer_off = total_size - 8 - flen;
    for rg_i in 0..meta.rgs.len {
        let rgd = meta.rgs[rg_i];
        if rgd.col_count != meta.schema.len || rgd.num_rows < 0 || rgd.num_rows > MAX_STREAM_CHUNK_VALS { return false; }
        let morsels = if rgd.num_rows == 0 { 1 } else { (rgd.num_rows + gfork_columns::RG_ROWS - 1) / gfork_columns::RG_ROWS };
        let chunk_base = tbl.chunks.len;
        if rgd.num_rows == 0 {
            gfork_columns::push_rg_header(tbl, 0);
        } else {
            var r0: i64 = 0;
            while r0 < rgd.num_rows {
                let take = min(gfork_columns::RG_ROWS, rgd.num_rows - r0);
                gfork_columns::push_rg_header(tbl, take);
                r0 += take;
            }
        }
        tbl.chunks.resize(chunk_base + morsels * out_ncols, gfork_columns::ChunkMeta {});
        for out_ci in 0..out_ncols {
            let orig_ci = orig_idxs[out_ci];
            let cm = meta.cols[rgd.col_start + orig_ci];
            let sc = meta.schema[orig_ci];
            if rgd.num_rows == 0 {
                if !decode_col_chunk_morsels(raw_chunk[0..0], cm, sc, 0, tbl, chunk_base, out_ncols, out_ci) {
                    return false;
                }
                continue;
            }
            let off, clen = meta_col_byte_span(meta, rg_i, orig_ci);
            if off < 4 || clen <= 0 || off > footer_off || clen > footer_off - off { return false; }
            if !::obj_get_range(store, key, off, clen, raw_chunk) { return false; }
            if raw_chunk.len != clen { return false; }
            if !decode_col_chunk_morsels(raw_chunk[..], cm, sc, rgd.num_rows, tbl, chunk_base, out_ncols, out_ci) {
                return false;
            }
        }
    }
    return true;
}

// 95/5 zero-config lazy projected file opener: `mmap_open_shared_lazy` (NEVER `MADV_RANDOM`!) on native OSes.
fn open_parquet_projected(path: const u8[:], proj_cols: const u8[:][:], tbl: gfork_columns::Table&) -> bool {
    #if TARGET_OS != "wasi" {
        let pg, mok = ::mmap_open_shared_lazy(path);
        if mok {
            let ok = read_table_projected(::shared_view(pg), proj_cols, tbl);
            ::shared_release(pg);
            return ok;
        }
        ::shared_release(pg);
    }
    let raw, ok = ::read_file(path);
    if !ok || raw.len == 0 { return false; }
    return read_table_projected(raw[..], proj_cols, tbl);
}

// 95/5 zero-config file opener: lazy `mmap_open_shared_lazy` on native OSes (WASI falls back to `read_file`).
fn open_parquet(path: const u8[:], tbl: gfork_columns::Table&) -> bool {
    return open_parquet_projected(path, [], tbl);
}

// Stage 53A: Multi-RG `u32` column-chunk decoder & fused filter-groupby (superseding `stdlib/parquet_par.goose`).
pure fn validate_u32_chunk_rg(raw_len: i64, meta: const ParquetFileMeta&,
                              val_ci: i64, rgi: i64, coff: i64, clen: i64) -> i64, bool {
    if rgi < 0 || rgi >= meta.rgs.len { return -1, false; }
    let rg = meta.rgs[rgi];
    if rg.col_start < 0 || val_ci >= rg.col_count ||
       rg.col_start >= meta.cols.len || val_ci >= meta.cols.len - rg.col_start { return -1, false; }
    if coff < 0 || clen < 0 || coff > raw_len || clen > raw_len - coff { return -1, false; }
    return rg.col_start + val_ci, true;
}

fn decode_u32_col_chunks(raw_chunks: const u8[:], meta: const ParquetFileMeta&,
                         val_ci: i64, kept_rgs: const i64[:],
                         chunk_offs: const i64[:], chunk_lens: const i64[:],
                         out_row_offs: const i64[:], out_vals: u32[:]) -> bool {
    let nk = kept_rgs.len;
    if nk == 0 { return true; }
    if val_ci < 0 || val_ci >= meta.schema.len { return false; }
    if chunk_offs.len != nk || chunk_lens.len != nk || out_row_offs.len != nk { return false; }
    let col_null = meta.schema[val_ci].nullable;
    var prev_end: i64 = 0;
    for ki in 0..nk {
        let cm_i, ok_rg = validate_u32_chunk_rg(raw_chunks.len, meta, val_ci, kept_rgs[ki], chunk_offs[ki], chunk_lens[ki]);
        if !ok_rg { return false; }
        let cm = meta.cols[cm_i];
        let roff = out_row_offs[ki];
        if cm.num_values < 0 || roff < prev_end || roff > out_vals.len || cm.num_values > out_vals.len - roff {
            return false;
        }
        prev_end = roff + cm.num_values;
    }
    var scratch: u32[>..] = [];
    for ki in 0..nk {
        let rg = meta.rgs[kept_rgs[ki]];
        let cm = meta.cols[rg.col_start + val_ci];
        let coff = chunk_offs[ki];
        let clen = chunk_lens[ki];
        if !decode_u32_col_chunk(raw_chunks[coff..coff + clen], cm, col_null, scratch) { return false; }
        if scratch.len != cm.num_values { return false; }
        let roff = out_row_offs[ki];
        for r in 0..scratch.len { out_vals[roff + r] = scratch[r]; }
    }
    return true;
}

struct U32GroupSlot64 {
    sums: u64[64] = [0; 64],
    cnts: i64[64] = [0; 64],
}

fn filter_groupby_u32_chunks(raw_chunks: const u8[:], meta: const ParquetFileMeta&,
                             val_ci: i64, kept_rgs: const i64[:],
                             chunk_offs: const i64[:], chunk_lens: const i64[:],
                             thresh: u32, num_groups: i64,
                             out_sums: u64[>..]&, out_counts: i64[>..]&) -> bool {
    out_sums.clear();
    out_counts.clear();
    if num_groups <= 0 || num_groups > 64 { return false; }
    let nk = kept_rgs.len;
    if nk == 0 {
        out_sums.resize(num_groups, 0);
        out_counts.resize(num_groups, 0);
        return true;
    }
    if val_ci < 0 || val_ci >= meta.schema.len { return false; }
    if chunk_offs.len != nk || chunk_lens.len != nk { return false; }
    var row_offs: i64[>..] = [];
    var total_vals: i64 = 0;
    for ki in 0..nk {
        let cm_i, ok_rg = validate_u32_chunk_rg(raw_chunks.len, meta, val_ci, kept_rgs[ki], chunk_offs[ki], chunk_lens[ki]);
        if !ok_rg { return false; }
        let nv = meta.cols[cm_i].num_values;
        if nv < 0 || nv > MAX_STREAM_CHUNK_VALS - total_vals { return false; }
        row_offs.push(total_vals);
        total_vals += nv;
    }
    var all_vals: u32[>..] = [];
    all_vals.resize(total_vals, 0);
    if !decode_u32_col_chunks(raw_chunks, meta, val_ci, kept_rgs, chunk_offs, chunk_lens, row_offs[..], all_vals[..]) {
        return false;
    }
    out_sums.resize(num_groups, 0);
    out_counts.resize(num_groups, 0);
    if total_vals == 0 { return true; }
    let ng = num_groups as! u32;
    let nw = min(max(hardware_threads(), 1), max(total_vals / 4096, 1));
    if nw == 1 || total_vals < 1024 {
        for v in all_vals {
            if v > thresh {
                let g: i64 = v % ng;
                out_sums[g] += v;
                out_counts[g] += 1;
            }
        }
        return true;
    }
    var slots: U32GroupSlot64[>..] = [];
    slots.resize(nw, U32GroupSlot64 {});
    par for wi in 0..nw {
        let lo = (wi * total_vals) / nw;
        let hi = ((wi + 1) * total_vals) / nw;
        var loc = U32GroupSlot64 {};
        for idx in lo..hi {
            let v = all_vals[idx];
            if v > thresh {
                let g: i64 = v % ng;
                loc.sums[g] += v;
                loc.cnts[g] += 1;
            }
        }
        slots[wi] = loc;
    }
    for wi in 0..nw {
        for g in 0..num_groups {
            out_sums[g] += slots[wi].sums[g];
            out_counts[g] += slots[wi].cnts[g];
        }
    }
    return true;
}
