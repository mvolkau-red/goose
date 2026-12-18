// Apache Parquet v2 Zero-ETL Reader & Writer for GforkColumns (Phase 35 / Stage 35A).
// Implements exact PAR1 framing, Thrift TCompactProtocol (with full unknown-field skip),
// DataPageHeaderV2 + DictionaryPageHeader, PLAIN / RLE_DICTIONARY / Hybrid-RLE-BitPack,
// UNCOMPRESSED & ZSTD (codec=6), nullable def_levels (max_def=1), and ColumnMetaData Statistics.
import std;
import os;
import binary;
import zstd;
import gfork_columns;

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

const CONV_NONE:     i32 = -1;
const CONV_UTF8:     i32 = 0;
const CONV_UINT_32:  i32 = 13;
const CONV_UINT_64:  i32 = 14;

const ENC_PLAIN:            i32 = 0;
const ENC_PLAIN_DICTIONARY: i32 = 2;
const ENC_RLE:              i32 = 3;
const ENC_RLE_DICTIONARY:   i32 = 8;
const CODEC_UNCOMPRESSED:   i32 = 0;
const CODEC_ZSTD:           i32 = 6;
const PAGE_DATA_V1:         i32 = 0;
const PAGE_DICTIONARY:      i32 = 2;
const PAGE_DATA_V2:         i32 = 3;
const REP_REQUIRED:       i32 = 0;
const REP_OPTIONAL:       i32 = 1;
const MAX_PAGE_UNCOMP:    i64 = 67108864; // 64 MiB untrusted page decompression cap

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
    for b in s { out.push(b); }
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
        .Dec128 => { return PT_FLBA, CONV_NONE, 16; },
    }
    return PT_INT64, CONV_NONE, 0;
}

fn parquet_to_col_type(pt: i32, conv: i32, tlen: i32) -> gfork_columns::ColType, bool {
    if pt == PT_BOOLEAN { return gfork_columns::ColType.Bool, true; }
    if pt == PT_INT32 {
        return if conv == CONV_UINT_32 { gfork_columns::ColType.U32 } else { gfork_columns::ColType.I32 }, true;
    }
    if pt == PT_INT64 {
        return if conv == CONV_UINT_64 { gfork_columns::ColType.U64 } else { gfork_columns::ColType.I64 }, true;
    }
    if pt == PT_FLOAT { return gfork_columns::ColType.F32, true; }
    if pt == PT_DOUBLE { return gfork_columns::ColType.F64, true; }
    if pt == PT_BYTE_ARRAY { return gfork_columns::ColType.Str, true; }
    if pt == PT_FLBA && tlen == 16 { return gfork_columns::ColType.Dec128, true; }
    return gfork_columns::ColType.I64, false;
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
            if lo_b == 0 { lo_b = 0x80000000; } // Parquet spec: float min 0.0 -> -0.0
            binary::put_u32le(m.min_bytes[..], 0, lo_b);
            binary::put_u32le(m.max_bytes[..], 0, binary::bits_of_f32(sortable_u32_to_f32(cm.zone.max_u64 as! u32)));
            m.minmax_len = 4;
        },
        .F64 => {
            var lo_b = binary::bits_of_f64(sortable_u64_to_f64(cm.zone.min_u64));
            if lo_b == 0 { lo_b = 0x8000000000000000; } // Parquet spec: float min 0.0 -> -0.0
            binary::put_u64le(m.min_bytes[..], 0, lo_b);
            binary::put_u64le(m.max_bytes[..], 0, binary::bits_of_f64(sortable_u64_to_f64(cm.zone.max_u64)));
            m.minmax_len = 8;
        },
        _ => {},
    }
}

fn write_dict_page(out: u8[>..]&, tbl: const gfork_columns::Table&,
                   cm: const gfork_columns::ChunkMeta&, use_zstd: bool) -> i64, i64 {
    var raw: u8[>..] = [];
    for d in 0..cm.dict_count {
        let sv = gfork_columns::dict_entry(tbl, cm, d);
        binary::write_u32le(raw, sv.len as! u32);
        for b in sv { raw.push(b); }
    }
    var payload: u8[>..] = [];
    if use_zstd && raw.len > 0 { zstd::compress(raw[..], payload); }
    else { for b in raw { payload.push(b); } }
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
    for b in payload { out.push(b); }
    return hdr_len + raw.len, hdr_len + payload.len;
}

fn write_table(tbl: const gfork_columns::Table&, use_zstd: bool = true) -> u8[>..] {
    var out: u8[>..] = [];
    out.push('P'); out.push('A'); out.push('R'); out.push('1');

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

            let use_dict = (spec.col_type == gfork_columns::ColType.Str &&
                            c.codec == gfork_columns::Codec.Dict && c.dict_count > 0);
            if use_dict {
                cm.has_dict = true;
                cm.dict_page_off = out.len;
                let du, dc = write_dict_page(out, tbl, c, use_zstd);
                cm.uncomp_size += du;
                cm.comp_size += dc;
            }
            cm.data_page_off = out.len;

            var def_bytes: u8[>..] = [];
            var num_nulls: i64 = 0;
            if col_opt[ci] != 0 {
                var defs: u32[>..] = [];
                defs.resize(nrows, 0);
                for r in 0..nrows {
                    if gfork_columns::chunk_is_valid(tbl, c, r) { defs[r] = 1; }
                    else { defs[r] = 0; num_nulls += 1; }
                }
                gfork_columns::encode_rle_hybrid(defs[..], 1, def_bytes);
            }
            cm.null_count = num_nulls;

            var raw_vals: u8[>..] = [];
            if use_dict {
                cm.enc = ENC_RLE_DICTIONARY;
                var nn_codes: u32[>..] = [];
                var max_code: u32 = 0;
                for r in 0..nrows {
                    if gfork_columns::chunk_is_valid(tbl, c, r) {
                        let code = tbl.u32s[c.off + r];
                        nn_codes.push(code);
                        if code > max_code { max_code = code; }
                    }
                }
                let bw = gfork_columns::bit_width_u64(max_code);
                raw_vals.push(bw as! u8);
                gfork_columns::encode_rle_hybrid(nn_codes[..], bw, raw_vals);
            } else {
                cm.enc = ENC_PLAIN;
                match spec.col_type {
                    .Bool => {
                        var b_acc: u8 = 0;
                        var b_cnt: u8 = 0;
                        for r in 0..nrows {
                            if gfork_columns::chunk_is_valid(tbl, c, r) {
                                if tbl.bools[c.off + r] != 0 { b_acc |= (1 as u8) << b_cnt; }
                                b_cnt += 1;
                                if b_cnt == 8 { raw_vals.push(b_acc); b_acc = 0; b_cnt = 0; }
                            }
                        }
                        if b_cnt > 0 { raw_vals.push(b_acc); }
                    },
                    .I32 => {
                        for r in 0..nrows {
                            if gfork_columns::chunk_is_valid(tbl, c, r) { binary::write_i32le(raw_vals, tbl.i32s[c.off + r]); }
                        }
                    },
                    .U32 => {
                        for r in 0..nrows {
                            if gfork_columns::chunk_is_valid(tbl, c, r) { binary::write_u32le(raw_vals, tbl.u32s[c.off + r]); }
                        }
                    },
                    .I64 => {
                        for r in 0..nrows {
                            if gfork_columns::chunk_is_valid(tbl, c, r) { binary::write_i64le(raw_vals, tbl.i64s[c.off + r]); }
                        }
                    },
                    .U64 => {
                        for r in 0..nrows {
                            if gfork_columns::chunk_is_valid(tbl, c, r) { binary::write_u64le(raw_vals, tbl.u64s[c.off + r]); }
                        }
                    },
                    .F32 => {
                        for r in 0..nrows {
                            if gfork_columns::chunk_is_valid(tbl, c, r) { binary::write_f32le(raw_vals, tbl.f32s[c.off + r]); }
                        }
                    },
                    .F64 => {
                        for r in 0..nrows {
                            if gfork_columns::chunk_is_valid(tbl, c, r) { binary::write_f64le(raw_vals, tbl.f64s[c.off + r]); }
                        }
                    },
                    .Str => {
                        for r in 0..nrows {
                            if gfork_columns::chunk_is_valid(tbl, c, r) {
                                let sv = gfork_columns::str_get(tbl, c, r);
                                binary::write_u32le(raw_vals, sv.len as! u32);
                                for b in sv { raw_vals.push(b); }
                            }
                        }
                    },
                    .Dec128 => {
                        var tmp16: u8[16] = [0; 16];
                        for r in 0..nrows {
                            if gfork_columns::chunk_is_valid(tbl, c, r) {
                                u128_to_le_bytes(tmp16[..], 0, tbl.decs[c.off + r]);
                                for b in tmp16 { raw_vals.push(b); }
                            }
                        }
                    },
                }
            }

            var comp_vals: u8[>..] = [];
            let is_comp = use_zstd && raw_vals.len > 0;
            if is_comp { zstd::compress(raw_vals[..], comp_vals); }
            else { for b in raw_vals { comp_vals.push(b); } }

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
            out.push(0);
            out.push(0);
            let hdr_len = out.len - hdr_start;
            for b in def_bytes { out.push(b); }
            for b in comp_vals { out.push(b); }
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
            for b in cname { out.push(b); }
            tc_i32(out, mlid, 4, cm.codec);
            tc_i64(out, mlid, 5, cm.num_values);
            tc_i64(out, mlid, 6, cm.uncomp_size);
            tc_i64(out, mlid, 7, cm.comp_size);
            tc_i64(out, mlid, 9, cm.data_page_off);
            if cm.has_dict { tc_i64(out, mlid, 11, cm.dict_page_off); }
            tc_field_hdr(out, mlid, 12, CT_STRUCT);
            var stlid: i64 = 0;
            tc_i64(out, stlid, 3, cm.null_count);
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
    }
    tc_bin(out, flid, 6, "gfork-parquet-v2");
    out.push(0);

    let footer_len = out.len - footer_start;
    binary::write_u32le(out, footer_len as! u32);
    out.push('P'); out.push('A'); out.push('R'); out.push('1');
    return out;
}

// ---- Parquet v2 Reader & Streaming Zero-I/O Metadata/Page API ----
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
    minmax_len:         i64   = 0,
    min_bytes:          u8[8] = [0; 8],
    max_bytes:          u8[8] = [0; 8],
}

struct ReadRgDesc {
    num_rows:  i64 = 0,
    col_start: i64 = 0,
    col_count: i64 = 0,
}

struct MetaColSchema {
    name_off: i64                    = 0,
    name_len: i64                    = 0,
    col_type: gfork_columns::ColType = .I64,
    nullable: bool                   = false,
}

root struct ParquetFileMeta {
    total_rows: i64                     = 0,
    name_pool:  u8[>..]                 = [],
    schema:     MetaColSchema[>..]      = [],
    rgs:        ReadRgDesc[>..]         = [],
    cols:       ReadColChunkMeta[>..]   = [],
}

fn parse_col_meta(buf: const u8[:], pos: i64&) -> ReadColChunkMeta, bool {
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
            var has_min_v = false;
            var has_max_v = false;
            var min_len: i64 = 0;
            var max_len: i64 = 0;
            var slid: i64 = 0;
            loop {
                let sfid, sft, sok = tc_read_field(buf, pos, slid);
                if !sok { return m, false; }
                if sft == 0 { break; }
                if sfid == 3 && sft == CT_I64 {
                    let v, vok = tc_read_i64(buf, pos); if !vok { return m, false; } m.null_count = v;
                } else if sfid == 5 && sft == CT_BINARY {
                    let bs, bok = tc_read_bin(buf, pos); if !bok { return m, false; }
                    if bs.len > 0 && bs.len <= 8 {
                        for k in 0..bs.len { m.max_bytes[k] = bs[k]; }
                        max_len = bs.len;
                        has_max_v = true;
                    }
                } else if sfid == 6 && sft == CT_BINARY {
                    let bs, bok = tc_read_bin(buf, pos); if !bok { return m, false; }
                    if bs.len > 0 && bs.len <= 8 {
                        for k in 0..bs.len { m.min_bytes[k] = bs[k]; }
                        min_len = bs.len;
                        has_min_v = true;
                    }
                } else {
                    // Per Apache Parquet PARQUET-686: skip deprecated signed `min`/`max` (fields 1/2)
                    // so unsigned columns (`UINT_32`/`UINT_64`) can never suffer false pruning.
                    if !tc_skip(buf, pos, sft) { return m, false; }
                }
            }
            if has_min_v && has_max_v && min_len == max_len {
                m.has_min_max = true;
                m.minmax_len = min_len;
            }
        } else {
            if !tc_skip(buf, pos, ft) { return m, false; }
        }
    }
    return m, true;
}

// Pure zero-I/O Thrift `FileMetaData` parser (accepts either a raw footer slice from a
// `DirectIoRing` tail read OR a full `PAR1...PAR1` Parquet file buffer).
fn parse_footer_meta(bytes: const u8[:], meta: ParquetFileMeta&) -> bool {
    meta.total_rows = 0;
    meta.name_pool.clear();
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
                    } else if sfid == 10 && sft == CT_STRUCT {
                        var ltlid: i64 = 0;
                        loop {
                            let lfid, lft, lok2 = tc_read_field(fslice, pos, ltlid);
                            if !lok2 { return false; }
                            if lft == 0 { break; }
                            if lfid == 10 && lft == CT_STRUCT {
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
                                    if bw == 32 { conv = CONV_UINT_32; }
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
                    for b in sname { meta.name_pool.push(b); }
                    meta.schema.push(MetaColSchema {
                        name_off: noff, name_len: sname.len, col_type: ct, nullable: rep == REP_OPTIONAL,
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
                                    let parsed, pok = parse_col_meta(fslice, pos);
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
            var eq = true;
            for k in 0..name.len {
                if meta.name_pool[sc.name_off + k] != name[k] { eq = false; break; }
            }
            if eq { return ci; }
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
// Returns `false` ONLY when ColumnMetaData `min_value`/`max_value` prove 0 rows in `rg_idx` match.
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
        // Negative i32 bit patterns reinterpret to >= 0x80000000 as u32; only prune if all non-negative.
        if lo >= 0 && thresh <= 0x7fffffff { return hi > (thresh as! i32); }
    }
    return true;
}

// Pure streaming multi-page column chunk decoder for arbitrary row-group sizes (including
// >2048-row external DuckDB/PyArrow row groups). Supports DataPage V1 + V2, PLAIN +
// RLE/PLAIN_DICTIONARY, and UNCOMPRESSED + ZSTD codecs on u32 / i32 physical columns.
// shortcut: nullable rows (`defs[r] == 0`) materialize as `0` (callers needing null bitmaps use `read_table`).
const MAX_STREAM_CHUNK_VALS: i64 = 67108864; // 64M u32 values (256 MiB) untrusted OOM cap

fn decode_u32_col_chunk(chunk_bytes: const u8[:], cm: const ReadColChunkMeta&,
                        nullable: bool, out_vals: u32[>..]&) -> bool {
    out_vals.clear();
    if cm.num_values < 0 || cm.num_values > MAX_STREAM_CHUNK_VALS { return false; }
    if cm.num_values == 0 { return true; }
    if cm.pt != PT_INT32 { return false; }

    var dict_vals: u32[>..] = [];
    var has_dict = false;
    var tmp_page: u8[>..] = [];
    var defs: u32[>..] = [];
    var codes: u32[>..] = [];
    var pos: i64 = 0;

    while out_vals.len < cm.num_values {
        if pos >= chunk_bytes.len { return false; }
        var ptype: i32 = -1;
        var p_uncomp: i64 = 0;
        var p_comp: i64 = 0;
        var v1_nvals: i64 = -1;
        var v1_enc: i32 = ENC_PLAIN;
        var v2_nvals: i64 = -1;
        var v2_enc: i32 = ENC_PLAIN;
        var v2_def_len: i64 = 0;
        var v2_rep_len: i64 = 0;
        var v2_is_comp = true;
        var d_nvals: i64 = 0;
        var plid: i64 = 0;
        loop {
            let pfid, pft, pok = tc_read_field(chunk_bytes, pos, plid);
            if !pok { return false; }
            if pft == 0 { break; }
            if pfid == 1 && pft == CT_I32 { let v, ok = tc_read_i64(chunk_bytes, pos); if !ok { return false; } ptype = v as! i32; }
            else if pfid == 2 && pft == CT_I32 { let v, ok = tc_read_i64(chunk_bytes, pos); if !ok { return false; } p_uncomp = v; }
            else if pfid == 3 && pft == CT_I32 { let v, ok = tc_read_i64(chunk_bytes, pos); if !ok { return false; } p_comp = v; }
            else if pfid == 5 && pft == CT_STRUCT {
                var v1l: i64 = 0;
                loop {
                    let f1, t1, o1 = tc_read_field(chunk_bytes, pos, v1l);
                    if !o1 { return false; }
                    if t1 == 0 { break; }
                    if f1 == 1 && t1 == CT_I32 { let v, ok = tc_read_i64(chunk_bytes, pos); if !ok { return false; } v1_nvals = v; }
                    else if f1 == 2 && t1 == CT_I32 { let v, ok = tc_read_i64(chunk_bytes, pos); if !ok { return false; } v1_enc = v as! i32; }
                    else { if !tc_skip(chunk_bytes, pos, t1) { return false; } }
                }
            } else if pfid == 7 && pft == CT_STRUCT {
                var dl: i64 = 0;
                loop {
                    let fd, td, od = tc_read_field(chunk_bytes, pos, dl);
                    if !od { return false; }
                    if td == 0 { break; }
                    if fd == 1 && td == CT_I32 { let v, ok = tc_read_i64(chunk_bytes, pos); if !ok { return false; } d_nvals = v; }
                    else { if !tc_skip(chunk_bytes, pos, td) { return false; } }
                }
            } else if pfid == 8 && pft == CT_STRUCT {
                var v2l: i64 = 0;
                loop {
                    let f2, t2, o2 = tc_read_field(chunk_bytes, pos, v2l);
                    if !o2 { return false; }
                    if t2 == 0 { break; }
                    if f2 == 1 && t2 == CT_I32 { let v, ok = tc_read_i64(chunk_bytes, pos); if !ok { return false; } v2_nvals = v; }
                    else if f2 == 4 && t2 == CT_I32 { let v, ok = tc_read_i64(chunk_bytes, pos); if !ok { return false; } v2_enc = v as! i32; }
                    else if f2 == 5 && t2 == CT_I32 { let v, ok = tc_read_i64(chunk_bytes, pos); if !ok { return false; } v2_def_len = v; }
                    else if f2 == 6 && t2 == CT_I32 { let v, ok = tc_read_i64(chunk_bytes, pos); if !ok { return false; } v2_rep_len = v; }
                    else if f2 == 7 { v2_is_comp = (t2 == CT_BOOL_TRUE); }
                    else { if !tc_skip(chunk_bytes, pos, t2) { return false; } }
                }
            } else { if !tc_skip(chunk_bytes, pos, pft) { return false; } }
        }
        if p_comp < 0 || p_comp > chunk_bytes.len - pos { return false; }
        let payload = chunk_bytes[pos..pos + p_comp];
        pos += p_comp;

        if ptype == PAGE_DICTIONARY {
            if !decompress_page_payload(payload, cm.codec, p_uncomp, tmp_page) { return false; }
            if d_nvals < 0 || d_nvals > tmp_page.len / 4 { return false; }
            dict_vals.clear();
            for k in 0..d_nvals { dict_vals.push(binary::u32le(tmp_page[..], k * 4)); }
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
        if ptype == PAGE_DATA_V2 {
            if v2_nvals < 0 || v2_nvals > rem_vals || v2_nvals > max_page_vals ||
               v2_rep_len != 0 || v2_def_len < 0 || v2_def_len > p_comp || v2_def_len > p_uncomp {
                return false;
            }
            page_nvals = v2_nvals;
            enc = v2_enc;
            if v2_def_len > 0 {
                has_defs = true;
                defs.resize(page_nvals, 0);
                if !gfork_columns::decode_rle_hybrid(payload[0..v2_def_len], 1, page_nvals, defs[..]) {
                    return false;
                }
                nn_count = 0;
                for r in 0..page_nvals { if defs[r] != 0 { nn_count += 1; } }
            } else {
                nn_count = page_nvals;
            }
            let vc = if v2_is_comp { cm.codec } else { CODEC_UNCOMPRESSED };
            if !decompress_page_payload(payload[v2_def_len..p_comp], vc, p_uncomp - v2_def_len, tmp_page) {
                return false;
            }
            val_off = 0;
        } else if ptype == PAGE_DATA_V1 {
            if v1_nvals < 0 || v1_nvals > rem_vals || v1_nvals > max_page_vals { return false; }
            page_nvals = v1_nvals;
            enc = v1_enc;
            if !decompress_page_payload(payload, cm.codec, p_uncomp, tmp_page) { return false; }
            val_off = 0;
            if nullable {
                if 4 > tmp_page.len { return false; }
                let dlen = binary::u32le(tmp_page[..], 0) as i64;
                if dlen < 0 || dlen > tmp_page.len - 4 { return false; }
                has_defs = true;
                defs.resize(page_nvals, 0);
                if !gfork_columns::decode_rle_hybrid(tmp_page[4..4 + dlen], 1, page_nvals, defs[..]) {
                    return false;
                }
                nn_count = 0;
                for r in 0..page_nvals { if defs[r] != 0 { nn_count += 1; } }
                val_off = 4 + dlen;
            } else {
                nn_count = page_nvals;
            }
        } else {
            return false;
        }

        if enc == ENC_PLAIN {
            if nn_count > (tmp_page.len - val_off) / 4 { return false; }
            var vp = val_off;
            let base_out = out_vals.len;
            out_vals.resize(base_out + page_nvals, 0);
            if !has_defs {
                for r in 0..page_nvals {
                    out_vals[base_out + r] = binary::u32le(tmp_page[..], vp);
                    vp += 4;
                }
            } else {
                for r in 0..page_nvals {
                    if defs[r] != 0 {
                        out_vals[base_out + r] = binary::u32le(tmp_page[..], vp);
                        vp += 4;
                    }
                }
            }
        } else if (enc == ENC_RLE_DICTIONARY || enc == ENC_PLAIN_DICTIONARY) && has_dict {
            if nn_count > 0 {
                if val_off >= tmp_page.len { return false; }
                let bw = tmp_page[val_off] as i64;
                codes.resize(nn_count, 0);
                if !gfork_columns::decode_rle_hybrid(tmp_page[val_off + 1..], bw, nn_count, codes[..]) {
                    return false;
                }
            }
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

fn decompress_page_payload(raw: const u8[:], codec: i32, uncomp_len: i64, out: u8[>..]&) -> bool {
    out.clear();
    if uncomp_len < 0 || uncomp_len > MAX_PAGE_UNCOMP { return false; }
    if codec == CODEC_UNCOMPRESSED {
        if raw.len != uncomp_len { return false; }
        out.append(raw);
        return true;
    }
    if codec == CODEC_ZSTD {
        if raw.len == 0 && uncomp_len == 0 { return true; }
        if !zstd::decompress(raw, out, uncomp_len) { return false; }
        return out.len == uncomp_len;
    }
    return false;
}

fn read_table(bytes: const u8[:], tbl: gfork_columns::Table&) -> bool {
    gfork_columns::table_reset(tbl);
    if bytes.len < 12 { return false; }
    if bytes[0] != 'P' || bytes[1] != 'A' || bytes[2] != 'R' || bytes[3] != '1' { return false; }
    let n = bytes.len;
    if bytes[n - 4] != 'P' || bytes[n - 3] != 'A' || bytes[n - 2] != 'R' || bytes[n - 1] != '1' {
        return false;
    }
    let flen = binary::u32le(bytes, n - 8) as i64;
    if flen <= 0 || flen > n - 12 { return false; }
    let footer_end = n - 8;
    let data_slice = bytes[0..footer_end];

    var meta = ParquetFileMeta {};
    if !parse_footer_meta(bytes[footer_end - flen..footer_end], meta) { return false; }
    for sc in meta.schema {
        gfork_columns::table_add_col(tbl, meta.name_pool[sc.name_off..sc.name_off + sc.name_len],
                                     sc.col_type, sc.nullable);
    }

    let ncols = tbl.schema.len;
    var dp: u8[>..] = [];
    var vbuf: u8[>..] = [];
    for rgd in meta.rgs {
        if rgd.col_count != ncols || rgd.num_rows < 0 || rgd.num_rows > gfork_columns::RG_ROWS {
            return false;
        }
        gfork_columns::push_rg_header(tbl, rgd.num_rows);
        for ci in 0..ncols {
            let spec = tbl.schema[ci];
            let cm = meta.cols[rgd.col_start + ci];
            var dict_offs: u32[>..] = [];
            var dict_data: u8[>..] = [];
            var has_dict = false;
            if cm.has_dict_off && spec.col_type == gfork_columns::ColType.Str {
                var dpos = cm.dict_page_off;
                if dpos < 4 || dpos >= footer_end { return false; }
                var d_ptype: i32 = -1;
                var d_uncomp: i64 = 0;
                var d_comp: i64 = 0;
                var d_nvals: i64 = 0;
                var dlid: i64 = 0;
                loop {
                    let dfid, dft, dok = tc_read_field(data_slice, dpos, dlid);
                    if !dok { return false; }
                    if dft == 0 { break; }
                    if dfid == 1 && dft == CT_I32 { let v, ok = tc_read_i64(data_slice, dpos); if !ok { return false; } d_ptype = v as! i32; }
                    else if dfid == 2 && dft == CT_I32 { let v, ok = tc_read_i64(data_slice, dpos); if !ok { return false; } d_uncomp = v; }
                    else if dfid == 3 && dft == CT_I32 { let v, ok = tc_read_i64(data_slice, dpos); if !ok { return false; } d_comp = v; }
                    else if dfid == 7 && dft == CT_STRUCT {
                        var h_lid: i64 = 0;
                        loop {
                            let hfid, hft, hok = tc_read_field(data_slice, dpos, h_lid);
                            if !hok { return false; }
                            if hft == 0 { break; }
                            if hfid == 1 && hft == CT_I32 { let v, ok = tc_read_i64(data_slice, dpos); if !ok { return false; } d_nvals = v; }
                            else { if !tc_skip(data_slice, dpos, hft) { return false; } }
                        }
                    } else { if !tc_skip(data_slice, dpos, dft) { return false; } }
                }
                if d_ptype != PAGE_DICTIONARY || d_comp < 0 || d_comp > footer_end - dpos { return false; }
                if !decompress_page_payload(data_slice[dpos..dpos + d_comp], cm.codec, d_uncomp, dp) { return false; }
                if d_nvals < 0 || d_nvals > dp.len / 4 { return false; }
                dict_offs.push(0);
                var p: i64 = 0;
                for _ in 0..d_nvals {
                    if 4 > dp.len - p { return false; }
                    let slen = binary::u32le(dp[..], p) as i64;
                    p += 4;
                    if slen < 0 || slen > dp.len - p { return false; }
                    dict_data.append(dp[p..p + slen]);
                    p += slen;
                    dict_offs.push(dict_data.len as! u32);
                }
                has_dict = true;
            }

            var ppos = cm.data_page_off;
            if ppos < 4 || ppos >= footer_end { return false; }
            var ptype: i32 = -1;
            var p_uncomp: i64 = 0;
            var p_comp: i64 = 0;
            var v2_nvals: i64 = -1;
            var v2_enc: i32 = ENC_PLAIN;
            var v2_def_len: i64 = 0;
            var v2_rep_len: i64 = 0;
            var v2_is_comp: bool = true;
            var plid: i64 = 0;
            loop {
                let pfid, pft, pok = tc_read_field(data_slice, ppos, plid);
                if !pok { return false; }
                if pft == 0 { break; }
                if pfid == 1 && pft == CT_I32 { let v, ok = tc_read_i64(data_slice, ppos); if !ok { return false; } ptype = v as! i32; }
                else if pfid == 2 && pft == CT_I32 { let v, ok = tc_read_i64(data_slice, ppos); if !ok { return false; } p_uncomp = v; }
                else if pfid == 3 && pft == CT_I32 { let v, ok = tc_read_i64(data_slice, ppos); if !ok { return false; } p_comp = v; }
                else if pfid == 8 && pft == CT_STRUCT {
                    var v2l: i64 = 0;
                    loop {
                        let f2, t2, o2 = tc_read_field(data_slice, ppos, v2l);
                        if !o2 { return false; }
                        if t2 == 0 { break; }
                        if f2 == 1 && t2 == CT_I32 { let v, ok = tc_read_i64(data_slice, ppos); if !ok { return false; } v2_nvals = v; }
                        else if f2 == 4 && t2 == CT_I32 { let v, ok = tc_read_i64(data_slice, ppos); if !ok { return false; } v2_enc = v as! i32; }
                        else if f2 == 5 && t2 == CT_I32 { let v, ok = tc_read_i64(data_slice, ppos); if !ok { return false; } v2_def_len = v; }
                        else if f2 == 6 && t2 == CT_I32 { let v, ok = tc_read_i64(data_slice, ppos); if !ok { return false; } v2_rep_len = v; }
                        else if f2 == 7 { v2_is_comp = (t2 == CT_BOOL_TRUE); }
                        else { if !tc_skip(data_slice, ppos, t2) { return false; } }
                    }
                } else { if !tc_skip(data_slice, ppos, pft) { return false; } }
            }
            if ptype != PAGE_DATA_V2 || p_comp < 0 || p_comp > footer_end - ppos { return false; }
            if v2_nvals >= 0 && v2_nvals != rgd.num_rows { return false; }
            if v2_rep_len != 0 || v2_def_len < 0 || v2_def_len > p_comp { return false; }
            if p_uncomp < 0 || v2_def_len > p_uncomp { return false; }
            let def_start = ppos;
            let vals_start = ppos + v2_def_len;
            let comp_vals_len = p_comp - v2_def_len;
            let uncomp_vals_len = p_uncomp - v2_def_len;

            var vmask: u64[32] = [0; 32];
            var has_null = false;
            var nn_count = rgd.num_rows;
            if v2_def_len > 0 {
                var defs: u32[>..] = [];
                defs.resize(rgd.num_rows, 0);
                if !gfork_columns::decode_rle_hybrid(data_slice[def_start..vals_start], 1, rgd.num_rows, defs[..]) {
                    return false;
                }
                nn_count = 0;
                for r in 0..rgd.num_rows {
                    if defs[r] != 0 {
                        vmask[r >> 6] |= (1 as u64) << ((r & 63) as! u64);
                        nn_count += 1;
                    } else { has_null = true; }
                }
            } else {
                let am = gfork_columns::sel_all(rgd.num_rows);
                for w in 0..32 { vmask[w] = am.words[w]; }
            }

            let val_codec = if v2_is_comp { cm.codec } else { CODEC_UNCOMPRESSED };
            if !decompress_page_payload(data_slice[vals_start..vals_start + comp_vals_len], val_codec, uncomp_vals_len, vbuf) {
                return false;
            }

            if spec.col_type == gfork_columns::ColType.Str && v2_enc == ENC_RLE_DICTIONARY && has_dict {
                var full_codes: u32[>..] = [];
                full_codes.resize(rgd.num_rows, 0);
                if nn_count > 0 {
                    if vbuf.len < 1 { return false; }
                    let bw = vbuf[0] as i64;
                    var nn_codes: u32[>..] = [];
                    nn_codes.resize(nn_count, 0);
                    if !gfork_columns::decode_rle_hybrid(vbuf[1..], bw, nn_count, nn_codes[..]) {
                        return false;
                    }
                    let nd = dict_offs.len - 1;
                    var ni: i64 = 0;
                    for r in 0..rgd.num_rows {
                        if ((vmask[r >> 6] >> ((r & 63) as! u64)) & 1) != 0 {
                            let code = nn_codes[ni];
                            if code >= nd { return false; }
                            full_codes[r] = code;
                            ni += 1;
                        }
                    }
                }
                gfork_columns::append_dict_str_chunk(tbl, full_codes[..], dict_offs[..], dict_data[..], vmask[..], has_null);
            } else {
                if spec.col_type == gfork_columns::ColType.Bool {
                    if v2_enc != ENC_PLAIN && v2_enc != ENC_RLE { return false; }
                } else {
                    if v2_enc != ENC_PLAIN { return false; }
                }
                var vp: i64 = 0;
                match spec.col_type {
                    .Bool => {
                        var arr: u8[>..] = [];
                        arr.resize(rgd.num_rows, 0);
                        if v2_enc == ENC_RLE {
                            if nn_count > 0 {
                                if 4 > vbuf.len { return false; }
                                let rle_len = binary::u32le(vbuf[..], 0) as i64;
                                if rle_len < 0 || rle_len > vbuf.len - 4 { return false; }
                                var nn_bools: u32[>..] = [];
                                nn_bools.resize(nn_count, 0);
                                if !gfork_columns::decode_rle_hybrid(vbuf[4..4 + rle_len], 1, nn_count, nn_bools[..]) {
                                    return false;
                                }
                                var bi: i64 = 0;
                                for r in 0..rgd.num_rows {
                                    if ((vmask[r >> 6] >> ((r & 63) as! u64)) & 1) != 0 {
                                        arr[r] = if nn_bools[bi] != 0 { 1 } else { 0 };
                                        bi += 1;
                                    }
                                }
                            }
                        } else {
                            if ((nn_count + 7) >> 3) > vbuf.len { return false; }
                            var bi: i64 = 0;
                            for r in 0..rgd.num_rows {
                                if ((vmask[r >> 6] >> ((r & 63) as! u64)) & 1) != 0 {
                                    arr[r] = if ((vbuf[bi >> 3] >> ((bi & 7) as! u8)) & 1) != 0 { 1 } else { 0 };
                                    bi += 1;
                                }
                            }
                        }
                        gfork_columns::append_bool_chunk(tbl, arr[..], vmask[..], has_null);
                    },
                    .I32 => {
                        if nn_count * 4 > vbuf.len { return false; }
                        var arr: i32[>..] = [];
                        arr.resize(rgd.num_rows, 0);
                        for r in 0..rgd.num_rows {
                            if ((vmask[r >> 6] >> ((r & 63) as! u64)) & 1) != 0 {
                                arr[r] = binary::u32le(vbuf[..], vp) as! i32;
                                vp += 4;
                            }
                        }
                        gfork_columns::append_i32_chunk(tbl, arr[..], vmask[..], has_null);
                    },
                    .U32 => {
                        if nn_count * 4 > vbuf.len { return false; }
                        var arr: u32[>..] = [];
                        arr.resize(rgd.num_rows, 0);
                        for r in 0..rgd.num_rows {
                            if ((vmask[r >> 6] >> ((r & 63) as! u64)) & 1) != 0 {
                                arr[r] = binary::u32le(vbuf[..], vp);
                                vp += 4;
                            }
                        }
                        gfork_columns::append_u32_chunk(tbl, arr[..], vmask[..], has_null);
                    },
                    .I64 => {
                        if nn_count * 8 > vbuf.len { return false; }
                        var arr: i64[>..] = [];
                        arr.resize(rgd.num_rows, 0);
                        for r in 0..rgd.num_rows {
                            if ((vmask[r >> 6] >> ((r & 63) as! u64)) & 1) != 0 {
                                arr[r] = binary::u64le(vbuf[..], vp) as! i64;
                                vp += 8;
                            }
                        }
                        gfork_columns::append_i64_chunk(tbl, arr[..], vmask[..], has_null);
                    },
                    .U64 => {
                        if nn_count * 8 > vbuf.len { return false; }
                        var arr: u64[>..] = [];
                        arr.resize(rgd.num_rows, 0);
                        for r in 0..rgd.num_rows {
                            if ((vmask[r >> 6] >> ((r & 63) as! u64)) & 1) != 0 {
                                arr[r] = binary::u64le(vbuf[..], vp);
                                vp += 8;
                            }
                        }
                        gfork_columns::append_u64_chunk(tbl, arr[..], vmask[..], has_null);
                    },
                    .F32 => {
                        if nn_count * 4 > vbuf.len { return false; }
                        var arr: f32[>..] = [];
                        arr.resize(rgd.num_rows, 0.0);
                        for r in 0..rgd.num_rows {
                            if ((vmask[r >> 6] >> ((r & 63) as! u64)) & 1) != 0 {
                                arr[r] = binary::f32_of_bits(binary::u32le(vbuf[..], vp));
                                vp += 4;
                            }
                        }
                        gfork_columns::append_f32_chunk(tbl, arr[..], vmask[..], has_null);
                    },
                    .F64 => {
                        if nn_count * 8 > vbuf.len { return false; }
                        var arr: f64[>..] = [];
                        arr.resize(rgd.num_rows, 0.0);
                        for r in 0..rgd.num_rows {
                            if ((vmask[r >> 6] >> ((r & 63) as! u64)) & 1) != 0 {
                                arr[r] = binary::f64_of_bits(binary::u64le(vbuf[..], vp));
                                vp += 8;
                            }
                        }
                        gfork_columns::append_f64_chunk(tbl, arr[..], vmask[..], has_null);
                    },
                    .Str => {
                        var arr: const u8[:][>..] = [];
                        for r in 0..rgd.num_rows {
                            if ((vmask[r >> 6] >> ((r & 63) as! u64)) & 1) != 0 {
                                if 4 > vbuf.len - vp { return false; }
                                let slen = binary::u32le(vbuf[..], vp) as i64;
                                vp += 4;
                                if slen < 0 || slen > vbuf.len - vp { return false; }
                                arr.push(vbuf[vp..vp + slen]);
                                vp += slen;
                            } else { arr.push(""); }
                        }
                        gfork_columns::append_str_chunk(tbl, arr[..], vmask[..], has_null);
                    },
                    .Dec128 => {
                        if nn_count * 16 > vbuf.len { return false; }
                        var arr: U128[>..] = [];
                        arr.resize(rgd.num_rows, u128_zero());
                        for r in 0..rgd.num_rows {
                            if ((vmask[r >> 6] >> ((r & 63) as! u64)) & 1) != 0 {
                                arr[r] = u128_from_le_bytes(vbuf[..], vp);
                                vp += 16;
                            }
                        }
                        gfork_columns::append_dec128_chunk(tbl, arr[..], vmask[..], has_null);
                    },
                }
            }
        }
    }
    return true;
}

// 95/5 zero-config file opener: reads a `.parquet` file from disk directly into `gfork_columns::Table`.
fn open_parquet(path: const u8[:], tbl: gfork_columns::Table&) -> bool {
    let raw, ok = ::read_file(path);
    if !ok || raw.len == 0 { return false; }
    return read_table(raw[..], tbl);
}
