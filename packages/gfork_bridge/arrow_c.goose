// Stage 47B: Zero-Copy Apache Arrow C Data Interface (`packages/gfork_bridge/arrow_c.goose`).
// Exports `gfork_columns::Table` columns or raw `SharedPage<u8>` slabs directly as standard
// `ArrowSchema` + `ArrowArray` structs with `0` `libarrow` C++ deps and refcounted `SharedPage` release!
namespace arrow_c;

import std, os, gfork_columns;

extern fn export_primitive_raw(schema_ptr: u64, array_ptr: u64,
                               fmt: const u8[:], name: const u8[:],
                               sp_data_h: u64, data_ptr: u64,
                               sp_valid_h: u64, valid_ptr: u64,
                               rel_fn_ptr: u64,
                               length: i64, null_count: i64) -> bool = "goose_arrow_export_primitive";

extern fn export_utf8_raw(schema_ptr: u64, array_ptr: u64,
                          name: const u8[:],
                          sp_offs_h: u64, offs_ptr: u64,
                          sp_data_h: u64, data_ptr: u64,
                          sp_valid_h: u64, valid_ptr: u64,
                          rel_fn_ptr: u64,
                          length: i64, null_count: i64) -> bool = "goose_arrow_export_utf8";

extern fn release_schema_raw(schema_ptr: u64) = "goose_arrow_release_schema";
extern fn release_array_raw(array_ptr: u64) = "goose_arrow_release_array";
extern fn live_exports() -> i64 = "goose_arrow_live_exports";

// Packs a `const u8[:]` slab into a fresh refcounted `SharedPage<u8>` raw handle (`0` on failure).
fn bytes_to_shared_page(src: const u8[:]) -> u64 {
    let n = if src.len > 0 { src.len } else { 1 };
    var pg, ok = page_alloc<u8>(n);
    if !ok {
        page_free(pg);
        return 0;
    }
    if src.len > 0 && !page_write_bytes(pg, 0, src) {
        page_free(pg);
        return 0;
    }
    let sp, fok = freeze_shared<u8>(pg);
    if !fok {
        shared_release(sp);
        return 0;
    }
    return shared_into_raw(sp);
}

fn export_owned_prim_nulls(schema_ptr: u64, array_ptr: u64, fmt: const u8[:], name: const u8[:],
                           sp_h: u64, sp_valid_h: u64, length: i64, null_count: i64) -> bool {
    if sp_h == 0 {
        if sp_valid_h != 0 { shared_page_release_raw(sp_valid_h); }
        return false;
    }
    let dptr = shared_page_ptr_raw(sp_h);
    let vptr: u64 = if sp_valid_h != 0 { shared_page_ptr_raw(sp_valid_h) } else { 0 };
    let ok = export_primitive_raw(schema_ptr, array_ptr, fmt, name, sp_h, dptr, sp_valid_h, vptr,
                                  shared_release_fn_ptr(), length, null_count);
    if !ok {
        shared_page_release_raw(sp_h);
        if sp_valid_h != 0 { shared_page_release_raw(sp_valid_h); }
    }
    return ok;
}

fn export_owned_prim(schema_ptr: u64, array_ptr: u64, fmt: const u8[:], name: const u8[:],
                     sp_h: u64, length: i64) -> bool {
    return export_owned_prim_nulls(schema_ptr, array_ptr, fmt, name, sp_h, 0, length, 0);
}

// Builds an Arrow LSB-first validity bitmap across all row-groups of `col_idx` when any null exists.
fn build_arrow_validity_bitmap(tbl: const gfork_columns::Table&, col_idx: i64) -> u64, i64, bool {
    let ncols = tbl.schema.len;
    let nrgs = tbl.rg_rows.len;
    var total_rows: i64 = 0;
    var any_null = false;
    for rg in 0..nrgs {
        let ch = tbl.chunks[rg * ncols + col_idx];
        total_rows += ch.len;
        if ch.has_null { any_null = true; }
    }
    if !any_null || total_rows == 0 { return 0, 0, true; }
    let nbytes = (total_rows + 7) / 8;
    var bm: u8[>..] = [];
    bm.resize(nbytes, 0);
    var row_i: i64 = 0;
    var n_nulls: i64 = 0;
    for rg in 0..nrgs {
        let ch = tbl.chunks[rg * ncols + col_idx];
        for k in 0..ch.len {
            if gfork_columns::chunk_is_valid(tbl, ch, k) {
                bm[row_i >> 3] |= ((1 as u8) << ((row_i & 7) as! u8));
            } else {
                n_nulls += 1;
            }
            row_i += 1;
        }
    }
    if n_nulls == 0 { return 0, 0, true; }
    let sp_v = bytes_to_shared_page(bm[..]);
    if sp_v == 0 { return 0, 0, false; }
    return sp_v, n_nulls, true;
}

// Exports a zero-copy `i64` slice directly into caller-allocated `(ArrowSchema*, ArrowArray*)`.
// The `SharedPage` stays alive until the host (PyArrow / Apache.Arrow / DuckDB) invokes `array->release(array)`.
fn export_i64_slice(schema_ptr: u64, array_ptr: u64, name: const u8[:], vals: const i64[:]) -> bool {
    return export_owned_prim(schema_ptr, array_ptr, "l", name, bytes_to_shared_page(bytes_of(vals)), vals.len);
}

// Exports a zero-copy `f64` slice directly into caller-allocated `(ArrowSchema*, ArrowArray*)`.
fn export_f64_slice(schema_ptr: u64, array_ptr: u64, name: const u8[:], vals: const f64[:]) -> bool {
    return export_owned_prim(schema_ptr, array_ptr, "g", name, bytes_to_shared_page(bytes_of(vals)), vals.len);
}

pure fn arrow_fmt_elem_bytes(fmt: const u8[:]) -> i64 {
    if fmt == "c" || fmt == "C" || fmt == "b" { return 1; }
    if fmt == "s" || fmt == "S" { return 2; }
    if fmt == "i" || fmt == "I" || fmt == "f" { return 4; }
    if fmt == "l" || fmt == "L" || fmt == "g" { return 8; }
    return 0;
}

// Exports an existing `SharedPage<u8>` directly (0 copies even on Goose side!) as a primitive Arrow column.
// Bounds-checked against `shared_bytes(sp)` so callers can never expose OOB host memory.
fn export_shared_primitive(schema_ptr: u64, array_ptr: u64, fmt: const u8[:], name: const u8[:],
                           sp: const SharedPage<u8>&, byte_off: i64, length: i64) -> bool {
    let elem_sz = arrow_fmt_elem_bytes(fmt);
    let cap = shared_bytes(sp);
    if elem_sz <= 0 || length < 0 || byte_off < 0 || byte_off > cap { return false; }
    if length > (cap - byte_off) / elem_sz { return false; }
    let cloned = shared_page_clone_raw(sp.handle);
    if cloned == 0 { return false; }
    let dptr = shared_ptr(sp) + (byte_off as! u64);
    let ok = export_primitive_raw(schema_ptr, array_ptr, fmt, name, cloned, dptr, 0, 0,
                                  shared_release_fn_ptr(), length, 0);
    if !ok { shared_page_release_raw(cloned); }
    return ok;
}

// Exports ANY `gfork_columns::Table` column `col_idx` (`I64`, `F64`, `I32`, `U32`, `U64`, `F32`, or `Str`) —
// including **nullable** columns (Arrow LSB validity bitmap) AND **all 12 codecs** (`ForBitpack`, `Rle`,
// `Dod64`, `Alp`, `Alprd`, `FastLanesBool`, `FastLanesDict`, `Fsst`, `Dict`, `RawVarlen`, `Plain`)
// via canonical `gfork_columns::chunk_materialize_*` — as a zero-copy refcounted Apache Arrow C Data column!
fn export_table_col(tbl: const gfork_columns::Table&, col_idx: i64, schema_ptr: u64, array_ptr: u64) -> bool {
    if col_idx < 0 || col_idx >= tbl.schema.len { return false; }
    let spec = tbl.schema[col_idx];
    let col_name = tbl.name_pool[spec.name_off..spec.name_off + spec.name_len];
    let ncols = tbl.schema.len;
    let nrgs = tbl.rg_rows.len;
    let sp_v, null_cnt, vok = build_arrow_validity_bitmap(tbl, col_idx);
    if !vok { return false; }

    if spec.col_type == gfork_columns::ColType.Bool {
        var total_n: i64 = 0;
        for rg in 0..nrgs { total_n += tbl.chunks[rg * ncols + col_idx].len; }
        var packed: u8[>..] = [];
        packed.resize((total_n + 7) >> 3, 0);
        var dec_b: u8[>..] = [];
        var pos: i64 = 0;
        for rg in 0..nrgs {
            let ch = tbl.chunks[rg * ncols + col_idx];
            if !gfork_columns::chunk_materialize_bools(tbl, ch, dec_b) || dec_b.len != ch.len {
                if sp_v != 0 { shared_page_release_raw(sp_v); }
                return false;
            }
            for k in 0..ch.len {
                if dec_b[k] != 0 { packed[pos >> 3] |= (1 as u8) << ((pos & 7) as! u8); }
                pos += 1;
            }
        }
        return export_owned_prim_nulls(schema_ptr, array_ptr, "b", col_name,
                                       bytes_to_shared_page(packed[..]), sp_v, total_n, null_cnt);
    }
    if spec.col_type == gfork_columns::ColType.I64 {
        var vals: i64[>..] = [];
        var dec_i64: i64[>..] = [];
        for rg in 0..nrgs {
            let ch = tbl.chunks[rg * ncols + col_idx];
            if ch.codec == gfork_columns::Codec.Plain {
                vals.append(tbl.i64s[ch.off..ch.off + ch.len]);
            } else if gfork_columns::chunk_materialize_i64(tbl, ch, dec_i64) && dec_i64.len == ch.len {
                vals.append(dec_i64[..]);
            } else {
                if sp_v != 0 { shared_page_release_raw(sp_v); }
                return false;
            }
        }
        return export_owned_prim_nulls(schema_ptr, array_ptr, "l", col_name,
                                       bytes_to_shared_page(bytes_of(vals[..])), sp_v, vals.len, null_cnt);
    }
    if spec.col_type == gfork_columns::ColType.F64 {
        var vals: f64[>..] = [];
        var dec_f64: f64[>..] = [];
        for rg in 0..nrgs {
            let ch = tbl.chunks[rg * ncols + col_idx];
            if ch.codec == gfork_columns::Codec.Plain {
                vals.append(tbl.f64s[ch.off..ch.off + ch.len]);
            } else if gfork_columns::chunk_materialize_f64(tbl, ch, dec_f64) && dec_f64.len == ch.len {
                vals.append(dec_f64[..]);
            } else {
                if sp_v != 0 { shared_page_release_raw(sp_v); }
                return false;
            }
        }
        return export_owned_prim_nulls(schema_ptr, array_ptr, "g", col_name,
                                       bytes_to_shared_page(bytes_of(vals[..])), sp_v, vals.len, null_cnt);
    }
    if spec.col_type == gfork_columns::ColType.I32 {
        var vals: i32[>..] = [];
        for rg in 0..nrgs {
            let ch = tbl.chunks[rg * ncols + col_idx];
            if ch.codec == gfork_columns::Codec.Plain {
                vals.append(tbl.i32s[ch.off..ch.off + ch.len]);
            } else {
                if sp_v != 0 { shared_page_release_raw(sp_v); }
                return false;
            }
        }
        return export_owned_prim_nulls(schema_ptr, array_ptr, "i", col_name,
                                       bytes_to_shared_page(bytes_of(vals[..])), sp_v, vals.len, null_cnt);
    }
    if spec.col_type == gfork_columns::ColType.U32 {
        var vals: u32[>..] = [];
        var dec_u32: u32[>..] = [];
        for rg in 0..nrgs {
            let ch = tbl.chunks[rg * ncols + col_idx];
            if ch.codec == gfork_columns::Codec.Plain {
                vals.append(tbl.u32s[ch.off..ch.off + ch.len]);
            } else if gfork_columns::chunk_materialize_u32(tbl, ch, dec_u32) && dec_u32.len == ch.len {
                vals.append(dec_u32[..]);
            } else {
                if sp_v != 0 { shared_page_release_raw(sp_v); }
                return false;
            }
        }
        return export_owned_prim_nulls(schema_ptr, array_ptr, "I", col_name,
                                       bytes_to_shared_page(bytes_of(vals[..])), sp_v, vals.len, null_cnt);
    }
    if spec.col_type == gfork_columns::ColType.U64 {
        var vals: u64[>..] = [];
        for rg in 0..nrgs {
            let ch = tbl.chunks[rg * ncols + col_idx];
            if ch.codec == gfork_columns::Codec.Plain {
                vals.append(tbl.u64s[ch.off..ch.off + ch.len]);
            } else {
                if sp_v != 0 { shared_page_release_raw(sp_v); }
                return false;
            }
        }
        return export_owned_prim_nulls(schema_ptr, array_ptr, "L", col_name,
                                       bytes_to_shared_page(bytes_of(vals[..])), sp_v, vals.len, null_cnt);
    }
    if spec.col_type == gfork_columns::ColType.F32 {
        var vals: f32[>..] = [];
        for rg in 0..nrgs {
            let ch = tbl.chunks[rg * ncols + col_idx];
            if ch.codec == gfork_columns::Codec.Plain {
                vals.append(tbl.f32s[ch.off..ch.off + ch.len]);
            } else {
                if sp_v != 0 { shared_page_release_raw(sp_v); }
                return false;
            }
        }
        return export_owned_prim_nulls(schema_ptr, array_ptr, "f", col_name,
                                       bytes_to_shared_page(bytes_of(vals[..])), sp_v, vals.len, null_cnt);
    }
    if spec.col_type == gfork_columns::ColType.Str {
        var offs: u32[>..] = [];
        var data: u8[>..] = [];
        var s_scratch: u8[>..] = [];
        var cnt: i64 = 0;
        offs.push(0);
        for rg in 0..nrgs {
            let ch = tbl.chunks[rg * ncols + col_idx];
            if ch.codec != gfork_columns::Codec.Plain &&
               ch.codec != gfork_columns::Codec.RawVarlen &&
               ch.codec != gfork_columns::Codec.Dict &&
               ch.codec != gfork_columns::Codec.FastLanesDict &&
               ch.codec != gfork_columns::Codec.Fsst {
                if sp_v != 0 { shared_page_release_raw(sp_v); }
                return false;
            }
            for k in 0..ch.len {
                if gfork_columns::chunk_is_valid(tbl, ch, k) {
                    let sv = gfork_columns::str_get_scratch(tbl, ch, k, s_scratch);
                    if sv.len > 0x7FFFFFFF - data.len {
                        if sp_v != 0 { shared_page_release_raw(sp_v); }
                        return false;
                    }
                    data.append(sv);
                }
                offs.push(data.len as! u32);
                cnt += 1;
            }
        }
        let sp_o = bytes_to_shared_page(bytes_of(offs[..]));
        let sp_d = bytes_to_shared_page(data[..]);
        if sp_o == 0 || sp_d == 0 {
            if sp_o != 0 { shared_page_release_raw(sp_o); }
            if sp_d != 0 { shared_page_release_raw(sp_d); }
            if sp_v != 0 { shared_page_release_raw(sp_v); }
            return false;
        }
        let vptr: u64 = if sp_v != 0 { shared_page_ptr_raw(sp_v) } else { 0 };
        let ok = export_utf8_raw(schema_ptr, array_ptr, col_name,
                                 sp_o, shared_page_ptr_raw(sp_o),
                                 sp_d, shared_page_ptr_raw(sp_d),
                                 sp_v, vptr, shared_release_fn_ptr(), cnt, null_cnt);
        if !ok {
            shared_page_release_raw(sp_o);
            shared_page_release_raw(sp_d);
            if sp_v != 0 { shared_page_release_raw(sp_v); }
        }
        return ok;
    }
    if sp_v != 0 { shared_page_release_raw(sp_v); }
    return false;
}
