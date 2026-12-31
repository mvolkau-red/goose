// Apache Arrow IPC V5 File (`.arrow`) & Stream Zero-ETL Reader & Writer (Phase 35 / Phase 43A).
// Implements exact back-to-front FlatBuffers serialization & verified reader, V5 Schema/RecordBatch/
// Message/Footer tables, 64-byte aligned buffers, nullable validity bitmaps, UTF-8/LargeUtf8/Binary,
// I8/I16/U8/U16/I32/U32/I64/U64/F32/F64/Date32/Date64/Timestamp/Decimal128/FLB(16),
// `>2048`-row RecordBatch morseling, ZSTD (`codec=1`) & LZ4 Frame (`codec=0`) BodyCompression,
// and zero-copy `bytes_of` bulk writes.
import std;
import os;
import binary;
import zstd;
import lz4;
import gfork_columns;

namespace arrow_ipc;

const META_V5:            i16 = 4;
const MSG_SCHEMA:         u8  = 1;
const MSG_BATCH:          u8  = 3;

const ARROW_INT:          u8  = 2;
const ARROW_FLOAT:        u8  = 3;
const ARROW_BINARY:       u8  = 4;
const ARROW_UTF8:         u8  = 5;
const ARROW_BOOL:         u8  = 6;
const ARROW_DECIMAL:      u8  = 7;
const ARROW_DATE:         u8  = 8;
const ARROW_TIMESTAMP:    u8  = 10;
const ARROW_FLB:          u8  = 15;
const ARROW_LARGE_BINARY: u8  = 19;
const ARROW_LARGE_UTF8:   u8  = 20;

const PREC_SINGLE:        i16 = 1;
const PREC_DOUBLE:        i16 = 2;
const COMP_LZ4_FRAME:     i8  = 0;
const COMP_ZSTD:          i8  = 1;
const MAX_BUF_UNCOMP:     i64 = 67108864; // 64 MiB untrusted buffer decompression cap
const MAX_BATCH_ROWS:     i64 = 67108864;

// Wire-type tags (side array during IPC read so `gfork_columns::ColType` stays unchanged!).
const WT_BOOL:   u8 = 0;
const WT_I8:     u8 = 1;
const WT_U8:     u8 = 2;
const WT_I16:    u8 = 3;
const WT_U16:    u8 = 4;
const WT_I32:    u8 = 5;
const WT_U32:    u8 = 6;
const WT_I64:    u8 = 7;
const WT_U64:    u8 = 8;
const WT_F32:    u8 = 9;
const WT_F64:    u8 = 10;
const WT_DEC128: u8 = 11;
const WT_STR32:  u8 = 12;
const WT_STR64:  u8 = 13;

struct FbBuilder {
    rev: u8[>..] = [],
}

inline fn fb_align(b: FbBuilder&, align: i64, size: i64) {
    let rem = (b.rev.len + size) & (align - 1);
    if rem != 0 {
        let pad_n = align - rem;
        for _ in 0..pad_n { b.rev.push(0); }
    }
}

inline fn fb_put_u8(b: FbBuilder&, v: u8) { b.rev.push(v); }
inline fn fb_put_u16(b: FbBuilder&, v: u16) {
    fb_align(b, 2, 2);
    b.rev.push(((v >> 8) & 0xFF) as! u8);
    b.rev.push((v & 0xFF) as! u8);
}
inline fn fb_put_u32(b: FbBuilder&, v: u32) {
    fb_align(b, 4, 4);
    b.rev.push(((v >> 24) & 0xFF) as! u8);
    b.rev.push(((v >> 16) & 0xFF) as! u8);
    b.rev.push(((v >> 8) & 0xFF) as! u8);
    b.rev.push((v & 0xFF) as! u8);
}
inline fn fb_put_i32(b: FbBuilder&, v: i32) { fb_put_u32(b, v as! u32); }
inline fn fb_put_i64(b: FbBuilder&, v: i64) {
    fb_align(b, 8, 8);
    let u = v as! u64;
    b.rev.push(((u >> 56) & 0xFF) as! u8);
    b.rev.push(((u >> 48) & 0xFF) as! u8);
    b.rev.push(((u >> 40) & 0xFF) as! u8);
    b.rev.push(((u >> 32) & 0xFF) as! u8);
    b.rev.push(((u >> 24) & 0xFF) as! u8);
    b.rev.push(((u >> 16) & 0xFF) as! u8);
    b.rev.push(((u >> 8) & 0xFF) as! u8);
    b.rev.push((u & 0xFF) as! u8);
}
inline fn fb_put_uoff(b: FbBuilder&, target: i64) {
    fb_align(b, 4, 4);
    let here = b.rev.len + 4;
    fb_put_u32(b, (here - target) as! u32);
}

fn fb_string(b: FbBuilder&, s: const u8[:]) -> i64 {
    fb_align(b, 4, 4 + s.len + 1);
    b.rev.push(0);
    var i = s.len - 1;
    while i >= 0 { b.rev.push(s[i]); i -= 1; }
    fb_put_u32(b, s.len as! u32);
    return b.rev.len;
}

fn fb_vec_uoff(b: FbBuilder&, items: const i64[:]) -> i64 {
    fb_align(b, 4, 4 + items.len * 4);
    var i = items.len - 1;
    while i >= 0 { fb_put_uoff(b, items[i]); i -= 1; }
    fb_put_u32(b, items.len as! u32);
    return b.rev.len;
}

fn fb_end_table(b: FbBuilder&, table_start: i64, slot_offs: const i64[:]) -> i64 {
    fb_align(b, 4, 4);
    let table_end = b.rev.len + 4;
    let table_size = table_end - table_start;
    let soff_rev_idx = b.rev.len;
    fb_put_i32(b, 0);
    let nslots = slot_offs.len;
    let vsize = 4 + nslots * 2;
    fb_align(b, 2, vsize);
    var k = nslots - 1;
    while k >= 0 {
        let foff = if slot_offs[k] == 0 { 0 } else { table_end - slot_offs[k] };
        fb_put_u16(b, foff as! u16);
        k -= 1;
    }
    fb_put_u16(b, table_size as! u16);
    fb_put_u16(b, vsize as! u16);
    let vtable_end = b.rev.len;
    let soff = (vtable_end - table_end) as! u32;
    b.rev[soff_rev_idx + 0] = ((soff >> 24) & 0xFF) as! u8;
    b.rev[soff_rev_idx + 1] = ((soff >> 16) & 0xFF) as! u8;
    b.rev[soff_rev_idx + 2] = ((soff >> 8) & 0xFF) as! u8;
    b.rev[soff_rev_idx + 3] = (soff & 0xFF) as! u8;
    return table_end;
}

fn fb_finish(b: FbBuilder&, root_off: i64) -> u8[>..] {
    fb_align(b, 8, 4);
    fb_put_uoff(b, root_off);
    let n = b.rev.len;
    var out: u8[>..] = [];
    out.resize(n, 0);
    for i in 0..n { out[i] = b.rev[n - 1 - i]; }
    return out;
}

inline fn fb_root(buf: const u8[:]) -> i64, bool {
    if buf.len < 8 { return 0, false; }
    let r = binary::u32le(buf, 0) as i64;
    if r < 4 || r + 4 > buf.len { return 0, false; }
    return r, true;
}

fn fb_field_pos(buf: const u8[:], tpos: i64, slot: i64) -> i64, bool {
    if tpos < 0 || tpos + 4 > buf.len { return 0, false; }
    let soff: i64 = binary::u32le(buf, tpos) as! i32;
    let vpos = tpos - soff;
    if vpos < 0 || vpos + 4 > buf.len { return 0, false; }
    let vsize = binary::u16le(buf, vpos) as i64;
    if vsize < 4 || vpos + vsize > buf.len { return 0, false; }
    let off_pos = vpos + 4 + slot * 2;
    if off_pos + 2 > vpos + vsize { return 0, true; }
    let foff = binary::u16le(buf, off_pos) as i64;
    if foff == 0 { return 0, true; }
    if tpos + foff >= buf.len { return 0, false; }
    return tpos + foff, true;
}

inline fn fb_deref(buf: const u8[:], pos: i64) -> i64, bool {
    if pos < 0 || pos + 4 > buf.len { return 0, false; }
    let rel = binary::u32le(buf, pos) as i64;
    let tgt = pos + rel;
    if tgt < 0 || tgt >= buf.len { return 0, false; }
    return tgt, true;
}

fn fb_read_string(buf: const u8[:], fpos: i64) -> const u8[:], bool {
    let sp, ok = fb_deref(buf, fpos);
    if !ok || sp + 4 > buf.len { return "", false; }
    let n = binary::u32le(buf, sp) as i64;
    if n < 0 || n > buf.len - (sp + 4) { return "", false; }
    return buf[sp + 4..sp + 4 + n], true;
}

fn fb_build_schema_specs(b: FbBuilder&, names: const (const u8[:])[:],
                         types: const gfork_columns::ColType[:], nulls: const bool[:]) -> i64 {
    let ncols = names.len;
    var field_offs: i64[>..] = [];
    for ci in 0..ncols {
        let name_off = fb_string(b, names[ci]);
        let empty_children = fb_vec_uoff(b, []);
        var type_enum: u8 = ARROW_INT;
        var type_off: i64 = 0;
        match types[ci] {
            .Bool => {
                type_enum = ARROW_BOOL;
                let ts = b.rev.len;
                type_off = fb_end_table(b, ts, []);
            },
            .I32 => {
                type_enum = ARROW_INT;
                let ts = b.rev.len;
                fb_put_i32(b, 32); let s0 = b.rev.len;
                fb_put_u8(b, 1);   let s1 = b.rev.len;
                type_off = fb_end_table(b, ts, [s0, s1]);
            },
            .U32 => {
                type_enum = ARROW_INT;
                let ts = b.rev.len;
                fb_put_i32(b, 32); let s0 = b.rev.len;
                fb_put_u8(b, 0);   let s1 = b.rev.len;
                type_off = fb_end_table(b, ts, [s0, s1]);
            },
            .I64 => {
                type_enum = ARROW_INT;
                let ts = b.rev.len;
                fb_put_i32(b, 64); let s0 = b.rev.len;
                fb_put_u8(b, 1);   let s1 = b.rev.len;
                type_off = fb_end_table(b, ts, [s0, s1]);
            },
            .U64 => {
                type_enum = ARROW_INT;
                let ts = b.rev.len;
                fb_put_i32(b, 64); let s0 = b.rev.len;
                fb_put_u8(b, 0);   let s1 = b.rev.len;
                type_off = fb_end_table(b, ts, [s0, s1]);
            },
            .F32 => {
                type_enum = ARROW_FLOAT;
                let ts = b.rev.len;
                fb_put_u16(b, PREC_SINGLE as! u16); let s0 = b.rev.len;
                type_off = fb_end_table(b, ts, [s0]);
            },
            .F64 => {
                type_enum = ARROW_FLOAT;
                let ts = b.rev.len;
                fb_put_u16(b, PREC_DOUBLE as! u16); let s0 = b.rev.len;
                type_off = fb_end_table(b, ts, [s0]);
            },
            .Str, .Jsonb => {
                type_enum = ARROW_UTF8;
                let ts = b.rev.len;
                type_off = fb_end_table(b, ts, []);
            },
            .Dec128 => {
                type_enum = ARROW_FLB;
                let ts = b.rev.len;
                fb_put_i32(b, 16); let s0 = b.rev.len;
                type_off = fb_end_table(b, ts, [s0]);
            },
        }
        let fs = b.rev.len;
        fb_put_uoff(b, empty_children); let f5 = b.rev.len;
        fb_put_uoff(b, type_off);       let f3 = b.rev.len;
        fb_put_uoff(b, name_off);       let f0 = b.rev.len;
        fb_put_u8(b, type_enum);        let f2 = b.rev.len;
        fb_put_u8(b, if nulls[ci] { 1 } else { 0 }); let f1 = b.rev.len;
        field_offs.push(fb_end_table(b, fs, [f0, f1, f2, f3, 0, f5]));
    }
    let fields_vec = fb_vec_uoff(b, field_offs[..]);
    let ss = b.rev.len;
    fb_put_uoff(b, fields_vec); let s1 = b.rev.len;
    fb_put_u16(b, 0);           let s0 = b.rev.len;
    return fb_end_table(b, ss, [s0, s1]);
}

fn fb_build_schema(b: FbBuilder&, tbl: const gfork_columns::Table&) -> i64 {
    var names: (const u8[:])[>..] = [];
    var types: gfork_columns::ColType[>..] = [];
    var nulls: bool[>..] = [];
    for ci in 0..tbl.schema.len {
        names.push(gfork_columns::col_name(tbl, ci));
        types.push(tbl.schema[ci].col_type);
        nulls.push(tbl.schema[ci].nullable);
    }
    return fb_build_schema_specs(b, names[..], types[..], nulls[..]);
}

fn fb_wrap_message(b: FbBuilder&, hdr_type: u8, hdr_off: i64, body_len: i64) -> u8[>..] {
    let ms = b.rev.len;
    fb_put_i64(b, body_len);        let m3 = b.rev.len;
    fb_put_uoff(b, hdr_off);        let m2 = b.rev.len;
    fb_put_u16(b, META_V5 as! u16); let m0 = b.rev.len;
    fb_put_u8(b, hdr_type);         let m1 = b.rev.len;
    let moff = fb_end_table(b, ms, [m0, m1, m2, m3]);
    return fb_finish(b, moff);
}

struct BufMeta { off: i64, len: i64 }
struct NodeMeta { len: i64, nulls: i64 }
struct BlockMeta { off: i64, meta_len: i32, body_len: i64 }

fn push_body_buf(body: u8[>..]&, raw: const u8[:], use_zstd: bool,
                 zws: zstd::ZstdWorkspace&, comp: u8[>..]&) -> BufMeta {
    let rem0 = body.len & 63;
    if rem0 != 0 { body.resize(body.len + (64 - rem0), 0); }
    let off = body.len;
    if raw.len == 0 { return BufMeta { off: off, len: 0 }; }
    if use_zstd {
        comp.clear();
        zstd::compress_with(zws, raw, comp);
        if comp.len < raw.len {
            binary::write_i64le(body, raw.len);
            body.append(comp[..]);
        } else {
            binary::write_i64le(body, -1);
            body.append(raw);
        }
    } else {
        body.append(raw);
    }
    let blen = body.len - off;
    let rem1 = body.len & 63;
    if rem1 != 0 { body.resize(body.len + (64 - rem1), 0); }
    return BufMeta { off: off, len: blen };
}

fn emit_encapsulated_msg(out: u8[>..]&, meta_fb: const u8[:], body: const u8[:]) -> BlockMeta {
    let start = out.len;
    let padded_meta = (meta_fb.len + 7) & ~7;
    binary::write_u32le(out, 0xFFFFFFFF);
    binary::write_u32le(out, padded_meta as! u32);
    out.append(meta_fb);
    if padded_meta > meta_fb.len { out.resize(out.len + (padded_meta - meta_fb.len), 0); }
    if body.len > 0 { out.append(body); }
    return BlockMeta { off: start, meta_len: (8 + padded_meta) as! i32, body_len: body.len };
}

fn emit_table_messages(out: u8[>..]&, tbl: const gfork_columns::Table&,
                       use_zstd: bool, blocks: BlockMeta[>..]&) {
    var sb = FbBuilder {};
    let soff = fb_build_schema(sb, tbl);
    let sfb = fb_wrap_message(sb, MSG_SCHEMA, soff, 0);
    let _ = emit_encapsulated_msg(out, sfb[..], []);

    let ncols = tbl.schema.len;
    var val_raw: u8[>..] = [];
    var raw: u8[>..] = [];
    var offs: u8[>..] = [];
    var data: u8[>..] = [];
    var body: u8[>..] = [];
    var comp: u8[>..] = [];
    var nodes: NodeMeta[>..] = [];
    var bufs: BufMeta[>..] = [];
    var mat_bools: u8[>..] = [];
    var mat_u32s: u32[>..] = [];
    var mat_i64s: i64[>..] = [];
    var mat_f64s: f64[>..] = [];
    var s_scratch: u8[>..] = [];
    var zws = zstd::ZstdWorkspace { .. };

    for rg_i in 0..tbl.rg_rows.len {
        let nrows = tbl.rg_rows[rg_i];
        body.clear();
        nodes.clear();
        bufs.clear();
        for ci in 0..ncols {
            let spec = tbl.schema[ci];
            let c = gfork_columns::chunk_at(tbl, rg_i, ci);
            nodes.push(NodeMeta { len: nrows, nulls: c.zone.null_count });

            val_raw.clear();
            if c.has_null && nrows > 0 {
                let nbytes = (nrows + 7) >> 3;
                val_raw.resize(nbytes, 0);
                for r in 0..nrows {
                    if gfork_columns::chunk_is_valid(tbl, c, r) {
                        val_raw[r >> 3] |= (1 as u8) << ((r & 7) as! u8);
                    }
                }
            }
            bufs.push(push_body_buf(body, val_raw[..], use_zstd, zws, comp));

            match spec.col_type {
                .Bool => {
                    let ok_b = gfork_columns::chunk_materialize_bools(tbl, c, mat_bools);
                    assert(ok_b);
                    raw.clear();
                    let nbytes = (nrows + 7) >> 3;
                    raw.resize(nbytes, 0);
                    for r in 0..nrows {
                        if mat_bools[r] != 0 { raw[r >> 3] |= (1 as u8) << ((r & 7) as! u8); }
                    }
                    bufs.push(push_body_buf(body, raw[..], use_zstd, zws, comp));
                },
                .I32 => {
                    bufs.push(push_body_buf(body, bytes_of(tbl.i32s[c.off..c.off + nrows]), use_zstd, zws, comp));
                },
                .U32 => {
                    if c.codec == gfork_columns::Codec.Plain {
                        bufs.push(push_body_buf(body, bytes_of(tbl.u32s[c.off..c.off + nrows]), use_zstd, zws, comp));
                    } else {
                        let ok_u = gfork_columns::chunk_materialize_u32(tbl, c, mat_u32s);
                        assert(ok_u);
                        bufs.push(push_body_buf(body, bytes_of(mat_u32s[..nrows]), use_zstd, zws, comp));
                    }
                },
                .I64 => {
                    if c.codec == gfork_columns::Codec.Plain {
                        bufs.push(push_body_buf(body, bytes_of(tbl.i64s[c.off..c.off + nrows]), use_zstd, zws, comp));
                    } else {
                        let ok_i = gfork_columns::chunk_materialize_i64(tbl, c, mat_i64s);
                        assert(ok_i);
                        bufs.push(push_body_buf(body, bytes_of(mat_i64s[..nrows]), use_zstd, zws, comp));
                    }
                },
                .U64 => {
                    bufs.push(push_body_buf(body, bytes_of(tbl.u64s[c.off..c.off + nrows]), use_zstd, zws, comp));
                },
                .F32 => {
                    bufs.push(push_body_buf(body, bytes_of(tbl.f32s[c.off..c.off + nrows]), use_zstd, zws, comp));
                },
                .F64 => {
                    if c.codec == gfork_columns::Codec.Plain {
                        bufs.push(push_body_buf(body, bytes_of(tbl.f64s[c.off..c.off + nrows]), use_zstd, zws, comp));
                    } else {
                        let ok_f = gfork_columns::chunk_materialize_f64(tbl, c, mat_f64s);
                        assert(ok_f);
                        bufs.push(push_body_buf(body, bytes_of(mat_f64s[..nrows]), use_zstd, zws, comp));
                    }
                },
                .Dec128 => {
                    bufs.push(push_body_buf(body, bytes_of(tbl.decs[c.off..c.off + nrows]), use_zstd, zws, comp));
                },
                .Str, .Jsonb => {
                    offs.clear();
                    data.clear();
                    binary::write_i32le(offs, 0);
                    for r in 0..nrows {
                        if gfork_columns::chunk_is_valid(tbl, c, r) {
                            let sv = gfork_columns::str_get_scratch(tbl, c, r, s_scratch);
                            assert(data.len <= 0x7FFFFFFF - sv.len);
                            data.append(sv);
                        }
                        binary::write_i32le(offs, data.len as! i32);
                    }
                    bufs.push(push_body_buf(body, offs[..], use_zstd, zws, comp));
                    bufs.push(push_body_buf(body, data[..], use_zstd, zws, comp));
                },
            }
        }

        var rb = FbBuilder {};
        var comp_off: i64 = 0;
        if use_zstd {
            let cs = rb.rev.len;
            fb_put_u8(rb, 0);                let c1 = rb.rev.len;
            fb_put_u8(rb, COMP_ZSTD as! u8); let c0 = rb.rev.len;
            comp_off = fb_end_table(rb, cs, [c0, c1]);
        }
        fb_align(rb, 8, bufs.len * 16);
        var bi = bufs.len - 1;
        while bi >= 0 {
            fb_put_i64(rb, bufs[bi].len);
            fb_put_i64(rb, bufs[bi].off);
            bi -= 1;
        }
        fb_put_u32(rb, bufs.len as! u32);
        let bufs_vec = rb.rev.len;

        fb_align(rb, 8, nodes.len * 16);
        var ni = nodes.len - 1;
        while ni >= 0 {
            fb_put_i64(rb, nodes[ni].nulls);
            fb_put_i64(rb, nodes[ni].len);
            ni -= 1;
        }
        fb_put_u32(rb, nodes.len as! u32);
        let nodes_vec = rb.rev.len;

        let rbs = rb.rev.len;
        fb_put_i64(rb, nrows); let r0 = rb.rev.len;
        var r3: i64 = 0;
        if use_zstd { fb_put_uoff(rb, comp_off); r3 = rb.rev.len; }
        fb_put_uoff(rb, bufs_vec);  let r2 = rb.rev.len;
        fb_put_uoff(rb, nodes_vec); let r1 = rb.rev.len;
        let rb_off = if use_zstd {
            fb_end_table(rb, rbs, [r0, r1, r2, r3])
        } else {
            fb_end_table(rb, rbs, [r0, r1, r2])
        };
        let mfb = fb_wrap_message(rb, MSG_BATCH, rb_off, body.len);
        blocks.push(emit_encapsulated_msg(out, mfb[..], body[..]));
    }
    binary::write_u32le(out, 0xFFFFFFFF);
    binary::write_u32le(out, 0);
}

fn write_stream(tbl: const gfork_columns::Table&, use_zstd: bool = false) -> u8[>..] {
    var out: u8[>..] = [];
    var blocks: BlockMeta[>..] = [];
    emit_table_messages(out, tbl, use_zstd, blocks);
    return out;
}

fn write_file(tbl: const gfork_columns::Table&, use_zstd: bool = false) -> u8[>..] {
    var out: u8[>..] = [];
    out.append("ARROW1\0\0");
    var blocks: BlockMeta[>..] = [];
    emit_table_messages(out, tbl, use_zstd, blocks);

    var fb = FbBuilder {};
    let sch_off = fb_build_schema(fb, tbl);
    fb_align(fb, 8, 0);
    fb_put_u32(fb, 0);
    let dicts_vec = fb.rev.len;
    fb_align(fb, 8, blocks.len * 24);
    var i = blocks.len - 1;
    while i >= 0 {
        fb_put_i64(fb, blocks[i].body_len);
        fb_put_i32(fb, 0);
        fb_put_i32(fb, blocks[i].meta_len);
        fb_put_i64(fb, blocks[i].off);
        i -= 1;
    }
    fb_put_u32(fb, blocks.len as! u32);
    let batches_vec = fb.rev.len;

    let fs = fb.rev.len;
    fb_put_uoff(fb, batches_vec);    let f3 = fb.rev.len;
    fb_put_uoff(fb, dicts_vec);      let f2 = fb.rev.len;
    fb_put_uoff(fb, sch_off);        let f1 = fb.rev.len;
    fb_put_u16(fb, META_V5 as! u16); let f0 = fb.rev.len;
    let foff = fb_end_table(fb, fs, [f0, f1, f2, f3]);
    let footer_bytes = fb_finish(fb, foff);

    out.append(footer_bytes[..]);
    binary::write_i32le(out, footer_bytes.len as! i32);
    out.append("ARROW1");
    return out;
}

// Shared Arrow IPC V5 batch + optional file-footer finalizer for `write_soa_*` / `write_cols_*`.
fn emit_single_batch_msg(out: u8[>..]&, nrows: i64, use_zstd: bool,
                         nodes: const NodeMeta[:], bufs: const BufMeta[:],
                         body: const u8[:], blocks: BlockMeta[>..]&) {
    var rb = FbBuilder {};
    var comp_off: i64 = 0;
    if use_zstd {
        let cs = rb.rev.len;
        fb_put_u8(rb, 0);                let c1 = rb.rev.len;
        fb_put_u8(rb, COMP_ZSTD as! u8); let c0 = rb.rev.len;
        comp_off = fb_end_table(rb, cs, [c0, c1]);
    }
    fb_align(rb, 8, bufs.len * 16);
    var bi = bufs.len - 1;
    while bi >= 0 {
        fb_put_i64(rb, bufs[bi].len);
        fb_put_i64(rb, bufs[bi].off);
        bi -= 1;
    }
    fb_put_u32(rb, bufs.len as! u32);
    let bufs_vec = rb.rev.len;

    fb_align(rb, 8, nodes.len * 16);
    var ni = nodes.len - 1;
    while ni >= 0 {
        fb_put_i64(rb, nodes[ni].nulls);
        fb_put_i64(rb, nodes[ni].len);
        ni -= 1;
    }
    fb_put_u32(rb, nodes.len as! u32);
    let nodes_vec = rb.rev.len;

    let rbs = rb.rev.len;
    fb_put_i64(rb, nrows); let r0 = rb.rev.len;
    var r3: i64 = 0;
    if use_zstd { fb_put_uoff(rb, comp_off); r3 = rb.rev.len; }
    fb_put_uoff(rb, bufs_vec);  let r2 = rb.rev.len;
    fb_put_uoff(rb, nodes_vec); let r1 = rb.rev.len;
    let rb_off = if use_zstd {
        fb_end_table(rb, rbs, [r0, r1, r2, r3])
    } else {
        fb_end_table(rb, rbs, [r0, r1, r2])
    };
    let mfb = fb_wrap_message(rb, MSG_BATCH, rb_off, body.len);
    blocks.push(emit_encapsulated_msg(out, mfb[..], body));
    binary::write_u32le(out, 0xFFFFFFFF);
    binary::write_u32le(out, 0);
}

fn finish_arrow_file_specs(out: u8[>..]&, names: const (const u8[:])[:],
                           types: const gfork_columns::ColType[:], nulls: const bool[:],
                           blocks: const BlockMeta[:]) {
    var fb = FbBuilder {};
    let sch_off = fb_build_schema_specs(fb, names, types, nulls);
    fb_align(fb, 8, 0);
    fb_put_u32(fb, 0);
    let dicts_vec = fb.rev.len;
    fb_align(fb, 8, blocks.len * 24);
    var i = blocks.len - 1;
    while i >= 0 {
        fb_put_i64(fb, blocks[i].body_len);
        fb_put_i32(fb, 0);
        fb_put_i32(fb, blocks[i].meta_len);
        fb_put_i64(fb, blocks[i].off);
        i -= 1;
    }
    fb_put_u32(fb, blocks.len as! u32);
    let batches_vec = fb.rev.len;

    let fs = fb.rev.len;
    fb_put_uoff(fb, batches_vec);    let f3 = fb.rev.len;
    fb_put_uoff(fb, dicts_vec);      let f2 = fb.rev.len;
    fb_put_uoff(fb, sch_off);        let f1 = fb.rev.len;
    fb_put_u16(fb, META_V5 as! u16); let f0 = fb.rev.len;
    let foff = fb_end_table(fb, fs, [f0, f1, f2, f3]);
    let footer_bytes = fb_finish(fb, foff);
    out.append(footer_bytes[..]);
    binary::write_i32le(out, footer_bytes.len as! i32);
    out.append("ARROW1");
}

// Stage 43E (`CP-216`): Zero-copy `const for` Arrow IPC V5 writer directly from a `soa struct` array!
fn write_soa_inner<R>(rows: const R[>..]&, use_zstd: bool, as_file: bool) -> u8[>..]
    #requires is_struct<R>, "arrow_ipc::write_soa requires a struct type" {
    var out: u8[>..] = [];
    if as_file { out.append("ARROW1\0\0"); }
    let nrows = rows.len;
    var names: (const u8[:])[>..] = [];
    var types: gfork_columns::ColType[>..] = [];
    var nulls: bool[>..] = [];
    const for <N, A, FTy> in fields<R> {
        names.push(N);
        nulls.push(false);
        const if same<FTy, bool> { types.push(gfork_columns::ColType.Bool); }
        else const if same<FTy, i32> { types.push(gfork_columns::ColType.I32); }
        else const if same<FTy, u32> { types.push(gfork_columns::ColType.U32); }
        else const if same<FTy, i64> { types.push(gfork_columns::ColType.I64); }
        else const if same<FTy, u64> { types.push(gfork_columns::ColType.U64); }
        else const if same<FTy, f32> { types.push(gfork_columns::ColType.F32); }
        else const if same<FTy, f64> { types.push(gfork_columns::ColType.F64); }
        else const if same<FTy, U128> { types.push(gfork_columns::ColType.Dec128); }
        else const if same<FTy, const u8[:]> { types.push(gfork_columns::ColType.Str); }
        else { #assert false, "arrow_ipc::write_soa<R>: unsupported field type"; }
    }
    var sb = FbBuilder {};
    let soff = fb_build_schema_specs(sb, names[..], types[..], nulls[..]);
    let sfb = fb_wrap_message(sb, MSG_SCHEMA, soff, 0);
    let _ = emit_encapsulated_msg(out, sfb[..], []);

    var raw: u8[>..] = [];
    var offs: u8[>..] = [];
    var data: u8[>..] = [];
    var body: u8[>..] = [];
    var comp: u8[>..] = [];
    var nodes: NodeMeta[>..] = [];
    var bufs: BufMeta[>..] = [];
    var blocks: BlockMeta[>..] = [];
    var zws = zstd::ZstdWorkspace { .. };

    const for <N, A, FTy> in fields<R> {
        nodes.push(NodeMeta { len: nrows, nulls: 0 });
        bufs.push(push_body_buf(body, [], use_zstd, zws, comp));
        const if same<FTy, bool> {
            raw.clear();
            let nb = (nrows + 7) >> 3;
            raw.resize(nb, 0);
            for r in 0..nrows { if rows[r].A { raw[r >> 3] |= (1 as u8) << ((r & 7) as! u8); } }
            bufs.push(push_body_buf(body, raw[..], use_zstd, zws, comp));
        } else const if same<FTy, i32> {
            raw.resize(nrows * 4, 0);
            for r in 0..nrows { store_le32(raw[..], r * 4, rows[r].A as! u32); }
            bufs.push(push_body_buf(body, raw[..], use_zstd, zws, comp));
        } else const if same<FTy, u32> {
            raw.resize(nrows * 4, 0);
            for r in 0..nrows { store_le32(raw[..], r * 4, rows[r].A); }
            bufs.push(push_body_buf(body, raw[..], use_zstd, zws, comp));
        } else const if same<FTy, i64> {
            raw.resize(nrows * 8, 0);
            for r in 0..nrows { store_le64(raw[..], r * 8, rows[r].A as! u64); }
            bufs.push(push_body_buf(body, raw[..], use_zstd, zws, comp));
        } else const if same<FTy, u64> {
            raw.resize(nrows * 8, 0);
            for r in 0..nrows { store_le64(raw[..], r * 8, rows[r].A); }
            bufs.push(push_body_buf(body, raw[..], use_zstd, zws, comp));
        } else const if same<FTy, f32> {
            raw.resize(nrows * 4, 0);
            for r in 0..nrows { store_le32(raw[..], r * 4, binary::bits_of_f32(rows[r].A)); }
            bufs.push(push_body_buf(body, raw[..], use_zstd, zws, comp));
        } else const if same<FTy, f64> {
            raw.resize(nrows * 8, 0);
            for r in 0..nrows { store_le64(raw[..], r * 8, binary::bits_of_f64(rows[r].A)); }
            bufs.push(push_body_buf(body, raw[..], use_zstd, zws, comp));
        } else const if same<FTy, U128> {
            raw.resize(nrows * 16, 0);
            for r in 0..nrows {
                let v = rows[r].A;
                store_le64(raw[..], r * 16, v.lo);
                store_le64(raw[..], r * 16 + 8, v.hi);
            }
            bufs.push(push_body_buf(body, raw[..], use_zstd, zws, comp));
        } else const if same<FTy, const u8[:]> {
            offs.resize((nrows + 1) * 4, 0);
            data.clear();
            store_le32(offs[..], 0, 0);
            for r in 0..nrows {
                data.append(rows[r].A);
                store_le32(offs[..], (r + 1) * 4, data.len as! u32);
            }
            bufs.push(push_body_buf(body, offs[..], use_zstd, zws, comp));
            bufs.push(push_body_buf(body, data[..], use_zstd, zws, comp));
        }
    }
    emit_single_batch_msg(out, nrows, use_zstd, nodes[..], bufs[..], body[..], blocks);
    if as_file { finish_arrow_file_specs(out, names[..], types[..], nulls[..], blocks[..]); }
    return out;
}

fn write_soa_stream<R>(rows: const R[>..]&, use_zstd: bool = false) -> u8[>..]
    #requires is_struct<R>, "arrow_ipc::write_soa_stream requires a struct type" {
    return write_soa_inner<R>(rows, use_zstd, false);
}

fn write_soa_file<R>(rows: const R[>..]&, use_zstd: bool = false) -> u8[>..]
    #requires is_struct<R>, "arrow_ipc::write_soa_file requires a struct type" {
    return write_soa_inner<R>(rows, use_zstd, true);
}

// Stage 43E (`CP-216`): Zero-copy `const for` Arrow IPC V5 writer directly from a column-bundle struct `S`!
fn write_cols_inner<S>(cols: const S&, use_zstd: bool, as_file: bool) -> u8[>..]
    #requires is_struct<S>, "arrow_ipc::write_cols requires a struct of column slices/arrays" {
    var out: u8[>..] = [];
    if as_file { out.append("ARROW1\0\0"); }
    var nrows: i64 = -1;
    var names: (const u8[:])[>..] = [];
    var types: gfork_columns::ColType[>..] = [];
    var nulls: bool[>..] = [];
    const for <N, A, FTy> in fields<S> {
        let clen = cols.A.len;
        if nrows < 0 { nrows = clen; } else { assert(clen == nrows); }
        names.push(N);
        nulls.push(false);
        const if same<FTy, bool[>..]> || same<FTy, const bool[:]> || same<FTy, bool[:]> { types.push(gfork_columns::ColType.Bool); }
        else const if same<FTy, i32[>..]> || same<FTy, const i32[:]> || same<FTy, i32[:]> { types.push(gfork_columns::ColType.I32); }
        else const if same<FTy, u32[>..]> || same<FTy, const u32[:]> || same<FTy, u32[:]> { types.push(gfork_columns::ColType.U32); }
        else const if same<FTy, i64[>..]> || same<FTy, const i64[:]> || same<FTy, i64[:]> { types.push(gfork_columns::ColType.I64); }
        else const if same<FTy, u64[>..]> || same<FTy, const u64[:]> || same<FTy, u64[:]> { types.push(gfork_columns::ColType.U64); }
        else const if same<FTy, f32[>..]> || same<FTy, const f32[:]> || same<FTy, f32[:]> { types.push(gfork_columns::ColType.F32); }
        else const if same<FTy, f64[>..]> || same<FTy, const f64[:]> || same<FTy, f64[:]> { types.push(gfork_columns::ColType.F64); }
        else const if same<FTy, U128[>..]> || same<FTy, const U128[:]> || same<FTy, U128[:]> { types.push(gfork_columns::ColType.Dec128); }
        else { #assert false, "arrow_ipc::write_cols<S>: unsupported column type"; }
    }
    if nrows < 0 { nrows = 0; }
    var sb = FbBuilder {};
    let soff = fb_build_schema_specs(sb, names[..], types[..], nulls[..]);
    let sfb = fb_wrap_message(sb, MSG_SCHEMA, soff, 0);
    let _ = emit_encapsulated_msg(out, sfb[..], []);

    var raw: u8[>..] = [];
    var body: u8[>..] = [];
    var comp: u8[>..] = [];
    var nodes: NodeMeta[>..] = [];
    var bufs: BufMeta[>..] = [];
    var blocks: BlockMeta[>..] = [];
    var zws = zstd::ZstdWorkspace { .. };

    const for <N, A, FTy> in fields<S> {
        nodes.push(NodeMeta { len: nrows, nulls: 0 });
        bufs.push(push_body_buf(body, [], use_zstd, zws, comp));
        const if same<FTy, bool[>..]> || same<FTy, const bool[:]> || same<FTy, bool[:]> {
            raw.clear();
            let nb = (nrows + 7) >> 3;
            raw.resize(nb, 0);
            for r in 0..nrows { if cols.A[r] { raw[r >> 3] |= (1 as u8) << ((r & 7) as! u8); } }
            bufs.push(push_body_buf(body, raw[..], use_zstd, zws, comp));
        } else {
            bufs.push(push_body_buf(body, bytes_of(cols.A[..]), use_zstd, zws, comp));
        }
    }
    emit_single_batch_msg(out, nrows, use_zstd, nodes[..], bufs[..], body[..], blocks);
    if as_file { finish_arrow_file_specs(out, names[..], types[..], nulls[..], blocks[..]); }
    return out;
}

fn write_cols_stream<S>(cols: const S&, use_zstd: bool = false) -> u8[>..]
    #requires is_struct<S>, "arrow_ipc::write_cols_stream requires a struct of column slices/arrays" {
    return write_cols_inner<S>(cols, use_zstd, false);
}

fn write_cols_file<S>(cols: const S&, use_zstd: bool = false) -> u8[>..]
    #requires is_struct<S>, "arrow_ipc::write_cols_file requires a struct of column slices/arrays" {
    return write_cols_inner<S>(cols, use_zstd, true);
}

// ---- Arrow IPC V5 Reader (Stream + File) ----
// Supports all 8 Arrow wire types (`I8/I16/U8/U16/Date32/Date64/Timestamp/Decimal128/LargeUtf8+LargeBinary`),
// both `COMP_LZ4_FRAME = 0` and `COMP_ZSTD = 1`, and `>2048`-row RecordBatch morseling!
fn parse_schema_table(fb: const u8[:], tpos: i64, tbl: gfork_columns::Table&, wire_types: u8[>..]&,
                      col_mask: u64 = 0xFFFFFFFFFFFFFFFF) -> bool {
    wire_types.clear();
    let end_f, eok = fb_field_pos(fb, tpos, 0);
    if !eok { return false; }
    if end_f != 0 && (end_f + 2 > fb.len || binary::u16le(fb, end_f) != 0) { return false; } // Little-endian only
    let fvec_f, ok = fb_field_pos(fb, tpos, 1);
    if !ok || fvec_f == 0 { return false; }
    let fvec, vok = fb_deref(fb, fvec_f);
    if !vok || fvec + 4 > fb.len { return false; }
    let nf = binary::u32le(fb, fvec) as i64;
    if nf < 0 || nf * 4 > fb.len - (fvec + 4) { return false; }
    for i in 0..nf {
        let fpos, fok = fb_deref(fb, fvec + 4 + i * 4);
        if !fok { return false; }
        let nm_f, ok0 = fb_field_pos(fb, fpos, 0);
        let nl_f, ok1 = fb_field_pos(fb, fpos, 1);
        let tt_f, ok2 = fb_field_pos(fb, fpos, 2);
        let ty_f, ok3 = fb_field_pos(fb, fpos, 3);
        let dc_f, ok4 = fb_field_pos(fb, fpos, 4);
        if !ok0 || !ok1 || !ok2 || !ok3 || !ok4 || tt_f == 0 || ty_f == 0 || dc_f != 0 { return false; }
        var nm: const u8[:] = fb[0..0];
        if nm_f != 0 {
            let sv, sok = fb_read_string(fb, nm_f);
            if !sok { return false; }
            nm = sv;
        }
        let nullable = if nl_f != 0 { fb[nl_f] != 0 } else { false };
        let ttype = fb[tt_f];
        let ttbl, tok = fb_deref(fb, ty_f);
        if !tok { return false; }
        var ct = gfork_columns::ColType.I64;
        var wt: u8 = WT_I64;
        if ttype == ARROW_BOOL {
            ct = gfork_columns::ColType.Bool;
            wt = WT_BOOL;
        } else if ttype == ARROW_UTF8 || ttype == ARROW_BINARY {
            ct = gfork_columns::ColType.Str;
            wt = WT_STR32;
        } else if ttype == ARROW_LARGE_UTF8 || ttype == ARROW_LARGE_BINARY {
            ct = gfork_columns::ColType.Str;
            wt = WT_STR64;
        } else if ttype == ARROW_INT {
            let bw_f, bok = fb_field_pos(fb, ttbl, 0);
            let sg_f, sgok = fb_field_pos(fb, ttbl, 1);
            if !bok || !sgok || bw_f == 0 || bw_f + 4 > fb.len { return false; }
            let bw = binary::u32le(fb, bw_f) as! i32;
            let is_signed = if sg_f != 0 { fb[sg_f] != 0 } else { false };
            if bw == 8 {
                ct = if is_signed { gfork_columns::ColType.I32 } else { gfork_columns::ColType.U32 };
                wt = if is_signed { WT_I8 } else { WT_U8 };
            } else if bw == 16 {
                ct = if is_signed { gfork_columns::ColType.I32 } else { gfork_columns::ColType.U32 };
                wt = if is_signed { WT_I16 } else { WT_U16 };
            } else if bw == 32 {
                ct = if is_signed { gfork_columns::ColType.I32 } else { gfork_columns::ColType.U32 };
                wt = if is_signed { WT_I32 } else { WT_U32 };
            } else if bw == 64 {
                ct = if is_signed { gfork_columns::ColType.I64 } else { gfork_columns::ColType.U64 };
                wt = if is_signed { WT_I64 } else { WT_U64 };
            } else {
                return false;
            }
        } else if ttype == ARROW_FLOAT {
            let pr_f, pok = fb_field_pos(fb, ttbl, 0);
            if !pok || pr_f == 0 || pr_f + 2 > fb.len { return false; }
            let pr = binary::u16le(fb, pr_f) as! i16;
            if pr == PREC_SINGLE { ct = gfork_columns::ColType.F32; wt = WT_F32; }
            else if pr == PREC_DOUBLE { ct = gfork_columns::ColType.F64; wt = WT_F64; }
            else { return false; }
        } else if ttype == ARROW_DECIMAL {
            // FlatBuffers `Decimal.bitWidth` (slot 2) defaults to 128 when omitted!
            let bw_f, bok = fb_field_pos(fb, ttbl, 2);
            if !bok { return false; }
            var bw: i32 = 128;
            if bw_f != 0 {
                if bw_f + 4 > fb.len { return false; }
                bw = binary::u32le(fb, bw_f) as! i32;
            }
            if bw != 128 { return false; }
            ct = gfork_columns::ColType.Dec128;
            wt = WT_DEC128;
        } else if ttype == ARROW_DATE {
            // FlatBuffers `Date.unit` (slot 0) defaults to `1` (MILLISECOND, 64-bit) when omitted!
            let u_f, uok = fb_field_pos(fb, ttbl, 0);
            if !uok { return false; }
            var unit: i16 = 1;
            if u_f != 0 {
                if u_f + 2 > fb.len { return false; }
                unit = binary::u16le(fb, u_f) as! i16;
            }
            if unit == 0 {
                ct = gfork_columns::ColType.I32;
                wt = WT_I32;
            } else if unit == 1 {
                ct = gfork_columns::ColType.I64;
                wt = WT_I64;
            } else {
                return false;
            }
        } else if ttype == ARROW_TIMESTAMP {
            ct = gfork_columns::ColType.I64;
            wt = WT_I64;
        } else if ttype == ARROW_FLB {
            let bw_f, bok = fb_field_pos(fb, ttbl, 0);
            if !bok || bw_f == 0 || bw_f + 4 > fb.len { return false; }
            if (binary::u32le(fb, bw_f) as! i32) != 16 { return false; }
            ct = gfork_columns::ColType.Dec128;
            wt = WT_DEC128;
        } else {
            return false;
        }
        let col_idx = wire_types.len;
        let selected = (col_mask == 0xFFFFFFFFFFFFFFFF) || (col_idx < 64 && ((col_mask >> (col_idx as! u64)) & 1) != 0);
        if selected {
            gfork_columns::table_add_col(tbl, nm, ct, nullable);
        }
        wire_types.push(wt);
    }
    return true;
}

// Reuses a hoisted `zstd::ZstdDec` across all compressed buffers in a file/stream (`0` per-buffer decoder allocs!).
fn zstd_decompress_reuse(zdec: zstd::ZstdDec&, src: const u8[:], out: u8[>..]&, max_out: i64) -> bool {
    let orig_len = out.len;
    if max_out < orig_len || src.len < 4 { return false; }
    zstd::zstd_dec_init(zdec, max_out - orig_len);
    loop {
        let s, e, st = zstd::zstd_dec_next(zdec, src);
        if st < 0 { out.resize(orig_len, 0); return false; }
        if st == 1 { out.append(zdec.win[s..e]); }
        if st == 0 { return true; }
    }
}

// Zero-copy view into an Arrow IPC body buffer: slices `body` directly when uncompressed or
// `ulen == -1`, and decompresses via reused `ZstdDec` or LZ4 Frame into `scratch` when compressed.
fn view_body_buf(body: const u8[:], bm: BufMeta, codec: i8, zdec: zstd::ZstdDec&, scratch: u8[>..]&) -> const u8[:], bool {
    if bm.len == 0 { return body[0..0], true; }
    if bm.off < 0 || bm.off > body.len || bm.len < 0 || bm.len > body.len - bm.off {
        return body[0..0], false;
    }
    let slice = body[bm.off..bm.off + bm.len];
    if codec < 0 { return slice, true; }
    if slice.len < 8 { return body[0..0], false; }
    let ulen = binary::u64le(slice, 0) as! i64;
    if ulen == -1 { return slice[8..], true; }
    if ulen < 0 || ulen > MAX_BUF_UNCOMP { return body[0..0], false; }
    scratch.clear();
    if ulen == 0 && slice.len == 8 { return scratch[..], true; }
    if codec == COMP_ZSTD {
        if !zstd_decompress_reuse(zdec, slice[8..], scratch, ulen) { return body[0..0], false; }
    } else if codec == COMP_LZ4_FRAME {
        if !lz4::decompress_frame(slice[8..], scratch, ulen) { return body[0..0], false; }
    } else {
        return body[0..0], false;
    }
    if scratch.len != ulen { return body[0..0], false; }
    return scratch[..], true;
}

inline fn next_body_view(body: const u8[:], bufs: const BufMeta[:], bi: i64&, codec: i8,
                         zdec: zstd::ZstdDec&, scratch: u8[>..]&) -> const u8[:], bool {
    if bi >= bufs.len { return body[0..0], false; }
    let view, ok = view_body_buf(body, bufs[bi], codec, zdec, scratch);
    bi += 1;
    return view, ok;
}

inline fn opt_body_view(need: bool, body: const u8[:], bufs: const BufMeta[:], bi: i64&, codec: i8,
                        zdec: zstd::ZstdDec&, scratch: u8[>..]&) -> const u8[:], bool {
    if !need { return body[0..0], true; }
    return next_body_view(body, bufs, bi, codec, zdec, scratch);
}

inline fn fill_morsel_vmask(vbuf: const u8[:], r0: i64, take: i64, vmask: u64[32]&) -> bool {
    for w in 0..32 { vmask[w] = 0; }
    if vbuf.len == 0 {
        let am = gfork_columns::sel_all(take);
        for w in 0..32 { vmask[w] = am.words[w]; }
        return false;
    }
    if (r0 & 7) == 0 {
        let base_b = r0 >> 3;
        let full_w = take >> 6;
        var all_ones: u64 = ~0;
        for w in 0..full_w {
            let v = load_le64(vbuf, base_b + w * 8);
            vmask[w] = v;
            all_ones &= v;
        }
        var has_null = all_ones != ~0;
        let rem = take & 63;
        if rem > 0 {
            let rem_bytes = (rem + 7) >> 3;
            let b0 = base_b + full_w * 8;
            var tail: u64 = 0;
            for bi in 0..rem_bytes {
                tail |= (vbuf[b0 + bi] as u64) << ((bi * 8) as! u64);
            }
            let rmask = ((1 as u64) << (rem as! u64)) - 1;
            tail &= rmask;
            vmask[full_w] = tail;
            if tail != rmask { has_null = true; }
        }
        return has_null;
    }
    var has_null = false;
    for r in 0..take {
        let gr = r0 + r;
        if ((vbuf[gr >> 3] >> ((gr & 7) as! u8)) & 1) != 0 {
            vmask[r >> 6] |= (1 as u64) << ((r & 63) as! u64);
        } else {
            has_null = true;
        }
    }
    return has_null;
}

fn append_arrow_col_morsel(tbl: gfork_columns::Table&, wt: u8, vbuf: const u8[:],
                           obuf: const u8[:], dbuf: const u8[:], r0: i64, take: i64) -> bool {
    var vmask: u64[32] = [0; 32];
    let has_null = fill_morsel_vmask(vbuf, r0, take, vmask);
    if wt == WT_BOOL {
        var arr: u8[>..] = [];
        arr.resize(take, 0);
        for r in 0..take {
            let gr = r0 + r;
            arr[r] = if ((dbuf[gr >> 3] >> ((gr & 7) as! u8)) & 1) != 0 { 1 } else { 0 };
        }
        gfork_columns::append_bool_chunk(tbl, arr[..], vmask[..], has_null);
        return true;
    }
    if wt == WT_I8 {
        var arr: i32[>..] = [];
        arr.resize(take, 0);
        for r in 0..take { arr[r] = dbuf[r0 + r] as! i8; }
        gfork_columns::append_i32_chunk(tbl, arr[..], vmask[..], has_null);
        return true;
    }
    if wt == WT_U8 {
        var arr: u32[>..] = [];
        arr.resize(take, 0);
        for r in 0..take { arr[r] = dbuf[r0 + r]; }
        gfork_columns::append_u32_chunk(tbl, arr[..], vmask[..], has_null);
        return true;
    }
    if wt == WT_I16 {
        var arr: i32[>..] = [];
        arr.resize(take, 0);
        for r in 0..take { arr[r] = binary::u16le(dbuf, (r0 + r) * 2) as! i16; }
        gfork_columns::append_i32_chunk(tbl, arr[..], vmask[..], has_null);
        return true;
    }
    if wt == WT_U16 {
        var arr: u32[>..] = [];
        arr.resize(take, 0);
        for r in 0..take { arr[r] = binary::u16le(dbuf, (r0 + r) * 2); }
        gfork_columns::append_u32_chunk(tbl, arr[..], vmask[..], has_null);
        return true;
    }
    if wt == WT_I32 {
        return gfork_columns::append_i32_chunk_le(tbl, dbuf[r0 * 4..(r0 + take) * 4], take, vmask[..], has_null);
    }
    if wt == WT_U32 {
        return gfork_columns::append_u32_chunk_le(tbl, dbuf[r0 * 4..(r0 + take) * 4], take, vmask[..], has_null);
    }
    if wt == WT_I64 {
        return gfork_columns::append_i64_chunk_le(tbl, dbuf[r0 * 8..(r0 + take) * 8], take, vmask[..], has_null);
    }
    if wt == WT_U64 {
        return gfork_columns::append_u64_chunk_le(tbl, dbuf[r0 * 8..(r0 + take) * 8], take, vmask[..], has_null);
    }
    if wt == WT_F32 {
        return gfork_columns::append_f32_chunk_le(tbl, dbuf[r0 * 4..(r0 + take) * 4], take, vmask[..], has_null);
    }
    if wt == WT_F64 {
        return gfork_columns::append_f64_chunk_le(tbl, dbuf[r0 * 8..(r0 + take) * 8], take, vmask[..], has_null);
    }
    if wt == WT_DEC128 {
        var arr: U128[>..] = [];
        arr.resize(take, u128_zero());
        for r in 0..take { arr[r] = u128_from_le_bytes(dbuf, (r0 + r) * 16); }
        gfork_columns::append_dec128_chunk(tbl, arr[..], vmask[..], has_null);
        return true;
    }
    if wt == WT_STR32 {
        var arr: const u8[:][>..] = [];
        for r in 0..take {
            let gr = r0 + r;
            let s: i64 = binary::u32le(obuf, gr * 4) as! i32;
            let e: i64 = binary::u32le(obuf, (gr + 1) * 4) as! i32;
            if s < 0 || e < s || e > dbuf.len { return false; }
            arr.push(dbuf[s..e]);
        }
        gfork_columns::append_str_chunk(tbl, arr[..], vmask[..], has_null);
        return true;
    }
    if wt == WT_STR64 {
        var arr: const u8[:][>..] = [];
        for r in 0..take {
            let gr = r0 + r;
            let s: i64 = binary::u64le(obuf, gr * 8) as! i64;
            let e: i64 = binary::u64le(obuf, (gr + 1) * 8) as! i64;
            if s < 0 || e < s || e > dbuf.len { return false; }
            arr.push(dbuf[s..e]);
        }
        gfork_columns::append_str_chunk(tbl, arr[..], vmask[..], has_null);
        return true;
    }
    return false;
}

fn parse_record_batch(fb: const u8[:], tpos: i64, body: const u8[:],
                      tbl: gfork_columns::Table&, wire_types: const u8[:],
                      zdec: zstd::ZstdDec&, col_mask: u64 = 0xFFFFFFFFFFFFFFFF) -> bool {
    let len_f, ok0 = fb_field_pos(fb, tpos, 0);
    let buf_f, ok2 = fb_field_pos(fb, tpos, 2);
    let cmp_f, ok3 = fb_field_pos(fb, tpos, 3);
    if !ok0 || !ok2 || !ok3 || buf_f == 0 { return false; }
    if len_f != 0 && len_f + 8 > fb.len { return false; }
    let nrows = if len_f != 0 { binary::u64le(fb, len_f) as! i64 } else { 0 };
    if nrows < 0 || nrows > MAX_BATCH_ROWS { return false; }
    var codec: i8 = -1;
    if cmp_f != 0 {
        let ctbl, cok = fb_deref(fb, cmp_f);
        if !cok { return false; }
        let cf, cfok = fb_field_pos(fb, ctbl, 0);
        let mf, mfok = fb_field_pos(fb, ctbl, 1);
        if !cfok || !mfok { return false; }
        // FlatBuffers default for `CompressionType` is `0` (`LZ4_FRAME`) and `BodyCompressionMethod` is `0` (`BUFFER`).
        let c: i8 = if cf != 0 { fb[cf] as! i8 } else { COMP_LZ4_FRAME };
        let m: u8 = if mf != 0 { fb[mf] } else { 0 };
        if (c != COMP_LZ4_FRAME && c != COMP_ZSTD) || m != 0 { return false; }
        codec = c;
    }
    let bvec, bvok = fb_deref(fb, buf_f);
    if !bvok || bvec + 4 > fb.len { return false; }
    let nbufs = binary::u32le(fb, bvec) as i64;
    if nbufs < 0 || nbufs * 16 > fb.len - (bvec + 4) { return false; }
    var bufs: BufMeta[>..] = [];
    for i in 0..nbufs {
        let p = bvec + 4 + i * 16;
        bufs.push(BufMeta { off: binary::u64le(fb, p) as! i64, len: binary::u64le(fb, p + 8) as! i64 });
    }

    let orig_ncols = wire_types.len;
    let out_ncols = tbl.schema.len;
    let morsels = if nrows == 0 { 1 } else { (nrows + gfork_columns::RG_ROWS - 1) / gfork_columns::RG_ROWS };
    let chunk_base = tbl.chunks.len;
    if morsels == 1 {
        gfork_columns::push_rg_header(tbl, nrows);
    } else {
        var r0: i64 = 0;
        while r0 < nrows {
            let take = min(gfork_columns::RG_ROWS, nrows - r0);
            gfork_columns::push_rg_header(tbl, take);
            r0 += take;
        }
        tbl.chunks.resize(chunk_base + morsels * out_ncols, gfork_columns::ChunkMeta {});
    }

    var bi: i64 = 0;
    var out_ci: i64 = 0;
    var vscratch: u8[>..] = [];
    var dscratch: u8[>..] = [];
    var oscratch: u8[>..] = [];
    for ci in 0..orig_ncols {
        let wt = wire_types[ci];
        let is_str = wt == WT_STR32 || wt == WT_STR64;
        let selected = (col_mask == 0xFFFFFFFFFFFFFFFF) || (ci < 64 && ((col_mask >> (ci as! u64)) & 1) != 0);
        if !selected {
            // Skip unprojected column buffers completely (0 decompression, 0 page faults!).
            let skip_n = if is_str { 3 } else { 2 };
            if bi + skip_n > bufs.len { return false; }
            bi += skip_n;
            continue;
        }
        let vbuf, vok = next_body_view(body, bufs[..], bi, codec, zdec, vscratch);
        if !vok { return false; }
        if vbuf.len > 0 && ((nrows + 7) >> 3) > vbuf.len { return false; }

        let obuf, ook = opt_body_view(is_str, body, bufs[..], bi, codec, zdec, oscratch);
        if !ook { return false; }
        if is_str {
            let need_o = if nrows == 0 { 0 } else if wt == WT_STR32 { (nrows + 1) * 4 } else { (nrows + 1) * 8 };
            if need_o > obuf.len { return false; }
        }
        let dbuf, dok = next_body_view(body, bufs[..], bi, codec, zdec, dscratch);
        if !dok { return false; }
        // Validate data buffer byte length once up front for all `nrows`.
        let need_d: i64 = if wt == WT_BOOL { (nrows + 7) >> 3 }
            else if wt == WT_I8 || wt == WT_U8 { nrows }
            else if wt == WT_I16 || wt == WT_U16 { nrows * 2 }
            else if wt == WT_I32 || wt == WT_U32 || wt == WT_F32 { nrows * 4 }
            else if wt == WT_I64 || wt == WT_U64 || wt == WT_F64 { nrows * 8 }
            else if wt == WT_DEC128 { nrows * 16 }
            else { 0 };
        if need_d > dbuf.len { return false; }

        if morsels == 1 {
            if !append_arrow_col_morsel(tbl, wt, vbuf, obuf, dbuf, 0, nrows) { return false; }
        } else {
            for m in 0..morsels {
                let r0 = m * gfork_columns::RG_ROWS;
                let take = min(gfork_columns::RG_ROWS, nrows - r0);
                if !append_arrow_col_morsel(tbl, wt, vbuf, obuf, dbuf, r0, take) { return false; }
                let cm = tbl.chunks[tbl.chunks.len - 1];
                tbl.chunks.pop();
                tbl.chunks[chunk_base + m * out_ncols + out_ci] = cm;
            }
        }
        out_ci += 1;
    }
    return out_ci == out_ncols;
}

fn read_stream_projected(bytes: const u8[:], tbl: gfork_columns::Table&,
                         col_mask: u64 = 0xFFFFFFFFFFFFFFFF) -> bool {
    gfork_columns::table_reset(tbl);
    var wire_types: u8[>..] = [];
    var zdec = zstd::ZstdDec { .. };
    var pos: i64 = 0;
    var has_schema = false;
    while pos + 8 <= bytes.len {
        let cont = binary::u32le(bytes, pos);
        if cont != 0xFFFFFFFF { return false; }
        let mlen = binary::u32le(bytes, pos + 4) as i64;
        pos += 8;
        if mlen == 0 { break; }
        if mlen < 0 || mlen > bytes.len - pos { return false; }
        let mfb = bytes[pos..pos + mlen];
        pos += mlen;
        let root, rok = fb_root(mfb);
        if !rok { return false; }
        let ht_f, ok1 = fb_field_pos(mfb, root, 1);
        let hd_f, ok2 = fb_field_pos(mfb, root, 2);
        let bl_f, ok3 = fb_field_pos(mfb, root, 3);
        if !ok1 || !ok2 || !ok3 || ht_f == 0 || hd_f == 0 { return false; }
        let htype = mfb[ht_f];
        let htbl, hok = fb_deref(mfb, hd_f);
        if !hok { return false; }
        if bl_f != 0 && bl_f + 8 > mfb.len { return false; }
        let blen = if bl_f != 0 { binary::u64le(mfb, bl_f) as! i64 } else { 0 };
        if blen < 0 || blen > bytes.len - pos { return false; }
        let body = bytes[pos..pos + blen];
        pos += blen;
        if htype == MSG_SCHEMA {
            if has_schema { return false; }
            if !parse_schema_table(mfb, htbl, tbl, wire_types, col_mask) { return false; }
            has_schema = true;
        } else if htype == MSG_BATCH {
            if !has_schema { return false; }
            if !parse_record_batch(mfb, htbl, body, tbl, wire_types[..], zdec, col_mask) { return false; }
        } else {
            return false;
        }
    }
    return has_schema;
}

fn read_stream(bytes: const u8[:], tbl: gfork_columns::Table&) -> bool {
    return read_stream_projected(bytes, tbl, 0xFFFFFFFFFFFFFFFF);
}

fn read_file_projected(bytes: const u8[:], tbl: gfork_columns::Table&,
                       col_mask: u64 = 0xFFFFFFFFFFFFFFFF) -> bool {
    gfork_columns::table_reset(tbl);
    var wire_types: u8[>..] = [];
    var zdec = zstd::ZstdDec { .. };
    if bytes.len < 22 { return false; }
    if bytes[0] != 'A' || bytes[1] != 'R' || bytes[2] != 'R' || bytes[3] != 'O' ||
       bytes[4] != 'W' || bytes[5] != '1' { return false; }
    let n = bytes.len;
    if bytes[n - 6] != 'A' || bytes[n - 5] != 'R' || bytes[n - 4] != 'R' || bytes[n - 3] != 'O' ||
       bytes[n - 2] != 'W' || bytes[n - 1] != '1' { return false; }
    let flen: i64 = binary::u32le(bytes, n - 10) as! i32;
    if flen <= 0 || flen > n - 18 { return false; }
    let ffb = bytes[n - 10 - flen..n - 10];
    let froot, rok = fb_root(ffb);
    if !rok { return false; }
    let sch_f, sok = fb_field_pos(ffb, froot, 1);
    let bat_f, bok = fb_field_pos(ffb, froot, 3);
    if !sok || !bok || sch_f == 0 { return false; }
    let sch_t, stok = fb_deref(ffb, sch_f);
    if !stok || !parse_schema_table(ffb, sch_t, tbl, wire_types, col_mask) { return false; }
    if bat_f == 0 { return true; }
    let bvec, bvok = fb_deref(ffb, bat_f);
    if !bvok || bvec + 4 > ffb.len { return false; }
    let nb = binary::u32le(ffb, bvec) as i64;
    if nb < 0 || nb * 24 > ffb.len - (bvec + 4) { return false; }
    let body_limit = n - 10 - flen;
    for i in 0..nb {
        let p = bvec + 4 + i * 24;
        let off = binary::u64le(ffb, p) as! i64;
        let mlen: i64 = binary::u32le(ffb, p + 8) as! i32;
        let blen = binary::u64le(ffb, p + 16) as! i64;
        if off < 8 || off > body_limit || mlen < 4 || mlen > body_limit - off ||
           blen < 0 || blen > body_limit - off - mlen { return false; }
        let cont = binary::u32le(bytes, off);
        var hdr_sz: i64 = 4;
        var inner_mlen: i64 = cont;
        if cont == 0xFFFFFFFF {
            if mlen < 8 { return false; }
            hdr_sz = 8;
            inner_mlen = binary::u32le(bytes, off + 4);
        }
        if inner_mlen < 0 || inner_mlen > mlen - hdr_sz { return false; }
        let mfb = bytes[off + hdr_sz..off + hdr_sz + inner_mlen];
        let mroot, mrok = fb_root(mfb);
        if !mrok { return false; }
        let ht_f, htok1 = fb_field_pos(mfb, mroot, 1);
        let hd_f, hdok = fb_field_pos(mfb, mroot, 2);
        if !htok1 || !hdok || ht_f == 0 || hd_f == 0 || mfb[ht_f] != MSG_BATCH { return false; }
        let htbl, htok = fb_deref(mfb, hd_f);
        if !htok { return false; }
        let body = bytes[off + mlen..off + mlen + blen];
        if !parse_record_batch(mfb, htbl, body, tbl, wire_types[..], zdec, col_mask) { return false; }
    }
    return true;
}

fn read_file(bytes: const u8[:], tbl: gfork_columns::Table&) -> bool {
    return read_file_projected(bytes, tbl, 0xFFFFFFFFFFFFFFFF);
}

// Stage 53B (Part G): Lazy `mmap_open_shared_lazy` + `col_mask` projection + reused `ZstdDec`
// (`EXP-S3`: 1.38x Win11 / 6.97x cold & 30.16x warm Zen 2; 0 B heap copy for unprojected columns!).
fn open_arrow_projected(path: const u8[:], tbl: gfork_columns::Table&,
                        col_mask: u64 = 0xFFFFFFFFFFFFFFFF) -> bool {
    #if TARGET_OS != "wasi" {
        let pg, mok = ::mmap_open_shared_lazy(path);
        if mok {
            let v = ::shared_view(pg);
            let ok = if read_file_projected(v, tbl, col_mask) { true } else { read_stream_projected(v, tbl, col_mask) };
            ::shared_release(pg);
            return ok;
        }
        ::shared_release(pg);
    }
    let raw, ok = ::read_file(path);
    if !ok || raw.len == 0 { return false; }
    if read_file_projected(raw[..], tbl, col_mask) { return true; }
    return read_stream_projected(raw[..], tbl, col_mask);
}

// 95/5 zero-config file opener: lazy `mmap_open_shared_lazy` Arrow IPC reader into `Table`.
fn open_arrow(path: const u8[:], tbl: gfork_columns::Table&) -> bool {
    return open_arrow_projected(path, tbl, 0xFFFFFFFFFFFFFFFF);
}
