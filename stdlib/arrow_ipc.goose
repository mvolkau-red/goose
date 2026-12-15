// Apache Arrow IPC V5 File (`.arrow`) & Stream Zero-ETL Reader & Writer (Phase 35 / Stage 35A).
// Implements exact back-to-front FlatBuffers serialization & verified reader, V5 Schema/RecordBatch/
// Message/Footer tables, 64-byte aligned buffers, nullable validity bitmaps, UTF-8 offsets+data,
// FixedSizeBinary(16) for U128/Dec128, and optional ZSTD BodyCompression (codec=1).
import std;
import binary;
import zstd;
import gfork_columns;

namespace arrow_ipc;

const META_V5:      i16 = 4;
const MSG_SCHEMA:   u8  = 1;
const MSG_BATCH:    u8  = 3;

const ARROW_INT:    u8  = 2;
const ARROW_FLOAT:  u8  = 3;
const ARROW_BINARY: u8  = 4;
const ARROW_UTF8:   u8  = 5;
const ARROW_BOOL:   u8  = 6;
const ARROW_FLB:    u8  = 15;

const PREC_SINGLE:  i16 = 1;
const PREC_DOUBLE:  i16 = 2;
const COMP_ZSTD:    i8  = 1;
const MAX_BUF_UNCOMP: i64 = 67108864; // 64 MiB untrusted buffer decompression cap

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

fn fb_build_schema(b: FbBuilder&, tbl: const gfork_columns::Table&) -> i64 {
    let ncols = tbl.schema.len;
    var field_offs: i64[>..] = [];
    for ci in 0..ncols {
        let spec = tbl.schema[ci];
        let name_off = fb_string(b, gfork_columns::col_name(tbl, ci));
        let empty_children = fb_vec_uoff(b, []);
        var type_enum: u8 = ARROW_INT;
        var type_off: i64 = 0;
        match spec.col_type {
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
            .Str => {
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
        fb_put_u8(b, if spec.nullable { 1 } else { 0 }); let f1 = b.rev.len;
        field_offs.push(fb_end_table(b, fs, [f0, f1, f2, f3, 0, f5]));
    }
    let fields_vec = fb_vec_uoff(b, field_offs[..]);
    let ss = b.rev.len;
    fb_put_uoff(b, fields_vec); let s1 = b.rev.len;
    fb_put_u16(b, 0);           let s0 = b.rev.len;
    return fb_end_table(b, ss, [s0, s1]);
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

fn push_body_buf(body: u8[>..]&, raw: const u8[:], use_zstd: bool) -> BufMeta {
    while (body.len & 63) != 0 { body.push(0); }
    let off = body.len;
    if raw.len == 0 { return BufMeta { off: off, len: 0 }; }
    if use_zstd {
        var comp: u8[>..] = [];
        zstd::compress(raw, comp);
        if comp.len < raw.len {
            binary::write_i64le(body, raw.len);
            for b in comp { body.push(b); }
        } else {
            binary::write_i64le(body, -1);
            for b in raw { body.push(b); }
        }
    } else {
        for b in raw { body.push(b); }
    }
    let blen = body.len - off;
    while (body.len & 63) != 0 { body.push(0); }
    return BufMeta { off: off, len: blen };
}

fn emit_encapsulated_msg(out: u8[>..]&, meta_fb: const u8[:], body: const u8[:]) -> BlockMeta {
    let start = out.len;
    let padded_meta = (meta_fb.len + 7) & ~7;
    binary::write_u32le(out, 0xFFFFFFFF);
    binary::write_u32le(out, padded_meta as! u32);
    for b in meta_fb { out.push(b); }
    for _ in meta_fb.len..padded_meta { out.push(0); }
    for b in body { out.push(b); }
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
    for rg_i in 0..tbl.rg_rows.len {
        let nrows = tbl.rg_rows[rg_i];
        var body: u8[>..] = [];
        var nodes: NodeMeta[>..] = [];
        var bufs: BufMeta[>..] = [];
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
            bufs.push(push_body_buf(body, val_raw[..], use_zstd));

            raw.clear();
            match spec.col_type {
                .Bool => {
                    let nbytes = (nrows + 7) >> 3;
                    raw.resize(nbytes, 0);
                    for r in 0..nrows {
                        if tbl.bools[c.off + r] != 0 { raw[r >> 3] |= (1 as u8) << ((r & 7) as! u8); }
                    }
                    bufs.push(push_body_buf(body, raw[..], use_zstd));
                },
                .I32 => {
                    for r in 0..nrows { binary::write_i32le(raw, tbl.i32s[c.off + r]); }
                    bufs.push(push_body_buf(body, raw[..], use_zstd));
                },
                .U32 => {
                    for r in 0..nrows { binary::write_u32le(raw, tbl.u32s[c.off + r]); }
                    bufs.push(push_body_buf(body, raw[..], use_zstd));
                },
                .I64 => {
                    for r in 0..nrows { binary::write_i64le(raw, tbl.i64s[c.off + r]); }
                    bufs.push(push_body_buf(body, raw[..], use_zstd));
                },
                .U64 => {
                    for r in 0..nrows { binary::write_u64le(raw, tbl.u64s[c.off + r]); }
                    bufs.push(push_body_buf(body, raw[..], use_zstd));
                },
                .F32 => {
                    for r in 0..nrows { binary::write_f32le(raw, tbl.f32s[c.off + r]); }
                    bufs.push(push_body_buf(body, raw[..], use_zstd));
                },
                .F64 => {
                    for r in 0..nrows { binary::write_f64le(raw, tbl.f64s[c.off + r]); }
                    bufs.push(push_body_buf(body, raw[..], use_zstd));
                },
                .Dec128 => {
                    var tmp16: u8[16] = [0; 16];
                    for r in 0..nrows {
                        u128_to_le_bytes(tmp16[..], 0, tbl.decs[c.off + r]);
                        for b in tmp16 { raw.push(b); }
                    }
                    bufs.push(push_body_buf(body, raw[..], use_zstd));
                },
                .Str => {
                    offs.clear();
                    data.clear();
                    binary::write_i32le(offs, 0);
                    for r in 0..nrows {
                        if gfork_columns::chunk_is_valid(tbl, c, r) {
                            let sv = gfork_columns::str_get(tbl, c, r);
                            for b in sv { data.push(b); }
                        }
                        binary::write_i32le(offs, data.len as! i32);
                    }
                    bufs.push(push_body_buf(body, offs[..], use_zstd));
                    bufs.push(push_body_buf(body, data[..], use_zstd));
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
    out.push('A'); out.push('R'); out.push('R'); out.push('O'); out.push('W'); out.push('1');
    out.push(0); out.push(0);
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

    for b in footer_bytes { out.push(b); }
    binary::write_i32le(out, footer_bytes.len as! i32);
    out.push('A'); out.push('R'); out.push('R'); out.push('O'); out.push('W'); out.push('1');
    return out;
}

// ---- Arrow IPC V5 Reader (Stream + File) ----
fn parse_schema_table(fb: const u8[:], tpos: i64, tbl: gfork_columns::Table&) -> bool {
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
        if ttype == ARROW_BOOL {
            ct = gfork_columns::ColType.Bool;
        } else if ttype == ARROW_UTF8 || ttype == ARROW_BINARY {
            ct = gfork_columns::ColType.Str;
        } else if ttype == ARROW_INT {
            let bw_f, bok = fb_field_pos(fb, ttbl, 0);
            let sg_f, sgok = fb_field_pos(fb, ttbl, 1);
            if !bok || !sgok || bw_f == 0 || bw_f + 4 > fb.len { return false; }
            let bw = binary::u32le(fb, bw_f) as! i32;
            let is_signed = if sg_f != 0 { fb[sg_f] != 0 } else { false };
            if bw == 32 { ct = if is_signed { gfork_columns::ColType.I32 } else { gfork_columns::ColType.U32 }; }
            else if bw == 64 { ct = if is_signed { gfork_columns::ColType.I64 } else { gfork_columns::ColType.U64 }; }
            else { return false; }
        } else if ttype == ARROW_FLOAT {
            let pr_f, pok = fb_field_pos(fb, ttbl, 0);
            if !pok || pr_f == 0 || pr_f + 2 > fb.len { return false; }
            let pr = binary::u16le(fb, pr_f) as! i16;
            if pr == PREC_SINGLE { ct = gfork_columns::ColType.F32; }
            else if pr == PREC_DOUBLE { ct = gfork_columns::ColType.F64; }
            else { return false; }
        } else if ttype == ARROW_FLB {
            let bw_f, bok = fb_field_pos(fb, ttbl, 0);
            if !bok || bw_f == 0 || bw_f + 4 > fb.len { return false; }
            if (binary::u32le(fb, bw_f) as! i32) != 16 { return false; }
            ct = gfork_columns::ColType.Dec128;
        } else {
            return false;
        }
        gfork_columns::table_add_col(tbl, nm, ct, nullable);
    }
    return true;
}

fn decode_body_buf(body: const u8[:], bm: BufMeta, is_zstd: bool, out: u8[>..]&) -> bool {
    out.clear();
    if bm.len == 0 { return true; }
    if bm.off < 0 || bm.off > body.len || bm.len < 0 || bm.len > body.len - bm.off { return false; }
    let slice = body[bm.off..bm.off + bm.len];
    if !is_zstd {
        for b in slice { out.push(b); }
        return true;
    }
    if slice.len < 8 { return false; }
    let ulen = binary::u64le(slice, 0) as! i64;
    if ulen == -1 {
        for b in slice[8..] { out.push(b); }
        return true;
    }
    if ulen < 0 || ulen > MAX_BUF_UNCOMP { return false; }
    if ulen == 0 && slice.len == 8 { return true; }
    if !zstd::decompress(slice[8..], out, ulen) { return false; }
    return out.len == ulen;
}

inline fn next_body_buf(body: const u8[:], bufs: const BufMeta[:], bi: i64&, is_zstd: bool, out: u8[>..]&) -> bool {
    if bi >= bufs.len { return false; }
    let ok = decode_body_buf(body, bufs[bi], is_zstd, out);
    bi += 1;
    return ok;
}

fn parse_record_batch(fb: const u8[:], tpos: i64, body: const u8[:], tbl: gfork_columns::Table&) -> bool {
    let len_f, ok0 = fb_field_pos(fb, tpos, 0);
    let buf_f, ok2 = fb_field_pos(fb, tpos, 2);
    let cmp_f, ok3 = fb_field_pos(fb, tpos, 3);
    if !ok0 || !ok2 || !ok3 || buf_f == 0 { return false; }
    if len_f != 0 && len_f + 8 > fb.len { return false; }
    let nrows = if len_f != 0 { binary::u64le(fb, len_f) as! i64 } else { 0 };
    if nrows < 0 || nrows > gfork_columns::RG_ROWS { return false; }
    var is_zstd = false;
    if cmp_f != 0 {
        let ctbl, cok = fb_deref(fb, cmp_f);
        if !cok { return false; }
        let cf, cfok = fb_field_pos(fb, ctbl, 0);
        if !cfok { return false; }
        let codec: i8 = if cf != 0 { fb[cf] as! i8 } else { 0 };
        if codec == COMP_ZSTD { is_zstd = true; } else { return false; }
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

    gfork_columns::push_rg_header(tbl, nrows);
    let ncols = tbl.schema.len;
    var bi: i64 = 0;
    var vbuf: u8[>..] = [];
    var dbuf: u8[>..] = [];
    var obuf: u8[>..] = [];
    for ci in 0..ncols {
        let ctype = tbl.schema[ci].col_type;
        if !next_body_buf(body, bufs[..], bi, is_zstd, vbuf) { return false; }
        var vmask: u64[32] = [0; 32];
        var has_null = false;
        if vbuf.len > 0 {
            if ((nrows + 7) >> 3) > vbuf.len { return false; }
            for r in 0..nrows {
                if ((vbuf[r >> 3] >> ((r & 7) as! u8)) & 1) != 0 {
                    vmask[r >> 6] |= (1 as u64) << ((r & 63) as! u64);
                } else { has_null = true; }
            }
        } else {
            let am = gfork_columns::sel_all(nrows);
            for w in 0..32 { vmask[w] = am.words[w]; }
        }

        match ctype {
            .Bool => {
                if !next_body_buf(body, bufs[..], bi, is_zstd, dbuf) { return false; }
                if ((nrows + 7) >> 3) > dbuf.len { return false; }
                var arr: u8[>..] = [];
                arr.resize(nrows, 0);
                for r in 0..nrows {
                    arr[r] = if ((dbuf[r >> 3] >> ((r & 7) as! u8)) & 1) != 0 { 1 } else { 0 };
                }
                gfork_columns::append_bool_chunk(tbl, arr[..], vmask[..], has_null);
            },
            .I32 => {
                if !next_body_buf(body, bufs[..], bi, is_zstd, dbuf) { return false; }
                if nrows * 4 > dbuf.len { return false; }
                var arr: i32[>..] = [];
                arr.resize(nrows, 0);
                for r in 0..nrows { arr[r] = binary::u32le(dbuf[..], r * 4) as! i32; }
                gfork_columns::append_i32_chunk(tbl, arr[..], vmask[..], has_null);
            },
            .U32 => {
                if !next_body_buf(body, bufs[..], bi, is_zstd, dbuf) { return false; }
                if nrows * 4 > dbuf.len { return false; }
                var arr: u32[>..] = [];
                arr.resize(nrows, 0);
                for r in 0..nrows { arr[r] = binary::u32le(dbuf[..], r * 4); }
                gfork_columns::append_u32_chunk(tbl, arr[..], vmask[..], has_null);
            },
            .I64 => {
                if !next_body_buf(body, bufs[..], bi, is_zstd, dbuf) { return false; }
                if nrows * 8 > dbuf.len { return false; }
                var arr: i64[>..] = [];
                arr.resize(nrows, 0);
                for r in 0..nrows { arr[r] = binary::u64le(dbuf[..], r * 8) as! i64; }
                gfork_columns::append_i64_chunk(tbl, arr[..], vmask[..], has_null);
            },
            .U64 => {
                if !next_body_buf(body, bufs[..], bi, is_zstd, dbuf) { return false; }
                if nrows * 8 > dbuf.len { return false; }
                var arr: u64[>..] = [];
                arr.resize(nrows, 0);
                for r in 0..nrows { arr[r] = binary::u64le(dbuf[..], r * 8); }
                gfork_columns::append_u64_chunk(tbl, arr[..], vmask[..], has_null);
            },
            .F32 => {
                if !next_body_buf(body, bufs[..], bi, is_zstd, dbuf) { return false; }
                if nrows * 4 > dbuf.len { return false; }
                var arr: f32[>..] = [];
                arr.resize(nrows, 0.0);
                for r in 0..nrows { arr[r] = binary::f32_of_bits(binary::u32le(dbuf[..], r * 4)); }
                gfork_columns::append_f32_chunk(tbl, arr[..], vmask[..], has_null);
            },
            .F64 => {
                if !next_body_buf(body, bufs[..], bi, is_zstd, dbuf) { return false; }
                if nrows * 8 > dbuf.len { return false; }
                var arr: f64[>..] = [];
                arr.resize(nrows, 0.0);
                for r in 0..nrows { arr[r] = binary::f64_of_bits(binary::u64le(dbuf[..], r * 8)); }
                gfork_columns::append_f64_chunk(tbl, arr[..], vmask[..], has_null);
            },
            .Dec128 => {
                if !next_body_buf(body, bufs[..], bi, is_zstd, dbuf) { return false; }
                if nrows * 16 > dbuf.len { return false; }
                var arr: U128[>..] = [];
                arr.resize(nrows, u128_zero());
                for r in 0..nrows { arr[r] = u128_from_le_bytes(dbuf[..], r * 16); }
                gfork_columns::append_dec128_chunk(tbl, arr[..], vmask[..], has_null);
            },
            .Str => {
                if !next_body_buf(body, bufs[..], bi, is_zstd, obuf) { return false; }
                if !next_body_buf(body, bufs[..], bi, is_zstd, dbuf) { return false; }
                if nrows > 0 && (nrows + 1) * 4 > obuf.len { return false; }
                var arr: const u8[:][>..] = [];
                for r in 0..nrows {
                    let s: i64 = binary::u32le(obuf[..], r * 4) as! i32;
                    let e: i64 = binary::u32le(obuf[..], (r + 1) * 4) as! i32;
                    if s < 0 || e < s || e > dbuf.len { return false; }
                    arr.push(dbuf[s..e]);
                }
                gfork_columns::append_str_chunk(tbl, arr[..], vmask[..], has_null);
            },
        }
    }
    return true;
}

fn read_stream(bytes: const u8[:], tbl: gfork_columns::Table&) -> bool {
    gfork_columns::table_reset(tbl);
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
            if !parse_schema_table(mfb, htbl, tbl) { return false; }
            has_schema = true;
        } else if htype == MSG_BATCH {
            if !has_schema { return false; }
            if !parse_record_batch(mfb, htbl, body, tbl) { return false; }
        } else {
            return false;
        }
    }
    return has_schema;
}

fn read_file(bytes: const u8[:], tbl: gfork_columns::Table&) -> bool {
    gfork_columns::table_reset(tbl);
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
    if !stok || !parse_schema_table(ffb, sch_t, tbl) { return false; }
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
        if !parse_record_batch(mfb, htbl, body, tbl) { return false; }
    }
    return true;
}
