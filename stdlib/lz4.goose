// Pure-Goose LZ4 raw block (v1.9) & LZ4 Frame (v1.6.4) compressor & decompressor.
// Phase 43A: generation-tagged `Lz4Ctx`, skip-step acceleration, direct-`out` `wildcopy8`
// decompression, shared `compress_core::match_len_fast`, plus `xxh32` & LZ4 Frame codec.
namespace lz4;

import std;
import compress_core;

// Reusable compressor workspace (generation-tagged `htab` avoids 16 KiB clear per call).
struct Lz4Ctx {
    htab: i32[4096] = [0; 4096],
    tag:  u16[4096] = [0; 4096],
    gen:  u16       = 0,
}

inline fn push_len(out: u8[>..]&, rem0: i64) {
    var rem = rem0;
    while rem >= 255 {
        out.push(255);
        rem -= 255;
    }
    out.push(rem as! u8);
}

// Compresses `src` as a standard LZ4 block into `out` using reusable `ctx`.
fn compress_block_ctx(ctx: Lz4Ctx&, src: const u8[:], out: u8[>..]&) {
    let n = src.len;
    if n == 0 { return; }
    ctx.gen += 1;
    if ctx.gen == 0 {
        for i in 0..4096 { ctx.tag[i] = 0; }
        ctx.gen = 1;
    }
    let gen = ctx.gen;
    var ip:     i64 = 0;
    var anchor: i64 = 0;
    let mflimit = n - 12;
    let matchlimit = n - 5;

    if n >= 13 {
        while ip < mflimit {
            let seq = load_le32(src, ip) as! u32;
            let h = ((seq * 2654435761) >> 20) as i64;
            let has_ref = ctx.tag[h] == gen;
            let ref_i = ctx.htab[h] as i64;
            ctx.tag[h] = gen;
            ctx.htab[h] = ip as! i32;
            if has_ref && ip - ref_i <= 65535 && (load_le32(src, ref_i) as! u32) == seq {
                let mlen = 4 + compress_core::match_len_fast(src, ref_i + 4, ip + 4, matchlimit - (ip + 4));
                let lit_len = ip - anchor;
                let tok_idx = out.len;
                out.push(0);
                let l_tok: u8 = if lit_len >= 15 { 15 } else { lit_len as! u8 };
                if lit_len >= 15 { push_len(out, lit_len - 15); }
                if lit_len > 0 { out.append(src[anchor..ip]); }
                let dist = (ip - ref_i) as! u32;
                out.push((dist & 255) as! u8);
                out.push(((dist >> 8) & 255) as! u8);
                let m_base = mlen - 4;
                let m_tok: u8 = if m_base >= 15 { 15 } else { m_base as! u8 };
                out[tok_idx] = (l_tok << 4) | m_tok;
                if m_base >= 15 { push_len(out, m_base - 15); }
                ip += mlen;
                anchor = ip;
            } else {
                ip += 1 + ((ip - anchor) >> 6);
            }
        }
    }
    // Emit trailing literals (LZ4 requires the final sequence to end with literals).
    let last_lits = n - anchor;
    let tok: u8 = if last_lits >= 15 { 240 } else { ((last_lits as! u8) << 4) };
    out.push(tok);
    if last_lits >= 15 { push_len(out, last_lits - 15); }
    if last_lits > 0 { out.append(src[anchor..n]); }
}

// Compresses `src` as a standard LZ4 block and appends to `out`.
fn compress_block(src: const u8[:], out: u8[>..]&) {
    var ctx = Lz4Ctx { .. };
    compress_block_ctx(ctx, src, out);
}

// Ensures `out.len >= op + need + 16` (16B slack for `wildcopy8`), growing in bounded chunks.
inline fn lz4_ensure_out(out: u8[>..]&, op: i64, need: i64, cap_limit: i64) {
    let min_len = op + need + 16;
    if out.len >= min_len { return; }
    var target = op + need + 65536;
    if target > cap_limit { target = cap_limit; }
    if target < min_len { target = min_len; }
    out.resize(target, 0);
}

// Decompresses an LZ4 block directly into `out`, allowing match offsets back to `hist_start`
// (for raw/independent blocks `hist_start == out.len`; for dependent LZ4 frames `hist_start == frame_start`).
fn decompress_block_with_hist(src: const u8[:], out: u8[>..]&, hist_start: i64, max_out: i64) -> bool {
    let start_len = out.len;
    if max_out < 0 || hist_start < 0 || hist_start > start_len { return false; }
    if src.len == 0 { return true; }
    let cap_limit = start_len + max_out + 16;
    var init_sz = src.len * 2 + 64;
    if init_sz > 65536 { init_sz = 65536; }
    if start_len + init_sz > cap_limit { init_sz = cap_limit - start_len; }
    out.resize(start_len + init_sz, 0);

    var op: i64 = start_len;
    var produced: i64 = 0;
    var ip: i64 = 0;
    while ip < src.len {
        let tok = src[ip];
        ip += 1;
        var lit_len: i64 = tok >> 4;
        if lit_len == 15 {
            loop {
                if ip >= src.len { out.resize(start_len, 0); return false; }
                let b = src[ip] as i64;
                ip += 1;
                if lit_len > max_out - b { out.resize(start_len, 0); return false; }
                lit_len += b;
                if b != 255 { break; }
            }
        }
        if lit_len > src.len - ip || lit_len > max_out - produced {
            out.resize(start_len, 0);
            return false;
        }
        if lit_len > 0 {
            lz4_ensure_out(out, op, lit_len, cap_limit);
            out[op..op + lit_len].copy_from(src[ip..ip + lit_len]);
            ip += lit_len;
            op += lit_len;
            produced += lit_len;
        }
        if ip >= src.len {
            out.resize(op, 0);
            return true;
        }
        if ip + 2 > src.len { out.resize(start_len, 0); return false; }
        let offset = src[ip] | ((src[ip + 1] as i64) << 8);
        ip += 2;
        if offset == 0 || offset > (op - hist_start) {
            out.resize(start_len, 0);
            return false;
        }
        var mlen: i64 = ((tok & 15) as i64) + 4;
        if (tok & 15) == 15 {
            loop {
                if ip >= src.len { out.resize(start_len, 0); return false; }
                let b = src[ip] as i64;
                ip += 1;
                if mlen > max_out - b { out.resize(start_len, 0); return false; }
                mlen += b;
                if b != 255 { break; }
            }
        }
        if mlen > max_out - produced {
            out.resize(start_len, 0);
            return false;
        }
        lz4_ensure_out(out, op, mlen, cap_limit);
        compress_core::wildcopy16(out[..], op, op - offset, mlen);
        op += mlen;
        produced += mlen;
    }
    out.resize(op, 0);
    return true;
}

// Decompresses an LZ4 raw block `src` into `out` (appending).
fn decompress_block(src: const u8[:], out: u8[>..]&, max_out: i64 = 67108864) -> bool {
    return decompress_block_with_hist(src, out, out.len, max_out);
}

// ---------------------------------------------------------------------------
// XXH32 & LZ4 Frame Format (specification v1.6.4, magic 0x184D2204)
// ---------------------------------------------------------------------------

const XXH_P1: u32 = 2654435761;
const XXH_P2: u32 = 2246822519;
const XXH_P3: u32 = 3266489917;
const XXH_P4: u32 = 668265263;
const XXH_P5: u32 = 374761393;

pure fn xxh32(data: const u8[:], seed: u32 = 0) -> u32 {
    let n = data.len;
    var h: u32 = 0;
    var p: i64 = 0;
    if n >= 16 {
        var v1 = seed + XXH_P1 + XXH_P2;
        var v2 = seed + XXH_P2;
        var v3 = seed;
        var v4 = seed - XXH_P1;
        while p + 16 <= n {
            v1 = rotl(v1 + (load_le32(data, p) as! u32) * XXH_P2, 13) * XXH_P1;
            v2 = rotl(v2 + (load_le32(data, p + 4) as! u32) * XXH_P2, 13) * XXH_P1;
            v3 = rotl(v3 + (load_le32(data, p + 8) as! u32) * XXH_P2, 13) * XXH_P1;
            v4 = rotl(v4 + (load_le32(data, p + 12) as! u32) * XXH_P2, 13) * XXH_P1;
            p += 16;
        }
        h = rotl(v1, 1) + rotl(v2, 7) + rotl(v3, 12) + rotl(v4, 18);
    } else {
        h = seed + XXH_P5;
    }
    h += n as! u32;
    while p + 4 <= n {
        h = rotl(h + (load_le32(data, p) as! u32) * XXH_P3, 17) * XXH_P4;
        p += 4;
    }
    while p < n {
        h = rotl(h + data[p] * XXH_P5, 11) * XXH_P1;
        p += 1;
    }
    h ^= h >> 15;
    h *= XXH_P2;
    h ^= h >> 13;
    h *= XXH_P3;
    h ^= h >> 16;
    return h;
}

inline fn push_u32le(out: u8[>..]&, v: u32) {
    let p = out.len;
    out.resize(p + 4, 0);
    store_le32(out[..], p, v);
}

const LZ4_FRAME_MAGIC: u32 = 0x184D2204;
const LZ4_FRAME_BLK_MAX: i64 = 4194304; // 4 MiB (BD = 0x70)

// Compresses `src` into a standard LZ4 Frame (v1.6.4, B.Indep=1, C.Checksum=1, 4 MiB blocks).
fn compress_frame(src: const u8[:], out: u8[>..]&) {
    push_u32le(out, LZ4_FRAME_MAGIC);
    // FLG = 0x64 (version=01, B.Indep=1, C.Checksum=1), BD = 0x70 (4 MiB max block)
    let hdr_start = out.len;
    out.push(0x64);
    out.push(0x70);
    let hc = ((xxh32(out[hdr_start..out.len], 0) >> 8) & 0xFF) as! u8;
    out.push(hc);

    var ctx = Lz4Ctx { .. };
    var blk_buf: u8[>..] = [];
    var off: i64 = 0;
    while off < src.len {
        let take = min(LZ4_FRAME_BLK_MAX, src.len - off);
        let slice = src[off..off + take];
        blk_buf.clear();
        compress_block_ctx(ctx, slice, blk_buf);
        if blk_buf.len < take {
            push_u32le(out, blk_buf.len as! u32);
            out.append(blk_buf[..]);
        } else {
            push_u32le(out, (take as! u32) | 0x80000000);
            out.append(slice);
        }
        off += take;
    }
    push_u32le(out, 0); // EndMark
    push_u32le(out, xxh32(src, 0));
}

// Decompresses one or more concatenated standard LZ4 Frames (v1.6.4, B.Indep=0/1,
// optional B.Checksum, C.Size, C.Checksum, and skippable frames) into `out`.
fn decompress_frame(src: const u8[:], out: u8[>..]&, max_out: i64 = 67108864) -> bool {
    let total_start = out.len;
    if max_out < 0 || src.len < 7 { return false; }
    var ip: i64 = 0;
    var total_produced: i64 = 0;
    while ip < src.len {
        if ip + 4 > src.len { out.resize(total_start, 0); return false; }
        let magic = load_le32(src, ip) as! u32;
        ip += 4;
        // Skippable frame: 0x184D2A50 .. 0x184D2A5F
        if magic >= 0x184D2A50 && magic <= 0x184D2A5F {
            if ip + 4 > src.len { out.resize(total_start, 0); return false; }
            let skip = (load_le32(src, ip) as! u32) as i64;
            ip += 4;
            if skip < 0 || skip > src.len - ip { out.resize(total_start, 0); return false; }
            ip += skip;
            continue;
        }
        if magic != LZ4_FRAME_MAGIC || ip + 3 > src.len {
            out.resize(total_start, 0);
            return false;
        }
        let hdr_start = ip;
        let flg = src[ip];
        let bd = src[ip + 1];
        ip += 2;
        if (flg & 0xC0) != 0x40 || (flg & 0x02) != 0 || (bd & 0x8F) != 0 {
            out.resize(total_start, 0);
            return false;
        }
        let b_indep = (flg & 0x20) != 0;
        let b_cksum = (flg & 0x10) != 0;
        let has_csize = (flg & 0x08) != 0;
        let c_cksum = (flg & 0x04) != 0;
        let has_dict = (flg & 0x01) != 0;
        let blk_code = (bd >> 4) & 7;
        let blk_max: i64 = if blk_code == 4 { 65536 }
            else if blk_code == 5 { 262144 }
            else if blk_code == 6 { 1048576 }
            else if blk_code == 7 { 4194304 }
            else { 0 };
        if blk_max == 0 { out.resize(total_start, 0); return false; }
        var expected_csize: i64 = -1;
        if has_csize {
            if ip + 8 > src.len { out.resize(total_start, 0); return false; }
            let cs = load_le64(src, ip);
            if cs > (max_out - total_produced) as u64 { out.resize(total_start, 0); return false; }
            expected_csize = cs as! i64;
            ip += 8;
        }
        if has_dict {
            // Fail closed: frame requires an external dictionary that was not supplied.
            out.resize(total_start, 0);
            return false;
        }
        if ip >= src.len { out.resize(total_start, 0); return false; }
        let hc_got = src[ip];
        let hc_exp = ((xxh32(src[hdr_start..ip], 0) >> 8) & 0xFF) as! u8;
        ip += 1;
        if hc_got != hc_exp { out.resize(total_start, 0); return false; }

        let frame_start = out.len;
        loop {
            if ip + 4 > src.len { out.resize(total_start, 0); return false; }
            let raw_sz = load_le32(src, ip) as! u32;
            ip += 4;
            if raw_sz == 0 { break; }
            let is_uncomp = (raw_sz & 0x80000000) != 0;
            let bsz = (raw_sz & 0x7FFFFFFF) as i64;
            if bsz > blk_max || bsz > src.len - ip {
                out.resize(total_start, 0);
                return false;
            }
            let bslice = src[ip..ip + bsz];
            ip += bsz;
            if b_cksum {
                if ip + 4 > src.len { out.resize(total_start, 0); return false; }
                let bc = load_le32(src, ip) as! u32;
                ip += 4;
                if bc != xxh32(bslice, 0) { out.resize(total_start, 0); return false; }
            }
            let rem_cap = max_out - total_produced;
            let blk_before = out.len;
            if is_uncomp {
                if bsz > rem_cap { out.resize(total_start, 0); return false; }
                out.append(bslice);
            } else {
                let hist_start = if b_indep { out.len } else { frame_start };
                let blk_cap = min(blk_max, rem_cap);
                if !decompress_block_with_hist(bslice, out, hist_start, blk_cap) {
                    out.resize(total_start, 0);
                    return false;
                }
            }
            total_produced += out.len - blk_before;
        }
        if expected_csize >= 0 && (out.len - frame_start) != expected_csize {
            out.resize(total_start, 0);
            return false;
        }
        if c_cksum {
            if ip + 4 > src.len { out.resize(total_start, 0); return false; }
            let cc = load_le32(src, ip) as! u32;
            ip += 4;
            if cc != xxh32(out[frame_start..out.len], 0) {
                out.resize(total_start, 0);
                return false;
            }
        }
    }
    return true;
}
