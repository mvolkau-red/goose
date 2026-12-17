// Pure-Goose LZ4 raw block compressor & decompressor (specification v1.9).
namespace lz4;

import std;
import compress_core;

fn push_len(out: u8[>..]&, rem0: i64) {
    var rem = rem0;
    while rem >= 255 {
        out.push(255);
        rem -= 255;
    }
    out.push(rem as! u8);
}

// Compresses `src` as a standard LZ4 block and appends to `out`.
fn compress_block(src: const u8[:], out: u8[>..]&) {
    let n = src.len;
    if n == 0 { return; }
    var htab:   i32[4096] = [-1; 4096];
    var ip:     i64       = 0;
    var anchor: i64       = 0;
    let mflimit = n - 12;
    let matchlimit = n - 5;

    if n >= 13 {
        while ip < mflimit {
            let seq = load_le32(src, ip) as! u32;
            let h = ((seq * 2654435761) >> 20) as i64;
            let ref_i = htab[h] as i64;
            htab[h] = ip as! i32;
            if ref_i >= 0 && ip - ref_i <= 65535 && (load_le32(src, ref_i) as! u32) == seq {
                // Extend match 8 bytes at a time via XOR + ctz.
                var mlen: i64 = 4;
                while ip + mlen + 8 <= matchlimit {
                    let diff = load_le64(src, ref_i + mlen) ^ load_le64(src, ip + mlen);
                    if diff != 0 {
                        mlen += ctz(diff) >> 3;
                        break;
                    }
                    mlen += 8;
                }
                while ip + mlen < matchlimit && src[ref_i + mlen] == src[ip + mlen] {
                    mlen += 1;
                }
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
                ip += 1;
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

// Decompresses an LZ4 block `src` into `out` (appending) using a bounded 64 KiB history +
// 64 KiB chunk + 32 B wildcopy slack ring buffer (`compress_core::wildcopy8`, zero per-match
// `memset`). Returns false on malformed input or if output would exceed `max_out` bytes.
const LZ4_WIN:   i64 = 65536;
const LZ4_BUFSZ: i64 = 131104; // 64 KiB history + 64 KiB chunk + 32 B wildcopy8 slack

fn lz4_flush_win(win: u8[:], op: i64&, flushed: i64&, out: u8[>..]&) {
    if op > flushed {
        out.append(win[flushed..op]);
        flushed = op;
    }
    if op > LZ4_WIN {
        let keep_start = op - LZ4_WIN;
        win[0..LZ4_WIN].copy_from(win[keep_start..op]);
        op = LZ4_WIN;
        flushed = LZ4_WIN;
    }
}

// Ensures `op < win.len - 32` (at least 1 byte of free capacity before slack), growing `win`
// lazily from <=4 KiB up to `LZ4_BUFSZ` so small blocks avoid a 128 KiB allocation/zero-fill,
// and flushing to `out` once `win` reaches `LZ4_BUFSZ`.
fn lz4_make_room(win: u8[>..]&, op: i64&, flushed: i64&, out: u8[>..]&, want: i64) {
    if op < win.len - 32 { return; }
    if win.len < LZ4_BUFSZ {
        var next = win.len * 2;
        if want < LZ4_BUFSZ - 32 - op {
            let target = op + want + 32;
            if next < target { next = target; }
        } else {
            next = LZ4_BUFSZ;
        }
        if next > LZ4_BUFSZ { next = LZ4_BUFSZ; }
        win.resize(next, 0);
        return;
    }
    lz4_flush_win(win[..], op, flushed, out);
}

fn decompress_block(src: const u8[:], out: u8[>..]&, max_out: i64 = 67108864) -> bool {
    let start_len = out.len;
    if max_out < 0 { return false; }
    if src.len == 0 { return true; }
    var init_sz: i64 = 4096;
    if max_out < init_sz - 32 { init_sz = max_out + 32; }
    var win: u8[>..] = [];
    win.resize(init_sz, 0);
    var op: i64 = 0;
    var flushed: i64 = 0;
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
            var lrem = lit_len;
            while lrem > 0 {
                let avail = (win.len - 32) - op;
                if avail <= 0 {
                    lz4_make_room(win, op, flushed, out, lrem);
                    continue;
                }
                let take = if lrem < avail { lrem } else { avail };
                win[op..op + take].copy_from(src[ip..ip + take]);
                ip += take;
                op += take;
                produced += take;
                lrem -= take;
            }
        }
        if ip >= src.len {
            if op > flushed { out.append(win[flushed..op]); }
            return true;
        }
        if ip + 2 > src.len { out.resize(start_len, 0); return false; }
        let offset = src[ip] | ((src[ip + 1] as i64) << 8);
        ip += 2;
        if offset == 0 || offset > op {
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
        var mrem = mlen;
        while mrem > 0 {
            let avail = (win.len - 32) - op;
            if avail <= 0 {
                lz4_make_room(win, op, flushed, out, mrem);
                continue;
            }
            let take = if mrem < avail { mrem } else { avail };
            compress_core::wildcopy8(win[..], op, op - offset, take);
            op += take;
            produced += take;
            mrem -= take;
        }
    }
    if op > flushed { out.append(win[flushed..op]); }
    return true;
}
