// Pure-Goose LZ4 raw block compressor & decompressor (specification v1.9).
namespace lz4;

import std;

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

// Decompresses an LZ4 block `src` into `out` (appending). Returns false on malformed input
// or if output would exceed `max_out` bytes.
fn decompress_block(src: const u8[:], out: u8[>..]&, max_out: i64 = 67108864) -> bool {
    let start_len = out.len;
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
                lit_len += b;
                if b != 255 { break; }
            }
        }
        if ip + lit_len > src.len || (out.len - start_len) + lit_len > max_out {
            out.resize(start_len, 0);
            return false;
        }
        if lit_len > 0 {
            out.append(src[ip..ip + lit_len]);
            ip += lit_len;
        }
        if ip >= src.len { return true; }
        if ip + 2 > src.len { out.resize(start_len, 0); return false; }
        let offset = src[ip] | ((src[ip + 1] as i64) << 8);
        ip += 2;
        if offset == 0 || offset > out.len - start_len {
            out.resize(start_len, 0);
            return false;
        }
        var mlen: i64 = ((tok & 15) as i64) + 4;
        if (tok & 15) == 15 {
            loop {
                if ip >= src.len { out.resize(start_len, 0); return false; }
                let b = src[ip] as i64;
                ip += 1;
                mlen += b;
                if b != 255 { break; }
            }
        }
        if (out.len - start_len) + mlen > max_out {
            out.resize(start_len, 0);
            return false;
        }
        let dst = out.len;
        out.resize(dst + mlen, 0);
        let src_off = dst - offset;
        if offset >= mlen {
            out[dst..dst + mlen].copy_from(out[src_off..src_off + mlen]);
        } else {
            var copied = offset;
            out[dst..dst + offset].copy_from(out[src_off..src_off + offset]);
            while copied < mlen {
                let step = min(copied, mlen - copied);
                out[dst + copied..dst + copied + step].copy_from(out[dst..dst + step]);
                copied += step;
            }
        }
    }
    return true;
}
