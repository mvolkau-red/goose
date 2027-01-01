// RFC 6455 WebSocket handshake, framing, and 32B AVX2/NEON + 8B SWAR XOR payload masking.
namespace ws;

import std;
import base64;
import vsimd;

const OP_CONT:   u8 = 0;
const OP_TEXT:   u8 = 1;
const OP_BINARY: u8 = 2;
const OP_CLOSE:  u8 = 8;
const OP_PING:   u8 = 9;
const OP_PONG:   u8 = 10;

// Computes RFC 6455 §4.2.2 `Sec-WebSocket-Accept` (Base64(SHA-1(key + GUID))).
pure fn sha1_digest(msg: const u8[:]) -> u8[20] {
    var h0: u32 = 0x67452301;
    var h1: u32 = 0xEFCDAB89;
    var h2: u32 = 0x98BADCFE;
    var h3: u32 = 0x10325476;
    var h4: u32 = 0xC3D2E1F0;
    let n = msg.len;
    let total_blk = if (n % 64) < 56 { (n / 64 + 1) * 64 } else { (n / 64 + 2) * 64 };
    var w:       u32[80] = [0; 80];
    var blk_off: i64     = 0;
    while blk_off < total_blk {
        var blk: u8[64] = [0; 64];
        for i in 0..64 {
            let p = blk_off + i;
            if p < n { blk[i] = msg[p]; }
            else if p == n { blk[i] = 0x80; }
        }
        if blk_off + 64 == total_blk {
            let bits = (n as! u64) * 8;
            for i in 0..8 {
                blk[56 + i] = ((bits >> (((7 - i) * 8) as! u64)) & 255) as! u8;
            }
        }
        for i in 0..16 { w[i] = byte_swap(load_le32(blk[..], i * 4) as! u32); }
        for i in 16..80 { w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1); }
        var a = h0; var b = h1; var c = h2; var d = h3; var e = h4;
        for i in 0..80 {
            var f: u32 = 0;
            var k: u32 = 0;
            if i < 20 { f = (b & c) | ((~b) & d); k = 0x5A827999; }
            else if i < 40 { f = b ^ c ^ d; k = 0x6ED9EBA1; }
            else if i < 60 { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6; }
            let tmp = rotl(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rotl(b, 30); b = a; a = tmp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
        blk_off += 64;
    }
    let hs: u32[5] = [h0, h1, h2, h3, h4];
    var out: u8[20] = [0; 20];
    for i in 0..5 {
        out[i * 4] = ((hs[i] >> 24) & 255) as! u8;
        out[i * 4 + 1] = ((hs[i] >> 16) & 255) as! u8;
        out[i * 4 + 2] = ((hs[i] >> 8) & 255) as! u8;
        out[i * 4 + 3] = (hs[i] & 255) as! u8;
    }
    return out;
}

fn accept_key(client_key: const u8[:], out: u8[>..]&) {
    var buf: u8[>..] = [];
    buf.append(client_key);
    buf.append("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let digest = sha1_digest(buf);
    base64::encode(out, digest[..]);
}

// 32-byte SIMD (`vsimd::u8x32`) + 8-byte SWAR (`store_le64`) in-place XOR masking/unmasking for RFC 6455.
simd fn mask_payload(buf: u8[:], mask: u8[4]) {
    var i: i64 = 0;
    if buf.len >= 32 {
        let m32v = vsimd::u8x32 { v: [
            mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
            mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
            mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
            mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
        ] };
        while i + 32 <= buf.len {
            let v = vsimd::load_u8x32(buf, i) ^ m32v;
            vsimd::store_u8x32(buf, i, v);
            i += 32;
        }
    }
    let m32: u64 = mask[0]
            | ((mask[1] as u64) << 8)
            | ((mask[2] as u64) << 16)
            | ((mask[3] as u64) << 24);
    let m64 = m32 | (m32 << 32);
    while i + 8 <= buf.len {
        store_le64(buf, i, load_le64(buf, i) ^ m64);
        i += 8;
    }
    while i < buf.len {
        buf[i] ^= mask[i & 3];
        i += 1;
    }
}

struct Frame {
    fin:     bool,
    opcode:  u8,
    masked:  bool,
    mask:    u8[4],
    pay_off: i64,
    pay_len: i64,
}

// Parses one WebSocket frame header from `buf`.
// Returns `(frame, consumed_bytes)`: `0` = need more bytes, `-1` = protocol error.
pure fn parse_frame(buf: const u8[:]) -> Frame, i64 {
    let empty = Frame { fin: false, opcode: 0, masked: false, mask: [0; 4], pay_off: 0, pay_len: 0 };
    if buf.len < 2 { return empty, 0; }
    let b0 = buf[0];
    let b1 = buf[1];
    if (b0 & 0x70) != 0 { return empty, -1; } // RSV1..3 must be 0
    let fin = (b0 & 0x80) != 0;
    let opcode = b0 & 0x0F;
    if (opcode >= 3 && opcode <= 7) || opcode >= 11 { return empty, -1; } // RFC 6455 §5.2 reserved opcodes
    let is_ctrl = (opcode & 8) != 0;
    if is_ctrl && !fin { return empty, -1; } // RFC 6455 §5.5 control frames must not be fragmented
    let masked = (b1 & 0x80) != 0;
    var plen: i64 = b1 & 0x7F;
    if is_ctrl && plen > 125 { return empty, -1; } // RFC 6455 §5.5 control payload <= 125 B
    var pos: i64 = 2;
    if plen == 126 {
        if buf.len < 4 { return empty, 0; }
        plen = ((buf[2] as i64) << 8) | buf[3];
        if plen < 126 { return empty, -1; } // non-minimal length encoding
        pos = 4;
    } else if plen == 127 {
        if buf.len < 10 { return empty, 0; }
        if (buf[2] & 0x80) != 0 { return empty, -1; } // MSB must be 0
        plen = byte_swap(load_le64(buf, 2)) as! i64;
        if plen <= 65535 { return empty, -1; } // non-minimal length encoding
        pos = 10;
    }
    var mask: u8[4] = [0; 4];
    if masked {
        if buf.len - pos < 4 { return empty, 0; }
        mask = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
        pos += 4;
    }
    if plen > buf.len - pos { return empty, 0; }
    return Frame { fin: fin, opcode: opcode, masked: masked, mask: mask, pay_off: pos, pay_len: plen }, pos + plen;
}

// Writes an RFC 6455 frame (unmasked server-to-client by default, or masked when `masked` is true).
fn write_frame(out: u8[>..]&, opcode: u8, payload: const u8[:], fin: bool = true,
               masked: bool = false, mask: u8[4] = [0; 4]) {
    let b0:   u8 = (if fin { 0x80 } else { 0 }) | (opcode & 0x0F);
    let mbit: u8 = if masked { 0x80 } else { 0 };
    out.push(b0);
    let n = payload.len;
    if n < 126 {
        out.push(mbit | (n as! u8));
    } else if n <= 65535 {
        out.push(mbit | 126);
        out.push(((n >> 8) & 255) as! u8);
        out.push((n & 255) as! u8);
    } else {
        out.push(mbit | 127);
        for k in 0..8 { out.push(((n >> ((7 - k) * 8)) & 255) as! u8); }
    }
    if masked { out.append(mask[..]); }
    let start = out.len;
    out.append(payload);
    if masked && n > 0 { mask_payload(out[start..], mask); }
}

// ---- `53C-WEB-BATTERIES`: RFC 6455 Client Upgrade & Fragmentation Assembler ----

pure fn ws_no_ctl_crlf(s: const u8[:]) -> bool {
    for c in s {
        if c <= 0x20 || c == 0x7F { return false; }
    }
    return true;
}

pure fn ws_valid_hdr_name(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    for c in s {
        if c <= 0x20 || c == 0x7F || c == ':' { return false; }
    }
    return true;
}

pure fn ws_valid_hdr_val(s: const u8[:]) -> bool {
    for c in s {
        if (c < 0x20 && c != '\t') || c == 0x7F { return false; }
    }
    return true;
}

pure fn ws_valid_extra_headers(hdrs: const u8[:]) -> bool {
    if hdrs.len == 0 { return true; }
    if hdrs.len < 4 || hdrs[hdrs.len - 2] != '\r' || hdrs[hdrs.len - 1] != '\n' { return false; }
    var pos: i64 = 0;
    while pos < hdrs.len {
        let eol = find(hdrs[pos..], "\r\n");
        if eol <= 0 { return false; } // rejects empty line (`\r\n\r\n`) or missing CRLF
        let line = hdrs[pos..pos + eol];
        let col = find_byte(line, ':');
        if col <= 0 || !ws_valid_hdr_name(line[..col]) || !ws_valid_hdr_val(line[col + 1..]) { return false; }
        pos += eol + 2;
    }
    return true;
}

// Builds an RFC 6455 §4.1 client WebSocket HTTP/1.1 upgrade request (omits permessage-deflate so RSV1 == 0).
fn build_client_upgrade(host_port: const u8[:], path: const u8[:], key_b64: const u8[:],
                        out: u8[>..]&, extra_headers: const u8[:] = "") -> bool {
    if host_port.len == 0 || path.len == 0 || path[0] != '/' || key_b64.len != 24 { return false; }
    if !ws_no_ctl_crlf(host_port) || !ws_no_ctl_crlf(path) || !ws_no_ctl_crlf(key_b64) { return false; }
    if !ws_valid_extra_headers(extra_headers) { return false; }
    out.append("GET "); out.append(path); out.append(" HTTP/1.1\r\nHost: ");
    out.append(host_port);
    out.append("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ");
    out.append(key_b64);
    out.append("\r\nSec-WebSocket-Version: 13\r\n");
    if extra_headers.len > 0 { out.append(extra_headers); }
    out.append("\r\n");
    return true;
}

pure fn ws_header_has_token_ci(val: const u8[:], want: const u8[:]) -> bool {
    var pos: i64 = 0;
    while pos < val.len {
        let comma = find_byte(val[pos..], ',');
        let end = if comma < 0 { val.len } else { pos + comma };
        var a = pos;
        var b = end;
        while a < b && (val[a] == ' ' || val[a] == '\t') { a += 1; }
        while b > a && (val[b - 1] == ' ' || val[b - 1] == '\t') { b -= 1; }
        if b - a == want.len && eq_ignore_ascii_case(val[a..b], want) { return true; }
        pos = end + 1;
    }
    return false;
}

// Verifies an RFC 6455 §4.2.2 server 101 Switching Protocols upgrade response.
// Returns `> 0` (header bytes consumed), `0` if incomplete (`\r\n\r\n` not yet seen), or `-1` on invalid response.
fn verify_upgrade_resp(buf: const u8[:], client_key: const u8[:]) -> i64 {
    let hdr_end = find(buf, "\r\n\r\n");
    if hdr_end < 0 { return if buf.len > 16384 { -1 } else { 0 }; }
    if hdr_end > 16384 { return -1; }
    let hdrs = buf[..hdr_end];
    let first_eol = find(hdrs, "\r\n");
    let sline = if first_eol < 0 { hdrs } else { hdrs[..first_eol] };
    if sline.len < 12 || sline[..12] != "HTTP/1.1 101" || !ws_valid_hdr_val(sline) { return -1; }
    if sline.len > 12 && sline[12] != ' ' { return -1; }
    var want_accept: u8[>..] = [];
    accept_key(client_key, want_accept);
    var has_upg = false;
    var has_conn = false;
    var has_acc = false;
    var pos = if first_eol < 0 { hdrs.len } else { first_eol + 2 };
    while pos < hdrs.len {
        let nl = find(hdrs[pos..], "\r\n");
        let line = if nl < 0 { hdrs[pos..] } else { hdrs[pos..pos + nl] };
        pos = if nl < 0 { hdrs.len } else { pos + nl + 2 };
        let col = find_byte(line, ':');
        if col <= 0 { return -1; }
        let nm = line[..col];
        if !ws_valid_hdr_name(nm) { return -1; }
        var vs = col + 1;
        var ve = line.len;
        while vs < ve && (line[vs] == ' ' || line[vs] == '\t') { vs += 1; }
        while ve > vs && (line[ve - 1] == ' ' || line[ve - 1] == '\t') { ve -= 1; }
        let val = line[vs..ve];
        if !ws_valid_hdr_val(val) { return -1; }
        if eq_ignore_ascii_case(nm, "upgrade") {
            if ws_header_has_token_ci(val, "websocket") { has_upg = true; }
        } else if eq_ignore_ascii_case(nm, "connection") {
            if ws_header_has_token_ci(val, "upgrade") { has_conn = true; }
        } else if eq_ignore_ascii_case(nm, "sec-websocket-accept") {
            if has_acc || val != want_accept[..] { return -1; }
            has_acc = true;
        } else if eq_ignore_ascii_case(nm, "sec-websocket-extensions") {
            if val.len > 0 { return -1; } // RFC 6455 §4.1 item 9: client sent no extensions!
        }
    }
    if !has_upg || !has_conn || !has_acc { return -1; }
    return hdr_end + 4;
}

const MSG_MORE: i64 = 0;
const MSG_DATA: i64 = 1;
const MSG_CTRL: i64 = 2;
const MSG_ERR:  i64 = -1;

// Stateful RFC 6455 §5.4 message fragmentation assembler with interleaved control-frame support.
root struct MsgAssembler {
    buf:     u8[>..] = [],
    opcode:  u8      = 0,
    in_frag: bool    = false,
    max_msg: i64     = 16777216,
}

fn assembler_reset(a: MsgAssembler&) {
    a.buf.clear();
    a.opcode = 0;
    a.in_frag = false;
}

fn assembler_feed(a: MsgAssembler&, fr: const Frame&, payload: const u8[:],
                  out_opcode: u8&, out_msg: u8[>..]&) -> i64 {
    out_msg.clear();
    if (fr.opcode & 8) != 0 {
        if fr.opcode != OP_CLOSE && fr.opcode != OP_PING && fr.opcode != OP_PONG { return MSG_ERR; }
        if !fr.fin || payload.len > 125 { return MSG_ERR; }
        out_opcode = fr.opcode;
        out_msg.append(payload);
        return MSG_CTRL;
    }
    if fr.opcode == OP_CONT {
        if !a.in_frag { return MSG_ERR; }
        if a.max_msg <= 0 || payload.len > a.max_msg - a.buf.len { assembler_reset(a); return MSG_ERR; }
        a.buf.append(payload);
        if fr.fin {
            out_opcode = a.opcode;
            out_msg.append(a.buf[..]);
            assembler_reset(a);
            return MSG_DATA;
        }
        return MSG_MORE;
    }
    if fr.opcode != OP_TEXT && fr.opcode != OP_BINARY { return MSG_ERR; }
    if a.in_frag { assembler_reset(a); return MSG_ERR; }
    if a.max_msg <= 0 || payload.len > a.max_msg { return MSG_ERR; }
    if fr.fin {
        out_opcode = fr.opcode;
        out_msg.append(payload);
        return MSG_DATA;
    }
    a.buf.clear();
    a.buf.append(payload);
    a.opcode = fr.opcode;
    a.in_frag = true;
    return MSG_MORE;
}
