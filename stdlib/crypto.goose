// Pure-Goose web cryptography & protocol helpers:
//   - FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256
//   - Constant-time comparison (`ct_eq`)
//   - RFC 4648 Base64URL (unpadded, for JWT & ACME JWS)
//   - HS256 JWT sign & verify (RealWorld Conduit auth)
//   - Salted iterated SHA-256 password hashing
//   - HTTP ETag & ACME JWS envelope builder
import std;

namespace crypto;

const SHA256_K: u32[64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pure fn rotr32(x: u32, n: i64) -> u32 {
    let s = n as! u32;
    return (x >> s) | (x << (32 - s));
}

pure fn sha256_block(h0: u32[8], blk: const u8[:], off: i64) -> u32[8] {
    var h = h0;
    var w: u32[64] = [0; 64];
    for i in 0..16 {
        let p = off + i * 4;
        w[i] = ((blk[p] as u32) << 24) | ((blk[p + 1] as u32) << 16)
             | ((blk[p + 2] as u32) << 8) | blk[p + 3];
    }
    for i in 16..64 {
        let s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        let s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3];
    var e = h[4]; var f = h[5]; var g = h[6]; var hh = h[7];
    for i in 0..64 {
        let S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        let ch = (e & f) ^ ((~e) & g);
        let t1 = hh + S1 + ch + SHA256_K[i] + w[i];
        let S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    return h;
}

// Computes raw 32-byte SHA-256 digest of `msg`.
pure fn sha256(msg: const u8[:]) -> u8[32] {
    var h: u32[8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    var off: i64 = 0;
    while off + 64 <= msg.len {
        h = sha256_block(h, msg, off);
        off += 64;
    }
    let rem = msg.len - off;
    var tail: u8[128] = [0; 128];
    for i in 0..rem { tail[i] = msg[off + i]; }
    tail[rem] = 0x80;
    let total_blk = if rem < 56 { 64 } else { 128 };
    let bit_len = (msg.len as! u64) * 8;
    for i in 0..8 {
        tail[total_blk - 8 + i] = ((bit_len >> (((7 - i) * 8) as! u64)) & 255) as! u8;
    }
    h = sha256_block(h, tail[..], 0);
    if total_blk == 128 { h = sha256_block(h, tail[..], 64); }

    var out: u8[32] = [0; 32];
    for i in 0..8 {
        out[i * 4]     = ((h[i] >> 24) & 255) as! u8;
        out[i * 4 + 1] = ((h[i] >> 16) & 255) as! u8;
        out[i * 4 + 2] = ((h[i] >> 8) & 255) as! u8;
        out[i * 4 + 3] = (h[i] & 255) as! u8;
    }
    return out;
}

fn to_hex(bytes: const u8[:], out: u8[>..]&) {
    let hex = "0123456789abcdef";
    for b in bytes {
        out.push(hex[(b >> 4) & 15]);
        out.push(hex[b & 15]);
    }
}

fn sha256_hex(msg: const u8[:], out: u8[>..]&) {
    let d = sha256(msg);
    to_hex(d[..], out);
}

// Constant-time byte-slice equality (resistant to timing side channels on MAC/JWT verify).
pure fn ct_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    var diff: u8 = 0;
    for i in 0..a.len { diff |= a[i] ^ b[i]; }
    return diff == 0;
}

// RFC 2104 HMAC-SHA256.
fn hmac_sha256(key: const u8[:], msg: const u8[:]) -> u8[32] {
    var kblk: u8[64] = [0; 64];
    if key.len > 64 {
        let kh = sha256(key);
        for i in 0..32 { kblk[i] = kh[i]; }
    } else {
        for i in 0..key.len { kblk[i] = key[i]; }
    }
    var inner: u8[>..] = [];
    for i in 0..64 { inner.push(kblk[i] ^ 0x36); }
    inner.append(msg);
    let ih = sha256(inner);

    var outer: u8[96] = [0; 96];
    for i in 0..64 { outer[i] = kblk[i] ^ 0x5c; }
    for i in 0..32 { outer[64 + i] = ih[i]; }
    return sha256(outer[..]);
}

// RFC 4648 Base64URL without '=' padding (JWT & ACME JWS).
fn base64url_encode(src: const u8[:], out: u8[>..]&) {
    let alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    var i: i64 = 0;
    while i + 3 <= src.len {
        let v: u32 = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8) | src[i + 2];
        out.push(alpha[(v >> 18) & 63]);
        out.push(alpha[(v >> 12) & 63]);
        out.push(alpha[(v >> 6) & 63]);
        out.push(alpha[v & 63]);
        i += 3;
    }
    let rem = src.len - i;
    if rem == 1 {
        let v: u32 = (src[i] as u32) << 16;
        out.push(alpha[(v >> 18) & 63]);
        out.push(alpha[(v >> 12) & 63]);
    } else if rem == 2 {
        let v: u32 = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8);
        out.push(alpha[(v >> 18) & 63]);
        out.push(alpha[(v >> 12) & 63]);
        out.push(alpha[(v >> 6) & 63]);
    }
}

pure fn b64url_val(c: u8) -> i64 {
    if c >= 'A' && c <= 'Z' { return c - 'A'; }
    if c >= 'a' && c <= 'z' { return c - 'a' + 26; }
    if c >= '0' && c <= '9' { return c - '0' + 52; }
    if c == '-' { return 62; }
    if c == '_' { return 63; }
    return -1;
}

fn base64url_decode(src: const u8[:], out: u8[>..]&) -> bool {
    let start = out.len;
    var i: i64 = 0;
    while i < src.len {
        let rem = src.len - i;
        if rem == 1 { out.resize(start, 0); return false; }
        let a = b64url_val(src[i]);
        let b = b64url_val(src[i + 1]);
        if a < 0 || b < 0 { out.resize(start, 0); return false; }
        out.push((((a << 2) | (b >> 4)) & 255) as! u8);
        if rem >= 3 {
            let c = b64url_val(src[i + 2]);
            if c < 0 { out.resize(start, 0); return false; }
            out.push(((((b & 15) << 4) | (c >> 2)) & 255) as! u8);
            if rem >= 4 {
                let d = b64url_val(src[i + 3]);
                if d < 0 { out.resize(start, 0); return false; }
                out.push(((((c & 3) << 6) | d) & 255) as! u8);
            }
        }
        i += 4;
    }
    return true;
}

// Signs an HS256 JWT (`header.payload.sig`) for Conduit authentication.
fn jwt_sign_hs256(payload_json: const u8[:], secret: const u8[:], out: u8[>..]&) {
    let hdr = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
    let start = out.len;
    base64url_encode(hdr, out);
    out.push('.');
    base64url_encode(payload_json, out);
    let mac = hmac_sha256(secret, out[start..]);
    out.push('.');
    base64url_encode(mac[..], out);
}

// Verifies an HS256 JWT signature in constant time and decodes its JSON payload into `payload_out`.
fn jwt_verify_hs256(token: const u8[:], secret: const u8[:], payload_out: u8[>..]&) -> bool {
    var dot1: i64 = -1;
    var dot2: i64 = -1;
    for i in 0..token.len {
        if token[i] == '.' {
            if dot1 < 0 { dot1 = i; } else if dot2 < 0 { dot2 = i; } else { return false; }
        }
    }
    if dot1 <= 0 || dot2 <= dot1 + 1 || dot2 + 1 >= token.len { return false; }
    var hdr: u8[>..] = [];
    if !base64url_decode(token[..dot1], hdr) { return false; }
    var has_hs256 = false;
    if hdr.len >= 7 {
        for i in 0..hdr.len - 6 {
            if hdr[i..i + 7] == "\"HS256\"" { has_hs256 = true; break; }
        }
    }
    if !has_hs256 { return false; }
    let mac = hmac_sha256(secret, token[..dot2]);
    var expected_sig: u8[>..] = [];
    base64url_encode(mac[..], expected_sig);
    if !ct_eq(token[dot2 + 1..], expected_sig) { return false; }
    payload_out.clear();
    return base64url_decode(token[dot1 + 1..dot2], payload_out);
}

// Salted iterated HMAC-SHA256 password hash (`pbkdf-lite` for Conduit user auth).
fn password_hash(password: const u8[:], salt: const u8[:], rounds: i64, out: u8[>..]&) {
    var cur = hmac_sha256(salt, password);
    var r: i64 = 1;
    while r < rounds {
        cur = hmac_sha256(salt, cur[..]);
        r += 1;
    }
    out.append(salt);
    out.push('$');
    to_hex(cur[..], out);
}

fn password_verify(password: const u8[:], stored: const u8[:], rounds: i64) -> bool {
    var sep: i64 = -1;
    for i in 0..stored.len { if stored[i] == '$' { sep = i; } }
    if sep <= 0 { return false; }
    var check: u8[>..] = [];
    password_hash(password, stored[..sep], rounds, check);
    return ct_eq(check, stored);
}

// Generates a quoted strong HTTP ETag (`"<16-hex>"`) from static asset bytes.
fn etag_for(body: const u8[:], out: u8[>..]&) {
    let d = sha256(body);
    out.push('"');
    to_hex(d[0..8], out);
    out.push('"');
}

// Builds a Flattened JSON Serialization ACME JWS envelope (RFC 8555 §6.2) with HS256/key-signed stub.
fn acme_jws_envelope(protected_json: const u8[:], payload_json: const u8[:],
                     key_secret: const u8[:], out: u8[>..]&) {
    var prot_b64: u8[>..] = [];
    var pay_b64: u8[>..] = [];
    base64url_encode(protected_json, prot_b64);
    base64url_encode(payload_json, pay_b64);
    var sign_in: u8[>..] = [];
    sign_in.append(prot_b64);
    sign_in.push('.');
    sign_in.append(pay_b64);
    let mac = hmac_sha256(key_secret, sign_in);
    var sig_b64: u8[>..] = [];
    base64url_encode(mac[..], sig_b64);
    format(out, "{\"protected\":\"", prot_b64, "\",\"payload\":\"", pay_b64, "\",\"signature\":\"", sig_b64, "\"}");
}
