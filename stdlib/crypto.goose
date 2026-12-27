// Pure-Goose web cryptography & protocol helpers:
//   - FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256
//   - Constant-time comparison (`ct_eq`)
//   - HS256 JWT sign & verify (RealWorld Conduit auth)
//   - Salted iterated SHA-256 password hashing
//   - HTTP ETag & ACME JWS envelope builder
import std;
import os;
import swar;
import base64;

namespace crypto;

const SHA256_IV: u32[8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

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

pure fn sha256_block(h0: u32[8], blk: const u8[:], off: i64) -> u32[8] {
    var h = h0;
    var w: u32[64] = [0; 64];
    for i in 0..16 {
        w[i] = byte_swap(load_le32(blk, off + i * 4) as! u32);
    }
    for i in 16..64 {
        let s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        let s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3];
    var e = h[4]; var f = h[5]; var g = h[6]; var hh = h[7];
    for i in 0..64 {
        let S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        let ch = (e & f) ^ ((~e) & g);
        let t1 = hh + S1 + ch + SHA256_K[i] + w[i];
        let S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    return h;
}

pure fn sha256_finish(h0: u32[8], msg: const u8[:], total_len: i64) -> u8[32] {
    var h = h0;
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
    let bit_len = (total_len as! u64) * 8;
    for i in 0..8 {
        tail[total_blk - 8 + i] = ((bit_len >> (((7 - i) * 8) as! u64)) & 255) as! u8;
    }
    h = sha256_block(h, tail[..], 0);
    if total_blk == 128 { h = sha256_block(h, tail[..], 64); }

    var out: u8[32] = [0; 32];
    for i in 0..8 {
        out[i * 4] = ((h[i] >> 24) & 255) as! u8;
        out[i * 4 + 1] = ((h[i] >> 16) & 255) as! u8;
        out[i * 4 + 2] = ((h[i] >> 8) & 255) as! u8;
        out[i * 4 + 3] = (h[i] & 255) as! u8;
    }
    return out;
}

// Computes raw 32-byte SHA-256 digest of `msg`.
pure fn sha256(msg: const u8[:]) -> u8[32] {
    return sha256_finish(SHA256_IV, msg, msg.len);
}

// Streaming SHA-256 hasher (zero heap allocations).
struct Sha256 {
    h:         u32[8],
    buf:       u8[64],
    buf_len:   i64,
    total_len: i64,
}

pure fn sha256_init() -> Sha256 {
    return Sha256 { h: SHA256_IV, buf: [0; 64], buf_len: 0, total_len: 0 };
}

fn sha256_update(st: Sha256&, data: const u8[:]) {
    var off: i64 = 0;
    let n = data.len;
    st.total_len += n;
    if st.buf_len > 0 {
        let take = min(64 - st.buf_len, n);
        st.buf[st.buf_len..st.buf_len + take].copy_from(data[0..take]);
        st.buf_len += take;
        off += take;
        if st.buf_len == 64 {
            st.h = sha256_block(st.h, st.buf[..], 0);
            st.buf_len = 0;
        }
    }
    while off + 64 <= n {
        st.h = sha256_block(st.h, data, off);
        off += 64;
    }
    if off < n {
        let rem = n - off;
        st.buf[st.buf_len..st.buf_len + rem].copy_from(data[off..n]);
        st.buf_len += rem;
    }
}

fn sha256_final(st: const Sha256&) -> u8[32] {
    return sha256_finish(st.h, st.buf[0..st.buf_len], st.total_len);
}

// Fast hex encoder powered by `swar::lut16` (`pshufb` 16 bytes -> 32 hex chars directly into `out`).
fn to_hex(bytes: const u8[:], out: u8[>..]&) {
    let hex_lut = "0123456789abcdef";
    let start = out.len;
    out.resize(start + bytes.len * 2, 0);
    var nibs: u8[64] = [0; 64];
    var i:    i64    = 0;
    while i < bytes.len {
        let chunk = min(32, bytes.len - i);
        for k in 0..chunk {
            let b = bytes[i + k];
            nibs[k * 2] = b >> 4;
            nibs[k * 2 + 1] = b & 15;
        }
        let dst = start + i * 2;
        swar::lut16(hex_lut, nibs[..chunk * 2], out[dst..dst + chunk * 2]);
        i += chunk;
    }
}

fn sha256_hex(msg: const u8[:], out: u8[>..]&) {
    let d = sha256(msg);
    to_hex(d[..], out);
}

// Constant-time byte-slice equality (8-byte SWAR XOR + overlapping tail word + barrier `ct_mask`).
@constant_time
pure fn ct_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    if a.len >= 8 {
        var diff64: u64 = 0;
        var i: i64 = 0;
        while i + 8 <= a.len {
            diff64 |= load_le64(a, i) ^ load_le64(b, i);
            i += 8;
        }
        diff64 |= load_le64(a, a.len - 8) ^ load_le64(b, a.len - 8);
        return ct_mask(diff64 == 0) != 0;
    }
    var diff8: u64 = 0;
    for i in 0..a.len { diff8 |= a[i] ^ b[i]; }
    return ct_mask(diff8 == 0) != 0;
}

// Precomputed HMAC-SHA256 key midstate (eliminates 2 SHA-256 compression blocks per verify!).
sealed struct HmacSha256Key {
    ipad_h: u32[8] = SHA256_IV,
    opad_h: u32[8] = SHA256_IV,
}

pure fn hmac_sha256_key(key: const u8[:]) -> HmacSha256Key {
    var kblk: u8[64] = [0; 64];
    if key.len > 64 {
        let kh = sha256(key);
        for i in 0..32 { kblk[i] = kh[i]; }
    } else {
        for i in 0..key.len { kblk[i] = key[i]; }
    }
    var ipad: u8[64] = [0; 64];
    var opad: u8[64] = [0; 64];
    for i in 0..64 {
        ipad[i] = kblk[i] ^ 0x36;
        opad[i] = kblk[i] ^ 0x5c;
    }
    let res = HmacSha256Key {
        ipad_h: sha256_block(SHA256_IV, ipad[..], 0),
        opad_h: sha256_block(SHA256_IV, opad[..], 0),
    };
    return res;
}

// `53A-SEC-P0` (WEB-05): Zero-alloc streaming HMAC-SHA256 using precomputed `HmacSha256Key` midstate!
fn hmac_sha256_init(k: const HmacSha256Key&) -> Sha256 {
    return Sha256 { h: k.ipad_h, buf: [0; 64], buf_len: 0, total_len: 64 };
}

fn hmac_sha256_update(st: Sha256&, data: const u8[:]) {
    sha256_update(st, data);
}

fn hmac_sha256_final(k: const HmacSha256Key&, st: const Sha256&) -> u8[32] {
    let ih = sha256_final(st);
    return sha256_finish(k.opad_h, ih[..], 96);
}

pure fn hmac_sha256_with_key(k: const HmacSha256Key&, msg: const u8[:]) -> u8[32] {
    let ih = sha256_finish(k.ipad_h, msg, 64 + msg.len);
    return sha256_finish(k.opad_h, ih[..], 96);
}

// RFC 2104 HMAC-SHA256 (zero heap allocations).
pure fn hmac_sha256(key: const u8[:], msg: const u8[:]) -> u8[32] {
    let hk = hmac_sha256_key(key);
    return hmac_sha256_with_key(hk, msg);
}

const JWT_HS256_HDR_B64: const u8[:] = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";

// Stack-only 32-byte MAC -> 43-byte unpadded Base64URL encoder (zero allocs, no secret-indexed LUT!).
pure fn b64url_encode32(mac: const u8[32]&) -> u8[43] {
    var out: u8[43] = [0; 43];
    var i: i64 = 0;
    var o: i64 = 0;
    while i < 30 {
        let v: u32 = ((mac[i] as u32) << 16) | ((mac[i + 1] as u32) << 8) | mac[i + 2];
        out[o + 0] = base64::symbol(((v >> 18) & 63) as! u8, true);
        out[o + 1] = base64::symbol(((v >> 12) & 63) as! u8, true);
        out[o + 2] = base64::symbol(((v >> 6) & 63) as! u8, true);
        out[o + 3] = base64::symbol((v & 63) as! u8, true);
        i += 3;
        o += 4;
    }
    let v2: u32 = ((mac[30] as u32) << 16) | ((mac[31] as u32) << 8);
    out[40] = base64::symbol(((v2 >> 18) & 63) as! u8, true);
    out[41] = base64::symbol(((v2 >> 12) & 63) as! u8, true);
    out[42] = base64::symbol(((v2 >> 6) & 63) as! u8, true);
    return out;
}

// Signs an HS256 JWT (`header.payload.sig`) for Conduit authentication.
fn jwt_sign_hs256(payload_json: const u8[:], secret: const u8[:], out: u8[>..]&) {
    let hk = hmac_sha256_key(secret);
    jwt_sign_hs256_key(payload_json, hk, out);
}

fn jwt_sign_hs256_key(payload_json: const u8[:], key: const HmacSha256Key&, out: u8[>..]&) {
    let start = out.len;
    out.append(JWT_HS256_HDR_B64);
    out.push('.');
    base64::encode_url(out, payload_json);
    let mac = hmac_sha256_with_key(key, out[start..]);
    let sig = b64url_encode32(mac);
    out.push('.');
    out.append(sig[..]);
}

pure fn jwt_ws(b: u8) -> bool {
    return b == ' ' || b == '\t' || b == '\r' || b == '\n';
}

// Advances past a JSON string starting at `hdr[p] == '"'`. Returns index after closing `"` or -1.
pure fn jwt_skip_str(hdr: const u8[:], p0: i64) -> i64 {
    if p0 >= hdr.len || hdr[p0] != '"' { return -1; }
    var p = p0 + 1;
    while p < hdr.len {
        let c = hdr[p];
        if c == '\\' {
            p += 2;
            if p > hdr.len { return -1; }
            continue;
        }
        if c == '"' { return p + 1; }
        if c < 0x20 { return -1; }
        p += 1;
    }
    return -1;
}

// Advances past any JSON value at `p0`. Returns index after value or -1 on malformed JSON.
pure fn jwt_skip_val(hdr: const u8[:], p0: i64) -> i64 {
    var p = p0;
    while p < hdr.len && jwt_ws(hdr[p]) { p += 1; }
    if p >= hdr.len { return -1; }
    let c = hdr[p];
    if c == '"' { return jwt_skip_str(hdr, p); }
    if c == '{' || c == '[' {
        var depth: i64 = 1;
        p += 1;
        while p < hdr.len && depth > 0 {
            let b = hdr[p];
            if b == '"' {
                p = jwt_skip_str(hdr, p);
                if p < 0 { return -1; }
                continue;
            }
            if b == '{' || b == '[' { depth += 1; }
            else if b == '}' || b == ']' { depth -= 1; }
            p += 1;
        }
        return if depth == 0 { p } else { -1 };
    }
    // Primitive (number, true, false, null): scan until delimiter or whitespace.
    let start = p;
    while p < hdr.len && !jwt_ws(hdr[p]) && hdr[p] != ',' && hdr[p] != '}' && hdr[p] != ']' {
        p += 1;
    }
    return if p > start { p } else { -1 };
}

// Strictly verifies that a decoded JWT header is a JSON object `{ ... }` containing
// exactly one top-level `"alg"` member whose string value is `"HS256"` (rejecting
// escaped-claim spoofing, nested objects, duplicate `"alg"` keys, and trailing garbage).
pure fn jwt_hdr_is_hs256(hdr: const u8[:]) -> bool {
    var p: i64 = 0;
    while p < hdr.len && jwt_ws(hdr[p]) { p += 1; }
    if p >= hdr.len || hdr[p] != '{' { return false; }
    p += 1;
    var alg_count: i64 = 0;
    var alg_ok = false;
    var first = true;
    while p < hdr.len {
        while p < hdr.len && jwt_ws(hdr[p]) { p += 1; }
        if p >= hdr.len { return false; }
        if hdr[p] == '}' {
            p += 1;
            while p < hdr.len && jwt_ws(hdr[p]) { p += 1; }
            return p == hdr.len && alg_count == 1 && alg_ok;
        }
        if !first {
            if hdr[p] != ',' { return false; }
            p += 1;
            while p < hdr.len && jwt_ws(hdr[p]) { p += 1; }
        }
        first = false;
        let k_start = p;
        let k_end = jwt_skip_str(hdr, k_start);
        if k_end < 0 || find_byte(hdr[k_start..k_end], '\\') >= 0 { return false; }
        p = k_end;
        while p < hdr.len && jwt_ws(hdr[p]) { p += 1; }
        if p >= hdr.len || hdr[p] != ':' { return false; }
        p += 1;
        while p < hdr.len && jwt_ws(hdr[p]) { p += 1; }
        let v_start = p;
        let v_end = jwt_skip_val(hdr, v_start);
        if v_end < 0 { return false; }
        if hdr[k_start..k_end] == "\"alg\"" {
            alg_count += 1;
            alg_ok = hdr[v_start..v_end] == "\"HS256\"";
        }
        p = v_end;
    }
    return false;
}

// Stack zero-alloc HS256 JWT verification using a precomputed `HmacSha256Key` midstate!
fn jwt_verify_hs256_key(token: const u8[:], key: const HmacSha256Key&, payload_out: u8[>..]&) -> bool {
    let dot1 = find_byte(token, '.');
    if dot1 <= 0 || dot1 + 2 >= token.len { return false; }
    let d2_rel = find_byte(token[dot1 + 1..], '.');
    if d2_rel <= 0 { return false; }
    let dot2 = dot1 + 1 + d2_rel;
    if token.len - (dot2 + 1) != 43 || find_byte(token[dot2 + 1..], '.') >= 0 { return false; }
    if token[..dot1] != JWT_HS256_HDR_B64 {
        var hdr: u8[>..] = [];
        if !base64::decode_url(hdr, token[..dot1]) { return false; }
        if !jwt_hdr_is_hs256(hdr) { return false; }
    }
    let mac = hmac_sha256_with_key(key, token[..dot2]);
    let expected_sig = b64url_encode32(mac);
    if !ct_eq(token[dot2 + 1..], expected_sig[..]) { return false; }
    payload_out.clear();
    return base64::decode_url(payload_out, token[dot1 + 1..dot2]);
}

// Verifies an HS256 JWT signature in constant time and decodes its JSON payload into `payload_out`.
fn jwt_verify_hs256(token: const u8[:], secret: const u8[:], payload_out: u8[>..]&) -> bool {
    let hk = hmac_sha256_key(secret);
    return jwt_verify_hs256_key(token, hk, payload_out);
}

// Salted iterated HMAC-SHA256 password hash (`pbkdf-lite` for Conduit user auth).
fn password_hash(password: const u8[:], salt: const u8[:], rounds: i64, out: u8[>..]&)
    requires rounds >= 1
{
    let hk = hmac_sha256_key(salt);
    var cur = hmac_sha256_with_key(hk, password);
    var r: i64 = 1;
    while r < rounds {
        cur = hmac_sha256_with_key(hk, cur[..]);
        r += 1;
    }
    out.append(salt);
    out.push('$');
    to_hex(cur[..], out);
}

fn password_verify(password: const u8[:], stored: const u8[:], rounds: i64) -> bool {
    if rounds < 1 { return false; }
    let sep = rfind(stored, "$");
    if sep <= 0 { return false; }
    var check: u8[>..] = [];
    password_hash(password, stored[..sep], rounds, check);
    return ct_eq(check, stored);
}

// RFC 2898 PBKDF2-HMAC-SHA256 (`53A-SEC-CRYPTO` AUTH-05): standard password-based KDF (PHC format).
fn pbkdf2_hmac_sha256(password: const u8[:], salt: const u8[:], rounds: i64, dk_out: u8[32]&) -> bool {
    if rounds < 1 || salt.len == 0 { return false; }
    let hk = hmac_sha256_key(password);
    var msg: u8[>..] = [];
    msg.append(salt);
    msg.push(0); msg.push(0); msg.push(0); msg.push(1);
    var u = hmac_sha256_with_key(hk, msg[..]);
    var t = u;
    var r: i64 = 1;
    while r < rounds {
        u = hmac_sha256_with_key(hk, u[..]);
        for j in 0..32 { t[j] ^= u[j]; }
        r += 1;
    }
    dk_out = t;
    secure_zero(u[..]);
    secure_zero(t[..]);
    return true;
}

// OWASP PHC-formatted PBKDF2-HMAC-SHA256 password hash (`$pbkdf2-sha256$i=<rounds>$<salt_b64>$<dk_b64>`).
fn password_hash_pbkdf2(password: const u8[:], salt: const u8[:], rounds: i64, out: u8[>..]&) -> bool {
    if rounds < 100000 || salt.len < 8 { return false; }
    var dk: u8[32] = [0; 32];
    defer secure_zero(dk[..]);
    if !pbkdf2_hmac_sha256(password, salt, rounds, dk) { return false; }
    format(out, "$pbkdf2-sha256$i=", rounds, "$");
    base64::encode_url(out, salt);
    out.push('$');
    base64::encode_url(out, dk[..]);
    return true;
}

fn password_verify_pbkdf2(password: const u8[:], phc: const u8[:]) -> bool {
    let pfx: const u8[:] = "$pbkdf2-sha256$i=";
    if phc.len <= pfx.len || phc[..pfx.len] != pfx { return false; }
    let rest = phc[pfx.len..];
    let d1 = find_byte(rest, '$');
    if d1 <= 0 { return false; }
    let rounds, ok_r = parse_int(rest[..d1]);
    if !ok_r || rounds < 100000 || rounds > 5000000 { return false; }
    let rest2 = rest[d1 + 1..];
    let d2 = find_byte(rest2, '$');
    if d2 <= 0 { return false; }
    var salt: u8[>..] = [];
    if !base64::decode_url(salt, rest2[..d2]) || salt.len < 8 { return false; }
    var check: u8[>..] = [];
    defer secure_zero(check[..]);
    if !password_hash_pbkdf2(password, salt[..], rounds, check) { return false; }
    return ct_eq(check[..], phc);
}

// Generates a quoted strong HTTP ETag (`"<16-hex>"`) from static asset bytes.
fn etag_for(body: const u8[:], out: u8[>..]&) {
    let d = sha256(body);
    out.push('"');
    to_hex(d[0..8], out);
    out.push('"');
}

// ---- RFC 5869 HKDF-SHA256 ----

fn hkdf_extract(salt: const u8[:], ikm: const u8[:]) -> u8[32] {
    if salt.len == 0 {
        let zero: u8[32] = [0; 32];
        return hmac_sha256(zero[..], ikm);
    }
    return hmac_sha256(salt, ikm);
}

fn hkdf_expand(prk: const u8[:], info: const u8[:], out_len: i64, out: u8[>..]&) -> bool {
    if out_len < 0 || out_len > 255 * 32 { return false; }
    var prev:     u8[32] = [0; 32];
    var prev_len: i64    = 0;
    var rem = out_len;
    var ctr: u8      = 1;
    var msg: u8[>..] = [];
    defer { secure_zero(prev[..]); secure_zero(msg[..]); }
    while rem > 0 {
        msg.clear();
        if prev_len > 0 { msg.append(prev[0..prev_len]); }
        msg.append(info);
        msg.push(ctr);
        prev = hmac_sha256(prk, msg);
        prev_len = 32;
        let take = min(rem, 32);
        out.append(prev[0..take]);
        rem -= take;
        ctr += 1;
    }
    return true;
}

fn hkdf_sha256(salt: const u8[:], ikm: const u8[:], info: const u8[:], out_len: i64, out: u8[>..]&) -> bool {
    let prk = hkdf_extract(salt, ikm);
    return hkdf_expand(prk[..], info, out_len, out);
}

// ---- FIPS 180-4 SHA-384, HMAC-SHA384 & RFC 8446 §7.1 TLS 1.3 HKDF-Expand-Label (`53B-TLS1`) ----

const SHA384_IV: u64[8] = [
    0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
    0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
];

const SHA512_K: u64[80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

pure fn sha384_block(h0: u64[8], blk: const u8[:], off: i64) -> u64[8] {
    var h = h0;
    var w: u64[80] = [0; 80];
    for i in 0..16 {
        w[i] = byte_swap(load_le64(blk, off + i * 8));
    }
    for i in 16..80 {
        let s0 = rotr(w[i - 15], 1) ^ rotr(w[i - 15], 8) ^ (w[i - 15] >> 7);
        let s1 = rotr(w[i - 2], 19) ^ rotr(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3];
    var e = h[4]; var f = h[5]; var g = h[6]; var hh = h[7];
    for i in 0..80 {
        let S1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41);
        let ch = (e & f) ^ ((~e) & g);
        let t1 = hh + S1 + ch + SHA512_K[i] + w[i];
        let S0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    return h;
}

pure fn sha384_finish(h0: u64[8], msg: const u8[:], total_len: i64) -> u8[48] {
    var h = h0;
    var off: i64 = 0;
    while off + 128 <= msg.len {
        h = sha384_block(h, msg, off);
        off += 128;
    }
    let rem = msg.len - off;
    var tail: u8[256] = [0; 256];
    for i in 0..rem { tail[i] = msg[off + i]; }
    tail[rem] = 0x80;
    let total_blk: i64 = if rem >= 112 { 256 } else { 128 };
    let bits: u64 = (total_len as! u64) * 8;
    let lo_off = total_blk - 8;
    for i in 0..8 {
        tail[lo_off + i] = ((bits >> (((7 - i) * 8) as! u64)) & 255) as! u8;
    }
    h = sha384_block(h, tail[..], 0);
    if total_blk == 256 { h = sha384_block(h, tail[..], 128); }
    var out: u8[48] = [0; 48];
    for i in 0..6 {
        let v = h[i];
        for j in 0..8 {
            out[i * 8 + j] = ((v >> (((7 - j) * 8) as! u64)) & 255) as! u8;
        }
    }
    return out;
}

pure fn sha384(msg: const u8[:]) -> u8[48] {
    return sha384_finish(SHA384_IV, msg, msg.len);
}

pure fn hmac_sha384(key: const u8[:], msg: const u8[:]) -> u8[48] {
    var kblk: u8[128] = [0; 128];
    if key.len > 128 {
        let kh = sha384(key);
        for i in 0..48 { kblk[i] = kh[i]; }
    } else {
        for i in 0..key.len { kblk[i] = key[i]; }
    }
    var ipad: u8[128] = [0; 128];
    var opad: u8[128] = [0; 128];
    for i in 0..128 {
        ipad[i] = kblk[i] ^ 0x36;
        opad[i] = kblk[i] ^ 0x5c;
    }
    let ih = sha384_finish(sha384_block(SHA384_IV, ipad[..], 0), msg, 128 + msg.len);
    return sha384_finish(sha384_block(SHA384_IV, opad[..], 0), ih[..], 128 + 48);
}

fn hkdf_expand_sha384(prk: const u8[:], info: const u8[:], out_len: i64, out: u8[>..]&) -> bool {
    if out_len < 0 || out_len > 255 * 48 { return false; }
    var prev:     u8[48] = [0; 48];
    var prev_len: i64    = 0;
    var rem = out_len;
    var ctr: u8      = 1;
    var msg: u8[>..] = [];
    defer { secure_zero(prev[..]); secure_zero(msg[..]); }
    while rem > 0 {
        msg.clear();
        if prev_len > 0 { msg.append(prev[0..prev_len]); }
        msg.append(info);
        msg.push(ctr);
        prev = hmac_sha384(prk, msg[..]);
        prev_len = 48;
        let take = min(rem, 48);
        out.append(prev[0..take]);
        rem -= take;
        ctr += 1;
    }
    return true;
}

// RFC 8446 §7.1 `HKDF-Expand-Label(Secret, Label, Context, Length)` for TLS 1.3 (auto-dispatches
// SHA-256 on 32-byte secrets and SHA-384 on 48-byte secrets).
fn hkdf_expand_label(secret: const u8[:], label: const u8[:], context: const u8[:],
                     out_len: i64, out: u8[>..]&) -> bool {
    if (secret.len != 32 && secret.len != 48) || out_len < 0 || out_len > 65535 ||
       label.len > 249 || context.len > 255 {
        return false;
    }
    var info: u8[>..] = [];
    info.push(((out_len >> 8) & 0xFF) as! u8);
    info.push((out_len & 0xFF) as! u8);
    info.push((6 + label.len) as! u8);
    info.append("tls13 ");
    info.append(label);
    info.push(context.len as! u8);
    if context.len > 0 { info.append(context); }
    if secret.len == 32 { return hkdf_expand(secret, info[..], out_len, out); }
    return hkdf_expand_sha384(secret, info[..], out_len, out);
}

// Derives Linux kTLS AES-GCM-128 (32B secret -> 16B key) or AES-GCM-256 (48B secret -> 32B key)
// key + 4-byte salt + 8-byte IV from a TLS 1.3 traffic secret (RFC 8446 §7.3).
fn tls13_derive_ktls_keys(secret: const u8[:], key_out: u8[>..]&,
                          salt4_out: u8[4]&, iv8_out: u8[8]&) -> bool {
    key_out.clear();
    let klen: i64 = if secret.len == 32 { 16 } else if secret.len == 48 { 32 } else { return false; };
    if !hkdf_expand_label(secret, "key", "", klen, key_out) || key_out.len != klen {
        secure_zero(key_out[..]);
        key_out.clear();
        return false;
    }
    var iv12: u8[>..] = [];
    defer secure_zero(iv12[..]);
    if !hkdf_expand_label(secret, "iv", "", 12, iv12) || iv12.len != 12 {
        secure_zero(key_out[..]);
        key_out.clear();
        return false;
    }
    for i in 0..4 { salt4_out[i] = iv12[i]; }
    for i in 0..8 { iv8_out[i] = iv12[4 + i]; }
    return true;
}

// RFC 8446 §7.2 `KeyUpdate` next-generation application traffic secret derivation.
fn tls13_update_traffic_secret(secret: const u8[:], next_out: u8[>..]&) -> bool {
    next_out.clear();
    if secret.len != 32 && secret.len != 48 { return false; }
    return hkdf_expand_label(secret, "traffic upd", "", secret.len, next_out);
}

// ---- RFC 9562 UUID v4 (random) & UUID v7 (Unix ms timestamp + random) ----

fn format_uuid_bytes(b: const u8[:], out: u8[>..]&) {
    to_hex(b[0..4], out);
    out.push('-');
    to_hex(b[4..6], out);
    out.push('-');
    to_hex(b[6..8], out);
    out.push('-');
    to_hex(b[8..10], out);
    out.push('-');
    to_hex(b[10..16], out);
}

fn uuid_v4(out: u8[>..]&) -> bool {
    var b: u8[16] = [0; 16];
    if !random_bytes(b[..]) { return false; }
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    format_uuid_bytes(b[..], out);
    return true;
}

fn uuid_v7(unix_ms: i64, out: u8[>..]&) -> bool {
    var b: u8[16] = [0; 16];
    if !random_bytes(b[..]) { return false; }
    let ms = unix_ms as! u64;
    b[0] = ((ms >> 40) & 255) as! u8;
    b[1] = ((ms >> 32) & 255) as! u8;
    b[2] = ((ms >> 24) & 255) as! u8;
    b[3] = ((ms >> 16) & 255) as! u8;
    b[4] = ((ms >> 8) & 255) as! u8;
    b[5] = (ms & 255) as! u8;
    b[6] = (b[6] & 0x0F) | 0x70;
    b[8] = (b[8] & 0x3F) | 0x80;
    format_uuid_bytes(b[..], out);
    return true;
}

// ---- RFC 8439 Constant-Time ChaCha20-Poly1305 AEAD ----

inline fn chacha_qr(s: u32[16]&, a: i64, b: i64, c: i64, d: i64) {
    s[a] += s[b]; s[d] = rotl(s[d] ^ s[a], 16);
    s[c] += s[d]; s[b] = rotl(s[b] ^ s[c], 12);
    s[a] += s[b]; s[d] = rotl(s[d] ^ s[a], 8);
    s[c] += s[d]; s[b] = rotl(s[b] ^ s[c], 7);
}

inline fn chacha20_rounds_bytes(state_b: const u8[64]&, out: u8[64]&) {
    var init: u32[16] = [0; 16];
    for i in 0..16 { init[i] = load_le32(state_b[..], i * 4) as! u32; }
    var x = init;
    for _ in 0..10 {
        chacha_qr(x, 0, 4, 8, 12);  chacha_qr(x, 1, 5, 9, 13);
        chacha_qr(x, 2, 6, 10, 14); chacha_qr(x, 3, 7, 11, 15);
        chacha_qr(x, 0, 5, 10, 15); chacha_qr(x, 1, 6, 11, 12);
        chacha_qr(x, 2, 7, 8, 13);  chacha_qr(x, 3, 4, 9, 14);
    }
    for i in 0..16 {
        store_le32(out[..], i * 4, x[i] + init[i]);
    }
}

inline fn chacha20_init_state(key: const u8[:], counter: u32, nonce: const u8[:], state_b: u8[64]&) {
    store_le32(state_b[..], 0, 0x61707865);
    store_le32(state_b[..], 4, 0x3320646e);
    store_le32(state_b[..], 8, 0x79622d32);
    store_le32(state_b[..], 12, 0x6b206574);
    copy_from(state_b[16..48], key[0..32]);
    store_le32(state_b[..], 48, counter);
    copy_from(state_b[52..64], nonce[0..12]);
}

fn chacha20_block(key: const u8[:], counter: u32, nonce: const u8[:]) -> u8[64] {
    var state_b: u8[64] = [0; 64];
    chacha20_init_state(key, counter, nonce, state_b);
    var out: u8[64] = [0; 64];
    chacha20_rounds_bytes(state_b, out);
    secure_zero(state_b[..]);
    return out;
}

const CHACHA20_MAX_LEN: i64 = 274877906880; // RFC 8439: (2^32 - 1) * 64 B

@constant_time
fn chacha20_xor(key: const u8[:], counter0: u32, nonce: const u8[:], src: const u8[:], dst: u8[:]) {
    assert(key.len == 32 && nonce.len == 12 && dst.len >= src.len);
    if src.len == 0 { return; }
    var state_b: u8[64] = [0; 64];
    chacha20_init_state(key, counter0, nonce, state_b);
    var ctr: u32 = counter0;
    var ks: u8[64] = [0; 64];
    var off: i64 = 0;
    while off < src.len {
        store_le32(state_b[..], 48, ctr);
        chacha20_rounds_bytes(state_b, ks);
        ctr += 1;
        let chunk = min(64, src.len - off);
        var i: i64 = 0;
        while i + 8 <= chunk {
            store_le64(dst, off + i, load_le64(src, off + i) ^ load_le64(ks[..], i));
            i += 8;
        }
        while i < chunk {
            dst[off + i] = src[off + i] ^ ks[i];
            i += 1;
        }
        off += chunk;
    }
    secure_zero(ks[..]);
    secure_zero(state_b[..]);
}

// Poly1305 (5x26-bit limbs mod 2^130 - 5, Donna/RFC 8439 constant-time).
// Backed by a flat `u8[56]` byte array (`r[0..5]` @ 0..20, `h[0..5]` @ 20..40, `s[0..4]` @ 40..56)
// so `secure_zero(poly.state[..])` is 100% DSE-proof under `-O2`!
struct Poly1305 {
    state: u8[56] = [0; 56],
}

fn poly1305_init(key32: const u8[:]) -> Poly1305 {
    let t0 = load_le32(key32, 0) as! u32;
    let t1 = load_le32(key32, 4) as! u32;
    let t2 = load_le32(key32, 8) as! u32;
    let t3 = load_le32(key32, 12) as! u32;
    var p = Poly1305 {};
    store_le32(p.state[..], 0, t0 & 0x03FFFFFF);
    store_le32(p.state[..], 4, ((t0 >> 26) | (t1 << 6)) & 0x03FFFF03);
    store_le32(p.state[..], 8, ((t1 >> 20) | (t2 << 12)) & 0x03FFC0FF);
    store_le32(p.state[..], 12, ((t2 >> 14) | (t3 << 18)) & 0x03F03FFF);
    store_le32(p.state[..], 16, (t3 >> 8) & 0x000FFFFF);
    copy_from(p.state[40..56], key32[16..32]);
    return p;
}

@constant_time
fn poly1305_block(st: Poly1305&, blk: const u8[:]) {
    let t0 = load_le32(blk, 0) as! u32;
    let t1 = load_le32(blk, 4) as! u32;
    let t2 = load_le32(blk, 8) as! u32;
    let t3 = load_le32(blk, 12) as! u32;

    var h0 = (load_le32(st.state[..], 20) as! u32) + (t0 & 0x03FFFFFF);
    var h1 = (load_le32(st.state[..], 24) as! u32) + (((t0 >> 26) | (t1 << 6)) & 0x03FFFFFF);
    var h2 = (load_le32(st.state[..], 28) as! u32) + (((t1 >> 20) | (t2 << 12)) & 0x03FFFFFF);
    var h3 = (load_le32(st.state[..], 32) as! u32) + (((t2 >> 14) | (t3 << 18)) & 0x03FFFFFF);
    var h4 = (load_le32(st.state[..], 36) as! u32) + (t3 >> 8) + (1 << 24);

    let r0 = (load_le32(st.state[..], 0) as! u32) as u64;
    let r1 = (load_le32(st.state[..], 4) as! u32) as u64;
    let r2 = (load_le32(st.state[..], 8) as! u32) as u64;
    let r3 = (load_le32(st.state[..], 12) as! u32) as u64;
    let r4 = (load_le32(st.state[..], 16) as! u32) as u64;
    let s1 = r1 * 5; let s2 = r2 * 5; let s3 = r3 * 5; let s4 = r4 * 5;

    let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
    var d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
    var d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
    var d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
    var d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

    var c = (d0 >> 26) as! u32; h0 = (d0 as! u32) & 0x03FFFFFF;
    d1 += c; c = (d1 >> 26) as! u32; h1 = (d1 as! u32) & 0x03FFFFFF;
    d2 += c; c = (d2 >> 26) as! u32; h2 = (d2 as! u32) & 0x03FFFFFF;
    d3 += c; c = (d3 >> 26) as! u32; h3 = (d3 as! u32) & 0x03FFFFFF;
    d4 += c; c = (d4 >> 26) as! u32; h4 = (d4 as! u32) & 0x03FFFFFF;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x03FFFFFF;
    h1 += c;
    store_le32(st.state[..], 20, h0);
    store_le32(st.state[..], 24, h1);
    store_le32(st.state[..], 28, h2);
    store_le32(st.state[..], 32, h3);
    store_le32(st.state[..], 36, h4);
}

fn poly1305_update_padded(st: Poly1305&, data: const u8[:]) {
    var off: i64 = 0;
    while off + 16 <= data.len {
        poly1305_block(st, data[off..off + 16]);
        off += 16;
    }
    if off < data.len {
        var pad16: u8[16] = [0; 16];
        let rem = data.len - off;
        pad16[0..rem].copy_from(data[off..data.len]);
        poly1305_block(st, pad16[..]);
    }
}

@constant_time
fn poly1305_finish(st: const Poly1305&) -> u8[16] {
    var h0 = load_le32(st.state[..], 20) as! u32;
    var h1 = load_le32(st.state[..], 24) as! u32;
    var h2 = load_le32(st.state[..], 28) as! u32;
    var h3 = load_le32(st.state[..], 32) as! u32;
    var h4 = load_le32(st.state[..], 36) as! u32;
    var c = h1 >> 26; h1 &= 0x03FFFFFF;
    h2 += c; c = h2 >> 26; h2 &= 0x03FFFFFF;
    h3 += c; c = h3 >> 26; h3 &= 0x03FFFFFF;
    h4 += c; c = h4 >> 26; h4 &= 0x03FFFFFF;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x03FFFFFF;
    h1 += c;

    var g0 = h0 + 5; c = g0 >> 26; g0 &= 0x03FFFFFF;
    var g1 = h1 + c; c = g1 >> 26; g1 &= 0x03FFFFFF;
    var g2 = h2 + c; c = g2 >> 26; g2 &= 0x03FFFFFF;
    var g3 = h3 + c; c = g3 >> 26; g3 &= 0x03FFFFFF;
    let g4 = h4 + c - (1 << 26);

    let mask = (g4 >> 31) - 1;
    let nmask = ~mask;
    h0 = (h0 & nmask) | (g0 & mask);
    h1 = (h1 & nmask) | (g1 & mask);
    h2 = (h2 & nmask) | (g2 & mask);
    h3 = (h3 & nmask) | (g3 & mask);
    h4 = (h4 & nmask) | (g4 & mask);

    let s0 = (load_le32(st.state[..], 40) as! u32) as u64;
    let s1 = (load_le32(st.state[..], 44) as! u32) as u64;
    let s2 = (load_le32(st.state[..], 48) as! u32) as u64;
    let s3 = (load_le32(st.state[..], 52) as! u32) as u64;
    let f0: u64 = (h0 | (h1 << 26)) + s0;
    let f1: u64 = ((h1 >> 6) | (h2 << 20)) + s1 + (f0 >> 32);
    let f2: u64 = ((h2 >> 12) | (h3 << 14)) + s2 + (f1 >> 32);
    let f3: u64 = ((h3 >> 18) | (h4 << 8)) + s3 + (f2 >> 32);

    let ws: u32[4] = [f0 as! u32, f1 as! u32, f2 as! u32, f3 as! u32];
    var tag: u8[16] = [0; 16];
    for i in 0..4 {
        tag[i * 4] = (ws[i] & 255) as! u8;
        tag[i * 4 + 1] = ((ws[i] >> 8) & 255) as! u8;
        tag[i * 4 + 2] = ((ws[i] >> 16) & 255) as! u8;
        tag[i * 4 + 3] = ((ws[i] >> 24) & 255) as! u8;
    }
    return tag;
}

@constant_time
fn aead_poly_tag(key: const u8[:], nonce: const u8[:], aad: const u8[:], ct: const u8[:]) -> u8[16] {
    var otk = chacha20_block(key, 0, nonce);
    var poly = poly1305_init(otk[0..32]);
    secure_zero(otk[..]);
    poly1305_update_padded(poly, aad);
    poly1305_update_padded(poly, ct);
    var lens: u8[16] = [0; 16];
    let al = aad.len as! u64;
    let cl = ct.len as! u64;
    for i in 0..8 {
        lens[i] = ((al >> ((i * 8) as! u64)) & 255) as! u8;
        lens[8 + i] = ((cl >> ((i * 8) as! u64)) & 255) as! u8;
    }
    poly1305_block(poly, lens[..]);
    let tag = poly1305_finish(poly);
    secure_zero(poly.state[..]);
    return tag;
}

// Seals `plaintext` + `aad` under 32-byte `key` & 12-byte `nonce`, appending `ciphertext || tag16` to `out`.
@constant_time
fn chacha20_poly1305_seal(key: const u8[:], nonce: const u8[:], aad: const u8[:],
                          plaintext: const u8[:], out: u8[>..]&) -> bool {
    if key.len != 32 || nonce.len != 12 || plaintext.len > CHACHA20_MAX_LEN { return false; }
    let start = out.len;
    out.resize(start + plaintext.len + 16, 0);
    chacha20_xor(key, 1, nonce, plaintext, out[start..start + plaintext.len]);
    let tag = aead_poly_tag(key, nonce, aad, out[start..start + plaintext.len]);
    for i in 0..16 { out[start + plaintext.len + i] = tag[i]; }
    return true;
}

// Verifies tag in constant time and decrypts `ciphertext_and_tag` into `out`; rolls back on auth failure.
@constant_time
fn chacha20_poly1305_open(key: const u8[:], nonce: const u8[:], aad: const u8[:],
                          ct_and_tag: const u8[:], out: u8[>..]&) -> bool {
    if key.len != 32 || nonce.len != 12 || ct_and_tag.len < 16 { return false; }
    let ct_len = ct_and_tag.len - 16;
    if ct_len > CHACHA20_MAX_LEN { return false; }
    let ct = ct_and_tag[0..ct_len];
    let tag = ct_and_tag[ct_len..];
    let expected = aead_poly_tag(key, nonce, aad, ct);
    if !ct_eq(tag, expected[..]) { return false; }
    let start = out.len;
    out.resize(start + ct_len, 0);
    chacha20_xor(key, 1, nonce, ct, out[start..start + ct_len]);
    return true;
}
