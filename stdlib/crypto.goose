// Pure-Goose web cryptography & protocol helpers:
//   - FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256
//   - Constant-time comparison (`ct_eq`)
//   - HS256 JWT sign & verify (RealWorld Conduit auth)
//   - Salted iterated SHA-256 password hashing
//   - HTTP ETag & ACME JWS envelope builder
import std;
import os;
import binary;
import base64;

namespace crypto;

pure extern fn ct_barrier_u64(x: u64) -> u64 = "gs_ct_barrier_u64";
extern fn secure_zero_u32_raw(p: u32&, n: i64) = "gs_secure_zero_u32";
extern fn sha256_blocks_raw(st0: u32&, blocks: const u8[:]) -> i64 = "gs_sha256_blocks";
pure extern fn aes_hash64(data: const u8[:], seed0: u64, seed1: u64) -> u64 = "gs_aes_hash64";
extern fn aes128_ctr_nt_crc32c_raw(key16: const u8[:], nonce12: const u8[:], init_ctr: u32,
                                   init_crc: u32, dst: u8[:], src: const u8[:]) -> u32 = "gs_aes128_ctr_nt_crc32c";
extern fn aes128_gcm_seal_nt_raw(key16: const u8[:], nonce12: const u8[:], aad: const u8[:],
                                 dst: u8[:], src: const u8[:], tag16: u8[:]) -> i64 = "gs_aes128_gcm_seal_nt";
extern fn aes128_gcm_open_raw(key16: const u8[:], nonce12: const u8[:], aad: const u8[:],
                              dst: u8[:], src: const u8[:], tag16: const u8[:]) -> i64 = "gs_aes128_gcm_open";

@constant_time("strict")
pure abortfree fn ct_u64_nz_mask(x: u64) -> u64 {
    let v = ct_barrier_u64(x);
    let nz = (v | (0 - v)) >> 63;
    return 0 - ct_barrier_u64(nz);
}

const SHA256_IV: u32[8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn sha256_block(h0: u32[8], blk: const u8[:], off: i64) -> u32[8] {
    var h = h0;
    if off >= 0 && blk.len - off >= 64 {
        let _ = sha256_blocks_raw(h[0], blk[off..off + 64]);
    }
    return h;
}

fn sha256_finish(h0: u32[8], msg: const u8[:], total_len: i64) -> u8[32] {
    var h = h0;
    let full = (msg.len / 64) * 64;
    if full > 0 {
        let _ = sha256_blocks_raw(h[0], msg[..full]);
    }
    let rem = msg.len - full;
    var tail: u8[128] = [0; 128];
    for i in 0..rem { tail[i] = msg[full + i]; }
    tail[rem] = 0x80;
    let total_blk = if rem < 56 { 64 } else { 128 };
    let bit_len = (total_len as! u64) * 8;
    for i in 0..8 {
        tail[total_blk - 8 + i] = ((bit_len >> (((7 - i) * 8) as! u64)) & 255) as! u8;
    }
    let _ = sha256_blocks_raw(h[0], tail[..total_blk]);
    secure_zero(tail[..]);

    var out: u8[32] = [0; 32];
    for i in 0..8 {
        out[i * 4] = ((h[i] >> 24) & 255) as! u8;
        out[i * 4 + 1] = ((h[i] >> 16) & 255) as! u8;
        out[i * 4 + 2] = ((h[i] >> 8) & 255) as! u8;
        out[i * 4 + 3] = (h[i] & 255) as! u8;
    }
    secure_zero_u32_raw(h[0], 8);
    return out;
}

// Computes raw 32-byte SHA-256 digest of `msg`.
fn sha256(msg: const u8[:]) -> u8[32] {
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
            let _ = sha256_blocks_raw(st.h[0], st.buf[..]);
            st.buf_len = 0;
        }
    }
    let full = ((n - off) / 64) * 64;
    if full > 0 {
        let _ = sha256_blocks_raw(st.h[0], data[off..off + full]);
        off += full;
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

// Wipes streaming SHA-256 / HMAC midstate and partial block buffer.
fn sha256_zeroize(st: Sha256&) {
    secure_zero_u32_raw(st.h[0], 8);
    secure_zero(st.buf[..]);
    st.buf_len = 0;
    st.total_len = 0;
}

// Delegates to canonical branchless Skovoroda `binary::append_hex`.
fn to_hex(bytes: const u8[:], out: u8[>..]&) {
    binary::append_hex(out, bytes);
}

fn sha256_hex(msg: const u8[:], out: u8[>..]&) {
    let d = sha256(msg);
    to_hex(d[..], out);
}

// Constant-time byte-slice equality (8-byte SWAR XOR + overlapping tail word + barrier-first mask).
@constant_time
pure abortfree fn ct_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    if a.len >= 8 {
        var diff64: u64 = 0;
        var i: i64 = 0;
        while i + 8 <= a.len {
            diff64 |= load_le64(a, i) ^ load_le64(b, i);
            i += 8;
        }
        diff64 |= load_le64(a, a.len - 8) ^ load_le64(b, a.len - 8);
        return (~ct_u64_nz_mask(diff64)) != 0;
    }
    var diff8: u64 = 0;
    for i in 0..a.len { diff8 |= a[i] ^ b[i]; }
    return (~ct_u64_nz_mask(diff8)) != 0;
}

// Precomputed HMAC-SHA256 key midstate (eliminates 2 SHA-256 compression blocks per verify!).
sealed struct HmacSha256Key {
    ipad_h: u32[8] = SHA256_IV,
    opad_h: u32[8] = SHA256_IV,
}

fn hmac_sha256_key(key: const u8[:]) -> HmacSha256Key {
    var kblk: u8[64] = [0; 64];
    if key.len > 64 {
        var kh = sha256(key);
        for i in 0..32 { kblk[i] = kh[i]; }
        secure_zero(kh[..]);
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
    secure_zero(kblk[..]);
    secure_zero(ipad[..]);
    secure_zero(opad[..]);
    return res;
}

fn hmac_sha256_key_zeroize(k: HmacSha256Key&) {
    secure_zero_u32_raw(k.ipad_h[0], 8);
    secure_zero_u32_raw(k.opad_h[0], 8);
}

// `53A-SEC-P0` (WEB-05): Zero-alloc streaming HMAC-SHA256 using precomputed `HmacSha256Key` midstate!
fn hmac_sha256_init(k: const HmacSha256Key&) -> Sha256 {
    return Sha256 { h: k.ipad_h, buf: [0; 64], buf_len: 0, total_len: 64 };
}

fn hmac_sha256_update(st: Sha256&, data: const u8[:]) {
    sha256_update(st, data);
}

fn hmac_sha256_final(k: const HmacSha256Key&, st: const Sha256&) -> u8[32] {
    var ih = sha256_final(st);
    defer secure_zero(ih[..]);
    return sha256_finish(k.opad_h, ih[..], 96);
}

fn hmac_sha256_with_key(k: const HmacSha256Key&, msg: const u8[:]) -> u8[32] {
    var ih = sha256_finish(k.ipad_h, msg, 64 + msg.len);
    defer secure_zero(ih[..]);
    return sha256_finish(k.opad_h, ih[..], 96);
}

// RFC 2104 HMAC-SHA256 (zero heap allocations).
fn hmac_sha256(key: const u8[:], msg: const u8[:]) -> u8[32] {
    var hk = hmac_sha256_key(key);
    defer hmac_sha256_key_zeroize(hk);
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
    var hk = hmac_sha256_key(secret);
    defer hmac_sha256_key_zeroize(hk);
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
    var hk = hmac_sha256_key(secret);
    defer hmac_sha256_key_zeroize(hk);
    return jwt_verify_hs256_key(token, hk, payload_out);
}

// Salted iterated HMAC-SHA256 password hash (`pbkdf-lite` for Conduit user auth).
fn password_hash(password: const u8[:], salt: const u8[:], rounds: i64, out: u8[>..]&)
    requires rounds >= 1
{
    var hk = hmac_sha256_key(salt);
    defer hmac_sha256_key_zeroize(hk);
    var cur = hmac_sha256_with_key(hk, password);
    defer secure_zero(cur[..]);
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
    var hk = hmac_sha256_key(password);
    defer hmac_sha256_key_zeroize(hk);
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
    var prk = hkdf_extract(salt, ikm);
    defer secure_zero(prk[..]);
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

// Poly1305 (radix-2^64 via `mul_wide` + `add_carry`, mod 2^130 - 5, RFC 8439 constant-time).
// Backed by a flat `u8[56]` byte array (`r0` @0, `r1` @8, `h0` @16, `h1` @24, `h2` @32, `pad0` @40, `pad1` @48)
// so `secure_zero(poly.state[..])` is 100% DSE-proof under `-O2`!
struct Poly1305 {
    state: u8[56] = [0; 56],
}

@constant_time
abortfree fn poly1305_init(key32: const u8[:]) -> Poly1305 {
    var p = Poly1305 {};
    if key32.len < 32 { return p; }
    let r0 = load_le64(key32, 0) & 0x0FFFFFFC0FFFFFFF;
    let r1 = load_le64(key32, 8) & 0x0FFFFFFC0FFFFFFC;
    store_le64(p.state[..], 0, r0);
    store_le64(p.state[..], 8, r1);
    store_le64(p.state[..], 40, load_le64(key32, 16));
    store_le64(p.state[..], 48, load_le64(key32, 24));
    return p;
}

@constant_time
abortfree fn poly1305_block_raw(st: Poly1305&, blk: const u8[:], pad_bit: u64) {
    if blk.len < 16 { return; }
    let r0 = load_le64(st.state[..], 0);
    let r1 = load_le64(st.state[..], 8);
    let s1 = r1 + (r1 >> 2); // exact 5 * (r1 >> 2) < 2^61 since r1 & 3 == 0 && r1 < 2^60

    let m0 = load_le64(blk, 0);
    let m1 = load_le64(blk, 8);
    let h0_prev = load_le64(st.state[..], 16);
    let h1_prev = load_le64(st.state[..], 24);
    let h2_prev = load_le64(st.state[..], 32);

    // h += m + (pad_bit << 128)
    let h0, c0 = add_carry(h0_prev, m0, 0);
    let h1, c1 = add_carry(h1_prev, m1, c0);
    let h2 = h2_prev + (pad_bit & 1) + c1; // h2 <= 6

    // Multiply (h0 + 2^64*h1 + 2^128*h2) * (r0 + 2^64*r1) mod (2^130 - 5)
    // using 2^128 * r1 == s1 (mod 2^130 - 5).
    let p00_hi, p00_lo = mul_wide(h0, r0);
    let p1s_hi, p1s_lo = mul_wide(h1, s1);
    let p01_hi, p01_lo = mul_wide(h0, r1);
    let p10_hi, p10_lo = mul_wide(h1, r0);

    let t0, k0 = add_carry(p00_lo, p1s_lo, 0);
    let d0_hi, k0h = add_carry(p00_hi, p1s_hi, k0);

    let s1a, c1a = add_carry(p01_lo, p10_lo, 0);
    let s1b, c1b = add_carry(s1a, d0_hi, 0);
    let t1, c1c = add_carry(s1b, h2 * s1, 0);
    let t2 = p01_hi + p10_hi + h2 * r0 + k0h + c1a + c1b + c1c; // < 2^63 + 4

    // Partial reduce: 2^128 * (t2 & ~3) == 5 * (t2 >> 2) == (t2 & ~3) + (t2 >> 2) mod (2^130 - 5)
    let c_red = (t2 & 0xFFFFFFFFFFFFFFFC) + (t2 >> 2);
    let nh0, rc0 = add_carry(t0, c_red, 0);
    let nh1, rc1 = add_carry(t1, 0, rc0);
    let nh2 = (t2 & 3) + rc1; // <= 4

    store_le64(st.state[..], 16, nh0);
    store_le64(st.state[..], 24, nh1);
    store_le64(st.state[..], 32, nh2);
}

@constant_time
abortfree fn poly1305_block(st: Poly1305&, blk: const u8[:]) {
    poly1305_block_raw(st, blk, 1);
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
abortfree fn poly1305_finish(st: const Poly1305&) -> u8[16] {
    let h0 = load_le64(st.state[..], 16);
    let h1 = load_le64(st.state[..], 24);
    let h2 = load_le64(st.state[..], 32);

    // Fold h2 >= 4 into h0 so 0 <= r < 2^130
    let c_fin = (h2 & 0xFFFFFFFFFFFFFFFC) + (h2 >> 2);
    let r0, fc0 = add_carry(h0, c_fin, 0);
    let r1, fc1 = add_carry(h1, 0, fc0);
    let r2 = (h2 & 3) + fc1;

    // Constant-time conditional subtraction of (2^130 - 5): compute g = r + 5; subtract iff g >= 2^130.
    let g0, gc0 = add_carry(r0, 5, 0);
    let g1, gc1 = add_carry(r1, 0, gc0);
    let g2 = r2 + gc1;
    let mask = ct_u64_nz_mask(g2 >> 2);
    let nmask = ~mask;
    let f0 = (r0 & nmask) | (g0 & mask);
    let f1 = (r1 & nmask) | (g1 & mask);

    // Add one-time pad mod 2^128
    let pad0 = load_le64(st.state[..], 40);
    let pad1 = load_le64(st.state[..], 48);
    let t0, tc0 = add_carry(f0, pad0, 0);
    let t1, _ = add_carry(f1, pad1, tc0);

    var tag: u8[16] = [0; 16];
    store_le64(tag[..], 0, t0);
    store_le64(tag[..], 8, t1);
    return tag;
}

// Standalone RFC 8439 §2.5.2 Poly1305 one-time MAC over arbitrary-length `msg` (DSE-proof zeroize).
@constant_time
fn poly1305_mac(key32: const u8[:], msg: const u8[:]) -> u8[16] {
    assert(key32.len == 32);
    var poly = poly1305_init(key32);
    var off: i64 = 0;
    while off + 16 <= msg.len {
        poly1305_block_raw(poly, msg[off..off + 16], 1);
        off += 16;
    }
    if off < msg.len {
        var tail: u8[16] = [0; 16];
        let rem = msg.len - off;
        tail[0..rem].copy_from(msg[off..msg.len]);
        tail[rem] = 1;
        poly1305_block_raw(poly, tail[..], 0);
        secure_zero(tail[..]);
    }
    let tag = poly1305_finish(poly);
    secure_zero(poly.state[..]);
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

// ============================================================================
// Hardware-Accelerated AES-128-GCM AEAD & Triple-Fused NT+AES-CTR+CRC32C
// (Backed by `54A-HW-CRYPTO-AEAD` 4-way Karatsuba PCLMULQDQ / AES-NI + SW parity)
// ============================================================================

const AES128_GCM_MAX_LEN: i64 = 68719476704; // NIST SP 800-38D §5.2.1.1 (2^36 - 32 bytes)

// Zero-alloc 1-pass AES-128-GCM seal into caller-owned `dst` and `tag16`; zeroizes both on error.
@constant_time
fn aes128_gcm_seal_into(key: const u8[:], nonce: const u8[:], aad: const u8[:],
                        dst: u8[:], plaintext: const u8[:], tag16: u8[:]) -> bool {
    if key.len != 16 || nonce.len != 12 || dst.len != plaintext.len || tag16.len != 16 ||
       plaintext.len > AES128_GCM_MAX_LEN {
        return false;
    }
    let rc = aes128_gcm_seal_nt_raw(key, nonce, aad, dst, plaintext, tag16);
    if rc != 1 {
        if dst.len > 0 { secure_zero(dst); }
        secure_zero(tag16);
        return false;
    }
    return true;
}

// Seals `plaintext` + `aad` under 16-byte `key` & 12-byte `nonce`, appending `ciphertext || tag16` to `out`.
// Uses 1-pass 4-way Karatsuba PCLMULQDQ + adaptive NT store (`>= 256 KiB`); rolls back & zeroizes on error.
@constant_time
fn aes128_gcm_seal(key: const u8[:], nonce: const u8[:], aad: const u8[:],
                   plaintext: const u8[:], out: u8[>..]&) -> bool {
    if key.len != 16 || nonce.len != 12 || plaintext.len > AES128_GCM_MAX_LEN { return false; }
    let start = out.len;
    out.resize(start + plaintext.len + 16, 0);
    if !aes128_gcm_seal_into(key, nonce, aad, out[start..start + plaintext.len],
                             plaintext, out[start + plaintext.len..start + plaintext.len + 16]) {
        out.resize(start, 0);
        return false;
    }
    return true;
}

// Authenticates `ct_and_tag` in constant time and decrypts into `out`; zeroizes & rolls back on tag failure.
@constant_time
fn aes128_gcm_open(key: const u8[:], nonce: const u8[:], aad: const u8[:],
                   ct_and_tag: const u8[:], out: u8[>..]&) -> bool {
    if key.len != 16 || nonce.len != 12 || ct_and_tag.len < 16 { return false; }
    let ct_len = ct_and_tag.len - 16;
    if ct_len > AES128_GCM_MAX_LEN { return false; }
    let start = out.len;
    out.resize(start + ct_len, 0);
    let rc = aes128_gcm_open_raw(key, nonce, aad,
                                 out[start..start + ct_len],
                                 ct_and_tag[0..ct_len],
                                 ct_and_tag[ct_len..]);
    if rc != 1 {
        secure_zero(out[start..]);
        out.resize(start, 0);
        return false;
    }
    return true;
}

// 1-pass triple-fused AES-128-CTR + adaptive NT store (`>= 256 KiB`) + ciphertext CRC32C.
// Caller must pass disjoint or identical (`dst == src`) slices; rejects 32-bit counter wraparound.
fn aes128_ctr_nt_crc32c(key: const u8[:], nonce: const u8[:], init_ctr: u32, init_crc: u32,
                        dst: u8[:], src: const u8[:]) -> u32, bool {
    if key.len != 16 || nonce.len != 12 || dst.len != src.len { return 0, false; }
    let blocks = (src.len + 15) / 16;
    if blocks > (0x100000000 - (init_ctr as i64)) { return 0, false; }
    return aes128_ctr_nt_crc32c_raw(key, nonce, init_ctr, init_crc, dst, src), true;
}
