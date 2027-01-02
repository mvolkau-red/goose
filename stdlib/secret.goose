// Zero-Trust Secret Handling & SSRF-Safe External URLs (`stdlib/secret.goose`).
// - `#secret sealed struct SecretBytes` (used as `linear SecretBytes`):
//   transitively blocked by `CheckRenderable` & `holds_note<T, "secret">` from
//   `print`/`format`/`str`/`json`/`log`/`trace_ir`, zeroized via compiler-barrier
//   `secure_zero` on consume, and compared in constant time across all 512 bytes.
// - `sealed struct SafeExternalUrl`:
//   enforces `https://` + strict DNS/IPv4/IPv6 GUA allowlist at parse time, paired
//   with `validate_resolved_ip` right before `connect()` to block RFC 1918, RFC 6890,
//   loopback, link-local IMDS (`169.254.0.0/16`), CGNAT, non-GUA IPv6, NAT64, 6to4,
//   Teredo, and IPv4-mapped/compatible IPv6 SSRF & DNS-rebinding attacks.
namespace secret;

import std, os, math, crypto, blake3;

#secret
sealed struct SecretBytes {
    len:  i64     = 0,
    data: u8[512] = [0; 512],
}

// Constructs a fixed-size linear secret buffer (0..=512 bytes) from caller bytes.
// Fails closed (`ok == false`) if `src.len > 512` (never silently truncates!).
trusted fn from_bytes(src: const u8[:]) -> linear SecretBytes, bool {
    var out = SecretBytes {};
    if src.len < 0 || src.len > 512 {
        return out, false;
    }
    for i in 0..src.len { out.data[i] = src[i]; }
    out.len = src.len;
    return out, true;
}

// Allocates `n` cryptographically secure random bytes (1..=512) via fail-closed `os::random_bytes`.
trusted fn random(n: i64) -> linear SecretBytes, bool {
    var out = SecretBytes {};
    if n <= 0 || n > 512 {
        return out, false;
    }
    if !random_bytes(out.data[..n]) {
        secure_zero(out.data[..]);
        return out, false;
    }
    out.len = n;
    return out, true;
}

pure fn len(s: const SecretBytes&) -> i64 { s.len }

// Narrow explicit escape hatch for passing raw secret bytes into crypto/TLS primitives.
pure fn expose(s: const SecretBytes&) -> const u8[:] { s.data[..s.len] }

// Barrier-first constant-time equality over all 512 bytes + length (zero pre-barrier bools).
@constant_time
pure abortfree fn eq(a: const SecretBytes&, b: const SecretBytes&) -> bool {
    var diff: u64 = (a.len ^ b.len) as! u64;
    for k in 0..64 {
        let i = k * 8;
        diff |= load_le64(a.data[..], i) ^ load_le64(b.data[..], i);
    }
    return (~u64_nz_mask(diff)) != 0;
}

// Consumes `linear SecretBytes` and wipes all 512 bytes through a compiler barrier.
trusted fn zeroize(var s: linear SecretBytes) {
    secure_zero(s.data[..]);
}

// ---- `53A-SEC-TAINT` (SEC-03): Growable `#secret` Buffer (unbounded length, inline 64B + heap, zeroize helper!) ----
#secret
sealed struct SecretBuf {
    len:    i64     = 0,
    is_dyn: bool    = false,
    inl:    u8[64]  = [0; 64],
    dyn:    u8[>..] = [],
}

fn buf_from_bytes(src: const u8[:]) -> SecretBuf {
    var b = SecretBuf {};
    b.len = src.len;
    if src.len <= 64 {
        if src.len > 0 { b.inl[..src.len].copy_from(src); }
    } else {
        b.is_dyn = true;
        b.dyn.append(src);
    }
    return b;
}

pure fn buf_len(s: const SecretBuf&) -> i64 { return s.len; }

pure fn buf_expose(s: const SecretBuf&) -> const u8[:] {
    return if s.is_dyn { s.dyn[..s.len] } else { s.inl[..s.len] };
}

fn buf_zeroize(s: SecretBuf&) {
    secure_zero(s.inl[..]);
    if s.dyn.len > 0 { secure_zero(s.dyn[..]); s.dyn.clear(); }
    s.is_dyn = false;
    s.len = 0;
}

// ---- `53A-SEC-CRYPTO` + `53C-HYDRO-SECRET-HARDEN`: Sealed Purpose-Tagged `KeyRing`, `GFE2` BLAKE3-SIV-ChaCha20 (CMT-4 + NMR + O(1) Probe) & Master-Key `pwhash` ----
// - `GFE2` wire format (74 B overhead, zero heap AAD concat):
//   `magic "GFE2"(4) || kid(u32 LE) || purpose(u8) || flags(u8) || nonce16(16) || siv_tag32(32) || probe16(16) || ct`
//   - CMT-4: commits to key, kid, purpose, 8B context, nonce16, aad, and plaintext.
//   - NMR: ChaCha20 nonce12 derived from `siv_tag32[0..12]` (safe even under catastrophic nonce reuse).
//   - O(1) Probe: `probe16 = BLAKE3_keyed(k_probe, "gfe2.prb\0" || hdr26 || siv_tag32)[0..16]` rejects forged
//     or wrong-key/wrong-purpose ciphertexts in ~60 ns regardless of ciphertext length.
// - Backward compatible: `envelope_open` seamlessly opens legacy `GFE1` envelopes when `purpose == KEY_ENVELOPE`.
const ENVELOPE_MAGIC:    const u8[:] = "GFE1";
const ENVELOPE_MAGIC_V2: const u8[:] = "GFE2";
const GFE2_HDR_BYTES:    i64 = 26; // 4 magic + 4 kid + 1 purpose + 1 flags + 16 nonce16
const GFE2_OVERHEAD:     i64 = 74; // 26 hdr + 32 siv_tag + 16 probe16
const KEYRING_MAX_KEYS:  i64 = 5;  // 1 active + up to 4 retired keys for zero-downtime rotation!

const KEY_ENVELOPE: u8 = 1;
const KEY_PWHASH:   u8 = 2;
const KEY_SESSION:  u8 = 3;

const PWHASH_AAD: const u8[:] = "gfork.pwhash.v1";

struct KeyRingEntry {
    kid:   u32    = 0,
    seq:   u64    = 0,
    valid: bool   = false,
    #secret key32: u8[32] = [0; 32],
}

sealed struct KeyRing {
    purpose:    u8               = KEY_ENVELOPE,
    context:    u8[8]            = ['g', 'f', 'o', 'r', 'k', 'e', 'n', 'v'],
    active_kid: u32              = 0,
    next_seq:   u64              = 1,
    count:      i64              = 0,
    keys:       KeyRingEntry[5]  = [KeyRingEntry {}; 5],
}

fn keyring_new(purpose: u8 = KEY_ENVELOPE, ctx: const u8[:] = "gforkenv") -> KeyRing {
    var kr = KeyRing {};
    for i in 0..8 { kr.context[i] = 0; }
    if purpose < KEY_ENVELOPE || purpose > KEY_SESSION || ctx.len > 8 {
        kr.purpose = 0; // Fail closed on invalid purpose or overlong context (prevents silent truncation collisions!).
        return kr;
    }
    kr.purpose = purpose;
    let src = if ctx.len > 0 { ctx } else { "gforkenv" };
    for i in 0..src.len { kr.context[i] = src[i]; }
    return kr;
}

pure fn keyring_purpose(kr: const KeyRing&) -> u8 = kr.purpose;
pure fn keyring_active_kid(kr: const KeyRing&) -> u32 = kr.active_kid;

fn keyring_add(kr: KeyRing&, kid: u32, key32: const u8[:], make_active: bool = true) -> bool {
    if kr.purpose < KEY_ENVELOPE || kr.purpose > KEY_SESSION || kid == 0 || key32.len != 32 { return false; }
    for i in 0..kr.count {
        if kr.keys[i].valid && kr.keys[i].kid == kid {
            kr.keys[i].key32[..].copy_from(key32);
            kr.keys[i].seq = kr.next_seq;
            kr.next_seq += 1;
            if make_active { kr.active_kid = kid; }
            return true;
        }
    }
    var slot = kr.count;
    if slot >= KEYRING_MAX_KEYS {
        // Evict genuinely oldest non-active retired key (minimum `seq`)!
        slot = -1;
        var min_seq: u64 = 18446744073709551615;
        for i in 0..KEYRING_MAX_KEYS {
            if kr.keys[i].kid != kr.active_kid && kr.keys[i].seq < min_seq {
                min_seq = kr.keys[i].seq;
                slot = i;
            }
        }
        if slot < 0 { return false; }
        secure_zero(kr.keys[slot].key32[..]);
    } else {
        kr.count += 1;
    }
    kr.keys[slot].kid = kid;
    kr.keys[slot].seq = kr.next_seq;
    kr.next_seq += 1;
    kr.keys[slot].valid = true;
    kr.keys[slot].key32[..].copy_from(key32);
    if make_active || kr.active_kid == 0 { kr.active_kid = kid; }
    return true;
}

fn keyring_zeroize(kr: KeyRing&) {
    for i in 0..KEYRING_MAX_KEYS {
        secure_zero(kr.keys[i].key32[..]);
        kr.keys[i].valid = false;
        kr.keys[i].kid = 0;
    }
    kr.active_kid = 0;
    kr.count = 0;
}

fn keyring_find_slot(kr: const KeyRing&, kid: u32) -> i64 {
    for i in 0..kr.count {
        if kr.keys[i].valid && kr.keys[i].kid == kid { return i; }
    }
    return -1;
}

fn keyring_derive_subkey(master32: const u8[:], kid: u32, salt16: const u8[:], subkey_out: u8[32]&) -> bool {
    var info: u8[24] = [0; 24];
    info[0] = 'g'; info[1] = 'f'; info[2] = 'e'; info[3] = '1';
    store_le32(info[..], 4, kid);
    info[8..24].copy_from(salt16);
    var dk: u8[>..] = [];
    defer secure_zero(dk[..]);
    if !crypto::hkdf_sha256(salt16, master32, info[..], 32, dk) || dk.len != 32 { return false; }
    subkey_out[..].copy_from(dk[..]);
    return true;
}

// Derives 96 bytes `(k_mac[32], k_enc[32], k_probe[32])` via single BLAKE3 keyed XOF bound to `(kid, purpose, ctx8, nonce16)`.
fn gfe2_derive_keys(master32: const u8[32]&, kid: u32, purpose: u8, ctx8: const u8[8]&, nonce16: const u8[:],
                    k_mac: u8[32]&, k_enc: u8[32]&, k_probe: u8[32]&) {
    var msg: u8[38] = [0; 38];
    msg[0] = 'g'; msg[1] = 'f'; msg[2] = 'e'; msg[3] = '2';
    msg[4] = '.'; msg[5] = 'k'; msg[6] = 'd'; msg[7] = 'f'; msg[8] = 0;
    store_le32(msg[..], 9, kid);
    msg[13] = purpose;
    msg[14..22].copy_from(ctx8[..]);
    msg[22..38].copy_from(nonce16[0..16]);
    var kdf96: u8[96] = [0; 96];
    blake3::keyed_xof(master32, msg[..], kdf96[..]);
    k_mac[..].copy_from(kdf96[0..32]);
    k_enc[..].copy_from(kdf96[32..64]);
    k_probe[..].copy_from(kdf96[64..96]);
    secure_zero(kdf96[..]);
    secure_zero(msg[..]);
}

// Computes 32B CMT-4 SIV tag committing to `(k_mac, hdr26, len(aad), aad, len(plain), plain)` with 0 heap allocs.
fn gfe2_compute_siv(k_mac: const u8[32]&, hdr26: const u8[:], aad: const u8[:], plain: const u8[:], tag_out: u8[32]&) {
    var h = blake3::Hasher {};
    defer blake3::hasher_zeroize(h);
    blake3::init_keyed(h, k_mac);
    blake3::update(h, "gfe2.siv\0");
    blake3::update(h, hdr26[0..GFE2_HDR_BYTES]);
    var len_buf: u8[8] = [0; 8];
    store_le64(len_buf[..], 0, aad.len as! u64);
    blake3::update(h, len_buf[..]);
    if aad.len > 0 { blake3::update(h, aad); }
    store_le64(len_buf[..], 0, plain.len as! u64);
    blake3::update(h, len_buf[..]);
    if plain.len > 0 { blake3::update(h, plain); }
    blake3::finalize(h, tag_out);
}

// Computes O(1) 16B pre-decryption probe over fixed 58B `(hdr26 || siv_tag32)`.
fn gfe2_compute_probe(k_probe: const u8[32]&, hdr26: const u8[:], siv_tag32: const u8[:], probe_out: u8[16]&) {
    var msg: u8[67] = [0; 67];
    defer secure_zero(msg[..]);
    msg[0] = 'g'; msg[1] = 'f'; msg[2] = 'e'; msg[3] = '2';
    msg[4] = '.'; msg[5] = 'p'; msg[6] = 'r'; msg[7] = 'b'; msg[8] = 0;
    msg[9..35].copy_from(hdr26[0..GFE2_HDR_BYTES]);
    msg[35..67].copy_from(siv_tag32[0..32]);
    var full = blake3::keyed_hash(k_probe, msg[..]);
    defer secure_zero(full[..]);
    probe_out[..].copy_from(full[0..16]);
}

fn gfe2_seal_for_purpose(kr: const KeyRing&, expected_purpose: u8, nonce16: const u8[:],
                         aad: const u8[:], plain: const u8[:], out: u8[>..]&) -> bool {
    if kr.purpose != expected_purpose || nonce16.len != 16 || plain.len > crypto::CHACHA20_MAX_LEN { return false; }
    let slot = keyring_find_slot(kr, kr.active_kid);
    if slot < 0 { return false; }

    var k_mac: u8[32] = [0; 32];
    var k_enc: u8[32] = [0; 32];
    var k_probe: u8[32] = [0; 32];
    defer { secure_zero(k_mac[..]); secure_zero(k_enc[..]); secure_zero(k_probe[..]); }
    gfe2_derive_keys(kr.keys[slot].key32, kr.active_kid, kr.purpose, kr.context, nonce16, k_mac, k_enc, k_probe);

    var hdr: u8[26] = [0; 26];
    hdr[0] = 'G'; hdr[1] = 'F'; hdr[2] = 'E'; hdr[3] = '2';
    store_le32(hdr[..], 4, kr.active_kid);
    hdr[8] = kr.purpose;
    hdr[9] = 0;
    hdr[10..26].copy_from(nonce16[0..16]);

    var siv_tag: u8[32] = [0; 32];
    var probe16: u8[16] = [0; 16];
    defer { secure_zero(siv_tag[..]); secure_zero(probe16[..]); }
    gfe2_compute_siv(k_mac, hdr[..], aad, plain, siv_tag);
    gfe2_compute_probe(k_probe, hdr[..], siv_tag[..], probe16);

    let start = out.len;
    out.resize(start + GFE2_OVERHEAD + plain.len, 0);
    out[start..start + GFE2_HDR_BYTES].copy_from(hdr[..]);
    out[start + GFE2_HDR_BYTES..start + GFE2_HDR_BYTES + 32].copy_from(siv_tag[..]);
    out[start + GFE2_HDR_BYTES + 32..start + GFE2_OVERHEAD].copy_from(probe16[..]);
    if plain.len > 0 {
        crypto::chacha20_xor(k_enc[..], 1, siv_tag[0..12], plain, out[start + GFE2_OVERHEAD..start + GFE2_OVERHEAD + plain.len]);
    }
    return true;
}

fn gfe2_probe_for_purpose(kr: const KeyRing&, expected_purpose: u8, env_bytes: const u8[:]) -> u32, bool {
    if kr.purpose != expected_purpose || env_bytes.len < GFE2_OVERHEAD { return 0, false; }
    if env_bytes[0..4] != ENVELOPE_MAGIC_V2 { return 0, false; }
    if env_bytes[8] != expected_purpose || env_bytes[9] != 0 { return 0, false; }
    let kid = load_le32(env_bytes, 4) as! u32;
    let slot = keyring_find_slot(kr, kid);
    if slot < 0 { return 0, false; }

    var k_mac: u8[32] = [0; 32];
    var k_enc: u8[32] = [0; 32];
    var k_probe: u8[32] = [0; 32];
    defer { secure_zero(k_mac[..]); secure_zero(k_enc[..]); secure_zero(k_probe[..]); }
    gfe2_derive_keys(kr.keys[slot].key32, kid, kr.purpose, kr.context, env_bytes[10..26], k_mac, k_enc, k_probe);

    var expected_probe: u8[16] = [0; 16];
    defer secure_zero(expected_probe[..]);
    gfe2_compute_probe(k_probe, env_bytes[0..GFE2_HDR_BYTES], env_bytes[GFE2_HDR_BYTES..GFE2_HDR_BYTES + 32], expected_probe);
    if !crypto::ct_eq(expected_probe[..], env_bytes[GFE2_HDR_BYTES + 32..GFE2_OVERHEAD]) {
        return 0, false;
    }
    return kid, true;
}

fn gfe2_open_for_purpose(kr: const KeyRing&, expected_purpose: u8, aad: const u8[:],
                         env_bytes: const u8[:], out: u8[>..]&) -> u32, bool {
    if kr.purpose != expected_purpose || env_bytes.len < GFE2_OVERHEAD { return 0, false; }
    if env_bytes[0..4] != ENVELOPE_MAGIC_V2 { return 0, false; }
    if env_bytes[8] != expected_purpose || env_bytes[9] != 0 { return 0, false; }
    let kid = load_le32(env_bytes, 4) as! u32;
    let slot = keyring_find_slot(kr, kid);
    if slot < 0 { return 0, false; }

    var k_mac: u8[32] = [0; 32];
    var k_enc: u8[32] = [0; 32];
    var k_probe: u8[32] = [0; 32];
    defer { secure_zero(k_mac[..]); secure_zero(k_enc[..]); secure_zero(k_probe[..]); }
    gfe2_derive_keys(kr.keys[slot].key32, kid, kr.purpose, kr.context, env_bytes[10..26], k_mac, k_enc, k_probe);

    // O(1) ~60 ns pre-decryption probe rejects forged/wrong-key headers before decrypting multi-MiB payloads!
    let siv_in = env_bytes[GFE2_HDR_BYTES..GFE2_HDR_BYTES + 32];
    var expected_probe: u8[16] = [0; 16];
    defer secure_zero(expected_probe[..]);
    gfe2_compute_probe(k_probe, env_bytes[0..GFE2_HDR_BYTES], siv_in, expected_probe);
    if !crypto::ct_eq(expected_probe[..], env_bytes[GFE2_HDR_BYTES + 32..GFE2_OVERHEAD]) {
        return 0, false;
    }

    let ct = env_bytes[GFE2_OVERHEAD..];
    if ct.len > crypto::CHACHA20_MAX_LEN { return 0, false; }
    let start = out.len;
    out.resize(start + ct.len, 0);
    if ct.len > 0 {
        crypto::chacha20_xor(k_enc[..], 1, siv_in[0..12], ct, out[start..start + ct.len]);
    }
    var siv_calc: u8[32] = [0; 32];
    defer secure_zero(siv_calc[..]);
    gfe2_compute_siv(k_mac, env_bytes[0..GFE2_HDR_BYTES], aad, out[start..start + ct.len], siv_calc);
    if !crypto::ct_eq(siv_calc[..], siv_in) {
        if ct.len > 0 { secure_zero(out[start..start + ct.len]); }
        out.resize(start, 0);
        return 0, false;
    }
    return kid, true;
}

// 95% default: seals `plain` + `aad` under `kr.active_kid` (`KEY_ENVELOPE`) with GFE2 BLAKE3-SIV-ChaCha20 & CSPRNG nonce16.
fn envelope_seal(kr: const KeyRing&, aad: const u8[:], plain: const u8[:], out: u8[>..]&) -> bool {
    if kr.purpose != KEY_ENVELOPE { return false; }
    var nonce16: u8[16] = [0; 16];
    defer secure_zero(nonce16[..]);
    if !random_bytes(nonce16[..]) { return false; }
    return gfe2_seal_for_purpose(kr, KEY_ENVELOPE, nonce16[..], aad, plain, out);
}

// 5% explicit unblock: deterministic SIV seal with caller-supplied `nonce16` (safe against nonce reuse by SIV construction).
fn envelope_seal_nonce16(kr: const KeyRing&, nonce16: const u8[:], aad: const u8[:], plain: const u8[:], out: u8[>..]&) -> bool {
    return gfe2_seal_for_purpose(kr, KEY_ENVELOPE, nonce16, aad, plain, out);
}

// O(1) ~60 ns pre-decryption probe over `GFE2` header + tag (rejects wrong key/purpose/context/forged prefix without decrypting).
fn envelope_probe(kr: const KeyRing&, env_bytes: const u8[:]) -> u32, bool {
    return gfe2_probe_for_purpose(kr, KEY_ENVELOPE, env_bytes);
}

// Opens a `GFE2` (or legacy `GFE1`) envelope using active OR any retired `kid` in `kr` (`KEY_ENVELOPE`).
fn envelope_open(kr: const KeyRing&, aad: const u8[:], env_bytes: const u8[:], out: u8[>..]&) -> u32, bool {
    if kr.purpose != KEY_ENVELOPE || env_bytes.len < 4 { return 0, false; }
    if env_bytes[0..4] == ENVELOPE_MAGIC_V2 {
        return gfe2_open_for_purpose(kr, KEY_ENVELOPE, aad, env_bytes, out);
    }
    // Legacy `GFE1` read-only backward compatibility.
    if env_bytes.len < 52 || env_bytes[0..4] != ENVELOPE_MAGIC { return 0, false; }
    let kid = load_le32(env_bytes, 4) as! u32;
    let slot = keyring_find_slot(kr, kid);
    if slot < 0 { return 0, false; }
    let salt16 = env_bytes[8..24];
    let nonce12 = env_bytes[24..36];
    var subkey: u8[32] = [0; 32];
    defer secure_zero(subkey[..]);
    if !keyring_derive_subkey(kr.keys[slot].key32[..], kid, salt16, subkey) { return 0, false; }
    var full_aad: u8[>..] = [];
    full_aad.append(env_bytes[0..36]);
    full_aad.append(aad);
    if !crypto::chacha20_poly1305_open(subkey[..], nonce12, full_aad[..], env_bytes[36..], out) {
        return 0, false;
    }
    return kid, true;
}

// ---- Master-Key-Encrypted Rotatable Password Hashing (`KEY_PWHASH`, libhydrogen2 pattern) ----
// Stored password records are `GFE2`-encrypted PBKDF2-HMAC-SHA256 PHC strings under a `KEY_PWHASH` `KeyRing`:
// - Offline database dump cannot be cracked without the server master key.
// - `pwhash_reencrypt` rotates stored records to `kr.active_kid` offline without knowing user plaintext passwords.
fn pwhash_create(kr: const KeyRing&, password: const u8[:], out: u8[>..]&, rounds: i64 = 100000) -> bool {
    if kr.purpose != KEY_PWHASH || rounds < 100000 || rounds > 5000000 { return false; }
    if keyring_find_slot(kr, kr.active_kid) < 0 { return false; }
    var salt16: u8[16] = [0; 16];
    var nonce16: u8[16] = [0; 16];
    defer { secure_zero(salt16[..]); secure_zero(nonce16[..]); }
    if !random_bytes(salt16[..]) || !random_bytes(nonce16[..]) { return false; }
    var phc: u8[>..] = [];
    defer secure_zero(phc[..]);
    if !crypto::password_hash_pbkdf2(password, salt16[..], rounds, phc) { return false; }
    return gfe2_seal_for_purpose(kr, KEY_PWHASH, nonce16[..], PWHASH_AAD, phc[..], out);
}

fn pwhash_verify(kr: const KeyRing&, password: const u8[:], stored: const u8[:]) -> u32, bool {
    if kr.purpose != KEY_PWHASH { return 0, false; }
    var phc: u8[>..] = [];
    defer secure_zero(phc[..]);
    let kid, ok_open = gfe2_open_for_purpose(kr, KEY_PWHASH, PWHASH_AAD, stored, phc);
    if !ok_open { return 0, false; }
    if !crypto::password_verify_pbkdf2(password, phc[..]) { return 0, false; }
    return kid, true;
}

fn pwhash_reencrypt(kr: const KeyRing&, stored: const u8[:], out: u8[>..]&) -> bool {
    if kr.purpose != KEY_PWHASH { return false; }
    var phc: u8[>..] = [];
    defer secure_zero(phc[..]);
    let _, ok_open = gfe2_open_for_purpose(kr, KEY_PWHASH, PWHASH_AAD, stored, phc);
    if !ok_open { return false; }
    var nonce16: u8[16] = [0; 16];
    defer secure_zero(nonce16[..]);
    if !random_bytes(nonce16[..]) { return false; }
    return gfe2_seal_for_purpose(kr, KEY_PWHASH, nonce16[..], PWHASH_AAD, phc[..], out);
}

// ---- Track 39B-F*: HACL*-Style Opaque Constant-Time Scalar (`#secret sealed struct SecretU64`) ----
// One canonical mask-returning opaque scalar backed by compiler-owned `gs_ct_barrier_u64`:
// - Blocks `lut[secret]` indexing, `secret / d` division, and raw `<`/`>` branches at typecheck.
// - Transitively blocked from `print`/`format`/`str`/`json`/`log`/`wasm_safe` via `#secret`.
// - Every comparison returns a full-width barrier-hardened `u64` mask (`0` or `0xFFFFFFFFFFFFFFFF`),
//   with zero `bool` operations before the asm barrier (passes `goose asm --ct=strict`!).
pure extern fn ct_detail::barrier_u64(x: u64) -> u64 = "gs_ct_barrier_u64";
extern fn ct_detail::zero_u64(p: u64&) = "gs_ct_zero_u64";

#secret
sealed struct SecretU64 {
    val: u64 = 0,
}

pure fn u64_wrap(x: u64) -> SecretU64 {
    return SecretU64 { val: ct_detail::barrier_u64(x) };
}

// Narrow explicit escape hatch for serializing or releasing a declassified scalar.
pure fn u64_expose(s: SecretU64) -> u64 { return s.val; }

// Explicit audited declassification boundary (`CP-029`, tracked by `query effects --assumptions`).
pure fn declassify<T>(x: T) -> T { return x; }

@constant_time("strict")
pure abortfree fn u64_nz_mask(x: u64) -> u64 {
    let v = ct_detail::barrier_u64(x);
    let nz = (v | (0 - v)) >> 63;
    return 0 - ct_detail::barrier_u64(nz);
}

@constant_time("strict")
pure abortfree fn u64_eq_mask(a: SecretU64, b: SecretU64) -> u64 {
    return ~u64_nz_mask(a.val ^ b.val);
}

@constant_time("strict")
pure abortfree fn u64_ne_mask(a: SecretU64, b: SecretU64) -> u64 {
    return u64_nz_mask(a.val ^ b.val);
}

// Exact branchless borrow-bit unsigned `<` mask (`0` or `~0`) over all 2^128 u64 pairs (HACL*/BearSSL).
@constant_time("strict")
pure abortfree fn u64_lt_raw_mask(a: u64, b: u64) -> u64 {
    let va = ct_detail::barrier_u64(a);
    let vb = ct_detail::barrier_u64(b);
    let d = va - vb;
    let borrow = ((va ^ ((va ^ vb) | (d ^ vb))) >> 63) & 1;
    return 0 - ct_detail::barrier_u64(borrow);
}

@constant_time("strict")
pure abortfree fn u64_lt_mask(a: SecretU64, b: SecretU64) -> u64 { return u64_lt_raw_mask(a.val, b.val); }

@constant_time("strict")
pure abortfree fn u64_gt_mask(a: SecretU64, b: SecretU64) -> u64 { return u64_lt_raw_mask(b.val, a.val); }

@constant_time("strict")
pure abortfree fn u64_le_mask(a: SecretU64, b: SecretU64) -> u64 { return ~u64_lt_raw_mask(b.val, a.val); }

@constant_time("strict")
pure abortfree fn u64_ge_mask(a: SecretU64, b: SecretU64) -> u64 { return ~u64_lt_raw_mask(a.val, b.val); }

@constant_time("strict")
pure abortfree fn u64_select(mask: u64, a: SecretU64, b: SecretU64) -> SecretU64 {
    let m = ct_detail::barrier_u64(mask);
    return SecretU64 { val: ((a.val ^ b.val) & m) ^ b.val };
}

@constant_time("strict")
abortfree fn u64_cswap(mask: u64, a: SecretU64&, b: SecretU64&) {
    let m = ct_detail::barrier_u64(mask);
    let diff = (a.val ^ b.val) & m;
    a.val ^= diff;
    b.val ^= diff;
}

@constant_time("strict")
pure abortfree fn u64_add(a: SecretU64, b: SecretU64) -> SecretU64 { return SecretU64 { val: a.val + b.val }; }

@constant_time("strict")
pure abortfree fn u64_sub(a: SecretU64, b: SecretU64) -> SecretU64 { return SecretU64 { val: a.val - b.val }; }

@constant_time("strict")
pure abortfree fn u64_xor(a: SecretU64, b: SecretU64) -> SecretU64 { return SecretU64 { val: a.val ^ b.val }; }

@constant_time("strict")
pure abortfree fn u64_and(a: SecretU64, b: SecretU64) -> SecretU64 { return SecretU64 { val: a.val & b.val }; }

@constant_time("strict")
pure abortfree fn u64_or(a: SecretU64, b: SecretU64) -> SecretU64 { return SecretU64 { val: a.val | b.val }; }

@constant_time("strict")
abortfree fn u64_zeroize(s: SecretU64&) {
    ct_detail::zero_u64(s.val);
}

// ---- SSRF & DNS-Rebinding Guard (`SafeExternalUrl`) ----

pure fn is_public_ipv4(a: u8, b: u8, c: u8, d: u8) -> bool {
    let _ = d;
    if a == 0 { return false; }                                // 0.0.0.0/8 ("this" network)
    if a == 10 { return false; }                               // 10.0.0.0/8 (RFC 1918)
    if a == 100 && b >= 64 && b <= 127 { return false; }       // 100.64.0.0/10 (CGNAT RFC 6598)
    if a == 127 { return false; }                              // 127.0.0.0/8 (loopback)
    if a == 169 && b == 254 { return false; }                  // 169.254.0.0/16 (link-local / cloud IMDS)
    if a == 172 && b >= 16 && b <= 31 { return false; }        // 172.16.0.0/12 (RFC 1918)
    if a == 192 && b == 0 && (c == 0 || c == 2) { return false; } // 192.0.0.0/24 & 192.0.2.0/24 (TEST-NET-1)
    if a == 192 && b == 88 && c == 99 { return false; }        // 192.88.99.0/24 (6to4 relay)
    if a == 192 && b == 168 { return false; }                  // 192.168.0.0/16 (RFC 1918)
    if a == 198 && (b == 18 || b == 19) { return false; }      // 198.18.0.0/15 (benchmark)
    if a == 198 && b == 51 && c == 100 { return false; }       // 198.51.100.0/24 (TEST-NET-2)
    if a == 203 && b == 0 && c == 113 { return false; }        // 203.0.113.0/24 (TEST-NET-3)
    if a >= 224 { return false; }                              // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
    return true;
}

// Fail-closed IPv6 public check: allows IPv4-mapped public IPv4 (`::ffff:a.b.c.d`) and
// Global Unicast `2000::/3` excluding documentation/Teredo/benchmark/ORCHID/6to4 ranges.
// Rejects `::`, `::1`, `::/96` (IPv4-compatible), `::ffff:0:0:0/96`, `64:ff9b::/96` (NAT64),
// `100::/64`, `fc00::/7` (ULA), `fe80::/10`, `fec0::/10`, `ff00::/8`, etc.
pure fn is_public_ipv6(addr: const u8[16]&) -> bool {
    var v4_mapped = true;
    for i in 0..10 { if addr[i] != 0 { v4_mapped = false; break; } }
    if v4_mapped && addr[10] == 0xff && addr[11] == 0xff {
        return is_public_ipv4(addr[12], addr[13], addr[14], addr[15]);
    }
    // Strict Global Unicast allowlist: 2000::/3 (`0x20..0x3f`).
    if (addr[0] & 0xe0) != 0x20 { return false; }
    // Block 6to4 (`2002::/16`) which embeds arbitrary IPv4 in bytes 2..6.
    if addr[0] == 0x20 && addr[1] == 0x02 { return false; }
    // Block special-purpose `2001::` sub-allocations (Teredo, BMWG, ORCHID, ORCHIDv2, DOC).
    if addr[0] == 0x20 && addr[1] == 0x01 {
        if addr[2] == 0x00 && addr[3] == 0x00 { return false; } // 2001::/32 (Teredo)
        if addr[2] == 0x00 && addr[3] == 0x02 && addr[4] == 0x00 && addr[5] == 0x00 { return false; } // 2001:2::/48
        if addr[2] == 0x00 && ((addr[3] & 0xf0) == 0x10 || (addr[3] & 0xf0) == 0x20) { return false; } // ORCHID
        if addr[2] == 0x0d && addr[3] == 0xb8 { return false; } // 2001:db8::/32 (documentation)
    }
    return true;
}

pure fn parse_ipv4(s: const u8[:]) -> u8[4], bool {
    var out: u8[4] = [0; 4];
    var part: i64 = 0;
    var i: i64 = 0;
    while i < s.len && part < 4 {
        if s[i] < '0' || s[i] > '9' { return out, false; }
        var v: i64 = 0;
        var digs: i64 = 0;
        while i < s.len && s[i] >= '0' && s[i] <= '9' {
            v = v * 10 + (s[i] - '0');
            if v > 255 { return out, false; }
            digs += 1;
            i += 1;
        }
        if digs == 0 || (digs > 1 && s[i - digs] == '0') { return out, false; } // reject octal ambiguity
        out[part] = v as! u8;
        part += 1;
        if part < 4 {
            if i >= s.len || s[i] != '.' { return out, false; }
            i += 1;
        }
    }
    return out, part == 4 && i == s.len;
}

pure fn hex_val(c: u8) -> i64 { ascii::hex_value(c) }

// Parses standard IPv6 text (supporting `::` compression and trailing IPv4-mapped `::ffff:a.b.c.d`).
pure fn parse_ipv6(raw: const u8[:]) -> u8[16], bool {
    var out: u8[16] = [0; 16];
    let s = if raw.len >= 2 && raw[0] == '[' && raw[raw.len - 1] == ']' {
        raw[1..raw.len - 1]
    } else {
        raw
    };
    if s.len < 2 || s.len > 45 { return out, false; }
    var groups: u16[8] = [0; 8];
    var n_left: i64 = 0;
    var n_right: i64 = 0;
    var right: u16[8] = [0; 8];
    var seen_dc = false;
    var i: i64 = 0;
    if s[0] == ':' {
        if s.len < 2 || s[1] != ':' { return out, false; }
        seen_dc = true;
        i = 2;
    }
    while i < s.len {
        var has_dot = false;
        var has_col = false;
        for k in i..s.len {
            if s[k] == '.' { has_dot = true; break; }
            if s[k] == ':' { has_col = true; break; }
        }
        if has_dot && !has_col {
            let v4, ok4 = parse_ipv4(s[i..]);
            if !ok4 { return out, false; }
            let hi = ((v4[0] as u16) << 8) | v4[1];
            let lo = ((v4[2] as u16) << 8) | v4[3];
            if seen_dc {
                if n_left + n_right + 2 > 8 { return out, false; }
                right[n_right] = hi; n_right += 1;
                right[n_right] = lo; n_right += 1;
            } else {
                if n_left + 2 != 8 { return out, false; }
                groups[n_left] = hi; n_left += 1;
                groups[n_left] = lo; n_left += 1;
            }
            i = s.len;
            break;
        }
        var val: i64 = 0;
        var digs: i64 = 0;
        while i < s.len && s[i] != ':' {
            let hv = hex_val(s[i]);
            if hv < 0 || digs >= 4 { return out, false; }
            val = (val << 4) | hv;
            digs += 1;
            i += 1;
        }
        if digs == 0 { return out, false; }
        if seen_dc {
            if n_left + n_right >= 7 { return out, false; }
            right[n_right] = val as! u16;
            n_right += 1;
        } else {
            if n_left >= 8 { return out, false; }
            groups[n_left] = val as! u16;
            n_left += 1;
        }
        if i < s.len {
            if s[i] != ':' { return out, false; }
            i += 1;
            if i < s.len && s[i] == ':' {
                if seen_dc { return out, false; }
                seen_dc = true;
                i += 1;
            } else if i == s.len {
                return out, false;
            }
        }
    }
    if !seen_dc && n_left != 8 { return out, false; }
    if seen_dc && n_left + n_right > 7 { return out, false; }
    var full: u16[8] = [0; 8];
    for k in 0..n_left { full[k] = groups[k]; }
    let rbase = 8 - n_right;
    for k in 0..n_right { full[rbase + k] = right[k]; }
    for k in 0..8 {
        out[k * 2] = ((full[k] >> 8) & 0xff) as! u8;
        out[k * 2 + 1] = (full[k] & 0xff) as! u8;
    }
    return out, true;
}

// Validates a resolved IP literal (IPv4 or IPv6) right before `connect()`, defeating DNS rebinding.
pure fn validate_resolved_ip(ip_text: const u8[:]) -> bool {
    let v4, ok4 = parse_ipv4(ip_text);
    if ok4 { return is_public_ipv4(v4[0], v4[1], v4[2], v4[3]); }
    let v6, ok6 = parse_ipv6(ip_text);
    if ok6 { return is_public_ipv6(v6); }
    return false;
}

pure fn ascii_lower_eq(a: const u8[:], b_lower: const u8[:]) -> bool {
    if a.len != b_lower.len { return false; }
    for i in 0..a.len {
        var c = a[i];
        if c >= 'A' && c <= 'Z' { c += 32; }
        if c != b_lower[i] { return false; }
    }
    return true;
}

pure fn ends_with_ci(a: const u8[:], suffix_lower: const u8[:]) -> bool {
    if a.len < suffix_lower.len { return false; }
    return ascii_lower_eq(a[a.len - suffix_lower.len..], suffix_lower);
}

pure fn parse_port(s: const u8[:]) -> u16, bool {
    if s.len == 0 || s.len > 5 || s[0] == '0' { return 0, false; }
    var v: i64 = 0;
    for c in s {
        if c < '0' || c > '9' { return 0, false; }
        v = v * 10 + (c - '0');
        if v > 65535 { return 0, false; }
    }
    return v as! u16, v >= 1;
}

pure fn is_valid_public_dns_host(h: const u8[:]) -> bool {
    if h.len == 0 || h.len > 253 { return false; }
    var labels: i64 = 0;
    var start: i64 = 0;
    var i: i64 = 0;
    while i <= h.len {
        if i == h.len || h[i] == '.' {
            let llen = i - start;
            if llen < 1 || llen > 63 { return false; }
            if h[start] == '-' || h[i - 1] == '-' { return false; }
            for k in start..i {
                let c = h[k];
                let ok_c = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                           (c >= '0' && c <= '9') || c == '-';
                if !ok_c { return false; }
            }
            if i == h.len {
                // RFC 3696 TLD: must be >= 2 chars and either all ASCII letters or `xn--` punycode.
                if llen < 2 { return false; }
                let is_puny = llen >= 4 && ascii_lower_eq(h[start..start + 4], "xn--");
                if !is_puny {
                    for k in start..i {
                        let c = h[k];
                        if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) { return false; }
                    }
                }
            }
            labels += 1;
            start = i + 1;
        }
        i += 1;
    }
    return labels >= 2;
}

sealed struct SafeExternalUrl {
    host_start: i32     = 0,
    host_end:   i32     = 0,
    path_start: i32     = 0,
    port:       u16     = 443,
    raw:        u8[>..] = [],
}

// Parses and validates an external HTTPS URL, blocking non-HTTPS schemes, credentials (`@`),
// control characters, invalid DNS/port syntax, localhost/internal suffixes, and non-public IPs.
fn parse_safe_external_url(raw: const u8[:]) -> SafeExternalUrl, bool {
    if raw.len < 9 || raw.len > 4096 { return SafeExternalUrl {}, false; }
    if !ascii_lower_eq(raw[..8], "https://") { return SafeExternalUrl {}, false; }
    for c in raw {
        if c <= 0x20 || c >= 0x7f { return SafeExternalUrl {}, false; }
    }
    var p: i64 = 8;
    while p < raw.len && raw[p] != '/' && raw[p] != '?' && raw[p] != '#' {
        if raw[p] == '@' || raw[p] == '\\' { return SafeExternalUrl {}, false; }
        p += 1;
    }
    let auth = raw[8..p];
    if auth.len == 0 { return SafeExternalUrl {}, false; }

    var host_len: i64 = auth.len;
    var port: u16 = 443;
    if auth[0] == '[' {
        let rb = find_byte(auth, ']');
        if rb < 2 { return SafeExternalUrl {}, false; }
        host_len = rb + 1;
        if rb + 1 < auth.len {
            if auth[rb + 1] != ':' { return SafeExternalUrl {}, false; }
            let pv, pok = parse_port(auth[rb + 2..]);
            if !pok { return SafeExternalUrl {}, false; }
            port = pv;
        }
    } else {
        let col = find_byte(auth, ':');
        if col >= 0 {
            host_len = col;
            let pv, pok = parse_port(auth[col + 1..]);
            if !pok { return SafeExternalUrl {}, false; }
            port = pv;
        }
    }
    let host_slice = raw[8..8 + host_len];
    if host_slice.len == 0 || host_slice.len > 253 { return SafeExternalUrl {}, false; }

    let hcheck = if host_slice[host_slice.len - 1] == '.' {
        host_slice[..host_slice.len - 1]
    } else {
        host_slice
    };
    if hcheck.len == 0 { return SafeExternalUrl {}, false; }

    if ascii_lower_eq(hcheck, "localhost") ||
       ends_with_ci(hcheck, ".localhost") ||
       ends_with_ci(hcheck, ".local") ||
       ends_with_ci(hcheck, ".internal") ||
       ends_with_ci(hcheck, ".localdomain") ||
       ends_with_ci(hcheck, ".home.arpa") {
        return SafeExternalUrl {}, false;
    }
    let v4, ok4 = parse_ipv4(host_slice);
    if ok4 {
        if !is_public_ipv4(v4[0], v4[1], v4[2], v4[3]) { return SafeExternalUrl {}, false; }
    } else if host_slice[0] == '[' {
        let v6, ok6 = parse_ipv6(host_slice);
        if !ok6 || !is_public_ipv6(v6) { return SafeExternalUrl {}, false; }
    } else {
        if !is_valid_public_dns_host(hcheck) { return SafeExternalUrl {}, false; }
    }

    var r_buf: u8[>..] = [];
    r_buf.append(raw);
    let ps = if p < raw.len { p } else { raw.len };
    if p >= raw.len { r_buf.push('/'); }
    return SafeExternalUrl {
        host_start: 8,
        host_end:   (8 + host_len) as! i32,
        path_start: ps as! i32,
        port:       port,
        raw:        r_buf,
    }, true;
}

pure fn url_raw(u: const SafeExternalUrl&) -> const u8[:] { u.raw[..] }
pure fn url_host(u: const SafeExternalUrl&) -> const u8[:] { u.raw[(u.host_start as i64)..(u.host_end as i64)] }
pure fn url_path(u: const SafeExternalUrl&) -> const u8[:] { u.raw[(u.path_start as i64)..] }
pure fn url_port(u: const SafeExternalUrl&) -> u16 { u.port }

// ---- `53C-SEC-VERIFY`: Zero-Alloc Secret-Leak Scanner & Forbidden-Filename Guard ----
// Supersedes ad-hoc secret regex tools: 0 heap allocations, SWAR/prefix/PEM/URL-cred matchers +
// assignment-scoped Shannon entropy (H0 >= 4.2 bits/byte) with placeholder/fixture allowlist +
// line-level `gfork:allow-secret` suppression. Powers `gfork_tla` pre-push hygiene, `sdlc_verify`,
// and `goose_wright` output scrubbing.

struct LeakMatch {
    found:    bool        = false,
    start:    i64         = 0,
    end:      i64         = 0,
    rule_id:  i64         = 0,
    rule_tag: const u8[:] = "",
}

const LEAK_AWS_KEY:      i64 = 1;
const LEAK_GITHUB_TOK:   i64 = 2;
const LEAK_GITLAB_TOK:   i64 = 3;
const LEAK_API_SECRET:   i64 = 4;
const LEAK_SLACK_TOK:    i64 = 5;
const LEAK_GOOGLE_KEY:   i64 = 6;
const LEAK_PRIVATE_PEM:  i64 = 7;
const LEAK_URL_CREDS:    i64 = 8;
const LEAK_HIGH_ENTROPY: i64 = 9;

pure fn leak_is_word(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_';
}

pure fn leak_is_tok_char(c: u8) -> bool {
    return leak_is_word(c) || c == '-' || c == '.' || c == '+' || c == '/' || c == '=';
}

pure fn leak_is_upper_alnum(c: u8) -> bool {
    return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

pure fn leak_contains_ci(hay: const u8[:], needle_lower: const u8[:]) -> bool {
    if needle_lower.len == 0 || hay.len < needle_lower.len { return false; }
    let lim = hay.len - needle_lower.len;
    for i in 0..lim + 1 {
        if ascii_lower_eq(hay[i..i + needle_lower.len], needle_lower) { return true; }
    }
    return false;
}

pure fn leak_starts_with_ci(s: const u8[:], prefix_lower: const u8[:]) -> bool {
    if s.len < prefix_lower.len { return false; }
    return ascii_lower_eq(s[..prefix_lower.len], prefix_lower);
}

pure fn leak_is_placeholder(val: const u8[:]) -> bool {
    if val.len == 0 { return true; }
    if leak_contains_ci(val, "example") || leak_contains_ci(val, "placeholder") ||
       leak_contains_ci(val, "changeme") || leak_contains_ci(val, "dummy") ||
       leak_contains_ci(val, "sample") || leak_contains_ci(val, "your_") ||
       leak_contains_ci(val, "replace_me") || leak_contains_ci(val, "fake_") ||
       leak_contains_ci(val, "test_key") || leak_contains_ci(val, "test_secret") ||
       leak_contains_ci(val, "deadbeef") || leak_contains_ci(val, "00000000") ||
       leak_contains_ci(val, "xxxxxxxx") || leak_contains_ci(val, "********") {
        return true;
    }
    var has_dollar_brace = false;
    var k: i64 = 0;
    while k + 1 < val.len {
        if val[k] == '$' && val[k + 1] == '{' { has_dollar_brace = true; break; }
        k += 1;
    }
    if has_dollar_brace || find_bytes(val, "{{") >= 0 ||
       find_bytes(val, "<your") >= 0 || find_bytes(val, "env(") >= 0 ||
       find_bytes(val, "getenv(") >= 0 {
        return true;
    }
    return false;
}

pure fn leak_shannon_entropy(s: const u8[:]) -> f64 {
    if s.len <= 1 { return 0.0; }
    var freq: i32[256] = [0; 256];
    for c in s { freq[c as i64] += 1; }
    let inv_n = 1.0 / (s.len as f64);
    var h: f64 = 0.0;
    for i in 0..256 {
        let cnt = freq[i];
        if cnt > 0 {
            let p = cnt * inv_n;
            h -= p * log(p) * 1.4426950408889634;
        }
    }
    return h;
}

pure fn leak_lhs_is_secret_name(lhs: const u8[:]) -> bool {
    return leak_contains_ci(lhs, "secret") || leak_contains_ci(lhs, "token") ||
           leak_contains_ci(lhs, "apikey") || leak_contains_ci(lhs, "api_key") ||
           leak_contains_ci(lhs, "api-key") || leak_contains_ci(lhs, "passwd") ||
           leak_contains_ci(lhs, "password") || leak_contains_ci(lhs, "private_key") ||
           leak_contains_ci(lhs, "priv_key") || leak_contains_ci(lhs, "access_key") ||
           leak_contains_ci(lhs, "auth_key") || leak_contains_ci(lhs, "signing_key") ||
           leak_contains_ci(lhs, "master_key") || leak_contains_ci(lhs, "bearer");
}

// Rejects forbidden credential/key filenames (case-insensitive, supports `/` and `\`).
pure fn is_forbidden_secret_filename(path_s: const u8[:]) -> bool {
    if path_s.len == 0 { return false; }
    var base_start: i64 = 0;
    for i in 0..path_s.len {
        if path_s[i] == '/' || path_s[i] == '\\' { base_start = i + 1; }
    }
    let bn = path_s[base_start..];
    if bn.len == 0 { return false; }

    // `.env` and `.env.*` (allowlisting `.env.example`/`.sample`/`.template`/`.dist`/`.schema`)
    if ascii_lower_eq(bn, ".env") { return true; }
    if leak_starts_with_ci(bn, ".env.") {
        if ends_with_ci(bn, ".example") || ends_with_ci(bn, ".sample") ||
           ends_with_ci(bn, ".template") || ends_with_ci(bn, ".dist") ||
           ends_with_ci(bn, ".schema") {
            return false;
        }
        return true;
    }

    // Key/cert/keystore extensions (allows `.pub`)
    if ends_with_ci(bn, ".pem") || ends_with_ci(bn, ".key") ||
       ends_with_ci(bn, ".p12") || ends_with_ci(bn, ".pfx") ||
       ends_with_ci(bn, ".jks") || ends_with_ci(bn, ".kdbx") ||
       ends_with_ci(bn, ".pkcs12") {
        return true;
    }

    // Private SSH keys & standard credential files (exact basename; `.pub` is NOT matched)
    if ascii_lower_eq(bn, "id_rsa") || ascii_lower_eq(bn, "id_ed25519") ||
       ascii_lower_eq(bn, "id_ecdsa") || ascii_lower_eq(bn, "id_dsa") ||
       ascii_lower_eq(bn, ".netrc") || ascii_lower_eq(bn, ".npmrc") ||
       ascii_lower_eq(bn, ".pypirc") || ascii_lower_eq(bn, ".htpasswd") ||
       ascii_lower_eq(bn, "credentials.json") || ascii_lower_eq(bn, "service-account.json") ||
       ascii_lower_eq(bn, "secrets.yaml") || ascii_lower_eq(bn, "secrets.yml") ||
       ascii_lower_eq(bn, "secrets.json") {
        return true;
    }
    return false;
}

pure fn scan_leak_line(buf: const u8[:], ls: i64, le: i64) -> LeakMatch {
    let line = buf[ls..le];
    if line.len < 12 || find_bytes(line, "gfork:allow-secret") >= 0 {
        return LeakMatch {};
    }

    // 1. PEM private key header (`-----BEGIN ... PRIVATE KEY-----`, NOT PUBLIC KEY / CERTIFICATE)
    let bpos = find_bytes(line, "-----BEGIN ");
    if bpos >= 0 {
        let ppos = find_bytes(line[bpos + 11..], "PRIVATE KEY-----");
        if ppos >= 0 && ppos <= 32 {
            let s0 = ls + bpos;
            let e0 = ls + bpos + 11 + ppos + 16;
            return LeakMatch { found: true, start: s0, end: e0, rule_id: LEAK_PRIVATE_PEM, rule_tag: "private_key_pem" };
        }
    }

    // 2. Prefix/SWAR token matchers across the line (leftmost match wins)
    var i: i64 = 0;
    while i + 4 <= line.len {
        let c = line[i];
        let left_bound = i == 0 || !leak_is_word(line[i - 1]);

        // AWS access key: `AKIA` + 16 uppercase `[A-Z0-9]`
        if left_bound && c == 'A' && i + 20 <= line.len && line[i..i + 4] == "AKIA" {
            var ok = true;
            for k in 4..20 {
                if !leak_is_upper_alnum(line[i + k]) { ok = false; break; }
            }
            let right_bound = (i + 20 == line.len) || !leak_is_word(line[i + 20]);
            if ok && right_bound && !leak_is_placeholder(line[i..i + 20]) {
                return LeakMatch { found: true, start: ls + i, end: ls + i + 20, rule_id: LEAK_AWS_KEY, rule_tag: "aws_access_key" };
            }
        }

        // Google API key: `AIza` + >= 30 `[A-Za-z0-9_-]`
        if left_bound && c == 'A' && i + 34 <= line.len && line[i..i + 4] == "AIza" {
            var e = i + 4;
            while e < line.len && (leak_is_word(line[e]) || line[e] == '-') { e += 1; }
            if e - i >= 34 && !leak_is_placeholder(line[i..e]) {
                return LeakMatch { found: true, start: ls + i, end: ls + e, rule_id: LEAK_GOOGLE_KEY, rule_tag: "google_api_key" };
            }
        }

        // GitHub tokens: `gh[pousr]_` + >= 20, or `github_pat_` + >= 20
        if left_bound && c == 'g' {
            if i + 24 <= line.len && line[i + 1] == 'h' && line[i + 3] == '_' &&
               (line[i + 2] == 'p' || line[i + 2] == 'o' || line[i + 2] == 'u' ||
                line[i + 2] == 's' || line[i + 2] == 'r') {
                var e = i + 4;
                while e < line.len && leak_is_word(line[e]) { e += 1; }
                if e - i >= 24 && !leak_is_placeholder(line[i..e]) {
                    return LeakMatch { found: true, start: ls + i, end: ls + e, rule_id: LEAK_GITHUB_TOK, rule_tag: "github_token" };
                }
            } else if i + 31 <= line.len && line[i..i + 11] == "github_pat_" {
                var e = i + 11;
                while e < line.len && leak_is_word(line[e]) { e += 1; }
                if e - i >= 31 && !leak_is_placeholder(line[i..e]) {
                    return LeakMatch { found: true, start: ls + i, end: ls + e, rule_id: LEAK_GITHUB_TOK, rule_tag: "github_token" };
                }
            } else if i + 22 <= line.len && line[i..i + 6] == "glpat-" {
                var e = i + 6;
                while e < line.len && (leak_is_word(line[e]) || line[e] == '-') { e += 1; }
                if e - i >= 22 && !leak_is_placeholder(line[i..e]) {
                    return LeakMatch { found: true, start: ls + i, end: ls + e, rule_id: LEAK_GITLAB_TOK, rule_tag: "gitlab_token" };
                }
            }
        }

        // OpenAI/Stripe/Anthropic-style secret keys: `sk_live_` + >=16 or `sk-` + >=20
        if left_bound && c == 's' && i + 2 <= line.len && line[i + 1] == 'k' {
            if i + 24 <= line.len && line[i..i + 8] == "sk_live_" {
                var e = i + 8;
                while e < line.len && leak_is_word(line[e]) { e += 1; }
                if e - i >= 24 && !leak_is_placeholder(line[i..e]) {
                    return LeakMatch { found: true, start: ls + i, end: ls + e, rule_id: LEAK_API_SECRET, rule_tag: "api_secret_key" };
                }
            } else if i + 23 <= line.len && line[i + 2] == '-' {
                var e = i + 3;
                while e < line.len && (leak_is_word(line[e]) || line[e] == '-') { e += 1; }
                if e - i >= 23 && !leak_is_placeholder(line[i..e]) {
                    return LeakMatch { found: true, start: ls + i, end: ls + e, rule_id: LEAK_API_SECRET, rule_tag: "api_secret_key" };
                }
            }
        }

        // Slack tokens: `xox[bpars]-` + >= 16
        if left_bound && c == 'x' && i + 21 <= line.len && line[i + 1] == 'o' && line[i + 2] == 'x' && line[i + 4] == '-' &&
           (line[i + 3] == 'b' || line[i + 3] == 'p' || line[i + 3] == 'a' || line[i + 3] == 'r' || line[i + 3] == 's') {
            var e = i + 5;
            while e < line.len && (leak_is_word(line[e]) || line[e] == '-') { e += 1; }
            if e - i >= 21 && !leak_is_placeholder(line[i..e]) {
                return LeakMatch { found: true, start: ls + i, end: ls + e, rule_id: LEAK_SLACK_TOK, rule_tag: "slack_token" };
            }
        }

        // URL embedded credentials: `://user:pass@host`
        if c == ':' && i + 3 < line.len && line[i + 1] == '/' && line[i + 2] == '/' {
            var p = i + 3;
            var col: i64 = -1;
            var at: i64 = -1;
            while p < line.len {
                let b = line[p];
                if b <= 0x20 || b == '/' || b == '?' || b == '#' || b == '"' || b == '\'' || b == '>' { break; }
                if b == ':' && col < 0 { col = p; }
                else if b == '@' { at = p; break; }
                p += 1;
            }
            if col > i + 3 && at > col + 1 {
                let pass = line[col + 1..at];
                var h_end = at + 1;
                while h_end < line.len {
                    let b = line[h_end];
                    if b <= 0x20 || b == '/' || b == ':' || b == '?' || b == '#' || b == '"' || b == '\'' || b == '>' { break; }
                    h_end += 1;
                }
                let host = line[at + 1..h_end];
                let local_host = ascii_lower_eq(host, "localhost") || host == "127.0.0.1" ||
                                 ascii_lower_eq(host, "example.com") || ends_with_ci(host, ".example.com");
                if pass.len >= 6 && host.len >= 1 && !local_host &&
                   !ascii_lower_eq(pass, "pass") && !ascii_lower_eq(pass, "password") &&
                   !ascii_lower_eq(pass, "secret") && !leak_is_placeholder(pass) {
                    return LeakMatch { found: true, start: ls + i + 3, end: ls + h_end, rule_id: LEAK_URL_CREDS, rule_tag: "url_credentials" };
                }
            }
        }
        i += 1;
    }

    // 3. Assignment-scoped Shannon entropy (`H0 >= 4.2` bits/byte on secret-named LHS assignments).
    // Scans EVERY `=` / `:` separator on the line (skipping `==`, `!=`, `<=`, `>=`, `::`, `:/`, `:=`)
    // so typed declarations (`let api_secret: const u8[:] = "..."`), `:=`, `cfg::api_secret = ...`,
    // and multi-key JSON/struct literals (`{"user": "a", "api_secret": "..."}`) are all caught.
    var field_start: i64 = 0;
    var stmt_start: i64 = 0;
    var k: i64 = 0;
    while k < line.len {
        let ch = line[k];
        if ch == ',' || ch == '{' || ch == '(' || ch == ';' {
            field_start = k + 1;
            if ch == ';' { stmt_start = k + 1; }
            k += 1;
            continue;
        }
        var is_sep = false;
        var sep_is_eq = false;
        if ch == '=' {
            let prev_op = k > 0 && (line[k - 1] == '=' || line[k - 1] == '!' || line[k - 1] == '<' || line[k - 1] == '>');
            let next_eq = k + 1 < line.len && line[k + 1] == '=';
            if !prev_op && !next_eq { is_sep = true; sep_is_eq = true; }
        } else if ch == ':' {
            let prev_col = k > 0 && line[k - 1] == ':';
            let next_skip = k + 1 < line.len && (line[k + 1] == ':' || line[k + 1] == '/' || line[k + 1] == '=');
            if !prev_col && !next_skip { is_sep = true; }
        }
        if is_sep && k + 20 < line.len {
            let lhs_lo = if sep_is_eq { stmt_start } else { field_start };
            if k > lhs_lo && leak_lhs_is_secret_name(line[lhs_lo..k]) {
                var vs = k + 1;
                while vs < line.len && (line[vs] == ' ' || line[vs] == '\t') { vs += 1; }
                var quote: u8 = 0;
                if vs < line.len && (line[vs] == '"' || line[vs] == '\'' || line[vs] == '`') {
                    quote = line[vs];
                    vs += 1;
                }
                var ve = vs;
                while ve < line.len {
                    let b = line[ve];
                    if quote != 0 {
                        if b == quote { break; }
                    } else {
                        if !leak_is_tok_char(b) { break; }
                    }
                    ve += 1;
                }
                let val = line[vs..ve];
                if val.len >= 20 && val.len <= 256 && !leak_is_placeholder(val) {
                    var is_tok = true;
                    var has_digit = false;
                    var has_alpha = false;
                    for b in val {
                        if b <= 0x20 || b == '\\' { is_tok = false; break; }
                        if b >= '0' && b <= '9' { has_digit = true; }
                        if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') { has_alpha = true; }
                    }
                    if is_tok && has_digit && has_alpha && find_bytes(val, "://") < 0 &&
                       leak_shannon_entropy(val) >= 4.2 {
                        return LeakMatch { found: true, start: ls + vs, end: ls + ve, rule_id: LEAK_HIGH_ENTROPY, rule_tag: "high_entropy_secret" };
                    }
                }
            }
        }
        k += 1;
    }
    return LeakMatch {};
}

// Scans `buf` starting at byte offset `pos` (0 heap allocations) and returns the first `LeakMatch`.
pure fn scan_leak(buf: const u8[:], pos: i64 = 0) -> LeakMatch {
    var p = if pos < 0 { 0 } else { pos };
    while p < buf.len {
        let nl = find_byte(buf[p..], '\n');
        var le = if nl < 0 { buf.len } else { p + nl };
        if le > p && buf[le - 1] == '\r' { le -= 1; }
        let m = scan_leak_line(buf, p, le);
        if m.found { return m; }
        p = if nl < 0 { buf.len } else { p + nl + 1 };
    }
    return LeakMatch {};
}
