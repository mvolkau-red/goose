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

import std, os, crypto;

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

// Barrier-hardened constant-time equality over all 512 bytes + length (hides secret length too).
@constant_time
pure fn eq(a: const SecretBytes&, b: const SecretBytes&) -> bool {
    let bytes_same = crypto::ct_eq(a.data[..], b.data[..]);
    return (ct_mask(bytes_same) & ct_mask(a.len == b.len)) != 0;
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

// ---- `53A-SEC-CRYPTO` (SEC-06): Unified Multi-`kid` `KeyRing` & `EnvelopeSeal` (Active + 4 Retired Keys) ----
// Supersedes fragmented single-key AEAD silos (s3_dr, OIDC GDPR DEK wrapping, Cold-segment AEAD, KMS unwrap)!
// Wire format: `magic "GFE1"(4) || kid(u32 LE) || salt16(16) || nonce12(12) || ct || tag16` (52 B overhead).
const ENVELOPE_MAGIC: const u8[:] = "GFE1";
const KEYRING_MAX_KEYS: i64 = 5; // 1 active + up to 4 retired keys for zero-downtime rotation!

struct KeyRingEntry {
    kid:   u32    = 0,
    seq:   u64    = 0,
    valid: bool   = false,
    #secret key32: u8[32] = [0; 32],
}

struct KeyRing {
    active_kid: u32              = 0,
    next_seq:   u64              = 1,
    count:      i64              = 0,
    keys:       KeyRingEntry[5]  = [KeyRingEntry {}; 5],
}

fn keyring_add(kr: KeyRing&, kid: u32, key32: const u8[:], make_active: bool = true) -> bool {
    if kid == 0 || key32.len != 32 { return false; }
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

// Seals `plain` + `aad` under `kr.active_kid` with per-object HKDF subkey + random salt16 & nonce12!
fn envelope_seal(kr: const KeyRing&, aad: const u8[:], plain: const u8[:], out: u8[>..]&) -> bool {
    let slot = keyring_find_slot(kr, kr.active_kid);
    if slot < 0 { return false; }
    var salt16: u8[16] = [0; 16];
    var nonce12: u8[12] = [0; 12];
    if !random_bytes(salt16[..]) || !random_bytes(nonce12[..]) { return false; }
    var subkey: u8[32] = [0; 32];
    defer secure_zero(subkey[..]);
    if !keyring_derive_subkey(kr.keys[slot].key32[..], kr.active_kid, salt16[..], subkey) { return false; }

    var hdr: u8[36] = [0; 36];
    hdr[0] = 'G'; hdr[1] = 'F'; hdr[2] = 'E'; hdr[3] = '1';
    store_le32(hdr[..], 4, kr.active_kid);
    hdr[8..24].copy_from(salt16[..]);
    hdr[24..36].copy_from(nonce12[..]);
    var full_aad: u8[>..] = [];
    full_aad.append(hdr[..]);
    full_aad.append(aad);

    let start = out.len;
    out.append(hdr[..]);
    if !crypto::chacha20_poly1305_seal(subkey[..], nonce12[..], full_aad[..], plain, out) {
        out.resize(start, 0);
        return false;
    }
    return true;
}

// Opens a `GFE1` envelope using active OR any retired `kid` in `kr` (returns `(used_kid, ok)`).
fn envelope_open(kr: const KeyRing&, aad: const u8[:], env_bytes: const u8[:], out: u8[>..]&) -> u32, bool {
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
pure fn u64_nz_mask(x: u64) -> u64 {
    let v = ct_detail::barrier_u64(x);
    let nz = (v | (0 - v)) >> 63;
    return 0 - ct_detail::barrier_u64(nz);
}

@constant_time("strict")
pure fn u64_eq_mask(a: SecretU64, b: SecretU64) -> u64 {
    return ~u64_nz_mask(a.val ^ b.val);
}

@constant_time("strict")
pure fn u64_ne_mask(a: SecretU64, b: SecretU64) -> u64 {
    return u64_nz_mask(a.val ^ b.val);
}

// Exact branchless borrow-bit unsigned `<` mask (`0` or `~0`) over all 2^128 u64 pairs (HACL*/BearSSL).
@constant_time("strict")
pure fn u64_lt_raw_mask(a: u64, b: u64) -> u64 {
    let va = ct_detail::barrier_u64(a);
    let vb = ct_detail::barrier_u64(b);
    let d = va - vb;
    let borrow = ((va ^ ((va ^ vb) | (d ^ vb))) >> 63) & 1;
    return 0 - ct_detail::barrier_u64(borrow);
}

@constant_time("strict")
pure fn u64_lt_mask(a: SecretU64, b: SecretU64) -> u64 { return u64_lt_raw_mask(a.val, b.val); }

@constant_time("strict")
pure fn u64_gt_mask(a: SecretU64, b: SecretU64) -> u64 { return u64_lt_raw_mask(b.val, a.val); }

@constant_time("strict")
pure fn u64_le_mask(a: SecretU64, b: SecretU64) -> u64 { return ~u64_lt_raw_mask(b.val, a.val); }

@constant_time("strict")
pure fn u64_ge_mask(a: SecretU64, b: SecretU64) -> u64 { return ~u64_lt_raw_mask(a.val, b.val); }

@constant_time("strict")
pure fn u64_select(mask: u64, a: SecretU64, b: SecretU64) -> SecretU64 {
    let m = ct_detail::barrier_u64(mask);
    return SecretU64 { val: ((a.val ^ b.val) & m) ^ b.val };
}

@constant_time("strict")
fn u64_cswap(mask: u64, a: SecretU64&, b: SecretU64&) {
    let m = ct_detail::barrier_u64(mask);
    let diff = (a.val ^ b.val) & m;
    a.val ^= diff;
    b.val ^= diff;
}

@constant_time("strict")
pure fn u64_add(a: SecretU64, b: SecretU64) -> SecretU64 { return SecretU64 { val: a.val + b.val }; }

@constant_time("strict")
pure fn u64_sub(a: SecretU64, b: SecretU64) -> SecretU64 { return SecretU64 { val: a.val - b.val }; }

@constant_time("strict")
pure fn u64_xor(a: SecretU64, b: SecretU64) -> SecretU64 { return SecretU64 { val: a.val ^ b.val }; }

@constant_time("strict")
pure fn u64_and(a: SecretU64, b: SecretU64) -> SecretU64 { return SecretU64 { val: a.val & b.val }; }

@constant_time("strict")
pure fn u64_or(a: SecretU64, b: SecretU64) -> SecretU64 { return SecretU64 { val: a.val | b.val }; }

@constant_time("strict")
fn u64_zeroize(s: SecretU64&) {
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
