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

pure fn hex_val(c: u8) -> i64 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return c - 'a' + 10; }
    if c >= 'A' && c <= 'F' { return c - 'A' + 10; }
    return -1;
}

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
