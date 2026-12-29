// Capability handles for effect-policed Goose programs (`CP-023`: zero-cost Coq `Prop` erasure).
//
// `RootCap`, `Clock`, and `Rng` are `sealed struct`s so user code outside this module cannot
// construct or forge them — `RootCap` is a 0-byte `ZeroField` witness erased completely at C
// codegen with 0 runtime token checks! `Fs` and `Net` keep `sealed` fields with non-empty
// root/prefix invariants so unminted `Fs {}`/`Net {}` fail closed with 0 `CAP_TOKEN` fields.

import std;
import os;

namespace cap;

// Composable capability budget bits (`53A-CAP1`, bridges into `54A` `capability_io_uring_confinement`).
const CAP_NONE:    u64 = 0;
const CAP_ALLOC:   u64 = 1;  // heap allocation (`EF_ALLOC`)
const CAP_IMPURE:  u64 = 2;  // general impure ops (`EFFECT_IMPURE`)
const CAP_EXTERN:  u64 = 4;  // FFI / C extern calls (`EFFECT_EXTERN`)
const CAP_TRUSTED: u64 = 8;  // `trusted fn` blocks (`EFFECT_TRUSTED`)
const CAP_THREAD:  u64 = 16; // spawning / joining threads (`EFFECT_THREAD`)
const CAP_ABORT:   u64 = 32; // runtime traps / aborts (`EF_ABORT`)
const CAP_IO:      u64 = 64; // direct OS/FS/Net calls outside `cap::*`
const CAP_ALL:     u64 = 127;

sealed struct RootCap {}

struct Fs {
    sealed allow_write: bool = false,
    sealed root: u8[>..] = [],
}

sealed struct Clock {
    sealed virtual_ms: i64 = 0,
    sealed deterministic: bool = false,
}

sealed struct Rng {
    sealed state: u64 = 1,
}

struct Net {
    sealed host_prefix: u8[>..] = [],
}

// Process-wide single-mint atomic latch (`53B-SEC-SUPPLY-HARDEN`): `sealed struct` prevents
// external modules from resetting the latch or re-minting `RootCap` after `main()`.
sealed struct RootMintLatch {
    sealed minted: u64 = 0,
}

var g_root_latch: RootMintLatch = RootMintLatch {};

// Mint the root capability once at program entry (main).
fn root() -> RootCap {
    if atomic_detail::cas_u64(g_root_latch.minted, 0, 1) != 0 {
        abort("cap::root() may only be called once per process (pass attenuated caps instead)");
    }
    return RootCap {};
}

// Attenuate RootCap into a directory-jailed filesystem capability.
fn sub_fs(r: RootCap, root_dir: const u8[:], allow_write: bool, out: Fs&) {
    assert(root_dir.len > 0 && find_byte(root_dir, 0) < 0);
    out.root.clear();
    out.root.append(root_dir);
    out.allow_write = allow_write;
}

pure fn is_safe_rel(p: const u8[:]) -> bool {
    if p.len == 0 || p[0] == '/' || p[0] == '\\' { return false; }
    if find_byte(p, ':') >= 0 { return false; }      // Windows drive paths & NTFS alternate data streams (`:$DATA`)
    if find_byte(p, 0) >= 0 { return false; }
    return !has_dotdot(p);
}

// Attenuate an existing Fs capability into a stricter subdirectory / read-only capability.
fn narrow_fs(parent: const Fs&, subdir: const u8[:], allow_write: bool, out: Fs&) {
    let ok = resolve_path(parent, subdir, out.root);
    assert(ok);
    out.allow_write = parent.allow_write && allow_write;
}

fn sub_clock(r: RootCap, deterministic: bool) -> Clock {
    return Clock { virtual_ms: 0, deterministic: deterministic };
}

fn sub_rng(r: RootCap, seed: u64) -> Rng {
    return Rng { state: if seed == 0 { 0x9e3779b97f4a7c15 } else { seed } };
}

fn sub_net(r: RootCap, host_prefix: const u8[:], out: Net&) {
    assert(host_prefix.len > 0);
    out.host_prefix.clear();
    out.host_prefix.append(host_prefix);
}

pure fn has_dotdot(p: const u8[:]) -> bool {
    var i: i64 = 0;
    while i < p.len {
        if p[i] == '.' && i + 1 < p.len && p[i + 1] == '.' {
            let prev_ok = i == 0 || p[i - 1] == '/' || p[i - 1] == '\\';
            let next_ok = i + 2 == p.len || p[i + 2] == '/' || p[i + 2] == '\\';
            if prev_ok && next_ok { return true; }
        }
        i += 1;
    }
    return false;
}

// Returns entry kind (`'d'`, `'f'`, `'l'`, `'o'`), `0` if directory was listed cleanly and entry is absent,
// or `255` if listing failed (fail-closed against unreadable execute-only parent directories!).
fn dir_entry_kind(dir: const u8[:], name: const u8[:]) -> u8 {
    var buf: u8[>..] = [];
    if !read_dir_fast(dir, buf) { return 255; }
    var pos: i64 = 0;
    let ci = TARGET_OS == "windows" || TARGET_OS == "macos";
    while pos < buf.len {
        let kind = buf[pos];
        pos += 1;
        let start = pos;
        while pos < buf.len && buf[pos] != 0 { pos += 1; }
        let entry = buf[start..pos];
        if pos < buf.len { pos += 1; }
        let hit = if ci { eq_ignore_ascii_case(entry, name) } else { entry == name };
        if hit { return kind; }
    }
    return 0;
}

fn resolve_path(fs: const Fs&, rel: const u8[:], out: u8[>..]&) -> bool {
    if fs.root.len == 0 || !is_safe_rel(rel) {
        return false;
    }
    out.clear();
    out.append(fs.root);
    // Component-by-component symlink/junction guard (uses `read_dir_fast` `'l'` tag across Win32/Linux/macOS).
    var pos: i64 = 0;
    while pos < rel.len {
        while pos < rel.len && (rel[pos] == '/' || rel[pos] == '\\') { pos += 1; }
        if pos >= rel.len { break; }
        let start = pos;
        while pos < rel.len && rel[pos] != '/' && rel[pos] != '\\' { pos += 1; }
        let seg = rel[start..pos];
        if seg == "." { continue; }
        // Windows strips trailing dots/spaces (`link.` / `link ` -> `link`), which could bypass exact lookup.
        if TARGET_OS == "windows" && seg.len > 0 && (seg[seg.len - 1] == '.' || seg[seg.len - 1] == ' ') {
            out.clear();
            return false;
        }
        var look = pos;
        while look < rel.len && (rel[look] == '/' || rel[look] == '\\') { look += 1; }
        let has_more = look < rel.len;
        let k = dir_entry_kind(out[..], seg);
        if k == 'l' || k == 255 {
            out.clear();
            return false;
        }
        if k == 0 && has_more {
            out.clear();
            return false;
        }
        if out.len > 0 && out[out.len - 1] != '/' && out[out.len - 1] != '\\' { out.push('/'); }
        out.append(seg);
    }
    return true;
}

fn fs_mmap_shared(fs: const Fs&, rel: const u8[:]) -> linear SharedPage<u8>, bool {
    if fs.root.len == 0 || !is_safe_rel(rel) { return shared_empty<u8>(), false; }
    return cap_mmap_shared(fs.root[..], rel);
}

fn fs_read_file(fs: const Fs&, rel: const u8[:], out: u8[>..]&) -> bool {
    if fs.root.len == 0 || !is_safe_rel(rel) { return false; }
    return cap_read_file_raw(fs.root[..], rel, out);
}

fn fs_write_file(fs: Fs&, rel: const u8[:], data: const u8[:]) -> bool {
    if fs.root.len == 0 || !fs.allow_write || !is_safe_rel(rel) { return false; }
    return cap_write_file_raw(fs.root[..], rel, data);
}

fn clock_now_ms(c: Clock&) -> i64 {
    if !c.deterministic { return clock_ns() / 1000000; }
    return c.virtual_ms;
}

fn clock_advance_ms(c: Clock&, dt_ms: i64) {
    assert(c.deterministic);
    assert(dt_ms >= 0);
    c.virtual_ms += dt_ms;
}

// SplitMix64 deterministic generator (reuses `std::splitmix64_next`).
fn rng_u64(r: Rng&) -> u64 {
    return splitmix64_next(r.state);
}

pure fn parse_cap_port(s: const u8[:]) -> i64, bool {
    if s.len == 0 || s.len > 5 || s[0] == '0' { return -1, false; }
    var v: i64 = 0;
    for b in s {
        if b < '0' || b > '9' { return -1, false; }
        v = v * 10 + (b - '0');
    }
    if v < 1 || v > 65535 { return -1, false; }
    return v, true;
}

// Strict authority parser for `cap::Net` (`host`, `host:port`, `[ipv6]`, `[ipv6]:port`, or bare `ipv6`).
// Rejects control bytes, whitespace, `@`, `\`, `?`, `#`, and (unless `allow_path`) `/`.
fn parse_cap_authority(raw: const u8[:], allow_path: bool, host_out: u8[>..]&, port_out: i64&) -> bool {
    host_out.clear();
    port_out = -1;
    if raw.len == 0 { return false; }
    var auth_end = raw.len;
    for i in 0..raw.len {
        let c = raw[i];
        if c <= 0x20 || c >= 0x7f || c == '@' || c == '\\' || c == '?' || c == '#' { return false; }
        if c == '/' {
            if !allow_path { return false; }
            auth_end = i;
            break;
        }
    }
    let auth = raw[0..auth_end];
    if auth.len == 0 { return false; }
    if auth[0] == '[' {
        let rb = find_byte(auth, ']');
        if rb < 2 { return false; }
        let inner = auth[1..rb];
        if find_byte(inner, ':') < 0 { return false; }
        for b in inner {
            let ok = (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F') || b == ':' || b == '.';
            if !ok { return false; }
        }
        host_out.append(inner);
        if rb + 1 < auth.len {
            if auth[rb + 1] != ':' { return false; }
            let p, pok = parse_cap_port(auth[rb + 2..]);
            if !pok { return false; }
            port_out = p;
        }
        return true;
    }
    // Count colons to distinguish `host:port` (1 colon) vs bare IPv6 (`>= 2` colons).
    var col_cnt: i64 = 0;
    var first_col: i64 = -1;
    for i in 0..auth.len {
        if auth[i] == ':' {
            if first_col < 0 { first_col = i; }
            col_cnt += 1;
        }
    }
    if col_cnt >= 2 {
        for b in auth {
            let ok = (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F') || b == ':' || b == '.';
            if !ok { return false; }
        }
        host_out.append(auth);
        return true;
    }
    var hpart = auth;
    if col_cnt == 1 {
        hpart = auth[0..first_col];
        let p, pok = parse_cap_port(auth[first_col + 1..]);
        if !pok { return false; }
        port_out = p;
    }
    if hpart.len == 0 { return false; }
    for b in hpart {
        let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '-';
        if !ok { return false; }
    }
    host_out.append(hpart);
    return true;
}

// `53B-SEC-DPOP-DSSE` (CAP-02): Strict capability check seam for `http_client` & network callers.
// Parses both capability prefix and target `(host, port)` strictly (blocking `@` userinfo smuggling,
// IPv6 prefix collapse, and port-override mismatches).
fn net_check(n: const Net&, host: const u8[:], port: i64 = -1) -> bool {
    if n.host_prefix.len == 0 || host.len == 0 { return false; }
    var pfx_h: u8[>..] = []; var pfx_p: i64 = -1;
    if !parse_cap_authority(n.host_prefix[..], false, pfx_h, pfx_p) { return false; }
    var tgt_h: u8[>..] = []; var tgt_p: i64 = -1;
    if !parse_cap_authority(host, false, tgt_h, tgt_p) { return false; }
    if port != -1 {
        if port <= 0 || port > 65535 || (tgt_p > 0 && tgt_p != port) { return false; }
        tgt_p = port;
    }
    return eq_ignore_ascii_case(tgt_h[..], pfx_h[..]) && (pfx_p < 0 || tgt_p == pfx_p);
}

fn net_allowed(n: const Net&, host: const u8[:]) -> bool {
    if n.host_prefix.len == 0 || host.len == 0 { return false; }
    var pfx_h: u8[>..] = []; var pfx_p: i64 = -1;
    if !parse_cap_authority(n.host_prefix[..], false, pfx_h, pfx_p) { return false; }
    var tgt_h: u8[>..] = []; var tgt_p: i64 = -1;
    if !parse_cap_authority(host, true, tgt_h, tgt_p) { return false; }
    return eq_ignore_ascii_case(tgt_h[..], pfx_h[..]) && (pfx_p < 0 || tgt_p == pfx_p);
}

// `53A-SEC-TAINT` (CAP-03): `<32 B` `.rodata` OS Confinement Profile manifest for `54A` Landlock/seccomp activation!
struct ConfinementProfile {
    schema_v:     u32 = 1,
    allowed_caps: u64 = 0,
    allow_io:     u8  = 0,
    allow_extern: u8  = 0,
    allow_thread: u8  = 0,
    rsv0:         u8  = 0,
}

pure fn confinement_profile_from_caps(allowed_caps: u64) -> ConfinementProfile {
    return ConfinementProfile {
        schema_v:     1,
        allowed_caps: allowed_caps,
        allow_io:     if (allowed_caps & CAP_IO) != 0 { 1 } else { 0 },
        allow_extern: if (allowed_caps & CAP_EXTERN) != 0 { 1 } else { 0 },
        allow_thread: if (allowed_caps & CAP_THREAD) != 0 { 1 } else { 0 },
        rsv0:         0,
    };
}
