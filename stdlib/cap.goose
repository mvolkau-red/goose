// Capability handles for effect-policed Goose programs.
//
// Each handle carries `sealed` fields, so user code outside this module cannot
// construct or forge a capability. Combined with `goose --audit-policy`, only
// stdlib (or explicitly allow-listed entry modules) may call OS externs, while
// application code receives attenuated capabilities explicitly.

import std;
import os;

namespace cap;

struct RootCap {
    sealed token: u64 = 0,
}

struct Fs {
    sealed token: u64 = 0,
    sealed allow_write: bool = false,
    sealed root: u8[>..] = [],
}

struct Clock {
    sealed token: u64 = 0,
    sealed virtual_ms: i64 = 0,
    sealed deterministic: bool = false,
}

struct Rng {
    sealed token: u64 = 0,
    sealed state: u64 = 1,
}

struct Net {
    sealed token: u64 = 0,
    sealed host_prefix: u8[>..] = [],
}

const CAP_TOKEN: u64 = 0x524F4F545F434150;

// Mint the root capability once at program entry (main).
fn root() -> RootCap {
    return RootCap { token: CAP_TOKEN };
}

// Attenuate RootCap into a directory-jailed filesystem capability.
fn sub_fs(r: RootCap&, root_dir: const u8[:], allow_write: bool, out: Fs&) {
    assert(r.token == CAP_TOKEN);
    assert(root_dir.len > 0 && find_byte(root_dir, 0) < 0);
    out.token = CAP_TOKEN;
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
    out.token = CAP_TOKEN;
    out.allow_write = parent.allow_write && allow_write;
}

fn sub_clock(r: const RootCap&, deterministic: bool) -> Clock {
    assert(r.token == CAP_TOKEN);
    return Clock { token: CAP_TOKEN, virtual_ms: 0, deterministic: deterministic };
}

fn sub_rng(r: const RootCap&, seed: u64) -> Rng {
    assert(r.token == CAP_TOKEN);
    return Rng { token: CAP_TOKEN, state: if seed == 0 { 0x9e3779b97f4a7c15 } else { seed } };
}

fn sub_net(r: const RootCap&, host_prefix: const u8[:], out: Net&) {
    assert(r.token == CAP_TOKEN);
    assert(host_prefix.len > 0);
    out.token = CAP_TOKEN;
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
    if fs.token != CAP_TOKEN || !is_safe_rel(rel) {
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
    var path: u8[>..] = [];
    if !resolve_path(fs, rel, path) { return shared_empty<u8>(), false; }
    return mmap_open_shared(path[..]);
}

fn fs_read_file(fs: const Fs&, rel: const u8[:], out: u8[>..]&) -> bool {
    var path: u8[>..] = [];
    if !resolve_path(fs, rel, path) { return false; }
    return read_file(path, out);
}

fn fs_write_file(fs: Fs&, rel: const u8[:], data: const u8[:]) -> bool {
    if fs.token != CAP_TOKEN || !fs.allow_write { return false; }
    var path: u8[>..] = [];
    if !resolve_path(fs, rel, path) { return false; }
    return write_file(path, data);
}

fn clock_now_ms(c: Clock&) -> i64 {
    assert(c.token == CAP_TOKEN);
    if !c.deterministic { return clock_ns() / 1000000; }
    return c.virtual_ms;
}

fn clock_advance_ms(c: Clock&, dt_ms: i64) {
    assert(c.token == CAP_TOKEN);
    assert(c.deterministic);
    assert(dt_ms >= 0);
    c.virtual_ms += dt_ms;
}

// SplitMix64 deterministic generator (reuses `std::splitmix64_next`).
fn rng_u64(r: Rng&) -> u64 {
    assert(r.token == CAP_TOKEN);
    return splitmix64_next(r.state);
}

fn net_allowed(n: Net&, host: const u8[:]) -> bool {
    if n.token != CAP_TOKEN || n.host_prefix.len == 0 { return false; }
    if !starts_with(host, n.host_prefix) { return false; }
    if host.len == n.host_prefix.len { return true; }
    let next = host[n.host_prefix.len];
    return next == '/' || next == ':' || next == '?' || next == '#';
}
