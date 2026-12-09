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
    if p.len >= 2 && p[1] == ':' { return false; }   // Windows drive-relative / drive-rooted path
    if find_byte(p, 0) >= 0 { return false; }
    return !has_dotdot(p);
}

// Attenuate an existing Fs capability into a stricter subdirectory / read-only capability.
fn narrow_fs(parent: const Fs&, subdir: const u8[:], allow_write: bool, out: Fs&) {
    assert(parent.token == CAP_TOKEN);
    assert(is_safe_rel(subdir));
    out.token = CAP_TOKEN;
    out.root.clear();
    out.root.append(parent.root);
    if out.root.len > 0 && out.root[out.root.len - 1] != '/' && out.root[out.root.len - 1] != '\\' {
        out.root.push('/');
    }
    out.root.append(subdir);
    out.allow_write = parent.allow_write && allow_write;
}

fn sub_clock(r: const RootCap&, deterministic: bool) -> Clock {
    assert(r.token == CAP_TOKEN);
    return Clock { token: CAP_TOKEN, virtual_ms: 0, deterministic: deterministic };
}

fn sub_rng(r: const RootCap&, seed: u64) -> Rng {
    assert(r.token == CAP_TOKEN);
    var s = seed;
    if s == 0 { s = 0x9e3779b97f4a7c15; }
    return Rng { token: CAP_TOKEN, state: s };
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

fn resolve_path(fs: const Fs&, rel: const u8[:], out: u8[>..]&) -> bool {
    if fs.token != CAP_TOKEN || !is_safe_rel(rel) {
        return false;
    }
    out.clear();
    out.append(fs.root);
    if out.len > 0 && out[out.len - 1] != '/' && out[out.len - 1] != '\\' { out.push('/'); }
    out.append(rel);
    return true;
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

// SplitMix64 deterministic generator.
fn rng_u64(r: Rng&) -> u64 {
    assert(r.token == CAP_TOKEN);
    r.state += 0x9e3779b97f4a7c15;
    var z = r.state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
    return z ^ (z >> 31);
}

fn net_allowed(n: Net&, host: const u8[:]) -> bool {
    if n.token != CAP_TOKEN || n.host_prefix.len == 0 { return false; }
    if !starts_with(host, n.host_prefix) { return false; }
    if host.len == n.host_prefix.len { return true; }
    let next = host[n.host_prefix.len];
    return next == '/' || next == ':' || next == '?' || next == '#';
}
