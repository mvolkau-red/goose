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
    sealed allow_write: bool = false,
    sealed root: u8[>..] = [],
}

struct Clock {
    sealed virtual_ms: i64 = 0,
    sealed deterministic: bool = false,
}

struct Rng {
    sealed state: u64 = 1,
}

struct Net {
    sealed host_prefix: u8[>..] = [],
}

// Mint the root capability once at program entry (main).
fn root() -> RootCap {
    return RootCap { token: 0x524F4F545F434150 };
}

// Attenuate RootCap into a directory-jailed filesystem capability.
fn sub_fs(r: RootCap&, root_dir: const u8[:], allow_write: bool, out: Fs&) {
    assert(r.token != 0);
    out.root.clear();
    out.root.append(root_dir);
    out.allow_write = allow_write;
}

// Attenuate an existing Fs capability into a stricter subdirectory / read-only capability.
fn narrow_fs(parent: Fs&, subdir: const u8[:], allow_write: bool, out: Fs&) {
    assert(!has_dotdot(subdir));
    out.root.clear();
    out.root.append(parent.root);
    if out.root.len > 0 && out.root[out.root.len - 1] != '/' && subdir.len > 0 && subdir[0] != '/' {
        out.root.push('/');
    }
    out.root.append(subdir);
    out.allow_write = parent.allow_write && allow_write;
}

fn sub_clock(r: RootCap&, deterministic: bool) -> Clock {
    assert(r.token != 0);
    return Clock { virtual_ms: 0, deterministic: deterministic };
}

fn sub_rng(r: RootCap&, seed: u64) -> Rng {
    assert(r.token != 0);
    var s = seed;
    if s == 0 { s = 0x9e3779b97f4a7c15; }
    return Rng { state: s };
}

fn sub_net(r: RootCap&, host_prefix: const u8[:], out: Net&) {
    assert(r.token != 0);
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

fn resolve_path(fs: Fs&, rel: const u8[:], out: u8[>..]&) -> bool {
    if rel.len == 0 || rel[0] == '/' || rel[0] == '\\' || has_dotdot(rel) {
        return false;
    }
    out.clear();
    out.append(fs.root);
    if out.len > 0 && out[out.len - 1] != '/' { out.push('/'); }
    out.append(rel);
    return true;
}

fn fs_read_file(fs: Fs&, rel: const u8[:], out: u8[>..]&) -> bool {
    var path: u8[>..] = [];
    if !resolve_path(fs, rel, path) { return false; }
    return read_file(path, out);
}

fn fs_write_file(fs: Fs&, rel: const u8[:], data: const u8[:]) -> bool {
    if !fs.allow_write { return false; }
    var path: u8[>..] = [];
    if !resolve_path(fs, rel, path) { return false; }
    return write_file(path, data);
}

fn clock_now_ms(c: Clock&) -> i64 {
    return c.virtual_ms;
}

fn clock_advance_ms(c: Clock&, dt_ms: i64) {
    assert(c.deterministic);
    assert(dt_ms >= 0);
    c.virtual_ms += dt_ms;
}

// SplitMix64 deterministic generator.
fn rng_u64(r: Rng&) -> u64 {
    r.state += 0x9e3779b97f4a7c15;
    var z = r.state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
    return z ^ (z >> 31);
}

fn net_allowed(n: Net&, host: const u8[:]) -> bool {
    if host.len < n.host_prefix.len { return false; }
    var i: i64 = 0;
    while i < n.host_prefix.len {
        if host[i] != n.host_prefix[i] { return false; }
        i += 1;
    }
    return true;
}
