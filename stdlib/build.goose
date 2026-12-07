// Content-addressed build DAG runner in pure Goose (`stdlib/build.goose`).
//
// Targets declare dependencies, input file paths, output file paths, and a
// command label/signature. FNV-1a hashes of input contents + command + deps
// are cached in a manifest file so up-to-date targets are skipped cleanly.

import std;
import os;

namespace build;

root struct Dag {
    buf: u8[>..] = [],
    // Targets
    name_off: i64[>..] = [],
    name_len: i64[>..] = [],
    cmd_off: i64[>..] = [],
    cmd_len: i64[>..] = [],
    key_hash: u64[>..] = [],
    ran: bool[>..] = [],
    skipped: bool[>..] = [],
    // Dependency edges (target -> dep target)
    dep_from: i64[>..] = [],
    dep_to: i64[>..] = [],
    // Input files per target
    in_tgt: i64[>..] = [],
    in_off: i64[>..] = [],
    in_len: i64[>..] = [],
    // Output files per target
    out_tgt: i64[>..] = [],
    out_off: i64[>..] = [],
    out_len: i64[>..] = [],
    // Manifest cache (name -> previous hash hex)
    cache_name_off: i64[>..] = [],
    cache_name_len: i64[>..] = [],
    cache_hash: u64[>..] = [],
}

fn push_str(d: Dag&, s: const u8[:]) -> i64, i64 {
    let off = d.buf.len;
    d.buf.append(s);
    return off, s.len;
}

fn add_target(d: Dag&, name: const u8[:], cmd: const u8[:]) -> i64 {
    let noff, nlen = push_str(d, name);
    let coff, clen = push_str(d, cmd);
    let id = d.name_off.len;
    d.name_off.push(noff);
    d.name_len.push(nlen);
    d.cmd_off.push(coff);
    d.cmd_len.push(clen);
    d.key_hash.push(0);
    d.ran.push(false);
    d.skipped.push(false);
    return id;
}

fn add_dep(d: Dag&, tgt: i64, dep: i64) {
    d.dep_from.push(tgt);
    d.dep_to.push(dep);
}

fn add_input(d: Dag&, tgt: i64, path: const u8[:]) {
    let off, n = push_str(d, path);
    d.in_tgt.push(tgt);
    d.in_off.push(off);
    d.in_len.push(n);
}

fn add_output(d: Dag&, tgt: i64, path: const u8[:]) {
    let off, n = push_str(d, path);
    d.out_tgt.push(tgt);
    d.out_off.push(off);
    d.out_len.push(n);
}

pure fn fnv_mix(h: u64, data: const u8[:]) -> u64 {
    var x = h;
    var i: i64 = 0;
    while i < data.len {
        x = (x ^ data[i]) * 1099511628211;
        i += 1;
    }
    return x;
}

pure fn fnv_mix_u64(h: u64, v: u64) -> u64 {
    var x = h;
    var s: u64 = 0;
    while s < 64 {
        x = (x ^ ((v >> s) & 255)) * 1099511628211;
        s += 8;
    }
    return x;
}

fn parse_u64_dec(s: const u8[:]) -> u64 {
    var acc: u64 = 0;
    var i: i64 = 0;
    while i < s.len {
        let c = s[i];
        if c < '0' || c > '9' { break; }
        acc = acc * 10 + (c - '0');
        i += 1;
    }
    return acc;
}

fn load_manifest(d: Dag&, path: const u8[:]) {
    d.cache_name_off.clear();
    d.cache_name_len.clear();
    d.cache_hash.clear();
    var text: u8[>..] = [];
    if !read_file(path, text) { return; }
    var pos: i64 = 0;
    while pos < text.len {
        var eol = pos;
        while eol < text.len && text[eol] != '\n' { eol += 1; }
        var tab = pos;
        while tab < eol && text[tab] != '\t' { tab += 1; }
        if tab < eol {
            let noff, nlen = push_str(d, text[pos..tab]);
            d.cache_name_off.push(noff);
            d.cache_name_len.push(nlen);
            d.cache_hash.push(parse_u64_dec(text[tab + 1..eol]));
        }
        pos = if eol < text.len { eol + 1 } else { eol };
    }
}

fn save_manifest(d: Dag&, path: const u8[:]) -> bool {
    var out: u8[>..] = [];
    for i in 0..d.name_off.len {
        let nm = d.buf[d.name_off[i]..d.name_off[i] + d.name_len[i]];
        format(out, nm, "\t", d.key_hash[i], "\n");
    }
    return write_file(path, out);
}

fn cached_hash_of(d: Dag&, name: const u8[:]) -> u64, bool {
    for i in 0..d.cache_name_off.len {
        let off = d.cache_name_off[i];
        let n = d.cache_name_len[i];
        if d.buf[off..off + n] == name { return d.cache_hash[i], true; }
    }
    return 0, false;
}

// Topological sort with cycle detection. Returns false if a cycle exists.
fn topo_order(d: Dag&, order: i64[>..]&) -> bool {
    let n = d.name_off.len;
    order.clear();
    var indeg: i64[>..] = [];
    indeg.resize(n, 0);
    for e in 0..d.dep_from.len {
        indeg[d.dep_from[e]] += 1;
    }
    var used: bool[>..] = [];
    used.resize(n, false);
    for step in 0..n {
        var pick: i64 = -1;
        for i in 0..n {
            if !used[i] && indeg[i] == 0 { pick = i; break; }
        }
        if pick < 0 { return false; }
        used[pick] = true;
        order.push(pick);
        for e in 0..d.dep_from.len {
            if d.dep_to[e] == pick { indeg[d.dep_from[e]] -= 1; }
        }
    }
    return true;
}

fn compute_key(d: Dag&, t: i64) -> u64 {
    var h: u64 = 14695981039346656037;
    h = fnv_mix(h, d.buf[d.cmd_off[t]..d.cmd_off[t] + d.cmd_len[t]]);
    for e in 0..d.dep_from.len {
        if d.dep_from[e] == t { h = fnv_mix_u64(h, d.key_hash[d.dep_to[e]]); }
    }
    for k in 0..d.in_tgt.len {
        if d.in_tgt[k] != t { continue; }
        let p = d.buf[d.in_off[k]..d.in_off[k] + d.in_len[k]];
        h = fnv_mix(h, p);
        var bytes: u8[>..] = [];
        if read_file(p, bytes) { h = fnv_mix(h, bytes); }
    }
    return h;
}

// Recompute key after upstream outputs exist and mark target done before save_manifest.
fn finish_target(d: Dag&, t: i64) {
    d.key_hash[t] = compute_key(d, t);
    d.ran[t] = true;
    d.skipped[t] = false;
}

// Compute content-addressed hash for every target in topological order and
// report which targets are up-to-date vs need execution.
fn plan(d: Dag&, manifest_path: const u8[:], order: i64[>..]&) -> bool {
    if !topo_order(d, order) { return false; }
    load_manifest(d, manifest_path);
    for idx in 0..order.len {
        let t = order[idx];
        let h = compute_key(d, t);
        d.key_hash[t] = h;
        // Check if cached hash matches AND all declared outputs exist.
        let nm = d.buf[d.name_off[t]..d.name_off[t] + d.name_len[t]];
        let prev, hit = cached_hash_of(d, nm);
        var outs_ok = true;
        for k in 0..d.out_tgt.len {
            if d.out_tgt[k] != t { continue; }
            let p = d.buf[d.out_off[k]..d.out_off[k] + d.out_len[k]];
            if !file_exists(p) { outs_ok = false; break; }
        }
        d.skipped[t] = hit && prev == h && outs_ok;
        d.ran[t] = !d.skipped[t];
    }
    return true;
}

fn target_name(d: Dag&, t: i64) -> const u8[:] {
    return d.buf[d.name_off[t]..d.name_off[t] + d.name_len[t]];
}

fn target_cmd(d: Dag&, t: i64) -> const u8[:] {
    return d.buf[d.cmd_off[t]..d.cmd_off[t] + d.cmd_len[t]];
}
