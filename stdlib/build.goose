// Content-addressed build DAG runner in pure Goose (`stdlib/build.goose`).
//
// Targets declare dependencies, input file paths, output file paths, and a
// command label/signature. FNV-1a hashes of input contents + command + deps
// are cached in a manifest file so up-to-date targets are skipped cleanly.

import std, os, proc, csr;

namespace build;

root struct Dag {
    buf: u8[>..] = [],
    // Targets
    name_off: i64[>..]  = [],
    name_len: i64[>..]  = [],
    cmd_off:  i64[>..]  = [],
    cmd_len:  i64[>..]  = [],
    key_hash: u64[>..]  = [],
    ran:      bool[>..] = [],
    skipped:  bool[>..] = [],
    // Dependency edges (target -> dep target)
    dep_from: i64[>..] = [],
    dep_to:   i64[>..] = [],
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
    cache_hash:     u64[>..] = [],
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
    assert(tgt >= 0 && tgt < d.name_off.len && dep >= 0 && dep < d.name_off.len);
    d.dep_from.push(tgt);
    d.dep_to.push(dep);
}

fn add_input(d: Dag&, tgt: i64, path: const u8[:]) {
    assert(tgt >= 0 && tgt < d.name_off.len);
    let off, n = push_str(d, path);
    d.in_tgt.push(tgt);
    d.in_off.push(off);
    d.in_len.push(n);
}

fn add_output(d: Dag&, tgt: i64, path: const u8[:]) {
    assert(tgt >= 0 && tgt < d.name_off.len);
    let off, n = push_str(d, path);
    d.out_tgt.push(tgt);
    d.out_off.push(off);
    d.out_len.push(n);
}

fn load_manifest(d: Dag&, path: const u8[:]) {
    d.cache_name_off.clear();
    d.cache_name_len.clear();
    d.cache_hash.clear();
    let text, ok = read_file(path);
    if !ok { return; }
    each_line(text) { line =>
        let tab = find_byte(line, '\t');
        if tab >= 0 {
            let noff, nlen = push_str(d, line[..tab]);
            d.cache_name_off.push(noff);
            d.cache_name_len.push(nlen);
            let hval, _ = parse_uint(trim(line[tab + 1..]));
            d.cache_hash.push(hval);
        }
    };
}

fn save_manifest(d: Dag&, path: const u8[:]) -> bool {
    var out: u8[>..] = [];
    for i in 0..d.name_off.len {
        format(out, target_name(d, i), "\t", d.key_hash[i], "\n");
    }
    // Preserve cached hashes for targets not scheduled in this run (e.g. `goose do sqlite` vs `http_io`).
    for ci in 0..d.cache_name_off.len {
        let cname = d.buf[d.cache_name_off[ci]..d.cache_name_off[ci] + d.cache_name_len[ci]];
        var present = false;
        for i in 0..d.name_off.len {
            if target_name(d, i) == cname { present = true; break; }
        }
        if !present { format(out, cname, "\t", d.cache_hash[ci], "\n"); }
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

// O(V+E) topological sort with cycle detection via canonical `stdlib/csr.goose`.
fn topo_order(d: Dag&, order: i64[>..]&) -> bool {
    let n = d.name_off.len;
    order.clear();
    if n == 0 { return true; }
    var src: u32[>..] = [];
    var dst: u32[>..] = [];
    for e in 0..d.dep_from.len {
        let u = d.dep_to[e];
        let v = d.dep_from[e];
        if u < 0 || u >= n || v < 0 || v >= n { return false; }
        src.push(u as! u32);
        dst.push(v as! u32);
    }
    var g = csr::CsrSlice<u32> {};
    var gs = csr::GraphScratch {};
    var uord: u32[>..] = [];
    if !csr::csr_build_directed(g, gs, n, src[..], dst[..]) { return false; }
    if !csr::csr_topo_sort(g, gs, uord) { return false; }
    for v in uord { order.push(v); }
    return true;
}

fn compute_key(d: Dag&, t: i64) -> u64 {
    var h: u64 = hash(target_cmd(d, t));
    for e in 0..d.dep_from.len {
        if d.dep_from[e] == t { h = hash_combine(h, d.key_hash[d.dep_to[e]]); }
    }
    var bytes: u8[>..] = [];
    for k in 0..d.in_tgt.len {
        if d.in_tgt[k] != t { continue; }
        let p = d.buf[d.in_off[k]..d.in_off[k] + d.in_len[k]];
        h = hash_combine(h, hash(p));
        bytes.clear();
        if read_file(p, bytes) {
            h = hash_combine(h, hash_combine(hash(bytes.len), hash(bytes)));
        } else {
            h = hash_combine(h, 0xDEAD0001);
        }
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
        let prev, hit = cached_hash_of(d, target_name(d, t));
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

// --- build.goose v2 helpers (LazyPath, CompileC, CompileGoose, runners) -----

// Deferred path produced by a build step (output artifact path + producer target id).
struct LazyPath {
    path:   u8[],
    target: i64 = -1,
}

fn lazy_path(p: const u8[:], tgt: i64 = -1) -> LazyPath {
    return LazyPath { path: p, target: tgt };
}

struct CompileC {
    cc:       u8[],
    src:      u8[],
    out_obj:  u8[],
    target:   u8[],
    flags:    u8[], // space-separated flags, e.g. "-O2 -DSQLITE_THREADSAFE=1 -Ipackages/sqlite"
    shared:   bool = false,
}

fn push_flags(argv: u8[>..]&, fl: const u8[:]) {
    var i: i64 = 0;
    while i < fl.len {
        while i < fl.len && (fl[i] == 32 || fl[i] == 9) { i += 1; }
        let s = i;
        while i < fl.len && fl[i] != 32 && fl[i] != 9 { i += 1; }
        if i > s { proc::sh_push_arg(argv, fl[s..i]); }
    }
}

fn exec_argv(argv: const u8[:]) -> proc::Out {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let code = exec_raw(argv, "", "", 0, out, err);
    return proc::Out { code: code, out: out[..], err: err[..] };
}

fn compile_c(d: Dag&, name: const u8[:], spec: const CompileC&,
             extra_headers: const (const u8[:])[:] = []) -> LazyPath {
    let cc_cmd = if spec.cc.len > 0 { spec.cc[..] } else { "zig cc" };
    let mode = if spec.shared { "shared" } else { "obj" };
    let sig = str("compile_c:", cc_cmd, ":", mode, ":", spec.target[..], ":", spec.flags[..], ":", spec.out_obj[..]);
    let id = add_target(d, name, sig[..]);
    add_input(d, id, spec.src[..]);
    for h in extra_headers { add_input(d, id, h); }
    add_output(d, id, spec.out_obj[..]);
    return lazy_path(spec.out_obj[..], id);
}

fn run_compile_c(spec: const CompileC&) -> proc::Out {
    var argv: u8[>..] = [];
    if spec.cc.len == 0 || spec.cc[..] == "zig cc" {
        proc::sh_push_arg(argv, "zig");
        proc::sh_push_arg(argv, "cc");
    } else {
        proc::sh_push_arg(argv, spec.cc[..]);
    }
    if spec.target.len > 0 {
        proc::sh_push_arg(argv, "-target");
        proc::sh_push_arg(argv, spec.target[..]);
    }
    push_flags(argv, spec.flags[..]);
    if spec.shared { proc::sh_push_arg(argv, "-shared"); }
    else { proc::sh_push_arg(argv, "-c"); }
    proc::sh_push_arg(argv, spec.src[..]);
    proc::sh_push_arg(argv, "-o");
    proc::sh_push_arg(argv, spec.out_obj[..]);
    return exec_argv(argv[..]);
}

struct CompileGoose {
    goose_exe: u8[],
    root:      u8[],
    out_exe:   u8[],
    target:    u8[],
    cc:        u8[],
    fast:      bool = false,
    release:   bool = false,
    cpu:       u8[], // e.g. "x86-64-v3" or "native"
    lto:       u8[], // "" | "thin" | "full"
    pgo_gen:   u8[], // profile output directory
    pgo_use:   u8[], // profile path/directory
    opt_flag:  u8[], // e.g. "-O2"
    extra:     u8[], // space-separated extra goose flags
}

fn run_compile_goose(spec: const CompileGoose&) -> proc::Out {
    var argv: u8[>..] = [];
    proc::sh_push_arg(argv, if spec.goose_exe.len > 0 { spec.goose_exe[..] } else { "goose" });
    proc::sh_push_arg(argv, "build");
    if spec.fast { proc::sh_push_arg(argv, "--fast"); }
    if spec.release { proc::sh_push_arg(argv, "--release"); }
    if spec.cpu.len > 0 { proc::sh_push_arg(argv, str("--cpu=", spec.cpu[..])[..]); }
    if spec.lto.len > 0 { proc::sh_push_arg(argv, str("--lto=", spec.lto[..])[..]); }
    if spec.pgo_gen.len > 0 { proc::sh_push_arg(argv, str("--pgo-gen=", spec.pgo_gen[..])[..]); }
    if spec.pgo_use.len > 0 { proc::sh_push_arg(argv, str("--pgo-use=", spec.pgo_use[..])[..]); }
    if spec.opt_flag.len > 0 { proc::sh_push_arg(argv, spec.opt_flag[..]); }
    if spec.target.len > 0 {
        proc::sh_push_arg(argv, "--target");
        proc::sh_push_arg(argv, spec.target[..]);
    }
    if spec.cc.len > 0 {
        proc::sh_push_arg(argv, "--cc");
        proc::sh_push_arg(argv, spec.cc[..]);
    }
    push_flags(argv, spec.extra[..]);
    proc::sh_push_arg(argv, spec.root[..]);
    if spec.out_exe.len > 0 {
        proc::sh_push_arg(argv, "-o");
        proc::sh_push_arg(argv, spec.out_exe[..]);
    }
    return exec_argv(argv[..]);
}

// External environment runners (`Wsl`, `Podman`, `Wasmtime`) for cross-OS steps.
fn run_wsl(distro: const u8[:], bash_cmd: const u8[:]) -> proc::Out {
    if distro.len == 0 { return sh"wsl -- bash -lc ${bash_cmd}".run(); }
    return sh"wsl -d ${distro} -- bash -lc ${bash_cmd}".run();
}

fn run_podman(image: const u8[:], workdir: const u8[:], cmd: const u8[:]) -> proc::Out {
    return sh"podman run --rm -v ${workdir}:/work -w /work ${image} sh -c ${cmd}".run();
}

fn run_wasmtime(wasm_path: const u8[:], extra_args: const (const u8[:])[:] = []) -> proc::Out {
    return sh"wasmtime ${wasm_path} ${extra_args}".run();
}

// Execute a WASI preview1 `.wasm` module directly via Node.js built-in `node:wasi` (Node >= 20).
fn run_wasm_node(wasm_path: const u8[:], extra_args: const (const u8[:])[:] = [],
                 preopen_dir: const u8[:] = "") -> proc::Out {
    let script = "import { WASI } from 'node:wasi'; import { readFile } from 'node:fs/promises'; const [p, pre, ...a] = process.argv.slice(1); const wasi = new WASI({ version: 'preview1', args: [p, ...a], env: process.env, preopens: pre ? { [pre]: pre, '.': pre } : {} }); const m = await WebAssembly.compile(await readFile(p)); const i = await WebAssembly.instantiate(m, wasi.getImportObject()); process.exitCode = wasi.start(i) ?? 0;";
    var argv: u8[>..] = [];
    proc::sh_push_arg(argv, "node");
    proc::sh_push_arg(argv, "--no-warnings");
    proc::sh_push_arg(argv, "--input-type=module");
    proc::sh_push_arg(argv, "-e");
    proc::sh_push_arg(argv, script);
    proc::sh_push_arg(argv, "--");
    proc::sh_push_arg(argv, wasm_path);
    proc::sh_push_arg(argv, preopen_dir);
    for a in extra_args { proc::sh_push_arg(argv, a); }
    return exec_argv(argv[..]);
}
