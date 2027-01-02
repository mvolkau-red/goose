#!/usr/bin/env -S goose run
// Parallel Goose-native fixture runner with content-addressed caching (Track 3).
// Usage: goose run test/runner.goose -- <goose-exe> [dir] [jobs]
import std;
import os;
import proc;
import fs;
import test;

struct RunJob { idx: i64, expect_abort: bool, path: u8[256], path_len: i64, exe: u8[256], exe_len: i64 }
struct RunRes { idx: i64, ok: bool }

pure fn fnv1a(data: const u8[:], seed: u64 = 14695981039346656037) -> u64 {
    var h = seed;
    for b in data { h = (h ^ b) * 1099511628211; }
    return h;
}

fn copy_fixed(dst: u8[256]&, src: const u8[:]) -> i64 {
    let n = if src.len < 256 { src.len } else { 256 };
    for i in 0..n { dst[i] = src[i]; }
    return n;
}

thread_fn fixture_worker() {
    loop {
        let job = mget<RunJob>();
        if job.idx < 0 { break; }
        var out: u8[>..] = [];
        var err: u8[>..] = [];
        let rc = proc::run3(job.exe[..job.exe_len], "run", job.path[..job.path_len], out, err);
        let ok = if job.expect_abort { rc != 0 } else { rc == 0 };
        let _ = mput(-1, RunRes { idx: job.idx, ok: ok });
    }
}

fn main() {
    var exe: u8[>..] = [];
    var root: u8[>..] = [];
    var jobs: i64 = 4;
    if arg_count() >= 2 { arg(1, exe); } else { exe.append("build_win/goose.exe"); }
    if arg_count() >= 3 { arg(2, root); } else { root.append("test/coroutines"); }
    if arg_count() >= 4 {
        var jstr: u8[>..] = [];
        arg(3, jstr);
        let parsed, ok = parse_int(jstr);
        if ok && parsed > 0 { jobs = parsed; }
    }

    var ver_out: u8[>..] = [];
    var ver_err: u8[>..] = [];
    let _ = proc::run2(exe, "--version", ver_out, ver_err);
    let ver_hash = fnv1a(ver_out);

    var cache_dir: u8[>..] = [];
    let _ = temp_dir(cache_dir);
    var cdir: u8[>..] = [];
    fs::join(cdir, cache_dir, "goose_runner_cache");
    let _ = fs::make_dirs(cdir);

    var files: u8[>..] = [];
    if !fs::glob(root, "*.goose", files) {
        print("error: cannot scan ", root);
        exit(1);
    }

    var path_offs: i64[>..] = [];
    var path_lens: i64[>..] = [];
    var pos: i64 = 0;
    while pos < files.len {
        var eol = pos;
        while eol < files.len && files[eol] != '\n' { eol += 1; }
        if eol > pos { path_offs.push(pos); path_lens.push(eol - pos); }
        pos = if eol < files.len { eol + 1 } else { eol };
    }

    var workers: i64[>..] = [];
    let max_workers = if jobs < path_offs.len { jobs } else { path_offs.len };

    var suite = test::begin(0);
    var pending: i64 = 0;
    var cached_hits: i64 = 0;
    var cache_hashes: u64[>..] = [];
    cache_hashes.resize(path_offs.len, 0);

    for i in 0..path_offs.len {
        let p = files[path_offs[i]..path_offs[i] + path_lens[i]];
        var src: u8[>..] = [];
        let _ = read_file(p, src);
        let h = fnv1a(src, ver_hash);
        cache_hashes[i] = h;
        var mark: u8[>..] = [];
        format(mark, cdir, "/", h, ".ok");
        if file_exists(mark) {
            cached_hits += 1;
            test::check(suite, fs::stem(p), true);
            continue;
        }
        if workers.len == 0 {
            for _ in 0..max_workers { workers.push(thread_spawn(fixture_worker)); }
        }
        var aborts_path: u8[>..] = [];
        format(aborts_path, "test/expected/", fs::stem(p), ".aborts");
        var job = default<RunJob>();
        job.idx = i;
        job.expect_abort = file_exists(aborts_path);
        job.path_len = copy_fixed(job.path, p);
        job.exe_len = copy_fixed(job.exe, exe);
        let _ = mput(workers[pending % workers.len], job);
        pending += 1;
    }

    for _ in 0..pending {
        let res = mget<RunRes>();
        let p = files[path_offs[res.idx]..path_offs[res.idx] + path_lens[res.idx]];
        test::check(suite, fs::stem(p), res.ok);
        if res.ok {
            var mark: u8[>..] = [];
            format(mark, cdir, "/", cache_hashes[res.idx], ".ok");
            let _ = write_file(mark, "ok\n");
        }
    }
    var stop = default<RunJob>();
    stop.idx = -1;
    for w in workers { let _ = mput(w, stop); }
    for w in workers { thread_wait(w); }

    print("(parallel workers: ", workers.len, ", cache hits: ", cached_hits, ")");
    let code = test::finish(suite, "runner.goose");
    if code != 0 { exit(code); }
}
