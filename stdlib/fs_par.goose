// Multi-threaded `d_type`-aware directory walker (`stdlib/fs_par.goose`).
// Separated from `stdlib/fs.goose` so single-threaded scripts importing `fs` pay zero
// `thread_fn` startup/warning overhead and remain 100% JIT-compatible with `return ... from`.
import std, os, fs;

namespace fs_par;

// Single-payload message (`mput` structs allow one trailing resizable field).
struct WalkJobMsg {
    opts:    fs::WalkOpts,
    payload: u8[>..],
}

struct WalkOutMsg {
    entries: u8[>..],
}

#if TARGET_OS != "wasi" {
    thread_fn walk_worker(reply_to: i64) {
        let job = mget<WalkJobMsg>();
        let p = job.payload[..];
        var gi = fs::GitIgnore { .. };
        var off: i64 = 0;
        fs::unpack_gitignore(p, off, gi);
        var local_out: u8[>..] = [];
        while off < p.len {
            let fstart = off;
            while off < p.len && p[off] != 0 { off += 1; }
            let full = p[fstart..off];
            if off < p.len { off += 1; }
            let rstart = off;
            while off < p.len && p[off] != 0 { off += 1; }
            let rel = p[rstart..off];
            if off < p.len { off += 1; }
            if full.len > 0 { let _ = fs::walk_subtree_dfs(full, rel, 1, gi, job.opts, local_out); }
        }
        let _ = mput(reply_to, WalkOutMsg { entries: copy(local_out) });
    }
}

// Fast `d_type`-aware parallel directory walker using `getdents64` / `FindFirstFileExW`
// and lock-free per-worker `thread_fn` sharding with hierarchical `.gitignore` support.
fn walk_parallel(root: const u8[:], opts: fs::WalkOpts, out: fs::PathArena&) -> bool {
    if !is_dir(root) { return false; }
    if opts.max_depth == 0 { return true; }
    var raw: u8[>..] = [];
    if !read_dir_fast(root, raw) { return false; }
    var root_gi = fs::GitIgnore { .. };
    var scratch: u8[>..] = [];
    if opts.respect_gitignore { fs::ignore_load_from_raw(root_gi, "", root, raw[..], scratch); }

    var seed_text: u8[>..]          = [];
    var seeds:     fs::DirTask[>..] = [];
    var child_f:   u8[>..]          = [];

    var pos: i64 = 0;
    loop {
        let kind, ns, ne = fs::next_fast_entry(raw[..], pos, opts);
        if kind == 0 { break; }
        let name = raw[ns..ne];

        let is_d = kind == 'd';
        if opts.respect_gitignore && fs::is_ignored(root_gi, name, is_d) { continue; }

        child_f.clear();
        fs::join(child_f, root, name);

        if is_d {
            if opts.include_dirs { fs::arena_push(out, 'd', child_f[..]); }
            if opts.max_depth < 0 || 1 < opts.max_depth {
                let fo = seed_text.len as! i32;
                seed_text.append(child_f[..]);
                let ro = seed_text.len as! i32;
                seed_text.append(name);
                seeds.push(fs::DirTask {
                    full_off: fo,
                    full_len: child_f.len as! i32,
                    rel_off:  ro,
                    rel_len:  name.len as! i32,
                    depth:    1,
                    rule_end: -1,
                });
            }
        } else if kind == 'f' {
            if opts.include_files { fs::arena_push(out, 'f', child_f[..]); }
        } else if kind == 'l' {
            if opts.include_symlinks { fs::arena_push(out, 'l', child_f[..]); }
        }
    }

    if seeds.len == 0 { return true; }

    #if TARGET_OS != "wasi" {
        let hw = hardware_threads();
        var nw = if hw > 1 { hw } else { 1 };
        if nw > seeds.len { nw = seeds.len; }
        if nw > 1 {
            var gi_hdr: u8[>..] = [];
            fs::pack_gitignore(gi_hdr, root_gi);

            let reply_to = worker_id();
            var wids: i64[>..] = [];
            var pay:  u8[>..]  = [];
            for w in 0..nw {
                let tid = thread_spawn(walk_worker, reply_to);
                wids.push(tid);
                pay.clear();
                pay.append(gi_hdr[..]);
                var si = w;
                while si < seeds.len {
                    let t = seeds[si];
                    pay.append(seed_text[t.full_off..t.full_off + t.full_len]);
                    pay.push(0);
                    pay.append(seed_text[t.rel_off..t.rel_off + t.rel_len]);
                    pay.push(0);
                    si += nw;
                }
                let _ = mput(tid, WalkJobMsg {
                    opts:    opts,
                    payload: copy(pay),
                });
            }
            for _ in 0..nw {
                let res = mget<WalkOutMsg>();
                fs::append_packed_entries(res.entries[..], out);
            }
            for tid in wids { thread_wait(tid); }
            return true;
        }
    }

    var local_out: u8[>..] = [];
    for si in 0..seeds.len {
        let t = seeds[si];
        let _ = fs::walk_subtree_dfs(seed_text[t.full_off..t.full_off + t.full_len],
                                     seed_text[t.rel_off..t.rel_off + t.rel_len],
                                     t.depth, root_gi, opts, local_out);
    }
    fs::append_packed_entries(local_out[..], out);
    return true;
}
