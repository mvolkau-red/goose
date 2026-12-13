// Multi-threaded `d_type`-aware directory walker (`stdlib/fs_par.goose`).
// Separated from `stdlib/fs.goose` so single-threaded scripts importing `fs` pay zero
// `thread_fn` startup/warning overhead and remain 100% JIT-compatible with `return ... from`.
import std, os, fs;

namespace fs_par;

// Single-payload message (`mput` structs allow one trailing resizable field).
struct WalkJobMsg {
    opts:        fs::WalkOpts,
    gi_text_len: i64,
    gi_n_rules:  i64,
    payload:     u8[>..],
}

struct WalkOutMsg {
    entries: u8[>..],
}

fn push_u32_le(out: u8[>..]&, v: i32) {
    let u = v as! u32;
    out.push((u & 255) as! u8);
    out.push(((u >> 8) & 255) as! u8);
    out.push(((u >> 16) & 255) as! u8);
    out.push(((u >> 24) & 255) as! u8);
}

pure fn read_i32_le(b: const u8[:], at: i64) -> i32 {
    return (load_le32(b, at) as! u32) as! i32;
}

#if TARGET_OS != "wasi" {
    thread_fn walk_worker(reply_to: i64) {
        let job = mget<WalkJobMsg>();
        let p = job.payload[..];
        var gi = fs::GitIgnore { .. };
        var off: i64 = 0;
        if job.gi_text_len > 0 {
            gi.text.append(p[0..job.gi_text_len]);
            off = job.gi_text_len;
        }
        for _ in 0..job.gi_n_rules {
            let po = read_i32_le(p, off);
            let pl = read_i32_le(p, off + 4);
            let doff = read_i32_le(p, off + 8);
            let dl = read_i32_le(p, off + 12);
            let flags = p[off + 16];
            off += 17;
            gi.rules.push(fs::IgnoreRule {
                pat_off:   po,
                pat_len:   pl,
                dir_off:   doff,
                dir_len:   dl,
                neg:       (flags & 1) != 0,
                dir_only:  (flags & 2) != 0,
                has_slash: (flags & 4) != 0,
            });
        }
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
    var root_gi = fs::GitIgnore { .. };
    var scratch: u8[>..] = [];
    if opts.respect_gitignore { fs::ignore_load_dir(root_gi, "", root, scratch); }

    var raw: u8[>..] = [];
    if !read_dir_fast(root, raw) { return false; }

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
            gi_hdr.append(root_gi.text[..]);
            for i in 0..root_gi.rules.len {
                let r = root_gi.rules[i];
                push_u32_le(gi_hdr, r.pat_off);
                push_u32_le(gi_hdr, r.pat_len);
                push_u32_le(gi_hdr, r.dir_off);
                push_u32_le(gi_hdr, r.dir_len);
                var fl: u8 = 0;
                if r.neg { fl |= 1; }
                if r.dir_only { fl |= 2; }
                if r.has_slash { fl |= 4; }
                gi_hdr.push(fl);
            }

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
                    opts:        opts,
                    gi_text_len: root_gi.text.len,
                    gi_n_rules:  root_gi.rules.len,
                    payload:     copy(pay),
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
