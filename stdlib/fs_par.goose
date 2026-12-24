// Multi-threaded work-stealing `d_type`-aware directory walker (`stdlib/fs_par.goose`).
// Uses Linux `openat` FD-chaining + `getdents64` and Windows `NtQueryDirectoryFile`
// with adaptive 2-level seed expansion and dynamic pull-based work-stealing over lock-free
// mailboxes so skewed subtrees never starve idle workers.
import std, os, fs;

namespace fs_par;

struct WalkInitMsg {
    opts:   fs::WalkOpts,
    gi_hdr: u8[>..],
}

struct WalkPullMsg {
    wid: i64,
}

struct WalkBatchMsg {
    done:    bool,
    depth:   i32,
    payload: u8[>..],
}

struct WalkOutMsg {
    entries: u8[>..],
}

#if TARGET_OS != "wasi" {
    thread_fn walk_worker(reply_to: i64) {
        let init = mget<WalkInitMsg>();
        var gi = fs::GitIgnore { .. };
        var goff: i64 = 0;
        fs::unpack_gitignore(init.gi_hdr[..], goff, gi);
        var local_out: u8[>..] = [];
        let my_id = worker_id();
        loop {
            let _ = mput(reply_to, WalkPullMsg { wid: my_id });
            let batch = mget<WalkBatchMsg>();
            if batch.done { break; }
            let p = batch.payload[..];
            var off: i64 = 0;
            while off < p.len {
                let fstart = off;
                let zf = find_byte(p[fstart..], 0);
                let fend = if zf >= 0 { fstart + zf } else { p.len };
                let full = p[fstart..fend];
                off = if zf >= 0 { fend + 1 } else { p.len };
                let rstart = off;
                let zr = find_byte(p[rstart..], 0);
                let rend = if zr >= 0 { rstart + zr } else { p.len };
                let rel = p[rstart..rend];
                off = if zr >= 0 { rend + 1 } else { p.len };
                if full.len > 0 {
                    let _ = fs::walk_subtree_dfs(full, rel, batch.depth, gi, init.opts, local_out);
                }
            }
        }
        let _ = mput(reply_to, WalkOutMsg { entries: copy(local_out) });
    }
}

// Fast `d_type`-aware parallel directory walker using `openat`+`getdents64` / `NtQueryDirectoryFile`
// with adaptive seed expansion and dynamic pull-based work-stealing across `thread_fn` workers.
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

        // Adaptive depth-2 seed expansion when top-level has few directories (e.g. single `src/`),
        // exposing parallelism before work-stealing dispatch (skipped when `.gitignore` exists in child).
        if nw > 1 && seeds.len < nw * 4 && (opts.max_depth < 0 || opts.max_depth > 2) {
            var expanded_text: u8[>..]          = [];
            var expanded:      fs::DirTask[>..] = [];
            var sub_raw:       u8[>..]          = [];
            var child_r:       u8[>..]          = [];
            for si in 0..seeds.len {
                let st = seeds[si];
                let sfull = seed_text[st.full_off..st.full_off + st.full_len];
                let srel = seed_text[st.rel_off..st.rel_off + st.rel_len];
                sub_raw.clear();
                var has_nested_gi = false;
                if read_dir_fast(sfull, sub_raw) {
                    if opts.respect_gitignore {
                        var gp: i64 = 0;
                        while gp < sub_raw.len {
                            let k = sub_raw[gp];
                            gp += 1;
                            let ns = gp;
                            let z = find_byte(sub_raw[ns..], 0);
                            let ne = if z >= 0 { ns + z } else { sub_raw.len };
                            let nm = sub_raw[ns..ne];
                            gp = if z >= 0 { ne + 1 } else { sub_raw.len };
                            if (k == 'f' || k == 'l') && (nm == ".gitignore" || nm == ".ignore") {
                                has_nested_gi = true;
                                break;
                            }
                        }
                    }
                    if !has_nested_gi {
                        var sp: i64 = 0;
                        loop {
                            let kind, ns, ne = fs::next_fast_entry(sub_raw[..], sp, opts);
                            if kind == 0 { break; }
                            let name = sub_raw[ns..ne];
                            child_f.clear();
                            fs::join(child_f, sfull, name);
                            child_r.clear();
                            fs::join(child_r, srel, name);
                            let is_d = kind == 'd';
                            if opts.respect_gitignore && fs::is_ignored(root_gi, child_r[..], is_d) { continue; }
                            if is_d {
                                if opts.include_dirs { fs::arena_push(out, 'd', child_f[..]); }
                                let fo = expanded_text.len as! i32;
                                expanded_text.append(child_f[..]);
                                let ro = expanded_text.len as! i32;
                                expanded_text.append(child_r[..]);
                                expanded.push(fs::DirTask {
                                    full_off: fo,
                                    full_len: child_f.len as! i32,
                                    rel_off:  ro,
                                    rel_len:  child_r.len as! i32,
                                    depth:    2,
                                    rule_end: -1,
                                });
                            } else if kind == 'f' {
                                if opts.include_files { fs::arena_push(out, 'f', child_f[..]); }
                            } else if kind == 'l' {
                                if opts.include_symlinks { fs::arena_push(out, 'l', child_f[..]); }
                            }
                        }
                        continue;
                    }
                }
                // Keep unexpanded seed if unreadable or has its own `.gitignore`.
                let fo = expanded_text.len as! i32;
                expanded_text.append(sfull);
                let ro = expanded_text.len as! i32;
                expanded_text.append(srel);
                expanded.push(fs::DirTask {
                    full_off: fo,
                    full_len: st.full_len,
                    rel_off:  ro,
                    rel_len:  st.rel_len,
                    depth:    st.depth,
                    rule_end: -1,
                });
            }
            seed_text.clear();
            seed_text.append(expanded_text[..]);
            seeds.clear();
            for i in 0..expanded.len { seeds.push(expanded[i]); }
        }

        if seeds.len == 0 { return true; }
        if nw > seeds.len { nw = seeds.len; }
        if nw > 1 {
            var gi_hdr: u8[>..] = [];
            fs::pack_gitignore(gi_hdr, root_gi);

            let reply_to = worker_id();
            var wids: i64[>..] = [];
            for _ in 0..nw {
                let tid = thread_spawn(walk_worker, reply_to);
                wids.push(tid);
                let _ = mput(tid, WalkInitMsg {
                    opts:   opts,
                    gi_hdr: copy(gi_hdr),
                });
            }

            // Dynamic pull-based work-stealing loop: workers request the next chunk as soon as idle.
            var next_seed: i64 = 0;
            var active_w:  i64 = nw;
            var pay:       u8[>..] = [];
            while active_w > 0 {
                let req = mget<WalkPullMsg>();
                if next_seed >= seeds.len {
                    let _ = mput(req.wid, WalkBatchMsg { done: true, depth: 0, payload: [] });
                    active_w -= 1;
                } else {
                    let first_depth = seeds[next_seed].depth;
                    let rem = seeds.len - next_seed;
                    var take = rem / (nw * 2);
                    if take < 1 { take = 1; }
                    if take > 4 { take = 4; }
                    pay.clear();
                    var taken: i64 = 0;
                    while taken < take && next_seed < seeds.len && seeds[next_seed].depth == first_depth {
                        let t = seeds[next_seed];
                        pay.append(seed_text[t.full_off..t.full_off + t.full_len]);
                        pay.push(0);
                        pay.append(seed_text[t.rel_off..t.rel_off + t.rel_len]);
                        pay.push(0);
                        next_seed += 1;
                        taken += 1;
                    }
                    let _ = mput(req.wid, WalkBatchMsg {
                        done:    false,
                        depth:   first_depth,
                        payload: copy(pay),
                    });
                }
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
