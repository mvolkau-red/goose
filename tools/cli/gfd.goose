// Pure-Goose high-speed parallel file finder (`gfd`, Phase 32B — vs fd / bfs / bfd).
// 0 C deps, 0 unsafe, fused parallel `d_type` walk + inline worker filtering into flat
// `u8[>..]` output buffers (zero wasted open() per dir, zero intermediate `PathArena`).
import std, os, fs, regex, json;

struct FdOpts {
    has_pat:     bool = false,
    glob_mode:   bool = false,
    fixed_mode:  bool = false,
    ignore_case: bool = false,
    full_path:   bool = false,
    hidden:      bool = false,
    no_ignore:   bool = false,
    print0:      bool = false,
    json_out:    bool = false,
    type_mask:   u8   = 0, // bit0='f', bit1='d', bit2='l' (0 => all)
    max_depth:   i64  = -1,
    max_results: i64  = -1,
    threads:     i64  = 0,
}

// Single-payload worker message:
//   [4B pat_len][pat]
//   [4B ext_blob_len][(<ext>\0)*] (lowercased extensions without leading '.')
//   [packed GitIgnore via `fs::pack_gitignore`]
//   [seeds: (<full>\0<rel>\0<depth i32>)*]
struct FdJobMsg {
    opts:    FdOpts,
    payload: u8[>..],
}

struct FdOutMsg {
    count: i64 = 0,
    out:   u8[>..],
}

root struct ExtList {
    text: u8[>..],
    offs: i32[>..],
    lens: i32[>..],
}

fn excl_add(ex: ExtList&, pat_in: const u8[:]) {
    var norm: u8[>..] = [];
    for b in pat_in { norm.push(if b == '\\' { '/' } else { b }); }
    var lo: i64 = 0;
    var hi = norm.len;
    while lo + 1 < hi && norm[lo] == '.' && norm[lo + 1] == '/' { lo += 2; }
    while hi > lo + 1 && norm[hi - 1] == '/' { hi -= 1; }
    if hi <= lo { return; }
    let off = ex.text.len as! i32;
    ex.text.append(norm[lo..hi]);
    ex.offs.push(off);
    ex.lens.push((hi - lo) as! i32);
}

pure fn excl_matches(ex: const ExtList&, rel: const u8[:], name: const u8[:]) -> bool {
    if ex.offs.len == 0 { return false; }
    for k in 0..ex.offs.len {
        let p = ex.text[ex.offs[k]..ex.offs[k] + ex.lens[k]];
        let has_sl = find_byte(p, '/') >= 0;
        let hit = if has_sl { fs::path_glob_match(p, rel) } else { fs::seg_glob_match(p, name) };
        if hit { return true; }
    }
    return false;
}

pure fn has_upper(s: const u8[:]) -> bool {
    for b in s { if b >= 'A' && b <= 'Z' { return true; } }
    return false;
}

fn ext_add(el: ExtList&, e_in: const u8[:]) {
    var e = e_in;
    if e.len > 0 && e[0] == '.' { e = e[1..]; }
    if e.len == 0 { return; }
    let off = el.text.len as! i32;
    for b in e { el.text.push(if b >= 'A' && b <= 'Z' { b + 32 } else { b }); }
    el.offs.push(off);
    el.lens.push(e.len as! i32);
}

// Case-insensitive `.<ext>` suffix check (supports multi-dot extensions like `-e tar.gz`).
pure fn ext_matches(el: const ExtList&, name: const u8[:]) -> bool {
    if el.offs.len == 0 { return true; }
    for k in 0..el.offs.len {
        let want = el.text[el.offs[k]..el.offs[k] + el.lens[k]];
        if name.len <= want.len + 1 { continue; }
        let dot_pos = name.len - want.len - 1;
        if name[dot_pos] != '.' { continue; }
        var eq = true;
        for j in 0..want.len {
            var c = name[dot_pos + 1 + j];
            if c >= 'A' && c <= 'Z' { c += 32; }
            if c != want[j] { eq = false; break; }
        }
        if eq { return true; }
    }
    return false;
}

pure fn kind_bit(kind: u8) -> u8 {
    if kind == 'f' { return 1; }
    if kind == 'd' { return 2; }
    if kind == 'l' { return 4; }
    return 0;
}

fn to_lower_into(dst: u8[>..]&, src: const u8[:]) {
    dst.clear();
    for b in src { dst.push(if b >= 'A' && b <= 'Z' { b + 32 } else { b }); }
}

fn normalize_glob_into(dst: u8[>..]&, src: const u8[:], lower: bool) {
    dst.clear();
    for b in src {
        var c = if b == '\\' { '/' } else { b };
        if lower && c >= 'A' && c <= 'Z' { c += 32; }
        dst.push(c);
    }
}

fn entry_matches(kind: u8, full: const u8[:], name: const u8[:],
                 opts: FdOpts, el: const ExtList&, pat: const u8[:], pat_norm: const u8[:],
                 re: regex::Regex&, scratch: u8[>..]&) -> bool {
    if opts.type_mask != 0 && (opts.type_mask & kind_bit(kind)) == 0 { return false; }
    if el.offs.len > 0 && (kind == 'd' || !ext_matches(el, name)) { return false; }
    if !opts.has_pat { return true; }
    let target = if opts.full_path { full } else { name };
    if opts.fixed_mode {
        if opts.ignore_case {
            to_lower_into(scratch, target);
            return find_bytes(scratch[..], pat_norm) >= 0;
        }
        return find_bytes(target, pat) >= 0;
    }
    if opts.glob_mode {
        normalize_glob_into(scratch, target, opts.ignore_case);
        return if opts.full_path { fs::path_glob_match(pat_norm, scratch[..]) }
               else { fs::seg_glob_match(pat_norm, scratch[..]) };
    }
    return regex::is_match(re, target);
}

fn emit_entry(out: u8[>..]&, opts: FdOpts, kind: u8, path: const u8[:]) {
    if opts.json_out {
        out.append("{\"path\":");
        json::format_string(out, path);
        out.append(",\"kind\":\"");
        out.push(kind);
        out.append("\"}\n");
        return;
    }
    out.append(path);
    out.push(if opts.print0 { 0 } else { '\n' });
}

fn compile_fd_regex(pat: const u8[:], opts: FdOpts, err: u8[>..]&) -> regex::Regex, bool {
    if !opts.has_pat || opts.fixed_mode || opts.glob_mode {
        return regex::compile("", err), true;
    }
    if opts.ignore_case {
        var p: u8[>..] = [];
        p.append("(?i)");
        p.append(pat);
        let re = regex::compile(p[..], err);
        return re, err.len == 0;
    }
    let re = regex::compile(pat, err);
    return re, err.len == 0;
}

fn walk_fd_dir(root_full: const u8[:], root_rel: const u8[:], start_depth: i64,
               base_gi: const fs::GitIgnore&, el: const ExtList&, ex: const ExtList&, opts: FdOpts,
               pat: const u8[:], pat_norm: const u8[:], re: regex::Regex&, out: u8[>..]&) -> i64 {
    let wopts = fs::WalkOpts {
        respect_gitignore: !opts.no_ignore,
        include_hidden:    opts.hidden,
        max_depth:         opts.max_depth,
        ..
    };
    var gi = fs::GitIgnore { .. };
    if wopts.respect_gitignore {
        gi.text.append(base_gi.text[..]);
        for i in 0..base_gi.rules.len { gi.rules.push(base_gi.rules[i]); }
    }

    var pbuf:  u8[>..]          = [];
    var stack: fs::DirTask[>..] = [];
    let foff = pbuf.len as! i32;
    pbuf.append(root_full);
    let roff = pbuf.len as! i32;
    pbuf.append(root_rel);
    stack.push(fs::DirTask {
        full_off: foff, full_len: root_full.len as! i32,
        rel_off:  roff, rel_len: root_rel.len as! i32,
        depth:    start_depth as! i32, rule_end: -1,
    });

    var cur_full: u8[>..] = [];
    var cur_rel:  u8[>..] = [];
    var raw:      u8[>..] = [];
    var scratch:  u8[>..] = [];
    var child_f:  u8[>..] = [];
    var child_r:  u8[>..] = [];
    var mscratch: u8[>..] = [];
    var open_fds: i64     = 0;
    var count:    i64     = 0;

    while stack.len > 0 {
        let task = stack.pop();
        if task.rule_end == -2 {
            if task.parent_fd >= 0 {
                dir_close(task.parent_fd);
                open_fds -= 1;
            }
            continue;
        }
        if task.rule_end >= 0 {
            gi.rules.resize(task.rule_end, fs::IgnoreRule { .. });
            gi.text.resize(task.full_off, 0);
            continue;
        }
        cur_full.clear();
        cur_full.append(pbuf[task.full_off..task.full_off + task.full_len]);
        cur_rel.clear();
        cur_rel.append(pbuf[task.rel_off..task.rel_off + task.rel_len]);
        pbuf.resize(task.full_off, 0);

        raw.clear();
        var cur_fd: i64 = -1;
        if TARGET_OS == "linux" {
            if task.parent_fd >= 0 && task.name_len > 0 && task.name_len <= cur_full.len {
                cur_fd = dir_openat(task.parent_fd, cur_full[cur_full.len - task.name_len..]);
            } else if open_fds < 48 {
                cur_fd = dir_open(cur_full[..]);
            }
        }
        let ok_read = if cur_fd >= 0 { read_dir_fast_fd(cur_fd, raw) } else { read_dir_fast(cur_full[..], raw) };
        if !ok_read {
            if cur_fd >= 0 { dir_close(cur_fd); }
            continue;
        }
        let saved_rules = gi.rules.len as! i32;
        let saved_text = gi.text.len as! i32;
        if wopts.respect_gitignore {
            fs::ignore_load_from_raw(gi, cur_rel[..], cur_full[..], raw[..], scratch);
            if gi.rules.len > saved_rules {
                stack.push(fs::DirTask {
                    full_off: saved_text, full_len: 0, rel_off: 0, rel_len: 0,
                    depth:    0, rule_end: saved_rules,
                });
            } else if gi.text.len > saved_text {
                gi.text.resize(saved_text, 0);
            }
        }

        var child_pfd: i32 = -1;
        var fd_sentinel_idx: i64 = -1;
        if cur_fd >= 0 && open_fds < 48 && (opts.max_depth < 0 || task.depth + 1 < opts.max_depth) {
            fd_sentinel_idx = stack.len;
            stack.push(fs::DirTask {
                full_off: 0, full_len: 0, rel_off: 0, rel_len: 0,
                depth: 0, rule_end: -2, parent_fd: cur_fd as! i32,
            });
            child_pfd = cur_fd as! i32;
        }

        let next_depth = task.depth + 1;
        var pos: i64 = 0;
        loop {
            let kind, ns, ne = fs::next_fast_entry(raw[..], pos, wopts);
            if kind == 0 { break; }
            let name = raw[ns..ne];
            let is_d = kind == 'd';
            // CP-152: Filter non-directories BEFORE `fs::join` when `!opts.full_path`!
            if !is_d && !opts.full_path {
                if !entry_matches(kind, "", name, opts, el, pat, pat_norm, re, mscratch) { continue; }
            }

            if wopts.respect_gitignore || ex.offs.len > 0 {
                child_r.clear();
                if cur_rel.len == 0 { child_r.append(name); } else { fs::join(child_r, cur_rel[..], name); }
                if ex.offs.len > 0 && excl_matches(ex, child_r[..], name) { continue; }
                if wopts.respect_gitignore && fs::is_ignored(gi, child_r[..], is_d) { continue; }
            }
            child_f.clear();
            if cur_full[..] == "." { child_f.append(name); } else { fs::join(child_f, cur_full[..], name); }

            let matched = if !is_d && !opts.full_path { true }
                          else { entry_matches(kind, child_f[..], name, opts, el, pat, pat_norm, re, mscratch) };
            if matched {
                emit_entry(out, opts, kind, child_f[..]);
                count += 1;
            }
            if is_d && (opts.max_depth < 0 || next_depth < opts.max_depth) {
                let cf_off = pbuf.len as! i32;
                pbuf.append(child_f[..]);
                let cr_off = pbuf.len as! i32;
                let cr_len: i32 = if wopts.respect_gitignore {
                    pbuf.append(child_r[..]);
                    child_r.len as! i32
                } else { 0 };
                stack.push(fs::DirTask {
                    full_off: cf_off, full_len: child_f.len as! i32,
                    rel_off:  cr_off, rel_len: cr_len,
                    depth:    next_depth, rule_end: -1,
                    parent_fd: child_pfd, name_len: name.len as! i32,
                });
            }
        }
        if fd_sentinel_idx >= 0 {
            if stack.len == fd_sentinel_idx + 1 {
                let _ = stack.pop();
                dir_close(cur_fd);
            } else {
                open_fds += 1;
            }
        } else if cur_fd >= 0 {
            dir_close(cur_fd);
        }
    }
    return count;
}

#if TARGET_OS != "wasi" {
    thread_fn fd_worker(reply_to: i64) {
        let job = mget<FdJobMsg>();
        let p = job.payload[..];
        var off: i64 = 0;
        let pat_len = fs::read_i32_le(p, off) as i64;
        off += 4;
        let pat = p[off..off + pat_len];
        off += pat_len;
        var pat_norm: u8[>..] = [];
        if job.opts.glob_mode { normalize_glob_into(pat_norm, pat, job.opts.ignore_case); }
        else { to_lower_into(pat_norm, pat); }

        var err: u8[>..] = [];
        var re, ok_re = compile_fd_regex(pat, job.opts, err);

        let ext_len = fs::read_i32_le(p, off) as i64;
        off += 4;
        let ext_end = off + ext_len;
        var el = ExtList { .. };
        while off < ext_end {
            let es = off;
            while off < ext_end && p[off] != 0 { off += 1; }
            if off > es {
                let toff = el.text.len as! i32;
                el.text.append(p[es..off]);
                el.offs.push(toff);
                el.lens.push((off - es) as! i32);
            }
            if off < ext_end { off += 1; }
        }

        let ex_len = fs::read_i32_le(p, off) as i64;
        off += 4;
        let ex_end = off + ex_len;
        var ex = ExtList { .. };
        while off < ex_end {
            let es = off;
            while off < ex_end && p[off] != 0 { off += 1; }
            if off > es {
                let toff = ex.text.len as! i32;
                ex.text.append(p[es..off]);
                ex.offs.push(toff);
                ex.lens.push((off - es) as! i32);
            }
            if off < ex_end { off += 1; }
        }

        var gi = fs::GitIgnore { .. };
        fs::unpack_gitignore(p, off, gi);

        var out: u8[>..] = [];
        var cnt: i64     = 0;
        if ok_re {
            while off < p.len {
                let fs_s = off;
                while off < p.len && p[off] != 0 { off += 1; }
                let full = p[fs_s..off];
                if off < p.len { off += 1; }
                let rs_s = off;
                while off < p.len && p[off] != 0 { off += 1; }
                let rel = p[rs_s..off];
                if off < p.len { off += 1; }
                let depth = fs::read_i32_le(p, off) as i64;
                off += 4;
                cnt += walk_fd_dir(full, rel, depth, gi, el, ex, job.opts, pat, pat_norm[..], re, out);
            }
        }
        let _ = mput(reply_to, FdOutMsg { count: cnt, out: copy(out) });
    }
}

fn expand_fd_dir(dir_full: const u8[:], dir_rel: const u8[:], dir_depth: i64,
                 gi:  const fs::GitIgnore&, el: const ExtList&, ex: const ExtList&, opts: FdOpts,
                 pat: const u8[:], pat_norm: const u8[:], re: regex::Regex&,
                 raw: const u8[:], root_out: u8[>..]&, seed_text: u8[>..]&,
                 seeds: fs::DirTask[>..]&) -> i64 {
    let wopts = fs::WalkOpts {
        respect_gitignore: !opts.no_ignore,
        include_hidden:    opts.hidden,
        max_depth:         opts.max_depth,
        ..
    };
    let next_depth = dir_depth + 1;
    var child_f:  u8[>..] = [];
    var child_r:  u8[>..] = [];
    var mscratch: u8[>..] = [];
    var cnt:      i64     = 0;
    var pos:      i64     = 0;
    loop {
        let kind, ns, ne = fs::next_fast_entry(raw, pos, wopts);
        if kind == 0 { break; }
        let name = raw[ns..ne];
        let is_d = kind == 'd';
        // CP-152: Filter non-directories BEFORE `fs::join` when `!opts.full_path`!
        if !is_d && !opts.full_path {
            if !entry_matches(kind, "", name, opts, el, pat, pat_norm, re, mscratch) { continue; }
        }
        child_r.clear();
        if dir_rel.len == 0 { child_r.append(name); } else { fs::join(child_r, dir_rel, name); }
        if ex.offs.len > 0 && excl_matches(ex, child_r[..], name) { continue; }
        if wopts.respect_gitignore && fs::is_ignored(gi, child_r[..], is_d) { continue; }
        child_f.clear();
        if dir_full == "." { child_f.append(name); } else { fs::join(child_f, dir_full, name); }
        let matched = if !is_d && !opts.full_path { true }
                      else { entry_matches(kind, child_f[..], name, opts, el, pat, pat_norm, re, mscratch) };
        if matched {
            emit_entry(root_out, opts, kind, child_f[..]);
            cnt += 1;
        }
        if is_d && (opts.max_depth < 0 || next_depth < opts.max_depth) {
            let fo = seed_text.len as! i32;
            seed_text.append(child_f[..]);
            let ro = seed_text.len as! i32;
            seed_text.append(child_r[..]);
            seeds.push(fs::DirTask {
                full_off: fo, full_len: child_f.len as! i32,
                rel_off:  ro, rel_len: child_r.len as! i32,
                depth:    next_depth as! i32, rule_end: -1,
            });
        }
    }
    return cnt;
}

fn write_capped_fd(chunk: const u8[:], opts: FdOpts, emitted: i64&, truncated: bool&) {
    if chunk.len == 0 { return; }
    if opts.max_results < 0 {
        write_stdout(chunk);
        return;
    }
    if emitted >= opts.max_results {
        truncated = true;
        return;
    }
    let delim: u8 = if opts.print0 { 0 } else { '\n' };
    var pos: i64 = 0;
    while pos < chunk.len && emitted < opts.max_results {
        let d = find_byte(chunk[pos..], delim);
        if d < 0 {
            pos = chunk.len;
            emitted += 1;
            break;
        }
        pos += d + 1;
        emitted += 1;
    }
    if pos > 0 { write_stdout(chunk[..pos]); }
    if pos < chunk.len { truncated = true; }
}

fn find_root(root: const u8[:], pat: const u8[:], pat_norm: const u8[:], opts: FdOpts,
             el: const ExtList&, ex: const ExtList&, re: regex::Regex&,
             emitted: i64&, truncated: bool&) -> i64, bool {
    if !is_dir(root) { return 0, false; }
    if opts.max_depth == 0 { return 0, true; }
    var raw: u8[>..] = [];
    if !read_dir_fast(root, raw) { return 0, false; }
    var root_gi = fs::GitIgnore { .. };
    var scratch: u8[>..] = [];
    if !opts.no_ignore { fs::ignore_load_from_raw(root_gi, "", root, raw[..], scratch); }

    var seed_text: u8[>..]          = [];
    var seeds:     fs::DirTask[>..] = [];
    var root_out:  u8[>..]          = [];
    var total = expand_fd_dir(root, "", 0, root_gi, el, ex, opts, pat, pat_norm, re,
                              raw[..], root_out, seed_text, seeds);

    let hw = if opts.threads > 0 { opts.threads } else { min(hardware_threads(), 3) };
    var nw = if hw > 1 { hw } else { 1 };

    // Expand one extra level only when top-level dir has fewer subdirs than workers.
    if nw > 1 && seeds.len > 0 && seeds.len < nw && (opts.max_depth < 0 || opts.max_depth > 2) {
        var expanded: fs::DirTask[>..] = [];
        var sub_raw:  u8[>..]          = [];
        for i in 0..seeds.len {
            let s = seeds[i];
            let d_full = seed_text[s.full_off..s.full_off + s.full_len];
            let d_rel = seed_text[s.rel_off..s.rel_off + s.rel_len];
            sub_raw.clear();
            if !read_dir_fast(d_full, sub_raw) { continue; }
            var sub_gi = fs::GitIgnore { .. };
            if !opts.no_ignore { fs::ignore_load_from_raw(sub_gi, d_rel, d_full, sub_raw[..], scratch); }
            if sub_gi.rules.len == 0 {
                total += expand_fd_dir(d_full, d_rel, s.depth, root_gi, el, ex, opts, pat, pat_norm, re,
                                       sub_raw[..], root_out, seed_text, expanded);
            } else {
                expanded.push(s);
            }
        }
        seeds = copy(expanded);
    }

    if root_out.len > 0 { write_capped_fd(root_out[..], opts, emitted, truncated); }
    if seeds.len == 0 { return total, true; }
    if nw > seeds.len { nw = seeds.len; }

    #if TARGET_OS != "wasi" {
        if nw > 1 {
            var hdr: u8[>..] = [];
            fs::push_i32_le(hdr, pat.len as! i32);
            hdr.append(pat);

            var ext_blob: u8[>..] = [];
            for i in 0..el.offs.len {
                ext_blob.append(el.text[el.offs[i]..el.offs[i] + el.lens[i]]);
                ext_blob.push(0);
            }
            fs::push_i32_le(hdr, ext_blob.len as! i32);
            hdr.append(ext_blob[..]);

            var ex_blob: u8[>..] = [];
            for i in 0..ex.offs.len {
                ex_blob.append(ex.text[ex.offs[i]..ex.offs[i] + ex.lens[i]]);
                ex_blob.push(0);
            }
            fs::push_i32_le(hdr, ex_blob.len as! i32);
            hdr.append(ex_blob[..]);
            fs::pack_gitignore(hdr, root_gi);

            // Spawn `nw - 1` helper threads for partitions `1..nw`, run partition `0` on main!
            let reply_to = worker_id();
            var wids: i64[>..] = [];
            var pay:  u8[>..]  = [];
            for w in 1..nw {
                let tid = thread_spawn(fd_worker, reply_to);
                wids.push(tid);
                pay.clear();
                pay.append(hdr[..]);
                var si = w;
                while si < seeds.len {
                    let t = seeds[si];
                    pay.append(seed_text[t.full_off..t.full_off + t.full_len]);
                    pay.push(0);
                    pay.append(seed_text[t.rel_off..t.rel_off + t.rel_len]);
                    pay.push(0);
                    fs::push_i32_le(pay, t.depth);
                    si += nw;
                }
                let _ = mput(tid, FdJobMsg { opts: opts, payload: copy(pay) });
            }
            var main_out: u8[>..] = [];
            var si0:      i64     = 0;
            while si0 < seeds.len {
                let t = seeds[si0];
                total += walk_fd_dir(seed_text[t.full_off..t.full_off + t.full_len],
                                     seed_text[t.rel_off..t.rel_off + t.rel_len],
                                     t.depth, root_gi, el, ex, opts, pat, pat_norm, re, main_out);
                si0 += nw;
            }
            if main_out.len > 0 { write_capped_fd(main_out[..], opts, emitted, truncated); }
            for _ in 1..nw {
                let res = mget<FdOutMsg>();
                if res.out.len > 0 { write_capped_fd(res.out[..], opts, emitted, truncated); }
                total += res.count;
            }
            for tid in wids { thread_wait(tid); }
            return total, true;
        }
    }

    var out: u8[>..] = [];
    for i in 0..seeds.len {
        let t = seeds[i];
        total += walk_fd_dir(seed_text[t.full_off..t.full_off + t.full_len],
                             seed_text[t.rel_off..t.rel_off + t.rel_len],
                             t.depth, root_gi, el, ex, opts, pat, pat_norm, re, out);
    }
    if out.len > 0 { write_capped_fd(out[..], opts, emitted, truncated); }
    return total, true;
}

fn print_help() {
    write_stdout("gfd — pure-Goose parallel file finder (d_type + .gitignore + low RSS)\n");
    write_stdout("Usage: gfd [OPTIONS] [PATTERN] [PATH...]\n");
    write_stdout("Options:\n");
    write_stdout("  -e, --extension EXT       Filter by file extension (repeatable, incl. multi-dot)\n");
    write_stdout("  -E, --exclude GLOB        Exclude matching files and directories (repeatable)\n");
    write_stdout("      --max-results N       Stop emitting after N results\n");
    write_stdout("  -t, --type f|d|l          Filter by type: file, directory, symlink\n");
    write_stdout("  -g, --glob                Glob-based pattern matching\n");
    write_stdout("  -F, --fixed-strings       Literal substring pattern\n");
    write_stdout("  -i, --ignore-case         Case-insensitive search\n");
    write_stdout("  -s, --case-sensitive      Case-sensitive search (default: smart-case)\n");
    write_stdout("  -p, --full-path           Match pattern against full path\n");
    write_stdout("  -d, --max-depth N         Maximum traversal depth\n");
    write_stdout("  -H, --hidden              Include hidden files and directories\n");
    write_stdout("  -I, --no-ignore           Do not respect .gitignore files\n");
    write_stdout("  -0, --print0              Separate results by NUL byte\n");
    write_stdout("  -j, --threads N           Number of worker threads\n");
    write_stdout("      --json                Emit structured NDJSON output\n");
}

fn add_type_flag(opts: FdOpts&, val: const u8[:]) -> bool {
    if val == "f" || val == "file" { opts.type_mask |= 1; return true; }
    if val == "d" || val == "dir" || val == "directory" { opts.type_mask |= 2; return true; }
    if val == "l" || val == "symlink" { opts.type_mask |= 4; return true; }
    return false;
}

fn main() {
    let av = args();
    var opts = FdOpts { .. };
    var el = ExtList { .. };
    var ex = ExtList { .. };
    var pat:   u8[>..]            = [];
    var paths: (const u8[:])[>..] = [];
    var end_flags = false;
    var explicit_case = false;
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        i += 1;
        if !end_flags && a == "--" { end_flags = true; continue; }
        if !end_flags && a.len >= 2 && a[0] == '-' && a[1] == '-' {
            if a == "--help" { print_help(); exit(0); }
            else if a == "--glob" { opts.glob_mode = true; opts.fixed_mode = false; }
            else if a == "--fixed-strings" { opts.fixed_mode = true; opts.glob_mode = false; }
            else if a == "--ignore-case" { opts.ignore_case = true; explicit_case = true; }
            else if a == "--case-sensitive" { opts.ignore_case = false; explicit_case = true; }
            else if a == "--full-path" { opts.full_path = true; }
            else if a == "--hidden" { opts.hidden = true; }
            else if a == "--no-ignore" { opts.no_ignore = true; }
            else if a == "--print0" { opts.print0 = true; }
            else if a == "--json" { opts.json_out = true; }
            else if a == "--extension" && i < av.len { ext_add(el, av[i]); i += 1; }
            else if a == "--exclude" && i < av.len { excl_add(ex, av[i]); i += 1; }
            else if a == "--max-results" && i < av.len {
                let v, ok = fs::parse_nonneg_i64(av[i]);
                if !ok { write_stderr("gfd: invalid --max-results\n"); exit(2); }
                opts.max_results = v;
                i += 1;
            } else if a == "--type" && i < av.len {
                if !add_type_flag(opts, av[i]) { write_stderr("gfd: invalid --type\n"); exit(2); }
                i += 1;
            } else if a == "--max-depth" && i < av.len {
                let v, ok = fs::parse_nonneg_i64(av[i]);
                if !ok { write_stderr("gfd: invalid --max-depth\n"); exit(2); }
                opts.max_depth = v;
                i += 1;
            } else if a == "--threads" && i < av.len {
                let v, ok = fs::parse_nonneg_i64(av[i]);
                if !ok { write_stderr("gfd: invalid --threads\n"); exit(2); }
                opts.threads = v;
                i += 1;
            } else {
                write_stderr(str("gfd: unknown option: ", a, "\n")[..]);
                exit(2);
            }
            continue;
        }
        if !end_flags && a.len >= 2 && a[0] == '-' {
            var k: i64 = 1;
            while k < a.len {
                let c = a[k];
                k += 1;
                if c == 'g' { opts.glob_mode = true; opts.fixed_mode = false; }
                else if c == 'F' { opts.fixed_mode = true; opts.glob_mode = false; }
                else if c == 'i' { opts.ignore_case = true; explicit_case = true; }
                else if c == 's' { opts.ignore_case = false; explicit_case = true; }
                else if c == 'p' { opts.full_path = true; }
                else if c == 'H' { opts.hidden = true; }
                else if c == 'I' { opts.no_ignore = true; }
                else if c == '0' { opts.print0 = true; }
                else if c == 'e' {
                    let val = if k < a.len { a[k..] } else if i < av.len { i += 1; av[i - 1] } else { "" };
                    if val.len == 0 { write_stderr("gfd: -e requires an extension\n"); exit(2); }
                    ext_add(el, val);
                    break;
                } else if c == 'E' {
                    let val = if k < a.len { a[k..] } else if i < av.len { i += 1; av[i - 1] } else { "" };
                    if val.len == 0 { write_stderr("gfd: -E requires an exclude glob\n"); exit(2); }
                    excl_add(ex, val);
                    break;
                } else if c == 't' {
                    let val = if k < a.len { a[k..] } else if i < av.len { i += 1; av[i - 1] } else { "" };
                    if !add_type_flag(opts, val) { write_stderr("gfd: invalid -t type\n"); exit(2); }
                    break;
                } else if c == 'd' || c == 'j' {
                    let val = if k < a.len { a[k..] } else if i < av.len { i += 1; av[i - 1] } else { "" };
                    let v, ok = fs::parse_nonneg_i64(val);
                    if !ok { write_stderr("gfd: invalid numeric option\n"); exit(2); }
                    if c == 'd' { opts.max_depth = v; } else { opts.threads = v; }
                    break;
                } else {
                    write_stderr(str("gfd: unknown flag -", a[k - 1..k], "\n")[..]);
                    exit(2);
                }
            }
            continue;
        }
        if !opts.has_pat {
            pat.append(a);
            opts.has_pat = true;
        } else {
            paths.push(a);
        }
    }

    if !explicit_case && opts.has_pat && !has_upper(pat[..]) {
        opts.ignore_case = true;
    }

    var pat_norm: u8[>..] = [];
    if opts.glob_mode { normalize_glob_into(pat_norm, pat[..], opts.ignore_case); }
    else { to_lower_into(pat_norm, pat[..]); }
    var err: u8[>..] = [];
    var re, ok_re = compile_fd_regex(pat[..], opts, err);
    if !ok_re {
        write_stderr(str("gfd: ", err[..], "\n")[..]);
        exit(2);
    }

    if paths.len == 0 { paths.push("."); }
    var had_err = false;
    var emitted: i64 = 0;
    var total_found: i64 = 0;
    var truncated = false;
    for p in paths {
        let cnt, ok = find_root(p, pat[..], pat_norm[..], opts, el, ex, re, emitted, truncated);
        total_found += cnt;
        if !ok {
            write_stderr(str("gfd: ", p, ": No such directory\n")[..]);
            had_err = true;
        }
    }
    if truncated && !opts.print0 && !opts.json_out {
        var foot: u8[>..] = [];
        let next_r = max(opts.max_results * 2, opts.max_results + 50);
        format(foot, "[shown=", emitted, "/", total_found, " | next: -E <glob> | --max-results ", next_r, "]\n");
        write_stdout(foot[..]);
    }
    exit(if had_err { 1 } else { 0 });
}
