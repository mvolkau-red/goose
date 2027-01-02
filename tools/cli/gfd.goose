// Pure-Goose high-speed parallel file finder (`gfd`, Phase 32B — vs fd / bfs / bfd).
// 0 C deps, 0 unsafe, fused parallel `d_type` walk + inline worker filtering into flat
// `u8[>..]` output buffers (zero wasted open() per dir, zero intermediate `PathArena`).
import std, os, fs, regex, json, cli;
import gfork_search.code_features;

struct FdOpts {
    has_pat:      bool = false,
    glob_mode:    bool = false,
    fixed_mode:   bool = false,
    ignore_case:  bool = false,
    full_path:    bool = false,
    hidden:       bool = false,
    no_ignore:    bool = false,
    print0:       bool = false,
    json_out:     bool = false,
    map_mode:     bool = false, // CP-171c: compact polyglot symbol map
    dirty_only:   bool = false, // EXP-BLSD-2: opt-in git-dirty paths only
    tracked_only: bool = false, // 53C-GIT-DIRC-FASTWALK: opt-in .git/index (DIRC) tracked paths only
    type_mask:    u8   = 0, // bit0='f', bit1='d', bit2='l' (0 => all)
    max_depth:    i64  = -1,
    max_results:  i64  = -1,
    threads:      i64  = 0,
}

struct FdInitMsg {
    wid:     i64 = 0,
    opts:    FdOpts,
    payload: u8[>..],
}

struct FdSeedMsg {
    done:    bool = false,
    depth:   i32  = 0,
    payload: u8[>..], // `<full>\0<rel>`
}

struct FdOutMsg {
    wid:   i64 = 0,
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
        return regex::nothing(), true;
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

fn emit_map_entry(out: u8[>..]&, opts: FdOpts, path: const u8[:], dir_fd: i64, name: const u8[:],
                  fbuf: u8[>..]&, nbuf: u8[>..]&, syms: code_features::OutlineSym[>..]&) -> bool {
    // Skip prose Markdown docs in `--map` code symbol outlines (`dmax_superopt`).
    if (path.len >= 3 && eq_ignore_ascii_case(path[path.len - 3..], ".md")) ||
       (path.len >= 9 && eq_ignore_ascii_case(path[path.len - 9..], ".markdown")) { return false; }
    fbuf.clear();
    let ok = if TARGET_OS == "linux" && dir_fd >= 0 && name.len > 0 {
        read_file_at(dir_fd, name, fbuf)
    } else {
        read_file(path, fbuf)
    };
    if !ok || fbuf.len == 0 || fbuf.len > 2097152 { return false; }
    // Skip binary files (NUL byte in first 4 KiB).
    if find_byte(fbuf[..min(fbuf.len, 4096)], 0) >= 0 { return false; }
    let lang = code_features::detect_lang_from_ext(path);
    nbuf.clear();
    syms.clear();
    code_features::outline_symbols(fbuf[..], lang, nbuf, syms, 48);
    if syms.len == 0 { return false; }
    if opts.json_out {
        out.append("{\"path\":");
        json::format_string(out, path);
        out.append(",\"symbols\":[");
        for i in 0..syms.len {
            if i > 0 { out.push(','); }
            let s = syms[i];
            out.append("{\"kind\":\"");
            out.append(code_features::sym_kind_tag(s.kind));
            out.append("\",\"name\":");
            json::format_string(out, nbuf[s.name_off..s.name_off + s.name_len]);
            out.append(",\"line\":");
            format(out, s.line as i64);
            out.push('}');
        }
        out.append("]}\n");
        return true;
    }
    out.append(path);
    out.push(':');
    let lim = min(syms.len, 16);
    for i in 0..lim {
        let s = syms[i];
        out.push(' ');
        out.append(code_features::sym_kind_tag(s.kind));
        out.push(':');
        out.append(nbuf[s.name_off..s.name_off + s.name_len]);
        out.push('@');
        format(out, s.line as i64);
    }
    if syms.len > lim { format(out, " (+", syms.len - lim, ")"); }
    out.push('\n');
    return true;
}

fn walk_fd_dir(root_full: const u8[:], root_rel: const u8[:], start_depth: i64,
               base_gi: const fs::GitIgnore&, el: const ExtList&, ex: const ExtList&, opts: FdOpts,
               pat:     const u8[:], pat_norm: const u8[:], re: regex::Regex&, out: u8[>..]&,
               max_rem: i64 = -1) -> i64 {
    let pre_filter = !opts.full_path;
    let wopts = fs::WalkOpts {
        respect_gitignore: !opts.no_ignore,
        include_hidden:    opts.hidden,
        strip_dot_prefix:  true,
        lazy_file_paths:   pre_filter,
        max_depth:         opts.max_depth,
        ..
    };
    var mscratch: u8[>..]                        = [];
    var fbuf:     u8[>..]                        = [];
    var nbuf:     u8[>..]                        = [];
    var syms:     code_features::OutlineSym[>..] = [];
    var count:    i64                            = 0;
    let _ = fs::walk_subtree_with(root_full, root_rel, start_depth, base_gi, wopts) { kind, child_f, child_r, name, cur_fd, _d =>
        if max_rem >= 0 && count >= max_rem {
            false
        } else if (kind & 0x80) != 0 {
            entry_matches((kind & 0x7F) as u8, "", name, opts, el, pat, pat_norm, re, mscratch)
        } else if ex.offs.len > 0 && excl_matches(ex, child_r, name) {
            if kind == 'd' { false } else { true }
        } else {
            let matched = if pre_filter && kind != 'd' { true }
                          else { entry_matches(kind, child_f, name, opts, el, pat, pat_norm, re, mscratch) };
            if matched {
                if opts.map_mode {
                    if kind == 'f' && emit_map_entry(out, opts, child_f, cur_fd, name, fbuf, nbuf, syms) {
                        count += 1;
                    }
                } else {
                    emit_entry(out, opts, kind, child_f);
                    count += 1;
                }
            }
            if max_rem >= 0 && count >= max_rem { false } else { true }
        }
    };
    return count;
}

#if TARGET_OS != "wasi" {
    thread_fn fd_worker(reply_to: i64) {
        let init = mget<FdInitMsg>();
        let wid = init.wid;
        let p = init.payload[..];
        var off: i64 = 0;
        let pat_len = fs::read_i32_le(p, off) as i64;
        off += 4;
        let pat = p[off..off + pat_len];
        off += pat_len;
        var pat_norm: u8[>..] = [];
        if init.opts.glob_mode { normalize_glob_into(pat_norm, pat, init.opts.ignore_case); }
        else { to_lower_into(pat_norm, pat); }

        var err: u8[>..] = [];
        var re, ok_re = compile_fd_regex(pat, init.opts, err);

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
        loop {
            let sm = mget<FdSeedMsg>();
            if sm.done { break; }
            out.clear();
            var cnt: i64 = 0;
            if ok_re {
                let sp = sm.payload[..];
                var sp_off: i64 = 0;
                while sp_off < sp.len {
                    let fs_s = sp_off;
                    while sp_off < sp.len && sp[sp_off] != 0 { sp_off += 1; }
                    let full = sp[fs_s..sp_off];
                    if sp_off < sp.len { sp_off += 1; }
                    let rs_s = sp_off;
                    while sp_off < sp.len && sp[sp_off] != 0 { sp_off += 1; }
                    let rel = sp[rs_s..sp_off];
                    if sp_off < sp.len { sp_off += 1; }
                    if sp_off + 4 <= sp.len {
                        let d = fs::read_i32_le(sp, sp_off);
                        sp_off += 4;
                        cnt += walk_fd_dir(full, rel, d, gi, el, ex, init.opts, pat, pat_norm[..], re, out);
                    }
                }
            }
            let _ = mput(reply_to, FdOutMsg { wid: wid, count: cnt, out: copy(out) });
        }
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
    var child_f:  u8[>..]                        = [];
    var child_r:  u8[>..]                        = [];
    var mscratch: u8[>..]                        = [];
    var fbuf:     u8[>..]                        = [];
    var nbuf:     u8[>..]                        = [];
    var syms:     code_features::OutlineSym[>..] = [];
    var cnt:      i64                            = 0;
    var pos:      i64                            = 0;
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
            if opts.map_mode {
                if kind == 'f' {
                    emit_map_entry(root_out, opts, child_f[..], -1, name, fbuf, nbuf, syms);
                    cnt += 1;
                }
            } else {
                emit_entry(root_out, opts, kind, child_f[..]);
                cnt += 1;
            }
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
    if !opts.no_ignore {
        fs::ignore_load_ancestors(root_gi, root, scratch);
        fs::ignore_load_from_raw(root_gi, "", root, raw[..], scratch);
    }

    var seed_text: u8[>..]          = [];
    var seeds:     fs::DirTask[>..] = [];
    var root_out:  u8[>..]          = [];
    var total = expand_fd_dir(root, "", 0, root_gi, el, ex, opts, pat, pat_norm, re,
                              raw[..], root_out, seed_text, seeds);

    let hw = if opts.threads > 0 { opts.threads } else { min(hardware_threads(), 4) };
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
    if seeds.len == 0 || truncated { return total, true; }
    if nw > seeds.len { nw = seeds.len; }

    #if TARGET_OS != "wasi" {
        if nw > 1 && (opts.max_results < 0 || opts.max_results - emitted > 64) {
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

            // CP-171a + `53C-CLI-HONEST-PERF`: Dynamic batched pull work-stealing dispatch (>=16 dirs/batch on large trees).
            let reply_to = worker_id();
            var wids: i64[>..] = [];
            var pay:  u8[>..]  = [];
            let batch_sz = if seeds.len >= 32 { max(16, min(32, seeds.len / (nw * 2))) }
                           else { max(1, min(8, seeds.len / (nw * 2))) };
            var next_seed: i64 = 0;
            var inflight:  i64 = 0;
            for w in 0..nw {
                if next_seed >= seeds.len { break; }
                let tid = thread_spawn(fd_worker, reply_to);
                wids.push(tid);
                let _ = mput(tid, FdInitMsg { wid: w, opts: opts, payload: copy(hdr) });
                pay.clear();
                var bc: i64 = 0;
                while next_seed < seeds.len && bc < batch_sz {
                    let t = seeds[next_seed];
                    next_seed += 1;
                    bc += 1;
                    pay.append(seed_text[t.full_off..t.full_off + t.full_len]);
                    pay.push(0);
                    pay.append(seed_text[t.rel_off..t.rel_off + t.rel_len]);
                    pay.push(0);
                    fs::push_i32_le(pay, t.depth);
                }
                let _ = mput(tid, FdSeedMsg { done: false, depth: 0, payload: copy(pay) });
                inflight += 1;
            }
            while inflight > 0 {
                let res = mget<FdOutMsg>();
                if res.out.len > 0 { write_capped_fd(res.out[..], opts, emitted, truncated); }
                total += res.count;
                let tid = wids[res.wid];
                if !truncated && next_seed < seeds.len {
                    pay.clear();
                    var bc: i64 = 0;
                    while next_seed < seeds.len && bc < batch_sz {
                        let t = seeds[next_seed];
                        next_seed += 1;
                        bc += 1;
                        pay.append(seed_text[t.full_off..t.full_off + t.full_len]);
                        pay.push(0);
                        pay.append(seed_text[t.rel_off..t.rel_off + t.rel_len]);
                        pay.push(0);
                        fs::push_i32_le(pay, t.depth);
                    }
                    let _ = mput(tid, FdSeedMsg { done: false, depth: 0, payload: copy(pay) });
                } else {
                    let _ = mput(tid, FdSeedMsg { done: true, depth: 0, payload: [] });
                    inflight -= 1;
                }
            }
            for tid in wids { thread_wait(tid); }
            return total, true;
        }
    }

    var out: u8[>..] = [];
    var flushed_once = false;
    for i in 0..seeds.len {
        if truncated { break; }
        let t = seeds[i];
        let rem = if opts.max_results >= 0 { max(0, opts.max_results - emitted) } else { -1 };
        total += walk_fd_dir(seed_text[t.full_off..t.full_off + t.full_len],
                             seed_text[t.rel_off..t.rel_off + t.rel_len],
                             t.depth, root_gi, el, ex, opts, pat, pat_norm, re, out, rem);
        let thresh: i64 = if !flushed_once { 4096 } else { 65536 };
        if out.len >= thresh || (opts.max_results >= 0 && emitted + total >= opts.max_results) {
            write_capped_fd(out[..], opts, emitted, truncated);
            out.clear();
            flushed_once = true;
        }
    }
    if out.len > 0 && !truncated { write_capped_fd(out[..], opts, emitted, truncated); }
    return total, true;
}

pure fn excl_path_matches(ex: const ExtList&, rel: const u8[:], name: const u8[:]) -> bool {
    if ex.offs.len == 0 { return false; }
    var seg_s: i64 = 0;
    for i in 0..rel.len {
        if rel[i] == '/' || rel[i] == '\\' {
            if i > seg_s && excl_matches(ex, rel[..i], rel[seg_s..i]) { return true; }
            seg_s = i + 1;
        }
    }
    return excl_matches(ex, rel, name);
}

fn run_path_list_root(root: const u8[:], paths_nul: const u8[:], has_kind: bool,
                      opts: FdOpts, el: const ExtList&, ex: const ExtList&,
                      pat:  const u8[:], pat_norm: const u8[:], re: regex::Regex&,
                      emitted: i64&, truncated: bool&) -> i64 {
    if opts.max_depth == 0 { return 0; }
    var mscratch: u8[>..]                        = [];
    var fbuf:     u8[>..]                        = [];
    var nbuf:     u8[>..]                        = [];
    var syms:     code_features::OutlineSym[>..] = [];
    var full:     u8[>..]                        = [];
    var rec:      u8[>..]                        = [];
    var outs = cli::OutStream {};
    let rem_cap = if opts.max_results >= 0 { max(0, opts.max_results - emitted) } else { -1 };
    cli::out_init(outs, rem_cap, -1);
    var total: i64 = 0;
    var pos:   i64 = 0;
    while pos < paths_nul.len && !truncated {
        let z = find_byte(paths_nul[pos..], 0);
        let end = if z < 0 { paths_nul.len } else { pos + z };
        let raw_rec = paths_nul[pos..end];
        pos = if z < 0 { paths_nul.len } else { end + 1 };
        if has_kind && raw_rec.len < 2 { continue; }
        if !has_kind && raw_rec.len == 0 { continue; }
        let rel = if has_kind { raw_rec[1..] } else { raw_rec };
        if opts.max_depth >= 0 && fs::rel_depth(rel) > opts.max_depth { continue; }
        full.clear();
        if root == "." { full.append(rel); } else { fs::join(full, root, rel); }
        let kind: u8 = if has_kind {
            raw_rec[0]
        } else if is_dir(full[..]) {
            'd'
        } else if file_exists(full[..]) {
            'f'
        } else {
            continue;
        };
        let name = fs::base(rel);
        if ex.offs.len > 0 && excl_path_matches(ex, rel, name) { continue; }
        if !entry_matches(kind, full[..], name, opts, el, pat, pat_norm, re, mscratch) { continue; }
        rec.clear();
        if opts.map_mode {
            if kind != 'f' || !emit_map_entry(rec, opts, full[..], -1, name, fbuf, nbuf, syms) { continue; }
        } else {
            emit_entry(rec, opts, kind, full[..]);
        }
        total += 1;
        if !cli::out_write_record(outs, rec[..]) {
            if outs.truncated { truncated = true; }
            break;
        }
    }
    emitted += outs.records;
    cli::out_finish(outs);
    return total;
}

fn run_dirty_root(root: const u8[:], opts: FdOpts, el: const ExtList&, ex: const ExtList&,
                  pat: const u8[:], pat_norm: const u8[:], re: regex::Regex&,
                  emitted: i64&, truncated: bool&) -> i64, bool {
    var dirty_nul: u8[>..] = [];
    if !fs::git_dirty_paths(root, dirty_nul) { return 0, false; }
    return run_path_list_root(root, dirty_nul[..], false, opts, el, ex, pat, pat_norm, re, emitted, truncated), true;
}

fn run_tracked_root(root: const u8[:], opts: FdOpts, el: const ExtList&, ex: const ExtList&,
                    pat: const u8[:], pat_norm: const u8[:], re: regex::Regex&,
                    emitted: i64&, truncated: bool&) -> i64, bool {
    var idx_nul: u8[>..] = [];
    if !fs::read_git_index(root, idx_nul, true) { return 0, false; }
    return run_path_list_root(root, idx_nul[..], true, opts, el, ex, pat, pat_norm, re, emitted, truncated), true;
}

fn print_help() {
    write_stdout("gfd — pure-Goose parallel file finder (d_type + .gitignore + low RSS)\nUsage: gfd [OPTIONS] [PATTERN] [PATH...]\nOptions:\n  -e, --extension EXT       Filter by file extension (repeatable, incl. multi-dot)\n  -E, --exclude GLOB        Exclude matching files and directories (repeatable)\n      --max-results N       Stop emitting after N results\n  -t, --type f|d|l          Filter by type: file, directory, symlink\n  -g, --glob                Glob-based pattern matching\n  -F, --fixed-strings       Literal substring pattern\n  -i, --ignore-case         Case-insensitive search\n  -s, --case-sensitive      Case-sensitive search (default: smart-case)\n  -p, --full-path           Match pattern against full path\n  -d, --max-depth N         Maximum traversal depth\n  -H, --hidden              Include hidden files and directories\n  -I, --no-ignore           Do not respect .gitignore files\n  -0, --print0              Separate results by NUL byte\n  -j, --threads N           Number of worker threads\n      --json                Emit structured NDJSON output\n      --map                 Emit compact polyglot symbol map (fn/type/const/mod@line)\n      --dirty               Only list git-dirty files (git status --porcelain=v2 -z)\n      --tracked             Only list git-tracked files directly from .git/index (DIRC v2/v3/v4)\n");
}

fn add_type_flag(opts: FdOpts&, val: const u8[:]) -> bool {
    if val == "f" || val == "file" { opts.type_mask |= 1; return true; }
    if val == "d" || val == "dir" || val == "directory" { opts.type_mask |= 2; return true; }
    if val == "l" || val == "symlink" { opts.type_mask |= 4; return true; }
    return false;
}

fn take_long_opt(av: const (const u8[:])[:], i: i64&, a: const u8[:], flag: const u8[:], out: u8[>..]&) -> bool {
    if a == flag {
        if i >= av.len {
            write_stderr(str("gfd: ", flag, " requires a value\n")[..]);
            exit(2);
        }
        out.clear();
        out.append(av[i]);
        i += 1;
        return true;
    }
    if a.len >= flag.len + 1 && a[..flag.len] == flag && a[flag.len] == '=' {
        if a.len == flag.len + 1 {
            write_stderr(str("gfd: ", flag, " requires a value\n")[..]);
            exit(2);
        }
        out.clear();
        out.append(a[flag.len + 1..]);
        return true;
    }
    return false;
}

fn main() {
    let av_raw = args();
    var av_buf: (const u8[:])[>..] = [];
    for s in av_raw { av_buf.push(s); }
    let av = av_buf[..];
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
            else if a == "--json" || a == "--format=json" { opts.json_out = true; }
            else if a == "--format=text" { opts.json_out = false; }
            else if a == "--map" { opts.map_mode = true; }
            else if a == "--dirty" { opts.dirty_only = true; }
            else if a == "--tracked" { opts.tracked_only = true; }
            else {
                var ov: u8[>..] = [];
                if take_long_opt(av, i, a, "--extension", ov) { ext_add(el, ov[..]); }
                else if take_long_opt(av, i, a, "--exclude", ov) { excl_add(ex, ov[..]); }
                else if take_long_opt(av, i, a, "--max-results", ov) {
                    let v, ok = fs::parse_nonneg_i64(ov[..]);
                    if !ok { write_stderr("gfd: invalid --max-results\n"); exit(2); }
                    opts.max_results = v;
                } else if take_long_opt(av, i, a, "--type", ov) {
                    if !add_type_flag(opts, ov[..]) { write_stderr("gfd: invalid --type\n"); exit(2); }
                } else if take_long_opt(av, i, a, "--max-depth", ov) {
                    let v, ok = fs::parse_nonneg_i64(ov[..]);
                    if !ok { write_stderr("gfd: invalid --max-depth\n"); exit(2); }
                    opts.max_depth = v;
                } else if take_long_opt(av, i, a, "--threads", ov) {
                    let v, ok = fs::parse_nonneg_i64(ov[..]);
                    if !ok { write_stderr("gfd: invalid --threads\n"); exit(2); }
                    opts.threads = v;
                } else {
                    write_stderr(str("gfd: unknown option: ", a, "\n")[..]);
                    exit(2);
                }
            }
            continue;
        }
        if !end_flags && a.len >= 2 && a[0] == '-' {
            var k: i64 = 1;
            while k < a.len {
                let c = a[k];
                k += 1;
                if c == 'h' { print_help(); exit(0); }
                else if c == 'g' { opts.glob_mode = true; opts.fixed_mode = false; }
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
        // Lossless dir-arg promotion (`EXP-BLSD-1` + `54A-CLI-DOGFOOD-FAST-IGNORE-GJQ`):
        // Keep `gfd . <dir>` treating `.` as the match-all pattern and `<dir>` as the search path!
        // Promote path-like dir targets (`gfd /dir`, `gfd src/foo`, sole `gfd .`) & `--map`/`--dirty` targets.
        let next_is_pos = i < av.len && (end_flags || (av[i].len > 0 && av[i][0] != '-'));
        let is_dot_pat = a == "." && !opts.has_pat && paths.len == 0 && next_is_pos && !opts.map_mode && !opts.dirty_only;
        let is_path_like = (a.len > 0 && a[0] == '.') || find_byte(a, '/') >= 0 || find_byte(a, '\\') >= 0;
        let is_dir_target = !is_dot_pat && is_dir(a) && (opts.map_mode || opts.dirty_only || is_path_like || (opts.tracked_only && i == av.len));
        if !opts.has_pat && !is_dir_target {
            pat.append(a);
            opts.has_pat = true;
        } else {
            paths.push(a);
        }
    }

    if opts.dirty_only && opts.tracked_only {
        write_stderr("gfd: --dirty and --tracked cannot be combined\n");
        exit(2);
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
    var emitted:     i64 = 0;
    var total_found: i64 = 0;
    var truncated = false;
    for p in paths {
        var cnt: i64 = 0;
        var ok = false;
        if opts.dirty_only {
            cnt, ok = run_dirty_root(p, opts, el, ex, pat[..], pat_norm[..], re, emitted, truncated);
        } else if opts.tracked_only {
            cnt, ok = run_tracked_root(p, opts, el, ex, pat[..], pat_norm[..], re, emitted, truncated);
        } else {
            cnt, ok = find_root(p, pat[..], pat_norm[..], opts, el, ex, re, emitted, truncated);
        }
        total_found += cnt;
        if !ok {
            if opts.tracked_only && is_dir(p) {
                write_stderr(str("gfd: ", p, ": not a git repository (or unsupported/missing .git/index)\n")[..]);
            } else if opts.dirty_only && is_dir(p) {
                write_stderr(str("gfd: ", p, ": not a git repository\n")[..]);
            } else {
                write_stderr(str("gfd: ", p, ": No such directory\n")[..]);
            }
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
