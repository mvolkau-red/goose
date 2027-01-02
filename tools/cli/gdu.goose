// Pure-Goose high-speed parallel disk-usage analyzer (`gdu`, Phase 32B — vs du / dua / dust / bdu).
// 0 C deps, 0 unsafe, parallel `os::read_dir_du` (`getdents64`+`fstatat` / `FindFirstFileExW`),
// exact 128-bit `(dev, ino)` hardlink dedup propagated to every ancestor, and O(displayed_dirs) RAM.
import std, os, fs, json;

struct DuOpts {
    summarize:  bool = false,
    apparent:   bool = false,
    raw_bytes:  bool = false,
    human:      bool = false,
    show_total: bool = false,
    sort_desc:  bool = false,
    json_out:   bool = false,
    block_size: i64  = 1024,
    max_depth:  i64  = -1,
    top_n:      i64  = -1,
    threads:    i64  = 0,
}

struct DuEntry {
    path_off:     i32 = 0,
    path_len:     i32 = 0,
    parent_entry: i32 = -1,
    bytes:        i64 = 0,
    disk:         i64 = 0,
    files:        i64 = 0,
    depth:        i32 = 0,
}

// Work-stealing worker messages for `du_worker`.
struct DuInitMsg {
    max_depth: i64 = -1,
}

struct DuPullMsg {
    wid: i64 = 0,
}

struct DuBatchMsg {
    done:    bool = false,
    payload: u8[>..],
}

// Packed worker reply (1 trailing `u8[>..]` field):
//   [4B n_entries]
//   n_entries * ([8B bytes][8B disk][8B files][4B depth][4B parent_entry][4B path_len][path])
//   [4B hl_bytes_len][hl bytes: 36B * (i32 owner_entry, u64 dev, u64 ino, i64 bytes, i64 disk)]
struct DuOutMsg {
    sum_bytes: i64 = 0,
    sum_disk:  i64 = 0,
    sum_files: i64 = 0,
    payload:   u8[>..],
}

fn push_u64_le(out: u8[>..]&, v: i64) {
    let u = v as! u64;
    for k in 0..8 { out.push(((u >> ((k * 8) as! u64)) & 255) as! u8); }
}

pure fn read_i64_le(b: const u8[:], at: i64) -> i64 {
    return load_le64(b, at) as! i64;
}

struct Frame {
    path_off:     i32  = 0,
    path_len:     i32  = 0,
    depth:        i32  = 0,
    parent_idx:   i32  = -1,
    entry_idx:    i32  = -1,
    parent_entry: i32  = -1,
    dir_fd:       i32  = -1,
    parent_fd:    i32  = -1,
    name_len:     i32  = 0,
    bytes:        i64  = 0,
    disk:         i64  = 0,
    files:        i64  = 0,
    expanded:     bool = false,
}

// Iterative post-order DFS accumulating exact subtree bytes/disk/files using O(depth) stack.
// Rolls each popped child into `stack[fr.parent_idx]` (never sibling) and tags each hardlink
// record with its owning recorded `DuEntry` index so dedup propagates cleanly to all ancestors.
fn scan_subtree_du(root: const u8[:], start_depth: i64, max_depth: i64,
                   etext: u8[>..]&, entries: DuEntry[>..]&, hl_tagged_out: u8[>..]&) -> i64, i64, i64 {
    var pbuf:   u8[>..]    = [];
    var stack:  Frame[>..] = [];
    var dirs:   u8[>..]    = [];
    var tmp_hl: u8[>..]    = [];
    var child:  u8[>..]    = [];

    pbuf.append(root);
    stack.push(Frame {
        path_off:   0, path_len: root.len as! i32, depth: start_depth as! i32,
        parent_idx: -1, entry_idx: -1, parent_entry: -1, ..
    });

    var root_b:   i64 = 0;
    var root_d:   i64 = 0;
    var root_f:   i64 = 0;
    var open_fds: i64 = 0;

    while stack.len > 0 {
        let idx = stack.len - 1;
        if !stack[idx].expanded {
            stack[idx].expanded = true;
            let p_off = stack[idx].path_off;
            let p_len = stack[idx].path_len;
            let cur_depth = stack[idx].depth;
            var owner_entry = stack[idx].parent_entry;
            if max_depth < 0 || cur_depth <= max_depth {
                let e_idx = entries.len as! i32;
                let eo = etext.len as! i32;
                etext.append(pbuf[p_off..p_off + p_len]);
                entries.push(DuEntry {
                    path_off: eo, path_len: p_len, parent_entry: stack[idx].parent_entry,
                    bytes:    0, disk: 0, files: 0, depth: cur_depth,
                });
                stack[idx].entry_idx = e_idx;
                owner_entry = e_idx;
            }

            dirs.clear();
            tmp_hl.clear();
            var db: i64 = 0;
            var dd: i64 = 0;
            var df: i64 = 0;
            var cur_fd: i64 = -1;
            if TARGET_OS == "linux" {
                let pfd: i64 = stack[idx].parent_fd;
                let nlen: i64 = stack[idx].name_len;
                if pfd >= 0 && nlen > 0 && nlen <= p_len {
                    cur_fd = dir_openat(pfd, pbuf[p_off + p_len - nlen..p_off + p_len]);
                } else if open_fds < 48 {
                    cur_fd = dir_open(pbuf[p_off..p_off + p_len]);
                }
            }
            let ok = if cur_fd >= 0 {
                read_dir_du_fd(cur_fd, dirs, db, dd, df, tmp_hl)
            } else {
                read_dir_du(pbuf[p_off..p_off + p_len], dirs, db, dd, df, tmp_hl)
            };
            var pushed_child = false;
            var child_pfd: i32 = -1;
            if ok && cur_fd >= 0 && open_fds < 48 && dirs.len > 0 {
                stack[idx].dir_fd = cur_fd as! i32;
                open_fds += 1;
                child_pfd = cur_fd as! i32;
            }
            if ok {
                stack[idx].bytes += db;
                stack[idx].disk += dd;
                stack[idx].files += df;
                if tmp_hl.len > 0 {
                    var hp: i64 = 0;
                    while hp + 32 <= tmp_hl.len {
                        fs::push_i32_le(hl_tagged_out, owner_entry);
                        hl_tagged_out.append(tmp_hl[hp..hp + 32]);
                        hp += 32;
                    }
                }
                var pos: i64 = 0;
                while pos < dirs.len {
                    let ns = pos;
                    while pos < dirs.len && dirs[pos] != 0 { pos += 1; }
                    let name = dirs[ns..pos];
                    if pos < dirs.len { pos += 1; }
                    if name.len == 0 { continue; }
                    child.clear();
                    fs::join(child, pbuf[p_off..p_off + p_len], name);
                    let coff = pbuf.len as! i32;
                    pbuf.append(child[..]);
                    stack.push(Frame {
                        path_off:  coff, path_len: child.len as! i32,
                        depth:     cur_depth + 1, parent_idx: idx as! i32,
                        entry_idx: -1, parent_entry: owner_entry,
                        parent_fd: child_pfd, name_len: name.len as! i32, ..
                    });
                    pushed_child = true;
                }
            }
            if cur_fd >= 0 && (!pushed_child || child_pfd < 0) {
                if stack[idx].dir_fd >= 0 {
                    stack[idx].dir_fd = -1;
                    open_fds -= 1;
                }
                dir_close(cur_fd);
            }
        } else {
            let fr = stack.pop();
            if fr.dir_fd >= 0 {
                dir_close(fr.dir_fd);
                open_fds -= 1;
            }
            if fr.entry_idx >= 0 {
                entries[fr.entry_idx].bytes = fr.bytes;
                entries[fr.entry_idx].disk = fr.disk;
                entries[fr.entry_idx].files = fr.files;
            }
            pbuf.resize(fr.path_off, 0);
            if fr.parent_idx >= 0 {
                stack[fr.parent_idx].bytes += fr.bytes;
                stack[fr.parent_idx].disk += fr.disk;
                stack[fr.parent_idx].files += fr.files;
            } else {
                root_b += fr.bytes;
                root_d += fr.disk;
                root_f += fr.files;
            }
        }
    }
    return root_b, root_d, root_f;
}

#if TARGET_OS != "wasi" {
    thread_fn du_worker(reply_to: i64) {
        let init = mget<DuInitMsg>();
        var etext:   u8[>..]      = [];
        var entries: DuEntry[>..] = [];
        var hl:      u8[>..]      = [];
        var sb:      i64          = 0;
        var sd:      i64          = 0;
        var sf:      i64          = 0;
        let my_id = worker_id();

        loop {
            let _ = mput(reply_to, DuPullMsg { wid: my_id });
            let batch = mget<DuBatchMsg>();
            if batch.done { break; }
            let p = batch.payload[..];
            var off: i64 = 0;
            while off + 8 <= p.len {
                let dep = fs::read_i32_le(p, off);
                let plen = fs::read_i32_le(p, off + 4) as i64;
                off += 8;
                if plen <= 0 || off + plen > p.len { break; }
                let rb, rd, rf = scan_subtree_du(p[off..off + plen], dep, init.max_depth, etext, entries, hl);
                sb += rb;
                sd += rd;
                sf += rf;
                off += plen;
            }
        }

        var out: u8[>..] = [];
        fs::push_i32_le(out, entries.len as! i32);
        for i in 0..entries.len {
            let e = entries[i];
            push_u64_le(out, e.bytes);
            push_u64_le(out, e.disk);
            push_u64_le(out, e.files);
            fs::push_i32_le(out, e.depth);
            fs::push_i32_le(out, e.parent_entry);
            fs::push_i32_le(out, e.path_len);
            out.append(etext[e.path_off..e.path_off + e.path_len]);
        }
        fs::push_i32_le(out, hl.len as! i32);
        out.append(hl[..]);
        let _ = mput(reply_to, DuOutMsg {
            sum_bytes: sb, sum_disk: sd, sum_files: sf, payload: copy(out),
        });
    }
}

fn format_human(out: u8[>..]&, v: i64) {
    if v < 1024 {
        format(out, v, "B");
        return;
    }
    let units = "KMGTPE";
    var u:     i64 = 0;
    var denom: i64 = 1024;
    while u + 1 < units.len && denom <= v / 1024 {
        denom *= 1024;
        u += 1;
    }
    let whole = v / denom;
    let rem = v % denom;
    let tenths = (((rem as! u64) * 10 + (denom as! u64) / 2) / (denom as! u64)) as i64;
    if whole >= 100 {
        let rounded = whole + (if tenths >= 5 { 1 } else { 0 });
        if rounded >= 1024 && u + 1 < units.len {
            out.push('1');
            out.push(units[u + 1]);
        } else {
            format(out, rounded);
            out.push(units[u]);
        }
    } else if tenths >= 10 {
        format(out, whole + 1);
        out.push(units[u]);
    } else if tenths == 0 {
        format(out, whole);
        out.push(units[u]);
    } else {
        format(out, whole, ".", tenths);
        out.push(units[u]);
    }
}

fn format_size(out: u8[>..]&, opts: DuOpts, bytes: i64, disk: i64) {
    let raw = if opts.apparent || opts.raw_bytes { bytes } else { disk };
    if opts.human {
        format_human(out, raw);
    } else if opts.raw_bytes {
        format(out, raw);
    } else {
        let bs = opts.block_size;
        let blocks = if raw <= 0 { 0 } else { (raw - 1) / bs + 1 };
        format(out, blocks);
    }
}

fn emit_du_entry(out: u8[>..]&, opts: DuOpts, path: const u8[:], bytes: i64, disk: i64, files: i64) {
    if opts.json_out {
        out.append("{\"path\":");
        json::format_string(out, path);
        out.append(",\"bytes\":");
        format(out, bytes);
        out.append(",\"disk\":");
        format(out, disk);
        out.append(",\"files\":");
        format(out, files);
        out.append("}\n");
        return;
    }
    format_size(out, opts, bytes, disk);
    out.push('\t');
    out.append(path);
    out.push('\n');
}

fn apply_raw_hardlinks(hl: const u8[:], seen: fs::InodeSet&, b_out: i64&, d_out: i64&, f_out: i64&) {
    var p: i64 = 0;
    while p + 32 <= hl.len {
        let dev = load_le64(hl, p);
        let ino = load_le64(hl, p + 8);
        let sz = read_i64_le(hl, p + 16);
        let dk = read_i64_le(hl, p + 24);
        if fs::inode_insert(seen, dev, ino) {
            b_out += sz;
            d_out += dk;
            f_out += 1;
        }
        p += 32;
    }
}

// Applies 36-byte `(i32 owner_entry, u64 dev, u64 ino, i64 bytes, i64 disk)` hardlink records,
// propagating newly seen inodes up the `parent_entry` chain and into the root totals.
fn apply_tagged_hardlinks(hl: const u8[:], base_entry: i64, entries: DuEntry[>..]&,
                          seen: fs::InodeSet&, b_out: i64&, d_out: i64&, f_out: i64&) {
    var p: i64 = 0;
    while p + 36 <= hl.len {
        let rel_owner = fs::read_i32_le(hl, p) as i64;
        let dev = load_le64(hl, p + 4);
        let ino = load_le64(hl, p + 12);
        let sz = read_i64_le(hl, p + 20);
        let dk = read_i64_le(hl, p + 28);
        if fs::inode_insert(seen, dev, ino) {
            b_out += sz;
            d_out += dk;
            f_out += 1;
            var cur = if rel_owner >= 0 { base_entry + rel_owner } else { -1 };
            while cur >= 0 {
                entries[cur].bytes += sz;
                entries[cur].disk += dk;
                entries[cur].files += 1;
                cur = entries[cur].parent_entry;
            }
        }
        p += 36;
    }
}

fn measure_target(target: const u8[:], opts: DuOpts, seen: fs::InodeSet&,
                  etext: u8[>..]&, entries: DuEntry[>..]&) -> i64, i64, i64, bool {
    if !is_dir(target) {
        let info, ok = stat(target);
        if !ok { return 0, 0, 0, false; }
        let sz = info.size;
        let dk = if sz <= 0 { 0 } else { ((sz - 1) / 4096 + 1) * 4096 };
        let eo = etext.len as! i32;
        etext.append(target);
        entries.push(DuEntry {
            path_off: eo, path_len: target.len as! i32, parent_entry: -1,
            bytes:    sz, disk: dk, files: 1, depth: 0,
        });
        return sz, dk, 1, true;
    }

    let eff_depth = if opts.summarize { 0 } else { opts.max_depth };
    var root_dirs: u8[>..] = [];
    var root_hl:   u8[>..] = [];
    var rb:        i64     = 0;
    var rd:        i64     = 0;
    var rf:        i64     = 0;
    if !read_dir_du(target, root_dirs, rb, rd, rf, root_hl) { return 0, 0, 0, false; }
    apply_raw_hardlinks(root_hl[..], seen, rb, rd, rf);

    var seed_text:   u8[>..]  = [];
    var seed_offs:   i32[>..] = [];
    var seed_lens:   i32[>..] = [];
    var seed_depths: i32[>..] = [];
    var child:       u8[>..]  = [];
    var pos:         i64      = 0;
    while pos < root_dirs.len {
        let ns = pos;
        while pos < root_dirs.len && root_dirs[pos] != 0 { pos += 1; }
        let name = root_dirs[ns..pos];
        if pos < root_dirs.len { pos += 1; }
        if name.len == 0 { continue; }
        child.clear();
        fs::join(child, target, name);
        let so = seed_text.len as! i32;
        seed_text.append(child[..]);
        seed_offs.push(so);
        seed_lens.push(child.len as! i32);
        seed_depths.push(1);
    }

    let hw = if opts.threads > 0 { opts.threads } else { min(hardware_threads(), 4) };
    var nw = if hw > 1 { hw } else { 1 };

    // Under `-s` (eff_depth == 0), expand shallow level-1 trees one level when fewer dirs than 4*workers.
    if eff_depth == 0 && nw > 1 && seed_offs.len > 0 && seed_offs.len < nw * 4 {
        var n_offs:   i32[>..] = [];
        var n_lens:   i32[>..] = [];
        var n_depths: i32[>..] = [];
        var sub_dirs: u8[>..]  = [];
        var sub_hl:   u8[>..]  = [];
        for i in 0..seed_offs.len {
            let dp = seed_text[seed_offs[i]..seed_offs[i] + seed_lens[i]];
            sub_dirs.clear();
            sub_hl.clear();
            var sb: i64 = 0;
            var sd: i64 = 0;
            var sf: i64 = 0;
            if !read_dir_du(dp, sub_dirs, sb, sd, sf, sub_hl) { continue; }
            rb += sb;
            rd += sd;
            rf += sf;
            apply_raw_hardlinks(sub_hl[..], seen, rb, rd, rf);
            var sp: i64 = 0;
            while sp < sub_dirs.len {
                let sns = sp;
                while sp < sub_dirs.len && sub_dirs[sp] != 0 { sp += 1; }
                let sname = sub_dirs[sns..sp];
                if sp < sub_dirs.len { sp += 1; }
                if sname.len == 0 { continue; }
                child.clear();
                fs::join(child, dp, sname);
                let so = seed_text.len as! i32;
                seed_text.append(child[..]);
                n_offs.push(so);
                n_lens.push(child.len as! i32);
                n_depths.push(2);
            }
        }
        seed_offs = copy(n_offs);
        seed_lens = copy(n_lens);
        seed_depths = copy(n_depths);
    }

    if nw > seed_offs.len { nw = seed_offs.len; }

    var ran_par = false;
    #if TARGET_OS != "wasi" {
        if nw > 1 {
            ran_par = true;
            // Main-as-worker-0 + batched pull work-stealing (up to 16 dirs/pull -> 16x less IPC!).
            let reply_to = worker_id();
            let n_workers = nw - 1;
            var wids: i64[>..] = [];
            for _ in 0..n_workers {
                let tid = thread_spawn(du_worker, reply_to);
                wids.push(tid);
                let _ = mput(tid, DuInitMsg { max_depth: eff_depth });
            }
            let batch_sz = max(1, min(16, seed_offs.len / (nw * 2)));
            var next_seed: i64     = 0;
            var done_sent: i64     = 0;
            var pay:       u8[>..] = [];
            var main_hl:   u8[>..] = [];
            while done_sent < n_workers {
                // Drain any waiting worker pulls first so workers never stall on main!
                loop {
                    let req, got = mpoll<DuPullMsg>();
                    if !got { break; }
                    if next_seed < seed_offs.len {
                        pay.clear();
                        var bc: i64 = 0;
                        while next_seed < seed_offs.len && bc < batch_sz {
                            let si = next_seed;
                            next_seed += 1;
                            bc += 1;
                            let slen = seed_lens[si];
                            fs::push_i32_le(pay, seed_depths[si]);
                            fs::push_i32_le(pay, slen);
                            pay.append(seed_text[seed_offs[si]..seed_offs[si] + slen]);
                        }
                        let _ = mput(req.wid, DuBatchMsg { done: false, payload: copy(pay) });
                    } else {
                        let _ = mput(req.wid, DuBatchMsg { done: true, payload: [] });
                        done_sent += 1;
                    }
                }
                if next_seed < seed_offs.len {
                    let si = next_seed;
                    next_seed += 1;
                    let dp = seed_text[seed_offs[si]..seed_offs[si] + seed_lens[si]];
                    let sb, sd, sf = scan_subtree_du(dp, seed_depths[si], eff_depth, etext, entries, main_hl);
                    rb += sb; rd += sd; rf += sf;
                } else if done_sent < n_workers {
                    let req = mget<DuPullMsg>();
                    let _ = mput(req.wid, DuBatchMsg { done: true, payload: [] });
                    done_sent += 1;
                }
            }
            if main_hl.len > 0 {
                apply_tagged_hardlinks(main_hl[..], 0, entries, seen, rb, rd, rf);
            }
            for _ in 0..n_workers {
                let res = mget<DuOutMsg>();
                rb += res.sum_bytes;
                rd += res.sum_disk;
                rf += res.sum_files;
                let base_entry = entries.len;
                let p = res.payload[..];
                var off: i64 = 0;
                let ne = fs::read_i32_le(p, off) as i64;
                off += 4;
                for _ in 0..ne {
                    let eb = read_i64_le(p, off);
                    let ed = read_i64_le(p, off + 8);
                    let ef = read_i64_le(p, off + 16);
                    let dp = fs::read_i32_le(p, off + 24);
                    let rel_par = fs::read_i32_le(p, off + 28);
                    let pl = fs::read_i32_le(p, off + 32) as i64;
                    off += 36;
                    let eo = etext.len as! i32;
                    etext.append(p[off..off + pl]);
                    off += pl;
                    let abs_par = if rel_par >= 0 { (base_entry + rel_par) as! i32 } else { -1 };
                    entries.push(DuEntry {
                        path_off: eo, path_len: pl as! i32, parent_entry: abs_par,
                        bytes:    eb, disk: ed, files: ef, depth: dp,
                    });
                }
                let hl_len = fs::read_i32_le(p, off) as i64;
                off += 4;
                if hl_len > 0 {
                    apply_tagged_hardlinks(p[off..off + hl_len], base_entry, entries, seen, rb, rd, rf);
                }
            }
            for tid in wids { thread_wait(tid); }
        }
    }

    if !ran_par {
        var sub_hl: u8[>..] = [];
        for i in 0..seed_offs.len {
            let dp = seed_text[seed_offs[i]..seed_offs[i] + seed_lens[i]];
            let sb, sd, sf = scan_subtree_du(dp, seed_depths[i], eff_depth, etext, entries, sub_hl);
            rb += sb;
            rd += sd;
            rf += sf;
        }
        if sub_hl.len > 0 {
            apply_tagged_hardlinks(sub_hl[..], 0, entries, seen, rb, rd, rf);
        }
    }

    let eo = etext.len as! i32;
    etext.append(target);
    entries.push(DuEntry {
        path_off: eo, path_len: target.len as! i32, parent_entry: -1,
        bytes:    rb, disk: rd, files: rf, depth: 0,
    });
    return rb, rd, rf, true;
}

fn print_help() {
    write_stdout("gdu — pure-Goose parallel disk-usage analyzer (getdents64/FindFirstFileExW + inode dedup)\nUsage: gdu [OPTIONS] [PATH...]\nOptions:\n  -s, --summarize           Display only a total for each argument\n  -a, --apparent-size       Sum apparent file sizes rather than disk usage\n  -b, --bytes               Equivalent to --apparent-size with 1-byte blocks\n  -k                        1024-byte blocks (default)\n  -m                        1 MiB blocks\n  -h, --human-readable      Print human-readable sizes (K, M, G, T)\n  -d, --max-depth N         Print directories up to depth N\n  -c, --total               Produce a grand total\n      --sort                Sort output descending by size\n      --top N               Show only top N largest entries (implies --sort)\n  -j, --threads N           Number of worker threads\n      --json                Emit structured NDJSON output\n");
}

fn main() {
    let av = args();
    var opts = DuOpts { .. };
    var paths: (const u8[:])[>..] = [];
    var end_flags = false;
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        i += 1;
        if !end_flags && a == "--" { end_flags = true; continue; }
        if !end_flags && a.len >= 2 && a[0] == '-' && a[1] == '-' {
            if a == "--help" { print_help(); exit(0); }
            else if a == "--summarize" { opts.summarize = true; }
            else if a == "--apparent-size" { opts.apparent = true; }
            else if a == "--bytes" { opts.apparent = true; opts.raw_bytes = true; }
            else if a == "--human-readable" { opts.human = true; }
            else if a == "--total" { opts.show_total = true; }
            else if a == "--sort" { opts.sort_desc = true; }
            else if a == "--json" || a == "--format=json" { opts.json_out = true; }
            else if a == "--format=text" { opts.json_out = false; }
            else if a == "--max-depth" && i < av.len {
                let v, ok = fs::parse_nonneg_i64(av[i]);
                if !ok { write_stderr("gdu: invalid --max-depth\n"); exit(2); }
                opts.max_depth = v;
                i += 1;
            } else if a == "--top" && i < av.len {
                let v, ok = fs::parse_nonneg_i64(av[i]);
                if !ok { write_stderr("gdu: invalid --top\n"); exit(2); }
                opts.top_n = v;
                opts.sort_desc = true;
                i += 1;
            } else if a == "--threads" && i < av.len {
                let v, ok = fs::parse_nonneg_i64(av[i]);
                if !ok { write_stderr("gdu: invalid --threads\n"); exit(2); }
                opts.threads = v;
                i += 1;
            } else {
                write_stderr(str("gdu: unknown option: ", a, "\n")[..]);
                exit(2);
            }
            continue;
        }
        if !end_flags && a.len >= 2 && a[0] == '-' {
            var k: i64 = 1;
            while k < a.len {
                let c = a[k];
                k += 1;
                if c == 's' { opts.summarize = true; }
                else if c == 'a' { opts.apparent = true; }
                else if c == 'b' { opts.apparent = true; opts.raw_bytes = true; }
                else if c == 'k' { opts.block_size = 1024; opts.raw_bytes = false; }
                else if c == 'm' { opts.block_size = 1048576; opts.raw_bytes = false; }
                else if c == 'h' { opts.human = true; }
                else if c == 'c' { opts.show_total = true; }
                else if c == 'd' || c == 'j' {
                    let val = if k < a.len { a[k..] } else if i < av.len { i += 1; av[i - 1] } else { "" };
                    let v, ok = fs::parse_nonneg_i64(val);
                    if !ok { write_stderr("gdu: invalid numeric option\n"); exit(2); }
                    if c == 'd' { opts.max_depth = v; } else { opts.threads = v; }
                    break;
                } else {
                    write_stderr(str("gdu: unknown flag -", a[k - 1..k], "\n")[..]);
                    exit(2);
                }
            }
            continue;
        }
        paths.push(a);
    }

    if paths.len == 0 { paths.push("."); }
    var seen = fs::InodeSet { .. };
    var etext:   u8[>..]      = [];
    var entries: DuEntry[>..] = [];
    var grand_b: i64          = 0;
    var grand_d: i64          = 0;
    var grand_f: i64          = 0;
    var had_err = false;

    for p in paths {
        let tb, td, tf, ok = measure_target(p, opts, seen, etext, entries);
        if !ok {
            write_stderr(str("gdu: cannot access '", p, "'\n")[..]);
            had_err = true;
        } else {
            grand_b += tb;
            grand_d += td;
            grand_f += tf;
        }
    }

    if opts.sort_desc && entries.len > 1 {
        let use_app = opts.apparent || opts.raw_bytes;
        sort(entries[..]) { a, b =>
            let va = if use_app { a.bytes } else { a.disk };
            let vb = if use_app { b.bytes } else { b.disk };
            va > vb
        };
    }

    var out: u8[>..] = [];
    let emit_n = if opts.top_n >= 0 && opts.top_n < entries.len { opts.top_n } else { entries.len };
    for i in 0..emit_n {
        let e = entries[i];
        emit_du_entry(out, opts, etext[e.path_off..e.path_off + e.path_len], e.bytes, e.disk, e.files);
    }
    if opts.top_n >= 0 && entries.len > emit_n && !opts.json_out {
        format(out, "[shown=", emit_n, "/", entries.len, " | next: --top ", min(entries.len, emit_n * 2 + 10), " | -d 2]\n");
    }
    if opts.show_total {
        emit_du_entry(out, opts, "total", grand_b, grand_d, grand_f);
    }
    if out.len > 0 { write_stdout(out[..]); }
    exit(if had_err { 1 } else { 0 });
}
