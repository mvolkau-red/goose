// Stage 47B (`CP-166`): Universal BLAKE3 Gfork Store CLI (`goose store init|status|verify|gc`).
// Manages `<root>/.gfork/{store.v1,.gitignore,cas/,local/,tmp/}` (100% byte-identical `cas.v2`).
import std, os, fs, cas, json, cli;

pure fn is_hex_str(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    for b in s {
        let ok = (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f');
        if !ok { return false; }
    }
    return true;
}

pure fn parse_size_arg(s: const u8[:]) -> i64, bool {
    if s.len == 0 { return 0, false; }
    let last = s[s.len - 1];
    let mult: i64 = if last == 'K' || last == 'k' { 1024 }
                    else if last == 'M' || last == 'm' { 1024 * 1024 }
                    else if last == 'G' || last == 'g' { 1024 * 1024 * 1024 }
                    else { 1 };
    let num_s = if mult > 1 { s[..s.len - 1] } else { s };
    let v, ok = parse_int(num_s);
    if !ok || v < 0 || v > 9223372036854775807 / mult { return 0, false; }
    return v * mult, true;
}

fn print_usage() {
    print("Usage: goose store <init|status|verify|gc> [options]\n");
    print("  init [dir] [--global]                   Initialize .gfork/ BLAKE3-256 CAS store\n");
    print("  status [hint] [--json]                  Report discovered store path, objects, bytes\n");
    print("  verify [hint] [--fix] [--json]          Verify CAS shard integrity & receipts\n");
    print("  gc [hint] [--max-bytes N] [--max-age-days D] [--json]  Prune temps & old CAS objects\n");
}

fn resolve_global_root(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_HOME", out) && out.len > 0 { cas::normalize_base(out); return; }
    out.clear();
    #if TARGET_OS == "windows" {
        if env("USERPROFILE", out) && out.len > 0 { cas::normalize_base(out); out.append("/.goose"); return; }
        out.clear();
        if env("HOME", out) && out.len > 0 { cas::normalize_base(out); out.append("/.goose"); return; }
    } else {
        if env("HOME", out) && out.len > 0 { cas::normalize_base(out); out.append("/.goose"); return; }
        out.clear();
        if env("USERPROFILE", out) && out.len > 0 { cas::normalize_base(out); out.append("/.goose"); return; }
    }
    out.clear();
    out.append("./.goose");
}

fn cmd_init(av: u8[:][:], start: i64) -> i64 {
    var target_dir: u8[>..] = [];
    var is_global = false;
    var as_json = false;
    var i = start;
    while i < av.len {
        let a = av[i];
        let cf = cli::parse_common_flag(a);
        if a == "--global" { is_global = true; }
        else if cf == cli::CommonFlag.FormatJson || cf == cli::CommonFlag.FormatAgent { as_json = true; }
        else if cf == cli::CommonFlag.FormatText { as_json = false; }
        else if cf == cli::CommonFlag.Help { print_usage(); return 0; }
        else if a.len > 0 && a[0] != '-' { target_dir.clear(); target_dir.append(a); }
        i += 1;
    }

    var store_dir: u8[>..] = [];
    if is_global {
        resolve_global_root(store_dir);
    } else {
        if target_dir.len == 0 {
            if !cwd(target_dir) { target_dir.append("."); }
        }
        var abs_dir: u8[>..] = [];
        if fs::abs(abs_dir, target_dir[..]) {
            target_dir.clear();
            target_dir.append(abs_dir[..]);
        }
        cas::normalize_base(target_dir);
        fs::join(store_dir, target_dir[..], ".gfork");
    }

    var cas_dir: u8[>..] = [];
    var local_dir: u8[>..] = [];
    var tmp_dir: u8[>..] = [];
    fs::join(cas_dir, store_dir[..], "cas");
    fs::join(local_dir, store_dir[..], "local");
    fs::join(tmp_dir, store_dir[..], "tmp");

    if !fs::make_dirs(cas_dir[..]) || !fs::make_dirs(local_dir[..]) || !fs::make_dirs(tmp_dir[..]) {
        eprint("goose store init: failed to create store directories under ", store_dir[..]);
        return 1;
    }

    var sid: u8[>..] = [];
    let created, ok_sv = cas::ensure_gfork_store(store_dir[..], !is_global, sid);
    if !ok_sv {
        eprint("goose store init: failed to write store.v1 under ", store_dir[..]);
        return 1;
    }

    if as_json {
        var jout: u8[>..] = [];
        var jw = json::Writer { out: jout, indent: 0 };
        json::write_object(jw) {
            json::write_key(jw, "schema");    json::write_string(jw, "gfork.store.v1");
            json::write_key(jw, "store_dir"); json::write_string(jw, store_dir[..]);
            json::write_key(jw, "cas_dir");   json::write_string(jw, cas_dir[..]);
            json::write_key(jw, "created");   json::write_bool(jw, created);
            json::write_key(jw, "global");    json::write_bool(jw, is_global);
        };
        jout.push('\n');
        write_stdout(jout[..]);
    } else {
        print("goose store init: ", if created { "initialized " } else { "already initialized " },
              store_dir[..], " (cas=", cas_dir[..], ")\n");
    }
    return 0;
}

struct ObjEntry {
    path_off: i64,
    path_len: i64,
    size:     i64,
    mtime_ns: i64,
    is_tmp:   bool,
}

fn collect_cas_entries(cas_dir: const u8[:], paths_buf: u8[>..]&, entries: ObjEntry[>..]&) -> i64 {
    if !is_dir(cas_dir) { return 0; }
    var total_bytes: i64 = 0;
    let base_gi = fs::GitIgnore { .. };
    let wopts = fs::WalkOpts {
        respect_gitignore: false,
        include_hidden:    true,
        include_dirs:      false,
        include_files:     true,
        include_symlinks:  false,
        ..
    };
    let _ = fs::walk_subtree_with(cas_dir, "", 0, base_gi, wopts) { kind, p, _rel, bn, _fd, _d =>
        if kind == 'f' {
            var sz: i64 = 0;
            var mt: i64 = 0;
            var skind: u8 = 0;
            if stat_raw(p, sz, mt, skind) {
                let is_tmp = (bn.len >= 4 && bn[bn.len - 4..] == ".tmp") ||
                             (bn.len > 0 && bn[0] == '.') ||
                             find_bytes(bn, ".tmp.") >= 0;
                let off = paths_buf.len;
                paths_buf.append(p);
                entries.push(ObjEntry { path_off: off, path_len: p.len, size: sz, mtime_ns: mt, is_tmp: is_tmp });
                total_bytes += sz;
            }
        }
        true
    };
    return total_bytes;
}

fn cmd_status(av: u8[:][:], start: i64) -> i64 {
    var hint: u8[>..] = [];
    var as_json = false;
    var i = start;
    while i < av.len {
        let a = av[i];
        let cf = cli::parse_common_flag(a);
        if cf == cli::CommonFlag.FormatJson || cf == cli::CommonFlag.FormatAgent { as_json = true; }
        else if cf == cli::CommonFlag.FormatText { as_json = false; }
        else if cf == cli::CommonFlag.Help { print_usage(); return 0; }
        else if a.len > 0 && a[0] != '-' { hint.clear(); hint.append(a); }
        i += 1;
    }
    var cas_dir: u8[>..] = [];
    if hint.len > 0 {
        var h_cas: u8[>..] = [];
        fs::join(h_cas, hint[..], ".gfork/cas");
        var h_sv: u8[>..] = [];
        fs::join(h_sv, hint[..], ".gfork/store.v1");
        if is_dir(h_cas[..]) || file_exists(h_sv[..]) {
            cas_dir.append(h_cas[..]);
        } else {
            cas::discover_base_dir(hint[..], cas_dir);
        }
    } else {
        cas::discover_base_dir("", cas_dir);
    }
    var store_root: u8[>..] = [];
    let has_store_v1 = cas::store_root_from_cas(cas_dir[..], store_root);
    var paths_buf: u8[>..] = [];
    var entries: ObjEntry[>..] = [];
    let total_bytes = collect_cas_entries(cas_dir[..], paths_buf, entries);
    var obj_cnt: i64 = 0;
    var tmp_cnt: i64 = 0;
    for e in entries {
        if e.is_tmp { tmp_cnt += 1; } else { obj_cnt += 1; }
    }
    if as_json {
        var jout: u8[>..] = [];
        var jw = json::Writer { out: jout, indent: 0 };
        json::write_object(jw) {
            json::write_key(jw, "schema");       json::write_string(jw, "gfork.store.status.v1");
            json::write_key(jw, "cas_dir");      json::write_string(jw, cas_dir[..]);
            json::write_key(jw, "store_root");   json::write_string(jw, if has_store_v1 { store_root[..] } else { "" });
            json::write_key(jw, "initialized");  json::write_bool(jw, has_store_v1);
            json::write_key(jw, "objects");      json::write_int(jw, obj_cnt);
            json::write_key(jw, "tmp_files");    json::write_int(jw, tmp_cnt);
            json::write_key(jw, "total_bytes");  json::write_int(jw, total_bytes);
        };
        jout.push('\n');
        write_stdout(jout[..]);
    } else {
        print("goose store status: cas=", cas_dir[..],
              if has_store_v1 { " (store.v1)" } else { " (fallback)" },
              " objects=", obj_cnt, " tmp=", tmp_cnt, " bytes=", total_bytes, "\n");
    }
    return 0;
}

fn cmd_verify(av: u8[:][:], start: i64) -> i64 {
    var hint: u8[>..] = [];
    var explicit_cas: u8[>..] = [];
    var fix = false;
    var as_json = false;
    var i = start;
    while i < av.len {
        let a = av[i];
        let cf = cli::parse_common_flag(a);
        if a == "--fix" { fix = true; }
        else if cf == cli::CommonFlag.FormatJson || cf == cli::CommonFlag.FormatAgent { as_json = true; }
        else if cf == cli::CommonFlag.FormatText { as_json = false; }
        else if a == "--dir" && i + 1 < av.len { explicit_cas.clear(); explicit_cas.append(av[i + 1]); i += 2; continue; }
        else if starts_with(a, "--dir=") { explicit_cas.clear(); explicit_cas.append(a[6..]); }
        else if cf == cli::CommonFlag.Help { print_usage(); return 0; }
        else if a.len > 0 && a[0] != '-' { hint.clear(); hint.append(a); }
        i += 1;
    }
    var cas_dir: u8[>..] = [];
    if explicit_cas.len > 0 { cas_dir.append(explicit_cas[..]); cas::normalize_base(cas_dir); }
    else { cas::discover_base_dir(hint[..], cas_dir); }
    var paths_buf: u8[>..] = [];
    var entries: ObjEntry[>..] = [];
    let _ = collect_cas_entries(cas_dir[..], paths_buf, entries);
    var checked: i64 = 0;
    var corrupt: i64 = 0;
    var fixed: i64 = 0;
    var tmp_removed: i64 = 0;
    var data: u8[>..] = [];
    for e in entries {
        let p = paths_buf[e.path_off..e.path_off + e.path_len];
        if e.is_tmp {
            if fix && delete_file(p) { tmp_removed += 1; }
            continue;
        }
        // Skip checkpoint subdirectories (`<cas_dir>/ckpt/...`) strictly relative to `cas_dir`!
        let rel = if p.len > cas_dir.len && p[..cas_dir.len] == cas_dir[..] { p[cas_dir.len..] } else { p };
        if (rel.len >= 6 && (rel[..6] == "/ckpt/" || rel[..6] == "\\ckpt\\")) { continue; }
        checked += 1;
        let bn = fs::base(p);
        let parent_dir = fs::dir(p);
        let shard_name = fs::base(parent_dir);
        var bad = false;
        if shard_name.len != 2 || !is_hex_str(shard_name) {
            bad = true;
        } else if bn.len < 64 || !is_hex_str(bn[..64]) || bn[..2] != shard_name {
            bad = true;
        } else if bn.len > 64 && bn[64] != '.' {
            bad = true;
        } else {
            data.clear();
            if !read_file(p, data) {
                bad = true;
            } else if bn.len >= 77 && bn[bn.len - 13..] == ".receipt.json" {
                // `53A-VERIF-COORDINATOR`: Fail-closed canonical BLAKE3 digest & key match check!
                if !cas::verify_receipt(data[..], false, bn[..64]) { bad = true; }
            }
        }
        if bad {
            corrupt += 1;
            if fix && delete_file(p) { fixed += 1; }
        }
    }
    let ok = corrupt == 0 || (fix && fixed == corrupt);
    if as_json {
        var jout: u8[>..] = [];
        var jw = json::Writer { out: jout, indent: 0 };
        json::write_object(jw) {
            json::write_key(jw, "ok");          json::write_bool(jw, ok);
            json::write_key(jw, "cas_dir");     json::write_string(jw, cas_dir[..]);
            json::write_key(jw, "checked");     json::write_int(jw, checked);
            json::write_key(jw, "corrupt");     json::write_int(jw, corrupt);
            json::write_key(jw, "fixed");       json::write_int(jw, fixed);
            json::write_key(jw, "tmp_removed"); json::write_int(jw, tmp_removed);
        };
        jout.push('\n');
        write_stdout(jout[..]);
    } else {
        print("goose store verify: ", if ok { "OK" } else { "CORRUPT" },
              " checked=", checked, " corrupt=", corrupt,
              " fixed=", fixed, " tmp_removed=", tmp_removed, "\n");
    }
    return if ok { 0 } else { 1 };
}

fn cmd_gc(av: u8[:][:], start: i64) -> i64 {
    var hint: u8[>..] = [];
    var max_bytes: i64 = -1;
    var max_age_days: i64 = -1;
    var as_json = false;
    var i = start;
    while i < av.len {
        let a = av[i];
        let cf = cli::parse_common_flag(a);
        if a == "--max-bytes" {
            if i + 1 >= av.len { eprint("goose store gc: --max-bytes requires a value"); return 2; }
            let v, ok = parse_size_arg(av[i + 1]);
            if !ok { eprint("goose store gc: invalid --max-bytes: ", av[i + 1]); return 2; }
            max_bytes = v;
            i += 2;
            continue;
        } else if a.len > 12 && a[..12] == "--max-bytes=" {
            let v, ok = parse_size_arg(a[12..]);
            if !ok { eprint("goose store gc: invalid --max-bytes: ", a[12..]); return 2; }
            max_bytes = v;
        } else if a == "--max-age-days" {
            if i + 1 >= av.len { eprint("goose store gc: --max-age-days requires a value"); return 2; }
            let v, ok = parse_int(av[i + 1]);
            if !ok || v < 0 { eprint("goose store gc: invalid --max-age-days: ", av[i + 1]); return 2; }
            max_age_days = v;
            i += 2;
            continue;
        } else if a.len > 15 && a[..15] == "--max-age-days=" {
            let v, ok = parse_int(a[15..]);
            if !ok || v < 0 { eprint("goose store gc: invalid --max-age-days: ", a[15..]); return 2; }
            max_age_days = v;
        } else if cf == cli::CommonFlag.FormatJson || cf == cli::CommonFlag.FormatAgent {
            as_json = true;
        } else if cf == cli::CommonFlag.FormatText {
            as_json = false;
        } else if cf == cli::CommonFlag.Help {
            print_usage();
            return 0;
        } else if a.len > 0 && a[0] == '-' {
            eprint("goose store gc: unknown option: ", a);
            return 2;
        } else if a.len > 0 {
            hint.clear();
            hint.append(a);
        }
        i += 1;
    }

    var cas_dir: u8[>..] = [];
    if hint.len > 0 {
        var h_cas: u8[>..] = [];
        fs::join(h_cas, hint[..], ".gfork/cas");
        var h_sv: u8[>..] = [];
        fs::join(h_sv, hint[..], ".gfork/store.v1");
        if is_dir(h_cas[..]) || file_exists(h_sv[..]) {
            cas_dir.append(h_cas[..]);
        } else {
            cas::discover_base_dir(hint[..], cas_dir);
        }
    } else {
        cas::discover_base_dir("", cas_dir);
    }
    var store_root: u8[>..] = [];
    let has_store_root = cas::store_root_from_cas(cas_dir[..], store_root);
    let now_ns = time_ns();

    // `54A-0-META-SIGNAL`: Lock-safe CAS GC via `.gfork/store.gc.lock` (30m stale lock recovery, fail-closed on contention).
    fn emit_gc_skipped_locked(cas_dir_s: const u8[:], reason: const u8[:], as_json: bool) {
        if as_json {
            var jout: u8[>..] = [];
            var jw = json::Writer { out: jout, indent: 0 };
            json::write_object(jw) {
                json::write_key(jw, "cas_dir");           json::write_string(jw, cas_dir_s);
                json::write_key(jw, "skipped_locked");    json::write_bool(jw, true);
                json::write_key(jw, "skipped_fresh_tmp"); json::write_int(jw, 0);
                json::write_key(jw, "removed_files");     json::write_int(jw, 0);
                json::write_key(jw, "freed_bytes");       json::write_int(jw, 0);
                json::write_key(jw, "remaining_bytes");   json::write_int(jw, -1);
            };
            jout.push('\n');
            write_stdout(jout[..]);
        } else {
            print("goose store gc: skipped (", reason, ")\n");
        }
    }
    const GC_LOCK_STALE_NS: i64 = 1800 * 1000000000;
    const TMP_GRACE_NS:     i64 = 3600 * 1000000000; // >=60m grace protects live concurrent `cas::PublishFile` `.tmp`!
    var lock_p: u8[>..] = [];
    if has_store_root {
        fs::join(lock_p, store_root[..], "store.gc.lock");
    } else {
        let pdir = fs::dir(cas_dir[..]);
        if pdir.len > 0 { fs::join(lock_p, pdir, "store.gc.lock"); }
    }
    var lock_tok: u8[>..] = [];
    var hold_lock = false;
    if lock_p.len > 0 {
        var lsz: i64 = 0; var lmt: i64 = 0; var lkd: u8 = 0;
        // Clock-skew safe: future `lmt >= now_ns` is ALWAYS treated as an active lock (fail-closed)!
        if stat_raw(lock_p[..], lsz, lmt, lkd) && lkd == 1 && lmt > 0 &&
           (lmt >= now_ns || (now_ns - lmt) < GC_LOCK_STALE_NS) {
            emit_gc_skipped_locked(cas_dir[..], "active lock", as_json);
            return 0;
        }
        let lpar = fs::dir(lock_p[..]);
        if lpar.len > 0 { let _ = fs::make_dirs(lpar); }
        format(lock_tok, pid(), ":", clock_ns(), ":", now_ns);
        if write_file_atomic(lock_p[..], lock_tok[..]) {
            var chk: u8[>..] = [];
            if read_file(lock_p[..], chk) && trim(chk[..]) == lock_tok[..] {
                hold_lock = true;
            } else {
                emit_gc_skipped_locked(cas_dir[..], "concurrent lock contention", as_json);
                return 0;
            }
        } else {
            emit_gc_skipped_locked(cas_dir[..], "lock write contention", as_json);
            return 0;
        }
    }
    defer {
        if hold_lock {
            var chk_d: u8[>..] = [];
            if read_file(lock_p[..], chk_d) && trim(chk_d[..]) == lock_tok[..] {
                let _ = delete_file(lock_p[..]);
            }
        }
    }

    var paths_buf: u8[>..] = [];
    var entries: ObjEntry[>..] = [];
    var total_bytes = collect_cas_entries(cas_dir[..], paths_buf, entries);
    // Guard against signed i64 overflow (`100000 * 86400 * 1e9 < I64_MAX`).
    let age_cutoff_ns = if max_age_days >= 0 && max_age_days <= 100000 { now_ns - max_age_days * 86400 * 1000000000 } else { -1 };

    var removed_files: i64 = 0;
    var freed_bytes: i64 = 0;
    var skipped_fresh_tmp: i64 = 0;
    var kept: ObjEntry[>..] = [];

    // Pass 1: Delete `.tmp` files ONLY after `>=60m` grace (never race active `cas::PublishFile`!) and expired entries.
    for e in entries {
        let p = paths_buf[e.path_off..e.path_off + e.path_len];
        if e.is_tmp {
            let tmp_old = e.mtime_ns > 0 && now_ns >= e.mtime_ns && (now_ns - e.mtime_ns) >= TMP_GRACE_NS;
            if tmp_old {
                if delete_file(p) {
                    removed_files += 1;
                    freed_bytes += e.size;
                    total_bytes -= e.size;
                }
            } else {
                skipped_fresh_tmp += 1;
            }
            continue;
        }
        let expired = age_cutoff_ns >= 0 && e.mtime_ns > 0 && e.mtime_ns < age_cutoff_ns;
        if expired {
            if delete_file(p) {
                removed_files += 1;
                freed_bytes += e.size;
                total_bytes -= e.size;
            }
        } else {
            kept.push(e);
        }
    }

    // Also prune leftover files inside `<store_root>/tmp/` respecting the same `>=60m` grace period!
    if has_store_root {
        var tdir: u8[>..] = [];
        fs::join(tdir, store_root[..], "tmp");
        var tlist: u8[>..] = [];
        if is_dir(tdir[..]) && fs::walk_dir(tdir[..], tlist) {
            var pos: i64 = 0;
            while pos < tlist.len {
                var eol = pos;
                while eol < tlist.len && tlist[eol] != '\n' { eol += 1; }
                let tp = tlist[pos..eol];
                pos = eol + 1;
                if tp.len > 0 {
                    var sz: i64 = 0; var mt: i64 = 0; var kd: u8 = 0;
                    if stat_raw(tp, sz, mt, kd) && mt > 0 && now_ns >= mt && (now_ns - mt) >= TMP_GRACE_NS {
                        if delete_file(tp) { removed_files += 1; freed_bytes += sz; }
                    } else {
                        skipped_fresh_tmp += 1;
                    }
                }
            }
        }
    }

    // Pass 2: If `--max-bytes` is exceeded, evict oldest entries first (insertion/heap order by `mtime_ns`).
    if max_bytes >= 0 && total_bytes > max_bytes && kept.len > 0 {
        // Sort `kept` indices by ascending `mtime_ns`.
        var ord: i64[>..] = [];
        for idx in 0..kept.len { ord.push(idx); }
        sort(ord[..]) { a, b => kept[a].mtime_ns < kept[b].mtime_ns };
        for oi in 0..ord.len {
            if total_bytes <= max_bytes { break; }
            let e = kept[ord[oi]];
            let p = paths_buf[e.path_off..e.path_off + e.path_len];
            if delete_file(p) {
                removed_files += 1;
                freed_bytes += e.size;
                total_bytes -= e.size;
            }
        }
    }

    if as_json {
        var jout: u8[>..] = [];
        var jw = json::Writer { out: jout, indent: 0 };
        json::write_object(jw) {
            json::write_key(jw, "cas_dir");           json::write_string(jw, cas_dir[..]);
            json::write_key(jw, "skipped_locked");    json::write_bool(jw, false);
            json::write_key(jw, "skipped_fresh_tmp"); json::write_int(jw, skipped_fresh_tmp);
            json::write_key(jw, "removed_files");     json::write_int(jw, removed_files);
            json::write_key(jw, "freed_bytes");       json::write_int(jw, freed_bytes);
            json::write_key(jw, "remaining_bytes");   json::write_int(jw, total_bytes);
        };
        jout.push('\n');
        write_stdout(jout[..]);
    } else {
        print("goose store gc: removed=", removed_files, " freed_bytes=", freed_bytes,
              " remaining_bytes=", total_bytes, " (cas=", cas_dir[..], ")\n");
    }
    return 0;
}

fn main() {
    let av = args();
    if av.len < 2 || cli::parse_common_flag(av[1]) == cli::CommonFlag.Help {
        print_usage();
        return;
    }
    let sub = av[1];
    var rc: i64 = 0;
    if sub == "init" { rc = cmd_init(av, 2); }
    else if sub == "status" { rc = cmd_status(av, 2); }
    else if sub == "verify" { rc = cmd_verify(av, 2); }
    else if sub == "gc" { rc = cmd_gc(av, 2); }
    else {
        eprint("goose store: unknown subcommand: ", sub);
        print_usage();
        rc = 2;
    }
    if rc != 0 { exit(rc); }
}
