// Single-command auto TLA+ model checker runner (`#platform script;`).
// Runs interpreted `tlc` with a time budget (default 2000 ms). If the budget
// expires or `--compile` is passed, compiles via `tla2goose` + `goose build`
// into a content-hashed cache under `$GOOSE_HOME/tla_cache/` and executes it.
//
// Usage:
//   goose run tools/tla/auto.goose -- [--budget <ms>] [--compile]
//         [--workers N | -w N] [--no-deadlock] [--lib <dir>]
//         [--tlc <exe>] [--tla2goose <exe>] [--goose <exe>] Spec.tla [Spec.cfg]
#platform script;

fn fnv1a_update(h: u64, data: const u8[:]) -> u64 {
    var x = h;
    for b in data {
        x = (x ^ b) * 1099511628211;
    }
    return x;
}

fn hash_file_stat(h: u64, path: const u8[:]) -> u64 {
    let st, ok = stat(path);
    if !ok { return h; }
    return fnv1a_update(h, str(path, ":", st.size, ":", st.mtime_ns, "\0"));
}

fn path_exists(p: const u8[:]) -> bool {
    let _, ok = stat(p);
    return ok;
}

fn hex16(v: u64, out: u8[>..]&) {
    let digs = "0123456789abcdef";
    var sh: i64 = 60;
    while sh >= 0 {
        out.push(digs[((v >> (sh as! u64)) & 15) as! i64]);
        sh -= 4;
    }
}

fn pick_bin(explicit: const u8[:], c1: const u8[:], c2: const u8[:], c3: const u8[:], out: u8[>..]&) {
    if explicit.len > 0 { out.append(explicit); return; }
    if path_exists(c1) { out.append(c1); return; }
    if path_exists(c2) { out.append(c2); return; }
    out.append(c3);
}

fn push_arg(buf: u8[>..]&, s: const u8[:]) {
    buf.append(s);
    buf.push(0);
}

fn run_main(av: u8[:][:]) -> i64 {
    var budget_ms: i64 = 2000;
    var force_compile = false;
    var no_deadlock = false;
    var workers_s: u8[>..] = [];
    var lib_dir: u8[>..] = [];
    var tlc_arg: u8[>..] = [];
    var t2g_arg: u8[>..] = [];
    var goose_arg: u8[>..] = [];
    var spec_path: u8[>..] = [];
    var cfg_path: u8[>..] = [];

    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        if a == "--compile" { force_compile = true; i += 1; continue; }
        if a == "--no-deadlock" { no_deadlock = true; i += 1; continue; }
        if a == "--budget" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if ok && v >= 0 { budget_ms = v; }
            i += 2;
            continue;
        }
        if (a == "-w" || a == "--workers" || a == "-workers") && i + 1 < av.len {
            workers_s.clear(); workers_s.append(av[i + 1]); i += 2; continue;
        }
        if a == "--lib" && i + 1 < av.len { lib_dir.clear(); lib_dir.append(av[i + 1]); i += 2; continue; }
        if a == "--tlc" && i + 1 < av.len { tlc_arg.clear(); tlc_arg.append(av[i + 1]); i += 2; continue; }
        if a == "--tla2goose" && i + 1 < av.len { t2g_arg.clear(); t2g_arg.append(av[i + 1]); i += 2; continue; }
        if a == "--goose" && i + 1 < av.len { goose_arg.clear(); goose_arg.append(av[i + 1]); i += 2; continue; }
        if spec_path.len == 0 { spec_path.append(a); }
        else if cfg_path.len == 0 { cfg_path.append(a); }
        i += 1;
    }

    if spec_path.len == 0 {
        eprint("usage: auto.goose [--budget <ms>] [--compile] [--workers N] [--no-deadlock] Spec.tla [Spec.cfg]");
        return 2;
    }

    // Auto-discover sibling <Spec>.cfg when omitted
    if cfg_path.len == 0 {
        if spec_path.len > 4 && spec_path[spec_path.len - 4..] == ".tla" {
            cfg_path.append(spec_path[..spec_path.len - 4]);
            cfg_path.append(".cfg");
        } else {
            cfg_path.append(spec_path);
            cfg_path.append(".cfg");
        }
        if !path_exists(cfg_path) {
            eprint("error: no cfg file given and ", cfg_path, " does not exist");
            return 2;
        }
    }

    var tlc_bin: u8[>..] = [];
    var t2g_bin: u8[>..] = [];
    var goose_bin: u8[>..] = [];
    #if TARGET_OS == "windows" {
        pick_bin(tlc_arg, "build_win/tlc.exe", "build/tlc.exe", "tlc.exe", tlc_bin);
        pick_bin(t2g_arg, "build_win/tla2goose.exe", "build/tla2goose.exe", "tla2goose.exe", t2g_bin);
        pick_bin(goose_arg, "build_win/goose.exe", "build/goose.exe", "goose.exe", goose_bin);
    } else {
        pick_bin(tlc_arg, "build/tlc", "tools/tla/tlc", "tlc", tlc_bin);
        pick_bin(t2g_arg, "build/tla2goose", "tools/tla/tla2goose", "tla2goose", t2g_bin);
        pick_bin(goose_arg, "build/goose", "goose", "goose", goose_bin);
    }

    // Phase 1: Try interpreted `tlc` within budget unless `--compile` is forced.
    if !force_compile && budget_ms > 0 {
        var cmd: u8[>..] = [];
        push_arg(cmd, tlc_bin);
        if workers_s.len > 0 { push_arg(cmd, "--workers"); push_arg(cmd, workers_s); }
        if no_deadlock { push_arg(cmd, "--no-deadlock"); }
        push_arg(cmd, spec_path);
        push_arg(cmd, cfg_path);
        if lib_dir.len > 0 { push_arg(cmd, lib_dir); }
        var out: u8[>..] = [];
        var err: u8[>..] = [];
        let code = exec_raw(cmd, "", "", budget_ms, out, err);
        if code == -1 {
            eprint("error: failed to execute ", tlc_bin);
            return 2;
        }
        if code != -2 {
            if out.len > 0 { write_stdout(out); }
            if err.len > 0 { write_stderr(err); }
            return code;
        }
        eprint("[tla-auto] interpreter budget (", budget_ms, " ms) exceeded; compiling specialized checker...");
    }

    // Phase 2: Hash spec + cfg + sibling .tla modules + runtime + compiler versions into GOOSE_HOME/tla_cache/<hash>
    var spec_bytes: u8[>..] = [];
    if !read_file(spec_path, spec_bytes) {
        eprint("error: cannot read ", spec_path);
        return 2;
    }
    var cfg_bytes: u8[>..] = [];
    if !read_file(cfg_path, cfg_bytes) {
        eprint("error: cannot read ", cfg_path);
        return 2;
    }
    var h: u64 = 14695981039346656037;
    h = fnv1a_update(h, spec_path);
    h = fnv1a_update(h, "\0SPEC\0");
    h = fnv1a_update(h, spec_bytes);
    h = fnv1a_update(h, "\0CFG\0");
    h = fnv1a_update(h, cfg_bytes);
    h = fnv1a_update(h, "\0LIB\0");
    h = fnv1a_update(h, lib_dir);
    h = hash_file_stat(h, t2g_bin);
    h = hash_file_stat(h, goose_bin);
    h = hash_file_stat(h, "tools/tla/vals.goose");
    h = hash_file_stat(h, "tools/tla/engine.goose");
    h = hash_file_stat(h, "tools/tla/live.goose");
    // Hash stats of sibling .tla files in spec's directory so INSTANCE/EXTENDS edits invalidate cache
    var spec_dir: u8[>..] = [];
    var sl = spec_path.len - 1;
    while sl >= 0 && spec_path[sl] != '/' && spec_path[sl] != '\\' { sl -= 1; }
    if sl > 0 { spec_dir.append(spec_path[..sl]); } else { spec_dir.append("."); }
    var dir_ents: u8[>..] = [];
    if list_dir(spec_dir, dir_ents) {
        var di: i64 = 0;
        while di < dir_ents.len {
            var de = di;
            while de < dir_ents.len && dir_ents[de] != '\n' { de += 1; }
            let ent = dir_ents[di..de];
            if ent.len > 4 && ent[ent.len - 4..] == ".tla" {
                var ep: u8[>..] = [];
                fs::join(ep, spec_dir, ent);
                h = hash_file_stat(h, ep);
            }
            di = de + 1;
        }
    }

    var hash_hex: u8[>..] = [];
    hex16(h, hash_hex);

    var home: u8[>..] = [];
    if !env("GOOSE_HOME", home) || home.len == 0 {
        home.append(".work/goose_home");
    }
    var cache_dir: u8[>..] = [];
    fs::join(cache_dir, home, "tla_cache");
    if !fs::make_dirs(cache_dir) {
        eprint("error: cannot create cache dir ", cache_dir);
        return 2;
    }

    var gen_path: u8[>..] = [];
    fs::join(gen_path, cache_dir, str("tla_", hash_hex, ".goose"));
    var bin_path: u8[>..] = [];
    var tmp_path: u8[>..] = [];
    let pid_v = pid();
    #if TARGET_OS == "windows" {
        fs::join(bin_path, cache_dir, str("tla_", hash_hex, ".exe"));
        fs::join(tmp_path, cache_dir, str("tla_", hash_hex, ".", pid_v, ".tmp.exe"));
    } else {
        fs::join(bin_path, cache_dir, str("tla_", hash_hex));
        fs::join(tmp_path, cache_dir, str("tla_", hash_hex, ".", pid_v, ".tmp"));
    }

    if !path_exists(bin_path) {
        var dst_v: u8[>..] = []; fs::join(dst_v, cache_dir, "vals.goose");
        var dst_e: u8[>..] = []; fs::join(dst_e, cache_dir, "engine.goose");
        var dst_l: u8[>..] = []; fs::join(dst_l, cache_dir, "live.goose");
        if !fs::copy_file("tools/tla/vals.goose", dst_v)
            || !fs::copy_file("tools/tla/engine.goose", dst_e)
            || !fs::copy_file("tools/tla/live.goose", dst_l) {
            eprint("error: cannot copy tools/tla runtime files into ", cache_dir);
            return 2;
        }
        var gcmd: u8[>..] = [];
        push_arg(gcmd, t2g_bin);
        push_arg(gcmd, spec_path);
        push_arg(gcmd, cfg_path);
        if lib_dir.len > 0 { push_arg(gcmd, lib_dir); }
        var gout: u8[>..] = [];
        var gerr: u8[>..] = [];
        let gcode = exec_raw(gcmd, "", "", 0, gout, gerr);
        if gcode == -1 { eprint("error: failed to execute ", t2g_bin); return 2; }
        if gcode != 0 {
            if gout.len > 0 { write_stdout(gout); }
            if gerr.len > 0 { write_stderr(gerr); }
            return gcode;
        }
        if !write_file(gen_path, gout) {
            eprint("error: cannot write ", gen_path);
            return 2;
        }
        var bcmd: u8[>..] = [];
        push_arg(bcmd, goose_bin);
        push_arg(bcmd, "build");
        push_arg(bcmd, gen_path);
        push_arg(bcmd, "-o");
        push_arg(bcmd, tmp_path);
        var bout: u8[>..] = [];
        var berr: u8[>..] = [];
        let bcode = exec_raw(bcmd, "", "", 0, bout, berr);
        if bcode == -1 { eprint("error: failed to execute ", goose_bin); return 2; }
        if bcode != 0 {
            if bout.len > 0 { write_stdout(bout); }
            if berr.len > 0 { write_stderr(berr); }
            return bcode;
        }
        if !rename_file(tmp_path, bin_path) && !path_exists(bin_path) {
            eprint("error: cannot publish compiled checker ", bin_path);
            return 2;
        }
    } else {
        eprint("[tla-auto] cache hit: ", bin_path);
    }

    // Phase 3: Run the compiled checker
    var rcmd: u8[>..] = [];
    push_arg(rcmd, bin_path);
    if workers_s.len > 0 { push_arg(rcmd, "--workers"); push_arg(rcmd, workers_s); }
    if no_deadlock { push_arg(rcmd, "--no-deadlock"); }
    var rout: u8[>..] = [];
    var rerr: u8[>..] = [];
    let rcode = exec_raw(rcmd, "", "", 0, rout, rerr);
    if rcode == -1 { eprint("error: failed to execute ", bin_path); return 2; }
    if rout.len > 0 { write_stdout(rout); }
    if rerr.len > 0 { write_stderr(rerr); }
    return rcode;
}

let auto_rc = run_main(args);
if auto_rc != 0 { exit(auto_rc); }
