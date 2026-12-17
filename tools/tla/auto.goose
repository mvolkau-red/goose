// Single-command auto TLA+ model checker runner (`#platform script;`).
// Runs interpreted `tlc` with a time budget (default 2000 ms). If the budget
// expires or `--compile` is passed, compiles via `tla2goose` + `goose build`
// into the unified BLAKE3 CAS (`$GOOSE_HOME/cas/<aa>/<blake3>`) and executes it.
//
// Usage:
//   goose run tools/tla/auto.goose -- [--budget <ms>] [--compile]
//         [--workers N | -w N] [--no-deadlock] [--lib <dir>]
//         [--tlc <exe>] [--tla2goose <exe>] [--goose <exe>] Spec.tla [Spec.cfg]
#platform script;
import blake3;
import cas;

fn hash_file_stat(h: blake3::Hasher&, path: const u8[:]) {
    let st, ok = stat(path);
    if !ok {
        blake3::update(h, str("BIN:", path, "\0"));
        return;
    }
    blake3::update(h, str(path, ":", st.size, ":", st.mtime_ns, "\0"));
}

fn hash_file_contents(h: blake3::Hasher&, path: const u8[:]) {
    var buf: u8[>..] = [];
    if !read_file(path, buf) { return; }
    blake3::update(h, str("FILE:", path, ":", buf.len, "\0"));
    blake3::update(h, buf);
    blake3::update(h, "\0");
}

fn bytes_lt(a: const u8[:], b: const u8[:]) -> bool {
    let n = if a.len < b.len { a.len } else { b.len };
    for i in 0..n {
        if a[i] != b[i] { return a[i] < b[i]; }
    }
    return a.len < b.len;
}

fn hash_tla_dir_sorted(h: blake3::Hasher&, dir: const u8[:]) {
    if dir.len == 0 { return; }
    var dir_ents: u8[>..] = [];
    if !list_dir(dir, dir_ents) { return; }
    var starts: i64[>..] = [];
    var ends: i64[>..] = [];
    var di: i64 = 0;
    while di < dir_ents.len {
        var de = di;
        while de < dir_ents.len && dir_ents[de] != '\n' { de += 1; }
        let ent = dir_ents[di..de];
        if ent.len > 4 && ent[ent.len - 4..] == ".tla" {
            starts.push(di);
            ends.push(de);
        }
        di = de + 1;
    }
    // Simple deterministic insertion sort over directory entries.
    var i: i64 = 1;
    while i < starts.len {
        var j = i;
        while j > 0 && bytes_lt(dir_ents[starts[j]..ends[j]], dir_ents[starts[j - 1]..ends[j - 1]]) {
            let ts = starts[j];
            starts[j] = starts[j - 1];
            starts[j - 1] = ts;
            let te = ends[j];
            ends[j] = ends[j - 1];
            ends[j - 1] = te;
            j -= 1;
        }
        i += 1;
    }
    for k in 0..starts.len {
        var ep: u8[>..] = [];
        fs::join(ep, dir, dir_ents[starts[k]..ends[k]]);
        hash_file_contents(h, ep);
    }
}

fn path_exists(p: const u8[:]) -> bool {
    let _, ok = stat(p);
    return ok;
}

fn cas_base_dir(out: u8[>..]&) {
    if env("GOOSE_CAS_DIR", out) && out.len > 0 { return; }
    out.clear();
    if env("GOOSE_HOME", out) && out.len > 0 {
        out.append("/cas");
        return;
    }
    out.clear();
    #if TARGET_OS == "windows" {
        if env("USERPROFILE", out) && out.len > 0 {
            out.append("/.goose/cas");
            return;
        }
        out.clear();
        if env("HOME", out) && out.len > 0 {
            out.append("/.goose/cas");
            return;
        }
    } else {
        if env("HOME", out) && out.len > 0 {
            out.append("/.goose/cas");
            return;
        }
        out.clear();
        if env("USERPROFILE", out) && out.len > 0 {
            out.append("/.goose/cas");
            return;
        }
    }
    out.clear();
    out.append("./.goose/cas");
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

fn json_escape_into(out: u8[>..]&, s: const u8[:]) {
    let hex = "0123456789abcdef";
    out.push('"');
    for c in s {
        if c == '"' { out.append("\\\""); }
        else if c == '\\' { out.append("\\\\"); }
        else if c == '\n' { out.append("\\n"); }
        else if c == '\r' { out.append("\\r"); }
        else if c == '\t' { out.append("\\t"); }
        else if c < 32 {
            out.append("\\u00");
            out.push(hex[(c >> 4) as i64]);
            out.push(hex[(c & 15) as i64]);
        }
        else { out.push(c); }
    }
    out.push('"');
}

fn find_sub(hay: const u8[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 || needle.len > hay.len { return -1; }
    for i in 0..(hay.len - needle.len + 1) {
        if hay[i..i + needle.len] == needle { return i; }
    }
    return -1;
}

fn parse_u64_after(s: const u8[:], key: const u8[:]) -> i64, bool {
    let p = find_sub(s, key);
    if p < 0 { return 0, false; }
    var i = p + key.len;
    var val: i64 = 0;
    var any = false;
    while i < s.len && s[i] >= '0' && s[i] <= '9' {
        val = val * 10 + (s[i] - '0');
        any = true;
        i += 1;
    }
    return val, any;
}

fn run_main(av: u8[:][:]) -> i64 {
    var budget_ms: i64 = 2000;
    var force_compile = false;
    var no_deadlock = false;
    var exact_mode = false;
    var por_mode = false;
    var coverage_mode = false;
    var check_coverage = false;
    var use_spacer = true;
    var spacer_rlimit: i64 = 500000;
    var format_s: u8[>..] = [];
    var trace_path: u8[>..] = [];
    var trace_stutter_s: u8[>..] = [];
    var workers_s: u8[>..] = [];
    var lib_dirs: u8[>..] = [];
    var overrides_s: u8[>..] = [];
    var unfair_mode = false;
    var max_states_s: u8[>..] = [];
    var emit_test_s: u8[>..] = [];
    var rt_dir_arg: u8[>..] = [];
    var tlc_arg: u8[>..] = [];
    var t2g_arg: u8[>..] = [];
    var goose_arg: u8[>..] = [];
    var spec_path: u8[>..] = [];
    var cfg_path: u8[>..] = [];

    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        if a == "--compile" { force_compile = true; i += 1; continue; }
        if a == "--tier" && i + 1 < av.len {
            if av[i + 1] == "2" { force_compile = true; }
            else if av[i + 1] == "1" { force_compile = false; use_spacer = false; budget_ms = 86400000; }
            else { eprint("error: --tier must be 1 or 2, got: ", av[i + 1]); return 2; }
            i += 2;
            continue;
        }
        if a == "--no-deadlock" { no_deadlock = true; i += 1; continue; }
        if a == "--exact" { exact_mode = true; i += 1; continue; }
        if a == "--por" { por_mode = true; i += 1; continue; }
        if a == "--coverage" { coverage_mode = true; i += 1; continue; }
        if a == "--check-coverage" { coverage_mode = true; check_coverage = true; i += 1; continue; }
        if a == "--unfair" { unfair_mode = true; i += 1; continue; }
        if a == "--spacer" { use_spacer = true; i += 1; continue; }
        if a == "--no-spacer" { use_spacer = false; i += 1; continue; }
        if a == "--format" && i + 1 < av.len { format_s.clear(); format_s.append(av[i + 1]); i += 2; continue; }
        if a.len >= 9 && a[..9] == "--format=" { format_s.clear(); format_s.append(a[9..]); i += 1; continue; }
        if a == "--trace" && i + 1 < av.len { trace_path.clear(); trace_path.append(av[i + 1]); i += 2; continue; }
        if a == "--trace-max-stutter" && i + 1 < av.len { trace_stutter_s.clear(); trace_stutter_s.append(av[i + 1]); i += 2; continue; }
        if a == "--emit-test" && i + 1 < av.len { emit_test_s.clear(); emit_test_s.append(av[i + 1]); i += 2; continue; }
        if a == "--max-states" && i + 1 < av.len { max_states_s.clear(); max_states_s.append(av[i + 1]); i += 2; continue; }
        if a == "--override" && i + 1 < av.len {
            if overrides_s.len > 0 { overrides_s.push('\n'); }
            overrides_s.append(av[i + 1]);
            i += 2;
            continue;
        }
        if a == "--tla-runtime-dir" && i + 1 < av.len { rt_dir_arg.clear(); rt_dir_arg.append(av[i + 1]); i += 2; continue; }
        if a == "--rlimit" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if ok && v > 0 { spacer_rlimit = v; }
            i += 2;
            continue;
        }
        if a == "--budget" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if ok && v >= 0 { budget_ms = v; }
            i += 2;
            continue;
        }
        if (a == "-w" || a == "--workers" || a == "-workers") && i + 1 < av.len {
            workers_s.clear(); workers_s.append(av[i + 1]); i += 2; continue;
        }
        if a == "--lib" && i + 1 < av.len {
            if lib_dirs.len > 0 { lib_dirs.push('\n'); }
            lib_dirs.append(av[i + 1]);
            i += 2;
            continue;
        }
        if a == "--tlc" && i + 1 < av.len { tlc_arg.clear(); tlc_arg.append(av[i + 1]); i += 2; continue; }
        if a == "--tla2goose" && i + 1 < av.len { t2g_arg.clear(); t2g_arg.append(av[i + 1]); i += 2; continue; }
        if a == "--goose" && i + 1 < av.len { goose_arg.clear(); goose_arg.append(av[i + 1]); i += 2; continue; }
        if a.len > 0 && a[0] == '-' {
            eprint("error: unknown option ", a);
            return 2;
        }
        if spec_path.len == 0 { spec_path.append(a); }
        else if cfg_path.len == 0 { cfg_path.append(a); }
        i += 1;
    }

    if spec_path.len == 0 {
        eprint("usage: auto.goose [--budget <ms>] [--compile] [--workers N] [--no-deadlock] [--spacer|--no-spacer] [--rlimit N] Spec.tla [Spec.cfg]");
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

    // Resolve DirOf(av[0]) for relocatable sibling binary & runtime `.goose` discovery.
    var self_dir: u8[>..] = [];
    if av.len > 0 && av[0].len > 0 {
        var sd = av[0].len - 1;
        while sd >= 0 && av[0][sd] != '/' && av[0][sd] != '\\' { sd -= 1; }
        if sd > 0 { self_dir.append(av[0][..sd]); }
    }
    var rt_dir: u8[>..] = [];
    if rt_dir_arg.len > 0 {
        rt_dir.append(rt_dir_arg);
    } else {
        var env_rt: u8[>..] = [];
        if env("GOOSE_TLA_DIR", env_rt) && env_rt.len > 0 && path_exists(str(env_rt, "/vals.goose")) {
            rt_dir.append(env_rt);
        } else if self_dir.len > 0 && path_exists(str(self_dir, "/vals.goose")) {
            rt_dir.append(self_dir);
        } else if self_dir.len > 0 && path_exists(str(self_dir, "/../tools/tla/vals.goose")) {
            rt_dir.append(str(self_dir, "/../tools/tla"));
        } else {
            rt_dir.append("tools/tla");
        }
    }

    var tlc_bin: u8[>..] = [];
    var t2g_bin: u8[>..] = [];
    var goose_bin: u8[>..] = [];
    #if TARGET_OS == "windows" {
        if tlc_arg.len == 0 && self_dir.len > 0 && path_exists(str(self_dir, "/tlc.exe")) { tlc_bin.append(str(self_dir, "/tlc.exe")); }
        else { pick_bin(tlc_arg, "build_win/tlc.exe", "build/tlc.exe", "tlc.exe", tlc_bin); }
        if t2g_arg.len == 0 && self_dir.len > 0 && path_exists(str(self_dir, "/tla2goose.exe")) { t2g_bin.append(str(self_dir, "/tla2goose.exe")); }
        else { pick_bin(t2g_arg, "build_win/tla2goose.exe", "build/tla2goose.exe", "tla2goose.exe", t2g_bin); }
        if goose_arg.len == 0 && self_dir.len > 0 && path_exists(str(self_dir, "/goose.exe")) { goose_bin.append(str(self_dir, "/goose.exe")); }
        else { pick_bin(goose_arg, "build_win/goose.exe", "build/goose.exe", "goose.exe", goose_bin); }
    } else {
        if tlc_arg.len == 0 && self_dir.len > 0 && path_exists(str(self_dir, "/tlc")) { tlc_bin.append(str(self_dir, "/tlc")); }
        else { pick_bin(tlc_arg, "build/tlc", "tools/tla/tlc", "tlc", tlc_bin); }
        if t2g_arg.len == 0 && self_dir.len > 0 && path_exists(str(self_dir, "/tla2goose")) { t2g_bin.append(str(self_dir, "/tla2goose")); }
        else { pick_bin(t2g_arg, "build/tla2goose", "tools/tla/tla2goose", "tla2goose", t2g_bin); }
        if goose_arg.len == 0 && self_dir.len > 0 && path_exists(str(self_dir, "/goose")) { goose_bin.append(str(self_dir, "/goose")); }
        else { pick_bin(goose_arg, "build/goose", "goose", "goose", goose_bin); }
    }

    fn push_tlc_extra_flags(cmd: u8[>..]&) {
        if unfair_mode { push_arg(cmd, "--unfair"); }
        if max_states_s.len > 0 { push_arg(cmd, "--max-states"); push_arg(cmd, max_states_s); }
        if emit_test_s.len > 0 { push_arg(cmd, "--emit-test"); push_arg(cmd, emit_test_s); }
        var op: i64 = 0;
        while op < overrides_s.len {
            var oe = op;
            while oe < overrides_s.len && overrides_s[oe] != '\n' { oe += 1; }
            if oe > op { push_arg(cmd, "--override"); push_arg(cmd, overrides_s[op..oe]); }
            op = oe + 1;
        }
    }
    fn push_lib_args(cmd: u8[>..]&) {
        var lp: i64 = 0;
        while lp < lib_dirs.len {
            var le = lp;
            while le < lib_dirs.len && lib_dirs[le] != '\n' { le += 1; }
            if le > lp { push_arg(cmd, lib_dirs[lp..le]); }
            lp = le + 1;
        }
    }

    fn push_checker_flags(cmd: u8[>..]&) {
        if workers_s.len > 0 { push_arg(cmd, "--workers"); push_arg(cmd, workers_s); }
        if no_deadlock { push_arg(cmd, "--no-deadlock"); }
        if exact_mode { push_arg(cmd, "--exact"); }
        if por_mode { push_arg(cmd, "--por"); }
        if check_coverage { push_arg(cmd, "--check-coverage"); } else if coverage_mode { push_arg(cmd, "--coverage"); }
        if trace_path.len > 0 { push_arg(cmd, "--trace"); push_arg(cmd, trace_path); }
        if trace_stutter_s.len > 0 { push_arg(cmd, "--trace-max-stutter"); push_arg(cmd, trace_stutter_s); }
        if format_s.len > 0 { push_arg(cmd, "--format"); push_arg(cmd, format_s); }
    }

    // Phase 0 (29A + 31B): Fast Z3 prove (1/k-induction + CTI/BMC + Spacer CHC) pre-check.
    // Skips BFS entirely when all invariants are proved safe (and spec has no temporal/CTL/prob/coverage),
    // or passes `--skip-inv <mask>` to compiled BFS on partial proofs.
    var skip_inv_mask: i64 = 0;
    if use_spacer && trace_path.len == 0 && !coverage_mode && overrides_s.len == 0 && !unfair_mode && max_states_s.len == 0 && emit_test_s.len == 0 {
        var ccmd: u8[>..] = [];
        push_arg(ccmd, t2g_bin);
        push_arg(ccmd, "--prove");
        push_arg(ccmd, spec_path);
        push_arg(ccmd, cfg_path);
        push_lib_args(ccmd);
        var cout: u8[>..] = [];
        var cerr: u8[>..] = [];
        let ccode = exec_raw(ccmd, "", "", 5000, cout, cerr);
        if ccode == 0 && cout.len > 0 {
            let nprops, okp = parse_u64_after(cout, "props=");
            let dlock, okd = parse_u64_after(cout, "deadlock=");
            var cdir: u8[>..] = [];
            cas_base_dir(cdir);
            var tmp_dir: u8[>..] = [];
            fs::join(tmp_dir, cdir, "tmp");
            let _ = fs::make_dirs(tmp_dir);
            var prove_path: u8[>..] = [];
            fs::join(prove_path, tmp_dir, str("prove_", pid(), ".smt2"));
            if write_file(prove_path, cout) {
                var scmd: u8[>..] = [];
                push_arg(scmd, goose_bin);
                push_arg(scmd, "--tla-prove");
                push_arg(scmd, prove_path);
                push_arg(scmd, "--rlimit");
                push_arg(scmd, str(spacer_rlimit));
                var sout: u8[>..] = [];
                var serr: u8[>..] = [];
                let scode = exec_raw(scmd, "", "", 15000, sout, serr);
                let _ = delete_file(prove_path);
                let mask_v, okm = parse_u64_after(sout, "mask=");
                let safe_v, oks = parse_u64_after(sout, "safe=");
                let dlock_ok = no_deadlock || (okd && dlock == 0);
                if scode == 0 && okp && nprops == 0 && dlock_ok && oks && safe_v > 0 {
                    if format_s == "json" {
                        var j: u8[>..] = [];
                        j.append("{\"verdict\":\"PASS\",\"tool\":\"tla-auto\",\"spec\":");
                        json_escape_into(j, spec_path);
                        format(j, ",\"method\":\"z3-prove\",\"proved\":", safe_v, ",\"items\":[]}");
                        print(j);
                    } else if format_s == "sarif" {
                        print("{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"tla-auto\",\"informationUri\":\"https://github.com/mvolkau-red/goose\",\"rules\":[]}},\"properties\":{\"verdict\":\"PASS\",\"method\":\"z3-prove\",\"proved\":", safe_v, "},\"results\":[]}]}");
                    } else {
                        print("Model checking completed (Z3 prove: 1/k-ind + Spacer CHC). No error has been found.");
                        print("  ", safe_v, " invariant(s) proved safe for all reachable states (BFS skipped).");
                    }
                    return 0;
                }
                if scode >= 0 && okm && mask_v > 0 {
                    skip_inv_mask = mask_v;
                    if format_s.len == 0 || format_s == "text" {
                        eprint("[tla-auto] Z3 proved invariant mask=", skip_inv_mask, "; skipping in compiled BFS");
                    }
                }
            }
        }
    }

    // Phase 1: Try interpreted `tlc` within budget unless `--compile` is forced (or run directly
    // when `--override`/`--unfair`/`--max-states`/`--emit-test` are active).
    let force_interp = overrides_s.len > 0 || unfair_mode || max_states_s.len > 0 || emit_test_s.len > 0;
    if force_interp || (!force_compile && budget_ms > 0) {
        var cmd: u8[>..] = [];
        push_arg(cmd, tlc_bin);
        push_checker_flags(cmd);
        push_tlc_extra_flags(cmd);
        push_arg(cmd, spec_path);
        push_arg(cmd, cfg_path);
        push_lib_args(cmd);
        var out: u8[>..] = [];
        var err: u8[>..] = [];
        let to_ms = if force_interp { 0 } else { budget_ms };
        let code = exec_raw(cmd, "", "", to_ms, out, err);
        if code == -1 {
            eprint("error: failed to execute ", tlc_bin);
            return 2;
        }
        if code != -2 {
            if out.len > 0 { write_stdout(out); }
            if err.len > 0 { write_stderr(err); }
            return code;
        }
        if format_s.len == 0 || format_s == "text" {
            eprint("[tla-auto] interpreter budget (", budget_ms, " ms) exceeded; compiling specialized checker...");
        }
    }

    // Phase 2: Hash spec + cfg + sibling .tla modules + runtime + compiler versions via BLAKE3-256 into $GOOSE_HOME/cas/<aa>/<blake3>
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
    var h = blake3::Hasher { .. };
    blake3::init(h);
    blake3::update(h, "cas.v1\0tla\0");
    blake3::update(h, spec_path);
    blake3::update(h, "\0SPEC\0");
    blake3::update(h, spec_bytes);
    blake3::update(h, "\0CFG\0");
    blake3::update(h, cfg_bytes);
    blake3::update(h, "\0LIB\0");
    blake3::update(h, lib_dirs);
    blake3::update(h, str("\0SKIP\0", skip_inv_mask));
    hash_file_stat(h, t2g_bin);
    hash_file_stat(h, goose_bin);
    var src_v: u8[>..] = []; fs::join(src_v, rt_dir, "vals.goose");
    var src_e: u8[>..] = []; fs::join(src_e, rt_dir, "engine.goose");
    var src_l: u8[>..] = []; fs::join(src_l, rt_dir, "live.goose");
    hash_file_contents(h, src_v);
    hash_file_contents(h, src_e);
    hash_file_contents(h, src_l);
    // Hash sorted `.tla` contents in spec's directory and `--lib` dirs so INSTANCE/EXTENDS edits invalidate cache.
    var spec_dir: u8[>..] = [];
    var sl = spec_path.len - 1;
    while sl >= 0 && spec_path[sl] != '/' && spec_path[sl] != '\\' { sl -= 1; }
    if sl > 0 { spec_dir.append(spec_path[..sl]); }
    else if sl == 0 { spec_dir.append("/"); }
    else { spec_dir.append("."); }
    hash_tla_dir_sorted(h, spec_dir);
    var hlp: i64 = 0;
    while hlp < lib_dirs.len {
        var hle = hlp;
        while hle < lib_dirs.len && lib_dirs[hle] != '\n' { hle += 1; }
        if hle > hlp && lib_dirs[hlp..hle] != spec_dir {
            hash_tla_dir_sorted(h, lib_dirs[hlp..hle]);
        }
        hlp = hle + 1;
    }

    var digest: u8[32] = [0; 32];
    blake3::finalize(h, digest);
    var hash_hex: u8[>..] = [];
    blake3::to_hex(digest, hash_hex);

    var cas_root: u8[>..] = [];
    cas_base_dir(cas_root);
    var shard_dir: u8[>..] = [];
    fs::join(shard_dir, cas_root, hash_hex[..2]);
    if !fs::make_dirs(shard_dir) {
        eprint("error: cannot create CAS dir ", shard_dir);
        return 2;
    }

    var bin_path: u8[>..] = [];
    var tmp_path: u8[>..] = [];
    let pid_v = pid();
    #if TARGET_OS == "windows" {
        fs::join(bin_path, shard_dir, str(hash_hex, ".tla.exe"));
        fs::join(tmp_path, shard_dir, str(".", hash_hex, ".", pid_v, ".tmp.exe"));
    } else {
        fs::join(bin_path, shard_dir, str(hash_hex, ".tla"));
        fs::join(tmp_path, shard_dir, str(".", hash_hex, ".", pid_v, ".tmp"));
    }

    if !path_exists(bin_path) {
        var work_dir: u8[>..] = [];
        fs::join(work_dir, cas_root, str("tmp/tla_", hash_hex[..12], "_", pid_v));
        if !fs::make_dirs(work_dir) {
            eprint("error: cannot create work dir ", work_dir);
            return 2;
        }
        defer {
            let _ = fs::remove_tree(work_dir);
            let _ = delete_file(tmp_path);
        }
        var gen_path: u8[>..] = [];
        fs::join(gen_path, work_dir, str("tla_", hash_hex[..16], ".goose"));
        var dst_v: u8[>..] = []; fs::join(dst_v, work_dir, "vals.goose");
        var dst_e: u8[>..] = []; fs::join(dst_e, work_dir, "engine.goose");
        var dst_l: u8[>..] = []; fs::join(dst_l, work_dir, "live.goose");
        if !fs::copy_file(src_v, dst_v)
            || !fs::copy_file(src_e, dst_e)
            || !fs::copy_file(src_l, dst_l) {
            eprint("error: cannot copy TLA runtime files from ", rt_dir, " into ", work_dir);
            return 2;
        }
        var gcmd: u8[>..] = [];
        push_arg(gcmd, t2g_bin);
        if skip_inv_mask > 0 {
            push_arg(gcmd, "--skip-inv");
            push_arg(gcmd, str(skip_inv_mask));
        }
        push_arg(gcmd, spec_path);
        push_arg(gcmd, cfg_path);
        push_lib_args(gcmd);
        var gout: u8[>..] = [];
        var gerr: u8[>..] = [];
        let gcode = exec_raw(gcmd, "", "", 0, gout, gerr);
        if gcode == -1 { eprint("error: failed to execute ", t2g_bin); return 2; }
        if gcode == 4 {
            // Tier-2 unsupported construct / shape escape: cleanly fall back to interpreted Tier-1 `tlc` with no timeout!
            if format_s.len == 0 || format_s == "text" {
                eprint("[tla-auto] Tier-2 compiler unsupported construct (exit 4); falling back to interpreted tlc...");
            }
            var fcmd: u8[>..] = [];
            push_arg(fcmd, tlc_bin);
            push_checker_flags(fcmd);
            push_tlc_extra_flags(fcmd);
            push_arg(fcmd, spec_path);
            push_arg(fcmd, cfg_path);
            push_lib_args(fcmd);
            var fout: u8[>..] = [];
            var ferr: u8[>..] = [];
            let frc = exec_raw(fcmd, "", "", 0, fout, ferr);
            if fout.len > 0 { write_stdout(fout); }
            if ferr.len > 0 { write_stderr(ferr); }
            return if frc == -1 { 2 } else { frc };
        }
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
        if format_s.len == 0 || format_s == "text" { eprint("[tla-auto] cache hit: ", bin_path); }
    }

    // Stage 38B F3: Exact-BFS PASS CAS (`tla_pass1` via `stdlib/cas.goose` `cas.v2`)!
    // Skip re-running exact model check when spec+cfg+libs+flags match a verified PASS.
    // Soundness: NEVER cache `--trace` (external file content not hashed), `--emit-test`, or `--override`.
    let can_cache_pass = trace_path.len == 0 && emit_test_s.len == 0 && overrides_s.len == 0;
    var pass_key: u8[>..] = [];
    if can_cache_pass {
        var flags_sig: u8[>..] = [];
        if no_deadlock { push_arg(flags_sig, "--no-deadlock"); }
        if exact_mode { push_arg(flags_sig, "--exact"); }
        if por_mode { push_arg(flags_sig, "--por"); }
        if check_coverage { push_arg(flags_sig, "--check-coverage"); } else if coverage_mode { push_arg(flags_sig, "--coverage"); }
        if format_s.len > 0 { push_arg(flags_sig, "--format"); push_arg(flags_sig, format_s); }
        cas::key_hex2("tla_pass1", hash_hex[..], flags_sig[..], pass_key);
        var cached_pass: u8[>..] = [];
        if cas::get(pass_key[..], "ok", cached_pass) {
            if cached_pass.len > 0 { write_stdout(cached_pass); }
            return 0;
        }
    }

    // Phase 3: Run the compiled checker
    var rcmd: u8[>..] = [];
    push_arg(rcmd, bin_path);
    push_checker_flags(rcmd);
    var rout: u8[>..] = [];
    var rerr: u8[>..] = [];
    let rcode = exec_raw(rcmd, "", "", 0, rout, rerr);
    if rcode == -1 { eprint("error: failed to execute ", bin_path); return 2; }
    if rcode == 0 && can_cache_pass {
        let _ = cas::put(pass_key[..], "ok", rout[..]);
    }
    if rout.len > 0 { write_stdout(rout); }
    if rerr.len > 0 { write_stderr(rerr); }
    return rcode;
}

let auto_rc = run_main(args);
if auto_rc != 0 { exit(auto_rc); }
