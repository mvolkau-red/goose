// Single-command auto TLA+ model checker runner (`#platform script;`).
// Runs interpreted `tlc` with a time budget (default 2000 ms). If the budget
// expires or `--compile` is passed, compiles via `tla2goose` + `goose build`
// into the unified BLAKE3 CAS (`$GOOSE_HOME/cas/<aa>/<blake3>`) and executes it.
//
// Usage:
//   goose run tools/tla/auto.goose -- [--budget <ms>] [--compile]
//         [--workers N | -w N] [--no-deadlock] [--int32] [--lib <dir>]
//         [--tlc <exe>] [--tla2goose <exe>] [--goose <exe>] Spec.tla [Spec.cfg]
#platform script;
import blake3;
import cas;
import json;
import csr;
import tla_text;
import auto_plan_sm;

// Stage 50A-1 (`CP-182`): delegates comment-stripping, EXTENDS walking, & `.cfg` parsing to `vsimd` `tla_text.goose`!
fn is_ident_byte(c: u8) -> bool { return tla_text::is_ident(c); }
fn normalize_tla_source(src: const u8[:], out: u8[>..]&) { tla_text::normalize_tla(src, out, true); }
fn is_cfg_keyword(tok: const u8[:]) -> bool { return tla_text::is_cfg_keyword(tok); }
fn split_cfg_invariants(norm_cfg: const u8[:], graph_cfg_out: u8[>..]&, inv_buf: u8[>..]&, inv_s: i64[>..]&, inv_e: i64[>..]&) {
    tla_text::split_cfg_invariants(norm_cfg, graph_cfg_out, inv_buf, inv_s, inv_e);
}

fn has_ident_token(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 || needle.len > hay.len { return false; }
    var i: i64 = 0;
    while i + needle.len <= hay.len {
        if hay[i..i + needle.len] == needle {
            let left_ok = i == 0 || !is_ident_byte(hay[i - 1]);
            let right_ok = i + needle.len == hay.len || !is_ident_byte(hay[i + needle.len]);
            if left_ok && right_ok { return true; }
        }
        i += 1;
    }
    return false;
}

fn is_top_boundary(line: const u8[:]) -> bool {
    if line.len == 0 { return false; }
    if line[0] == ' ' || line[0] == '\t' { return false; }
    if line.len >= 4 && (line[..4] == "====" || line[..4] == "----") { return true; }
    if line.len >= 2 && line[..2] == "\\*" { return true; }
    var k: i64 = 0;
    while k < line.len && is_ident_byte(line[k]) { k += 1; }
    if k == 0 { return false; }
    let w = line[..k];
    if w == "VARIABLE" || w == "VARIABLES" || w == "CONSTANT" || w == "CONSTANTS"
        || w == "EXTENDS" || w == "LOCAL" || w == "INSTANCE" || w == "ASSUME"
        || w == "THEOREM" || w == "RECURSIVE" || w == "MODULE" {
        return true;
    }
    while k < line.len && (line[k] == ' ' || line[k] == '\t') { k += 1; }
    if k + 1 < line.len && line[k] == '=' && line[k + 1] == '=' { return true; }
    if k < line.len && line[k] == '(' {
        var p = k;
        while p + 1 < line.len {
            if line[p] == '=' && line[p + 1] == '=' { return true; }
            p += 1;
        }
    }
    return false;
}

// Soundly separate leaf-only zero-arity `.cfg` invariant definitions from `norm_spec`.
// An invariant `Name == <body>` is extracted ONLY if `Name` does NOT appear anywhere else
// in `norm_spec`, `graph_cfg`, or sibling `.tla` files, and is not preceded by a bare `\* @sometimes`.
fn split_leaf_invariants(
    norm_spec: const u8[:],
    graph_cfg: const u8[:],
    sibling_tla: const u8[:],
    inv_buf: const u8[:],
    inv_s: const i64[:],
    inv_e: const i64[:],
    graph_spec_out: u8[>..]&,
    inv_body_buf: u8[>..]&,
    inv_body_s: i64[>..]&,
    inv_body_e: i64[>..]&
) {
    graph_spec_out.clear();
    inv_body_buf.clear();
    inv_body_s.clear();
    inv_body_e.clear();
    // Split norm_spec into lines
    var ls: i64[>..] = [];
    var le: i64[>..] = [];
    var p: i64 = 0;
    while p < norm_spec.len {
        let s = p;
        while p < norm_spec.len && norm_spec[p] != '\n' { p += 1; }
        ls.push(s);
        le.push(p);
        if p < norm_spec.len { p += 1; }
    }
    // Map each line to extracted invariant index (-1 if kept in graph_spec_out)
    var line_owner: i64[>..] = [];
    for _ in 0..ls.len { line_owner.push(-1); }
    var cand_start: i64[>..] = [];
    var cand_end: i64[>..] = [];
    for _ in 0..inv_s.len { cand_start.push(-1); cand_end.push(-1); }

    for ii in 0..inv_s.len {
        let nm = inv_buf[inv_s[ii]..inv_e[ii]];
        if nm.len == 0 { continue; }
        if has_ident_token(graph_cfg, nm) || has_ident_token(sibling_tla, nm) { continue; }
        var match_li: i64 = -1;
        var match_cnt: i64 = 0;
        for li in 0..ls.len {
            let ln = norm_spec[ls[li]..le[li]];
            if ln.len > nm.len && ln[..nm.len] == nm && !is_ident_byte(ln[nm.len]) {
                var k = nm.len;
                while k < ln.len && (ln[k] == ' ' || ln[k] == '\t') { k += 1; }
                if k + 1 < ln.len && ln[k] == '=' && ln[k + 1] == '=' {
                    match_li = li;
                    match_cnt += 1;
                }
            }
        }
        if match_cnt != 1 || match_li < 0 { continue; }
        // Never extract if immediately preceded by a bare `\* @sometimes` annotation (even indented).
        if match_li > 0 {
            let prev = norm_spec[ls[match_li - 1]..le[match_li - 1]];
            var pk: i64 = 0;
            while pk < prev.len && (prev[pk] == ' ' || prev[pk] == '\t') { pk += 1; }
            if pk + 1 < prev.len && prev[pk] == '\\' && prev[pk + 1] == '*' { continue; }
        }
        var end_li = match_li + 1;
        var bad = find_bytes(norm_spec[ls[match_li]..le[match_li]], "\\*") >= 0;
        while end_li < ls.len {
            let ln = norm_spec[ls[end_li]..le[end_li]];
            if is_top_boundary(ln) { break; }
            if (ln.len > 0 && ln[0] != ' ' && ln[0] != '\t') || find_bytes(ln, "\\*") >= 0 { bad = true; break; }
            end_li += 1;
        }
        if bad { continue; }
        // Confirm `nm` does not appear on ANY other line in norm_spec.
        var used_elsewhere = false;
        for li in 0..ls.len {
            if li >= match_li && li < end_li { continue; }
            if has_ident_token(norm_spec[ls[li]..le[li]], nm) {
                used_elsewhere = true;
                break;
            }
        }
        if used_elsewhere { continue; }
        cand_start[ii] = match_li;
        cand_end[ii] = end_li;
        for li in match_li..end_li { line_owner[li] = ii; }
    }
    for li in 0..ls.len {
        if line_owner[li] < 0 {
            graph_spec_out.append(norm_spec[ls[li]..le[li]]);
            graph_spec_out.push('\n');
        }
    }
    for ii in 0..inv_s.len {
        inv_body_s.push(inv_body_buf.len);
        if cand_start[ii] >= 0 {
            for li in cand_start[ii]..cand_end[ii] {
                inv_body_buf.append(norm_spec[ls[li]..le[li]]);
                inv_body_buf.push('\n');
            }
        }
        inv_body_e.push(inv_body_buf.len);
    }
}

// Stage 47B (`CP-165` + `CP-166`): Resolve bare tool names on PATH & hash by pure content BLAKE3 via `cas::StatMemo`.
fn resolve_tool_on_path(bin: const u8[:], out: u8[>..]&) {
    out.clear();
    if path_exists(bin) { out.append(bin); return; }
    var path_env: u8[>..] = [];
    if !env("PATH", path_env) || path_env.len == 0 { out.append(bin); return; }
    let sep: u8 = if TARGET_OS == "windows" { ';' } else { ':' };
    var p: i64 = 0;
    while p < path_env.len {
        var e = p;
        while e < path_env.len && path_env[e] != sep { e += 1; }
        if e > p {
            var cand: u8[>..] = [];
            fs::join(cand, path_env[p..e], bin);
            if path_exists(cand[..]) { out.append(cand[..]); return; }
            if TARGET_OS == "windows" && !(bin.len >= 4 && bin[bin.len - 4..] == ".exe") {
                cand.append(".exe");
                if path_exists(cand[..]) { out.append(cand[..]); return; }
            }
        }
        p = e + 1;
    }
    out.append(bin);
}

fn hash_file_content_memo(h: blake3::Hasher&, memo: cas::StatMemo&, tag: const u8[:], path: const u8[:], cas_root: const u8[:]) {
    var resolved: u8[>..] = [];
    resolve_tool_on_path(path, resolved);
    var hex: u8[>..] = [];
    if cas::hash_file_memo(memo, resolved[..], hex, cas_root) {
        blake3::update(h, str(tag, ":", hex[..], "\0"));
        return;
    }
    blake3::update(h, str(tag, ":MISSING:", path, "\0"));
}

fn bytes_lt(a: const u8[:], b: const u8[:]) -> bool {
    let n = if a.len < b.len { a.len } else { b.len };
    for i in 0..n {
        if a[i] != b[i] { return a[i] < b[i]; }
    }
    return a.len < b.len;
}

fn extract_tla_refs(norm: const u8[:], out_buf: u8[>..]&, out_s: i64[>..]&, out_e: i64[>..]&) {
    var mods = csr::CsrBytes {};
    tla_text::extract_deps_norm(norm, true, mods);
    for mi in 0..csr::csr_len(mods) {
        let mn = csr::csr_get(mods, mi);
        out_s.push(out_buf.len);
        out_buf.append(mn);
        out_e.push(out_buf.len);
    }
}

fn find_tla_mod_file(mod_name: const u8[:], spec_dir: const u8[:], search_dirs: const u8[:], out_path: u8[>..]&) -> bool {
    out_path.clear();
    let fname = str(mod_name, ".tla");
    if spec_dir.len > 0 {
        fs::join(out_path, spec_dir, fname[..]);
        if path_exists(out_path[..]) { return true; }
    }
    var p: i64 = 0;
    while p < search_dirs.len {
        var e = p;
        while e < search_dirs.len && search_dirs[e] != '\n' { e += 1; }
        if e > p {
            out_path.clear();
            fs::join(out_path, search_dirs[p..e], fname[..]);
            if path_exists(out_path[..]) { return true; }
        }
        p = e + 1;
    }
    out_path.clear();
    return false;
}

// Stage 47B (`CP-165` + `CP-166`): BFS-only transitive EXTENDS/INSTANCE closure over `spec_dir -> --lib -> TLA_LIBRARY`,
// sorted by logical module name (10-200x faster on corporate dirs, immune to unrelated sibling files & path poisoning!).
fn hash_tla_closure(h: blake3::Hasher&, root_norm: const u8[:], spec_dir: const u8[:],
                    search_dirs: const u8[:], sibling_out: u8[>..]&) {
    var names_buf: u8[>..] = [];
    var names_s: i64[>..] = [];
    var names_e: i64[>..] = [];
    var body_buf: u8[>..] = [];
    var body_s: i64[>..] = [];
    var body_e: i64[>..] = [];

    var q_buf: u8[>..] = [];
    var q_s: i64[>..] = [];
    var q_e: i64[>..] = [];
    extract_tla_refs(root_norm, q_buf, q_s, q_e);

    var qi: i64 = 0;
    var fpath: u8[>..] = [];
    var raw_buf: u8[>..] = [];
    var norm_buf: u8[>..] = [];
    while qi < q_s.len && names_s.len < 512 {
        let mn = q_buf[q_s[qi]..q_e[qi]];
        qi += 1;
        var seen = false;
        for si in 0..names_s.len {
            if names_buf[names_s[si]..names_e[si]] == mn { seen = true; break; }
        }
        if seen { continue; }
        if !find_tla_mod_file(mn, spec_dir, search_dirs, fpath) { continue; }
        raw_buf.clear();
        if !read_file(fpath[..], raw_buf) { continue; }
        normalize_tla_source(raw_buf[..], norm_buf);
        names_s.push(names_buf.len);
        names_buf.append(mn);
        names_e.push(names_buf.len);
        body_s.push(body_buf.len);
        body_buf.append(norm_buf[..]);
        body_e.push(body_buf.len);
        extract_tla_refs(norm_buf[..], q_buf, q_s, q_e);
    }

    // Sort discovered modules by logical module name so CAS keys are 100% deterministic & path-independent.
    var ord: i64[>..] = [];
    for k in 0..names_s.len { ord.push(k); }
    var ii: i64 = 1;
    while ii < ord.len {
        var jj = ii;
        while jj > 0 && bytes_lt(names_buf[names_s[ord[jj]]..names_e[ord[jj]]],
                                 names_buf[names_s[ord[jj - 1]]..names_e[ord[jj - 1]]]) {
            let tmp_i = ord[jj];
            ord[jj] = ord[jj - 1];
            ord[jj - 1] = tmp_i;
            jj -= 1;
        }
        ii += 1;
    }
    for k in 0..ord.len {
        let idx = ord[k];
        let mn = names_buf[names_s[idx]..names_e[idx]];
        let nb = body_buf[body_s[idx]..body_e[idx]];
        blake3::update(h, str("MOD:", mn, ":", nb.len, "\0"));
        blake3::update(h, nb);
        blake3::update(h, "\0");
        sibling_out.append(nb);
        sibling_out.push('\n');
    }
}

fn path_exists(p: const u8[:]) -> bool {
    let _, ok = stat(p);
    return ok;
}

// Stage 42D (`CP-120a`): deduplicated `cas_base_dir` -> delegates directly to `stdlib/cas.goose` `cas::base_dir`!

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
    json::format_string(out, s);
}

fn parse_u64_after(s: const u8[:], key: const u8[:]) -> i64, bool {
    let p = find_bytes(s, key);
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
    var gpu_mode: i64 = 0; // 0 = off, 1 = --gpu / --gpu=auto, 2 = --tier 3
    var no_deadlock = false;
    var int32_mode = false;
    var exact_mode = false;
    var por_mode = false;
    var coverage_mode = false;
    var check_coverage = false;
    var check_mc = false;
    var auto_sym = false;
    var sym_mode_s: u8[>..] = [];
    var mode_s: u8[>..] = [];
    var few_states: i64 = 0;
    var fast_compile = false;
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
    var no_cache = false;
    var spec_path: u8[>..] = [];
    var cfg_path: u8[>..] = [];

    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        if a == "-h" || a == "--help" {
            print("usage: tla-auto [options] Spec.tla [Spec.cfg]");
            print("  --budget <ms>          Tier-1 tlc time budget before escalating (default 2000)");
            print("  --few-states <N>       Deterministic Few-state gate before Tier-2/GPU escalation");
            print("  --compile | --fast     Force Tier-2 compiled checker (--fast uses libtcc)");
            print("  --gpu | --tier 1|2|3   Select BFS tier / GPU acceleration");
            print("  --workers N|auto       Parallel BFS workers");
            print("  --exact | --por | --no-deadlock | --coverage | --check-coverage | --unfair");
            print("  --check-machine-closed | --auto-symmetry | --symmetry-mode M | --mode M");
            print("  --max-states N | --format text|json|sarif | --no-cache | --spacer | --no-spacer");
            return 0;
        }
        if a == "--compile" { force_compile = true; i += 1; continue; }
        if a == "--fast" { fast_compile = true; i += 1; continue; }
        if a == "--gpu" || a == "--gpu=auto" { gpu_mode = 1; i += 1; continue; }
        if a == "--gpu=off" { gpu_mode = 0; i += 1; continue; }
        if a == "--tier" && i + 1 < av.len {
            if av[i + 1] == "3" { force_compile = true; gpu_mode = 2; }
            else if av[i + 1] == "2" { force_compile = true; }
            else if av[i + 1] == "1" { force_compile = false; use_spacer = false; budget_ms = 86400000; }
            else { eprint("error: --tier must be 1, 2, or 3, got: ", av[i + 1]); return 2; }
            i += 2;
            continue;
        }
        if a == "--no-deadlock" { no_deadlock = true; i += 1; continue; }
        if a == "--int32" { int32_mode = true; i += 1; continue; }
        if a == "--exact" { exact_mode = true; i += 1; continue; }
        if a == "--por" { por_mode = true; i += 1; continue; }
        if a == "--coverage" { coverage_mode = true; i += 1; continue; }
        if a == "--check-coverage" { coverage_mode = true; check_coverage = true; i += 1; continue; }
        if a == "--check-machine-closed" { check_mc = true; i += 1; continue; }
        if a == "--auto-symmetry" { auto_sym = true; i += 1; continue; }
        if a == "--symmetry-mode" && i + 1 < av.len { sym_mode_s.clear(); sym_mode_s.append(av[i + 1]); i += 2; continue; }
        if a.len >= 16 && a[..16] == "--symmetry-mode=" { sym_mode_s.clear(); sym_mode_s.append(a[16..]); i += 1; continue; }
        if a == "--mode" && i + 1 < av.len { mode_s.clear(); mode_s.append(av[i + 1]); i += 2; continue; }
        if a.len >= 7 && a[..7] == "--mode=" { mode_s.clear(); mode_s.append(a[7..]); i += 1; continue; }
        if a == "--few-states" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if ok && v >= 0 { few_states = v; }
            i += 2;
            continue;
        }
        if a == "--unfair" { unfair_mode = true; i += 1; continue; }
        if a == "--no-cache" { no_cache = true; i += 1; continue; }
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
        if check_mc { push_arg(cmd, "--check-machine-closed"); }
        if auto_sym { push_arg(cmd, "--auto-symmetry"); }
        if sym_mode_s.len > 0 { push_arg(cmd, "--symmetry-mode"); push_arg(cmd, sym_mode_s); }
        if mode_s.len > 0 { push_arg(cmd, "--mode"); push_arg(cmd, mode_s); }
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
        if int32_mode { push_arg(cmd, "--int32"); }
        if exact_mode { push_arg(cmd, "--exact"); }
        if por_mode { push_arg(cmd, "--por"); }
        if check_coverage { push_arg(cmd, "--check-coverage"); } else if coverage_mode { push_arg(cmd, "--coverage"); }
        if trace_path.len > 0 { push_arg(cmd, "--trace"); push_arg(cmd, trace_path); }
        if trace_stutter_s.len > 0 { push_arg(cmd, "--trace-max-stutter"); push_arg(cmd, trace_stutter_s); }
        if format_s.len > 0 { push_arg(cmd, "--format"); push_arg(cmd, format_s); }
    }

    // Read & normalize spec + cfg upfront for Stage 42A split `tla_graph1`/`tla_inv1` CAS.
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
    var norm_spec: u8[>..] = [];
    normalize_tla_source(spec_bytes[..], norm_spec);
    var norm_cfg: u8[>..] = [];
    normalize_tla_source(cfg_bytes[..], norm_cfg);
    var graph_cfg: u8[>..] = [];
    var inv_buf: u8[>..] = [];
    var inv_s: i64[>..] = [];
    var inv_e: i64[>..] = [];
    split_cfg_invariants(norm_cfg[..], graph_cfg, inv_buf, inv_s, inv_e);

    var src_v: u8[>..] = []; fs::join(src_v, rt_dir, "vals.goose");
    var src_e: u8[>..] = []; fs::join(src_e, rt_dir, "engine.goose");
    var src_l: u8[>..] = []; fs::join(src_l, rt_dir, "live.goose");

    var spec_dir: u8[>..] = [];
    var spec_base: u8[>..] = [];
    var sl = spec_path.len - 1;
    while sl >= 0 && spec_path[sl] != '/' && spec_path[sl] != '\\' { sl -= 1; }
    if sl > 0 { spec_dir.append(spec_path[..sl]); spec_base.append(spec_path[sl + 1..]); }
    else if sl == 0 { spec_dir.append("/"); spec_base.append(spec_path[1..]); }
    else { spec_dir.append("."); spec_base.append(spec_path); }

    var cas_root: u8[>..] = [];
    cas::discover_base_dir(spec_path, cas_root);
    var stat_memo = cas::StatMemo {};
    defer cas::stat_memo_flush(stat_memo);

    // Combine explicit `--lib` dirs + `TLA_LIBRARY` env dirs for BFS EXTENDS/INSTANCE closure!
    var search_dirs: u8[>..] = [];
    search_dirs.append(lib_dirs[..]);
    if search_dirs.len > 0 && search_dirs[search_dirs.len - 1] != '\n' { search_dirs.push('\n'); }
    var tla_lib_env: u8[>..] = [];
    if env("TLA_LIBRARY", tla_lib_env) && tla_lib_env.len > 0 {
        let lsep: u8 = if TARGET_OS == "windows" { ';' } else { ':' };
        var lp: i64 = 0;
        while lp < tla_lib_env.len {
            var le = lp;
            while le < tla_lib_env.len && tla_lib_env[le] != lsep { le += 1; }
            if le > lp {
                search_dirs.append(tla_lib_env[lp..le]);
                search_dirs.push('\n');
            }
            lp = le + 1;
        }
    }

    var h_sib = blake3::Hasher { .. };
    blake3::init(h_sib);
    var sibling_tla: u8[>..] = [];
    hash_tla_closure(h_sib, norm_spec[..], spec_dir[..], search_dirs[..], sibling_tla);
    var sib_dig: u8[32] = [0; 32];
    blake3::finalize(h_sib, sib_dig);
    var sib_hex: u8[>..] = [];
    blake3::to_hex(sib_dig, sib_hex);

    // Build `tla_graph2` / `tla_verdict1` environment hash via `cas::StatMemo`
    // (immune to path/`mtime_ns`/PATH-only `"BIN:goose"` poisoning!).
    // Stage 50A-1 (`B1`): defer `split_leaf_invariants` + `graph_key` until AFTER `tla_verdict1` miss (`<1-2 ms` warm CAS!).
    var h_env = blake3::Hasher { .. };
    blake3::init(h_env);
    blake3::update(h_env, graph_cfg);
    blake3::update(h_env, "\0SIB2\0");
    blake3::update(h_env, sib_hex);
    if int32_mode { blake3::update(h_env, "\0INT32"); }
    hash_file_content_memo(h_env, stat_memo, "TLC", tlc_bin, cas_root[..]);
    hash_file_content_memo(h_env, stat_memo, "T2G", t2g_bin, cas_root[..]);
    hash_file_content_memo(h_env, stat_memo, "GOOSE", goose_bin, cas_root[..]);
    hash_file_content_memo(h_env, stat_memo, "RTV", src_v, cas_root[..]);
    hash_file_content_memo(h_env, stat_memo, "RTE", src_e, cas_root[..]);
    hash_file_content_memo(h_env, stat_memo, "RTL", src_l, cas_root[..]);
    var env_dig: u8[32] = [0; 32];
    blake3::finalize(h_env, env_dig);
    var env_hex: u8[>..] = [];
    blake3::to_hex(env_dig, env_hex);

    // Stage 42A + 47B (`CP-165`/`CP-166`) Split `tla_graph2`/`tla_inv1` PASS CAS + `tla_verdict1` PASS/FAIL `gfork.receipt.v1`!
    // Soundness: NEVER cache `--trace`, `--emit-test`, `--override`, `--unfair`, `--max-states`, `--no-cache`, or cold-judge env.
    let use_cas = !no_cache && !cas::is_cold_judge();
    let can_cache_pass = use_cas && trace_path.len == 0 && emit_test_s.len == 0 && overrides_s.len == 0 && !unfair_mode && max_states_s.len == 0;
    var flags_sig: u8[>..] = [];
    if no_deadlock { push_arg(flags_sig, "--no-deadlock"); }
    if int32_mode { push_arg(flags_sig, "--int32"); }
    if exact_mode { push_arg(flags_sig, "--exact"); }
    if por_mode { push_arg(flags_sig, "--por"); }
    if check_coverage { push_arg(flags_sig, "--check-coverage"); } else if coverage_mode { push_arg(flags_sig, "--coverage"); }
    if check_mc { push_arg(flags_sig, "--check-machine-closed"); }
    if auto_sym { push_arg(flags_sig, "--auto-symmetry"); }
    if sym_mode_s.len > 0 { push_arg(flags_sig, "--symmetry-mode"); push_arg(flags_sig, sym_mode_s); }
    if mode_s.len > 0 { push_arg(flags_sig, "--mode"); push_arg(flags_sig, mode_s); }
    if !use_spacer { push_arg(flags_sig, "--no-spacer"); }
    if format_s.len > 0 {
        push_arg(flags_sig, "--format");
        push_arg(flags_sig, format_s);
        if format_s == "json" || format_s == "sarif" { push_arg(flags_sig, spec_path); }
    }

    // Stage 48A (`CP-167`): `AutoPlanState` `#sm::machine` governs tier escalation & cache-publish soundness!
    let force_interp = overrides_s.len > 0 || unfair_mode || max_states_s.len > 0 || emit_test_s.len > 0
                       || check_mc || auto_sym || sym_mode_s.len > 0 || mode_s.len > 0;
    let can_use_gpu = gpu_mode > 0 && !force_interp && trace_path.len == 0 && !coverage_mode && !por_mode
                      && !int32_mode && (format_s.len == 0 || format_s == "text");
    let allow_z3_cfg = !int32_mode && !force_interp && use_spacer && trace_path.len == 0 && !coverage_mode;
    var plan = AutoPlanState {
        can_cache: can_cache_pass,
        allow_gpu: can_use_gpu,
        allow_z3: allow_z3_cfg,
        force_interp: force_interp,
        force_compile: force_compile || budget_ms <= 0,
    };
    plan = evolve(plan, AutoPlanCmd.Start);

    var verdict_key: u8[>..] = [];
    if can_cache_pass {
        var vmat: u8[>..] = [];
        vmat.append(norm_spec[..]);
        vmat.push(0);
        vmat.append(norm_cfg[..]);
        cas::key_hex3("tla_verdict1", vmat[..], env_hex[..], flags_sig[..], verdict_key);
        var vrec: u8[>..] = [];
        if cas::get_receipt(verdict_key[..], vrec, cas_root[..]) {
            var jr = json::reader(vrec[..]);
            var scratch: u8[>..] = [];
            var got_schema = false;
            var got_key = false;
            var got_rc = false;
            var cached_rc: i64 = 0;
            var cached_out: u8[>..] = [];
            json::each_member(jr) { k =>
                if k == "schema" {
                    scratch.clear();
                    if json::read_string(jr, scratch) == "gfork.receipt.v1" { got_schema = true; }
                } else if k == "key" {
                    scratch.clear();
                    if json::read_string(jr, scratch) == verdict_key[..] { got_key = true; }
                } else if k == "payload" {
                    json::each_member(jr) { pk =>
                        if pk == "rc" { cached_rc = json::read_int(jr); got_rc = true; }
                        else if pk == "out" { cached_out.clear(); let _ = json::read_string(jr, cached_out); }
                        else { json::skip(jr); }
                    };
                } else {
                    json::skip(jr);
                }
            };
            if json::finish(jr) && got_schema && got_key && got_rc && (cached_rc == 0 || cached_rc == 12) {
                plan = evolve(plan, if cached_rc == 0 { AutoPlanCmd.VerdictHitPass } else { AutoPlanCmd.VerdictHitViol });
                if cached_out.len > 0 { write_stdout(cached_out[..]); }
                return cached_rc;
            }
        }
        plan = evolve(plan, AutoPlanCmd.VerdictMiss);
    }

    var graph_spec: u8[>..] = [];
    var inv_body_buf: u8[>..] = [];
    var inv_body_s: i64[>..] = [];
    var inv_body_e: i64[>..] = [];
    var graph_key: u8[>..] = [];
    if can_cache_pass {
        split_leaf_invariants(norm_spec[..], graph_cfg[..], sibling_tla[..], inv_buf[..], inv_s[..], inv_e[..], graph_spec, inv_body_buf, inv_body_s, inv_body_e);
        cas::key_hex2("tla_graph2", graph_spec[..], env_hex[..], graph_key);
    }

    var skip_inv_mask: i64 = 0;
    var base_key: u8[>..] = [];
    var inv_keys_buf: u8[>..] = [];
    var inv_keys_s: i64[>..] = [];
    var inv_keys_e: i64[>..] = [];
    if can_cache_pass {
        cas::key_hex3("tla_inv1", graph_key[..], "__GRAPH_BASE__", flags_sig[..], base_key);
        var cached_base: u8[>..] = [];
        let base_hit = cas::get(base_key[..], "ok", cached_base, cas_root[..]);
        var all_invs_hit = true;
        var tmp_ik: u8[>..] = [];
        var tmp_val: u8[>..] = [];
        for ii in 0..inv_s.len {
            let nm = inv_buf[inv_s[ii]..inv_e[ii]];
            let ib = inv_body_buf[inv_body_s[ii]..inv_body_e[ii]];
            var inv_desc: u8[>..] = [];
            inv_desc.append(nm);
            inv_desc.push(0);
            inv_desc.append(ib);
            cas::key_hex3("tla_inv1", graph_key[..], inv_desc[..], flags_sig[..], tmp_ik);
            inv_keys_s.push(inv_keys_buf.len);
            inv_keys_buf.append(tmp_ik);
            inv_keys_e.push(inv_keys_buf.len);
            tmp_val.clear();
            if cas::get(tmp_ik[..], "ok", tmp_val, cas_root[..]) {
                if ii < 63 { skip_inv_mask = skip_inv_mask | (1 << ii); }
            } else {
                all_invs_hit = false;
            }
        }
        if base_hit && all_invs_hit {
            plan = evolve(plan, AutoPlanCmd.InvHitPass);
            if cached_base.len > 0 { write_stdout(cached_base); }
            return 0;
        }
        plan = evolve(plan, AutoPlanCmd.InvMiss);
    }

    fn publish_tla_verdict(rc_val: i64, out_bytes: const u8[:]) {
        if !can_cache_pass || (rc_val != 0 && rc_val != 12) { return; }
        var pay: u8[>..] = [];
        format(pay, "{\"rc\":", rc_val, ",\"out\":");
        json_escape_into(pay, out_bytes);
        pay.push('}');
        let _ = cas::put_receipt(verdict_key[..], "tla-auto", rc_val == 0, pay[..], cas_root[..]);
    }

    fn publish_tla_inv_pass(out_bytes: const u8[:]) {
        if !can_cache_pass { return; }
        publish_tla_verdict(0, out_bytes);
        let _ = cas::put(base_key[..], "ok", out_bytes, cas_root[..]);
        for ii in 0..inv_keys_s.len {
            let _ = cas::put(inv_keys_buf[inv_keys_s[ii]..inv_keys_e[ii]], "ok", "PASS", cas_root[..]);
        }
    }

    // Stage 48A (`CP-167`): Frontier `tla_sts1` Zstd Reachable State-Graph CAS Snapshot!
    // Keyed strictly by `graph_key` + graph-affecting flags so adding/editing an invariant hits `--load-sts`
    // with 0 BFS transitions (>= 10x faster on 100k+ states!).
    var sts_flags_sig: u8[>..] = [];
    if no_deadlock { push_arg(sts_flags_sig, "--no-deadlock"); }
    if int32_mode { push_arg(sts_flags_sig, "--int32"); }
    if exact_mode { push_arg(sts_flags_sig, "--exact"); }
    var sts_key: u8[>..] = [];
    cas::key_hex2("tla_sts1", graph_key[..], sts_flags_sig[..], sts_key);
    var sts_shard_dir: u8[>..] = [];
    fs::join(sts_shard_dir, cas_root[..], sts_key[..2]);
    var sts_path: u8[>..] = [];
    fs::join(sts_path, sts_shard_dir, str(sts_key, ".tla_sts"));
    let can_use_sts = can_cache_pass && !force_interp && trace_path.len == 0 && !coverage_mode && !por_mode;
    if can_use_sts && path_exists(sts_path[..]) {
        var scmd: u8[>..] = [];
        push_arg(scmd, tlc_bin);
        push_arg(scmd, "--load-sts");
        push_arg(scmd, sts_path[..]);
        push_checker_flags(scmd);
        push_arg(scmd, spec_path);
        push_arg(scmd, cfg_path);
        push_lib_args(scmd);
        var sout: u8[>..] = [];
        var serr: u8[>..] = [];
        let src_c = exec_raw(scmd, "", "", 0, sout, serr);
        if src_c == 0 {
            let dec = decide(plan, AutoPlanCmd.StsHitPass);
            plan = evolve(plan, AutoPlanCmd.StsHitPass);
            if dec.publish_pass { publish_tla_inv_pass(sout[..]); }
            if sout.len > 0 { write_stdout(sout); }
            if serr.len > 0 { write_stderr(serr); }
            return 0;
        }
        if src_c == 12 {
            let dec = decide(plan, AutoPlanCmd.StsHitViol);
            plan = evolve(plan, AutoPlanCmd.StsHitViol);
            if dec.publish_viol { publish_tla_verdict(12, sout[..]); }
            if sout.len > 0 { write_stdout(sout); }
            if serr.len > 0 { write_stderr(serr); }
            return 12;
        }
    }
    if can_cache_pass { plan = evolve(plan, AutoPlanCmd.StsMiss); }

    // Phase 0 (29A + 31B + 42D `tla_prove1` CAS): Fast Z3 prove (1/k-induction + CTI/BMC + Spacer CHC) pre-check
    // with persistent positive & negative/partial CAS caching (`2-5x` faster iterative TLA+!).
    // Soundness: skip Z3 unbounded-int proof when `--int32` overflow traps are explicitly requested.
    if !int32_mode && use_spacer && trace_path.len == 0 && !coverage_mode && overrides_s.len == 0 && !unfair_mode && max_states_s.len == 0 && emit_test_s.len == 0 {
        var prove_key: u8[>..] = [];
        let p_meta = str(env_hex, ":", spacer_rlimit);
        cas::key_hex3("tla_prove1", norm_spec[..], norm_cfg[..], p_meta[..], prove_key);
        var cached_p: u8[>..] = [];
        var have_p = false;
        var nprops: i64 = 0; var okp = false;
        var dlock: i64 = 0;  var okd = false;
        var mask_v: i64 = 0; var okm = false;
        var safe_v: i64 = 0; var oks = false;
        var scode: i64 = -1;
        if use_cas && cas::get(prove_key[..], "prove", cached_p, cas_root[..]) {
            nprops, okp = parse_u64_after(cached_p[..], "props=");
            dlock, okd  = parse_u64_after(cached_p[..], "deadlock=");
            mask_v, okm = parse_u64_after(cached_p[..], "mask=");
            safe_v, oks = parse_u64_after(cached_p[..], "safe=");
            let rcv, okr = parse_u64_after(cached_p[..], "rc=");
            if okp && okd && okm && oks && okr { scode = rcv; have_p = true; }
        }
        if !have_p {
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
                nprops, okp = parse_u64_after(cout, "props=");
                dlock, okd = parse_u64_after(cout, "deadlock=");
                var tmp_dir: u8[>..] = [];
                fs::join(tmp_dir, cas_root[..], "tmp");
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
                    scode = exec_raw(scmd, "", "", 15000, sout, serr);
                    let _ = delete_file(prove_path);
                    mask_v, okm = parse_u64_after(sout, "mask=");
                    safe_v, oks = parse_u64_after(sout, "safe=");
                    have_p = true;
                    if use_cas && scode >= 0 && scode <= 125 && okp && okd && okm && oks {
                        var pval: u8[>..] = [];
                        format(pval, "props=", nprops, " deadlock=", dlock, " mask=", mask_v,
                               " safe=", safe_v, " rc=", scode, "\n");
                        let _ = cas::put(prove_key[..], "prove", pval[..], cas_root[..]);
                    }
                }
            } else if use_cas && ccode > 0 && ccode <= 125 {
                // Only cache clean unsupported exits (never crashes/signals/timeouts!).
                let _ = cas::put(prove_key[..], "prove", "props=1 deadlock=1 mask=0 safe=0 rc=1\n", cas_root[..]);
            }
        }
        if have_p {
            let dlock_ok = no_deadlock || (okd && dlock == 0);
            if scode == 0 && okp && nprops == 0 && dlock_ok && oks && safe_v > 0 {
                var zout: u8[>..] = [];
                if format_s == "json" {
                    zout.append("{\"verdict\":\"PASS\",\"tool\":\"tla-auto\",\"spec\":");
                    json_escape_into(zout, spec_path);
                    format(zout, ",\"method\":\"z3-prove\",\"proved\":", safe_v, ",\"items\":[]}\n");
                } else if format_s == "sarif" {
                    format(zout, "{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"tla-auto\",\"informationUri\":\"https://github.com/mvolkau-red/goose\",\"rules\":[]}},\"properties\":{\"verdict\":\"PASS\",\"method\":\"z3-prove\",\"proved\":", safe_v, "},\"results\":[]}]}\n");
                } else {
                    format(zout, "Model checking completed (Z3 prove: 1/k-ind + Spacer CHC). No error has been found.\n  ", safe_v, " invariant(s) proved safe for all reachable states (BFS skipped).\n");
                }
                let dec = decide(plan, AutoPlanCmd.Z3ProvedAll);
                plan = evolve(plan, AutoPlanCmd.Z3ProvedAll);
                if dec.publish_pass { publish_tla_inv_pass(zout[..]); }
                write_stdout(zout);
                return 0;
            }
            if scode >= 0 && okm && mask_v > 0 {
                skip_inv_mask = skip_inv_mask | mask_v;
                if format_s.len == 0 || format_s == "text" {
                    eprint("[tla-auto] Z3 proved invariant mask=", mask_v, "; skipping in compiled BFS");
                }
            }
        }
        plan = evolve(plan, AutoPlanCmd.Z3PartialOrUnknown);
    }

    // Pre-compute Tier-2 CAS binary path so warm compiled checkers run IMMEDIATELY before burning the 2000ms `tlc` budget!
    var h_bin = blake3::Hasher { .. };
    blake3::init(h_bin);
    blake3::update(h_bin, "cas.v2\0tla_bin\0");
    blake3::update(h_bin, norm_spec);
    blake3::update(h_bin, "\0CFG\0");
    blake3::update(h_bin, norm_cfg);
    blake3::update(h_bin, "\0ENV\0");
    blake3::update(h_bin, env_hex);
    blake3::update(h_bin, str("\0SKIP\0", skip_inv_mask));
    if fast_compile { blake3::update(h_bin, "\0FAST"); }
    var digest: u8[32] = [0; 32];
    blake3::finalize(h_bin, digest);
    var hash_hex: u8[>..] = [];
    blake3::to_hex(digest, hash_hex);
    var shard_dir: u8[>..] = [];
    fs::join(shard_dir, cas_root[..], hash_hex[..2]);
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
    let warm_bin_exists = use_cas && path_exists(bin_path[..]);
    plan.warm_bin = warm_bin_exists;

    // Phase 1: Try interpreted `tlc` within budget unless `--compile` is forced OR a warm Tier-2 binary already exists!
    if force_interp || (!force_compile && !warm_bin_exists && budget_ms > 0) {
        var cmd: u8[>..] = [];
        push_arg(cmd, tlc_bin);
        if can_use_sts && !path_exists(sts_path[..]) && fs::make_dirs(sts_shard_dir) {
            push_arg(cmd, "--save-sts");
            push_arg(cmd, sts_path[..]);
        }
        push_checker_flags(cmd);
        push_tlc_extra_flags(cmd);
        if !force_interp && few_states > 0 && max_states_s.len == 0 {
            push_arg(cmd, "--max-states");
            push_arg(cmd, str(few_states));
        }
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
        let few_hit = !force_interp && few_states > 0 && max_states_s.len == 0 && code == 13;
        if code != -2 && !few_hit {
            if code == 0 {
                let dec = decide(plan, AutoPlanCmd.TlcPass);
                plan = evolve(plan, AutoPlanCmd.TlcPass);
                if dec.publish_pass { publish_tla_inv_pass(out[..]); }
            } else if code == 12 {
                let dec = decide(plan, AutoPlanCmd.TlcViol);
                plan = evolve(plan, AutoPlanCmd.TlcViol);
                if dec.publish_viol { publish_tla_verdict(12, out[..]); }
            } else {
                plan = evolve(plan, AutoPlanCmd.TlcError);
            }
            if out.len > 0 { write_stdout(out); }
            if err.len > 0 { write_stderr(err); }
            return code;
        }
        plan = evolve(plan, AutoPlanCmd.TlcTimeout);
        if format_s.len == 0 || format_s == "text" {
            if few_hit {
                eprint("[tla-auto] --few-states (", few_states, ") hit; compiling specialized checker...");
            } else {
                eprint("[tla-auto] interpreter budget (", budget_ms, " ms) exceeded; compiling specialized checker...");
            }
        }
    } else if plan.stage == AP_STAGE_TLC_BUDGET {
        plan = evolve(plan, AutoPlanCmd.TlcTimeout);
    }

    // Phase 1.5 (Stage 44B + 53B-TLA-GPU1): Optional Tier-3 GPU Exact BFS (`--gpu` / `--gpu=auto` / `--tier 3`)
    // Caches lifted `.tla_gpu.goose` in BLAKE3 CAS (`cas.v3\0tla_gpu_src\0`, incl. `--no-deadlock`),
    // launches cold in `<300 ms` via `goose run --fast` (zero Clang rebuild, full Z3+PTX/SPIR-V),
    // and replays targeted `viol_key` shortest trace via Tier-1 `tlc` (falling back to GPU decoded witness)!
    if can_use_gpu {
        var gh = blake3::Hasher { .. };
        blake3::init(gh);
        blake3::update(gh, "cas.v3\0tla_gpu_src\0");
        blake3::update(gh, norm_spec);
        blake3::update(gh, "\0CFG\0");
        blake3::update(gh, norm_cfg);
        blake3::update(gh, "\0ENV\0");
        blake3::update(gh, env_hex);
        blake3::update(gh, str("\0SKIP\0", skip_inv_mask));
        if no_deadlock { blake3::update(gh, "\0NODL"); }
        if exact_mode { blake3::update(gh, "\0EXACT"); }
        var gdig: u8[32] = [0; 32];
        blake3::finalize(gh, gdig);
        var ghex: u8[>..] = [];
        blake3::to_hex(gdig, ghex);

        var gshard: u8[>..] = [];
        fs::join(gshard, cas_root, ghex[..2]);
        let gpid = pid();
        if fs::make_dirs(gshard) {
            var gsrc: u8[>..] = [];
            var gtmp: u8[>..] = [];
            fs::join(gsrc, gshard, str(ghex, ".tla_gpu.goose"));
            fs::join(gtmp, gshard, str(".", ghex, ".", gpid, ".gpu.tmp.goose"));
            var gpu_ready = use_cas && path_exists(gsrc);
            if !gpu_ready {
                var lgcmd: u8[>..] = [];
                push_arg(lgcmd, t2g_bin);
                push_arg(lgcmd, "--lift-gpu");
                if no_deadlock { push_arg(lgcmd, "--no-deadlock"); }
                if exact_mode { push_arg(lgcmd, "--exact"); }
                if skip_inv_mask > 0 { push_arg(lgcmd, "--skip-inv"); push_arg(lgcmd, str(skip_inv_mask)); }
                push_arg(lgcmd, spec_path);
                push_arg(lgcmd, cfg_path);
                push_lib_args(lgcmd);
                var lgout: u8[>..] = [];
                var lgerr: u8[>..] = [];
                let lgc = exec_raw(lgcmd, "", "", 0, lgout, lgerr);
                if lgc == 0 && write_file(gtmp, lgout) {
                    if rename_file(gtmp, gsrc) || path_exists(gsrc) { gpu_ready = true; }
                }
                let _ = delete_file(gtmp);
            }
            if gpu_ready {
                var grcmd: u8[>..] = [];
                push_arg(grcmd, goose_bin);
                push_arg(grcmd, "run");
                push_arg(grcmd, "--fast");
                push_arg(grcmd, gsrc);
                var grout: u8[>..] = [];
                var grerr: u8[>..] = [];
                let grc = exec_raw(grcmd, "", "", 0, grout, grerr);
                if grc == 0 {
                    let dec = decide(plan, AutoPlanCmd.GpuPass);
                    plan = evolve(plan, AutoPlanCmd.GpuPass);
                    if dec.publish_pass { publish_tla_inv_pass(grout[..]); }
                    if grout.len > 0 { write_stdout(grout); }
                    return 0;
                }
                if grc == 12 {
                    let dec = decide(plan, AutoPlanCmd.GpuViol);
                    plan = evolve(plan, AutoPlanCmd.GpuViol);
                    // Targeted violation replay: bound `tlc` by GPU's discovered `states=` count + 3s cap,
                    // preserving GPU's instant decoded `viol_key` witness if Tier-1 `tlc` exceeds budget!
                    var gpu_states: i64 = 0;
                    let st_pos = find_bytes(grout[..], "states=");
                    if st_pos >= 0 {
                        var se = st_pos + 7;
                        while se < grout.len && grout[se] >= '0' && grout[se] <= '9' { se += 1; }
                        let sv, sok = parse_int(grout[st_pos + 7..se]);
                        if sok && sv > 0 { gpu_states = sv; }
                    }
                    var rpl_cmd: u8[>..] = [];
                    push_arg(rpl_cmd, tlc_bin);
                    push_checker_flags(rpl_cmd);
                    if gpu_states > 0 {
                        let cap_st = min(gpu_states * 2 + 64, 2000000);
                        push_arg(rpl_cmd, "--max-states");
                        push_arg(rpl_cmd, str(cap_st));
                    }
                    push_arg(rpl_cmd, spec_path);
                    push_arg(rpl_cmd, cfg_path);
                    push_lib_args(rpl_cmd);
                    var rpl_out: u8[>..] = [];
                    var rpl_err: u8[>..] = [];
                    let rpl_rc = if dec.replay_gpu_12 { exec_raw(rpl_cmd, "", "", 15000, rpl_out, rpl_err) } else { -1 };
                    if rpl_rc == 12 && rpl_out.len > 0 {
                        if dec.publish_viol { publish_tla_verdict(12, rpl_out[..]); }
                        write_stdout(rpl_out);
                        if rpl_err.len > 0 { write_stderr(rpl_err); }
                    } else {
                        if dec.publish_viol { publish_tla_verdict(12, grout[..]); }
                        if grout.len > 0 { write_stdout(grout); }
                        if grerr.len > 0 { write_stderr(grerr); }
                    }
                    return 12;
                }
                plan = evolve(plan, AutoPlanCmd.GpuFallback);
                eprint("[tla-auto] Tier-3 GPU unavailable or overflowed (rc=", grc, "); falling back to Tier-2 CPU...");
            } else {
                plan = evolve(plan, AutoPlanCmd.GpuFallback);
                eprint("[tla-auto] Tier-3 GPU lift unsupported for spec; falling back to Tier-2 CPU...");
            }
        } else {
            plan = evolve(plan, AutoPlanCmd.GpuFallback);
        }
    }

    // Phase 2: Build Tier-2 compiled checker into `cas_root/<aa>/<hash_hex>.tla[.exe]` if not already warm.
    if !fs::make_dirs(shard_dir) {
        eprint("error: cannot create CAS dir ", shard_dir);
        return 2;
    }

    fn run_tlc_fallback(reason: const u8[:]) -> i64 {
        if format_s.len == 0 || format_s == "text" {
            eprint("[tla-auto] ", reason, "; falling back to interpreted tlc...");
        }
        var fcmd: u8[>..] = [];
        push_arg(fcmd, tlc_bin);
        if can_use_sts && !path_exists(sts_path[..]) && fs::make_dirs(sts_shard_dir) {
            push_arg(fcmd, "--save-sts");
            push_arg(fcmd, sts_path[..]);
        }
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
        if frc == 0 {
            let dec = decide(plan, AutoPlanCmd.FallbackPass);
            plan = evolve(plan, AutoPlanCmd.FallbackPass);
            if dec.publish_pass { publish_tla_inv_pass(fout[..]); }
        } else if frc == 12 {
            let dec = decide(plan, AutoPlanCmd.FallbackViol);
            plan = evolve(plan, AutoPlanCmd.FallbackViol);
            if dec.publish_viol { publish_tla_verdict(12, fout[..]); }
        } else {
            plan = evolve(plan, AutoPlanCmd.FallbackError);
        }
        return if frc == -1 { 2 } else { frc };
    }

    if !use_cas || !path_exists(bin_path) {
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
        if int32_mode { push_arg(gcmd, "--int32"); }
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
        if gcode == 4 || gcode < 0 || gcode > 125 {
            plan = evolve(plan, AutoPlanCmd.CpuShapeEscape);
            // Tier-2 unsupported construct / shape escape / compiler crash: cleanly fall back to interpreted Tier-1 `tlc`!
            let why: u8[>..] = if gcode == 4 { "Tier-2 compiler unsupported construct (exit 4)" }
                               else { str("Tier-2 compiler abnormal exit (", gcode, ")") };
            return run_tlc_fallback(why);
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
        if fast_compile { push_arg(bcmd, "--fast"); }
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

    // Phase 3: Run the compiled checker (cleanly fall back to `tlc` on Tier-2 runtime `rcode == 4` shape escape!).
    var rcmd: u8[>..] = [];
    push_arg(rcmd, bin_path);
    push_checker_flags(rcmd);
    var rout: u8[>..] = [];
    var rerr: u8[>..] = [];
    let rcode = exec_raw(rcmd, "", "", 0, rout, rerr);
    if rcode == -1 { eprint("error: failed to execute ", bin_path); return 2; }
    if rcode == 4 {
        plan = evolve(plan, AutoPlanCmd.CpuShapeEscape);
        return run_tlc_fallback("Tier-2 compiled checker runtime shape escape (exit 4)");
    }
    if rcode == 0 {
        let dec = decide(plan, AutoPlanCmd.CpuPass);
        plan = evolve(plan, AutoPlanCmd.CpuPass);
        if dec.publish_pass { publish_tla_inv_pass(rout[..]); }
    } else if rcode == 12 {
        let dec = decide(plan, AutoPlanCmd.CpuViol);
        plan = evolve(plan, AutoPlanCmd.CpuViol);
        if dec.publish_viol { publish_tla_verdict(12, rout[..]); }
    } else {
        plan = evolve(plan, AutoPlanCmd.CpuError);
    }
    if rout.len > 0 { write_stdout(rout); }
    if rerr.len > 0 { write_stderr(rerr); }
    return rcode;
}

let auto_rc = run_main(args);
if auto_rc != 0 { exit(auto_rc); }
