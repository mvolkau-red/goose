// Stage 36B Track 3: Dual-Use `packages/gfork_tla/` Core Engine Helpers & Programmatic API.
// Shared by `goose tla <verb>` CLI (`cli.goose`), `test/tla_ci.goose`, and external Goose callers.
namespace gfork_tla;

import std;
import os;
import fs;
import path;
import proc;
import json;
import csr;
import elle;
import linearize;

struct ToolPaths {
    tlc:         u8[],
    tla2goose:   u8[],
    tla_auto:    u8[],
    goose:       u8[],
    runtime_dir: u8[],
    gfork_tla:   u8[] = "",
}

struct Target {
    spec: u8[],
    cfg:  u8[],
    err:  u8[],
}

root struct CheckOpts {
    exact:                bool      = true,
    workers:              u8[>..]   = "auto",
    coverage:             bool      = false,
    check_coverage:       bool      = false,
    unfair:               bool      = false,
    por:                  bool      = false,
    no_deadlock:          bool      = false,
    check_machine_closed: bool      = false,
    auto_symmetry:        bool      = false,
    symmetry_mode:        u8[>..]   = "",
    mode:                 u8[>..]   = "",
    max_states:           i64       = 0,
    timeout_ms:           i64       = 0,
    format:               u8[>..]   = "text",
    tlc_bin:              u8[>..]   = "",
    adaptive:             bool      = true,
    budget_ms:            i64       = 2000,
    overrides:            u8[][>..] = [],
    libs:                 u8[][>..] = [],
    int32:                bool      = false,
    gpu:                  bool      = false,
}

fn exe_suffix() -> const u8[:] {
    return if TARGET_OS == "windows" { ".exe" } else { "" };
}

fn norm_rc(rc: i64) -> i64 {
    if rc == -2 { return 124; }
    if rc < 0 { return 2; }
    return rc;
}

fn dir_of(p: const u8[:]) -> const u8[:] {
    let d, _ = path::split(p);
    return d;
}

fn base_name(p: const u8[:]) -> const u8[:] {
    let _, b = path::split(p);
    return b;
}

fn ends_with(s: const u8[:], suf: const u8[:]) -> bool {
    if s.len < suf.len { return false; }
    return s[s.len - suf.len..] == suf;
}

fn json_esc_into(out: u8[>..]&, s: const u8[:]) { json::format_string(out, s); }

// Split comma-separated TLA+ value lists while respecting nested `{...}`, `<<...>>`, `[...]`, `(...)`, and `"..."`.
fn split_tla_csv(s: const u8[:], out: csr::CsrBytes&) {
    csr::csr_clear(out);
    var depth: i64 = 0;
    var in_str = false;
    var esc = false;
    var start: i64 = 0;
    var i: i64 = 0;
    while i <= s.len {
        let at_end = i == s.len;
        let c: u8 = if at_end { ',' } else { s[i] };
        if !at_end && in_str {
            if esc { esc = false; }
            else if c == '\\' { esc = true; }
            else if c == '"' { in_str = false; }
        } else if !at_end && c == '"' {
            in_str = true;
        } else if !at_end && (c == '{' || c == '[' || c == '(') {
            depth += 1;
        } else if !at_end && (c == '}' || c == ']' || c == ')') {
            if depth > 0 { depth -= 1; }
        } else if !at_end && c == '<' && i + 1 < s.len && s[i + 1] == '<' {
            depth += 1;
            i += 1;
        } else if !at_end && c == '>' && i + 1 < s.len && s[i + 1] == '>' {
            if depth > 0 { depth -= 1; }
            i += 1;
        } else if (at_end || c == ',') && depth == 0 {
            var a = start;
            var b = i;
            while a < b && (s[a] == ' ' || s[a] == '\t') { a += 1; }
            while b > a && (s[b - 1] == ' ' || s[b - 1] == '\t') { b -= 1; }
            if b > a { let _ = csr::csr_push(out, s[a..b]); }
            start = i + 1;
        }
        i += 1;
    }
}

fn try_path(out: u8[>..]&, cand: const u8[:]) {
    if out.len == 0 && cand.len > 0 && file_exists(cand) { out.append(cand); }
}

fn try_bin_in(out: u8[>..]&, dir: const u8[:], name: const u8[:], suf: const u8[:]) {
    if out.len == 0 && dir.len > 0 {
        var cand: u8[>..] = [];
        path::join(cand, dir, str(name, suf));
        if file_exists(cand) { out.append(cand); }
    }
}

fn discover_tools(tlc_override: const u8[:] = "") -> ToolPaths {
    let suf = exe_suffix();
    var exe_dir: u8[>..] = [];
    let av = args();
    if av.len > 0 { exe_dir.append(dir_of(av[0])); }

    var env_tla: u8[>..] = [];
    let _ = env("GOOSE_TLA_DIR", env_tla);
    var env_tlc: u8[>..] = [];
    let _ = env("GOOSE_TLC_BIN", env_tlc);
    var env_goose: u8[>..] = [];
    let _ = env("GOOSE_BIN", env_goose);
    var resolved_goose: u8[>..] = [];
    resolve_goose_bin(resolved_goose);
    let goose_dir = if env_goose.len > 0 { dir_of(env_goose[..]) }
                    else if resolved_goose.len > 0 { dir_of(resolved_goose[..]) }
                    else { "" };
    var goose_parent: u8[>..] = [];
    if goose_dir.len > 0 { goose_parent.append(dir_of(goose_dir)); }

    let bdir = if TARGET_OS == "windows" { "build_win" } else { "build" };
    let alt_bdir = if TARGET_OS == "windows" { "build" } else { "build_win" };
    let tlc_dir = if tlc_override.len > 0 { dir_of(tlc_override) }
                  else if env_tlc.len > 0 { dir_of(env_tlc) }
                  else { "" };

    var p_tlc: u8[>..] = [];
    try_path(p_tlc, tlc_override);
    try_path(p_tlc, env_tlc);
    try_bin_in(p_tlc, env_tla, "tlc", suf);
    try_bin_in(p_tlc, exe_dir, "tlc", suf);
    try_bin_in(p_tlc, goose_dir, "tlc", suf);
    try_bin_in(p_tlc, goose_parent, "tlc", suf);
    try_bin_in(p_tlc, bdir, "tlc", suf);
    try_bin_in(p_tlc, alt_bdir, "tlc", suf);

    let base_bin_dir = if p_tlc.len > 0 { dir_of(p_tlc) } else if tlc_dir.len > 0 { tlc_dir } else if goose_dir.len > 0 { goose_dir } else if exe_dir.len > 0 { exe_dir[..] } else { bdir };

    var p_gtla: u8[>..] = [];
    try_bin_in(p_gtla, base_bin_dir, "gfork_tla", suf);
    try_bin_in(p_gtla, env_tla, "gfork_tla", suf);
    try_bin_in(p_gtla, exe_dir, "gfork_tla", suf);
    try_bin_in(p_gtla, goose_dir, "gfork_tla", suf);
    try_bin_in(p_gtla, goose_parent, "gfork_tla", suf);
    try_bin_in(p_gtla, bdir, "gfork_tla", suf);
    try_bin_in(p_gtla, alt_bdir, "gfork_tla", suf);

    var p_t2g: u8[>..] = [];
    try_bin_in(p_t2g, base_bin_dir, "tla2goose", suf);
    try_bin_in(p_t2g, env_tla, "tla2goose", suf);
    try_bin_in(p_t2g, goose_dir, "tla2goose", suf);
    try_bin_in(p_t2g, goose_parent, "tla2goose", suf);
    try_bin_in(p_t2g, bdir, "tla2goose", suf);
    try_bin_in(p_t2g, alt_bdir, "tla2goose", suf);

    var p_auto: u8[>..] = [];
    try_bin_in(p_auto, base_bin_dir, "tla-auto", suf);
    try_bin_in(p_auto, env_tla, "tla-auto", suf);
    try_bin_in(p_auto, goose_dir, "tla-auto", suf);
    try_bin_in(p_auto, goose_parent, "tla-auto", suf);
    try_bin_in(p_auto, bdir, "tla-auto", suf);
    try_bin_in(p_auto, alt_bdir, "tla-auto", suf);

    var p_goose: u8[>..] = [];
    try_path(p_goose, env_goose);
    try_path(p_goose, resolved_goose);
    try_bin_in(p_goose, base_bin_dir, "goose", suf);
    try_bin_in(p_goose, exe_dir, "goose", suf);
    try_bin_in(p_goose, bdir, "goose", suf);
    try_bin_in(p_goose, alt_bdir, "goose", suf);

    var p_rt: u8[>..] = [];
    if env_tla.len > 0 {
        var env_vals: u8[>..] = [];
        path::join(env_vals, env_tla, "vals.goose");
        if file_exists(env_vals) { p_rt.append(env_tla); }
    }
    if p_rt.len == 0 && base_bin_dir.len > 0 {
        var rt1: u8[>..] = [];
        path::join(rt1, base_bin_dir, "tools/tla/vals.goose");
        var rt2: u8[>..] = [];
        path::join(rt2, base_bin_dir, "../tools/tla/vals.goose");
        if file_exists(rt1) {
            path::join(p_rt, base_bin_dir, "tools/tla");
        } else if file_exists(rt2) {
            path::join(p_rt, base_bin_dir, "../tools/tla");
        }
    }
    if p_rt.len == 0 && file_exists("tools/tla/vals.goose") {
        p_rt.append("tools/tla");
    }

    return ToolPaths {
        tlc: p_tlc[..],
        tla2goose: p_t2g[..],
        tla_auto: p_auto[..],
        goose: p_goose[..],
        runtime_dir: p_rt[..],
        gfork_tla: p_gtla[..],
    };
}

// Smart Zero-Ceremony Target Resolution (fail-closed on ambiguity):
//   `Raft` -> checks `Raft.tla`, `specs/Raft.tla`, `tla/Raft.tla`, `docs/design/Raft.tla`
//   and auto-discovers sibling `.cfg` if `cfg_arg` is omitted.
fn resolve_target(spec_arg: const u8[:], cfg_arg: const u8[:] = "") -> Target {
    var spec_out: u8[>..] = [];
    var cfg_out: u8[>..] = [];
    if spec_arg.len == 0 {
        return Target { spec: "", cfg: "", err: "missing TLA+ spec path or stem" };
    }
    if file_exists(spec_arg) && !is_dir(spec_arg) {
        spec_out.append(spec_arg);
    } else if !ends_with(spec_arg, ".tla") {
        let search_dirs: (const u8[:])[] = ["", "specs/", "tla/", "docs/design/"];
        var hits = csr::CsrBytes {};
        for sd in search_dirs {
            let cand = str(sd, spec_arg, ".tla");
            if file_exists(cand) && !is_dir(cand) {
                var dup = false;
                for hi in 0..csr::csr_len(hits) {
                    if csr::csr_get(hits, hi) == cand { dup = true; break; }
                }
                if !dup { let _ = csr::csr_push(hits, cand); }
            }
        }
        let nh = csr::csr_len(hits);
        if nh == 1 {
            spec_out.append(csr::csr_get(hits, 0));
        } else if nh > 1 {
            var msg: u8[>..] = [];
            format(msg, "ambiguous TLA+ spec '", spec_arg, "' (matches:");
            for hi in 0..nh { format(msg, " ", csr::csr_get(hits, hi)); }
            msg.append("); pass the path explicitly");
            return Target { spec: "", cfg: "", err: msg[..] };
        } else {
            return Target {
                spec: "", cfg: "",
                err: str("TLA+ spec not found: ", spec_arg, " (checked ./, specs/, tla/, docs/design/)"),
            };
        }
    } else {
        return Target { spec: "", cfg: "", err: str("TLA+ spec not found: ", spec_arg) };
    }

    if cfg_arg.len > 0 {
        if !file_exists(cfg_arg) {
            return Target { spec: spec_out[..], cfg: "", err: str("config file not found: ", cfg_arg) };
        }
        cfg_out.append(cfg_arg);
    } else if ends_with(spec_out, ".tla") {
        let sib = str(spec_out[..spec_out.len - 4], ".cfg");
        if file_exists(sib) { cfg_out.append(sib); }
    }
    return Target { spec: spec_out[..], cfg: cfg_out[..], err: "" };
}

fn should_skip_scan_dir(nm: const u8[:]) -> bool {
    return nm.len == 0 || nm == "." || nm == ".." || nm == ".git" || nm == ".gfork"
        || nm == ".cache" || nm == ".work" || nm == "node_modules" || nm == "third_party"
        || nm == "comptime-generated" || starts_with(nm, "build");
}

fn is_tla_ident_ch(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

// Parse `EXTENDS` and `INSTANCE` module names from a `.tla` source file (skips `\*` and `(* ... *)` comments).
fn parse_tla_deps(tla_path: const u8[:], out_mods: csr::CsrBytes&) {
    csr::csr_clear(out_mods);
    var src: u8[>..] = [];
    if !read_file(tla_path, src) { return; }
    var i: i64 = 0;
    let n = src.len;
    var blk_depth: i64 = 0;
    var in_extends = false;
    while i < n {
        if blk_depth > 0 {
            if i + 1 < n && src[i] == '(' && src[i + 1] == '*' { blk_depth += 1; i += 2; continue; }
            if i + 1 < n && src[i] == '*' && src[i + 1] == ')' { blk_depth -= 1; i += 2; continue; }
            i += 1;
            continue;
        }
        if i + 1 < n && src[i] == '(' && src[i + 1] == '*' { blk_depth = 1; i += 2; continue; }
        if i + 1 < n && src[i] == '\\' && src[i + 1] == '*' {
            while i < n && src[i] != '\n' { i += 1; }
            continue;
        }
        if src[i] == '"' {
            i += 1;
            while i < n && src[i] != '"' {
                if src[i] == '\\' && i + 1 < n { i += 2; } else { i += 1; }
            }
            if i < n { i += 1; }
            continue;
        }
        if is_tla_ident_ch(src[i]) {
            let s = i;
            while i < n && is_tla_ident_ch(src[i]) { i += 1; }
            let tok = src[s..i];
            if tok == "EXTENDS" {
                in_extends = true;
                continue;
            }
            if tok == "INSTANCE" {
                in_extends = false;
                while i < n && (src[i] == ' ' || src[i] == '\t' || src[i] == '\r' || src[i] == '\n') { i += 1; }
                let ms = i;
                while i < n && is_tla_ident_ch(src[i]) { i += 1; }
                if i > ms {
                    let mod_nm = src[ms..i];
                    if csr::csr_find(out_mods, mod_nm) < 0 { let _ = csr::csr_push(out_mods, mod_nm); }
                }
                continue;
            }
            if in_extends {
                if tok == "VARIABLES" || tok == "VARIABLE" || tok == "CONSTANTS" || tok == "CONSTANT"
                    || tok == "LOCAL" || tok == "ASSUME" || tok == "THEOREM" || tok == "RECURSIVE" {
                    in_extends = false;
                } else {
                    if csr::csr_find(out_mods, tok) < 0 { let _ = csr::csr_push(out_mods, tok); }
                    while i < n && (src[i] == ' ' || src[i] == '\t' || src[i] == '\r' || src[i] == '\n') { i += 1; }
                    if i < n && src[i] == ',' { i += 1; } else { in_extends = false; }
                }
                continue;
            }
            continue;
        }
        if src[i] == '\n' && in_extends {
            // Allow line wrap after comma, otherwise stop EXTENDS list on non-ident token.
        } else if src[i] != ' ' && src[i] != '\t' && src[i] != '\r' && src[i] != ',' {
            in_extends = false;
        }
        i += 1;
    }
}

// Resolve a `.cfg` file inside `dir` to its owning `.tla` spec (supports multi-`.cfg` layouts!).
fn resolve_spec_for_cfg(dir: const u8[:], cfg_nm: const u8[:], dir_tlas: const csr::CsrBytes&, out_spec: u8[>..]&) -> bool {
    out_spec.clear();
    if !ends_with(cfg_nm, ".cfg") { return false; }
    let stem = cfg_nm[..cfg_nm.len - 4];
    var cfg_full: u8[>..] = [];
    fs::join(cfg_full, dir, cfg_nm);

    // 1. Exact `<stem>.tla` sibling
    let exact_nm = str(stem, ".tla");
    if csr::csr_find(dir_tlas, exact_nm) >= 0 {
        fs::join(out_spec, dir, exact_nm);
        return true;
    }

    // 2. Explicit `\* @spec Foo.tla` directive inside `.cfg`
    var cfg_src: u8[>..] = [];
    if read_file(cfg_full, cfg_src) {
        let tag = "@spec ";
        let at = find(cfg_src, tag);
        if at >= 0 {
            var p = at + tag.len;
            while p < cfg_src.len && (cfg_src[p] == ' ' || cfg_src[p] == '\t') { p += 1; }
            let e0 = p;
            while p < cfg_src.len && cfg_src[p] != '\n' && cfg_src[p] != '\r' && cfg_src[p] != ' ' && cfg_src[p] != '\t' { p += 1; }
            if p > e0 {
                let raw_nm = cfg_src[e0..p];
                let nm_tla: u8[>..] = if ends_with(raw_nm, ".tla") { raw_nm[..] } else { str(raw_nm, ".tla") };
                var cand: u8[>..] = [];
                fs::join(cand, dir, nm_tla);
                if file_exists(cand) { out_spec.append(cand); return true; }
            }
        }
    }

    // 3. Longest `<Prefix>.tla` where `<stem>` begins with `<Prefix>_`, `<Prefix>-`, or `<Prefix>.`
    var best_idx: i64 = -1;
    var best_len: i64 = 0;
    let nt = csr::csr_len(dir_tlas);
    for ti in 0..nt {
        let tnm = csr::csr_get(dir_tlas, ti);
        if !ends_with(tnm, ".tla") { continue; }
        let tstem = tnm[..tnm.len - 4];
        if stem.len > tstem.len && starts_with(stem, tstem) {
            let sep = stem[tstem.len];
            if (sep == '_' || sep == '-' || sep == '.') && tstem.len > best_len {
                best_len = tstem.len;
                best_idx = ti;
            }
        }
    }
    if best_idx >= 0 {
        fs::join(out_spec, dir, csr::csr_get(dir_tlas, best_idx));
        return true;
    }

    // 4. Single `.tla` file in `dir` paired with multiple `.cfg` profiles (e.g. `small.cfg`, `full.cfg`)
    if nt == 1 {
        fs::join(out_spec, dir, csr::csr_get(dir_tlas, 0));
        return true;
    }
    return false;
}

fn lex_gt(a: const u8[:], b: const u8[:]) -> bool {
    let n = if a.len < b.len { a.len } else { b.len };
    for i in 0..n {
        if a[i] != b[i] { return a[i] > b[i]; }
    }
    return a.len > b.len;
}

// Recursive multi-`.cfg` discovery (iterative BFS over `root_dir`, skipping VCS/build/cache dirs).
fn discover_all_targets(root_dir: const u8[:], out: Target[>..]&) {
    out.clear();
    if root_dir.len == 0 || !is_dir(root_dir) { return; }
    var queue = csr::CsrBytes {};
    var specs_buf = csr::CsrBytes {};
    var cfgs_buf = csr::CsrBytes {};
    let _ = csr::csr_push(queue, root_dir);
    var qi: i64 = 0;
    while qi < csr::csr_len(queue) {
        let cur_dir = csr::csr_get(queue, qi);
        qi += 1;
        var raw: u8[>..] = [];
        if !list_dir(cur_dir, raw) { continue; }
        var tlas = csr::CsrBytes {};
        var cfgs = csr::CsrBytes {};
        var subdirs = csr::CsrBytes {};
        var p: i64 = 0;
        while p < raw.len {
            let s = p;
            while p < raw.len && raw[p] != '\n' { p += 1; }
            let nm = raw[s..p];
            if p < raw.len && raw[p] == '\n' { p += 1; }
            if nm.len == 0 { continue; }
            var full: u8[>..] = [];
            fs::join(full, cur_dir, nm);
            if is_dir(full) {
                if !should_skip_scan_dir(nm) { let _ = csr::csr_push(subdirs, full); }
            } else if ends_with(nm, ".tla") {
                let _ = csr::csr_push(tlas, nm);
            } else if ends_with(nm, ".cfg") {
                let _ = csr::csr_push(cfgs, nm);
            }
        }
        for ci in 0..csr::csr_len(cfgs) {
            let cnm = csr::csr_get(cfgs, ci);
            var spec_p: u8[>..] = [];
            if resolve_spec_for_cfg(cur_dir, cnm, tlas, spec_p) {
                var cfg_p: u8[>..] = [];
                fs::join(cfg_p, cur_dir, cnm);
                let _ = csr::csr_push(specs_buf, spec_p);
                let _ = csr::csr_push(cfgs_buf, cfg_p);
            }
        }
        for si in 0..csr::csr_len(subdirs) {
            let _ = csr::csr_push(queue, csr::csr_get(subdirs, si));
        }
    }
    // Deterministic lexicographic sort by `(cfg, spec)` via index permutation.
    let nt = csr::csr_len(cfgs_buf);
    var order: i64[>..] = [];
    for i in 0..nt { order.push(i); }
    for i in 1..nt {
        let cur = order[i];
        var j = i - 1;
        while j >= 0 {
            let cj = csr::csr_get(cfgs_buf, order[j]);
            let cc = csr::csr_get(cfgs_buf, cur);
            let gt = lex_gt(cj, cc) || (cj == cc && lex_gt(csr::csr_get(specs_buf, order[j]), csr::csr_get(specs_buf, cur)));
            if !gt { break; }
            order[j + 1] = order[j];
            j -= 1;
        }
        order[j + 1] = cur;
    }
    for idx in order {
        out.push(Target { spec: csr::csr_get(specs_buf, idx), cfg: csr::csr_get(cfgs_buf, idx), err: "" });
    }
}

// Directory mode (`goose tla audit specs/`): recursive multi-`.cfg` discovery.
fn resolve_dir_targets(dir: const u8[:], out: Target[>..]&) {
    discover_all_targets(dir, out);
}

// Strip leading `CONSTANT`/`CONSTANTS` + whitespace from a `.cfg` assignment line.
fn strip_cfg_const_prefix(line: const u8[:]) -> const u8[:] {
    var s: i64 = 0;
    while s < line.len && (line[s] == ' ' || line[s] == '\t') { s += 1; }
    let rest = line[s..];
    if rest.len > 9 && rest[..8] == "CONSTANT" && (rest[8] == ' ' || rest[8] == '\t') {
        var q: i64 = 9;
        while q < rest.len && (rest[q] == ' ' || rest[q] == '\t') { q += 1; }
        return rest[q..];
    }
    if rest.len > 10 && rest[..9] == "CONSTANTS" && (rest[9] == ' ' || rest[9] == '\t') {
        var q: i64 = 10;
        while q < rest.len && (rest[q] == ' ' || rest[q] == '\t') { q += 1; }
        return rest[q..];
    }
    return rest;
}

// Format a `K=V` override safely: if `cfg` assigns a quoted string to `K` (including single-line
// `CONSTANT K = "..."`) and `V` is an unquoted ident, auto-quote `V`!
fn format_override_arg(cfg_path: const u8[:], kv: const u8[:]) -> u8[] {
    let eq = find_byte(kv, '=');
    if eq <= 0 || eq + 1 >= kv.len { return kv[..]; }
    let key = kv[..eq];
    let val = kv[eq + 1..];
    let c0 = val[0];
    let already_structured = c0 == '"' || c0 == '{' || c0 == '<' || c0 == '[' || c0 == '-'
                          || (c0 >= '0' && c0 <= '9') || val == "TRUE" || val == "FALSE";
    if already_structured || cfg_path.len == 0 { return kv[..]; }
    var cfg_txt: u8[>..] = [];
    if !read_file(cfg_path, cfg_txt) { return kv[..]; }
    var p: i64 = 0;
    while p < cfg_txt.len {
        let nl_rel = find_byte(cfg_txt[p..], '\n');
        let eol = if nl_rel < 0 { cfg_txt.len } else { p + nl_rel };
        let line = strip_cfg_const_prefix(cfg_txt[p..eol]);
        if line.len > key.len && line[..key.len] == key {
            var q = key.len;
            while q < line.len && (line[q] == ' ' || line[q] == '\t') { q += 1; }
            if q < line.len && line[q] == '=' {
                q += 1;
                while q < line.len && (line[q] == ' ' || line[q] == '\t') { q += 1; }
                if q < line.len && line[q] == '"' {
                    return str(key, "=\"", val, "\"");
                }
            }
        }
        p = if eol < cfg_txt.len { eol + 1 } else { eol };
    }
    return kv[..];
}

// ---- Core Verb Implementations (Programmatic + CLI) ----

fn check(spec: const u8[:], cfg: const u8[:], opts: const CheckOpts&) -> i64, u8[] {
    let t = resolve_target(spec, cfg);
    if t.err.len > 0 { return 2, copy(t.err); }
    let tools = discover_tools(opts.tlc_bin);
    var av: (const u8[:])[>..] = [];
    var owned = csr::CsrBytes {};
    var bud_i: i64 = -1;
    if opts.adaptive && tools.tla_auto.len > 0 {
        av.push(tools.tla_auto);
        if tools.tlc.len > 0 { av.push("--tlc"); av.push(tools.tlc); }
        if tools.tla2goose.len > 0 { av.push("--tla2goose"); av.push(tools.tla2goose); }
        if tools.goose.len > 0 { av.push("--goose"); av.push(tools.goose); }
        if tools.runtime_dir.len > 0 { av.push("--tla-runtime-dir"); av.push(tools.runtime_dir); }
        if opts.gpu { av.push("--gpu"); }
        bud_i = csr::csr_push(owned, str(opts.budget_ms));
    } else if opts.gpu && tools.tla_auto.len > 0 {
        av.push(tools.tla_auto);
        av.push("--gpu");
        if tools.tlc.len > 0 { av.push("--tlc"); av.push(tools.tlc); }
        if tools.tla2goose.len > 0 { av.push("--tla2goose"); av.push(tools.tla2goose); }
        if tools.goose.len > 0 { av.push("--goose"); av.push(tools.goose); }
        if tools.runtime_dir.len > 0 { av.push("--tla-runtime-dir"); av.push(tools.runtime_dir); }
    } else {
        if tools.tlc.len == 0 { return 2, "tlc binary not found (build tools/tla/tlc.goose or set GOOSE_TLC_BIN)"; }
        av.push(tools.tlc);
    }
    var ms_i: i64 = -1;
    var fmt_i: i64 = -1;
    if opts.max_states > 0 { ms_i = csr::csr_push(owned, str(opts.max_states)); }
    if opts.format.len > 0 && opts.format != "text" { fmt_i = csr::csr_push(owned, str("--format=", opts.format)); }
    let ov_i0 = csr::csr_len(owned);
    for ov in opts.overrides { let _ = csr::csr_push(owned, format_override_arg(t.cfg, ov)); }
    let ov_i1 = csr::csr_len(owned);

    if bud_i >= 0 { av.push("--budget"); av.push(csr::csr_get(owned, bud_i)); }
    if opts.exact { av.push("--exact"); }
    if opts.int32 { av.push("--int32"); }
    if opts.por { av.push("--por"); }
    if opts.no_deadlock { av.push("--no-deadlock"); }
    if opts.check_coverage { av.push("--check-coverage"); } else if opts.coverage { av.push("--coverage"); }
    if opts.check_machine_closed { av.push("--check-machine-closed"); }
    if opts.auto_symmetry { av.push("--auto-symmetry"); }
    if opts.symmetry_mode.len > 0 { av.push("--symmetry-mode"); av.push(opts.symmetry_mode); }
    if opts.mode.len > 0 { av.push("--mode"); av.push(opts.mode); }
    if opts.unfair { av.push("--unfair"); }
    if opts.workers.len > 0 { av.push("--workers"); av.push(opts.workers); }
    if ms_i >= 0 { av.push("--max-states"); av.push(csr::csr_get(owned, ms_i)); }
    if fmt_i >= 0 { av.push(csr::csr_get(owned, fmt_i)); }
    for oi in ov_i0..ov_i1 { av.push("--override"); av.push(csr::csr_get(owned, oi)); }
    for lb in opts.libs { av.push("--lib"); av.push(lb); }
    av.push(t.spec);
    if t.cfg.len > 0 { av.push(t.cfg); }
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args(av, out, err, "", "", opts.timeout_ms);
    if rc == -2 { return 124, "timeout exceeded"; }
    if out.len == 0 && err.len > 0 { return norm_rc(rc), err[..]; }
    return norm_rc(rc), out[..];
}

fn eval_expr(spec: const u8[:], cfg: const u8[:], expr: const u8[:], state_json: const u8[:],
             stdin_jsonl: bool = false, tlc_bin: const u8[:] = "", timeout_ms: i64 = 0) -> i64, u8[] {
    let t = resolve_target(spec, cfg);
    if t.err.len > 0 { return 2, copy(t.err); }
    let tools = discover_tools(tlc_bin);
    if tools.tlc.len == 0 { return 2, "tlc binary not found"; }
    var av: (const u8[:])[>..] = [tools.tlc, "--eval-expr", expr];
    if stdin_jsonl { av.push("--stdin-jsonl"); }
    else if state_json.len > 0 { av.push("--state"); av.push(state_json); }
    av.push(t.spec);
    if t.cfg.len > 0 { av.push(t.cfg); }
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args(av, out, err, "", "", timeout_ms);
    if rc == -2 { return 124, "timeout exceeded"; }
    if out.len == 0 && err.len > 0 { return norm_rc(rc), err[..]; }
    return norm_rc(rc), out[..];
}

fn step_state(spec: const u8[:], cfg: const u8[:], state_json: const u8[:],
              tlc_bin: const u8[:] = "", timeout_ms: i64 = 0) -> i64, u8[] {
    let t = resolve_target(spec, cfg);
    if t.err.len > 0 { return 2, copy(t.err); }
    let tools = discover_tools(tlc_bin);
    if tools.tlc.len == 0 { return 2, "tlc binary not found"; }
    var av: (const u8[:])[>..] = [tools.tlc, "--step-state", state_json, t.spec];
    if t.cfg.len > 0 { av.push(t.cfg); }
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args(av, out, err, "", "", timeout_ms);
    if rc == -2 { return 124, "timeout exceeded"; }
    if out.len == 0 && err.len > 0 { return norm_rc(rc), err[..]; }
    return norm_rc(rc), out[..];
}

fn blame_inv(spec: const u8[:], cfg: const u8[:], inv: const u8[:], state_json: const u8[:],
             tlc_bin: const u8[:] = "", timeout_ms: i64 = 0) -> i64, u8[] {
    let t = resolve_target(spec, cfg);
    if t.err.len > 0 { return 2, copy(t.err); }
    let tools = discover_tools(tlc_bin);
    if tools.tlc.len == 0 { return 2, "tlc binary not found"; }
    var av: (const u8[:])[>..] = [tools.tlc, "--blame-inv", inv, "--state", state_json, t.spec];
    if t.cfg.len > 0 { av.push(t.cfg); }
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args(av, out, err, "", "", timeout_ms);
    if rc == -2 { return 124, "timeout exceeded"; }
    if out.len == 0 && err.len > 0 { return norm_rc(rc), err[..]; }
    return norm_rc(rc), out[..];
}

fn reach_pred(spec: const u8[:], cfg: const u8[:], pred: const u8[:],
              tlc_bin: const u8[:] = "", timeout_ms: i64 = 0) -> i64, u8[] {
    let t = resolve_target(spec, cfg);
    if t.err.len > 0 { return 2, copy(t.err); }
    let tools = discover_tools(tlc_bin);
    if tools.tlc.len == 0 { return 2, "tlc binary not found"; }
    var av: (const u8[:])[>..] = [tools.tlc, "--reach-pred", pred, t.spec];
    if t.cfg.len > 0 { av.push(t.cfg); }
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args(av, out, err, "", "", timeout_ms);
    if rc == -2 { return 124, "timeout exceeded"; }
    if rc == 12 && find(out, "\"tla/invariant/violated\"") >= 0 {
        return 0, out[..];
    }
    if out.len == 0 && err.len > 0 { return norm_rc(rc), err[..]; }
    return norm_rc(rc), out[..];
}

fn dump_graph(spec: const u8[:], cfg: const u8[:], fmt: const u8[:] = "dot",
              tlc_bin: const u8[:] = "", timeout_ms: i64 = 0) -> i64, u8[] {
    let t = resolve_target(spec, cfg);
    if t.err.len > 0 { return 2, copy(t.err); }
    let tools = discover_tools(tlc_bin);
    if tools.tlc.len == 0 { return 2, "tlc binary not found"; }
    var av: (const u8[:])[>..] = [tools.tlc, "--dump-graph", fmt, t.spec];
    if t.cfg.len > 0 { av.push(t.cfg); }
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args(av, out, err, "", "", timeout_ms);
    if rc == -2 { return 124, "timeout exceeded"; }
    if out.len == 0 && err.len > 0 { return norm_rc(rc), err[..]; }
    return norm_rc(rc), out[..];
}

fn trace_validate_opts(spec: const u8[:], cfg: const u8[:], trace_path: const u8[:],
                       max_stutter: i64, fmt: const u8[:],
                       tlc_bin: const u8[:], timeout_ms: i64,
                       libs: const (u8[])[:], int32: bool,
                       trace_coverage: bool = false, no_cache: bool = false) -> i64, u8[] {
    let t = resolve_target(spec, cfg);
    if t.err.len > 0 { return 2, copy(t.err); }
    let tools = discover_tools(tlc_bin);
    // Stage 50A-1 (`B7`): route trace validation through CAS-cached Tier-2 `tla-auto` when available (fallback to `tlc`).
    let use_auto = tools.tla_auto.len > 0 && tlc_bin.len == 0 && !trace_coverage;
    let bin: const u8[:] = if use_auto { tools.tla_auto } else { tools.tlc };
    if bin.len == 0 { return 2, "tlc binary not found"; }
    // Stage 50A-2: `tla_trace1` content-addressed CAS (`<2 ms` warm; NEVER uses small-cfg `tla_sts1` as negative oracle!).
    // Hashes spec, cfg (fail-closed if unreadable), trace, sibling/lib `.tla` closure, AND `bin` identity (size+mtime)!
    var cas_path: u8[>..] = [];
    var spec_raw: u8[>..] = [];
    var cfg_raw: u8[>..] = [];
    var tr_raw: u8[>..] = [];
    let cfg_ok = t.cfg.len == 0 || read_file(t.cfg, cfg_raw);
    let can_cache = !no_cache && cfg_ok && read_file(t.spec, spec_raw) && read_file(trace_path, tr_raw);
    if can_cache {
        var kbuf: u8[>..] = [];
        let binfo, _ = stat(bin);
        format(kbuf, "tla_trace1:v2|", max_stutter, "|", if trace_coverage { 1 } else { 0 }, "|",
               if int32 { 1 } else { 0 }, "|", fmt, "|", binfo.size, "|", binfo.mtime_ns, "|",
               spec_raw.len, "|", cfg_raw.len, "|", tr_raw.len, "\n");
        kbuf.append(spec_raw[..]); kbuf.push(0);
        kbuf.append(cfg_raw[..]);  kbuf.push(0);
        kbuf.append(tr_raw[..]);   kbuf.push(0);
        // Hash any sibling/lib `.tla` modules (order-independent XOR+sum accumulator so `list_dir` order never causes CAS misses!).
        let sdir0 = fs::dir(t.spec);
        let sdir: const u8[:] = if sdir0.len > 0 { sdir0 } else { "." };
        var scan_dirs: u8[][>..] = [];
        { var sd0: u8[>..] = []; sd0.append(sdir); scan_dirs.push(sd0[..]); }
        for lb in libs { if lb.len > 0 { var sd1: u8[>..] = []; sd1.append(lb[..]); scan_dirs.push(sd1[..]); } }
        var extra_raw: u8[>..] = [];
        var ents_buf: u8[>..] = [];
        var dep_xor: u64 = 0;
        var dep_sum: u64 = 0;
        var dep_cnt: i64 = 0;
        for d in scan_dirs {
            ents_buf.clear();
            if list_dir(d[..], ents_buf) {
                var ep: i64 = 0;
                while ep < ents_buf.len {
                    let nl = find_byte(ents_buf[ep..], '\n');
                    let ee = if nl < 0 { ents_buf.len } else { ep + nl };
                    let e = trim_crlf(ents_buf[ep..ee]);
                    ep = if nl < 0 { ents_buf.len } else { ee + 1 };
                    if ends_with(e, ".tla") {
                        var fp: u8[>..] = [];
                        fs::join(fp, d[..], e);
                        if fp[..] == t.spec { continue; }
                        extra_raw.clear();
                        if read_file(fp[..], extra_raw) {
                            let dg = blake3::hash(extra_raw[..]);
                            let h0: u64 = dg[0] | ((dg[1] as u64) << 8) | ((dg[2] as u64) << 16) | ((dg[3] as u64) << 24)
                                        | ((dg[4] as u64) << 32) | ((dg[5] as u64) << 40) | ((dg[6] as u64) << 48) | ((dg[7] as u64) << 56);
                            dep_xor ^= h0;
                            dep_sum = dep_sum + h0;
                            dep_cnt += 1;
                        }
                    }
                }
            }
        }
        format(kbuf, "deps:", dep_cnt, ":", dep_xor, ":", dep_sum);
        var kh: u8[>..] = [];
        cas::key_hex("tla_trace1", kbuf[..], kh);
        var hit: u8[>..] = [];
        if cas::get(kh[..], "res", hit) && hit.len >= 2 {
            let nl = find_byte(hit[..], '\n');
            if nl > 0 {
                let c_rc, ok_rc = parse_int(hit[..nl]);
                if ok_rc { var res_h: u8[>..] = []; res_h.append(hit[nl + 1..]); return c_rc, res_h[..]; }
            }
        }
        cas_path.append(kh[..]);
    }
    let st_s = str(max_stutter);
    let fmt_s = str("--format=", fmt);
    var av: (const u8[:])[>..] = [bin, "--trace", trace_path, "--trace-max-stutter", st_s];
    if trace_coverage { av.push("--trace-coverage"); }
    if fmt.len > 0 && fmt != "text" { av.push(fmt_s); }
    if int32 { av.push("--int32"); }
    for lb in libs {
        if lb.len > 0 { av.push("--lib"); av.push(lb[..]); }
    }
    av.push(t.spec);
    if t.cfg.len > 0 { av.push(t.cfg); }
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args(av, out, err, "", "", timeout_ms);
    if rc == -2 { return 124, "timeout exceeded"; }
    let nrc = norm_rc(rc);
    let payload: const u8[:] = if out.len == 0 && err.len > 0 { err[..] } else { out[..] };
    if can_cache && cas_path.len > 0 && (nrc == 0 || nrc == 1) {
        var enc: u8[>..] = [];
        format(enc, nrc, "\n", payload);
        let _ = cas::put(cas_path[..], "res", enc[..]);
    }
    var res_p: u8[>..] = [];
    res_p.append(payload);
    return nrc, res_p[..];
}

fn trace_validate(spec: const u8[:], cfg: const u8[:], trace_path: const u8[:],
                  max_stutter: i64 = 2, format: const u8[:] = "text",
                  tlc_bin: const u8[:] = "", timeout_ms: i64 = 0,
                  trace_coverage: bool = false) -> i64, u8[] {
    let no_libs: u8[][>..] = [];
    return trace_validate_opts(spec, cfg, trace_path, max_stutter, format, tlc_bin, timeout_ms, no_libs[..], false, trace_coverage, false);
}

fn lift_spec(spec: const u8[:], cfg: const u8[:], out_path: const u8[:] = "",
             tlc_bin: const u8[:] = "", timeout_ms: i64 = 0) -> i64, u8[] {
    let t = resolve_target(spec, cfg);
    if t.err.len > 0 { return 2, copy(t.err); }
    let tools = discover_tools(tlc_bin);
    if tools.tla2goose.len == 0 { return 2, "tla2goose binary not found"; }
    var av: (const u8[:])[>..] = [tools.tla2goose, "--lift", t.spec];
    if t.cfg.len > 0 { av.push(t.cfg); }
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args(av, out, err, "", "", timeout_ms);
    if rc == -2 { return 124, "timeout exceeded"; }
    if rc == 0 && out_path.len > 0 {
        if !write_file(out_path, out) { return 2, str("failed writing lifted spec: ", out_path); }
    }
    if out.len == 0 && err.len > 0 { return norm_rc(rc), err[..]; }
    return norm_rc(rc), out[..];
}

fn prove_spec_libs(spec: const u8[:], cfg: const u8[:], k: i64, bmc: i64, rlimit: i64,
                   format: const u8[:], tlc_bin: const u8[:], timeout_ms: i64,
                   libs: const (const u8[:])[:]) -> i64, u8[] {
    let t = resolve_target(spec, cfg);
    if t.err.len > 0 { return 2, copy(t.err); }
    let tools = discover_tools(tlc_bin);
    if tools.tla2goose.len == 0 || tools.goose.len == 0 { return 2, "tla2goose or goose binary not found"; }
    var smt: u8[>..] = [];
    var err1: u8[>..] = [];
    var av1: (const u8[:])[>..] = [tools.tla2goose, "--prove", t.spec];
    if t.cfg.len > 0 { av1.push(t.cfg); }
    for lb in libs { if lb.len > 0 { av1.push(lb); } }
    let rc1 = proc::run_args(av1, smt, err1, "", "", timeout_ms);
    if rc1 == -2 { return 124, "timeout exceeded"; }
    if rc1 != 0 || smt.len == 0 {
        return 2, if err1.len > 0 { err1[..] } else { "spec outside decidable Z3 --prove subset" };
    }
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var smt_path: u8[>..] = [];
    fs::join(smt_path, td, str("gfork_tla_prove_", clock_ns(), ".smt2"));
    let _ = write_file(smt_path, smt);
    defer { let _ = delete_file(smt_path); }
    let ks = str(k);
    let bs = str(bmc);
    let rs = str(rlimit);
    let fs_arg = str("--format=", format);
    var av2: (const u8[:])[>..] = [tools.goose, "--tla-prove", smt_path, "--k", ks, "--bmc", bs, "--rlimit", rs];
    if format.len > 0 && format != "text" { av2.push(fs_arg); }
    var out2: u8[>..] = [];
    var err2: u8[>..] = [];
    let rc2 = proc::run_args(av2, out2, err2, "", "", timeout_ms);
    if rc2 == -2 { return 124, "timeout exceeded"; }
    if out2.len == 0 && err2.len > 0 { return norm_rc(rc2), err2[..]; }
    return norm_rc(rc2), out2[..];
}

fn prove_spec(spec: const u8[:], cfg: const u8[:], k: i64 = 4, bmc: i64 = 16, rlimit: i64 = 2000000,
              format: const u8[:] = "text", tlc_bin: const u8[:] = "", timeout_ms: i64 = 0) -> i64, u8[] {
    let no_libs: (const u8[:])[>..] = [];
    return prove_spec_libs(spec, cfg, k, bmc, rlimit, format, tlc_bin, timeout_ms, no_libs[..]);
}

// `53C-TLA-FIX-TURBO`: Expose Z3 Spacer CHC proof mode (`goose tla prove --chc`)!
fn prove_chc_spec(spec: const u8[:], cfg: const u8[:], rlimit: i64 = 2000000,
                  tlc_bin: const u8[:] = "", timeout_ms: i64 = 0) -> i64, u8[] {
    let t = resolve_target(spec, cfg);
    if t.err.len > 0 { return 2, copy(t.err); }
    let tools = discover_tools(tlc_bin);
    if tools.tla2goose.len == 0 || tools.goose.len == 0 { return 2, "tla2goose or goose binary not found"; }
    var smt: u8[>..] = [];
    var err1: u8[>..] = [];
    var av1: (const u8[:])[>..] = [tools.tla2goose, "--chc", t.spec];
    if t.cfg.len > 0 { av1.push(t.cfg); }
    let rc1 = proc::run_args(av1, smt, err1, "", "", timeout_ms);
    if rc1 != 0 { return norm_rc(rc1), if err1.len > 0 { err1[..] } else { smt[..] }; }
    var tmp_dir: u8[>..] = [];
    if !fs::make_temp_dir("gfork_tla_chc", tmp_dir) { return 2, "failed creating temp dir for CHC"; }
    defer { let _ = fs::remove_tree(tmp_dir[..]); }
    let smt_path = fs::join(tmp_dir[..], "chc.smt2");
    if !write_file(smt_path[..], smt[..]) { return 2, "failed writing chc.smt2"; }
    let rs = str(rlimit);
    var av2: (const u8[:])[>..] = [tools.goose, "--tla-spacer", smt_path[..], "--rlimit", rs[..]];
    var out2: u8[>..] = [];
    var err2: u8[>..] = [];
    let rc2 = proc::run_args(av2, out2, err2, "", "", timeout_ms);
    if rc2 == -2 { return 124, "timeout exceeded"; }
    if out2.len == 0 && err2.len > 0 { return norm_rc(rc2), err2[..]; }
    return norm_rc(rc2), out2[..];
}

// Stage 50A-2 (`CP-175b`): 3-stage `infer-types` (Pass 1+2 HM+Row+Domain -> Pass 3 Z3 1-induction `PROVED_INDUCTIVE` vs `REACHABLE_IN_CFG`).
fn infer_types_spec(spec: const u8[:], cfg: const u8[:], emit_typeok: bool = false,
                    emit_apalache: bool = false, fmt: const u8[:] = "json",
                    tlc_bin: const u8[:] = "", timeout_ms: i64 = 0) -> i64, u8[] {
    let t = resolve_target(spec, cfg);
    if t.err.len > 0 { return 2, copy(t.err); }
    let tools = discover_tools(tlc_bin);
    if tools.tlc.len == 0 { return 2, "tlc binary not found"; }
    var tok_out: u8[>..] = [];
    var tok_err: u8[>..] = [];
    var av1: (const u8[:])[>..] = [tools.tlc, "--emit-typeok", t.spec];
    if t.cfg.len > 0 { av1.push(t.cfg); }
    let rc1 = proc::run_args(av1, tok_out, tok_err, "", "", timeout_ms);
    if rc1 != 0 { return norm_rc(rc1), if tok_err.len > 0 { tok_err[..] } else { tok_out[..] }; }

    // Pass 3: check Z3 1-induction (`k=1`) of inferred `TypeOK_Inferred`!
    var status: u8[>..] = [];
    status.append("INFERRED_STATIC");
    var raw_spec: u8[>..] = [];
    if read_file(t.spec, raw_spec) && raw_spec.len > 0 && tok_out.len > 0 {
        // Scan for the LAST module-closing `====` line (not an earlier comment containing `====`).
        var eq4: i64 = -1;
        var sp: i64 = 0;
        while sp < raw_spec.len {
            let nl = find_byte(raw_spec[sp..], '\n');
            let se = if nl < 0 { raw_spec.len } else { sp + nl };
            let sln = trim(raw_spec[sp..se]);
            if starts_with(sln, "====") { eq4 = sp; }
            sp = if nl < 0 { raw_spec.len } else { se + 1 };
        }
        if eq4 > 0 {
            var td: u8[>..] = [];
            let _ = temp_dir(td);
            let stamp = clock_ns();
            var p_tla: u8[>..] = [];
            var p_cfg: u8[>..] = [];
            fs::join(p_tla, td, str("gfork_typeok_", pid(), "_", stamp, ".tla"));
            fs::join(p_cfg, td, str("gfork_typeok_", pid(), "_", stamp, ".cfg"));
            defer { let _ = delete_file(p_tla); let _ = delete_file(p_cfg); }
            var mod_buf: u8[>..] = [];
            mod_buf.append(raw_spec[..eq4]);
            mod_buf.append("\nTypeOK_Inferred ==\n");
            let nl1 = find_byte(tok_out, '\n');
            if nl1 >= 0 && nl1 + 1 < tok_out.len { mod_buf.append(tok_out[nl1 + 1..]); }
            mod_buf.append("\n");
            mod_buf.append(raw_spec[eq4..]);
            var cfg_buf: u8[>..] = [];
            if t.cfg.len > 0 { let _ = read_file(t.cfg, cfg_buf); }
            if cfg_buf.len == 0 { cfg_buf.append("INIT Init\nNEXT Next\n"); }
            // Strip INVARIANT/PROPERTY/PROPERTIES sections including multi-line continuation entries.
            var clean_cfg: u8[>..] = [];
            var cp: i64 = 0;
            var skipping_oracle = false;
            while cp < cfg_buf.len {
                let nl = find_byte(cfg_buf[cp..], '\n');
                let ce = if nl < 0 { cfg_buf.len } else { cp + nl };
                let ln = trim(trim_crlf(cfg_buf[cp..ce]));
                cp = if ce < cfg_buf.len { ce + 1 } else { ce };
                if ln.len == 0 || starts_with(ln, "\\*") { continue; }
                if starts_with(ln, "INVARIANT") || starts_with(ln, "PROPERTY") || starts_with(ln, "PROPERTIES") {
                    skipping_oracle = true; continue;
                }
                if starts_with(ln, "SPECIFICATION") || starts_with(ln, "INIT") || starts_with(ln, "NEXT")
                    || starts_with(ln, "CONSTANT") || starts_with(ln, "CONSTRAINT") || starts_with(ln, "ACTION_CONSTRAINT")
                    || starts_with(ln, "CHECK_DEADLOCK") || starts_with(ln, "SYMMETRY") || starts_with(ln, "VIEW") || starts_with(ln, "ALIAS") {
                    skipping_oracle = false;
                }
                if skipping_oracle { continue; }
                clean_cfg.append(ln); clean_cfg.push('\n');
            }
            clean_cfg.append("INVARIANT TypeOK_Inferred\n");
            if write_file(p_tla, mod_buf) && write_file(p_cfg, clean_cfg) {
                let prc, pout = prove_spec(p_tla, p_cfg, 1, 0, 1000000, "json", tlc_bin, if timeout_ms > 0 { timeout_ms } else { 15000 });
                var z3_pass = false;
                if prc == 0 && pout.len > 0 && pout[0] == '{' {
                    var pr = json::reader(pout[..]);
                    var psb: u8[>..] = [];
                    var verd_ok = false;
                    var unb_ok = false;
                    json::each_member(pr) { pk =>
                        if pk == "verdict" { psb.clear(); verd_ok = json::read_string(pr, psb) == "PASS"; }
                        else if pk == "z3_unbounded" { unb_ok = json::read_bool(pr); }
                        else { json::skip(pr); }
                    };
                    z3_pass = verd_ok && unb_ok;
                }
                if z3_pass {
                    status.clear(); status.append("PROVED_INDUCTIVE");
                } else {
                    var b_out: u8[>..] = [];
                    var b_err: u8[>..] = [];
                    var bav: (const u8[:])[>..] = [tools.tlc, "--exact", "--max-states", "50000", "--format=json", p_tla, p_cfg];
                    let brc = proc::run_args(bav, b_out, b_err, "", "", if timeout_ms > 0 { timeout_ms } else { 10000 });
                    if brc == 0 { status.clear(); status.append("REACHABLE_IN_CFG"); }
                }
            }
        }
    }

    if emit_typeok {
        var res: u8[>..] = [];
        format(res, "\\* Status: ", status, "\n", tok_out);
        return 0, res[..];
    }
    if emit_apalache {
        var aout: u8[>..] = [];
        var aerr: u8[>..] = [];
        var av2: (const u8[:])[>..] = [tools.tlc, "--emit-apalache-types", t.spec];
        if t.cfg.len > 0 { av2.push(t.cfg); }
        let rc2 = proc::run_args(av2, aout, aerr, "", "", timeout_ms);
        if rc2 != 0 { return norm_rc(rc2), if aerr.len > 0 { aerr[..] } else { aout[..] }; }
        var res: u8[>..] = [];
        format(res, "\\* Status: ", status, "\n", aout);
        return 0, res[..];
    }
    var jout: u8[>..] = [];
    var jerr: u8[>..] = [];
    var av3: (const u8[:])[>..] = [tools.tlc, "--infer-types", t.spec];
    if t.cfg.len > 0 { av3.push(t.cfg); }
    let rc3 = proc::run_args(av3, jout, jerr, "", "", timeout_ms);
    if rc3 != 0 { return norm_rc(rc3), if jerr.len > 0 { jerr[..] } else { jout[..] }; }
    let idx = find(jout, "INFERRED_STATIC");
    if idx >= 0 {
        var patched: u8[>..] = [];
        patched.append(jout[..idx]);
        patched.append(status);
        patched.append(jout[idx + 15..]);
        return 0, patched[..];
    }
    return 0, jout[..];
}

// Side-by-side Java TLC (`tla2tools.jar`) vs Gfork exact distinct-state parity checker.
fn diff_tlc(spec: const u8[:], cfg: const u8[:], jar_path: const u8[:] = "",
            tlc_bin: const u8[:] = "", timeout_ms: i64 = 0) -> i64, u8[] {
    let t = resolve_target(spec, cfg);
    if t.err.len > 0 { return 2, copy(t.err); }
    var jar: u8[>..] = [];
    if jar_path.len > 0 { jar.append(jar_path); }
    else { let _ = env("TLA2TOOLS_JAR", jar); }
    if jar.len == 0 || !file_exists(jar) {
        return 2, "TLA2TOOLS_JAR not set or jar not found; pass --jar /path/to/tla2tools.jar";
    }
    var opts = CheckOpts { exact: true, timeout_ms: timeout_ms };
    opts.format.clear(); opts.format.append("json");
    opts.tlc_bin.append(tlc_bin);
    let grc, gout = check(t.spec, t.cfg, opts);
    if grc == 124 { return 124, "timeout exceeded in gfork tlc"; }
    var g_states: i64 = -1;
    var r = json::reader(gout);
    json::each_member(r) { key =>
        if key == "states_distinct" { g_states = json::read_int(r); }
        else { json::skip(r); }
    };
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var meta: u8[>..] = [];
    fs::join(meta, td, str("gfork_diff_tlc_", clock_ns()));
    defer { let _ = fs::remove_tree(meta); }
    var jout: u8[>..] = [];
    var jerr: u8[>..] = [];
    var jav: (const u8[:])[>..] = ["java", "-cp", jar, "tlc2.TLC", "-workers", "auto", "-metadir", meta];
    if t.cfg.len > 0 { jav.push("-config"); jav.push(t.cfg); }
    jav.push(t.spec);
    let jrc = proc::run_args(jav, jout, jerr, "", "", timeout_ms);
    if jrc == -2 { return 124, "timeout exceeded in java TLC"; }
    if jrc == -1 { return 2, "java executable not found on PATH"; }
    // Scan for the LAST occurrence of ` distinct states found` (ignores intermediate progress lines).
    var j_states: i64 = -1;
    let needle = " distinct states found";
    var search_from: i64 = 0;
    var last_pos: i64 = -1;
    while search_from < jout.len {
        let rel = find(jout[search_from..], needle);
        if rel < 0 { break; }
        last_pos = search_from + rel;
        search_from = last_pos + needle.len;
    }
    if last_pos > 0 {
        var s = last_pos - 1;
        while s >= 0 && jout[s] >= '0' && jout[s] <= '9' { s -= 1; }
        let parsed, ok = parse_int(jout[s + 1..last_pos]);
        if ok { j_states = parsed; }
    }
    let g_ok = grc == 0;
    let j_ok = jrc == 0;
    let match_ok = (g_ok == j_ok) && (!g_ok || (g_states >= 0 && j_states >= 0 && g_states == j_states));
    var msg: u8[>..] = [];
    format(msg, "{\"match\":", if match_ok { "true" } else { "false" },
           ",\"gfork_rc\":", grc, ",\"gfork_states\":", g_states,
           ",\"tlc_rc\":", jrc, ",\"tlc_states\":", j_states, "}");
    return if match_ok { 0 } else { 1 }, msg[..];
}

// Parameter matrix sweep (`--matrix N=2,3,4` -> Cartesian product across axes; respects `{...}`/`<<...>>`).
fn sweep_matrix(spec: const u8[:], cfg: const u8[:], matrix_specs: (const u8[:])[:],
                tlc_bin: const u8[:] = "", timeout_ms: i64 = 0) -> i64, u8[] {
    let t = resolve_target(spec, cfg);
    if t.err.len > 0 { return 2, copy(t.err); }
    var combos = csr::CsrBytes {};
    let _ = csr::csr_push(combos, "");
    for ms in matrix_specs {
        let eq = find_byte(ms, '=');
        if eq <= 0 || eq + 1 >= ms.len { return 2, str("invalid --matrix spec (expected K=v1,v2): ", ms); }
        let key = ms[..eq];
        let vals_s = ms[eq + 1..];
        var vals = csr::CsrBytes {};
        split_tla_csv(vals_s, vals);
        if csr::csr_len(vals) == 0 { return 2, str("empty value list in --matrix spec: ", ms); }
        var next_c = csr::CsrBytes {};
        for vi in 0..csr::csr_len(vals) {
            let ov = str(key, "=", csr::csr_get(vals, vi));
            for ci in 0..csr::csr_len(combos) {
                let prev = csr::csr_get(combos, ci);
                var comb: u8[>..] = [];
                if prev.len > 0 { comb.append(prev); comb.push('\n'); }
                comb.append(ov);
                let _ = csr::csr_push(next_c, comb);
            }
        }
        csr::csr_clear(combos);
        for ci in 0..csr::csr_len(next_c) { let _ = csr::csr_push(combos, csr::csr_get(next_c, ci)); }
    }
    var out_j: u8[>..] = [];
    out_j.append("{\"runs\":[");
    var any_fail = false;
    for ci in 0..csr::csr_len(combos) {
        if ci > 0 { out_j.push(','); }
        let cstr = csr::csr_get(combos, ci);
        var opts = CheckOpts { exact: true, timeout_ms: timeout_ms };
        opts.format.clear(); opts.format.append("json");
        opts.tlc_bin.append(tlc_bin);
        var p: i64 = 0;
        while p < cstr.len {
            let nl = find_byte(cstr[p..], '\n');
            let e = if nl < 0 { cstr.len } else { p + nl };
            if e > p { opts.overrides.push(cstr[p..e]); }
            p = if e < cstr.len { e + 1 } else { e };
        }
        let rc, raw = check(t.spec, t.cfg, opts);
        var states: i64 = -1;
        var depth: i64 = -1;
        var r = json::reader(raw);
        json::each_member(r) { key =>
            if key == "states_distinct" { states = json::read_int(r); }
            else if key == "depth" { depth = json::read_int(r); }
            else { json::skip(r); }
        };
        if rc != 0 { any_fail = true; }
        out_j.append("{\"overrides\":[");
        var first = true;
        for ov in opts.overrides {
            if !first { out_j.push(','); }
            first = false;
            json_esc_into(out_j, ov);
        }
        format(out_j, "],\"rc\":", rc, ",\"states_distinct\":", states, ",\"depth\":", depth, "}");
    }
    format(out_j, "],\"ok\":", if any_fail { "false" } else { "true" }, "}");
    return if any_fail { 12 } else { 0 }, out_j[..];
}

// Standalone JSONL history checker (`goose tla trace --check-history elle|linearize <log.jsonl>`).
struct RegOp { kind: i64, val: i64, expected: i64 }

pure fn reg_step(s: i64, op: RegOp) -> linearize::StepRes<i64, i64> {
    if op.kind == 0 { return linearize::StepRes<i64, i64> { next: s, res: s, ok: true }; }
    if op.kind == 1 { return linearize::StepRes<i64, i64> { next: op.val, res: 0, ok: true }; }
    if s == op.expected { return linearize::StepRes<i64, i64> { next: op.val, res: 1, ok: true }; }
    return linearize::StepRes<i64, i64> { next: s, res: 0, ok: true };
}
pure fn reg_eq(a: i64, b: i64) -> bool = a == b;
pure fn reg_hash(s: i64) -> u64 = (s as! u64) * 11400714819323198485;

fn check_history_jsonl(trace_path: const u8[:], mode: const u8[:]) -> i64, u8[] {
    if mode != "elle" && mode != "linearize" {
        return 2, str("unknown --check-history mode '", mode, "' (expected 'elle' or 'linearize')");
    }
    var content: u8[>..] = [];
    if !read_file(trace_path, content) {
        return 2, str("cannot read history file: ", trace_path);
    }
    if mode == "linearize" {
        var h = linearize::History<RegOp, i64> {};
        var p: i64 = 0;
        var line_no: i64 = 0;
        var sbuf: u8[>..] = [];
        while p < content.len {
            line_no += 1;
            let nl = find_byte(content[p..], '\n');
            let e = if nl < 0 { content.len } else { p + nl };
            let line = content[p..e];
            p = if e < content.len { e + 1 } else { e };
            var r = json::reader(line);
            let pk = json::peek(r);
            if pk == 0 { continue; }
            if pk != '{' { return 2, str("history line ", line_no, ": expected JSON object"); }
            var client: i64 = 0;
            var call_t: i64 = 0;
            var ret_t: i64 = 0;
            var kind: i64 = -1;
            var val: i64 = 0;
            var expected: i64 = 0;
            var res: i64 = 0;
            var indet = false;
            var bad_op = false;
            json::each_member(r) { k =>
                if k == "client" { client = json::read_int(r); }
                else if k == "call_t" { call_t = json::read_int(r); }
                else if k == "ret_t" { ret_t = json::read_int(r); }
                else if k == "val" { val = json::read_int(r); }
                else if k == "expected" { expected = json::read_int(r); }
                else if k == "res" { res = json::read_int(r); }
                else if k == "indeterminate" { indet = json::read_bool(r); }
                else if k == "op" {
                    sbuf.clear();
                    let os = json::read_string(r, sbuf);
                    if os == "read" || os == "r" { kind = 0; }
                    else if os == "write" || os == "w" { kind = 1; }
                    else if os == "cas" { kind = 2; }
                    else { bad_op = true; }
                } else { json::skip(r); }
            };
            if !json::finish(r) { return 2, str("history line ", line_no, ": invalid JSON: ", json::message(r)); }
            if bad_op || kind < 0 { return 2, str("history line ", line_no, ": missing or unknown op (expected read|write|cas)"); }
            if !indet && ret_t < call_t { return 2, str("history line ", line_no, ": ret_t < call_t"); }
            if indet {
                linearize::record_indeterminate(h, client, call_t, RegOp { kind: kind, val: val, expected: expected }, res);
            } else {
                linearize::record(h, client, call_t, ret_t, RegOp { kind: kind, val: val, expected: expected }, res);
            }
        }
        var order: i64[>..] = [];
        let rep = linearize::check(h, 0, order, reg_step, reg_eq, reg_hash);
        var j: u8[>..] = [];
        format(j, "{\"mode\":\"linearize\",\"linearizable\":", if rep.linearizable { "true" } else { "false" },
               ",\"ops\":", h.events.len, ",\"states_seen\":", rep.states_seen,
               ",\"budget_hit\":", if rep.budget_hit { "true" } else { "false" }, "}");
        return if rep.linearizable { 0 } else { 12 }, j[..];
    }

    var eh = elle::ElleHistory {};
    var p: i64 = 0;
    var line_no: i64 = 0;
    var sbuf: u8[>..] = [];
    while p < content.len {
        line_no += 1;
        let nl = find_byte(content[p..], '\n');
        let e = if nl < 0 { content.len } else { p + nl };
        let line = content[p..e];
        p = if e < content.len { e + 1 } else { e };
        var r = json::reader(line);
        let pk = json::peek(r);
        if pk == 0 { continue; }
        if pk != '{' { return 2, str("history line ", line_no, ": expected JSON object"); }
        var session: i64 = 0;
        var start_t: i64 = 0;
        var end_t: i64 = 0;
        var st = elle::TxStatus.Committed;
        var bad_field = false;
        var op_kinds: i64[>..] = [];
        var op_keys: i64[>..] = [];
        var op_vals: i64[>..] = [];
        var op_loff: i64[>..] = [];
        var op_llen: i64[>..] = [];
        var lvals: i64[>..] = [];
        json::each_member(r) { k =>
            if k == "session" { session = json::read_int(r); }
            else if k == "start_t" { start_t = json::read_int(r); }
            else if k == "end_t" { end_t = json::read_int(r); }
            else if k == "status" {
                sbuf.clear();
                let ss = json::read_string(r, sbuf);
                if ss == "ok" || ss == "committed" { st = elle::TxStatus.Committed; }
                else if ss == "abort" || ss == "aborted" { st = elle::TxStatus.Aborted; }
                else if ss == "indet" || ss == "indeterminate" { st = elle::TxStatus.Indeterminate; }
                else { bad_field = true; }
            } else if k == "ops" {
                json::each_element(r) {
                    var okind: i64 = -1;
                    var okey: i64 = 0;
                    var oval: i64 = 0;
                    let lo = lvals.len;
                    json::each_member(r) { ok =>
                        if ok == "op" {
                            sbuf.clear();
                            let os = json::read_string(r, sbuf);
                            if os == "r" || os == "read" { okind = 0; }
                            else if os == "w" || os == "write" { okind = 1; }
                            else if os == "append" { okind = 2; }
                            else if os == "rlist" { okind = 3; }
                            else if os == "pred" { okind = 4; }
                            else { bad_field = true; }
                        } else if ok == "key" { okey = json::read_int(r); }
                        else if ok == "val" { oval = json::read_int(r); }
                        else if ok == "vals" {
                            json::each_element(r) { lvals.push(json::read_int(r)); };
                        } else { json::skip(r); }
                    };
                    if okind < 0 { bad_field = true; }
                    op_kinds.push(okind);
                    op_keys.push(okey);
                    op_vals.push(oval);
                    op_loff.push(lo);
                    op_llen.push(lvals.len - lo);
                };
            } else { json::skip(r); }
        };
        if !json::finish(r) { return 2, str("history line ", line_no, ": invalid JSON: ", json::message(r)); }
        if bad_field { return 2, str("history line ", line_no, ": unknown status or op kind"); }
        if end_t < start_t { end_t = start_t; }
        let ti = elle::tx_begin(eh, session, start_t, end_t, st);
        for i in 0..op_kinds.len {
            let k = op_kinds[i];
            if k == 0 { elle::tx_read_reg(eh, ti, op_keys[i], op_vals[i]); }
            else if k == 1 { elle::tx_write_reg(eh, ti, op_keys[i], op_vals[i]); }
            else if k == 2 { elle::tx_append(eh, ti, op_keys[i], op_vals[i]); }
            else if k == 3 { elle::tx_read_list(eh, ti, op_keys[i], lvals[op_loff[i]..op_loff[i] + op_llen[i]]); }
            else { elle::tx_pred_read(eh, ti, op_keys[i], lvals[op_loff[i]..op_loff[i] + op_llen[i]]); }
        }
    }
    var rep = elle::ElleReport {};
    elle::check(eh, rep);
    var j: u8[>..] = [];
    format(j, "{\"mode\":\"elle\",\"ok\":", if rep.ok { "true" } else { "false" },
           ",\"anomalies\":", rep.anomalies, ",\"n_txs\":", rep.n_txs, ",\"n_edges\":", rep.n_edges, ",\"detail\":");
    json_esc_into(j, rep.detail);
    j.push('}');
    return if rep.ok { 0 } else { 12 }, j[..];
}

// Shared validated `--mutant-batch` JSONL parser (checks `json::finish` on every line before accepting!).
fn parse_mutant_batch_jsonl(buf: const u8[:], out_ids: i64[>..]&, out_rcs: i64[>..]&) {
    out_ids.clear();
    out_rcs.clear();
    var pos: i64 = 0;
    while pos < buf.len {
        let ls = pos;
        while pos < buf.len && buf[pos] != '\n' { pos += 1; }
        var le = pos;
        if pos < buf.len { pos += 1; }
        while le > ls && (buf[le - 1] == '\r' || buf[le - 1] == ' ') { le -= 1; }
        if le > ls && buf[ls] == '{' {
            var r = json::reader(buf[ls..le]);
            var mid: i64 = -1;
            var mrc: i64 = -1;
            json::each_member(r) { k =>
                if k == "id" { mid = json::read_int(r); }
                else if k == "rc" { mrc = json::read_int(r); }
                else { json::skip(r); }
            };
            if json::finish(r) && mid >= 0 && mrc >= 0 {
                out_ids.push(mid);
                out_rcs.push(mrc);
            }
        }
    }
}
