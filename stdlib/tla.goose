// Thin verbatim `.tla` / `.cfg` `#check #run tla::check_*` interop & `tla::emit_skeleton` (`stdlib/tla.goose`).
// Legacy toy `#check #tla"""` DSL removed in Stage 44A (`CP-149`); use verbatim TLA+ (`tla::check_file` /
// `tla::check_inline`) or `#sm::machine` instead.

import std;
import comptime;
import os;
import fs;
import proc;

namespace tla;

// ---- Thin verbatim `.tla` / `.cfg` `#check #run tla::check(...)` interop (Phase 31C) ----
// Runs `tlc` (resolved via `GOOSE_TLC_BIN` or `goose run tools/tla/tlc.goose`) with `--exact --format=json`,
// reports `check_error` on any invariant/liveness/deadlock failure, and optionally emits an inline LSP badge.
struct ConstBind {
    name: const u8[:],
    val:  const u8[:],
}

pure fn bind_const(name: const u8[:], val: const u8[:]) -> ConstBind = ConstBind { name, val }

fn resolve_tlc_cmd(tlc_bin: u8[>..]&, goose_bin: u8[>..]&) -> bool {
    tlc_bin.clear();
    goose_bin.clear();
    if env("GOOSE_TLC_BIN", tlc_bin) && tlc_bin.len > 0 && file_exists(tlc_bin[..]) {
        return true;
    }
    if env("GOOSE_BIN", goose_bin) && goose_bin.len > 0 { return false; }
    if TARGET_OS == "windows" && file_exists("build_win/goose.exe") {
        goose_bin.append("build_win/goose.exe");
        return false;
    }
    if file_exists("build/goose") {
        goose_bin.append("build/goose");
        return false;
    }
    goose_bin.append("goose");
    return false;
}

pure fn tla_parent_dir(p: const u8[:]) -> const u8[:] {
    var i = p.len;
    while i > 0 && (p[i - 1] == '/' || p[i - 1] == '\\') { i -= 1; }
    while i > 0 && p[i - 1] != '/' && p[i - 1] != '\\' { i -= 1; }
    while i > 0 && (p[i - 1] == '/' || p[i - 1] == '\\') { i -= 1; }
    return p[0..i];
}

fn check_file(spec_path: const u8[:], cfg_path: const u8[:] = "",
              badge_sym: const u8[:] = "", exact: bool = true) {
    var tlc_bin: u8[>..] = [];
    var goose_bin: u8[>..] = [];
    let has_tlc = resolve_tlc_cmd(tlc_bin, goose_bin);
    var av: (const u8[:])[>..] = [];
    var tlc_script: u8[>..] = [];
    if has_tlc {
        av.push(tlc_bin[..]);
    } else {
        var tla_dir: u8[>..] = [];
        if env("GOOSE_TLA_DIR", tla_dir) && tla_dir.len > 0 {
            fs::join(tlc_script, tla_dir[..], "tlc.goose");
        } else if file_exists("tools/tla/tlc.goose") {
            tlc_script.append("tools/tla/tlc.goose");
        } else {
            let gdir = tla_parent_dir(goose_bin[..]);
            let rdir = tla_parent_dir(gdir);
            if rdir.len > 0 {
                var cand: u8[>..] = [];
                fs::join(cand, rdir, "tools/tla/tlc.goose");
                if file_exists(cand[..]) {
                    tlc_script.append(cand[..]);
                }
            }
            if tlc_script.len == 0 { tlc_script.append("tools/tla/tlc.goose"); }
        }
        av.push(goose_bin[..]);
        av.push("run");
        av.push("--cache");
        av.push(tlc_script[..]);
        av.push("--");
    }
    if exact { av.push("--exact"); }
    av.push("--format=json");
    av.push(spec_path);
    if cfg_path.len > 0 { av.push(cfg_path); }
    let res = proc::run(av[..]);
    if res.code != 0 || find_bytes(res.out[..], "\"verdict\":\"PASS\"") < 0 {
        let combined = str(res.out[..], res.err[..]);
        check_error(spec_path, 1, str("tla::check_file failed for ", spec_path, ": ", trim(combined[..])));
        return;
    }
    if badge_sym.len > 0 {
        ct_badge_sym(badge_sym, str("✓ TLA+ exact OK (", spec_path, ")")[..]);
    }
}

var tla_inline_seq: i64 = 0;

pure fn valid_mod_name(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 64 { return false; }
    for c in s {
        let ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
        if !ok { return false; }
    }
    return true;
}

fn check_inline(mod_name: const u8[:], tla_src: const u8[:], cfg_src: const u8[:],
                binds: const ConstBind[:] = [], badge_sym: const u8[:] = "") {
    if !valid_mod_name(mod_name) {
        check_error("<tla::check_inline>", 1, str("invalid TLA+ module name `", mod_name, "` (use [A-Za-z0-9_])"));
        return;
    }
    let td, ok_td = temp_dir();
    if !ok_td {
        check_error("<tla::check_inline>", 1, "cannot locate temp_dir()");
        return;
    }
    let seq = tla_inline_seq;
    tla_inline_seq += 1;
    var dir: u8[>..] = [];
    fs::join(dir, td[..], str("goose_tlacheck_", pid(), "_", seq, "_", mod_name)[..]);
    let _ = fs::remove_tree(dir[..]);
    if !fs::make_dirs(dir[..]) {
        check_error("<tla::check_inline>", 1, str("cannot create temp dir: ", dir[..]));
        return;
    }
    var spath: u8[>..] = [];
    fs::join(spath, dir[..], str(mod_name, ".tla")[..]);
    var cpath: u8[>..] = [];
    fs::join(cpath, dir[..], str(mod_name, ".cfg")[..]);
    var full_cfg: u8[>..] = [];
    full_cfg.append(cfg_src);
    if binds.len > 0 {
        if full_cfg.len > 0 && full_cfg[full_cfg.len - 1] != '\n' { full_cfg.push('\n'); }
        full_cfg.append("CONSTANTS\n");
        for b in binds {
            format(full_cfg, "    ", b.name, " = ", b.val, "\n");
        }
    }
    if !write_file(spath[..], tla_src) || !write_file(cpath[..], full_cfg[..]) {
        let _ = fs::remove_tree(dir[..]);
        check_error("<tla::check_inline>", 1, str("failed to write temporary TLA+ spec in ", dir[..]));
        return;
    }
    check_file(spath[..], cpath[..], badge_sym, true);
    let _ = fs::remove_tree(dir[..]);
}

// ---- Stage 42A: Reflection / TLA-AST-Only `tla::emit_skeleton` & `@spec::refines` Gate ----
// Extracts TLA+ phase literals, `Next` action disjuncts, and optional per-action `phase = "..."`
// guards strictly from TLA+ source (NEVER regex-parsing Goose function bodies!), emitting:
//   1. `enum <Mod>_Phase` & `enum <Mod>_Action`
//   2. Fail-closed `pure fn <Mod>_guard(p: <Mod>_Phase, a: <Mod>_Action) -> bool`
//   3. `<Mod>_TraceMonitor` & `<Mod>_monitor_step`
//   4. Stage-2 `#check #run tla::check_skeleton_refines(...)` completeness gate verifying
//      via `decl_fns()`/`decl_notes()` that every TLA+ action has a `@spec::refines("<Mod>::<Act>")`.
pure fn sk_is_ident(c: u8) -> bool {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
}

pure fn sk_is_ident_start(c: u8) -> bool {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

fn sk_push_uniq(buf: u8[>..]&, s_arr: i64[>..]&, e_arr: i64[>..]&, item: const u8[:]) {
    if item.len == 0 { return; }
    for i in 0..s_arr.len {
        if buf[s_arr[i]..e_arr[i]] == item { return; }
    }
    s_arr.push(buf.len);
    buf.append(item);
    e_arr.push(buf.len);
}

fn sk_find_def_body(src: const u8[:], def_name: const u8[:]) -> i64, i64 {
    var i: i64 = 0;
    while i < src.len {
        let ls = i;
        while i < src.len && src[i] != '\n' { i += 1; }
        let le = i;
        if i < src.len { i += 1; }
        var p = ls;
        while p < le && (src[p] == ' ' || src[p] == '\t') { p += 1; }
        if p == ls && p + def_name.len <= le && src[p..p + def_name.len] == def_name {
            var q = p + def_name.len;
            if q < le && sk_is_ident(src[q]) { continue; }
            if q < le && src[q] == '(' {
                while q < le && src[q] != ')' { q += 1; }
                if q < le { q += 1; }
            }
            while q < le && (src[q] == ' ' || src[q] == '\t') { q += 1; }
            if q + 1 < le && src[q] == '=' && src[q + 1] == '=' {
                let body_s = q + 2;
                var body_e = le;
                var scan = i;
                while scan < src.len {
                    let ns = scan;
                    while scan < src.len && src[scan] != '\n' { scan += 1; }
                    let ne = scan;
                    if scan < src.len { scan += 1; }
                    var np = ns;
                    while np < ne && (src[np] == ' ' || src[np] == '\t' || src[np] == '\r') { np += 1; }
                    if np == ne { continue; }
                    if ns == np {
                        if ne - ns >= 4 && (src[ns..ns + 4] == "====" || src[ns..ns + 4] == "----") { break; }
                        if ne - ns >= 2 && src[ns..ns + 2] == "\\*" { break; }
                        if sk_is_ident_start(src[ns]) {
                            var k = ns;
                            while k < ne && sk_is_ident(src[k]) { k += 1; }
                            let w = src[ns..k];
                            if w == "VARIABLE" || w == "VARIABLES" || w == "CONSTANT" || w == "CONSTANTS"
                                || w == "EXTENDS" || w == "LOCAL" || w == "INSTANCE" || w == "ASSUME"
                                || w == "THEOREM" || w == "RECURSIVE" { break; }
                            if k < ne && src[k] == '(' {
                                while k < ne && src[k] != ')' { k += 1; }
                                if k < ne { k += 1; }
                            }
                            while k < ne && (src[k] == ' ' || src[k] == '\t') { k += 1; }
                            if k + 1 < ne && src[k] == '=' && src[k + 1] == '=' { break; }
                        }
                    }
                    body_e = ne;
                }
                return body_s, body_e;
            }
        }
    }
    return -1, -1;
}

fn sk_extract_quoted_set(src: const u8[:], s0: i64, e0: i64, buf: u8[>..]&, ps: i64[>..]&, pe: i64[>..]&) {
    var i = s0;
    while i < e0 {
        if src[i] == '"' {
            i += 1;
            let qs = i;
            while i < e0 && src[i] != '"' && src[i] != '\n' { i += 1; }
            if i < e0 && src[i] == '"' && i > qs {
                let lit = src[qs..i];
                var ok = sk_is_ident_start(lit[0]);
                for c in lit { if !sk_is_ident(c) { ok = false; break; } }
                if ok { sk_push_uniq(buf, ps, pe, lit); }
            }
            if i < e0 { i += 1; }
            continue;
        }
        i += 1;
    }
}

fn sk_extract_next_actions(src: const u8[:], s0: i64, e0: i64, buf: u8[>..]&, as_: i64[>..]&, ae: i64[>..]&) {
    var i = s0;
    while i < e0 {
        // Skip whitespace, TLA+ comments (`(* ... *)`, `\*`), `\/` disjunct separators, `(`, `)`.
        while i < e0 {
            let c = src[i];
            if c == '(' && i + 1 < e0 && src[i + 1] == '*' {
                i += 2;
                var bd: i64 = 1;
                while i < e0 && bd > 0 {
                    if src[i] == '(' && i + 1 < e0 && src[i + 1] == '*' { bd += 1; i += 2; continue; }
                    if src[i] == '*' && i + 1 < e0 && src[i + 1] == ')' { bd -= 1; i += 2; continue; }
                    i += 1;
                }
                continue;
            }
            if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '(' || c == ')' { i += 1; continue; }
            if c == '\\' && i + 1 < e0 && src[i + 1] == '/' { i += 2; continue; }
            if c == '\\' && i + 1 < e0 && src[i + 1] == '*' {
                while i < e0 && src[i] != '\n' { i += 1; }
                continue;
            }
            break;
        }
        if i >= e0 { break; }
        // Optional (possibly nested / parenthesized) existential prefix(es) `(\E x \in S : ...)`
        var ate_quant = false;
        while i + 1 < e0 && src[i] == '\\' && src[i + 1] == 'E' {
            ate_quant = true;
            while i < e0 && src[i] != ':' { i += 1; }
            if i < e0 && src[i] == ':' { i += 1; }
            while i < e0 {
                let c = src[i];
                if c == ' ' || c == '\t' || c == '\r' || c == '\n' { i += 1; continue; }
                if c == '\\' && i + 1 < e0 && src[i + 1] == '/' { i += 2; continue; }
                break;
            }
        }
        if ate_quant { continue; }
        if i < e0 && sk_is_ident_start(src[i]) {
            let is_ = i;
            while i < e0 && sk_is_ident(src[i]) { i += 1; }
            let nm = src[is_..i];
            if nm != "UNCHANGED" && nm != "TRUE" && nm != "FALSE" && nm != "IF" && nm != "THEN" && nm != "ELSE" && nm != "LET" && nm != "IN" {
                sk_push_uniq(buf, as_, ae, nm);
            }
            // Skip balanced call arguments `( ... )` (but NOT TLA+ block comments `(* ... *)`!)
            while i < e0 && (src[i] == ' ' || src[i] == '\t') { i += 1; }
            if i < e0 && src[i] == '(' && !(i + 1 < e0 && src[i + 1] == '*') {
                var depth: i64 = 1;
                i += 1;
                while i < e0 && depth > 0 {
                    if src[i] == '(' { depth += 1; } else if src[i] == ')' { depth -= 1; }
                    i += 1;
                }
            }
            // Advance to next `\/` (skipping comments!)
            while i < e0 {
                if src[i] == '\\' && i + 1 < e0 && src[i + 1] == '*' {
                    while i < e0 && src[i] != '\n' { i += 1; }
                    continue;
                }
                if src[i] == '(' && i + 1 < e0 && src[i + 1] == '*' {
                    i += 2;
                    var bd: i64 = 1;
                    while i < e0 && bd > 0 {
                        if src[i] == '(' && i + 1 < e0 && src[i + 1] == '*' { bd += 1; i += 2; continue; }
                        if src[i] == '*' && i + 1 < e0 && src[i + 1] == ')' { bd -= 1; i += 2; continue; }
                        i += 1;
                    }
                    continue;
                }
                if src[i] == '\\' && i + 1 < e0 && src[i + 1] == '/' { break; }
                i += 1;
            }
            continue;
        }
        i += 1;
    }
}

fn sk_extract_first_quoted(s: const u8[:]) -> const u8[:] {
    var i: i64 = 0;
    while i < s.len && s[i] != '"' { i += 1; }
    if i >= s.len { return ""; }
    i += 1;
    let qs = i;
    while i < s.len && s[i] != '"' { i += 1; }
    if i >= s.len { return ""; }
    return s[qs..i];
}

// Stage-2 reflection completeness gate called by `#check #run` emitted from `tla::emit_skeleton`.
// Inspects ONLY `decl_fns()` and `decl_notes()` (NEVER regex-parsing Goose source bodies!).
fn check_skeleton_refines(mod_name: const u8[:], actions: const (const u8[:])[:]) {
    let pool = decl_pool();
    let fns = decl_fns();
    let notes_all = decl_notes();
    for act in actions {
        var want: u8[>..] = [];
        format(want, mod_name, "::", act);
        var covered = false;
        for n in notes_all {
            let nname = decl_str(pool[..], n.name);
            if nname != "spec::refines" { continue; }
            let target = sk_extract_first_quoted(decl_str(pool[..], n.args));
            if target != want[..] { continue; }
            let owner = decl_str(pool[..], n.owner);
            for f in fns {
                if decl_str(pool[..], f.name) == owner {
                    covered = true;
                    break;
                }
            }
            if covered { break; }
        }
        if !covered {
            check_error("<tla::emit_skeleton>", 1,
                        str("tla::emit_skeleton completeness gate: TLA+ action `", want[..], "` has no Goose fn annotated with @spec::refines(\"", want[..], "\")"));
        }
    }
}

fn sk_strip_line_comments(s: const u8[:], out: u8[>..]&) {
    out.clear();
    var i: i64 = 0;
    var in_str = false;
    var bdep: i64 = 0;
    while i < s.len {
        let c = s[i];
        if bdep > 0 {
            if c == '(' && i + 1 < s.len && s[i + 1] == '*' { bdep += 1; i += 2; continue; }
            if c == '*' && i + 1 < s.len && s[i + 1] == ')' { bdep -= 1; i += 2; continue; }
            if c == '\n' { out.push('\n'); } else { out.push(' '); }
            i += 1;
            continue;
        }
        if in_str {
            out.push(c);
            if c == '\\' && i + 1 < s.len { i += 1; out.push(s[i]); i += 1; continue; }
            if c == '"' { in_str = false; }
            i += 1;
            continue;
        }
        if c == '"' { in_str = true; out.push(c); i += 1; continue; }
        if c == '(' && i + 1 < s.len && s[i + 1] == '*' { bdep += 1; out.push(' '); i += 2; continue; }
        if c == '\\' && i + 1 < s.len && s[i + 1] == '*' {
            while i < s.len && s[i] != '\n' { i += 1; }
            continue;
        }
        out.push(c);
        i += 1;
    }
}

// Extracts allowed phases from positive `phase[i] = "P"` / `state[s] = "P"` and `phase \in { "P1", ... }`
// guards in `abody` (with comments stripped, skipping string literals, primed-assignment RHSs, anchored
// identifier boundary, optional `[...]` subscript, and rejecting `~`/`¬` negations).
fn sk_extract_phase_guards(abody_raw: const u8[:], ph_buf: const u8[:], ph_s: const i64[:], ph_e: const i64[:], allowed: bool[>..]&) {
    var abody: u8[>..] = [];
    sk_strip_line_comments(abody_raw, abody);
    allowed.clear();
    for _ in 0..ph_s.len { allowed.push(false); }
    var i: i64 = 0;
    while i < abody.len {
        if abody[i] == '"' {
            i += 1;
            while i < abody.len && abody[i] != '"' {
                if abody[i] == '\\' && i + 1 < abody.len { i += 2; continue; }
                i += 1;
            }
            if i < abody.len { i += 1; }
            continue;
        }
        // Skip primed-assignment RHS (`ident' = ...` up to next top-level `/\` or newline conjunct) so
        // expressions like `overlap_seen' = (... state[t] = "COMPUTE")` never pollute phase guards!
        if sk_is_ident_start(abody[i]) {
            var j = i;
            while j < abody.len && sk_is_ident(abody[j]) { j += 1; }
            if j < abody.len && abody[j] == '\'' {
                j += 1;
                while j < abody.len && (abody[j] == ' ' || abody[j] == '\t') { j += 1; }
                if j < abody.len && abody[j] == '=' && (j + 1 >= abody.len || abody[j + 1] != '=') {
                    j += 1;
                    var pdep: i64 = 0;
                    var bdep: i64 = 0;
                    var cdep: i64 = 0;
                    while j < abody.len {
                        let c = abody[j];
                        if c == '"' {
                            j += 1;
                            while j < abody.len && abody[j] != '"' {
                                if abody[j] == '\\' && j + 1 < abody.len { j += 2; continue; }
                                j += 1;
                            }
                            if j < abody.len { j += 1; }
                            continue;
                        }
                        if c == '(' { pdep += 1; }
                        else if c == ')' { if pdep > 0 { pdep -= 1; } else if bdep == 0 && cdep == 0 { break; } }
                        else if c == '[' { bdep += 1; }
                        else if c == ']' { if bdep > 0 { bdep -= 1; } else if pdep == 0 && cdep == 0 { break; } }
                        else if c == '{' { cdep += 1; }
                        else if c == '}' { if cdep > 0 { cdep -= 1; } else if pdep == 0 && bdep == 0 { break; } }
                        else if pdep == 0 && bdep == 0 && cdep == 0 && c == '/' && j + 1 < abody.len && abody[j + 1] == '\\' { break; }
                        else if pdep == 0 && bdep == 0 && cdep == 0 && c == '\\' && j + 1 < abody.len && abody[j + 1] == '/' { break; }
                        else if pdep == 0 && bdep == 0 && cdep == 0 && c == '\n' { break; }
                        j += 1;
                    }
                    i = j;
                    continue;
                }
            }
        }
        // Match anchored `phase` or `state` (not primed, not part of `next_phase`, not negated by `~`/`¬`)
        var mlen: i64 = 0;
        if i + 5 <= abody.len && (abody[i..i + 5] == "phase" || abody[i..i + 5] == "state") {
            let left_ok = i == 0 || !sk_is_ident(abody[i - 1]);
            let right_ok = i + 5 == abody.len || (!sk_is_ident(abody[i + 5]) && abody[i + 5] != '\'');
            if left_ok && right_ok { mlen = 5; }
        }
        if mlen == 0 { i += 1; continue; }
        // Check immediate non-ws predecessor is not `~` or UTF-8 `¬` (0xC2 0xAC), even before `(`
        var lb = i - 1;
        while lb >= 0 && (abody[lb] == ' ' || abody[lb] == '\t') { lb -= 1; }
        if lb >= 0 && abody[lb] == '(' {
            lb -= 1;
            while lb >= 0 && (abody[lb] == ' ' || abody[lb] == '\t') { lb -= 1; }
        }
        if lb >= 0 && (abody[lb] == '~' || (lb >= 1 && abody[lb - 1] == 0xC2 && abody[lb] == 0xAC)) { i += mlen; continue; }
        var p = i + mlen;
        while p < abody.len && (abody[p] == ' ' || abody[p] == '\t') { p += 1; }
        // Support indexed state/phase guards: `state[s] = "HOST"` / `phase[i] \in {"A", "B"}`!
        if p < abody.len && abody[p] == '[' {
            var bdep: i64 = 1;
            p += 1;
            while p < abody.len && bdep > 0 {
                if abody[p] == '[' { bdep += 1; } else if abody[p] == ']' { bdep -= 1; }
                p += 1;
            }
            while p < abody.len && (abody[p] == ' ' || abody[p] == '\t') { p += 1; }
        }
        if p < abody.len && abody[p] == '=' && (p + 1 >= abody.len || abody[p + 1] != '=') {
            p += 1;
            while p < abody.len && (abody[p] == ' ' || abody[p] == '\t') { p += 1; }
            if p < abody.len && abody[p] == '"' {
                p += 1;
                let qs = p;
                while p < abody.len && abody[p] != '"' && abody[p] != '\n' { p += 1; }
                if p < abody.len && abody[p] == '"' {
                    let lit = abody[qs..p];
                    for pi in 0..ph_s.len {
                        if ph_buf[ph_s[pi]..ph_e[pi]] == lit { allowed[pi] = true; }
                    }
                }
            }
        } else if p + 3 <= abody.len && abody[p..p + 3] == "\\in" {
            p += 3;
            while p < abody.len && (abody[p] == ' ' || abody[p] == '\t') { p += 1; }
            if p < abody.len && abody[p] == '{' {
                p += 1;
                while p < abody.len && abody[p] != '}' {
                    if abody[p] == '"' {
                        p += 1;
                        let qs = p;
                        while p < abody.len && abody[p] != '"' && abody[p] != '\n' { p += 1; }
                        if p < abody.len && abody[p] == '"' {
                            let lit = abody[qs..p];
                            for pi in 0..ph_s.len {
                                if ph_buf[ph_s[pi]..ph_e[pi]] == lit { allowed[pi] = true; }
                            }
                        }
                    }
                    p += 1;
                }
            }
        }
        i += mlen;
    }
}

// Restricts `TypeOK` phase extraction to the `phase` / `state` conjunct (when present) to avoid non-phase literal pollution.
fn sk_extract_typeok_phases(src: const u8[:], s0: i64, e0: i64, buf: u8[>..]&, ps: i64[>..]&, pe: i64[>..]&) {
    var clean: u8[>..] = [];
    sk_strip_line_comments(src[s0..e0], clean);
    let body = clean[..];
    var i: i64 = 0;
    while i < body.len {
        if body[i] == '"' {
            i += 1;
            while i < body.len && body[i] != '"' {
                if body[i] == '\\' && i + 1 < body.len { i += 2; continue; }
                i += 1;
            }
            if i < body.len { i += 1; }
            continue;
        }
        if i + 5 <= body.len && (body[i..i + 5] == "phase" || body[i..i + 5] == "state") {
            let left_ok = i == 0 || !sk_is_ident(body[i - 1]);
            let right_ok = i + 5 == body.len || !sk_is_ident(body[i + 5]);
            if left_ok && right_ok {
                var end_c = i + 5;
                var cdep: i64 = 0;
                var bdep: i64 = 0;
                while end_c < body.len {
                    if body[end_c] == '{' { cdep += 1; }
                    else if body[end_c] == '}' && cdep > 0 { cdep -= 1; }
                    else if body[end_c] == '[' { bdep += 1; }
                    else if body[end_c] == ']' && bdep > 0 { bdep -= 1; }
                    else if cdep == 0 && bdep == 0 && body[end_c] == '/' && end_c + 1 < body.len && body[end_c + 1] == '\\' { break; }
                    else if cdep == 0 && bdep == 0 && body[end_c] == '\n' { break; }
                    end_c += 1;
                }
                sk_extract_quoted_set(body, i + 5, end_c, buf, ps, pe);
                i = end_c;
                continue;
            }
        }
        i += 1;
    }
    if ps.len == 0 { sk_extract_quoted_set(body, 0, body.len, buf, ps, pe); }
}

// Emits Tier-1 protocol phase/action enums, fail-closed `(Phase, Action)` guard table,
// `<Mod>_TraceMonitor`, and Stage-2 `@spec::refines("<Mod>::<Act>")` completeness gate.
fn emit_skeleton(tla_src: const u8[:], mod_name: const u8[:]) {
    if !valid_mod_name(mod_name) || !sk_is_ident_start(mod_name[0]) {
        fail(str("tla::emit_skeleton: invalid module name `", mod_name, "`"), "<tla::emit_skeleton>", 1);
        return;
    }
    var act_buf: u8[>..] = [];
    var act_s: i64[>..] = [];
    var act_e: i64[>..] = [];
    let ns, ne = sk_find_def_body(tla_src, "Next");
    if ns >= 0 && ne > ns {
        sk_extract_next_actions(tla_src, ns, ne, act_buf, act_s, act_e);
    }
    if act_s.len == 0 {
        fail(str("tla::emit_skeleton: could not extract any Next action disjuncts for `", mod_name, "`"), "<tla::emit_skeleton>", 1);
        return;
    }

    var ph_buf: u8[>..] = [];
    var ph_s: i64[>..] = [];
    var ph_e: i64[>..] = [];
    let ps1, pe1 = sk_find_def_body(tla_src, "Phases");
    if ps1 >= 0 && pe1 > ps1 { sk_extract_quoted_set(tla_src, ps1, pe1, ph_buf, ph_s, ph_e); }
    let ps2, pe2 = sk_find_def_body(tla_src, "TypeOK");
    if ph_s.len == 0 && ps2 >= 0 && pe2 > ps2 { sk_extract_typeok_phases(tla_src, ps2, pe2, ph_buf, ph_s, ph_e); }
    let ps3, pe3 = sk_find_def_body(tla_src, "Init");
    if ph_s.len == 0 && ps3 >= 0 && pe3 > ps3 { sk_extract_quoted_set(tla_src, ps3, pe3, ph_buf, ph_s, ph_e); }
    if ph_s.len == 0 {
        sk_push_uniq(ph_buf, ph_s, ph_e, "Init");
        sk_push_uniq(ph_buf, ph_s, ph_e, "Active");
        sk_push_uniq(ph_buf, ph_s, ph_e, "Done");
    }

    var out: u8[>..] = [];
    format(out, "// Auto-emitted Tier-1 skeleton for TLA+ module `", mod_name, "` via `tla::emit_skeleton`\n");
    format(out, "enum ", mod_name, "_Phase { ");
    for i in 0..ph_s.len {
        if i > 0 { out.append(", "); }
        out.append(ph_buf[ph_s[i]..ph_e[i]]);
    }
    out.append(" }\n");

    format(out, "enum ", mod_name, "_Action { ");
    for i in 0..act_s.len {
        if i > 0 { out.append(", "); }
        out.append(act_buf[act_s[i]..act_e[i]]);
    }
    out.append(" }\n");

    // Fail-closed `(Phase, Action) -> bool` guard table extracted from anchored `phase`/`state` guards.
    format(out, "pure fn ", mod_name, "_guard(p: ", mod_name, "_Phase, a: ", mod_name, "_Action) -> bool {\n    return match a {\n");
    var allowed_ph: bool[>..] = [];
    for ai in 0..act_s.len {
        let anm = act_buf[act_s[ai]..act_e[ai]];
        let as0, ae0 = sk_find_def_body(tla_src, anm);
        var matched_any = false;
        format(out, "        ", mod_name, "_Action.", anm, " => ");
        if as0 >= 0 && ae0 > as0 {
            sk_extract_phase_guards(tla_src[as0..ae0], ph_buf[..], ph_s[..], ph_e[..], allowed_ph);
            for pi in 0..ph_s.len {
                if allowed_ph[pi] {
                    if matched_any { out.append(" || "); }
                    format(out, "p == ", mod_name, "_Phase.", ph_buf[ph_s[pi]..ph_e[pi]]);
                    matched_any = true;
                }
            }
        }
        if !matched_any { out.append("false"); }
        out.append(",\n");
    }
    out.append("    };\n}\n");

    let init_ph = ph_buf[ph_s[0]..ph_e[0]];
    format(out, "struct ", mod_name, "_TraceMonitor {\n    phase: ", mod_name, "_Phase = ", mod_name, "_Phase.", init_ph, ",\n    steps: i64 = 0,\n    ok: bool = true,\n}\n");
    format(out, "fn ", mod_name, "_monitor_step(m: ", mod_name, "_TraceMonitor&, a: ", mod_name, "_Action, next_phase: ", mod_name, "_Phase) -> bool {\n");
    format(out, "    if !m.ok || !", mod_name, "_guard(m.phase, a) { m.ok = false; return false; }\n");
    out.append("    m.phase = next_phase;\n    m.steps += 1;\n    return true;\n}\n");

    // Stage-2 reflection completeness gate: every TLA+ Next action MUST be refined by `@spec::refines("<Mod>::<Act>")`.
    format(out, "#import tla;\n#check #run tla::check_skeleton_refines(\"", mod_name, "\", [");
    for ai in 0..act_s.len {
        if ai > 0 { out.append(", "); }
        format(out, "\"", act_buf[act_s[ai]..act_e[ai]], "\"");
    }
    out.append("]);\n");
    emit(out[..]);
}
