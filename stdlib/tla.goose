// Thin verbatim `.tla` / `.cfg` `#check #run tla::check_*` interop & `tla::emit_skeleton` (`stdlib/tla.goose`).
// Legacy toy `#check #tla"""` DSL removed in Stage 44A (`CP-149`); use verbatim TLA+ (`tla::check_file` /
// `tla::check_inline`) or `#sm::machine` instead.

import std;
import comptime;
import os;
import fs;
import proc;
import json;
import spec;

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
    let has_gbin = env("GOOSE_BIN", goose_bin) && goose_bin.len > 0;
    if !has_gbin {
        if TARGET_OS == "windows" && file_exists("build_win/goose.exe") {
            goose_bin.append("build_win/goose.exe");
        } else if file_exists("build/goose") {
            goose_bin.append("build/goose");
        } else {
            goose_bin.append("goose");
        }
    }
    let tlc_nm = if TARGET_OS == "windows" { "tlc.exe" } else { "tlc" };
    // Check sibling `tlc(.exe)` next to `GOOSE_BIN` or repo root via `GOOSE_STDLIB`/`GOOSE_HOME`/cwd.
    let gdir = tla_parent_dir(goose_bin[..]);
    if gdir.len > 0 {
        var sib: u8[>..] = [];
        fs::join(sib, gdir, tlc_nm);
        if file_exists(sib[..]) { tlc_bin.append(sib[..]); return true; }
    }
    var slib: u8[>..] = [];
    if env("GOOSE_STDLIB", slib) && slib.len > 0 {
        let r1 = tla_parent_dir(slib[..]);
        if r1.len > 0 {
            var rb: u8[>..] = [];
            fs::join(rb, r1, if TARGET_OS == "windows" { "build_win/tlc.exe" } else { "build/tlc" });
            if file_exists(rb[..]) { tlc_bin.append(rb[..]); return true; }
        }
    }
    var ghome: u8[>..] = [];
    if env("GOOSE_HOME", ghome) && ghome.len > 0 {
        let r2 = tla_parent_dir(tla_parent_dir(ghome[..]));
        if r2.len > 0 {
            var rb2: u8[>..] = [];
            fs::join(rb2, r2, if TARGET_OS == "windows" { "build_win/tlc.exe" } else { "build/tlc" });
            if file_exists(rb2[..]) { tlc_bin.append(rb2[..]); return true; }
        }
    }
    return false;
}

pure fn tla_parent_dir(p: const u8[:]) -> const u8[:] {
    var i = p.len;
    while i > 0 && (p[i - 1] == '/' || p[i - 1] == '\\') { i -= 1; }
    while i > 0 && p[i - 1] != '/' && p[i - 1] != '\\' { i -= 1; }
    while i > 0 && (p[i - 1] == '/' || p[i - 1] == '\\') { i -= 1; }
    return p[0..i];
}

fn resolve_tlc_script(goose_bin: const u8[:], tlc_script: u8[>..]&) {
    tlc_script.clear();
    var tla_dir: u8[>..] = [];
    if env("GOOSE_TLA_DIR", tla_dir) && tla_dir.len > 0 {
        fs::join(tlc_script, tla_dir[..], "tlc.goose");
        return;
    }
    if file_exists("tools/tla/tlc.goose") {
        tlc_script.append("tools/tla/tlc.goose");
        return;
    }
    var slib: u8[>..] = [];
    if env("GOOSE_STDLIB", slib) && slib.len > 0 {
        let r1 = tla_parent_dir(slib[..]);
        if r1.len > 0 {
            var c1: u8[>..] = [];
            fs::join(c1, r1, "tools/tla/tlc.goose");
            if file_exists(c1[..]) { tlc_script.append(c1[..]); return; }
        }
    }
    var ghome: u8[>..] = [];
    if env("GOOSE_HOME", ghome) && ghome.len > 0 {
        let r2 = tla_parent_dir(tla_parent_dir(ghome[..]));
        if r2.len > 0 {
            var c2: u8[>..] = [];
            fs::join(c2, r2, "tools/tla/tlc.goose");
            if file_exists(c2[..]) { tlc_script.append(c2[..]); return; }
        }
    }
    let gdir = tla_parent_dir(goose_bin);
    let rdir = tla_parent_dir(gdir);
    if rdir.len > 0 {
        var cand2: u8[>..] = [];
        fs::join(cand2, rdir, "tools/tla/tlc.goose");
        if file_exists(cand2[..]) { tlc_script.append(cand2[..]); return; }
    }
    tlc_script.append("tools/tla/tlc.goose");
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
        resolve_tlc_script(goose_bin[..], tlc_script);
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
    var td: u8[>..] = [];
    let ok_td = temp_dir(td);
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

// ---- Stage 50A-1 (`CP-181`): Real-AST `tla::emit_skeleton` via `tlc --skeleton-json` (byte scraper deleted!) ----
pure fn sk_is_ident_start(c: u8) -> bool {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

// Stage-2 reflection completeness gate called by `#check #run` emitted from `tla::emit_skeleton`.
// Uses typed `notes<spec::RefinesNote>` + `decl_body_nodes()` / `decl_call_edges()` so vacuous
// empty `{}` stub functions are rejected fail-closed (NEVER regex-parsing Goose source bodies!).
fn check_skeleton_refines(mod_name: const u8[:], actions: const (const u8[:])[:]) {
    let pool = decl_pool();
    let fns = decl_fns();
    let refs = notes<spec::RefinesNote>(pool[..]);
    let bnodes = decl_body_nodes();
    let edges = decl_call_edges();
    let faccs = decl_field_accesses();
    var has_body: bool[>..] = [];
    has_body.resize(fns.len, false);
    for bn in bnodes {
        if bn.fn_ >= 0 && bn.fn_ < has_body.len { has_body[bn.fn_] = true; }
    }
    for ed in edges {
        if ed.caller >= 0 && ed.caller < has_body.len { has_body[ed.caller] = true; }
    }
    for fa in faccs {
        if fa.fn_ >= 0 && fa.fn_ < has_body.len { has_body[fa.fn_] = true; }
    }
    for act in actions {
        var want: u8[>..] = [];
        format(want, mod_name, "::", act);
        var covered = false;
        var empty_owner: const u8[:] = pool[0..0];
        for r in refs {
            if r.val.target != want[..] { continue; }
            for fi in 0..fns.len {
                if decl_str(pool[..], fns[fi].name) == r.owner {
                    if has_body[fi] {
                        covered = true;
                        break;
                    } else if empty_owner.len == 0 {
                        empty_owner = r.owner;
                    }
                }
            }
            if covered { break; }
        }
        if !covered {
            if empty_owner.len > 0 {
                check_error("<tla::emit_skeleton>", 1,
                            str("tla::emit_skeleton completeness gate: `@spec::refines(\"", want[..],
                                "\")` on `", empty_owner, "` has a vacuous empty body (implement real transition logic)"));
            } else {
                check_error("<tla::emit_skeleton>", 1,
                            str("tla::emit_skeleton completeness gate: TLA+ action `", want[..],
                                "` has no Goose fn annotated with @spec::refines(\"", want[..], "\")"));
            }
        }
    }
}

// Emits Tier-1 protocol phase/action enums, fail-closed `(Phase, Action)` guard table,
// `<Mod>_TraceMonitor`, and Stage-2 `@spec::refines("<Mod>::<Act>")` completeness gate
// strictly from real parsed TLA+ AST via `tlc --skeleton-json` (0 hand-rolled byte scraping!).
fn emit_skeleton(tla_src: const u8[:], mod_name: const u8[:]) {
    if !valid_mod_name(mod_name) || !sk_is_ident_start(mod_name[0]) {
        fail(str("tla::emit_skeleton: invalid module name `", mod_name, "`"), "<tla::emit_skeleton>", 1);
        return;
    }
    var td: u8[>..] = [];
    let ok_td = temp_dir(td);
    if !ok_td {
        fail("tla::emit_skeleton: cannot locate temp_dir()", "<tla::emit_skeleton>", 1);
        return;
    }
    let seq = tla_inline_seq;
    tla_inline_seq += 1;
    var dir: u8[>..] = [];
    fs::join(dir, td[..], str("goose_tlaskel_", pid(), "_", seq, "_", mod_name)[..]);
    let _ = fs::remove_tree(dir[..]);
    if !fs::make_dirs(dir[..]) {
        fail(str("tla::emit_skeleton: cannot create temp dir ", dir[..]), "<tla::emit_skeleton>", 1);
        return;
    }
    var spath: u8[>..] = [];
    fs::join(spath, dir[..], str(mod_name, ".tla")[..]);
    if !write_file(spath[..], tla_src) {
        let _ = fs::remove_tree(dir[..]);
        fail("tla::emit_skeleton: failed to write temp .tla", "<tla::emit_skeleton>", 1);
        return;
    }

    var tlc_bin: u8[>..] = [];
    var goose_bin: u8[>..] = [];
    let has_tlc = resolve_tlc_cmd(tlc_bin, goose_bin);
    var av: (const u8[:])[>..] = [];
    var tlc_script: u8[>..] = [];
    if has_tlc {
        av.push(tlc_bin[..]);
    } else {
        resolve_tlc_script(goose_bin[..], tlc_script);
        av.push(goose_bin[..]);
        av.push("run");
        av.push("--cache");
        av.push(tlc_script[..]);
        av.push("--");
    }
    av.push("--skeleton-json");
    av.push(spath[..]);
    let res = proc::run(av[..]);
    let _ = fs::remove_tree(dir[..]);
    if res.code != 0 || res.out.len == 0 {
        fail(str("tla::emit_skeleton: tlc --skeleton-json failed for `", mod_name, "`: ", trim(str(res.out[..], res.err[..])[..])), "<tla::emit_skeleton>", 1);
        return;
    }

    var ph_buf: u8[>..] = [];
    var ph_s: i64[>..] = [];
    var ph_e: i64[>..] = [];
    var act_buf: u8[>..] = [];
    var act_s: i64[>..] = [];
    var act_e: i64[>..] = [];
    var grd_off: i64[>..] = [];
    var grd_len: i64[>..] = [];
    var grd_idx: i64[>..] = [];

    var jr = json::reader(res.out[..]);
    var sb: u8[>..] = [];
    json::each_member(jr) { k =>
        if k == "phases" {
            json::each_element(jr) {
                sb.clear();
                let pv = json::read_string(jr, sb);
                if pv.len > 0 {
                    ph_s.push(ph_buf.len);
                    ph_buf.append(pv);
                    ph_e.push(ph_buf.len);
                }
            };
        } else if k == "actions" {
            json::each_element(jr) {
                var anm: u8[>..] = [];
                let g0 = grd_idx.len;
                json::each_member(jr) { ak =>
                    if ak == "name" { sb.clear(); anm.append(json::read_string(jr, sb)); }
                    else if ak == "guards" {
                        json::each_element(jr) { grd_idx.push(json::read_int(jr)); };
                    } else { json::skip(jr); }
                };
                if anm.len > 0 {
                    act_s.push(act_buf.len);
                    act_buf.append(anm[..]);
                    act_e.push(act_buf.len);
                    grd_off.push(g0);
                    grd_len.push(grd_idx.len - g0);
                }
            };
        } else { json::skip(jr); }
    };
    if !json::finish(jr) {
        fail(str("tla::emit_skeleton: malformed --skeleton-json for `", mod_name, "`: ", json::message(jr)), "<tla::emit_skeleton>", 1);
        return;
    }
    if act_s.len == 0 {
        fail(str("tla::emit_skeleton: could not extract any Next action disjuncts for `", mod_name, "`"), "<tla::emit_skeleton>", 1);
        return;
    }
    if ph_s.len == 0 {
        ph_s.push(ph_buf.len); ph_buf.append("Init"); ph_e.push(ph_buf.len);
        ph_s.push(ph_buf.len); ph_buf.append("Active"); ph_e.push(ph_buf.len);
        ph_s.push(ph_buf.len); ph_buf.append("Done"); ph_e.push(ph_buf.len);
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

    format(out, "pure fn ", mod_name, "_guard(p: ", mod_name, "_Phase, a: ", mod_name, "_Action) -> bool {\n    return match a {\n");
    for ai in 0..act_s.len {
        let anm = act_buf[act_s[ai]..act_e[ai]];
        format(out, "        ", mod_name, "_Action.", anm, " => ");
        let g0 = grd_off[ai];
        let gn = grd_len[ai];
        var matched_any = false;
        for gi in 0..gn {
            let pi = grd_idx[g0 + gi];
            if pi >= 0 && pi < ph_s.len {
                if matched_any { out.append(" || "); }
                format(out, "p == ", mod_name, "_Phase.", ph_buf[ph_s[pi]..ph_e[pi]]);
                matched_any = true;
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

    format(out, "#import tla;\n#check #run tla::check_skeleton_refines(\"", mod_name, "\", [");
    for ai in 0..act_s.len {
        if ai > 0 { out.append(", "); }
        format(out, "\"", act_buf[act_s[ai]..act_e[ai]], "\"");
    }
    out.append("]);\n");
    emit(out[..]);
}
