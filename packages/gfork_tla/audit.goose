// Stage 36B Track 3: Dual-Use PR-Review Audit & Parallel Native Subprocess Mutation Engine.
// Implements Fast Tier (<1 s), --deep parallel AST mutation (5-way exit classification),
// --faults / --unfair negative cases (0 temp .cfg files), --trace Reality Check, --base PR diff,
// and text / md (<=40 lines) / json / sarif formatters.
namespace gfork_tla;

import std;
import os;
import fs;
import path;
import proc;
import json;
import cas;
import csr;
import core;
import gfork_opt;
import gfork_pack.tar_util;

root struct AuditOpts {
    deep:        bool      = false,
    unfair:      bool      = false,
    has_base:    bool      = false,
    base_ref:    u8[>..]   = "",
    fail_on:     u8[>..]   = "",    // "", "error", "warn", "regression"
    format:      u8[>..]   = "text",
    max_states:  i64       = 50000,
    max_mutants: i64       = 32,
    workers:     i64       = 0,
    timeout_ms:  i64       = 30000,
    tlc_bin:     u8[>..]   = "",
    faults:      u8[][>..] = [],
    traces:      u8[][>..] = [],
    libs:        u8[][>..] = [],
    int32:       bool      = false,
}

// Per-item static-lint diagnostics (`B5`: surfaces `{action, var, line}` for `must_assign`/`must_prime`).
struct LintDiag {
    line:     i64    = 0,
    act_len:  i64    = 0,
    act_buf:  u8[96] = [0; 96],
    var_len:  i64    = 0,
    var_buf:  u8[64] = [0; 64],
}

// Per-survivor mutant diagnostics (`CP-153`: emitted in text, MD, JSON & SARIF with real line numbers).
struct SurvivorInfo {
    id:         i64    = -1,
    line:       i64    = 1,
    kind_len:   i64    = 0,
    kind_buf:   u8[32] = [0; 32],
    act_len:    i64    = 0,
    act_buf:    u8[96] = [0; 96],
}

fn surv_copy(dst: u8[:], src: const u8[:]) -> i64 {
    let n = if src.len < dst.len { src.len } else { dst.len };
    for i in 0..n { dst[i] = src[i]; }
    return n;
}

root struct AuditReport {
    ok:                    bool    = true,
    spec:                  u8[>..] = "",
    cfg:                   u8[>..] = "",
    err_msg:               u8[>..] = "",
    errors:                i64     = 0,
    warnings:              i64     = 0,
    states_distinct:       i64     = 0,
    states_generated:      i64     = 0,
    depth:                 i64     = 0,
    dead_actions:          i64     = 0,
    unreached_sometimes:   i64     = 0,
    fault_actions_count:   i64     = 0,
    post_fault_states:     i64     = 0,
    post_fault_unreached:  i64     = 0,
    vacuous_warn:          i64     = 0,
    vacuous_info:          i64     = 0,
    sole_blockers:         i64     = 0,
    must_assign:           i64     = 0,
    must_prime:            i64     = 0,
    must_assign_items:     LintDiag[>..] = [],
    must_prime_items:      LintDiag[>..] = [],
    vacuous_fairness:      i64     = 0,
    const_vars:            i64     = 0,
    coi_bloat_vars:        i64     = 0,
    unlisted_preds:        i64     = 0,
    symmetry_hints:        i64     = 0,
    faults_checked:        i64     = 0,
    faults_killed:         i64     = 0,
    faults_uncaught:       i64     = 0,
    unfair_checked:        bool    = false,
    unfair_failed:         bool    = false,
    mutants_total:         i64     = 0,
    mutants_killed:        i64     = 0,
    mutants_survived:      i64     = 0,
    mutants_invalid:       i64     = 0,
    mutants_budget:        i64     = 0,
    mutants_dead_skipped:  i64     = 0,
    survivors:             SurvivorInfo[>..] = [],
    traces_checked:        i64     = 0,
    traces_failed:         i64     = 0,
    trace_cand_cap_hits:   i64     = 0,
    has_base_diff:         bool    = false,
    base_states_distinct:  i64     = 0,
    regressions:           i64     = 0,
    z3_tautologies:        i64     = 0,
    z3_subsumed:           i64     = 0,
    z3_init_unsat:         i64     = 0,
    z3_detail:             u8[>..] = "",
    raw_fast_json:         u8[>..] = "",
    dead_action_names:     u8[>..] = "",
    summary_text:          u8[>..] = "",
    summary_md:            u8[>..] = "",
    summary_json:          u8[>..] = "",
    summary_sarif:         u8[>..] = "",
    sarif_results:         u8[>..] = "",
}

struct MutantJob {
    caller_tid: i64,
    tlc:        u8[],
    spec:       u8[],
    cfg:        u8[],
    libs:       u8[][],
    int32:      bool,
    max_states: i64,
    timeout_ms: i64,
    ids:        i64[],
}

struct MutantRes {
    killed:       i64,
    survived:     i64,
    invalid:      i64,
    budget:       i64,
    survived_ids: i64[],
}

fn run_mutant_batch(tlc: const u8[:], spec: const u8[:], cfg: const u8[:],
                    libs: const (const u8[:])[:], int32_m: bool,
                    max_states: i64, timeout_ms: i64, ids: i64[:]) -> MutantRes {
    var killed: i64 = 0;
    var survived: i64 = 0;
    var invalid: i64 = 0;
    var budget: i64 = 0;
    var surv_ids: i64[>..] = [];
    if ids.len == 0 {
        return MutantRes { killed: 0, survived: 0, invalid: 0, budget: 0, survived_ids: [] };
    }
    let ms_s = str(max_states);
    var done: bool[>..] = [];
    done.resize(ids.len, false);

    // Stage 50A-1: Single in-process `--mutant-batch` spawn per worker (kills 99/100 Win32 spawns -> 4-8x E2E!).
    var csv: u8[>..] = [];
    for ii in 0..ids.len {
        if ii > 0 { csv.push(','); }
        format(csv, ids[ii]);
    }
    var bav: (const u8[:])[>..] = [tlc, "--exact", "--mutant-batch", csv[..]];
    if int32_m { bav.push("--int32"); }
    for lb in libs { bav.push("--lib"); bav.push(lb); }
    if max_states > 0 { bav.push("--max-states"); bav.push(ms_s); }
    bav.push(spec);
    if cfg.len > 0 { bav.push(cfg); }
    var bout: u8[>..] = [];
    var berr: u8[>..] = [];
    let batch_tmo = if timeout_ms > 0 { min(timeout_ms * max(2, ids.len), 300000) } else { 0 };
    let _ = proc::run_args(bav, bout, berr, "", "", batch_tmo);
    if bout.len > 0 {
        var bids: i64[>..] = [];
        var brcs: i64[>..] = [];
        parse_mutant_batch_jsonl(bout[..], bids, brcs);
        for bi in 0..bids.len {
            let mid = bids[bi];
            let mrc = brcs[bi];
            for ii in 0..ids.len {
                if ids[ii] == mid && !done[ii] {
                    done[ii] = true;
                    if mrc == 12 { killed += 1; }
                    else if mrc == 2 { invalid += 1; }
                    else if mrc == 0 { survived += 1; surv_ids.push(mid); }
                    else { budget += 1; }
                    break;
                }
            }
        }
    }
    // Fail-closed per-mutant fallback for any IDs not emitted (e.g. if a runtime eval error exited mid-batch).
    for ii in 0..ids.len {
        if done[ii] { continue; }
        let mid = ids[ii];
        let mid_s = str(mid);
        var av: (const u8[:])[>..] = [tlc, "--exact", "--mutant-id", mid_s, "--format=json"];
        if int32_m { av.push("--int32"); }
        for lb in libs { av.push("--lib"); av.push(lb); }
        if max_states > 0 { av.push("--max-states"); av.push(ms_s); }
        av.push(spec);
        if cfg.len > 0 { av.push(cfg); }
        var out: u8[>..] = [];
        var err: u8[>..] = [];
        let rc = proc::run_args(av, out, err, "", "", timeout_ms);
        if rc == 12 { killed += 1; }
        else if rc == 2 { invalid += 1; }
        else if rc == 0 { survived += 1; surv_ids.push(mid); }
        else { budget += 1; }
    }
    return MutantRes { killed: killed, survived: survived, invalid: invalid, budget: budget, survived_ids: surv_ids[..] };
}

#if TARGET_OS != "wasi" {
thread_fn mutant_worker(wid: i64) {
    let _ = wid;
    let job = mget<MutantJob>();
    var lviews: (const u8[:])[>..] = [];
    for lb in job.libs { lviews.push(lb[..]); }
    let res = run_mutant_batch(job.tlc, job.spec, job.cfg, lviews[..], job.int32, job.max_states, job.timeout_ms, job.ids);
    let _ = mput(job.caller_tid, res);
}
}

fn parse_fast_audit_json(raw: const u8[:], rep: AuditReport&) -> bool {
    var r = json::reader(raw);
    if json::peek(r) != '{' { return false; }
    var sbuf: u8[>..] = [];
    var dead_names: u8[>..] = [];
    json::each_member(r) { key =>
        if key == "states_distinct" { rep.states_distinct = json::read_int(r); }
        else if key == "states_generated" { rep.states_generated = json::read_int(r); }
        else if key == "depth" { rep.depth = json::read_int(r); }
        else if key == "dead_actions" {
            json::each_element(r) {
                sbuf.clear();
                let nm = json::read_string(r, sbuf);
                rep.dead_actions += 1;
                if dead_names.len > 0 { dead_names.push('\n'); }
                dead_names.append(nm);
            };
        } else if key == "unreached_sometimes" {
            json::each_element(r) { json::skip(r); rep.unreached_sometimes += 1; };
        } else if key == "vacuous_clauses" {
            json::each_element(r) {
                var is_info = false;
                json::each_member(r) { fk =>
                    if fk == "severity" {
                        sbuf.clear();
                        if json::read_string(r, sbuf) == "info" { is_info = true; }
                    } else { json::skip(r); }
                };
                if is_info { rep.vacuous_info += 1; } else { rep.vacuous_warn += 1; }
            };
        } else if key == "sole_blockers" {
            json::each_element(r) { json::skip(r); rep.sole_blockers += 1; };
        } else if key == "must_assign" {
            json::each_element(r) {
                var ld = LintDiag { .. };
                json::each_member(r) { fk =>
                    if fk == "action" { sbuf.clear(); ld.act_len = surv_copy(ld.act_buf[..], json::read_string(r, sbuf)); }
                    else if fk == "var" { sbuf.clear(); ld.var_len = surv_copy(ld.var_buf[..], json::read_string(r, sbuf)); }
                    else if fk == "line" { ld.line = json::read_int(r); }
                    else { json::skip(r); }
                };
                rep.must_assign_items.push(ld);
                rep.must_assign += 1;
            };
        } else if key == "must_prime" {
            json::each_element(r) {
                var ld = LintDiag { .. };
                json::each_member(r) { fk =>
                    if fk == "action" { sbuf.clear(); ld.act_len = surv_copy(ld.act_buf[..], json::read_string(r, sbuf)); }
                    else if fk == "var" { sbuf.clear(); ld.var_len = surv_copy(ld.var_buf[..], json::read_string(r, sbuf)); }
                    else if fk == "line" { ld.line = json::read_int(r); }
                    else { json::skip(r); }
                };
                rep.must_prime_items.push(ld);
                rep.must_prime += 1;
            };
        } else if key == "vacuous_fairness" {
            json::each_element(r) { json::skip(r); rep.vacuous_fairness += 1; };
        } else if key == "const_vars" {
            json::each_element(r) { json::skip(r); rep.const_vars += 1; };
        } else if key == "coi_bloat_vars" {
            json::each_element(r) { json::skip(r); rep.coi_bloat_vars += 1; };
        } else if key == "unlisted_preds" {
            json::each_element(r) { json::skip(r); rep.unlisted_preds += 1; };
        } else if key == "symmetry_hints" {
            json::each_element(r) { json::skip(r); rep.symmetry_hints += 1; };
        } else if key == "fault_actions" {
            json::each_element(r) { json::skip(r); rep.fault_actions_count += 1; };
        } else if key == "post_fault_states" {
            rep.post_fault_states = json::read_int(r);
        } else if key == "post_fault_unreached_sometimes" {
            json::each_element(r) { json::skip(r); rep.post_fault_unreached += 1; };
        } else if key == "mutants" {
            json::each_member(r) { mk =>
                if mk == "survived" { rep.mutants_survived = json::read_int(r); }
                else { json::skip(r); }
            };
        } else if key == "z3_tautologies" {
            rep.z3_tautologies = json::read_int(r);
        } else if key == "z3_subsumed" {
            rep.z3_subsumed = json::read_int(r);
        } else if key == "z3_init_unsat" {
            rep.z3_init_unsat = json::read_int(r);
        } else {
            json::skip(r);
        }
    };
    rep.dead_action_names.clear();
    rep.dead_action_names.append(dead_names);
    return json::finish(r);
}

fn name_in_newline_list(list: const u8[:], needle: const u8[:]) -> bool {
    var p: i64 = 0;
    while p < list.len {
        let rel = find_byte(list[p..], '\n');
        let e = if rel < 0 { list.len } else { p + rel };
        if list[p..e] == needle { return true; }
        p = if e < list.len { e + 1 } else { e };
    }
    return false;
}

fn trim_crlf(s: const u8[:]) -> const u8[:] {
    var e = s.len;
    while e > 0 && (s[e - 1] == '\n' || s[e - 1] == '\r' || s[e - 1] == ' ') { e -= 1; }
    return s[..e];
}

fn detect_git_merge_base(out_ref: u8[>..]&) -> bool {
    out_ref.clear();
    let cands: (const u8[:])[] = ["origin/main", "origin/master", "main", "master"];
    for c in cands {
        var out: u8[>..] = [];
        var err: u8[>..] = [];
        let rc = proc::run_args(["git", "merge-base", "HEAD", c], out, err, "", "", 5000);
        if rc == 0 && out.len > 0 {
            let trimmed = trim_crlf(out);
            if trimmed.len > 0 { out_ref.append(trimmed); return true; }
        }
    }
    return false;
}

// Resolve `path` to a git repo-root-relative POSIX path (works from subdirectories and on absolute paths).
fn resolve_git_rel_path(p: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var norm: u8[>..] = [];
    for c in p { norm.push(if c == '\\' { '/' } else { c }); }
    var abs_p: u8[>..] = [];
    let is_abs = (norm.len >= 1 && norm[0] == '/') || (norm.len >= 3 && norm[1] == ':' && norm[2] == '/');
    if is_abs {
        abs_p.append(norm);
    } else {
        var pref: u8[>..] = [];
        var perr: u8[>..] = [];
        let prc = proc::run_args(["git", "rev-parse", "--show-prefix"], pref, perr, "", "", 5000);
        if prc != 0 { return false; }
        let pt = trim_crlf(pref);
        var start: i64 = 0;
        while start + 2 <= norm.len && norm[start] == '.' && norm[start + 1] == '/' {
            start += 2;
            while start < norm.len && norm[start] == '/' { start += 1; }
        }
        let rel = norm[start..];
        if rel.len == 0 || (rel.len >= 2 && rel[1] == ':') { return false; }
        path::join(out, pt, rel);
        return true;
    }
    // Absolute path: strip `git rev-parse --show-toplevel` prefix (case-insensitive drive letter on Windows).
    var top: u8[>..] = [];
    var terr: u8[>..] = [];
    if proc::run_args(["git", "rev-parse", "--show-toplevel"], top, terr, "", "", 5000) != 0 { return false; }
    let tt = trim_crlf(top);
    var tnorm: u8[>..] = [];
    for c in tt { tnorm.push(if c == '\\' { '/' } else { c }); }
    if abs_p.len <= tnorm.len { return false; }
    for i in 0..tnorm.len {
        var a = abs_p[i];
        var b = tnorm[i];
        if TARGET_OS == "windows" {
            if a >= 'A' && a <= 'Z' { a += 32; }
            if b >= 'A' && b <= 'Z' { b += 32; }
        }
        if a != b { return false; }
    }
    var s = tnorm.len;
    if tnorm.len > 0 && tnorm[tnorm.len - 1] != '/' {
        if s >= abs_p.len || abs_p[s] != '/' { return false; }
        s += 1;
    }
    out.append(abs_p[s..]);
    return out.len > 0;
}

fn run_base_audit(tlc_bin: const u8[:], spec: const u8[:], cfg: const u8[:], base_ref_in: const u8[:],
                  timeout_ms: i64, libs: const (u8[])[:], int32: bool,
                  base_rep: AuditReport&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    // JSON baseline file shortcut
    if base_ref_in.len > 0 && ends_with(base_ref_in, ".json") {
        if !file_exists(base_ref_in) {
            format(err_out, "base audit JSON not found: ", base_ref_in);
            return false;
        }
        var raw: u8[>..] = [];
        if !read_file(base_ref_in, raw) || !parse_fast_audit_json(raw, base_rep) {
            format(err_out, "invalid base audit JSON: ", base_ref_in);
            return false;
        }
        return true;
    }
    var ref_s: u8[>..] = [];
    if base_ref_in.len > 0 {
        if base_ref_in[0] == '-' {
            format(err_out, "invalid --base git ref (cannot start with '-'): ", base_ref_in);
            return false;
        }
        // Validate and resolve to an exact commit hash (eliminates git option injection).
        var vout: u8[>..] = [];
        var verr: u8[>..] = [];
        let vrc = proc::run_args(["git", "rev-parse", "--verify", "--quiet", str(base_ref_in, "^{commit}")], vout, verr, "", "", 5000);
        if vrc != 0 || trim_crlf(vout).len == 0 {
            format(err_out, "unknown --base git commit/ref: ", base_ref_in);
            return false;
        }
        ref_s.append(trim_crlf(vout));
    } else if !detect_git_merge_base(ref_s) {
        err_out.append("--base: could not auto-detect git merge-base (checked origin/main, origin/master, main, master)");
        return false;
    }

    var g_spec: u8[>..] = [];
    var g_cfg: u8[>..] = [];
    if !resolve_git_rel_path(spec, g_spec) {
        format(err_out, "--base: spec path is outside current git repository: ", spec);
        return false;
    }
    if cfg.len > 0 { let _ = resolve_git_rel_path(cfg, g_cfg); }

    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var work: u8[>..] = [];
    fs::join(work, td, str("gfork_tla_base_", clock_ns()));
    let _ = make_dir(work);
    defer { let _ = fs::remove_tree(work); }

    // Extract base spec directory cleanly via `git archive <commit> -- <dir>` (handles multi-module EXTENDS),
    // never archiving the whole repository when spec lives at repo root (falls back to `git show`).
    let sdir = dir_of(g_spec);
    var b_spec: u8[>..] = [];
    var b_cfg: u8[>..] = [];
    var arc_ok = false;
    if sdir.len > 0 {
        var tar_path: u8[>..] = [];
        fs::join(tar_path, work, "base.tar");
        var a_out: u8[>..] = [];
        var a_err: u8[>..] = [];
        if proc::run_args(["git", "archive", "--format=tar", "-o", tar_path, ref_s, "--", sdir], a_out, a_err, "", "", 10000) == 0 && file_exists(tar_path) {
            var tar_raw: u8[>..] = [];
            if read_file(tar_path[..], tar_raw) && tar_util::tar_extract_to_dir(tar_raw[..], work[..]) {
                fs::join(b_spec, work, g_spec);
                if g_cfg.len > 0 { fs::join(b_cfg, work, g_cfg); }
                if file_exists(b_spec) { arc_ok = true; }
            }
        }
    }
    if !arc_ok {
        var spec_bytes: u8[>..] = [];
        var e1: u8[>..] = [];
        if proc::run_args(["git", "show", str(ref_s, ":", g_spec)], spec_bytes, e1, "", "", 5000) != 0 {
            format(err_out, "--base: failed reading ", g_spec, " at ", ref_s);
            return false;
        }
        b_spec.clear();
        fs::join(b_spec, work, base_name(g_spec));
        let _ = write_file(b_spec, spec_bytes);
        if g_cfg.len > 0 {
            var cfg_bytes: u8[>..] = [];
            var e2: u8[>..] = [];
            if proc::run_args(["git", "show", str(ref_s, ":", g_cfg)], cfg_bytes, e2, "", "", 5000) == 0 {
                b_cfg.clear();
                fs::join(b_cfg, work, base_name(g_cfg));
                let _ = write_file(b_cfg, cfg_bytes);
            }
        }
    }
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    var av: (const u8[:])[>..] = [tlc_bin, "--audit-json"];
    if int32 { av.push("--int32"); }
    for lb in libs {
        if lb.len > 0 { av.push("--lib"); av.push(lb[..]); }
    }
    av.push(b_spec);
    if b_cfg.len > 0 && file_exists(b_cfg) { av.push(b_cfg); }
    let rc = proc::run_args(av, out, err, "", "", timeout_ms);
    if rc != 0 {
        format(err_out, "--base: baseline audit failed (rc=", rc, ")");
        return false;
    }
    if !parse_fast_audit_json(out, base_rep) {
        err_out.append("--base: failed parsing baseline --audit-json output");
        return false;
    }
    return true;
}

fn format_audit_outputs(rep: AuditReport&) {
    let spec_lbl: const u8[:] = if rep.spec.len > 0 { rep.spec } else { "<spec>" };

    // 1. Concise human text summary
    var txt: u8[>..] = [];
    format(txt, "TLA+ Audit: ", spec_lbl, " [", if rep.ok { "PASS" } else { "FAIL" }, "]\n");
    if rep.err_msg.len > 0 {
        format(txt, "  error: ", rep.err_msg, "\n");
    }
    format(txt, "  states: ", rep.states_distinct, " distinct (", rep.states_generated, " gen, depth ", rep.depth, ")\n");
    format(txt, "  fast-tier: dead_actions=", rep.dead_actions,
           ", unreached_sometimes=", rep.unreached_sometimes,
           ", vacuous=", rep.vacuous_warn, "w/", rep.vacuous_info, "i",
           ", must_assign=", rep.must_assign,
           ", must_prime=", rep.must_prime,
           ", vacuous_fairness=", rep.vacuous_fairness, "\n");
    for ld in rep.must_assign_items {
        format(txt, "    must_assign: action `", ld.act_buf[..ld.act_len], "` may leave `",
               ld.var_buf[..ld.var_len], "` unassigned (fix: UNCHANGED ", ld.var_buf[..ld.var_len], ")\n");
    }
    for ld in rep.must_prime_items {
        format(txt, "    must_prime: action `", ld.act_buf[..ld.act_len], "` compares unprimed `",
               ld.var_buf[..ld.var_len], "` at line ", ld.line, "\n");
    }
    format(txt, "  hygiene: const_vars=", rep.const_vars,
           ", coi_bloat=", rep.coi_bloat_vars,
           ", unlisted_preds=", rep.unlisted_preds,
           ", symmetry_hints=", rep.symmetry_hints, "\n");
    if rep.faults_checked > 0 {
        format(txt, "  faults: ", rep.faults_killed, "/", rep.faults_checked, " killed (", rep.faults_uncaught, " uncaught)\n");
    }
    if rep.unfair_checked {
        format(txt, "  unfair: ", if rep.unfair_failed { "liveness failed as expected" } else { "ERROR: passed without fairness" }, "\n");
    }
    if rep.mutants_total > 0 {
        let denom = rep.mutants_killed + rep.mutants_survived + rep.mutants_budget;
        let pct = if denom > 0 { (rep.mutants_killed * 100) / denom } else { 100 };
        format(txt, "  mutants: ", rep.mutants_killed, "/", denom, " killed (", pct, "%), ",
               rep.mutants_survived, " survived, ", rep.mutants_invalid, " invalid, ",
               rep.mutants_budget, " budget, ", rep.mutants_dead_skipped, " dead-skipped\n");
        for sv in rep.survivors {
            format(txt, "    survivor #", sv.id, ": ", sv.kind_buf[..sv.kind_len],
                   " in action `", sv.act_buf[..sv.act_len], "` (line ", sv.line, ")\n");
        }
    }
    if rep.fault_actions_count > 0 {
        format(txt, "  post-fault: ", rep.post_fault_states, " states, unreached_sometimes=", rep.post_fault_unreached, "\n");
    }
    if rep.traces_checked > 0 {
        format(txt, "  traces: ", rep.traces_checked - rep.traces_failed, "/", rep.traces_checked,
               " valid (cand_cap_hits=", rep.trace_cand_cap_hits, ")\n");
    }
    if rep.z3_tautologies + rep.z3_subsumed + rep.z3_init_unsat > 0 {
        format(txt, "  z3-audit: tautologies=", rep.z3_tautologies,
               ", subsumed=", rep.z3_subsumed, ", init_unsat_core=", rep.z3_init_unsat);
        if rep.z3_detail.len > 0 { format(txt, " (", rep.z3_detail, ")"); }
        txt.push('\n');
    }
    if rep.has_base_diff {
        format(txt, "  base-diff: base_states=", rep.base_states_distinct, " -> ", rep.states_distinct,
               ", regressions=", rep.regressions, "\n");
    }
    format(txt, "  verdict: errors=", rep.errors, ", warnings=", rep.warnings, "\n");
    rep.summary_text.clear();
    rep.summary_text.append(txt);

    // 2. PR Markdown summary (strictly capped <= 40 lines!)
    var md: u8[>..] = [];
    format(md, "### Gfork TLA+ Audit: `", base_name(spec_lbl), "` — ", if rep.ok { "PASS" } else { "**FAIL**" }, "\n\n");
    if rep.err_msg.len > 0 {
        let nl = find_byte(rep.err_msg, '\n');
        let first_ln = if nl >= 0 { rep.err_msg[..nl] } else { rep.err_msg[..] };
        format(md, "> **Error**: ", first_ln, "\n\n");
    }
    md.append("| Check | Result | Notes |\n| --- | ---: | --- |\n");
    format(md, "| Distinct States / Depth | `", rep.states_distinct, "` / `", rep.depth, "` | ");
    if rep.has_base_diff { format(md, "base: `", rep.base_states_distinct, "`"); } else { md.append("exact BFS"); }
    md.append(" |\n");
    format(md, "| Dead Actions / `@sometimes` | `", rep.dead_actions, "` / `", rep.unreached_sometimes, "` | ",
           if rep.dead_actions == 0 && rep.unreached_sometimes == 0 { "OK" } else { "check guards/witnesses" }, " |\n");
    format(md, "| Vacuous Clauses | `", rep.vacuous_warn, "` warn (`", rep.vacuous_info, "` info) | `P => Q` / `\\A` |\n");
    format(md, "| Static Lint (`Assign`/`Prime`/`Fair`) | `", rep.must_assign, "` / `", rep.must_prime, "` / `", rep.vacuous_fairness, "` | static AST |\n");
    let show_ma = if rep.must_assign_items.len > 4 { 4 } else { rep.must_assign_items.len };
    for mi in 0..show_ma {
        let ld = rep.must_assign_items[mi];
        format(md, "| `must_assign` | `", ld.act_buf[..ld.act_len], "` | unassigned `", ld.var_buf[..ld.var_len], "` |\n");
    }
    let show_mp = if rep.must_prime_items.len > 4 { 4 } else { rep.must_prime_items.len };
    for mi in 0..show_mp {
        let ld = rep.must_prime_items[mi];
        format(md, "| `must_prime` | `", ld.act_buf[..ld.act_len], "` | unprimed `", ld.var_buf[..ld.var_len], "` L", ld.line, " |\n");
    }
    format(md, "| Var Hygiene (`Const`/`COI`/`Unlisted`) | `", rep.const_vars, "` / `", rep.coi_bloat_vars, "` / `", rep.unlisted_preds, "` | hints: `", rep.symmetry_hints, "` sym |\n");
    if rep.faults_checked > 0 {
        format(md, "| Seeded Faults | `", rep.faults_killed, "/", rep.faults_checked, "` killed | uncaught: `", rep.faults_uncaught, "` |\n");
    }
    if rep.unfair_checked {
        format(md, "| Unfair Liveness Check | ", if rep.unfair_failed { "KILLED" } else { "**SURVIVED**" }, " | `--unfair` |\n");
    }
    if rep.mutants_total > 0 {
        let denom = rep.mutants_killed + rep.mutants_survived + rep.mutants_budget;
        format(md, "| AST Mutants (`--deep`) | `", rep.mutants_killed, "/", denom, "` killed | surv=`", rep.mutants_survived, "` inv=`", rep.mutants_invalid, "` bud=`", rep.mutants_budget, "` skip=`", rep.mutants_dead_skipped, "` |\n");
        let show_s = if rep.survivors.len > 8 { 8 } else { rep.survivors.len };
        for si in 0..show_s {
            let sv = rep.survivors[si];
            format(md, "| Survivor `#", sv.id, "` | `", sv.kind_buf[..sv.kind_len], "` | `", sv.act_buf[..sv.act_len], "` L", sv.line, " |\n");
        }
    }
    if rep.fault_actions_count > 0 {
        format(md, "| Post-Fault Recovery | `", rep.post_fault_states, "` states | unreached_sometimes=`", rep.post_fault_unreached, "` |\n");
    }
    if rep.traces_checked > 0 {
        format(md, "| Production Traces | `", rep.traces_checked - rep.traces_failed, "/", rep.traces_checked, "` valid | cap_hits=`", rep.trace_cand_cap_hits, "` |\n");
    }
    if rep.z3_tautologies + rep.z3_subsumed + rep.z3_init_unsat > 0 {
        format(md, "| Z3 Spec Audit | taut=`", rep.z3_tautologies, "` sub=`", rep.z3_subsumed, "` unsat=`", rep.z3_init_unsat, "` | `prove_spec` |\n");
    }
    format(md, "\n**Errors**: `", rep.errors, "` · **Warnings**: `", rep.warnings, "`");
    if rep.has_base_diff { format(md, " · **Regressions**: `", rep.regressions, "`"); }
    md.push('\n');
    rep.summary_md.clear();
    rep.summary_md.append(md);

    // 3. Machine-readable JSON
    var j: u8[>..] = [];
    format(j, "{\"ok\":", if rep.ok { "true" } else { "false" }, ",\"spec\":");
    json_esc_into(j, spec_lbl);
    if rep.err_msg.len > 0 {
        j.append(",\"error\":");
        json_esc_into(j, rep.err_msg);
    }
    format(j, ",\"errors\":", rep.errors, ",\"warnings\":", rep.warnings,
           ",\"states_distinct\":", rep.states_distinct, ",\"states_generated\":", rep.states_generated,
           ",\"depth\":", rep.depth,
           ",\"dead_actions\":", rep.dead_actions,
           ",\"unreached_sometimes\":", rep.unreached_sometimes,
           ",\"fault_actions\":", rep.fault_actions_count,
           ",\"post_fault_states\":", rep.post_fault_states,
           ",\"post_fault_unreached\":", rep.post_fault_unreached,
           ",\"vacuous_warn\":", rep.vacuous_warn, ",\"vacuous_info\":", rep.vacuous_info,
           ",\"sole_blockers\":", rep.sole_blockers,
           ",\"must_assign\":", rep.must_assign, ",\"must_prime\":", rep.must_prime,
           ",\"vacuous_fairness\":", rep.vacuous_fairness,
           ",\"const_vars\":", rep.const_vars, ",\"coi_bloat_vars\":", rep.coi_bloat_vars,
           ",\"unlisted_preds\":", rep.unlisted_preds, ",\"symmetry_hints\":", rep.symmetry_hints,
           ",\"faults_checked\":", rep.faults_checked, ",\"faults_killed\":", rep.faults_killed, ",\"faults_uncaught\":", rep.faults_uncaught,
           ",\"unfair_checked\":", if rep.unfair_checked { "true" } else { "false" },
           ",\"unfair_failed\":", if rep.unfair_failed { "true" } else { "false" },
           ",\"mutants\":{\"total\":", rep.mutants_total, ",\"killed\":", rep.mutants_killed,
           ",\"survived\":", rep.mutants_survived, ",\"invalid\":", rep.mutants_invalid,
           ",\"budget\":", rep.mutants_budget, ",\"dead_skipped\":", rep.mutants_dead_skipped, ",\"survivors\":[");
    for si in 0..rep.survivors.len {
        let sv = rep.survivors[si];
        if si > 0 { j.push(','); }
        format(j, "{\"id\":", sv.id, ",\"kind\":");
        json_esc_into(j, sv.kind_buf[..sv.kind_len]);
        j.append(",\"action\":");
        json_esc_into(j, sv.act_buf[..sv.act_len]);
        format(j, ",\"line\":", sv.line, "}");
    }
    format(j, "]}",
           ",\"z3_tautologies\":", rep.z3_tautologies,
           ",\"z3_subsumed\":", rep.z3_subsumed,
           ",\"z3_init_unsat\":", rep.z3_init_unsat,
           ",\"traces\":{\"checked\":", rep.traces_checked, ",\"failed\":", rep.traces_failed,
           ",\"cand_cap_hits\":", rep.trace_cand_cap_hits, "}",
           ",\"regressions\":", rep.regressions, "}");
    rep.summary_json.clear();
    rep.summary_json.append(j);

    // 4. SARIF 2.1.0 (also retains raw `sarif_results` for multi-spec directory merging!)
    var res_items: u8[>..] = [];
    var first_r = true;
    fn push_sarif_at(buf: u8[>..]&, first: bool&, spec_p: const u8[:], rule_id: const u8[:], lvl: const u8[:], msg: const u8[:], line: i64) {
        if !first { buf.push(','); }
        first = false;
        let ln = if line > 0 { line } else { 1 };
        buf.append("{\"ruleId\":");
        json_esc_into(buf, rule_id);
        format(buf, ",\"level\":\"", lvl, "\",\"message\":{\"text\":");
        json_esc_into(buf, msg);
        buf.append("},\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":");
        json_esc_into(buf, spec_p);
        format(buf, "},\"region\":{\"startLine\":", ln, ",\"startColumn\":1}}}]}");
    }
    fn push_sarif(buf: u8[>..]&, first: bool&, spec_p: const u8[:], rule_id: const u8[:], lvl: const u8[:], msg: const u8[:]) {
        push_sarif_at(buf, first, spec_p, rule_id, lvl, msg, 1);
    }
    if rep.err_msg.len > 0 { push_sarif(res_items, first_r, spec_lbl, "tla/audit/error", "error", rep.err_msg); }
    if rep.dead_actions > 0 { push_sarif(res_items, first_r, spec_lbl, "tla/audit/dead-action", "warning", str(rep.dead_actions, " dead action(s) never fired")); }
    if rep.unreached_sometimes > 0 { push_sarif(res_items, first_r, spec_lbl, "tla/audit/unreached-sometimes", "error", str(rep.unreached_sometimes, " @sometimes witness(es) never reached")); }
    if rep.post_fault_unreached > 0 { push_sarif(res_items, first_r, spec_lbl, "tla/audit/post-fault-unreached", "warning", str(rep.post_fault_unreached, " @sometimes recovery witness(es) never reached after fault")); }
    if rep.vacuous_warn > 0 { push_sarif(res_items, first_r, spec_lbl, "tla/audit/vacuous-clause", "warning", str(rep.vacuous_warn, " vacuous implication/forall clause(s)")); }
    if rep.faults_uncaught > 0 { push_sarif(res_items, first_r, spec_lbl, "tla/audit/uncaught-fault", "error", str(rep.faults_uncaught, " seeded fault(s) were not caught")); }
    if rep.unfair_checked && !rep.unfair_failed { push_sarif(res_items, first_r, spec_lbl, "tla/audit/unfair-passed", "error", "liveness passed without fairness (--unfair)"); }
    if rep.survivors.len > 0 {
        for sv in rep.survivors {
            push_sarif_at(res_items, first_r, spec_lbl, "tla/audit/surviving-mutant", "warning",
                          str("surviving mutant #", sv.id, " (", sv.kind_buf[..sv.kind_len],
                              ") in action `", sv.act_buf[..sv.act_len], "`"), sv.line);
        }
    } else if rep.mutants_survived > 0 {
        push_sarif(res_items, first_r, spec_lbl, "tla/audit/surviving-mutant", "warning", str(rep.mutants_survived, " AST mutant(s) survived"));
    }
    if rep.traces_failed > 0 { push_sarif(res_items, first_r, spec_lbl, "tla/audit/trace-failed", "error", str(rep.traces_failed, " production trace(s) violated spec")); }
    if rep.coi_bloat_vars > 0 { push_sarif(res_items, first_r, spec_lbl, "tla/audit/coi-bloat", "warning", str(rep.coi_bloat_vars, " state variable(s) unread by any invariant/property/witness")); }
    if rep.z3_tautologies > 0 { push_sarif(res_items, first_r, spec_lbl, "tla/audit/z3-tautology", "warning", str(rep.z3_tautologies, " Z3-proved tautology invariant(s)")); }
    if rep.z3_subsumed > 0 { push_sarif(res_items, first_r, spec_lbl, "tla/audit/z3-subsumed", "warning", str(rep.z3_subsumed, " Z3-proved subsumed invariant(s)")); }
    if rep.z3_init_unsat > 0 { push_sarif(res_items, first_r, spec_lbl, "tla/audit/z3-init-unsat", "error", "Init is Z3-unsatisfiable (empty initial state set)"); }
    if rep.must_assign_items.len > 0 || rep.must_prime_items.len > 0 {
        for ld in rep.must_assign_items {
            push_sarif_at(res_items, first_r, spec_lbl, "tla/audit/must-assign", "warning",
                          str("action `", ld.act_buf[..ld.act_len], "` may leave `", ld.var_buf[..ld.var_len], "` unassigned"),
                          ld.line);
        }
        for ld in rep.must_prime_items {
            push_sarif_at(res_items, first_r, spec_lbl, "tla/audit/must-prime", "warning",
                          str("action `", ld.act_buf[..ld.act_len], "` writes unprimed `", ld.var_buf[..ld.var_len], "`"),
                          ld.line);
        }
    }
    if rep.vacuous_fairness > 0 || (rep.must_assign + rep.must_prime > 0 && rep.must_assign_items.len + rep.must_prime_items.len == 0) {
        push_sarif(res_items, first_r, spec_lbl, "tla/audit/static-lint", "warning",
                   str("static lint: must_assign=", rep.must_assign, " must_prime=", rep.must_prime, " vacuous_fairness=", rep.vacuous_fairness));
    }
    rep.sarif_results.clear();
    rep.sarif_results.append(res_items);

    var sf: u8[>..] = [];
    sf.append("{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"gfork-tla-audit\",\"rules\":[{\"id\":\"tla/audit/error\"},{\"id\":\"tla/audit/dead-action\"},{\"id\":\"tla/audit/unreached-sometimes\"},{\"id\":\"tla/audit/post-fault-unreached\"},{\"id\":\"tla/audit/vacuous-clause\"},{\"id\":\"tla/audit/uncaught-fault\"},{\"id\":\"tla/audit/unfair-passed\"},{\"id\":\"tla/audit/surviving-mutant\"},{\"id\":\"tla/audit/trace-failed\"},{\"id\":\"tla/audit/coi-bloat\"},{\"id\":\"tla/audit/static-lint\"}]}},\"results\":[");
    sf.append(res_items);
    sf.append("]}]}");
    rep.summary_sarif.clear();
    rep.summary_sarif.append(sf);
}

fn fail_audit(rep: AuditReport&, msg: const u8[:]) -> bool {
    rep.ok = false;
    rep.errors += 1;
    if rep.err_msg.len > 0 { rep.err_msg.append("; "); }
    rep.err_msg.append(msg);
    format_audit_outputs(rep);
    return false;
}

fn audit(spec: const u8[:], cfg: const u8[:], opts: const AuditOpts&, rep: AuditReport&) -> bool {
    rep.ok = true;
    rep.spec.clear(); rep.cfg.clear(); rep.err_msg.clear();
    rep.errors = 0; rep.warnings = 0;
    rep.states_distinct = 0; rep.states_generated = 0; rep.depth = 0;
    rep.dead_actions = 0; rep.unreached_sometimes = 0;
    rep.fault_actions_count = 0; rep.post_fault_states = 0; rep.post_fault_unreached = 0;
    rep.vacuous_warn = 0; rep.vacuous_info = 0;
    rep.sole_blockers = 0; rep.must_assign = 0; rep.must_prime = 0; rep.vacuous_fairness = 0;
    rep.const_vars = 0; rep.coi_bloat_vars = 0; rep.unlisted_preds = 0; rep.symmetry_hints = 0;
    rep.faults_checked = 0; rep.faults_killed = 0; rep.faults_uncaught = 0;
    rep.unfair_checked = false; rep.unfair_failed = false;
    rep.mutants_total = 0; rep.mutants_killed = 0; rep.mutants_survived = 0;
    rep.mutants_invalid = 0; rep.mutants_budget = 0; rep.mutants_dead_skipped = 0;
    rep.survivors.clear();
    rep.traces_checked = 0; rep.traces_failed = 0; rep.trace_cand_cap_hits = 0;
    rep.has_base_diff = false; rep.base_states_distinct = 0; rep.regressions = 0;
    rep.z3_tautologies = 0; rep.z3_subsumed = 0; rep.z3_init_unsat = 0; rep.z3_detail.clear();
    rep.raw_fast_json.clear(); rep.dead_action_names.clear();
    rep.summary_text.clear(); rep.summary_md.clear(); rep.summary_json.clear();
    rep.summary_sarif.clear(); rep.sarif_results.clear();

    if opts.fail_on.len > 0 && opts.fail_on != "error" && opts.fail_on != "warn" && opts.fail_on != "regression" {
        return fail_audit(rep, str("invalid --fail-on value '", opts.fail_on, "' (expected error|warn|regression)"));
    }

    let t = resolve_target(spec, cfg);
    if t.err.len > 0 { return fail_audit(rep, t.err); }
    rep.spec.append(t.spec);
    rep.cfg.append(t.cfg);
    let tools = discover_tools(opts.tlc_bin);
    if tools.tlc.len == 0 { return fail_audit(rep, "tlc binary not found"); }

    // 1. Fast Tier single-BFS + static audit (`tlc --audit-json`)
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    var av: (const u8[:])[>..] = [tools.tlc, "--audit-json"];
    if opts.int32 { av.push("--int32"); }
    for lb in opts.libs { av.push("--lib"); av.push(lb[..]); }
    av.push(t.spec);
    if t.cfg.len > 0 { av.push(t.cfg); }
    let rc = proc::run_args(av, out, err, "", "", opts.timeout_ms);
    if rc != 0 {
        if out.len > 0 { return fail_audit(rep, out); }
        if err.len > 0 { return fail_audit(rep, err); }
        return fail_audit(rep, str("baseline spec failed with rc=", rc));
    }
    rep.raw_fast_json.append(out);
    if !parse_fast_audit_json(out, rep) {
        return fail_audit(rep, "failed parsing --audit-json output");
    }

    // 1b. Stage 47B (`CP-168a`): Wire already-shipped Z3 `prove_spec` (`tautologies`/`subsumed`/`init_unsat_core`).
    if tools.tla2goose.len > 0 && tools.goose.len > 0 {
        let z3_tmo = if opts.timeout_ms > 0 && opts.timeout_ms < 5000 { opts.timeout_ms } else { 5000 };
        var zlibs: (const u8[:])[>..] = [];
        for lb in opts.libs { zlibs.push(lb[..]); }
        let zrc, zout = prove_spec_libs(t.spec, t.cfg, 2, 8, 1000000, "json", opts.tlc_bin, z3_tmo, zlibs[..]);
        if (zrc == 0 || zrc == 12) && zout.len > 0 && zout[0] == '{' {
            var zr = json::reader(zout);
            var zb: u8[>..] = [];
            json::each_member(zr) { zk =>
                if zk == "tautologies" {
                    json::each_element(zr) {
                        zb.clear();
                        let nm = json::read_string(zr, zb);
                        rep.z3_tautologies += 1;
                        if rep.z3_detail.len > 0 { rep.z3_detail.append(", "); }
                        format(rep.z3_detail, "tautology:", nm);
                    };
                } else if zk == "subsumed" {
                    json::each_element(zr) {
                        var inv_n: u8[>..] = [];
                        var by_n: u8[>..] = [];
                        json::each_member(zr) { sk =>
                            if sk == "inv" { zb.clear(); inv_n.append(json::read_string(zr, zb)); }
                            else if sk == "by" { zb.clear(); by_n.append(json::read_string(zr, zb)); }
                            else { json::skip(zr); }
                        };
                        rep.z3_subsumed += 1;
                        if rep.z3_detail.len > 0 { rep.z3_detail.append(", "); }
                        format(rep.z3_detail, inv_n, "<=", by_n);
                    };
                } else if zk == "init_unsat_core" {
                    var cnt: i64 = 0;
                    json::each_element(zr) { json::skip(zr); cnt += 1; };
                    if cnt > 0 { rep.z3_init_unsat += 1; }
                } else {
                    json::skip(zr);
                }
            };
        }
    }

    // 2. Negative-case `--faults Const=v1,v2` (uses `--override`: 0 temp `.cfg` files!; respects `{...}`/`<<...>>`)
    for fspec in opts.faults {
        let eq = find_byte(fspec, '=');
        if eq <= 0 || eq + 1 >= fspec.len {
            return fail_audit(rep, str("malformed --faults argument (expected Const=v1,v2): ", fspec));
        }
        let key = fspec[..eq];
        let vlist = fspec[eq + 1..];
        var vals = csr::CsrBytes {};
        split_tla_csv(vlist, vals);
        if csr::csr_len(vals) == 0 {
            return fail_audit(rep, str("empty value list in --faults: ", fspec));
        }
        for vi in 0..csr::csr_len(vals) {
            rep.faults_checked += 1;
            let ov = format_override_arg(t.cfg, str(key, "=", csr::csr_get(vals, vi)));
            var fav: (const u8[:])[>..] = [tools.tlc, "--exact", "--override", ov];
            if opts.int32 { fav.push("--int32"); }
            for lb in opts.libs { fav.push("--lib"); fav.push(lb[..]); }
            fav.push(t.spec);
            if t.cfg.len > 0 { fav.push(t.cfg); }
            var fout: u8[>..] = [];
            var ferr: u8[>..] = [];
            let frc = proc::run_args(fav, fout, ferr, "", "", opts.timeout_ms);
            if frc == 12 { rep.faults_killed += 1; } else { rep.faults_uncaught += 1; }
        }
    }

    // 3. Negative-case `--unfair` (liveness MUST fail without fairness; 0 temp `.cfg` files!)
    if opts.unfair {
        rep.unfair_checked = true;
        var uav: (const u8[:])[>..] = [tools.tlc, "--exact", "--unfair"];
        if opts.int32 { uav.push("--int32"); }
        for lb in opts.libs { uav.push("--lib"); uav.push(lb[..]); }
        uav.push(t.spec);
        if t.cfg.len > 0 { uav.push(t.cfg); }
        var uout: u8[>..] = [];
        var uerr: u8[>..] = [];
        let urc = proc::run_args(uav, uout, uerr, "", "", opts.timeout_ms);
        rep.unfair_failed = urc == 12;
    }

    // 4. Deep Tier (`--deep`): Parallel native subprocess AST mutation testing (5-way exit classification)
    if opts.deep {
        var mout: u8[>..] = [];
        var merr: u8[>..] = [];
        var mav: (const u8[:])[>..] = [tools.tlc, "--list-mutants"];
        if opts.int32 { mav.push("--int32"); }
        for lb in opts.libs { mav.push("--lib"); mav.push(lb[..]); }
        mav.push(t.spec);
        if t.cfg.len > 0 { mav.push(t.cfg); }
        if proc::run_args(mav, mout, merr, "", "", opts.timeout_ms) == 0 {
            var cand_ids: i64[>..] = [];
            var cand_kind_hash: u64[>..] = [];
            var cand_act_hash: u64[>..] = [];
            var all_meta: SurvivorInfo[>..] = [];
            var mr = json::reader(mout);
            var sbuf: u8[>..] = [];
            json::each_member(mr) { k =>
                if k == "mutants" {
                    json::each_element(mr) {
                        var mid: i64 = -1;
                        var mline: i64 = 1;
                        var mact: u8[>..] = [];
                        var mkind: u8[>..] = [];
                        json::each_member(mr) { mk =>
                            if mk == "id" { mid = json::read_int(mr); }
                            else if mk == "line" { mline = json::read_int(mr); }
                            else if mk == "action" { sbuf.clear(); mact.append(json::read_string(mr, sbuf)); }
                            else if mk == "kind" { sbuf.clear(); mkind.append(json::read_string(mr, sbuf)); }
                            else { json::skip(mr); }
                        };
                        if mid >= 0 {
                            rep.mutants_total += 1;
                            var si = SurvivorInfo { id: mid, line: if mline > 0 { mline } else { 1 } };
                            si.kind_len = surv_copy(si.kind_buf[..], mkind[..]);
                            si.act_len = surv_copy(si.act_buf[..], mact[..]);
                            all_meta.push(si);
                            if name_in_newline_list(rep.dead_action_names, mact) {
                                rep.mutants_dead_skipped += 1;
                            } else {
                                cand_ids.push(mid);
                                cand_kind_hash.push(hash(mkind[..]));
                                cand_act_hash.push(hash(mact[..]));
                            }
                        }
                    };
                } else { json::skip(mr); }
            };
            var lviews: (const u8[:])[>..] = [];
            for lb in opts.libs { lviews.push(lb[..]); }
            var surv_all_ids: i64[>..] = [];
            // Stage 44A: Stratified diversity selection via unified `gfork_opt::FalsifyCampaign` when candidates > `max_mutants`!
            var live_ids: i64[>..] = [];
            if cand_ids.len <= opts.max_mutants {
                for id in cand_ids { live_ids.push(id); }
            } else {
                var mcamp = gfork_opt::FalsifyCampaign {};
                gfork_opt::falsify_campaign_init(mcamp, max(8, opts.max_mutants), 2, 2, 4, 4401);
                var chosen: bool[>..] = [];
                chosen.resize(cand_ids.len, false);
                var g2: f64[2] = [0.0, 0.0];
                var d2: f64[2] = [0.0, 0.0];
                for ci in 0..cand_ids.len {
                    if live_ids.len >= opts.max_mutants { break; }
                    let kh = cand_kind_hash[ci];
                    let ah = cand_act_hash[ci];
                    let arm = (kh & 3) as! i64;
                    d2[0] = (ah & 1023) / 1024.0;
                    d2[1] = (kh & 1023) / 1024.0;
                    g2[0] = d2[0]; g2[1] = d2[1];
                    let improved = gfork_opt::falsify_campaign_rank_arm(mcamp, arm, 0.5, d2[..], g2[..], 1.0 / (ci + 1), ci as! u64);
                    if improved {
                        live_ids.push(cand_ids[ci]);
                        chosen[ci] = true;
                    }
                }
                for ci in 0..cand_ids.len {
                    if live_ids.len >= opts.max_mutants { break; }
                    if !chosen[ci] { live_ids.push(cand_ids[ci]); }
                }
            }
            #if TARGET_OS != "wasi" {
                let ht = hardware_threads();
                let nw_raw = if opts.workers > 0 { opts.workers } else if ht > 1 { ht } else { 1 };
                var nw = if nw_raw > 8 { 8 } else { nw_raw };
                if nw > live_ids.len { nw = live_ids.len; }
                if nw > 1 {
                    let my_tid = worker_id();
                    var tids: i64[>..] = [];
                    var spawned_ok = true;
                    for w in 0..nw {
                        let tid = thread_spawn(mutant_worker, w);
                        if tid < 0 { spawned_ok = false; break; }
                        tids.push(tid);
                    }
                    if spawned_ok && tids.len == nw {
                        var sent_n: i64 = 0;
                        for w in 0..nw {
                            var chunk: i64[>..] = [];
                            var idx = w;
                            while idx < live_ids.len { chunk.push(live_ids[idx]); idx += nw; }
                            let ok_put = mput(tids[w], MutantJob {
                                caller_tid: my_tid,
                                tlc: copy(tools.tlc), spec: copy(t.spec), cfg: copy(t.cfg),
                                libs: copy(opts.libs), int32: opts.int32,
                                max_states: opts.max_states, timeout_ms: opts.timeout_ms,
                                ids: chunk[..],
                            });
                            if ok_put {
                                sent_n += 1;
                            } else {
                                let mres = run_mutant_batch(tools.tlc, t.spec, t.cfg, lviews[..], opts.int32, opts.max_states, opts.timeout_ms, chunk);
                                rep.mutants_killed += mres.killed;
                                rep.mutants_survived += mres.survived;
                                rep.mutants_invalid += mres.invalid;
                                rep.mutants_budget += mres.budget;
                                for sid in mres.survived_ids { surv_all_ids.push(sid); }
                            }
                        }
                        for _ in 0..sent_n {
                            let mres = mget<MutantRes>();
                            rep.mutants_killed += mres.killed;
                            rep.mutants_survived += mres.survived;
                            rep.mutants_invalid += mres.invalid;
                            rep.mutants_budget += mres.budget;
                            for sid in mres.survived_ids { surv_all_ids.push(sid); }
                        }
                        for tid in tids { let _ = thread_wait(tid); }
                    } else {
                        for tid in tids {
                            let _ = mput(tid, MutantJob { caller_tid: my_tid, tlc: "", spec: "", cfg: "", libs: [], int32: false, max_states: 0, timeout_ms: 0, ids: [] });
                            let _ = mget<MutantRes>();
                            let _ = thread_wait(tid);
                        }
                        let mres = run_mutant_batch(tools.tlc, t.spec, t.cfg, lviews[..], opts.int32, opts.max_states, opts.timeout_ms, live_ids);
                        rep.mutants_killed += mres.killed;
                        rep.mutants_survived += mres.survived;
                        rep.mutants_invalid += mres.invalid;
                        rep.mutants_budget += mres.budget;
                        for sid in mres.survived_ids { surv_all_ids.push(sid); }
                    }
                } else if live_ids.len > 0 {
                    let mres = run_mutant_batch(tools.tlc, t.spec, t.cfg, lviews[..], opts.int32, opts.max_states, opts.timeout_ms, live_ids);
                    rep.mutants_killed += mres.killed;
                    rep.mutants_survived += mres.survived;
                    rep.mutants_invalid += mres.invalid;
                    rep.mutants_budget += mres.budget;
                    for sid in mres.survived_ids { surv_all_ids.push(sid); }
                }
            }
            // Populate deterministic ID-sorted survivor metadata on `rep.survivors`!
            for mi in all_meta {
                for sid in surv_all_ids {
                    if sid == mi.id { rep.survivors.push(mi); break; }
                }
            }
        }
    }

    // 5. Reality Check (`--trace <path>`): validates production/test JSONL traces & tracks `cand_cap_hits`.
    for tp in opts.traces {
        if tp.len == 0 { continue; }
        rep.traces_checked += 1;
        let trc, tout = trace_validate_opts(t.spec, t.cfg, tp, 2, "json", tools.tlc, opts.timeout_ms, opts.libs[..], opts.int32);
        if trc != 0 { rep.traces_failed += 1; }
        var tr = json::reader(tout);
        json::each_member(tr) { k =>
            if k == "cand_cap_hits" { rep.trace_cand_cap_hits += json::read_int(tr); }
            else { json::skip(tr); }
        };
    }

    // 6. PR Base Diff (`--base [git-ref|json]`) — fail-closed if `--base` was requested and fails!
    if opts.has_base || opts.base_ref.len > 0 {
        var brep = AuditReport {};
        var berr: u8[>..] = [];
        if !run_base_audit(tools.tlc, t.spec, t.cfg, opts.base_ref, opts.timeout_ms, opts.libs[..], opts.int32, brep, berr) {
            return fail_audit(rep, berr);
        }
        rep.has_base_diff = true;
        rep.base_states_distinct = brep.states_distinct;
        if rep.dead_actions > brep.dead_actions { rep.regressions += rep.dead_actions - brep.dead_actions; }
        if rep.unreached_sometimes > brep.unreached_sometimes { rep.regressions += rep.unreached_sometimes - brep.unreached_sometimes; }
        if rep.vacuous_warn > brep.vacuous_warn { rep.regressions += rep.vacuous_warn - brep.vacuous_warn; }
        if rep.must_assign > brep.must_assign { rep.regressions += rep.must_assign - brep.must_assign; }
        if rep.must_prime > brep.must_prime { rep.regressions += rep.must_prime - brep.must_prime; }
        if rep.vacuous_fairness > brep.vacuous_fairness { rep.regressions += rep.vacuous_fairness - brep.vacuous_fairness; }
        if rep.coi_bloat_vars > brep.coi_bloat_vars { rep.regressions += rep.coi_bloat_vars - brep.coi_bloat_vars; }
        if rep.post_fault_unreached > brep.post_fault_unreached { rep.regressions += rep.post_fault_unreached - brep.post_fault_unreached; }
        if rep.mutants_survived > brep.mutants_survived { rep.regressions += rep.mutants_survived - brep.mutants_survived; }
        if rep.z3_tautologies > brep.z3_tautologies { rep.regressions += rep.z3_tautologies - brep.z3_tautologies; }
        if rep.z3_subsumed > brep.z3_subsumed { rep.regressions += rep.z3_subsumed - brep.z3_subsumed; }
    }

    // 7. Tally errors & warnings + evaluate `--fail-on` gate.
    rep.errors = rep.unreached_sometimes + rep.faults_uncaught + rep.traces_failed + rep.z3_init_unsat;
    if rep.unfair_checked && !rep.unfair_failed { rep.errors += 1; }
    rep.warnings = rep.dead_actions + rep.vacuous_warn + rep.must_assign + rep.must_prime
                 + rep.vacuous_fairness + rep.mutants_survived + rep.coi_bloat_vars
                 + rep.post_fault_unreached + rep.z3_tautologies + rep.z3_subsumed;

    let eff_fail = if opts.fail_on.len > 0 { opts.fail_on[..] }
                   else if rep.has_base_diff { "regression" }
                   else { "error" };
    if eff_fail == "regression" {
        rep.ok = rep.errors == 0 && rep.regressions == 0;
    } else if eff_fail == "warn" {
        rep.ok = rep.errors == 0 && rep.warnings == 0;
    } else {
        rep.ok = rep.errors == 0;
    }

    format_audit_outputs(rep);
    // `53A-VERIF-COORDINATOR`: Emit canonical `gfork.receipt.v1` envelope wrapping `summary_json`!
    if rep.summary_json.len > 0 {
        var akey: u8[>..] = [];
        cas::key_hex("tla_audit_rcpt1", rep.summary_json[..], akey);
        let _ = cas::put_receipt(akey[..], "gfork_tla::audit", rep.ok, rep.summary_json[..]);
    }
    return rep.ok;
}
