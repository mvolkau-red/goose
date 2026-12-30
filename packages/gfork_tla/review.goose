// Stage 47B (`CP-168a`): 98/2 Deterministic `goose tla review` Engine.
// 0-flag fail-closed default (<50 ms warm CAS / 0.5-2.5 s edited hunk):
//   - Auto merge-base & shared-branch/merge-only SKIP_NOOP
//   - Recursive multi-.cfg discovery + transitive EXTENDS impact closure + Mandatory FULL_CFG Escalation
//   - Quantified vacuity + Z3 prove_spec (tautologies/subsumed/init_unsat_core)
//   - Diff-scoped 8-op Rule x Op mutation grid cached per cell in `.gfork/cas` (`tla_mut1`, 0 silently skipped cells)
//   - Deterministic diff/CI-gate hygiene (CRLF flips, stale/0-consumer symbols, forbidden caches, CI gate bypasses)
//   - Canonical `gfork.review.v1` JSON, <=4 KB `--format=agent` `semantic_packet`, SARIF, MD/text
//   - `--finalize <findings.json> [--verify-patch <fix.diff>]` (hard HEAD Pointer Check + Look-Ahead scratch verify)
namespace gfork_tla;

import std;
import os;
import fs;
import path;
import proc;
import json;
import cas;
import blake3;
import secret;
import csr;
import core;
import audit;
import gfork_pack.tar_util;

root struct ReviewOpts {
    base_ref:      u8[>..]   = "",
    format:        u8[>..]   = "text", // text | md | review-md | json | sarif | agent
    finalize_path: u8[>..]   = "",
    verify_patch:  u8[>..]   = "",
    full:          bool      = false,
    no_cache:      bool      = false,
    trace_path:    u8[>..]   = "",
    max_states:    i64       = 50000,
    timeout_ms:    i64       = 30000,
    tlc_bin:       u8[>..]   = "",
    libs:          u8[][>..] = [],
    targets:       u8[][>..] = [],
}

struct ReviewFinding {
    sev_len:    i64     = 0,
    sev_buf:    u8[16]  = [0; 16],
    tag_len:    i64     = 0,
    tag_buf:    u8[32]  = [0; 32],
    file_len:   i64     = 0,
    file_buf:   u8[256] = [0; 256],
    line:       i64     = 1,
    sha7_len:   i64     = 0,
    sha7_buf:   u8[16]  = [0; 16],
    title_len:  i64     = 0,
    title_buf:  u8[160] = [0; 160],
    detail_len: i64     = 0,
    detail_buf: u8[384] = [0; 384],
}

struct DiffHunk {
    file_idx: i64,
    line_lo:  i64,
    line_hi:  i64,
}

struct MutantMeta {
    id:       i64     = -1,
    line:     i64     = 1,
    kind_len: i64     = 0,
    kind_buf: u8[32]  = [0; 32],
    op_len:   i64     = 0,
    op_buf:   u8[96]  = [0; 96],
}

root struct ReviewReport {
    ok:                  bool                 = true,
    verdict:             u8[>..]              = "PASS",
    head_sha7:           u8[>..]              = "",
    base_ref:            u8[>..]              = "",
    full_cfg_escalation: bool                 = false,
    escalation_reason:   u8[>..]              = "",
    targets_checked:     i64                  = 0,
    mutants_checked:     i64                  = 0,
    mutants_killed:      i64                  = 0,
    mutants_survived:    i64                  = 0,
    mutants_equivalent:  i64                  = 0,
    mutants_cache_hits:  i64                  = 0,
    audit_cache_hits:    i64                  = 0,
    elapsed_ms:          i64                  = 0,
    findings:            ReviewFinding[>..]   = [],
    summary_out:         u8[>..]              = "",
}

fn rcopy(dst: u8[:], src: const u8[:]) -> i64 {
    let n = if src.len < dst.len { src.len } else { dst.len };
    for i in 0..n { dst[i] = src[i]; }
    return n;
}

fn push_finding(rep: ReviewReport&, sev: const u8[:], tag: const u8[:], file_p: const u8[:],
                line: i64, sha7: const u8[:], title: const u8[:], detail: const u8[:]) {
    var f = ReviewFinding { line: if line > 0 { line } else { 1 } };
    f.sev_len = rcopy(f.sev_buf[..], sev);
    f.tag_len = rcopy(f.tag_buf[..], tag);
    f.file_len = rcopy(f.file_buf[..], file_p);
    f.sha7_len = rcopy(f.sha7_buf[..], sha7);
    f.title_len = rcopy(f.title_buf[..], title);
    f.detail_len = rcopy(f.detail_buf[..], detail);
    rep.findings.push(f);
}

fn norm_slash(s: const u8[:], out: u8[>..]&) {
    out.clear();
    var start: i64 = 0;
    while start + 1 < s.len && s[start] == '.' && (s[start + 1] == '/' || s[start + 1] == '\\') {
        start += 2;
        while start < s.len && (s[start] == '/' || s[start] == '\\') { start += 1; }
    }
    for i in start..s.len { out.push(if s[i] == '\\' { '/' } else { s[i] }); }
}

// Reject absolute paths, Windows drive letters, NUL bytes, and `..` traversal segments!
fn is_safe_rel_path(p: const u8[:]) -> bool {
    if p.len == 0 { return false; }
    if p[0] == '/' || p[0] == '\\' { return false; }
    var seg_start: i64 = 0;
    for i in 0..p.len {
        let c = p[i];
        if c == 0 || c == ':' { return false; }
        if c == '/' || c == '\\' {
            let seg = p[seg_start..i];
            if seg == ".." { return false; }
            seg_start = i + 1;
        }
    }
    if p[seg_start..] == ".." { return false; }
    return true;
}

fn count_buf_lines(buf: const u8[:]) -> i64 {
    if buf.len == 0 { return 0; }
    var n: i64 = 1;
    for i in 0..buf.len {
        if buf[i] == '\n' && i + 1 < buf.len { n += 1; }
    }
    return n;
}

fn git_run(av: const (const u8[:])[:], out: u8[>..]&, cwd_p: const u8[:] = "") -> i64 {
    out.clear();
    var err: u8[>..] = [];
    return proc::run_args(av, out, err, cwd_p, "", 10000);
}

fn git_head_sha7(out: u8[>..]&, cwd_p: const u8[:] = "") -> bool {
    var raw: u8[>..] = [];
    if git_run(["git", "rev-parse", "--short=7", "HEAD"], raw, cwd_p) != 0 { return false; }
    let t = trim_crlf(raw);
    if t.len == 0 { return false; }
    out.clear();
    out.append(t);
    return true;
}

fn git_head_full(out: u8[>..]&, cwd_p: const u8[:] = "") -> bool {
    var raw: u8[>..] = [];
    if git_run(["git", "rev-parse", "HEAD"], raw, cwd_p) != 0 { return false; }
    let t = trim_crlf(raw);
    if t.len == 0 { return false; }
    out.clear();
    out.append(t);
    return true;
}

fn count_file_lines(p: const u8[:]) -> i64 {
    var buf: u8[>..] = [];
    if !read_file(p, buf) { return 0; }
    if buf.len == 0 { return 0; }
    var n: i64 = 1;
    for i in 0..buf.len {
        if buf[i] == '\n' && i + 1 < buf.len { n += 1; }
    }
    return n;
}

// Parse `.gfork/tla.json` for optional repo `lib_dirs` and `forbidden_paths`.
fn load_tla_config_json(root_dir: const u8[:], lib_dirs: csr::CsrBytes&, forbidden: csr::CsrBytes&) {
    var p: u8[>..] = [];
    fs::join(p, root_dir, ".gfork/tla.json");
    var raw: u8[>..] = [];
    if !read_file(p, raw) || raw.len == 0 { return; }
    var r = json::reader(raw);
    var sb: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "lib_dirs" {
            json::each_element(r) {
                sb.clear();
                let v = json::read_string(r, sb);
                if v.len > 0 && csr::csr_find(lib_dirs, v) < 0 { let _ = csr::csr_push(lib_dirs, v); }
            };
        } else if k == "forbidden_paths" {
            json::each_element(r) {
                sb.clear();
                let v = json::read_string(r, sb);
                if v.len > 0 && csr::csr_find(forbidden, v) < 0 { let _ = csr::csr_push(forbidden, v); }
            };
        } else {
            json::skip(r);
        }
    };
}

// Count set items `{a, b, c}` or parse scalar int on RHS of a `.cfg` CONSTANT line.
fn parse_cfg_const_metric(line: const u8[:], out_key: u8[>..]&) -> i64, bool {
    out_key.clear();
    let stripped = strip_cfg_const_prefix(line);
    let eq = find_byte(stripped, '=');
    if eq <= 0 || eq + 1 >= stripped.len { return 0, false; }
    var ke = eq;
    while ke > 0 && (stripped[ke - 1] == ' ' || stripped[ke - 1] == '\t') { ke -= 1; }
    if ke <= 0 { return 0, false; }
    let key = stripped[..ke];
    for c in key { if !is_tla_ident_ch(c) { return 0, false; } }
    out_key.append(key);
    var vs = eq + 1;
    while vs < stripped.len && (stripped[vs] == ' ' || stripped[vs] == '\t') { vs += 1; }
    let val = trim_crlf(stripped[vs..]);
    if val.len == 0 { return 0, false; }
    if val[0] == '{' {
        var items = csr::CsrBytes {};
        let inner = if val.len >= 2 && val[val.len - 1] == '}' { val[1..val.len - 1] } else { val[1..] };
        split_tla_csv(inner, items);
        return csr::csr_len(items), true;
    }
    let iv, ok = parse_int(val);
    if ok { return iv, true; }
    return 0, false;
}

fn is_cfg_oracle_kw(line: const u8[:]) -> bool {
    var s: i64 = 0;
    while s < line.len && (line[s] == ' ' || line[s] == '\t') { s += 1; }
    let r = line[s..];
    return starts_with(r, "INVARIANT") || starts_with(r, "PROPERTY") || starts_with(r, "PROPERTIES")
        || starts_with(r, "CONSTRAINT") || starts_with(r, "ACTION_CONSTRAINT");
}

// Parse `git diff --unified=0` output for hunks + Mandatory `FULL_CFG` Escalation triggers!
fn parse_git_diff_hunks(diff_txt: const u8[:], changed_files: csr::CsrBytes&, hunks: DiffHunk[>..]&,
                        full_esc: bool&, esc_reason: u8[>..]&) {
    var cur_file_idx: i64 = -1;
    var cur_is_cfg = false;
    var del_keys = csr::CsrBytes {};
    var del_vals: i64[>..] = [];
    var add_keys = csr::CsrBytes {};
    var add_vals: i64[>..] = [];

    fn flush_cfg_const_shrink(dk: const csr::CsrBytes&, dv: const i64[:],
                              ak: const csr::CsrBytes&, av: const i64[:],
                              esc: bool&, reason: u8[>..]&) {
        for di in 0..csr::csr_len(dk) {
            let k = csr::csr_get(dk, di);
            let ai = csr::csr_find(ak, k);
            if ai >= 0 && av[ai] < dv[di] {
                esc = true;
                if reason.len == 0 {
                    format(reason, "cfg constant '", k, "' shrunk (", dv[di], " -> ", av[ai], ")");
                }
            }
        }
    }

    var p: i64 = 0;
    while p < diff_txt.len {
        let nl_rel = find_byte(diff_txt[p..], '\n');
        let eol = if nl_rel < 0 { diff_txt.len } else { p + nl_rel };
        var line = diff_txt[p..eol];
        if line.len > 0 && line[line.len - 1] == '\r' { line = line[..line.len - 1]; }
        p = if eol < diff_txt.len { eol + 1 } else { eol };

        if starts_with(line, "+++ b/") {
            if cur_is_cfg {
                flush_cfg_const_shrink(del_keys, del_vals[..], add_keys, add_vals[..], full_esc, esc_reason);
                csr::csr_clear(del_keys); del_vals.clear();
                csr::csr_clear(add_keys); add_vals.clear();
            }
            var fp: u8[>..] = [];
            norm_slash(line[6..], fp);
            var idx = csr::csr_find(changed_files, fp);
            if idx < 0 { idx = csr::csr_push(changed_files, fp); }
            cur_file_idx = idx;
            cur_is_cfg = ends_with(fp, ".cfg");
            continue;
        }
        if starts_with(line, "@@ ") && cur_file_idx >= 0 {
            let plus = find_byte(line, '+');
            if plus >= 0 {
                var q = plus + 1;
                let s0 = q;
                while q < line.len && line[q] >= '0' && line[q] <= '9' { q += 1; }
                let ln0, ok0 = parse_int(line[s0..q]);
                var cnt: i64 = 1;
                if q < line.len && line[q] == ',' {
                    q += 1;
                    let c0 = q;
                    while q < line.len && line[q] >= '0' && line[q] <= '9' { q += 1; }
                    let cv, okc = parse_int(line[c0..q]);
                    if okc { cnt = cv; }
                }
                if ok0 {
                    let lo = if ln0 > 0 { ln0 } else { 1 };
                    let hi = if cnt > 0 { lo + cnt - 1 } else { lo };
                    hunks.push(DiffHunk { file_idx: cur_file_idx, line_lo: lo, line_hi: hi });
                }
            }
            continue;
        }
        if cur_is_cfg && line.len > 1 {
            if line[0] == '-' && !starts_with(line, "---") {
                let body = line[1..];
                var bs: i64 = 0;
                while bs < body.len && (body[bs] == ' ' || body[bs] == '\t') { bs += 1; }
                let tb = body[bs..];
                if tb.len > 0 && !starts_with(tb, "\\*") {
                    var ck: u8[>..] = [];
                    let mv, okm = parse_cfg_const_metric(body, ck);
                    if okm {
                        let _ = csr::csr_push(del_keys, ck);
                        del_vals.push(mv);
                    } else {
                        // Any non-comment, non-constant removal/edit (incl. multi-line INVARIANTS/PROPERTIES items) escalates!
                        full_esc = true;
                        if esc_reason.len == 0 {
                            esc_reason.append("cfg INVARIANT/PROPERTY/CONSTRAINT line removed or edited");
                        }
                    }
                }
            } else if line[0] == '+' && !starts_with(line, "+++") {
                let body = line[1..];
                var bs: i64 = 0;
                while bs < body.len && (body[bs] == ' ' || body[bs] == '\t') { bs += 1; }
                let tb = body[bs..];
                if starts_with(tb, "CONSTRAINT") || starts_with(tb, "ACTION_CONSTRAINT") {
                    full_esc = true;
                    if esc_reason.len == 0 {
                        esc_reason.append("cfg CONSTRAINT/ACTION_CONSTRAINT added");
                    }
                }
                var ck: u8[>..] = [];
                let mv, okm = parse_cfg_const_metric(body, ck);
                if okm { let _ = csr::csr_push(add_keys, ck); add_vals.push(mv); }
            }
        }
    }
    if cur_is_cfg {
        flush_cfg_const_shrink(del_keys, del_vals[..], add_keys, add_vals[..], full_esc, esc_reason);
    }
}

fn resolve_module_file(mod_nm: const u8[:], spec_dir: const u8[:], lib_dirs: const csr::CsrBytes&, out_p: u8[>..]&) -> bool {
    out_p.clear();
    let fnm = str(mod_nm, ".tla");
    if spec_dir.len > 0 {
        fs::join(out_p, spec_dir, fnm);
        if file_exists(out_p) { return true; }
    }
    if file_exists(fnm) { out_p.clear(); out_p.append(fnm); return true; }
    for li in 0..csr::csr_len(lib_dirs) {
        out_p.clear();
        fs::join(out_p, csr::csr_get(lib_dirs, li), fnm);
        if file_exists(out_p) { return true; }
    }
    var env_lib: u8[>..] = [];
    if env("TLA_LIBRARY", env_lib) && env_lib.len > 0 {
        let sep: u8 = if TARGET_OS == "windows" { ';' } else { ':' };
        var p: i64 = 0;
        while p < env_lib.len {
            let rel = find_byte(env_lib[p..], sep);
            let e = if rel < 0 { env_lib.len } else { p + rel };
            if e > p {
                out_p.clear();
                fs::join(out_p, env_lib[p..e], fnm);
                if file_exists(out_p) { return true; }
            }
            p = if e < env_lib.len { e + 1 } else { e };
        }
    }
    out_p.clear();
    return false;
}

// Compute BFS closure of `.tla` files transitively referenced by `spec_path`, plus content BLAKE3 hash!
fn collect_spec_closure_and_hash(spec_path: const u8[:], cfg_path: const u8[:], tlc_bin: const u8[:],
                                 lib_dirs: const csr::CsrBytes&, cas_base: const u8[:],
                                 smemo: cas::StatMemo&, out_files: csr::CsrBytes&, out_hex: u8[>..]&) {
    csr::csr_clear(out_files);
    var snorm: u8[>..] = [];
    norm_slash(spec_path, snorm);
    let _ = csr::csr_push(out_files, snorm);
    var qi: i64 = 0;
    while qi < csr::csr_len(out_files) {
        let cur = csr::csr_get(out_files, qi);
        qi += 1;
        let cur_dir = dir_of(cur);
        var mods = csr::CsrBytes {};
        parse_tla_deps(cur, mods);
        for mi in 0..csr::csr_len(mods) {
            var resolved: u8[>..] = [];
            if resolve_module_file(csr::csr_get(mods, mi), cur_dir, lib_dirs, resolved) {
                var rnorm: u8[>..] = [];
                norm_slash(resolved, rnorm);
                if csr::csr_find(out_files, rnorm) < 0 { let _ = csr::csr_push(out_files, rnorm); }
            }
        }
    }

    var h = blake3::Hasher { .. };
    blake3::init(h);
    blake3::update(h, "tla_closure.v1\0");
    // Hash sorted closure files by logical basename + bytes
    var order: i64[>..] = [];
    for i in 0..csr::csr_len(out_files) { order.push(i); }
    for i in 1..order.len {
        let cur = order[i];
        var j = i - 1;
        while j >= 0 && lex_gt(base_name(csr::csr_get(out_files, order[j])), base_name(csr::csr_get(out_files, cur))) {
            order[j + 1] = order[j];
            j -= 1;
        }
        order[j + 1] = cur;
    }
    var buf: u8[>..] = [];
    for idx in order {
        let fp = csr::csr_get(out_files, idx);
        cas::feed_len_prefixed(h, base_name(fp));
        buf.clear();
        let _ = read_file(fp, buf);
        cas::feed_len_prefixed(h, buf);
    }
    if cfg_path.len > 0 {
        cas::feed_len_prefixed(h, "CFG");
        buf.clear();
        let _ = read_file(cfg_path, buf);
        cas::feed_len_prefixed(h, buf);
    }
    if tlc_bin.len > 0 {
        cas::feed_len_prefixed(h, "TLC");
        var tlc_hex: u8[>..] = [];
        if cas::hash_file_memo(smemo, tlc_bin, tlc_hex, cas_base) && tlc_hex.len > 0 {
            cas::feed_len_prefixed(h, tlc_hex);
        } else {
            cas::feed_len_prefixed(h, tlc_bin);
        }
    }
    cas::finish_hex(h, out_hex);
}

// Deterministic Diff & CI-Gate Hygiene:
//   1. CRLF flips
//   2. Forbidden committed caches
//   3. CI / Makefile gate bypasses (`exit 0`, `|| true`, `allow_failure`, `when: manual`, empty `.cfg` glob)
//   4. Stale / 0-consumer TLA+ operator definitions
fn matches_forbidden_path(f: const u8[:], pat: const u8[:]) -> bool {
    if pat.len == 0 { return false; }
    if starts_with(f, pat) { return true; }
    if pat[0] == '.' && find(f, str("/", pat)) >= 0 { return true; }
    if ends_with(f, pat) && (f.len == pat.len || f[f.len - pat.len - 1] == '/') { return true; }
    return false;
}

fn run_hygiene_checks(rep: ReviewReport&, changed_files: const csr::CsrBytes&,
                      all_targets: const Target[:], forbidden_extra: const csr::CsrBytes&,
                      sha7: const u8[:], scope_all: bool, cwd_p: const u8[:] = "",
                      diff_txt: const u8[:] = "") {
    let default_forbid: (const u8[:])[] = [
        ".gfork/cas/", ".gfork/local/", ".gfork/tmp/", ".gfork/mem/", ".gfork/episodes/",
        "states/", "metadir/", ".cache/", ".tla_bin",
    ];

    // 1 & 2. CRLF + Forbidden committed caches + Forbidden secret filenames across tracked & changed files
    var secret_file_seen = csr::CsrBytes {};
    var tracked_raw: u8[>..] = [];
    if git_run(["git", "ls-files"], tracked_raw, cwd_p) == 0 {
        var p: i64 = 0;
        while p < tracked_raw.len {
            let nl = find_byte(tracked_raw[p..], '\n');
            let e = if nl < 0 { tracked_raw.len } else { p + nl };
            let f = trim_crlf(tracked_raw[p..e]);
            p = if e < tracked_raw.len { e + 1 } else { e };
            if f.len == 0 { continue; }
            var bad_f = false;
            for fp in default_forbid { if matches_forbidden_path(f, fp) { bad_f = true; break; } }
            if !bad_f {
                for fi in 0..csr::csr_len(forbidden_extra) {
                    if matches_forbidden_path(f, csr::csr_get(forbidden_extra, fi)) { bad_f = true; break; }
                }
            }
            if bad_f {
                push_finding(rep, "BLOCKER", "HYGIENE", f, 1, sha7,
                             "Forbidden cache/artifact tracked in git",
                             str("Remove tracked cache artifact '", f, "' from git index"));
            }
            if secret::is_forbidden_secret_filename(f) && csr::csr_find(secret_file_seen, f) < 0 {
                let _ = csr::csr_push(secret_file_seen, f);
                push_finding(rep, "BLOCKER", "SECRET", f, 1, sha7,
                             "Forbidden secret/credential filename tracked in git",
                             str("Remove secret file '", f, "' from git and rotate any exposed credentials"));
            }
        }
    }
    for ci in 0..csr::csr_len(changed_files) {
        let f = csr::csr_get(changed_files, ci);
        if secret::is_forbidden_secret_filename(f) && csr::csr_find(secret_file_seen, f) < 0 {
            let _ = csr::csr_push(secret_file_seen, f);
            push_finding(rep, "BLOCKER", "SECRET", f, 1, sha7,
                         "Forbidden secret/credential filename in diff",
                         str("Do not commit secret file '", f, "'; move credentials out of repo"));
        }
    }

    // 2b. Zero-alloc secret-leak scan over `+` added lines in `diff_txt` (NEVER echo raw secret bytes!)
    if diff_txt.len > 0 {
        var cur_file: u8[>..] = [];
        var cur_ln: i64 = 0;
        var dp: i64 = 0;
        while dp < diff_txt.len {
            let nl = find_byte(diff_txt[dp..], '\n');
            let e = if nl < 0 { diff_txt.len } else { dp + nl };
            let line = trim_crlf(diff_txt[dp..e]);
            dp = if e < diff_txt.len { e + 1 } else { e };
            if starts_with(line, "+++ b/") {
                cur_file.clear();
                norm_slash(line[6..], cur_file);
                cur_ln = 0;
            } else if starts_with(line, "+++ ") {
                cur_file.clear();
                cur_ln = 0;
            } else if starts_with(line, "@@ ") {
                let plus_i = find_byte(line, '+');
                if plus_i >= 0 {
                    var n: i64 = 0;
                    var q = plus_i + 1;
                    while q < line.len && line[q] >= '0' && line[q] <= '9' {
                        n = n * 10 + (line[q] - '0');
                        q += 1;
                    }
                    cur_ln = if n > 0 { n - 1 } else { 0 };
                }
            } else if line.len > 0 && line[0] == '+' {
                cur_ln += 1;
                let lm = secret::scan_leak_line(line, 1, line.len);
                if lm.found {
                    let f_lbl = if cur_file.len > 0 { cur_file[..] } else { "<diff>" };
                    push_finding(rep, "BLOCKER", "SECRET", f_lbl, if cur_ln > 0 { cur_ln } else { 1 }, sha7,
                                 str("Secret leak detected (", lm.rule_tag, ")"),
                                 str("Remove hardcoded secret matching `", lm.rule_tag, "` at ", f_lbl, ":",
                                     if cur_ln > 0 { cur_ln } else { 1 },
                                     " (never commit raw credentials; add `gfork:allow-secret` only for synthetic fixtures)"));
                }
            } else if line.len > 0 && line[0] == ' ' {
                cur_ln += 1;
            }
        }
    }

    // Collect CI/Makefile files to inspect (changed + existing standard CI files)
    var ci_files = csr::CsrBytes {};
    // Check CRLF across changed files (and all corpus files only when `scope_all`).
    var crlf_seen = csr::CsrBytes {};
    var crlf_cands = csr::CsrBytes {};
    for ci in 0..csr::csr_len(changed_files) {
        let f = csr::csr_get(changed_files, ci);
        if ends_with(f, ".tla") || ends_with(f, ".cfg") || ends_with(f, ".yml") || ends_with(f, ".yaml")
            || ends_with(f, ".sh") || ends_with(f, ".mk") || base_name(f) == "Makefile" {
            if csr::csr_find(crlf_cands, f) < 0 { let _ = csr::csr_push(crlf_cands, f); }
        }
        if ends_with(f, ".yml") || ends_with(f, ".yaml") || ends_with(f, ".sh") || ends_with(f, ".mk")
            || base_name(f) == "Makefile" {
            if csr::csr_find(ci_files, f) < 0 { let _ = csr::csr_push(ci_files, f); }
        }
    }
    if scope_all {
        for t in all_targets {
            var ns: u8[>..] = []; norm_slash(t.spec, ns);
            if csr::csr_find(crlf_cands, ns) < 0 { let _ = csr::csr_push(crlf_cands, ns); }
            if t.cfg.len > 0 {
                var nc: u8[>..] = []; norm_slash(t.cfg, nc);
                if csr::csr_find(crlf_cands, nc) < 0 { let _ = csr::csr_push(crlf_cands, nc); }
            }
        }
    }
    for fi in 0..csr::csr_len(crlf_cands) {
        let f = csr::csr_get(crlf_cands, fi);
        if !file_exists(f) || csr::csr_find(crlf_seen, f) >= 0 { continue; }
        let _ = csr::csr_push(crlf_seen, f);
        var raw: u8[>..] = [];
        if read_file(f, raw) {
            for bi in 0..raw.len {
                if raw[bi] == '\r' && bi + 1 < raw.len && raw[bi + 1] == '\n' {
                    push_finding(rep, "HIGH", "HYGIENE", f, 1, sha7,
                                 "CRLF line endings detected",
                                 str("File '", f, "' contains CRLF (\\r\\n); normalize to LF"));
                    break;
                }
            }
        }
    }
    // Also inspect standard CI files if present in repo
    let std_ci: (const u8[:])[] = ["Makefile", ".gitlab-ci.yml", ".github/workflows/tla-review.yml", ".github/workflows/ci.yml"];
    for sc in std_ci {
        if file_exists(sc) && csr::csr_find(ci_files, sc) < 0 {
            let _ = csr::csr_push(ci_files, sc);
        }
    }
    for ci in 0..csr::csr_len(ci_files) {
        let cf = csr::csr_get(ci_files, ci);
        if !file_exists(cf) { continue; }
        var raw: u8[>..] = [];
        if !read_file(cf, raw) { continue; }
        let has_nullglob = find(raw, "nullglob") >= 0 || find(raw, "test -f") >= 0 || find(raw, "[ -f") >= 0;
        var p: i64 = 0;
        var ln: i64 = 0;
        while p < raw.len {
            ln += 1;
            let nl = find_byte(raw[p..], '\n');
            let e = if nl < 0 { raw.len } else { p + nl };
            let line = trim_crlf(raw[p..e]);
            p = if e < raw.len { e + 1 } else { e };
            var trim_s: i64 = 0;
            while trim_s < line.len && (line[trim_s] == ' ' || line[trim_s] == '\t') { trim_s += 1; }
            let tl = line[trim_s..];
            if tl.len == 0 || tl[0] == '#' { continue; }
            if find(tl, "|| true") >= 0 || find(tl, "; true") >= 0 {
                push_finding(rep, "BLOCKER", "CI_GATE", cf, ln, sha7,
                             "CI gate bypass: `|| true` masks failures",
                             str("Remove failure-masking `|| true` at ", cf, ":", ln));
            }
            if find(tl, "|| exit 0") >= 0 || find(tl, "; exit 0") >= 0 || tl == "exit 0" {
                push_finding(rep, "BLOCKER", "CI_GATE", cf, ln, sha7,
                             "CI gate bypass: `exit 0` masks failures",
                             str("Remove failure-masking `exit 0` at ", cf, ":", ln));
            }
            if find(tl, "allow_failure: true") >= 0 || find(tl, "continue-on-error: true") >= 0 {
                push_finding(rep, "BLOCKER", "CI_GATE", cf, ln, sha7,
                             "CI gate bypass: allow_failure/continue-on-error",
                             str("Fail-open CI directive at ", cf, ":", ln));
            }
            if find(tl, "when: manual") >= 0 {
                push_finding(rep, "HIGH", "CI_GATE", cf, ln, sha7,
                             "CI gate bypass: `when: manual` skips automatic verification",
                             str("Remove `when: manual` gate bypass at ", cf, ":", ln));
            }
            if !has_nullglob && find(tl, "for ") >= 0 && find(tl, "*.cfg") >= 0 {
                push_finding(rep, "HIGH", "CI_GATE", cf, ln, sha7,
                             "CI gate risk: unguarded empty `*.cfg` glob",
                             str("Guard `*.cfg` loop with `test -f` or `shopt -s nullglob` at ", cf, ":", ln));
            }
        }
    }

    // 4. Stale / 0-consumer TLA+ operator definitions in changed `.tla` files
    var corpus_files = csr::CsrBytes {};
    for t in all_targets {
        var ns: u8[>..] = []; norm_slash(t.spec, ns);
        if csr::csr_find(corpus_files, ns) < 0 { let _ = csr::csr_push(corpus_files, ns); }
        if t.cfg.len > 0 {
            var nc: u8[>..] = []; norm_slash(t.cfg, nc);
            if csr::csr_find(corpus_files, nc) < 0 { let _ = csr::csr_push(corpus_files, nc); }
        }
    }
    for ci in 0..csr::csr_len(changed_files) {
        let f = csr::csr_get(changed_files, ci);
        if (ends_with(f, ".tla") || ends_with(f, ".cfg")) && file_exists(f) && csr::csr_find(corpus_files, f) < 0 {
            let _ = csr::csr_push(corpus_files, f);
        }
    }
    var corpus_all: u8[>..] = [];
    for fi in 0..csr::csr_len(corpus_files) {
        var raw: u8[>..] = [];
        if read_file(csr::csr_get(corpus_files, fi), raw) {
            corpus_all.append(raw);
            corpus_all.push('\n');
        }
    }
    for ci in 0..csr::csr_len(changed_files) {
        let f = csr::csr_get(changed_files, ci);
        if !ends_with(f, ".tla") || !file_exists(f) { continue; }
        var raw: u8[>..] = [];
        if !read_file(f, raw) { continue; }
        var p: i64 = 0;
        var ln: i64 = 0;
        while p < raw.len {
            ln += 1;
            let nl = find_byte(raw[p..], '\n');
            let e = if nl < 0 { raw.len } else { p + nl };
            let line = trim_crlf(raw[p..e]);
            p = if e < raw.len { e + 1 } else { e };
            if line.len < 4 { continue; }
            var s: i64 = 0;
            if starts_with(line, "LOCAL ") { s = 6; while s < line.len && line[s] == ' ' { s += 1; } }
            if s >= line.len || !((line[s] >= 'A' && line[s] <= 'Z') || (line[s] >= 'a' && line[s] <= 'z')) { continue; }
            let id0 = s;
            while s < line.len && is_tla_ident_ch(line[s]) { s += 1; }
            let nm = line[id0..s];
            if nm == "Init" || nm == "Next" || nm == "Spec" || nm == "vars" || nm == "MODULE"
                || nm == "EXTENDS" || nm == "VARIABLES" || nm == "VARIABLE" || nm == "CONSTANTS"
                || nm == "CONSTANT" || nm == "RECURSIVE" || nm == "ASSUME" || nm == "THEOREM" || nm == "LEMMA" {
                continue;
            }
            // Skip optional `(a, b)` params
            while s < line.len && (line[s] == ' ' || line[s] == '\t') { s += 1; }
            if s < line.len && line[s] == '(' {
                var dp: i64 = 1;
                s += 1;
                while s < line.len && dp > 0 {
                    if line[s] == '(' { dp += 1; } else if line[s] == ')' { dp -= 1; }
                    s += 1;
                }
                while s < line.len && (line[s] == ' ' || line[s] == '\t') { s += 1; }
            }
            if s + 1 < line.len && line[s] == '=' && line[s + 1] == '=' {
                // Count standalone identifier occurrences across entire TLA+ & `.cfg` corpus (skipping comments).
                var occ: i64 = 0;
                var q: i64 = 0;
                while q + nm.len <= corpus_all.len {
                    let rel = find(corpus_all[q..], nm);
                    if rel < 0 { break; }
                    let at = q + rel;
                    let left_ok = at == 0 || !is_tla_ident_ch(corpus_all[at - 1]);
                    let right_ok = at + nm.len == corpus_all.len || !is_tla_ident_ch(corpus_all[at + nm.len]);
                    if left_ok && right_ok {
                        // Exclude `RECURSIVE Name(...)` forward declarations and `Name ==` own LHS
                        var after = at + nm.len;
                        while after < corpus_all.len && (corpus_all[after] == ' ' || corpus_all[after] == '\t') { after += 1; }
                        var is_decl = false;
                        if after < corpus_all.len && corpus_all[after] == '(' {
                            var dp2: i64 = 1;
                            after += 1;
                            while after < corpus_all.len && dp2 > 0 {
                                if corpus_all[after] == '(' { dp2 += 1; } else if corpus_all[after] == ')' { dp2 -= 1; }
                                after += 1;
                            }
                            while after < corpus_all.len && (corpus_all[after] == ' ' || corpus_all[after] == '\t') { after += 1; }
                        }
                        if after + 1 < corpus_all.len && corpus_all[after] == '=' && corpus_all[after + 1] == '=' { is_decl = true; }
                        // Also ignore `RECURSIVE <nm>`
                        if !is_decl && at >= 10 && corpus_all[at - 10..at] == "RECURSIVE " { is_decl = true; }
                        if !is_decl { occ += 1; break; }
                    }
                    q = at + nm.len;
                }
                if occ == 0 {
                    push_finding(rep, "MED", "HYGIENE", f, ln, sha7,
                                 str("Stale/0-consumer TLA+ symbol `", nm, "`"),
                                 str("Operator `", nm, "` at ", f, ":", ln, " is not referenced by any .tla or .cfg"));
                }
            }
        }
    }
}

fn parse_cfg_oracle_names(cfg_path: const u8[:], out_names: csr::CsrBytes&) {
    csr::csr_clear(out_names);
    if cfg_path.len == 0 { return; }
    var raw: u8[>..] = [];
    if !read_file(cfg_path, raw) { return; }
    var p: i64 = 0;
    var in_sec = false;
    while p < raw.len {
        let nl = find_byte(raw[p..], '\n');
        let e = if nl < 0 { raw.len } else { p + nl };
        let line = trim_crlf(raw[p..e]);
        p = if e < raw.len { e + 1 } else { e };
        var s: i64 = 0;
        while s < line.len && (line[s] == ' ' || line[s] == '\t') { s += 1; }
        let r = line[s..];
        if r.len == 0 || starts_with(r, "\\*") { continue; }
        if is_cfg_oracle_kw(r) {
            in_sec = true;
            // Extract optional name on the same line (`INVARIANT SafeBal`)
            var q: i64 = 0;
            while q < r.len && is_tla_ident_ch(r[q]) { q += 1; }
            while q < r.len && (r[q] == ' ' || r[q] == '\t') { q += 1; }
            let n0 = q;
            while q < r.len && is_tla_ident_ch(r[q]) { q += 1; }
            if q > n0 && csr::csr_find(out_names, r[n0..q]) < 0 {
                let _ = csr::csr_push(out_names, r[n0..q]);
            }
            continue;
        }
        if starts_with(r, "CONSTANT") || starts_with(r, "INIT") || starts_with(r, "NEXT")
            || starts_with(r, "SPECIFICATION") || starts_with(r, "SYMMETRY") || starts_with(r, "VIEW")
            || starts_with(r, "CHECK_DEADLOCK") {
            in_sec = false;
            continue;
        }
        if in_sec {
            var q: i64 = 0;
            while q < r.len && is_tla_ident_ch(r[q]) { q += 1; }
            if q > 0 && csr::csr_find(out_names, r[..q]) < 0 {
                let _ = csr::csr_push(out_names, r[..q]);
            }
        }
    }
}

// True iff any changed diff hunk in `spec_path` overlaps the definition of a `.cfg` oracle (`INVARIANT`/`PROPERTY`/`CONSTRAINT`).
fn tla_diff_touches_oracle(spec_path: const u8[:], cfg_path: const u8[:],
                           file_idx: i64, hunks: const DiffHunk[:]) -> bool {
    if file_idx < 0 || cfg_path.len == 0 { return false; }
    var oracles = csr::CsrBytes {};
    parse_cfg_oracle_names(cfg_path, oracles);
    if csr::csr_len(oracles) == 0 { return false; }
    var raw: u8[>..] = [];
    if !read_file(spec_path, raw) { return false; }
    var p: i64 = 0;
    var ln: i64 = 0;
    var in_oracle = false;
    while p < raw.len {
        ln += 1;
        let nl = find_byte(raw[p..], '\n');
        let e = if nl < 0 { raw.len } else { p + nl };
        let line = trim_crlf(raw[p..e]);
        p = if e < raw.len { e + 1 } else { e };
        if line.len > 0 && line[0] != ' ' && line[0] != '\t' {
            if starts_with(line, "====") {
                in_oracle = false;
            } else {
                var s: i64 = 0;
                if starts_with(line, "LOCAL ") { s = 6; while s < line.len && line[s] == ' ' { s += 1; } }
                let id0 = s;
                while s < line.len && is_tla_ident_ch(line[s]) { s += 1; }
                let nm = line[id0..s];
                while s < line.len && (line[s] == ' ' || line[s] == '\t') { s += 1; }
                if s + 1 < line.len && line[s] == '=' && line[s + 1] == '=' {
                    in_oracle = nm.len > 0 && csr::csr_find(oracles, nm) >= 0;
                }
            }
        }
        if in_oracle && line_in_hunks(file_idx, ln, hunks) { return true; }
    }
    return false;
}

fn line_in_hunks(file_idx: i64, ln: i64, hunks: const DiffHunk[:]) -> bool {
    for h in hunks {
        if h.file_idx == file_idx && ln >= h.line_lo && ln <= h.line_hi { return true; }
    }
    return false;
}

fn parse_mutant_list_json(raw: const u8[:], out: MutantMeta[>..]&) {
    out.clear();
    var mr = json::reader(raw);
    var sb: u8[>..] = [];
    json::each_member(mr) { k =>
        if k == "mutants" {
            json::each_element(mr) {
                var mm = MutantMeta {};
                json::each_member(mr) { mk =>
                    if mk == "id" { mm.id = json::read_int(mr); }
                    else if mk == "line" { mm.line = json::read_int(mr); }
                    else if mk == "kind" { sb.clear(); mm.kind_len = rcopy(mm.kind_buf[..], json::read_string(mr, sb)); }
                    else if mk == "op" { sb.clear(); mm.op_len = rcopy(mm.op_buf[..], json::read_string(mr, sb)); }
                    else if mk == "action" {
                        sb.clear();
                        let act = json::read_string(mr, sb);
                        if mm.op_len == 0 { mm.op_len = rcopy(mm.op_buf[..], act); }
                    } else { json::skip(mr); }
                };
                if mm.id >= 0 { out.push(mm); }
            };
        } else { json::skip(mr); }
    };
}

// Count fixed 7 tags: BLOCKER, HIGH, MED, LOW, NIT, INFO, VERIFIED
fn count_7tags(findings: const ReviewFinding[:], out_counts: i64[:]) {
    for i in 0..7 { out_counts[i] = 0; }
    for f in findings {
        let s = f.sev_buf[..f.sev_len];
        if s == "BLOCKER" { out_counts[0] += 1; }
        else if s == "HIGH" { out_counts[1] += 1; }
        else if s == "MED" { out_counts[2] += 1; }
        else if s == "LOW" { out_counts[3] += 1; }
        else if s == "NIT" { out_counts[4] += 1; }
        else if s == "INFO" { out_counts[5] += 1; }
        else { out_counts[6] += 1; }
    }
}

fn format_review_outputs(rep: ReviewReport&, fmt: const u8[:]) {
    rep.summary_out.clear();
    var c7: i64[7] = [0; 7];
    count_7tags(rep.findings[..], c7[..]);

    if fmt == "json" {
        var j: u8[>..] = [];
        format(j, "{\"schema\":\"gfork.review.v1\",\"ok\":", if rep.ok { "true" } else { "false" },
               ",\"verdict\":");
        json_esc_into(j, rep.verdict);
        j.append(",\"head_sha7\":"); json_esc_into(j, rep.head_sha7);
        j.append(",\"base_ref\":"); json_esc_into(j, rep.base_ref);
        format(j, ",\"full_cfg_escalation\":", if rep.full_cfg_escalation { "true" } else { "false" },
               ",\"escalation_reason\":");
        json_esc_into(j, rep.escalation_reason);
        format(j, ",\"targets_checked\":", rep.targets_checked,
               ",\"mutants\":{\"checked\":", rep.mutants_checked,
               ",\"killed\":", rep.mutants_killed,
               ",\"survived\":", rep.mutants_survived,
               ",\"equivalent\":", rep.mutants_equivalent,
               ",\"cache_hits\":", rep.mutants_cache_hits, "}",
               ",\"audit_cache_hits\":", rep.audit_cache_hits,
               ",\"elapsed_ms\":", rep.elapsed_ms,
               ",\"counts\":{\"BLOCKER\":", c7[0], ",\"HIGH\":", c7[1], ",\"MED\":", c7[2],
               ",\"LOW\":", c7[3], ",\"NIT\":", c7[4], ",\"INFO\":", c7[5], ",\"VERIFIED\":", c7[6], "}",
               ",\"findings\":[");
        for i in 0..rep.findings.len {
            let f = rep.findings[i];
            if i > 0 { j.push(','); }
            j.append("{\"severity\":"); json_esc_into(j, f.sev_buf[..f.sev_len]);
            j.append(",\"tag\":"); json_esc_into(j, f.tag_buf[..f.tag_len]);
            j.append(",\"file\":"); json_esc_into(j, f.file_buf[..f.file_len]);
            format(j, ",\"line\":", f.line, ",\"sha7\":");
            json_esc_into(j, f.sha7_buf[..f.sha7_len]);
            j.append(",\"title\":"); json_esc_into(j, f.title_buf[..f.title_len]);
            j.append(",\"detail\":"); json_esc_into(j, f.detail_buf[..f.detail_len]);
            j.push('}');
        }
        j.append("]}");
        rep.summary_out.append(j);
        return;
    }

    if fmt == "agent" {
        // Strictly <= 4096-byte `semantic_packet` for Tier-C prose agent review!
        var j: u8[>..] = [];
        format(j, "{\"schema\":\"gfork.review.v1\",\"packet\":\"semantic_packet\",\"ok\":",
               if rep.ok { "true" } else { "false" }, ",\"verdict\":");
        json_esc_into(j, rep.verdict);
        j.append(",\"head_sha7\":"); json_esc_into(j, rep.head_sha7);
        j.append(",\"base_ref\":"); json_esc_into(j, rep.base_ref);
        format(j, ",\"full_cfg_escalation\":", if rep.full_cfg_escalation { "true" } else { "false" },
               ",\"targets_checked\":", rep.targets_checked,
               ",\"mutants_checked\":", rep.mutants_checked,
               ",\"mutants_survived\":", rep.mutants_survived,
               ",\"mutants_equivalent\":", rep.mutants_equivalent,
               ",\"cache_hits\":", rep.mutants_cache_hits + rep.audit_cache_hits,
               ",\"counts\":{\"BLOCKER\":", c7[0], ",\"HIGH\":", c7[1], ",\"MED\":", c7[2],
               ",\"LOW\":", c7[3], ",\"NIT\":", c7[4], ",\"INFO\":", c7[5], ",\"VERIFIED\":", c7[6], "}",
               ",\"tier_c_checklist\":[\"spec_vs_rfc_fidelity\",\"qualifier_precision\",\"evidence_counts_and_mr_dedup\"]",
               ",\"findings\":[");
        var first = true;
        var omitted: i64 = 0;
        for f in rep.findings {
            var item: u8[>..] = [];
            if !first { item.push(','); }
            item.append("{\"sev\":"); json_esc_into(item, f.sev_buf[..f.sev_len]);
            item.append(",\"tag\":"); json_esc_into(item, f.tag_buf[..f.tag_len]);
            item.append(",\"ptr\":");
            json_esc_into(item, str(f.file_buf[..f.file_len], ":", f.line, " (", f.sha7_buf[..f.sha7_len], ")"));
            item.append(",\"title\":"); json_esc_into(item, f.title_buf[..f.title_len]);
            item.push('}');
            if j.len + item.len + 48 > 4096 {
                omitted += 1;
            } else {
                j.append(item);
                first = false;
            }
        }
        format(j, "],\"omitted\":", omitted, "}");
        rep.summary_out.append(j);
        return;
    }

    if fmt == "sarif" {
        var sf: u8[>..] = [];
        sf.append("{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"gfork-tla-review\"}},\"results\":[");
        for i in 0..rep.findings.len {
            let f = rep.findings[i];
            if i > 0 { sf.push(','); }
            let sev = f.sev_buf[..f.sev_len];
            let lvl: const u8[:] = if sev == "BLOCKER" || sev == "HIGH" { "error" } else if sev == "MED" { "warning" } else { "note" };
            sf.append("{\"ruleId\":");
            json_esc_into(sf, str("tla/review/", f.tag_buf[..f.tag_len]));
            format(sf, ",\"level\":\"", lvl, "\",\"message\":{\"text\":");
            json_esc_into(sf, str(f.title_buf[..f.title_len], ": ", f.detail_buf[..f.detail_len]));
            sf.append("},\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":");
            json_esc_into(sf, f.file_buf[..f.file_len]);
            format(sf, "},\"region\":{\"startLine\":", f.line, ",\"startColumn\":1}}}]}");
        }
        sf.append("]}]}");
        rep.summary_out.append(sf);
        return;
    }

    if fmt == "md" || fmt == "review-md" {
        var body: u8[>..] = [];
        format(body, "### Gfork TLA+ Review — **", rep.verdict, "** (`", rep.head_sha7, "`)\n\n");
        format(body, "Counts: BLOCKER=", c7[0], " HIGH=", c7[1], " MED=", c7[2],
               " LOW=", c7[3], " NIT=", c7[4], " INFO=", c7[5], " VERIFIED=", c7[6], "\n\n");
        if rep.full_cfg_escalation {
            format(body, "> **FULL_CFG Escalation**: ", rep.escalation_reason, "\n\n");
        }
        format(body, "- Targets checked: `", rep.targets_checked, "` · Mutants: `",
               rep.mutants_killed, "/", rep.mutants_checked, "` killed (`",
               rep.mutants_survived, "` survived, `", rep.mutants_equivalent, "` equiv, `",
               rep.mutants_cache_hits, "` CAS hits) · Time: `",
               rep.elapsed_ms, " ms`\n\n");
        if rep.findings.len > 0 {
            body.append("| Sev | Tag | Pointer | Finding |\n| --- | --- | --- | --- |\n");
            for f in rep.findings {
                format(body, "| **", f.sev_buf[..f.sev_len], "** | `", f.tag_buf[..f.tag_len],
                       "` | `", f.file_buf[..f.file_len], ":", f.line, " (", f.sha7_buf[..f.sha7_len], ")` | ",
                       f.title_buf[..f.title_len], " — ", f.detail_buf[..f.detail_len], " |\n");
            }
        } else {
            body.append("All deterministic checks passed with 0 findings.\n");
        }
        if fmt == "review-md" {
            // Copyable GitLab/GitHub review block: use 4-backtick fence if body contains ```!
            let fence: const u8[:] = if find(body, "```") >= 0 { "````" } else { "```" };
            format(rep.summary_out, fence, "markdown\n", body, fence, "\n");
        } else {
            rep.summary_out.append(body);
        }
        return;
    }

    // Default concise text
    var txt: u8[>..] = [];
    format(txt, "Gfork TLA+ Review [", rep.verdict, "] (", rep.head_sha7, ", ", rep.elapsed_ms, " ms)\n");
    format(txt, "  Counts: BLOCKER=", c7[0], " HIGH=", c7[1], " MED=", c7[2],
           " LOW=", c7[3], " NIT=", c7[4], " INFO=", c7[5], " VERIFIED=", c7[6], "\n");
    if rep.full_cfg_escalation {
        format(txt, "  FULL_CFG Escalation: ", rep.escalation_reason, "\n");
    }
    format(txt, "  targets=", rep.targets_checked, ", mutants=", rep.mutants_killed, "/", rep.mutants_checked,
           " killed (", rep.mutants_survived, " survived, ", rep.mutants_equivalent, " equiv, ", rep.mutants_cache_hits, " cas hits)\n");
    for f in rep.findings {
        format(txt, "  [", f.sev_buf[..f.sev_len], "/", f.tag_buf[..f.tag_len], "] ",
               f.file_buf[..f.file_len], ":", f.line, " (", f.sha7_buf[..f.sha7_len], ") ",
               f.title_buf[..f.title_len], " -- ", f.detail_buf[..f.detail_len], "\n");
    }
    rep.summary_out.append(txt);
}

// Parse `--finalize <findings.json>` and enforce Hard HEAD Pointer Check + optional Look-Ahead `--verify-patch`.
fn run_finalize(opts: const ReviewOpts&, rep: ReviewReport&) -> bool {
    let t0 = clock_ns();
    rep.ok = true;
    rep.verdict.clear(); rep.verdict.append("PASS");
    rep.findings.clear();
    if !git_head_sha7(rep.head_sha7) { rep.head_sha7.append("working"); }

    var raw: u8[>..] = [];
    if !read_file(opts.finalize_path, raw) {
        rep.ok = false;
        rep.verdict.clear(); rep.verdict.append("FAIL");
        push_finding(rep, "BLOCKER", "FINALIZE", opts.finalize_path, 1, rep.head_sha7,
                     "Findings JSON not found", str("Cannot read --finalize file: ", opts.finalize_path));
        rep.elapsed_ms = (clock_ns() - t0) / 1000000;
        format_review_outputs(rep, opts.format);
        return false;
    }

    var r = json::reader(raw);
    var sb: u8[>..] = [];
    fn read_one_finding(jr: json::Reader&, sb_tmp: u8[>..]&, out_f: ReviewFinding&) -> bool {
        var f = ReviewFinding { line: 0 };
        json::each_member(jr) { k =>
            if k == "severity" || k == "sev" { sb_tmp.clear(); f.sev_len = rcopy(f.sev_buf[..], json::read_string(jr, sb_tmp)); }
            else if k == "tag" { sb_tmp.clear(); f.tag_len = rcopy(f.tag_buf[..], json::read_string(jr, sb_tmp)); }
            else if k == "file" { sb_tmp.clear(); f.file_len = rcopy(f.file_buf[..], json::read_string(jr, sb_tmp)); }
            else if k == "line" { f.line = json::read_int(jr); }
            else if k == "sha7" { sb_tmp.clear(); f.sha7_len = rcopy(f.sha7_buf[..], json::read_string(jr, sb_tmp)); }
            else if k == "title" { sb_tmp.clear(); f.title_len = rcopy(f.title_buf[..], json::read_string(jr, sb_tmp)); }
            else if k == "detail" { sb_tmp.clear(); f.detail_len = rcopy(f.detail_buf[..], json::read_string(jr, sb_tmp)); }
            else { json::skip(jr); }
        };
        if f.sev_len == 0 { f.sev_len = rcopy(f.sev_buf[..], "INFO"); }
        if f.tag_len == 0 { f.tag_len = rcopy(f.tag_buf[..], "SEMANTIC"); }
        out_f = f;
        return true;
    }

    let pk = json::peek(r);
    if pk == '[' {
        json::each_element(r) {
            var f = ReviewFinding {};
            if read_one_finding(r, sb, f) { rep.findings.push(f); }
        };
    } else if pk == '{' {
        json::each_member(r) { k =>
            if k == "findings" {
                json::each_element(r) {
                    var f = ReviewFinding {};
                    if read_one_finding(r, sb, f) { rep.findings.push(f); }
                };
            } else { json::skip(r); }
        };
    } else {
        rep.ok = false;
        rep.verdict.clear(); rep.verdict.append("FAIL");
        push_finding(rep, "BLOCKER", "FINALIZE", opts.finalize_path, 1, rep.head_sha7,
                     "Invalid findings JSON", "Expected JSON array or object with `findings`");
        rep.elapsed_ms = (clock_ns() - t0) / 1000000;
        format_review_outputs(rep, opts.format);
        return false;
    }

    // Hard HEAD Pointer Check: EVERY finding must reference a safe relative file at live HEAD,
    // valid 1 <= line <= HEAD EOF, and exact live HEAD sha7 (blocks path traversal & dirty-tree spoofing)!
    var ptr_errors: i64 = 0;
    for f in rep.findings {
        let fp = f.file_buf[..f.file_len];
        let sh = f.sha7_buf[..f.sha7_len];
        if !is_safe_rel_path(fp) {
            ptr_errors += 1;
            rep.ok = false;
        } else if rep.head_sha7 != "working" {
            var head_blob: u8[>..] = [];
            if git_run(["git", "cat-file", "blob", str("HEAD:", fp)], head_blob) != 0 {
                ptr_errors += 1;
                rep.ok = false;
            } else {
                let nlines = count_buf_lines(head_blob);
                if f.line < 1 || f.line > nlines {
                    ptr_errors += 1;
                    rep.ok = false;
                }
            }
            if sh != rep.head_sha7 {
                ptr_errors += 1;
                rep.ok = false;
            }
        } else {
            if !file_exists(fp) || is_dir(fp) {
                ptr_errors += 1;
                rep.ok = false;
            } else {
                let nlines = count_file_lines(fp);
                if f.line < 1 || f.line > nlines {
                    ptr_errors += 1;
                    rep.ok = false;
                }
            }
        }
    }
    if ptr_errors > 0 {
        rep.verdict.clear(); rep.verdict.append("FAIL");
        push_finding(rep, "BLOCKER", "POINTER_CHECK", opts.finalize_path, 1, rep.head_sha7,
                     str("Hard HEAD Pointer Check failed (", ptr_errors, " invalid pointer(s))"),
                     str("Every finding must cite an existing file, 1<=line<=EOF, and exact HEAD sha7=", rep.head_sha7));
    }

    // Look-Ahead Scratch Patch Verification (`--verify-patch <fix.diff>`)
    if rep.ok && opts.verify_patch.len > 0 {
        var abs_patch: u8[>..] = [];
        if !fs::abs(abs_patch, opts.verify_patch) { abs_patch.append(opts.verify_patch); }
        if !file_exists(abs_patch) {
            rep.ok = false;
            rep.verdict.clear(); rep.verdict.append("FAIL");
            push_finding(rep, "BLOCKER", "PATCH_VERIFY", opts.verify_patch, 1, rep.head_sha7,
                         "Patch file not found", str("Cannot read --verify-patch: ", opts.verify_patch));
        } else {
            var td: u8[>..] = [];
            let _ = temp_dir(td);
            var scratch: u8[>..] = [];
            fs::join(scratch, td, str("gfork_review_patch_", clock_ns()));
            let _ = make_dir(scratch);
            defer { let _ = fs::remove_tree(scratch); }

            // Export HEAD into scratch via `git archive`
            var tar_p: u8[>..] = [];
            fs::join(tar_p, scratch, "_head.tar");
            var gout: u8[>..] = [];
            let arc_rc = git_run(["git", "archive", "--format=tar", "-o", tar_p, "HEAD"], gout);
            var patch_ok = false;
            var patch_err: u8[>..] = [];
            if arc_rc == 0 && file_exists(tar_p) {
                var tar_raw: u8[>..] = [];
                if read_file(tar_p[..], tar_raw) && tar_util::tar_extract_to_dir(tar_raw[..], scratch[..]) {
                    let _ = delete_file(tar_p);
                    var aout: u8[>..] = [];
                    var aerr: u8[>..] = [];
                    let ap_rc = proc::run_args(["git", "apply", "--", abs_patch], aout, aerr, scratch, "", 10000);
                    if ap_rc == 0 {
                        // Re-verify all discovered TLA+ targets inside patched scratch copy (incl. `.gfork/tla.json` lib_dirs)!
                        let tools = discover_tools(opts.tlc_bin);
                        var p_libs = csr::CsrBytes {};
                        var p_forbid = csr::CsrBytes {};
                        load_tla_config_json(scratch, p_libs, p_forbid);
                        for lb in opts.libs { if lb.len > 0 && csr::csr_find(p_libs, lb) < 0 { let _ = csr::csr_push(p_libs, lb); } }
                        var stargets: Target[>..] = [];
                        discover_all_targets(scratch, stargets);
                        patch_ok = true;
                        for st in stargets {
                            var av: (const u8[:])[>..] = [tools.tlc, "--audit-json"];
                            for li in 0..csr::csr_len(p_libs) { av.push("--lib"); av.push(csr::csr_get(p_libs, li)); }
                            av.push(st.spec);
                            if st.cfg.len > 0 { av.push(st.cfg); }
                            var o2: u8[>..] = [];
                            var e2: u8[>..] = [];
                            let r2 = proc::run_args(av, o2, e2, scratch, "", opts.timeout_ms);
                            if r2 != 0 {
                                patch_ok = false;
                                format(patch_err, "Patched spec failed BFS/audit (rc=", r2, "): ", base_name(st.cfg));
                                break;
                            }
                            var arep = AuditReport {};
                            if !parse_fast_audit_json(o2, arep) || arep.dead_actions > 0 || arep.unreached_sometimes > 0 || arep.vacuous_warn > 0 {
                                patch_ok = false;
                                format(patch_err, "Patched spec still has audit issues (dead=", arep.dead_actions,
                                       ", vac=", arep.vacuous_warn, "): ", base_name(st.cfg));
                                break;
                            }
                        }
                    } else {
                        format(patch_err, "git apply failed (rc=", ap_rc, "): ", trim_crlf(aerr));
                    }
                } else {
                    patch_err.append("tar extract of HEAD failed");
                }
            } else {
                patch_err.append("git archive HEAD failed");
            }
            if !patch_ok {
                rep.ok = false;
                rep.verdict.clear(); rep.verdict.append("FAIL");
                push_finding(rep, "BLOCKER", "PATCH_VERIFY", opts.verify_patch, 1, rep.head_sha7,
                             "Look-Ahead scratch patch verification failed", patch_err);
            } else {
                push_finding(rep, "VERIFIED", "PATCH_VERIFY", opts.verify_patch, 1, rep.head_sha7,
                             "Look-Ahead scratch patch verified cleanly",
                             "Patch applies cleanly on HEAD and all TLA+ specs pass audit with 0 regressions");
            }
        }
    }

    rep.elapsed_ms = (clock_ns() - t0) / 1000000;
    format_review_outputs(rep, opts.format);
    emit_review_receipt(rep);
    return rep.ok;
}

fn emit_review_receipt(rep: const ReviewReport&) {
    var rpay: u8[>..] = [];
    format(rpay, "{\"schema\":\"gfork.review.v1\",\"ok\":", if rep.ok { "true" } else { "false" },
           ",\"verdict\":");
    json_esc_into(rpay, rep.verdict);
    rpay.append(",\"head_sha7\":"); json_esc_into(rpay, rep.head_sha7);
    format(rpay, ",\"targets_checked\":", rep.targets_checked,
           ",\"mutants_survived\":", rep.mutants_survived, "}");
    var rkey: u8[>..] = [];
    cas::key_hex("tla_review_rcpt1", rpay[..], rkey);
    let _ = cas::put_receipt(rkey[..], "gfork_tla::review", rep.ok, rpay[..]);
}

// Execute 0-flag fail-closed 98/2 `goose tla review`.
fn run_review(opts: const ReviewOpts&, rep: ReviewReport&) -> bool {
    if opts.finalize_path.len > 0 {
        return run_finalize(opts, rep);
    }
    let t0 = clock_ns();
    rep.ok = true;
    rep.verdict.clear(); rep.verdict.append("PASS");
    rep.head_sha7.clear(); rep.base_ref.clear();
    rep.full_cfg_escalation = false; rep.escalation_reason.clear();
    rep.targets_checked = 0;
    rep.mutants_checked = 0; rep.mutants_killed = 0; rep.mutants_survived = 0; rep.mutants_equivalent = 0;
    rep.mutants_cache_hits = 0; rep.audit_cache_hits = 0;
    rep.findings.clear();

    let tools = discover_tools(opts.tlc_bin);
    if tools.tlc.len == 0 {
        rep.ok = false;
        rep.verdict.clear(); rep.verdict.append("FAIL");
        push_finding(rep, "BLOCKER", "MODEL", ".", 1, "unknown", "tlc binary not found",
                     "Build tools/tla/tlc.goose or pass --tlc");
        rep.elapsed_ms = (clock_ns() - t0) / 1000000;
        format_review_outputs(rep, opts.format);
        return false;
    }

    let in_git = git_head_sha7(rep.head_sha7);
    if !in_git { rep.head_sha7.append("working"); }

    // 1. Discover repo config (`.gfork/tla.json`) and ALL nested multi-`.cfg` targets.
    var lib_dirs = csr::CsrBytes {};
    var forbidden_extra = csr::CsrBytes {};
    load_tla_config_json(".", lib_dirs, forbidden_extra);
    for lb in opts.libs {
        if lb.len > 0 && csr::csr_find(lib_dirs, lb) < 0 { let _ = csr::csr_push(lib_dirs, lb); }
    }
    var all_targets: Target[>..] = [];
    if opts.targets.len > 0 {
        for tp in opts.targets {
            if is_dir(tp) {
                var sub: Target[>..] = [];
                discover_all_targets(tp, sub);
                for st in sub { all_targets.push(copy(st)); }
            } else {
                let rt = resolve_target(tp, "");
                if rt.err.len == 0 { all_targets.push(copy(rt)); }
            }
        }
    } else {
        discover_all_targets(".", all_targets);
    }

    // 2. Resolve merge-base, diff hunks, shared-branch/merge-only SKIP_NOOP, and FULL_CFG escalation!
    var changed_files = csr::CsrBytes {};
    var hunks: DiffHunk[>..] = [];
    var diff_out: u8[>..] = [];
    if in_git && opts.targets.len == 0 {
        var head_full: u8[>..] = [];
        let _ = git_head_full(head_full);
        var porc: u8[>..] = [];
        let _ = git_run(["git", "status", "--porcelain"], porc);
        let dirty = trim_crlf(porc).len > 0;

        if opts.base_ref.len > 0 {
            if opts.base_ref[0] == '-' {
                rep.ok = false;
                rep.verdict.clear(); rep.verdict.append("FAIL");
                push_finding(rep, "BLOCKER", "MODEL", ".", 1, rep.head_sha7,
                             "Invalid --base ref (cannot start with '-')", opts.base_ref);
                rep.elapsed_ms = (clock_ns() - t0) / 1000000;
                format_review_outputs(rep, opts.format);
                return false;
            }
            var vr: u8[>..] = [];
            if git_run(["git", "rev-parse", "--verify", "--quiet", str(opts.base_ref, "^{commit}")], vr) != 0 || trim_crlf(vr).len == 0 {
                rep.ok = false;
                rep.verdict.clear(); rep.verdict.append("FAIL");
                push_finding(rep, "BLOCKER", "MODEL", ".", 1, rep.head_sha7,
                             "Unknown --base git commit/ref", opts.base_ref);
                rep.elapsed_ms = (clock_ns() - t0) / 1000000;
                format_review_outputs(rep, opts.format);
                return false;
            }
            rep.base_ref.append(trim_crlf(vr));
        } else {
            let _ = detect_git_merge_base(rep.base_ref);
            if rep.base_ref.len == 0 || (rep.base_ref == head_full && !dirty) {
                // Check if on an already-pushed shared branch or merge-only commit with clean working tree -> SKIP_NOOP!
                var up_raw: u8[>..] = [];
                let up_eq = git_run(["git", "rev-parse", "--verify", "--quiet", "@{u}"], up_raw) == 0 && trim_crlf(up_raw) == head_full;
                var par_raw: u8[>..] = [];
                let _ = git_run(["git", "rev-list", "--parents", "-n", "1", "HEAD"], par_raw);
                var sp_cnt: i64 = 0;
                for c in trim_crlf(par_raw) { if c == ' ' { sp_cnt += 1; } }
                let is_merge = sp_cnt >= 2;
                if !dirty && (up_eq || is_merge) {
                    rep.verdict.clear(); rep.verdict.append("SKIP_NOOP");
                    rep.ok = true;
                    rep.elapsed_ms = (clock_ns() - t0) / 1000000;
                    format_review_outputs(rep, opts.format);
                    return true;
                }
                // Single local branch with commits: diff against HEAD~1 when clean!
                if !dirty {
                    var p1: u8[>..] = [];
                    if git_run(["git", "rev-parse", "--verify", "--quiet", "HEAD~1"], p1) == 0 {
                        rep.base_ref.clear();
                        rep.base_ref.append(trim_crlf(p1));
                    }
                } else {
                    rep.base_ref.clear();
                    rep.base_ref.append("HEAD");
                }
            }
        }

        if rep.base_ref.len > 0 {
            let _ = git_run(["git", "diff", "--unified=0", rep.base_ref, "--"], diff_out);
            parse_git_diff_hunks(diff_out, changed_files, hunks, rep.full_cfg_escalation, rep.escalation_reason);
            // Also include untracked new files
            var untr: u8[>..] = [];
            if git_run(["git", "ls-files", "--others", "--exclude-standard"], untr) == 0 {
                var p: i64 = 0;
                while p < untr.len {
                    let nl = find_byte(untr[p..], '\n');
                    let e = if nl < 0 { untr.len } else { p + nl };
                    let f = trim_crlf(untr[p..e]);
                    p = if e < untr.len { e + 1 } else { e };
                    if f.len > 0 {
                        var nf: u8[>..] = [];
                        norm_slash(f, nf);
                        let fi = if csr::csr_find(changed_files, nf) < 0 { csr::csr_push(changed_files, nf) } else { csr::csr_find(changed_files, nf) };
                        hunks.push(DiffHunk { file_idx: fi, line_lo: 1, line_hi: 1000000 });
                    }
                }
            }
        }
    }

    // Pre-scan `.tla` oracle edits across ALL discovered targets BEFORE computing `scope_all` so earlier targets also escalate!
    for tgt in all_targets {
        var tsn: u8[>..] = [];
        var tcn: u8[>..] = [];
        norm_slash(tgt.spec, tsn);
        norm_slash(tgt.cfg, tcn);
        let sfi = csr::csr_find(changed_files, tsn);
        if tla_diff_touches_oracle(tsn, tcn, sfi, hunks[..]) {
            rep.full_cfg_escalation = true;
            if rep.escalation_reason.len == 0 {
                format(rep.escalation_reason, "invariant/property definition edited in ", base_name(tsn));
            }
            break;
        }
    }

    let scope_all = opts.full || rep.full_cfg_escalation || opts.targets.len > 0 || csr::csr_len(changed_files) == 0;

    // 3. Deterministic Diff & CI-Gate Hygiene (CRLF, stale/0-consumer symbols, forbidden caches, secret leaks, CI gate bypasses)
    run_hygiene_checks(rep, changed_files, all_targets[..], forbidden_extra, rep.head_sha7, scope_all, "", diff_out[..]);

    // 4. Select impacted targets via transitive `EXTENDS`/`INSTANCE` closure (or ALL on FULL_CFG escalation / `--full` / explicit targets)
    var cas_base: u8[>..] = [];
    cas::discover_base_dir(".", cas_base);
    var smemo = cas::StatMemo {};
    defer { cas::stat_memo_flush(smemo); }
    var z3_tool_sig: u8[>..] = [];
    if tools.tla2goose.len > 0 {
        var t2h: u8[>..] = [];
        if cas::hash_file_memo(smemo, tools.tla2goose, t2h, cas_base) { z3_tool_sig.append(t2h); }
    }
    z3_tool_sig.push(':');
    if tools.goose.len > 0 {
        var gh: u8[>..] = [];
        if cas::hash_file_memo(smemo, tools.goose, gh, cas_base) { z3_tool_sig.append(gh); }
    }

    for tgt in all_targets {
        var t_spec_norm: u8[>..] = [];
        var t_cfg_norm: u8[>..] = [];
        norm_slash(tgt.spec, t_spec_norm);
        norm_slash(tgt.cfg, t_cfg_norm);

        var closure = csr::CsrBytes {};
        var closure_hex: u8[>..] = [];
        collect_spec_closure_and_hash(t_spec_norm, t_cfg_norm, tools.tlc, lib_dirs, cas_base, smemo, closure, closure_hex);

        var impacted = scope_all;
        if !impacted {
            if t_cfg_norm.len > 0 && csr::csr_find(changed_files, t_cfg_norm) >= 0 { impacted = true; }
            if !impacted {
                for ci in 0..csr::csr_len(closure) {
                    if csr::csr_find(changed_files, csr::csr_get(closure, ci)) >= 0 { impacted = true; break; }
                }
            }
        }
        if !impacted { continue; }
        rep.targets_checked += 1;

        // 4a. Fast Audit + Quantified Vacuity + Z3 `prove_spec` + `tla_sts1` snapshot save (cached under `tla_rev_audit1`!)
        var sts_key: u8[>..] = [];
        cas::key_hex2("tla_rev_sts1", closure_hex, str(opts.max_states), sts_key);
        var sts_shard: u8[>..] = [];
        fs::join(sts_shard, cas_base, sts_key[..2]);
        var sts_file: u8[>..] = [];
        fs::join(sts_file, sts_shard, str(sts_key, ".tla_sts"));

        var akey: u8[>..] = [];
        cas::key_hex3("tla_rev_audit1", closure_hex, z3_tool_sig, str(opts.max_states), akey);
        var audit_json: u8[>..] = [];
        var z3_json: u8[>..] = [];
        var audit_rc: i64 = 0;
        var cached_aud: u8[>..] = [];
        if !opts.no_cache && cas::get(akey, "json", cached_aud, cas_base) && cached_aud.len > 0 && file_exists(sts_file) {
            rep.audit_cache_hits += 1;
            var cr = json::reader(cached_aud);
            var sb: u8[>..] = [];
            json::each_member(cr) { k =>
                if k == "rc" { audit_rc = json::read_int(cr); }
                else if k == "audit" { sb.clear(); audit_json.append(json::read_string(cr, sb)); }
                else if k == "z3" { sb.clear(); z3_json.append(json::read_string(cr, sb)); }
                else { json::skip(cr); }
            };
        } else {
            let ms_aud = str(opts.max_states);
            let _ = fs::make_dirs(sts_shard);
            var av: (const u8[:])[>..] = [tools.tlc, "--audit-json", "--save-sts", sts_file];
            if opts.max_states > 0 { av.push("--max-states"); av.push(ms_aud); }
            for li in 0..csr::csr_len(lib_dirs) { av.push("--lib"); av.push(csr::csr_get(lib_dirs, li)); }
            av.push(t_spec_norm);
            if t_cfg_norm.len > 0 { av.push(t_cfg_norm); }
            var aerr: u8[>..] = [];
            audit_rc = proc::run_args(av, audit_json, aerr, "", "", opts.timeout_ms);
            if audit_rc != 0 && audit_json.len == 0 { audit_json.append(aerr); }
            if audit_rc == 0 && tools.tla2goose.len > 0 && tools.goose.len > 0 {
                var zlibs: (const u8[:])[>..] = [];
                for li in 0..csr::csr_len(lib_dirs) { zlibs.push(csr::csr_get(lib_dirs, li)); }
                let zrc, zout = prove_spec_libs(t_spec_norm, t_cfg_norm, 2, 8, 1000000, "json", opts.tlc_bin, 5000, zlibs[..]);
                if (zrc == 0 || zrc == 12) && zout.len > 0 && zout[0] == '{' { z3_json.append(zout); }
            }
            if !opts.no_cache && (audit_rc == 0 || audit_rc == 12) {
                var rec: u8[>..] = [];
                format(rec, "{\"rc\":", audit_rc, ",\"audit\":");
                json_esc_into(rec, audit_json);
                rec.append(",\"z3\":");
                json_esc_into(rec, z3_json);
                rec.push('}');
                let _ = cas::put(akey, "json", rec, cas_base);
            }
        }

        if audit_rc != 0 {
            push_finding(rep, "BLOCKER", "MODEL", t_spec_norm, 1, rep.head_sha7,
                         str("Model check failed (rc=", audit_rc, ") for ", base_name(t_cfg_norm)),
                         trim_crlf(audit_json));
            continue;
        }
        var arep = AuditReport {};
        if parse_fast_audit_json(audit_json, arep) {
            if arep.dead_actions > 0 {
                push_finding(rep, "HIGH", "MODEL", t_spec_norm, 1, rep.head_sha7,
                             str(arep.dead_actions, " dead action(s) never fired"), arep.dead_action_names);
            }
            if arep.unreached_sometimes > 0 {
                push_finding(rep, "BLOCKER", "MODEL", t_spec_norm, 1, rep.head_sha7,
                             str(arep.unreached_sometimes, " @sometimes witness(es) unreached"), base_name(t_cfg_norm));
            }
            if arep.vacuous_warn > 0 {
                // Extract line number of vacuous clause from raw audit_json
                var vr = json::reader(audit_json);
                var sb: u8[>..] = [];
                json::each_member(vr) { vk =>
                    if vk == "vacuous_clauses" {
                        json::each_element(vr) {
                            var vline: i64 = 1;
                            var vinv: u8[>..] = [];
                            var vkind: u8[>..] = [];
                            var vsev: u8[>..] = [];
                            json::each_member(vr) { fk =>
                                if fk == "line" { vline = json::read_int(vr); }
                                else if fk == "invariant" || fk == "inv" { sb.clear(); vinv.append(json::read_string(vr, sb)); }
                                else if fk == "kind" { sb.clear(); vkind.append(json::read_string(vr, sb)); }
                                else if fk == "severity" { sb.clear(); vsev.append(json::read_string(vr, sb)); }
                                else { json::skip(vr); }
                            };
                            if vsev != "info" {
                                push_finding(rep, "HIGH", "VACUITY", t_spec_norm, vline, rep.head_sha7,
                                             str("Vacuous clause in `", vinv, "` (", vkind, ")"),
                                             str("Premise/witness never satisfied in ", base_name(t_cfg_norm)));
                            }
                        };
                    } else { json::skip(vr); }
                };
            }
            if arep.must_assign + arep.must_prime + arep.vacuous_fairness > 0 {
                push_finding(rep, "MED", "MODEL", t_spec_norm, 1, rep.head_sha7,
                             "Static action/fairness lint",
                             str("must_assign=", arep.must_assign, " must_prime=", arep.must_prime, " vacuous_fairness=", arep.vacuous_fairness));
            }
        }
        // Parse Z3 `prove_spec` audit signals (`tautologies`/`subsumed`/`init_unsat_core`)
        if z3_json.len > 0 && z3_json[0] == '{' {
            var zr = json::reader(z3_json);
            var sb: u8[>..] = [];
            json::each_member(zr) { zk =>
                if zk == "tautologies" {
                    json::each_element(zr) {
                        sb.clear();
                        let nm = json::read_string(zr, sb);
                        push_finding(rep, "HIGH", "Z3", t_spec_norm, 1, rep.head_sha7,
                                     str("Z3-proved tautology invariant `", nm, "`"),
                                     "Invariant holds unconditionally for all states (vacuous safety check)");
                    };
                } else if zk == "subsumed" {
                    json::each_element(zr) {
                        var iname: u8[>..] = [];
                        var byn: u8[>..] = [];
                        json::each_member(zr) { sk =>
                            if sk == "inv" { sb.clear(); iname.append(json::read_string(zr, sb)); }
                            else if sk == "by" { sb.clear(); byn.append(json::read_string(zr, sb)); }
                            else { json::skip(zr); }
                        };
                        push_finding(rep, "MED", "Z3", t_spec_norm, 1, rep.head_sha7,
                                     str("Z3-proved redundant invariant `", iname, "`"),
                                     str("Subsumed unconditionally by `", byn, "`"));
                    };
                } else if zk == "init_unsat_core" {
                    var cnt: i64 = 0;
                    json::each_element(zr) { json::skip(zr); cnt += 1; };
                    if cnt > 0 {
                        push_finding(rep, "BLOCKER", "Z3", t_spec_norm, 1, rep.head_sha7,
                                     "Z3-proved Init unsatisfiable",
                                     str("Init has empty state set (unsat core size ", cnt, ")"));
                    }
                } else { json::skip(zr); }
            };
        }

        // 4b. Diff-scoped 8-op Rule x Op Mutation Grid cached per cell in `.gfork/cas` (`tla_mut1`, 0 silently skipped cells!)
        var ml_key: u8[>..] = [];
        cas::key_hex("tla_mlist1", closure_hex, ml_key);
        var mlist_json: u8[>..] = [];
        if !opts.no_cache && cas::get(ml_key, "json", mlist_json, cas_base) && mlist_json.len > 0 {
            // cached mutant list
        } else {
            var mav: (const u8[:])[>..] = [tools.tlc, "--list-mutants-all"];
            for li in 0..csr::csr_len(lib_dirs) { mav.push("--lib"); mav.push(csr::csr_get(lib_dirs, li)); }
            mav.push(t_spec_norm);
            if t_cfg_norm.len > 0 { mav.push(t_cfg_norm); }
            var merr: u8[>..] = [];
            if proc::run_args(mav, mlist_json, merr, "", "", opts.timeout_ms) == 0 && !opts.no_cache {
                let _ = cas::put(ml_key, "json", mlist_json, cas_base);
            }
        }
        var mlist: MutantMeta[>..] = [];
        if mlist_json.len > 0 { parse_mutant_list_json(mlist_json, mlist); }

        let spec_file_idx = csr::csr_find(changed_files, t_spec_norm);
        let cfg_changed = t_cfg_norm.len > 0 && csr::csr_find(changed_files, t_cfg_norm) >= 0;
        let run_all_muts = scope_all || cfg_changed || spec_file_idx < 0;

        // Stage 50A-1 (`CP-181`/`CP-182`): batch all cache-missed mutants via in-process `--mutant-batch`
        // + batch all cache-missed survivor probes via `--probe-mutant-batch` (kills ~99% Win32 spawns!).
        var scoped_idx: i64[>..] = [];
        var scoped_rc: i64[>..] = [];
        var missed_pos: i64[>..] = [];
        var missed_ids: i64[>..] = [];
        for mi in 0..mlist.len {
            let mm = mlist[mi];
            if !run_all_muts && !line_in_hunks(spec_file_idx, mm.line, hunks[..]) { continue; }
            rep.mutants_checked += 1;
            var mkey: u8[>..] = [];
            cas::key_hex3("tla_mut1", closure_hex,
                          str(mm.id, ":", mm.kind_buf[..mm.kind_len], ":", mm.line, ":", mm.op_buf[..mm.op_len]),
                          str(opts.max_states), mkey);
            var mrc: i64 = -1;
            var mcache: u8[>..] = [];
            if !opts.no_cache && cas::get(mkey, "json", mcache, cas_base) && mcache.len > 0 {
                rep.mutants_cache_hits += 1;
                var cr = json::reader(mcache);
                json::each_member(cr) { ck =>
                    if ck == "rc" { mrc = json::read_int(cr); } else { json::skip(cr); }
                };
            }
            scoped_idx.push(mi);
            scoped_rc.push(mrc);
            if mrc < 0 {
                missed_pos.push(scoped_idx.len - 1);
                missed_ids.push(mm.id);
            }
        }
        if missed_ids.len > 0 {
            let ms_s = str(opts.max_states);
            var csv: u8[>..] = [];
            for k in 0..missed_ids.len {
                if k > 0 { csv.push(','); }
                format(csv, missed_ids[k]);
            }
            var bv: (const u8[:])[>..] = [tools.tlc, "--exact", "--mutant-batch", csv[..]];
            for li in 0..csr::csr_len(lib_dirs) { bv.push("--lib"); bv.push(csr::csr_get(lib_dirs, li)); }
            if opts.max_states > 0 { bv.push("--max-states"); bv.push(ms_s); }
            bv.push(t_spec_norm);
            if t_cfg_norm.len > 0 { bv.push(t_cfg_norm); }
            var bo: u8[>..] = [];
            var be: u8[>..] = [];
            let btmo = if opts.timeout_ms > 0 { min(opts.timeout_ms * max(2, missed_ids.len), 300000) } else { 0 };
            let _ = proc::run_args(bv, bo, be, "", "", btmo);
            if bo.len > 0 {
                var bids: i64[>..] = [];
                var brcs: i64[>..] = [];
                parse_mutant_batch_jsonl(bo[..], bids, brcs);
                for bi in 0..bids.len {
                    let bid = bids[bi];
                    let brc = brcs[bi];
                    for k in 0..missed_ids.len {
                        if missed_ids[k] == bid && scoped_rc[missed_pos[k]] < 0 {
                            scoped_rc[missed_pos[k]] = brc;
                            let mm = mlist[scoped_idx[missed_pos[k]]];
                            if !opts.no_cache && (brc == 0 || brc == 12 || brc == 2) {
                                var mkey: u8[>..] = [];
                                cas::key_hex3("tla_mut1", closure_hex,
                                              str(mm.id, ":", mm.kind_buf[..mm.kind_len], ":", mm.line, ":", mm.op_buf[..mm.op_len]),
                                              str(opts.max_states), mkey);
                                let _ = cas::put(mkey, "json", str("{\"rc\":", brc, "}"), cas_base);
                            }
                            break;
                        }
                    }
                }
            }
            // Fail-closed per-mutant fallback for any IDs not returned by the batch run.
            for k in 0..missed_ids.len {
                if scoped_rc[missed_pos[k]] >= 0 { continue; }
                let mm = mlist[scoped_idx[missed_pos[k]]];
                let mid_s = str(mm.id);
                var mv: (const u8[:])[>..] = [tools.tlc, "--exact", "--mutant-id", mid_s, "--format=json"];
                for li in 0..csr::csr_len(lib_dirs) { mv.push("--lib"); mv.push(csr::csr_get(lib_dirs, li)); }
                if opts.max_states > 0 { mv.push("--max-states"); mv.push(ms_s); }
                mv.push(t_spec_norm);
                if t_cfg_norm.len > 0 { mv.push(t_cfg_norm); }
                var mo: u8[>..] = [];
                var me: u8[>..] = [];
                let mrc = proc::run_args(mv, mo, me, "", "", opts.timeout_ms);
                scoped_rc[missed_pos[k]] = mrc;
                if !opts.no_cache && (mrc == 0 || mrc == 12 || mrc == 2) {
                    var mkey: u8[>..] = [];
                    cas::key_hex3("tla_mut1", closure_hex,
                                  str(mm.id, ":", mm.kind_buf[..mm.kind_len], ":", mm.line, ":", mm.op_buf[..mm.op_len]),
                                  str(opts.max_states), mkey);
                    let _ = cas::put(mkey, "json", str("{\"rc\":", mrc, "}"), cas_base);
                }
            }
        }

        // Pre-warm all cache-missed survivor probes in ONE `--probe-mutant-batch` call!
        if file_exists(sts_file) {
            var pmiss_ids: i64[>..] = [];
            var pmiss_si: i64[>..] = [];
            for si in 0..scoped_idx.len {
                if scoped_rc[si] != 0 { continue; }
                let mm = mlist[scoped_idx[si]];
                var pkey: u8[>..] = [];
                cas::key_hex3("tla_probe1", closure_hex, str(mm.id, ":", mm.kind_buf[..mm.kind_len]), str(opts.max_states), pkey);
                var ptmp: u8[>..] = [];
                if opts.no_cache || !cas::get(pkey, "json", ptmp, cas_base) || ptmp.len == 0 {
                    pmiss_ids.push(mm.id);
                    pmiss_si.push(si);
                }
            }
            if pmiss_ids.len > 1 {
                var pcsv: u8[>..] = [];
                for k in 0..pmiss_ids.len { if k > 0 { pcsv.push(','); } format(pcsv, pmiss_ids[k]); }
                var pbv: (const u8[:])[>..] = [tools.tlc, "--load-sts", sts_file, "--probe-mutant-batch", pcsv[..]];
                for li in 0..csr::csr_len(lib_dirs) { pbv.push("--lib"); pbv.push(csr::csr_get(lib_dirs, li)); }
                pbv.push(t_spec_norm);
                if t_cfg_norm.len > 0 { pbv.push(t_cfg_norm); }
                var pbo: u8[>..] = [];
                var pbe: u8[>..] = [];
                if proc::run_args(pbv, pbo, pbe, "", "", opts.timeout_ms) == 0 && pbo.len > 0 && !opts.no_cache {
                    var pp: i64 = 0;
                    while pp < pbo.len {
                        let ls = pp;
                        while pp < pbo.len && pbo[pp] != '\n' { pp += 1; }
                        var le = pp;
                        if pp < pbo.len { pp += 1; }
                        while le > ls && (pbo[le - 1] == '\r' || pbo[le - 1] == ' ') { le -= 1; }
                        if le > ls && pbo[ls] == '{' {
                            var pr = json::reader(pbo[ls..le]);
                            var pid_r: i64 = -1;
                            json::each_member(pr) { pk =>
                                if pk == "mutant_id" || pk == "id" { pid_r = json::read_int(pr); } else { json::skip(pr); }
                            };
                            if json::finish(pr) && pid_r >= 0 {
                                for k in 0..pmiss_ids.len {
                                    if pmiss_ids[k] == pid_r {
                                        let mm = mlist[scoped_idx[pmiss_si[k]]];
                                        var pkey: u8[>..] = [];
                                        cas::key_hex3("tla_probe1", closure_hex, str(mm.id, ":", mm.kind_buf[..mm.kind_len]), str(opts.max_states), pkey);
                                        let _ = cas::put(pkey, "json", pbo[ls..le], cas_base);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        for si in 0..scoped_idx.len {
            let mm = mlist[scoped_idx[si]];
            let mrc = scoped_rc[si];
            if mrc == 12 {
                rep.mutants_killed += 1;
            } else if mrc == 0 {
                // Stage 48A (`CP-168b`): Zero-BFS `tla_sts1` Survivor Equivalence Probe!
                var probe_verdict: u8[>..] = [];
                var probe_witness: i64 = -1;
                var probe_scanned: i64 = 0;
                if file_exists(sts_file) {
                    var pkey: u8[>..] = [];
                    cas::key_hex3("tla_probe1", closure_hex, str(mm.id, ":", mm.kind_buf[..mm.kind_len]), str(opts.max_states), pkey);
                    var pjson: u8[>..] = [];
                    if opts.no_cache || !cas::get(pkey, "json", pjson, cas_base) || pjson.len == 0 {
                        let mid_p = str(mm.id);
                        var pv: (const u8[:])[>..] = [tools.tlc, "--load-sts", sts_file, "--probe-mutant", mid_p];
                        for li in 0..csr::csr_len(lib_dirs) { pv.push("--lib"); pv.push(csr::csr_get(lib_dirs, li)); }
                        pv.push(t_spec_norm);
                        if t_cfg_norm.len > 0 { pv.push(t_cfg_norm); }
                        var perr: u8[>..] = [];
                        let prc = proc::run_args(pv, pjson, perr, "", "", opts.timeout_ms);
                        if prc == 0 && pjson.len > 0 && !opts.no_cache {
                            let _ = cas::put(pkey, "json", pjson, cas_base);
                        }
                    }
                    if pjson.len > 0 && pjson[0] == '{' {
                        var pr = json::reader(pjson);
                        var psb: u8[>..] = [];
                        json::each_member(pr) { pk =>
                            if pk == "verdict" { psb.clear(); probe_verdict.append(json::read_string(pr, psb)); }
                            else if pk == "witness_idx" { probe_witness = json::read_int(pr); }
                            else if pk == "states_scanned" { probe_scanned = json::read_int(pr); }
                            else { json::skip(pr); }
                        };
                    }
                }
                if probe_verdict == "EQUIVALENT_IN_CFG" {
                    rep.mutants_equivalent += 1;
                    push_finding(rep, "INFO", "EQUIVALENT_MUTANT", t_spec_norm, mm.line, rep.head_sha7,
                                 str("Equivalent ", mm.kind_buf[..mm.kind_len], " mutant in `", mm.op_buf[..mm.op_len], "` (seen_not_listed)"),
                                 str("EQUIVALENT_IN_CFG over ", probe_scanned, " states (0 BFS) in ", base_name(t_cfg_norm)));
                } else {
                    rep.mutants_survived += 1;
                    var det: u8[>..] = [];
                    if probe_verdict == "PROBE_VIOLATED" {
                        format(det, "PROBE_VIOLATED (witness_idx=", probe_witness, ", scanned=", probe_scanned,
                               ") for mutant #", mm.id, " in ", base_name(t_cfg_norm));
                    } else if probe_verdict == "PROBE_INCONCLUSIVE" {
                        format(det, "PROBE_INCONCLUSIVE for mutant #", mm.id, " in ", base_name(t_cfg_norm),
                               " (fail-closed; add \\* @domain or strengthen invariant)");
                    } else {
                        format(det, "Mutant #", mm.id, " survived in ", base_name(t_cfg_norm),
                               " (strengthen invariant or remove dead guard)");
                    }
                    push_finding(rep, "HIGH", "MUTANT", t_spec_norm, mm.line, rep.head_sha7,
                                 str("Surviving ", mm.kind_buf[..mm.kind_len], " mutant in `", mm.op_buf[..mm.op_len], "`"),
                                 det);
                }
            } else if mrc == 2 {
                push_finding(rep, "INFO", "MUTANT", t_spec_norm, mm.line, rep.head_sha7,
                             str("Inapplicable ", mm.kind_buf[..mm.kind_len], " mutant in `", mm.op_buf[..mm.op_len], "`"),
                             str("Mutant #", mm.id, " exited 2 (eval/domain inapplicable) in ", base_name(t_cfg_norm)));
            } else {
                push_finding(rep, "HIGH", "MUTANT", t_spec_norm, mm.line, rep.head_sha7,
                             str("Mutant cell failed/budgeted (rc=", mrc, ") in `", mm.op_buf[..mm.op_len], "`"),
                             str("Mutant #", mm.id, " (", mm.kind_buf[..mm.kind_len], ") did not cleanly kill/survive in ", base_name(t_cfg_norm)));
            }
        }

        // 4c. Stage 48A (`CP-168b`): Unique-Variable Coverage `U(I_k)` Guarded Redundancy via `PartialActionRetain`!
        if audit_json.len > 0 && audit_json[0] == '{' {
            var ivr = json::reader(audit_json);
            var isb: u8[>..] = [];
            json::each_member(ivr) { ik =>
                if ik == "invariant_vars" {
                    json::each_element(ivr) {
                        var iname: u8[>..] = [];
                        var uvars = csr::CsrBytes {};
                        json::each_member(ivr) { fk =>
                            if fk == "name" { isb.clear(); iname.append(json::read_string(ivr, isb)); }
                            else if fk == "unique_vars" {
                                json::each_element(ivr) {
                                    isb.clear();
                                    let uv = json::read_string(ivr, isb);
                                    if uv.len > 0 { let _ = csr::csr_push(uvars, uv); }
                                };
                            } else { json::skip(ivr); }
                        };
                        if iname.len > 0 && csr::csr_len(uvars) > 0 {
                            for uvi in 0..csr::csr_len(uvars) {
                                let uvar0 = csr::csr_get(uvars, uvi);
                                var pr_key: u8[>..] = [];
                                cas::key_hex3("tla_par_ret1", closure_hex, uvar0, str(opts.max_states), pr_key);
                                var pr_rc: i64 = -1;
                                var pr_c: u8[>..] = [];
                                if !opts.no_cache && cas::get(pr_key, "json", pr_c, cas_base) && pr_c.len > 0 {
                                    var cr = json::reader(pr_c);
                                    json::each_member(cr) { ck => if ck == "rc" { pr_rc = json::read_int(cr); } else { json::skip(cr); } };
                                } else {
                                    let ms_s2 = str(opts.max_states);
                                    var prv: (const u8[:])[>..] = [tools.tlc, "--exact", "--partial-retain-var", uvar0, "--format=json"];
                                    for li in 0..csr::csr_len(lib_dirs) { prv.push("--lib"); prv.push(csr::csr_get(lib_dirs, li)); }
                                    if opts.max_states > 0 { prv.push("--max-states"); prv.push(ms_s2); }
                                    prv.push(t_spec_norm);
                                    if t_cfg_norm.len > 0 { prv.push(t_cfg_norm); }
                                    var pro: u8[>..] = [];
                                    var pre: u8[>..] = [];
                                    pr_rc = proc::run_args(prv, pro, pre, "", "", opts.timeout_ms);
                                    if !opts.no_cache && (pr_rc == 0 || pr_rc == 12 || pr_rc == 2) {
                                        let _ = cas::put(pr_key, "json", str("{\"rc\":", pr_rc, "}"), cas_base);
                                    }
                                }
                                if pr_rc == 12 {
                                    push_finding(rep, "VERIFIED", "INV_GUARDED", t_spec_norm, 1, rep.head_sha7,
                                                 str("Invariant `", iname, "` uniquely guards `", uvar0, "` (PartialActionRetain killed)"),
                                                 str("U(", iname, ")={", uvar0, "} preserved against false redundancy pruning"));
                                } else if pr_rc == 0 {
                                    push_finding(rep, "MED", "REDUNDANCY", t_spec_norm, 1, rep.head_sha7,
                                                 str("Invariant `", iname, "` did not catch PartialActionRetain on unique var `", uvar0, "`"),
                                                 str("PartialActionRetain mutant on `", uvar0, "` survived in ", base_name(t_cfg_norm)));
                                } else if pr_rc == 2 {
                                    push_finding(rep, "INFO", "INV_GUARDED", t_spec_norm, 1, rep.head_sha7,
                                                 str("PartialActionRetain inapplicable on `", uvar0, "` (rc=2)"),
                                                 str("No primed assignment or domain < 2 for `", uvar0, "` in ", base_name(t_cfg_norm)));
                                } else {
                                    push_finding(rep, "HIGH", "INV_GUARDED", t_spec_norm, 1, rep.head_sha7,
                                                 str("PartialActionRetain failed/budgeted (rc=", pr_rc, ") on `", uvar0, "`"),
                                                 str("Check timeout or state budget for `", uvar0, "` in ", base_name(t_cfg_norm)));
                                }
                            }
                        }
                    };
                } else { json::skip(ivr); }
            };
        }

        // 4d. Stage 48A (`CP-168b`): Size-1 -> Size-2 Bound Escalation (+ `\* @mutex` pairwise guard)!
        if t_cfg_norm.len > 0 && file_exists(t_cfg_norm) {
            var cfg_raw: u8[>..] = [];
            var spec_raw: u8[>..] = [];
            let has_cfg = read_file(t_cfg_norm, cfg_raw);
            let has_spec = read_file(t_spec_norm, spec_raw);
            let wants_pair = has_spec && (find(spec_raw, "@mutex") >= 0 || find(spec_raw, "Cardinality") >= 0
                                          || find(spec_raw, "\\A ") >= 0);
            if has_cfg && wants_pair {
                var p: i64 = 0;
                var esc_tried: i64 = 0;
                while p < cfg_raw.len && esc_tried < 4 {
                    let nl = find_byte(cfg_raw[p..], '\n');
                    let e = if nl < 0 { cfg_raw.len } else { p + nl };
                    let line = trim_crlf(cfg_raw[p..e]);
                    p = if e < cfg_raw.len { e + 1 } else { e };
                    var ck: u8[>..] = [];
                    let mv, okm = parse_cfg_const_metric(line, ck);
                    if okm && mv == 1 && ck.len > 0 {
                        esc_tried += 1;
                        let eq = find_byte(line, '=');
                        var ov: u8[>..] = [];
                        if eq >= 0 && find_byte(line[eq + 1..], '{') >= 0 {
                            let lb = eq + 1 + find_byte(line[eq + 1..], '{');
                            let rb_rel = find_byte(line[lb + 1..], '}');
                            let elem1 = if rb_rel > 0 { trim(line[lb + 1..lb + 1 + rb_rel]) } else { "n1" };
                            format(ov, ck, "={", elem1, ",", elem1, "_2}");
                        } else {
                            format(ov, ck, "=2");
                        }
                        var bkey: u8[>..] = [];
                        cas::key_hex3("tla_bound2", closure_hex, ov, "10000", bkey);
                        var brc: i64 = -1;
                        var bc: u8[>..] = [];
                        if !opts.no_cache && cas::get(bkey, "json", bc, cas_base) && bc.len > 0 {
                            var cr = json::reader(bc);
                            json::each_member(cr) { k => if k == "rc" { brc = json::read_int(cr); } else { json::skip(cr); } };
                        } else {
                            var bv: (const u8[:])[>..] = [tools.tlc, "--exact", "--max-states", "10000", "--override", ov, "--format=json"];
                            for li in 0..csr::csr_len(lib_dirs) { bv.push("--lib"); bv.push(csr::csr_get(lib_dirs, li)); }
                            bv.push(t_spec_norm);
                            bv.push(t_cfg_norm);
                            var bo: u8[>..] = [];
                            var be: u8[>..] = [];
                            brc = proc::run_args(bv, bo, be, "", "", opts.timeout_ms);
                            if !opts.no_cache && (brc == 0 || brc == 12 || brc == 13) {
                                let _ = cas::put(bkey, "json", str("{\"rc\":", brc, "}"), cas_base);
                            }
                        }
                        if brc == 12 {
                            push_finding(rep, "BLOCKER", "BOUND_ESCALATION", t_cfg_norm, 1, rep.head_sha7,
                                         str("Size-1 -> Size-2 bound escalation caught violation (", ov, ")"),
                                         str("Constant `", ck, "` at size 1 masked a pairwise/mutex bug exposed at size 2 in ", base_name(t_cfg_norm)));
                        } else if brc == 0 {
                            push_finding(rep, "VERIFIED", "BOUND_ESCALATION", t_cfg_norm, 1, rep.head_sha7,
                                         str("Size-1 -> Size-2 bound escalation passed (", ov, ")"),
                                         str("No pairwise violation found when escalating `", ck, "` from 1 to 2"));
                        } else if brc == 13 {
                            push_finding(rep, "INFO", "BOUND_ESCALATION", t_cfg_norm, 1, rep.head_sha7,
                                         str("Size-1 -> Size-2 bound escalation reached 10k-state budget (", ov, ")"),
                                         str("No violation in first 10k states after escalating `", ck, "` from 1 to 2"));
                        }
                    }
                }
            }
        }

        // 4e. Stage 50A-2 (`46A` Trace Validation via `tla_trace1` CAS — `<50 ms` cold / `<2 ms` warm, never negative-oracled by small `.cfg` `tla_sts1`!)
        if opts.trace_path.len > 0 {
            let no_libs_tr: u8[][>..] = [];
            let tr_rc, tr_out = trace_validate_opts(t_spec_norm, t_cfg_norm, opts.trace_path, 2, "json", opts.tlc_bin, opts.timeout_ms, no_libs_tr[..], false, true, opts.no_cache);
            if tr_rc == 0 {
                push_finding(rep, "VERIFIED", "TRACE_PARITY", t_spec_norm, 1, rep.head_sha7,
                             str("Production/replay trace matched spec (", base_name(opts.trace_path), ")"),
                             str("tla_trace1 CAS verified trace parity + coverage for ", base_name(t_spec_norm)));
            } else {
                push_finding(rep, "BLOCKER", "TRACE_PARITY", t_spec_norm, 1, rep.head_sha7,
                             str("Production/replay trace violated spec (", base_name(opts.trace_path), ", rc=", tr_rc, ")"),
                             if tr_out.len > 0 { tr_out[..if tr_out.len > 300 { 300 } else { tr_out.len }] } else { "trace validation failed" });
            }
        }
    }

    // Fail closed on any BLOCKER, HIGH, or MED finding!
    for f in rep.findings {
        let s = f.sev_buf[..f.sev_len];
        if s == "BLOCKER" || s == "HIGH" || s == "MED" {
            rep.ok = false;
            rep.verdict.clear(); rep.verdict.append("FAIL");
            break;
        }
    }
    rep.elapsed_ms = (clock_ns() - t0) / 1000000;
    format_review_outputs(rep, opts.format);
    emit_review_receipt(rep);
    return rep.ok;
}
