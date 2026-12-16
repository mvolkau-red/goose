// Stage 36B Track 3: Minimal Trace, Config & Init-Core Shrinker (`goose tla shrink`).
//   - Default: counterexample trace shrinking (loop excision + 1-step forward shortcutting + exact JSON state match)
//   - `--cfg`: binary search over constant bounds / finite sets (comment-aware `.cfg` parser; skips ASSUME exit 2)
//   - `--core`: minimal conflicting conjunct subset when `Init == empty` (`tlc --init-core`)
namespace gfork_tla;

import std;
import os;
import proc;
import json;
import csr;
import core;

// Parse `"trace": [ { "state": k, "vars": { ... } }, ... ]` strictly via `json::reader`.
fn extract_trace_states(verdict_json: const u8[:], out_states: csr::CsrBytes&) {
    csr::csr_clear(out_states);
    var r = json::reader(verdict_json);
    if json::peek(r) != '{' { return; }
    json::each_member(r) { key =>
        if key == "trace" {
            json::each_element(r) {
                json::each_member(r) { tk =>
                    if tk == "vars" {
                        let _ = json::peek(r);
                        let start = r.pos;
                        json::skip(r);
                        let end = r.pos;
                        if end > start { let _ = csr::csr_push(out_states, verdict_json[start..end]); }
                    } else { json::skip(r); }
                };
            };
        } else { json::skip(r); }
    };
}

// Parse `--step-state` JSON `"successors": [{"action": ..., "state": {...}}, ...]` into `out_succs`
// ONCE per outer state (eliminating 10–60x redundant `tlc` subprocess spawns during shrinking!).
fn collect_step_successors(tlc_bin: const u8[:], spec: const u8[:], cfg: const u8[:],
                           from_state: const u8[:], timeout_ms: i64, out_succs: csr::CsrBytes&) -> bool {
    csr::csr_clear(out_succs);
    let rc, out = step_state(spec, cfg, from_state, tlc_bin, timeout_ms);
    if rc != 0 { return false; }
    var r = json::reader(out);
    if json::peek(r) != '{' { return false; }
    json::each_member(r) { key =>
        if key == "successors" {
            json::each_element(r) {
                json::each_member(r) { sk =>
                    if sk == "state" {
                        let _ = json::peek(r);
                        let start = r.pos;
                        json::skip(r);
                        let end = r.pos;
                        if end > start { let _ = csr::csr_push(out_succs, out[start..end]); }
                    } else { json::skip(r); }
                };
            };
        } else { json::skip(r); }
    };
    return true;
}

fn succs_contain(succs: const csr::CsrBytes&, target: const u8[:]) -> bool {
    let n = csr::csr_len(succs);
    for k in 0..n {
        if csr::csr_get(succs, k) == target { return true; }
    }
    return false;
}

fn shrink_trace(spec: const u8[:], cfg: const u8[:], tlc_bin: const u8[:] = "",
                timeout_ms: i64 = 30000, simulate_seed: i64 = 0) -> i64, u8[] {
    let t = resolve_target(spec, cfg);
    if t.err.len > 0 { return 2, copy(t.err); }
    let tools = discover_tools(tlc_bin);
    if tools.tlc.len == 0 { return 2, "tlc binary not found"; }

    var av: (const u8[:])[>..] = [tools.tlc, "--exact", "--format=json"];
    var owned_seed: u8[>..] = [];
    if simulate_seed > 0 {
        format(owned_seed, simulate_seed);
        av.push("--simulate");
        av.push("--seed"); av.push(owned_seed);
        av.push("--depth"); av.push("80");
        av.push("--traces"); av.push("200");
    }
    av.push(t.spec);
    if t.cfg.len > 0 { av.push(t.cfg); }
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args(av, out, err, "", "", timeout_ms);
    if rc == -2 { return 124, "timeout exceeded"; }
    if rc == 0 { return 0, "{\"ok\":true,\"message\":\"spec passed; no counterexample trace to shrink\"}"; }

    var states = csr::CsrBytes {};
    extract_trace_states(out, states);
    let orig_len = csr::csr_len(states);
    if orig_len == 0 {
        return 0, "{\"original_len\":0,\"shrunk_len\":0,\"states\":[]}";
    }
    if orig_len == 1 {
        return 0, str("{\"original_len\":1,\"shrunk_len\":1,\"states\":[", csr::csr_get(states, 0), "]}");
    }

    var cur: i64[>..] = [];
    for i in 0..orig_len { cur.push(i); }

    // Pass 1: Exact loop excision (`S[i] == S[j]` for `i < j` -> excise `(i..j]`).
    var changed = true;
    while changed {
        changed = false;
        var i: i64 = 0;
        while i < cur.len {
            let si = csr::csr_get(states, cur[i]);
            var last_dup: i64 = -1;
            for j in i + 1..cur.len {
                if csr::csr_get(states, cur[j]) == si { last_dup = j; }
            }
            if last_dup > i {
                var nxt: i64[>..] = [];
                for k in 0..i + 1 { nxt.push(cur[k]); }
                for k in last_dup + 1..cur.len { nxt.push(cur[k]); }
                cur.clear();
                for idx in nxt { cur.push(idx); }
                changed = true;
                break;
            }
            i += 1;
        }
    }

    // Pass 2: 1-step forward shortcutting via `tlc --step-state` (hoisted once per `cur[i]`, budget `sc_steps < 64`).
    var sc_steps: i64 = 0;
    var succs = csr::CsrBytes {};
    var i: i64 = 0;
    while i + 2 < cur.len && sc_steps < 64 {
        sc_steps += 1;
        var jumped: i64 = -1;
        if collect_step_successors(tools.tlc, t.spec, t.cfg, csr::csr_get(states, cur[i]), timeout_ms, succs) {
            var j = cur.len - 1;
            while j > i + 1 {
                if succs_contain(succs, csr::csr_get(states, cur[j])) {
                    jumped = j;
                    break;
                }
                j -= 1;
            }
        }
        if jumped > i + 1 {
            var nxt: i64[>..] = [];
            for k in 0..i + 1 { nxt.push(cur[k]); }
            for k in jumped..cur.len { nxt.push(cur[k]); }
            cur.clear();
            for idx in nxt { cur.push(idx); }
        }
        i += 1;
    }

    var res: u8[>..] = [];
    format(res, "{\"original_len\":", orig_len, ",\"shrunk_len\":", cur.len, ",\"states\":[");
    for idx in 0..cur.len {
        if idx > 0 { res.push(','); }
        res.append(csr::csr_get(states, cur[idx]));
    }
    res.append("]}");
    return 0, res[..];
}

// Strip TLA+ `\* ...` line comments and nested `(* ... *)` block comments from `.cfg` text (respecting `"..."`).
fn strip_tla_comments(src: const u8[:], out: u8[>..]&) {
    out.clear();
    var i: i64 = 0;
    var in_str = false;
    var esc = false;
    var blk_depth: i64 = 0;
    while i < src.len {
        let c = src[i];
        if blk_depth > 0 {
            if c == '(' && i + 1 < src.len && src[i + 1] == '*' { blk_depth += 1; i += 2; continue; }
            if c == '*' && i + 1 < src.len && src[i + 1] == ')' { blk_depth -= 1; i += 2; continue; }
            if c == '\n' { out.push('\n'); }
            i += 1;
            continue;
        }
        if in_str {
            out.push(c);
            if esc { esc = false; }
            else if c == '\\' { esc = true; }
            else if c == '"' { in_str = false; }
            i += 1;
            continue;
        }
        if c == '"' { in_str = true; out.push(c); i += 1; continue; }
        if c == '\\' && i + 1 < src.len && src[i + 1] == '*' {
            while i < src.len && src[i] != '\n' { i += 1; }
            continue;
        }
        if c == '(' && i + 1 < src.len && src[i + 1] == '*' { blk_depth = 1; i += 2; continue; }
        out.push(c);
        i += 1;
    }
}

// Shrink `.cfg` integer bounds & finite sets while preserving failure (exit 12; skipping ASSUME exit 2).
fn shrink_cfg(spec: const u8[:], cfg: const u8[:], tlc_bin: const u8[:] = "", timeout_ms: i64 = 30000) -> i64, u8[] {
    let t = resolve_target(spec, cfg);
    if t.err.len > 0 { return 2, copy(t.err); }
    if t.cfg.len == 0 { return 2, "shrink --cfg requires a .cfg file"; }
    let tools = discover_tools(tlc_bin);
    if tools.tlc.len == 0 { return 2, "tlc binary not found"; }

    var raw_cfg: u8[>..] = [];
    if !read_file(t.cfg, raw_cfg) { return 2, str("cannot read ", t.cfg); }
    var cfg_txt: u8[>..] = [];
    strip_tla_comments(raw_cfg, cfg_txt);

    var names = csr::CsrBytes {};
    var pool = csr::CsrBytes {};
    var orig_idx: i64[>..] = [];
    var cur_idx: i64[>..] = [];
    var is_int: bool[>..] = [];
    var p: i64 = 0;
    while p < cfg_txt.len {
        let nl = find_byte(cfg_txt[p..], '\n');
        let eol = if nl < 0 { cfg_txt.len } else { p + nl };
        let line = strip_cfg_const_prefix(cfg_txt[p..eol]);
        p = if eol < cfg_txt.len { eol + 1 } else { eol };
        let eq = find_byte(line, '=');
        if eq <= 0 { continue; }
        var ke = eq;
        while ke > 0 && (line[ke - 1] == ' ' || line[ke - 1] == '\t') { ke -= 1; }
        let key = line[..ke];
        if key.len == 0 || key == "SPECIFICATION" || key == "INIT" || key == "NEXT" { continue; }
        // Key must be a single TLA+ identifier (no spaces or special chars).
        var valid_key = true;
        for ch in key {
            let ok_c = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_';
            if !ok_c { valid_key = false; break; }
        }
        if !valid_key { continue; }
        var vs = eq + 1;
        while vs < line.len && (line[vs] == ' ' || line[vs] == '\t') { vs += 1; }
        var ve = line.len;
        while ve > vs && (line[ve - 1] == ' ' || line[ve - 1] == '\t' || line[ve - 1] == '\r') { ve -= 1; }
        let val = line[vs..ve];
        if val.len == 0 { continue; }
        let n_val, n_ok = parse_int(val);
        if n_ok && n_val > 1 {
            let _ = csr::csr_push(names, key);
            let vi = csr::csr_push(pool, val);
            orig_idx.push(vi);
            cur_idx.push(vi);
            is_int.push(true);
        } else if val[0] == '{' && val[val.len - 1] == '}' {
            var elems = csr::CsrBytes {};
            split_tla_csv(val[1..val.len - 1], elems);
            if csr::csr_len(elems) > 1 {
                let _ = csr::csr_push(names, key);
                let vi = csr::csr_push(pool, val);
                orig_idx.push(vi);
                cur_idx.push(vi);
                is_int.push(false);
            }
        }
    }

    fn fails_with_overrides(tlc: const u8[:], sp: const u8[:], cf: const u8[:],
                            ks: const csr::CsrBytes&, pl: const csr::CsrBytes&, cidx: i64[:], tmo: i64) -> bool {
        var ov_pool = csr::CsrBytes {};
        for i in 0..cidx.len {
            let _ = csr::csr_push(ov_pool, str(csr::csr_get(ks, i), "=", csr::csr_get(pl, cidx[i])));
        }
        var av: (const u8[:])[>..] = [tlc, "--exact"];
        for i in 0..cidx.len {
            av.push("--override");
            av.push(csr::csr_get(ov_pool, i));
        }
        av.push(sp);
        av.push(cf);
        var o: u8[>..] = [];
        var e: u8[>..] = [];
        return proc::run_args(av, o, e, "", "", tmo) == 12;
    }

    if !fails_with_overrides(tools.tlc, t.spec, t.cfg, names, pool, cur_idx, timeout_ms) {
        return 0, "{\"ok\":true,\"message\":\"spec does not fail under baseline .cfg\"}";
    }

    for ci in 0..cur_idx.len {
        if is_int[ci] {
            let orig_n, _ = parse_int(csr::csr_get(pool, cur_idx[ci]));
            var lo: i64 = 1;
            var hi: i64 = orig_n;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let saved = cur_idx[ci];
                cur_idx[ci] = csr::csr_push(pool, str(mid));
                if fails_with_overrides(tools.tlc, t.spec, t.cfg, names, pool, cur_idx, timeout_ms) {
                    hi = mid;
                } else {
                    cur_idx[ci] = saved;
                    lo = mid + 1;
                }
            }
        } else {
            let cur_s = csr::csr_get(pool, cur_idx[ci]);
            var elems = csr::CsrBytes {};
            split_tla_csv(cur_s[1..cur_s.len - 1], elems);
            let ne = csr::csr_len(elems);
            var keep: bool[>..] = [];
            keep.resize(ne, true);
            for ei in 0..ne {
                var kept_n: i64 = 0;
                for k in keep { if k { kept_n += 1; } }
                if kept_n <= 1 { break; }
                keep[ei] = false;
                var cand: u8[>..] = [];
                cand.push('{');
                var first = true;
                for j in 0..ne {
                    if !keep[j] { continue; }
                    if !first { cand.append(", "); }
                    first = false;
                    cand.append(csr::csr_get(elems, j));
                }
                cand.push('}');
                let saved = cur_idx[ci];
                cur_idx[ci] = csr::csr_push(pool, cand);
                if !fails_with_overrides(tools.tlc, t.spec, t.cfg, names, pool, cur_idx, timeout_ms) {
                    keep[ei] = true;
                    cur_idx[ci] = saved;
                }
            }
        }
    }

    var j: u8[>..] = [];
    j.append("{\"shrunk_constants\":{");
    for i in 0..cur_idx.len {
        if i > 0 { j.push(','); }
        json_esc_into(j, csr::csr_get(names, i));
        j.append(":{\"before\":");
        json_esc_into(j, csr::csr_get(pool, orig_idx[i]));
        j.append(",\"after\":");
        json_esc_into(j, csr::csr_get(pool, cur_idx[i]));
        j.push('}');
    }
    j.append("}}");
    return 0, j[..];
}

fn shrink_core(spec: const u8[:], cfg: const u8[:], tlc_bin: const u8[:] = "", timeout_ms: i64 = 30000) -> i64, u8[] {
    let t = resolve_target(spec, cfg);
    if t.err.len > 0 { return 2, copy(t.err); }
    let tools = discover_tools(tlc_bin);
    if tools.tlc.len == 0 { return 2, "tlc binary not found"; }
    var av: (const u8[:])[>..] = [tools.tlc, "--init-core", t.spec];
    if t.cfg.len > 0 { av.push(t.cfg); }
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args(av, out, err, "", "", timeout_ms);
    if rc == -2 { return 124, "timeout exceeded"; }
    if out.len == 0 && err.len > 0 { return norm_rc(rc), err[..]; }
    return norm_rc(rc), out[..];
}
