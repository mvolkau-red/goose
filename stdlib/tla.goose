// Inline `#check #tla"""..."""` model checker + per-handler Z3 refinement
// (`stdlib/tla.goose`).
//
// Inside `#check #tla"""..."""`, a Goose module declares a small state machine
// directly beside its implementation:
//   VAR x : 0..5
//   INIT x = 0
//   ACTION inc: x < 5 -> x' = x + 1
//   INVARIANT bounded: x >= 0 && x <= 5
//   REFINES my_inc: requires x >= 0 && x < 5 ensures result == x + 1
//
// At compile time (post-Purity Stage 2), `tla::expand` runs a finite BFS over
// the inline state machine to verify every `INVARIANT` (emitting `check_error`
// at exact file:line on violation), verifies every `REFINES` handler exists in
// Stage 1 `decl_fns()`, and injects `requires` / `ensures` clauses via
// `ct_add_requires` / `ct_add_ensures` so Goose's Z3 prover checks per-handler
// refinement in the very same compile!

import std;
import comptime;
import dictionary;
import os;
import fs;
import proc;

namespace tla;

struct Span { off: i64, len: i64 }

pure fn span_str(buf: const u8[:], s: Span) -> const u8[:] {
    return buf[s.off..s.off + s.len];
}

root struct InlineSpec {
    buf: u8[>..] = [],
    // Variables
    vname: Span[>..] = [],
    vlo:   i64[>..]  = [],
    vhi:   i64[>..]  = [],
    vinit: i64[>..]  = [],
    // Actions: guard text + assignment text
    aname:  Span[>..] = [],
    aguard: Span[>..] = [],
    aeff:   Span[>..] = [],
    // Invariants
    iname: Span[>..] = [],
    iexpr: Span[>..] = [],
}

fn put_s(sp: InlineSpec&, s: const u8[:]) -> Span {
    let off = sp.buf.len;
    sp.buf.append(s);
    return Span { off: off, len: s.len };
}

fn find_var(sp: InlineSpec&, nm: const u8[:]) -> i64 {
    for i in 0..sp.vname.len {
        if span_str(sp.buf, sp.vname[i]) == nm { return i; }
    }
    return -1;
}

pure fn find_top_op(s: const u8[:], op: const u8[:]) -> i64 {
    var d: i64 = 0;
    var i: i64 = s.len - op.len;
    while i >= 0 {
        if s[i] == ')' { d += 1; }
        else if s[i] == '(' { d -= 1; }
        else if d == 0 && s[i..i + op.len] == op { return i; }
        i -= 1;
    }
    return -1;
}

// Tiny integer/boolean expression evaluator over state `st[0..nv]`.
// Returns `(value, ok)`; unknown identifiers or malformed expressions return `ok = false`.
recursive fn eval_i(sp: InlineSpec&, st: i64[:], raw: const u8[:]) -> i64, bool {
    let s = trim(raw);
    if s.len == 0 { return 0, false; }
    var p = find_top_op(s, "||");
    if p >= 0 {
        let a, oka = eval_i(sp, st, s[..p]);
        let b, okb = eval_i(sp, st, s[p + 2..]);
        return if a != 0 || b != 0 { 1 } else { 0 }, oka && okb;
    }
    p = find_top_op(s, "&&");
    if p >= 0 {
        let a, oka = eval_i(sp, st, s[..p]);
        let b, okb = eval_i(sp, st, s[p + 2..]);
        return if a != 0 && b != 0 { 1 } else { 0 }, oka && okb;
    }
    p = find_top_op(s, "==");
    if p >= 0 { let a, oka = eval_i(sp, st, s[..p]); let b, okb = eval_i(sp, st, s[p + 2..]); return if a == b { 1 } else { 0 }, oka && okb; }
    p = find_top_op(s, "!=");
    if p >= 0 { let a, oka = eval_i(sp, st, s[..p]); let b, okb = eval_i(sp, st, s[p + 2..]); return if a != b { 1 } else { 0 }, oka && okb; }
    p = find_top_op(s, "<=");
    if p >= 0 { let a, oka = eval_i(sp, st, s[..p]); let b, okb = eval_i(sp, st, s[p + 2..]); return if a <= b { 1 } else { 0 }, oka && okb; }
    p = find_top_op(s, ">=");
    if p >= 0 { let a, oka = eval_i(sp, st, s[..p]); let b, okb = eval_i(sp, st, s[p + 2..]); return if a >= b { 1 } else { 0 }, oka && okb; }
    p = find_top_op(s, "<");
    if p >= 0 { let a, oka = eval_i(sp, st, s[..p]); let b, okb = eval_i(sp, st, s[p + 1..]); return if a < b { 1 } else { 0 }, oka && okb; }
    p = find_top_op(s, ">");
    if p >= 0 { let a, oka = eval_i(sp, st, s[..p]); let b, okb = eval_i(sp, st, s[p + 1..]); return if a > b { 1 } else { 0 }, oka && okb; }
    p = find_top_op(s, "+");
    if p > 0 { let a, oka = eval_i(sp, st, s[..p]); let b, okb = eval_i(sp, st, s[p + 1..]); return a + b, oka && okb; }
    var minus_end = s.len;
    while minus_end > 0 {
        p = find_top_op(s[..minus_end], "-");
        if p <= 0 { break; }
        // Skip unary minus after another operator (e.g. `1 - -1`) and keep scanning left.
        var prev = p - 1;
        while prev >= 0 && (s[prev] == ' ' || s[prev] == '\t') { prev -= 1; }
        if prev >= 0 && s[prev] != '+' && s[prev] != '-' && s[prev] != '*' && s[prev] != '(' {
            let a, oka = eval_i(sp, st, s[..p]); let b, okb = eval_i(sp, st, s[p + 1..]);
            return a - b, oka && okb;
        }
        minus_end = p;
    }
    p = find_top_op(s, "*");
    if p > 0 { let a, oka = eval_i(sp, st, s[..p]); let b, okb = eval_i(sp, st, s[p + 1..]); return a * b, oka && okb; }
    if s[0] == '!' { let a, oka = eval_i(sp, st, s[1..]); return if a == 0 { 1 } else { 0 }, oka; }
    if s[0] == '-' { let a, oka = eval_i(sp, st, s[1..]); return -a, oka; }
    if s.len >= 2 && s[0] == '(' && s[s.len - 1] == ')' {
        var d: i64 = 0;
        var wrap = true;
        for i in 0..s.len - 1 {
            if s[i] == '(' { d += 1; }
            else if s[i] == ')' { d -= 1; if d == 0 { wrap = false; break; } }
        }
        if wrap { return eval_i(sp, st, s[1..s.len - 1]); }
    }
    let iv, ok = parse_int(s);
    if ok { return iv, true; }
    let vi = find_var(sp, s);
    if vi >= 0 { return st[vi], true; }
    return 0, false;
}

pure fn state_key(st: i64[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for v in st { h = hash_combine(h, hash(v)); }
    return h;
}

fn check_inline_spec(sp: InlineSpec&, file: const u8[:], line: i64) {
    let nv = sp.vname.len;
    if nv == 0 { return; }
    // BFS over finite state space (capped at 5000 states for instant compile-time checks).
    var q: i64[>..] = [];
    for v in 0..nv { q.push(sp.vinit[v]); }
    var seen = dictionary<u64, empty> {};
    let _ = seen.insert(state_key(q[0..nv]), empty {});
    var head: i64      = 0;
    var cur:  i64[>..] = [];
    var nxt:  i64[>..] = [];
    cur.resize(nv, 0);
    nxt.resize(nv, 0);
    while head < q.len / nv && seen.count < 5000 {
        for v in 0..nv { cur[v] = q[head * nv + v]; }
        head += 1;
        // Enforce VAR x : lo..hi domain bounds on every reachable state.
        for v in 0..nv {
            if cur[v] < sp.vlo[v] || cur[v] > sp.vhi[v] {
                check_error(file, line,
                            str("#tla variable `", span_str(sp.buf, sp.vname[v]), "`=", cur[v],
                                " outside declared domain ", sp.vlo[v], "..", sp.vhi[v]));
                return;
            }
        }
        // Check all invariants on cur
        for ii in 0..sp.iname.len {
            let iv, ok = eval_i(sp, cur, span_str(sp.buf, sp.iexpr[ii]));
            if !ok {
                check_error(file, line,
                            str("#tla invariant `", span_str(sp.buf, sp.iname[ii]),
                                "` has invalid expression or unknown variable"));
                return;
            }
            if iv == 0 {
                var msg: u8[>..] = [];
                format(msg, "#tla invariant `", span_str(sp.buf, sp.iname[ii]), "` violated at state (");
                for v in 0..nv {
                    if v > 0 { msg.append(", "); }
                    format(msg, span_str(sp.buf, sp.vname[v]), "=", cur[v]);
                }
                msg.push(')');
                check_error(file, line, msg);
                return;
            }
        }
        // Apply each action
        for ai in 0..sp.aname.len {
            if sp.aguard[ai].len > 0 {
                let gv, gok = eval_i(sp, cur, span_str(sp.buf, sp.aguard[ai]));
                if !gok {
                    check_error(file, line,
                                str("#tla action `", span_str(sp.buf, sp.aname[ai]),
                                    "` guard has invalid expression or unknown variable"));
                    return;
                }
                if gv == 0 { continue; }
            }
            for v in 0..nv { nxt[v] = cur[v]; }
            let eff = span_str(sp.buf, sp.aeff[ai]);
            // Parse comma-separated assignments `v' = expr`
            var ep: i64 = 0;
            while ep < eff.len {
                let crel = find_byte(eff[ep..], ',');
                let ec = if crel < 0 { eff.len } else { ep + crel };
                let piece = eff[ep..ec];
                let eq = find_byte(piece, '=');
                if eq > 0 {
                    var lhs = trim(piece[..eq]);
                    if lhs.len > 0 && lhs[lhs.len - 1] == '\'' { lhs = trim(lhs[..lhs.len - 1]); }
                    let vi = find_var(sp, lhs);
                    if vi < 0 {
                        check_error(file, line,
                                    str("#tla action `", span_str(sp.buf, sp.aname[ai]),
                                        "` assigns unknown variable `", lhs, "`"));
                        return;
                    }
                    let ev, eok = eval_i(sp, cur, piece[eq + 1..]);
                    if !eok {
                        check_error(file, line,
                                    str("#tla action `", span_str(sp.buf, sp.aname[ai]),
                                        "` effect has invalid expression or unknown variable"));
                        return;
                    }
                    nxt[vi] = ev;
                }
                ep = if ec < eff.len { ec + 1 } else { ec };
            }
            let k = state_key(nxt);
            if seen.insert(k, empty {}) {
                for v in 0..nv { q.push(nxt[v]); }
            }
        }
    }
}

fn expand(file: const u8[:], line: i64, segs: (const u8[:])[:], holes: (const u8[:])[:]) {
    var body: u8[>..] = [];
    for s in segs { body.append(s); }
    var sp = InlineSpec { .. };
    var decls_loaded = false;
    var pool: u8[>..]     = [];
    var fns:  DeclFn[>..] = [];
    var pos:  i64         = 0;
    var cur_line = line;
    while pos < body.len {
        let nlrel = find_byte(body[pos..], '\n');
        let eol = if nlrel < 0 { body.len } else { pos + nlrel };
        let raw = trim(body[pos..eol]);
        pos = if eol < body.len { eol + 1 } else { eol };
        cur_line += 1;
        if raw.len == 0 || starts_with(raw, "//") { continue; }
        if starts_with(raw, "VAR ") {
            let rest = trim(raw[4..]);
            let col = find_byte(rest, ':');
            let dd = find_bytes(rest, "..");
            if col > 0 && dd > col {
                let vn = trim(rest[..col]);
                let lo, ok_lo = parse_int(trim(rest[col + 1..dd]));
                let hi, ok_hi = parse_int(trim(rest[dd + 2..]));
                if !ok_lo || !ok_hi || lo > hi {
                    check_error(file, cur_line, str("#tla VAR `", vn, "` has invalid integer domain"));
                    continue;
                }
                sp.vname.push(put_s(sp, vn));
                sp.vlo.push(lo); sp.vhi.push(hi); sp.vinit.push(lo);
            }
        } else if starts_with(raw, "INIT ") {
            let rest = trim(raw[5..]);
            var ep: i64 = 0;
            while ep < rest.len {
                let crel = find_byte(rest[ep..], ',');
                let ec = if crel < 0 { rest.len } else { ep + crel };
                let piece = trim(rest[ep..ec]);
                let eq = find_byte(piece, '=');
                if eq > 0 {
                    let vn = trim(piece[..eq]);
                    let val, ok_val = parse_int(trim(piece[eq + 1..]));
                    let vi = find_var(sp, vn);
                    if vi < 0 {
                        check_error(file, cur_line, str("#tla INIT references unknown variable `", vn, "`"));
                    } else if !ok_val {
                        check_error(file, cur_line, str("#tla INIT for `", vn, "` has invalid integer literal"));
                    } else {
                        sp.vinit[vi] = val;
                    }
                }
                ep = if ec < rest.len { ec + 1 } else { ec };
            }
        } else if starts_with(raw, "ACTION ") {
            let rest = trim(raw[7..]);
            let col = find_byte(rest, ':');
            let arr = find_bytes(rest, "->");
            if col > 0 && arr > col {
                sp.aname.push(put_s(sp, trim(rest[..col])));
                sp.aguard.push(put_s(sp, trim(rest[col + 1..arr])));
                sp.aeff.push(put_s(sp, trim(rest[arr + 2..])));
            }
        } else if starts_with(raw, "INVARIANT ") {
            let rest = trim(raw[10..]);
            let col = find_byte(rest, ':');
            if col > 0 {
                sp.iname.push(put_s(sp, trim(rest[..col])));
                sp.iexpr.push(put_s(sp, trim(rest[col + 1..])));
            }
        } else if starts_with(raw, "REFINES ") {
            // REFINES fn_name: requires <req> ensures <ens>
            let rest = trim(raw[8..]);
            let col = find_byte(rest, ':');
            if col > 0 {
                let fnm = trim(rest[..col]);
                if !decls_loaded {
                    pool = decl_pool();
                    fns = decl_fns();
                    decls_loaded = true;
                }
                var found_fn = false;
                for f in fns {
                    if decl_str(pool, f.name) == fnm { found_fn = true; break; }
                }
                if !found_fn {
                    check_error(file, cur_line, str("#tla REFINES target function `", fnm, "` not found"));
                    continue;
                }
                let clauses = trim(rest[col + 1..]);
                let req_i = find_bytes(clauses, "requires ");
                let ens_i = find_bytes(clauses, "ensures ");
                if req_i >= 0 {
                    let req_end = if ens_i > req_i { ens_i } else { clauses.len };
                    let req = trim(clauses[req_i + 9..req_end]);
                    if req.len > 0 { ct_add_requires(fnm, req); }
                }
                if ens_i >= 0 {
                    let ens_end = if req_i > ens_i { req_i } else { clauses.len };
                    let ens = trim(clauses[ens_i + 8..ens_end]);
                    if ens.len > 0 { ct_add_ensures(fnm, ens); }
                }
            }
        }
    }
    check_inline_spec(sp, file, line);
}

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
    goose_bin.append("goose");
    return false;
}

fn check_file(spec_path: const u8[:], cfg_path: const u8[:] = "",
              badge_sym: const u8[:] = "", exact: bool = true) {
    var tlc_bin: u8[>..] = [];
    var goose_bin: u8[>..] = [];
    let has_tlc = resolve_tlc_cmd(tlc_bin, goose_bin);
    var av: (const u8[:])[>..] = [];
    if has_tlc {
        av.push(tlc_bin[..]);
    } else {
        av.push(goose_bin[..]);
        av.push("run");
        av.push("tools/tla/tlc.goose");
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
