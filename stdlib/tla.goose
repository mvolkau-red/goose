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

namespace tla;

pure fn trim_span(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b: i64 = s.len;
    while a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r') { a += 1; }
    while b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r') { b -= 1; }
    return s[a..b];
}

root struct InlineSpec {
    buf: u8[>..] = [],
    // Variables
    vname_off: i64[>..] = [],
    vname_len: i64[>..] = [],
    vlo:       i64[>..] = [],
    vhi:       i64[>..] = [],
    vinit:     i64[>..] = [],
    // Actions: guard text + assignment text
    aname_off:  i64[>..] = [],
    aname_len:  i64[>..] = [],
    aguard_off: i64[>..] = [],
    aguard_len: i64[>..] = [],
    aeff_off:   i64[>..] = [],
    aeff_len:   i64[>..] = [],
    // Invariants
    iname_off: i64[>..] = [],
    iname_len: i64[>..] = [],
    iexpr_off: i64[>..] = [],
    iexpr_len: i64[>..] = [],
}

fn put_s(sp: InlineSpec&, s: const u8[:]) -> i64, i64 {
    let off = sp.buf.len;
    sp.buf.append(s);
    return off, s.len;
}

fn find_var(sp: InlineSpec&, nm: const u8[:]) -> i64 {
    for i in 0..sp.vname_off.len {
        let o = sp.vname_off[i];
        let n = sp.vname_len[i];
        if sp.buf[o..o + n] == nm { return i; }
    }
    return -1;
}

fn trim_bounds(buf: const u8[:], lo0: i64, hi0: i64) -> i64, i64 {
    var lo = lo0;
    var hi = hi0;
    while lo < hi && (buf[lo] == ' ' || buf[lo] == '\t' || buf[lo] == '\r' || buf[lo] == '\n') { lo += 1; }
    while hi > lo && (buf[hi - 1] == ' ' || buf[hi - 1] == '\t' || buf[hi - 1] == '\r' || buf[hi - 1] == '\n') { hi -= 1; }
    return lo, hi;
}

fn find_top_op_bounds(buf: const u8[:], lo: i64, hi: i64, op: const u8[:]) -> i64 {
    var d: i64 = 0;
    var i: i64 = hi - op.len;
    while i >= lo {
        if buf[i] == ')' { d += 1; }
        else if buf[i] == '(' { d -= 1; }
        else if d == 0 && buf[i..i + op.len] == op { return i; }
        i -= 1;
    }
    return -1;
}

// Tiny integer/boolean expression evaluator over state `st[0..nv]` indexing `sp.buf[lo..hi]`.
// Returns `(value, ok)`; unknown identifiers or malformed expressions return `ok = false`.
recursive fn eval_i(sp: InlineSpec&, st: i64[:], lo0: i64, hi0: i64) -> i64, bool {
    let lo, hi = trim_bounds(sp.buf, lo0, hi0);
    if lo >= hi { return 0, false; }
    var p = find_top_op_bounds(sp.buf, lo, hi, "||");
    if p >= 0 {
        let a, oka = eval_i(sp, st, lo, p);
        let b, okb = eval_i(sp, st, p + 2, hi);
        return if a != 0 || b != 0 { 1 } else { 0 }, oka && okb;
    }
    p = find_top_op_bounds(sp.buf, lo, hi, "&&");
    if p >= 0 {
        let a, oka = eval_i(sp, st, lo, p);
        let b, okb = eval_i(sp, st, p + 2, hi);
        return if a != 0 && b != 0 { 1 } else { 0 }, oka && okb;
    }
    p = find_top_op_bounds(sp.buf, lo, hi, "==");
    if p >= 0 { let a, oka = eval_i(sp, st, lo, p); let b, okb = eval_i(sp, st, p + 2, hi); return if a == b { 1 } else { 0 }, oka && okb; }
    p = find_top_op_bounds(sp.buf, lo, hi, "!=");
    if p >= 0 { let a, oka = eval_i(sp, st, lo, p); let b, okb = eval_i(sp, st, p + 2, hi); return if a != b { 1 } else { 0 }, oka && okb; }
    p = find_top_op_bounds(sp.buf, lo, hi, "<=");
    if p >= 0 { let a, oka = eval_i(sp, st, lo, p); let b, okb = eval_i(sp, st, p + 2, hi); return if a <= b { 1 } else { 0 }, oka && okb; }
    p = find_top_op_bounds(sp.buf, lo, hi, ">=");
    if p >= 0 { let a, oka = eval_i(sp, st, lo, p); let b, okb = eval_i(sp, st, p + 2, hi); return if a >= b { 1 } else { 0 }, oka && okb; }
    p = find_top_op_bounds(sp.buf, lo, hi, "<");
    if p >= 0 { let a, oka = eval_i(sp, st, lo, p); let b, okb = eval_i(sp, st, p + 1, hi); return if a < b { 1 } else { 0 }, oka && okb; }
    p = find_top_op_bounds(sp.buf, lo, hi, ">");
    if p >= 0 { let a, oka = eval_i(sp, st, lo, p); let b, okb = eval_i(sp, st, p + 1, hi); return if a > b { 1 } else { 0 }, oka && okb; }
    p = find_top_op_bounds(sp.buf, lo, hi, "+");
    if p > lo { let a, oka = eval_i(sp, st, lo, p); let b, okb = eval_i(sp, st, p + 1, hi); return a + b, oka && okb; }
    var minus_end = hi;
    while minus_end > lo {
        p = find_top_op_bounds(sp.buf, lo, minus_end, "-");
        if p <= lo { break; }
        // Skip unary minus after another operator (e.g. `1 - -1`) and keep scanning left.
        var prev = p - 1;
        while prev >= lo && (sp.buf[prev] == ' ' || sp.buf[prev] == '\t') { prev -= 1; }
        if prev >= lo && sp.buf[prev] != '+' && sp.buf[prev] != '-' && sp.buf[prev] != '*' && sp.buf[prev] != '(' {
            let a, oka = eval_i(sp, st, lo, p); let b, okb = eval_i(sp, st, p + 1, hi);
            return a - b, oka && okb;
        }
        minus_end = p;
    }
    p = find_top_op_bounds(sp.buf, lo, hi, "*");
    if p > lo { let a, oka = eval_i(sp, st, lo, p); let b, okb = eval_i(sp, st, p + 1, hi); return a * b, oka && okb; }
    if sp.buf[lo] == '!' { let a, oka = eval_i(sp, st, lo + 1, hi); return if a == 0 { 1 } else { 0 }, oka; }
    if sp.buf[lo] == '-' { let a, oka = eval_i(sp, st, lo + 1, hi); return -a, oka; }
    if hi - lo >= 2 && sp.buf[lo] == '(' && sp.buf[hi - 1] == ')' {
        var d: i64 = 0;
        var wrap = true;
        for i in lo..hi - 1 {
            if sp.buf[i] == '(' { d += 1; }
            else if sp.buf[i] == ')' { d -= 1; if d == 0 { wrap = false; break; } }
        }
        if wrap { return eval_i(sp, st, lo + 1, hi - 1); }
    }
    let iv, ok = parse_int(sp.buf[lo..hi]);
    if ok { return iv, true; }
    let vi = find_var(sp, sp.buf[lo..hi]);
    if vi >= 0 { return st[vi], true; }
    return 0, false;
}

pure fn state_key(st: i64[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for v in st { h = hash_combine(h, hash(v)); }
    return h;
}

fn check_inline_spec(sp: InlineSpec&, file: const u8[:], line: i64) {
    let nv = sp.vname_off.len;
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
                let vnm = sp.buf[sp.vname_off[v]..sp.vname_off[v] + sp.vname_len[v]];
                var msg: u8[>..] = [];
                format(msg, "#tla variable `", vnm, "`=", cur[v], " outside declared domain ",
                       sp.vlo[v], "..", sp.vhi[v]);
                check_error(file, line, msg);
                return;
            }
        }
        // Check all invariants on cur
        for ii in 0..sp.iname_off.len {
            let iv, ok = eval_i(sp, cur, sp.iexpr_off[ii], sp.iexpr_off[ii] + sp.iexpr_len[ii]);
            if !ok {
                let inm = sp.buf[sp.iname_off[ii]..sp.iname_off[ii] + sp.iname_len[ii]];
                var msg: u8[>..] = [];
                format(msg, "#tla invariant `", inm, "` has invalid expression or unknown variable");
                check_error(file, line, msg);
                return;
            }
            if iv == 0 {
                let inm = sp.buf[sp.iname_off[ii]..sp.iname_off[ii] + sp.iname_len[ii]];
                var msg: u8[>..] = [];
                format(msg, "#tla invariant `", inm, "` violated at state (");
                for v in 0..nv {
                    if v > 0 { msg.append(", "); }
                    let vnm = sp.buf[sp.vname_off[v]..sp.vname_off[v] + sp.vname_len[v]];
                    format(msg, vnm, "=", cur[v]);
                }
                msg.push(')');
                check_error(file, line, msg);
                return;
            }
        }
        // Apply each action
        for ai in 0..sp.aname_off.len {
            if sp.aguard_len[ai] > 0 {
                let gv, gok = eval_i(sp, cur, sp.aguard_off[ai], sp.aguard_off[ai] + sp.aguard_len[ai]);
                if !gok {
                    let anm = sp.buf[sp.aname_off[ai]..sp.aname_off[ai] + sp.aname_len[ai]];
                    var msg: u8[>..] = [];
                    format(msg, "#tla action `", anm, "` guard has invalid expression or unknown variable");
                    check_error(file, line, msg);
                    return;
                }
                if gv == 0 { continue; }
            }
            for v in 0..nv { nxt[v] = cur[v]; }
            let eff_lo = sp.aeff_off[ai];
            let eff_hi = eff_lo + sp.aeff_len[ai];
            // Parse comma-separated assignments `v' = expr`
            var ep: i64 = eff_lo;
            while ep < eff_hi {
                let crel = find_byte(sp.buf[ep..eff_hi], ',');
                let ec = if crel < 0 { eff_hi } else { ep + crel };
                let erel = find_byte(sp.buf[ep..ec], '=');
                if erel > 0 {
                    let eq = ep + erel;
                    var lhs = trim_span(sp.buf[ep..eq]);
                    if lhs.len > 0 && lhs[lhs.len - 1] == '\'' { lhs = trim_span(lhs[..lhs.len - 1]); }
                    let vi = find_var(sp, lhs);
                    if vi < 0 {
                        let anm = sp.buf[sp.aname_off[ai]..sp.aname_off[ai] + sp.aname_len[ai]];
                        var msg: u8[>..] = [];
                        format(msg, "#tla action `", anm, "` assigns unknown variable `", lhs, "`");
                        check_error(file, line, msg);
                        return;
                    }
                    let ev, eok = eval_i(sp, cur, eq + 1, ec);
                    if !eok {
                        let anm = sp.buf[sp.aname_off[ai]..sp.aname_off[ai] + sp.aname_len[ai]];
                        var msg: u8[>..] = [];
                        format(msg, "#tla action `", anm, "` effect has invalid expression or unknown variable");
                        check_error(file, line, msg);
                        return;
                    }
                    nxt[vi] = ev;
                }
                ep = if ec < eff_hi { ec + 1 } else { ec };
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
        let raw = trim_span(body[pos..eol]);
        pos = if eol < body.len { eol + 1 } else { eol };
        cur_line += 1;
        if raw.len == 0 || (raw.len >= 2 && raw[0] == '/' && raw[1] == '/') { continue; }
        if raw.len >= 4 && raw[..4] == "VAR " {
            let rest = trim_span(raw[4..]);
            let col = find_byte(rest, ':');
            let dd = find_bytes(rest, "..");
            if col > 0 && dd > col {
                let vn = trim_span(rest[..col]);
                let lo, ok_lo = parse_int(trim_span(rest[col + 1..dd]));
                let hi, ok_hi = parse_int(trim_span(rest[dd + 2..]));
                if !ok_lo || !ok_hi || lo > hi {
                    var msg: u8[>..] = [];
                    format(msg, "#tla VAR `", vn, "` has invalid integer domain");
                    check_error(file, cur_line, msg);
                    continue;
                }
                let o, n = put_s(sp, vn);
                sp.vname_off.push(o); sp.vname_len.push(n);
                sp.vlo.push(lo); sp.vhi.push(hi); sp.vinit.push(lo);
            }
        } else if raw.len >= 5 && raw[..5] == "INIT " {
            let rest = trim_span(raw[5..]);
            var ep: i64 = 0;
            while ep < rest.len {
                let crel = find_byte(rest[ep..], ',');
                let ec = if crel < 0 { rest.len } else { ep + crel };
                let piece = trim_span(rest[ep..ec]);
                let eq = find_byte(piece, '=');
                if eq > 0 {
                    let vn = trim_span(piece[..eq]);
                    let val, ok_val = parse_int(trim_span(piece[eq + 1..]));
                    let vi = find_var(sp, vn);
                    if vi < 0 {
                        var msg: u8[>..] = [];
                        format(msg, "#tla INIT references unknown variable `", vn, "`");
                        check_error(file, cur_line, msg);
                    } else if !ok_val {
                        var msg: u8[>..] = [];
                        format(msg, "#tla INIT for `", vn, "` has invalid integer literal");
                        check_error(file, cur_line, msg);
                    } else {
                        sp.vinit[vi] = val;
                    }
                }
                ep = if ec < rest.len { ec + 1 } else { ec };
            }
        } else if raw.len >= 7 && raw[..7] == "ACTION " {
            let rest = trim_span(raw[7..]);
            let col = find_byte(rest, ':');
            let arr = find_bytes(rest, "->");
            if col > 0 && arr > col {
                let an = trim_span(rest[..col]);
                let gd = trim_span(rest[col + 1..arr]);
                let ef = trim_span(rest[arr + 2..]);
                let ao, al = put_s(sp, an);
                let go, gl = put_s(sp, gd);
                let eo, el = put_s(sp, ef);
                sp.aname_off.push(ao); sp.aname_len.push(al);
                sp.aguard_off.push(go); sp.aguard_len.push(gl);
                sp.aeff_off.push(eo); sp.aeff_len.push(el);
            }
        } else if raw.len >= 10 && raw[..10] == "INVARIANT " {
            let rest = trim_span(raw[10..]);
            let col = find_byte(rest, ':');
            if col > 0 {
                let inm = trim_span(rest[..col]);
                let ex = trim_span(rest[col + 1..]);
                let io, il = put_s(sp, inm);
                let eo, el = put_s(sp, ex);
                sp.iname_off.push(io); sp.iname_len.push(il);
                sp.iexpr_off.push(eo); sp.iexpr_len.push(el);
            }
        } else if raw.len >= 8 && raw[..8] == "REFINES " {
            // REFINES fn_name: requires <req> ensures <ens>
            let rest = trim_span(raw[8..]);
            let col = find_byte(rest, ':');
            if col > 0 {
                let fnm = trim_span(rest[..col]);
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
                    var msg: u8[>..] = [];
                    format(msg, "#tla REFINES target function `", fnm, "` not found");
                    check_error(file, cur_line, msg);
                    continue;
                }
                let clauses = trim_span(rest[col + 1..]);
                let req_i = find_bytes(clauses, "requires ");
                let ens_i = find_bytes(clauses, "ensures ");
                if req_i >= 0 {
                    let req_end = if ens_i > req_i { ens_i } else { clauses.len };
                    let req = trim_span(clauses[req_i + 9..req_end]);
                    if req.len > 0 { ct_add_requires(fnm, req); }
                }
                if ens_i >= 0 {
                    let ens_end = if req_i > ens_i { req_i } else { clauses.len };
                    let ens = trim_span(clauses[ens_i + 8..ens_end]);
                    if ens.len > 0 { ct_add_ensures(fnm, ens); }
                }
            }
        }
    }
    check_inline_spec(sp, file, line);
}
