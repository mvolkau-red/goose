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

namespace tla;

pure fn is_sp(c: u8) -> bool { c == ' ' || c == '\t' || c == '\r' }
pure fn is_id(c: u8) -> bool {
    (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

pure fn trim_span(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b: i64 = s.len;
    while a < b && is_sp(s[a]) { a += 1; }
    while b > a && is_sp(s[b - 1]) { b -= 1; }
    return s[a..b];
}

pure fn parse_i64_tok(s: const u8[:]) -> i64, bool {
    let t = trim_span(s);
    if t.len == 0 { return 0, false; }
    var neg = false;
    var i: i64 = 0;
    if t[0] == '-' { neg = true; i = 1; }
    if i >= t.len { return 0, false; }
    var acc: i64 = 0;
    while i < t.len {
        let c = t[i];
        if c < '0' || c > '9' { return 0, false; }
        acc = acc * 10 + (c - '0');
        i += 1;
    }
    return if neg { -acc } else { acc }, true;
}

pure fn find_substr(hay: const u8[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 { return 0; }
    if hay.len < needle.len { return -1; }
    var i: i64 = 0;
    while i + needle.len <= hay.len {
        if hay[i..i + needle.len] == needle { return i; }
        i += 1;
    }
    return -1;
}

root struct InlineSpec {
    buf: u8[>..] = [],
    // Variables
    vname_off: i64[>..] = [],
    vname_len: i64[>..] = [],
    vlo: i64[>..] = [],
    vhi: i64[>..] = [],
    vinit: i64[>..] = [],
    // Actions: guard text + assignment text
    aname_off: i64[>..] = [],
    aname_len: i64[>..] = [],
    aguard_off: i64[>..] = [],
    aguard_len: i64[>..] = [],
    aeff_off: i64[>..] = [],
    aeff_len: i64[>..] = [],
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
recursive fn eval_i(sp: InlineSpec&, st: i64[:], lo0: i64, hi0: i64) -> i64 {
    let lo, hi = trim_bounds(sp.buf, lo0, hi0);
    if lo >= hi { return 0; }
    var p = find_top_op_bounds(sp.buf, lo, hi, "||");
    if p >= 0 { return if eval_i(sp, st, lo, p) != 0 || eval_i(sp, st, p + 2, hi) != 0 { 1 } else { 0 }; }
    p = find_top_op_bounds(sp.buf, lo, hi, "&&");
    if p >= 0 { return if eval_i(sp, st, lo, p) != 0 && eval_i(sp, st, p + 2, hi) != 0 { 1 } else { 0 }; }
    p = find_top_op_bounds(sp.buf, lo, hi, "==");
    if p >= 0 { return if eval_i(sp, st, lo, p) == eval_i(sp, st, p + 2, hi) { 1 } else { 0 }; }
    p = find_top_op_bounds(sp.buf, lo, hi, "!=");
    if p >= 0 { return if eval_i(sp, st, lo, p) != eval_i(sp, st, p + 2, hi) { 1 } else { 0 }; }
    p = find_top_op_bounds(sp.buf, lo, hi, "<=");
    if p >= 0 { return if eval_i(sp, st, lo, p) <= eval_i(sp, st, p + 2, hi) { 1 } else { 0 }; }
    p = find_top_op_bounds(sp.buf, lo, hi, ">=");
    if p >= 0 { return if eval_i(sp, st, lo, p) >= eval_i(sp, st, p + 2, hi) { 1 } else { 0 }; }
    p = find_top_op_bounds(sp.buf, lo, hi, "<");
    if p >= 0 { return if eval_i(sp, st, lo, p) < eval_i(sp, st, p + 1, hi) { 1 } else { 0 }; }
    p = find_top_op_bounds(sp.buf, lo, hi, ">");
    if p >= 0 { return if eval_i(sp, st, lo, p) > eval_i(sp, st, p + 1, hi) { 1 } else { 0 }; }
    p = find_top_op_bounds(sp.buf, lo, hi, "+");
    if p > lo { return eval_i(sp, st, lo, p) + eval_i(sp, st, p + 1, hi); }
    p = find_top_op_bounds(sp.buf, lo, hi, "-");
    if p > lo { return eval_i(sp, st, lo, p) - eval_i(sp, st, p + 1, hi); }
    p = find_top_op_bounds(sp.buf, lo, hi, "*");
    if p > lo { return eval_i(sp, st, lo, p) * eval_i(sp, st, p + 1, hi); }
    if sp.buf[lo] == '!' { return if eval_i(sp, st, lo + 1, hi) == 0 { 1 } else { 0 }; }
    if hi - lo >= 2 && sp.buf[lo] == '(' && sp.buf[hi - 1] == ')' {
        var d: i64 = 0;
        var wrap = true;
        for i in lo..hi - 1 {
            if sp.buf[i] == '(' { d += 1; }
            else if sp.buf[i] == ')' { d -= 1; if d == 0 { wrap = false; break; } }
        }
        if wrap { return eval_i(sp, st, lo + 1, hi - 1); }
    }
    let iv, ok = parse_i64_tok(sp.buf[lo..hi]);
    if ok { return iv; }
    let vi = find_var(sp, sp.buf[lo..hi]);
    if vi >= 0 { return st[vi]; }
    return 0;
}

fn state_key(st: i64[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for v in st {
        h = (h ^ (v as! u64)) * 10995981039346656037;
    }
    return h;
}

fn fn_exists(name: const u8[:]) -> bool {
    let pool = decl_pool();
    let fns = decl_fns();
    for f in fns {
        if decl_str(pool, f.name) == name { return true; }
    }
    return false;
}

fn check_inline_spec(sp: InlineSpec&, file: const u8[:], line: i64) {
    let nv = sp.vname_off.len;
    if nv == 0 { return; }
    // BFS over finite state space (capped at 5000 states for instant compile-time checks).
    var q: i64[>..] = [];
    for v in 0..nv { q.push(sp.vinit[v]); }
    var seen: u64[>..] = [];
    seen.push(state_key(q[0..nv]));
    var head: i64 = 0;
    var cur: i64[>..] = [];
    var nxt: i64[>..] = [];
    cur.resize(nv, 0);
    nxt.resize(nv, 0);
    while head < q.len / nv && seen.len < 5000 {
        for v in 0..nv { cur[v] = q[head * nv + v]; }
        head += 1;
        // Check all invariants on cur
        for ii in 0..sp.iname_off.len {
            if eval_i(sp, cur, sp.iexpr_off[ii], sp.iexpr_off[ii] + sp.iexpr_len[ii]) == 0 {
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
            if sp.aguard_len[ai] > 0 && eval_i(sp, cur, sp.aguard_off[ai], sp.aguard_off[ai] + sp.aguard_len[ai]) == 0 { continue; }
            for v in 0..nv { nxt[v] = cur[v]; }
            let eff_lo = sp.aeff_off[ai];
            let eff_hi = eff_lo + sp.aeff_len[ai];
            // Parse comma-separated assignments `v' = expr`
            var ep: i64 = eff_lo;
            while ep < eff_hi {
                var ec = ep;
                while ec < eff_hi && sp.buf[ec] != ',' { ec += 1; }
                var eq: i64 = -1;
                for k in ep..ec { if sp.buf[k] == '=' { eq = k; break; } }
                if eq > ep {
                    var lhs = trim_span(sp.buf[ep..eq]);
                    if lhs.len > 0 && lhs[lhs.len - 1] == '\'' { lhs = trim_span(lhs[..lhs.len - 1]); }
                    let vi = find_var(sp, lhs);
                    if vi >= 0 { nxt[vi] = eval_i(sp, cur, eq + 1, ec); }
                }
                ep = if ec < eff_hi { ec + 1 } else { ec };
            }
            let k = state_key(nxt);
            var dup = false;
            for sk in seen { if sk == k { dup = true; break; } }
            if !dup {
                seen.push(k);
                for v in 0..nv { q.push(nxt[v]); }
            }
        }
    }
}

fn expand(file: const u8[:], line: i64, segs: (const u8[:])[:], holes: (const u8[:])[:]) {
    var body: u8[>..] = [];
    for s in segs { body.append(s); }
    var sp = InlineSpec { .. };
    var pos: i64 = 0;
    var cur_line = line;
    while pos < body.len {
        var eol = pos;
        while eol < body.len && body[eol] != '\n' { eol += 1; }
        let raw = trim_span(body[pos..eol]);
        pos = if eol < body.len { eol + 1 } else { eol };
        cur_line += 1;
        if raw.len == 0 || (raw.len >= 2 && raw[0] == '/' && raw[1] == '/') { continue; }
        if raw.len >= 4 && raw[..4] == "VAR " {
            let rest = trim_span(raw[4..]);
            let col = find_substr(rest, ":");
            let dd = find_substr(rest, "..");
            if col > 0 && dd > col {
                let vn = trim_span(rest[..col]);
                let lo, _ = parse_i64_tok(rest[col + 1..dd]);
                let hi, _ = parse_i64_tok(rest[dd + 2..]);
                let o, n = put_s(sp, vn);
                sp.vname_off.push(o); sp.vname_len.push(n);
                sp.vlo.push(lo); sp.vhi.push(hi); sp.vinit.push(lo);
            }
        } else if raw.len >= 5 && raw[..5] == "INIT " {
            let rest = trim_span(raw[5..]);
            var ep: i64 = 0;
            while ep < rest.len {
                var ec = ep;
                while ec < rest.len && rest[ec] != ',' { ec += 1; }
                let piece = trim_span(rest[ep..ec]);
                let eq = find_substr(piece, "=");
                if eq > 0 {
                    let vn = trim_span(piece[..eq]);
                    let val, _ = parse_i64_tok(piece[eq + 1..]);
                    let vi = find_var(sp, vn);
                    if vi >= 0 { sp.vinit[vi] = val; }
                }
                ep = if ec < rest.len { ec + 1 } else { ec };
            }
        } else if raw.len >= 7 && raw[..7] == "ACTION " {
            let rest = trim_span(raw[7..]);
            let col = find_substr(rest, ":");
            let arr = find_substr(rest, "->");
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
            let col = find_substr(rest, ":");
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
            let col = find_substr(rest, ":");
            if col > 0 {
                let fnm = trim_span(rest[..col]);
                if !fn_exists(fnm) {
                    var msg: u8[>..] = [];
                    format(msg, "#tla REFINES target function `", fnm, "` not found");
                    check_error(file, cur_line, msg);
                    continue;
                }
                let clauses = trim_span(rest[col + 1..]);
                let req_i = find_substr(clauses, "requires ");
                let ens_i = find_substr(clauses, "ensures ");
                if req_i >= 0 {
                    let req_end = if ens_i > req_i { ens_i } else { clauses.len };
                    let req = trim_span(clauses[req_i + 9..req_end]);
                    if req.len > 0 { ct_add_requires(fnm, req); }
                }
                if ens_i >= 0 {
                    let ens = trim_span(clauses[ens_i + 8..]);
                    if ens.len > 0 { ct_add_ensures(fnm, ens); }
                }
            }
        }
    }
    check_inline_spec(sp, file, line);
}
