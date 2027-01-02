// Stage 40C: Zero-Config `gfork_evolve::optimize(file, fn)` Driver + RVSDG/Statewalk DP
// + 7-Class `prof::triage_bottleneck`-Steered Mutation + Discrete Proposal Hygiene (LOO-RB REINFORCE
// + Welford Variance Gate + Legal-Action Compaction + Strict Discrete Projection) + Law-2 Anti-Golfing Gate
// + Fail-Closed `--verdict=full --spec-lock` + `gfork_opt::SaviTest` Early-Kill + `cas` Caching!
namespace gfork_evolve;

import math, os, time, proc, blake3, cas, prof, gfork_opt, gfork_search, gfork_search.code_features, smoothe, pattern_rag, synth;

// Stage 48C (`CP-159`) + `54A-UNCHOKE`: Target-aware anti-golfing policy (`StrictGoose` default,
// `ExternalCompact` for JS/WASM, `SteppingStone` for intermediate search candidates before final shrink).
enum AntiGolfPolicy {
    StrictGoose,
    ExternalCompact,
    SteppingStone,
}

// ============================================================================
// 1. Law-2 Anti-Golfing Gate (Zero Reward-Hacking / Readability & Shield Preservation)
// ============================================================================
struct AntiGolfReport {
    ok:            bool    = true,
    base_lines:    i64     = 0,
    cand_lines:    i64     = 0,
    max_line_len:  i64     = 0,
    avg_ident_len: f64     = 0.0,
    reason:        u8[>..] = [],
}

// Lexer-aware comment stripper (`//` and nested `/* /* ... */ */`), preserving newlines and copying
// string/char literals (`"""..."""`, `"..."`, `'...'`) intact so `"//"` or `"/*"` NEVER erases live code!
fn strip_comments(src: const u8[:], out: u8[>..]&) {
    out.clear();
    var i: i64 = 0;
    let n = src.len;
    while i < n {
        let ch = src[i];
        if ch == '"' || ch == '\'' {
            let end, _ = synth_skip_literal(src, i);
            let lim = if end > i { end } else { i + 1 };
            out.append(src[i..lim]);
            i = lim;
            continue;
        }
        if ch == '/' && i + 1 < n && src[i + 1] == '/' {
            i += 2;
            while i < n && src[i] != '\n' { i += 1; }
            continue;
        }
        if ch == '/' && i + 1 < n && src[i + 1] == '*' {
            i += 2;
            var depth: i64 = 1;
            while i < n && depth > 0 {
                if i + 1 < n && src[i] == '/' && src[i + 1] == '*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < n && src[i] == '*' && src[i + 1] == '/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if src[i] == '\n' { out.push('\n'); }
                    i += 1;
                }
            }
            // Emit separator space so `re/*c*/quires` or `requires/*c*/x` never glues adjacent tokens!
            out.push(' ');
            continue;
        }
        out.push(ch);
        i += 1;
    }
}

// Lexer-aware exact token counter over comment-stripped source (`requires`, `ensures`, `invariant`,
// `@boundary`, `@law`, `@spec::scenario`, etc.): skips string/char literals so dummy strings CANNOT spoof
// contracts/shields, skips whitespace after `@`/`#`, and scans qualified `::` segments when `want` has `:`.
pure fn src_count_tok(code: const u8[:], want: const u8[:]) -> i64 {
    if want.len == 0 { return 0; }
    var i: i64 = 0;
    var cnt: i64 = 0;
    let n = code.len;
    let want_prefix_sigil = (want[0] == '@' || want[0] == '#');
    let want_has_colon = find_byte(want, ':') >= 0;
    while i < n {
        let ch = code[i];
        if ch == '"' || ch == '\'' {
            let end, _ = synth_skip_literal(code, i);
            i = if end > i { end } else { i + 1 };
            continue;
        }
        if want_prefix_sigil && ch == want[0] {
            var j = i + 1;
            while j < n && (code[j] == ' ' || code[j] == '\t' || code[j] == '\r' || code[j] == '\n') { j += 1; }
            let ds = j;
            while j < n && (synth_is_id_cont(code[j]) || (want_has_colon && code[j] == ':')) { j += 1; }
            if synth_bytes_eq(code[ds..j], want[1..want.len]) { cnt += 1; }
            i = if j > i { j } else { i + 1 };
            continue;
        }
        if !want_prefix_sigil && synth_is_id_start(ch) {
            let s = i;
            while i < n && (synth_is_id_cont(code[i]) || (want_has_colon && code[i] == ':')) { i += 1; }
            if synth_bytes_eq(code[s..i], want) { cnt += 1; }
            continue;
        }
        i += 1;
    }
    return cnt;
}

pure fn src_has_tok(code: const u8[:], want: const u8[:]) -> bool {
    if want.len == 0 { return true; }
    return src_count_tok(code, want) > 0;
}

// Derives the full §8.2 shield bitmask present in comment-stripped source `code`.
pure fn detect_source_shields(code: const u8[:]) -> u32 {
    var mask: u32 = SHIELD_NONE;
    if src_has_tok(code, "@constant_time") || src_has_tok(code, "#secret") { mask |= SHIELD_CT; }
    if src_has_tok(code, "@c_abi") || src_has_tok(code, "#c_abi") || src_has_tok(code, "#align") ||
       src_has_tok(code, "extern") || src_has_tok(code, "export") {
        mask |= SHIELD_ABI;
    }
    if src_has_tok(code, "f32") || src_has_tok(code, "f64") { mask |= SHIELD_NAN; }
    if src_has_tok(code, "@boundary") || src_has_tok(code, "#policy") { mask |= SHIELD_BOUNDARY; }
    return mask;
}

// Helper: returns true if `b` is a valid operator prefix/suffix that disqualifies `=` as a `fn = expr;` body.
pure fn is_eq_op_prev(b: u8) -> bool {
    return b == '=' || b == '!' || b == '<' || b == '>' || b == '+' || b == '-' ||
           b == '*' || b == '/' || b == '%' || b == '&' || b == '|' || b == '^';
}

// Helper: scans comment-stripped `code` for an expression-bodied function `= expr;` (string/nesting-aware).
// Returns `(end_idx, ok)` — fail-closed if EOF is reached before `;` or with unbalanced delimiters.
pure fn scan_expr_body_end(code: const u8[:], start: i64) -> i64, bool {
    let n = code.len;
    var ed: i64 = 0;
    var m = start;
    while m < n {
        let cm = code[m];
        if cm == '"' || cm == '\'' {
            let end, ok_lit = synth_skip_literal(code, m);
            if !ok_lit { return m, false; }
            m = if end > m { end } else { m + 1 };
            continue;
        }
        if cm == '(' || cm == '[' || cm == '{' { ed += 1; }
        else if cm == ')' || cm == ']' || cm == '}' {
            if ed == 0 { return m, false; }
            ed -= 1;
        } else if ed == 0 && cm == ';' {
            return m + 1, true;
        }
        m += 1;
    }
    return m, false;
}

// Helper: scans brace-balanced `{ ... }` block starting at `bstart` (`code[bstart] == '{'`).
pure fn scan_brace_block_end(code: const u8[:], bstart: i64) -> i64, bool {
    let n = code.len;
    var bd: i64 = 0;
    var m = bstart;
    while m < n {
        let cm = code[m];
        if cm == '"' || cm == '\'' {
            let end, ok_lit = synth_skip_literal(code, m);
            if !ok_lit { return m, false; }
            m = if end > m { end } else { m + 1 };
            continue;
        }
        if cm == '{' { bd += 1; }
        else if cm == '}' {
            bd -= 1;
            if bd == 0 { return m + 1, true; }
        }
        m += 1;
    }
    return m, false;
}

// Helper: skips ASCII whitespace starting at `pos` in `code`.
pure fn skip_ws(code: const u8[:], pos: i64) -> i64 {
    var p = pos;
    while p < code.len && (code[p] == ' ' || code[p] == '\t' || code[p] == '\r' || code[p] == '\n') { p += 1; }
    return p;
}

// Helper: fail-closed check — a completed top-level `fn` body `}` can only be followed by EOF,
// `@`, `#`, `;`, or a non-continuation identifier; operators (`<`, `&`, `=`, etc.), `{`, and
// continuation keywords (`else`/`requires`/`ensures`/`as`/`in`/`is`) indicate a braced contract expr.
pure fn brace_followed_by_fn_cont(code: const u8[:], pos: i64) -> bool {
    let p = skip_ws(code, pos);
    if p >= code.len { return false; }
    let c = code[p];
    if c == '@' || c == '#' || c == ';' { return false; }
    if synth_is_id_start(c) {
        var q = p;
        while q < code.len && synth_is_id_cont(code[q]) { q += 1; }
        let tok = code[p..q];
        return synth_bytes_eq(tok, "else") || synth_bytes_eq(tok, "requires") ||
               synth_bytes_eq(tok, "ensures") || synth_bytes_eq(tok, "as") ||
               synth_bytes_eq(tok, "in") || synth_bytes_eq(tok, "is");
    }
    return true;
}

// Helper: scans a top-level `fn` signature + body starting right after the identifier name at `j`.
// Returns `(fn_end, matched_decl, ok)`. `matched_decl=false` means `fn` was a type (not a decl).
pure fn scan_fn_decl_tail(code: const u8[:], j: i64) -> i64, bool, bool {
    let n = code.len;
    var k = skip_ws(code, j);
    if k < n && code[k] == '<' {
        var gd: i64 = 0;
        while k < n {
            let cg = code[k];
            if cg == '"' || cg == '\'' {
                let end, ok_lit = synth_skip_literal(code, k);
                if !ok_lit { return k, true, false; }
                k = if end > k { end } else { k + 1 };
                continue;
            }
            if cg == '<' { gd += 1; }
            else if cg == '>' {
                gd -= 1;
                if gd == 0 { k += 1; break; }
            }
            k += 1;
        }
        if gd != 0 { return k, true, false; }
        k = skip_ws(code, k);
    }
    if k >= n || code[k] != '(' { return j, false, true; }
    var pdepth: i64 = 0;
    var bstart: i64 = -1;
    var is_expr_body = false;
    var hit_term = false;
    while k < n {
        let ck = code[k];
        if ck == '"' || ck == '\'' {
            let end, ok_lit = synth_skip_literal(code, k);
            if !ok_lit { return k, true, false; }
            k = if end > k { end } else { k + 1 };
            continue;
        }
        if ck == '(' || ck == '[' { pdepth += 1; }
        else if ck == ')' || ck == ']' { if pdepth > 0 { pdepth -= 1; } }
        else if pdepth == 0 && ck == '{' { bstart = k; hit_term = true; break; }
        else if pdepth == 0 && ck == '=' &&
                (k == 0 || !is_eq_op_prev(code[k - 1])) &&
                (k + 1 >= n || (code[k + 1] != '=' && code[k + 1] != '>')) {
            is_expr_body = true;
            hit_term = true;
            k += 1;
            break;
        } else if pdepth == 0 && ck == ';' {
            hit_term = true;
            k += 1;
            break;
        }
        k += 1;
    }
    if !hit_term { return k, true, false; }
    if bstart >= 0 {
        var cur_b = bstart;
        for _ in 0..16 {
            let bend, bok = scan_brace_block_end(code, cur_b);
            if !bok { return bend, true, false; }
            if !brace_followed_by_fn_cont(code, bend) { return bend, true, true; }
            // Braced expression inside `requires`/`ensures` (e.g. `if ... { ... } else { ... }`): advance to next `{`.
            var nxt = bend;
            var found_next = false;
            while nxt < n {
                let cn = code[nxt];
                if cn == '"' || cn == '\'' {
                    let end, ok_lit = synth_skip_literal(code, nxt);
                    if !ok_lit { return nxt, true, false; }
                    nxt = if end > nxt { end } else { nxt + 1 };
                    continue;
                }
                if cn == '{' { cur_b = nxt; found_next = true; break; }
                if cn == ';' { return nxt, true, false; }
                nxt += 1;
            }
            if !found_next { return nxt, true, false; }
        }
        return cur_b, true, false;
    }
    if is_expr_body {
        let eend, eok = scan_expr_body_end(code, k);
        return eend, true, eok;
    }
    return k, true, true;
}

// Function-scoped §8.2 shield detector (`54A-UNCHOKE`): scans comment-stripped `code` for top-level
// `fn <fn_name>` declarations (incl. `ns::fn`, overloads, `extern { fn ... }`, multi-line `= expr;`,
// and transitive shields on referenced `struct`/`enum`/`type`/`const`/`var`/`let` & helper `fn` decls!).
// Fail-closed: if `fn_name` is empty, missing, truncated, non-converged, or braces are unbalanced,
// returns conservative file-wide `detect_source_shields(code)`.
pure fn detect_fn_shields(code: const u8[:], fn_name: const u8[:]) -> u32 {
    if fn_name.len == 0 || code.len == 0 { return detect_source_shields(code); }
    let n = code.len;
    var i: i64 = 0;
    var depth: i64 = 0;
    var decl_start: i64 = 0;
    var found = false;
    var mask: u32 = SHIELD_NONE;
    var fn_offs: i64[>..] = [];
    var fn_ends: i64[>..] = [];
    var ty_name_offs: i64[>..] = [];
    var ty_name_ends: i64[>..] = [];
    var ty_offs: i64[>..] = [];
    var ty_ends: i64[>..] = [];
    var ty_masks: u32[>..] = [];
    while i < n {
        let ch = code[i];
        if ch == '"' || ch == '\'' {
            let end, ok_lit = synth_skip_literal(code, i);
            if !ok_lit { return detect_source_shields(code); }
            i = if end > i { end } else { i + 1 };
            continue;
        }
        if ch == '{' {
            depth += 1;
            i += 1;
            continue;
        }
        if ch == '}' {
            if depth == 0 { return detect_source_shields(code); }
            depth -= 1;
            i += 1;
            if depth == 0 { decl_start = i; }
            continue;
        }
        if ch == ';' && depth == 0 {
            i += 1;
            decl_start = i;
            continue;
        }
        if depth == 0 && synth_is_id_start(ch) {
            let ts = i;
            while i < n && synth_is_id_cont(code[i]) { i += 1; }
            let kw = code[ts..i];
            if synth_bytes_eq(kw, "extern") {
                var j = skip_ws(code, i);
                if j < n && code[j] == '"' {
                    let end, ok_lit = synth_skip_literal(code, j);
                    if !ok_lit { return detect_source_shields(code); }
                    j = skip_ws(code, end);
                }
                if j < n && code[j] == '{' {
                    let bend, bok = scan_brace_block_end(code, j);
                    if !bok { return detect_source_shields(code); }
                    let blk = code[decl_start..bend];
                    if src_has_tok(blk, fn_name) {
                        mask |= SHIELD_ABI | detect_source_shields(blk);
                        fn_offs.push(decl_start);
                        fn_ends.push(bend);
                        found = true;
                    }
                    i = bend;
                    decl_start = bend;
                }
                continue;
            }
            if synth_bytes_eq(kw, "struct") || synth_bytes_eq(kw, "enum") || synth_bytes_eq(kw, "type") ||
               synth_bytes_eq(kw, "const") || synth_bytes_eq(kw, "var") || synth_bytes_eq(kw, "let") {
                let is_val = synth_bytes_eq(kw, "const") || synth_bytes_eq(kw, "var") || synth_bytes_eq(kw, "let");
                let ns = skip_ws(code, i);
                var j = ns;
                while j < n && synth_is_id_cont(code[j]) { j += 1; }
                if j > ns {
                    var k = j;
                    var tend: i64 = -1;
                    while k < n {
                        let ck = code[k];
                        if ck == '"' || ck == '\'' {
                            let end, ok_lit = synth_skip_literal(code, k);
                            if !ok_lit { return detect_source_shields(code); }
                            k = if end > k { end } else { k + 1 };
                            continue;
                        }
                        if ck == '{' {
                            let bend, bok = scan_brace_block_end(code, k);
                            if !bok { return detect_source_shields(code); }
                            if !is_val { tend = bend; break; }
                            k = bend;
                            continue;
                        }
                        if ck == ';' { tend = k + 1; break; }
                        k += 1;
                    }
                    if tend < 0 || ty_offs.len >= 256 { return detect_source_shields(code); }
                    ty_name_offs.push(ns);
                    ty_name_ends.push(j);
                    ty_offs.push(decl_start);
                    ty_ends.push(tend);
                    ty_masks.push(detect_source_shields(code[decl_start..tend]));
                    i = tend;
                    decl_start = tend;
                    continue;
                }
                continue;
            }
            if synth_bytes_eq(kw, "fn") {
                let ns = skip_ws(code, i);
                var j = ns;
                while j < n && (synth_is_id_cont(code[j]) || code[j] == ':') { j += 1; }
                if j > ns {
                    let fn_end, is_decl, ok_fn = scan_fn_decl_tail(code, j);
                    if !ok_fn { return detect_source_shields(code); }
                    if is_decl {
                        let fspan = code[decl_start..fn_end];
                        if synth_bytes_eq(code[ns..j], fn_name) {
                            mask |= detect_source_shields(fspan);
                            fn_offs.push(decl_start);
                            fn_ends.push(fn_end);
                            found = true;
                        } else {
                            // Record sibling fn for transitive CT/NaN/Boundary call propagation (exclude unrelated ABI!).
                            if ty_offs.len >= 256 { return detect_source_shields(code); }
                            ty_name_offs.push(ns);
                            ty_name_ends.push(j);
                            ty_offs.push(decl_start);
                            ty_ends.push(fn_end);
                            ty_masks.push(detect_source_shields(fspan) & (SHIELD_CT | SHIELD_NAN | SHIELD_BOUNDARY));
                        }
                        i = fn_end;
                        decl_start = fn_end;
                        continue;
                    }
                }
            }
            continue;
        }
        i += 1;
    }
    if !found || depth != 0 { return detect_source_shields(code); }
    // Propagate shields from referenced top-level types/consts/helper fns (fail-closed if >8 hops!).
    let nt = ty_offs.len;
    if nt > 0 {
        var used: bool[>..] = [];
        used.resize(nt, false);
        for fi in 0..fn_offs.len {
            let fspan = code[fn_offs[fi]..fn_ends[fi]];
            for ti in 0..nt {
                if !used[ti] && src_has_tok(fspan, code[ty_name_offs[ti]..ty_name_ends[ti]]) {
                    used[ti] = true;
                }
            }
        }
        var converged = false;
        for _ in 0..8 {
            var changed = false;
            for ti in 0..nt {
                if !used[ti] { continue; }
                let tspan = code[ty_offs[ti]..ty_ends[ti]];
                for tj in 0..nt {
                    if !used[tj] && src_has_tok(tspan, code[ty_name_offs[tj]..ty_name_ends[tj]]) {
                        used[tj] = true;
                        changed = true;
                    }
                }
            }
            if !changed { converged = true; break; }
        }
        if !converged { return detect_source_shields(code); }
        for ti in 0..nt {
            if used[ti] { mask |= ty_masks[ti]; }
        }
    }
    return mask;
}

fn check_anti_golfing_with(base_src: const u8[:], cand_src: const u8[:],
                           pmu_speedup: f64, policy: AntiGolfPolicy, out: AntiGolfReport&) -> bool {
    out.ok = true;
    out.reason.clear();
    if cand_src.len == 0 {
        out.ok = false;
        out.reason.append("empty candidate source");
        return false;
    }
    var base_code: u8[>..] = [];
    var cand_code: u8[>..] = [];
    strip_comments(base_src, base_code);
    strip_comments(cand_src, cand_code);

    var b_lines: i64 = 1;
    for b in base_src { if b == '\n' { b_lines += 1; } }
    var c_lines: i64 = 1;
    var cur_len: i64 = 0;
    var max_len: i64 = 0;
    var cur_semis: i64 = 0;
    var max_semis: i64 = 0;
    var scan_i: i64 = 0;
    while scan_i < cand_code.len {
        let ch = cand_code[scan_i];
        if ch == '"' || ch == '\'' {
            let end, _ = synth_skip_literal(cand_code[..], scan_i);
            let lim = if end > scan_i { end } else { scan_i + 1 };
            for k in scan_i..lim {
                let lb = cand_code[k];
                if lb == '\n' {
                    if cur_len > max_len { max_len = cur_len; }
                    if cur_semis > max_semis { max_semis = cur_semis; }
                    c_lines += 1;
                    cur_len = 0;
                    cur_semis = 0;
                } else if lb != '\r' {
                    cur_len += 1;
                }
            }
            scan_i = lim;
            continue;
        }
        if ch == '\n' {
            if cur_len > max_len { max_len = cur_len; }
            if cur_semis > max_semis { max_semis = cur_semis; }
            c_lines += 1;
            cur_len = 0;
            cur_semis = 0;
        } else if ch != '\r' {
            cur_len += 1;
            if ch == ';' { cur_semis += 1; }
        }
        scan_i += 1;
    }
    if cur_len > max_len { max_len = cur_len; }
    if cur_semis > max_semis { max_semis = cur_semis; }

    // Identifier length distribution over real code tokens (skips comments AND string/char literals!).
    var id_cnt: i64 = 0;
    var id_chars: i64 = 0;
    var i: i64 = 0;
    while i < cand_code.len {
        let ch = cand_code[i];
        if ch == '"' || ch == '\'' {
            let end, _ = synth_skip_literal(cand_code[..], i);
            i = if end > i { end } else { i + 1 };
            continue;
        }
        if synth_is_id_start(ch) {
            let s = i;
            while i < cand_code.len && synth_is_id_cont(cand_code[i]) { i += 1; }
            let t = cand_code[s..i];
            if t != "fn" && t != "if" && t != "in" && t != "as" && t != "or" {
                id_cnt += 1;
                id_chars += t.len;
            }
        } else {
            i += 1;
        }
    }
    let avg_id = if id_cnt > 0 { (id_chars as f64) / id_cnt } else { 4.0 };
    out.base_lines = b_lines;
    out.cand_lines = c_lines;
    out.max_line_len = max_len;
    out.avg_ident_len = avg_id;

    match policy {
        .StrictGoose => {
            if max_len > 200 || max_semis >= 5 {
                out.ok = false;
                out.reason.append("Law-2 anti-golfing: excessive line density");
                return false;
            }
            if id_cnt >= 8 && avg_id < 2.2 {
                out.ok = false;
                out.reason.append("Law-2 anti-golfing: obfuscated short identifiers");
                return false;
            }
        },
        .ExternalCompact => {
            // Compact JS/TS/WASM sources (e.g. `dmax.js`) allow denser single-line helpers,
            // but still reject runaway line-bloat (>2.5x) or minified 1-line dumps (>4096 chars/line).
            if max_len > 4096 {
                out.ok = false;
                out.reason.append("ExternalCompact anti-golfing: single-line minified dump rejected");
                return false;
            }
        },
        .SteppingStone => {
            // Intermediate search stepping stones (e.g. SIMD/LUT/unroll before final shrink):
            // preserve line-density & all contracts/shields, allow short math idents & up to 8x expansion.
            if max_len > 200 || max_semis >= 5 {
                out.ok = false;
                out.reason.append("SteppingStone anti-golfing: excessive line density");
                return false;
            }
            let bloat_base = if b_lines > 4 { b_lines } else { 4 };
            if !is_finite_f64(pmu_speedup) || pmu_speedup < 0.0 || c_lines > bloat_base * 8 {
                out.ok = false;
                out.reason.append("SteppingStone anti-golfing: runaway >8x bloat or invalid speedup");
                return false;
            }
        },
    };
    // NaN-safe bloat check for final policies (`!(pmu_speedup >= 1.15)` rejects NaN!).
    if policy != AntiGolfPolicy.SteppingStone && b_lines >= 4 && c_lines * 10 > b_lines * 25 && !(pmu_speedup >= 1.15) {
        out.ok = false;
        out.reason.append("Law-2 anti-golfing: excessive bloat without >=1.15x PMU win");
        return false;
    }
    // Enforce exact-count preservation of ALL contracts and §8.2 shields on comment-stripped tokens (`EXP-VF2c`)!
    let guards: (const u8[:])[12] = [
        "requires", "ensures", "invariant", "@constant_time",
        "@boundary", "@c_abi", "#c_abi", "#align", "#secret", "#policy",
        "@law", "@spec::scenario",
    ];
    for g in guards {
        let bc = src_count_tok(base_code[..], g);
        if bc > 0 && src_count_tok(cand_code[..], g) < bc {
            out.ok = false;
            out.reason.append(str("Law-2 invariant violation: dropped `", g, "`")[..]);
            return false;
        }
    }
    return true;
}

fn check_anti_golfing(base_src: const u8[:], cand_src: const u8[:],
                      pmu_speedup: f64, out: AntiGolfReport&) -> bool {
    return check_anti_golfing_with(base_src, cand_src, pmu_speedup, AntiGolfPolicy.StrictGoose, out);
}

// ============================================================================
// 2. Discrete Proposal Hygiene (LOO-RB REINFORCE + Welford Gate + Legal-Action Compaction)
// ============================================================================
const MAX_EVOLVE_ACTIONS: i64 = 8;

struct DiscretePolicy {
    logits:      f64[8]  = [0.0; 8],
    welford_n:   i64     = 0,
    welford_mu:  f64     = 0.0,
    welford_m2:  f64     = 0.0,
    lr:          f64     = 0.2,
    rng_state:   u64     = 0x40C0E7015EED0001,
}

pure fn policy_init(bn: prof::BottleneckClass, lr: f64 = 0.2) -> DiscretePolicy {
    var p = DiscretePolicy { lr: if is_finite_f64(lr) && lr > 0.0 { lr } else { 0.2 } };
    match bn {
        .Compute  => { p.logits[0] = 1.0; p.logits[6] = 1.2; p.logits[1] = 0.6; },
        .MemBw    => { p.logits[2] = 1.4; p.logits[5] = 1.1; p.logits[6] = 1.2; },
        .LlcLat   => { p.logits[4] = 1.3; p.logits[2] = 1.0; p.logits[5] = 0.9; },
        .Branch   => { p.logits[3] = 1.4; p.logits[0] = 0.8; p.logits[7] = 0.6; },
        .Alloc    => { p.logits[5] = 1.6; p.logits[4] = 1.0; p.logits[7] = 0.7; },
        .IoOffCpu => { p.logits[7] = 1.0; p.logits[1] = 0.7; },
        .GpuOvh   => { p.logits[2] = 1.2; p.logits[6] = 1.0; },
    };
    return p;
}

fn policy_next_u64(st: u64&) -> u64 {
    st += 0x9E3779B97F4A7C15;
    var z = st;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EB;
    return z ^ (z >> 31);
}

fn policy_probs_legal(p: const DiscretePolicy&, legal_mask: u32, probs_out: f64[:]) -> i64 {
    assert(probs_out.len >= MAX_EVOLVE_ACTIONS);
    var n_legal: i64 = 0;
    var max_l: f64 = -1.0e30;
    for a in 0..MAX_EVOLVE_ACTIONS {
        probs_out[a] = 0.0;
        if ((legal_mask >> (a as! u32)) & 1) != 0 {
            n_legal += 1;
            let lv = safe_finite(p.logits[a], 0.0);
            if lv > max_l { max_l = lv; }
        }
    }
    if n_legal == 0 { return 0; }
    var z: f64 = 0.0;
    for a in 0..MAX_EVOLVE_ACTIONS {
        if ((legal_mask >> (a as! u32)) & 1) != 0 {
            let arg = safe_finite(p.logits[a], 0.0) - max_l;
            let w = if arg > -700.0 && arg <= 0.0 { exp(arg) } else { 0.0 };
            probs_out[a] = w;
            z += w;
        }
    }
    if z > 0.0 {
        let inv = 1.0 / z;
        for a in 0..MAX_EVOLVE_ACTIONS { probs_out[a] *= inv; }
    } else {
        let u = 1.0 / n_legal;
        for a in 0..MAX_EVOLVE_ACTIONS {
            if ((legal_mask >> (a as! u32)) & 1) != 0 { probs_out[a] = u; }
        }
    }
    return n_legal;
}

fn policy_sample_legal(p: DiscretePolicy&, legal_mask: u32) -> i64 {
    var probs: f64[8] = [0.0; 8];
    let nl = policy_probs_legal(p, legal_mask, probs[..]);
    if nl == 0 { return -1; }
    let u = ((policy_next_u64(p.rng_state) >> 11) as f64) * (1.0 / 9007199254740992.0);
    var cdf: f64 = 0.0;
    var last_legal: i64 = -1;
    for a in 0..MAX_EVOLVE_ACTIONS {
        if ((legal_mask >> (a as! u32)) & 1) != 0 {
            last_legal = a;
            cdf += probs[a];
            if u <= cdf { return a; }
        }
    }
    return last_legal;
}

// Leave-One-Out Rao-Blackwellized (LOO-RB) REINFORCE batch update with strict Welford zero-variance gate
// and fail-closed non-finite rejection! Returns `true` iff a non-degenerate update was applied.
fn policy_update_loo_rb(p: DiscretePolicy&, legal_mask: u32,
                        actions: const i64[:], rewards: const f64[:]) -> bool {
    let k = actions.len;
    if k < 2 || rewards.len != k || !is_finite_f64(p.lr) || p.lr <= 0.0 { return false; }
    var probs: f64[8] = [0.0; 8];
    if policy_probs_legal(p, legal_mask, probs[..]) == 0 { return false; }

    var min_r: f64 = 1.0e100;
    var max_r: f64 = -1.0e100;
    var legal_cnt: i64 = 0;
    for i in 0..k {
        let r = rewards[i];
        if !is_finite_f64(r) { return false; }
        let ai = actions[i];
        if ai >= 0 && ai < MAX_EVOLVE_ACTIONS && ((legal_mask >> (ai as! u32)) & 1) != 0 {
            if r < min_r { min_r = r; }
            if r > max_r { max_r = r; }
            legal_cnt += 1;
        }
    }
    // Welford zero-variance gate: compute strictly over legal entries and require `legal_cnt >= 2`!
    if legal_cnt < 2 || (max_r - min_r) <= 1.0e-12 { return false; }

    var sum_r: f64 = 0.0;
    for i in 0..k {
        let ai = actions[i];
        if ai < 0 || ai >= MAX_EVOLVE_ACTIONS || ((legal_mask >> (ai as! u32)) & 1) == 0 { continue; }
        let r = rewards[i];
        sum_r += r;
        p.welford_n += 1;
        let delta = r - p.welford_mu;
        p.welford_mu += delta / p.welford_n;
        let delta2 = r - p.welford_mu;
        p.welford_m2 += delta * delta2;
    }
    let var_r = if p.welford_n > 1 { p.welford_m2 / (p.welford_n - 1) } else { 1.0 };
    let std_r = sqrt(if is_finite_f64(var_r) && var_r > 1.0e-8 { var_r } else { 1.0e-8 });

    var grad: f64[8] = [0.0; 8];
    let inv_km1 = 1.0 / (legal_cnt - 1);
    for i in 0..k {
        let ai = actions[i];
        if ai < 0 || ai >= MAX_EVOLVE_ACTIONS || ((legal_mask >> (ai as! u32)) & 1) == 0 { continue; }
        let ri = rewards[i];
        let b_loo = (sum_r - ri) * inv_km1;
        let adv = (ri - b_loo) / std_r;
        for a in 0..MAX_EVOLVE_ACTIONS {
            if ((legal_mask >> (a as! u32)) & 1) != 0 {
                let ind: f64 = if a == ai { 1.0 } else { 0.0 };
                grad[a] += adv * (ind - probs[a]);
            }
        }
    }
    let step = (if p.lr > 10.0 { 10.0 } else { p.lr }) / legal_cnt;
    for a in 0..MAX_EVOLVE_ACTIONS {
        if ((legal_mask >> (a as! u32)) & 1) != 0 {
            let nl = p.logits[a] + step * grad[a];
            if is_finite_f64(nl) {
                p.logits[a] = if nl < -8.0 { -8.0 } else if nl > 8.0 { 8.0 } else { nl };
            }
        }
    }
    return true;
}

// Stage 48C (`CP-159`): Generalized `DynPolicy` supporting up to 32 discrete rewrite/schedule actions
// (lifts `MAX_EVOLVE_ACTIONS = 8` for multi-pass JS/SQL/kernel superopt while keeping `DiscretePolicy` intact!).
const MAX_EVOLVE_ACTIONS_EXT: i64 = 32;

struct DynPolicy {
    n_actions:   i64     = 8,
    logits:      f64[32] = [0.0; 32],
    welford_n:   i64     = 0,
    welford_mu:  f64     = 0.0,
    welford_m2:  f64     = 0.0,
    lr:          f64     = 0.2,
    rng_state:   u64     = 0x48C0E7015EED0002,
}

pure fn dyn_policy_init(n_actions: i64, lr: f64 = 0.2, seed: u64 = 1) -> DynPolicy {
    let n = if n_actions < 1 { 1 } else if n_actions > MAX_EVOLVE_ACTIONS_EXT { MAX_EVOLVE_ACTIONS_EXT } else { n_actions };
    return DynPolicy {
        n_actions: n,
        lr: if is_finite_f64(lr) && lr > 0.0 { lr } else { 0.2 },
        rng_state: 0x48C0E7015EED0002 ^ seed,
    };
}

fn dyn_policy_probs_legal(p: const DynPolicy&, legal_mask: u64, probs_out: f64[:]) -> i64 {
    let n = if p.n_actions < MAX_EVOLVE_ACTIONS_EXT { p.n_actions } else { MAX_EVOLVE_ACTIONS_EXT };
    if n <= 0 || probs_out.len < n { return 0; }
    var n_legal: i64 = 0;
    var max_l: f64 = -1.0e30;
    for a in 0..n {
        probs_out[a] = 0.0;
        if ((legal_mask >> (a as! u64)) & 1) != 0 {
            n_legal += 1;
            let lv = safe_finite(p.logits[a], 0.0);
            if lv > max_l { max_l = lv; }
        }
    }
    if n_legal == 0 { return 0; }
    var z: f64 = 0.0;
    for a in 0..n {
        if ((legal_mask >> (a as! u64)) & 1) != 0 {
            let arg = safe_finite(p.logits[a], 0.0) - max_l;
            let w = if arg > -700.0 && arg <= 0.0 { exp(arg) } else { 0.0 };
            probs_out[a] = w;
            z += w;
        }
    }
    if z > 0.0 {
        let inv = 1.0 / z;
        for a in 0..n { probs_out[a] *= inv; }
    } else {
        let u = 1.0 / n_legal;
        for a in 0..n {
            if ((legal_mask >> (a as! u64)) & 1) != 0 { probs_out[a] = u; }
        }
    }
    return n_legal;
}

fn dyn_policy_sample_legal(p: DynPolicy&, legal_mask: u64) -> i64 {
    let n = if p.n_actions < MAX_EVOLVE_ACTIONS_EXT { p.n_actions } else { MAX_EVOLVE_ACTIONS_EXT };
    if n <= 0 { return -1; }
    var probs: f64[32] = [0.0; 32];
    let nl = dyn_policy_probs_legal(p, legal_mask, probs[..]);
    if nl == 0 { return -1; }
    let u = ((policy_next_u64(p.rng_state) >> 11) as f64) * (1.0 / 9007199254740992.0);
    var cdf: f64 = 0.0;
    var last_legal: i64 = -1;
    for a in 0..n {
        if ((legal_mask >> (a as! u64)) & 1) != 0 {
            last_legal = a;
            cdf += probs[a];
            if u <= cdf { return a; }
        }
    }
    return last_legal;
}

fn dyn_policy_update_loo_rb(p: DynPolicy&, legal_mask: u64,
                            actions: const i64[:], rewards: const f64[:]) -> bool {
    let k = actions.len;
    let n = p.n_actions;
    if k < 2 || rewards.len != k || n <= 0 || n > MAX_EVOLVE_ACTIONS_EXT || !is_finite_f64(p.lr) || p.lr <= 0.0 {
        return false;
    }
    var probs: f64[32] = [0.0; 32];
    if dyn_policy_probs_legal(p, legal_mask, probs[..]) == 0 { return false; }
    var min_r: f64 = 1.0e100;
    var max_r: f64 = -1.0e100;
    var legal_cnt: i64 = 0;
    for i in 0..k {
        let r = rewards[i];
        if !is_finite_f64(r) { return false; }
        let ai = actions[i];
        if ai >= 0 && ai < n && ((legal_mask >> (ai as! u64)) & 1) != 0 {
            if r < min_r { min_r = r; }
            if r > max_r { max_r = r; }
            legal_cnt += 1;
        }
    }
    if legal_cnt < 2 || (max_r - min_r) <= 1.0e-12 { return false; }
    var sum_r: f64 = 0.0;
    for i in 0..k {
        let ai = actions[i];
        if ai < 0 || ai >= n || ((legal_mask >> (ai as! u64)) & 1) == 0 { continue; }
        let r = rewards[i];
        sum_r += r;
        p.welford_n += 1;
        let delta = r - p.welford_mu;
        p.welford_mu += delta / p.welford_n;
        p.welford_m2 += delta * (r - p.welford_mu);
    }
    let var_r = if p.welford_n > 1 { p.welford_m2 / (p.welford_n - 1) } else { 1.0 };
    let std_r = sqrt(if is_finite_f64(var_r) && var_r > 1.0e-8 { var_r } else { 1.0e-8 });
    var grad: f64[32] = [0.0; 32];
    let inv_km1 = 1.0 / (legal_cnt - 1);
    for i in 0..k {
        let ai = actions[i];
        if ai < 0 || ai >= n || ((legal_mask >> (ai as! u64)) & 1) == 0 { continue; }
        let ri = rewards[i];
        let b_loo = (sum_r - ri) * inv_km1;
        let adv = (ri - b_loo) / std_r;
        for a in 0..n {
            if ((legal_mask >> (a as! u64)) & 1) != 0 {
                let ind: f64 = if a == ai { 1.0 } else { 0.0 };
                grad[a] += adv * (ind - probs[a]);
            }
        }
    }
    let step = (if p.lr > 10.0 { 10.0 } else { p.lr }) / legal_cnt;
    for a in 0..n {
        if ((legal_mask >> (a as! u64)) & 1) != 0 {
            let nl = safe_finite(p.logits[a], 0.0) + step * grad[a];
            if is_finite_f64(nl) {
                p.logits[a] = if nl < -8.0 { -8.0 } else if nl > 8.0 { 8.0 } else { nl };
            }
        }
    }
    return true;
}

// ============================================================================
// 3. RVSDG / Statewalk DP Consuming `Track 40B-Structural` (`U7-U10`) JSON Seeds
// ============================================================================
struct StructuralSeed {
    line:      i64 = 0,
    end_line:  i64 = 0,
    action_id: i64 = 0,
    gain_est:  i64 = 1,
    reg_cost:  i64 = 1,
}

pure fn find_from(hay: const u8[:], needle: const u8[:], start: i64) -> i64 {
    if needle.len == 0 { return start; }
    if start < 0 || start + needle.len > hay.len { return -1; }
    var i = start;
    while i + needle.len <= hay.len {
        var ok = true;
        for j in 0..needle.len {
            if hay[i + j] != needle[j] { ok = false; break; }
        }
        if ok { return i; }
        i += 1;
    }
    return -1;
}

// Finds closing `"` respecting `\"` escapes inside a JSON string starting right after the opening `"`.
pure fn find_json_str_end(s: const u8[:], start: i64) -> i64 {
    var i = start;
    while i < s.len {
        if s[i] == '\\' { i += 2; continue; }
        if s[i] == '"' { return i; }
        i += 1;
    }
    return -1;
}

// Finds the matching `}` of a JSON object starting at `obj_start` (`{`), respecting nested `{}` and strings!
pure fn find_json_obj_end(s: const u8[:], obj_start: i64) -> i64 {
    var depth: i64 = 0;
    var in_str = false;
    var i = obj_start;
    while i < s.len {
        let ch = s[i];
        if in_str {
            if ch == '\\' { i += 2; continue; }
            if ch == '"' { in_str = false; }
        } else {
            if ch == '"' { in_str = true; }
            else if ch == '{' { depth += 1; }
            else if ch == '}' {
                depth -= 1;
                if depth == 0 { return i; }
            }
        }
        i += 1;
    }
    return -1;
}

// Exact function match: equals `target_fn` OR ends with `::<target_fn>` (never matches `"hot_sum"` on `"hot_sum_v2"`!).
pure fn fn_name_matches(fn_nm: const u8[:], target_fn: const u8[:]) -> bool {
    if target_fn.len == 0 { return true; }
    if synth_bytes_eq(fn_nm, target_fn) { return true; }
    let need = target_fn.len + 2;
    if fn_nm.len >= need && fn_nm[fn_nm.len - need] == ':' && fn_nm[fn_nm.len - need + 1] == ':' {
        return synth_bytes_eq(fn_nm[fn_nm.len - target_fn.len..fn_nm.len], target_fn);
    }
    return false;
}

// Streams `"findings":[{...}, ...]` objects cleanly using brace/escape-aware slicing.
fn parse_structural_seeds_json(raw_json: const u8[:], target_fn: const u8[:],
                               out_seeds: StructuralSeed[>..]&) -> i64 {
    out_seeds.clear();
    let arr_idx = find_from(raw_json, "\"findings\":[", 0);
    var pos: i64 = if arr_idx >= 0 { arr_idx + 12 } else { 0 };
    let n = raw_json.len;
    while pos < n {
        if raw_json[pos] == ']' { break; }
        if raw_json[pos] != '{' { pos += 1; continue; }
        let obj_end = find_json_obj_end(raw_json, pos);
        if obj_end < 0 { break; }
        let slice = raw_json[pos..obj_end + 1];
        pos = obj_end + 1;

        let ri = find_from(slice, "\"rule\":\"", 0);
        if ri < 0 { continue; }
        let re = find_json_str_end(slice, ri + 8);
        if re < 0 { continue; }
        let rule = slice[ri + 8..re];

        var aid: i64 = -1;
        var gain: i64 = 1;
        var rcost: i64 = 1;
        if synth_bytes_eq(rule, "U7")               { aid = 1; gain = 5; rcost = 1; }
        else if synth_bytes_eq(rule, "U8")          { aid = 2; gain = 6; rcost = 4; }
        else if synth_bytes_eq(rule, "U9")          { aid = 3; gain = 4; rcost = 1; }
        else if synth_bytes_eq(rule, "U10")         { aid = 4; gain = 3; rcost = 1; }
        else if synth_bytes_eq(rule, "U10-TempArr") { aid = 5; gain = 5; rcost = 2; }
        if aid < 0 { continue; }

        var fn_nm: const u8[:] = slice[0..0];
        let fi = find_from(slice, "\"fn\":\"", 0);
        if fi >= 0 {
            let fe = find_json_str_end(slice, fi + 6);
            if fe > fi + 6 { fn_nm = slice[fi + 6..fe]; }
        }
        if !fn_name_matches(fn_nm, target_fn) { continue; }

        var ln: i64 = 0;
        let li = find_from(slice, "\"line\":", 0);
        if li >= 0 {
            var p = li + 7;
            while p < slice.len && slice[p] >= '0' && slice[p] <= '9' {
                if ln <= 10000000 { ln = ln * 10 + (slice[p] - '0'); }
                p += 1;
            }
        }
        out_seeds.push(StructuralSeed { line: ln, end_line: ln, action_id: aid, gain_est: gain, reg_cost: rcost });
    }
    return out_seeds.len;
}

// Statewalk DP (OOPSLA-26 style register-pressure-guarded schedule selector):
// Ignores non-positive `gain_est <= 0` and clamps gain to prevent overflow!
fn statewalk_dp_select(seeds: const StructuralSeed[:], reg_budget: i64,
                       chosen_out: i64[>..]&) -> i64, u32 {
    chosen_out.clear();
    let m = seeds.len;
    if m == 0 || reg_budget <= 0 { return 0, 1; }
    let cap = if reg_budget > 64 { 64 } else { reg_budget };
    let stride = cap + 1;
    var dp: i64[>..] = [];
    dp.resize((m + 1) * stride, 0);
    for i in 0..m {
        let w = if seeds[i].reg_cost > 0 { seeds[i].reg_cost } else { 1 };
        let v = if seeds[i].gain_est <= 0 { 0 } else if seeds[i].gain_est > 1000000000 { 1000000000 } else { seeds[i].gain_est };
        for b in 0..stride {
            let skip = dp[i * stride + b];
            var best = skip;
            if v > 0 && w <= b {
                let take = dp[i * stride + (b - w)] + v;
                if take > best { best = take; }
            }
            dp[(i + 1) * stride + b] = best;
        }
    }
    var rem = cap;
    var mask: u32 = 1; // Tier-A EGraph always legal
    var i = m - 1;
    while i >= 0 {
        if dp[(i + 1) * stride + rem] != dp[i * stride + rem] {
            chosen_out.push(i);
            let aid = seeds[i].action_id;
            if aid >= 0 && aid < MAX_EVOLVE_ACTIONS { mask |= (1 as u32) << (aid as! u32); }
            let w = if seeds[i].reg_cost > 0 { seeds[i].reg_cost } else { 1 };
            rem -= w;
        }
        i -= 1;
    }
    return dp[m * stride + cap], mask;
}

// ============================================================================
// 4. Zero-Config `gfork_evolve::optimize(file, fn)` End-to-End Driver
// ============================================================================
struct OptimizeConfig {
    budget:      i64     = 6,    // candidate iterations
    reg_budget:  i64     = 10,   // Statewalk DP YMM/DSB pressure budget
    allow_lossy: bool    = false,
    alpha:       f64     = 0.05, // SAVI early-kill significance level
    goose_bin:   u8[>..] = [],   // auto-detected if empty
}

root struct OptimizeResult {
    ok:                bool    = false,
    accepted:          bool    = false,
    spec_lock_hex:     u8[>..] = [],
    seeds_found:       i64     = 0,
    seeds_selected:    i64     = 0,
    rag_hits:          i64     = 0,
    savi_rejected:     bool    = false,
    verdict_pass:      bool    = false,
    anti_golf_pass:    bool    = false,
    diff_out:          u8[>..] = [],
}

fn resolve_goose_exe(cfg_bin: const u8[:], out: u8[>..]&) {
    out.clear();
    if cfg_bin.len > 0 && file_exists(cfg_bin) { out.append(cfg_bin); return; }
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    let cands: (const u8[:])[4] = [
        "build_win/goose.exe",
        "./build_win/goose.exe",
        "build/goose",
        "./build/goose",
    ];
    for c in cands {
        if file_exists(c) { out.append(c); return; }
    }
    out.append("goose");
}

pure fn is_lower_hex(c: u8) -> bool {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

// Extracts and validates a 64-char lowercase hex `hardened_spec_lock_blake3` bounded by closing `"`.
fn extract_spec_lock_hex(verdict_json: const u8[:], out_hex: u8[>..]&) -> bool {
    out_hex.clear();
    var p = find_from(verdict_json, "\"hardened_spec_lock_blake3\":\"", 0);
    var off: i64 = 29;
    if p < 0 {
        p = find_from(verdict_json, "\"spec_lock_blake3\":\"", 0);
        off = 20;
    }
    if p < 0 || p + off + 64 >= verdict_json.len { return false; }
    if verdict_json[p + off + 64] != '"' { return false; }
    let hex_s = verdict_json[p + off..p + off + 64];
    for b in hex_s {
        if !is_lower_hex(b) { return false; }
    }
    out_hex.append(hex_s);
    return true;
}

// Fail-closed `--verdict=full --spec-lock=<hash>` verification gate against the real `goose` compiler!
// `goose check --verdict=full --format=json` emits its JSON line to `cfg.msgs` (stderr); we read `err_buf`
// first (so comptime `stdout` never masks the compiler verdict!), verify exit code 0, exact JSON header
// `{"verdict":"PASS","mode":"full",`, AND matching `hardened_spec_lock_blake3` digest!
fn verify_candidate_with_spec_lock(gbin: const u8[:], cand_file: const u8[:],
                                   spec_lock_hex: const u8[:], out_json: u8[>..]&) -> bool {
    out_json.clear();
    if spec_lock_hex.len != 64 { return false; }
    var stdout_buf: u8[>..] = [];
    var err_buf: u8[>..] = [];
    let sl_flag = str("--spec-lock=", spec_lock_hex);
    let av: (const u8[:])[6] = [gbin, "check", cand_file, "--verdict=full", "--format=json", sl_flag[..]];
    let rc = proc::run_args(av[..], stdout_buf, err_buf);
    if err_buf.len > 0 && synth_has_sub(err_buf[..], "{\"verdict\":") {
        out_json.append(err_buf[..]);
    } else if stdout_buf.len > 0 {
        out_json.append(stdout_buf[..]);
    } else if err_buf.len > 0 {
        out_json.append(err_buf[..]);
    }
    if rc != 0 { return false; }
    if !synth_has_sub(out_json[..], "{\"verdict\":\"PASS\",\"mode\":\"full\",") { return false; }
    var got_hex: u8[>..] = [];
    return extract_spec_lock_hex(out_json[..], got_hex) && synth_bytes_eq(got_hex[..], spec_lock_hex);
}

// Emits a minimal git-reviewable Myers unified diff (`CP-160`) between `base_src` and `cand_src`.
fn build_unified_diff(file_path: const u8[:], base_src: const u8[:], cand_src: const u8[:], out: u8[>..]&) {
    out.clear();
    var hunks: u8[>..] = [];
    let _ = code_features::myers_diff_lines(base_src, cand_src, hunks);
    format(out, "--- a/", file_path, "\n+++ b/", file_path, "\n");
    out.append(hunks[..]);
}

// Zero-config `gfork_evolve::optimize(file, fn_name, cand_src, ...)`:
//   1) Auto-captures `hardened_spec_lock_blake3` on `file` via `goose check --verdict=full --format=json`
//   2) Runs `goose query unslop <file> --level=structural --format=json` & runs Statewalk DP on U7-U10 seeds
//   3) Queries Tier-B multi-tenant `PatternRag` for Top-3 structural exemplars
//   4) Enforces always-valid `SAVI` PMU gate (`savi_update_pair(cand, base)` minimizing latency!) + Law-2 Anti-Golfing
//   5) Enforces fail-closed `--verdict=full --spec-lock=<hash>` on unique temp file + BLAKE3 CAS receipt + diff!
fn optimize(file: const u8[:], fn_name: const u8[:], cand_src: const u8[:],
            base_samples: const f64[:], cand_samples: const f64[:],
            rag: const PatternRag&, s_idx: const gfork_search::SearchIndex&, s_lex: const gfork_search::LexicalIndex&,
            cfg: const OptimizeConfig&, res: OptimizeResult&) -> bool {
    res.ok = false;
    res.accepted = false;
    res.spec_lock_hex.clear();
    res.seeds_found = 0;
    res.seeds_selected = 0;
    res.rag_hits = 0;
    res.savi_rejected = false;
    res.verdict_pass = false;
    res.anti_golf_pass = false;
    res.diff_out.clear();
    if !file_exists(file) { return false; }
    var base_src: u8[>..] = [];
    if !read_file(file, base_src) { return false; }

    var gbin: u8[>..] = [];
    resolve_goose_exe(cfg.goose_bin[..], gbin);

    // 1. Capture baseline `hardened_spec_lock_blake3` (read compiler stderr first so comptime stdout never masks it!).
    var v_out: u8[>..] = [];
    var v_err: u8[>..] = [];
    let av_v: (const u8[:])[5] = [gbin[..], "check", file, "--verdict=full", "--format=json"];
    let rc_v = proc::run_args(av_v[..], v_out, v_err);
    let got_lock = extract_spec_lock_hex(v_err[..], res.spec_lock_hex) ||
                   extract_spec_lock_hex(v_out[..], res.spec_lock_hex);
    if rc_v != 0 || !got_lock { return false; }

    // 2. Harvest `Track 40B-Structural` (`U7-U10`) JSON seeds & run Statewalk DP!
    var u_out: u8[>..] = [];
    var u_err: u8[>..] = [];
    let av_u: (const u8[:])[6] = [gbin[..], "query", "unslop", file, "--level=structural", "--format=json"];
    let _ = proc::run_args(av_u[..], u_out, u_err);
    if u_out.len == 0 && u_err.len > 0 { u_out.append(u_err[..]); }
    var seeds: StructuralSeed[>..] = [];
    res.seeds_found = parse_structural_seeds_json(u_out[..], fn_name, seeds);
    var chosen: i64[>..] = [];
    let est_gain, _ = statewalk_dp_select(seeds[..], cfg.reg_budget, chosen);
    res.seeds_selected = chosen.len;

    // 3. Query Tier-B Pattern-RAG (`tenant=1`, zero-neural `<0.25 ms`) with fn-scoped §8.2 shields enforced!
    var base_code_sh: u8[>..] = [];
    strip_comments(base_src[..], base_code_sh);
    let target_shield = detect_fn_shields(base_code_sh[..], fn_name);
    var hits: gfork_search::SearchHit[>..] = [];
    if rag.initialized {
        let _ = rag_query_top3(rag, s_idx, s_lex, TENANT_CLASS_A_SLOP, target_shield, prof::BottleneckClass.Compute, false, base_src[..], hits);
        res.rag_hits = hits.len;
    }

    // 4. Always-valid `SAVI` PMU gate via canonical `savi_eval_speedup` (`CP-159` dedup!).
    let savi_pass, speedup = savi_eval_speedup(base_samples, cand_samples, cfg.alpha);
    if !savi_pass {
        res.savi_rejected = true;
    }

    // 5. Law-2 Anti-Golfing Gate!
    var ag = AntiGolfReport {};
    res.anti_golf_pass = check_anti_golfing(base_src[..], cand_src, speedup, ag);
    if !res.anti_golf_pass {
        res.ok = true;
        res.accepted = false;
        return true;
    }

    // 6. Fail-closed `--verdict=full --spec-lock=<hash>` compiler proof check on unique temp candidate file!
    var tdir: u8[>..] = [];
    if !temp_dir(tdir) { return false; }
    var dig_hex: u8[>..] = [];
    blake3::hash_hex(cand_src, dig_hex);
    let cpath = str(tdir[..], "/gfork_evolve_cand_", dig_hex[0..16], "_", clock_ns(), ".goose");
    if !write_file(cpath[..], cand_src) { return false; }
    defer { let _ = delete_file(cpath[..]); }

    var cv_json: u8[>..] = [];
    res.verdict_pass = verify_candidate_with_spec_lock(gbin[..], cpath[..], res.spec_lock_hex[..], cv_json);
    res.ok = true;
    if res.verdict_pass && !res.savi_rejected {
        res.accepted = true;
        build_unified_diff(file, base_src[..], cand_src, res.diff_out);
        if chosen.len > 0 || hits.len > 0 {
            format(res.diff_out, "# evolve_meta: seeds_selected=", chosen.len,
                   " est_gain_ns=", est_gain, " rag_hits=", hits.len);
            if chosen.len > 0 {
                res.diff_out.append(" seed_ids=");
                for ci in 0..chosen.len {
                    if ci > 0 { res.diff_out.push(','); }
                    format(res.diff_out, chosen[ci]);
                }
            }
            if hits.len > 0 {
                res.diff_out.append(" rag_ids=");
                for hi in 0..hits.len {
                    if hi > 0 { res.diff_out.push(','); }
                    format(res.diff_out, hits[hi].doc_id);
                }
            }
            res.diff_out.push('\n');
        }
        var ckey: u8[>..] = [];
        cas::key_hex2("evolve.v1", res.spec_lock_hex[..], dig_hex[..], ckey);
        let _ = cas::put(ckey[..], "diff", res.diff_out[..]);
    }
    return true;
}

// ============================================================================
// CP-190a (`E5-3`): `GEPA-Compiler` Blame-Tag Mutation & 25% Pareto-Merge Crossover
// ============================================================================

const GEPA_BLAME_SPILL: u32 = 1;
const GEPA_BLAME_DSB:   u32 = 2;
const GEPA_BLAME_JCC:   u32 = 4;
const GEPA_BLAME_ALIAS: u32 = 8;

// Maps structured compiler blame tags (`SPILL`/`DSB`/`JCC`/`ALIAS`) to prioritized mutation family IDs
// (`0=reduce_unroll_register_pressure`, `1=shrink_cold_split_dsb`, `2=branchless_select`, `3=add_distinct_chunk`).
pure fn gepa_blame_to_action(blame_mask: u32, step: i64) -> i64 {
    if (blame_mask & GEPA_BLAME_ALIAS) != 0 { return 3; }
    if (blame_mask & GEPA_BLAME_SPILL) != 0 { return 0; }
    if (blame_mask & GEPA_BLAME_DSB) != 0 { return 1; }
    if (blame_mask & GEPA_BLAME_JCC) != 0 { return 2; }
    return step & 3;
}

// 25% Pareto-merge crossover over two Rank-0 `QdArchive` knob vectors (`out_k`), steered by compiler blame tags!
fn gepa_pareto_merge_knobs(a: const f64[:], b: const f64[:], blame_mask: u32, step: i64, out_k: f64[:]) {
    let d = min(a.len, min(b.len, out_k.len));
    if (step & 3) == 0 {
        for i in 0..d {
            let v = 0.5 * (a[i] + b[i]);
            out_k[i] = if is_finite(v) { clamp(v, 0.0, 1.0) } else { 0.5 };
        }
    } else {
        for i in 0..d {
            out_k[i] = if is_finite(a[i]) { clamp(a[i], 0.0, 1.0) } else { 0.5 };
        }
    }
    if d >= 1 && (blame_mask & GEPA_BLAME_SPILL) != 0 { out_k[0] = clamp(out_k[0] * 0.5, 0.0, 1.0); }
    if d >= 2 && (blame_mask & GEPA_BLAME_DSB) != 0   { out_k[1] = clamp(out_k[1] * 0.5, 0.0, 1.0); }
    if d >= 4 && (blame_mask & GEPA_BLAME_JCC) != 0   { out_k[3] = 1.0; }
}
