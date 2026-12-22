// Stage 48C/49A (`CP-160`): Shared 1-cone leaf module for cross-language structural code features
// (`Goose / JS / TS / C / Rust / Python / TLA+`) and Myers shortest-edit-script unified line diff.
// Zero dependencies outside `std`, `math`, & `csr` (`CP-218` `checks::import_cone` clean!);
// consumed by BOTH `gfork_evolve` (ShinkaEvolve novelty rejection & PatternRag) AND `gfork_mem`
// (polyglot codebase search/dedup) with zero circular imports!
namespace code_features;

import std, math, csr;

const LANG_GOOSE: i64 = 0;
const LANG_JS:    i64 = 1;
const LANG_C:     i64 = 2;
const LANG_RUST:  i64 = 3;
const LANG_TS:    i64 = 4;
const LANG_PY:    i64 = 5;
const LANG_TLA:   i64 = 6;

pure fn detect_lang_from_ext(path: const u8[:]) -> i64 {
    if ends_with(path, ".js") || ends_with(path, ".mjs") || ends_with(path, ".cjs") || ends_with(path, ".jsx") {
        return LANG_JS;
    }
    if ends_with(path, ".ts") || ends_with(path, ".tsx") { return LANG_TS; }
    if ends_with(path, ".c") || ends_with(path, ".h") || ends_with(path, ".cpp") || ends_with(path, ".hpp") {
        return LANG_C;
    }
    if ends_with(path, ".rs") { return LANG_RUST; }
    if ends_with(path, ".py") { return LANG_PY; }
    if ends_with(path, ".tla") { return LANG_TLA; }
    return LANG_GOOSE;
}

pure fn is_ident_start(b: u8) -> bool {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b == '$';
}

pure fn is_ident_cont(b: u8) -> bool {
    return is_ident_start(b) || (b >= '0' && b <= '9');
}

pure fn is_keyword(tok: const u8[:], lang: i64) -> bool {
    if lang == LANG_JS || lang == LANG_TS {
        if lang == LANG_TS && (tok == "interface" || tok == "type" || tok == "readonly" || tok == "enum" || tok == "implements" || tok == "unknown" || tok == "never") {
            return true;
        }
        return tok == "const" || tok == "let" || tok == "var" || tok == "return" ||
               tok == "if" || tok == "else" || tok == "for" || tok == "while" ||
               tok == "try" || tok == "catch" || tok == "finally" || tok == "throw" ||
               tok == "new" || tok == "typeof" || tok == "instanceof" || tok == "in" ||
               tok == "of" || tok == "null" || tok == "undefined" || tok == "true" ||
               tok == "false" || tok == "this" || tok == "class" || tok == "async" ||
               tok == "await" || tok == "break" || tok == "continue" || tok == "switch" ||
               tok == "case" || tok == "default" || tok == "void" || tok == "delete";
    }
    if lang == LANG_C {
        return tok == "const" || tok == "static" || tok == "inline" || tok == "return" ||
               tok == "if" || tok == "else" || tok == "for" || tok == "while" ||
               tok == "struct" || tok == "typedef" || tok == "sizeof" || tok == "void" ||
               tok == "int" || tok == "uint64_t" || tok == "int64_t" || tok == "uint32_t" ||
               tok == "uint8_t" || tok == "char" || tok == "break" || tok == "continue" ||
               tok == "switch" || tok == "case" || tok == "default" || tok == "NULL";
    }
    if lang == LANG_RUST {
        return tok == "fn" || tok == "let" || tok == "mut" || tok == "pub" ||
               tok == "return" || tok == "if" || tok == "else" || tok == "for" ||
               tok == "while" || tok == "loop" || tok == "match" || tok == "struct" ||
               tok == "enum" || tok == "impl" || tok == "trait" || tok == "unsafe" ||
               tok == "true" || tok == "false" || tok == "in" || tok == "as" ||
               tok == "break" || tok == "continue" || tok == "self" || tok == "where";
    }
    if lang == LANG_PY {
        return tok == "def" || tok == "class" || tok == "import" || tok == "from" ||
               tok == "return" || tok == "if" || tok == "elif" || tok == "else" ||
               tok == "for" || tok == "while" || tok == "with" || tok == "as" ||
               tok == "try" || tok == "except" || tok == "finally" || tok == "raise" ||
               tok == "async" || tok == "await" || tok == "yield" || tok == "lambda" ||
               tok == "in" || tok == "not" || tok == "and" || tok == "or" ||
               tok == "None" || tok == "True" || tok == "False" || tok == "pass";
    }
    if lang == LANG_TLA {
        return tok == "MODULE" || tok == "EXTENDS" || tok == "VARIABLES" || tok == "CONSTANTS" ||
               tok == "IF" || tok == "THEN" || tok == "ELSE" || tok == "CASE" ||
               tok == "LET" || tok == "IN" || tok == "CHOOSE" || tok == "UNCHANGED" ||
               tok == "EXCEPT" || tok == "RECURSIVE" || tok == "INSTANCE" || tok == "LOCAL" ||
               tok == "ENABLED" || tok == "DOMAIN" || tok == "SUBSET" || tok == "UNION" ||
               tok == "TRUE" || tok == "FALSE";
    }
    // LANG_GOOSE default
    return tok == "fn" || tok == "pure" || tok == "let" || tok == "var" ||
           tok == "const" || tok == "return" || tok == "if" || tok == "else" ||
           tok == "for" || tok == "while" || tok == "loop" || tok == "match" ||
           tok == "struct" || tok == "enum" || tok == "root" || tok == "sealed" ||
           tok == "linear" || tok == "simd" || tok == "defer" || tok == "in" ||
           tok == "as" || tok == "true" || tok == "false" || tok == "break" ||
           tok == "continue" || tok == "soa" || tok == "par" || tok == "assert" ||
           tok == "requires" || tok == "ensures";
}

pure fn fnv1a_bytes(s: const u8[:], seed: u64 = 14695981039346656037) -> u64 {
    var h = seed;
    for b in s {
        h = (h ^ b) * 1099511628211;
    }
    return h;
}

pure fn mix64(x: u64) -> u64 {
    var z = x + 0x9E3779B97F4A7C15;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EB;
    return z ^ (z >> 31);
}

// Alpha-renaming-invariant D=256 structural token trigram vector (<5 us, L2-normalized).
// Non-keyword identifiers map to canonical `ID`, numbers to `NUM`, strings to `STR`,
// preserving control-flow, operators, and structural shape for ShinkaEvolve novelty rejection & `gfork_mem`.
fn encode_code_vec(src: const u8[:], lang: i64, out256: f32[256]&) {
    for i in 0..256 { out256[i] = 0.0; }
    var h0: u64 = 0x1111;
    var h1: u64 = 0x2222;
    var i: i64 = 0;
    let n = src.len;
    while i < n {
        let c = src[i];
        if c == ' ' || c == '\t' || c == '\r' || c == '\n' { i += 1; continue; }
        // Line comments: `//` (Goose/JS/TS/C/Rust), `#` (Python), `\*` (TLA+)
        if (c == '/' && i + 1 < n && src[i + 1] == '/') ||
           (lang == LANG_PY && c == '#') ||
           (lang == LANG_TLA && c == '\\' && i + 1 < n && src[i + 1] == '*') {
            i += 1;
            while i < n && src[i] != '\n' { i += 1; }
            continue;
        }
        // Block comments: `/* ... */` or TLA+ `(* ... *)`
        if c == '/' && i + 1 < n && src[i + 1] == '*' {
            i += 2;
            while i + 1 < n && !(src[i] == '*' && src[i + 1] == '/') { i += 1; }
            i = min(n, i + 2);
            continue;
        }
        if lang == LANG_TLA && c == '(' && i + 1 < n && src[i + 1] == '*' {
            i += 2;
            while i + 1 < n && !(src[i] == '*' && src[i + 1] == ')') { i += 1; }
            i = min(n, i + 2);
            continue;
        }
        var th: u64 = 0;
        if c == '"' || c == '\'' || c == '`' {
            let q = c;
            i += 1;
            while i < n {
                if src[i] == '\\' { i = min(n, i + 2); continue; }
                if src[i] == q { i += 1; break; }
                i += 1;
            }
            th = 0x535452; // "STR"
        } else if c >= '0' && c <= '9' {
            i += 1;
            while i < n && ((src[i] >= '0' && src[i] <= '9') || src[i] == '.' || src[i] == 'x' || src[i] == 'X' ||
                            (src[i] >= 'a' && src[i] <= 'f') || (src[i] >= 'A' && src[i] <= 'F')) {
                i += 1;
            }
            th = 0x4E554D; // "NUM"
        } else if is_ident_start(c) {
            let st = i;
            i += 1;
            while i < n && is_ident_cont(src[i]) { i += 1; }
            let tok = src[st..i];
            if is_keyword(tok, lang) {
                th = fnv1a_bytes(tok);
            } else {
                th = 0x4944; // alpha-canonical "ID"
            }
        } else {
            var elen: i64 = 1;
            if i + 1 < n {
                let d = src[i + 1];
                if d == '=' || d == '&' || d == '|' || d == '?' || d == '>' || d == ':' || d == '.' {
                    elen = 2;
                }
            }
            th = fnv1a_bytes(src[i..i + elen]);
            i += elen;
        }
        let m1 = mix64(th);
        let b1 = (m1 & 255) as i64;
        out256[b1] += if ((m1 >> 8) & 1) == 0 { 1.0 } else { -1.0 };

        let m2 = mix64(h1 ^ (th * 0x9E3779B97F4A7C15));
        let b2 = (m2 & 255) as i64;
        out256[b2] += if ((m2 >> 8) & 1) == 0 { 1.5 } else { -1.5 };

        let m3 = mix64(h0 ^ (h1 * 0xBF58476D1CE4E5B9) ^ (th * 0x94D049BB133111EB));
        let b3 = (m3 & 255) as i64;
        out256[b3] += if ((m3 >> 8) & 1) == 0 { 2.0 } else { -2.0 };

        h0 = h1;
        h1 = th;
    }
    var norm2: f64 = 0.0;
    for k in 0..256 { let v: f64 = out256[k]; norm2 += v * v; }
    if norm2 > 1e-12 {
        let inv = (1.0 / sqrt(norm2)) as f32;
        for k in 0..256 { out256[k] *= inv; }
    }
}

pure fn cosine_sim256(a: const f32[256]&, b: const f32[256]&) -> f64 {
    var s: f64 = 0.0;
    for i in 0..256 { let va: f64 = a[i]; s += va * b[i]; }
    return s;
}

fn split_lines_csr(src: const u8[:], lines: csr::CsrBytes&, hashes: u64[>..]&) {
    csr::csr_clear(lines);
    hashes.clear();
    var pos: i64 = 0;
    let n = src.len;
    while pos < n {
        let start = pos;
        while pos < n && src[pos] != '\n' { pos += 1; }
        var end = pos;
        if end > start && src[end - 1] == '\r' { end -= 1; }
        let _ = csr::csr_push(lines, src[start..end]);
        hashes.push(fnv1a_bytes(src[start..end]));
        if pos < n && src[pos] == '\n' { pos += 1; }
    }
}

// Myers O((N+M)D) shortest-edit-script line diff (exact unified hunks, capped at `max_d` for safety).
// Returns total changed lines (deletions + insertions).
fn myers_diff_lines(base_src: const u8[:], cand_src: const u8[:], out: u8[>..]&, max_d: i64 = 512) -> i64 {
    out.clear();
    var a_lines = csr::CsrBytes {};
    var b_lines = csr::CsrBytes {};
    var ha: u64[>..] = [];
    var hb: u64[>..] = [];
    split_lines_csr(base_src, a_lines, ha);
    split_lines_csr(cand_src, b_lines, hb);
    let na = csr::csr_len(a_lines);
    let nb = csr::csr_len(b_lines);

    var pref: i64 = 0;
    while pref < na && pref < nb && ha[pref] == hb[pref] && csr::csr_get(a_lines, pref) == csr::csr_get(b_lines, pref) {
        pref += 1;
    }
    var suff: i64 = 0;
    while pref + suff < na && pref + suff < nb &&
          ha[na - 1 - suff] == hb[nb - 1 - suff] &&
          csr::csr_get(a_lines, na - 1 - suff) == csr::csr_get(b_lines, nb - 1 - suff) {
        suff += 1;
    }
    let an = na - pref - suff;
    let bn = nb - pref - suff;
    if an == 0 && bn == 0 { return 0; }

    let cap_d = min(max_d, an + bn);
    let off = cap_d + 1;
    let stride = 2 * cap_d + 3;
    var v: i64[>..] = [];
    v.resize(stride, 0);
    var trace: i64[>..] = [];
    var found_d: i64 = -1;
    for d in 0..(cap_d + 1) {
        let base_t = trace.len;
        trace.resize(base_t + (2 * d + 1), 0);
        for ti in 0..(2 * d + 1) { trace[base_t + ti] = v[off - d + ti]; }
        var k = -d;
        while k <= d {
            var x: i64 = 0;
            if k == -d || (k != d && v[off + k - 1] < v[off + k + 1]) {
                x = v[off + k + 1];
            } else {
                x = v[off + k - 1] + 1;
            }
            var y = x - k;
            while x < an && y < bn &&
                  ha[pref + x] == hb[pref + y] &&
                  csr::csr_get(a_lines, pref + x) == csr::csr_get(b_lines, pref + y) {
                x += 1;
                y += 1;
            }
            v[off + k] = x;
            if x >= an && y >= bn {
                found_d = d;
                break;
            }
            k += 2;
        }
        if found_d >= 0 { break; }
    }

    if found_d < 0 {
        format(out, "@@ -", pref + 1, ",", an, " +", pref + 1, ",", bn, " @@\n");
        for i in 0..an { out.push('-'); out.append(csr::csr_get(a_lines, pref + i)); out.push('\n'); }
        for j in 0..bn { out.push('+'); out.append(csr::csr_get(b_lines, pref + j)); out.push('\n'); }
        return an + bn;
    }

    var op_kind: u8[>..] = [];
    var op_idx:  i64[>..] = [];
    var x = an;
    var y = bn;
    var d = found_d;
    while d > 0 {
        let base_t = d * d;
        let k = x - y;
        var prev_k: i64 = 0;
        let lo_i = base_t + (k - 1 + d);
        let hi_i = base_t + (k + 1 + d);
        if k == -d || (k != d && lo_i >= 0 && hi_i < trace.len && trace[lo_i] < trace[hi_i]) {
            prev_k = k + 1;
        } else {
            prev_k = k - 1;
        }
        let pi = base_t + (prev_k + d);
        let prev_x = if pi >= 0 && pi < trace.len { trace[pi] } else { 0 };
        let prev_y = prev_x - prev_k;
        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
            op_kind.push(0);
            op_idx.push(pref + x);
        }
        if x == prev_x {
            y -= 1;
            op_kind.push(2);
            op_idx.push(pref + y);
        } else {
            x -= 1;
            op_kind.push(1);
            op_idx.push(pref + x);
        }
        d -= 1;
    }
    while x > 0 && y > 0 {
        x -= 1;
        y -= 1;
        op_kind.push(0);
        op_idx.push(pref + x);
    }

    format(out, "@@ -", pref + 1, ",", an, " +", pref + 1, ",", bn, " @@\n");
    var idx = op_kind.len - 1;
    while idx >= 0 {
        let knd = op_kind[idx];
        let li = op_idx[idx];
        if knd == 1 {
            out.push('-');
            out.append(csr::csr_get(a_lines, li));
            out.push('\n');
        } else if knd == 2 {
            out.push('+');
            out.append(csr::csr_get(b_lines, li));
            out.push('\n');
        } else {
            let prev_chg = idx + 1 < op_kind.len && op_kind[idx + 1] != 0;
            let next_chg = idx > 0 && op_kind[idx - 1] != 0;
            if prev_chg || next_chg {
                out.push(' ');
                out.append(csr::csr_get(a_lines, li));
                out.push('\n');
            }
        }
        idx -= 1;
    }
    return found_d;
}
