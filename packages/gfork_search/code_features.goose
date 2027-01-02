// Stage 48C/49A (`CP-160` + `CP-182`): Shared 1-cone leaf module for cross-language structural code features
// (`Goose / JS / TS / C / Rust / Python / TLA+ / C# / Go / Java / CSS`) and Myers shortest-edit-script unified line diff.
// Zero dependencies outside `std`, `math`, `csr`, & `vsimd` (`CP-218` `checks::import_cone` clean!);
// consumed by BOTH `gfork_evolve` (ShinkaEvolve novelty rejection & PatternRag) AND `gfork_mem`
// (polyglot codebase search/dedup) with zero circular imports!
namespace code_features;

import std, math, csr, vsimd;

const LANG_GOOSE: i64 = 0;
const LANG_JS:    i64 = 1;
const LANG_C:     i64 = 2;
const LANG_RUST:  i64 = 3;
const LANG_TS:    i64 = 4;
const LANG_PY:    i64 = 5;
const LANG_TLA:   i64 = 6;
const LANG_CS:    i64 = 7;
const LANG_GO:    i64 = 8;
const LANG_JAVA:  i64 = 9;
const LANG_CSS:   i64 = 10;
const LANG_COUNT: i64 = 11;

const CF_WS:    u8 = 1;
const CF_ID_ST: u8 = 2;
const CF_ID_CT: u8 = 4;
const CF_NUM:   u8 = 8;

// Stage 49A (`CP-182`) + `53C-EXTERNAL-TUNE`: Compile-time `#run`-baked 256B ASCII class LUT + 11-lang keyword bitmasks!
#import comptime;
#insert #run {
    var out: u8[>..] = [];
    out.append("const CF_ASCII: u8[256] = [");
    for c in 0..256 {
        var f: i64 = 0;
        if c == ' ' || c == '\t' || c == '\r' || c == '\n' { f |= 1; }
        if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$' { f |= 6; }
        if c >= '0' && c <= '9' { f |= 12; }
        if c == '.' || c == 'x' || c == 'X' || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') { f |= 8; }
        if c > 0 { out.append(","); }
        format(out, f);
    }
    out.append("];\n");

    // 256-bit first-byte filter per language (`u64[4]` per lang, 11 langs = `u64[44]`) + length bitmask (`u32[11]`)
    // so non-keywords reject in O(1) (2 register ops!) before falling through to exact verification.
    var kw_lists: (const u8[:])[11] = [
        "fn pure let var const return if else for while loop match struct enum root sealed linear simd defer in as true false break continue soa par assert requires ensures",
        "const let var return if else for while try catch finally throw new typeof instanceof in of null undefined true false this class async await break continue switch case default void delete",
        "const static inline return if else for while struct typedef sizeof void int uint64_t int64_t uint32_t uint8_t char break continue switch case default NULL",
        "fn let mut pub return if else for while loop match struct enum impl trait unsafe true false in as break continue self where",
        "interface type readonly enum implements unknown never const let var return if else for while try catch finally throw new typeof instanceof in of null undefined true false this class async await break continue switch case default void delete",
        "def class import from return if elif else for while with as try except finally raise async await yield lambda in not and or None True False pass",
        "MODULE EXTENDS VARIABLES CONSTANTS IF THEN ELSE CASE LET IN CHOOSE UNCHANGED EXCEPT RECURSIVE INSTANCE LOCAL ENABLED DOMAIN SUBSET UNION TRUE FALSE",
        "namespace class struct record interface enum public private protected internal static readonly sealed abstract virtual override async await return if else for foreach while switch case default try catch finally throw using var void int long bool string null true false new ref out in",
        "package import func type struct interface map chan go defer return if else for range switch case default select var const nil true false break continue fallthrough",
        "package import public private protected class interface enum record extends implements static final abstract synchronized return if else for while switch case default try catch finally throw new void int long boolean null true false this super",
        "from to and not only screen print all inherit initial unset revert none auto important",
    ];
    var fbits: u64[44] = [0; 44];
    var lbits: u32[11] = [0; 11];
    var hbits: u64[11] = [0; 11];
    for lang in 0..11 {
        let s = kw_lists[lang];
        var p: i64 = 0;
        while p < s.len {
            while p < s.len && s[p] == ' ' { p += 1; }
            let st = p;
            while p < s.len && s[p] != ' ' { p += 1; }
            if p > st {
                let b0 = s[st] as i64;
                fbits[lang * 4 + (b0 >> 6)] |= (1 as u64) << ((b0 & 63) as! u64);
                let wlen = p - st;
                if wlen < 32 { lbits[lang] |= (1 as u32) << (wlen as! u32); }
                var h: u64 = 14695981039346656037;
                for k in st..p { h = (h ^ s[k]) * 1099511628211; }
                hbits[lang] |= (1 as u64) << (h & 63);
            }
        }
    }
    out.append("const KW_FIRST_MASK: u64[44] = [");
    for i in 0..44 { if i > 0 { out.append(","); } format(out, fbits[i]); }
    out.append("];\nconst KW_LEN_MASK: u32[11] = [");
    for i in 0..11 { if i > 0 { out.append(","); } format(out, lbits[i] as i64); }
    out.append("];\nconst KW_HASH_BLOOM: u64[11] = [");
    for i in 0..11 { if i > 0 { out.append(","); } format(out, hbits[i]); }
    out.append("];\n");
    emit(out[..]);
};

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
    if ends_with(path, ".cs") { return LANG_CS; }
    if ends_with(path, ".go") { return LANG_GO; }
    if ends_with(path, ".java") { return LANG_JAVA; }
    if ends_with(path, ".css") { return LANG_CSS; }
    return LANG_GOOSE;
}

pure fn is_ident_start(b: u8) -> bool {
    return (CF_ASCII[b as i64] & CF_ID_ST) != 0;
}

pure fn is_ident_cont(b: u8) -> bool {
    return (CF_ASCII[b as i64] & CF_ID_CT) != 0;
}

pure fn is_keyword_exact(tok: const u8[:], lang: i64) -> bool {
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
    if lang == LANG_CS {
        return tok == "namespace" || tok == "class" || tok == "struct" || tok == "record" ||
               tok == "interface" || tok == "enum" || tok == "public" || tok == "private" ||
               tok == "protected" || tok == "internal" || tok == "static" || tok == "readonly" ||
               tok == "sealed" || tok == "abstract" || tok == "virtual" || tok == "override" ||
               tok == "async" || tok == "await" || tok == "return" || tok == "if" ||
               tok == "else" || tok == "for" || tok == "foreach" || tok == "while" ||
               tok == "switch" || tok == "case" || tok == "default" || tok == "try" ||
               tok == "catch" || tok == "finally" || tok == "throw" || tok == "using" ||
               tok == "var" || tok == "void" || tok == "int" || tok == "long" ||
               tok == "bool" || tok == "string" || tok == "null" || tok == "true" ||
               tok == "false" || tok == "new" || tok == "ref" || tok == "out" || tok == "in";
    }
    if lang == LANG_GO {
        return tok == "package" || tok == "import" || tok == "func" || tok == "type" ||
               tok == "struct" || tok == "interface" || tok == "map" || tok == "chan" ||
               tok == "go" || tok == "defer" || tok == "return" || tok == "if" ||
               tok == "else" || tok == "for" || tok == "range" || tok == "switch" ||
               tok == "case" || tok == "default" || tok == "select" || tok == "var" ||
               tok == "const" || tok == "nil" || tok == "true" || tok == "false" ||
               tok == "break" || tok == "continue" || tok == "fallthrough";
    }
    if lang == LANG_JAVA {
        return tok == "package" || tok == "import" || tok == "public" || tok == "private" ||
               tok == "protected" || tok == "class" || tok == "interface" || tok == "enum" ||
               tok == "record" || tok == "extends" || tok == "implements" || tok == "static" ||
               tok == "final" || tok == "abstract" || tok == "synchronized" || tok == "return" ||
               tok == "if" || tok == "else" || tok == "for" || tok == "while" ||
               tok == "switch" || tok == "case" || tok == "default" || tok == "try" ||
               tok == "catch" || tok == "finally" || tok == "throw" || tok == "new" ||
               tok == "void" || tok == "int" || tok == "long" || tok == "boolean" ||
               tok == "null" || tok == "true" || tok == "false" || tok == "this" || tok == "super";
    }
    if lang == LANG_CSS {
        return tok == "from" || tok == "to" || tok == "and" || tok == "not" ||
               tok == "only" || tok == "screen" || tok == "print" || tok == "all" ||
               tok == "inherit" || tok == "initial" || tok == "unset" || tok == "revert" ||
               tok == "none" || tok == "auto" || tok == "important";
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

// O(1) `#run`-LUT prefiltered 11-language keyword check (`CP-182` + `53C-EXTERNAL-TUNE`):
// rejects >95% of identifiers in 2 constant-array checks before touching exact string comparisons.
pure fn is_keyword_hashed(tok: const u8[:], lang: i64, tok_hash: u64) -> bool {
    if tok.len == 0 || tok.len >= 32 { return false; }
    let li = if lang >= 0 && lang < LANG_COUNT { lang } else { LANG_GOOSE };
    if (KW_LEN_MASK[li] & ((1 as u32) << (tok.len as! u32))) == 0 { return false; }
    let b0 = tok[0] as i64;
    if (KW_FIRST_MASK[li * 4 + (b0 >> 6)] & ((1 as u64) << ((b0 & 63) as! u64))) == 0 { return false; }
    if (KW_HASH_BLOOM[li] & ((1 as u64) << (tok_hash & 63))) == 0 { return false; }
    return is_keyword_exact(tok, li);
}

pure fn is_keyword(tok: const u8[:], lang: i64) -> bool {
    if tok.len == 0 || tok.len >= 32 { return false; }
    let li = if lang >= 0 && lang < LANG_COUNT { lang } else { LANG_GOOSE };
    if (KW_LEN_MASK[li] & ((1 as u32) << (tok.len as! u32))) == 0 { return false; }
    let b0 = tok[0] as i64;
    if (KW_FIRST_MASK[li * 4 + (b0 >> 6)] & ((1 as u64) << ((b0 & 63) as! u64))) == 0 { return false; }
    return is_keyword_exact(tok, li);
}

pure fn fnv1a_bytes(s: const u8[:], seed: u64 = 14695981039346656037) -> u64 {
    return fnv1a_64(s, seed);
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
        let cl = CF_ASCII[c as i64];
        if (cl & CF_WS) != 0 {
            i += 1;
            while i < n && (CF_ASCII[src[i] as i64] & CF_WS) != 0 { i += 1; }
            continue;
        }
        // Line comments: `//` (Goose/JS/TS/C/Rust), `#` (Python), `\*` (TLA+)
        if (c == '/' && i + 1 < n && src[i + 1] == '/') ||
           (lang == LANG_PY && c == '#') ||
           (lang == LANG_TLA && c == '\\' && i + 1 < n && src[i + 1] == '*') {
            let nl = find_byte(src[i + 1..], '\n');
            i = if nl >= 0 { i + 1 + nl } else { n };
            continue;
        }
        // Block comments: `/* ... */` or TLA+ `(* ... *)` (`CP-182` 64B AVX2 `vsimd::skip_pair64`)
        if c == '/' && i + 1 < n && src[i + 1] == '*' {
            let end_p = vsimd::skip_pair64(src, i + 2, '*', '/');
            i = min(n, end_p + 2);
            continue;
        }
        if lang == LANG_TLA && c == '(' && i + 1 < n && src[i + 1] == '*' {
            let end_p = vsimd::skip_pair64(src, i + 2, '*', ')');
            i = min(n, end_p + 2);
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
            while i < n && (CF_ASCII[src[i] as i64] & CF_NUM) != 0 { i += 1; }
            th = 0x4E554D; // "NUM"
        } else if (cl & CF_ID_ST) != 0 {
            let st = i;
            var h: u64 = ((14695981039346656037 as u64) ^ c) * 1099511628211;
            i += 1;
            while i < n && (CF_ASCII[src[i] as i64] & CF_ID_CT) != 0 {
                h = (h ^ src[i]) * 1099511628211;
                i += 1;
            }
            if is_keyword_hashed(src[st..i], lang, h) {
                th = h;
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

// ---- Stage 49A: Lean Polyglot Lexical/Brace Symbol Outliner & Comment-Immune Structural Hash ----
// Shared by `packages/gfork_mem/code_index.goose` AND `tools/cli/gfd.goose --map` (`CP-171c`).
const SYM_FN:    u8 = 1;
const SYM_TYPE:  u8 = 2;
const SYM_CONST: u8 = 3;
const SYM_MOD:   u8 = 4;

struct OutlineSym {
    kind:     u8  = 0,
    line:     i32 = 0,
    name_off: i32 = 0,
    name_len: i32 = 0,
    sig_hash: u64 = 0,
}

// Comment- and whitespace-immune 64-bit structural hash of a source buffer (0% false invalidation on
// comment/formatting edits; flips deterministically on any semantic token edit).
fn ast_structural_hash(src: const u8[:], lang: i64) -> u64 {
    var h: u64 = 0xCBF29CE484222325;
    var i: i64 = 0;
    let n = src.len;
    while i < n {
        let c = src[i];
        let cl = CF_ASCII[c as i64];
        if (cl & CF_WS) != 0 {
            i += 1;
            while i < n && (CF_ASCII[src[i] as i64] & CF_WS) != 0 { i += 1; }
            continue;
        }
        if (c == '/' && i + 1 < n && src[i + 1] == '/') ||
           (lang == LANG_PY && c == '#') ||
           (lang == LANG_TLA && c == '\\' && i + 1 < n && src[i + 1] == '*') {
            let nl = find_byte(src[i + 1..], '\n');
            i = if nl >= 0 { i + 1 + nl } else { n };
            continue;
        }
        if c == '/' && i + 1 < n && src[i + 1] == '*' {
            i = min(n, vsimd::skip_pair64(src, i + 2, '*', '/') + 2);
            continue;
        }
        if lang == LANG_TLA && c == '(' && i + 1 < n && src[i + 1] == '*' {
            i = min(n, vsimd::skip_pair64(src, i + 2, '*', ')') + 2);
            continue;
        }
        if c == '"' || c == '\'' || c == '`' {
            let q = c;
            let st = i;
            i += 1;
            while i < n {
                if src[i] == '\\' { i = min(n, i + 2); continue; }
                if src[i] == q { i += 1; break; }
                i += 1;
            }
            h = (h ^ fnv1a_bytes(src[st..i])) * 0x100000001B3;
            continue;
        }
        if (cl & CF_ID_ST) != 0 {
            let st = i;
            i += 1;
            while i < n && (CF_ASCII[src[i] as i64] & CF_ID_CT) != 0 { i += 1; }
            h = (h ^ fnv1a_bytes(src[st..i])) * 0x100000001B3;
            continue;
        }
        h = (h ^ c) * 0x100000001B3;
        i += 1;
    }
    return mix64(h);
}

pure fn sym_kind_tag(k: u8) -> const u8[:] {
    if k == SYM_FN    { return "fn"; }
    if k == SYM_TYPE  { return "type"; }
    if k == SYM_CONST { return "const"; }
    if k == SYM_MOD   { return "mod"; }
    return "sym";
}

// Fast 1-pass polyglot symbol outliner (Goose, JS/TS, C/C++, Rust, Python, TLA+, C#, Go, Java, CSS).
// Appends symbol names into `name_buf` and metadata into `syms`. Zero regex, zero C deps.
fn outline_symbols(src: const u8[:], lang: i64, name_buf: u8[>..]&, syms: OutlineSym[>..]&,
                   max_syms: i64 = 256) {
    var pos: i64 = 0;
    var lno: i64 = 0;
    let n = src.len;
    var in_block_comment = false;
    while pos < n && syms.len < max_syms {
        lno += 1;
        let nl = find_byte(src[pos..], '\n');
        let le_raw = if nl >= 0 { pos + nl } else { n };
        let le = if le_raw > pos && src[le_raw - 1] == '\r' { le_raw - 1 } else { le_raw };
        let line = src[pos..le];
        pos = if nl >= 0 { le_raw + 1 } else { n };

        var p: i64 = 0;
        while p < line.len && (line[p] == ' ' || line[p] == '\t') { p += 1; }
        if p >= line.len { continue; }

        if in_block_comment {
            let end_p = if lang == LANG_TLA { vsimd::skip_pair64(line, p, '*', ')') }
                        else { vsimd::skip_pair64(line, p, '*', '/') };
            if end_p < line.len { in_block_comment = false; }
            continue;
        }
        if line[p] == '/' && p + 1 < line.len && line[p + 1] == '/' { continue; }
        if lang == LANG_PY && line[p] == '#' { continue; }
        if lang == LANG_TLA && line[p] == '\\' && p + 1 < line.len && line[p + 1] == '*' { continue; }
        if line[p] == '/' && p + 1 < line.len && line[p + 1] == '*' {
            if vsimd::skip_pair64(line, p + 2, '*', '/') >= line.len { in_block_comment = true; }
            continue;
        }
        if lang == LANG_TLA && line[p] == '(' && p + 1 < line.len && line[p + 1] == '*' {
            if vsimd::skip_pair64(line, p + 2, '*', ')') >= line.len { in_block_comment = true; }
            continue;
        }

        var kind: u8 = 0;
        var sym_s: i64 = -1;
        var sym_e: i64 = -1;
        var tok_idx: i64 = 0;
        var prev_s: i64 = -1;
        var prev_e: i64 = -1;

        if lang == LANG_CSS {
            if line[p] == '@' && starts_with(line[p..], "@keyframes") {
                var q = p + 10;
                while q < line.len && (line[q] == ' ' || line[q] == '\t') { q += 1; }
                let ns = q;
                while q < line.len && ((CF_ASCII[line[q] as i64] & CF_ID_CT) != 0 || line[q] == '-') { q += 1; }
                if q > ns { kind = SYM_TYPE; sym_s = ns; sym_e = q; }
            } else if (line[p] == '.' || line[p] == '#') && find_byte(line[p..], '{') >= 0 {
                var q = p + 1;
                let ns = p;
                while q < line.len && ((CF_ASCII[line[q] as i64] & CF_ID_CT) != 0 || line[q] == '-') { q += 1; }
                if q > p + 1 { kind = SYM_TYPE; sym_s = ns; sym_e = q; }
            }
            if kind != 0 && sym_s >= 0 && sym_e > sym_s {
                let noff = name_buf.len as! i32;
                name_buf.append(line[sym_s..sym_e]);
                syms.push(OutlineSym {
                    kind:     kind,
                    line:     lno as! i32,
                    name_off: noff,
                    name_len: (sym_e - sym_s) as! i32,
                    sig_hash: ast_structural_hash(line, lang),
                });
            }
            continue;
        }

        while p < line.len && tok_idx < 8 {
            while p < line.len && (line[p] == ' ' || line[p] == '\t') { p += 1; }
            if p >= line.len { break; }
            if lang == LANG_TLA && tok_idx <= 1 && (CF_ASCII[line[p] as i64] & CF_ID_ST) != 0 {
                let s0 = p;
                while p < line.len && (CF_ASCII[line[p] as i64] & CF_ID_CT) != 0 { p += 1; }
                let e0 = p;
                let w0 = line[s0..e0];
                if tok_idx == 0 && w0 == "LOCAL" { tok_idx += 1; continue; }
                if w0 == "MODULE" {
                    while p < line.len && (line[p] == ' ' || line[p] == '\t') { p += 1; }
                    let ms = p;
                    while p < line.len && (CF_ASCII[line[p] as i64] & CF_ID_CT) != 0 { p += 1; }
                    if p > ms { kind = SYM_MOD; sym_s = ms; sym_e = p; }
                    break;
                }
                if find_bytes(line[e0..], "==") >= 0 && !is_keyword(w0, LANG_TLA) {
                    kind = SYM_FN;
                    sym_s = s0;
                    sym_e = e0;
                }
                break;
            }
            if (CF_ASCII[line[p] as i64] & CF_ID_ST) == 0 { break; }
            let ts = p;
            while p < line.len && (CF_ASCII[line[p] as i64] & CF_ID_CT) != 0 { p += 1; }
            let w = line[ts..p];
            tok_idx += 1;

            if w == "fn" || w == "def" || w == "function" || w == "thread_fn" || w == "func" {
                kind = SYM_FN;
            } else if w == "struct" || w == "enum" || w == "class" || w == "interface" ||
                      w == "trait" || w == "type" || w == "record" {
                kind = SYM_TYPE;
            } else if (w == "const" || ((lang == LANG_JS || lang == LANG_TS) && (w == "let" || w == "var"))) && tok_idx <= 2 {
                // JS/TS arrow functions (`const foo = (...) =>`) classify as `SYM_FN` instead of `SYM_CONST`!
                let ar = find_bytes(line[p..], "=>");
                let eq = find_byte(line[p..], '=');
                if (lang == LANG_JS || lang == LANG_TS) && ar >= 0 && eq >= 0 && eq < ar {
                    kind = SYM_FN;
                } else if w == "const" {
                    kind = SYM_CONST;
                }
            } else if w == "namespace" || w == "mod" || w == "module" || w == "package" {
                kind = SYM_MOD;
            } else if kind != 0 {
                sym_s = ts;
                sym_e = p;
                break;
            } else {
                prev_s = ts;
                prev_e = p;
                if p < line.len && line[p] == '(' && tok_idx >= 2 &&
                   !is_keyword(w, lang) && prev_s >= 0 && line[0] != ' ' && line[0] != '\t' {
                    kind = SYM_FN;
                    sym_s = prev_s;
                    sym_e = prev_e;
                    break;
                }
            }
            if kind != 0 {
                while p < line.len && (line[p] == ' ' || line[p] == '\t' || line[p] == '*') { p += 1; }
                // Go receiver method: `func (r *Recv) Name(...)` -> skip `(...)` receiver to capture `Name`.
                if w == "func" && p < line.len && line[p] == '(' {
                    var depth: i64 = 1;
                    p += 1;
                    while p < line.len && depth > 0 {
                        if line[p] == '(' { depth += 1; }
                        else if line[p] == ')' { depth -= 1; }
                        p += 1;
                    }
                    while p < line.len && (line[p] == ' ' || line[p] == '\t') { p += 1; }
                }
                let ns = p;
                while p < line.len && ((CF_ASCII[line[p] as i64] & CF_ID_CT) != 0 || line[p] == ':') { p += 1; }
                if p > ns && !is_keyword(line[ns..p], lang) {
                    sym_s = ns;
                    sym_e = p;
                }
                break;
            }
        }
        if kind != 0 && sym_s >= 0 && sym_e > sym_s {
            let noff = name_buf.len as! i32;
            name_buf.append(line[sym_s..sym_e]);
            syms.push(OutlineSym {
                kind:     kind,
                line:     lno as! i32,
                name_off: noff,
                name_len: (sym_e - sym_s) as! i32,
                sig_hash: ast_structural_hash(line, lang),
            });
        }
    }
}
