// Stage 40C: Flat (`depth = 1`, leaf-only, `Spec/Impl < 0.3x`) Hermetic `synth` Engine
// (0 C++ LOC, 100% `--comptime-pure --comptime-strict` compatible via `#import_file "gfork.synth.lock"` + `#insert #run`).
//
// Lockfile wire format (`gfork.synth.lock`):
//   # gfork.synth.lock v1
//   @entry <key> <spec_len> <impl_len> <arx256_hex_64>
//   <leaf pure-Goose implementation lines>
//   @end
namespace gfork_evolve;

pure fn synth_rotl64(x: u64, k: u64) -> u64 {
    return (x << k) | (x >> (64 - k));
}

// 100% `pure fn` 256-bit ARX sponge with domain-separated `10*` padding (`0x80` delimiter + length in capacity lane `s3`,
// NEVER mixed into rate lane `s0` before absorption -> zero trivial collisions!). Passes `--comptime-pure --comptime-strict`!
pure fn synth_hash256(data: const u8[:]) -> u64[4] {
    var s0: u64 = 0x6A09E667F3BCC908;
    var s1: u64 = 0xBB67AE8584CAA73B;
    var s2: u64 = 0x3C6EF372FE94F82B;
    var s3: u64 = 0xA54FF53A5F1D36F1 ^ (data.len as! u64);
    let n = data.len;
    var i: i64 = 0;
    while i <= n {
        var lane: u64 = 0;
        var b: i64 = 0;
        while b < 8 {
            let pos = i + b;
            let byte_v: u64 = if pos < n {
                data[pos]
            } else if pos == n {
                0x80 // `10*` pad delimiter bit
            } else {
                0
            };
            lane |= byte_v << ((b * 8) as! u64);
            b += 1;
        }
        s0 ^= lane;
        for _ in 0..4 {
            s0 += s1; s1 = synth_rotl64(s1, 13) ^ s0; s0 = synth_rotl64(s0, 32);
            s2 += s3; s3 = synth_rotl64(s3, 16) ^ s2;
            s0 += s3; s3 = synth_rotl64(s3, 21) ^ s0;
            s2 += s1; s1 = synth_rotl64(s1, 17) ^ s2; s2 = synth_rotl64(s2, 32);
        }
        if i + 8 > n { break; }
        i += 8;
    }
    s2 ^= 0xFF ^ (n as! u64);
    for _ in 0..8 {
        s0 += s1; s1 = synth_rotl64(s1, 13) ^ s0; s0 = synth_rotl64(s0, 32);
        s2 += s3; s3 = synth_rotl64(s3, 16) ^ s2;
        s0 += s3; s3 = synth_rotl64(s3, 21) ^ s0;
        s2 += s1; s1 = synth_rotl64(s1, 17) ^ s2; s2 = synth_rotl64(s2, 32);
    }
    return [s0, s1, s2, s3];
}

pure fn synth_hash256_to_hex(h: u64[4]) -> u8[64] {
    let hex_ch: const u8[:] = "0123456789abcdef";
    var out: u8[64] = [0; 64];
    for w in 0..4 {
        let v = h[w];
        for n in 0..16 {
            let nib = ((v >> (((15 - n) * 4) as! u64)) & 15) as i64;
            out[w * 16 + n] = hex_ch[nib];
        }
    }
    return out;
}

pure fn synth_has_sub(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if hay.len < needle.len { return false; }
    var i: i64 = 0;
    while i + needle.len <= hay.len {
        var ok = true;
        for j in 0..needle.len {
            if hay[i + j] != needle[j] { ok = false; break; }
        }
        if ok { return true; }
        i += 1;
    }
    return false;
}

pure fn synth_bytes_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in 0..a.len {
        if a[i] != b[i] { return false; }
    }
    return true;
}

pure fn synth_is_id_start(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

pure fn synth_is_id_cont(c: u8) -> bool {
    return synth_is_id_start(c) || (c >= '0' && c <= '9');
}

// Skips whitespace (` `, `\t`, `\r`, `\n`), `//` line comments, and nested `/* /* ... */ */` block comments.
// Returns `(next_pos, ok)`; `ok == false` on unterminated block comment (fail-closed!).
pure fn synth_skip_ws_comments(src: const u8[:], start: i64) -> i64, bool {
    var i = start;
    let n = src.len;
    while i < n {
        let ch = src[i];
        if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
            i += 1;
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
                    i += 1;
                }
            }
            if depth != 0 { return n, false; }
            continue;
        }
        break;
    }
    return i, true;
}

// Skips `"..."`, `"""..."""`, or `'...'` literal starting at `start` (respecting `\\` escapes).
// Returns `(next_pos, ok)`; `ok == false` on unterminated literal (fail-closed!).
pure fn synth_skip_literal(src: const u8[:], start: i64) -> i64, bool {
    let n = src.len;
    if start >= n { return start, true; }
    let q = src[start];
    if q == '"' && start + 2 < n && src[start + 1] == '"' && src[start + 2] == '"' {
        var i = start + 3;
        while i + 2 < n {
            if src[i] == '"' && src[i + 1] == '"' && src[i + 2] == '"' {
                return i + 3, true;
            }
            i += 1;
        }
        return n, false;
    }
    if q == '"' || q == '\'' {
        var i = start + 1;
        while i < n {
            if src[i] == '\\' {
                if i + 1 >= n { return n, false; }
                i += 2;
                continue;
            }
            if src[i] == q { return i + 1, true; }
            if src[i] == '\n' { return n, false; }
            i += 1;
        }
        return n, false;
    }
    return start, true;
}

pure fn synth_hex_val(b: u8) -> i64 {
    if b >= '0' && b <= '9' { return b - '0'; }
    if b >= 'a' && b <= 'f' { return 10 + (b - 'a'); }
    if b >= 'A' && b <= 'F' { return 10 + (b - 'A'); }
    return -1;
}

// Detects `${` string interpolation inside `"..."` or `"""..."""` (decoding `\xHH` escapes identically to `src/lexer.h`!).
pure fn synth_literal_has_interp(src: const u8[:], start: i64, end: i64) -> bool {
    if start >= end || src[start] != '"' { return false; }
    let is_triple = (end - start >= 6) && src[start + 1] == '"' && src[start + 2] == '"';
    if is_triple {
        var k = start + 3;
        let stop = end - 3;
        while k + 1 < stop {
            if src[k] == '$' && src[k + 1] == '{' { return true; }
            k += 1;
        }
        return false;
    }
    var k = start + 1;
    let stop = end - 1;
    var prev_dollar = false;
    while k < stop {
        var decoded: u8 = src[k];
        if decoded == '\\' {
            if k + 1 >= stop { return true; }
            let e = src[k + 1];
            if e == 'x' {
                if k + 3 >= stop { return true; }
                let hi = synth_hex_val(src[k + 2]);
                let lo = synth_hex_val(src[k + 3]);
                if hi < 0 || lo < 0 { return true; }
                decoded = ((hi << 4) | lo) as! u8;
                k += 4;
            } else if e == 'n'  { decoded = '\n'; k += 2; }
            else if e == 't'    { decoded = '\t'; k += 2; }
            else if e == 'r'    { decoded = '\r'; k += 2; }
            else if e == '0'    { decoded = 0;    k += 2; }
            else if e == '\\'   { decoded = '\\'; k += 2; }
            else if e == '"'    { decoded = '"';  k += 2; }
            else if e == '\''   { decoded = '\''; k += 2; }
            else                { return true; }
        } else {
            k += 1;
        }
        if prev_dollar && decoded == '{' { return true; }
        prev_dollar = (decoded == '$');
    }
    return false;
}

// Lexer-aware depth = 1, leaf-only enforcement (mirrors `src/lexer.h` & `src/parser.h`):
//   - Rejects line-1 `#!` POSIX shebangs (prevents lexer line-1 skip desync!)
//   - Properly scans `"..."`, `"""..."""`, `'...'`, `//`, and nested `/* /* ... */ */` (fail-closed if unterminated!)
//   - Rejects `${...}` string interpolation (incl. `\x24\x7b`), tagged strings (`tag"..."`/`#tag"..."`),
//     `import`, `extern`, `export`, `trusted`, `synth_splice`, and all codegen/import/platform `#` directives!
pure fn synth_is_leaf_flat(src: const u8[:]) -> bool {
    if src.len == 0 { return false; }
    let n = src.len;
    if n >= 2 && src[0] == '#' && src[1] == '!' { return false; }
    var i: i64 = 0;
    while i < n {
        let next_i, ws_ok = synth_skip_ws_comments(src, i);
        if !ws_ok { return false; }
        i = next_i;
        if i >= n { break; }
        let ch = src[i];
        if ch == '"' || ch == '\'' {
            let lit_end, lit_ok = synth_skip_literal(src, i);
            if !lit_ok { return false; }
            if ch == '"' && synth_literal_has_interp(src, i, lit_end) { return false; }
            i = lit_end;
            continue;
        }
        // Check `#directive` (skipping ALL whitespace & nested comments after `#`, plus `#tag"..."` macros!)
        if ch == '#' {
            let after_h, h_ok = synth_skip_ws_comments(src, i + 1);
            if !h_ok { return false; }
            var j = after_h;
            let ds = j;
            while j < n && synth_is_id_cont(src[j]) { j += 1; }
            let dir = src[ds..j];
            if synth_bytes_eq(dir, "insert") || synth_bytes_eq(dir, "run") ||
               synth_bytes_eq(dir, "check") || synth_bytes_eq(dir, "import") ||
               synth_bytes_eq(dir, "import_file") || synth_bytes_eq(dir, "import_dir") ||
               synth_bytes_eq(dir, "platform") || synth_bytes_eq(dir, "c_header") ||
               synth_bytes_eq(dir, "link") {
                return false;
            }
            // Reject comptime tagged-string macros `#tag"..."` / `#tag"""..."""`!
            if dir.len > 0 {
                let after_d, d_ok = synth_skip_ws_comments(src, j);
                if !d_ok { return false; }
                if after_d < n && src[after_d] == '"' { return false; }
            }
            i = if j > i { j } else { i + 1 };
            continue;
        }
        // Check identifier tokens (`import`, `extern`, `export`, `trusted`, `synth_splice`) and tagged strings (`tag"..."`)
        if synth_is_id_start(ch) {
            let s = i;
            while i < n && synth_is_id_cont(src[i]) { i += 1; }
            let tok = src[s..i];
            if i < n && src[i] == '"' { return false; } // Reject `tag"..."` / `tag"""..."""` tagged strings!
            if synth_bytes_eq(tok, "import") || synth_bytes_eq(tok, "extern") ||
               synth_bytes_eq(tok, "export") || synth_bytes_eq(tok, "trusted") ||
               synth_bytes_eq(tok, "synth_splice") {
                return false;
            }
            continue;
        }
        i += 1;
    }
    return true;
}

// Strict overflow-safe `Spec/Impl < 0.3x` anti-bloat invariant!
pure fn synth_spec_ratio_ok(spec_len: i64, impl_len: i64) -> bool {
    if spec_len <= 0 || impl_len <= 0 || spec_len >= impl_len { return false; }
    if impl_len > 100000000 { return false; }
    return spec_len * 10 < impl_len * 3;
}

pure fn synth_parse_u64(s: const u8[:]) -> i64, bool {
    if s.len == 0 || s.len > 17 { return 0, false; }
    var acc: i64 = 0;
    for b in s {
        if b < '0' || b > '9' { return 0, false; }
        if acc > 90000000000000000 { return 0, false; }
        acc = acc * 10 + (b - '0');
    }
    return acc, true;
}

pure fn synth_valid_key(key: const u8[:]) -> bool {
    if key.len == 0 || key.len > 128 { return false; }
    for b in key {
        if b <= 32 || b >= 127 { return false; }
    }
    return true;
}

pure fn synth_body_has_reserved_line(norm: const u8[:]) -> bool {
    var pos: i64 = 0;
    let n = norm.len;
    while pos < n {
        var eol = pos;
        while eol < n && norm[eol] != '\n' { eol += 1; }
        let ln = norm[pos..eol];
        if synth_bytes_eq(ln, "@end") { return true; }
        if ln.len >= 7 && synth_bytes_eq(ln[0..7], "@entry ") { return true; }
        pos = if eol < n { eol + 1 } else { n };
    }
    return false;
}

pure fn synth_digest_eq_hex(dig: u64[4], hex64: const u8[:]) -> bool {
    let want = synth_hash256_to_hex(dig);
    return synth_bytes_eq(want[..], hex64);
}

// Pure lockfile lookup + 256-bit ARX sponge & leaf/ratio verification (100% `pure fn`: works inside
// `#insert #run` under `--comptime-pure --comptime-strict` with ZERO filesystem, network, or `&`-ref writes!).
pure fn synth_lookup_verified(lock_bytes: const u8[:], key: const u8[:]) -> u8[>..], u8[>..], bool {
    var out_impl: u8[>..] = [];
    var out_hex: u8[>..] = [];
    if !synth_valid_key(key) { return out_impl, out_hex, false; }
    var pos: i64 = 0;
    let n = lock_bytes.len;
    while pos < n {
        var eol = pos;
        while eol < n && lock_bytes[eol] != '\n' { eol += 1; }
        var line_end = eol;
        if line_end > pos && lock_bytes[line_end - 1] == '\r' { line_end -= 1; }
        let ln = lock_bytes[pos..line_end];
        pos = if eol < n { eol + 1 } else { n };

        // Header line: `@entry <key> <spec_len> <impl_len> <arx256_hex_64>`
        if ln.len > 7 && synth_bytes_eq(ln[0..7], "@entry ") {
            var p: i64 = 7;
            var k_end = p;
            while k_end < ln.len && ln[k_end] != ' ' { k_end += 1; }
            let ekey = ln[p..k_end];
            p = k_end + 1;
            var s_end = p;
            while s_end < ln.len && ln[s_end] != ' ' { s_end += 1; }
            let s_tok = if p < ln.len { ln[p..s_end] } else { ln[0..0] };
            p = s_end + 1;
            var i_end = p;
            while i_end < ln.len && ln[i_end] != ' ' { i_end += 1; }
            let i_tok = if p < ln.len { ln[p..i_end] } else { ln[0..0] };
            p = i_end + 1;
            let h_tok = if p < ln.len { ln[p..ln.len] } else { ln[0..0] };

            let body_start = pos;
            var body_end = pos;
            var found_end = false;
            while pos < n {
                var beol = pos;
                while beol < n && lock_bytes[beol] != '\n' { beol += 1; }
                var bl_end = beol;
                if bl_end > pos && lock_bytes[bl_end - 1] == '\r' { bl_end -= 1; }
                if synth_bytes_eq(lock_bytes[pos..bl_end], "@end") {
                    body_end = pos;
                    pos = if beol < n { beol + 1 } else { n };
                    found_end = true;
                    break;
                }
                pos = if beol < n { beol + 1 } else { n };
            }
            if !found_end { return out_impl, out_hex, false; }
            if synth_bytes_eq(ekey, key) {
                let slen, sok = synth_parse_u64(s_tok);
                let ilen, iok = synth_parse_u64(i_tok);
                if !sok || !iok || h_tok.len != 64 { return out_impl, out_hex, false; }
                // Normalize CRLF -> LF into `out_impl` so Windows & Linux produce identical 256-bit digests!
                var bi = body_start;
                while bi < body_end {
                    let ch = lock_bytes[bi];
                    if ch != '\r' { out_impl.push(ch); }
                    bi += 1;
                }
                if out_impl.len != ilen { out_impl.clear(); return out_impl, out_hex, false; }
                if !synth_spec_ratio_ok(slen, ilen) || !synth_is_leaf_flat(out_impl[..]) {
                    out_impl.clear();
                    return out_impl, out_hex, false;
                }
                let dig = synth_hash256(out_impl[..]);
                if !synth_digest_eq_hex(dig, h_tok) {
                    out_impl.clear();
                    return out_impl, out_hex, false;
                }
                out_hex.append(h_tok);
                return out_impl, out_hex, true;
            }
        }
    }
    return out_impl, out_hex, false;
}

// Hermetic `#insert #run emit(gfork_evolve::synth_splice(LOCK, "key")[..]);` entrypoint (100% pure, fail-closed!).
pure fn synth_splice(lock_bytes: const u8[:], key: const u8[:]) -> u8[>..] {
    let code, _, ok = synth_lookup_verified(lock_bytes, key);
    assert(ok);
    return code;
}

// Appends a signed `@entry` block into `out` (enforces flat depth=1 leaf, `Spec/Impl < 0.3x`,
// strict printable ASCII key, and zero `@end`/`@entry ` delimiter smuggling!).
fn synth_make_lock_entry(key: const u8[:], spec_src: const u8[:], impl_src: const u8[:], out: u8[>..]&) -> bool {
    if !synth_valid_key(key) { return false; }
    var norm: u8[>..] = [];
    for b in impl_src { if b != '\r' { norm.push(b); } }
    if norm.len > 0 && norm[norm.len - 1] != '\n' { norm.push('\n'); }
    if !synth_is_leaf_flat(norm[..]) || !synth_spec_ratio_ok(spec_src.len, norm.len) { return false; }
    if synth_body_has_reserved_line(norm[..]) { return false; }
    let dig_hex = synth_hash256_to_hex(synth_hash256(norm[..]));
    if out.len == 0 { out.append("# gfork.synth.lock v1\n"); }
    out.append(str("@entry ", key, " ", spec_src.len, " ", norm.len, " ", dig_hex[..], "\n")[..]);
    out.append(norm[..]);
    out.append("@end\n");
    return true;
}

// `--eject` escape hatch: materializes plain human-readable Goose source with provenance header.
fn synth_eject(lock_bytes: const u8[:], key: const u8[:], out_src: u8[>..]&) -> bool {
    out_src.clear();
    let body, hex, ok = synth_lookup_verified(lock_bytes, key);
    if !ok { return false; }
    out_src.append(str("// Ejected from gfork.synth.lock (key=", key, ", digest256=", hex[..], ")\n")[..]);
    out_src.append(body[..]);
    return true;
}
