// Phase 46 / Stage 46A: Zero-Tax Production Record-and-Replay (`tools/replay.goose`).
//
// Reuses production `gfork_core` WAL frames & `s3_dr` snapshots (`0%` prod overhead) to:
//   1. Pull a `<10 ms` CoW slice via `s3_dr::pull_cow_replay_slice` (or local `.wal` dump), fetching ONLY touched chunks.
//   2. Fail-closed GDPR & `#secret`/`#pii` Scrubbing Gate: scans `--target <app.goose>` for `#pii`/`#secret` field &
//      whole-struct annotations (plus built-in secret prefixes `dek:`/`sid:`/`rt_used:`/`password`/`secret`/`token`/
//      `api_key`), redacting secrets to `"<REDACTED_SECRET>"` and deterministically pseudonymizing PII via keyed BLAKE3
//      (`"pii_<16hex>"` with per-run CSPRNG or `GFORK_REPLAY_SALT` salt) BEFORE writing any local file!
//   3. Replays the exact WAL/command slice locally in `<5 ms`, shrinks failing sequences (`50,000 -> <= 5` ops) via
//      `sim::shrink_ops_ddmin`, emits a Mermaid sequence diagram (`trace_ir::emit_mermaid_seq`), and generates a
//      permanent, compilable `@spec::scenario` regression test (escaping `${` and comments against code injection)!
//
// Usage:
//   goose run tools/replay.goose -- --selftest
//   goose run tools/replay.goose -- --branch <src> [--replay-branch <dst> --signer-key <64B>] \
//       [--signer-pub <32B>] [--aead-key-hex <64hex> --tenant-id <N> --epoch <N>] \
//       --lsn <start..end> --s3-endpoint <http://host:port> --bucket <bkt> [--allow-local] \
//       [--access-key AK] [--secret-key SK] [--target <app.goose>] \
//       [--out-scenario <repro.goose>] [--out-mermaid <repro.mmd>] \
//       [--inv-mode kv_neg_bal|val_contains] [--inv-arg <arg>] [--format=text|json]
//   goose run tools/replay.goose -- --wal <local.wal> --lsn <start..end> [--target <app.goose>] ...
import std, os, fs, proc, time, sim, binary, csr, dictionary, blake3, cas, json, trace_ir, s3, gfork_core, storage_sim, tls_crypto, s3_dr;
import gfork_mem.sdlc, gfork_mem.sdlc_meta;

const SCRUB_PII:    u8 = 1;
const SCRUB_SECRET: u8 = 2;

struct ReplayConfig {
    selftest:     bool = false,
    format_json:  bool = false,
    allow_local:  bool = false,
    flight_ring:  bool = false,
    log_friction: bool = false,
    start_lsn:    u64  = 1,
    end_lsn:      u64  = gfork_core::U64_MAX,
    inv_mode:     i64  = 0, // 0 = kv_neg_bal, 1 = val_contains
    tenant_id:    u64  = 0,
    epoch:        u64  = 1,
}

pure fn is_ident_char(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

pure fn is_ws(c: u8) -> bool {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

pure fn ascii_lower(b: u8) -> u8 {
    return if b >= 'A' && b <= 'Z' { b + 32 } else { b };
}

pure fn eq_ci(a: const u8[:], b_lower: const u8[:]) -> bool {
    if a.len != b_lower.len { return false; }
    for i in 0..a.len {
        if ascii_lower(a[i]) != b_lower[i] { return false; }
    }
    return true;
}

pure fn hex_nibble(c: u8) -> i64 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return c - 'a' + 10; }
    if c >= 'A' && c <= 'F' { return c - 'A' + 10; }
    return -1;
}

fn hex_decode_32(hex: const u8[:], out: u8[32]&) -> bool {
    if hex.len != 64 { return false; }
    for i in 0..32 {
        let hi = hex_nibble(hex[i * 2]);
        let lo = hex_nibble(hex[i * 2 + 1]);
        if hi < 0 || lo < 0 { return false; }
        out[i] = ((hi << 4) | lo) as! u8;
    }
    return true;
}

fn hex_append_bytes(src: const u8[:], out: u8[>..]&) {
    let hex = "0123456789abcdef";
    for b in src {
        out.push(hex[((b >> 4) & 15) as i64]);
        out.push(hex[(b & 15) as i64]);
    }
}

pure fn trim_ascii(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b = s.len;
    while a < b && is_ws(s[a]) { a += 1; }
    while b > a && is_ws(s[b - 1]) { b -= 1; }
    return s[a..b];
}

// Stage 47B (`CP-166`): 64-bit first-byte rule bloom mask + deduplicated `SeenRaw` set (`10-100x` on PII-dense replays).
pure fn rule_first_bit(b: u8) -> u64 {
    let lo = ascii_lower(b);
    return (1 as u64) << (lo & 63);
}

pure inline fn fnv1a_raw(s: const u8[:]) -> u64 {
    return fnv1a_64(s) ^ ((s.len as! u64) << 48);
}

// Registers a field name into `(fields, kinds)`, upgrading `SCRUB_PII -> SCRUB_SECRET` if already present.
fn add_scrub_rule(fields: csr::CsrBytes&, kinds: u8[>..]&, name: const u8[:], kind: u8) {
    if name.len == 0 { return; }
    let n = csr::csr_len(fields);
    for i in 0..n {
        if eq_ci(csr::csr_get(fields, i), name) {
            if kind > kinds[i] { kinds[i] = kind; }
            return;
        }
    }
    var low: u8[>..] = [];
    for b in name { low.push(ascii_lower(b)); }
    let _ = csr::csr_push(fields, low[..]);
    kinds.push(kind);
}

pure fn build_rule_bloom(fields: const csr::CsrBytes&) -> u64 {
    var mask: u64 = 0;
    let n = csr::csr_len(fields);
    for i in 0..n {
        let f = csr::csr_get(fields, i);
        if f.len > 0 { mask |= rule_first_bit(f[0]); }
    }
    return mask;
}

// Skips whitespace, `// ...`, and nested `/* ... */` comments in Goose source text.
pure fn skip_ws_comments(src: const u8[:], pos_in: i64) -> i64 {
    var p = pos_in;
    while p < src.len {
        if is_ws(src[p]) { p += 1; continue; }
        if src[p] == '/' && p + 1 < src.len && src[p + 1] == '/' {
            p += 2;
            while p < src.len && src[p] != '\n' { p += 1; }
            continue;
        }
        if src[p] == '/' && p + 1 < src.len && src[p + 1] == '*' {
            p += 2;
            var depth: i64 = 1;
            while p + 1 < src.len && depth > 0 {
                if src[p] == '/' && src[p + 1] == '*' { depth += 1; p += 2; }
                else if src[p] == '*' && src[p + 1] == '/' { depth -= 1; p += 2; }
                else { p += 1; }
            }
            if depth > 0 { return src.len; }
            continue;
        }
        break;
    }
    return p;
}

// Skips `"..."`, `"""..."""`, or `'...'` string/char literal starting at `pos_in`.
pure fn skip_lit(src: const u8[:], pos_in: i64) -> i64 {
    var p = pos_in;
    if p >= src.len { return p; }
    if p + 2 < src.len && src[p] == '"' && src[p + 1] == '"' && src[p + 2] == '"' {
        p += 3;
        while p + 2 < src.len {
            if src[p] == '"' && src[p + 1] == '"' && src[p + 2] == '"' { return p + 3; }
            p += 1;
        }
        return src.len;
    }
    let q = src[p];
    p += 1;
    while p < src.len {
        if src[p] == '\\' && p + 1 < src.len { p += 2; continue; }
        if src[p] == q { return p + 1; }
        p += 1;
    }
    return src.len;
}

fn load_default_scrub_rules(fields: csr::CsrBytes&, kinds: u8[>..]&) {
    csr::csr_clear(fields);
    kinds.clear();
    add_scrub_rule(fields, kinds, "password", SCRUB_SECRET);
    add_scrub_rule(fields, kinds, "secret", SCRUB_SECRET);
    add_scrub_rule(fields, kinds, "api_key", SCRUB_SECRET);
    add_scrub_rule(fields, kinds, "token", SCRUB_SECRET);
    add_scrub_rule(fields, kinds, "private_key", SCRUB_SECRET);
    add_scrub_rule(fields, kinds, "access_token", SCRUB_SECRET);
    add_scrub_rule(fields, kinds, "refresh_token", SCRUB_SECRET);
    add_scrub_rule(fields, kinds, "code_verifier", SCRUB_SECRET);
    add_scrub_rule(fields, kinds, "cvv", SCRUB_SECRET);
    add_scrub_rule(fields, kinds, "pin", SCRUB_SECRET);
    add_scrub_rule(fields, kinds, "email", SCRUB_PII);
    add_scrub_rule(fields, kinds, "ssn", SCRUB_PII);
    add_scrub_rule(fields, kinds, "phone", SCRUB_PII);
    add_scrub_rule(fields, kinds, "full_name", SCRUB_PII);
}

// Loads default fail-closed GDPR/secret rules plus scans `--target <app.goose>` for `#pii`/`#secret`
// annotations (handling strings, `//` & `/* */` comments, chained `#note(...)`, and whole-struct annotations!).
fn load_scrub_rules(target_path: const u8[:], fields: csr::CsrBytes&, kinds: u8[>..]&) -> bool {
    load_default_scrub_rules(fields, kinds);

    if target_path.len == 0 { return true; }
    var src: u8[>..] = [];
    if !read_file(target_path, src) { return false; }

    // Stage 47B (`CP-166`): Cache ONLY compiled scrub-rule table in `.gfork/cas` (`replay_rules2`), NEVER raw PII/WAL!
    // Serializes ALL rules `0..csr_len(fields)` so default-field upgrades (e.g. `#secret email`) are preserved identically!
    var cas_dir: u8[>..] = [];
    cas::discover_base_dir(target_path, cas_dir);
    var rkey: u8[>..] = [];
    cas::key_hex("replay_rules2", src[..], rkey);
    var cached: u8[>..] = [];
    if cas::get(rkey[..], "rules", cached, cas_dir[..]) && cached.len > 0 {
        var pos: i64 = 0;
        var ok_cache = true;
        while pos < cached.len {
            var eol = pos;
            while eol < cached.len && cached[eol] != '\n' { eol += 1; }
            let line = cached[pos..eol];
            pos = eol + 1;
            if line.len == 0 { continue; }
            if line.len < 3 || line[1] != '\t' || (line[0] != '1' && line[0] != '2') {
                ok_cache = false;
                break;
            }
            add_scrub_rule(fields, kinds, line[2..], if line[0] == '2' { SCRUB_SECRET } else { SCRUB_PII });
        }
        if ok_cache { return true; }
        load_default_scrub_rules(fields, kinds);
    }

    var i: i64 = 0;
    while i < src.len {
        let p0 = skip_ws_comments(src[..], i);
        if p0 > i { i = p0; continue; }
        if src[i] == '"' || src[i] == '\'' { i = skip_lit(src[..], i); continue; }

        var kind: u8 = 0;
        var after = i;
        if i + 7 <= src.len && src[i..i + 7] == "#secret" && (i + 7 == src.len || !is_ident_char(src[i + 7])) {
            kind = SCRUB_SECRET;
            after = i + 7;
        } else if i + 4 <= src.len && src[i..i + 4] == "#pii" && (i + 4 == src.len || !is_ident_char(src[i + 4])) {
            kind = SCRUB_PII;
            after = i + 4;
        }
        if kind != 0 {
            var p = after;
            // Skip optional `(...)` args, whitespace/comments, and chained `#note(...)` / `@note(...)` annotations.
            loop {
                p = skip_ws_comments(src[..], p);
                if p < src.len && src[p] == '(' {
                    var pd: i64 = 1; p += 1;
                    while p < src.len && pd > 0 {
                        if src[p] == '"' || src[p] == '\'' { p = skip_lit(src[..], p); continue; }
                        if src[p] == '(' { pd += 1; } else if src[p] == ')' { pd -= 1; }
                        p += 1;
                    }
                    continue;
                }
                if p < src.len && (src[p] == '#' || src[p] == '@') {
                    p += 1;
                    while p < src.len && (is_ident_char(src[p]) || src[p] == ':') { p += 1; }
                    continue;
                }
                break;
            }
            // Handle whole-struct & whole-enum annotations (`#pii [root] [sealed] [soa] struct/enum Foo { ... }`).
            var is_struct_decl = false;
            var is_enum_decl = false;
            var scan = p;
            for _ in 0..4 {
                scan = skip_ws_comments(src[..], scan);
                let ws = scan;
                while scan < src.len && is_ident_char(src[scan]) { scan += 1; }
                let tok = src[ws..scan];
                if tok == "root" || tok == "sealed" || tok == "soa" { continue; }
                if tok == "struct" { is_struct_decl = true; }
                else if tok == "enum" { is_enum_decl = true; }
                break;
            }
            if is_struct_decl || is_enum_decl {
                while scan < src.len && src[scan] != '{' {
                    if src[scan] == '"' || src[scan] == '\'' { scan = skip_lit(src[..], scan); continue; }
                    scan = skip_ws_comments(src[..], scan);
                    if scan < src.len && src[scan] != '{' { scan += 1; }
                }
                if scan < src.len && src[scan] == '{' {
                    scan += 1;
                    var bd: i64 = 1;
                    while scan < src.len && bd > 0 {
                        scan = skip_ws_comments(src[..], scan);
                        if scan >= src.len { break; }
                        if src[scan] == '"' || src[scan] == '\'' { scan = skip_lit(src[..], scan); continue; }
                        if src[scan] == '{' { bd += 1; scan += 1; continue; }
                        if src[scan] == '}' { bd -= 1; scan += 1; continue; }
                        if (bd == 1 || (is_enum_decl && bd == 2)) && is_ident_char(src[scan]) {
                            let fs = scan;
                            while scan < src.len && is_ident_char(src[scan]) { scan += 1; }
                            let fe = scan;
                            let q = skip_ws_comments(src[..], scan);
                            if q < src.len && src[q] == ':' && (q + 1 >= src.len || src[q + 1] != ':') {
                                add_scrub_rule(fields, kinds, src[fs..fe], kind);
                            }
                            continue;
                        }
                        scan += 1;
                    }
                }
            } else {
                // Single field annotation (`ident : ...`).
                let id_s = p;
                while p < src.len && is_ident_char(src[p]) { p += 1; }
                let id_e = p;
                let q = skip_ws_comments(src[..], p);
                if id_e > id_s && q < src.len && src[q] == ':' && (q + 1 >= src.len || src[q + 1] != ':') {
                    add_scrub_rule(fields, kinds, src[id_s..id_e], kind);
                }
            }
            i = after;
            continue;
        }
        i += 1;
    }
    var ser: u8[>..] = [];
    for ri in 0..csr::csr_len(fields) {
        ser.push(if kinds[ri] == SCRUB_SECRET { '2' } else { '1' });
        ser.push('\t');
        ser.append(csr::csr_get(fields, ri));
        ser.push('\n');
    }
    if ser.len == 0 { ser.push('\n'); }
    let _ = cas::put(rkey[..], "rules", ser[..], cas_dir[..]);
    return true;
}

pure fn classify_field(fields: const csr::CsrBytes&, kinds: const u8[:], rule_bloom: u64, fname: const u8[:]) -> u8 {
    if fname.len == 0 || (rule_bloom & rule_first_bit(fname[0])) == 0 { return 0; }
    let n = csr::csr_len(fields);
    for i in 0..n {
        if eq_ci(fname, csr::csr_get(fields, i)) { return kinds[i]; }
    }
    return 0;
}

// Scans `:`-delimited key segments case-insensitively against compiled rules + built-in key prefixes
// (`dek`, `sid`, `rt_used`, `pii`), returning `(kind, colon_pos)` where `colon_pos` is the delimiter after the
// first sensitive segment (or `-1` if the whole key itself is a bare sensitive label).
pure fn classify_kv_key_seg(fields: const csr::CsrBytes&, kinds: const u8[:], rule_bloom: u64, key: const u8[:]) -> u8, i64 {
    var seg_s: i64 = 0;
    while seg_s <= key.len {
        var seg_e = seg_s;
        while seg_e < key.len && key[seg_e] != ':' { seg_e += 1; }
        let seg = key[seg_s..seg_e];
        var k: u8 = 0;
        if eq_ci(seg, "dek") || eq_ci(seg, "sid") || eq_ci(seg, "rt_used") {
            k = SCRUB_SECRET;
        } else if eq_ci(seg, "pii") {
            k = SCRUB_PII;
        } else {
            k = classify_field(fields, kinds, rule_bloom, seg);
        }
        if k != 0 {
            return k, if seg_e < key.len { seg_e } else { -1 };
        }
        if seg_e >= key.len { break; }
        seg_s = seg_e + 1;
    }
    return 0, -1;
}

// Single canonical redaction / deterministic keyed-BLAKE3 pseudonymization emitter (zero duplication!).
// Records ALL unique non-empty raw sensitive values (`len >= 1`) in `seen_raw` (deduped via `seen_dedup`) for fail-closed leak audit!
fn emit_scrubbed(kind: u8, salt: const u8[:], fname: const u8[:], raw_v: const u8[:],
                 out: u8[>..]&, seen_raw: csr::CsrBytes&, seen_dedup: dictionary<u64, i64>&,
                 pii_cnt: i64&, sec_cnt: i64&) {
    if raw_v.len > 0 {
        let rh = fnv1a_raw(raw_v);
        let first_idx = seen_dedup.get(rh);
        if !first_idx {
            let new_idx = csr::csr_push(seen_raw, raw_v);
            let _ = seen_dedup.insert(rh, new_idx);
        } else {
            let idx = first_idx;
            if idx < 0 || idx >= csr::csr_len(seen_raw) || csr::csr_get(seen_raw, idx) != raw_v {
                // Hash collision fallback: exact check across all lengths so zero secrets are ever dropped.
                var dup = false;
                for i in 0..csr::csr_len(seen_raw) {
                    if csr::csr_get(seen_raw, i) == raw_v { dup = true; break; }
                }
                if !dup { let _ = csr::csr_push(seen_raw, raw_v); }
            }
        }
    }
    if kind == SCRUB_SECRET {
        out.append("<REDACTED_SECRET>");
        sec_cnt += 1;
    } else {
        var mat: u8[>..] = [];
        mat.append(salt);
        mat.push(0);
        mat.append(fname);
        mat.push(0);
        mat.append(raw_v);
        let dig = blake3::derive_key("gfork.replay.pii.v1", mat[..]);
        secure_zero(mat[..]);
        out.append("pii_");
        hex_append_bytes(dig[..8], out);
        pii_cnt += 1;
    }
}

// Scrubs sensitive tails embedded inside KV keys (e.g. `dek:<raw>`, `tenant1:email:<raw>`, `tax_id:<raw>`).
fn scrub_key(fields: const csr::CsrBytes&, kinds: const u8[:], rule_bloom: u64, key: const u8[:], salt: const u8[:],
             out: u8[>..]&, seen_raw: csr::CsrBytes&, seen_dedup: dictionary<u64, i64>&, pii_cnt: i64&, sec_cnt: i64&) {
    out.clear();
    let kk, col = classify_kv_key_seg(fields, kinds, rule_bloom, key);
    if kk == 0 {
        out.append(key);
        return;
    }
    if col >= 0 {
        out.append(key[..col + 1]);
        let tail = key[col + 1..];
        if tail.len > 0 {
            emit_scrubbed(kk, salt, key[..col], tail, out, seen_raw, seen_dedup, pii_cnt, sec_cnt);
        }
        return;
    }
    // Bare key name with no `:tail` — keep label intact (value is scrubbed by `scrub_payload`).
    out.append(key);
}

// Unescapes JSON string key (handling `\"`, `\\`, `\u00XX` ASCII) so `"\u0065mail"` never bypasses `classify_field`!
fn json_unescape_key(raw: const u8[:], out: u8[>..]&) {
    out.clear();
    var i: i64 = 0;
    while i < raw.len {
        if raw[i] == '\\' && i + 1 < raw.len {
            let nx = raw[i + 1];
            if nx == 'u' && i + 5 < raw.len {
                let d0 = hex_nibble(raw[i + 2]);
                let d1 = hex_nibble(raw[i + 3]);
                let d2 = hex_nibble(raw[i + 4]);
                let d3 = hex_nibble(raw[i + 5]);
                if d0 == 0 && d1 == 0 && d2 >= 0 && d3 >= 0 {
                    out.push(((d2 << 4) | d3) as! u8);
                    i += 6;
                    continue;
                }
            }
            out.push(nx);
            i += 2;
            continue;
        }
        out.push(raw[i]);
        i += 1;
    }
}

// Scans a JSON payload (starting after leading whitespace at `{` or `[`), scrubbing every sensitive field value
// (including nested objects/arrays while properly skipping quoted strings!) and advancing past benign string tokens.
fn scrub_json_into(val: const u8[:], salt: const u8[:], fields: const csr::CsrBytes&, kinds: const u8[:],
                   rule_bloom: u64, out: u8[>..]&, seen_raw: csr::CsrBytes&, seen_dedup: dictionary<u64, i64>&,
                   pii_cnt: i64&, sec_cnt: i64&) {
    var kdec: u8[>..] = [];
    var i: i64 = 0;
    while i < val.len {
        if val[i] == '"' {
            let ks = i + 1;
            var ke = ks;
            while ke < val.len && val[ke] != '"' {
                if val[ke] == '\\' && ke + 1 < val.len { ke += 2; continue; }
                ke += 1;
            }
            if ke < val.len {
                json_unescape_key(val[ks..ke], kdec);
                var p = ke + 1;
                while p < val.len && is_ws(val[p]) { p += 1; }
                if p < val.len && val[p] == ':' {
                    let fk = classify_field(fields, kinds, rule_bloom, kdec[..]);
                    if fk != 0 {
                        p += 1;
                        while p < val.len && is_ws(val[p]) { p += 1; }
                        out.append(val[i..p]);
                        if p < val.len && val[p] == '"' {
                            let vs = p + 1;
                            var ve = vs;
                            while ve < val.len && val[ve] != '"' {
                                if val[ve] == '\\' && ve + 1 < val.len { ve += 2; continue; }
                                ve += 1;
                            }
                            out.push('"');
                            emit_scrubbed(fk, salt, kdec[..], val[vs..ve], out, seen_raw, seen_dedup, pii_cnt, sec_cnt);
                            out.push('"');
                            i = if ve < val.len { ve + 1 } else { val.len };
                            continue;
                        }
                        // Non-string JSON value (number/bool/object/array): track `in_str` + escapes so `}`/`]` inside strings never break early!
                        var ve = p;
                        var depth: i64 = 0;
                        var in_str = false;
                        while ve < val.len {
                            let c = val[ve];
                            if in_str {
                                if c == '\\' && ve + 1 < val.len { ve += 2; continue; }
                                if c == '"' { in_str = false; }
                                ve += 1;
                                continue;
                            }
                            if c == '"' { in_str = true; ve += 1; continue; }
                            if c == '{' || c == '[' { depth += 1; }
                            else if (c == '}' || c == ']') && depth > 0 { depth -= 1; }
                            else if depth == 0 && (c == ',' || c == '}' || c == ']') { break; }
                            ve += 1;
                        }
                        out.push('"');
                        emit_scrubbed(fk, salt, kdec[..], trim_ascii(val[p..ve]), out, seen_raw, seen_dedup, pii_cnt, sec_cnt);
                        out.push('"');
                        i = ve;
                        continue;
                    }
                }
                // Safe string token: advance cleanly past closing quote (`ke + 1`) so escaped `\"` inside never desyncs!
                out.append(val[i..ke + 1]);
                i = ke + 1;
                continue;
            }
        }
        out.push(val[i]);
        i += 1;
    }
}

// Scrubs whole-key sensitive payloads, JSON objects/arrays (with leading whitespace), AND `k=v` KV payloads
// (supporting `;`/`&`/`,`/`\n`/whitespace delimiters, quoted values, and embedded JSON values like `meta={"email":...}`)!
fn scrub_payload(key: const u8[:], val: const u8[:], salt: const u8[:],
                 fields: const csr::CsrBytes&, kinds: const u8[:], rule_bloom: u64,
                 out: u8[>..]&, seen_raw: csr::CsrBytes&, seen_dedup: dictionary<u64, i64>&,
                 pii_cnt: i64&, sec_cnt: i64&) {
    out.clear();
    let kk, _ = classify_kv_key_seg(fields, kinds, rule_bloom, key);
    if kk != 0 {
        emit_scrubbed(kk, salt, key, val, out, seen_raw, seen_dedup, pii_cnt, sec_cnt);
        return;
    }
    let trimmed = trim_ascii(val);
    if trimmed.len >= 2 && (trimmed[0] == '{' || trimmed[0] == '[') {
        scrub_json_into(val, salt, fields, kinds, rule_bloom, out, seen_raw, seen_dedup, pii_cnt, sec_cnt);
        return;
    }
    // Pass 2: `k=v` / `k = v` delimited KV payloads (preserves quotes, spaces around `=`, & nested `{...}`/`[...]`).
    var i: i64 = 0;
    while i < val.len {
        var sep = i;
        var in_q = false;
        var bdepth: i64 = 0;
        var saw_eq = false;
        while sep < val.len {
            let c = val[sep];
            if in_q {
                if c == '\\' && sep + 1 < val.len { sep += 2; continue; }
                if c == '"' { in_q = false; }
                sep += 1;
                continue;
            }
            if c == '"' { in_q = true; sep += 1; continue; }
            if c == '{' || c == '[' { bdepth += 1; sep += 1; continue; }
            if (c == '}' || c == ']') && bdepth > 0 { bdepth -= 1; sep += 1; continue; }
            if bdepth == 0 {
                if c == '=' && !saw_eq {
                    saw_eq = true;
                    sep += 1;
                    while sep < val.len && (val[sep] == ' ' || val[sep] == '\t') { sep += 1; }
                    continue;
                }
                if (c == ' ' || c == '\t') && !saw_eq && sep > i {
                    var pk = sep;
                    while pk < val.len && (val[pk] == ' ' || val[pk] == '\t') { pk += 1; }
                    if pk < val.len && val[pk] == '=' {
                        saw_eq = true;
                        sep = pk + 1;
                        while sep < val.len && (val[sep] == ' ' || val[sep] == '\t') { sep += 1; }
                        continue;
                    }
                    break;
                }
                if c == ';' || c == '&' || c == ',' || c == '\n' { break; }
                // Split on spaces ONLY when the next token starts a new `key=val` pair (so multi-word PII values stay intact!).
                if c == ' ' || c == '\t' {
                    if !saw_eq { break; }
                    var pk = sep + 1;
                    while pk < val.len && (val[pk] == ' ' || val[pk] == '\t') { pk += 1; }
                    var scan = pk;
                    while scan < val.len && val[scan] != '=' && val[scan] != ';' && val[scan] != '&' &&
                          val[scan] != ',' && val[scan] != '\n' && val[scan] != ' ' && val[scan] != '\t' {
                        scan += 1;
                    }
                    if scan > pk && scan < val.len && val[scan] == '=' { break; }
                }
            }
            sep += 1;
        }
        let seg = val[i..sep];
        let eq = find_byte(seg, '=');
        if eq > 0 {
            let fname_raw = seg[..eq];
            let fname = trim_ascii(fname_raw);
            let fk = classify_field(fields, kinds, rule_bloom, fname);
            let rhs = seg[eq + 1..];
            let rhs_tr = trim_ascii(rhs);
            if fk != 0 {
                out.append(fname_raw);
                out.push('=');
                if rhs_tr.len >= 2 && rhs_tr[0] == '"' && rhs_tr[rhs_tr.len - 1] == '"' {
                    out.push('"');
                    emit_scrubbed(fk, salt, fname, rhs_tr[1..rhs_tr.len - 1], out, seen_raw, seen_dedup, pii_cnt, sec_cnt);
                    out.push('"');
                } else {
                    emit_scrubbed(fk, salt, fname, rhs_tr, out, seen_raw, seen_dedup, pii_cnt, sec_cnt);
                }
            } else if rhs_tr.len >= 2 && (rhs_tr[0] == '{' || rhs_tr[0] == '[') {
                // Benign key holding an embedded JSON payload -> recursively scrub JSON!
                out.append(fname_raw);
                out.push('=');
                scrub_json_into(rhs, salt, fields, kinds, rule_bloom, out, seen_raw, seen_dedup, pii_cnt, sec_cnt);
            } else {
                out.append(seg);
            }
        } else {
            out.append(seg);
        }
        if sep < val.len { out.push(val[sep]); i = sep + 1; } else { break; }
    }
}

fn append_goose_escaped(out: u8[>..]&, s: const u8[:]) {
    for i in 0..s.len {
        let b = s[i];
        if b == '\\' { out.append("\\\\"); }
        else if b == '"' { out.append("\\\""); }
        else if b == '\n' { out.append("\\n"); }
        else if b == '\r' { out.append("\\r"); }
        else if b == '\t' { out.append("\\t"); }
        else if b == '$' && i + 1 < s.len && s[i + 1] == '{' { out.append("$$"); }
        else if b < 32 || b >= 127 { out.push('?'); }
        else { out.push(b); }
    }
}

// Checks whether a `1..3`-byte sensitive `needle` leaked into scrubbed `s` as an exact value, `=<needle>`, or `"<needle>"`.
pure fn has_short_val_leak(s: const u8[:], needle: const u8[:], check_quoted: bool) -> bool {
    if s == needle { return true; }
    if needle.len == 0 || s.len < needle.len + 1 { return false; }
    for p in 0..(s.len - needle.len + 1) {
        if s[p..p + needle.len] != needle { continue; }
        let at_end = p + needle.len == s.len;
        let rc = if at_end { '\n' } else { s[p + needle.len] };
        let r_delim = at_end || rc == ';' || rc == '&' || rc == ',' || rc == ' ' || rc == '\t' || rc == '\n' || rc == '\r' || rc == '}' || rc == ']';
        var lb = p;
        while lb > 0 && (s[lb - 1] == ' ' || s[lb - 1] == '\t') { lb -= 1; }
        if lb > 0 && s[lb - 1] == '=' && r_delim { return true; }
        if check_quoted && p > 0 && s[p - 1] == '"' && !at_end && rc == '"' { return true; }
    }
    return false;
}

// Fail-closed leak audit for short (`1..3`-byte) sensitive values directly on scrubbed keys/values (e.g. 3-digit CVVs/PINs).
fn audit_scrubbed_values(skeys: const csr::CsrBytes&, svals: const csr::CsrBytes&, seen_raw: const csr::CsrBytes&) -> bool {
    let nr = csr::csr_len(seen_raw);
    let nk = csr::csr_len(skeys);
    let nv = csr::csr_len(svals);
    for ri in 0..nr {
        let needle = csr::csr_get(seen_raw, ri);
        if needle.len < 1 || needle.len > 3 { continue; }
        for ki in 0..nk {
            if has_short_val_leak(csr::csr_get(skeys, ki), needle, false) { return false; }
        }
        for vi in 0..nv {
            if has_short_val_leak(csr::csr_get(svals, vi), needle, true) { return false; }
        }
    }
    return true;
}

// Fail-closed leak audit: for `needle.len >= 4`, checks BOTH raw `needle` AND Goose-escaped `needle` in `buf`
// (avoids false positives on 1-3 char Goose syntax tokens like `"ok"`/`"10"` in generated code; short 1..3-byte
// secrets/PII are audited separately via `audit_scrubbed_values` on `skeys`/`svals`!).
fn audit_zero_leaks(buf: const u8[:], seen_raw: const csr::CsrBytes&) -> bool {
    let n = csr::csr_len(seen_raw);
    var esc: u8[>..] = [];
    for i in 0..n {
        let needle = csr::csr_get(seen_raw, i);
        if needle.len < 4 { continue; }
        if needle.len <= buf.len && find(buf, needle) >= 0 { return false; }
        esc.clear();
        append_goose_escaped(esc, needle);
        if esc.len >= 4 && esc.len <= buf.len && find(buf, esc[..]) >= 0 { return false; }
    }
    return true;
}

// Built-in deterministic replay invariant oracle (returns `true` = PASS / healthy, `false` = BUG REPRODUCED).
// Uses unbounded `dictionary<u64, i64>` for account balances (zero 64-account silent truncation!).
fn replay_check_ops(ops: const s3_dr::ReplayOp[:], keys: const csr::CsrBytes&, vals: const csr::CsrBytes&,
                    inv_mode: i64, inv_arg: const u8[:]) -> bool {
    if inv_mode == 1 {
        for op in ops {
            let v = csr::csr_get(vals, op.val_idx);
            if inv_arg.len > 0 && find(v, inv_arg) >= 0 { return false; }
        }
        return true;
    }
    var bals = dictionary<u64, i64> {};
    for op in ops {
        let k = csr::csr_get(keys, op.key_idx);
        let v = csr::csr_get(vals, op.val_idx);
        if find(v, "INV_VIOLATION") >= 0 || find(v, "OVERDRAFT") >= 0 { return false; }
        if starts_with(k, "bal:") {
            let n, ok_n = parse_int(v);
            if ok_n && n < 0 { return false; }
        } else if starts_with(k, "tx:") {
            let is_cr = starts_with(v, "credit:");
            let is_db = starts_with(v, "debit:");
            if is_cr || is_db {
                let rest = if is_cr { v[7..] } else { v[6..] };
                let c = find_byte(rest, ':');
                if c > 0 && c + 1 < rest.len {
                    let ah = hash(rest[..c]);
                    var end = c + 1;
                    while end < rest.len && ((rest[end] >= '0' && rest[end] <= '9') || rest[end] == '-') { end += 1; }
                    let amt, ok_a = parse_int(rest[c + 1..end]);
                    if ok_a {
                        let cur_opt = ::get(bals, ah);
                        let cur: i64 = if cur_opt == null { 0 } else { cur_opt };
                        let nxt = if is_cr { cur + amt } else { cur - amt };
                        let _ = insert(bals, ah, nxt);
                        if nxt < 0 { return false; }
                    }
                }
            }
        }
    }
    return true;
}

// Emits a permanent, standalone, compilable `@spec::scenario` regression test from the shrunk scrubbed ops!
fn emit_replay_scenario(branch: const u8[:], start_lsn: u64, end_lsn: u64,
                        min_ops: const s3_dr::ReplayOp[:], keys: const csr::CsrBytes&, vals: const csr::CsrBytes&,
                        inv_mode: i64, inv_arg: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append("// Auto-generated by `goose replay` (Stage 46A — GDPR/#pii/#secret scrubbed).\n// Source branch: ");
    append_goose_escaped(out, branch);
    format(out, " | LSN range: ", start_lsn, "..", end_lsn, " | Minimal repro ops: ", min_ops.len, "\n");
    out.append("""
import std, os, dictionary, spec, trace_ir;

struct ReproOp {
    lsn: u64,
    key: const u8[:],
    val: const u8[:],
}

fn eval_replay_invariant(ops: const ReproOp[:], fix_enabled: bool) -> bool {
""");
    if inv_mode == 1 {
        out.append("    for op in ops {\n        if !fix_enabled && find(op.val, \"");
        append_goose_escaped(out, inv_arg);
        out.append("\") >= 0 { return false; }\n    }\n    return true;\n}\n\n");
    } else {
        out.append("""
    var bals = dictionary<u64, i64> {};
    for op in ops {
        if !fix_enabled && (find(op.val, "INV_VIOLATION") >= 0 || find(op.val, "OVERDRAFT") >= 0) { return false; }
        if starts_with(op.key, "bal:") {
            let n, ok_n = parse_int(op.val);
            if !fix_enabled && ok_n && n < 0 { return false; }
        } else if starts_with(op.key, "tx:") {
            let is_cr = starts_with(op.val, "credit:");
            let is_db = starts_with(op.val, "debit:");
            if is_cr || is_db {
                let rest = if is_cr { op.val[7..] } else { op.val[6..] };
                let c = find_byte(rest, ':');
                if c > 0 && c + 1 < rest.len {
                    let ah = hash(rest[..c]);
                    var end = c + 1;
                    while end < rest.len && ((rest[end] >= '0' && rest[end] <= '9') || rest[end] == '-') { end += 1; }
                    let amt, ok_a = parse_int(rest[c + 1..end]);
                    if ok_a {
                        let cur_opt = ::get(bals, ah);
                        let cur: i64 = if cur_opt == null { 0 } else { cur_opt };
                        var nxt = cur;
                        if is_cr { nxt = cur + amt; }
                        else if !fix_enabled || cur >= amt { nxt = cur - amt; }
                        let _ = insert(bals, ah, nxt);
                        if nxt < 0 { return false; }
                    }
                }
            }
        }
    }
    return true;
}

""");
    }
    format(out, "@spec::scenario(\"replay_", start_lsn, "_", end_lsn, "\", \"sim\")\n");
    out.append("fn replay_regression_scenario(fix_enabled: bool) -> bool {\n");
    out.append("    var ctx = spec::ScenarioCtx {};\n");
    out.append("    var tlog = trace_ir::TraceLog {};\n");
    format(out, "    spec::scenario_begin(ctx, \"replay_", start_lsn, "_", end_lsn, "\", spec::ScenarioTier.Sim, 1);\n");
    format(out, "    let ops: ReproOp[", max(1, min_ops.len), "] = [\n");
    if min_ops.len == 0 {
        out.append("        ReproOp { lsn: 0, key: \"\", val: \"\" },\n");
    } else {
        for op in min_ops {
            let k = csr::csr_get(keys, op.key_idx);
            let v = csr::csr_get(vals, op.val_idx);
            format(out, "        ReproOp { lsn: ", op.lsn, ", key: \"");
            append_goose_escaped(out, k);
            out.append("\", val: \"");
            append_goose_escaped(out, v);
            out.append("\" },\n");
        }
    }
    out.append("""
    ];
    for op in ops {
        spec::scenario_when(ctx, tlog, "client", "node", op.key);
    }
    let ok = eval_replay_invariant(ops[..], fix_enabled);
    let _ = spec::scenario_then(ctx, "replayed_invariant_holds", ok);
    return spec::scenario_ok(ctx);
}

fn main() {
    var fix_env: u8[>..] = [];
    let fix_on = env("REPLAY_APPLY_FIX", fix_env) && fix_env.len > 0 && fix_env[0] == '1';
    assert(replay_regression_scenario(fix_on));
    print("REPLAY_SCENARIO_PASS fix=", if fix_on { 1 } else { 0 }, "\n");
}
""");
}

fn parse_lsn_range(spec_s: const u8[:], start_out: u64&, end_out: u64&) -> bool {
    let dots = find(spec_s, "..");
    if dots < 0 {
        let v, ok = s3_dr::parse_u64_strict(spec_s);
        if !ok { return false; }
        start_out = v;
        end_out = v;
        return true;
    }
    let a = spec_s[..dots];
    let b = spec_s[dots + 2..];
    var s0: u64 = 1;
    var e0: u64 = gfork_core::U64_MAX;
    if a.len > 0 {
        let v, ok = s3_dr::parse_u64_strict(a);
        if !ok { return false; }
        s0 = v;
    }
    if b.len > 0 {
        let v, ok = s3_dr::parse_u64_strict(b);
        if !ok { return false; }
        e0 = v;
    }
    if e0 < s0 { return false; }
    start_out = s0;
    end_out = e0;
    return true;
}

pure fn is_local_endpoint(ep: const u8[:]) -> bool {
    return starts_with(ep, "http://127.0.0.1:") || starts_with(ep, "http://localhost:") ||
           starts_with(ep, "https://127.0.0.1:") || starts_with(ep, "https://localhost:");
}

// ---- Stage 53B (`53B-CEX-FLYWHEEL`): Bidirectional `trace_ir` <-> `gfork_tla` CEX Flywheel,
//      Z3 Concrete CEX Confirm (Silk Stage-5 analog) & BLAKE3-Deduped `.gfork/mem/inbox/` FRICTION ----

fn resolve_tlc_bin(gbin: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if env("GOOSE_TLC_BIN", out) && out.len > 0 && file_exists(out[..]) { return true; }
    out.clear();
    let is_win = TARGET_OS == "windows" || ends_with(gbin, ".exe") || ends_with(gbin, ".EXE");
    var sep: i64 = gbin.len - 1;
    while sep >= 0 && gbin[sep] != '/' && gbin[sep] != '\\' { sep -= 1; }
    if sep >= 0 {
        out.append(gbin[..sep + 1]);
        out.append(if is_win { "tlc.exe" } else { "tlc" });
        if file_exists(out[..]) { return true; }
        out.clear();
    }
    let fb: const u8[:] = if is_win { "build_win/tlc.exe" } else { "build/tlc" };
    if file_exists(fb) { out.append(fb); return true; }
    return false;
}

// UTF-8-safe byte truncation (never splits a multi-byte UTF-8 sequence).
pure fn utf8_trunc(s: const u8[:], max_b: i64) -> const u8[:] {
    if s.len <= max_b { return s; }
    var n = max_b;
    while n > 0 && (s[n] & 0xC0) == 0x80 { n -= 1; }
    return s[..n];
}

// Read-only BLAKE3-deduped `.gfork/mem/inbox/` FRICTION emitter (never overwrites `.gfork/sdlc.jsonl`).
// todo: @clean hoist shared helper into `gfork_mem::sdlc_emit_friction_dedup` when touching `packages/gfork_mem/`.
fn emit_replay_friction_dedup(root_dir: const u8[:], axis: const u8[:], kind: const u8[:],
                              target: const u8[:], detail: const u8[:], out_id: u8[>..]&) -> bool {
    out_id.clear();
    var mat: u8[>..] = [];
    format(mat, axis, "|", kind, "|", target, "|", detail);
    let dig = blake3::hash(mat[..]);
    out_id.append("friction:verif:");
    hex_append_bytes(dig[..6], out_id);
    var needle: u8[>..] = [];
    format(needle, "\"id\":\"", out_id[..], "\"");
    var log_p: u8[>..] = [];
    fs::join(log_p, root_dir, ".gfork/sdlc.jsonl");
    var raw: u8[>..] = [];
    if file_exists(log_p[..]) && read_file(log_p[..], raw) && find(raw[..], needle[..]) >= 0 {
        return false;
    }
    var inbox_d: u8[>..] = [];
    fs::join(inbox_d, root_dir, ".gfork/mem/inbox");
    var fl: u8[>..] = [];
    var dup = false;
    if list_dir(inbox_d[..], fl) {
        each_split(fl[..], '\n') { nm_raw =>
            if !dup {
                let nm = trim(nm_raw);
                if ends_with(nm, ".ev.jsonl") {
                    var fp: u8[>..] = []; fs::join(fp, inbox_d[..], nm);
                    var fb: u8[>..] = [];
                    if read_file(fp[..], fb) && find(fb[..], needle[..]) >= 0 { dup = true; }
                }
            }
        };
    }
    if dup { return false; }
    var ev = gfork_mem::SdlcEvent {};
    ev.kind.append("FRICTION");
    ev.id.append(out_id[..]);
    ev.status.append("PROPOSED");
    ev.actor.append("replay");
    ev.tier.append("verifier");
    ev.hlc = gfork_mem::sdlc_now_ms();
    format(ev.title, "[", axis, "] ", kind, " on ", target);
    format(ev.summary, kind, " (", axis, ", ", target, "): ", utf8_trunc(detail, 240));
    var eh: u8[>..] = [];
    return gfork_mem::sdlc_emit_inbox(root_dir, ev, eh);
}

// Writes a validated raw JSON value for `tlc --trace`: keeps i64 integers verbatim and quotes
// floats / `u64 > i64::MAX` (e.g. `latency_ms`, high-bit `trace_id`) as strings so `tlc` `jread_val` accepts them!
fn write_tla_raw_val(jw: json::Writer&, raw_val: const u8[:]) {
    if raw_val.len > 0 && (raw_val[0] == '-' || (raw_val[0] >= '0' && raw_val[0] <= '9')) {
        let _, ok_i = parse_int(raw_val);
        if !ok_i {
            json::write_string(jw, raw_val);
            return;
        }
    }
    json::write_raw(jw, raw_val);
}

fn seen_key_has(seen: const csr::CsrBytes&, k: const u8[:]) -> bool {
    for i in 0..csr::csr_len(seen) {
        if csr::csr_get(seen, i) == k { return true; }
    }
    return false;
}

fn append_json_scalar_str(jw: json::Writer&, val: const u8[:]) {
    let tr = trim(val);
    if tr == "true" { json::write_bool(jw, true); return; }
    if tr == "false" { json::write_bool(jw, false); return; }
    let iv, ok_i = parse_int(tr);
    if ok_i { json::write_int(jw, iv); return; }
    json::write_string(jw, tr);
}

// Appends `k=v;k2=v2` pairs from a `gfork.trace.v1` `label` or `val` field as deduplicated TLA+ JSON fields.
fn append_kv_pairs_json(jw: json::Writer&, s: const u8[:], seen: csr::CsrBytes&) {
    var pos: i64 = 0;
    while pos < s.len {
        while pos < s.len && (s[pos] == ';' || s[pos] == ',' || is_ws(s[pos])) { pos += 1; }
        let start = pos;
        while pos < s.len && s[pos] != ';' && s[pos] != ',' { pos += 1; }
        let seg = trim(s[start..pos]);
        let eq = find_byte(seg, '=');
        if eq > 0 && eq + 1 < seg.len {
            let k = trim(seg[..eq]);
            let v = trim(seg[eq + 1..]);
            var ok_k = k.len > 0 && !(k[0] >= '0' && k[0] <= '9');
            for j in 0..k.len { if !is_ident_char(k[j]) { ok_k = false; break; } }
            if ok_k && !seen_key_has(seen, k) {
                let _ = csr::csr_push(seen, k);
                json::write_key(jw, k);
                append_json_scalar_str(jw, v);
            }
        }
    }
}

// Normalizes `gfork.trace.v1` JSONL (including `web_rt` `trace_id`/`span_id`/`lsn` spans, nested
// `"state":{...}`, `"action"` -> `"_action"`, or `k=v` in `"label"`/`"val"`) into TLA+ `--trace` JSONL.
// Uses raw-copy via `json::skip_value` (supporting floats, `u64 > i64::MAX`, arrays, objects),
// deduplicates keys per line, and fails closed without panicking on malformed values!
fn convert_trace_ir_to_tla_jsonl(raw_in: const u8[:], out_tla: u8[>..]&) -> bool {
    out_tla.clear();
    var rows: i64 = 0;
    var ok_all = true;
    var sbuf: u8[>..] = [];
    var action_buf: u8[>..] = [];
    var kv_src: u8[>..] = [];
    var raw_fields: u8[>..] = [];
    var seen_keys = csr::CsrBytes {};

    each_split(raw_in, '\n') { line_raw =>
        if ok_all {
            let line = trim(line_raw);
            if line.len > 0 {
                var r = json::reader(line);
                if json::peek(r) != '{' {
                    ok_all = false;
                } else {
                    action_buf.clear();
                    kv_src.clear();
                    raw_fields.clear();
                    csr::csr_clear(seen_keys);
                    var has_state_obj = false;
                    var jw_f = json::Writer { out: raw_fields, indent: 0 };
                    json::write_object(jw_f) {
                        json::each_member_decoded(r) { k =>
                            let pk = json::peek(r);
                            if k == "state" && pk == '{' {
                                has_state_obj = true;
                                json::each_member_decoded(r) { sk =>
                                    let _ = json::peek(r);
                                    let v0 = r.pos;
                                    json::skip_value(r);
                                    let v1 = r.pos;
                                    if r.error.len == 0 && v1 > v0 && !seen_key_has(seen_keys, sk) {
                                        let _ = csr::csr_push(seen_keys, sk);
                                        json::write_key(jw_f, sk);
                                        write_tla_raw_val(jw_f, line[v0..v1]);
                                    }
                                };
                            } else if k == "action" && pk == '"' {
                                sbuf.clear();
                                action_buf.clear();
                                let sv = json::read_string(r, sbuf);
                                if r.error.len == 0 { action_buf.append(sv); }
                            } else if (k == "label" || k == "val") && pk == '"' {
                                sbuf.clear();
                                let sv = json::read_string(r, sbuf);
                                if r.error.len == 0 {
                                    if kv_src.len > 0 { kv_src.push(';'); }
                                    kv_src.append(sv);
                                    if !seen_key_has(seen_keys, k) {
                                        let _ = csr::csr_push(seen_keys, k);
                                        json::write_key(jw_f, k);
                                        json::write_string(jw_f, sv);
                                    }
                                }
                            } else {
                                let v0 = r.pos;
                                json::skip_value(r);
                                let v1 = r.pos;
                                if r.error.len == 0 && v1 > v0 && !seen_key_has(seen_keys, k) {
                                    let _ = csr::csr_push(seen_keys, k);
                                    json::write_key(jw_f, k);
                                    write_tla_raw_val(jw_f, line[v0..v1]);
                                }
                            }
                        };
                        if action_buf.len > 0 && !seen_key_has(seen_keys, "_action") {
                            let _ = csr::csr_push(seen_keys, "_action");
                            json::write_key(jw_f, "_action");
                            json::write_string(jw_f, action_buf[..]);
                        }
                        if !has_state_obj && kv_src.len > 0 {
                            append_kv_pairs_json(jw_f, kv_src[..], seen_keys);
                        }
                    };
                    if !json::finish(r) {
                        ok_all = false;
                    } else {
                        out_tla.append(raw_fields[..]);
                        out_tla.push('\n');
                        rows += 1;
                    }
                }
            }
        }
    };
    return ok_all && rows > 0;
}

// Classifies a failing implementation trace against a TLA+ specification via `tlc --trace`:
//   - `IMPL_BUG`: TLA+ spec REJECTS the trace (`trace violation` -> implementation diverged from spec).
//   - `SPEC_BUG`: TLA+ spec ACCEPTS the failing trace (`rc == 0` -> spec is too weak / missing guard or inv).
//   - `ERROR`:    IO, parse, or runner error (fail-closed; never misclassified as `IMPL_BUG`/`SPEC_BUG`).
fn classify_trace_vs_tla(trace_path: const u8[:], tla_spec: const u8[:], tla_cfg: const u8[:],
                         out_verdict: u8[>..]&, out_detail: u8[>..]&) -> bool {
    out_verdict.clear();
    out_detail.clear();
    var raw: u8[>..] = [];
    if !read_file(trace_path, raw) {
        out_verdict.append("ERROR");
        format(out_detail, "cannot read trace: ", trace_path);
        return false;
    }
    var tla_jsonl: u8[>..] = [];
    if !convert_trace_ir_to_tla_jsonl(raw[..], tla_jsonl) {
        out_verdict.append("ERROR");
        out_detail.append("invalid or empty trace JSONL");
        return false;
    }
    let _ = fs::make_dirs(".work");
    var tmp_tr: u8[>..] = [];
    format(tmp_tr, ".work/cex_tla_", pid(), ".jsonl");
    if !write_file(tmp_tr[..], tla_jsonl[..]) {
        out_verdict.append("ERROR");
        out_detail.append("failed to write temporary TLA trace");
        return false;
    }
    defer { let _ = delete_file(tmp_tr[..]); }

    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var tlc_bin: u8[>..] = [];
    let has_tlc = resolve_tlc_bin(gbin[..], tlc_bin);
    var cmd: (const u8[:])[>..] = [];
    if has_tlc {
        cmd.push(tlc_bin[..]);
        cmd.push("--trace");
        cmd.push(tmp_tr[..]);
        cmd.push(tla_spec);
        if tla_cfg.len > 0 { cmd.push(tla_cfg); }
    } else {
        cmd.push(gbin[..]);
        cmd.push("run");
        cmd.push("--cache");
        cmd.push("tools/tla/tlc_runner.goose");
        cmd.push("--");
        cmd.push("--trace");
        cmd.push(tmp_tr[..]);
        cmd.push(tla_spec);
        if tla_cfg.len > 0 { cmd.push(tla_cfg); }
    }
    let r = proc::run(cmd[..], "", "", 15000);
    var combined: u8[>..] = [];
    combined.append(r.out[..]);
    if r.err.len > 0 {
        if combined.len > 0 { combined.push('\n'); }
        combined.append(r.err[..]);
    }
    let d_tr = trim(combined[..]);
    out_detail.append(utf8_trunc(d_tr, 240));

    if r.code == 0 && find(r.out[..], "trace ok:") >= 0 {
        out_verdict.append("SPEC_BUG");
        return true;
    }
    if r.code == 1 && find(r.out[..], "trace violation") >= 0 && find(r.out[..], "trace error") < 0 {
        out_verdict.append("IMPL_BUG");
        return true;
    }
    out_verdict.append("ERROR");
    return false;
}

pure fn strip_mod_prefix(qname: const u8[:]) -> const u8[:] {
    var last: i64 = -1;
    var i: i64 = 0;
    while i + 1 < qname.len {
        if qname[i] == ':' && qname[i + 1] == ':' { last = i + 2; i += 2; continue; }
        i += 1;
    }
    return if last >= 0 && last < qname.len { qname[last..] } else { qname };
}

pure fn is_supported_scalar_type(ty: const u8[:]) -> bool {
    return ty == "i64" || ty == "i32" || ty == "i16" || ty == "i8" ||
           ty == "u64" || ty == "u32" || ty == "u16" || ty == "u8" || ty == "bool";
}

// Parses `pure fn <fn_name>(p1: T1, p2: T2, ...)` from Goose source (strictly `pure fn` for side-effect-free replay!).
fn find_pure_fn_params(src: const u8[:], bare_name: const u8[:],
                       pnames: csr::CsrBytes&, ptypes: csr::CsrBytes&) -> bool {
    csr::csr_clear(pnames);
    csr::csr_clear(ptypes);
    if bare_name.len == 0 { return false; }
    var pos: i64 = 0;
    while pos < src.len {
        let rel = find(src[pos..], "pure");
        if rel < 0 { return false; }
        var p = pos + rel;
        let prev_ok = p == 0 || !is_ident_char(src[p - 1]);
        let next_ok = p + 4 < src.len && is_ws(src[p + 4]);
        pos = p + 4;
        if !prev_ok || !next_ok { continue; }
        p += 4;
        while p < src.len && is_ws(src[p]) { p += 1; }
        if p + 3 <= src.len && src[p..p + 2] == "fn" && is_ws(src[p + 2]) {
            p += 2;
            while p < src.len && is_ws(src[p]) { p += 1; }
            let n0 = p;
            while p < src.len && is_ident_char(src[p]) { p += 1; }
            if src[n0..p] != bare_name { continue; }
            while p < src.len && is_ws(src[p]) { p += 1; }
            if p >= src.len || src[p] != '(' { continue; }
            p += 1;
            var depth: i64 = 1;
            let pstart = p;
            while p < src.len && depth > 0 {
                if src[p] == '(' { depth += 1; }
                else if src[p] == ')' { depth -= 1; }
                p += 1;
            }
            if depth != 0 { return false; }
            let plist = trim(src[pstart..p - 1]);
            if plist.len == 0 { return true; }
            var cur: i64 = 0;
            while cur < plist.len {
                var end = cur;
                var bdep: i64 = 0;
                while end < plist.len {
                    let c = plist[end];
                    if c == '[' || c == '(' { bdep += 1; }
                    else if c == ']' || c == ')' { bdep -= 1; }
                    else if c == ',' && bdep == 0 { break; }
                    end += 1;
                }
                let seg = trim(plist[cur..end]);
                cur = if end < plist.len { end + 1 } else { end };
                if seg.len == 0 { continue; }
                let col = find_byte(seg, ':');
                if col <= 0 || col + 1 >= seg.len { return false; }
                let pn = trim(seg[..col]);
                var pt = trim(seg[col + 1..]);
                let eq = find_byte(pt, '=');
                if eq >= 0 { pt = trim(pt[..eq]); }
                let _ = csr::csr_push(pnames, pn);
                let _ = csr::csr_push(ptypes, pt);
            }
            return true;
        }
    }
    return false;
}

// Strict fail-closed validator for Z3 scalar model bindings before splicing into generated Goose source!
pure fn valid_scalar_binding(pt: const u8[:], bv: const u8[:]) -> bool {
    if bv.len == 0 || bv.len > 24 { return false; }
    if pt == "bool" { return bv == "true" || bv == "false"; }
    if pt == "u8" || pt == "u16" || pt == "u32" || pt == "u64" {
        let uv, ok_u = s3_dr::parse_u64_strict(bv);
        if !ok_u { return false; }
        if pt == "u8" { return uv <= 255; }
        if pt == "u16" { return uv <= 65535; }
        if pt == "u32" { return uv <= 4294967295; }
        return true;
    }
    if pt == "i8" || pt == "i16" || pt == "i32" || pt == "i64" {
        var idx: i64 = 0;
        if bv[0] == '-' { idx = 1; }
        if idx >= bv.len { return false; }
        for k in idx..bv.len {
            if bv[k] < '0' || bv[k] > '9' { return false; }
        }
        let iv, ok_i = parse_int(bv);
        if !ok_i { return false; }
        if pt == "i8" { return iv >= -128 && iv <= 127; }
        if pt == "i16" { return iv >= -32768 && iv <= 32767; }
        if pt == "i32" { return iv >= -2147483648 && iv <= 2147483647; }
        return true;
    }
    return false;
}

// Fallback for compiler-inlined `pure fn`s where `fd.fn` is the caller (e.g. `"main"`):
// skips comments/strings and tracks `{...}` brace depth so a closed `pure fn` NEVER matches later lines!
fn find_enclosing_pure_fn_at_line(src: const u8[:], target_line: i64, out_name: u8[>..]&,
                                  pnames: csr::CsrBytes&, ptypes: csr::CsrBytes&) -> bool {
    out_name.clear();
    if target_line <= 0 { return false; }
    var cur_line: i64 = 1;
    var brace_depth: i64 = 0;
    var active_start: i64 = -1;
    var active_end: i64 = -1;
    var active_depth: i64 = -1;
    var active_entered_body = false;
    var pos: i64 = 0;
    while pos < src.len && cur_line <= target_line {
        let c = src[pos];
        if c == '\n' { cur_line += 1; pos += 1; continue; }
        // Skip `//` line comment
        if c == '/' && pos + 1 < src.len && src[pos + 1] == '/' {
            pos += 2;
            while pos < src.len && src[pos] != '\n' { pos += 1; }
            continue;
        }
        // Skip `/* ... */` block comment
        if c == '/' && pos + 1 < src.len && src[pos + 1] == '*' {
            pos += 2;
            while pos + 1 < src.len && !(src[pos] == '*' && src[pos + 1] == '/') {
                if src[pos] == '\n' { cur_line += 1; }
                pos += 1;
            }
            if pos + 1 < src.len { pos += 2; }
            continue;
        }
        // Skip `"..."` string literal
        if c == '"' {
            pos += 1;
            while pos < src.len {
                if src[pos] == '\\' && pos + 1 < src.len { pos += 2; continue; }
                if src[pos] == '\n' { cur_line += 1; }
                if src[pos] == '"' { pos += 1; break; }
                pos += 1;
            }
            continue;
        }
        // Skip `'...'` char literal (e.g. `c == '"'` or `c == '}'`)
        if c == '\'' {
            pos += 1;
            while pos < src.len {
                if src[pos] == '\\' && pos + 1 < src.len { pos += 2; continue; }
                if src[pos] == '\n' { cur_line += 1; break; }
                if src[pos] == '\'' { pos += 1; break; }
                pos += 1;
            }
            continue;
        }
        if c == '{' {
            brace_depth += 1;
            if active_start >= 0 && !active_entered_body && brace_depth == active_depth + 1 {
                active_entered_body = true;
            }
            pos += 1;
            continue;
        }
        if c == '}' {
            if brace_depth > 0 { brace_depth -= 1; }
            if active_start >= 0 && active_entered_body && brace_depth == active_depth && cur_line < target_line {
                active_start = -1;
                active_end = -1;
                active_entered_body = false;
            }
            pos += 1;
            continue;
        }
        if brace_depth == 0 && pos + 4 < src.len && src[pos..pos + 4] == "pure" &&
           (pos == 0 || !is_ident_char(src[pos - 1])) && is_ws(src[pos + 4]) {
            var p = pos + 4;
            while p < src.len && (src[p] == ' ' || src[p] == '\t') { p += 1; }
            if p + 3 <= src.len && src[p..p + 2] == "fn" && is_ws(src[p + 2]) {
                p += 2;
                while p < src.len && (src[p] == ' ' || src[p] == '\t') { p += 1; }
                let n0 = p;
                while p < src.len && is_ident_char(src[p]) { p += 1; }
                if p > n0 {
                    active_start = n0;
                    active_end = p;
                    active_depth = brace_depth;
                    active_entered_body = false;
                }
            }
        }
        pos += 1;
    }
    if active_start < 0 || active_end <= active_start { return false; }
    let nm = src[active_start..active_end];
    if !find_pure_fn_params(src, nm, pnames, ptypes) { return false; }
    out_name.append(nm);
    return true;
}

// Rewrites top-level `fn main(` -> `fn __z3_orig_main(` so any target `.goose` can host an isolated CEX driver.
fn rename_target_main(src: const u8[:], out: u8[>..]&) {
    out.clear();
    var pos: i64 = 0;
    while pos < src.len {
        let rel = find(src[pos..], "fn main");
        if rel < 0 { out.append(src[pos..]); break; }
        let hit = pos + rel;
        let prev_ok = hit == 0 || !is_ident_char(src[hit - 1]);
        var after = hit + 7;
        while after < src.len && (src[after] == ' ' || src[after] == '\t') { after += 1; }
        if prev_ok && after < src.len && src[after] == '(' {
            out.append(src[pos..hit]);
            out.append("fn __z3_orig_main");
            pos = hit + 7;
        } else {
            out.append(src[pos..hit + 7]);
            pos = hit + 7;
        }
    }
}

fn find_binding_val(bkeys: const csr::CsrBytes&, bvals: const csr::CsrBytes&, key: const u8[:]) -> const u8[:] {
    for i in 0..csr::csr_len(bkeys) {
        if csr::csr_get(bkeys, i) == key { return csr::csr_get(bvals, i); }
    }
    return "";
}

// Stage-5 Concrete Z3 Counterexample Confirmation (`53B-CEX-FLYWHEEL` / Silk Stage-5 analog):
// Replays concrete Z3 SAT model bindings from `goose check --verdict=json` on `pure fn` scalar/slice
// targets under `--no-z3 --no-bce -O0 --contracts=check` (strict 10s timeout + 4096 slice-len cap):
//   - `CONFIRMED_IMPL_BUG`:  concrete execution traps under `--contracts=check`!
//   - `SPURIOUS_OVERAPPROX`: concrete execution completes without trapping (`Z3_CONFIRM_SURVIVED`)!
//   - `UNCONFIRMED`:         non-pure fn, unsupported param types, empty bindings, compile error, or timeout.
fn confirm_z3_cex_file(verdict_path: const u8[:], target_override: const u8[:],
                       out_results_json: u8[>..]&,
                       n_confirmed: i64&, n_spurious: i64&, n_unconfirmed: i64&) -> bool {
    out_results_json.clear();
    n_confirmed = 0; n_spurious = 0; n_unconfirmed = 0;
    var raw: u8[>..] = [];
    if !read_file(verdict_path, raw) { return false; }

    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    let gb: const u8[:] = gbin[..];
    let _ = fs::make_dirs(".work");

    var r = json::reader(raw[..]);
    if json::peek(r) != '{' { return false; }
    var jw = json::Writer { out: out_results_json, indent: 0 };
    var fidx: i64 = 0;
    var str_tmp: u8[>..] = [];
    json::write_array(jw) {
        json::each_member_decoded(r) { topk =>
            if topk == "failures" && json::peek(r) == '[' {
                json::each_element(r) {
                    var f_file: u8[>..] = [];
                    var f_fn: u8[>..] = [];
                    var f_kind: u8[>..] = [];
                    var f_rc: u8[>..] = [];
                    var f_line: i64 = 0;
                    var bkeys = csr::CsrBytes {};
                    var bvals = csr::CsrBytes {};
                    var sval: u8[>..] = [];
                    if json::peek(r) == '{' {
                        json::each_member_decoded(r) { fk =>
                            if fk == "file" { str_tmp.clear(); f_file.append(json::read_string(r, str_tmp)); }
                            else if fk == "fn" { str_tmp.clear(); f_fn.append(json::read_string(r, str_tmp)); }
                            else if fk == "kind" { str_tmp.clear(); f_kind.append(json::read_string(r, str_tmp)); }
                            else if fk == "reason_code" { str_tmp.clear(); f_rc.append(json::read_string(r, str_tmp)); }
                            else if fk == "line" { f_line = json::read_int(r); }
                            else if fk == "bindings" && json::peek(r) == '{' {
                                json::each_member_decoded(r) { bk =>
                                    sval.clear();
                                    let pk = json::peek(r);
                                    if pk == '"' {
                                        str_tmp.clear();
                                        sval.append(json::read_string(r, str_tmp));
                                    } else if pk == 't' || pk == 'f' {
                                        if json::read_bool(r) { sval.append("true"); } else { sval.append("false"); }
                                    } else if pk == '-' || (pk >= '0' && pk <= '9') {
                                        let nv0 = r.pos;
                                        json::skip_value(r);
                                        let nv1 = r.pos;
                                        if r.error.len == 0 && nv1 > nv0 { sval.append(raw[nv0..nv1]); }
                                    } else {
                                        json::skip_value(r);
                                    }
                                    if sval.len > 0 {
                                        let _ = csr::csr_push(bkeys, bk);
                                        let _ = csr::csr_push(bvals, sval[..]);
                                    }
                                };
                            } else {
                                json::skip_value(r);
                            }
                        };
                    } else {
                        json::skip_value(r);
                    }

                    var status: const u8[:] = "UNCONFIRMED";
                    var note: u8[>..] = [];
                    var call_fn: u8[>..] = [];
                    call_fn.append(strip_mod_prefix(f_fn[..]));
                    let src_path = if target_override.len > 0 { target_override } else { f_file[..] };
                    var src: u8[>..] = [];
                    var pnames = csr::CsrBytes {};
                    var ptypes = csr::CsrBytes {};

                    var found_pure = false;
                    if csr::csr_len(bkeys) > 0 && src_path.len > 0 && read_file(src_path, src) {
                        if find_pure_fn_params(src[..], call_fn[..], pnames, ptypes) {
                            found_pure = true;
                        } else {
                            var enc_nm: u8[>..] = [];
                            if find_enclosing_pure_fn_at_line(src[..], f_line, enc_nm, pnames, ptypes) {
                                call_fn.clear();
                                call_fn.append(enc_nm[..]);
                                found_pure = true;
                            }
                        }
                    }

                    if csr::csr_len(bkeys) == 0 {
                        note.append("no concrete SAT bindings in failure record");
                    } else if src_path.len == 0 || src.len == 0 {
                        format(note, "cannot read target source: ", src_path);
                    } else if !found_pure {
                        format(note, "function is not a standalone pure fn: ", call_fn[..]);
                    } else {
                        var setup: u8[>..] = [];
                        var call_args: u8[>..] = [];
                        var can_build = true;
                        for pi in 0..csr::csr_len(pnames) {
                            let pn = csr::csr_get(pnames, pi);
                            let pt = csr::csr_get(ptypes, pi);
                            if pi > 0 { call_args.append(", "); }
                            if is_supported_scalar_type(pt) {
                                let bv = find_binding_val(bkeys, bvals, pn);
                                if bv.len > 0 && !valid_scalar_binding(pt, bv) {
                                    can_build = false;
                                    break;
                                }
                                let v_use = if bv.len > 0 { bv } else if pt == "bool" { "false" } else { "0" };
                                format(setup, "    let __z3_p", pi, ": ", pt, " = ", v_use, ";\n");
                                format(call_args, "__z3_p", pi);
                            } else if ends_with(pt, "[:]") {
                                var elem = trim(pt[..pt.len - 3]);
                                if starts_with(elem, "const ") { elem = trim(elem[6..]); }
                                if !is_supported_scalar_type(elem) { can_build = false; break; }
                                var lkey: u8[>..] = [];
                                format(lkey, pn, ".len");
                                let lv = find_binding_val(bkeys, bvals, lkey[..]);
                                var slen: i64 = 0;
                                if lv.len > 0 {
                                    let pv, ok_p = parse_int(lv);
                                    if !ok_p || pv < 0 { can_build = false; break; }
                                    slen = min(pv, 4096);
                                }
                                let zlit = if elem == "bool" { "false" } else { "0" };
                                format(setup, "    var __z3_p", pi, ": ", elem, "[>..] = [];\n");
                                if slen > 0 {
                                    format(setup, "    __z3_p", pi, ".resize(", slen, ", ", zlit, ");\n");
                                }
                                format(call_args, "__z3_p", pi, "[..]");
                            } else {
                                can_build = false;
                                break;
                            }
                        }
                        if !can_build {
                            note.append("unsupported parameter type or invalid concrete Z3 binding");
                        } else {
                            var drv: u8[>..] = [];
                            rename_target_main(src[..], drv);
                            drv.append("\nfn main() {\n");
                            drv.append(setup[..]);
                            drv.append("    print(\"Z3_CONFIRM_ENTER\\n\");\n");
                            format(drv, "    let _ = ", call_fn[..], "(", call_args[..], ");\n");
                            drv.append("    print(\"Z3_CONFIRM_SURVIVED\\n\");\n}\n");
                            var drv_p: u8[>..] = [];
                            format(drv_p, ".work/z3_cex_", pid(), "_", fidx, ".goose");
                            if write_file(drv_p[..], drv[..]) {
                                defer { let _ = delete_file(drv_p[..]); }
                                let run = proc::run([gb, "run", "--no-z3", "--no-bce", "-O0", "--contracts=check", drv_p[..]], "", "", 10000);
                                if run.code == 0 && find(run.out[..], "Z3_CONFIRM_SURVIVED") >= 0 {
                                    status = "SPURIOUS_OVERAPPROX";
                                    note.append("concrete Z3 model inputs executed cleanly under --contracts=check");
                                } else if run.code > 0 && find(run.out[..], "Z3_CONFIRM_ENTER") >= 0 {
                                    if f_kind[..] != "requires" && find(run.err[..], "requires failed") >= 0 {
                                        note.append("reconstructed inputs violated requires precondition");
                                    } else {
                                        status = "CONFIRMED_IMPL_BUG";
                                        let em = trim(if run.err.len > 0 { run.err[..] } else { run.out[..] });
                                        note.append(utf8_trunc(em, 180));
                                    }
                                } else {
                                    note.append("driver failed compile/spawn or timed out before target entry");
                                }
                            } else {
                                note.append("failed to write temporary confirmation driver");
                            }
                        }
                    }
                    if status == "CONFIRMED_IMPL_BUG" { n_confirmed += 1; }
                    else if status == "SPURIOUS_OVERAPPROX" { n_spurious += 1; }
                    else { n_unconfirmed += 1; }

                    json::write_object(jw) {
                        json::write_key(jw, "fn");          json::write_string(jw, f_fn[..]);
                        json::write_key(jw, "line");        json::write_int(jw, f_line);
                        json::write_key(jw, "kind");        json::write_string(jw, f_kind[..]);
                        json::write_key(jw, "reason_code"); json::write_string(jw, f_rc[..]);
                        json::write_key(jw, "status");      json::write_string(jw, status);
                        json::write_key(jw, "note");        json::write_string(jw, note[..]);
                    };
                    fidx += 1;
                };
            } else {
                json::skip_value(r);
            }
        };
    };
    return json::finish(r);
}

fn emit_ops_trace_jsonl(ops_sl: const s3_dr::ReplayOp[:], skeys: const csr::CsrBytes&,
                        svals: const csr::CsrBytes&, out: u8[>..]&) {
    out.clear();
    for oi in 0..ops_sl.len {
        let op = ops_sl[oi];
        var jw = json::Writer { out: out, indent: 0 };
        json::write_object(jw) {
            json::write_key(jw, "step"); json::write_int(jw, oi);
            json::write_key(jw, "lsn");  json::write_int(jw, op.lsn as! i64);
            json::write_key(jw, "ts");   json::write_int(jw, op.ts as! i64);
            json::write_key(jw, "key");  json::write_string(jw, csr::csr_get(skeys, op.key_idx));
            json::write_key(jw, "val");  json::write_string(jw, csr::csr_get(svals, op.val_idx));
        };
        out.push('\n');
    }
}

fn run_selftest() -> bool {
    var s = sim::Sim {};
    sim::init_seed(s, 4601, 1000);
    var store = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(store, 4601, storage_sim::SimS3Faults {});
    let kp, ok_kp = tls_crypto::ed25519_signer_generate();
    assert(ok_kp);
    defer tls_crypto::ed25519_signer_zeroize(kp);
    let aead = s3_dr::AeadCfg {};
    var core = gfork_core::GforkCore {};
    var dev = storage_sim::SimBlockDev {};
    assert(gfork_core::open_sim(core, dev, s));

    // Synthesize 50,000 CRC32C-chained WAL frames in 5 microbatches, seeding an overdraft at LSN 50,000 + secret key!
    var prev_crc: u32 = 0;
    var raw_b: u8[>..] = [];
    for bi in 0..5 {
        raw_b.clear();
        let lo = (bi * 10000 + 1) as u64;
        let hi = ((bi + 1) * 10000) as u64;
        for k in 0..10000 {
            let lsn = lo + (k as u64);
            if lsn == 49998 {
                prev_crc = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "dek:raw_dek_selftest_1234",
                    "raw_key_material_9999", lsn, lsn, prev_crc, raw_b);
            } else if lsn == 49999 {
                prev_crc = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "tx:49999",
                    "credit:u1:100;email=alice@selftest.example;secret=sk_selftest_999", lsn, lsn, prev_crc, raw_b);
            } else if lsn == 50000 {
                prev_crc = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "tx:50000",
                    "debit:u1:250;email=alice@selftest.example;api_key=ak_secret_777;meta={\"\\u0065mail\":\"bob@selftest.example\",\"secret\":[\"a]\",\"sk_nested_888\"]}",
                    lsn, lsn, prev_crc, raw_b);
            } else {
                prev_crc = gfork_core::encode_wal_frame(gfork_core::OP_PUT, 0, "nop", "ok", lsn, lsn, prev_crc, raw_b);
            }
        }
        assert(s3_dr::upload_wal_microbatch(core, store, aead, "prod", raw_b[..], lo, hi));
    }

    var ops: s3_dr::ReplayOp[>..] = [];
    var keys = csr::CsrBytes {};
    var vals = csr::CsrBytes {};
    var pstats = s3_dr::ReplayPullStats {};
    assert(s3_dr::pull_cow_replay_slice(store, kp, aead, "prod", "", 1, 50000, time::WallSec { sec: 100 }, ops, keys, vals, pstats));
    assert(ops.len == 50000 && pstats.wal_batches_fetched == 5);

    var rfields = csr::CsrBytes {};
    var rkinds: u8[>..] = [];
    assert(load_scrub_rules("", rfields, rkinds));
    let rbloom = build_rule_bloom(rfields);
    var skeys = csr::CsrBytes {};
    var svals = csr::CsrBytes {};
    var seen_raw = csr::CsrBytes {};
    var seen_dedup = dictionary<u64, i64> {};
    var pii_c: i64 = 0; var sec_c: i64 = 0;
    var tmp_k: u8[>..] = [];
    var tmp_v: u8[>..] = [];
    for i in 0..ops.len {
        let k = csr::csr_get(keys, ops[i].key_idx);
        let v = csr::csr_get(vals, ops[i].val_idx);
        scrub_key(rfields, rkinds[..], rbloom, k, "selftest_salt", tmp_k, seen_raw, seen_dedup, pii_c, sec_c);
        scrub_payload(k, v, "selftest_salt", rfields, rkinds[..], rbloom, tmp_v, seen_raw, seen_dedup, pii_c, sec_c);
        ops[i].key_idx = csr::csr_push(skeys, tmp_k[..]);
        ops[i].val_idx = csr::csr_push(svals, tmp_v[..]);
    }
    assert(pii_c >= 3 && sec_c >= 5);
    assert(csr::csr_get(skeys, ops[49997].key_idx) == "dek:<REDACTED_SECRET>");

    // Verify `email = value` (spaces around `=`) & short `1..3`-byte secret auditing (`audit_scrubbed_values`).
    var sp_out: u8[>..] = [];
    var sp_seen = csr::CsrBytes {};
    var sp_dedup = dictionary<u64, i64> {};
    var sp_pii: i64 = 0;
    var sp_sec: i64 = 0;
    scrub_payload("k", "email = bob@corp.example; cvv = 77", "selftest_salt", rfields, rkinds[..], rbloom, sp_out, sp_seen, sp_dedup, sp_pii, sp_sec);
    assert(find(sp_out[..], "bob@corp.example") < 0 && find(sp_out[..], "77") < 0 && sp_pii == 1 && sp_sec == 1);
    var sp_k = csr::CsrBytes {};
    var sp_v = csr::CsrBytes {};
    let _ = csr::csr_push(sp_k, "k");
    let _ = csr::csr_push(sp_v, sp_out[..]);
    assert(audit_scrubbed_values(sp_k, sp_v, sp_seen));
    var bad_v = csr::CsrBytes {};
    let _ = csr::csr_push(bad_v, "cvv = 77");
    assert(!audit_scrubbed_values(sp_k, bad_v, sp_seen));

    assert(audit_scrubbed_values(skeys, svals, seen_raw));

    // Verify code-injection escaping (`${...}` and `\n`) in `append_goose_escaped`!
    var esc_chk: u8[>..] = [];
    append_goose_escaped(esc_chk, "a$${abort(\"pwn\")}b\nc");
    assert(esc_chk[..] == "a$$${abort(\\\"pwn\\\")}b\\nc");

    let t0 = clock_ns();
    assert(!replay_check_ops(ops[..], skeys, svals, 0, ""));
    let replay_us = (clock_ns() - t0) / 1000;

    var min_ops: s3_dr::ReplayOp[>..] = [];
    let t1 = clock_ns();
    let shrunk = sim::shrink_ops_ddmin(ops[..], min_ops) { cand =>
        replay_check_ops(cand, skeys, svals, 0, "")
    };
    let shrink_us = (clock_ns() - t1) / 1000;
    assert(shrunk && min_ops.len == 1);

    var mmd: u8[>..] = [];
    var tlog = trace_ir::TraceLog {};
    for op in min_ops {
        trace_ir::record(tlog, op.ts, op.lsn, 1, op.lsn, trace_ir::EventKind.Call,
                         "client", "node", csr::csr_get(skeys, op.key_idx));
    }
    trace_ir::emit_mermaid_seq(tlog, mmd);
    assert(find(mmd[..], "sequenceDiagram") >= 0);

    var scen: u8[>..] = [];
    emit_replay_scenario("prod", 1, 50000, min_ops[..], skeys, svals, 0, "", scen);
    assert(audit_zero_leaks(scen[..], seen_raw) && audit_zero_leaks(mmd[..], seen_raw));
    assert(find(scen[..], "alice@selftest.example") < 0 && find(scen[..], "bob@selftest.example") < 0);
    assert(find(scen[..], "sk_nested_888") < 0 && find(scen[..], "ak_secret_777") < 0);
    assert(find(scen[..], "@spec::scenario") >= 0);

    // Stage 53B (`53B-CEX-FLYWHEEL`): verify `gfork.trace.v1` -> TLA+ JSONL conversion, `pure fn` sig parser,
    // and BLAKE3-deduped `.gfork/mem/inbox/` FRICTION emission!
    var tla_out: u8[>..] = [];
    let sample_tr = "{\"ts\":10,\"lsn\":1,\"trace_id\":99,\"span_id\":7,\"parent_span_id\":1,\"action\":\"Inc\",\"state\":{\"x\":0}}\n{\"ts\":20,\"lsn\":2,\"trace_id\":99,\"span_id\":8,\"parent_span_id\":7,\"label\":\"x=1\"}\n";
    assert(convert_trace_ir_to_tla_jsonl(sample_tr, tla_out));
    assert(find(tla_out[..], "\"_action\":\"Inc\"") >= 0 && find(tla_out[..], "\"x\":0") >= 0 && find(tla_out[..], "\"x\":1") >= 0);
    var bad_tr: u8[>..] = [];
    assert(!convert_trace_ir_to_tla_jsonl("not json\n", bad_tr));

    var pns = csr::CsrBytes {};
    var pts = csr::CsrBytes {};
    assert(find_pure_fn_params("pure fn f(x: i64, xs: const u8[:]) -> i64 { return x; }", "f", pns, pts));
    assert(csr::csr_len(pns) == 2 && csr::csr_get(pns, 0) == "x" && csr::csr_get(pts, 1) == "const u8[:]");
    assert(!find_pure_fn_params("fn impure_f(x: i64) -> i64 { return x; }", "impure_f", pns, pts));

    var ftmp: u8[>..] = [];
    format(ftmp, ".work/replay_st_f_", pid());
    let _ = fs::remove_tree(ftmp[..]);
    let _ = fs::make_dirs(ftmp[..]);
    var fid1: u8[>..] = [];
    var fid2: u8[>..] = [];
    let ok_f1 = emit_replay_friction_dedup(ftmp[..], "tla", "IMPL_BUG", "spec.tla", "step 1", fid1);
    let ok_f2 = emit_replay_friction_dedup(ftmp[..], "tla", "IMPL_BUG", "spec.tla", "step 1", fid2);
    let _ = fs::remove_tree(ftmp[..]);
    assert(ok_f1 && !ok_f2 && fid1[..] == fid2[..] && starts_with(fid1[..], "friction:verif:"));

    print("REPLAY_SELFTEST: PASS ops=50000->min=", min_ops.len, " replay_us=", replay_us,
          " shrink_us=", shrink_us, " pii_scrubbed=", pii_c, " secrets_redacted=", sec_c, "\n");
    return true;
}

fn print_usage() {
    print("Usage: goose run tools/replay.goose -- [--selftest|--self-test] [--branch <src>] [--replay-branch <dst> --signer-key <64B>]\n",
          "  [--signer-pub <32B>] [--aead-key-hex <64hex> --tenant-id <N> --epoch <N>] [--lsn <start..end>]\n",
          "  [--s3-endpoint <url> --bucket <bkt> [--region <r>] [--salt <s|GFORK_REPLAY_SALT>] [--allow-local] [--access-key AK] [--secret-key SK]]\n",
          "  [--wal <file>] [--target <app.goose>] [--out-scenario <file.goose>] [--out-mermaid <file.mmd>] [--out-trace <file.jsonl>]\n",
          "  [--trace-in <trace.jsonl> --tla-spec <Spec.tla> [--tla-cfg <Spec.cfg>]] [--confirm-z3 <verdict.json>]\n",
          "  [--log-friction] [--friction-root <dir>] [--inv-mode kv_neg_bal|val_contains] [--inv-arg <str>] [--format=text|json|--json]\n");
}

fn main() {
    let av = args();
    var cfg = ReplayConfig {};
    var branch: u8[>..] = [];
    var replay_branch: u8[>..] = [];
    var s3_ep: u8[>..] = [];
    var bucket: u8[>..] = [];
    var ak: u8[>..] = [];
    var sk: u8[>..] = [];
    var region: u8[>..] = []; region.append("us-east-1");
    var wal_path: u8[>..] = [];
    var target_path: u8[>..] = [];
    var out_scen: u8[>..] = [];
    var out_mmd: u8[>..] = [];
    var out_trace: u8[>..] = [];
    var out_flame: u8[>..] = [];
    var trace_in: u8[>..] = [];
    var tla_spec: u8[>..] = [];
    var tla_cfg: u8[>..] = [];
    var confirm_z3_path: u8[>..] = [];
    var friction_root: u8[>..] = []; friction_root.append(".");
    var salt: u8[>..] = [];
    var inv_arg: u8[>..] = [];
    var signer_key_path: u8[>..] = [];
    var signer_pub_path: u8[>..] = [];
    var aead_hex: u8[>..] = [];

    let _ = env("AWS_ACCESS_KEY_ID", ak);
    let _ = env("AWS_SECRET_ACCESS_KEY", sk);
    let _ = env("GFORK_REPLAY_SALT", salt);
    defer {
        secure_zero(sk[..]);
        secure_zero(salt[..]);
        secure_zero(aead_hex[..]);
    }

    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        if a == "--help" || a == "-h" { print_usage(); return; }
        if a == "--selftest" || a == "--self-test" { cfg.selftest = true; i += 1; continue; }
        if a == "--allow-local" { cfg.allow_local = true; i += 1; continue; }
        if a == "--flight-ring" { cfg.flight_ring = true; i += 1; continue; }
        if a == "--log-friction" { cfg.log_friction = true; i += 1; continue; }
        if starts_with(a, "--friction-root=") { friction_root.clear(); friction_root.append(a[16..]); i += 1; continue; }
        if a == "--flamegraph" && i + 1 < av.len && (av[i + 1] == "-" || !starts_with(av[i + 1], "-")) {
            out_flame.clear(); out_flame.append(av[i + 1]); i += 2; continue;
        }
        if starts_with(a, "--flamegraph=") { out_flame.clear(); out_flame.append(a[13..]); i += 1; continue; }
        if a == "--flamegraph" { out_flame.clear(); out_flame.append("-"); i += 1; continue; }
        if a == "--json" || a == "--format=json" { cfg.format_json = true; i += 1; continue; }
        if a == "--format=text" { cfg.format_json = false; i += 1; continue; }
        if i + 1 >= av.len {
            eprint("goose replay: unknown or incomplete flag: ", a);
            exit(2);
        }
        let v = av[i + 1];
        if a == "--format" {
            if v == "json" { cfg.format_json = true; }
            else if v == "text" { cfg.format_json = false; }
            else { eprint("goose replay: invalid --format: ", v); exit(2); }
            i += 2; continue;
        }
        if a == "--branch" { branch.clear(); branch.append(v); i += 2; continue; }
        if a == "--replay-branch" { replay_branch.clear(); replay_branch.append(v); i += 2; continue; }
        if a == "--s3-endpoint" { s3_ep.clear(); s3_ep.append(v); i += 2; continue; }
        if a == "--bucket" { bucket.clear(); bucket.append(v); i += 2; continue; }
        if a == "--access-key" { ak.clear(); ak.append(v); i += 2; continue; }
        if a == "--secret-key" { sk.clear(); sk.append(v); i += 2; continue; }
        if a == "--region" { region.clear(); region.append(v); i += 2; continue; }
        if a == "--wal" { wal_path.clear(); wal_path.append(v); i += 2; continue; }
        if a == "--target" { target_path.clear(); target_path.append(v); i += 2; continue; }
        if a == "--out-scenario" { out_scen.clear(); out_scen.append(v); i += 2; continue; }
        if a == "--out-mermaid" { out_mmd.clear(); out_mmd.append(v); i += 2; continue; }
        if a == "--out-trace" { out_trace.clear(); out_trace.append(v); i += 2; continue; }
        if a == "--trace-in" { trace_in.clear(); trace_in.append(v); i += 2; continue; }
        if a == "--tla-spec" { tla_spec.clear(); tla_spec.append(v); i += 2; continue; }
        if a == "--tla-cfg" { tla_cfg.clear(); tla_cfg.append(v); i += 2; continue; }
        if a == "--confirm-z3" { confirm_z3_path.clear(); confirm_z3_path.append(v); i += 2; continue; }
        if a == "--friction-root" { friction_root.clear(); friction_root.append(v); i += 2; continue; }
        if a == "--salt" { salt.clear(); salt.append(v); i += 2; continue; }
        if a == "--inv-arg" { inv_arg.clear(); inv_arg.append(v); i += 2; continue; }
        if a == "--signer-key" { signer_key_path.clear(); signer_key_path.append(v); i += 2; continue; }
        if a == "--signer-pub" { signer_pub_path.clear(); signer_pub_path.append(v); i += 2; continue; }
        if a == "--aead-key-hex" { aead_hex.clear(); aead_hex.append(v); i += 2; continue; }
        if a == "--tenant-id" {
            let tv, ok_t = s3_dr::parse_u64_strict(v);
            if !ok_t { print("goose replay: invalid --tenant-id\n"); exit(2); }
            cfg.tenant_id = tv; i += 2; continue;
        }
        if a == "--epoch" {
            let ev, ok_e = s3_dr::parse_u64_strict(v);
            if !ok_e { print("goose replay: invalid --epoch\n"); exit(2); }
            cfg.epoch = ev; i += 2; continue;
        }
        if a == "--inv-mode" {
            if v == "kv_neg_bal" { cfg.inv_mode = 0; }
            else if v == "val_contains" { cfg.inv_mode = 1; }
            else { print("goose replay: invalid --inv-mode (expected kv_neg_bal|val_contains): ", v, "\n"); exit(2); }
            i += 2; continue;
        }
        if a == "--lsn" {
            if !parse_lsn_range(v, cfg.start_lsn, cfg.end_lsn) {
                print("goose replay: invalid --lsn range\n");
                exit(2);
            }
            i += 2; continue;
        }
        print("goose replay: unknown flag: ", a, "\n");
        exit(2);
    }

    if cfg.selftest {
        if !run_selftest() { exit(1); }
        return;
    }

    // Standalone Mode A (`53B-CEX-FLYWHEEL`): `gfork.trace.v1` -> `tlc --trace` (`IMPL_BUG` vs `SPEC_BUG`).
    if trace_in.len > 0 {
        if tla_spec.len == 0 {
            eprint("goose replay: --trace-in requires --tla-spec <Spec.tla>");
            exit(2);
        }
        var verdict: u8[>..] = [];
        var detail: u8[>..] = [];
        let ok_cls = classify_trace_vs_tla(trace_in[..], tla_spec[..], tla_cfg[..], verdict, detail);
        var fid: u8[>..] = [];
        var fric_emitted = false;
        if cfg.log_friction && (verdict[..] == "IMPL_BUG" || verdict[..] == "SPEC_BUG") {
            fric_emitted = emit_replay_friction_dedup(friction_root[..], "tla", verdict[..], tla_spec[..], detail[..], fid);
        }
        var rcpt_t: u8[>..] = [];
        var jw_t = json::Writer { out: rcpt_t, indent: 0 };
        json::write_object(jw_t) {
            json::write_key(jw_t, "schema");           json::write_string(jw_t, "gfork.cex.tla.v1");
            json::write_key(jw_t, "trace_in");         json::write_string(jw_t, trace_in[..]);
            json::write_key(jw_t, "tla_spec");         json::write_string(jw_t, tla_spec[..]);
            json::write_key(jw_t, "classification");   json::write_string(jw_t, verdict[..]);
            json::write_key(jw_t, "detail");           json::write_string(jw_t, detail[..]);
            json::write_key(jw_t, "friction_id");      json::write_string(jw_t, fid[..]);
            json::write_key(jw_t, "friction_emitted"); json::write_bool(jw_t, fric_emitted);
        };
        var rk_t: u8[>..] = [];
        cas::key_hex("cex_tla1", rcpt_t[..], rk_t);
        let _ = cas::put_receipt(rk_t[..], "replay_tla", ok_cls, rcpt_t[..]);
        if cfg.format_json {
            rcpt_t.push('\n');
            print(rcpt_t[..]);
        } else {
            print("goose replay tla-cex: classification=", verdict[..], " spec=", tla_spec[..],
                  " friction_emitted=", if fric_emitted { 1 } else { 0 }, " detail=", detail[..], "\n");
        }
        if !ok_cls { exit(2); }
        return;
    }

    // Standalone Mode B (`53B-CEX-FLYWHEEL`): Z3 Concrete CEX Confirm (Silk Stage-5 analog).
    if confirm_z3_path.len > 0 {
        var res_arr: u8[>..] = [];
        var n_conf: i64 = 0; var n_spur: i64 = 0; var n_unc: i64 = 0;
        let ok_z = confirm_z3_cex_file(confirm_z3_path[..], target_path[..], res_arr, n_conf, n_spur, n_unc);
        var fid: u8[>..] = [];
        var fric_emitted = false;
        if cfg.log_friction && n_conf > 0 {
            var zdet: u8[>..] = [];
            format(zdet, "confirmed=", n_conf);
            let tgt_lbl = if target_path.len > 0 { target_path[..] } else { confirm_z3_path[..] };
            fric_emitted = emit_replay_friction_dedup(friction_root[..], "static", "CONFIRMED_IMPL_BUG", tgt_lbl, zdet[..], fid);
        }
        var rcpt_z: u8[>..] = [];
        var jw_z = json::Writer { out: rcpt_z, indent: 0 };
        json::write_object(jw_z) {
            json::write_key(jw_z, "schema");           json::write_string(jw_z, "gfork.cex.z3.v1");
            json::write_key(jw_z, "confirmed");        json::write_int(jw_z, n_conf);
            json::write_key(jw_z, "spurious");         json::write_int(jw_z, n_spur);
            json::write_key(jw_z, "unconfirmed");      json::write_int(jw_z, n_unc);
            json::write_key(jw_z, "friction_id");      json::write_string(jw_z, fid[..]);
            json::write_key(jw_z, "friction_emitted"); json::write_bool(jw_z, fric_emitted);
            json::write_key(jw_z, "results");
            json::write_raw(jw_z, if res_arr.len > 0 { res_arr[..] } else { "[]" });
        };
        var rk_z: u8[>..] = [];
        cas::key_hex("cex_z3_1", rcpt_z[..], rk_z);
        let _ = cas::put_receipt(rk_z[..], "replay_z3", ok_z && n_conf == 0, rcpt_z[..]);
        if cfg.format_json {
            rcpt_z.push('\n');
            print(rcpt_z[..]);
        } else {
            print("goose replay confirm-z3: confirmed=", n_conf, " spurious=", n_spur,
                  " unconfirmed=", n_unc, " friction_emitted=", if fric_emitted { 1 } else { 0 }, "\n");
        }
        if !ok_z { exit(2); }
        return;
    }

    if branch.len > 0 && !s3_dr::valid_branch_name(branch[..]) {
        print("goose replay: invalid --branch name\n");
        exit(2);
    }
    if replay_branch.len > 0 && !s3_dr::valid_branch_name(replay_branch[..]) {
        print("goose replay: invalid --replay-branch name\n");
        exit(2);
    }
    if replay_branch.len > 0 && signer_key_path.len == 0 {
        print("goose replay: --replay-branch requires --signer-key <64B-raw-ed25519>\n");
        exit(2);
    }

    // Default to per-run CSPRNG 32-byte salt when neither `GFORK_REPLAY_SALT` nor `--salt` was provided!
    if salt.len == 0 {
        var r32: u8[32] = [0; 32];
        if !random_bytes(r32[..]) {
            print("goose replay: CSPRNG salt generation failed\n");
            exit(2);
        }
        hex_append_bytes(r32[..], salt);
        secure_zero(r32[..]);
    }

    var rfields = csr::CsrBytes {};
    var rkinds: u8[>..] = [];
    if !load_scrub_rules(target_path[..], rfields, rkinds) {
        print("goose replay: failed to read --target file\n");
        exit(2);
    }

    var ops: s3_dr::ReplayOp[>..] = [];
    var keys = csr::CsrBytes {};
    var vals = csr::CsrBytes {};
    var pstats = s3_dr::ReplayPullStats {};

    if wal_path.len > 0 {
        var raw_wal: u8[>..] = [];
        if !read_file(wal_path[..], raw_wal) {
            print("goose replay: failed to read --wal file\n");
            exit(2);
        }
        var last_crc: u32 = 0;
        if !s3_dr::decode_wal_stream_range(raw_wal[..], cfg.start_lsn, cfg.end_lsn, 0, false, ops, keys, vals, last_crc) {
            print("goose replay: corrupt WAL stream (CRC32C check failed)\n");
            exit(2);
        }
        pstats.total_ops = ops.len;
    } else {
        if s3_ep.len == 0 || bucket.len == 0 || branch.len == 0 {
            print("goose replay: specify --wal <file> or (--s3-endpoint + --bucket + --branch)\n");
            exit(2);
        }
        if ak.len == 0 { let _ = env("AWS_ACCESS_KEY_ID", ak); }
        if sk.len == 0 { let _ = env("AWS_SECRET_ACCESS_KEY", sk); }
        if ak.len == 0 || sk.len == 0 {
            print("goose replay: missing S3 credentials (pass --access-key/--secret-key or set AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY)\n");
            exit(2);
        }
        var aead = s3_dr::AeadCfg { tenant_id: cfg.tenant_id, epoch: cfg.epoch, .. };
        if aead_hex.len > 0 {
            if !hex_decode_32(aead_hex[..], aead.key32) {
                print("goose replay: invalid --aead-key-hex (expected 64 hex chars)\n");
                exit(2);
            }
            aead.enabled = true;
        }
        defer secure_zero(aead.key32[..]);

        var priv32: u8[32] = [0; 32];
        var pub32: u8[32] = [0; 32];
        defer secure_zero(priv32[..]);
        if signer_key_path.len > 0 {
            var kraw: u8[>..] = [];
            if !read_file(signer_key_path[..], kraw) || kraw.len != 64 {
                secure_zero(kraw[..]);
                print("goose replay: --signer-key must be a 64-byte raw Ed25519 (priv32||pub32) file\n");
                exit(2);
            }
            for j in 0..32 { priv32[j] = kraw[j]; pub32[j] = kraw[32 + j]; }
            secure_zero(kraw[..]);
        } else if signer_pub_path.len > 0 {
            var praw: u8[>..] = [];
            if !read_file(signer_pub_path[..], praw) || praw.len != 32 {
                print("goose replay: --signer-pub must be a 32-byte raw Ed25519 pubkey file\n");
                exit(2);
            }
            for j in 0..32 { pub32[j] = praw[j]; }
        }
        let kp = tls_crypto::ed25519_signer_from_raw(priv32, pub32);
        defer tls_crypto::ed25519_signer_zeroize(kp);

        var cli = s3::S3Client {};
        s3::client_init(cli, s3::S3Config {
            endpoint: s3_ep[..],
            region: region[..],
            bucket: bucket[..],
            access_key: ak[..],
            secret_key: sk[..],
            allow_local: cfg.allow_local || is_local_endpoint(s3_ep[..]),
            timeout_ms: 5000,
        });
        defer s3::client_close(cli);
        if !s3_dr::pull_cow_replay_slice(cli, kp, aead, branch[..], replay_branch[..],
                                         cfg.start_lsn, cfg.end_lsn, time::WallSec { sec: time_ns() / time::NS_PER_SEC },
                                         ops, keys, vals, pstats) {
            print("goose replay: failed to pull verified CoW slice from S3\n");
            exit(2);
        }
    }

    // Fail-closed GDPR & `#secret`/`#pii` scrub pass (both keys and values) BEFORE replay output / file writes!
    let rbloom = build_rule_bloom(rfields);
    var skeys = csr::CsrBytes {};
    var svals = csr::CsrBytes {};
    var seen_raw = csr::CsrBytes {};
    var seen_dedup = dictionary<u64, i64> {};
    var pii_cnt: i64 = 0;
    var sec_cnt: i64 = 0;
    var tmp_k: u8[>..] = [];
    var tmp_v: u8[>..] = [];
    for oi in 0..ops.len {
        let k = csr::csr_get(keys, ops[oi].key_idx);
        let v = csr::csr_get(vals, ops[oi].val_idx);
        scrub_key(rfields, rkinds[..], rbloom, k, salt[..], tmp_k, seen_raw, seen_dedup, pii_cnt, sec_cnt);
        scrub_payload(k, v, salt[..], rfields, rkinds[..], rbloom, tmp_v, seen_raw, seen_dedup, pii_cnt, sec_cnt);
        ops[oi].key_idx = csr::csr_push(skeys, tmp_k[..]);
        ops[oi].val_idx = csr::csr_push(svals, tmp_v[..]);
    }

    // Local `<5 ms` deterministic replay & `ddmin` shrink!
    let t_rep0 = clock_ns();
    let passed = replay_check_ops(ops[..], skeys, svals, cfg.inv_mode, inv_arg[..]);
    let replay_us = (clock_ns() - t_rep0) / 1000;

    var min_ops: s3_dr::ReplayOp[>..] = [];
    var shrink_us: i64 = 0;
    let reproduced = !passed;
    if reproduced {
        let t_sh0 = clock_ns();
        let shrunk = sim::shrink_ops_ddmin(ops[..], min_ops) { cand =>
            replay_check_ops(cand, skeys, svals, cfg.inv_mode, inv_arg[..])
        };
        shrink_us = (clock_ns() - t_sh0) / 1000;
        if !shrunk || min_ops.len == 0 {
            min_ops.clear();
            for op in ops { min_ops.push(op); }
        }
    }

    if !audit_scrubbed_values(skeys, svals, seen_raw) {
        print("goose replay: FAIL-CLOSED short raw PII/secret leak detected in scrubbed ops!\n");
        exit(3);
    }

    // Emit Mermaid sequence diagram (`trace_ir::emit_mermaid_seq`) & folded flamegraph (`--flight-ring --flamegraph`).
    var mmd: u8[>..] = [];
    var tlog = trace_ir::TraceLog {};
    if cfg.flight_ring { trace_ir::init_flight_ring(tlog, 4096); }
    let trace_src = if reproduced { min_ops[..] } else { ops[..] };
    let cap_n = min(trace_src.len, if cfg.flight_ring { 4096 } else { 64 });
    for ti in 0..cap_n {
        let op = trace_src[ti];
        let d_ns: u64 = if ti + 1 < cap_n && trace_src[ti + 1].ts > op.ts { trace_src[ti + 1].ts - op.ts } else { 1000 };
        trace_ir::record(tlog, op.ts, op.lsn, 1, op.lsn, trace_ir::EventKind.Call,
                         "client", "node", csr::csr_get(skeys, op.key_idx), 0, 0, 0, d_ns);
    }
    trace_ir::emit_mermaid_seq(tlog, mmd);
    if !audit_zero_leaks(mmd[..], seen_raw) {
        print("goose replay: FAIL-CLOSED raw PII/secret leak detected in Mermaid output!\n");
        exit(3);
    }
    if out_mmd.len > 0 && !write_file(out_mmd[..], mmd[..]) {
        print("goose replay: failed to write --out-mermaid\n");
        exit(2);
    }
    if out_flame.len > 0 {
        var fg: u8[>..] = [];
        trace_ir::emit_flamegraph_folded(tlog, fg);
        if !audit_zero_leaks(fg[..], seen_raw) {
            print("goose replay: FAIL-CLOSED raw PII/secret leak detected in --flamegraph output!\n");
            exit(3);
        }
        if out_flame[..] == "-" {
            write_stdout(fg[..]);
        } else if !write_file(out_flame[..], fg[..]) {
            print("goose replay: failed to write --flamegraph\n");
            exit(2);
        }
    }

    if out_trace.len > 0 {
        var tr_buf: u8[>..] = [];
        emit_ops_trace_jsonl(if reproduced { min_ops[..] } else { ops[..] }, skeys, svals, tr_buf);
        if !audit_zero_leaks(tr_buf[..], seen_raw) {
            print("goose replay: FAIL-CLOSED raw PII/secret leak detected in --out-trace output!\n");
            exit(3);
        }
        if !write_file(out_trace[..], tr_buf[..]) {
            print("goose replay: failed to write --out-trace\n");
            exit(2);
        }
    }

    if out_scen.len > 0 {
        var scen: u8[>..] = [];
        let br_lbl: const u8[:] = if branch.len > 0 { branch[..] } else { "local_wal" };
        emit_replay_scenario(br_lbl, cfg.start_lsn, cfg.end_lsn,
                             if reproduced { min_ops[..] } else { ops[..min(ops.len, 16)] },
                             skeys, svals, cfg.inv_mode, inv_arg[..], scen);
        if !audit_zero_leaks(scen[..], seen_raw) {
            print("goose replay: FAIL-CLOSED raw PII/secret leak detected in @scenario output!\n");
            exit(3);
        }
        if !write_file(out_scen[..], scen[..]) {
            print("goose replay: failed to write --out-scenario\n");
            exit(2);
        }
    }

    var tla_cls: u8[>..] = [];
    var tla_det: u8[>..] = [];
    var fric_id: u8[>..] = [];
    var fric_emitted = false;
    if reproduced && tla_spec.len > 0 {
        var auto_tr: u8[>..] = [];
        let _ = fs::make_dirs(".work");
        format(auto_tr, ".work/replay_auto_tr_", pid(), ".jsonl");
        var tr_auto_buf: u8[>..] = [];
        emit_ops_trace_jsonl(min_ops[..], skeys, svals, tr_auto_buf);
        if audit_zero_leaks(tr_auto_buf[..], seen_raw) && write_file(auto_tr[..], tr_auto_buf[..]) {
            defer { let _ = delete_file(auto_tr[..]); }
            let _ = classify_trace_vs_tla(auto_tr[..], tla_spec[..], tla_cfg[..], tla_cls, tla_det);
        }
    }
    if reproduced && cfg.log_friction {
        let fkind = if tla_cls.len > 0 { tla_cls[..] } else { "REPLAY_REPRODUCED" };
        let ftgt = if tla_spec.len > 0 { tla_spec[..] } else if branch.len > 0 { branch[..] } else { wal_path[..] };
        var fdet: u8[>..] = [];
        format(fdet, "ops_min=", min_ops.len, " ", tla_det[..]);
        fric_emitted = emit_replay_friction_dedup(friction_root[..], "sim", fkind, ftgt, fdet[..], fric_id);
    }

    var rcpt_j: u8[>..] = [];
    var jw_r = json::Writer { out: rcpt_j, indent: 0 };
    json::write_object(jw_r) {
        json::write_key(jw_r, "schema");              json::write_string(jw_r, "gfork.replay.v1");
        json::write_key(jw_r, "reproduced");          json::write_bool(jw_r, reproduced);
        json::write_key(jw_r, "ops_in");              json::write_int(jw_r, ops.len);
        json::write_key(jw_r, "ops_min");             json::write_int(jw_r, min_ops.len);
        json::write_key(jw_r, "replay_us");           json::write_int(jw_r, replay_us);
        json::write_key(jw_r, "shrink_us");           json::write_int(jw_r, shrink_us);
        json::write_key(jw_r, "wal_batches_fetched"); json::write_int(jw_r, pstats.wal_batches_fetched);
        json::write_key(jw_r, "cold_chunks_fetched"); json::write_int(jw_r, pstats.cold_chunks_fetched);
        json::write_key(jw_r, "branch_created");      json::write_bool(jw_r, pstats.branch_created);
        json::write_key(jw_r, "pii_scrubbed");        json::write_int(jw_r, pii_cnt);
        json::write_key(jw_r, "secrets_redacted");    json::write_int(jw_r, sec_cnt);
        if tla_cls.len > 0 {
            json::write_key(jw_r, "tla_classification"); json::write_string(jw_r, tla_cls[..]);
        }
        if fric_id.len > 0 {
            json::write_key(jw_r, "friction_id");        json::write_string(jw_r, fric_id[..]);
            json::write_key(jw_r, "friction_emitted");   json::write_bool(jw_r, fric_emitted);
        }
    };
    var rep_key: u8[>..] = [];
    cas::key_hex("replay1", rcpt_j[..], rep_key);
    let _ = cas::put_receipt(rep_key[..], "replay", true, rcpt_j[..]);

    if cfg.format_json {
        rcpt_j.push('\n');
        print(rcpt_j[..]);
    } else {
        print("goose replay: reproduced=", if reproduced { 1 } else { 0 },
              " ops_in=", ops.len, " ops_min=", min_ops.len,
              " replay_us=", replay_us, " shrink_us=", shrink_us,
              " pii_scrubbed=", pii_cnt, " secrets_redacted=", sec_cnt, "\n");
    }
}
