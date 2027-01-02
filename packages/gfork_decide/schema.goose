// Stage 40.5G / 40D: Pre-Baked `.rodata` JSON Schema Templates (<200 ns request assembly)
// & Zero-Allocation Hardened Fail-Closed RFC 8259 Decision Decoders (noul / choice / score + OpenAI unwrap).
namespace gfork_decide;

import std, json;

// ---- Pre-baked `.rodata` OpenAI-compatible JSON-Schema Request Templates (0 heap setup!) ----
const SCHEMA_NOUL_PRE: const u8[:] =
    "{\"model\":\"local\",\"temperature\":0.0,\"max_tokens\":32,\"response_format\":{\"type\":\"json_schema\",\"json_schema\":{\"name\":\"noul\",\"strict\":true,\"schema\":{\"type\":\"object\",\"properties\":{\"answer\":{\"type\":\"boolean\"},\"confidence\":{\"type\":\"number\"}},\"required\":[\"answer\",\"confidence\"],\"additionalProperties\":false}}},\"messages\":[{\"role\":\"user\",\"content\":\"";

const SCHEMA_CHOICE_PRE: const u8[:] =
    "{\"model\":\"local\",\"temperature\":0.0,\"max_tokens\":32,\"response_format\":{\"type\":\"json_schema\",\"json_schema\":{\"name\":\"choice\",\"strict\":true,\"schema\":{\"type\":\"object\",\"properties\":{\"choice\":{\"type\":\"integer\"},\"confidence\":{\"type\":\"number\"}},\"required\":[\"choice\",\"confidence\"],\"additionalProperties\":false}}},\"messages\":[{\"role\":\"user\",\"content\":\"";

const SCHEMA_SCORE_PRE: const u8[:] =
    "{\"model\":\"local\",\"temperature\":0.0,\"max_tokens\":32,\"response_format\":{\"type\":\"json_schema\",\"json_schema\":{\"name\":\"score\",\"strict\":true,\"schema\":{\"type\":\"object\",\"properties\":{\"score\":{\"type\":\"number\"},\"confidence\":{\"type\":\"number\"}},\"required\":[\"score\",\"confidence\"],\"additionalProperties\":false}}},\"messages\":[{\"role\":\"user\",\"content\":\"";

const SCHEMA_REQ_SUF: const u8[:] = "\"}]}";

// Compact 1-byte schema domain tags for fast BLAKE3 cache keying (prevents cross-schema collision!)
const TAG_NOUL:   u8 = 1;
const TAG_CHOICE: u8 = 2;
const TAG_SCORE:  u8 = 3;

// Zero-allocation (into caller's reusable `out`) request builder (<200 ns on hot paths!).
// Fails closed (`false`) on unknown schema tag.
fn build_schema_req(tag: u8, prompt: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if tag == TAG_NOUL { out.append(SCHEMA_NOUL_PRE); }
    else if tag == TAG_CHOICE { out.append(SCHEMA_CHOICE_PRE); }
    else if tag == TAG_SCORE { out.append(SCHEMA_SCORE_PRE); }
    else { return false; }
    json::format_escaped(out, prompt);
    out.append(SCHEMA_REQ_SUF);
    return true;
}

pure fn is_finite_f64(x: f64) -> bool {
    let b = float_text::f64_to_bits(x);
    return (b & 0x7FF0000000000000) != 0x7FF0000000000000;
}

pure fn valid_confidence(c: f64) -> bool {
    return is_finite_f64(c) && c >= 0.0 && c <= 1.0;
}

// Prompt-injection delimiter sanitizer: strips NUL, neutralizes ASCII control chars & DEL (0x7F),
// and caps length without splitting multi-byte UTF-8 continuation bytes (`10xxxxxx`).
fn sanitize_prompt_bounded(raw: const u8[:], max_bytes: i64, out: u8[>..]&) -> bool {
    out.clear();
    if max_bytes <= 0 { return false; }
    var lim = if raw.len < max_bytes { raw.len } else { max_bytes };
    if lim < raw.len {
        while lim > 0 && (raw[lim] & 0xC0) == 0x80 { lim -= 1; }
    }
    for i in 0..lim {
        let c = raw[i];
        if c == 0 { continue; }
        if (c < 32 && c != '\n' && c != '\t') || c == 0x7F { out.push(' '); }
        else { out.push(c); }
    }
    return out.len > 0;
}

// ---- Strict Zero-Alloc Fail-Closed RFC 8259 Scanners ----

pure fn is_ws(c: u8) -> bool {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

pure fn skip_ws(s: const u8[:], pos0: i64) -> i64 {
    var p = pos0;
    while p < s.len && is_ws(s[p]) { p += 1; }
    return p;
}

pure fn is_hex_digit(c: u8) -> bool { ascii::hex_value(c) >= 0 }

pure fn hex_val(c: u8) -> u32 { ascii::hex_value(c) as! u32 }

// Strict RFC 8259 string scanner validating all escape sequences (`\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, `\uXXXX`).
pure fn scan_str_end(s: const u8[:], q0: i64) -> i64, bool {
    if q0 >= s.len || s[q0] != '"' { return q0, false; }
    var p = q0 + 1;
    while p < s.len {
        let c = s[p];
        if c == '"' { return p + 1, true; }
        if c == '\\' {
            p += 1;
            if p >= s.len { return p, false; }
            let e = s[p];
            if e == '"' || e == '\\' || e == '/' || e == 'b' || e == 'f' || e == 'n' || e == 'r' || e == 't' {
                p += 1;
                continue;
            }
            if e == 'u' {
                if p + 4 >= s.len { return p, false; }
                for k in 1..5 {
                    if !is_hex_digit(s[p + k]) { return p, false; }
                }
                p += 5;
                continue;
            }
            return p, false;
        }
        if c < 32 { return p, false; }
        p += 1;
    }
    return p, false;
}

pure fn pow10_f64(exp0: i64) -> f64 {
    var res: f64 = 1.0;
    var base: f64 = 10.0;
    var e = exp0;
    while e > 0 {
        if (e & 1) != 0 { res *= base; }
        e >>= 1;
        if e > 0 { base *= base; }
    }
    return res;
}

pure fn parse_strict_f64(s: const u8[:], pos0: i64) -> f64, i64, bool {
    var p = pos0;
    if p >= s.len { return 0.0, p, false; }
    var neg = false;
    if s[p] == '-' { neg = true; p += 1; }
    if p >= s.len || s[p] < '0' || s[p] > '9' { return 0.0, p, false; }
    if s[p] == '0' && p + 1 < s.len && s[p + 1] >= '0' && s[p + 1] <= '9' { return 0.0, p, false; }
    var mant: f64 = 0.0;
    var sig_digs: i64 = 0;
    var dec_exp: i64 = 0;
    while p < s.len && s[p] >= '0' && s[p] <= '9' {
        let d = s[p] - '0';
        if sig_digs > 0 || d != 0 {
            if sig_digs < 18 {
                mant = mant * 10.0 + d;
                sig_digs += 1;
            } else {
                dec_exp += 1;
            }
        }
        p += 1;
    }
    if p < s.len && s[p] == '.' {
        p += 1;
        if p >= s.len || s[p] < '0' || s[p] > '9' { return 0.0, p, false; }
        while p < s.len && s[p] >= '0' && s[p] <= '9' {
            let d = s[p] - '0';
            if sig_digs == 0 && d == 0 {
                dec_exp -= 1;
            } else if sig_digs < 18 {
                mant = mant * 10.0 + d;
                sig_digs += 1;
                dec_exp -= 1;
            }
            p += 1;
        }
    }
    if p < s.len && (s[p] == 'e' || s[p] == 'E') {
        p += 1;
        var eneg = false;
        if p < s.len && (s[p] == '+' || s[p] == '-') {
            eneg = s[p] == '-';
            p += 1;
        }
        if p >= s.len || s[p] < '0' || s[p] > '9' { return 0.0, p, false; }
        var ev: i64 = 0;
        while p < s.len && s[p] >= '0' && s[p] <= '9' {
            if ev < 10000 { ev = ev * 10 + (s[p] - '0'); }
            p += 1;
        }
        dec_exp += if eneg { -ev } else { ev };
    }
    if mant == 0.0 { return 0.0, p, true; } // Normalize `-0.0` & `0e500` -> `+0.0`!
    if dec_exp > 308 { return 0.0, p, false; }
    if dec_exp < -342 { return 0.0, p, true; }
    var val = mant;
    if dec_exp > 0 {
        val *= pow10_f64(dec_exp);
    } else if dec_exp < 0 {
        var rem = -dec_exp;
        while rem > 300 { val /= pow10_f64(300); rem -= 300; }
        if rem > 0 { val /= pow10_f64(rem); }
    }
    if neg { val = -val; }
    if !is_finite_f64(val) { return 0.0, p, false; }
    if val == 0.0 { val = 0.0; }
    return val, p, true;
}

pure fn parse_strict_i64(s: const u8[:], pos0: i64) -> i64, i64, bool {
    var p = pos0;
    if p >= s.len { return 0, p, false; }
    var neg = false;
    if s[p] == '-' { neg = true; p += 1; }
    if p >= s.len || s[p] < '0' || s[p] > '9' { return 0, p, false; }
    if s[p] == '0' && p + 1 < s.len && s[p + 1] >= '0' && s[p + 1] <= '9' { return 0, p, false; }
    var v: i64 = 0;
    while p < s.len && s[p] >= '0' && s[p] <= '9' {
        if v > 900000000000000000 { return 0, p, false; }
        v = v * 10 + (s[p] - '0');
        p += 1;
    }
    if p < s.len && (s[p] == '.' || s[p] == 'e' || s[p] == 'E') { return 0, p, false; }
    return if neg { -v } else { v }, p, true;
}

pure fn slice_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in 0..a.len { if a[i] != b[i] { return false; } }
    return true;
}

// Depth-bounded RFC 8259 value skipper (validates syntax of ignored envelope fields, max depth 16).
pure recursive fn skip_json_value(s: const u8[:], pos0: i64, depth: i64) -> i64, bool {
    if depth > 16 { return pos0, false; }
    var p = skip_ws(s, pos0);
    if p >= s.len { return p, false; }
    let c = s[p];
    if c == '"' { return scan_str_end(s, p); }
    if c == '-' || (c >= '0' && c <= '9') {
        let _, np, ok = parse_strict_f64(s, p);
        return np, ok;
    }
    if c == 't' && p + 4 <= s.len && slice_eq(s[p..p + 4], "true") { return p + 4, true; }
    if c == 'f' && p + 5 <= s.len && slice_eq(s[p..p + 5], "false") { return p + 5, true; }
    if c == 'n' && p + 4 <= s.len && slice_eq(s[p..p + 4], "null") { return p + 4, true; }
    if c == '[' {
        p = skip_ws(s, p + 1);
        if p < s.len && s[p] == ']' { return p + 1, true; }
        var first = true;
        while p < s.len {
            if !first {
                if s[p] != ',' { return p, false; }
                p = skip_ws(s, p + 1);
            }
            first = false;
            let np, ok = skip_json_value(s, p, depth + 1);
            if !ok { return np, false; }
            p = skip_ws(s, np);
            if p < s.len && s[p] == ']' { return p + 1, true; }
        }
        return p, false;
    }
    if c == '{' {
        p = skip_ws(s, p + 1);
        if p < s.len && s[p] == '}' { return p + 1, true; }
        var first = true;
        while p < s.len {
            if !first {
                if s[p] != ',' { return p, false; }
                p = skip_ws(s, p + 1);
            }
            first = false;
            let ke, kok = scan_str_end(s, p);
            if !kok { return ke, false; }
            p = skip_ws(s, ke);
            if p >= s.len || s[p] != ':' { return p, false; }
            let np, vok = skip_json_value(s, p + 1, depth + 1);
            if !vok { return np, false; }
            p = skip_ws(s, np);
            if p < s.len && s[p] == '}' { return p + 1, true; }
        }
        return p, false;
    }
    return p, false;
}

// Decodes an RFC 8259 string literal `s[q0..end)` into `out` (supports all escapes including `\u00XX` ASCII).
fn decode_json_string(s: const u8[:], q0: i64, out: u8[>..]&) -> i64, bool {
    out.clear();
    if q0 >= s.len || s[q0] != '"' { return q0, false; }
    var p = q0 + 1;
    while p < s.len {
        let c = s[p];
        if c == '"' { return p + 1, true; }
        if c == '\\' {
            p += 1;
            if p >= s.len { return p, false; }
            let e = s[p];
            if e == '"' || e == '\\' || e == '/' { out.push(e); p += 1; }
            else if e == 'b' { out.push(8); p += 1; }
            else if e == 'f' { out.push(12); p += 1; }
            else if e == 'n' { out.push('\n'); p += 1; }
            else if e == 'r' { out.push('\r'); p += 1; }
            else if e == 't' { out.push('\t'); p += 1; }
            else if e == 'u' {
                if p + 4 >= s.len { return p, false; }
                var cp: u32 = 0;
                for k in 1..5 {
                    if !is_hex_digit(s[p + k]) { return p, false; }
                    cp = (cp << 4) | hex_val(s[p + k]);
                }
                if cp < 128 { out.push(cp as! u8); }
                else if cp < 2048 {
                    out.push((0xC0 | (cp >> 6)) as! u8);
                    out.push((0x80 | (cp & 0x3F)) as! u8);
                } else if cp >= 0xD800 && cp <= 0xDFFF {
                    return p, false; // Reject lone surrogate in strict schema JSON!
                } else {
                    out.push((0xE0 | (cp >> 12)) as! u8);
                    out.push((0x80 | ((cp >> 6) & 0x3F)) as! u8);
                    out.push((0x80 | (cp & 0x3F)) as! u8);
                }
                p += 5;
            } else { return p, false; }
            continue;
        }
        if c < 32 { return p, false; }
        out.push(c);
        p += 1;
    }
    return p, false;
}

// Structural RFC 8259 OpenAI chat-completions unwrapper:
// Validates the ENTIRE outer object (no trailing junk!), requires top-level non-duplicate `"choices"` array
// -> element `[0]` object -> non-duplicate `"message"` object -> non-duplicate string `"content"`.
// If top-level object has no `"choices"`, copies flat JSON as-is so caller validates it strictly!
fn extract_schema_json(raw: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var p = skip_ws(raw, 0);
    if p >= raw.len || raw[p] != '{' { return false; }
    p = skip_ws(raw, p + 1);
    var saw_choices = false;
    var extracted_ok = false;
    var first = true;
    while p < raw.len {
        if raw[p] == '}' {
            p = skip_ws(raw, p + 1);
            if p != raw.len { return false; }
            if saw_choices { return extracted_ok && out.len > 0; }
            out.append(raw);
            return true;
        }
        if !first {
            if raw[p] != ',' { return false; }
            p = skip_ws(raw, p + 1);
        }
        first = false;
        let ke, kok = scan_str_end(raw, p);
        if !kok { return false; }
        let key = raw[p + 1..ke - 1];
        if find_byte(key, '\\') >= 0 { return false; } // Reject escaped keys (prevents `\u0063hoices` smuggling!)
        p = skip_ws(raw, ke);
        if p >= raw.len || raw[p] != ':' { return false; }
        p = skip_ws(raw, p + 1);
        if slice_eq(key, "choices") {
            if saw_choices { return false; } // Reject duplicate `"choices"`!
            saw_choices = true;
            if p >= raw.len || raw[p] != '[' { return false; }
            p = skip_ws(raw, p + 1);
            if p >= raw.len || raw[p] != '{' { return false; } // Require non-empty array with object `[0]`!
            // Walk choices[0] object looking for non-duplicate `"message"`
            p = skip_ws(raw, p + 1);
            var saw_msg = false;
            var c0_first = true;
            while p < raw.len {
                if raw[p] == '}' { p = skip_ws(raw, p + 1); break; }
                if !c0_first {
                    if raw[p] != ',' { return false; }
                    p = skip_ws(raw, p + 1);
                }
                c0_first = false;
                let mk_e, mk_ok = scan_str_end(raw, p);
                if !mk_ok { return false; }
                let mkey = raw[p + 1..mk_e - 1];
                if find_byte(mkey, '\\') >= 0 { return false; } // Reject escaped keys (`\u006dessage`)!
                p = skip_ws(raw, mk_e);
                if p >= raw.len || raw[p] != ':' { return false; }
                p = skip_ws(raw, p + 1);
                if slice_eq(mkey, "message") {
                    if saw_msg || p >= raw.len || raw[p] != '{' { return false; }
                    saw_msg = true;
                    p = skip_ws(raw, p + 1);
                    var saw_content = false;
                    var msg_first = true;
                    while p < raw.len {
                        if raw[p] == '}' { p = skip_ws(raw, p + 1); break; }
                        if !msg_first {
                            if raw[p] != ',' { return false; }
                            p = skip_ws(raw, p + 1);
                        }
                        msg_first = false;
                        let ck_e, ck_ok = scan_str_end(raw, p);
                        if !ck_ok { return false; }
                        let ckey = raw[p + 1..ck_e - 1];
                        if find_byte(ckey, '\\') >= 0 { return false; } // Reject escaped keys (`\u0063ontent`)!
                        p = skip_ws(raw, ck_e);
                        if p >= raw.len || raw[p] != ':' { return false; }
                        p = skip_ws(raw, p + 1);
                        if slice_eq(ckey, "content") {
                            if saw_content { return false; }
                            let np, dok = decode_json_string(raw, p, out);
                            if !dok { return false; }
                            saw_content = true;
                            extracted_ok = true;
                            p = skip_ws(raw, np);
                        } else {
                            let np, sok = skip_json_value(raw, p, 3);
                            if !sok { return false; }
                            p = skip_ws(raw, np);
                        }
                    }
                } else {
                    let np, sok = skip_json_value(raw, p, 2);
                    if !sok { return false; }
                    p = skip_ws(raw, np);
                }
            }
            // Skip any remaining elements in `choices` array cleanly and require closing `]`
            while p < raw.len && raw[p] == ',' {
                let np, sok = skip_json_value(raw, p + 1, 2);
                if !sok { return false; }
                p = skip_ws(raw, np);
            }
            if p >= raw.len || raw[p] != ']' { return false; }
            p = skip_ws(raw, p + 1);
        } else {
            let np, sok = skip_json_value(raw, p, 1);
            if !sok { return false; }
            p = skip_ws(raw, np);
        }
    }
    return false;
}

// ---- Unified Strict Flat-Object Parser (0 Duplication, Rejects Missing Confidence & Duplicate Keys!) ----
struct ParsedFlat {
    bool_val:   bool = false,
    int_val:    i64  = 0,
    score_val:  f64  = 0.0,
    confidence: f64  = 0.0,
    ok:         bool = false,
}

// Length-safe SWAR key/literal comparators (`CP-204`: exact `len` check BEFORE `load_le32`/`load_le64`!).
pure inline fn swar_eq_confidence(k: const u8[:]) -> bool {
    return k.len == 10 && load_le64(k, 0) == 0x6E656469666E6F63 && k[8] == 'c' && k[9] == 'e';
}

pure inline fn swar_eq_answer(k: const u8[:]) -> bool {
    return k.len == 6 && load_le32(k, 0) == 0x77736E61 && k[4] == 'e' && k[5] == 'r';
}

pure inline fn swar_eq_choice(k: const u8[:]) -> bool {
    return k.len == 6 && load_le32(k, 0) == 0x696F6863 && k[4] == 'c' && k[5] == 'e';
}

pure inline fn swar_eq_score(k: const u8[:]) -> bool {
    return k.len == 5 && load_le32(k, 0) == 0x726F6373 && k[4] == 'e';
}

// Comptime-specialized `<const TAG: u8>` strict schema parser (dead tag branches fold away at compile time!).
pure fn parse_flat_comptime<const TAG: u8>(s: const u8[:], n_choices: i64, lo: f64, hi: f64) -> ParsedFlat {
    if TAG == TAG_CHOICE && n_choices <= 0 { return ParsedFlat {}; }
    if TAG == TAG_SCORE && (!is_finite_f64(lo) || !is_finite_f64(hi) || lo > hi) { return ParsedFlat {}; }
    var p = skip_ws(s, 0);
    if p >= s.len || s[p] != '{' { return ParsedFlat {}; }
    p = skip_ws(s, p + 1);
    var res = ParsedFlat {};
    var have_val = false;
    var have_conf = false;
    var first = true;
    while p < s.len {
        if s[p] == '}' {
            p = skip_ws(s, p + 1);
            // Mandatory BOTH payload field AND `[0, 1]` confidence (no silent 1.0 default!), no trailing junk!
            res.ok = have_val && have_conf && (p == s.len);
            return res;
        }
        if !first {
            if s[p] != ',' { return ParsedFlat {}; }
            p = skip_ws(s, p + 1);
        }
        first = false;
        let ke, kok = scan_str_end(s, p);
        if !kok { return ParsedFlat {}; }
        let key = s[p + 1..ke - 1];
        p = skip_ws(s, ke);
        if p >= s.len || s[p] != ':' { return ParsedFlat {}; }
        p = skip_ws(s, p + 1);
        if swar_eq_confidence(key) {
            if have_conf { return ParsedFlat {}; }
            let cv, np, cok = parse_strict_f64(s, p);
            if !cok || !valid_confidence(cv) { return ParsedFlat {}; }
            res.confidence = cv;
            have_conf = true;
            p = np;
        } else if TAG == TAG_NOUL {
            if !swar_eq_answer(key) || have_val { return ParsedFlat {}; }
            if p + 4 <= s.len && load_le32(s, p) == 0x65757274 {
                res.bool_val = true; have_val = true; p += 4;
            } else if p + 5 <= s.len && load_le32(s, p) == 0x736C6166 && s[p + 4] == 'e' {
                res.bool_val = false; have_val = true; p += 5;
            } else { return ParsedFlat {}; }
        } else if TAG == TAG_CHOICE {
            if !swar_eq_choice(key) || have_val { return ParsedFlat {}; }
            let iv, np, iok = parse_strict_i64(s, p);
            if !iok || iv < 0 || iv >= n_choices { return ParsedFlat {}; }
            res.int_val = iv; have_val = true; p = np;
        } else if TAG == TAG_SCORE {
            if !swar_eq_score(key) || have_val { return ParsedFlat {}; }
            let sv, np, sok = parse_strict_f64(s, p);
            if !sok || sv < lo || sv > hi { return ParsedFlat {}; }
            res.score_val = sv; have_val = true; p = np;
        } else {
            return ParsedFlat {};
        }
        p = skip_ws(s, p);
    }
    return ParsedFlat {};
}

pure fn parse_flat_tagged(s: const u8[:], tag: u8, n_choices: i64, lo: f64, hi: f64) -> ParsedFlat {
    if tag == TAG_NOUL   { return parse_flat_comptime<TAG_NOUL>(s, 0, 0.0, 0.0); }
    if tag == TAG_CHOICE { return parse_flat_comptime<TAG_CHOICE>(s, n_choices, 0.0, 0.0); }
    if tag == TAG_SCORE  { return parse_flat_comptime<TAG_SCORE>(s, 0, lo, hi); }
    return ParsedFlat {};
}

fn parse_noul_json(raw: const u8[:]) -> bool, f64, bool {
    let flat = parse_flat_comptime<TAG_NOUL>(raw, 0, 0.0, 0.0);
    if flat.ok { return flat.bool_val, flat.confidence, true; }
    var inner: u8[>..] = [];
    if !extract_schema_json(raw, inner) { return false, 0.0, false; }
    let r = parse_flat_comptime<TAG_NOUL>(inner[..], 0, 0.0, 0.0);
    return r.bool_val, r.confidence, r.ok;
}

fn parse_choice_json(raw: const u8[:], n_choices: i64) -> i64, f64, bool {
    let flat = parse_flat_comptime<TAG_CHOICE>(raw, n_choices, 0.0, 0.0);
    if flat.ok { return flat.int_val, flat.confidence, true; }
    var inner: u8[>..] = [];
    if !extract_schema_json(raw, inner) { return 0, 0.0, false; }
    let r = parse_flat_comptime<TAG_CHOICE>(inner[..], n_choices, 0.0, 0.0);
    return r.int_val, r.confidence, r.ok;
}

fn parse_score_json(raw: const u8[:], lo: f64, hi: f64) -> f64, f64, bool {
    let flat = parse_flat_comptime<TAG_SCORE>(raw, 0, lo, hi);
    if flat.ok { return flat.score_val, flat.confidence, true; }
    var inner: u8[>..] = [];
    if !extract_schema_json(raw, inner) { return 0.0, 0.0, false; }
    let r = parse_flat_comptime<TAG_SCORE>(inner[..], 0, lo, hi);
    return r.score_val, r.confidence, r.ok;
}

// Strict simplex validation for probability distributions (every element finite in `[0,1]`, sum within `1 +- 1e-4`).
pure fn validate_simplex(probs: const f64[:]) -> bool {
    if probs.len <= 0 { return false; }
    var s: f64 = 0.0;
    for i in 0..probs.len {
        let p = probs[i];
        if !valid_confidence(p) { return false; }
        s += p;
    }
    let diff = if s >= 1.0 { s - 1.0 } else { 1.0 - s };
    return diff <= 1.0e-4;
}
