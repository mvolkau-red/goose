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
import std, os, fs, proc, time, sim, binary, csr, dictionary, blake3, cas, json, trace_ir, comptime, s3, gfork_core, storage_sim, tls_crypto, s3_dr, cli;
import gfork_mem.sdlc, gfork_mem.sdlc_meta;

const DT_FIELD:        u8 = 2;
const DT_FN:           u8 = 7;
const DT_PARAM:        u8 = 8;
const DT_RET:          u8 = 9;
const DT_CLAUSE:       u8 = 10;
const DT_NOTE:         u8 = 11;
const DT_EFFECT:       u8 = 13;
const DT_LAYOUT:       u8 = 16;
const DT_FIELD_LAYOUT: u8 = 17;
const OC_W_CLAUSE:     i64 = 4;

const SCRUB_PII:    u8 = 1;
const SCRUB_SECRET: u8 = 2;

struct ReplayConfig {
    selftest:       bool = false,
    format_json:    bool = false,
    allow_local:    bool = false,
    flight_ring:    bool = false,
    log_friction:   bool = false,
    tail_p99:       bool = false,
    opt_pure_only:  bool = false,
    no_bisect:      bool = false,
    tail_min_ns:    u64  = 0,
    budget_p999_ns: u64  = 0,
    coz_target:     i64  = -1,
    max_iters:      i64  = 64,
    timeout_ms:     i64  = 5000,
    start_lsn:      u64  = 1,
    end_lsn:        u64  = gfork_core::U64_MAX,
    inv_mode:       i64  = 0, // 0 = kv_neg_bal, 1 = val_contains
    tenant_id:      u64  = 0,
    epoch:          u64  = 1,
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

fn hex_decode_32(hex: const u8[:], out: u8[32]&) -> bool {
    if hex.len != 64 { return false; }
    for i in 0..32 {
        let hi = ascii::hex_value(hex[i * 2]);
        let lo = ascii::hex_value(hex[i * 2 + 1]);
        if hi < 0 || lo < 0 { return false; }
        out[i] = ((hi << 4) | lo) as! u8;
    }
    return true;
}

fn hex_append_bytes(src: const u8[:], out: u8[>..]&) {
    binary::append_hex(out, src);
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

// 53C-CAUSAL-CEX-V2 + 53C-PERF-ON-FLOOR: Shared indexed `GFTBLv1\0` slab reflection helper (`goose query tables --format=slab`).
fn query_target_slab(gbin: const u8[:], target: const u8[:], tables_arg: const u8[:],
                     slab_out: u8[>..]&, gs_out: GftblSlab&) -> bool {
    slab_out.clear();
    gs_out = GftblSlab {};
    let r = proc::run([gbin, "query", "tables", target, tables_arg, "--format=slab"], "", "", 10000);
    if r.code != 0 || r.out.len < 48 { return false; }
    slab_out.append(r.out[..]);
    let dig = blake3::hash(slab_out[40..]);
    return gftbl_load_slab(slab_out[..], dig, gs_out);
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

// Loads default fail-closed GDPR/secret rules plus reflects `--target <app.goose>` via compiler
// `GFTBLv1\0` slab (`DT_NOTE` + `DT_FIELD` + `DT_VARIANT`) — zero fragile hand lexing!
fn load_scrub_rules(target_path: const u8[:], fields: csr::CsrBytes&, kinds: u8[>..]&) -> bool {
    load_default_scrub_rules(fields, kinds);

    if target_path.len == 0 { return true; }
    var src: u8[>..] = [];
    if !read_file(target_path, src) { return false; }

    // Cache ONLY compiled scrub-rule table in `.gfork/cas` (`replay_rules3`), NEVER raw PII/WAL!
    var cas_dir: u8[>..] = [];
    cas::discover_base_dir(target_path, cas_dir);
    var rkey: u8[>..] = [];
    cas::key_hex("replay_rules3", src[..], rkey);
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

    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var slab: u8[>..] = [];
    var gs = GftblSlab {};
    if !query_target_slab(gbin[..], target_path, "--table=fields,notes", slab, gs) {
        return false;
    }
    let pool = gftbl_pool(slab[..], gs);
    let t_notes, ok_n = gftbl_tab(slab[..], gs, DT_NOTE, GFTBL_W_NOTE);
    let t_flds, ok_f  = gftbl_tab(slab[..], gs, DT_FIELD, GFTBL_W_FIELD);
    if !ok_n || !ok_f { return false; }

    // Collect `#secret`/`#pii` note owners once, then match direct fields, whole structs, whole enums & variants!
    var sens_own:  (const u8[:])[>..] = [];
    var sens_kind: u8[>..]            = [];
    let n_notes = t_notes.len / (9 * 8);
    for ni in 0..n_notes {
        let w = ni * 9;
        let nm = gftbl_str(pool, t_notes, w + 2);
        if nm != "secret" && nm != "pii" { continue; }
        let own = gftbl_str(pool, t_notes, w);
        if own.len == 0 { continue; }
        sens_own.push(own);
        sens_kind.push(if nm == "secret" { SCRUB_SECRET } else { SCRUB_PII });
    }
    let n_flds = t_flds.len / (9 * 8);
    for fi in 0..n_flds {
        let fw = fi * 9;
        let fown = gftbl_str(pool, t_flds, fw);
        let fnm = gftbl_str(pool, t_flds, fw + 2);
        if fnm.len == 0 { continue; }
        var best_k: u8 = 0;
        for si in 0..sens_own.len {
            let so = sens_own[si];
            let sk = sens_kind[si];
            if sk <= best_k { continue; }
            var matched = false;
            if so == fown {
                // Whole-struct or whole-variant `#pii`/`#secret`
                matched = true;
            } else if starts_with(fown, so) && fown.len > so.len && fown[so.len] == '.' {
                // Whole-enum `#pii`/`#secret` covering `Enum.Variant` fields
                matched = true;
            } else if so.len == fown.len + 1 + fnm.len && so[fown.len] == '.' &&
                      so[..fown.len] == fown && so[fown.len + 1..] == fnm {
                // Direct field note `Struct.field` or `Enum.Variant.field`
                matched = true;
            }
            if matched { best_k = sk; }
        }
        if best_k != 0 { add_scrub_rule(fields, kinds, fnm, best_k); }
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
                let d0 = ascii::hex_value(raw[i + 2]);
                let d1 = ascii::hex_value(raw[i + 3]);
                let d2 = ascii::hex_value(raw[i + 4]);
                let d3 = ascii::hex_value(raw[i + 5]);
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
import std, os, dictionary, spec;
#import spec;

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
    out.append("fn replay_regression_scenario(ctx: spec::ScenarioCtx&) {\n");
    out.append("    var fix_env: u8[>..] = [];\n");
    out.append("    let fix_enabled = env(\"REPLAY_APPLY_FIX\", fix_env) && fix_env.len > 0 && fix_env[0] == '1';\n");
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
    spec::scenario_given(ctx, "replay", "wal_loaded");
    for op in ops {
        spec::scenario_when(ctx, "client", "node", str("lsn=", op.lsn, " ", op.key, "=", op.val)[..]);
    }
    let ok = eval_replay_invariant(ops[..], fix_enabled);
    let _ = spec::scenario_then(ctx, "replayed_invariant_holds", ok);
    var tr_out: u8[>..] = [];
    if env("REPLAY_TRACE_OUT", tr_out) && tr_out.len > 0 {
        var js: u8[>..] = [];
        spec::scenario_emit_jsonl(ctx, js);
        let _ = write_file(tr_out[..], js[..]);
    }
}

#insert(whole_program, assemble) #run spec::wire_models();

fn main() {
    var fix_env: u8[>..] = [];
    let fix_on = env("REPLAY_APPLY_FIX", fix_env) && fix_env.len > 0 && fix_env[0] == '1';
    assert(::spec_run_scenarios());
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

pure fn path_basename(p: const u8[:]) -> const u8[:] {
    var last: i64 = -1;
    for i in 0..p.len {
        if p[i] == '/' || p[i] == '\\' { last = i + 1; }
    }
    return if last >= 0 && last < p.len { p[last..] } else { p };
}

// 53C-CAUSAL-CEX-V2: Compiler-truth `pure fn` parameter & enclosing-line lookup via `GFTBLv1\0` slab
// (`DT_FN`, `DT_PARAM`), replacing fragile hand lexers and brace-depth counters!
// Returns matched `DT_FN` row index (`>= 0`) or `-1` if absent/impure/generic/extern.
fn find_pure_fn_params_from_slab(pool: const u8[:], t_fns: const u8[:], t_params: const u8[:],
                                 src_path: const u8[:], bare_name: const u8[:], target_line: i64,
                                 pnames: csr::CsrBytes&, ptypes: csr::CsrBytes&) -> i64 {
    csr::csr_clear(pnames);
    csr::csr_clear(ptypes);
    let n_fns = t_fns.len / (6 * 8);
    let n_params = t_params.len / (6 * 8);
    if n_fns == 0 { return -1; }

    let want_base = path_basename(src_path);
    const PURE_STANDALONE_MASK: i64 = DECL_PURE | DECL_GENERIC | DECL_EXTERN;
    var matched_fi: i64 = -1;
    for fi in 0..n_fns {
        let fw = fi * 6;
        let qn = gftbl_str(pool, t_fns, fw);
        if strip_mod_prefix(qn) == bare_name {
            let ffile = gftbl_str(pool, t_fns, fw + 3);
            if want_base.len > 0 && ffile.len > 0 && path_basename(ffile) != want_base { continue; }
            let flags = gftbl_i64(t_fns, fw + 2);
            if (flags & PURE_STANDALONE_MASK) == DECL_PURE {
                matched_fi = fi;
                break;
            }
        }
    }

    // Fallback for compiler-inlined `pure fn`s (e.g. `fd.fn == "main"`): find the function in `src_path`
    // with the largest declaration line `<= target_line` across ALL fns (pure & impure), and accept ONLY if pure!
    if matched_fi < 0 && target_line > 0 {
        var best_fi: i64 = -1;
        var best_line: i64 = -1;
        for fi in 0..n_fns {
            let fw = fi * 6;
            let ffile = gftbl_str(pool, t_fns, fw + 3);
            let fline = gftbl_i64(t_fns, fw + 5);
            if want_base.len > 0 && ffile.len > 0 && path_basename(ffile) != want_base { continue; }
            if fline > 0 && fline <= target_line && fline >= best_line {
                best_line = fline;
                best_fi = fi;
            }
        }
        if best_fi >= 0 {
            let flags = gftbl_i64(t_fns, best_fi * 6 + 2);
            if (flags & PURE_STANDALONE_MASK) == DECL_PURE {
                matched_fi = best_fi;
            }
        }
    }
    if matched_fi < 0 { return -1; }
    for pi in 0..n_params {
        let pw = pi * 6;
        if gftbl_i64(t_params, pw) != matched_fi { continue; }
        let pn = gftbl_str(pool, t_params, pw + 1);
        let pt = gftbl_str(pool, t_params, pw + 3);
        let _ = csr::csr_push(pnames, pn);
        let _ = csr::csr_push(ptypes, pt);
    }
    return matched_fi;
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
    // Cache `GFTBLv1\0` slab per target source file across multiple failure rows in one verdict JSON!
    var slab_path: u8[>..] = [];
    var slab_buf:  u8[>..] = [];
    var slab_gs = GftblSlab {};
    var slab_ok = false;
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
                        if slab_path[..] != src_path {
                            slab_path.clear();
                            slab_path.append(src_path);
                            slab_ok = query_target_slab(gb, src_path, "--table=fns,params", slab_buf, slab_gs);
                        }
                        if slab_ok {
                            let pool = gftbl_pool(slab_buf[..], slab_gs);
                            let t_fns, ok_fns    = gftbl_tab(slab_buf[..], slab_gs, DT_FN, GFTBL_W_FN);
                            let t_params, ok_par = gftbl_tab(slab_buf[..], slab_gs, DT_PARAM, GFTBL_W_PARAM);
                            if ok_fns && ok_par {
                                let mfi = find_pure_fn_params_from_slab(
                                    pool, t_fns, t_params, src_path, call_fn[..], f_line, pnames, ptypes);
                                if mfi >= 0 {
                                    found_pure = true;
                                    let res_nm = strip_mod_prefix(gftbl_str(pool, t_fns, mfi * 6));
                                    if res_nm != call_fn[..] {
                                        call_fn.clear();
                                        call_fn.append(res_nm);
                                    }
                                }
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
                                    if f_kind[..] != "requires" &&
                                       (find(run.err[..], "requires failed") >= 0 || find(run.err[..], "requires clause not met") >= 0) {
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
    assert(find(scen[..], "fn replay_regression_scenario(ctx: spec::ScenarioCtx&)") >= 0);
    assert(find(scen[..], "spec::wire_models()") >= 0);
    assert(find(scen[..], "REPLAY_TRACE_OUT") >= 0);
    assert(find(scen[..], "lsn=") >= 0);

    // Stage 53B (`53B-CEX-FLYWHEEL`): verify `gfork.trace.v1` -> TLA+ JSONL conversion, `pure fn` sig parser,
    // and BLAKE3-deduped `.gfork/mem/inbox/` FRICTION emission!
    var tla_out: u8[>..] = [];
    let sample_tr = "{\"ts\":10,\"lsn\":1,\"trace_id\":99,\"span_id\":7,\"parent_span_id\":1,\"action\":\"Inc\",\"state\":{\"x\":0}}\n{\"ts\":20,\"lsn\":2,\"trace_id\":99,\"span_id\":8,\"parent_span_id\":7,\"label\":\"x=1\"}\n";
    assert(convert_trace_ir_to_tla_jsonl(sample_tr, tla_out));
    assert(find(tla_out[..], "\"_action\":\"Inc\"") >= 0 && find(tla_out[..], "\"x\":0") >= 0 && find(tla_out[..], "\"x\":1") >= 0);
    var bad_tr: u8[>..] = [];
    assert(!convert_trace_ir_to_tla_jsonl("not json\n", bad_tr));

    // Stage 53C (`53C-CAUSAL-CEX-V2`): verify `GFTBLv1\0` slab reflection for `pure fn` params, inlined fallback,
    // impure/generic rejection, whole-struct/whole-enum/variant `#pii`/`#secret` scrub rules, fail-closed syntax error,
    // + Shapiro tree centroid bisection (`<= 14` queries on `N = 4096` span tree)!
    let _ = fs::make_dirs(".work");
    var st_src: u8[>..] = [];
    format(st_src, ".work/replay_st_slab_", pid(), ".goose");
    let st_code = str(
        "#pii struct S { cust_addr: u8[>..] = [] }\n",
        "#secret enum Ev { Auth { session_tok: i64 } }\n",
        "struct T { #secret tok: i64 = 0 }\n",
        "pure fn f(x: i64, xs: const u8[:]) -> i64 {\n",
        "    return x;\n",
        "}\n",
        "fn impure_f(x: i64) -> i64 {\n",
        "    return x;\n",
        "}\n",
        "pure fn gen_f<U>(x: U) -> U { return x; }\n"
    );
    assert(write_file(st_src[..], st_code[..]));
    defer { let _ = delete_file(st_src[..]); }

    var rf2 = csr::CsrBytes {};
    var rk2: u8[>..] = [];
    assert(load_scrub_rules(st_src[..], rf2, rk2));
    let rb2 = build_rule_bloom(rf2);
    assert(classify_field(rf2, rk2[..], rb2, "cust_addr") == SCRUB_PII);
    assert(classify_field(rf2, rk2[..], rb2, "tok") == SCRUB_SECRET);
    assert(classify_field(rf2, rk2[..], rb2, "session_tok") == SCRUB_SECRET);

    // Fail-closed on uncompilable target file (NEVER silently drops rules!).
    var st_bad: u8[>..] = [];
    format(st_bad, ".work/replay_st_bad_", pid(), ".goose");
    assert(write_file(st_bad[..], "struct Broken { @@@ invalid syntax\n"));
    defer { let _ = delete_file(st_bad[..]); }
    assert(!load_scrub_rules(st_bad[..], rf2, rk2));

    var gbin_st: u8[>..] = [];
    resolve_goose_bin(gbin_st);
    var st_slab: u8[>..] = [];
    var st_gs = GftblSlab {};
    assert(query_target_slab(gbin_st[..], st_src[..], "--table=fns,params", st_slab, st_gs));
    let st_pool = gftbl_pool(st_slab[..], st_gs);
    let st_tfns, ok_sf = gftbl_tab(st_slab[..], st_gs, DT_FN, GFTBL_W_FN);
    let st_tpar, ok_sp = gftbl_tab(st_slab[..], st_gs, DT_PARAM, GFTBL_W_PARAM);
    assert(ok_sf && ok_sp);
    var pns = csr::CsrBytes {};
    var pts = csr::CsrBytes {};
    let mfi_f = find_pure_fn_params_from_slab(st_pool, st_tfns, st_tpar, st_src[..], "f", 4, pns, pts);
    assert(mfi_f >= 0 && strip_mod_prefix(gftbl_str(st_pool, st_tfns, mfi_f * 6)) == "f" &&
           csr::csr_len(pns) == 2 && csr::csr_get(pns, 0) == "x" && csr::csr_get(pts, 1) == "const u8[:]");
    // Inlined `pure fn` fallback (`bare_name = "main"`, line inside `f` = 5) resolves to `f`!
    let mfi_inl = find_pure_fn_params_from_slab(st_pool, st_tfns, st_tpar, st_src[..], "main", 5, pns, pts);
    assert(mfi_inl == mfi_f);
    // Impure fn directly after `pure fn f` (both direct AND `"main"` fallback at line 8) MUST be rejected!
    assert(find_pure_fn_params_from_slab(st_pool, st_tfns, st_tpar, st_src[..], "impure_f", 8, pns, pts) < 0);
    assert(find_pure_fn_params_from_slab(st_pool, st_tfns, st_tpar, st_src[..], "main", 8, pns, pts) < 0);
    // Uninstantiated generic `pure fn gen_f<U>` MUST be rejected!
    assert(find_pure_fn_params_from_slab(st_pool, st_tfns, st_tpar, st_src[..], "gen_f", 10, pns, pts) < 0);

    // Shapiro tree centroid bisection on a 4096-node span tree (`<= 14` oracle queries!).
    var sh_par: i32[>..] = [];
    sh_par.resize(4096, -1);
    for si in 1..4096 { sh_par[si] = ((si - 1) / 2) as! i32; }
    var sh_q: i64 = 0;
    let bug_leaf: i64 = 3137;
    let found_span = sim::shapiro_bisect_tree(sh_par[..], 0, sh_q) { node =>
        var cur = bug_leaf;
        var is_anc = false;
        while cur >= 0 {
            if cur == node { is_anc = true; break; }
            cur = sh_par[cur] as i64;
        }
        !is_anc
    };
    assert(found_span == bug_leaf && sh_q <= 14);

    var ftmp: u8[>..] = [];
    format(ftmp, ".work/replay_st_f_", pid());
    let _ = fs::remove_tree(ftmp[..]);
    let _ = fs::make_dirs(ftmp[..]);
    var fid1: u8[>..] = [];
    var fid2: u8[>..] = [];
    let ok_f1 = gfork_mem::sdlc_emit_friction_dedup(ftmp[..], "tla", "IMPL_BUG", "spec.tla", "step 1", fid1);
    let ok_f2 = gfork_mem::sdlc_emit_friction_dedup(ftmp[..], "tla", "IMPL_BUG", "spec.tla", "step 1", fid2);
    let _ = fs::remove_tree(ftmp[..]);
    assert(ok_f1 && !ok_f2 && fid1[..] == fid2[..] && starts_with(fid1[..], "friction:verif:"));

    print("REPLAY_SELFTEST: PASS ops=50000->min=", min_ops.len, " replay_us=", replay_us,
          " shrink_us=", shrink_us, " shapiro_q=", sh_q, " pii_scrubbed=", pii_c, " secrets_redacted=", sec_c, "\n");
    return true;
}

fn print_usage() {
    print("Usage: goose run tools/replay.goose -- [--selftest|--self-test] [--branch <src>] [--replay-branch <dst> --signer-key <64B>]\n",
          "  [--signer-pub <32B>] [--aead-key-hex <64hex> --tenant-id <N> --epoch <N>] [--lsn <start..end>]\n",
          "  [--s3-endpoint <url> --bucket <bkt> [--region <r>] [--salt <s|GFORK_REPLAY_SALT>] [--allow-local] [--access-key AK] [--secret-key SK]]\n",
          "  [--wal <file>] [--target <app.goose>] [--out-scenario <file.goose>] [--out-mermaid <file.mmd>] [--out-trace <file.jsonl>]\n",
          "  [--trace-in <trace.jsonl> --tla-spec <Spec.tla> [--tla-cfg <Spec.cfg>]] [--confirm-z3 <verdict.json>]\n",
          "  [--flight-flag <trace.jsonl> [--target <app.goose>] [--budget-p999-ns <ns>] [--tail-min-ns <ns>]]\n",
          "  [--shrink <file.goose> [--out-shrink <min.goose>] [--oracle-profile check|run|fast|release|diff-opt]\n",
          "    [--oracle-cmd <bin> [--oracle-arg <arg>]... [--oracle-env <K=V>]...] [--expect-err <substr>] [--max-iters <N>] [--timeout-ms <ms>]]\n",
          "  [--opt-check <file.goose> [--opt-check-fn <fn>] [--opt-check-pure] [--no-bisect] [--out-shrink <min.goose>] [--timeout-ms <ms>]]\n",
          "  [--diff-flame <base.jsonl> <curr.jsonl>] [--heatmap <trace.jsonl>] [--coz <trace.jsonl> [--coz-target <idx>]]\n",
          "  [--flamegraph [out|-]] [--tail-min-ns <ns>] [--tail-p99]\n",
          "  [--log-friction] [--friction-root <dir>] [--inv-mode kv_neg_bal|val_contains] [--inv-arg <str>] [--format=text|json|--json]\n");
}

// ============================================================================
// `54A-REPLAY-DDMIN-FLAGGER`:
//   (1) `flight_flag`: Native Runtime-to-Code Fix Flagger (0% FP on clean traces,
//       skips `file_len == 0`, joins `GFTBLv1` + `unslop` -> `sdlc_emit_friction_dedup`)
//   (2) `cmd_shrink`: Multi-Profile `.goose` `ddmin` Shrinker (argv/env-only, 0 shell
//       interp, `--max-iters` + timeout + 2x repeat flaky-oracle fail-closed abort)
// ============================================================================

fn unslop_has_loc(unslop_json: const u8[:], ev_file: const u8[:], line_no: i64) -> bool {
    if unslop_json.len == 0 || line_no <= 0 { return false; }
    var jr = json::reader(unslop_json);
    var hit = false;
    var sb: u8[>..] = [];
    json::each_member_decoded(jr) { k =>
        if k == "findings" {
            json::each_element(jr) {
                var f_line: i64 = -1;
                var f_file: u8[>..] = [];
                json::each_member_decoded(jr) { fk =>
                    if fk == "line" { f_line = json::read_int(jr); }
                    else if fk == "file" { sb.clear(); f_file.append(json::read_string(jr, sb)); }
                    else { json::skip(jr); }
                };
                if f_line == line_no &&
                   (f_file.len == 0 || trace_ir::path_matches_target(f_file[..], ev_file)) {
                    hit = true;
                }
            };
        } else {
            json::skip(jr);
        }
    };
    return hit && json::finish(jr);
}

fn flight_flag(trace_path: const u8[:], target_path: const u8[:], cfg: ReplayConfig,
               friction_root: const u8[:], out_buf: u8[>..]&) -> bool {
    out_buf.clear();
    var flog = trace_ir::TraceLog {};
    if !load_trace_jsonl_file(trace_path, flog) {
        eprint("goose replay: failed to load --flight-flag trace JSONL file");
        return false;
    }
    let n = trace_ir::event_count(flog);
    var fpool: u8[>..] = [];
    var flags: trace_ir::TraceFlag[>..] = [];
    let p999_ns, spike = trace_ir::collect_trace_flags(flog, cfg.budget_p999_ns, cfg.tail_min_ns, fpool, flags);

    // Pass 2: Static join (`GFTBLv1` `DT_FN`/`DT_EFFECT`/`DT_NOTE`/`DT_FIELD_LAYOUT` + `goose query unslop`), ONLY when flags > 0!
    if flags.len > 0 && target_path.len > 0 {
        var gbin: u8[>..] = [];
        resolve_goose_bin(gbin);
        var slab: u8[>..] = [];
        var gs = GftblSlab {};
        var fn_names_off: i64[>..] = [];
        var fn_names_len: i64[>..] = [];
        var fn_lines: i64[>..] = [];
        var fn_masks: i64[>..] = [];
        var fn_masks_t: i64[>..] = [];
        var fn_pool: u8[>..] = [];
        var n_hot_split64: i64 = 0;
        if query_target_slab(gbin[..], target_path, "--table=fns,effects,layouts,field_layouts,notes", slab, gs) {
            let pool = gftbl_pool(slab[..], gs);
            let t_fns, ok_fn = gftbl_tab(slab[..], gs, DT_FN, GFTBL_W_FN);
            let t_eff, ok_ef = gftbl_tab(slab[..], gs, DT_EFFECT, GFTBL_W_EFFECT);
            let t_fl,  ok_fl = gftbl_tab(slab[..], gs, DT_FIELD_LAYOUT, GFTBL_W_FIELD_LAYOUT);
            let t_nt,  ok_nt = gftbl_tab(slab[..], gs, DT_NOTE, GFTBL_W_NOTE);
            if ok_fn {
                let nf = t_fns.len / (GFTBL_W_FN * 8);
                fn_masks.resize(nf, 0);
                if ok_ef {
                    let ne = t_eff.len / (GFTBL_W_EFFECT * 8);
                    for ei in 0..ne {
                        let ew = ei * GFTBL_W_EFFECT;
                        let fidx = gftbl_i64(t_eff, ew);
                        if gftbl_i64(t_eff, ew + 1) == 5 && fidx >= 0 && fidx < nf {
                            fn_masks[fidx] |= (gftbl_i64(t_eff, ew + 6) & 0x7FFFFFFF);
                        }
                    }
                }
                for fi in 0..nf {
                    let fw = fi * GFTBL_W_FN;
                    let fnm = gftbl_str(pool, t_fns, fw);
                    if fnm.len == 0 { continue; }
                    let ffile = gftbl_str(pool, t_fns, fw + 3);
                    if ffile.len > 0 && !trace_ir::path_matches_target(ffile, target_path) { continue; }
                    fn_names_off.push(fn_pool.len);
                    fn_names_len.push(fnm.len);
                    fn_pool.append(fnm);
                    fn_lines.push(gftbl_i64(t_fns, fw + 5));
                    fn_masks_t.push(fn_masks[fi]);
                }
            }
            if ok_fl && ok_nt {
                var hot_st = csr::CsrBytes {};
                let nnt = t_nt.len / (GFTBL_W_NOTE * 8);
                for ni in 0..nnt {
                    let nw = ni * GFTBL_W_NOTE;
                    if gftbl_str(pool, t_nt, nw + 2) == "hot" {
                        let _ = csr::csr_push(hot_st, gftbl_str(pool, t_nt, nw));
                    }
                }
                let nfl = t_fl.len / (GFTBL_W_FIELD_LAYOUT * 8);
                for fli in 0..nfl {
                    let w = fli * GFTBL_W_FIELD_LAYOUT;
                    let owner = gftbl_str(pool, t_fl, w);
                    var is_hot = false;
                    for hi in 0..csr::csr_len(hot_st) {
                        if csr::csr_get(hot_st, hi) == owner { is_hot = true; break; }
                    }
                    if !is_hot { continue; }
                    let foff = gftbl_i64(t_fl, w + 4);
                    let fsz = gftbl_i64(t_fl, w + 5);
                    if fsz > 1 && fsz <= 8 && ((foff % 64) + fsz) > 64 { n_hot_split64 += 1; }
                }
            }
        }
        let gbin_s: const u8[:] = gbin[..];
        let ur = proc::run([gbin_s, "query", "unslop", target_path, "--format=json"], "", "", 10000);
        let unslop_js: const u8[:] = if ur.code == 0 { ur.out[..] } else { "" };

        for fi in 0..flags.len {
            let fpath = fpool[flags[fi].file_off..flags[fi].file_off + flags[fi].file_len];
            if !trace_ir::path_matches_target(fpath, target_path) { continue; }
            let ffunc = fpool[flags[fi].func_off..flags[fi].func_off + flags[fi].func_len];
            var matched = false;
            if unslop_has_loc(unslop_js, fpath, flags[fi].line) {
                flags[fi].fix_class = "UNSLOP_HOT_SITE";
                flags[fi].patch_kind = "apply_unslop_fix";
                matched = true;
            }
            if !matched {
                for j in 0..fn_names_off.len {
                    let qnm = fn_pool[fn_names_off[j]..fn_names_off[j] + fn_names_len[j]];
                    if trace_ir::func_short_eq(qnm, ffunc) ||
                       (ffunc.len == 0 && flags[fi].line > 0 && fn_lines[j] == flags[fi].line) {
                        let fc, pk, ok = trace_ir::classify_eff_fix(fn_masks_t[j], EF_BLOCKING, EF_ALLOC, EF_ABORT);
                        if ok {
                            flags[fi].fix_class = fc;
                            flags[fi].patch_kind = pk;
                            matched = true;
                        }
                        break;
                    }
                }
            }
            if !matched && !flags[fi].has_fault && n_hot_split64 > 0 {
                flags[fi].fix_class = "R1:SPLIT64";
                flags[fi].patch_kind = "align_struct_64b";
            }
        }
    }

    // Pass 3: Optional BLAKE3-deduped `FRICTION` emission (`--log-friction`) using stable `detail` (no volatile `dur`/`count`!).
    var fric_emitted_cnt: i64 = 0;
    if cfg.log_friction {
        for fi in 0..flags.len {
            var loc_s: u8[>..] = [];
            loc_s.append(fpool[flags[fi].file_off..flags[fi].file_off + flags[fi].file_len]);
            format(loc_s, ":", flags[fi].line);
            if flags[fi].func_len > 0 {
                loc_s.push(':');
                loc_s.append(fpool[flags[fi].func_off..flags[fi].func_off + flags[fi].func_len]);
            }
            var det_s: u8[>..] = [];
            format(det_s, "patch=", flags[fi].patch_kind);
            var fid: u8[>..] = [];
            let emitted = gfork_mem::sdlc_emit_friction_dedup(friction_root, "obs", flags[fi].fix_class, loc_s[..], det_s[..], fid);
            flags[fi].fric_off = fpool.len;
            flags[fi].fric_len = fid.len;
            fpool.append(fid[..]);
            flags[fi].fric_new = emitted;
            if emitted { fric_emitted_cnt += 1; }
        }
    }

    var jbuf: u8[>..] = [];
    var jw = json::Writer { out: jbuf, indent: 0 };
    json::write_object(jw) {
        json::write_key(jw, "schema");           json::write_string(jw, "gfork.flight_flag.v1");
        json::write_key(jw, "events");           json::write_int(jw, n);
        json::write_key(jw, "p999_ns");          write_json_u64(jw, p999_ns);
        json::write_key(jw, "budget_p999_ns");   write_json_u64(jw, cfg.budget_p999_ns);
        json::write_key(jw, "spike");            json::write_bool(jw, spike);
        json::write_key(jw, "flag_count");       json::write_int(jw, flags.len);
        json::write_key(jw, "friction_emitted"); json::write_int(jw, fric_emitted_cnt);
        json::write_key(jw, "flags");
        json::write_array(jw) {
            for fl in flags {
                json::write_object(jw) {
                    json::write_key(jw, "fix_class");    json::write_string(jw, fl.fix_class);
                    json::write_key(jw, "file");         json::write_string(jw, fpool[fl.file_off..fl.file_off + fl.file_len]);
                    json::write_key(jw, "line");         json::write_int(jw, fl.line);
                    json::write_key(jw, "func");         json::write_string(jw, fpool[fl.func_off..fl.func_off + fl.func_len]);
                    json::write_key(jw, "patch_kind");   json::write_string(jw, fl.patch_kind);
                    json::write_key(jw, "max_dur_ns");   write_json_u64(jw, fl.max_dur_ns);
                    json::write_key(jw, "count");        json::write_int(jw, fl.count);
                    if fl.fric_len > 0 {
                        json::write_key(jw, "friction_id"); json::write_string(jw, fpool[fl.fric_off..fl.fric_off + fl.fric_len]);
                    }
                };
            }
        };
    };
    var rk: u8[>..] = [];
    cas::key_hex("flight_flag1", jbuf[..], rk);
    let _ = cas::put_receipt(rk[..], "flight_flag", flags.len == 0, jbuf[..]);

    if cfg.format_json {
        out_buf.append(jbuf[..]);
        out_buf.push('\n');
    } else {
        format(out_buf, "goose replay flight-flag: events=", n, " p999_ns=", p999_ns,
               " spike=", if spike { 1 } else { 0 }, " flags=", flags.len,
               " friction_emitted=", fric_emitted_cnt, "\n");
        for fl in flags {
            format(out_buf, "  [", fl.fix_class, "] ",
                   fpool[fl.file_off..fl.file_off + fl.file_len], ":", fl.line);
            if fl.func_len > 0 {
                format(out_buf, ":", fpool[fl.func_off..fl.func_off + fl.func_len]);
            }
            format(out_buf, " patch=", fl.patch_kind, " max_dur_ns=", fl.max_dur_ns, " count=", fl.count);
            if fl.fric_len > 0 {
                format(out_buf, " friction=", fpool[fl.fric_off..fl.fric_off + fl.fric_len]);
            }
            out_buf.push('\n');
        }
    }
    return true;
}

struct LineSpan {
    off: i64 = 0,
    len: i64 = 0,
}

const SHRINK_PASS:  i64 = 0;
const SHRINK_REPRO: i64 = 1;
const SHRINK_ERR:   i64 = 2;

pure fn oracle_matches_err(out: const u8[:], err: const u8[:], expect_err: const u8[:]) -> bool {
    if expect_err.len == 0 { return true; }
    return find_bytes(err, expect_err) >= 0 || find_bytes(out, expect_err) >= 0;
}

fn eval_shrink_oracle(gbin: const u8[:], cand_path: const u8[:], bin_path: const u8[:],
                      profile: const u8[:], oracle_cmd: const u8[:],
                      oracle_args: const csr::CsrBytes&, oracle_env_base: const u8[:],
                      expect_err: const u8[:], timeout_ms: i64, require_compile_ok: bool) -> i64 {
    var env_buf: u8[>..] = [];
    env_buf.append(oracle_env_base);
    env_buf.append("GOOSE_SHRINK_FILE=");
    env_buf.append(cand_path);
    env_buf.push(0);

    if oracle_cmd.len > 0 {
        var av: (const u8[:])[>..] = [oracle_cmd];
        var saw_file = false;
        let na = csr::csr_len(oracle_args);
        for ai in 0..na {
            let a = csr::csr_get(oracle_args, ai);
            if a == "{FILE}" { av.push(cand_path); saw_file = true; }
            else { av.push(a); }
        }
        if !saw_file { av.push(cand_path); }
        let r = proc::run(av[..], "", env_buf[..], timeout_ms);
        if r.code < 0 { return SHRINK_ERR; }
        if r.code != 0 && oracle_matches_err(r.out[..], r.err[..], expect_err) { return SHRINK_REPRO; }
        return SHRINK_PASS;
    }
    if profile == "diff-opt" {
        if require_compile_ok {
            let rc_chk = proc::run([gbin, "check", "--no-z3", "--no-bce", "--no-cache", cand_path], "", env_buf[..], timeout_ms);
            if rc_chk.code < 0 { return SHRINK_ERR; }
            if rc_chk.code != 0 { return SHRINK_PASS; }
        }
        let has_exe = ends_with(bin_path, ".exe");
        let stem = if has_exe { bin_path[..bin_path.len - 4] } else { bin_path };
        let ext: const u8[:] = if has_exe || TARGET_OS == "windows" { ".exe" } else { "" };
        let bin_a = str(stem, "_a", ext);
        let bin_o = str(stem, "_o", ext);
        let _ = delete_file(bin_a[..]);
        let _ = delete_file(bin_o[..]);
        defer {
            let _ = delete_file(bin_a[..]);
            let _ = delete_file(bin_o[..]);
        }
        let ba_s: const u8[:] = bin_a[..];
        let bo_s: const u8[:] = bin_o[..];
        var cas_env: u8[>..] = [];
        cas_env.append(env_buf[..]);
        cas_env.append("GOOSE_CAS_DIR=");
        cas_env.append(stem);
        cas_env.append("_cas");
        cas_env.push(0);
        defer { let _ = fs::remove_tree(str(stem, "_cas")[..]); }
        let ba = proc::run([gbin, "build", "--fast", "--no-z3", "--no-bce", "--contracts=check", "--fp-contract=off", "--no-cache", "-o", ba_s, cand_path], "", cas_env[..], timeout_ms * 4);
        if ba.code < 0 { return SHRINK_ERR; }
        if ba.code != 0 { return SHRINK_PASS; }
        let bo = proc::run([gbin, "build", "--release", "--fp-contract=off", "--no-cache", "-o", bo_s, cand_path], "", cas_env[..], timeout_ms * 8);
        if bo.code < 0 { return SHRINK_ERR; }
        if bo.code != 0 { return SHRINK_PASS; }
        let r0 = proc::run([ba_s], "", env_buf[..], timeout_ms);
        if r0.code < 0 { return SHRINK_ERR; }
        let r2 = proc::run([bo_s], "", env_buf[..], timeout_ms);
        if r2.code < 0 { return SHRINK_ERR; }
        var c0: u8[>..] = [];
        var c2: u8[>..] = [];
        var e0: u8[>..] = [];
        var e2: u8[>..] = [];
        canonicalize_nan_text(r0.out[..], c0);
        canonicalize_nan_text(r2.out[..], c2);
        canonicalize_nan_text(r0.err[..], e0);
        canonicalize_nan_text(r2.err[..], e2);
        let diff = r0.code != r2.code || c0[..] != c2[..] || e0[..] != e2[..];
        if diff && (expect_err.len == 0 ||
                    oracle_matches_err(r0.out[..], r0.err[..], expect_err) ||
                    oracle_matches_err(r2.out[..], r2.err[..], expect_err)) {
            return SHRINK_REPRO;
        }
        return SHRINK_PASS;
    }
    if profile == "release" {
        let _ = delete_file(bin_path);
        let rb = proc::run([gbin, "build", "--release", "--no-cache", cand_path, "-o", bin_path], "", env_buf[..], timeout_ms);
        defer { let _ = delete_file(bin_path); }
        if rb.code < 0 { return SHRINK_ERR; }
        if rb.code != 0 {
            if require_compile_ok { return SHRINK_PASS; }
            return if oracle_matches_err(rb.out[..], rb.err[..], expect_err) { SHRINK_REPRO } else { SHRINK_PASS };
        }
        let rr = proc::run([bin_path], "", env_buf[..], timeout_ms);
        if rr.code < 0 { return SHRINK_ERR; }
        if rr.code != 0 && oracle_matches_err(rr.out[..], rr.err[..], expect_err) { return SHRINK_REPRO; }
        return SHRINK_PASS;
    }
    if (profile == "run" || profile == "fast") && require_compile_ok {
        let rc_chk = if profile == "fast" {
            proc::run([gbin, "check", "--no-z3", "--no-bce", "--no-cache", cand_path], "", env_buf[..], timeout_ms)
        } else {
            proc::run([gbin, "check", "--no-cache", cand_path], "", env_buf[..], timeout_ms)
        };
        if rc_chk.code < 0 { return SHRINK_ERR; }
        if rc_chk.code != 0 { return SHRINK_PASS; }
    }
    var av: (const u8[:])[>..] = [];
    if profile == "run" {
        av = [gbin, "run", "--no-cache", cand_path];
    } else if profile == "fast" {
        av = [gbin, "run", "--fast", "--no-cache", cand_path];
    } else {
        av = [gbin, "check", "--no-cache", cand_path];
    }
    let r = proc::run(av[..], "", env_buf[..], timeout_ms);
    if r.code < 0 { return SHRINK_ERR; }
    if r.code != 0 && oracle_matches_err(r.out[..], r.err[..], expect_err) { return SHRINK_REPRO; }
    return SHRINK_PASS;
}

fn materialize_lines(src: const u8[:], spans: const LineSpan[:], out: u8[>..]&) {
    out.clear();
    for sp in spans {
        out.append(src[sp.off..sp.off + sp.len]);
    }
}

fn cmd_shrink(shrink_path: const u8[:], out_shrink: const u8[:], profile: const u8[:],
              has_profile_flag: bool, oracle_cmd: const u8[:], oracle_args: const csr::CsrBytes&,
              oracle_env_base: const u8[:], expect_err: const u8[:], cfg: ReplayConfig,
              out_buf: u8[>..]&) -> i64 {
    out_buf.clear();
    if oracle_cmd.len > 0 && has_profile_flag {
        eprint("goose replay: --oracle-cmd and --oracle-profile are mutually exclusive");
        return 2;
    }
    if oracle_cmd.len == 0 && csr::csr_len(oracle_args) > 0 {
        eprint("goose replay: --oracle-arg requires --oracle-cmd");
        return 2;
    }
    if oracle_cmd.len == 0 && profile != "check" && profile != "run" &&
       profile != "fast" && profile != "release" && profile != "diff-opt" {
        eprint("goose replay: invalid --oracle-profile (expected check|run|fast|release|diff-opt): ", profile);
        return 2;
    }
    if cfg.max_iters < 2 || cfg.max_iters > 4096 {
        eprint("goose replay: --max-iters must be 2..4096");
        return 2;
    }
    var src: u8[>..] = [];
    if !read_file(shrink_path, src) {
        eprint("goose replay: cannot read --shrink file: ", shrink_path);
        return 2;
    }
    if src.len == 0 {
        eprint("goose replay: --shrink input file is empty (0B)");
        return 2;
    }

    var lines: LineSpan[>..] = [];
    var pos: i64 = 0;
    while pos < src.len {
        let nl = find_byte(src[pos..], '\n');
        let ln_len = if nl >= 0 { nl + 1 } else { src.len - pos };
        lines.push(LineSpan { off: pos, len: ln_len });
        pos += ln_len;
    }

    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    let tmp_dir, ok_td = fs::make_temp_dir("gfork_shrink_");
    if !ok_td { eprint("goose replay: failed to create temp shrink dir"); return 2; }
    defer { let _ = fs::remove_tree(tmp_dir[..]); }
    let cand_path = fs::join(tmp_dir[..], "cand.goose");
    let bin_path = fs::join(tmp_dir[..], if TARGET_OS == "windows" { "cand.exe" } else { "cand.bin" });

    // Pre-shrink compile-vs-runtime disambiguation: if original file passes `check` under `run`/`fast`/`release`/`diff-opt`,
    // require shrunk candidates to remain valid compiling programs so runtime bugs NEVER collapse to 1-line syntax errors!
    if !write_file(cand_path[..], src[..]) { eprint("goose replay: failed to write temp shrink candidate"); return 2; }
    let gbin_s: const u8[:] = gbin[..];
    var require_compile_ok = false;
    if oracle_cmd.len == 0 && (profile == "run" || profile == "fast" || profile == "release" || profile == "diff-opt") {
        let chk0 = if profile == "diff-opt" || profile == "fast" {
            proc::run([gbin_s, "check", "--no-z3", "--no-bce", "--no-cache", cand_path[..]], "", "", cfg.timeout_ms)
        } else {
            proc::run([gbin_s, "check", "--no-cache", cand_path[..]], "", "", cfg.timeout_ms)
        };
        if chk0.code == 0 { require_compile_ok = true; }
    }

    // Pre-shrink 2x repeat determinism check (fail-closed on flaky or non-reproducing oracles!).
    let r1 = eval_shrink_oracle(gbin[..], cand_path[..], bin_path[..], profile, oracle_cmd, oracle_args, oracle_env_base, expect_err, cfg.timeout_ms, require_compile_ok);
    var iters: i64 = 1;
    var status: const u8[:] = "SHRUNK";
    var flaky = false;
    var budget_hit = false;
    var exit_rc: i64 = 0;
    var min_lines: LineSpan[>..] = [];
    var min_src: u8[>..] = [];

    if r1 == SHRINK_ERR {
        status = "ORACLE_ERROR"; exit_rc = 2;
    } else if r1 == SHRINK_PASS {
        status = "NOT_REPRODUCED"; exit_rc = 1;
    } else {
        let r2 = eval_shrink_oracle(gbin[..], cand_path[..], bin_path[..], profile, oracle_cmd, oracle_args, oracle_env_base, expect_err, cfg.timeout_ms, require_compile_ok);
        iters += 1;
        if r2 == SHRINK_ERR {
            status = "ORACLE_ERROR"; exit_rc = 2;
        } else if r2 != SHRINK_REPRO {
            status = "FLAKY_ORACLE"; flaky = true; exit_rc = 1;
        } else {
            var cbuf: u8[>..] = [];
            var saw_init = false;
            let shrunk = sim::shrink_ops_ddmin(lines[..], min_lines) { cand =>
                if !saw_init && cand.len == lines.len {
                    // Initial full-input callback already verified 2x above — skip duplicate evals!
                    saw_init = true;
                    false
                } else if flaky || budget_hit { true }
                else if cand.len == 0 { true } // Anti-collapse: never shrink `.goose` to 0B!
                else if iters + 2 > cfg.max_iters { budget_hit = true; true }
                else {
                    materialize_lines(src[..], cand, cbuf);
                    if cbuf.len == 0 || !write_file(cand_path[..], cbuf[..]) {
                        true
                    } else {
                        iters += 1;
                        let cr1 = eval_shrink_oracle(gbin[..], cand_path[..], bin_path[..], profile, oracle_cmd, oracle_args, oracle_env_base, expect_err, cfg.timeout_ms, require_compile_ok);
                        if cr1 != SHRINK_REPRO {
                            true
                        } else {
                            // 2x repeat confirmation on every shrunk candidate repro: catches mid-shrink flaky oracles!
                            iters += 1;
                            let cr2 = eval_shrink_oracle(gbin[..], cand_path[..], bin_path[..], profile, oracle_cmd, oracle_args, oracle_env_base, expect_err, cfg.timeout_ms, require_compile_ok);
                            if cr2 != SHRINK_REPRO {
                                flaky = true;
                                true
                            } else {
                                false
                            }
                        }
                    }
                }
            };
            if flaky {
                status = "FLAKY_ORACLE";
                min_lines.clear();
                exit_rc = 1;
            } else {
                if !shrunk || min_lines.len == 0 {
                    min_lines.clear();
                    for sp in lines { min_lines.push(sp); }
                }
                materialize_lines(src[..], min_lines[..], min_src);
                if min_src.len == 0 {
                    status = "FLAKY_ORACLE";
                    flaky = true;
                    exit_rc = 1;
                } else if out_shrink.len > 0 && !write_file(out_shrink, min_src[..]) {
                    eprint("goose replay: failed to write --out-shrink: ", out_shrink);
                    return 2;
                }
            }
        }
    }

    var jbuf: u8[>..] = [];
    var jw = json::Writer { out: jbuf, indent: 0 };
    json::write_object(jw) {
        json::write_key(jw, "schema");     json::write_string(jw, "gfork.shrink.v1");
        json::write_key(jw, "status");     json::write_string(jw, status);
        json::write_key(jw, "profile");    json::write_string(jw, if oracle_cmd.len > 0 { "custom" } else { profile });
        json::write_key(jw, "orig_lines"); json::write_int(jw, lines.len);
        json::write_key(jw, "min_lines");  json::write_int(jw, if exit_rc == 0 { min_lines.len } else { lines.len });
        json::write_key(jw, "orig_bytes"); json::write_int(jw, src.len);
        json::write_key(jw, "min_bytes");  json::write_int(jw, if exit_rc == 0 { min_src.len } else { src.len });
        json::write_key(jw, "iters");      json::write_int(jw, iters);
        json::write_key(jw, "max_iters");  json::write_int(jw, cfg.max_iters);
        json::write_key(jw, "budget_hit"); json::write_bool(jw, budget_hit);
        json::write_key(jw, "flaky");      json::write_bool(jw, flaky);
        if out_shrink.len > 0 && exit_rc == 0 {
            json::write_key(jw, "out_path"); json::write_string(jw, out_shrink);
        }
    };
    var rk: u8[>..] = [];
    cas::key_hex("shrink1", jbuf[..], rk);
    let _ = cas::put_receipt(rk[..], "replay_shrink", exit_rc == 0, jbuf[..]);

    if cfg.format_json {
        out_buf.append(jbuf[..]);
        out_buf.push('\n');
    } else {
        format(out_buf, "goose replay shrink: status=", status,
               " lines=", lines.len, "->", if exit_rc == 0 { min_lines.len } else { lines.len },
               " bytes=", src.len, "->", if exit_rc == 0 { min_src.len } else { src.len },
               " iters=", iters, "/", cfg.max_iters, " flaky=", if flaky { 1 } else { 0 }, "\n");
        if exit_rc == 0 && out_shrink.len == 0 {
            out_buf.append(min_src[..]);
        }
    }
    return exit_rc;
}

// ============================================================================
// `54A-OPT-CHECK-PROVER-ORACLE`:
//   Zero-C++ Prover Self-Oracle (`--fast --no-bce --contracts=check` + `--bce-lines`)
//   & Cross-OS Pure-Fn Differential `opt-check` (`GFTBLv1` `DT_EFFECT` pure filter,
//   `--fp-contract=off`, NaN canonicalization, 2x fresh-process repeat, & `--opt-limit` bisect).
// ============================================================================

const OC_IMPURE_MASK: i64 = EF_ALLOC | EF_BLOCKING | EF_OS_TIME | EF_FS | EF_NET |
                            EF_THREAD | EF_EXTERN | EF_TRUSTED | EF_IMPURE | EF_SUSPEND | EF_DEBUG;

pure fn is_opt_check_pure_mask(eff_mask: i64) -> bool {
    return (eff_mask & EF_PURE) != 0 && (eff_mask & OC_IMPURE_MASK) == 0;
}

pure fn is_opt_check_scalar_type(ty: const u8[:]) -> bool {
    return ty == "i8" || ty == "i16" || ty == "i32" || ty == "i64" ||
           ty == "u8" || ty == "u16" || ty == "u32" || ty == "u64" ||
           ty == "bool" || ty == "f32" || ty == "f64";
}

// Canonicalizes NaN renderings (`-nan(ind)`, `nan(0x...)`, `-nan`, `nan`, `-NaN`, `NaN`) and `\r\n` -> `\n`
// while preserving `-0.0` vs `0.0`, `inf`/`-inf`, and all finite outputs byte-for-byte.
fn canonicalize_nan_text(src: const u8[:], out: u8[>..]&) {
    out.clear();
    var i: i64 = 0;
    while i < src.len {
        if src[i] == '\r' && i + 1 < src.len && src[i + 1] == '\n' {
            out.push('\n');
            i += 2;
            continue;
        }
        let prev_ok = i == 0 || !is_ident_char(src[i - 1]);
        if prev_ok {
            var p = i;
            if src[p] == '-' || src[p] == '+' { p += 1; }
            if p + 3 <= src.len &&
               ascii_lower(src[p]) == 'n' && ascii_lower(src[p + 1]) == 'a' && ascii_lower(src[p + 2]) == 'n' {
                var e = p + 3;
                if e < src.len && src[e] == '(' {
                    var q = e + 1;
                    while q < src.len && src[q] != ')' && src[q] != '\n' && src[q] != ' ' { q += 1; }
                    if q < src.len && src[q] == ')' { e = q + 1; }
                }
                if e == src.len || !is_ident_char(src[e]) {
                    out.append("NaN");
                    i = e;
                    continue;
                }
            }
        }
        out.push(src[i]);
        i += 1;
    }
}

// Splits `<file>:<line>` scanning backwards so Win32 drive letters (`C:/...`) never collide.
pure fn split_file_line(s: const u8[:]) -> const u8[:], i64 {
    var col = s.len - 1;
    while col > 0 && s[col] != ':' { col -= 1; }
    if col <= 0 || col + 1 >= s.len { return "", -1; }
    let ln, ok = parse_int(s[col + 1..]);
    if !ok || ln <= 0 { return "", -1; }
    return trim_ascii(s[..col]), ln;
}

// Parses `bce-line: <file>:<line>: <elided> elided, <kept> kept` lines where `elided > 0`.
fn parse_bce_elided_lines(bce_out: const u8[:], files: csr::CsrBytes&, lines: i64[>..]&) -> i64 {
    csr::csr_clear(files);
    lines.clear();
    var pos: i64 = 0;
    while pos < bce_out.len {
        let nl = find_byte(bce_out[pos..], '\n');
        let end = if nl >= 0 { pos + nl } else { bce_out.len };
        let line = trim_ascii(bce_out[pos..end]);
        pos = if nl >= 0 { end + 1 } else { bce_out.len };
        let pfx = find(line, "bce-line: ");
        if pfx < 0 { continue; }
        let rest = line[pfx + 10..];
        let sep = find(rest, ": ");
        if sep <= 0 { continue; }
        let fpath, lno = split_file_line(rest[..sep]);
        if lno <= 0 || fpath.len == 0 { continue; }
        let counts = trim_ascii(rest[sep + 2..]);
        let sp = find_byte(counts, ' ');
        if sp <= 0 { continue; }
        let elided, ok_e = parse_int(counts[..sp]);
        if ok_e && elided > 0 {
            let _ = csr::csr_push(files, fpath);
            lines.push(lno);
        }
    }
    return lines.len;
}

// Parses `--fast --no-bce --contracts=check` runtime traps (`goose runtime error: ... (<file>:<line>)`).
fn parse_trap_locations(err_out: const u8[:], files: csr::CsrBytes&, lines: i64[>..]&, kinds: csr::CsrBytes&) -> i64 {
    csr::csr_clear(files);
    lines.clear();
    csr::csr_clear(kinds);
    var pos: i64 = 0;
    while pos < err_out.len {
        let nl = find_byte(err_out[pos..], '\n');
        let end = if nl >= 0 { pos + nl } else { err_out.len };
        let line = trim_ascii(err_out[pos..end]);
        pos = if nl >= 0 { end + 1 } else { err_out.len };
        if !starts_with(line, "goose runtime error: ") { continue; }
        if line.len < 6 || line[line.len - 1] != ')' { continue; }
        var lp = line.len - 2;
        while lp >= 0 && line[lp] != '(' { lp -= 1; }
        if lp < 0 { continue; }
        let fpath, lno = split_file_line(line[lp + 1..line.len - 1]);
        if lno <= 0 || fpath.len == 0 { continue; }
        let kind: const u8[:] = if find(line, "out of bounds") >= 0 || find(line, "out of range") >= 0 { "oob" }
            else if find(line, "requires clause") >= 0 { "requires" }
            else if find(line, "ensures clause") >= 0 { "ensures" }
            else if find(line, "assert failed") >= 0 { "assert" }
            else { "trap" };
        let _ = csr::csr_push(files, fpath);
        lines.push(lno);
        let _ = csr::csr_push(kinds, kind);
    }
    return lines.len;
}

// Intersects `--bce-lines` elided checks (`elided > 0`) with `--fast --no-bce --contracts=check` traps.
// Any hit proves BCE/Z3 elided a check that actually trapped at runtime (`PROVER_MISPROOF`).
fn intersect_bce_traps(bce_out: const u8[:], fast_err: const u8[:], target_path: const u8[:],
                       out_hits: csr::CsrBytes&) -> i64 {
    csr::csr_clear(out_hits);
    var b_files = csr::CsrBytes {};
    var b_lines: i64[>..] = [];
    if parse_bce_elided_lines(bce_out, b_files, b_lines) == 0 { return 0; }
    var t_files = csr::CsrBytes {};
    var t_lines: i64[>..] = [];
    var t_kinds = csr::CsrBytes {};
    if parse_trap_locations(fast_err, t_files, t_lines, t_kinds) == 0 { return 0; }
    var rec: u8[>..] = [];
    for ti in 0..t_lines.len {
        let tf = csr::csr_get(t_files, ti);
        let tl = t_lines[ti];
        let tk = csr::csr_get(t_kinds, ti);
        var matched = false;
        for bi in 0..b_lines.len {
            if b_lines[bi] != tl { continue; }
            let bf = csr::csr_get(b_files, bi);
            if trace_ir::path_matches_target(bf, tf) || trace_ir::path_matches_target(tf, bf) ||
               (target_path.len > 0 && trace_ir::path_matches_target(bf, target_path) && trace_ir::path_matches_target(tf, target_path)) {
                matched = true;
                break;
            }
        }
        if !matched { continue; }
        rec.clear();
        format(rec, tf, ":", tl, ":", tk);
        var dup = false;
        for hi in 0..csr::csr_len(out_hits) {
            if csr::csr_get(out_hits, hi) == rec[..] { dup = true; break; }
        }
        if !dup { let _ = csr::csr_push(out_hits, rec[..]); }
    }
    return csr::csr_len(out_hits);
}

pure fn parse_opt_limit_applied(msg: const u8[:]) -> i64 {
    let p = find(msg, "opt-limit: applied ");
    if p < 0 { return -1; }
    let rest = msg[p + 19..];
    let sl = find_byte(rest, '/');
    if sl <= 0 { return -1; }
    let v, ok = parse_int(rest[..sl]);
    return if ok && v >= 0 { v } else { -1 };
}

fn append_scalar_arg_expr(ty: const u8[:], slot: i64, out: u8[>..]&) {
    if ty == "bool" { format(out, "(((__s", slot, " >> 3) & 1) != 0)"); }
    else if ty == "f32" { format(out, "::__oc_gen_f32(__i, ", slot, ", __s", slot, ")"); }
    else if ty == "f64" { format(out, "::__oc_gen_f64(__i, ", slot, ", __s", slot, ")"); }
    else if ty == "i64" { format(out, "::__oc_gen_i64(__i, __s", slot, ")"); }
    else if ty == "u64" { format(out, "::__oc_gen_u64(__i, __s", slot, ")"); }
    else { format(out, "(::__oc_gen_i64(__i, __s", slot, ") as! ", ty, ")"); }
}

fn append_scalar_fold_expr(ty: const u8[:], var_nm: const u8[:], out: u8[>..]&) {
    if ty == "bool" { format(out, "(if ", var_nm, " { 1 as u64 } else { 0 as u64 })"); }
    else if ty == "f32" { format(out, "(if ", var_nm, " != ", var_nm, " { 0x7fc00000 as u64 } else { ::__oc_f32_bits(", var_nm, ") as u64 })"); }
    else if ty == "f64" { format(out, "(if ", var_nm, " != ", var_nm, " { 0x7ff8000000000000 as u64 } else { ::__oc_f64_bits(", var_nm, ") })"); }
    else { format(out, "(", var_nm, " as! u64)"); }
}

// Fail-closed guard against module-level impure global initializers (`let`/`var ... = call(...)`),
// which execute in `gs_init_globals(1)` before `main()` and are outside per-fn `DT_EFFECT`.
// Tracks `pdepth` (`var` params), braced initializers (`let g = S { t: f() };`), `'...'` char literals,
// `"""..."""` raw strings, and nested `/* ... */` comments so neither bypasses nor false positives occur.
pure fn has_impure_top_level_global(src: const u8[:]) -> bool {
    var i: i64 = 0;
    var depth: i64 = 0;
    var pdepth: i64 = 0;
    var bc_depth: i64 = 0;
    var in_str = false;
    var in_raw = false;
    var in_chr = false;
    var in_lc = false;
    var in_global_init = false;
    while i < src.len {
        let c = src[i];
        if in_lc {
            if c == '\n' { in_lc = false; }
            i += 1; continue;
        }
        if bc_depth > 0 {
            if c == '/' && i + 1 < src.len && src[i + 1] == '*' { bc_depth += 1; i += 2; continue; }
            if c == '*' && i + 1 < src.len && src[i + 1] == '/' { bc_depth -= 1; i += 2; continue; }
            i += 1; continue;
        }
        if in_raw {
            if c == '"' && i + 2 < src.len && src[i + 1] == '"' && src[i + 2] == '"' {
                in_raw = false; i += 3; continue;
            }
            i += 1; continue;
        }
        if in_str {
            if c == '\\' && i + 1 < src.len { i += 2; continue; }
            if c == '"' { in_str = false; }
            i += 1; continue;
        }
        if in_chr {
            if c == '\\' && i + 1 < src.len { i += 2; continue; }
            if c == '\'' { in_chr = false; }
            i += 1; continue;
        }
        if c == '/' && i + 1 < src.len && src[i + 1] == '/' { in_lc = true; i += 2; continue; }
        if c == '/' && i + 1 < src.len && src[i + 1] == '*' { bc_depth = 1; i += 2; continue; }
        if c == '"' && i + 2 < src.len && src[i + 1] == '"' && src[i + 2] == '"' {
            in_raw = true; i += 3; continue;
        }
        if c == '"' { in_str = true; i += 1; continue; }
        if c == '\'' { in_chr = true; i += 1; continue; }
        if in_global_init {
            if c == '(' { return true; }
            if c == '{' { depth += 1; }
            else if c == '}' && depth > 0 { depth -= 1; }
            else if c == ';' && depth == 0 { in_global_init = false; }
            i += 1; continue;
        }
        if c == '{' { depth += 1; i += 1; continue; }
        if c == '}' { if depth > 0 { depth -= 1; } i += 1; continue; }
        if c == '(' { pdepth += 1; i += 1; continue; }
        if c == ')' { if pdepth > 0 { pdepth -= 1; } i += 1; continue; }
        if depth == 0 && pdepth == 0 {
            let prev_ok = i == 0 || !is_ident_char(src[i - 1]);
            if prev_ok && i + 3 < src.len && !is_ident_char(src[i + 3]) &&
               ((src[i] == 'l' && src[i + 1] == 'e' && src[i + 2] == 't') ||
                (src[i] == 'v' && src[i + 1] == 'a' && src[i + 2] == 'r')) {
                in_global_init = true;
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    return false;
}

// Finds exact whole-token `fn` + ws + optional `::` + `main` + ws + `(` on a single line (skipping comments/strings).
pure fn find_fn_main_ident_pos(ln: const u8[:]) -> i64 {
    var i: i64 = 0;
    var in_str = false;
    var in_bc = false;
    while i < ln.len {
        let c = ln[i];
        if in_bc {
            if c == '*' && i + 1 < ln.len && ln[i + 1] == '/' { in_bc = false; i += 2; continue; }
            i += 1; continue;
        }
        if in_str {
            if c == '\\' && i + 1 < ln.len { i += 2; continue; }
            if c == '"' { in_str = false; }
            i += 1; continue;
        }
        if c == '/' && i + 1 < ln.len && ln[i + 1] == '/' { break; }
        if c == '/' && i + 1 < ln.len && ln[i + 1] == '*' { in_bc = true; i += 2; continue; }
        if c == '"' { in_str = true; i += 1; continue; }
        let prev_ok = i == 0 || !is_ident_char(ln[i - 1]);
        if prev_ok && i + 2 < ln.len && ln[i] == 'f' && ln[i + 1] == 'n' && is_ws(ln[i + 2]) {
            var p = i + 2;
            while p < ln.len && is_ws(ln[p]) { p += 1; }
            if p + 2 <= ln.len && ln[p] == ':' && ln[p + 1] == ':' { p += 2; }
            if p + 4 <= ln.len && ln[p..p + 4] == "main" {
                var q = p + 4;
                while q < ln.len && is_ws(ln[q]) { q += 1; }
                if q < ln.len && ln[q] == '(' { return p; }
            }
        }
        i += 1;
    }
    return -1;
}

// Renames `fn main` on exact 1-based line `main_line` to `fn __oc_orig_main` without shifting line numbers!
fn rewrite_orig_main_preserve_lines(src: const u8[:], main_line: i64, out: u8[>..]&) {
    out.clear();
    var pos: i64 = 0;
    var cur_ln: i64 = 1;
    while pos < src.len {
        let nl = find_byte(src[pos..], '\n');
        let end = if nl >= 0 { pos + nl + 1 } else { src.len };
        let ln = src[pos..end];
        if main_line > 0 && cur_ln == main_line {
            let mp = find_fn_main_ident_pos(ln);
            if mp >= 0 {
                out.append(ln[..mp]);
                out.append("__oc_orig_main");
                out.append(ln[mp + 4..]);
                pos = end;
                cur_ln += 1;
                continue;
            }
        }
        out.append(ln);
        pos = end;
        cur_ln += 1;
    }
}

root struct OptCheckRun {
    code:      i64    = -1,
    canon_out: u8[>..] = [],
    canon_err: u8[>..] = [],
    raw_err:   u8[>..] = [],
}

fn run_opt_bin_once(bin_path: const u8[:], timeout_ms: i64, res: OptCheckRun&) -> bool {
    res.canon_out.clear();
    res.canon_err.clear();
    res.raw_err.clear();
    let r = proc::run([bin_path], "", "", timeout_ms);
    res.code = r.code;
    if r.code < 0 { return false; }
    canonicalize_nan_text(r.out[..], res.canon_out);
    canonicalize_nan_text(r.err[..], res.canon_err);
    res.raw_err.append(r.err[..]);
    return true;
}

pure fn opt_runs_equal(a: const OptCheckRun&, b: const OptCheckRun&) -> bool {
    return a.code == b.code && a.canon_out[..] == b.canon_out[..] && a.canon_err[..] == b.canon_err[..];
}

// Runs `bin_path` twice in two fresh processes; returns `(ok_exec, is_deterministic)`.
fn run_opt_bin_2x(bin_path: const u8[:], timeout_ms: i64, r1: OptCheckRun&) -> bool, bool {
    var r2 = OptCheckRun {};
    if !run_opt_bin_once(bin_path, timeout_ms, r1) || !run_opt_bin_once(bin_path, timeout_ms, r2) {
        return false, false;
    }
    return true, opt_runs_equal(r1, r2);
}

fn emit_opt_check_rejected(target_path: const u8[:], filter_fn: const u8[:], reason: const u8[:],
                           format_json: bool, out_buf: u8[>..]&) -> i64 {
    var jbuf: u8[>..] = [];
    var jw = json::Writer { out: jbuf, indent: 0 };
    json::write_object(jw) {
        json::write_key(jw, "schema");   json::write_string(jw, "gfork.opt_check.v1");
        json::write_key(jw, "status");   json::write_string(jw, "REJECTED_IMPURE");
        json::write_key(jw, "target");   json::write_string(jw, target_path);
        if filter_fn.len > 0 { json::write_key(jw, "fn"); json::write_string(jw, filter_fn); }
        json::write_key(jw, "reason");   json::write_string(jw, reason);
        json::write_key(jw, "pure_fns"); json::write_int(jw, 0);
    };
    if format_json { out_buf.append(jbuf[..]); out_buf.push('\n'); }
    else { format(out_buf, "goose replay opt-check: status=REJECTED_IMPURE target=", target_path, " reason=", reason, "\n"); }
    return 1;
}

fn build_opt_limit_bin(gbin_s: const u8[:], drv_s: const u8[:], bin_b: const u8[:],
                       lim_s: const u8[:], with_stats: bool, build_env: const u8[:], timeout_ms: i64, msg_out: u8[>..]&) -> bool {
    msg_out.clear();
    let r = if with_stats {
        proc::run([gbin_s, "build", "--release", "--fp-contract=off", "--stats", "--opt-limit", lim_s, "--no-cache", "-o", bin_b, drv_s], "", build_env, timeout_ms)
    } else {
        proc::run([gbin_s, "build", "--release", "--fp-contract=off", "--opt-limit", lim_s, "--no-cache", "-o", bin_b, drv_s], "", build_env, timeout_ms)
    };
    if r.code != 0 { return false; }
    msg_out.append(r.out[..]);
    msg_out.push('\n');
    msg_out.append(r.err[..]);
    return true;
}

fn cmd_opt_check(target_path: const u8[:], filter_fn: const u8[:], out_shrink: const u8[:],
                 cfg: ReplayConfig, friction_root: const u8[:], out_buf: u8[>..]&) -> i64 {
    out_buf.clear();
    var src: u8[>..] = [];
    if !read_file(target_path, src) {
        eprint("goose replay: cannot read --opt-check file: ", target_path);
        return 2;
    }
    if src.len == 0 {
        eprint("goose replay: --opt-check input file is empty (0B)");
        return 2;
    }

    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    let gbin_s: const u8[:] = gbin[..];

    // Step 1: 1-shot `GFTBLv1` reflection (`DT_FN`, `DT_PARAM`, `DT_RET`, `DT_EFFECT`, `DT_CLAUSE`) — cross-OS, 0 seccomp!
    var slab: u8[>..] = [];
    var gs = GftblSlab {};
    if !query_target_slab(gbin_s, target_path, "--table=fns,params,rets,effects,clauses", slab, gs) {
        eprint("goose replay: --opt-check failed to query GFTBLv1 tables for ", target_path);
        return 2;
    }
    let pool = gftbl_pool(slab[..], gs);
    let t_fns, ok_fn = gftbl_tab(slab[..], gs, DT_FN, GFTBL_W_FN);
    let t_prm, ok_pr = gftbl_tab(slab[..], gs, DT_PARAM, GFTBL_W_PARAM);
    let t_ret, ok_rt = gftbl_tab(slab[..], gs, DT_RET, GFTBL_W_RET);
    let t_eff, ok_ef = gftbl_tab(slab[..], gs, DT_EFFECT, GFTBL_W_EFFECT);
    let t_cls, ok_cl = gftbl_tab(slab[..], gs, DT_CLAUSE, OC_W_CLAUSE);
    if !ok_fn || !ok_ef {
        eprint("goose replay: --opt-check missing fns/effects tables in GFTBLv1 slab");
        return 2;
    }

    let nf = t_fns.len / (GFTBL_W_FN * 8);
    var fn_eff: i64[>..] = [];
    fn_eff.resize(nf, 0);
    let ne = t_eff.len / (GFTBL_W_EFFECT * 8);
    for ei in 0..ne {
        let ew = ei * GFTBL_W_EFFECT;
        let fidx = gftbl_i64(t_eff, ew);
        if gftbl_i64(t_eff, ew + 1) == EFFECT_MASK && fidx >= 0 && fidx < nf {
            fn_eff[fidx] |= gftbl_i64(t_eff, ew + 6);
        }
    }
    var fn_has_req: u8[>..] = [];
    fn_has_req.resize(nf, 0);
    if ok_cl {
        let nc = t_cls.len / (OC_W_CLAUSE * 8);
        for ci in 0..nc {
            let cw = ci * OC_W_CLAUSE;
            let fidx = gftbl_i64(t_cls, cw);
            if gftbl_i64(t_cls, cw + 1) == 0 && fidx >= 0 && fidx < nf {
                fn_has_req[fidx] = 1;
            }
        }
    }

    var main_line: i64 = -1;
    var pure_fidxs: i64[>..] = [];
    var filter_found = false;
    var filter_impure = false;
    var filter_bad_sig = false;
    var filter_has_req = false;

    let np = if ok_pr { t_prm.len / (GFTBL_W_PARAM * 8) } else { 0 };
    let nr = if ok_rt { t_ret.len / (GFTBL_W_RET * 8) } else { 0 };

    for fi in 0..nf {
        let fw = fi * GFTBL_W_FN;
        let fnm = gftbl_str(pool, t_fns, fw);
        let fflags = gftbl_i64(t_fns, fw + 2);
        let ffile = gftbl_str(pool, t_fns, fw + 3);
        let fline = gftbl_i64(t_fns, fw + 5);
        if ffile.len > 0 && !trace_ir::path_matches_target(ffile, target_path) { continue; }
        if fnm == "main" { main_line = fline; continue; }
        if filter_fn.len > 0 && !trace_ir::func_short_eq(fnm, filter_fn) { continue; }
        if filter_fn.len > 0 { filter_found = true; }
        let is_bad_kind = (fflags & (DECL_EXTERN | DECL_THREAD | DECL_GENERIC)) != 0;
        if is_bad_kind || !is_opt_check_pure_mask(fn_eff[fi]) {
            if filter_fn.len > 0 { filter_impure = true; }
            continue;
        }
        if fn_has_req[fi] != 0 {
            if filter_fn.len > 0 { filter_has_req = true; }
            continue;
        }
        // Check scalar param & single scalar return signature (0 ref/var params, <=4 params).
        var pcnt: i64 = 0;
        var sig_ok = true;
        for pi in 0..np {
            let pw = pi * GFTBL_W_PARAM;
            if gftbl_i64(t_prm, pw) != fi { continue; }
            let pty = gftbl_str(pool, t_prm, pw + 3);
            let pflg = gftbl_i64(t_prm, pw + 5);
            if (pflg & 1) != 0 || !is_opt_check_scalar_type(pty) { sig_ok = false; break; }
            pcnt += 1;
        }
        if pcnt > 4 { sig_ok = false; }
        var rcnt: i64 = 0;
        for ri in 0..nr {
            let rw = ri * GFTBL_W_RET;
            if gftbl_i64(t_ret, rw) != fi { continue; }
            let rty = gftbl_str(pool, t_ret, rw + 1);
            if !is_opt_check_scalar_type(rty) { sig_ok = false; break; }
            rcnt += 1;
        }
        if rcnt != 1 { sig_ok = false; }
        if !sig_ok {
            if filter_fn.len > 0 { filter_bad_sig = true; }
            continue;
        }
        pure_fidxs.push(fi);
    }

    // Fail-closed explicit `--opt-check-fn` rejection (never execute impure functions -> 0 I/O leak!).
    if filter_fn.len > 0 {
        if !filter_found {
            eprint("goose replay: --opt-check-fn not found in target: ", filter_fn);
            return 2;
        }
        if filter_impure && pure_fidxs.len == 0 {
            return emit_opt_check_rejected(target_path, filter_fn, "DT_EFFECT!=PURE", cfg.format_json, out_buf);
        }
        if filter_has_req && pure_fidxs.len == 0 {
            eprint("goose replay: --opt-check-fn has unconstrained requires clause (use program mode): ", filter_fn);
            return 2;
        }
        if filter_bad_sig && pure_fidxs.len == 0 {
            eprint("goose replay: --opt-check-fn requires <=4 scalar params and 1 scalar return: ", filter_fn);
            return 2;
        }
    }

    let synth_pure = filter_fn.len > 0 || cfg.opt_pure_only || main_line < 0;
    if synth_pure && has_impure_top_level_global(src[..]) {
        return emit_opt_check_rejected(target_path, filter_fn, "IMPURE_GLOBAL_INIT", cfg.format_json, out_buf);
    }
    if synth_pure && pure_fidxs.len == 0 {
        return emit_opt_check_rejected(target_path, filter_fn, "NO_PURE_FNS", cfg.format_json, out_buf);
    }

    let tmp_dir, ok_td = fs::make_temp_dir("gfork_optchk_");
    if !ok_td { eprint("goose replay: failed to create temp opt-check dir"); return 2; }
    defer { let _ = fs::remove_tree(tmp_dir[..]); }

    var driver_path: u8[>..] = [];
    if synth_pure {
        driver_path.append(fs::join(tmp_dir[..], "driver.goose")[..]);
        var drv: u8[>..] = [];
        rewrite_orig_main_preserve_lines(src[..], main_line, drv);
        // Append `::`-qualified helpers + `fn ::main()` at tail so `namespace foo;` modules compile cleanly
        // AND original source lines `1..N` remain 100% unshifted!
        drv.append("\nimport std;\n// Auto-synthesized 1-shot pure-fn differential opt-check driver\n");
        drv.append("pure extern fn ::__oc_f32_bits(x: f32) -> u32 = \"gs_f32_to_bits\";\n");
        drv.append("pure extern fn ::__oc_f64_bits(x: f64) -> u64 = \"gs_f64_to_bits\";\n");
        drv.append("pure fn ::__oc_mix(x: u64) -> u64 {\n    var z = x + 0x9e3779b97f4a7c15;\n    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;\n    z = (z ^ (z >> 27)) * 0x94d049bb133111eb;\n    return z ^ (z >> 31);\n}\n");
        drv.append("pure fn ::__oc_gen_i64(idx: i64, s: u64) -> i64 {\n");
        drv.append("    if idx == 0 { return 0; }\n    if idx == 1 { return 1; }\n    if idx == 2 { return -1; }\n");
        drv.append("    if idx == 3 { return 9223372036854775807; }\n    if idx == 4 { return -9223372036854775807 - 1; }\n");
        drv.append("    if idx == 5 { return 9223372036854775800; }\n    if idx == 6 { return -9223372036854775800; }\n");
        drv.append("    return s as! i64;\n}\n");
        drv.append("pure fn ::__oc_gen_u64(idx: i64, s: u64) -> u64 {\n");
        drv.append("    if idx == 0 { return 0; }\n    if idx == 1 { return 1; }\n    if idx == 2 { return 18446744073709551615; }\n");
        drv.append("    if idx == 3 { return 9223372036854775808; }\n    return s;\n}\n");
        drv.append("pure fn ::__oc_gen_f64(idx: i64, sl: i64, s: u64) -> f64 {\n");
        drv.append("    if idx == 0 { return 0.0; }\n    if idx == 1 { return -0.0; }\n    if idx == 2 { return 1.0; }\n");
        drv.append("    if idx == 3 { return -1.0; }\n    if idx == 4 { var z: f64 = 0.0; return z / z; }\n");
        drv.append("    if idx == 5 { return 1e12; }\n    let m: i64 = (((s >> ((sl * 7) as! u64)) & 1023) as! i64) - 512;\n    return m * 0.125;\n}\n");
        drv.append("pure fn ::__oc_gen_f32(idx: i64, sl: i64, s: u64) -> f32 = ::__oc_gen_f64(idx, sl, s) as f32;\n");
        drv.append("fn ::main() {\n");
        for fi in pure_fidxs {
            let fw = fi * GFTBL_W_FN;
            let fnm = gftbl_str(pool, t_fns, fw);
            var rty_buf: u8[>..] = [];
            for ri in 0..nr {
                let rw = ri * GFTBL_W_RET;
                if gftbl_i64(t_ret, rw) == fi { rty_buf.append(gftbl_str(pool, t_ret, rw + 1)); break; }
            }
            if rty_buf.len == 0 { rty_buf.append("i64"); }
            drv.append("    {\n        var __acc: u64 = 0x243f6a8885a308d3;\n        for __i in 0..16 {\n");
            drv.append("            let __s0 = ::__oc_mix((__i as! u64) * 31 + 1);\n");
            drv.append("            let __s1 = ::__oc_mix(__s0 + 17);\n");
            drv.append("            let __s2 = ::__oc_mix(__s1 + 29);\n");
            drv.append("            let __s3 = ::__oc_mix(__s2 + 43);\n");
            format(drv, "            let __r = ", fnm, "(");
            var pslot: i64 = 0;
            for pi in 0..np {
                let pw = pi * GFTBL_W_PARAM;
                if gftbl_i64(t_prm, pw) != fi { continue; }
                let pty = gftbl_str(pool, t_prm, pw + 3);
                if pslot > 0 { drv.append(", "); }
                append_scalar_arg_expr(pty, pslot, drv);
                pslot += 1;
            }
            drv.append(");\n            __acc = ::__oc_mix(__acc ^ ");
            append_scalar_fold_expr(rty_buf[..], "__r", drv);
            drv.append(");\n        }\n        ::print(\"OPT_FN ");
            append_goose_escaped(drv, fnm);
            drv.append(" \", __acc, \"\\n\");\n    }\n");
        }
        drv.append("}\n");
        if !write_file(driver_path[..], drv[..]) {
            eprint("goose replay: failed to write opt-check driver");
            return 2;
        }
    } else {
        driver_path.append(target_path);
    }

    let bin_a = fs::join(tmp_dir[..], if TARGET_OS == "windows" { "ora_fast.exe" } else { "ora_fast" });
    let bin_o = fs::join(tmp_dir[..], if TARGET_OS == "windows" { "ora_rel.exe" } else { "ora_rel" });
    let bin_b = fs::join(tmp_dir[..], if TARGET_OS == "windows" { "ora_bis.exe" } else { "ora_bis" });
    let drv_s: const u8[:] = driver_path[..];

    // Step 2: Dual-Oracle Build — NEVER `--debug`/`-O0` (overflow trap)! Always `--fp-contract=off` + isolated `GOOSE_CAS_DIR`!
    var build_env: u8[>..] = [];
    build_env.append("GOOSE_CAS_DIR=");
    build_env.append(fs::join(tmp_dir[..], "cas")[..]);
    build_env.push(0);
    let t_b0 = clock_ns();
    let ba = proc::run([gbin_s, "build", "--fast", "--no-z3", "--no-bce", "--contracts=check", "--fp-contract=off", "--no-cache", "-o", bin_a[..], drv_s], "", build_env[..], cfg.timeout_ms * 4);
    let fast_build_ms = (clock_ns() - t_b0) / 1000000;
    if ba.code != 0 {
        eprint("goose replay: --opt-check --fast oracle build failed: ", ba.err[..]);
        return 2;
    }
    let t_b1 = clock_ns();
    let bo = proc::run([gbin_s, "build", "--release", "--fp-contract=off", "--bce-lines", "--no-cache", "-o", bin_o[..], drv_s], "", build_env[..], cfg.timeout_ms * 8);
    let rel_build_ms = (clock_ns() - t_b1) / 1000000;
    if bo.code != 0 {
        eprint("goose replay: --opt-check --release oracle build failed: ", bo.err[..]);
        return 2;
    }
    var bce_all: u8[>..] = [];
    bce_all.append(bo.out[..]);
    bce_all.push('\n');
    bce_all.append(bo.err[..]);

    // Step 3: 2x Fresh-Process Repeat Confirmation (`a1 == a2 && o1 == o2 && a1 != o1`).
    var a1 = OptCheckRun {};
    var o1 = OptCheckRun {};
    let a_ok, a_det = run_opt_bin_2x(bin_a[..], cfg.timeout_ms, a1);
    let o_ok, o_det = run_opt_bin_2x(bin_o[..], cfg.timeout_ms, o1);
    if !a_ok || !o_ok {
        eprint("goose replay: --opt-check oracle execution timed out or failed to spawn");
        return 2;
    }

    var trap_hits = csr::CsrBytes {};
    let n_trap_hits = if a1.code != 0 {
        intersect_bce_traps(bce_all[..], a1.raw_err[..], drv_s, trap_hits)
    } else { 0 };

    var status: const u8[:] = "OK";
    var flaky = false;
    var exit_rc: i64 = 0;
    if !a_det || !o_det {
        status = "FLAKY_NONDETERMINISTIC";
        flaky = true;
        exit_rc = 1;
    } else if a1.code != 0 && n_trap_hits > 0 && !opt_runs_equal(a1, o1) {
        status = "PROVER_MISPROOF";
        exit_rc = 1;
    } else if !opt_runs_equal(a1, o1) {
        status = "OPT_MISMATCH";
        exit_rc = 1;
    }

    // Step 4: Automatic `--opt-limit` binary-search bisection (w/ `--stats` + 2x repeat) on confirmed divergence!
    var opt_limit_total: i64 = -1;
    var opt_limit_blame: i64 = -1;
    var opt_limit_zero_ok = false;
    if (status == "OPT_MISMATCH" || status == "PROVER_MISPROOF") && !cfg.no_bisect {
        var mmsg: u8[>..] = [];
        var max_diverges = false;
        if build_opt_limit_bin(gbin_s, drv_s, bin_b[..], "1000000", true, build_env[..], cfg.timeout_ms * 8, mmsg) {
            opt_limit_total = parse_opt_limit_applied(mmsg[..]);
            var rmax = OptCheckRun {};
            let mx_ok, mx_det = run_opt_bin_2x(bin_b[..], cfg.timeout_ms, rmax);
            if mx_ok && mx_det && !opt_runs_equal(rmax, a1) { max_diverges = true; }
        }
        if build_opt_limit_bin(gbin_s, drv_s, bin_b[..], "0", false, build_env[..], cfg.timeout_ms * 8, mmsg) {
            var r0 = OptCheckRun {};
            let z_ok, z_det = run_opt_bin_2x(bin_b[..], cfg.timeout_ms, r0);
            if z_ok && z_det && opt_runs_equal(r0, a1) { opt_limit_zero_ok = true; }
        }
        if opt_limit_zero_ok && max_diverges && opt_limit_total > 0 {
            var lo: i64 = 0;
            var hi: i64 = opt_limit_total;
            var steps: i64 = 0;
            var bis_ok = true;
            while lo + 1 < hi && steps < 24 {
                steps += 1;
                let mid = lo + (hi - lo) / 2;
                let mid_s = str(mid);
                if !build_opt_limit_bin(gbin_s, drv_s, bin_b[..], mid_s[..], false, build_env[..], cfg.timeout_ms * 8, mmsg) {
                    bis_ok = false;
                    break;
                }
                var rm = OptCheckRun {};
                let m_ok, m_det = run_opt_bin_2x(bin_b[..], cfg.timeout_ms, rm);
                if !m_ok || !m_det {
                    bis_ok = false;
                    break;
                }
                if opt_runs_equal(rm, a1) { lo = mid; } else { hi = mid; }
            }
            if bis_ok && lo + 1 == hi { opt_limit_blame = hi; }
        }
    }

    // Optional `--out-shrink`: invoke `cmd_shrink` with `diff-opt` on confirmed divergence!
    var shrink_status: u8[>..] = [];
    if exit_rc != 0 && !flaky && out_shrink.len > 0 {
        var sh_out: u8[>..] = [];
        var empty_args = csr::CsrBytes {};
        let sh_rc = cmd_shrink(drv_s, out_shrink, "diff-opt", false, "", empty_args, "", "", cfg, sh_out);
        format(shrink_status, if sh_rc == 0 { "SHRUNK" } else { "SKIPPED" });
    }

    var fric_id: u8[>..] = [];
    var fric_emitted = false;
    if cfg.log_friction && (status == "OPT_MISMATCH" || status == "PROVER_MISPROOF") {
        var det: u8[>..] = [];
        format(det, "fast_rc=", a1.code, " rel_rc=", o1.code, " trap_hits=", n_trap_hits, " opt_blame=", opt_limit_blame);
        fric_emitted = gfork_mem::sdlc_emit_friction_dedup(friction_root, "compiler", status, target_path, det[..], fric_id);
    }

    var jbuf: u8[>..] = [];
    var jw = json::Writer { out: jbuf, indent: 0 };
    json::write_object(jw) {
        json::write_key(jw, "schema");                 json::write_string(jw, "gfork.opt_check.v1");
        json::write_key(jw, "status");                 json::write_string(jw, status);
        json::write_key(jw, "target");                 json::write_string(jw, target_path);
        json::write_key(jw, "mode");                   json::write_string(jw, if synth_pure { "pure_fns" } else { "program" });
        json::write_key(jw, "pure_fns");               json::write_int(jw, pure_fidxs.len);
        json::write_key(jw, "fast_code");              json::write_int(jw, a1.code);
        json::write_key(jw, "rel_code");               json::write_int(jw, o1.code);
        json::write_key(jw, "flaky");                  json::write_bool(jw, flaky);
        json::write_key(jw, "fast_build_ms");          json::write_int(jw, fast_build_ms);
        json::write_key(jw, "rel_build_ms");           json::write_int(jw, rel_build_ms);
        json::write_key(jw, "prover_trap_hits");       json::write_int(jw, n_trap_hits);
        json::write_key(jw, "trap_hits");
        json::write_array(jw) {
            for hi in 0..csr::csr_len(trap_hits) {
                json::write_string(jw, csr::csr_get(trap_hits, hi));
            }
        };
        json::write_key(jw, "opt_limit_total");        json::write_int(jw, opt_limit_total);
        json::write_key(jw, "opt_limit_zero_matches"); json::write_bool(jw, opt_limit_zero_ok);
        json::write_key(jw, "opt_limit_blame");        json::write_int(jw, opt_limit_blame);
        if shrink_status.len > 0 {
            json::write_key(jw, "shrink_status");      json::write_string(jw, shrink_status[..]);
        }
        if fric_id.len > 0 {
            json::write_key(jw, "friction_id");        json::write_string(jw, fric_id[..]);
            json::write_key(jw, "friction_emitted");   json::write_bool(jw, fric_emitted);
        }
    };
    var rk: u8[>..] = [];
    cas::key_hex("opt_check1", jbuf[..], rk);
    let _ = cas::put_receipt(rk[..], "opt_check", exit_rc == 0, jbuf[..]);

    if cfg.format_json {
        out_buf.append(jbuf[..]);
        out_buf.push('\n');
    } else {
        format(out_buf, "goose replay opt-check: status=", status,
               " mode=", if synth_pure { "pure_fns" } else { "program" },
               " pure_fns=", pure_fidxs.len,
               " fast_rc=", a1.code, " rel_rc=", o1.code,
               " trap_hits=", n_trap_hits, " opt_blame=", opt_limit_blame,
               " fast_ms=", fast_build_ms, " rel_ms=", rel_build_ms, "\n");
    }
    return exit_rc;
}

fn load_trace_jsonl_file(path: const u8[:], log: trace_ir::TraceLog&) -> bool {
    var raw: u8[>..] = [];
    if !read_file(path, raw) { return false; }
    return trace_ir::read_jsonl(raw[..], log) >= 0;
}

fn resolve_tail_min_ns(cfg: ReplayConfig, log: const trace_ir::TraceLog&) -> u64 {
    if cfg.tail_p99 {
        let p99 = trace_ir::trace_p99_dur_ns(log);
        return if p99 > cfg.tail_min_ns { p99 } else { cfg.tail_min_ns };
    }
    return cfg.tail_min_ns;
}

fn write_json_u64(jw: json::Writer&, v: u64) {
    var nb: u8[>..] = [];
    format(nb, v);
    json::write_raw(jw, nb[..]);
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
    var diff_base: u8[>..] = [];
    var diff_curr: u8[>..] = [];
    var heatmap_in: u8[>..] = [];
    var coz_in: u8[>..] = [];
    var trace_in: u8[>..] = [];
    var flight_flag_in: u8[>..] = [];
    var shrink_in: u8[>..] = [];
    var opt_check_in: u8[>..] = [];
    var opt_check_fn: u8[>..] = [];
    var out_shrink: u8[>..] = [];
    var oracle_profile: u8[>..] = []; oracle_profile.append("check");
    var has_profile_flag = false;
    var oracle_cmd: u8[>..] = [];
    var oracle_args = csr::CsrBytes {};
    var oracle_env_buf: u8[>..] = [];
    var expect_err: u8[>..] = [];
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
        let cf = cli::parse_common_flag(a);
        if cf == cli::CommonFlag.Help { print_usage(); return; }
        if cf == cli::CommonFlag.SelfTest { cfg.selftest = true; i += 1; continue; }
        if cf == cli::CommonFlag.FormatJson || cf == cli::CommonFlag.FormatAgent { cfg.format_json = true; i += 1; continue; }
        if cf == cli::CommonFlag.FormatText { cfg.format_json = false; i += 1; continue; }
        if a == "--allow-local" { cfg.allow_local = true; i += 1; continue; }
        if a == "--flight-ring" { cfg.flight_ring = true; i += 1; continue; }
        if a == "--log-friction" { cfg.log_friction = true; i += 1; continue; }
        if a == "--tail-p99" { cfg.tail_p99 = true; i += 1; continue; }
        if a == "--opt-check-pure" { cfg.opt_pure_only = true; i += 1; continue; }
        if a == "--no-bisect" { cfg.no_bisect = true; i += 1; continue; }
        if starts_with(a, "--opt-check=") {
            if a.len <= 12 { eprint("goose replay: --opt-check requires a non-empty path"); exit(2); }
            opt_check_in.clear(); opt_check_in.append(a[12..]); i += 1; continue;
        }
        if starts_with(a, "--opt-check-fn=") {
            if a.len <= 15 { eprint("goose replay: --opt-check-fn requires a non-empty name"); exit(2); }
            opt_check_fn.clear(); opt_check_fn.append(a[15..]); i += 1; continue;
        }
        if starts_with(a, "--tail-min-ns=") {
            let tv, ok_t = s3_dr::parse_u64_strict(a[14..]);
            if !ok_t { eprint("goose replay: invalid --tail-min-ns"); exit(2); }
            cfg.tail_min_ns = tv; i += 1; continue;
        }
        if starts_with(a, "--budget-p999-ns=") {
            let tv, ok_t = s3_dr::parse_u64_strict(a[17..]);
            if !ok_t { eprint("goose replay: invalid --budget-p999-ns"); exit(2); }
            cfg.budget_p999_ns = tv; i += 1; continue;
        }
        if starts_with(a, "--flight-flag=") {
            if a.len <= 14 { eprint("goose replay: --flight-flag requires a non-empty path"); exit(2); }
            flight_flag_in.clear(); flight_flag_in.append(a[14..]); i += 1; continue;
        }
        if starts_with(a, "--shrink=") {
            if a.len <= 9 { eprint("goose replay: --shrink requires a non-empty path"); exit(2); }
            shrink_in.clear(); shrink_in.append(a[9..]); i += 1; continue;
        }
        if starts_with(a, "--out-shrink=") { out_shrink.clear(); out_shrink.append(a[13..]); i += 1; continue; }
        if starts_with(a, "--oracle-profile=") {
            oracle_profile.clear(); oracle_profile.append(a[17..]); has_profile_flag = true; i += 1; continue;
        }
        if starts_with(a, "--oracle-cmd=") {
            let oc = a[13..];
            if oc.len == 0 || find_byte(oc, 0) >= 0 { eprint("goose replay: invalid --oracle-cmd"); exit(2); }
            oracle_cmd.clear(); oracle_cmd.append(oc); i += 1; continue;
        }
        if starts_with(a, "--oracle-arg=") {
            let oa = a[13..];
            if find_byte(oa, 0) >= 0 { eprint("goose replay: invalid --oracle-arg"); exit(2); }
            let _ = csr::csr_push(oracle_args, oa); i += 1; continue;
        }
        if starts_with(a, "--oracle-env=") {
            let oe = a[13..];
            let eq = find_byte(oe, '=');
            if eq <= 0 || find_byte(oe, 0) >= 0 { eprint("goose replay: --oracle-env requires KEY=VAL"); exit(2); }
            oracle_env_buf.append(oe); oracle_env_buf.push(0); i += 1; continue;
        }
        if starts_with(a, "--expect-err=") { expect_err.clear(); expect_err.append(a[13..]); i += 1; continue; }
        if starts_with(a, "--max-iters=") {
            let mv, ok_m = parse_int(a[12..]);
            if !ok_m || mv < 2 || mv > 4096 { eprint("goose replay: --max-iters must be 2..4096"); exit(2); }
            cfg.max_iters = mv; i += 1; continue;
        }
        if starts_with(a, "--timeout-ms=") {
            let tv, ok_t = parse_int(a[13..]);
            if !ok_t || tv < 50 || tv > 120000 { eprint("goose replay: --timeout-ms must be 50..120000"); exit(2); }
            cfg.timeout_ms = tv; i += 1; continue;
        }
        if starts_with(a, "--diff-flame=") {
            let rest = a[13..];
            let cm = find_byte(rest, ',');
            if cm <= 0 || cm + 1 >= rest.len { eprint("goose replay: --diff-flame requires base,curr"); exit(2); }
            diff_base.clear(); diff_base.append(rest[..cm]);
            diff_curr.clear(); diff_curr.append(rest[cm + 1..]);
            i += 1; continue;
        }
        if starts_with(a, "--heatmap=") { heatmap_in.clear(); heatmap_in.append(a[10..]); i += 1; continue; }
        if starts_with(a, "--coz=") { coz_in.clear(); coz_in.append(a[6..]); i += 1; continue; }
        if starts_with(a, "--coz-target=") {
            let tv, ok_t = s3_dr::parse_u64_strict(a[13..]);
            if !ok_t || tv > 9223372036854775807 { eprint("goose replay: invalid --coz-target"); exit(2); }
            cfg.coz_target = tv as! i64; i += 1; continue;
        }
        if a == "--diff-flame" {
            if i + 2 >= av.len || starts_with(av[i + 1], "-") || starts_with(av[i + 2], "-") {
                eprint("goose replay: --diff-flame requires <base.jsonl> <curr.jsonl>");
                exit(2);
            }
            diff_base.clear(); diff_base.append(av[i + 1]);
            diff_curr.clear(); diff_curr.append(av[i + 2]);
            i += 3; continue;
        }
        if starts_with(a, "--friction-root=") { friction_root.clear(); friction_root.append(a[16..]); i += 1; continue; }
        if a == "--flamegraph" && i + 1 < av.len && (av[i + 1] == "-" || !starts_with(av[i + 1], "-")) {
            out_flame.clear(); out_flame.append(av[i + 1]); i += 2; continue;
        }
        if starts_with(a, "--flamegraph=") { out_flame.clear(); out_flame.append(a[13..]); i += 1; continue; }
        if a == "--flamegraph" { out_flame.clear(); out_flame.append("-"); i += 1; continue; }
        if i + 1 >= av.len {
            eprint("goose replay: unknown or incomplete flag: ", a);
            exit(2);
        }
        let v = av[i + 1];
        if a == "--format" {
            if v == "json" || v == "agent" { cfg.format_json = true; }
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
        if a == "--heatmap" { heatmap_in.clear(); heatmap_in.append(v); i += 2; continue; }
        if a == "--coz" { coz_in.clear(); coz_in.append(v); i += 2; continue; }
        if a == "--coz-target" {
            let tv, ok_t = s3_dr::parse_u64_strict(v);
            if !ok_t || tv > 9223372036854775807 { eprint("goose replay: invalid --coz-target"); exit(2); }
            cfg.coz_target = tv as! i64; i += 2; continue;
        }
        if a == "--tail-min-ns" {
            let tv, ok_t = s3_dr::parse_u64_strict(v);
            if !ok_t { eprint("goose replay: invalid --tail-min-ns"); exit(2); }
            cfg.tail_min_ns = tv; i += 2; continue;
        }
        if a == "--budget-p999-ns" {
            let tv, ok_t = s3_dr::parse_u64_strict(v);
            if !ok_t { eprint("goose replay: invalid --budget-p999-ns"); exit(2); }
            cfg.budget_p999_ns = tv; i += 2; continue;
        }
        if a == "--flight-flag" {
            if v.len == 0 { eprint("goose replay: --flight-flag requires a non-empty path"); exit(2); }
            flight_flag_in.clear(); flight_flag_in.append(v); i += 2; continue;
        }
        if a == "--shrink" {
            if v.len == 0 { eprint("goose replay: --shrink requires a non-empty path"); exit(2); }
            shrink_in.clear(); shrink_in.append(v); i += 2; continue;
        }
        if a == "--opt-check" {
            if v.len == 0 { eprint("goose replay: --opt-check requires a non-empty path"); exit(2); }
            opt_check_in.clear(); opt_check_in.append(v); i += 2; continue;
        }
        if a == "--opt-check-fn" {
            if v.len == 0 { eprint("goose replay: --opt-check-fn requires a non-empty name"); exit(2); }
            opt_check_fn.clear(); opt_check_fn.append(v); i += 2; continue;
        }
        if a == "--out-shrink" { out_shrink.clear(); out_shrink.append(v); i += 2; continue; }
        if a == "--oracle-profile" { oracle_profile.clear(); oracle_profile.append(v); has_profile_flag = true; i += 2; continue; }
        if a == "--oracle-cmd" {
            if v.len == 0 || find_byte(v, 0) >= 0 { eprint("goose replay: invalid --oracle-cmd"); exit(2); }
            oracle_cmd.clear(); oracle_cmd.append(v); i += 2; continue;
        }
        if a == "--oracle-arg" {
            if find_byte(v, 0) >= 0 { eprint("goose replay: invalid --oracle-arg"); exit(2); }
            let _ = csr::csr_push(oracle_args, v); i += 2; continue;
        }
        if a == "--oracle-env" {
            let eq = find_byte(v, '=');
            if eq <= 0 || find_byte(v, 0) >= 0 { eprint("goose replay: --oracle-env requires KEY=VAL"); exit(2); }
            oracle_env_buf.append(v); oracle_env_buf.push(0); i += 2; continue;
        }
        if a == "--expect-err" { expect_err.clear(); expect_err.append(v); i += 2; continue; }
        if a == "--max-iters" {
            let mv, ok_m = parse_int(v);
            if !ok_m || mv < 2 || mv > 4096 { eprint("goose replay: --max-iters must be 2..4096"); exit(2); }
            cfg.max_iters = mv; i += 2; continue;
        }
        if a == "--timeout-ms" {
            let tv, ok_t = parse_int(v);
            if !ok_t || tv < 50 || tv > 120000 { eprint("goose replay: --timeout-ms must be 50..120000"); exit(2); }
            cfg.timeout_ms = tv; i += 2; continue;
        }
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

    // Standalone Mode G (`54A-REPLAY-DDMIN-FLAGGER`): Native Runtime-to-Code Fix Flagger.
    if flight_flag_in.len > 0 {
        var ff_out: u8[>..] = [];
        if !flight_flag(flight_flag_in[..], target_path[..], cfg, friction_root[..], ff_out) {
            exit(2);
        }
        write_stdout(ff_out[..]);
        return;
    }

    // Standalone Mode I (`54A-OPT-CHECK-PROVER-ORACLE`): 0-C++ Prover Self-Oracle & Pure-Fn opt-check.
    if opt_check_in.len > 0 {
        var oc_out: u8[>..] = [];
        let oc_rc = cmd_opt_check(opt_check_in[..], opt_check_fn[..], out_shrink[..], cfg, friction_root[..], oc_out);
        write_stdout(oc_out[..]);
        if oc_rc != 0 { exit(oc_rc); }
        return;
    }

    // Standalone Mode H (`54A-REPLAY-DDMIN-FLAGGER`): Multi-Profile `.goose` `ddmin` Shrinker.
    if shrink_in.len > 0 {
        var sh_out: u8[>..] = [];
        let sh_rc = cmd_shrink(shrink_in[..], out_shrink[..], oracle_profile[..], has_profile_flag,
                               oracle_cmd[..], oracle_args, oracle_env_buf[..],
                               expect_err[..], cfg, sh_out);
        write_stdout(sh_out[..]);
        if sh_rc != 0 { exit(sh_rc); }
        return;
    }

    // Standalone Mode C (`53C-TRACE-DIFF-HEATMAP-COZ`): Differential FlameGraph + <=30-tok Agent Digest.
    if diff_base.len > 0 && diff_curr.len > 0 {
        var blog = trace_ir::TraceLog {};
        var clog = trace_ir::TraceLog {};
        if !load_trace_jsonl_file(diff_base[..], blog) || !load_trace_jsonl_file(diff_curr[..], clog) {
            eprint("goose replay: failed to load --diff-flame trace JSONL files");
            exit(2);
        }
        let eff_min = if trace_ir::event_count(blog) > 0 {
            resolve_tail_min_ns(cfg, blog)
        } else {
            resolve_tail_min_ns(cfg, clog)
        };
        var diff_out: u8[>..] = [];
        var dig_out: u8[>..] = [];
        let n_chg = trace_ir::diff_flamegraph(blog, clog, diff_out, dig_out, 3, eff_min);
        if cfg.format_json {
            var jout: u8[>..] = [];
            var jw = json::Writer { out: jout, indent: 0 };
            json::write_object(jw) {
                json::write_key(jw, "schema");      json::write_string(jw, "gfork.diff_flame.v1");
                json::write_key(jw, "changed");     json::write_int(jw, n_chg);
                json::write_key(jw, "tail_min_ns"); write_json_u64(jw, eff_min);
                json::write_key(jw, "digest");      json::write_string(jw, trim_ascii(dig_out[..]));
                json::write_key(jw, "diff");        json::write_string(jw, diff_out[..]);
            };
            jout.push('\n');
            write_stdout(jout[..]);
        } else {
            write_stdout(dig_out[..]);
            write_stdout(diff_out[..]);
        }
        return;
    }

    // Standalone Mode D (`53C-TRACE-DIFF-HEATMAP-COZ`): 960B 20x24 Subsecond FlameScope Heatmap.
    if heatmap_in.len > 0 {
        var hlog = trace_ir::TraceLog {};
        if !load_trace_jsonl_file(heatmap_in[..], hlog) {
            eprint("goose replay: failed to load --heatmap trace JSONL file");
            exit(2);
        }
        let eff_min = resolve_tail_min_ns(cfg, hlog);
        var hm = trace_ir::FlameHeatmap960 {};
        let _ = trace_ir::build_subsecond_heatmap(hlog, hm, eff_min);
        var hout: u8[>..] = [];
        if cfg.format_json {
            trace_ir::emit_heatmap_json(hm, hout);
            hout.push('\n');
        } else {
            trace_ir::emit_heatmap_ascii(hm, hout);
        }
        write_stdout(hout[..]);
        return;
    }

    // Standalone Mode E (`53C-TRACE-DIFF-HEATMAP-COZ`): Portable Offline CSR-DAG Critical-Path COZ.
    if coz_in.len > 0 {
        var clog = trace_ir::TraceLog {};
        if !load_trace_jsonl_file(coz_in[..], clog) {
            eprint("goose replay: failed to load --coz trace JSONL file");
            exit(2);
        }
        var lbls = csr::CsrBytes {};
        var ents: trace_ir::CozEntry[>..] = [];
        let base_cp, ok_coz = trace_ir::causal_coz_sensitivity(clog, cfg.coz_target, lbls, ents);
        if !ok_coz {
            eprint("goose replay: --coz failed (empty trace, invalid target, or cyclic causal graph)");
            exit(2);
        }
        var cout: u8[>..] = [];
        if cfg.format_json {
            var jw = json::Writer { out: cout, indent: 0 };
            json::write_object(jw) {
                json::write_key(jw, "schema");     json::write_string(jw, "gfork.coz.v1");
                json::write_key(jw, "base_cp_ns"); write_json_u64(jw, base_cp);
                json::write_key(jw, "entries");
                json::write_array(jw) {
                    for e in ents {
                        json::write_object(jw) {
                            json::write_key(jw, "label");     json::write_string(jw, csr::csr_get(lbls, e.label_id));
                            json::write_key(jw, "base_ns");   write_json_u64(jw, e.base_ns);
                            json::write_key(jw, "save10_ns"); write_json_u64(jw, e.save10_ns);
                            json::write_key(jw, "save25_ns"); write_json_u64(jw, e.save25_ns);
                            json::write_key(jw, "save50_ns"); write_json_u64(jw, e.save50_ns);
                        };
                    }
                };
            };
            cout.push('\n');
        } else {
            format(cout, "COZ base_cp=", base_cp, "ns\n");
            for e in ents {
                cout.append("  ");
                cout.append(csr::csr_get(lbls, e.label_id));
                format(cout, " base=", e.base_ns, "ns save10=", e.save10_ns,
                       "ns save25=", e.save25_ns, "ns save50=", e.save50_ns, "ns\n");
            }
        }
        write_stdout(cout[..]);
        return;
    }

    // Standalone Mode F: `--trace-in <f> --flamegraph [out|-]` (supports `--tail-min-ns` / `--tail-p99`!).
    if trace_in.len > 0 && tla_spec.len == 0 && out_flame.len > 0 {
        var flog = trace_ir::TraceLog {};
        if !load_trace_jsonl_file(trace_in[..], flog) {
            eprint("goose replay: failed to load --trace-in JSONL file");
            exit(2);
        }
        let eff_min = resolve_tail_min_ns(cfg, flog);
        var fg: u8[>..] = [];
        trace_ir::emit_flamegraph_folded(flog, fg, eff_min);
        if out_flame[..] == "-" { write_stdout(fg[..]); }
        else if !write_file(out_flame[..], fg[..]) { eprint("goose replay: failed to write --flamegraph"); exit(2); }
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
            fric_emitted = gfork_mem::sdlc_emit_friction_dedup(friction_root[..], "tla", verdict[..], tla_spec[..], detail[..], fid);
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
            fric_emitted = gfork_mem::sdlc_emit_friction_dedup(friction_root[..], "static", "CONFIRMED_IMPL_BUG", tgt_lbl, zdet[..], fid);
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
        print("goose replay: failed to load scrub rules from --target\n");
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
        let eff_min = resolve_tail_min_ns(cfg, tlog);
        trace_ir::emit_flamegraph_folded(tlog, fg, eff_min);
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
        fric_emitted = gfork_mem::sdlc_emit_friction_dedup(friction_root[..], "sim", fkind, ftgt, fdet[..], fric_id);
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
