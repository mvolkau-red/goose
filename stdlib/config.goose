// Phase 34A1 (M4): Type-Safe Config Contracts (0 C++).
// Atomic lattice default + override merging (`defaults < JSON < ENV < CLI`) over any
// plain config struct via `#for <N, F> in fields<T>`, plus Stage-1.5 `#insert(whole_program)`
// `#config` loader generation. Pair with a `sealed struct invariant` constructor in your
// domain module to lift untrusted config drafts into Z3-proved sealed runtime configs.
import std;
import os;
import json;
import comptime;
import app;

namespace config;

pure fn parse_bool_val(s: const u8[:]) -> bool, bool {
    let t = trim(s);
    if t == "1" || t == "true" || t == "TRUE" || t == "True" || t == "yes" || t == "on" {
        return true, true;
    }
    if t == "0" || t == "false" || t == "FALSE" || t == "False" || t == "no" || t == "off" {
        return false, true;
    }
    return false, false;
}

fn assign_field(dst: i64&, raw: const u8[:]) -> bool {
    let v, ok = parse_int(trim(raw));
    if !ok { return false; }
    dst = v;
    return true;
}

fn assign_field(dst: i32&, raw: const u8[:]) -> bool {
    let v, ok = parse_int(trim(raw));
    if !ok || v < -2147483648 || v > 2147483647 { return false; }
    dst = v as! i32;
    return true;
}

fn assign_field(dst: u64&, raw: const u8[:]) -> bool {
    let v, ok = parse_uint(trim(raw));
    if !ok { return false; }
    dst = v;
    return true;
}

fn assign_field(dst: u32&, raw: const u8[:]) -> bool {
    let v, ok = parse_uint(trim(raw));
    if !ok || v > 4294967295 { return false; }
    dst = v as! u32;
    return true;
}

fn assign_field(dst: bool&, raw: const u8[:]) -> bool {
    let v, ok = parse_bool_val(raw);
    if !ok { return false; }
    dst = v;
    return true;
}

fn assign_field(dst: f64&, raw: const u8[:]) -> bool {
    let v, ok = parse_flt(trim(raw));
    if !ok || v != v || (v - v) != 0.0 { return false; }
    dst = v;
    return true;
}

fn assign_field(dst: u8[>..]&, raw: const u8[:]) -> bool {
    dst.clear();
    dst.append(raw);
    return true;
}

fn assign_bool_flag(dst: bool&, val: bool) -> bool {
    dst = val;
    return true;
}

fn assign_bool_flag<U>(dst: U&, val: bool) -> bool {
    return false;
}

fn make_env_key(prefix: const u8[:], field_name: const u8[:], out: u8[>..]&) {
    out.clear();
    for b in prefix {
        out.push(if b >= 'a' && b <= 'z' { b - 32 } else if b == '-' { '_' } else { b });
    }
    if out.len > 0 && out[out.len - 1] != '_' { out.push('_'); }
    for b in field_name {
        out.push(if b >= 'a' && b <= 'z' { b - 32 } else if b == '-' { '_' } else { b });
    }
}

pure fn flag_matches_field(flag: const u8[:], field_name: const u8[:]) -> bool {
    if flag.len != field_name.len { return false; }
    for i in 0..flag.len {
        let a = if flag[i] == '-' { '_' } else { flag[i] };
        let b = if field_name[i] == '-' { '_' } else { field_name[i] };
        if a != b { return false; }
    }
    return true;
}

fn read_json_field(r: json::Reader&, dst: i64&) -> bool {
    let v = json::read_int(r);
    if r.error.len > 0 { return false; }
    dst = v;
    return true;
}

fn read_json_field(r: json::Reader&, dst: i32&) -> bool {
    let v = json::read_int(r);
    if r.error.len > 0 || v < -2147483648 || v > 2147483647 { return false; }
    dst = v as! i32;
    return true;
}

// shortcut: json::read_int caps JSON integers at i64::MAX (matches stdlib/json.goose:1109).
fn read_json_field(r: json::Reader&, dst: u64&) -> bool {
    let v = json::read_int(r);
    if r.error.len > 0 || v < 0 { return false; }
    dst = v as! u64;
    return true;
}

fn read_json_field(r: json::Reader&, dst: u32&) -> bool {
    let v = json::read_int(r);
    if r.error.len > 0 || v < 0 || v > 4294967295 { return false; }
    dst = v as! u32;
    return true;
}

fn read_json_field(r: json::Reader&, dst: bool&) -> bool {
    let v = json::read_bool(r);
    if r.error.len > 0 { return false; }
    dst = v;
    return true;
}

fn read_json_field(r: json::Reader&, dst: f64&) -> bool {
    let v = json::read_number(r);
    if r.error.len > 0 || v != v || (v - v) != 0.0 { return false; }
    dst = v;
    return true;
}

fn read_json_field(r: json::Reader&, dst: u8[>..]&) -> bool {
    var scratch: u8[>..] = [];
    let s = json::read_string(r, scratch);
    if r.error.len > 0 { return false; }
    dst.clear();
    dst.append(s);
    return true;
}

// Atomically applies JSON object overrides onto any plain struct `cfg` using zero-DOM
// `json::Reader` (preserving unset defaults, rejecting non-object roots and unknown keys,
// with last-wins duplicate-key semantics).
fn apply_json<T>(cfg: T&, json_text: const u8[:]) -> bool, u8[>..] #requires is_struct<T> {
    let trimmed = trim(json_text);
    if trimmed.len == 0 { return true, []; }
    var r = json::reader(trimmed);
    if json::peek(r) != '{' {
        return false, str("config: JSON root must be an object");
    }
    var tmp = copy(cfg);
    var bad_err: u8[>..] = [];
    json::each_member(r) { key =>
        if bad_err.len > 0 {
            json::skip_value(r);
        } else {
            var matched = false;
            #for <N, F> in fields<T> {
                if key == N {
                    matched = true;
                    if !read_json_field(r, tmp.F) {
                        bad_err = str("config: invalid JSON field `", N, "`");
                    }
                }
            }
            if !matched {
                bad_err = str("config: unknown JSON field `", key, "`");
                json::skip_value(r);
            }
        }
    };
    if bad_err.len > 0 { return false, copy(bad_err); }
    if !json::finish(r) { return false, json::message(r); }
    cfg = copy(tmp);
    return true, [];
}

// Atomically applies process environment overrides (`PREFIX_FIELD_NAME`) onto `cfg`.
fn apply_env<T>(cfg: T&, prefix: const u8[:]) -> bool, u8[>..] #requires is_struct<T> {
    var tmp = copy(cfg);
    var key: u8[>..] = [];
    var val: u8[>..] = [];
    #for <N, F> in fields<T> {
        make_env_key(prefix, N, key);
        val.clear();
        if env(key, val) {
            if !assign_field(tmp.F, val) {
                return false, str("config: invalid env ", key, "=", val);
            }
        }
    }
    cfg = copy(tmp);
    return true, [];
}

// Atomically applies deterministic `KEY=VAL` slice overlays (no OS env mutation; last-wins).
fn apply_env_kv<T>(cfg: T&, prefix: const u8[:], kvs: (const u8[:])[:]) -> bool, u8[>..] #requires is_struct<T> {
    var tmp = copy(cfg);
    var key: u8[>..] = [];
    #for <N, F> in fields<T> {
        make_env_key(prefix, N, key);
        for kv in kvs {
            if kv.len > key.len && kv[..key.len] == key[..] && kv[key.len] == '=' {
                let raw = kv[key.len + 1..];
                if !assign_field(tmp.F, raw) {
                    return false, str("config: invalid env ", key, "=", raw);
                }
            }
        }
    }
    cfg = copy(tmp);
    return true, [];
}

// Atomically applies CLI `--field=val` / `--field-name=val` / `--bool-flag` / `--no-bool-flag`
// overrides. Stops at `--` sentinel; fails closed on unknown or malformed arguments.
fn apply_args<T>(cfg: T&, args: (const u8[:])[:]) -> bool, u8[>..] #requires is_struct<T> {
    var tmp = copy(cfg);
    for arg in args {
        if arg == "--" { break; }
        if arg.len < 3 || arg[0] != '-' || arg[1] != '-' {
            return false, str("config: expected `--flag` argument, got `", arg, "`");
        }
        let body = arg[2..];
        var eq: i64 = -1;
        for i in 0..body.len {
            if body[i] == '=' { eq = i; break; }
        }
        if eq >= 0 {
            let fname = body[..eq];
            let fval = body[eq + 1..];
            var matched = false;
            #for <N, F> in fields<T> {
                if flag_matches_field(fname, N) {
                    matched = true;
                    if !assign_field(tmp.F, fval) {
                        return false, str("config: invalid flag --", fname, "=", fval);
                    }
                }
            }
            if !matched {
                return false, str("config: unknown flag ", arg);
            }
        } else {
            // Check exact field match first (supports bool fields literally named `no_*`).
            var matched_bool = false;
            var matched_nonbool = false;
            #for <N, F> in fields<T> {
                if flag_matches_field(body, N) {
                    if assign_bool_flag(tmp.F, true) {
                        matched_bool = true;
                    } else {
                        matched_nonbool = true;
                    }
                }
            }
            if matched_nonbool {
                return false, str("config: flag --", body, " requires =<value>");
            }
            if !matched_bool && body.len > 3 && body[..3] == "no-" {
                let fname = body[3..];
                #for <N, F> in fields<T> {
                    if flag_matches_field(fname, N) {
                        if assign_bool_flag(tmp.F, false) {
                            matched_bool = true;
                        } else {
                            matched_nonbool = true;
                        }
                    }
                }
                if matched_nonbool {
                    return false, str("config: flag --", fname, " is not boolean");
                }
            }
            if !matched_bool {
                return false, str("config: unknown flag ", arg);
            }
        }
    }
    cfg = copy(tmp);
    return true, [];
}

// Atomically merges defaults < JSON < process ENV < CLI args.
fn merge_lattice<T>(cfg: T&, json_text: const u8[:], env_prefix: const u8[:],
                    cli_args: (const u8[:])[:]) -> bool, u8[>..] #requires is_struct<T> {
    var tmp = copy(cfg);
    let ok_j, err_j = apply_json(tmp, json_text);
    if !ok_j { return false, err_j; }
    let ok_e, err_e = apply_env(tmp, env_prefix);
    if !ok_e { return false, err_e; }
    let ok_a, err_a = apply_args(tmp, cli_args);
    if !ok_a { return false, err_a; }
    cfg = copy(tmp);
    return true, [];
}

// Deterministic lattice using explicit `env_kvs` slice (for tests/VOPR).
fn merge_lattice_kv<T>(cfg: T&, json_text: const u8[:], env_prefix: const u8[:],
                       env_kvs: (const u8[:])[:], cli_args: (const u8[:])[:]) -> bool, u8[>..] #requires is_struct<T> {
    var tmp = copy(cfg);
    let ok_j, err_j = apply_json(tmp, json_text);
    if !ok_j { return false, err_j; }
    let ok_e, err_e = apply_env_kv(tmp, env_prefix, env_kvs);
    if !ok_e { return false, err_e; }
    let ok_a, err_a = apply_args(tmp, cli_args);
    if !ok_a { return false, err_a; }
    cfg = copy(tmp);
    return true, [];
}

// Formats a `key=value` summary of every config field, automatically redacting
// fields or nested types carrying `@secret` / `#secret` / `@pii` / `#pii`.
fn format_summary<T>(cfg: const T&, out: u8[>..]&) #requires is_struct<T> {
    #for <N, F> in fields<T> {
        out.append(N);
        out.push('=');
        #if holds_note<F, "secret"> || holds_note<F, "pii"> {
            out.append("[REDACTED]");
        } else {
            format(out, cfg.F);
        }
        out.push('\n');
    }
}

pure fn short_ident(qname: const u8[:]) -> const u8[:] {
    var start: i64 = 0;
    var i: i64 = 0;
    while i + 1 < qname.len {
        if qname[i] == ':' && qname[i + 1] == ':' { start = i + 2; i += 2; continue; }
        i += 1;
    }
    return qname[start..];
}

fn append_flat_ident(out: u8[>..]&, qname: const u8[:]) {
    var i: i64 = 0;
    while i < qname.len {
        if i + 1 < qname.len && qname[i] == ':' && qname[i + 1] == ':' {
            out.push('_');
            i += 2;
        } else {
            out.push(qname[i]);
            i += 1;
        }
    }
}

// Stage-1.5 `#insert(whole_program, produce) #run config::emit_configs();` generator:
// scans all parsed structs tagged with `#config` across all imported files, deduplicates
// owners, qualifies colliding short names (`ns::Cfg` -> `load_ns_Cfg`), emits `//#line`
// source mappings back to each struct's declaring file/line, and emits both 3-arg (process ENV)
// and 4-arg (explicit `env_kvs`) `load_<Name>` overloads.
fn emit_configs() {
    let pool = decl_pool();
    let notes = decl_notes_by(pool, "config");
    let structs = decl_structs();

    // Collect unique `#config` struct owners + source locations across all imported files.
    var owners: (const u8[:])[>..] = [];
    var files:  (const u8[:])[>..] = [];
    var lines:  i64[>..]           = [];
    for n in notes {
        let owner = decl_str(pool, n.owner);
        var found_idx: i64 = -1;
        for si in 0..structs.len {
            if decl_str(pool, structs[si].name) == owner { found_idx = si; break; }
        }
        if found_idx < 0 { continue; }
        var dup = false;
        for prev in owners {
            if prev == owner { dup = true; break; }
        }
        if !dup {
            owners.push(owner);
            files.push(decl_str(pool, structs[found_idx].file));
            lines.push(structs[found_idx].line);
        }
    }

    var out: u8[>..] = [];
    for i in 0..owners.len {
        let owner = owners[i];
        let sname = short_ident(owner);
        var collides = false;
        for j in 0..owners.len {
            if i != j && short_ident(owners[j]) == sname { collides = true; break; }
        }
        var fn_suffix: u8[>..] = [];
        if collides {
            append_flat_ident(fn_suffix, owner);
        } else {
            fn_suffix.append(sname);
        }
        emit_line_dir(out, files[i], lines[i]);
        format(out, "fn load_", fn_suffix[..],
               "(json_text: const u8[:], env_prefix: const u8[:], cli_args: (const u8[:])[:]) -> ",
               owner, ", bool, u8[>..] {\n",
               "    var cfg = ", owner, " { .. };\n",
               "    let ok, err = config::merge_lattice(cfg, json_text, env_prefix, cli_args);\n",
               "    return cfg, ok, err;\n",
               "}\n");
        emit_line_dir(out, files[i], lines[i]);
        format(out, "fn load_", fn_suffix[..],
               "(json_text: const u8[:], env_prefix: const u8[:], env_kvs: (const u8[:])[:], cli_args: (const u8[:])[:]) -> ",
               owner, ", bool, u8[>..] {\n",
               "    var cfg = ", owner, " { .. };\n",
               "    let ok, err = config::merge_lattice_kv(cfg, json_text, env_prefix, env_kvs, cli_args);\n",
               "    return cfg, ok, err;\n",
               "}\n");
        emit_line_reset(out);
    }
    if out.len > 0 { emit(out); }
}

// Level-1 `app::wire` plugin descriptor for `#config` structs.
pure fn p() -> app::Plugin {
    return app::Plugin { name: "config", import_mod: "config", produce_call: "config::emit_configs()", .. };
}
