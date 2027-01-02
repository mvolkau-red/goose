// Struct-derived CLI argument parser via `const for <N, A, FTy> in fields<T>`.
// Supports `--name value`, `--name=value`, and `--flag` / `--no-flag` for bool fields.
// Stage 42B: Single-pass SWAR `'-' -> '_'` normalization + O(1) `match` byte-trie dispatch!
import std, swar, os;

namespace cli;

fn set_field(dst: bool&, val: const u8[:]) -> bool {
    if val == "true" || val == "1" || val.len == 0 { dst = true; return true; }
    if val == "false" || val == "0" { dst = false; return true; }
    return false;
}

fn set_field(dst: i64&, val: const u8[:]) -> bool {
    let v, ok = parse_int(val);
    if !ok { return false; }
    dst = v;
    return true;
}

fn set_field(dst: i32&, val: const u8[:]) -> bool {
    let v, ok = parse_int(val);
    if !ok || v < -2147483648 || v > 2147483647 { return false; }
    dst = v as! i32;
    return true;
}

fn set_field(dst: u64&, val: const u8[:]) -> bool {
    let v, ok = parse_uint(val);
    if !ok { return false; }
    dst = v;
    return true;
}

fn set_field(dst: u32&, val: const u8[:]) -> bool {
    let v, ok = parse_uint(val);
    if !ok || v > 4294967295 { return false; }
    dst = v as! u32;
    return true;
}

fn set_field(dst: f64&, val: const u8[:]) -> bool {
    let v, ok = parse_flt(val);
    if !ok || (v - v) != 0.0 { return false; }
    dst = v;
    return true;
}

fn set_field(dst: f32&, val: const u8[:]) -> bool {
    let v, ok = parse_f32(val);
    if !ok || (v - v) != 0.0 { return false; }
    dst = v;
    return true;
}

fn set_field(dst: u8[>..]&, val: const u8[:]) -> bool {
    dst.clear();
    dst.append(val);
    return true;
}

// SWAR 8-byte/iter `'-' -> '_'` normalizer (`dst.len >= src.len`).
fn norm_flag_swar(src: const u8[:], dst: u8[:]) {
    let dash8  = swar::broadcast8('-');
    let under8 = swar::broadcast8('_');
    var p: i64 = 0;
    while p + 8 <= src.len {
        let w = load_le64(src, p);
        store_le64(dst, p, swar::select8(swar::eq8(w, dash8), under8, w));
        p += 8;
    }
    while p < src.len {
        dst[p] = if src[p] == '-' { '_' } else { src[p] };
        p += 1;
    }
}

enum FlagRes { Miss, Matched, ConsumedNext }

fn dispatch_norm_flag<T>(cfg: T&, nkey: const u8[:], nraw: const u8[:], val: const u8[:],
                         has_eq: bool, has_next: bool, neg: bool, err: u8[>..]&) -> FlagRes {
    match nkey {
        const for <N, A, FTy> in fields<T> {
            N => {
                const if same<FTy, bool> {
                    if has_eq {
                        if !set_field(cfg.A, val) {
                            format(err, "invalid boolean for --", N, ": ", val);
                        }
                    } else {
                        let _ = set_field(cfg.A, if neg { "false" } else { "true" });
                    }
                    return FlagRes.Matched;
                } else {
                    if neg {
                        format(err, "--no-", N, " is only valid for boolean flags");
                        return FlagRes.Matched;
                    } else if has_eq {
                        if !set_field(cfg.A, val) {
                            format(err, "invalid value for --", N, ": ", val);
                        }
                        return FlagRes.Matched;
                    } else if !has_next {
                        format(err, "missing value for --", N);
                        return FlagRes.Matched;
                    } else {
                        if !set_field(cfg.A, val) {
                            format(err, "invalid value for --", N, ": ", val);
                        }
                        return FlagRes.ConsumedNext;
                    }
                }
            },
        },
        _ => {},
    };
    if neg {
        // Fall back to literal `no_*` struct field name when `--no-<k>` didn't match `<k>`.
        match nraw {
            const for <N, A, FTy> in fields<T> {
                N => {
                    const if same<FTy, bool> {
                        let _ = set_field(cfg.A, "true");
                        return FlagRes.Matched;
                    } else {
                        if !has_next {
                            format(err, "missing value for --", N);
                            return FlagRes.Matched;
                        } else {
                            if !set_field(cfg.A, val) {
                                format(err, "invalid value for --", N, ": ", val);
                            }
                            return FlagRes.ConsumedNext;
                        }
                    }
                },
            },
            _ => {},
        };
    }
    return FlagRes.Miss;
}

fn apply_flag<T>(cfg: T&, raw_key: const u8[:], val: const u8[:],
                 has_eq: bool, has_next: bool, neg: bool, err: u8[>..]&) -> FlagRes {
    // Normalize `raw_key` once with SWAR; when `neg == true`, `raw_key` is `"no-" + key` so `nkey = nraw[3..]`.
    if raw_key.len <= 64 {
        var sbuf: u8[64] = [0; 64];
        norm_flag_swar(raw_key, sbuf[..raw_key.len]);
        let nraw = sbuf[..raw_key.len];
        let nkey = if neg && raw_key.len >= 3 { nraw[3..] } else { nraw };
        return dispatch_norm_flag(cfg, nkey, nraw, val, has_eq, has_next, neg, err);
    }
    var hbuf: u8[>..] = [];
    hbuf.resize(raw_key.len, 0);
    norm_flag_swar(raw_key, hbuf[..]);
    let nraw = hbuf[..];
    let nkey = if neg && raw_key.len >= 3 { nraw[3..] } else { nraw };
    return dispatch_norm_flag(cfg, nkey, nraw, val, has_eq, has_next, neg, err);
}

// Stage 53A/53C (`CP-209` + `53C-CLI-HONEST-PERF`) + Stage 54A (`54A-CLI-RESCUE-AND-CALIB-WARMUP`):
// Shared common CLI flag parser & `CommonOpts` auto-dispatch (`-h`/`--help`, `--json`, `--format=text|json|agent`, `--self-test`).
enum CommonFlag { None, Help, FormatJson, FormatText, FormatAgent, SelfTest }

struct CommonOpts {
    help:      bool = false,
    self_test: bool = false,
    json:      bool = false,
    agent:     bool = false,
    text:      bool = false,
}

pure fn parse_common_flag(arg: const u8[:]) -> CommonFlag {
    if arg == "-h" || arg == "--help" { return CommonFlag.Help; }
    if arg == "--json" || arg == "--format=json" { return CommonFlag.FormatJson; }
    if arg == "--format=text" { return CommonFlag.FormatText; }
    if arg == "--format=agent" { return CommonFlag.FormatAgent; }
    if arg == "--self-test" || arg == "--selftest" { return CommonFlag.SelfTest; }
    return CommonFlag.None;
}

pure fn common_is_json(c: const CommonOpts&) -> bool {
    return c.json || c.agent;
}

fn apply_common_format(c: CommonOpts&, fmt: const u8[:]) -> bool {
    if fmt == "json" { c.json = true; c.agent = false; c.text = false; return true; }
    if fmt == "agent" { c.json = false; c.agent = true; c.text = false; return true; }
    if fmt == "text" { c.json = false; c.agent = false; c.text = true; return true; }
    return false;
}

fn apply_common_flag(c: CommonOpts&, arg: const u8[:]) -> bool {
    let cf = parse_common_flag(arg);
    if cf == CommonFlag.Help { c.help = true; return true; }
    if cf == CommonFlag.SelfTest { c.self_test = true; return true; }
    if cf == CommonFlag.FormatJson { return apply_common_format(c, "json"); }
    if cf == CommonFlag.FormatAgent { return apply_common_format(c, "agent"); }
    if cf == CommonFlag.FormatText { return apply_common_format(c, "text"); }
    return false;
}

root struct PosArgs {
    ends: i64[>..] = [],
    buf:  u8[>..]  = [],
}

pure fn pos_len(p: const PosArgs&) -> i64 {
    return p.ends.len;
}

pure fn pos_at(p: const PosArgs&, i: i64) -> const u8[:] {
    if i < 0 || i >= p.ends.len { return p.buf[0..0]; }
    let lo = if i == 0 { 0 } else { p.ends[i - 1] };
    let hi = p.ends[i];
    if lo < 0 || hi < lo || hi > p.buf.len { return p.buf[0..0]; }
    return p.buf[lo..hi];
}

fn pos_clear(p: PosArgs&) {
    p.ends.clear();
    p.buf.clear();
}

fn pos_push(p: PosArgs&, s: const u8[:]) {
    p.buf.append(s);
    p.ends.push(p.buf.len);
}

fn apply_common_long(c: CommonOpts&, a: const u8[:], has_next: bool, next_v: const u8[:], err: u8[>..]&) -> FlagRes {
    if apply_common_flag(c, a) { return FlagRes.Matched; }
    if a == "--format" {
        if !has_next { format(err, "missing value for --format"); return FlagRes.Matched; }
        if !apply_common_format(c, next_v) { format(err, "invalid value for --format: ", next_v); }
        return FlagRes.ConsumedNext;
    }
    if starts_with(a, "--format=") {
        if !apply_common_format(c, a[9..]) { format(err, "invalid value for --format: ", a[9..]); }
        return FlagRes.Matched;
    }
    if a == "--no-format" {
        format(err, "--no-format is only valid for boolean flags");
        return FlagRes.Matched;
    }
    var key: const u8[:] = a[0..0];
    var val: const u8[:] = a[0..0];
    var has_eq = false;
    var neg = false;
    match a {
        "--${k}=${v}" => { key = k; val = v; has_eq = true; },
        "--no-${k}" => { key = k; neg = true; },
        "--${k}" => { key = k; },
        _ => { return FlagRes.Miss; },
    };
    if key.len == 0 { return FlagRes.Miss; }
    let is_help = key == "help";
    let is_json = key == "json";
    let is_self_test = key == "self-test" || key == "self_test" || key == "selftest";
    if !is_help && !is_json && !is_self_test { return FlagRes.Miss; }
    var bval = !neg;
    if has_eq && !set_field(bval, val) {
        format(err, "invalid boolean for --", key, ": ", val);
        return FlagRes.Matched;
    }
    if is_help { c.help = bval; return FlagRes.Matched; }
    if is_json {
        if bval { let _ = apply_common_format(c, "json"); } else { c.json = false; }
        return FlagRes.Matched;
    }
    c.self_test = bval;
    return FlagRes.Matched;
}

fn parse_into_core<T>(cfg: T&, args: (const u8[:])[:], capture_pos: bool, pos_out: PosArgs&,
                      use_common: bool, common: CommonOpts&) -> u8[>..] {
    var err: u8[>..] = [];
    if capture_pos { pos_clear(pos_out); }
    var after_ddash = false;
    var i: i64 = 0;
    while i < args.len {
        let a = args[i];
        if after_ddash {
            if capture_pos { pos_push(pos_out, a); }
            i += 1;
            continue;
        }
        if a == "--" {
            if !capture_pos { break; }
            after_ddash = true;
            i += 1;
            continue;
        }
        // Single `-` (stdin convention) or non-dash token is a positional argument.
        if a.len < 2 || a[0] != '-' {
            if capture_pos { pos_push(pos_out, a); }
            i += 1;
            continue;
        }
        // Single-dash flag (e.g. `-h`): check `CommonOpts` if enabled; otherwise fail closed.
        if a[1] != '-' {
            if use_common && apply_common_flag(common, a) {
                i += 1;
                continue;
            }
            format(err, "unknown flag: ", a);
            return err;
        }
        // Long flag (`--...`): Stage 32D zero-alloc `StrPat` dispatch against `T` fields first.
        var res = FlagRes.Miss;
        let has_next = i + 1 < args.len;
        let next_v = if has_next { args[i + 1] } else { a[0..0] };
        match a {
            "--${k}=${v}" => {
                if k.len > 0 {
                    res = apply_flag(cfg, k, v, true, false, false, err);
                }
            },
            "--no-${k}" => {
                res = apply_flag(cfg, a[2..], next_v, false, has_next, true, err);
            },
            "--${k}" => {
                if k.len > 0 {
                    res = apply_flag(cfg, k, next_v, false, has_next, false, err);
                }
            },
            _ => {},
        };
        if res == FlagRes.Miss && use_common {
            res = apply_common_long(common, a, has_next, next_v, err);
        }
        if res == FlagRes.ConsumedNext {
            i += 1;
        } else if res == FlagRes.Miss {
            format(err, "unknown flag: ", a);
            return err;
        }
        if err.len > 0 { return err; }
        i += 1;
    }
    return err;
}

fn parse_into<T>(cfg: T&, args: (const u8[:])[:]) -> u8[>..] {
    var dummy_pos = PosArgs {};
    var dummy_common = CommonOpts {};
    return parse_into_core(cfg, args, false, dummy_pos, false, dummy_common);
}

fn parse_into_pos<T>(cfg: T&, args: (const u8[:])[:], pos_out: PosArgs&) -> u8[>..] {
    var dummy_common = CommonOpts {};
    return parse_into_core(cfg, args, true, pos_out, false, dummy_common);
}

fn parse_into_pos<T>(cfg: T&, args: (const u8[:])[:], pos_out: PosArgs&, common: CommonOpts&) -> u8[>..] {
    return parse_into_core(cfg, args, true, pos_out, true, common);
}

fn parse<T>(args: (const u8[:])[:]) -> T, u8[>..] {
    var cfg = T { .. };
    let err = parse_into(cfg, args);
    return cfg, err;
}

fn parse_pos<T>(args: (const u8[:])[:], pos_out: PosArgs&, common: CommonOpts&) -> T, u8[>..] {
    var cfg = T { .. };
    let err = parse_into_pos(cfg, args, pos_out, common);
    return cfg, err;
}

fn append_kebab_name(out: u8[>..]&, name: const u8[:]) {
    for c in name {
        out.push(if c == '_' { '-' } else { c });
    }
}

fn usage<T>(prog: const u8[:], pos_hint: const u8[:] = "", with_common: bool = false) -> u8[>..] {
    var out: u8[>..] = [];
    let def = T { .. };
    format(out, "Usage: ", prog, " [options]");
    if pos_hint.len > 0 { format(out, " ", pos_hint); }
    out.append("\nOptions:\n");
    const for <N, A, FTy> in fields<T> {
        out.append("  --");
        append_kebab_name(out, N);
        const if same<FTy, bool> {
            out.append(" / --no-");
            append_kebab_name(out, N);
            format(out, " (default: ", if def.A { "true" } else { "false" }, ")\n");
        } else const if same<FTy, i64> {
            format(out, " <i64> (default: ", def.A, ")\n");
        } else const if same<FTy, i32> {
            format(out, " <i32> (default: ", def.A, ")\n");
        } else const if same<FTy, u64> {
            format(out, " <u64> (default: ", def.A, ")\n");
        } else const if same<FTy, u32> {
            format(out, " <u32> (default: ", def.A, ")\n");
        } else const if same<FTy, f64> {
            format(out, " <f64> (default: ", def.A, ")\n");
        } else const if same<FTy, f32> {
            format(out, " <f32> (default: ", def.A, ")\n");
        } else const if same<FTy, u8[>..]> {
            format(out, " <str> (default: \"", def.A[..], "\")\n");
        } else {
            out.append("\n");
        }
    }
    if with_common {
        out.append("Common options:\n");
        out.append("  -h, --help\n");
        out.append("  --format <text|json|agent>, --json\n");
        out.append("  --self-test\n");
    }
    return out;
}

// Canonical 12-codepoint UTF-8 Trojan-Source / Unicode Bidi_Control scanner
// (U+061C, U+200E..200F, U+202A..202E, U+2066..2069). Returns `(byte_offset, codepoint)` or `(-1, 0)`.
pure fn scan_bidi_control(buf: const u8[:]) -> i64, u32 {
    var i: i64 = 0;
    while i < buf.len {
        let b0 = buf[i];
        if b0 == 0xD8 && i + 1 < buf.len && buf[i + 1] == 0x9C {
            return i, 0x061C;
        }
        if b0 == 0xE2 && i + 2 < buf.len {
            let b1 = buf[i + 1];
            let b2 = buf[i + 2];
            if b1 == 0x80 {
                if b2 == 0x8E || b2 == 0x8F { return i, 0x2000 + (b2 as u32 - 0x80); }
                if b2 >= 0xAA && b2 <= 0xAE { return i, 0x2020 + (b2 as u32 - 0xA0); }
            } else if b1 == 0x81 && b2 >= 0xA6 && b2 <= 0xA9 {
                return i, 0x2060 + (b2 as u32 - 0xA0);
            }
        }
        i += 1;
    }
    return -1, 0;
}

// Escapes terminal control sequences (C0 except \t/\n, DEL, UTF-8 C1, and Unicode Bidi_Control) for TTY safety.
fn append_tty_escaped(out: u8[>..]&, s: const u8[:]) {
    let hex = "0123456789abcdef";
    var i: i64 = 0;
    while i < s.len {
        let c = s[i];
        if (c < 0x20 && c != '\t' && c != '\n') || c == 0x7F {
            out.append("\\x");
            out.push(hex[(c >> 4) as i64]);
            out.push(hex[(c & 15) as i64]);
            i += 1;
            continue;
        }
        if c == 0xC2 && i + 1 < s.len && s[i + 1] >= 0x80 && s[i + 1] <= 0x9F {
            let cp = s[i + 1];
            out.append("\\u00");
            out.push(hex[(cp >> 4) as i64]);
            out.push(hex[(cp & 15) as i64]);
            i += 2;
            continue;
        }
        if c == 0xD8 && i + 1 < s.len && s[i + 1] == 0x9C {
            out.append("\\u061c");
            i += 2;
            continue;
        }
        if c == 0xE2 && i + 2 < s.len {
            let b1 = s[i + 1];
            let b2 = s[i + 2];
            var bidi_cp: u32 = 0;
            if b1 == 0x80 && (b2 == 0x8E || b2 == 0x8F) { bidi_cp = 0x2000 + (b2 as u32 - 0x80); }
            else if b1 == 0x80 && b2 >= 0xAA && b2 <= 0xAE { bidi_cp = 0x2020 + (b2 as u32 - 0xA0); }
            else if b1 == 0x81 && b2 >= 0xA6 && b2 <= 0xA9 { bidi_cp = 0x2060 + (b2 as u32 - 0xA0); }
            if bidi_cp != 0 {
                out.append("\\u");
                out.push(hex[((bidi_cp >> 12) & 15) as i64]);
                out.push(hex[((bidi_cp >> 8) & 15) as i64]);
                out.push(hex[((bidi_cp >> 4) & 15) as i64]);
                out.push(hex[(bidi_cp & 15) as i64]);
                i += 3;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
}

// Streaming CLI output buffer with 4 KiB first-flush -> 64 KiB steady-state ramp,
// EPIPE / broken-pipe early stop (exit 141), record/byte caps, and optional TTY control escaping.
struct OutStream {
    first_flush:   i64     = 4096,
    steady_flush:  i64     = 65536,
    flushed_once:  bool    = false,
    broken_pipe:   bool    = false,
    truncated:     bool    = false,
    is_tty_out:    bool    = false,
    max_records:   i64     = -1,
    max_bytes:     i64     = -1,
    records:       i64     = 0,
    bytes_written: i64     = 0,
    buf:           u8[>..] = [],
}

fn out_init(s: OutStream&, max_rec: i64 = -1, max_b: i64 = -1) {
    s.flushed_once = false;
    s.broken_pipe = false;
    s.truncated = false;
    s.is_tty_out = is_tty(1);
    s.max_records = max_rec;
    s.max_bytes = max_b;
    s.records = 0;
    s.bytes_written = 0;
    s.buf.clear();
}

fn out_flush(s: OutStream&) -> bool {
    if s.broken_pipe { s.buf.clear(); return false; }
    if s.buf.len == 0 { return true; }
    let w = try_write_stdout(s.buf[..]);
    let fl = try_flush_stdout();
    if w == -2 || fl < 0 {
        s.broken_pipe = true;
        s.buf.clear();
        return false;
    }
    s.buf.clear();
    s.flushed_once = true;
    return w >= 0 && fl > 0;
}

fn out_write_record(s: OutStream&, rec: const u8[:], escape_tty: bool = false) -> bool {
    if s.broken_pipe || s.truncated { return false; }
    if s.max_records >= 0 && s.records >= s.max_records {
        s.truncated = true;
        return false;
    }
    let before = s.buf.len;
    if escape_tty && s.is_tty_out {
        append_tty_escaped(s.buf, rec);
    } else {
        s.buf.append(rec);
    }
    let added = s.buf.len - before;
    if s.max_bytes >= 0 && s.bytes_written + added > s.max_bytes {
        s.buf.resize(before, 0);
        s.truncated = true;
        return false;
    }
    s.records += 1;
    s.bytes_written += added;
    let thresh = if !s.flushed_once { s.first_flush } else { s.steady_flush };
    if s.buf.len >= thresh { return out_flush(s); }
    return true;
}

fn out_finish(s: OutStream&) {
    let _ = out_flush(s);
    if s.broken_pipe { exit(141); }
}
