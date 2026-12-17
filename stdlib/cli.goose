// Struct-derived CLI argument parser via `const for <N, A> in fields<T>`.
// Supports `--name value`, `--name=value`, and `--flag` / `--no-flag` for bool fields.
import std;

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

fn set_field(dst: u8[>..]&, val: const u8[:]) -> bool {
    dst.clear();
    dst.append(val);
    return true;
}

pure fn is_bool_field(dst: const bool&) -> bool { return true; }
pure fn is_bool_field<T>(dst: const T&) -> bool { return false; }

pure fn flag_name_eq(arg: const u8[:], field: const u8[:]) -> bool {
    if arg.len != field.len { return false; }
    for i in 0..arg.len {
        let a = if arg[i] == '-' { '_' as u8 } else { arg[i] }; // '-' matches '_'
        if a != field[i] { return false; }
    }
    return true;
}

enum FlagRes { Miss, Matched, ConsumedNext }

fn apply_flag<T>(cfg: T&, key: const u8[:], raw_key: const u8[:], val: const u8[:],
                 has_eq: bool, has_next: bool, neg: bool, err: u8[>..]&) -> FlagRes {
    const for <N, A> in fields<T> {
        if flag_name_eq(key, N) {
            if is_bool_field(cfg.A) {
                if has_eq {
                    if !set_field(cfg.A, val) {
                        format(err, "invalid boolean for --", N, ": ", val);
                    }
                } else {
                    let _ = set_field(cfg.A, if neg { "false" } else { "true" });
                }
                return FlagRes.Matched;
            } else if neg {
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
    }
    if neg {
        // Fall back to literal `no_*` struct field name when `--no-<k>` didn't match `<k>`.
        const for <N, A> in fields<T> {
            if flag_name_eq(raw_key, N) {
                if is_bool_field(cfg.A) {
                    let _ = set_field(cfg.A, "true");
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
        }
    }
    return FlagRes.Miss;
}

fn parse_into<T>(cfg: T&, args: (const u8[:])[:]) -> u8[>..] {
    var err: u8[>..] = [];
    var i:   i64     = 0;
    while i < args.len {
        let a = args[i];
        // Stage 32D zero-alloc `StrPat` flag dispatch (no scratch `u8[>..]` copies!).
        var res = FlagRes.Miss;
        var is_flag = false;
        match a {
            "--${k}=${v}" => {
                is_flag = true;
                if k.len > 0 {
                    res = apply_flag(cfg, k, k, v, true, false, false, err);
                }
            },
            "--no-${k}" => {
                is_flag = true;
                let has_next = i + 1 < args.len;
                let next_v = if has_next { args[i + 1] } else { a[0..0] };
                res = apply_flag(cfg, k, a[2..], next_v, false, has_next, true, err);
            },
            "--${k}" => {
                if k.len > 0 {
                    is_flag = true;
                    let has_next = i + 1 < args.len;
                    let next_v = if has_next { args[i + 1] } else { a[0..0] };
                    res = apply_flag(cfg, k, k, next_v, false, has_next, false, err);
                }
            },
            _ => {},
        };
        if is_flag {
            if res == FlagRes.ConsumedNext { i += 1; }
            if res == FlagRes.Miss {
                format(err, "unknown flag: ", a);
                return err;
            }
            if err.len > 0 { return err; }
        }
        i += 1;
    }
    return err;
}

fn parse<T>(args: (const u8[:])[:]) -> T, u8[>..] {
    var cfg = default<T>();
    let err = parse_into(cfg, args);
    return cfg, err;
}

fn usage<T>(prog: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    format(out, "Usage: ", prog, " [options]\nOptions:\n");
    const for <N, A> in fields<T> {
        format(out, "  --", N, "\n");
    }
    return out;
}
