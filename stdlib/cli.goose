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

fn parse_into<T>(cfg: T&, args: (const u8[:])[:]) -> u8[>..] {
    var err: u8[>..] = [];
    var key: u8[>..] = [];
    var val: u8[>..] = [];
    var i:   i64     = 0;
    while i < args.len {
        let a = args[i];
        if a.len >= 3 && a[0] == '-' && a[1] == '-' {
            let body = a[2..a.len];
            let eq = find_byte(body, '=');
            let raw_key = if eq >= 0 { body[0..eq] } else { body };
            let has_eq = eq >= 0;
            var neg = false;
            key.clear();
            if !has_eq && raw_key.len > 3 && raw_key[..3] == "no-" {
                neg = true;
                key.append(raw_key[3..raw_key.len]);
            } else {
                key.append(raw_key);
            }
            let has_next = !has_eq && i + 1 < args.len;
            val.clear();
            if has_eq {
                val.append(body[eq + 1..body.len]);
            } else if has_next {
                val.append(args[i + 1]);
            }
            var matched = false;
            var consumed_next = false;
            const for <N, A> in fields<T> {
                if !matched && flag_name_eq(key, N) {
                    matched = true;
                    if is_bool_field(cfg.A) {
                        if has_eq {
                            if !set_field(cfg.A, val) {
                                format(err, "invalid boolean for --", N, ": ", val);
                            }
                        } else {
                            let _ = set_field(cfg.A, if neg { "false" } else { "true" });
                        }
                    } else if neg {
                        format(err, "--no-", N, " is only valid for boolean flags");
                    } else if has_eq {
                        if !set_field(cfg.A, val) {
                            format(err, "invalid value for --", N, ": ", val);
                        }
                    } else if !has_next {
                        format(err, "missing value for --", N);
                    } else {
                        consumed_next = true;
                        if !set_field(cfg.A, val) {
                            format(err, "invalid value for --", N, ": ", val);
                        }
                    }
                }
            }
            if consumed_next { i += 1; }
            if !matched {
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
