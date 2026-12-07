// Struct-derived CLI argument parser via `const for <N, A> in fields<T>`.
// Supports `--name value`, `--name=value`, and `--flag` / `--no-flag` for bool fields.
namespace cli;

pure fn slice_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in 0..a.len {
        if a[i] != b[i] { return false; }
    }
    return true;
}

pure fn parse_i64(s: const u8[:]) -> i64, bool {
    if s.len == 0 { return 0, false; }
    var i: i64 = 0;
    var neg = false;
    if s[0] == 45 { neg = true; i = 1; }
    if i >= s.len { return 0, false; }
    var v: i64 = 0;
    while i < s.len {
        let c = s[i];
        if c < 48 || c > 57 { return 0, false; }
        v = v * 10 + (c - 48);
        i += 1;
    }
    return if neg { -v } else { v }, true;
}

fn set_field(dst: bool&, val: const u8[:]) -> bool {
    if slice_eq(val, "true") || slice_eq(val, "1") || val.len == 0 { dst = true; return true; }
    if slice_eq(val, "false") || slice_eq(val, "0") { dst = false; return true; }
    return false;
}

fn set_field(dst: i64&, val: const u8[:]) -> bool {
    let v, ok = parse_i64(val);
    if !ok { return false; }
    dst = v;
    return true;
}

fn set_field(dst: i32&, val: const u8[:]) -> bool {
    let v, ok = parse_i64(val);
    if !ok { return false; }
    dst = v as i32;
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
        let a = if arg[i] == 45 { 95 as u8 } else { arg[i] }; // '-' matches '_'
        if a != field[i] { return false; }
    }
    return true;
}

fn parse_into<T>(cfg: T&, args: (const u8[:])[:]) -> u8[>..] {
    var err: u8[>..] = [];
    var i: i64 = 0;
    while i < args.len {
        let a = args[i];
        if a.len >= 3 && a[0] == 45 && a[1] == 45 {
            var body = a[2..a.len];
            var eq: i64 = -1;
            for k in 0..body.len {
                if body[k] == 61 { eq = k; break; }
            }
            var key = if eq >= 0 { body[0..eq] } else { body };
            var has_eq = eq >= 0;
            var val: const u8[:] = if has_eq { body[eq + 1..body.len] } else { "" };
            var neg = false;
            if !has_eq && key.len > 3 && key[0] == 110 && key[1] == 111 && key[2] == 45 {
                neg = true;
                key = key[3..key.len];
            }
            var key_buf: u8[>..] = [];
            key_buf.append(key);
            var val_buf: u8[>..] = [];
            val_buf.append(val);
            var next_buf: u8[>..] = [];
            let has_next = !has_eq && i + 1 < args.len;
            if has_next { next_buf.append(args[i + 1]); }
            var matched = false;
            var consumed_next = false;
            const for <N, A> in fields<T> {
                if !matched && flag_name_eq(key_buf, N) {
                    matched = true;
                    if is_bool_field(cfg.A) {
                        if has_eq {
                            if !set_field(cfg.A, val_buf) {
                                format(err, "invalid boolean for --", N, ": ", val_buf);
                            }
                        } else {
                            let _ = set_field(cfg.A, if neg { "false" } else { "true" });
                        }
                    } else if neg {
                        format(err, "--no-", N, " is only valid for boolean flags");
                    } else if has_eq {
                        if !set_field(cfg.A, val_buf) {
                            format(err, "invalid value for --", N, ": ", val_buf);
                        }
                    } else if !has_next {
                        format(err, "missing value for --", N);
                    } else {
                        consumed_next = true;
                        if !set_field(cfg.A, next_buf) {
                            format(err, "invalid value for --", N, ": ", next_buf);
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
