// Struct-derived CLI argument parser via `const for <N, A, FTy> in fields<T>`.
// Supports `--name value`, `--name=value`, and `--flag` / `--no-flag` for bool fields.
// Stage 42B: Single-pass SWAR `'-' -> '_'` normalization + O(1) `match` byte-trie dispatch!
import std, swar;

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
    if !ok { return false; }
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

fn parse_into<T>(cfg: T&, args: (const u8[:])[:]) -> u8[>..] {
    var err: u8[>..] = [];
    var i:   i64     = 0;
    while i < args.len {
        let a = args[i];
        if a == "--" { break; }
        // Stage 32D zero-alloc `StrPat` flag dispatch (no scratch `u8[>..]` copies!).
        var res = FlagRes.Miss;
        var is_flag = false;
        match a {
            "--${k}=${v}" => {
                is_flag = true;
                if k.len > 0 {
                    res = apply_flag(cfg, k, v, true, false, false, err);
                }
            },
            "--no-${k}" => {
                is_flag = true;
                let has_next = i + 1 < args.len;
                let next_v = if has_next { args[i + 1] } else { a[0..0] };
                res = apply_flag(cfg, a[2..], next_v, false, has_next, true, err);
            },
            "--${k}" => {
                if k.len > 0 {
                    is_flag = true;
                    let has_next = i + 1 < args.len;
                    let next_v = if has_next { args[i + 1] } else { a[0..0] };
                    res = apply_flag(cfg, k, next_v, false, has_next, false, err);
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

// Stage 53A (`CP-209`): Shared common CLI flag parser (`-h`/`--help`, `--json`/`--format=json`, `--format=text`).
enum CommonFlag { None, Help, FormatJson, FormatText }

pure fn parse_common_flag(arg: const u8[:]) -> CommonFlag {
    if arg == "-h" || arg == "--help" { return CommonFlag.Help; }
    if arg == "--json" || arg == "--format=json" { return CommonFlag.FormatJson; }
    if arg == "--format=text" { return CommonFlag.FormatText; }
    return CommonFlag.None;
}
