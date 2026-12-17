// Stage 37A-2: Secret-Safe Structured JSONL Logger & W3C `traceparent` Codec.
// - Rejects any struct field transitively holding `#secret` at compile time (`!holds_note<T, "secret">`).
// - Reuses `stdlib/time.goose` (`time::format_time`) and `stdlib/json.goose` (`json::encode_val`).
// - Zero hidden process-global locks: callers pass a buffer or stream directly to `os::write_stderr`.
import std;
import os;
import time;
import json;

namespace log;

enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

pure fn level_rank(l: Level) -> i64 = match l {
    .Debug => 0,
    .Info  => 1,
    .Warn  => 2,
    .Error => 3,
};

pure fn level_name(l: Level) -> const u8[:] = match l {
    .Debug => "debug",
    .Info  => "info",
    .Warn  => "warn",
    .Error => "error",
};

// W3C Trace Context (`traceparent: 00-<32hex>-<16hex>-<2hex>`).
struct TraceCtx {
    trace_hi: u64 = 0,
    trace_lo: u64 = 0,
    span_id:  u64 = 0,
    flags:    u8  = 1,
}

pure fn trace_valid(c: TraceCtx) -> bool {
    return (c.trace_hi != 0 || c.trace_lo != 0) && c.span_id != 0;
}

fn append_hex_u64(out: u8[>..]&, v: u64) {
    let hex = "0123456789abcdef";
    var buf: u8[16] = [0; 16];
    var i: i64 = 15;
    var x = v;
    while i >= 0 {
        buf[i] = hex[(x & 15) as i64];
        x >>= 4;
        i -= 1;
    }
    out.append(buf);
}

pure fn hex_nibble(c: u8) -> i64 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return c - 'a' + 10; }
    return -1;
}

pure fn parse_hex_u64(s: const u8[:]) -> u64, bool {
    if s.len != 16 { return 0, false; }
    var acc: u64 = 0;
    for b in s {
        let d = hex_nibble(b);
        if d < 0 { return 0, false; }
        acc = (acc << 4) | (d as! u64);
    }
    return acc, true;
}

// Appends W3C `traceparent` header value (55 bytes: `00-<32hex>-<16hex>-<2hex>`).
fn format_traceparent(out: u8[>..]&, c: TraceCtx) -> bool {
    if !trace_valid(c) { return false; }
    let hex = "0123456789abcdef";
    out.append("00-");
    append_hex_u64(out, c.trace_hi);
    append_hex_u64(out, c.trace_lo);
    out.push('-');
    append_hex_u64(out, c.span_id);
    out.push('-');
    out.push(hex[((c.flags >> 4) & 15) as i64]);
    out.push(hex[(c.flags & 15) as i64]);
    return true;
}

// Parses W3C `traceparent` (`00-<32hex>-<16hex>-<2hex>`), rejecting version `ff`,
// uppercase hex, wrong length, and all-zero trace/span IDs per W3C Trace Context Level 1.
pure fn parse_traceparent(s: const u8[:]) -> TraceCtx, bool {
    if s.len != 55 || s[2] != '-' || s[35] != '-' || s[52] != '-' {
        return TraceCtx {}, false;
    }
    let v0 = hex_nibble(s[0]);
    let v1 = hex_nibble(s[1]);
    if v0 < 0 || v1 < 0 || (v0 == 15 && v1 == 15) { return TraceCtx {}, false; }
    let hi, ok_hi = parse_hex_u64(s[3..19]);
    let lo, ok_lo = parse_hex_u64(s[19..35]);
    let sp, ok_sp = parse_hex_u64(s[36..52]);
    let f0 = hex_nibble(s[53]);
    let f1 = hex_nibble(s[54]);
    if !ok_hi || !ok_lo || !ok_sp || f0 < 0 || f1 < 0 { return TraceCtx {}, false; }
    let ctx = TraceCtx {
        trace_hi: hi,
        trace_lo: lo,
        span_id:  sp,
        flags:    ((f0 << 4) | f1) as! u8,
    };
    if !trace_valid(ctx) { return TraceCtx {}, false; }
    return ctx, true;
}

struct Logger {
    min_level: Level    = Level.Info,
    trace:     TraceCtx = TraceCtx {},
}

fn logger_init(min_level: Level = Level.Info, trace: TraceCtx = TraceCtx {}) -> Logger {
    return Logger { min_level: min_level, trace: trace };
}

fn write_header(out: u8[>..]&, lvl: Level, wall: time::WallSec, msg: const u8[:], ctx: TraceCtx) {
    out.append("{\"ts\":\"");
    if wall.sec >= -62167219200 && wall.sec <= 253402300799 {
        time::format_time(out, wall.sec);
    } else {
        format(out, wall.sec);
    }
    out.append("\",\"level\":\"");
    out.append(level_name(lvl));
    out.append("\",\"msg\":");
    json::format_string(out, msg);
    if trace_valid(ctx) {
        out.append(",\"trace_id\":\"");
        append_hex_u64(out, ctx.trace_hi);
        append_hex_u64(out, ctx.trace_lo);
        out.append("\",\"span_id\":\"");
        append_hex_u64(out, ctx.span_id);
        out.push('"');
    }
}

// Emits one RFC 8259 JSONL record with typed structured fields nested under `"fields"`
// (preventing field-name collisions with reserved header keys) and compile-time `#secret` guard.
fn emit<T>(out: u8[>..]&, lg: const Logger&, lvl: Level, wall: time::WallSec,
           msg: const u8[:], fields_v: const T&)
    #requires is_struct<T> && !holds_note<T, "secret">, "log::emit refuses structs transitively holding #secret"
{
    if level_rank(lvl) < level_rank(lg.min_level) { return; }
    write_header(out, lvl, wall, msg, lg.trace);
    out.append(",\"fields\":");
    json::encode(out, fields_v);
    out.append("}\n");
}

// Field-less JSONL log line.
fn emit_msg(out: u8[>..]&, lg: const Logger&, lvl: Level, wall: time::WallSec, msg: const u8[:]) {
    if level_rank(lvl) < level_rank(lg.min_level) { return; }
    write_header(out, lvl, wall, msg, lg.trace);
    out.append("}\n");
}

fn debug<T>(out: u8[>..]&, lg: const Logger&, wall: time::WallSec, msg: const u8[:], fields_v: const T&)
    #requires is_struct<T> && !holds_note<T, "secret">, "log::debug refuses structs transitively holding #secret"
{
    emit(out, lg, Level.Debug, wall, msg, fields_v);
}

fn info<T>(out: u8[>..]&, lg: const Logger&, wall: time::WallSec, msg: const u8[:], fields_v: const T&)
    #requires is_struct<T> && !holds_note<T, "secret">, "log::info refuses structs transitively holding #secret"
{
    emit(out, lg, Level.Info, wall, msg, fields_v);
}

// `ZLogger`-style lazy level-gated logging (`0 ns / 0 B` when level is disabled!):
// Trailing block `F(msg_out)` runs ONLY when `lvl >= lg.min_level` inside a `#cold` slow path!
#cold
fn emit_fmt_slow<F, T>(out: u8[>..]&, lg: const Logger&, lvl: Level, wall: time::WallSec,
                       fields_v: const T&, loc: SrcLoc = SrcLoc {})
    #requires is_struct<T> && !holds_note<T, "secret">, "log::emit_fmt refuses structs transitively holding #secret"
{
    var msg_buf: u8[>..] = [];
    F(msg_buf);
    write_header(out, lvl, wall, msg_buf[..], lg.trace);
    if loc.file.len > 0 {
        out.append(",\"src\":{\"file\":");
        json::format_string(out, loc.file);
        format(out, ",\"line\":", loc.line, ",\"func\":");
        json::format_string(out, loc.func);
        out.append("}");
    }
    out.append(",\"fields\":");
    json::encode(out, fields_v);
    out.append("}\n");
}

inline fn debug_fmt<F, T>(out: u8[>..]&, lg: const Logger&, wall: time::WallSec, fields_v: const T&,
                          loc: SrcLoc = SrcLoc {})
    #requires is_struct<T> && !holds_note<T, "secret">, "log::debug_fmt refuses structs transitively holding #secret"
{
    if level_rank(Level.Debug) < level_rank(lg.min_level) { return; }
    emit_fmt_slow(out, lg, Level.Debug, wall, fields_v, loc) { mb => F(mb); };
}

inline fn info_fmt<F, T>(out: u8[>..]&, lg: const Logger&, wall: time::WallSec, fields_v: const T&,
                         loc: SrcLoc = SrcLoc {})
    #requires is_struct<T> && !holds_note<T, "secret">, "log::info_fmt refuses structs transitively holding #secret"
{
    if level_rank(Level.Info) < level_rank(lg.min_level) { return; }
    emit_fmt_slow(out, lg, Level.Info, wall, fields_v, loc) { mb => F(mb); };
}

fn warn<T>(out: u8[>..]&, lg: const Logger&, wall: time::WallSec, msg: const u8[:], fields_v: const T&)
    #requires is_struct<T> && !holds_note<T, "secret">, "log::warn refuses structs transitively holding #secret"
{
    emit(out, lg, Level.Warn, wall, msg, fields_v);
}

fn error<T>(out: u8[>..]&, lg: const Logger&, wall: time::WallSec, msg: const u8[:], fields_v: const T&)
    #requires is_struct<T> && !holds_note<T, "secret">, "log::error refuses structs transitively holding #secret"
{
    emit(out, lg, Level.Error, wall, msg, fields_v);
}

// Convenience stderr sink using wall clock.
fn info_stderr<T>(lg: const Logger&, msg: const u8[:], fields_v: const T&)
    #requires is_struct<T> && !holds_note<T, "secret">, "log::info_stderr refuses structs transitively holding #secret"
{
    if level_rank(Level.Info) < level_rank(lg.min_level) { return; }
    var buf: u8[>..] = [];
    let sc = time::system_clock();
    emit(buf, lg, Level.Info, time::clock_wall(sc), msg, fields_v);
    write_stderr(buf[..]);
}

// ---- Backward-compatible Phase 22 plain stderr logger ----
const LEVEL_DEBUG: i64 = 0;
const LEVEL_INFO:  i64 = 1;
const LEVEL_WARN:  i64 = 2;
const LEVEL_ERROR: i64 = 3;

var min_level: i64 = LEVEL_INFO;
fn set_level(lvl: i64) { min_level = lvl; }

pure fn level_name(lvl: i64) -> const u8[:] = match lvl {
    0 => "DEBUG",
    1 => "INFO",
    2 => "WARN",
    _ => "ERROR",
};

fn emit(lvl: i64, msg: const u8[:], file: const u8[:] = "", line: i64 = 0) {
    if lvl < min_level { return; }
    var ts: u8[>..] = [];
    time::format_iso8601(ts, time_ns(), true);
    if file.len > 0 && line > 0 {
        eprint(ts, " [", level_name(lvl), "] ", file, ":", line, " ", msg);
    } else {
        eprint(ts, " [", level_name(lvl), "] ", msg);
    }
}

fn debug(msg: const u8[:], file: const u8[:] = "", line: i64 = 0) { emit(LEVEL_DEBUG, msg, file, line); }
fn info(msg: const u8[:], file: const u8[:] = "", line: i64 = 0) { emit(LEVEL_INFO, msg, file, line); }
fn warn(msg: const u8[:], file: const u8[:] = "", line: i64 = 0) { emit(LEVEL_WARN, msg, file, line); }
fn error(msg: const u8[:], file: const u8[:] = "", line: i64 = 0) { emit(LEVEL_ERROR, msg, file, line); }
