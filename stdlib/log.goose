// Stage 37A-2: Secret-Safe Structured JSONL Logger & W3C `traceparent` Codec.
// - Rejects any struct field transitively holding `#secret` at compile time (`!holds_note<T, "secret">`).
// - Reuses `stdlib/time.goose` (`time::format_time`) and `stdlib/json.goose` (`json::encode_val`).
// - Zero hidden process-global locks: callers pass a buffer or stream directly to `os::write_stderr`.
import std;
import os;
import time;
import json;
import binary;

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
    binary::append_hex_u64(out, v);
}

pure inline fn lower_hex(c: u8) -> i64 {
    return if c >= 'A' && c <= 'F' { -1 } else { ascii::hex_value(c) };
}

pure fn parse_hex_u64(s: const u8[:]) -> u64, bool {
    if s.len != 16 { return 0, false; }
    var acc: u64 = 0;
    for b in s {
        let d = lower_hex(b);
        if d < 0 { return 0, false; }
        acc = (acc << 4) | (d as! u64);
    }
    return acc, true;
}

// Appends W3C `traceparent` header value (55 bytes: `00-<32hex>-<16hex>-<2hex>`).
fn format_traceparent(out: u8[>..]&, c: TraceCtx) -> bool {
    if !trace_valid(c) { return false; }
    out.append("00-");
    binary::append_hex_u64(out, c.trace_hi);
    binary::append_hex_u64(out, c.trace_lo);
    out.push('-');
    binary::append_hex_u64(out, c.span_id);
    out.push('-');
    let fb: u8[1] = [c.flags];
    binary::append_hex(out, fb[..]);
    return true;
}

// Parses W3C `traceparent` (`00-<32hex>-<16hex>-<2hex>`), rejecting version `ff`,
// uppercase hex, wrong length, and all-zero trace/span IDs per W3C Trace Context Level 1.
pure fn parse_traceparent(s: const u8[:]) -> TraceCtx, bool {
    if s.len != 55 || s[2] != '-' || s[35] != '-' || s[52] != '-' {
        return TraceCtx {}, false;
    }
    let v0 = lower_hex(s[0]);
    let v1 = lower_hex(s[1]);
    if v0 < 0 || v1 < 0 || (v0 == 15 && v1 == 15) { return TraceCtx {}, false; }
    let hi, ok_hi = parse_hex_u64(s[3..19]);
    let lo, ok_lo = parse_hex_u64(s[19..35]);
    let sp, ok_sp = parse_hex_u64(s[36..52]);
    let f0 = lower_hex(s[53]);
    let f1 = lower_hex(s[54]);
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

// Zero-alloc fast check: only invoke `scrub_log_msg` on JSONL `msg` when CTLs or credential prefixes appear.
pure fn msg_needs_scrub(s: const u8[:]) -> bool {
    for i in 0..s.len {
        let c = s[i];
        if c < 0x20 || c == 0x7F { return true; }
        if (c == 'b' || c == 'B') &&
           ((i + 7 <= s.len && eq_ignore_ascii_case(s[i..i + 7], "bearer ")) ||
            (i + 6 <= s.len && eq_ignore_ascii_case(s[i..i + 6], "basic "))) { return true; }
        if c == '-' && i + 11 <= s.len && s[i..i + 11] == "-----BEGIN " { return true; }
        if c == '_' && i + 7 <= s.len && eq_ignore_ascii_case(s[i..i + 7], "__host-") { return true; }
    }
    return false;
}

fn write_header_tail(out: u8[>..]&, lvl: Level, msg: const u8[:], ctx: TraceCtx) {
    out.append("\",\"level\":\"");
    out.append(level_name(lvl));
    out.append("\",\"msg\":");
    if msg_needs_scrub(msg) {
        var safe: u8[>..] = [];
        scrub_log_msg(msg, safe);
        json::format_string(out, safe[..]);
    } else {
        json::format_string(out, msg);
    }
    if trace_valid(ctx) {
        out.append(",\"trace_id\":\"");
        append_hex_u64(out, ctx.trace_hi);
        append_hex_u64(out, ctx.trace_lo);
        out.append("\",\"span_id\":\"");
        append_hex_u64(out, ctx.span_id);
        out.push('"');
    }
}

fn write_header(out: u8[>..]&, lvl: Level, wall: time::WallSec, msg: const u8[:], ctx: TraceCtx) {
    out.append("{\"ts\":\"");
    if wall.sec >= -62167219200 && wall.sec <= 253402300799 {
        time::format_time(out, wall.sec);
    } else {
        format(out, wall.sec);
    }
    write_header_tail(out, lvl, msg, ctx);
}

// Emits one RFC 8259 JSONL record with typed structured fields nested under `"fields"`
// (preventing field-name collisions with reserved header keys) and compile-time `#secret` + `#pii` guards.
fn emit<T>(out: u8[>..]&, lg: const Logger&, lvl: Level, wall: time::WallSec,
           msg: const u8[:], fields_v: const T&)
    #requires is_struct<T> && !holds_note<T, "secret"> && !holds_note<T, "pii">, "log::emit refuses structs transitively holding #secret or #pii"
{
    if level_rank(lvl) < level_rank(lg.min_level) { return; }
    write_header(out, lvl, wall, msg, lg.trace);
    out.append(",\"fields\":");
    json::encode(out, fields_v);
    out.append("}\n");
}

// `53A-OSSPERF` + `53C-WEB-BATTERIES`: Zero-alloc stack RFC 3339 second cache (`0 alloc/sec`,
// VictoriaLogs `/insert/jsonline` parity while keeping `const Logger&`).
struct TsCache {
    last_sec: i64    = 0,
    valid:    bool   = false,
    len:      i64    = 0,
    buf:      u8[32] = [0; 32],
}

fn write_2d_stack(buf: u8[:], off: i64, v: i64) {
    if off >= 0 && off + 2 <= buf.len {
        buf[off]     = ('0' + (v / 10) % 10) as! u8;
        buf[off + 1] = ('0' + (v % 10)) as! u8;
    }
}

fn write_ts_cached(out: u8[>..]&, tc: TsCache&, wall: time::WallSec) {
    if !tc.valid || tc.last_sec != wall.sec {
        if wall.sec >= -62167219200 && wall.sec <= 253402300799 {
            var days = wall.sec / 86400;
            var rem = wall.sec - days * 86400;
            if rem < 0 { days -= 1; rem += 86400; }
            let y, mo, da = time::civil_from_days(days);
            let h = rem / 3600;
            let mi = (rem / 60) % 60;
            let sc = rem % 60;
            let yy = if y < 0 { 0 } else { y };
            tc.buf[0] = ('0' + (yy / 1000) % 10) as! u8;
            tc.buf[1] = ('0' + (yy / 100) % 10) as! u8;
            tc.buf[2] = ('0' + (yy / 10) % 10) as! u8;
            tc.buf[3] = ('0' + (yy % 10)) as! u8;
            tc.buf[4] = '-';
            write_2d_stack(tc.buf[..], 5, mo);
            tc.buf[7] = '-';
            write_2d_stack(tc.buf[..], 8, da);
            tc.buf[10] = 'T';
            write_2d_stack(tc.buf[..], 11, h);
            tc.buf[13] = ':';
            write_2d_stack(tc.buf[..], 14, mi);
            tc.buf[16] = ':';
            write_2d_stack(tc.buf[..], 17, sc);
            tc.buf[19] = 'Z';
            tc.len = 20;
        } else {
            var v = wall.sec;
            var pos: i64 = 0;
            if v < 0 { tc.buf[pos] = '-'; pos += 1; }
            var u: u64 = if v < 0 { 0 - (v as! u64) } else { v as! u64 };
            var rev: u8[24] = [0; 24];
            var rn: i64 = 0;
            if u == 0 { rev[0] = '0'; rn = 1; }
            else { while u > 0 && rn < 24 { rev[rn] = ('0' + (u % 10)) as! u8; u /= 10; rn += 1; } }
            for k in 0..rn { if pos < 32 { tc.buf[pos] = rev[rn - 1 - k]; pos += 1; } }
            tc.len = pos;
        }
        tc.last_sec = wall.sec;
        tc.valid = true;
    }
    out.append(tc.buf[..tc.len]);
}

fn write_header_cached(out: u8[>..]&, tc: TsCache&, lvl: Level, wall: time::WallSec,
                       msg: const u8[:], ctx: TraceCtx) {
    out.append("{\"ts\":\"");
    write_ts_cached(out, tc, wall);
    write_header_tail(out, lvl, msg, ctx);
}

fn emit_cached<T>(out: u8[>..]&, tc: TsCache&, lg: const Logger&, lvl: Level, wall: time::WallSec,
                  msg: const u8[:], fields_v: const T&)
    #requires is_struct<T> && !holds_note<T, "secret"> && !holds_note<T, "pii">, "log::emit_cached refuses structs transitively holding #secret or #pii"
{
    if level_rank(lvl) < level_rank(lg.min_level) { return; }
    write_header_cached(out, tc, lvl, wall, msg, lg.trace);
    out.append(",\"fields\":");
    json::encode(out, fields_v);
    out.append("}\n");
}

fn emit_msg_cached(out: u8[>..]&, tc: TsCache&, lg: const Logger&, lvl: Level, wall: time::WallSec, msg: const u8[:]) {
    if level_rank(lvl) < level_rank(lg.min_level) { return; }
    write_header_cached(out, tc, lvl, wall, msg, lg.trace);
    out.append("}\n");
}

// Field-less JSONL log line.
fn emit_msg(out: u8[>..]&, lg: const Logger&, lvl: Level, wall: time::WallSec, msg: const u8[:]) {
    if level_rank(lvl) < level_rank(lg.min_level) { return; }
    write_header(out, lvl, wall, msg, lg.trace);
    out.append("}\n");
}

fn debug<T>(out: u8[>..]&, lg: const Logger&, wall: time::WallSec, msg: const u8[:], fields_v: const T&)
    #requires is_struct<T> && !holds_note<T, "secret"> && !holds_note<T, "pii">, "log::debug refuses structs transitively holding #secret or #pii"
{
    emit(out, lg, Level.Debug, wall, msg, fields_v);
}

fn info<T>(out: u8[>..]&, lg: const Logger&, wall: time::WallSec, msg: const u8[:], fields_v: const T&)
    #requires is_struct<T> && !holds_note<T, "secret"> && !holds_note<T, "pii">, "log::info refuses structs transitively holding #secret or #pii"
{
    emit(out, lg, Level.Info, wall, msg, fields_v);
}

// `ZLogger`-style lazy level-gated logging (`0 ns / 0 B` when level is disabled!):
// Trailing block `F(msg_out)` runs ONLY when `lvl >= lg.min_level` inside a `#cold` slow path!
#cold
fn emit_fmt_slow<F, T>(out: u8[>..]&, lg: const Logger&, lvl: Level, wall: time::WallSec,
                       fields_v: const T&, loc: SrcLoc = SrcLoc {})
    #requires is_struct<T> && !holds_note<T, "secret"> && !holds_note<T, "pii">, "log::emit_fmt refuses structs transitively holding #secret or #pii"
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
    #requires is_struct<T> && !holds_note<T, "secret"> && !holds_note<T, "pii">, "log::debug_fmt refuses structs transitively holding #secret or #pii"
{
    if level_rank(Level.Debug) < level_rank(lg.min_level) { return; }
    emit_fmt_slow(out, lg, Level.Debug, wall, fields_v, loc) { mb => F(mb); };
}

inline fn info_fmt<F, T>(out: u8[>..]&, lg: const Logger&, wall: time::WallSec, fields_v: const T&,
                         loc: SrcLoc = SrcLoc {})
    #requires is_struct<T> && !holds_note<T, "secret"> && !holds_note<T, "pii">, "log::info_fmt refuses structs transitively holding #secret or #pii"
{
    if level_rank(Level.Info) < level_rank(lg.min_level) { return; }
    emit_fmt_slow(out, lg, Level.Info, wall, fields_v, loc) { mb => F(mb); };
}

fn warn<T>(out: u8[>..]&, lg: const Logger&, wall: time::WallSec, msg: const u8[:], fields_v: const T&)
    #requires is_struct<T> && !holds_note<T, "secret"> && !holds_note<T, "pii">, "log::warn refuses structs transitively holding #secret or #pii"
{
    emit(out, lg, Level.Warn, wall, msg, fields_v);
}

fn error<T>(out: u8[>..]&, lg: const Logger&, wall: time::WallSec, msg: const u8[:], fields_v: const T&)
    #requires is_struct<T> && !holds_note<T, "secret"> && !holds_note<T, "pii">, "log::error refuses structs transitively holding #secret or #pii"
{
    emit(out, lg, Level.Error, wall, msg, fields_v);
}

// Convenience stderr sink using wall clock.
fn info_stderr<T>(lg: const Logger&, msg: const u8[:], fields_v: const T&)
    #requires is_struct<T> && !holds_note<T, "secret"> && !holds_note<T, "pii">, "log::info_stderr refuses structs transitively holding #secret or #pii"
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

// `53A-SEC-P0` (SEC-05): CRLF-safe + raw bearer/cookie/PEM token scrubber for plain stderr logs!
fn scrub_log_msg(raw: const u8[:], out: u8[>..]&) {
    out.clear();
    var i: i64 = 0;
    while i < raw.len {
        if i + 7 <= raw.len && eq_ignore_ascii_case(raw[i..i + 7], "bearer ") {
            out.append("Bearer <redacted>");
            i += 7;
            while i < raw.len && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\r' && raw[i] != '\n' && raw[i] != ';' && raw[i] != '"' { i += 1; }
            continue;
        }
        if i + 6 <= raw.len && eq_ignore_ascii_case(raw[i..i + 6], "basic ") {
            out.append("Basic <redacted>");
            i += 6;
            while i < raw.len && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\r' && raw[i] != '\n' && raw[i] != ';' && raw[i] != '"' { i += 1; }
            continue;
        }
        if i + 11 <= raw.len && raw[i..i + 11] == "-----BEGIN " {
            out.append("<redacted-pem>");
            return;
        }
        if i + 10 <= raw.len && eq_ignore_ascii_case(raw[i..i + 10], "__host-sid") {
            out.append("__Host-sid=<redacted>");
            i += 10;
            while i < raw.len && raw[i] != ' ' && raw[i] != ';' && raw[i] != '\r' && raw[i] != '\n' && raw[i] != '"' { i += 1; }
            continue;
        }
        if i + 14 <= raw.len && eq_ignore_ascii_case(raw[i..i + 14], "__host-oidc-tx") {
            out.append("__Host-oidc-tx=<redacted>");
            i += 14;
            while i < raw.len && raw[i] != ' ' && raw[i] != ';' && raw[i] != '\r' && raw[i] != '\n' && raw[i] != '"' { i += 1; }
            continue;
        }
        let c = raw[i];
        if c == '\r' || c == '\n' { out.push(' '); }
        else if c < 0x20 || c == 0x7F { out.push('?'); }
        else { out.push(c); }
        i += 1;
    }
}

fn emit(lvl: i64, msg: const u8[:], file: const u8[:] = "", line: i64 = 0) {
    if lvl < min_level { return; }
    var ts: u8[>..] = [];
    time::format_iso8601(ts, time_ns(), true);
    var safe_msg: u8[>..] = [];
    scrub_log_msg(msg, safe_msg);
    if file.len > 0 && line > 0 {
        eprint(ts, " [", level_name(lvl), "] ", file, ":", line, " ", safe_msg[..]);
    } else {
        eprint(ts, " [", level_name(lvl), "] ", safe_msg[..]);
    }
}

fn debug(msg: const u8[:], file: const u8[:] = "", line: i64 = 0) { emit(LEVEL_DEBUG, msg, file, line); }
fn info(msg: const u8[:], file: const u8[:] = "", line: i64 = 0) { emit(LEVEL_INFO, msg, file, line); }
fn warn(msg: const u8[:], file: const u8[:] = "", line: i64 = 0) { emit(LEVEL_WARN, msg, file, line); }
fn error(msg: const u8[:], file: const u8[:] = "", line: i64 = 0) { emit(LEVEL_ERROR, msg, file, line); }
