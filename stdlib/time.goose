// Branchless UTC calendar & timestamp formatting/parsing (Howard Hinnant algorithm):
// ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`), RFC 9110 HTTP-date (`IMF-fixdate`), and `Duration`.
namespace time;

import std;
import os;

const NS_PER_US:   i64 = 1000;
const NS_PER_MS:   i64 = 1000000;
const NS_PER_SEC:  i64 = 1000000000;
const NS_PER_MIN:  i64 = 60000000000;
const NS_PER_HOUR: i64 = 3600000000000;
const NS_PER_DAY:  i64 = 86400000000000;

struct Duration {
    ns: i64,
}

pure fn from_ns(n: i64) -> Duration { Duration { ns: n } }
pure fn from_ms(n: i64) -> Duration { Duration { ns: n * NS_PER_MS } }
pure fn from_secs(n: i64) -> Duration { Duration { ns: n * NS_PER_SEC } }
pure fn as_ms(d: Duration) -> i64 { d.ns / NS_PER_MS }
pure fn as_secs(d: Duration) -> i64 { d.ns / NS_PER_SEC }

struct DateTime {
    year:  i64,
    month: i64, // 1..12
    day:   i64, // 1..31
    hour:  i64, // 0..23
    min:   i64, // 0..59
    sec:   i64, // 0..59
    nsec:  i64, // 0..999_999_999
    wday:  i64, // 0=Sun..6=Sat
}

// Howard Hinnant `days_from_civil`: days since 1970-01-01 (can be negative).
pure fn days_from_civil(y0: i64, m: i64, d: i64) -> i64 {
    let y = y0 - (if m <= 2 { 1 } else { 0 });
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + (if m > 2 { -3 } else { 9 })) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

// Howard Hinnant `civil_from_days`: inverse of `days_from_civil`, plus weekday (0=Sun..6=Sat).
// Note: Goose's `/` truncates toward zero while `%` is Euclidean (always >= 0).
pure fn from_unix_ns(ns: i64) -> DateTime {
    let rem_ns = ns % NS_PER_SEC;
    let secs = ns / NS_PER_SEC - (if ns < 0 && rem_ns != 0 { 1 } else { 0 });
    let sod = secs % 86400;
    let days = secs / 86400 - (if secs < 0 && sod != 0 { 1 } else { 0 });
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + (if mp < 10 { 3 } else { -9 });
    let year = y + (if m <= 2 { 1 } else { 0 });
    let wday = (days + 4) % 7;
    return DateTime {
        year:  year,
        month: m,
        day:   d,
        hour:  sod / 3600,
        min:   (sod % 3600) / 60,
        sec:   sod % 60,
        nsec:  rem_ns,
        wday:  wday,
    };
}

pure fn to_unix_ns(dt: DateTime) -> i64 {
    let days = days_from_civil(dt.year, dt.month, dt.day);
    let secs = days * 86400 + dt.hour * 3600 + dt.min * 60 + dt.sec;
    return secs * NS_PER_SEC + dt.nsec;
}

fn now() -> DateTime { from_unix_ns(time_ns()) }

fn push_2d(out: u8[>..]&, v: i64) {
    out.push(('0' + ((v / 10) % 10)) as! u8);
    out.push(('0' + (v % 10)) as! u8);
}

fn push_4d(out: u8[>..]&, v: i64) {
    out.push(('0' + ((v / 1000) % 10)) as! u8);
    out.push(('0' + ((v / 100) % 10)) as! u8);
    out.push(('0' + ((v / 10) % 10)) as! u8);
    out.push(('0' + (v % 10)) as! u8);
}

// Formats `YYYY-MM-DDTHH:MM:SSZ` (or with `.mmmZ` when `with_ms` is true).
fn format_iso8601(out: u8[>..]&, ns: i64, with_ms: bool = false) {
    let dt = from_unix_ns(ns);
    push_4d(out, dt.year);
    out.push('-');
    push_2d(out, dt.month);
    out.push('-');
    push_2d(out, dt.day);
    out.push('T');
    push_2d(out, dt.hour);
    out.push(':');
    push_2d(out, dt.min);
    out.push(':');
    push_2d(out, dt.sec);
    if with_ms {
        let ms = dt.nsec / NS_PER_MS;
        out.push('.');
        out.push(('0' + ((ms / 100) % 10)) as! u8);
        out.push(('0' + ((ms / 10) % 10)) as! u8);
        out.push(('0' + (ms % 10)) as! u8);
    }
    out.push('Z');
}

pure fn days_in_month(y: i64, m: i64) -> i64 {
    if m == 2 {
        return if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 { 29 } else { 28 };
    }
    if m == 4 || m == 6 || m == 9 || m == 11 { return 30; }
    return 31;
}

pure fn parse_2d(s: const u8[:], at: i64) -> i64, bool {
    if at + 2 > s.len { return 0, false; }
    let c0 = s[at];
    let c1 = s[at + 1];
    if c0 < '0' || c0 > '9' || c1 < '0' || c1 > '9' { return 0, false; }
    return (c0 - '0') * 10 + (c1 - '0'), true;
}

// Parses `YYYY-MM-DDTHH:MM:SS[.frac](Z|+HH:MM|-HH:MM)` into Unix nanoseconds.
pure fn parse_iso8601(s: const u8[:]) -> i64, bool {
    if s.len < 20 { return 0, false; }
    if s[4] != '-' || s[7] != '-' || (s[10] != 'T' && s[10] != 't' && s[10] != ' ') || s[13] != ':' || s[16] != ':' {
        return 0, false;
    }
    let yhi, ok0 = parse_2d(s, 0);
    let ylo, ok1 = parse_2d(s, 2);
    let mo, ok2 = parse_2d(s, 5);
    let dy, ok3 = parse_2d(s, 8);
    let hr, ok4 = parse_2d(s, 11);
    let mn, ok5 = parse_2d(s, 14);
    let sc, ok6 = parse_2d(s, 17);
    if !(ok0 && ok1 && ok2 && ok3 && ok4 && ok5 && ok6) { return 0, false; }
    let year = yhi * 100 + ylo;
    if mo < 1 || mo > 12 || dy < 1 || dy > days_in_month(year, mo) || hr > 23 || mn > 59 || sc > 59 {
        return 0, false;
    }
    var p:    i64 = 19;
    var nsec: i64 = 0;
    if p < s.len && s[p] == '.' {
        p += 1;
        var scale: i64 = 100000000;
        var digs:  i64 = 0;
        while p < s.len && s[p] >= '0' && s[p] <= '9' {
            if scale > 0 {
                nsec += (s[p] - '0') * scale;
                scale /= 10;
            }
            digs += 1;
            p += 1;
        }
        if digs == 0 { return 0, false; }
    }
    var tz_secs: i64 = 0;
    if p >= s.len { return 0, false; }
    if s[p] == 'Z' || s[p] == 'z' {
        if p + 1 != s.len { return 0, false; }
    } else if s[p] == '+' || s[p] == '-' {
        let sign: i64 = if s[p] == '+' { 1 } else { -1 };
        if p + 6 != s.len || s[p + 3] != ':' { return 0, false; }
        let zh, zok1 = parse_2d(s, p + 1);
        let zm, zok2 = parse_2d(s, p + 4);
        if !zok1 || !zok2 || zh > 23 || zm > 59 { return 0, false; }
        tz_secs = sign * (zh * 3600 + zm * 60);
    } else {
        return 0, false;
    }
    let days = days_from_civil(year, mo, dy);
    let utc_secs = days * 86400 + hr * 3600 + mn * 60 + sc - tz_secs;
    // Guard against i64 nanosecond overflow (valid range: ~1677-09-21 .. 2262-04-11).
    if utc_secs < -9223372036 || utc_secs > 9223372036 { return 0, false; }
    if utc_secs == 9223372036 && nsec > 854775807 { return 0, false; }
    return utc_secs * NS_PER_SEC + nsec, true;
}

// Formats RFC 9110 IMF-fixdate: `Sun, 06 Nov 1994 08:49:37 GMT` (29 bytes).
fn format_http_date(out: u8[>..]&, ns: i64) {
    let dt = from_unix_ns(ns);
    let wdays = "SunMonTueWedThuFriSat";
    let months = "JanFebMarAprMayJunJulAugSepOctNovDec";
    let wi = dt.wday * 3;
    let mi = (dt.month - 1) * 3;
    out.append(wdays[wi..wi + 3]);
    out.append(", ");
    push_2d(out, dt.day);
    out.push(' ');
    out.append(months[mi..mi + 3]);
    out.push(' ');
    push_4d(out, dt.year);
    out.push(' ');
    push_2d(out, dt.hour);
    out.push(':');
    push_2d(out, dt.min);
    out.push(':');
    push_2d(out, dt.sec);
    out.append(" GMT");
}

// ============================================================================
// Stage 34A2: Nominal `MonoNs` vs. `WallSec` + Deterministic `Clock` Seam
// ============================================================================
// Distinct nominal types prevent mixing wall-clock timestamps (`exp`/`nbf`/HTTP)
// with monotonic timers (VSR timeouts, `max_lag_ms`, JWKS/DPoP cooldowns) at
// compile time.

struct MonoNs {
    ns: i64 = 0,
}

struct WallSec {
    sec: i64 = 0,
}

pure fn mono_from_ns(ns: i64) -> MonoNs { MonoNs { ns: ns } }
pure fn mono_add_ms(t: MonoNs, ms: i64) -> MonoNs { MonoNs { ns: t.ns + ms * NS_PER_MS } }
pure fn mono_add_ns(t: MonoNs, d: i64) -> MonoNs { MonoNs { ns: t.ns + d } }
pure fn mono_diff(now_t: MonoNs, start_t: MonoNs) -> Duration { Duration { ns: now_t.ns - start_t.ns } }
pure fn mono_elapsed_ms(now_t: MonoNs, start_t: MonoNs) -> i64 { (now_t.ns - start_t.ns) / NS_PER_MS }
pure fn mono_ge(a: MonoNs, b: MonoNs) -> bool { a.ns >= b.ns }
pure fn mono_lt(a: MonoNs, b: MonoNs) -> bool { a.ns < b.ns }

pure fn wall_from_sec(sec: i64) -> WallSec { WallSec { sec: sec } }
pure fn wall_add_sec(w: WallSec, delta_sec: i64) -> WallSec { WallSec { sec: w.sec + delta_sec } }
pure fn wall_expired(exp: WallSec, now_w: WallSec) -> bool { now_w.sec >= exp.sec }

struct SystemClock {
    _tag: u8 = 0,
}

struct SimClock {
    mono_ns:       i64 = 0,
    wall_sec:      i64 = 1700000000,
    wall_rem_ms:   i64 = 0,
    wall_skew_sec: i64 = 0,
}

fn system_clock() -> SystemClock { SystemClock { _tag: 0 } }
fn clock_mono(c: const SystemClock&) -> MonoNs { MonoNs { ns: clock_ns() } }
fn clock_wall(c: const SystemClock&) -> WallSec { WallSec { sec: time_ns() / NS_PER_SEC } }

pure fn sim_clock_init(mono_ns: i64 = 0, wall_sec: i64 = 1700000000) -> SimClock {
    SimClock { mono_ns: mono_ns, wall_sec: wall_sec, wall_rem_ms: 0, wall_skew_sec: 0 }
}

fn sim_clock_advance_ms(c: SimClock&, ms: i64) {
    if ms <= 0 { return; }
    c.mono_ns += ms * NS_PER_MS;
    let total_ms = c.wall_rem_ms + ms;
    c.wall_sec += total_ms / 1000;
    c.wall_rem_ms = total_ms % 1000;
}

// Injects ±skew seconds into wall clock ONLY — MonoNs remains strictly monotonic!
fn sim_clock_skew_wall(c: SimClock&, delta_sec: i64) {
    c.wall_skew_sec += delta_sec;
}

pure fn clock_mono(c: const SimClock&) -> MonoNs { MonoNs { ns: c.mono_ns } }
pure fn clock_wall(c: const SimClock&) -> WallSec { WallSec { sec: c.wall_sec + c.wall_skew_sec } }
