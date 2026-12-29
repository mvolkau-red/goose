// UTC calendar arithmetic, RFC 3339 / ISO-8601 / HTTP-date formatting & parsing,
// and nominal `MonoNs` vs. `WallSec` + deterministic `Clock` seam (docs/stdlib.md).
// Day conversions use Howard Hinnant's March-based Gregorian calendar:
// https://howardhinnant.github.io/date_algorithms.html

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

// Number of days in a Gregorian month, or 0 for an invalid month.
pure fn days_in_month(y: i64, m: i64) -> days: i64 ensures 0 <= days && days <= 31 {
    if m < 1 || m > 12 { return 0; }
    if m == 2 {
        return if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) { 29 } else { 28 };
    }
    return if m == 4 || m == 6 || m == 9 || m == 11 { 30 } else { 31 };
}

// Whether the fields form a valid Gregorian date.
pure fn date_ok(y: i64, m: i64, d: i64) -> bool {
    return d >= 1 && d <= days_in_month(y, m);
}

// Day 0 is 1970-01-01. Civil years include zero and negative years.
// Goose's % is Euclidean, so these hold before 1970 as after it. At the
// far ends of i64 they overflow, as any i64 arithmetic does.
pure fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    if !date_ok(y, m, d) { abort("time: invalid civil date"); }
    let ym = if m <= 2 { y - 1 } else { y };
    let yoe = ym % 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    return div_euclid(ym, 400) * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
}

pure fn civil_from_days(z: i64) -> i64, i64, i64 {
    let zm = z + 719468;
    let doe = zm % 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    return div_euclid(zm, 146097) * 400 + yoe + (if m <= 2 { 1 } else { 0 }), m,
           doy - (153 * mp + 2) / 5 + 1;
}

// The formatter and parser use the same four-digit UTC year range.
pure fn time_detail::formattable(t: i64) -> bool {
    return t >= -62167219200 && t <= 253402300799;
}

// Values handed to digit are all in 0..9.
pure fn time_detail::digit(n: i64) -> u8 { return '0' + (n % 10) as u8; }

// Append YYYY-MM-DDTHH:MM:SSZ for whole Unix seconds in years 0000-9999.
fn format_time(out: u8[>..]&, t: i64) {
    if !time_detail::formattable(t) { abort("time: timestamp out of range"); }
    let y, m, d = civil_from_days(div_euclid(t, 86400));
    let second = t % 86400;
    let h = second / 3600;
    let minute = second / 60 % 60;
    let sec = second % 60;
    // This is always twenty bytes; grow the builder once.
    let text: u8[20] = [
        time_detail::digit(y / 1000), time_detail::digit(y / 100), time_detail::digit(y / 10), time_detail::digit(y), '-',
        time_detail::digit(m / 10), time_detail::digit(m), '-', time_detail::digit(d / 10), time_detail::digit(d), 'T',
        time_detail::digit(h / 10), time_detail::digit(h), ':', time_detail::digit(minute / 10), time_detail::digit(minute), ':',
        time_detail::digit(sec / 10), time_detail::digit(sec), 'Z',
    ];
    out.append(text);
}

// The caller checks the field's width. Subtracting '0' in u8 also
// rejects bytes below '0' because unsigned subtraction wraps.
pure fn time_detail::read_two(s: const u8[:]) -> i64 {
    let a = s[0] - '0';
    let b = s[1] - '0';
    if a > 9 || b > 9 { return -1; }
    return a * 10 + b;
}

pure fn time_detail::read_four(s: const u8[:]) -> i64 {
    let hi = read_two(s[..2]);
    let lo = read_two(s[2..]);
    if hi < 0 || lo < 0 { return -1; }
    return hi * 100 + lo;
}

// Shared RFC 3339 parser returning (utc_seconds, nanoseconds, ok).
pure fn time_detail::parse_rfc3339(s: const u8[:], allow_leap: bool) -> i64, i64, bool {
    if s.len < 20 || s[4] != '-' || s[7] != '-' ||
       (s[10] != 'T' && s[10] != 't' && s[10] != ' ') || s[13] != ':' || s[16] != ':' {
        return 0, 0, false;
    }
    let y = read_four(s[..4]);
    let m = read_two(s[5..7]);
    let d = read_two(s[8..10]);
    let h = read_two(s[11..13]);
    let minute = read_two(s[14..16]);
    let sec = read_two(s[17..19]);
    let max_sec = if allow_leap { 60 } else { 59 };
    if y < 0 || !time::date_ok(y, m, d) || h < 0 || h > 23 ||
       minute < 0 || minute > 59 || sec < 0 || sec > max_sec {
        return 0, 0, false;
    }
    var pos:  i64 = 19;
    var nsec: i64 = 0;
    if s[pos] == '.' {
        pos++;
        let start = pos;
        var scale: i64 = 100000000;
        while pos < s.len && ascii::is_digit(s[pos]) {
            if scale > 0 {
                nsec += (s[pos] - '0') * scale;
                scale /= 10;
            }
            pos++;
        }
        if pos == start { return 0, 0, false; }
    }
    if pos >= s.len { return 0, 0, false; }
    let zone = s[pos];
    var offset = 0;
    if zone == 'Z' || zone == 'z' {
        if s.len - pos != 1 { return 0, 0, false; }
    } else {
        if (zone != '+' && zone != '-') || s.len - pos != 6 || s[pos + 3] != ':' {
            return 0, 0, false;
        }
        let hours = read_two(s[pos + 1..pos + 3]);
        let minutes = read_two(s[pos + 4..]);
        if hours < 0 || hours > 23 || minutes < 0 || minutes > 59 { return 0, 0, false; }
        offset = hours * 3600 + minutes * 60;
        if zone == '-' { offset = -offset; }
    }
    let t = time::days_from_civil(y, m, d) * 86400 + h * 3600 + minute * 60 + min(sec, 59) - offset;
    if !formattable(t) { return 0, 0, false; }
    if sec == 60 {
        if t % 86400 != 86399 { return 0, 0, false; }
        let _, month, day = time::civil_from_days(div_euclid(t, 86400));
        if !((month == 6 && day == 30) || (month == 12 && day == 31)) {
            return 0, 0, false;
        }
    }
    return t, nsec, true;
}

// Parse RFC 3339 to whole Unix seconds, accepting offsets and dropping
// fractional seconds. A possible leap second (June 30 / December 31 in
// UTC) maps to the preceding :59; no table of historical leaps is needed.
pure fn parse_time(s: const u8[:]) -> i64, bool {
    let t, _, ok = time_detail::parse_rfc3339(s, true);
    return t, ok;
}

pure fn from_unix_ns(ns: i64) -> DateTime {
    let rem_ns = ns % NS_PER_SEC;
    let secs = div_euclid(ns, NS_PER_SEC);
    let sod = secs % 86400;
    let days = div_euclid(secs, 86400);
    let year, m, d = civil_from_days(days);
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

// Formats `YYYY-MM-DDTHH:MM:SSZ` (or with `.mmmZ` when `with_ms` is true).
fn format_iso8601(out: u8[>..]&, ns: i64, with_ms: bool = false) {
    let dt = from_unix_ns(ns);
    let ms = dt.nsec / NS_PER_MS;
    if with_ms {
        let text: u8[24] = [
            time_detail::digit(dt.year / 1000), time_detail::digit(dt.year / 100),
            time_detail::digit(dt.year / 10), time_detail::digit(dt.year), '-',
            time_detail::digit(dt.month / 10), time_detail::digit(dt.month), '-',
            time_detail::digit(dt.day / 10), time_detail::digit(dt.day), 'T',
            time_detail::digit(dt.hour / 10), time_detail::digit(dt.hour), ':',
            time_detail::digit(dt.min / 10), time_detail::digit(dt.min), ':',
            time_detail::digit(dt.sec / 10), time_detail::digit(dt.sec), '.',
            time_detail::digit(ms / 100), time_detail::digit(ms / 10), time_detail::digit(ms), 'Z',
        ];
        out.append(text);
    } else {
        let text: u8[20] = [
            time_detail::digit(dt.year / 1000), time_detail::digit(dt.year / 100),
            time_detail::digit(dt.year / 10), time_detail::digit(dt.year), '-',
            time_detail::digit(dt.month / 10), time_detail::digit(dt.month), '-',
            time_detail::digit(dt.day / 10), time_detail::digit(dt.day), 'T',
            time_detail::digit(dt.hour / 10), time_detail::digit(dt.hour), ':',
            time_detail::digit(dt.min / 10), time_detail::digit(dt.min), ':',
            time_detail::digit(dt.sec / 10), time_detail::digit(dt.sec), 'Z',
        ];
        out.append(text);
    }
}

// Parses `YYYY-MM-DDTHH:MM:SS[.frac](Z|+HH:MM|-HH:MM)` into Unix nanoseconds.
pure fn parse_iso8601(s: const u8[:]) -> i64, bool {
    let utc_secs, nsec, ok = time_detail::parse_rfc3339(s, false);
    if !ok { return 0, false; }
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
    let text: u8[29] = [
        wdays[wi], wdays[wi + 1], wdays[wi + 2], ',', ' ',
        time_detail::digit(dt.day / 10), time_detail::digit(dt.day), ' ',
        months[mi], months[mi + 1], months[mi + 2], ' ',
        time_detail::digit(dt.year / 1000), time_detail::digit(dt.year / 100),
        time_detail::digit(dt.year / 10), time_detail::digit(dt.year), ' ',
        time_detail::digit(dt.hour / 10), time_detail::digit(dt.hour), ':',
        time_detail::digit(dt.min / 10), time_detail::digit(dt.min), ':',
        time_detail::digit(dt.sec / 10), time_detail::digit(dt.sec), ' ',
        'G', 'M', 'T',
    ];
    out.append(text);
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

pure fn system_clock() -> SystemClock { SystemClock { _tag: 0 } }
fn clock_mono(c: const SystemClock&) -> MonoNs { MonoNs { ns: clock_ns() } }
fn clock_wall(c: const SystemClock&) -> WallSec { WallSec { sec: div_euclid(time_ns(), NS_PER_SEC) } }
fn mono_now() -> MonoNs { MonoNs { ns: clock_ns() } }
fn wall_now() -> WallSec { WallSec { sec: div_euclid(time_ns(), NS_PER_SEC) } }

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
