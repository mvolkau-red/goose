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

// Cold Euclidean fallback for astronomical `|z| > 10^12` (~±2.7B years) beyond `fast-date-64` range.
#cold
pure fn time_detail::civil_from_days_extreme(z: i64) -> i64, i64, i64 {
    let zm = z + 719468;
    let doe = zm % 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    return div_euclid(zm, 146097) * 400 + yoe + (if m <= 2 { 1 } else { 0 }), m,
           doy - (153 * mp + 2) / 5 + 1;
}

// 53C-CROSS-PILLAR-TRANSPLANTS (T8): Ben Joffe `fast-date-64` 0-division civil date
// (`1.58x` Win11 / `3.38x` Zen2; bit-exact across 5,113,395 consecutive days `-4000..9999`).
pure fn civil_from_days(z: i64) -> i64, i64, i64 {
    if z < -1000000000000 || z > 1000000000000 {
        return time_detail::civil_from_days_extreme(z);
    }
    const ERAS:    u64 = 4726498270;
    const D_SHIFT: u64 = 146097 * ERAS - 719469;
    const Y_SHIFT: u64 = 400 * ERAS - 1;
    const C1:      u64 = 505054698555331;
    const C2:      u64 = 50504432782230121;
    let rev = D_SHIFT - (z as! u64);
    let cen, _ = mul_wide(C1, rev);
    let jul = rev - (cen >> 2) + cen;
    let num_hi, num_lo = mul_wide(C2, jul);
    var y = (Y_SHIFT - num_hi) as! i64;
    let doy_fwd = ((~num_lo >> 32) * 1461) >> 34;
    let n = 2141 * doy_fwd + 197913;
    var m = (n >> 16) as! i64;
    let d = ((((n & 0xFFFF) * 2006057) >> 32) as! i64) + 1;
    if m > 12 { m -= 12; y += 1; }
    return y, m, d;
}

// Day of the week for day z (0 = Sunday .. 6 = Saturday; day 0 is Thursday).
// Taking % 7 before adding 4 avoids overflow across the full i64 range.
pure fn weekday(z: i64) -> i64 {
    return (z % 7 + 4) % 7;
}

// Shared 200-byte two-digit LUT (`00`..`99`) used by `time` formatters and `log::write_ts_cached`.
const DIGITS2: u8[200] = [
    '0','0','0','1','0','2','0','3','0','4','0','5','0','6','0','7','0','8','0','9',
    '1','0','1','1','1','2','1','3','1','4','1','5','1','6','1','7','1','8','1','9',
    '2','0','2','1','2','2','2','3','2','4','2','5','2','6','2','7','2','8','2','9',
    '3','0','3','1','3','2','3','3','3','4','3','5','3','6','3','7','3','8','3','9',
    '4','0','4','1','4','2','4','3','4','4','4','5','4','6','4','7','4','8','4','9',
    '5','0','5','1','5','2','5','3','5','4','5','5','5','6','5','7','5','8','5','9',
    '6','0','6','1','6','2','6','3','6','4','6','5','6','6','6','7','6','8','6','9',
    '7','0','7','1','7','2','7','3','7','4','7','5','7','6','7','7','7','8','7','9',
    '8','0','8','1','8','2','8','3','8','4','8','5','8','6','8','7','8','8','8','9',
    '9','0','9','1','9','2','9','3','9','4','9','5','9','6','9','7','9','8','9','9',
];

inline fn write_2d(buf: u8[:], off: i64, v: i64) {
    if off >= 0 && off <= buf.len - 2 {
        let clamped = if v < 0 { 0 } else if v > 99 { v % 100 } else { v };
        let i = clamped * 2;
        buf[off] = DIGITS2[i];
        buf[off + 1] = DIGITS2[i + 1];
    }
}

// Writes `YYYY-MM-DDTHH:MM:SS` (19 bytes) into `buf[0..19]` using `DIGITS2`.
inline fn write_ymdhms(buf: u8[:], y: i64, mo: i64, d: i64, h: i64, mi: i64, sc: i64) {
    if buf.len < 19 { return; }
    let yy = if y < 0 { 0 } else { y };
    write_2d(buf, 0, yy / 100);
    write_2d(buf, 2, yy % 100);
    buf[4] = '-';
    write_2d(buf, 5, mo);
    buf[7] = '-';
    write_2d(buf, 8, d);
    buf[10] = 'T';
    write_2d(buf, 11, h);
    buf[13] = ':';
    write_2d(buf, 14, mi);
    buf[16] = ':';
    write_2d(buf, 17, sc);
}

// The formatter and parser use the same four-digit UTC year range.
pure fn time_detail::formattable(t: i64) -> bool {
    return t >= -62167219200 && t <= 253402300799;
}

// Append YYYY-MM-DDTHH:MM:SSZ for whole Unix seconds in years 0000-9999.
fn format_time(out: u8[>..]&, t: i64) {
    if !time_detail::formattable(t) { abort("time: timestamp out of range"); }
    let y, m, d = civil_from_days(div_euclid(t, 86400));
    let second = t % 86400;
    var text: u8[20] = [0; 20];
    write_ymdhms(text[..], y, m, d, second / 3600, (second / 60) % 60, second % 60);
    text[19] = 'Z';
    out.append(text);
}

// Append YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ for Unix nanoseconds.
// Every i64 value falls in UTC years 1677-2262, so this never aborts.
fn format_time_ns(out: u8[>..]&, ns: i64) {
    let t = div_euclid(ns, NS_PER_SEC);
    let frac = ns % NS_PER_SEC;
    let y, m, d = civil_from_days(div_euclid(t, 86400));
    let second = t % 86400;
    var text: u8[30] = [0; 30];
    write_ymdhms(text[..], y, m, d, second / 3600, (second / 60) % 60, second % 60);
    text[19] = '.';
    let hi = frac / 1000000;
    let mid = (frac / 1000) % 1000;
    let lo = frac % 1000;
    text[20] = ('0' + hi / 100) as! u8;
    write_2d(text[..], 21, hi % 100);
    text[23] = ('0' + mid / 100) as! u8;
    write_2d(text[..], 24, mid % 100);
    text[26] = ('0' + lo / 100) as! u8;
    write_2d(text[..], 27, lo % 100);
    text[29] = 'Z';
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

// Shared RFC 3339 parser returning whole UTC seconds in years 0000-9999,
// subsecond nanoseconds (0..999999999, truncated past 9 digits), and ok.
pure fn time_detail::parse_rfc3339(s: const u8[:], allow_leap: bool = true) -> i64, i64, bool {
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
    var frac: i64 = 0;
    if s[pos] == '.' {
        pos++;
        let start = pos;
        var scale: i64 = 100000000;
        while pos < s.len && ascii::is_digit(s[pos]) {
            if scale > 0 {
                frac += (s[pos] - '0') * scale;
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
    return t, frac, true;
}

// Converts (utc_seconds, frac_ns in 0..999999999) into signed i64 Unix nanoseconds,
// rejecting instants outside 1677-09-21T00:12:43.145224192Z .. 2262-04-11T23:47:16.854775807Z.
pure fn time_detail::secs_frac_to_ns(t: i64, frac: i64) -> i64, bool {
    if t < -9223372037 || t > 9223372036 { return 0, false; }
    if t == -9223372037 {
        if frac < 145224192 { return 0, false; }
        return -9223372036 * time::NS_PER_SEC + (frac - time::NS_PER_SEC), true;
    }
    if t == 9223372036 && frac > 854775807 { return 0, false; }
    return t * time::NS_PER_SEC + frac, true;
}

// Parse RFC 3339 to whole Unix seconds, accepting offsets and dropping
// fractional seconds. A possible leap second (June 30 / December 31 in
// UTC) maps to the preceding :59; no table of historical leaps is needed.
pure fn parse_time(s: const u8[:]) -> i64, bool {
    let t, _, ok = time_detail::parse_rfc3339(s, true);
    return t, ok;
}

// Parse RFC 3339 to Unix nanoseconds, accepting offsets and fractional
// seconds (truncated past 9 digits). Rejects instants outside i64 nanoseconds
// (1677-09-21T00:12:43.145224192Z through 2262-04-11T23:47:16.854775807Z).
pure fn parse_time_ns(s: const u8[:]) -> i64, bool {
    let t, frac, ok = time_detail::parse_rfc3339(s, true);
    if !ok { return 0, false; }
    return time_detail::secs_frac_to_ns(t, frac);
}

pure fn from_unix_ns(ns: i64) -> DateTime {
    let rem_ns = ns % NS_PER_SEC;
    let secs = div_euclid(ns, NS_PER_SEC);
    let sod = secs % 86400;
    let days = div_euclid(secs, 86400);
    let year, m, d = civil_from_days(days);
    return DateTime {
        year:  year,
        month: m,
        day:   d,
        hour:  sod / 3600,
        min:   (sod % 3600) / 60,
        sec:   sod % 60,
        nsec:  rem_ns,
        wday:  weekday(days),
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
    var text: u8[24] = [0; 24];
    write_ymdhms(text[..], dt.year, dt.month, dt.day, dt.hour, dt.min, dt.sec);
    if with_ms {
        text[19] = '.';
        text[20] = ('0' + (ms / 100) % 10) as! u8;
        write_2d(text[..], 21, ms % 100);
        text[23] = 'Z';
        out.append(text[..24]);
    } else {
        text[19] = 'Z';
        out.append(text[..20]);
    }
}

// Parses `YYYY-MM-DDTHH:MM:SS[.frac](Z|+HH:MM|-HH:MM)` into Unix nanoseconds.
pure fn parse_iso8601(s: const u8[:]) -> i64, bool {
    let utc_secs, nsec, ok = time_detail::parse_rfc3339(s, false);
    if !ok { return 0, false; }
    return time_detail::secs_frac_to_ns(utc_secs, nsec);
}

// Formats RFC 9110 IMF-fixdate: `Sun, 06 Nov 1994 08:49:37 GMT` (29 bytes).
fn format_http_date(out: u8[>..]&, ns: i64) {
    let dt = from_unix_ns(ns);
    let wdays = "SunMonTueWedThuFriSat";
    let months = "JanFebMarAprMayJunJulAugSepOctNovDec";
    let wi = dt.wday * 3;
    let mi = (dt.month - 1) * 3;
    var text: u8[29] = [0; 29];
    text[0] = wdays[wi]; text[1] = wdays[wi + 1]; text[2] = wdays[wi + 2];
    text[3] = ','; text[4] = ' ';
    write_2d(text[..], 5, dt.day);
    text[7] = ' ';
    text[8] = months[mi]; text[9] = months[mi + 1]; text[10] = months[mi + 2];
    text[11] = ' ';
    write_2d(text[..], 12, dt.year / 100);
    write_2d(text[..], 14, dt.year % 100);
    text[16] = ' ';
    write_2d(text[..], 17, dt.hour);
    text[19] = ':';
    write_2d(text[..], 20, dt.min);
    text[22] = ':';
    write_2d(text[..], 23, dt.sec);
    text[25] = ' '; text[26] = 'G'; text[27] = 'M'; text[28] = 'T';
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
