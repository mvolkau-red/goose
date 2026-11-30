// runtime-debug: the text of a float is the fewest digits that read it back
// (§3.7), over random values: parse_flt(text) is the value, and neither
// spelling one digit shorter (the digits cut off, or cut off and rounded up)
// reads back as it. Values are a random significand of 1 to 53 bits times a
// random power of two, so that short decimals, subnormals and values just
// below a power of two come up. That the digits are the nearest of their
// length, and the exact digits, are checked against the bignum algorithm by
// test/float_digits.py; test/runtime/float_text_digits.goose pins texts.
import std;

fn pow2(k: i64) -> f64 {
    var p = 1.0;
    var i = k;
    while i < 0 { p = p * 0.5; i += 1; }
    while i > 0 { p = p * 2.0; i -= 1; }
    return p;
}

// The digits of text without leading or trailing zeros, and the exponent
// with value = 0.digits * 10^point.
fn digits_of(text: u8[:], sig: u8[>..]&) -> i64 {
    var point = 0;
    var seen_point = false;
    var i = 0;
    if text[0] == '-' { i = 1; }
    while i < text.len && text[i] != 'e' {
        if text[i] == '.' {
            seen_point = true;
        } else {
            if sig.len == 0 && text[i] == '0' {
                if seen_point { point -= 1; }
            } else {
                sig.push(text[i]);
                if !seen_point { point += 1; }
            }
        }
        i += 1;
    }
    if i < text.len {
        let e = parse_int(text[i + 1..]);
        point += e;
    }
    while sig.len > 0 && sig[sig.len - 1] == '0' { sig.pop(); }
    return point;
}

fn reads_as(sig: u8[:], point: i64, x: f64) -> bool {
    var t: u8[>..] = [];
    t.append("0.");
    t.append(sig);
    format(t, "e", point);
    let v, ok = parse_flt(t);
    return ok && v == x;
}

// True if x's text reads back as x and is the shortest that does.
fn check(x: f64) -> bool {
    var text: u8[>..] = [];
    format(text, x);
    let v, ok = parse_flt(text);
    if !ok || v != x { return false; }
    var sig: u8[>..] = [];
    var point = digits_of(text, sig);
    if sig.len < 2 { return true; }
    let n = sig.len - 1;
    if reads_as(sig[0..n], point, x) { return false; }
    // Round the cut up: carry through the 9s.
    var up: u8[>..] = [];
    up.append(sig[0..n]);
    var i = n - 1;
    while i >= 0 && up[i] == '9' { up[i] = '0'; i -= 1; }
    if i >= 0 {
        up[i] += 1;
    } else {
        up.clear();
        up.push('1');
        point += 1;
    }
    return !reads_as(up, point, x);
}

fn main() {
    var r = rng { 20261130 };
    var bad = 0;
    var short = 0;
    for step in 40000 {
        let bits = 1 + r.rand_int(53);
        let m = (r.rand_u64() >> (64 - bits)) | 1 << (bits - 1);
        var e = r.rand_int(2046) - 1074;
        if e > 970 { e = 970; }
        let x = m * pow2(e);
        if !check(x) || !check(-x) { bad += 1; if bad < 5 { print("bad ", x); } }
        if bits < 20 { short += 1; }
    }
    print(bad, " ", short > 1000);                                     // 0 true
    // The edges: the least and greatest values, powers of two, 2^53 + 1's neighbours.
    var edges: f64[>..] = [5e-324, 2.2250738585072014e-308, 2.225073858507201e-308,
                           1.7976931348623157e308, 9007199254740993.0, 1e23, 1e22, 0.3, 123456789.0];
    for k in 1..1024 { edges.push(pow2(k)); edges.push(pow2(-k)); }
    var edge_bad = 0;
    for x in edges { if !check(x) { edge_bad += 1; } }
    print(edge_bad);                                                    // 0
}
