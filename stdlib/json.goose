// JSON (RFC 8259; docs/stdlib.md): a writer that appends values to a byte
// builder, a parser that builds a document tree, and a reader that parses
// straight into the caller's own types, the way a serde derive does.

namespace json;

import std;
import binary;
import swar;
import search;
import vsimd;
import derive;
import http;

// --- writing --------------------------------------------------------------------

// s as a JSON string: quoted, with '"', '\' and the control characters
// escaped. Most strings have none of those, and go out in one piece.
fn format_string(out: u8[>..]&, s: u8[:]) {
    out.push('"');
    format_escaped(out, s);
    out.push('"');
}

// An object key and its colon.
fn format_key(out: u8[>..]&, key: u8[:]) {
    out.push('"');
    format_escaped(out, key);
    out.append("\":");
}

// s with its quotes, backslashes and control characters escaped via `search::scan_fast`.
fn format_escaped(out: u8[>..]&, s: u8[:]) {
    var start: i64 = 0;
    var i:     i64 = 0;
    while i < s.len {
        let clean = search::scan_fast(search::LUT_JSON_ESC, s[i..]);
        i += clean;
        if i >= s.len { break; }
        let c = s[i];
        out.append(s[start..i]);
        start = i + 1;
        if c == '"' || c == '\\' { out.push('\\'); out.push(c); }
        else if c == '\n' { out.append("\\n"); }
        else if c == '\r' { out.append("\\r"); }
        else if c == '\t' { out.append("\\t"); }
        else if c == 8 { out.append("\\b"); }
        else if c == 12 { out.append("\\f"); }
        else {
            out.append("\\u00");
            out.push("0123456789abcdef"[c >> 4]);
            out.push("0123456789abcdef"[c & 15]);
        }
        i += 1;
    }
    out.append(s[start..]);
}

fn format_bool(out: u8[>..]&, b: bool) {
    out.append(if b { "true" } else { "false" });
}

fn format_int(out: u8[>..]&, v: i64) {
    format(out, v);
}

// The two digits of each number below 100, so that digits come out of a
// division by 100 two at a time.
let DIGIT_PAIRS = "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

// v as a JSON number: the fewest significant digits that read back as v,
// laid out as serde_json's ryu lays them out: 0.5, 1.0, 123.25, 1e-7,
// 1.5e300, 0.30000000000000004. JSON has no NaN or infinity, so those are
// written as null, as serde_json writes them.
fn format_number(out: u8[>..]&, v: f64) {
    var text: u8[21] = [0; 21];
    let len, point = ryu_digits(v, text[1..]);
    guard len > 0 else { format_other(out, v); return; }
    if v < 0.0 { out.push('-'); }
    lay_out(out, text, len, point);
}

// format_number for v outside ryu_digits' range: the runtime's shortest
// digits, found exactly in big integers, laid out as the others. It is
// called from a guard's else only, which keeps it out of line, off
// format_number's fast path.
fn format_other(out: u8[>..]&, v: f64) {
    if v != v || v - v != 0.0 { out.append("null"); return; }
    if v == 0.0 { out.append(if 1.0 / v < 0.0 { "-0.0" } else { "0.0" }); return; }
    var text: u8[21] = [0; 21];
    var point = 0;
    let len = float_text::shortest_digits(abs(v), text[1..18], point);
    if v < 0.0 { out.push('-'); }
    lay_out(out, text, len, point);
}

// The number 0.d1 d2 ... dlen * 10^point as format_number writes it, the
// digits in text[1..len + 1]: one place in, so that a point can go in front
// of the fraction by moving the digits before it, nearly always one to
// three, out.
inline fn lay_out(out: u8[>..]&, text: u8[21]&, digits: i64, point: i64) {
    var len = digits;
    while text[len] == '0' { len--; }
    if point > 0 && point < len {
        for i in point { text[i] = text[i + 1]; }
        text[point] = '.';
        out.append(text[..len + 1]);
        return;
    }
    let d = text[1..len + 1];
    if point >= len && point <= 16 {
        out.append(d);
        for i in point - len { out.push('0'); }
        out.append(".0");
    } else if point > -5 && point <= 0 {
        out.append("0.");
        for i in -point { out.push('0'); }
        out.append(d);
    } else {
        out.push(d[0]);
        if len > 1 {
            out.push('.');
            out.append(d[1..]);
        }
        out.push('e');
        format_int(out, point - 1);
    }
}

// The digits of the shortest form of |x| into out, with their count and
// the power of ten they are a fraction of, as format_number takes them; a
// count of 0 for |x| outside about [1e-10, 2^51], NaN and the infinities
// included, which format_number handles otherwise. This is ryu's digit
// loop, run on exact values instead of ryu's tables: with |x| = m * 2^-sh
// and k chosen to give |x| * 10^k 18 or 19 digits, |x| * 10^k and the
// bounds of the interval that reads back as x, half an ulp either side (a
// quarter below a power of two), are 4m * 5^k and 2 * 5^k apart in units of
// 2^(k - sh - 2): 128-bit integers, which shifted right give ryu's vr, vp
// and vm, and the bits shifted out whether each is exact. The range is where
// 5^k fits a u64 and the shift is within one.
inline fn ryu_digits(x: f64, out: u8[:]) -> i64, i64 {
    let b = float_text::bits_of(x);
    let be = ((b >> 52) & 0x7FF) as! i64;
    let frac = b & 0xFFFFFFFFFFFFF;
    let k = 17 - (((be - 1023) * 78913) >> 18);     // 17 - floor(log10(2^(be - 1023)))
    let t = 1077 - be - k;                          // sh + 2 - k, sh = 1075 - be
    guard k >= 0 && k <= 27 && t >= 1 && t <= 63 else { return 0, 0; }
    let m = frac | 0x10000000000000;
    let even = (m & 1) == 0;
    let p = float_text::POW5[k];
    let nh, nl = mul_wide(m, p);
    // 4x, and the upper and lower bounds.
    let xh = (nh << 2) | (nl >> 62);
    let xl = nl << 2;
    var uh = xh;
    var ul = xl;
    for i in 2 {
        ul += p;
        if ul < p { uh++; }
    }
    var lh = xh;
    var ll = xl;
    for i in (if frac != 0 { 2 } else { 1 }) {
        if ll < p { lh--; }
        ll -= p;
    }
    let low = ((1 as u64) << t) - 1;
    var vr = (xh << (64 - t)) | (xl >> t);
    var vp = (uh << (64 - t)) | (ul >> t);
    var vm = (lh << (64 - t)) | (ll >> t);
    let digits0 = if vr >= 1000000000000000000 { 19 } else { 18 };
    var vr_exact = (xl & low) == 0;
    var vm_exact = even && (ll & low) == 0;
    if !even && (ul & low) == 0 { vp--; }
    var removed = 0;
    var c: u64 = 0;
    if !vr_exact && !vm_exact {
        // Nearly always neither x * 10^k nor an included lower bound is
        // exact, and the digits dropped only round: ryu's common case, two
        // digits a step first, then one.
        var round_up = false;
        let vp100 = vp / 100;
        let vm100 = vm / 100;
        if vp100 > vm100 {
            let vr100 = vr / 100;
            round_up = vr - 100 * vr100 >= 50;
            vr = vr100;
            vp = vp100;
            vm = vm100;
            removed = 2;
        }
        loop {
            let vp10 = vp / 10;
            let vm10 = vm / 10;
            if vp10 <= vm10 { break; }
            let vr10 = vr / 10;
            round_up = vr - 10 * vr10 >= 5;
            vr = vr10;
            vp = vp10;
            vm = vm10;
            removed++;
        }
        c = vr + (if vr == vm || round_up { 1 } else { 0 });
    } else {
        var last: u64 = 0;
        loop {
            let vp10 = vp / 10;
            let vm10 = vm / 10;
            if vp10 <= vm10 { break; }
            let vr10 = vr / 10;
            vm_exact = vm_exact && vm - 10 * vm10 == 0;
            vr_exact = vr_exact && last == 0;
            last = vr - 10 * vr10;
            vr = vr10;
            vp = vp10;
            vm = vm10;
            removed++;
        }
        if vm_exact {
            loop {
                let vm10 = vm / 10;
                if vm - 10 * vm10 != 0 { break; }
                let vr10 = vr / 10;
                vr_exact = vr_exact && last == 0;
                last = vr - 10 * vr10;
                vr = vr10;
                vp /= 10;
                vm = vm10;
                removed++;
            }
        }
        if vr_exact && last == 5 && vr % 2 == 0 { last = 4; }
        c = vr + (if (vr == vm && !vm_exact) || last >= 5 { 1 } else { 0 });
    }
    var len = digits0 - removed;
    if c >= float_text::POW10_U64[len] { len++; }
    put_digits(out[..len], c);
    return len, len + removed - k;
}

// The decimal digits of v, below 10^out.len, zero-padded to fill out: eight
// at a time from the right, and what is left above them two at a time.
inline fn put_digits(out: u8[:], v: u64) {
    var x = v;
    var i = out.len;
    while i >= 8 {
        put8(out, i - 8, x % 100000000);
        x /= 100000000;
        i -= 8;
    }
    while i >= 2 {
        let r = x % 100;
        x /= 100;
        i -= 2;
        out[i] = DIGIT_PAIRS[2 * r];
        out[i + 1] = DIGIT_PAIRS[2 * r + 1];
    }
    if i == 1 { out[0] = ('0' + x) as! u8; }
}

// v, below 10^8, as 8 digits into out[at..at + 8], all at once: four lanes
// of the 64-bit word split their numbers by multiplying by reciprocals until
// each byte holds one digit.
fn put8(out: u8[:], at: i64, v: u64) {
    let merged = (v / 10000) | ((v % 10000) << 32);
    let top = ((merged * 10486) >> 20) & 0x0000007F0000007F;
    let hundreds = ((merged - 100 * top) << 16) + top;
    var tens = ((hundreds * 103) >> 10) & 0x000F000F000F000F;
    tens += (hundreds - 10 * tens) << 8;
    let w = tens | 0x3030303030303030;
    let o = out[at..at + 8];
    for j in 8 { o[j] = (w >> (8 * j)) as! u8; }
}

// --- streaming writer -----------------------------------------------------------

// Where a Writer is: before a container's first item, after an item, or
// where a value goes with nothing before it (the root, and after a key).
enum json_detail::At { First, Next, Value }

// A streaming JSON writer that appends compact or indented RFC 8259 JSON into
// `out`. Set `indent > 0` for pretty-printed output matching `format_node`.
struct Writer {
    out:      u8[>..]&,
    indent:   i64             = 0,
    depth:    i64             = 0,
    inobject: bool            = false,
    at:       json_detail::At = json_detail::At.Value,
}

fn json_detail::newline(w: json::Writer&) {
    if w.indent > 0 {
        w.out.push('\n');
        for _ in w.depth * w.indent { w.out.push(' '); }
    }
}

fn json_detail::begin_item(w: json::Writer&) {
    if w.at == At.Next { w.out.push(','); }
    newline(w);
}

fn json_detail::begin_value(w: json::Writer&) {
    if w.at != At.Value {
        assert(w.depth > 0 && !w.inobject); // A second root, or a member without a key.
        begin_item(w);
    }
    w.at = At.Next;
}

fn json_detail::write_container<F>(w: json::Writer&, object: bool) {
    begin_value(w);
    let outer = w.inobject;
    w.inobject = object;
    w.out.push(if object { '{' } else { '[' });
    w.depth++;
    w.at = At.First;
    F();
    assert(w.at != At.Value); // A key without a value.
    w.depth--;
    if w.at == At.Next { newline(w); }
    w.out.push(if object { '}' } else { ']' });
    w.inobject = outer;
    w.at = At.Next;
}

fn write_key(w: Writer&, key: const u8[:]) {
    assert(w.inobject && w.at != json_detail::At.Value);
    json_detail::begin_item(w);
    format_key(w.out, key);
    if w.indent > 0 { w.out.push(' '); }
    w.at = json_detail::At.Value;
}

fn write_object<F>(w: Writer&) { json_detail::write_container(w, true, F); }
fn write_array<F>(w: Writer&) { json_detail::write_container(w, false, F); }

fn write_null(w: Writer&) { json_detail::begin_value(w); w.out.append("null"); }
fn write_bool(w: Writer&, b: bool) { json_detail::begin_value(w); format_bool(w.out, b); }
fn write_int(w: Writer&, v: i64) { json_detail::begin_value(w); format_int(w.out, v); }
fn write_u64(w: Writer&, v: u64) { json_detail::begin_value(w); format_uint(w.out, v); }
fn write_number(w: Writer&, v: f64) { json_detail::begin_value(w); format_number(w.out, v); }
fn write_string(w: Writer&, s: const u8[:]) { json_detail::begin_value(w); format_string(w.out, s); }
fn write_raw(w: Writer&, raw_json: const u8[:]) { json_detail::begin_value(w); w.out.append(raw_json); }
fn write_field(w: Writer&, key: const u8[:], v: const u8[:]) { write_key(w, key); write_string(w, v); }
fn write_field(w: Writer&, key: const u8[:], v: i64) { write_key(w, key); write_int(w, v); }
fn write_field(w: Writer&, key: const u8[:], v: u64) { write_key(w, key); write_u64(w, v); }
fn write_field(w: Writer&, key: const u8[:], v: f64) { write_key(w, key); write_number(w, v); }
fn write_field(w: Writer&, key: const u8[:], v: bool) { write_key(w, key); write_bool(w, v); }

// --- scanning -------------------------------------------------------------------

// JSON's white space, all of it at or below ' ', so that the first compare
// settles nearly every byte.
fn is_space(c: u8) -> bool { c <= ' ' && (c == ' ' || c == '\n' || c == '\r' || c == '\t') }

// The first position at or after pos that is not white space (fast path + 8-byte SWAR).
fn skip_space(text: u8[:], pos: i64) -> i64 {
    var p = pos;
    if p < text.len && text[p] > ' ' { return p; }
    let sp = swar::broadcast8(' ');
    let lf = swar::broadcast8('\n');
    let cr = swar::broadcast8('\r');
    let tb = swar::broadcast8('\t');
    while p + 8 <= text.len {
        let w = load_le64(text, p);
        let ws = swar::eq8(w, sp) | swar::eq8(w, lf) | swar::eq8(w, cr) | swar::eq8(w, tb);
        let non_ws = ~ws & swar::H8;
        if non_ws != 0 { return p + swar::first_lane8(non_ws); }
        p += 8;
    }
    while p < text.len && is_space(text[p]) { p++; }
    return p;
}

// Stage-1 simdjson-style fused 64-byte AVX2 + `clmul64` structural scanner:
//   - Single 64B load (`2x u8x32`) for `\`, `"`, and `{ } [ ] : ,` via register-resident `pshufb_u8x32`.
//   - `vsimd::clmul64(unescaped_qt, ~0)` computes 64-bit string mask in 1 PCLMULQDQ instruction.
//   - Expands structural bits into stack `tmp[64]` via `vsimd::mask_to_indices_u32_in` (0 `memset`!).
simd fn scan_structural_simd(text: const u8[:], out: u32[>..]&) {
    assert(text.len < 2147483648);
    // Exact zero-collision 2x16B nibble LUT for `{ } [ ] : ,`:
    //   0x3A ':' (lo=A,hi=3 -> bit 0), 0x5B '[' & 0x7B '{' (lo=B,hi=5,7 -> bit 1),
    //   0x2C ',' (lo=C,hi=2 -> bit 2), 0x5D ']' & 0x7D '}' (lo=D,hi=5,7 -> bit 3).
    let lo_lut = vsimd::u8x32 { v: [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 4, 8, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 4, 8, 0, 0
    ] };
    let hi_lut = vsimd::u8x32 { v: [
        0, 0, 4, 1, 0, 10, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 4, 1, 0, 10, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0
    ] };
    let v_bs   = vsimd::splat_u8x32('\\');
    let v_qt   = vsimd::splat_u8x32('"');
    let v_0f   = vsimd::splat_u8x32(0x0F);
    let v_zero = vsimd::splat_u8x32(0);
    var tmp: u32[64] = [0; 64];
    var prev_escaped: u64 = 0;
    var prev_in_str:  u64 = 0;
    var off:          i64 = 0;
    while off + 64 <= text.len {
        let v0 = vsimd::load_u8x32(text, off);
        let v1 = vsimd::load_u8x32(text, off + 32);
        let bs = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v0, v_bs))
               | ((vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v1, v_bs)) as u64) << 32);
        let qt = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v0, v_qt))
               | ((vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v1, v_qt)) as u64) << 32);
        let in_str, _, next_e, next_in = vsimd::quote_escape_mask64(bs, qt, prev_escaped, prev_in_str);
        prev_escaped = next_e;
        prev_in_str = next_in;
        let s0 = vsimd::pshufb_u8x32(lo_lut, v0 & v_0f) & vsimd::pshufb_u8x32(hi_lut, vsimd::shr4_u8x32(v0));
        let s1 = vsimd::pshufb_u8x32(lo_lut, v1 & v_0f) & vsimd::pshufb_u8x32(hi_lut, vsimd::shr4_u8x32(v1));
        let st_raw = (~vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(s0, v_zero)))
                   | (((~vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(s1, v_zero))) as u64) << 32);
        let st = st_raw & ~in_str;
        if st != 0 {
            let cnt = vsimd::mask_to_indices_u32_in(st, off as! u32, tmp[..]);
            out.append(tmp[..cnt]);
        }
        off += 64;
    }
    var in_s = prev_in_str != 0;
    var esc = prev_escaped != 0 && in_s;
    while off < text.len {
        let c = text[off];
        if esc {
            esc = false;
        } else if c == '\\' && in_s {
            esc = true;
        } else if c == '"' {
            in_s = !in_s;
        } else if !in_s && (c == '{' || c == '}' || c == '[' || c == ']' || c == ':' || c == ',') {
            out.push(off as! u32);
        }
        off += 1;
    }
}

extern fn avx2_json_scan_structural(text: const u8[:], out: u32&, out_cap: i64) -> i64 = "gs_avx2_json_scan_structural";

fn scan_structural(text: const u8[:], out: u32[>..]&) {
    #if !BUILD_RELEASE {
        if text.len >= 64 && text.len <= 16777216 {
            let base = out.len;
            out.resize(base + text.len, 0);
            let cnt = avx2_json_scan_structural(text, out[base], text.len);
            if cnt >= 0 {
                out.resize(base + cnt, 0);
                return;
            }
            out.resize(base, 0);
        }
    }
    scan_structural_simd(text, out);
}

// Updates hybrid 64-bit bitset + overflow stack on a structural brace/bracket token.
// Returns `1` when depth returns to 0, `-1` on mismatched closer, `0` to keep scanning.
fn skip_step_delim(ch: u8, depth: i64&, brace_bits: u64&, deep_stack: u8[>..]&) -> i64 {
    if ch == '{' || ch == '[' {
        if depth < 64 {
            if ch == '{' { brace_bits |= (1 as u64) << (depth as! u64); }
            else { brace_bits &= ~((1 as u64) << (depth as! u64)); }
        } else {
            deep_stack.push(if ch == '{' { 1 } else { 0 });
        }
        depth += 1;
        return 0;
    }
    depth -= 1;
    let expect_brace = if depth < 64 {
        ((brace_bits >> (depth as! u64)) & 1) != 0
    } else {
        let top = deep_stack[deep_stack.len - 1] != 0;
        deep_stack.resize(deep_stack.len - 1, 0);
        top
    };
    if (ch == '}') != expect_brace { return -1; }
    return if depth == 0 { 1 } else { 0 };
}

// Fast AVX2 + `clmul64` depth-0 JSON container (`{...}` or `[...]`) skipper (structural-only,
// for trusted/pre-validated JSON via opt-in `json::skip_unchecked`):
//   - Guards against out-of-string `\` (falling back to exact scalar scan) and supports arbitrary
//     nesting depth (`>= 64` spills cleanly into `deep_stack` with 0 allocs for depth `< 64`).
simd fn skip_container_simd(text: const u8[:], at: i64) -> i64 {
    if at < 0 || at >= text.len || (text[at] != '{' && text[at] != '[') { return -1; }
    let lo_lut = vsimd::u8x32 { v: [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 0, 0
    ] };
    let hi_lut = vsimd::u8x32 { v: [
        0, 0, 0, 0, 0, 3, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 3, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0
    ] };
    let v_bs   = vsimd::splat_u8x32('\\');
    let v_qt   = vsimd::splat_u8x32('"');
    let v_0f   = vsimd::splat_u8x32(0x0F);
    let v_zero = vsimd::splat_u8x32(0);
    var depth:        i64 = 1;
    var brace_bits:   u64 = if text[at] == '{' { 1 } else { 0 };
    var deep_stack:   u8[>..] = [];
    var prev_escaped: u64 = 0;
    var prev_in_str:  u64 = 0;
    var off = at + 1;
    while off + 64 <= text.len {
        let v0 = vsimd::load_u8x32(text, off);
        let v1 = vsimd::load_u8x32(text, off + 32);
        let bs = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v0, v_bs))
               | ((vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v1, v_bs)) as u64) << 32);
        let qt = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v0, v_qt))
               | ((vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v1, v_qt)) as u64) << 32);
        let saved_pe = prev_escaped;
        let saved_is = prev_in_str;
        var escaped: u64 = prev_escaped;
        if bs != 0 {
            let em, next_e = swar::odd_backslash_mask(bs, prev_escaped);
            escaped = em;
            prev_escaped = next_e;
        } else {
            prev_escaped = 0;
        }
        let in_str = vsimd::clmul64(qt & ~escaped, 0xFFFFFFFFFFFFFFFF) ^ prev_in_str;
        // Guard against stray out-of-string `\` (e.g. `{\"a":1}`): drop cleanly to exact scalar loop!
        if (bs & ~in_str) != 0 {
            prev_escaped = saved_pe;
            prev_in_str = saved_is;
            break;
        }
        prev_in_str = ((in_str as! i64) >> 63) as! u64;
        var br = vsimd::structural_mask64_avx2(text, off, lo_lut, hi_lut) & ~in_str;
        while br != 0 {
            let bit = ctz(br);
            let st = skip_step_delim(text[off + bit], depth, brace_bits, deep_stack);
            if st < 0 { return -1; }
            if st > 0 { return off + bit + 1; }
            br &= br - 1;
        }
        off += 64;
    }
    var in_s = prev_in_str != 0;
    var esc = prev_escaped != 0 && in_s;
    while off < text.len {
        let c = text[off];
        if esc {
            esc = false;
        } else if c == '\\' && in_s {
            esc = true;
        } else if c == '"' {
            in_s = !in_s;
        } else if !in_s && (c == '{' || c == '[' || c == '}' || c == ']') {
            let st = skip_step_delim(c, depth, brace_bits, deep_stack);
            if st < 0 { return -1; }
            if st > 0 { return off + 1; }
        }
        off += 1;
    }
    return -1;
}

// Opt-in structural-only SIMD skipper for trusted/pre-validated JSON (`skip()` remains RFC 8259 strict!).
fn skip_unchecked(r: Reader&) {
    if r.error.len > 0 { return; }
    let c = peek(r);
    if c == '{' || c == '[' {
        let end = skip_container_simd(r.text, r.pos);
        if end < 0 { fail(r, "malformed container in skip_unchecked"); return; }
        r.pos = end;
        return;
    }
    skip(r);
}

// The string whose opening quote is at text[at - 1], from its first byte:
// the position of its closing quote, and whether it holds an escape. -1 if
// it is unterminated or holds a raw control character. Escapes are passed
// over unchecked: decode_string or valid_escapes checks them.
fn scan_string(text: u8[:], at: i64) -> i64, bool {
    guard at >= 0 else { return -1, false; }
    var pos = at;
    var escaped = false;
    while pos < text.len {
        // Inline 8-byte SWAR fast path first so short JSON keys/values pay 0 FFI overhead;
        // escalate to AVX2/SSSE3 32B nibble-LUT only when the string continues past 8 clean bytes.
        if pos + 8 <= text.len {
            let w = load_le64(text, pos);
            let bad = swar::lt8(w, swar::broadcast8(0x20))
                    | swar::eq8(w, swar::broadcast8('"'))
                    | swar::eq8(w, swar::broadcast8('\\'));
            if bad != 0 {
                pos += swar::first_lane8(bad);
            } else {
                pos += 8;
                if text.len - pos >= 16 {
                    let hit = search::find_any(search::LUT_JSON_ESC, text[pos..]);
                    if hit < 0 { return -1, false; }
                    pos += hit;
                } else {
                    while pos < text.len {
                        let c = text[pos];
                        if c < 0x20 || c == '"' || c == '\\' { break; }
                        pos += 1;
                    }
                }
            }
        } else {
            while pos < text.len {
                let c = text[pos];
                if c < 0x20 || c == '"' || c == '\\' { break; }
                pos += 1;
            }
        }
        if pos >= text.len { break; }
        let c = text[pos];
        if c == '"' { return pos, escaped; }
        if c == '\\' { escaped = true; pos += 2; continue; }
        return -1, false;
    }
    return -1, false;
}

// Whether every escape in text[from..to], the body of a string, is one of
// \" \\ \/ \b \f \n \r \t \uXXXX (SIMD `find_byte` skip between escapes).
fn valid_escapes(text: u8[:], from: i64, to: i64) -> bool {
    var pos = from;
    while pos < to {
        let hit = find_byte(text[pos..to], '\\');
        if hit < 0 { return true; }
        pos += hit;
        guard pos + 1 < to else { return false; }
        let e = text[pos + 1];
        if e == 'u' {
            guard pos + 6 <= to else { return false; }
            for i in 4 {
                if ascii::hex_value(text[pos + 2 + i]) < 0 { return false; }
            }
            pos += 6;
        } else if e == '"' || e == '\\' || e == '/' || e == 'b' || e == 'f' || e == 'n' || e == 'r' || e == 't' {
            pos += 2;
        } else {
            return false;
        }
    }
    return true;
}

// The escaped string text[at..end] decoded onto the end of out, and false
// if an escape is malformed (bulk-copies unescaped runs via `find_byte`).
fn decode_string(text: u8[:], at: i64, end: i64, out: u8[>..]&) -> const u8[:], bool {
    let first = out.len;
    var pos = at;
    while pos < end {
        let hit = find_byte(text[pos..end], '\\');
        if hit < 0 {
            out.append(text[pos..end]);
            break;
        }
        if hit > 0 {
            out.append(text[pos..pos + hit]);
            pos += hit;
        }
        pos++;
        guard pos < end else { return out[first..], false; }
        let e = text[pos];
        pos++;
        if e == '"' || e == '\\' || e == '/' { out.push(e); }
        else if e == 'n' { out.push('\n'); }
        else if e == 't' { out.push('\t'); }
        else if e == 'r' { out.push('\r'); }
        else if e == 'b' { out.push(8); }
        else if e == 'f' { out.push(12); }
        else if e == 'u' {
            guard pos + 4 <= end else { return out[first..], false; }
            var cp = 0;
            for i in 4 {
                let d = ascii::hex_value(text[pos + i]);
                guard d >= 0 else { return out[first..], false; }
                cp = cp * 16 + d;
            }
            pos += 4;
            // A surrogate pair is two escapes that make one code point; a
            // lone half is kept as the three bytes of its own code.
            if cp >= 0xD800 && cp < 0xDC00 && pos + 6 <= end && text[pos] == '\\' && text[pos + 1] == 'u' {
                var lo = 0;
                for i in 4 {
                    let d = ascii::hex_value(text[pos + 2 + i]);
                    guard d >= 0 else { return out[first..], false; }
                    lo = lo * 16 + d;
                }
                if lo >= 0xDC00 && lo < 0xE000 {
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    pos += 6;
                }
            }
            push_utf8(out, cp);
        }
        else { return out[first..], false; }
    }
    return out[first..], true;
}

// A JSON number, -?(0|[1-9][0-9]*)(.[0-9]+)?([eE][+-]?[0-9]+)?, and where
// it ends; `is_int` when it has neither a fraction nor an exponent and fits
// an i64.
struct Number { value: f64, int: i64, is_int: bool, end: i64 }

// The number starting at text[at], or one with end == at when there is none.
// A number of at most 19 digits, as nearly every number is, is read here,
// rounded by std's float_text::quick; what that leaves open, and any other
// number, is read by scan_number_general.
fn scan_number(text: u8[:], at: i64) -> Number {
    guard at >= 0 else { return Number { value: 0.0, int: 0, is_int: false, end: at }; }
    var pos = at;
    var neg = false;
    if pos < text.len && text[pos] == '-' { neg = true; pos++; }
    let int_start = pos;
    var mant: u64 = 0;
    while pos + 8 <= text.len && pos - int_start <= 11 {
        let w = load_le64(text, pos);
        if !swar::is_eight_digits(w) { break; }
        mant = mant * 100000000 + swar::parse_eight_digits(w);
        pos += 8;
    }
    while pos < text.len && ascii::is_digit(text[pos]) {
        mant = mant * 10 + (text[pos] - '0');
        pos++;
    }
    let int_end = pos;
    let int_digits = int_end - int_start;
    var frac_digits = 0;
    if pos < text.len && text[pos] == '.' {
        pos++;
        let frac_start = pos;
        while pos + 8 <= text.len && int_digits + (pos - frac_start) <= 11 {
            let w = load_le64(text, pos);
            if !swar::is_eight_digits(w) { break; }
            mant = mant * 100000000 + swar::parse_eight_digits(w);
            pos += 8;
        }
        while pos < text.len && ascii::is_digit(text[pos]) {
            mant = mant * 10 + (text[pos] - '0');
            pos++;
        }
        frac_digits = pos - frac_start;
        guard frac_digits > 0 else { return scan_number_general(text, at); }
    }
    guard int_digits > 0 && (int_digits == 1 || text[int_start] != '0')
          && int_digits + frac_digits <= 19 else {
        return scan_number_general(text, at);
    }
    var exp10 = -frac_digits;
    var end = pos;
    if pos < text.len && (text[pos] == 'e' || text[pos] == 'E') {
        let e, exp_end = scan_exponent(text, pos + 1);
        guard exp_end > pos + 1 else { return scan_number_general(text, at); }
        exp10 += e;
        end = exp_end;
    }
    var v, ok = float_text::quick(mant, exp10);
    guard ok else { return scan_number_general(text, at); }
    if neg { v = -v; }
    let is_int = frac_digits == 0 && end == pos && (mant <= MAX_I64 || (neg && mant == MAX_I64 + 1));
    let i = if neg { (0 - mant) as! i64 } else { mant as! i64 };
    return Number { value: v, int: i, is_int: is_int, end: end };
}

// Any number, correctly rounded by std's float_text::nearest.
fn scan_number_general(text: u8[:], at: i64) -> Number {
    let none = Number { value: 0.0, int: 0, is_int: false, end: at };
    guard at >= 0 else { return none; }
    var pos = at;
    var neg = false;
    if pos < text.len && text[pos] == '-' { neg = true; pos++; }
    let int_start = pos;
    while pos < text.len && ascii::is_digit(text[pos]) { pos++; }
    let int_digits = pos - int_start;
    guard int_digits > 0 && (int_digits == 1 || text[int_start] != '0') else { return none; }
    var frac_digits = 0;
    if pos < text.len && text[pos] == '.' {
        pos++;
        let frac_start = pos;
        while pos < text.len && ascii::is_digit(text[pos]) { pos++; }
        frac_digits = pos - frac_start;
        guard frac_digits > 0 else { return none; }
    }
    var end = pos;
    var exp10 = -frac_digits;
    if pos < text.len && (text[pos] == 'e' || text[pos] == 'E') {
        let e, exp_end = scan_exponent(text, pos + 1);
        guard exp_end > pos + 1 else { return none; }
        exp10 += e;
        end = exp_end;
    }
    let mant, taken, dropped = float_text::significant(text, int_start, pos);
    var v = float_text::nearest(text, int_start, pos, exp10, mant, taken, dropped);
    if neg { v = -v; }
    // An integer when every digit was taken and it fits: at most 2^63 - 1,
    // or 2^63 below zero, whose negation wraps to itself.
    let is_int = frac_digits == 0 && end == pos && dropped == 0
                 && (mant <= MAX_I64 || (neg && mant == MAX_I64 + 1));
    let i = if neg { (0 - mant) as! i64 } else { mant as! i64 };
    return Number { value: v, int: i, is_int: is_int, end: end };
}

let MAX_I64: u64 = 9223372036854775807;

// The exponent that follows the 'e' at text[at - 1], and where it ends;
// end == at when it has no digits.
fn scan_exponent(text: u8[:], at: i64) -> i64, i64 {
    var pos = at;
    var neg = false;
    if pos < text.len && (text[pos] == '-' || text[pos] == '+') {
        neg = text[pos] == '-';
        pos++;
    }
    let start = pos;
    var e = 0;
    while pos < text.len && ascii::is_digit(text[pos]) {
        if e < 100000 { e = e * 10 + (text[pos] - '0'); }
        pos++;
    }
    if pos == start { return 0, at; }
    if neg { e = -e; }
    return e, pos;
}

// --- the document tree ----------------------------------------------------------

// A document is one grow-only pool of fixed-size nodes in text order. A
// node is a link to its next sibling, a link to its first child (null but
// in a container), its key (empty in an array) and its value. Keys and
// strings are views of the text they were parsed from, or of the caller's
// buffer for those that held escapes, so nodes are all one size and nothing
// is copied into them. Links are 4-byte self-relative offsets.
struct Node { next: Node&<u32>?, first: Node&<u32>?, key: const u8[:], val: Value }

enum Value {
    Null,
    Bool { v: bool },
    Int { v: i64 },
    Num { v: f64 },
    Str { s: const u8[:] },
    Arr { count: i64 },
    Obj { count: i64 },
}

// Append one parsed value. The root may itself be an object member or
// array element: only follow a sibling while inside an open container.
fn format_node(out: u8[>..]&, n: Node&, indent: i64 = 0) {
    if indent < 0 { abort("json: negative indentation"); }
    var parents: Node&[>..<] = [];
    var cur .= n;

    fn newline() {
        if indent > 0 {
            out.push('\n');
            for i in parents.len {
                for j in indent { out.push(' '); }
            }
        }
    }

    // decode_string keeps lone UTF-16 surrogates as three bytes. Put
    // them back into escape form rather than writing ill-formed UTF-8.
    fn string(s: const u8[:]) {
        out.push('"');
        var start = 0;
        var pos = 0;
        while pos < s.len {
            let k = find_byte(s[pos..], 0xed);
            if k < 0 { break; }
            let i = pos + k;
            if s.len - i < 3 { break; }
            let b = s[i + 1];
            let d = s[i + 2];
            if b >= 0xa0 && b <= 0xbf && d >= 0x80 && d <= 0xbf {
                format_escaped(out, s[start..i]);
                out.append("\\u");
                format_uint(out, 0xd000 | ((b & 63) as u64 << 6) | (d & 63), 16);
                start = i + 3;
                pos = i + 3;
            } else {
                pos = i + 1;
            }
        }
        format_escaped(out, s[start..]);
        out.push('"');
    }

    loop {
        if parents.len > 0 {
            newline();
            match parents[parents.len - 1].val {
                Obj => {
                    string(cur.key);
                    out.push(':');
                    if indent > 0 { out.push(' '); }
                },
                _ => {},
            }
        }
        match cur.val {
            Null => { out.append("null"); },
            Bool b => { format_bool(out, b.v); },
            Int i => { format_int(out, i.v); },
            Num x => { format_number(out, x.v); },
            Str s => { string(s.s); },
            Arr => { out.push('['); },
            Obj => { out.push('{'); },
        }
        let child = cur.first;
        if child {
            parents.push(cur);
            cur .= child;
            continue;
        }
        // A leaf (or an empty container) finishes its ancestors up to
        // the next sibling, or the end of the chosen subtree.
        loop {
            match cur.val {
                Arr => { out.push(']'); },
                Obj => { out.push('}'); },
                _ => {},
            }
            if parents.len == 0 { return; }
            let next = cur.next;
            if next {
                out.push(',');
                cur .= next;
                break;
            }
            cur .= parents.pop();
            newline();
        }
    }
}

// A container the parser is inside of: its node, its last child so far and
// how many it has, and whether it is an object.
struct Open { node: Node?, last: Node?, count: i64, is_obj: bool }

// parse's result for text that stops being JSON at byte pos.
fn parse_error(what: const u8[:], pos: i64) -> Node?, u8[>..] { return null, str("json: ", what, " at byte ", pos); }

// Parses text into doc and returns the root, or null and a message naming
// the byte where the text stops being JSON. Strings with escapes are
// decoded onto `decoded`. The parse is one loop over the values in text
// order, with the innermost container in locals and the ones around it on
// a stack. Each node is linked from its previous sibling, or its parent,
// as it is pushed.
fn parse(text: u8[:], doc: Node[>..]&, decoded: u8[>..]&) -> Node?, u8[>..] {
    var pos = 0;
    var root:   Node? = null;
    var parent: Node? = null;       // the innermost container,
    var last:   Node? = null;       // its last child so far,
    var count = 0;                  // how many it has,
    var is_obj = false;             // and whether it is an object
    var outer: Open[>..<] = [];     // the containers around it, innermost last
    var member = false;             // whether the value at the cursor has a key

    // The string whose opening quote is at pos: a slice of the text, or of
    // `decoded` when it holds escapes.
    fn string() -> const u8[:] {
        let start = pos + 1;
        let end, escaped = scan_string(text, start);
        if end >= 0 {
            pos = end + 1;
            if !escaped { return text[start..end]; }
            let s, ok = decode_string(text, start, end, decoded);
            if ok { return s; }
        }
        return parse_error("bad string", pos) from parse;
    }

    // An object member's key and its colon.
    fn member_key() -> const u8[:] {
        pos = skip_space(text, pos);
        guard pos < text.len && text[pos] == '"' else { return parse_error("expected a key", pos) from parse; }
        let k = string();
        pos = skip_space(text, pos);
        guard pos < text.len && text[pos] == ':' else { return parse_error("expected ':'", pos) from parse; }
        pos++;
        return k;
    }

    // The value at pos, c its first byte; a container's count is filled in
    // when it closes.
    fn value(c: u8) -> Value {
        if c == '{' { return Value.Obj { count: 0 }; }
        if c == '[' { return Value.Arr { count: 0 }; }
        if c == '"' { return Value.Str { s: string() }; }
        if c == 't' {
            guard pos + 4 <= text.len && load_le32(text, pos) == 0x65757274 else { return parse_error("expected a value", pos) from parse; }
            pos += 4;
            return Value.Bool { v: true };
        }
        if c == 'f' {
            guard pos + 5 <= text.len && load_le32(text, pos + 1) == 0x65736C61 else { return parse_error("expected a value", pos) from parse; }
            pos += 5;
            return Value.Bool { v: false };
        }
        if c == 'n' {
            guard pos + 4 <= text.len && load_le32(text, pos) == 0x6C6C756E else { return parse_error("expected a value", pos) from parse; }
            pos += 4;
            return Value.Null;
        }
        let n = scan_number(text, pos);
        guard n.end > pos else {
            let what = if c == '-' || ascii::is_digit(c) { "bad number" } else { "expected a value" };
            return parse_error(what, pos) from parse;
        }
        pos = n.end;
        if n.is_int { return Value.Int { v: n.int }; }
        return Value.Num { v: n.value };
    }

    loop {
        let key = if member { member_key() } else { "" };
        pos = skip_space(text, pos);
        guard pos < text.len else { return parse_error("unexpected end of input", pos); }
        let c = text[pos];
        let val = value(c);
        let node .= doc.push(Node { next: null, first: null, key: key, val: val });
        if last { last.next .= node; } else if parent { parent.first .= node; } else { root .= node; }
        last .= node;
        count++;
        if c == '{' || c == '[' {
            outer.push(Open { node: parent, last: last, count: count, is_obj: is_obj });
            parent .= node;
            last .= null;
            count = 0;
            is_obj = c == '{';
            pos = skip_space(text, pos + 1);
            if pos >= text.len || text[pos] != (if is_obj { '}' } else { ']' }) {
                member = is_obj;
                continue;
            }
        } else {
            pos = skip_space(text, pos);
        }
        // Past a value: each close bracket completes the innermost container,
        // and a comma starts the next value.
        var more = false;
        while outer.len > 0 && pos < text.len {
            let d = text[pos];
            if d == ',' { pos++; more = true; break; }
            guard d == (if is_obj { '}' } else { ']' }) else {
                return parse_error(if is_obj { "expected ',' or '}'" } else { "expected ',' or ']'" }, pos);
            }
            pos++;
            if parent { parent.val = if is_obj { Value.Obj { count: count } } else { Value.Arr { count: count } }; }
            let o = outer[outer.len - 1];
            outer.pop();
            parent .= o.node;
            last .= o.last;
            count = o.count;
            is_obj = o.is_obj;
            pos = skip_space(text, pos);
        }
        if more { member = is_obj; continue; }
        guard outer.len == 0 else { return parse_error(if is_obj { "unclosed object" } else { "unclosed array" }, pos); }
        guard pos == text.len else { return parse_error("trailing input", pos); }
        return root, str("");
    }
}

// The first member of object n named key; null if there is none, or if n
// is no object or null itself, so that lookups chain.
fn member(n: Node?, key: u8[:]) -> Node? {
    guard n else { return null; }
    match n.val {
        Obj => {},
        _ => { return null; },
    }
    var c = n.first;
    while c {
        if c.key == key { return c; }
        c .= c.next;
    }
    return null;
}

// F(child) for each element of an array or member of an object, in order.
fn each<F>(n: Node&) {
    var c = n.first;
    while c {
        F(c);
        c .= c.next;
    }
}

// A number's value as an f64; false for anything else.
fn as_f64(n: Node?) -> f64, bool {
    guard n else { return 0.0, false; }
    match n.val {
        Num x => { return x.v, true; },
        Int i => { return i.v, true; },
        _ => { return 0.0, false; },
    }
}

// An integer's value; false for anything else, a number with a fraction or
// an exponent included.
fn as_i64(n: Node?) -> i64, bool {
    guard n else { return 0, false; }
    match n.val {
        Int i => { return i.v, true; },
        _ => { return 0, false; },
    }
}

fn as_bool(n: Node?) -> bool, bool {
    guard n else { return false, false; }
    match n.val {
        Bool b => { return b.v, true; },
        _ => { return false, false; },
    }
}

// A string's text, a view of the parsed text or of `decoded`; false for
// anything else.
fn as_string(n: Node?) -> const u8[:], bool {
    guard n else { return "", false; }
    match n.val {
        Str t => { return t.s, true; },
        _ => { return "", false; },
    }
}

// --- reading into the caller's types --------------------------------------------

// A cursor over JSON text for parsers that map it straight onto their own
// types: `each_member` and `each_element` walk a container and hand each
// member or element to a block, which reads it with `read_number`,
// `read_string` and the rest, or passes it over with `skip`. A read that
// meets malformed text records what it expected and where, and moves the
// cursor to the end of the text, so that every read after it fails too and
// every loop ends: the parser checks once, with `finish`, when it is done.
struct Reader { text: const u8[:], pos: i64 = 0, error: const u8[:] = "", error_at: i64 = 0 }

fn reader(text: const u8[:]) -> Reader { Reader { text: text, .. } }

fn fail(r: Reader&, what: const u8[:]) {
    if r.error.len == 0 {
        r.error = what;
        r.error_at = r.pos;
    }
    r.pos = r.text.len;
}

// Whether the text was read without an error and holds nothing but white
// space after what was read; records "trailing input" if it holds more.
fn finish(r: Reader&) -> bool {
    if r.error.len > 0 { return false; }
    peek(r);
    if r.pos < r.text.len { fail(r, "trailing input"); return false; }
    return true;
}

// The error as a message: "json: <what> at byte <n>".
fn message(r: Reader&) -> u8[>..] { str("json: ", r.error, " at byte ", r.error_at) }

// The next byte that is not white space, not consumed; 0 at the end.
fn peek(r: Reader&) -> u8 {
    r.pos = skip_space(r.text, r.pos);
    return if r.pos < r.text.len { r.text[r.pos] } else { 0 };
}

fn read_number(r: Reader&) -> f64 {
    let at = skip_space(r.text, r.pos);
    let n = scan_number(r.text, at);
    r.pos = at;
    if n.end == at { fail(r, "expected a number"); return 0.0; }
    r.pos = n.end;
    return n.value;
}

// A number with neither a fraction nor an exponent that fits an i64.
fn read_int(r: Reader&) -> i64 {
    let at = skip_space(r.text, r.pos);
    let n = scan_number(r.text, at);
    r.pos = at;
    if n.end == at || !n.is_int { fail(r, "expected an integer"); return 0; }
    r.pos = n.end;
    return n.int;
}

// A non-negative integer with neither a fraction nor an exponent covering full `u64` range
// (`0..=18446744073709551615`), without `i64::MAX` truncation.
fn read_u64(r: Reader&) -> u64 {
    let at = skip_space(r.text, r.pos);
    r.pos = at;
    if at >= r.text.len || r.text[at] < '0' || r.text[at] > '9' {
        fail(r, "expected an unsigned integer");
        return 0;
    }
    var p = at;
    if r.text[p] == '0' {
        p += 1;
        if p < r.text.len && ((r.text[p] >= '0' && r.text[p] <= '9') ||
                              r.text[p] == '.' || r.text[p] == 'e' || r.text[p] == 'E') {
            fail(r, "expected an unsigned integer");
            return 0;
        }
        r.pos = p;
        return 0;
    }
    var acc: u64 = 0;
    while p < r.text.len && r.text[p] >= '0' && r.text[p] <= '9' {
        let d = (r.text[p] - '0') as u64;
        if acc > 1844674407370955161 || (acc == 1844674407370955161 && d > 5) {
            fail(r, "u64 out of range");
            return 0;
        }
        acc = acc * 10 + d;
        p += 1;
    }
    if p < r.text.len && (r.text[p] == '.' || r.text[p] == 'e' || r.text[p] == 'E') {
        fail(r, "expected an unsigned integer");
        return 0;
    }
    r.pos = p;
    return acc;
}

fn read_bool(r: Reader&) -> bool {
    let c = peek(r);
    if c == 't' { word(r, "true"); return r.error.len == 0; }
    if c == 'f' { word(r, "false"); return false; }
    fail(r, "expected true or false");
    return false;
}

// A string without escapes as a slice of the text; one with escapes is
// decoded onto `scratch` and returned as a slice of that.
fn read_string(r: Reader&, scratch: u8[>..]&) -> const u8[:] {
    if peek(r) != '"' { fail(r, "expected a string"); return ""; }
    let start = r.pos + 1;
    let end, escaped = scan_string(r.text, start);
    if end < 0 { fail(r, "bad string"); return ""; }
    r.pos = end + 1;
    if !escaped { return r.text[start..end]; }
    let s, ok = decode_string(r.text, start, end, scratch);
    if !ok {
        r.pos = start - 1;
        fail(r, "bad escape");
    }
    return s;
}

// F(key) for each member of the object at the cursor; F reads the value.
// Keys are handed over as written, so one with escapes in it never equals
// a plain one.
fn each_member<F>(r: Reader&) {
    if peek(r) != '{' { fail(r, "expected '{'"); return; }
    r.pos++;
    if peek(r) == '}' { r.pos++; return; }
    loop {
        if peek(r) != '"' { fail(r, "expected a key"); return; }
        let start = r.pos + 1;
        let end, escaped = scan_string(r.text, start);
        if end < 0 || (escaped && !valid_escapes(r.text, start, end)) { fail(r, "bad string"); return; }
        r.pos = end + 1;
        if peek(r) != ':' { fail(r, "expected ':'"); return; }
        r.pos++;
        F(r.text[start..end]);
        let c = peek(r);
        if c == ',' { r.pos++; continue; }
        if c == '}' { r.pos++; } else { fail(r, "expected ',' or '}'"); }
        return;
    }
}

// Like `each_member`, but decodes escaped JSON object keys into `kbuf` when escapes are present
// (zero allocation on the common unescaped key path).
fn each_member_decoded<F>(r: Reader&) {
    if peek(r) != '{' { fail(r, "expected '{'"); return; }
    r.pos++;
    if peek(r) == '}' { r.pos++; return; }
    var kbuf: u8[>..] = [];
    loop {
        if peek(r) != '"' { fail(r, "expected a key"); return; }
        let start = r.pos + 1;
        let end, escaped = scan_string(r.text, start);
        if end < 0 { fail(r, "bad string"); return; }
        if !escaped {
            r.pos = end + 1;
            if peek(r) != ':' { fail(r, "expected ':'"); return; }
            r.pos++;
            F(r.text[start..end]);
        } else {
            kbuf.clear();
            let dec, ok = decode_string(r.text, start, end, kbuf);
            if !ok { r.pos = start - 1; fail(r, "bad escape"); return; }
            r.pos = end + 1;
            if peek(r) != ':' { fail(r, "expected ':'"); return; }
            r.pos++;
            F(dec);
        }
        if r.error.len > 0 { return; }
        let c = peek(r);
        if c == ',' { r.pos++; continue; }
        if c == '}' { r.pos++; } else { fail(r, "expected ',' or '}'"); }
        return;
    }
}
// F() for each element of the array at the cursor; F reads the element.
fn each_element<F>(r: Reader&) {
    if peek(r) != '[' { fail(r, "expected '['"); return; }
    r.pos++;
    if peek(r) == ']' { r.pos++; return; }
    loop {
        F();
        let c = peek(r);
        if c == ',' { r.pos++; continue; }
        if c == ']' { r.pos++; } else { fail(r, "expected ',' or ']'"); }
        return;
    }
}

fn word(r: Reader&, w: u8[:]) {
    if r.pos + w.len <= r.text.len && r.text[r.pos..r.pos + w.len] == w { r.pos += w.len; }
    else { fail(r, "expected a value"); }
}

// Passes over the value at the cursor, checking that it is well formed.
// A string, the value most often passed over, is scanned here; anything
// else goes through skip_value's loop.
fn skip(r: Reader&) {
    if peek(r) != '"' { skip_value(r); return; }
    let end, escaped = scan_string(r.text, r.pos + 1);
    if end < 0 || (escaped && !valid_escapes(r.text, r.pos + 1, end)) { fail(r, "bad string"); return; }
    r.pos = end + 1;
}

// skip for any value: one loop over the values in it, with the containers
// around the cursor on a stack.
fn skip_value(r: Reader&) {
    var open: bool[>..<] = [];      // the containers around the cursor, true for an object
    var member = false;             // whether the value at the cursor has a key
    loop {
        if member {
            if peek(r) != '"' { fail(r, "expected a key"); return; }
            let end, escaped = scan_string(r.text, r.pos + 1);
            if end < 0 || (escaped && !valid_escapes(r.text, r.pos + 1, end)) { fail(r, "bad string"); return; }
            r.pos = end + 1;
            if peek(r) != ':' { fail(r, "expected ':'"); return; }
            r.pos++;
        }
        let c = peek(r);
        if c == '{' || c == '[' {
            r.pos++;
            open.push(c == '{');
            if peek(r) != (if c == '{' { '}' } else { ']' }) {
                member = c == '{';
                continue;
            }
            r.pos++;
            open.pop();
        } else if c == '"' {
            let end, escaped = scan_string(r.text, r.pos + 1);
            if end < 0 || (escaped && !valid_escapes(r.text, r.pos + 1, end)) { fail(r, "bad string"); return; }
            r.pos = end + 1;
        } else if c == 't' {
            if r.pos + 4 <= r.text.len && load_le32(r.text, r.pos) == 0x65757274 { r.pos += 4; }
            else { fail(r, "expected a value"); }
        } else if c == 'f' {
            if r.pos + 5 <= r.text.len && load_le32(r.text, r.pos + 1) == 0x65736C61 { r.pos += 5; }
            else { fail(r, "expected a value"); }
        } else if c == 'n' {
            if r.pos + 4 <= r.text.len && load_le32(r.text, r.pos) == 0x6C6C756E { r.pos += 4; }
            else { fail(r, "expected a value"); }
        } else if c == '-' || ascii::is_digit(c) {
            read_number(r);
        } else {
            fail(r, "expected a value");
            return;
        }
        // Past a value: each close bracket ends the innermost container,
        // and a comma starts the next value.
        member = false;
        loop {
            if open.len == 0 { return; }
            let in_obj = open[open.len - 1];
            let d = peek(r);
            if d == ',' {
                r.pos++;
                member = in_obj;
                break;
            }
            if d != (if in_obj { '}' } else { ']' }) {
                fail(r, if in_obj { "expected ',' or '}'" } else { "expected ',' or ']'" });
                return;
            }
            r.pos++;
            open.pop();
        }
    }
}

// --- derived reading and writing --------------------------------------------------
//
// `read<T>` and `write<T>` map JSON onto the caller's types with no code of
// their own to write: the walks over `fields<T>` and `variants<E>` are
// derive.goose's, shared with every other notation. JSON is two types, `Json`
// for reading and `Out` for writing, and the primitives and the few things the
// walks ask of a format (derive.goose lists them) are overloads on them.
// These names are global (`fn ::`), like std's `hash`: the overloads a program
// declares for its own types sit in the same set as the primitives, and a
// derived function finds them there. A struct or an enum opts in with a line for
// each direction, since two derived overloads that are generic over any type
// would be ambiguous:
//
//     fn ::read_value<F>(f: F&, v: S&) { derive::read_struct(f, v); }
//     fn ::write_value<F>(f: F&, v: S&) { derive::write_struct(f, v); }
//
// (`read_enum` and `write_enum` for an enum.) A struct is an object, in any key
// order: a member that is not a field is skipped, and a field the text does not
// mention keeps the value it had. An enum's variant with fields is
// `{"name": {fields}}`, and one without is `"name"`. Growable arrays are JSON
// arrays; a `u8[>..]` is a string (a final field, since a growable is) and any
// byte slice is one when written; every integer type is a number that fits it.

struct Json { r: Reader }
struct Out { out: u8[>..]& }

// Reads a T from the text into v, which keeps the value it had where the text
// leaves a field out; true if the text was one JSON value of that shape, else
// false and the message, which names the byte.
fn read<T>(text: const u8[:], v: T&) -> bool, u8[>..] {
    var f = Json { r: reader(text) };
    read_value(f, v);
    if !finish(f.r) { return false, message(f.r); }
    return true, [];
}

// Appends v to out as JSON.
fn write<T>(out: u8[>..]&, v: T&)
    #requires !holds_note<T, "secret">, "cannot JSON-serialize a value holding #secret"
{
    var f = Out { out };
    write_value(f, v);
}

// Canonical ONE-way zero-boilerplate JSON encoder (`json::encode<T>`):
// - Rejects any type transitively holding `#secret` at compile time.
// - Emits compile-time literal `,"field":` struct keys directly without runtime escape scanning.
// - Recurses automatically across primitives, strings, slices/arrays, structs, and enums.
fn encode_val(out: u8[>..]&, v: i8) { format_int(out, v); }
fn encode_val(out: u8[>..]&, v: i16) { format_int(out, v); }
fn encode_val(out: u8[>..]&, v: i32) { format_int(out, v); }
fn encode_val(out: u8[>..]&, v: i64) { format_int(out, v); }
fn encode_val(out: u8[>..]&, v: u8) { format(out, v); }
fn encode_val(out: u8[>..]&, v: u16) { format(out, v); }
fn encode_val(out: u8[>..]&, v: u32) { format(out, v); }
fn encode_val(out: u8[>..]&, v: u64) { format(out, v); }
fn encode_val(out: u8[>..]&, v: f32) { format_number(out, v); }
fn encode_val(out: u8[>..]&, v: f64) { format_number(out, v); }
fn encode_val(out: u8[>..]&, v: bool) { format_bool(out, v); }
fn encode_val(out: u8[>..]&, v: const u8[:]) { format_string(out, v); }
fn encode_val(out: u8[>..]&, v: const u8[>..]&) { format_string(out, v[..]); }
fn encode_val(out: u8[>..]&, v: const u8[]&) { format_string(out, v[..]); }

pure inline fn struct_field_count<T>() -> i64 {
    var n: i64 = 0;
    const for <N, A> in fields<T> { n += 1; }
    return n;
}

pure inline fn struct_field_index<T>(name: const u8[:]) -> i64 {
    var i: i64 = 0;
    const for <N, A> in fields<T> {
        if name == N { return i; }
        i += 1;
    }
    return -1;
}

pure inline fn struct_req_mask64<T>() -> u64 {
    var m: u64 = 0;
    var i: i64 = 0;
    const for <N, A> in fields<T> {
        const if !has_default<A> {
            if i < 64 { m |= (1 as u64) << (i as! u64); }
        }
        i += 1;
    }
    return m;
}

pure inline fn struct_has_extra_req<T>() -> bool {
    var i: i64 = 0;
    const for <N, A> in fields<T> {
        const if !has_default<A> {
            if i >= 64 { return true; }
        }
        i += 1;
    }
    return false;
}

// Static-key JSON struct encoder (O(K) codegen, constant-folded under -O2/-O3).
fn encode_fields<T>(out: u8[>..]&, v: const T&)
    #requires !holds_note<T, "secret">, "cannot JSON-serialize a value holding #secret"
{
    if struct_field_count<T>() == 0 {
        out.append("{}");
        return;
    }
    var fi: i64 = 0;
    const for <N, F> in fields<T> {
        if fi == 0 {
            out.append("{\"");
        } else {
            out.append(",\"");
        }
        out.append(N);
        out.append("\":");
        encode_val(out, v.F);
        fi += 1;
    }
    out.push('}');
}

fn encode_val<T>(out: u8[>..]&, v: const T&)
    #requires !holds_note<T, "secret">, "cannot JSON-serialize a value holding #secret"
{
    const if is_struct<T> {
        encode_fields(out, v);
    } else const if is_enum<T> {
        match v {
            const for <N, V> in variants<T> {
                V p => {
                    var has_fields = false;
                    const for <M, A> in fields<V> { has_fields = true; }
                    if !has_fields {
                        out.push('"');
                        out.append(N);
                        out.push('"');
                    } else {
                        out.append("{\"");
                        out.append(N);
                        out.append("\":");
                        encode_fields(out, p);
                        out.push('}');
                    }
                },
            },
        }
    } else {
        out.push('[');
        var first = true;
        for item in v {
            if !first { out.push(','); }
            first = false;
            encode_val(out, item);
        }
        out.push(']');
    }
}

fn encode<T>(out: u8[>..]&, v: const T&)
    #requires !holds_note<T, "secret">, "cannot JSON-serialize a value holding #secret"
{
    encode_val(out, v);
}

// ---- Canonical ONE-Way Strict Typed JSON Decoder (`json::decode<T>`) ----
// - Zero user boilerplate (recursively decodes structs, enums, arrays, strings, full-range `u64`).
// - Compile-time `key.len` + first-byte dispatch (2-4x faster than linear `memcmp`).
// - Fail-closed required-field bitmask (`!has_default<A>`) & unknown-key rejection by default.
// - `skip_unknown = true` skips unknown values while validating full RFC 8259 syntax via `skip`.
// - 32-deep JSONPath error context (`$.user.items[2].port: expected an integer at byte 48`).

root struct StrictJson {
    r:            Reader,
    strict:       bool      = true,
    skip_unknown: bool      = false,
    track_path:   bool      = false,
    depth:        i64       = 0,
    path_lens:    i32[>..]  = [],
    path_buf:     u8[>..]   = [],
}

fn strict_push_byte(s: StrictJson&, b: u8) {
    if s.path_buf.len < 512 { s.path_buf.push(b); }
}

fn strict_push_bytes(s: StrictJson&, bytes: const u8[:]) {
    let room = 512 - s.path_buf.len;
    if room <= 0 { return; }
    let take = if bytes.len < room { bytes.len } else { room };
    s.path_buf.append(bytes[..take]);
}

inline fn strict_push_member(s: StrictJson&, name: const u8[:]) {
    if !s.track_path { return; }
    if s.depth >= 0 && s.depth < 32 {
        if s.path_lens.len <= s.depth { s.path_lens.resize(s.depth + 1, 0); }
        s.path_lens[s.depth] = s.path_buf.len as! i32;
        strict_push_byte(s, '.');
        strict_push_bytes(s, name);
    }
    s.depth += 1;
}

inline fn strict_push_elem(s: StrictJson&, idx: i64) {
    if !s.track_path { return; }
    if s.depth >= 0 && s.depth < 32 {
        if s.path_lens.len <= s.depth { s.path_lens.resize(s.depth + 1, 0); }
        s.path_lens[s.depth] = s.path_buf.len as! i32;
        strict_push_byte(s, '[');
        var dig: u8[24] = [0; 24];
        var n: i64 = 0;
        var v = idx;
        if v <= 0 {
            dig[0] = '0';
            n = 1;
        } else {
            while v > 0 && n < 24 {
                dig[n] = ('0' + (v % 10)) as! u8;
                v /= 10;
                n += 1;
            }
        }
        var k = n - 1;
        while k >= 0 {
            strict_push_byte(s, dig[k]);
            k -= 1;
        }
        strict_push_byte(s, ']');
    }
    s.depth += 1;
}

inline fn strict_pop(s: StrictJson&) {
    if !s.track_path { return; }
    if s.depth <= 0 { return; }
    s.depth -= 1;
    if s.r.error.len == 0 && s.depth < s.path_lens.len {
        s.path_buf.resize(s.path_lens[s.depth] as i64, 0);
    }
}

fn strict_error_msg(s: const StrictJson&) -> u8[>..] {
    if s.path_buf.len > 0 {
        return str("json: $", s.path_buf[..], ": ", s.r.error, " at byte ", s.r.error_at);
    }
    return str("json: ", s.r.error, " at byte ", s.r.error_at);
}

fn decode_ranged(s: StrictJson&, lo: i64, hi: i64) -> i64 {
    let x = read_int(s.r);
    if s.r.error.len == 0 && (x < lo || x > hi) { fail(s.r, "integer out of range"); return 0; }
    return x;
}

fn decode_val(s: StrictJson&, v: i8&) { v = decode_ranged(s, -128, 127) as! i8; }
fn decode_val(s: StrictJson&, v: i16&) { v = decode_ranged(s, -32768, 32767) as! i16; }
fn decode_val(s: StrictJson&, v: i32&) { v = decode_ranged(s, -2147483648, 2147483647) as! i32; }
fn decode_val(s: StrictJson&, v: i64&) { v = read_int(s.r); }
fn decode_val(s: StrictJson&, v: u8&) { v = decode_ranged(s, 0, 255) as! u8; }
fn decode_val(s: StrictJson&, v: u16&) { v = decode_ranged(s, 0, 65535) as! u16; }
fn decode_val(s: StrictJson&, v: u32&) { v = decode_ranged(s, 0, 4294967295) as! u32; }
fn decode_val(s: StrictJson&, v: u64&) { v = read_u64(s.r); }
fn decode_val(s: StrictJson&, v: f32&) {
    let x = read_number(s.r);
    if s.r.error.len == 0 && (x < -3.4028234663852886e38 || x > 3.4028234663852886e38) {
        fail(s.r, "f32 out of range");
        v = 0.0;
        return;
    }
    v = x as f32;
}
fn decode_val(s: StrictJson&, v: f64&) {
    let x = read_number(s.r);
    if s.r.error.len == 0 && (x != x || (x - x) != 0.0) {
        fail(s.r, "non-finite f64");
        v = 0.0;
        return;
    }
    v = x;
}
fn decode_val(s: StrictJson&, v: bool&) { v = read_bool(s.r); }

fn decode_val(s: StrictJson&, v: u8[>..]&) {
    v.clear();
    let txt = read_string(s.r, v);
    if s.r.error.len == 0 && v.len == 0 { v.append(txt); }
}

fn decode_val(s: StrictJson&, v: u8[][>..]&) {
    v.clear();
    var idx: i64 = 0;
    each_element(s.r) {
        if s.r.error.len == 0 {
            strict_push_elem(s, idx);
            var tmp: u8[>..] = [];
            let txt = read_string(s.r, tmp);
            strict_pop(s);
            if s.r.error.len == 0 {
                if tmp.len == 0 { tmp.append(txt); }
                v.push(str(tmp[..]));
            }
        }
        idx += 1;
    };
}

// Separate overload required because `u8[>..]` is non-fixed and cannot use `default<E>()`.
fn decode_val(s: StrictJson&, v: u8[>..][>..]&) {
    v.clear();
    var idx: i64 = 0;
    each_element(s.r) {
        if s.r.error.len == 0 {
            strict_push_elem(s, idx);
            var item: u8[>..] = [];
            decode_val(s, item);
            strict_pop(s);
            if s.r.error.len == 0 { v.push(item); }
        }
        idx += 1;
    };
}

fn decode_array<E>(s: StrictJson&, v: E[>..]&) {
    v.clear();
    var idx: i64 = 0;
    each_element(s.r) {
        if s.r.error.len == 0 {
            strict_push_elem(s, idx);
            var elem = default<E>();
            decode_val(s, elem);
            strict_pop(s);
            if s.r.error.len == 0 { v.push(elem); }
        }
        idx += 1;
    };
}

fn decode_struct<T>(s: StrictJson&, v: T&) {
    var seen_mask: u64 = 0;
    if struct_field_count<T>() <= 64 {
        // O(1) compiler-emitted `switch(slen)` + byte-trie + `gs_pm_le64` key dispatch (zero `seen_extra` codegen!).
        each_member_decoded(s.r) { key =>
            match key {
                const for <N, A> in fields<T> {
                    N => {
                        let fi = struct_field_index<T>(N);
                        let bit: u64 = (1 as u64) << (fi as! u64);
                        if s.strict && (seen_mask & bit) != 0 {
                            strict_push_member(s, N);
                            fail(s.r, "duplicate field");
                            strict_pop(s);
                        } else {
                            seen_mask |= bit;
                            strict_push_member(s, N);
                            decode_val(s, v.A);
                            strict_pop(s);
                        }
                    },
                },
                _ => {
                    if s.skip_unknown {
                        skip(s.r);
                    } else {
                        strict_push_member(s, key);
                        fail(s.r, "unknown field");
                        strict_pop(s);
                    }
                },
            };
        };
        if s.strict && s.r.error.len == 0 {
            let req_m = struct_req_mask64<T>();
            if (seen_mask & req_m) != req_m {
                var fi: i64 = 0;
                const for <N, A> in fields<T> {
                    const if !has_default<A> {
                        if ((seen_mask >> (fi as! u64)) & 1) == 0 && s.r.error.len == 0 {
                            strict_push_member(s, N);
                            fail(s.r, "missing required field");
                            strict_pop(s);
                        }
                    }
                    fi += 1;
                }
            }
        }
    } else {
        var seen_extra: bool[>..] = [];
        each_member_decoded(s.r) { key =>
            match key {
                const for <N, A> in fields<T> {
                    N => {
                        let fi = struct_field_index<T>(N);
                        let dup = if fi < 64 {
                            ((seen_mask >> (fi as! u64)) & 1) != 0
                        } else {
                            (fi - 64) < seen_extra.len && seen_extra[fi - 64]
                        };
                        if s.strict && dup {
                            strict_push_member(s, N);
                            fail(s.r, "duplicate field");
                            strict_pop(s);
                        } else {
                            if fi < 64 {
                                seen_mask |= (1 as u64) << (fi as! u64);
                            } else {
                                if seen_extra.len <= fi - 64 { seen_extra.resize(fi - 63, false); }
                                seen_extra[fi - 64] = true;
                            }
                            strict_push_member(s, N);
                            decode_val(s, v.A);
                            strict_pop(s);
                        }
                    },
                },
                _ => {
                    if s.skip_unknown {
                        skip(s.r);
                    } else {
                        strict_push_member(s, key);
                        fail(s.r, "unknown field");
                        strict_pop(s);
                    }
                },
            };
        };
        if s.strict && s.r.error.len == 0 {
            let req_m = struct_req_mask64<T>();
            if (seen_mask & req_m) != req_m || struct_has_extra_req<T>() {
                var fi: i64 = 0;
                const for <N, A> in fields<T> {
                    const if !has_default<A> {
                        let was_seen = if fi < 64 {
                            ((seen_mask >> (fi as! u64)) & 1) != 0
                        } else {
                            (fi - 64) < seen_extra.len && seen_extra[fi - 64]
                        };
                        if !was_seen && s.r.error.len == 0 {
                            strict_push_member(s, N);
                            fail(s.r, "missing required field");
                            strict_pop(s);
                        }
                    }
                    fi += 1;
                }
            }
        }
    }
}

fn decode_val<T>(s: StrictJson&, v: T&) {
    const if is_struct<T> {
        decode_struct(s, v);
    } else const if is_enum<T> {
        var scratch: u8[>..] = [];
        let unit = peek(s.r) == '"';
        if !unit {
            if peek(s.r) != '{' { fail(s.r, "expected a variant"); return; }
            s.r.pos++;
        }
        let name = read_string(s.r, scratch);
        if s.r.error.len > 0 { return; }
        if !unit {
            if peek(s.r) != ':' { fail(s.r, "expected ':'"); return; }
            s.r.pos++;
        }
        var known = false;
        match name {
            const for <N, V> in variants<T> {
                N => {
                    known = true;
                    var has_fields = false;
                    const for <M, A> in fields<V> { has_fields = true; }
                    if unit && has_fields { fail(s.r, "a variant with fields is an object"); return; }
                    if !unit && !has_fields { fail(s.r, "unit variant must be a string"); return; }
                    var p = default<V>();
                    if !unit {
                        strict_push_member(s, N);
                        decode_struct(s, p);
                        strict_pop(s);
                    }
                    if s.r.error.len == 0 { v = p; }
                },
            },
            _ => {},
        };
        if !known { fail(s.r, "unknown variant"); return; }
        if !unit && s.r.error.len == 0 {
            if peek(s.r) == '}' { s.r.pos++; } else { fail(s.r, "expected '}'"); }
        }
    } else {
        decode_array(s, v);
    }
}

// Zero-path happy-path runner: skips path formatting completely on valid JSON,
// re-parsing with `track_path: true` ONLY on error for bit-exact JSONPath diagnostics (`CP-132`).
fn decode_inner<T>(text: const u8[:], out: T&, strict: bool, skip_unknown: bool) -> bool, u8[>..] {
    var s = StrictJson { r: reader(text), strict: strict, skip_unknown: skip_unknown, track_path: false };
    decode_val(s, out);
    if finish(s.r) { return true, []; }
    var se = StrictJson { r: reader(text), strict: strict, skip_unknown: skip_unknown, track_path: true };
    decode_val(se, out);
    let _ = finish(se.r);
    return false, strict_error_msg(se);
}

// Decodes RFC 8259 JSON into `out` with UTF-8 validation, strict required-field, duplicate-key, &
// unknown-key enforcement by default (mutable string fields use `u8[>..]` since `u8[]` is frozen).
fn decode<T>(text: const u8[:], out: T&, strict: bool = true, skip_unknown: bool = false) -> bool, u8[>..] {
    if !valid_utf8(text) { return false, str("json: invalid UTF-8"); }
    return decode_inner(text, out, strict, skip_unknown);
}

// Zero-rescan witness-gated decoder: skips duplicate `valid_utf8` scan when caller already holds
// a 0-byte `http::ValidUtf8Witness` from `http::prove_utf8(text)`. Marked `trusted fn` because the
// 0-byte witness is not slice-bound (tracked explicitly by `--verdict` / `--audit`).
trusted fn decode_utf8<T>(text: const u8[:], _w: http::ValidUtf8Witness, out: T&,
                          strict: bool = true, skip_unknown: bool = false) -> bool, u8[>..] {
    return decode_inner(text, out, strict, skip_unknown);
}

// Stage 43D (Pulled `50B` Core): Zero-`trusted` slice-bound UTF-8 decoder (0 TCB bloat, 0 duplicate UTF-8 scan!).
fn decode_utf8_slice<T>(w: http::ValidUtf8Slice, out: T&,
                        strict: bool = true, skip_unknown: bool = false) -> bool, u8[>..] {
    return decode_inner(http::utf8_bytes(w), out, strict, skip_unknown);
}

fn read_ranged(f: Json&, lo: i64, hi: i64) -> i64 {
    let x = read_int(f.r);
    if x < lo || x > hi { fail(f.r, "integer out of range"); return 0; }
    return x;
}

fn ::read_value(f: json::Json&, v: i8&) { v = json::read_ranged(f, -128, 127) as! i8; }
fn ::read_value(f: json::Json&, v: i16&) { v = json::read_ranged(f, -32768, 32767) as! i16; }
fn ::read_value(f: json::Json&, v: i32&) { v = json::read_ranged(f, -2147483648, 2147483647) as! i32; }
fn ::read_value(f: json::Json&, v: i64&) { v = f.r.read_int(); }
fn ::read_value(f: json::Json&, v: u8&) { v = json::read_ranged(f, 0, 255) as! u8; }
fn ::read_value(f: json::Json&, v: u16&) { v = json::read_ranged(f, 0, 65535) as! u16; }
fn ::read_value(f: json::Json&, v: u32&) { v = json::read_ranged(f, 0, 4294967295) as! u32; }
fn ::read_value(f: json::Json&, v: u64&) { v = f.r.read_u64(); }
fn ::read_value(f: json::Json&, v: f32&) {
    let x = f.r.read_number();
    if x < -3.4028234663852886e38 || x > 3.4028234663852886e38 {
        json::fail(f.r, "f32 out of range");
        v = 0.0;
        return;
    }
    v = x as f32;
}
fn ::read_value(f: json::Json&, v: f64&) { v = f.r.read_number(); }
fn ::read_value(f: json::Json&, v: bool&) { v = f.r.read_bool(); }

fn ::read_value(f: json::Json&, v: u8[>..]&) {
    v.clear();
    let s = f.r.read_string(v);   // a string with escapes is decoded onto v itself
    if v.len == 0 { v.append(s); }
}

fn ::visit_members<K>(f: json::Json&) { json::each_member(f.r) { key => K(key); }; }
fn ::visit_elements<K>(f: json::Json&) { json::each_element(f.r) { K(); }; }
fn ::unknown_member(f: json::Json&, key: const u8[:]) { json::skip(f.r); }
fn ::enter_member(f: json::Json&, name: u8[:]) {}
fn ::enter_element(f: json::Json&, i: i64) {}
fn ::leave(f: json::Json&) {}
fn ::read_error(f: json::Json&, what: const u8[:]) { json::fail(f.r, what); }
fn ::spell<E>(f: json::Json&, e: E&, name: u8[:]) -> u8[:] { name }

fn ::begin_variant(f: json::Json&, scratch: u8[>..]&) -> const u8[:], bool {
    let unit = json::peek(f.r) == '"';
    if !unit {
        if json::peek(f.r) != '{' { json::fail(f.r, "expected a variant"); return "", false; }
        f.r.pos++;
    }
    let name = json::read_string(f.r, scratch);
    if !unit {
        if json::peek(f.r) != ':' { json::fail(f.r, "expected ':'"); return "", false; }
        f.r.pos++;
    }
    return name, unit;
}

fn ::end_variant(f: json::Json&, unit: bool) {
    if json::peek(f.r) == '}' { f.r.pos++; } else { json::fail(f.r, "expected '}'"); }
}

fn ::write_value(f: json::Out&, v: i8) { json::format_int(f.out, v); }
fn ::write_value(f: json::Out&, v: i16) { json::format_int(f.out, v); }
fn ::write_value(f: json::Out&, v: i32) { json::format_int(f.out, v); }
fn ::write_value(f: json::Out&, v: i64) { json::format_int(f.out, v); }
fn ::write_value(f: json::Out&, v: u8) { format(f.out, v); }
fn ::write_value(f: json::Out&, v: u16) { format(f.out, v); }
fn ::write_value(f: json::Out&, v: u32) { format(f.out, v); }
fn ::write_value(f: json::Out&, v: u64) { format(f.out, v); }
fn ::write_value(f: json::Out&, v: f32) { json::format_number(f.out, v); }
fn ::write_value(f: json::Out&, v: f64) { json::format_number(f.out, v); }
fn ::write_value(f: json::Out&, v: bool) { json::format_bool(f.out, v); }
fn ::write_value(f: json::Out&, v: u8[>..]&) { json::format_string(f.out, v); }
fn ::write_value(f: json::Out&, v: const u8[>..]&) { json::format_string(f.out, v); }
fn ::write_value(f: json::Out&, v: const u8[:]) { json::format_string(f.out, v); }

fn ::spell<E>(f: json::Out&, e: E&, name: u8[:]) -> u8[:] { name }
fn ::begin_object(f: json::Out&) { f.out.push('{'); }
fn ::begin_member(f: json::Out&, name: u8[:], first: bool) {
    if !first { f.out.push(','); }
    json::format_key(f.out, name);
}
fn ::end_object(f: json::Out&) { f.out.push('}'); }
fn ::begin_array(f: json::Out&) { f.out.push('['); }
fn ::begin_element(f: json::Out&, first: bool) { if !first { f.out.push(','); } }
fn ::end_array(f: json::Out&) { f.out.push(']'); }
fn ::write_unit(f: json::Out&, tag: u8[:]) { json::format_string(f.out, tag); }
fn ::begin_tagged(f: json::Out&, tag: u8[:]) { f.out.push('{'); json::format_key(f.out, tag); }
fn ::end_tagged(f: json::Out&) { f.out.push('}'); }

// ============================================================================
// Stage 52B (`CP-207a`, `X2`): Compact Binary JSONB (`"JNB1"`) — O(log K) Zero-Copy
// Path Lookup, `3/500` Projection, RFC 7396/6902 Patching & Keyset Cursors!
// ============================================================================

const JSONB_MAGIC: u32 = 0x31424E4A; // "JNB1"
const JSONB_NULL:  u8  = 0;
const JSONB_FALSE: u8  = 1;
const JSONB_TRUE:  u8  = 2;
const JSONB_I64:   u8  = 3;
const JSONB_F64:   u8  = 4;
const JSONB_STR:   u8  = 5;
const JSONB_ARR:   u8  = 6;
const JSONB_OBJ:   u8  = 7;

const JSONB_PATCH_ADD:     u8 = 1;
const JSONB_PATCH_REPLACE: u8 = 2;
const JSONB_PATCH_REMOVE:  u8 = 3;

const JSONB_MAX_DEPTH:     i64 = 64;
const JSONB_OBJ_ENT_BYTES: i64 = 14; // [hash:u32][koff:u32][klen:u16][voff:u32]

pure inline fn jsonb_key_hash32(k: const u8[:]) -> u32 {
    var h: u32 = 2166136261;
    for b in k {
        h ^= b;
        h *= 16777619;
    }
    return h;
}

struct JsonbObjKv {
    k_hash: u32 = 0,
    k_off:  i64 = 0,
    k_len:  i64 = 0,
    v_off:  i64 = 0,
    v_len:  i64 = 0,
}

// Reusable flat scratch arena for zero-alloc recursive JSONB encode/merge/patch (Goose §7.8 compliant!).
root struct JsonbWork {
    k_slab:  u8[>..]         = [],
    v_slab:  u8[>..]         = [],
    out_tmp: u8[>..]         = [],
    items:   JsonbObjKv[>..] = [],
    offs:    i64[>..]        = [],
    ktmp:    u8[>..]         = [],
}

// Emits a sorted-directory JSONB Object value from flat key/value slabs (`last-key-wins` on duplicate keys!).
fn jsonb_emit_object(k_slab: const u8[:], v_slab: const u8[:], items: JsonbObjKv[:], out: u8[>..]&) -> bool {
    // Sort by `(k_hash, key_bytes)` with stable last-occurrence preference via index tie-break.
    var order: i64[>..] = [];
    for i in 0..items.len { order.push(i); }
    var gap = order.len >> 1;
    while gap > 0 {
        for i in gap..order.len {
            let cur = order[i];
            let ci = items[cur];
            let ck = k_slab[ci.k_off..ci.k_off + ci.k_len];
            var j = i;
            while j >= gap {
                let pv = order[j - gap];
                let pi = items[pv];
                var gt = false;
                if pi.k_hash > ci.k_hash {
                    gt = true;
                } else if pi.k_hash == ci.k_hash {
                    let cmp = binary::bytes_cmp(k_slab[pi.k_off..pi.k_off + pi.k_len], ck);
                    if cmp > 0 || (cmp == 0 && pv > cur) { gt = true; }
                }
                if gt { order[j] = pv; j -= gap; } else { break; }
            }
            order[j] = cur;
        }
        gap >>= 1;
    }
    // Deduplicate equal keys (keeping the last occurrence in input order).
    var dedup: i64[>..] = [];
    for idx in order {
        let it = items[idx];
        if dedup.len > 0 {
            let prev = items[dedup[dedup.len - 1]];
            if prev.k_hash == it.k_hash &&
               k_slab[prev.k_off..prev.k_off + prev.k_len] == k_slab[it.k_off..it.k_off + it.k_len] {
                dedup[dedup.len - 1] = idx;
                continue;
            }
        }
        if it.k_len > 65535 { return false; }
        dedup.push(idx);
    }
    let cnt = dedup.len;
    let base = out.len;
    let dir_bytes = cnt * JSONB_OBJ_ENT_BYTES;
    let hdr_bytes = 9 + dir_bytes; // [tag:1][total:4][count:4][dir]
    out.resize(base + hdr_bytes, 0);
    out[base] = JSONB_OBJ;
    binary::put_u32le(out[..], base + 5, cnt as! u32);
    for di in 0..cnt {
        let it = items[dedup[di]];
        let k_rel = (out.len - base) as! u32;
        if it.k_len > 0 { out.append(k_slab[it.k_off..it.k_off + it.k_len]); }
        let v_rel = (out.len - base) as! u32;
        if it.v_len > 0 { out.append(v_slab[it.v_off..it.v_off + it.v_len]); }
        let epos = base + 9 + di * JSONB_OBJ_ENT_BYTES;
        binary::put_u32le(out[..], epos + 0, it.k_hash);
        binary::put_u32le(out[..], epos + 4, k_rel);
        binary::put_u16le(out[..], epos + 8, it.k_len as! u16);
        binary::put_u32le(out[..], epos + 10, v_rel);
    }
    binary::put_u32le(out[..], base + 1, (out.len - base) as! u32);
    return true;
}

fn jsonb_parse_num_val(r: Reader&, out: u8[>..]&) -> bool {
    let start = r.pos;
    var is_float = false;
    var p = start;
    if p < r.text.len && r.text[p] == '-' { p += 1; }
    while p < r.text.len {
        let ch = r.text[p];
        if ch == '.' || ch == 'e' || ch == 'E' { is_float = true; break; }
        if ch < '0' || ch > '9' { break; }
        p += 1;
    }
    if !is_float {
        let saved = r.pos;
        let iv = read_int(r);
        if r.error.len == 0 {
            out.push(JSONB_I64);
            binary::write_u64le(out, iv as! u64);
            return true;
        }
        // Fallback to f64 for huge integers outside i64 range.
        r.pos = saved;
        r.error = "";
    }
    let fv = read_number(r);
    if r.error.len > 0 { return false; }
    out.push(JSONB_F64);
    binary::write_u64le(out, binary::bits_of_f64(fv));
    return true;
}

recursive fn jsonb_encode_val(r: Reader&, depth: i64, wk: JsonbWork&) -> bool {
    if depth > JSONB_MAX_DEPTH || r.error.len > 0 { return false; }
    let c = peek(r);
    if c == 'n' {
        word(r, "null");
        if r.error.len > 0 { return false; }
        wk.v_slab.push(JSONB_NULL);
        return true;
    }
    if c == 't' {
        word(r, "true");
        if r.error.len > 0 { return false; }
        wk.v_slab.push(JSONB_TRUE);
        return true;
    }
    if c == 'f' {
        word(r, "false");
        if r.error.len > 0 { return false; }
        wk.v_slab.push(JSONB_FALSE);
        return true;
    }
    if c == '"' {
        wk.ktmp.clear();
        let s = read_string(r, wk.ktmp);
        if r.error.len > 0 { return false; }
        let bytes = if wk.ktmp.len > 0 { wk.ktmp[..] } else { s };
        wk.v_slab.push(JSONB_STR);
        binary::write_u32le(wk.v_slab, bytes.len as! u32);
        if bytes.len > 0 { wk.v_slab.append(bytes); }
        return true;
    }
    if c == '-' || (c >= '0' && c <= '9') {
        return jsonb_parse_num_val(r, wk.v_slab);
    }
    if c == '[' {
        r.pos += 1;
        let v0 = wk.v_slab.len;
        let o0 = wk.offs.len;
        var ok = true;
        if peek(r) != ']' {
            loop {
                wk.offs.push(wk.v_slab.len - v0);
                if !jsonb_encode_val(r, depth + 1, wk) { ok = false; break; }
                let d = peek(r);
                if d == ',' { r.pos += 1; continue; }
                if d == ']' { break; }
                ok = false; break;
            }
        }
        if !ok || peek(r) != ']' {
            wk.v_slab.resize(v0, 0);
            wk.offs.resize(o0, 0);
            fail(r, "bad jsonb array");
            return false;
        }
        r.pos += 1;
        let n_el = wk.offs.len - o0;
        wk.out_tmp.clear();
        let hdr = 9 + n_el * 4;
        wk.out_tmp.resize(hdr, 0);
        wk.out_tmp[0] = JSONB_ARR;
        binary::put_u32le(wk.out_tmp[..], 5, n_el as! u32);
        for i in 0..n_el {
            binary::put_u32le(wk.out_tmp[..], 9 + i * 4, (hdr + wk.offs[o0 + i]) as! u32);
        }
        if wk.v_slab.len > v0 { wk.out_tmp.append(wk.v_slab[v0..]); }
        binary::put_u32le(wk.out_tmp[..], 1, wk.out_tmp.len as! u32);
        wk.v_slab.resize(v0, 0);
        wk.offs.resize(o0, 0);
        wk.v_slab.append(wk.out_tmp[..]);
        return true;
    }
    if c == '{' {
        r.pos += 1;
        let k0 = wk.k_slab.len;
        let v0 = wk.v_slab.len;
        let i0 = wk.items.len;
        var ok = true;
        if peek(r) != '}' {
            loop {
                if peek(r) != '"' { ok = false; break; }
                wk.ktmp.clear();
                let ks = read_string(r, wk.ktmp);
                if r.error.len > 0 { ok = false; break; }
                let kb = if wk.ktmp.len > 0 { wk.ktmp[..] } else { ks };
                if peek(r) != ':' { ok = false; break; }
                r.pos += 1;
                let ko = wk.k_slab.len;
                let klen = kb.len;
                let kh = jsonb_key_hash32(kb);
                if klen > 0 { wk.k_slab.append(kb); }
                let vo = wk.v_slab.len;
                if !jsonb_encode_val(r, depth + 1, wk) { ok = false; break; }
                wk.items.push(JsonbObjKv {
                    k_hash: kh,
                    k_off:  ko,
                    k_len:  klen,
                    v_off:  vo,
                    v_len:  wk.v_slab.len - vo,
                });
                let d = peek(r);
                if d == ',' { r.pos += 1; continue; }
                if d == '}' { break; }
                ok = false; break;
            }
        }
        if !ok || peek(r) != '}' {
            wk.k_slab.resize(k0, 0);
            wk.v_slab.resize(v0, 0);
            wk.items.resize(i0, JsonbObjKv {});
            fail(r, "bad jsonb object");
            return false;
        }
        r.pos += 1;
        wk.out_tmp.clear();
        let res = jsonb_emit_object(wk.k_slab[..], wk.v_slab[..], wk.items[i0..], wk.out_tmp);
        wk.k_slab.resize(k0, 0);
        wk.v_slab.resize(v0, 0);
        wk.items.resize(i0, JsonbObjKv {});
        if !res { return false; }
        wk.v_slab.append(wk.out_tmp[..]);
        return true;
    }
    fail(r, "unexpected token in jsonb_encode");
    return false;
}

// Encodes any RFC 8259 JSON text into compact binary JSONB (`"JNB1"` header + sorted object dirs).
fn jsonb_encode(text: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    binary::write_u32le(out, JSONB_MAGIC);
    var r = reader(text);
    var wk = JsonbWork {};
    if !jsonb_encode_val(r, 0, wk) || !finish(r) {
        out.clear();
        return false;
    }
    out.append(wk.v_slab[..]);
    return true;
}

// Computes exact byte span of a JSONB value starting at `v[0]`, returning `-1` if malformed/truncated.
pure fn jsonb_val_span(v: const u8[:]) -> i64 {
    if v.len < 1 { return -1; }
    let tag = v[0];
    if tag <= JSONB_TRUE { return 1; }
    if tag == JSONB_I64 || tag == JSONB_F64 { return if v.len >= 9 { 9 } else { -1 }; }
    if tag == JSONB_STR {
        if v.len < 5 { return -1; }
        let slen = binary::u32le(v, 1) as i64;
        if slen < 0 || 5 + slen > v.len { return -1; }
        return 5 + slen;
    }
    if tag == JSONB_ARR || tag == JSONB_OBJ {
        if v.len < 9 { return -1; }
        let tot = binary::u32le(v, 1) as i64;
        if tot < 9 || tot > v.len { return -1; }
        return tot;
    }
    return -1;
}

pure fn jsonb_root_val(doc: const u8[:]) -> const u8[:], bool {
    if doc.len < 5 || binary::u32le(doc, 0) != JSONB_MAGIC { return "", false; }
    let v = doc[4..];
    let sp = jsonb_val_span(v);
    if sp != v.len { return "", false; }
    return v, true;
}

// O(log K) zero-copy lookup of key `key` inside a JSONB Object value slice!
pure fn jsonb_obj_get(obj_v: const u8[:], key: const u8[:]) -> const u8[:], bool {
    if obj_v.len < 9 || obj_v[0] != JSONB_OBJ { return "", false; }
    let tot = binary::u32le(obj_v, 1) as i64;
    let cnt = binary::u32le(obj_v, 5) as i64;
    if tot != obj_v.len || cnt < 0 || 9 + cnt * JSONB_OBJ_ENT_BYTES > tot { return "", false; }
    let kh = jsonb_key_hash32(key);
    var lo: i64 = 0;
    var hi: i64 = cnt - 1;
    while lo <= hi {
        let mid = lo + ((hi - lo) >> 1);
        let epos = 9 + mid * JSONB_OBJ_ENT_BYTES;
        let mh = binary::u32le(obj_v, epos);
        var cmp: i64 = 0;
        if mh < kh { cmp = -1; }
        else if mh > kh { cmp = 1; }
        else {
            let ko = binary::u32le(obj_v, epos + 4) as i64;
            let kl = binary::u16le(obj_v, epos + 8) as i64;
            if ko < 9 + cnt * JSONB_OBJ_ENT_BYTES || ko + kl > tot { return "", false; }
            cmp = binary::bytes_cmp(obj_v[ko..ko + kl], key);
        }
        if cmp == 0 {
            let vo = binary::u32le(obj_v, epos + 10) as i64;
            if vo < 9 + cnt * JSONB_OBJ_ENT_BYTES || vo >= tot { return "", false; }
            let sp = jsonb_val_span(obj_v[vo..tot]);
            if sp < 0 || vo + sp > tot { return "", false; }
            return obj_v[vo..vo + sp], true;
        }
        if cmp < 0 { lo = mid + 1; } else { hi = mid - 1; }
    }
    return "", false;
}

pure fn jsonb_arr_get(arr_v: const u8[:], idx: i64) -> const u8[:], bool {
    if arr_v.len < 9 || arr_v[0] != JSONB_ARR || idx < 0 { return "", false; }
    let tot = binary::u32le(arr_v, 1) as i64;
    let cnt = binary::u32le(arr_v, 5) as i64;
    if tot != arr_v.len || idx >= cnt || 9 + cnt * 4 > tot { return "", false; }
    let eo = binary::u32le(arr_v, 9 + idx * 4) as i64;
    if eo < 9 + cnt * 4 || eo >= tot { return "", false; }
    let sp = jsonb_val_span(arr_v[eo..tot]);
    if sp < 0 || eo + sp > tot { return "", false; }
    return arr_v[eo..eo + sp], true;
}

pure fn jsonb_parse_idx(seg: const u8[:]) -> i64, bool {
    if seg.len == 0 || seg.len > 9 { return 0, false; }
    var v: i64 = 0;
    for b in seg {
        if b < '0' || b > '9' { return 0, false; }
        v = v * 10 + (b - '0');
    }
    return v, true;
}

// O(depth * log K) zero-copy path read (`"a.b.c"`, `"$.a.b"`, or `"/a/b/0"`): skips all sibling keys!
fn jsonb_get_path(doc: const u8[:], path: const u8[:]) -> const u8[:], bool {
    var cur, ok = jsonb_root_val(doc);
    if !ok { return "", false; }
    var p = path;
    if p.len >= 2 && p[0] == '$' && (p[1] == '.' || p[1] == '/') { p = p[2..]; }
    else if p.len >= 1 && (p[0] == '$' || p[0] == '/' || p[0] == '.') { p = p[1..]; }
    if p.len == 0 { return cur, true; }
    var pos: i64 = 0;
    while pos < p.len {
        var en = pos;
        while en < p.len && p[en] != '.' && p[en] != '/' { en += 1; }
        let seg = p[pos..en];
        if seg.len == 0 { return "", false; }
        if cur[0] == JSONB_OBJ {
            let nxt, fok = jsonb_obj_get(cur, seg);
            if !fok { return "", false; }
            cur = nxt;
        } else if cur[0] == JSONB_ARR {
            let idx, iok = jsonb_parse_idx(seg);
            if !iok { return "", false; }
            let nxt, fok = jsonb_arr_get(cur, idx);
            if !fok { return "", false; }
            cur = nxt;
        } else {
            return "", false;
        }
        pos = if en < p.len { en + 1 } else { p.len };
    }
    return cur, true;
}

pure inline fn jsonb_val_tag(v: const u8[:]) -> u8 { return if v.len > 0 { v[0] } else { 255 }; }
pure inline fn jsonb_val_is_null(v: const u8[:]) -> bool { return v.len == 1 && v[0] == JSONB_NULL; }

pure fn jsonb_val_i64(v: const u8[:]) -> i64, bool {
    if v.len == 9 && v[0] == JSONB_I64 { return binary::u64le(v, 1) as! i64, true; }
    return 0, false;
}

pure fn jsonb_val_f64(v: const u8[:]) -> f64, bool {
    if v.len == 9 && v[0] == JSONB_F64 { return binary::f64_of_bits(binary::u64le(v, 1)), true; }
    if v.len == 9 && v[0] == JSONB_I64 { return binary::u64le(v, 1) as! i64, true; }
    return 0.0, false;
}

pure fn jsonb_val_bool(v: const u8[:]) -> bool, bool {
    if v.len == 1 && v[0] == JSONB_TRUE { return true, true; }
    if v.len == 1 && v[0] == JSONB_FALSE { return false, true; }
    return false, false;
}

pure fn jsonb_val_str(v: const u8[:]) -> const u8[:], bool {
    if v.len < 5 || v[0] != JSONB_STR { return "", false; }
    let sl = binary::u32le(v, 1) as i64;
    if 5 + sl != v.len { return "", false; }
    return v[5..5 + sl], true;
}

// `3/500` projection: extracts ONLY the requested paths into a compact `"JNB1"` object in `O(P log K)`!
fn jsonb_project_paths(doc: const u8[:], paths: const u8[:][:], out: u8[>..]&) -> bool {
    out.clear();
    let _, rok = jsonb_root_val(doc);
    if !rok { return false; }
    var k_slab: u8[>..] = [];
    var v_slab: u8[>..] = [];
    var items:  JsonbObjKv[>..] = [];
    for p in paths {
        let v, fok = jsonb_get_path(doc, p);
        if !fok { continue; }
        let ko = k_slab.len;
        k_slab.append(p);
        let vo = v_slab.len;
        v_slab.append(v);
        items.push(JsonbObjKv { k_hash: jsonb_key_hash32(p), k_off: ko, k_len: p.len, v_off: vo, v_len: v.len });
    }
    binary::write_u32le(out, JSONB_MAGIC);
    return jsonb_emit_object(k_slab[..], v_slab[..], items[..], out);
}

recursive fn jsonb_decode_val(v: const u8[:], depth: i64, out: u8[>..]&) -> bool {
    if depth > JSONB_MAX_DEPTH || v.len < 1 { return false; }
    let tag = v[0];
    if tag == JSONB_NULL { out.append("null"); return true; }
    if tag == JSONB_FALSE { out.append("false"); return true; }
    if tag == JSONB_TRUE { out.append("true"); return true; }
    if tag == JSONB_I64 {
        if v.len != 9 { return false; }
        format_int(out, binary::u64le(v, 1) as! i64);
        return true;
    }
    if tag == JSONB_F64 {
        if v.len != 9 { return false; }
        format_number(out, binary::f64_of_bits(binary::u64le(v, 1)));
        return true;
    }
    if tag == JSONB_STR {
        let s, ok = jsonb_val_str(v);
        if !ok { return false; }
        format_string(out, s);
        return true;
    }
    if tag == JSONB_ARR {
        if v.len < 9 { return false; }
        let cnt = binary::u32le(v, 5) as i64;
        out.push('[');
        for i in 0..cnt {
            if i > 0 { out.push(','); }
            let ev, ok = jsonb_arr_get(v, i);
            if !ok || !jsonb_decode_val(ev, depth + 1, out) { return false; }
        }
        out.push(']');
        return true;
    }
    if tag == JSONB_OBJ {
        if v.len < 9 { return false; }
        let tot = binary::u32le(v, 1) as i64;
        let cnt = binary::u32le(v, 5) as i64;
        if tot != v.len || 9 + cnt * JSONB_OBJ_ENT_BYTES > tot { return false; }
        out.push('{');
        for i in 0..cnt {
            if i > 0 { out.push(','); }
            let epos = 9 + i * JSONB_OBJ_ENT_BYTES;
            let ko = binary::u32le(v, epos + 4) as i64;
            let kl = binary::u16le(v, epos + 8) as i64;
            let vo = binary::u32le(v, epos + 10) as i64;
            if ko + kl > tot || vo >= tot { return false; }
            let sp = jsonb_val_span(v[vo..tot]);
            if sp < 0 || vo + sp > tot { return false; }
            format_key(out, v[ko..ko + kl]);
            if !jsonb_decode_val(v[vo..vo + sp], depth + 1, out) { return false; }
        }
        out.push('}');
        return true;
    }
    return false;
}

fn jsonb_decode(doc: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let v, ok = jsonb_root_val(doc);
    if !ok { return false; }
    if !jsonb_decode_val(v, 0, out) { out.clear(); return false; }
    return true;
}

// RFC 7396 recursive Merge Patch on JSONB value slices (`null` deletes key; objects merge; scalars replace!).
recursive fn jsonb_merge_val(base_v: const u8[:], patch_v: const u8[:], depth: i64, wk: JsonbWork&) -> bool {
    if depth > JSONB_MAX_DEPTH { return false; }
    if patch_v.len < 1 || patch_v[0] != JSONB_OBJ {
        wk.v_slab.append(patch_v);
        return true;
    }
    let k0 = wk.k_slab.len;
    let v0 = wk.v_slab.len;
    let i0 = wk.items.len;
    if base_v.len >= 9 && base_v[0] == JSONB_OBJ {
        let btot = binary::u32le(base_v, 1) as i64;
        let bcnt = binary::u32le(base_v, 5) as i64;
        let bdir_end = 9 + bcnt * JSONB_OBJ_ENT_BYTES;
        if btot != base_v.len || bdir_end > btot { return false; }
        for i in 0..bcnt {
            let ep = 9 + i * JSONB_OBJ_ENT_BYTES;
            let ko = binary::u32le(base_v, ep + 4) as i64;
            let kl = binary::u16le(base_v, ep + 8) as i64;
            let vo = binary::u32le(base_v, ep + 10) as i64;
            if ko < bdir_end || ko + kl > btot || vo < bdir_end || vo >= btot {
                wk.k_slab.resize(k0, 0); wk.v_slab.resize(v0, 0); wk.items.resize(i0, JsonbObjKv {}); return false;
            }
            let bk = base_v[ko..ko + kl];
            let pv, in_patch = jsonb_obj_get(patch_v, bk);
            if in_patch {
                if pv[0] == JSONB_NULL { continue; }
                let sp = jsonb_val_span(base_v[vo..btot]);
                if sp < 0 { wk.k_slab.resize(k0, 0); wk.v_slab.resize(v0, 0); wk.items.resize(i0, JsonbObjKv {}); return false; }
                let nko = wk.k_slab.len; wk.k_slab.append(bk);
                let nvo = wk.v_slab.len;
                if !jsonb_merge_val(base_v[vo..vo + sp], pv, depth + 1, wk) {
                    wk.k_slab.resize(k0, 0); wk.v_slab.resize(v0, 0); wk.items.resize(i0, JsonbObjKv {}); return false;
                }
                wk.items.push(JsonbObjKv { k_hash: jsonb_key_hash32(bk), k_off: nko, k_len: kl, v_off: nvo, v_len: wk.v_slab.len - nvo });
            } else {
                let sp = jsonb_val_span(base_v[vo..btot]);
                if sp < 0 { wk.k_slab.resize(k0, 0); wk.v_slab.resize(v0, 0); wk.items.resize(i0, JsonbObjKv {}); return false; }
                let nko = wk.k_slab.len; wk.k_slab.append(bk);
                let nvo = wk.v_slab.len; wk.v_slab.append(base_v[vo..vo + sp]);
                wk.items.push(JsonbObjKv { k_hash: jsonb_key_hash32(bk), k_off: nko, k_len: kl, v_off: nvo, v_len: sp });
            }
        }
    }
    let ptot = binary::u32le(patch_v, 1) as i64;
    let pcnt = binary::u32le(patch_v, 5) as i64;
    let pdir_end = 9 + pcnt * JSONB_OBJ_ENT_BYTES;
    if ptot != patch_v.len || pdir_end > ptot {
        wk.k_slab.resize(k0, 0); wk.v_slab.resize(v0, 0); wk.items.resize(i0, JsonbObjKv {}); return false;
    }
    for i in 0..pcnt {
        let ep = 9 + i * JSONB_OBJ_ENT_BYTES;
        let ko = binary::u32le(patch_v, ep + 4) as i64;
        let kl = binary::u16le(patch_v, ep + 8) as i64;
        let vo = binary::u32le(patch_v, ep + 10) as i64;
        if ko < pdir_end || ko + kl > ptot || vo < pdir_end || vo >= ptot {
            wk.k_slab.resize(k0, 0); wk.v_slab.resize(v0, 0); wk.items.resize(i0, JsonbObjKv {}); return false;
        }
        let pk = patch_v[ko..ko + kl];
        if base_v.len >= 9 && base_v[0] == JSONB_OBJ {
            let _, in_base = jsonb_obj_get(base_v, pk);
            if in_base { continue; }
        }
        let sp = jsonb_val_span(patch_v[vo..ptot]);
        if sp < 0 { wk.k_slab.resize(k0, 0); wk.v_slab.resize(v0, 0); wk.items.resize(i0, JsonbObjKv {}); return false; }
        let pv = patch_v[vo..vo + sp];
        if pv[0] == JSONB_NULL { continue; }
        let nko = wk.k_slab.len; wk.k_slab.append(pk);
        let nvo = wk.v_slab.len;
        if pv[0] == JSONB_OBJ {
            let empty_v: u8[1] = [JSONB_NULL];
            if !jsonb_merge_val(empty_v[..], pv, depth + 1, wk) {
                wk.k_slab.resize(k0, 0); wk.v_slab.resize(v0, 0); wk.items.resize(i0, JsonbObjKv {}); return false;
            }
        } else {
            wk.v_slab.append(pv);
        }
        wk.items.push(JsonbObjKv { k_hash: jsonb_key_hash32(pk), k_off: nko, k_len: kl, v_off: nvo, v_len: wk.v_slab.len - nvo });
    }
    wk.out_tmp.clear();
    let res = jsonb_emit_object(wk.k_slab[..], wk.v_slab[..], wk.items[i0..], wk.out_tmp);
    wk.k_slab.resize(k0, 0);
    wk.v_slab.resize(v0, 0);
    wk.items.resize(i0, JsonbObjKv {});
    if !res { return false; }
    wk.v_slab.append(wk.out_tmp[..]);
    return true;
}

fn jsonb_merge_patch(base_doc: const u8[:], patch_doc: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let bv, bok = jsonb_root_val(base_doc);
    let pv, pok = jsonb_root_val(patch_doc);
    if !bok || !pok { return false; }
    binary::write_u32le(out, JSONB_MAGIC);
    var wk = JsonbWork {};
    if !jsonb_merge_val(bv, pv, 0, wk) { out.clear(); return false; }
    out.append(wk.v_slab[..]);
    return true;
}

// RFC 6902 single-path mutation (`op = JSONB_PATCH_ADD | JSONB_PATCH_REPLACE | JSONB_PATCH_REMOVE`).
recursive fn jsonb_patch_obj_path(cur_v: const u8[:], path: const u8[:], op: u8, new_v: const u8[:],
                                  depth: i64, wk: JsonbWork&) -> bool {
    if depth > JSONB_MAX_DEPTH || cur_v.len < 9 || cur_v[0] != JSONB_OBJ { return false; }
    var sep: i64 = 0;
    while sep < path.len && path[sep] != '.' && path[sep] != '/' { sep += 1; }
    let seg = path[0..sep];
    let has_rest = sep < path.len;
    let rest = if has_rest { path[sep + 1..] } else { "" };
    if seg.len == 0 { return false; }

    let tot = binary::u32le(cur_v, 1) as i64;
    let cnt = binary::u32le(cur_v, 5) as i64;
    let dir_end = 9 + cnt * JSONB_OBJ_ENT_BYTES;
    if tot != cur_v.len || dir_end > tot { return false; }
    let k0 = wk.k_slab.len;
    let v0 = wk.v_slab.len;
    let i0 = wk.items.len;
    var found = false;
    for i in 0..cnt {
        let ep = 9 + i * JSONB_OBJ_ENT_BYTES;
        let ko = binary::u32le(cur_v, ep + 4) as i64;
        let kl = binary::u16le(cur_v, ep + 8) as i64;
        let vo = binary::u32le(cur_v, ep + 10) as i64;
        if ko < dir_end || ko + kl > tot || vo < dir_end || vo >= tot {
            wk.k_slab.resize(k0, 0); wk.v_slab.resize(v0, 0); wk.items.resize(i0, JsonbObjKv {}); return false;
        }
        let sp = jsonb_val_span(cur_v[vo..tot]);
        if sp < 0 { wk.k_slab.resize(k0, 0); wk.v_slab.resize(v0, 0); wk.items.resize(i0, JsonbObjKv {}); return false; }
        let k = cur_v[ko..ko + kl];
        let v = cur_v[vo..vo + sp];
        if k == seg {
            found = true;
            if has_rest {
                let nko = wk.k_slab.len; wk.k_slab.append(k);
                let nvo = wk.v_slab.len;
                if !jsonb_patch_obj_path(v, rest, op, new_v, depth + 1, wk) {
                    wk.k_slab.resize(k0, 0); wk.v_slab.resize(v0, 0); wk.items.resize(i0, JsonbObjKv {}); return false;
                }
                wk.items.push(JsonbObjKv { k_hash: jsonb_key_hash32(k), k_off: nko, k_len: kl, v_off: nvo, v_len: wk.v_slab.len - nvo });
            } else if op == JSONB_PATCH_REMOVE {
                continue;
            } else {
                let nko = wk.k_slab.len; wk.k_slab.append(k);
                let nvo = wk.v_slab.len; wk.v_slab.append(new_v);
                wk.items.push(JsonbObjKv { k_hash: jsonb_key_hash32(k), k_off: nko, k_len: kl, v_off: nvo, v_len: new_v.len });
            }
        } else {
            let nko = wk.k_slab.len; wk.k_slab.append(k);
            let nvo = wk.v_slab.len; wk.v_slab.append(v);
            wk.items.push(JsonbObjKv { k_hash: jsonb_key_hash32(k), k_off: nko, k_len: kl, v_off: nvo, v_len: sp });
        }
    }
    if !found {
        if has_rest || op != JSONB_PATCH_ADD {
            wk.k_slab.resize(k0, 0); wk.v_slab.resize(v0, 0); wk.items.resize(i0, JsonbObjKv {}); return false;
        }
        let nko = wk.k_slab.len; wk.k_slab.append(seg);
        let nvo = wk.v_slab.len; wk.v_slab.append(new_v);
        wk.items.push(JsonbObjKv { k_hash: jsonb_key_hash32(seg), k_off: nko, k_len: seg.len, v_off: nvo, v_len: new_v.len });
    }
    wk.out_tmp.clear();
    let res = jsonb_emit_object(wk.k_slab[..], wk.v_slab[..], wk.items[i0..], wk.out_tmp);
    wk.k_slab.resize(k0, 0);
    wk.v_slab.resize(v0, 0);
    wk.items.resize(i0, JsonbObjKv {});
    if !res { return false; }
    wk.v_slab.append(wk.out_tmp[..]);
    return true;
}

fn jsonb_apply_patch_op(base_doc: const u8[:], op: u8, path: const u8[:], val_doc: const u8[:],
                        out: u8[>..]&) -> bool {
    out.clear();
    let bv, bok = jsonb_root_val(base_doc);
    if !bok { return false; }
    var nv: const u8[:] = val_doc[0..0];
    if op != JSONB_PATCH_REMOVE {
        let rv, rok = jsonb_root_val(val_doc);
        if !rok { return false; }
        nv = rv;
    }
    var p = path;
    if p.len >= 2 && p[0] == '$' && (p[1] == '.' || p[1] == '/') { p = p[2..]; }
    else if p.len >= 1 && (p[0] == '/' || p[0] == '.') { p = p[1..]; }
    binary::write_u32le(out, JSONB_MAGIC);
    var wk = JsonbWork {};
    if !jsonb_patch_obj_path(bv, p, op, nv, 0, wk) { out.clear(); return false; }
    out.append(wk.v_slab[..]);
    return true;
}

// Keyset cursor encoder: byte-order sortable `(sort_val_jsonb, pk)` for O(log N) zero-OFFSET pagination
// supporting Null, Bool, I64, IEEE-754 totalOrder F64, and Str!
fn jsonb_encode_keyset(val_v: const u8[:], pk: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if val_v.len < 1 { return false; }
    let tag = val_v[0];
    if tag == JSONB_NULL {
        out.push(0);
    } else if tag == JSONB_FALSE {
        out.push(1);
    } else if tag == JSONB_TRUE {
        out.push(2);
    } else if tag == JSONB_I64 && val_v.len == 9 {
        out.push(3);
        let u = (binary::u64le(val_v, 1) as! i64) as! u64 ^ 0x8000000000000000;
        binary::write_u64be(out, u);
    } else if tag == JSONB_F64 && val_v.len == 9 {
        out.push(4);
        let raw_b = binary::u64le(val_v, 1);
        let fv = binary::f64_of_bits(raw_b);
        let cb = if fv == 0.0 { 0 as u64 } else { raw_b };
        let ord = if (cb >> 63) != 0 { ~cb } else { cb ^ 0x8000000000000000 };
        binary::write_u64be(out, ord);
    } else if tag == JSONB_STR {
        let s, ok = jsonb_val_str(val_v);
        if !ok { return false; }
        out.push(5);
        for b in s {
            if b == 0 { out.push(0); out.push(0xFF); } else { out.push(b); }
        }
        out.push(0); out.push(0);
    } else {
        return false;
    }
    out.append(pk);
    return true;
}
