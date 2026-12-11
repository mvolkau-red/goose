// runtime-debug: byte_mask64, bits::from_byte_set, match_byte16,
// match_high_bit16, and prefetch_read / prefetch_write.
import std;
import bits;

fn check_set(data: const u8[:], set: const ByteSet&) -> bool {
    // Check byte_mask64 on slices of every length 0..130
    var len = 0;
    while len <= 130 && len <= data.len {
        let s = data[..len];
        let got = byte_mask64(s, set);
        var want: u64 = 0;
        let lim = min(len, 64);
        for i in lim {
            if set.members[s[i]] { want |= 1 << (i as! u64); }
        }
        if got != want { return false; }
        len += 1;
    }
    // Check bits::from_byte_set against bits::from on the full buffer
    let m1 = bits::from_byte_set(data, set);
    let m2 = bits::from(data) { set.members[it] };
    if m1.len != m2.len || !bits::tail_clear(m1) { return false; }
    if bits::count(m1) != bits::count(m2) { return false; }
    for i in data.len {
        if bits::get(m1, i) != bits::get(m2, i) { return false; }
    }
    return true;
}

fn main() {
    // Build a 257-byte buffer covering all 256 byte values plus one extra.
    var buf: u8[>..] = [];
    for i in 257 { buf.push((i * 37 + 13) as! u8); }

    // Cover every ByteSet kind: 0 (empty & full), 1, 2, 3, 4 (range), 5 (tables) + inverted.
    var empty_m: bool[256] = [false; 256];
    var full_m: bool[256] = [true; 256];
    var range_m: bool[256] = [false; 256];
    for c in 'a'..'z' + 1 { range_m[c] = true; }
    var inv_range_m: bool[256] = [true; 256];
    for c in '0'..'9' + 1 { inv_range_m[c] = false; }

    let sets = [
        byte_set(empty_m),
        byte_set(full_m),
        byte_set("x"),
        byte_set("xy"),
        byte_set("xyz"),
        byte_set(range_m),
        byte_set(inv_range_m),
        byte_set(" \t\r\n{}[],:\""),
    ];
    var ok = true;
    for s in sets {
        if !check_set(buf, s) { ok = false; }
    }

    // match_byte16 and match_high_bit16 against scalar oracle on every offset 0..241
    var m16_ok = true;
    for off in 0..buf.len - 15 {
        let needle = buf[off + (off % 16)];
        let got_b = match_byte16(buf, off, needle);
        let got_h = match_high_bit16(buf, off);
        var want_b: u32 = 0;
        var want_h: u32 = 0;
        for k in 16 {
            let v = buf[off + k];
            if v == needle { want_b |= 1 << (k as! u32); }
            if v >= 128 { want_h |= 1 << (k as! u32); }
        }
        if got_b != want_b || got_h != want_h { m16_ok = false; }
    }

    // prefetch_read and prefetch_write on element, local, and reference
    prefetch_read(buf[0]);
    prefetch_write(buf[128]);
    let r = &buf[64];
    prefetch_read(r);

    print(ok, " ", m16_ok);
}
