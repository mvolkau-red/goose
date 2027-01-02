// SWAR window BCE and proven assert elision:
// `while i + K <= s.len` proves `i >= 0 && i <= s.len - K` for load_le64,
// load_le32, match_byte16, match_high_bit16, and explicit range asserts.
import std;

fn sum_le64(s: const u8[:]) -> u64 {
    var i: i64 = 0;
    var acc: u64 = 0;
    while i + 8 <= s.len {
        assert(i >= 0 && i <= s.len - 8);
        acc += load_le64(s, i);
        i += 8;
    }
    while i + 4 <= s.len {
        acc += load_le32(s, i);
        i += 4;
    }
    return acc;
}

fn count_commas_and_high(s: const u8[:]) -> i64 {
    var i: i64 = 0;
    var cnt: i64 = 0;
    while i + 16 <= s.len {
        let m1 = match_byte16(s, i, 44);
        let m2 = match_high_bit16(s, i);
        cnt += popcount(m1) + popcount(m2);
        i += 16;
    }
    return cnt;
}

fn main() {
    var buf: u8[>..] = [];
    for i in 44 {
        if i % 5 == 0 { buf.push(44); }
        else if i % 11 == 0 { buf.push(200); }
        else { buf.push((65 + (i % 26)) as u8); }
    }
    print(sum_le64(buf));
    print(count_commas_and_high(buf));
    print(valid_utf8("hello, world, 1234567890abcdef"));
}
