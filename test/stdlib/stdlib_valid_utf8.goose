// runtime-debug: valid_utf8 against each_utf8 and push_utf8: s is valid
// exactly when decoding it and writing the code points back gives s again
// (a malformed byte becomes U+FFFD, three other bytes). Random strings of
// bytes that start and continue sequences, of every length up to 40, and
// ASCII runs of 0 to 70 bytes (the 16-byte word path, at every offset) with
// one stray byte or none, plus the load_le64 and load_le32 they stand on.
import std;

fn reference(s: u8[:]) -> bool {
    var out: u8[>..] = [];
    each_utf8(s) { push_utf8(out, it); };
    return out.len == s.len && out[0..out.len] == s;
}

fn main() {
    var r = rng { 99 };
    let alphabet: u8[16] = [0x41, 0x7F, 0x80, 0xBF, 0xC2, 0xC3, 0xDF, 0xE0, 0xE2, 0xED, 0xF0, 0xF4, 0xF5, 0xFF, 0xA0, 0x90];
    var bad = 0;
    var valid = 0;
    for step in 200000 {
        var s: u8[>..] = [];
        let n = r.rand_int(41);
        for i in n {
            if r.rand_int(4) == 0 { s.push(alphabet[r.rand_int(16)]); } else { s.push(0x80 + r.rand_int(64) as u8); }
        }
        if step % 4 == 0 {
            // well-formed: random scalar values
            s.clear();
            for i in r.rand_int(8) {
                var cp = r.rand_int(0x110000);
                if cp >= 0xD800 && cp < 0xE000 { cp = 0x20AC; }
                push_utf8(s, cp);
            }
        }
        let a = valid_utf8(s);
        if a != reference(s) { bad += 1; }
        if a { valid += 1; }
    }
    for len in 71 {
        for at in -1..len {
            var s: u8[>..] = [];
            for i in len { s.push('a'); }
            if at >= 0 { s[at] = 0xC3; if at + 1 < len { s[at + 1] = 0xA9; } }
            if valid_utf8(s) != reference(s) { bad += 1; }
            if at >= 0 { s[at] = 0xFF; if valid_utf8(s) { bad += 1; } }
        }
    }
    print(bad, " ", valid > 30000);                                   // 0 true
    var b: u8[>..] = [1, 2, 3, 4, 5, 6, 7, 8, 9];
    print(load_le64(b, 0), " ", load_le64(b, 1), " ", load_le32(b, 5), " ", load_le32(b, 0));
    // 578437695752307201 650777868590383874 151521030 67305985
}
