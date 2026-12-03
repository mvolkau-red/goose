// Soundness: `while i + 4 <= s.len` does NOT prove `i <= s.len - 8` for
// load_le64, so its assertion must stay and abort on the tail iteration.
import std;

fn bad_window(s: const u8[:]) -> u64 {
    var i: i64 = 0;
    var acc: u64 = 0;
    while i + 4 <= s.len {
        acc += load_le64(s, i);
        i += 4;
    }
    return acc;
}

fn main() {
    let s: u8[12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    print(bad_window(s));
}
