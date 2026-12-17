// error: integer match requires a _ arm
// A guarded arm cannot satisfy exhaustiveness even if its pattern spans the whole domain.
fn bad(b: u8) -> i64 {
    match b {
        0..=255 if b % 2 == 0 => 1,
    }
}

fn main() { print(bad(4)); }
