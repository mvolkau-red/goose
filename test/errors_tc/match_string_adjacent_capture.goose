// error: adjacent captures in string match pattern need a literal separator
fn bad(s: const u8[:]) -> i64 {
    match s {
        "{a}{b}" => a.len + b.len,
        _ => 0,
    }
}

fn main() { print(bad("hi")); }
