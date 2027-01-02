// error: returning a reference rooted in buf
// Zero-copy `{capture}` slices inherit the scrutinee's provenance and cannot escape a local buffer.
fn bad() -> const u8[:] {
    var buf: u8[8] = ['a', '=', 'b', 'c', 'd', 'e', 'f', 'g'];
    match buf {
        "{k}={v}" => { return k; },
        _ => { return ""; },
    }
}

fn main() { print(bad()); }
