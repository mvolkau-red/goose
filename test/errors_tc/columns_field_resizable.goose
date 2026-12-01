// error: must be fixed-size
columns struct Row { a: u32, b: u8[>..] }
fn main() {
    var xs: Row[>..<] = [];
    print(xs.len);
}
