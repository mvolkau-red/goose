// warning: unreachable _ arm: earlier arms already cover every value of u8
// warning: unreachable _ arm: earlier arms already cover every variant of Color

enum Color { Red, Green, Blue }

fn byte_kind(b: u8) -> i64 {
    match b {
        0..128 => 1,
        128..255, 255 => 2,
        _ => 99,
    }
}

fn color_code(c: Color) -> i64 {
    match c {
        Red => 1,
        Green => 2,
        Blue => 3,
        _ => 99,
    }
}

fn main() {
    print(byte_kind(0), " ", byte_kind(255), " ", color_code(Color.Red), " ", color_code(Color.Blue));
}
