// runtime-debug: `bool as` any integer type is 0 or 1, in `as` and `as!`, in a counting loop, as a
// mask, and through a generic and a global. Opposite of `if c { 1 } else { 0 }` in every build.
fn count_gt(xs: i64[:], t: i64) -> i64 {
    var n = 0;
    for x in xs { n += (x > t) as i64; }
    return n;
}

fn all_widths(b: bool) {
    print(b as i8, " ", b as u8, " ", b as i16, " ", b as u16, " ", b as i32, " ", b as u32, " ",
          b as i64, " ", b as u64, " ", b as! u8, " ", b as! i64);
}

fn to<T>(b: bool) -> T { b as T }

fn main() {
    all_widths(false);                                   // 0 0 0 0 0 0 0 0 0 0
    all_widths(true);                                    // 1 1 1 1 1 1 1 1 1 1
    let xs: i64[..5] = [5, 1, 9, 9, 2];
    print(count_gt(xs, 4), " ", count_gt(xs, 9), " ", count_gt(xs, -1));   // 3 0 5
    // Mask arithmetic: -(b as i64) is all ones, & with it selects.
    let m = -((3 > 2) as i64);
    print(m, " ", 42 & m, " ", 42 & -((2 > 3) as i64));                    // -1 42 0
    // A comparison chain and a negation each convert like any bool.
    let a = 4;
    print(((a < 5) as i64) + ((a < 3) as i64) + (!(a == 4)) as i64 + (a == 4 && a > 1) as i64);   // 2
    print(to<i32>(true), " ", to<u8>(false));           // 1 0
    // As a shift or an index: a mask word of one bit.
    let w: u64 = 1;
    print(w << (true as u64), " ", w << (false as u64));  // 2 1
    var arr: i64[3] = [10, 20, 30];
    print(arr[(5 > 3) as i64], " ", arr[(5 < 3) as i64]);  // 20 10
}
