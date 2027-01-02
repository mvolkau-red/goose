// error: a bool converts only to an integer, not to f64
// A bool is 0 or 1 as an integer (the mask idiom); a float is not a mask.
fn main() {
    let b = 3 > 2;
    print(b as f64);
}
