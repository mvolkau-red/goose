// load_le64 and load_le32 check that the whole word is inside the slice.
import std;
fn main() {
    let b: u8[>..] = [1, 2, 3, 4, 5, 6, 7, 8];
    print(load_le64(b, 0), " ", load_le32(b, 4));
    print(load_le64(b, 1));
}
