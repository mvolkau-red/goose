// error: field tag of dictionary_slot is sealed
// Nor is a sealed column given a value by a row's field assignment.
import dictionary;
fn main() {
    var d = dictionary<i64, i64> {};
    d.insert(1, 2);
    d.slots[0].tag = 0;
}
