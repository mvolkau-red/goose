// error: column tag of dictionary_slot is sealed
// The tags are the dictionary's: a column slice of a sealed column is read-only
// outside the file that declares it.
import dictionary;
fn main() {
    var d = dictionary<i64, i64> {};
    d.insert(1, 2);
    d.slots.tag[0] = 0;
}
