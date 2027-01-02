// error: a row operation writes column tag of dictionary_slot, which is sealed
// A row operation writes every column, a sealed one included.
import dictionary;
fn main() {
    var d = dictionary<i64, i64> {};
    d.slots.push(dictionary_slot<i64, i64> { 1, dictionary_entry<i64, i64> { 2, 3 } });
}
