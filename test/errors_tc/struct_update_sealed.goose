// error: field tag of dictionary_slot is sealed
// `..base` cannot construct a struct with a sealed field outside its declaring file.
import dictionary;

fn main() {
    let s = default<dictionary_slot<i64, i64>>();
    let s2 = dictionary_slot<i64, i64> { kv: dictionary_entry<i64, i64> { key: 1, val: 2 }, ..s };
    print(s2.kv.key);
}
