// runtime-debug: a set is a dictionary of `empty`, whose value takes no bytes:
// a slot of a u64 set is the 4-byte tag and the 8-byte key, 12 bytes where a
// dictionary<u64, u64> has 20, and the value column does not exist. Random
// adds, removes and lookups against an array model, and the slot size
// through the lengths of the columns that do exist.
import dictionary;

fn bytes_per_slot<V>(d: dictionary<u64, V>&) -> i64 {
    return (bytes_of(d.slots.tag).len + bytes_of(d.slots.key).len) / d.slots.len;
}

fn main() {
    var s = dictionary<u64, empty> {};
    print(s.add(5), " ", s.add(5), " ", s.contains(5), " ", s.contains(6), " ", s.count);
    print(bytes_per_slot(s));                                  // 12

    var d = dictionary<u64, u64> {};
    d.insert(1, 2);
    print(bytes_per_slot(d));                                  // the tag and key runs; the val run is a third
    print(bytes_of(d.slots.val).len / d.slots.len);            // 8

    s.clear();
    var model: bool[>..] = [];
    for i in 600 { model.push(false); }
    var count = 0;
    var seed: u64 = 88172645463325252;
    var ok = true;
    for step in 20000 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let k = (seed % 600) as i64;
        let op = (seed >> 32) % 10;
        if op < 5 {
            let fresh = s.add(k as u64);
            if fresh == model[k] { ok = false; }
            if fresh { count++; }
            model[k] = true;
        } else if op < 8 {
            let gone = s.remove(k as u64);
            if gone != model[k] { ok = false; }
            if gone { count--; }
            model[k] = false;
        } else if s.contains(k as u64) != model[k] {
            ok = false;
        }
        if s.count != count { ok = false; }
    }
    var seen = 0;
    s.each() { key, v => seen++; };
    print(ok, " ", seen == s.count, " ", bytes_per_slot(s));
    s.clear();
    print(s.count, " ", s.contains(5));
}
