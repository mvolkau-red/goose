// Automatic structural hashing fallback (`hash_fields`) for struct keys in
// `dictionary` and `ordered_dictionary`, without breaking custom `fn hash`.
import dictionary;
import ordered_dictionary;

struct Coord { x: i64, y: i64 }

struct Segment { a: Coord, b: Coord }

// Custom hash override still takes precedence over automatic `hash_fields`.
struct CustomKey { id: i64, tag: i64 }
var custom_calls = 0;
fn hash(k: CustomKey) -> u64 {
    custom_calls += 1;
    return hash_mix(k.id as! u64);
}

fn main() {
    // Plain struct key: no manual `fn hash` written!
    var d = dictionary<Coord, i64> {};
    d.insert(Coord { x: 1, y: 2 }, 10);
    d.insert(Coord { x: 2, y: 1 }, 20);
    print(d.get(Coord { x: 1, y: 2 }) ?? -1, " ",
          d.get(Coord { x: 2, y: 1 }) ?? -1, " ",
          d.get(Coord { x: 9, y: 9 }) ?? -1);

    // Nested struct key + ordered_dictionary.
    var od = ordered_dictionary<Segment, i64> {};
    od.insert(Segment { a: Coord { x: 1, y: 2 }, b: Coord { x: 3, y: 4 } }, 77);
    print(od.get(Segment { a: Coord { x: 1, y: 2 }, b: Coord { x: 3, y: 4 } }) ?? -1);

    // Swapped fields hash apart (order-sensitive `hash_fields`).
    print(Coord { x: 1, y: 2 }.hash() != Coord { x: 2, y: 1 }.hash());

    // Custom `fn hash` still wins over automatic fallback.
    var cd = dictionary<CustomKey, i64> {};
    cd.insert(CustomKey { id: 5, tag: 1 }, 100);
    print(cd.get(CustomKey { id: 5, tag: 1 }) ?? -1, " ", custom_calls > 0);
}
