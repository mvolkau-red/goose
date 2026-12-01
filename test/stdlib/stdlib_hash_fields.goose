// runtime-debug: std's hash_fields<T>, the derived `hash` of a struct: one
// line per key type to opt in. Checked against the hand-written combine of
// the fields, with swapped fields, a float field (-0.0 == 0.0), a slice field,
// a nested key and a variant payload, then as the key of a dictionary.
import dictionary;

struct pair { a: i64, b: i64 }
fn hash(k: pair) -> u64 { hash_fields(k) }

struct mixed { p: pair, t: const u8[:], f: f64, ok: bool }
fn hash(k: mixed) -> u64 { hash_fields(k) }

struct empty {}

enum shape { circle { r: i64 }, rect { w: i64, h: i64 } }
// An enum's derived hash: each variant's payload.
fn hash(s: shape) -> u64 { match s { const for <N, V> in variants<shape> { V v => hash_fields(v), } } }

fn main() {
    let p = pair { 1, 2 };
    assert(hash(p) == hash_combine(hash_combine(0, hash(1)), hash(2)));
    assert(hash(p) != hash(pair { 2, 1 }));
    assert(hash_fields(empty {}) == 0);
    let m = mixed { p, "hi", 0.0, true };
    assert(hash(m) == hash(mixed { p, "hi", -0.0, true }));
    assert(hash(m) != hash(mixed { p, "ho", 0.0, true }));
    assert(hash(m) != hash(mixed { p, "hi", 0.0, false }));
    assert(hash(shape.rect { 3, 4 }) == hash_combine(hash_combine(0, hash(3)), hash(4)));
    assert(hash(shape.circle { 3 }) == hash_combine(0, hash(3)));
    assert(hash(shape.rect { 3, 4 }) != hash(shape.rect { 4, 3 }));

    var d = dictionary<pair, i64> {};
    for i in 1000 { d.insert(pair { i, i * 3 }, i); }
    var ok = d.count == 1000;
    for i in 1000 {
        let g = d.get(pair { i, i * 3 });
        if g { if g != i { ok = false; } } else { ok = false; }
    }
    block { let g = d.get(pair { 3, 1 }); if g { ok = false; } }
    print(ok);
    var dm = dictionary<mixed, i64> {};
    dm.insert(m, 7);
    block { let g = dm.get(mixed { p, "hi", -0.0, true }); if g { print(g); } }
}
