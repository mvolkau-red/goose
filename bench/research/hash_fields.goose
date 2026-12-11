// Lookups of a struct key whose `hash` is written by hand against one derived by
// std's hash_fields<T> (a const for over fields<T>): the same four fields, the
// same table, ns per lookup. Both hashes are a hash_combine chain over the
// fields, so the generated C should be the same up to the seed.
//
//   goose bench/research/hash_fields.goose
import dictionary;
import os;

struct by_hand { a: i64, b: i64, c: i64, d: i64 }
fn hash(k: by_hand) -> u64 {
    hash_combine(hash_combine(hash_combine(hash(k.a), hash(k.b)), hash(k.c)), hash(k.d))
}

struct derived { a: i64, b: i64, c: i64, d: i64 }
fn hash(k: derived) -> u64 { hash_fields(k) }

fn main() {
    let n = 100000;
    let rounds = 50;
    var t1 = dictionary<by_hand, i64> {};
    var t2 = dictionary<derived, i64> {};
    for i in n {
        t1.insert(by_hand { i, i * 3, i ^ 5, 7 }, i);
        t2.insert(derived { i, i * 3, i ^ 5, 7 }, i);
    }
    var sum1 = 0;
    var sum2 = 0;
    let s1 = clock_ns();
    for r in rounds {
        for i in n {
            let g = t1.get(by_hand { i, i * 3, i ^ 5, 7 });
            if g { sum1 += g; }
        }
    }
    let s2 = clock_ns();
    for r in rounds {
        for i in n {
            let g = t2.get(derived { i, i * 3, i ^ 5, 7 });
            if g { sum2 += g; }
        }
    }
    let s3 = clock_ns();
    assert(sum1 == sum2);
    print("by hand ", (s2 - s1) / (n * rounds), " ns/lookup, derived ", (s3 - s2) / (n * rounds), " ns/lookup");
}
