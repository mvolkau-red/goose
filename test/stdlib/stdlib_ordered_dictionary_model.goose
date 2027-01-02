// runtime-debug: stdlib/ordered_dictionary.goose against a plain array model
// that also holds the order. Random inserts, updates, get_or_insert, removes
// (swap-remove, and remove_ordered, which keeps the order), lookups (plain
// and by caller hashes) and the odd clear or reserve, over a universe of
// keys; every result and the length are checked as it goes, and `each` must
// visit the keys in the model's order (the insertion order, with the last
// entry moved into the hole of a remove). The key types: integers; keys whose
// hashes agree in the low 40 bits, so every probe compares keys; keys that
// all hash to the last slot, so each run wraps past the end of the table;
// slices of text; and inline u8[..16] keys.
import ordered_dictionary;

struct same { v: i64 }
fn hash(k: same) -> u64 { (k.v as! u64) << 40 }

struct last { v: i64 }
fn hash(k: last) -> u64 { (k.v as! u64) << 40 | 1099511627775 }

// One run of `rounds` random operations on keys F(0) .. F(universe - 1);
// true if the table agreed with the model throughout.
fn drive<K, F>(rounds: i64, universe: i64, seed: u64) -> bool {
    var d = ordered_dictionary<K, i64> {};
    var present: bool[>..] = [];
    var vals: i64[>..] = [];
    var order: i64[>..] = [];   // the model: the keys in iteration order
    for k in universe {
        present.push(false);
        vals.push(0);
    }
    var r = rng { seed };
    var ok = true;
    for step in rounds {
        let k = r.rand_int(universe);
        let op = r.rand_int(100);
        if op < 25 {
            let fresh = d.insert(F(k), step);
            if fresh == present[k] { ok = false; }
            if !present[k] { order.push(k); }
            present[k] = true;
            vals[k] = step;
        } else if op < 35 {
            d.update(F(k), 100) { it += 3; };
            if !present[k] {
                order.push(k);
                present[k] = true;
                vals[k] = 100;
            }
            vals[k] += 3;
        } else if op < 45 {
            let g = d.get_or_insert(F(k), -5);
            if present[k] { if g != vals[k] { ok = false; } } else if g != -5 { ok = false; }
            if !present[k] {
                order.push(k);
                present[k] = true;
                vals[k] = -5;
            }
        } else if op < 50 {
            // The same through the caller's hash: the entry index of a key is its place in the order.
            let h = hash(F(k));
            let i = d.get_or_insert_hashed(h, F(k), -7) { kk => kk == F(k) };
            if !present[k] {
                order.push(k);
                present[k] = true;
                vals[k] = -7;
            }
            let j = d.find_hashed(h) { kk => kk == F(k) };
            if i != j { ok = false; }
            if order[i] != k || d.entries[i].val != vals[k] { ok = false; }
        } else if op < 65 {
            if d.remove(F(k)) != present[k] { ok = false; }
            if present[k] { for i in order.len { if order[i] == k { order.swap_remove(i); break; } } }
            present[k] = false;
        } else if op < 72 {
            if d.remove_ordered(F(k)) != present[k] { ok = false; }
            if present[k] { for i in order.len { if order[i] == k { order.remove_at(i); break; } } }
            present[k] = false;
        } else if op < 98 {
            let g = d.get(F(k));
            if g { if !present[k] || g != vals[k] { ok = false; } } else if present[k] { ok = false; }
            if d.contains(F(k)) != present[k] { ok = false; }
            let j = d.find_hashed(hash(F(k))) { kk => kk == F(k) };
            if (j >= 0) != present[k] { ok = false; }
        } else if op == 98 {
            d.reserve(d.len() * 5 + 20);
        } else {
            d.clear();
            order.clear();
            for &p in present { p = false; }
        }
        if d.len() != order.len { ok = false; }
        if order.len < 40 || step % 97 == 0 {
            var at = 0;
            d.each() { key, v =>
                if at >= order.len || key != F(order[at]) || v != vals[order[at]] { ok = false; }
                at++;
            };
            if at != order.len { ok = false; }
        }
    }
    var total = 0;
    for k in universe {
        let g = d.get(F(k));
        if g { if !present[k] || g != vals[k] { ok = false; } total += g; } else if present[k] { ok = false; }
    }
    var at = 0;
    var sum = 0;
    d.each() { key, v =>
        if at >= order.len || key != F(order[at]) { ok = false; }
        at++;
        sum += v;
    };
    return ok && at == order.len && sum == total && d.meta.len * 2 >= d.len() * 3;
}

fn main() {
    print(drive<i64>(60000, 3000, 1) { it * 7 - 9000 }, " ",
          drive<i64>(20000, 40, 2) { it });                             // true true
    print(drive<same>(8000, 300, 3) { same { it } }, " ",
          drive<last>(8000, 300, 4) { last { it } });                   // true true

    // Key k is "k", its digits and k % 37 x's; key 0 is empty.
    var text: u8[>..] = [];
    var at: i64[>..] = [0];
    for k in 1..2000 {
        text.push('k');
        format(text, k);
        for j in k % 37 { text.push('x'); }
        at.push(text.len);
    }
    print(drive<u8[:]>(60000, 2000, 5) { if it == 0 { text[0..0] } else { text[at[it - 1]..at[it]] } });  // true

    // The keys of at most 16 bytes, inline.
    var short: i64[>..] = [];
    for k in 1..2000 { if at[k] - at[k - 1] <= 16 { short.push(k); } }
    print(drive<u8[..16]>(40000, short.len, 6) {
        let k = short[it];
        let key: u8[..16] = text[at[k - 1]..at[k]];
        key
    });                                                                  // true

    // The documented order: swap-remove moves the last entry into the hole.
    var o = ordered_dictionary<i64, i64> {};
    for k in 10 { o.insert(k, k * k); }
    o.remove(2);
    o.remove_ordered(5);
    o.insert(2, 0);
    var s: u8[>..] = [];
    o.each() { k, v => format(s, k, ":", v, " "); };
    print(s);                                                            // 0:0 1:1 9:81 3:9 4:16 6:36 7:49 8:64 2:0
}
