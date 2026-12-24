// runtime-debug: stdlib/string_dictionary.goose against a plain array model
// that also holds the order. Random inserts, updates, get_or_insert, removes,
// lookups and the odd clear or reserve over keys of every length the string
// hash reads its own way (none, 1-3, 4-8, 9 and more bytes); every result
// and the length are checked as it goes, and `each` must visit the keys in the
// model's order (the insertion order, with the last entry moved into the hole
// of a remove). Keys are passed in a scratch buffer that is overwritten right
// after each call, and the table looked up through a second copy of the text:
// the table owns its keys.
import string_dictionary;

// Key k is "k", its digits and k % 37 x's; key 0 is empty.
var text: u8[>..] = [];
var at: i64[>..] = [0];
fn key(k: i64) -> u8[:] { if k == 0 { text[0..0] } else { text[at[k - 1]..at[k]] } }

fn drive(rounds: i64, universe: i64, seed: u64) -> bool {
    var d = string_dictionary<i64> {};
    var present: bool[>..] = [];
    var vals: i64[>..] = [];
    var order: i64[>..] = [];
    var scratch: u8[>..] = [];
    for k in universe {
        present.push(false);
        vals.push(0);
    }
    var r = rng { seed };
    var ok = true;
    for step in rounds {
        let k = r.rand_int(universe);
        let op = r.rand_int(100);
        scratch.clear();
        for b in key(k) { scratch.push(b); }
        if op < 30 {
            let fresh = d.insert(scratch, step);
            if fresh == present[k] { ok = false; }
            if !present[k] { order.push(k); }
            present[k] = true;
            vals[k] = step;
        } else if op < 45 {
            d.update(scratch, 100) { it += 3; };
            if !present[k] {
                order.push(k);
                present[k] = true;
                vals[k] = 100;
            }
            vals[k] += 3;
        } else if op < 55 {
            let g = d.get_or_insert(scratch, -5);
            if present[k] { if g != vals[k] { ok = false; } } else if g != -5 { ok = false; }
            if !present[k] {
                order.push(k);
                present[k] = true;
                vals[k] = -5;
            }
        } else if op < 75 {
            if d.remove(scratch) != present[k] { ok = false; }
            if present[k] { for i in order.len { if order[i] == k { order.swap_remove(i); break; } } }
            present[k] = false;
        } else if op < 98 {
            let g = d.get(scratch);
            if g { if !present[k] || g != vals[k] { ok = false; } } else if present[k] { ok = false; }
            if d.contains(scratch) != present[k] { ok = false; }
        } else if op == 98 {
            d.reserve(d.len() * 5 + 20);
        } else {
            d.clear();
            order.clear();
            for &p in present { p = false; }
        }
        for &b in scratch { b = 'Z'; }
        if d.len() != order.len { ok = false; }
        if order.len < 40 || step % 97 == 0 {
            var i = 0;
            d.each() { s, v =>
                if i >= order.len || s != key(order[i]) || v != vals[order[i]] { ok = false; }
                i++;
            };
            if i != order.len { ok = false; }
        }
    }
    var total = 0;
    for k in universe {
        let g = d.get(key(k));
        if g { if !present[k] || g != vals[k] { ok = false; } total += g; } else if present[k] { ok = false; }
    }
    var i = 0;
    var sum = 0;
    d.each() { s, v =>
        if i >= order.len || s != key(order[i]) { ok = false; }
        i++;
        sum += v;
    };
    return ok && i == order.len && sum == total && d.meta.len * 2 >= d.len() * 3;
}

fn main() {
    for k in 1..2000 {
        text.push('k');
        format(text, k);
        for j in k % 37 { text.push('x'); }
        at.push(text.len);
    }
    print(drive(60000, 2000, 1), " ", drive(20000, 40, 2), " ", drive(5000, 1, 3));   // true true true

    // Keys that are literals, the empty one, and prefixes of each other.
    var d = string_dictionary<i64> {};
    d.insert("", 1);
    d.insert("a", 2);
    d.insert("ab", 3);
    d.insert("abc", 4);
    d.insert("ab", 5);
    d.remove("a");
    var s: u8[>..] = [];
    d.each() { k, v => format(s, "[", k, "]", v, " "); };
    print(s, d.len(), " ", d.contains("a"), " ", d.contains("abc"), " ", d.get("ab"));    // []1 [abc]4 [ab]5 3 false true 5
}
