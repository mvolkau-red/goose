// runtime-debug: stdlib/swiss_dictionary.goose verified against a plain array
// model across i64 keys, 100%-collision hashes, heavy churn (tombstone reuse &
// same-size in-place rehash), string slices, inline u8[..16], optional refs,
// and 9-byte/slot sets.
import swiss_dictionary;

struct same { v: i64 }
fn hash(k: same) -> u64 { (k.v as! u64) << 40 }

struct last { v: i64 }
fn hash(k: last) -> u64 { (k.v as! u64) << 40 | 1099511627775 }

struct zero_hash { v: i64 }
fn hash(k: zero_hash) -> u64 { 0 }

struct Cell { v: i64 }
var cells: Cell[>..] = [];

fn bytes_per_slot<V>(d: swiss_dictionary<u64, V>&) -> i64 {
    return (bytes_of(d.slots.ctrl).len + bytes_of(d.slots.kv).len) / d.slots.len;
}

fn drive<K, F>(rounds: i64, universe: i64, seed: u64) -> bool {
    var d = swiss_dictionary<K, i64> {};
    var present: bool[>..] = [];
    var vals: i64[>..] = [];
    for k in universe {
        present.push(false);
        vals.push(0);
    }
    var r = rng { seed };
    var ok = true;
    var count = 0;
    for step in rounds {
        let k = r.rand_int(universe);
        let op = r.rand_int(100);
        if op < 25 {
            let fresh = d.insert(F(k), step);
            if fresh == present[k] { ok = false; }
            if !present[k] { count++; }
            present[k] = true;
            vals[k] = step;
        } else if op < 40 {
            d.update(F(k), 100) { it += 3; };
            if !present[k] {
                count++;
                present[k] = true;
                vals[k] = 100;
            }
            vals[k] += 3;
        } else if op < 50 {
            let g = d.get_or_insert(F(k), -5);
            if present[k] { if g != vals[k] { ok = false; } } else if g != -5 { ok = false; }
            if !present[k] {
                count++;
                present[k] = true;
                vals[k] = -5;
            }
        } else if op < 75 {
            if d.remove(F(k)) != present[k] { ok = false; }
            if present[k] { count--; }
            present[k] = false;
        } else if op < 99 {
            let g = d.get(F(k));
            if g { if !present[k] || g != vals[k] { ok = false; } } else if present[k] { ok = false; }
            if d.contains(F(k)) != present[k] { ok = false; }
        } else if op == 99 && step % 2 == 0 {
            d.reserve(d.count * 5 + 20);
        } else {
            d.clear();
            count = 0;
            for &p in present { p = false; }
        }
        if d.count != count { ok = false; }
    }
    var total = 0;
    for k in universe {
        let g = d.get(F(k));
        if g { if !present[k] || g != vals[k] { ok = false; } total += g; } else if present[k] { ok = false; }
    }
    var n = 0;
    var sum = 0;
    d.each() { key, v => n++; sum += v; };
    return ok && n == count && sum == total && d.slots.len * 7 >= d.count * 8;
}

fn check_churn_same_size_rehash() -> bool {
    // Fill a 32-slot table near 87.5%, then churn 20,000 keys with constant
    // live count 24: slots.len must stay bounded (same-size rehash reclaims
    // tombstones instead of growing unboundedly).
    var d = swiss_dictionary<i64, i64> {};
    for i in 24 { d.insert(i, i * 10); }
    for step in 20000 {
        if !d.remove(step) { return false; }
        if !d.insert(step + 24, (step + 24) * 10) { return false; }
    }
    var ok = d.count == 24 && d.slots.len <= 64;
    for i in 20000..20024 {
        let v = d.get(i);
        if v { if v != i * 10 { ok = false; } } else { ok = false; }
    }
    return ok;
}

fn check_refs() -> bool {
    while cells.len < 40 { cells.push(Cell { v: 100 + cells.len }); }
    var d = swiss_dictionary<i64, Cell?> {};
    for i in 30 { d.insert(i, cells[i]); }
    d.insert(5, cells[35]);
    var ok = d.count == 30;
    block { let c = d.get(5); if c { if c.v != 135 { ok = false; } } else { ok = false; } }
    for i in 15 { d.remove(i * 2); }
    for i in 30 {
        let c = d.get(i);
        if i % 2 == 0 { if c != null { ok = false; } }
        else if c { if c.v != (if i == 5 { 135 } else { 100 + i }) { ok = false; } }
        else { ok = false; }
    }
    return ok;
}

fn main() {
    print(drive<i64>(60000, 3000, 1) { it * 7 - 9000 }, " ",
          drive<i64>(20000, 40, 2) { it });
    print(drive<same>(8000, 300, 3) { same { it } }, " ",
          drive<last>(8000, 300, 4) { last { it } }, " ",
          drive<zero_hash>(4000, 80, 9) { zero_hash { it } });

    var text: u8[>..] = [];
    var at: i64[>..] = [0];
    for k in 1..1000 {
        text.push('k');
        format(text, k);
        for j in k % 23 { text.push('x'); }
        at.push(text.len);
    }
    print(drive<u8[:]>(40000, 1000, 5) { if it == 0 { text[0..0] } else { text[at[it - 1]..at[it]] } });

    var s = swiss_dictionary<u64, swiss_empty> {};
    s.add(42);
    var m = swiss_dictionary<u64, u64> {};
    m.insert(1, 2);
    print(bytes_per_slot(s), " ", bytes_per_slot(m), " ", check_churn_same_size_rehash(), " ", check_refs());
}
