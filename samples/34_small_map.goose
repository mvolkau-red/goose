// A hash map and a hash set as data-oriented containers: one array of rows
// stored by column, which in .NET takes SmallMap<K, TEntry, TEq, TStackCap,
// TStackHashes, TStackEntries, TEntries> and six wrapper structs (ImTools,
// FastExpressionCompiler). Here a `columns struct` gives the two arrays the
// map is made of, the packed probe words (`meta`) and the entries, one length
// and one region, in a struct that is an ordinary value: a field, a result.
//
// meta[i] is 0 for an unused slot of the table. Otherwise its top 5 bits are
// the probe count (1 at the key's home slot, 2 one slot on, ...), its low
// bits the index of the key's entry, and the bits between the hash that sits
// above those. A lookup walks meta alone, from the home slot, until a probe
// count below its own proves the key absent (Robin Hood hashing: an insert
// takes a slot from an entry nearer its home), and reads an entry only where
// the probe count and the hash bits agree. Entries lie dense, in insertion
// order, at rows 0 .. count - 1 of the same arrays: growing the table
// resizes the columns in place and moves no entry.
import std;

struct entry<K, V> { key: K, val: V }
columns struct map_row<K, V> { meta: u32, e: entry<K, V> }
struct small_map<K, V> { count: i64 = 0, rows: map_row<K, V>[>..<] = [] }

// A set is a map to a value of no bytes: its entry is the key, and its
// column is the key's alone.
struct nothing {}

const hash_bits: u32 = 134217727;     // 2^27 - 1: what the probe count leaves.
const one_probe: u32 = 134217728;     // 2^27: one more in the probe count.

// The bits of the hash above the table's index bits.
fn above(h: u32, mask: i64) -> u32 { h & hash_bits & ~(mask as u32) }

// The index of key's entry, or -1.
fn find<K, V>(m: small_map<K, V>&, key: K) -> i64 {
    if m.count == 0 { return -1; }
    let h = key.hash() as! u32;
    let mask = m.rows.len - 1;
    let want = above(h, mask);
    var i = (h as i64) & mask;
    var probe: u32 = 1;
    loop {
        let x = m.rows[i].meta;
        if x >> 27 < probe { return -1; }
        if x >> 27 == probe && above(x, mask) == want {
            let j = (x as i64) & mask;
            if m.rows[j].e.key == key { return j; }
        }
        i = (i + 1) & mask;
        probe += 1;
    }
}

// Places the word of an entry, carried through the table from its home slot
// on: a slot with a smaller probe count is taken over, and its word carried on
// in turn. False when a probe count gets too large to keep in 5 bits.
fn place<K, V>(m: small_map<K, V>&, home: i64, word: u32) -> bool {
    let mask = m.rows.len - 1;
    var i = home;
    var w = word;
    loop {
        let x = m.rows[i].meta;
        if x == 0 {
            m.rows[i].meta = w;
            return true;
        }
        if x >> 27 < w >> 27 {
            m.rows[i].meta = w;
            w = x;
        }
        i = (i + 1) & mask;
        w += one_probe;
        if w >> 27 > 30 { return false; }
    }
}

// Doubles the table, its columns in place, and makes every word again for the
// larger mask from the entries, which stay where they are.
fn grow<K, V>(m: small_map<K, V>&) {
    var cap = max(m.rows.len * 2, 8);
    loop {
        m.rows.resize(cap, map_row<K, V> { 0, entry<K, V> { default<K>(), default<V>() } });
        let mask = cap - 1;
        for &t in m.rows.meta { t = 0; }
        var ok = true;
        var j = 0;
        while ok && j < m.count {
            let h = m.rows[j].e.key.hash() as! u32;
            ok = place(m, (h as i64) & mask, one_probe | above(h, mask) | (j as u32));
            j += 1;
        }
        if ok { return; }
        cap *= 2;
    }
}

// Sets the value of key, adding the entry if there is none; true if it was new.
fn insert<K, V>(m: small_map<K, V>&, key: K, val: V) -> bool {
    let at = find(m, key);
    if at >= 0 {
        m.rows[at].e.val = val;
        return false;
    }
    if m.rows.len == 0 || (m.count + 1) * 8 > m.rows.len * 7 { grow(m); }
    let mask = m.rows.len - 1;
    let h = key.hash() as! u32;
    let j = m.count;
    m.rows[j].e = entry<K, V> { key, val };
    m.count += 1;
    // A probe run too long for its 5 bits grows the table, which makes this
    // entry's word with the rest.
    if !place(m, (h as i64) & mask, one_probe | above(h, mask) | (j as u32)) { grow(m); }
    return true;
}

// A reference to the value of key, or null.
fn get<K, V>(m: small_map<K, V>&, key: K) -> V? {
    let j = find(m, key);
    if j < 0 { return null; }
    return m.rows[j].e.val;
}

fn contains<K, V>(m: small_map<K, V>&, key: K) -> bool { find(m, key) >= 0 }

// The set's name for insert.
fn add<K>(s: small_map<K, nothing>&, key: K) -> bool { insert(s, key, nothing {}) }

fn main() {
    var ages = small_map<const u8[:], i64> {};
    ages.insert("ann", 31);
    ages.insert("bob", 27);
    ages.insert("cy", 44);
    ages.insert("bob", 28);                         // an update, not a new entry
    let bob = ages.get("bob");
    if bob { print("bob ", bob); }
    print(ages.count, " ", ages.contains("ann"), " ", ages.contains("dee"));

    // Many entries: the table grows in place, and every key is still found.
    var squares = small_map<i64, i64> {};
    for k in 5000 { squares.insert(k * 7, k * k); }
    var ok = squares.count == 5000;
    for k in 5000 {
        let v = squares.get(k * 7);
        if !v || v != k * k { ok = false; }
    }
    for k in 5000 { if squares.contains(k * 7 + 1) { ok = false; } }
    print(ok, " ", squares.count, " ", squares.rows.len);

    // A set: its rows are the probe words and the keys, 12 bytes a slot.
    var seen = small_map<i64, nothing> {};
    var fresh = 0;
    for k in 3000 { if seen.add(k * k % 1009) { fresh++; } }
    print(fresh, " ", seen.count, " ", seen.contains(4), " ", seen.contains(1008));
}
