// The Goose standard library: `ordered_dictionary` (docs/stdlib.md), a
// dictionary that keeps its entries in insertion order. The entries lie in
// one dense array, `each` walks it in order, and an index of {tag, entry
// index} pairs (open addressing, linear probing, a power-of-two length, the
// tag the low 31 bits of the key's hash with bit 31 set, 0 for unused)
// finds an entry in O(1). The probe, the tag, the in-place growth at 2/3 load
// and the backward-shift deletion are the ones of `dictionary`, moved onto
// the index (docs/design/dictionary_layouts.md, variant A).
//
// remove is a swap-remove: the last entry moves into the hole, so the order
// is the insertion order until the first remove. remove_ordered shifts the
// entries after the hole instead, O(n), and keeps the order.
//
// The index and the entries grow separately, so this is a root struct: a
// local or global variable, not a field or a result. As in
// `dictionary`, a reference obtained from get/get_or_insert, or a binder
// inside each, may not be in scope at the next insert, update, remove or
// clear. Key and value requirements are `dictionary`'s.

import std;

struct od_meta { tag: u32, idx: u32 }
struct od_entry<K, V> { key: K, val: V }
root struct ordered_dictionary<K, V> { meta: od_meta[>..<] = [], entries: od_entry<K, V>[>..<] = [] }

fn od_tag(h: u64) -> u32 { (h as! u32) | 2147483648 }

// The index slot of the entry with hash h whose key F accepts, or else the
// unused slot where such an entry goes, for a table that has one.
fn od_slot<K, V, F>(d: ordered_dictionary<K, V>&, h: u64) -> i64 {
    let tag = od_tag(h);
    let mask = d.meta.len - 1;
    var i = (h & (mask as u64)) as i64;
    loop {
        let m = d.meta[i];
        if m.tag == tag {
            if F(d.entries[m.idx as i64].key) { return i; }
        } else if m.tag == 0 {
            return i;
        }
        i = (i + 1) & mask;
    }
}

// The entry index of key, or -1.
fn od_probe<K, V>(d: ordered_dictionary<K, V>&, key: K) -> i64 {
    if d.entries.len == 0 { return -1; }
    let m = d.meta[od_slot(d, key.hash()) { k => k == key }];
    if m.tag == 0 { return -1; }
    return m.idx as i64;
}

// Room for one more entry: the index starts at 8 slots and doubles at 2/3 load.
fn od_room<K, V>(d: ordered_dictionary<K, V>&) {
    let n = d.meta.len;
    if n == 0 {
        od_grow(d, 8);
    } else if (d.entries.len + 1) * 3 > n * 2 {
        od_grow(d, n * 2);
    }
}

// Grows the index to cap slots, a power of two above its length, in place
// (dict_grow of dictionary.goose): every used slot is re-placed by a walk
// over the old ones in cyclic order from just after an unused one.
fn od_grow<K, V>(d: ordered_dictionary<K, V>&, cap: i64) {
    let old = d.meta.len;
    d.meta.resize(cap, od_meta { 0, 0 });
    if d.entries.len == 0 { return; }
    let mask = cap - 1;
    var s = 0;
    while d.meta[s].tag != 0 { s += 1; }
    for k in 1..old {
        var p = s + k;
        if p >= old { p -= old; }
        let m = d.meta[p];
        if m.tag != 0 {
            var q = (m.tag as i64) & mask;
            if mask >= 2147483648 { q = (d.entries[m.idx as i64].key.hash() & (mask as u64)) as i64; }
            d.meta[p] = od_meta { 0, 0 };
            while d.meta[q].tag != 0 { q = (q + 1) & mask; }
            d.meta[q] = m;
        }
    }
}

// Appends (key, val) as entry number d.entries.len, whose index slot is i.
fn od_add<K, V>(d: ordered_dictionary<K, V>&, i: i64, h: u64, key: K, val: V) {
    d.meta[i] = od_meta { od_tag(h), d.entries.len as! u32 };
    d.entries.push(od_entry<K, V> { key, val });
}

// The number of entries.
fn len<K, V>(d: ordered_dictionary<K, V>&) -> i64 { d.entries.len }

// A reference to the value for key, or null.
fn get<K, V>(d: ordered_dictionary<K, V>&, key: K) -> V? {
    let e = od_probe(d, key);
    if e < 0 { return null; }
    return d.entries[e].val;
}

fn contains<K, V>(d: ordered_dictionary<K, V>&, key: K) -> bool { od_probe(d, key) >= 0 }

// Sets key to val; true if the key was new (it then goes last). An old key
// keeps its place and its stored key.
fn insert<K, V>(d: ordered_dictionary<K, V>&, key: K, val: V) -> bool {
    od_room(d);
    let h = key.hash();
    let i = od_slot(d, h) { k => k == key };
    let m = d.meta[i];
    if m.tag != 0 {
        // The whole entry, since `=` into a reference V would write its pointee (§3.8).
        let e = m.idx as i64;
        d.entries[e] = od_entry<K, V> { d.entries[e].key, val };
        return false;
    }
    od_add(d, i, h, key, val);
    return true;
}

// The value for key, inserted as v0 first if absent.
fn get_or_insert<K, V>(d: ordered_dictionary<K, V>&, key: K, v0: V) -> V& {
    od_room(d);
    let h = key.hash();
    let i = od_slot(d, h) { k => k == key };
    if d.meta[i].tag == 0 { od_add(d, i, h, key, v0); }
    return d.entries[d.meta[i].idx as i64].val;
}

// F(val&) on the value for key, inserted as v0 first if absent.
fn update<K, V, F>(d: ordered_dictionary<K, V>&, key: K, v0: V) {
    od_room(d);
    let h = key.hash();
    let i = od_slot(d, h) { k => k == key };
    if d.meta[i].tag == 0 { od_add(d, i, h, key, v0); }
    F(&d.entries[d.meta[i].idx as i64].val);
}

// The entries of a table whose caller computes the hashes (see `dictionary`):
// h is the hash and F(key) the equality on the stored key. They return the
// entry index, which stays until a remove; read d.entries[i] through it before
// the next mutating call. Use one hash function for the whole table, and no
// more than 2^31 index slots (the assert). `remove` hashes with the key's own
// `hash`, so a table filled with other hashes is not removed from.

// The entry index of the entry with hash h whose key F accepts, or -1.
fn find_hashed<K, V, F>(d: ordered_dictionary<K, V>&, h: u64) -> i64 {
    if d.entries.len == 0 { return -1; }
    let m = d.meta[od_slot(d, h, F)];
    if m.tag == 0 { return -1; }
    return m.idx as i64;
}

// The entry index of the entry with hash h whose key F accepts; if there is
// none, (key, v0) is added last first.
fn get_or_insert_hashed<K, V, F>(d: ordered_dictionary<K, V>&, h: u64, key: K, v0: V) -> i64 {
    assert(d.meta.len < 2147483648);
    od_room(d);
    let i = od_slot(d, h, F);
    if d.meta[i].tag == 0 { od_add(d, i, h, key, v0); }
    return d.meta[i].idx as i64;
}

// Takes key out of the index (backward-shift deletion); the entry stays.
// Returns its entry index, or -1 if the key is absent.
fn od_unlink<K, V>(d: ordered_dictionary<K, V>&, key: K) -> i64 {
    if d.entries.len == 0 { return -1; }
    var i = od_slot(d, key.hash()) { k => k == key };
    let gone = d.meta[i];
    if gone.tag == 0 { return -1; }
    let mask = d.meta.len - 1;
    var j = i;
    loop {
        j = (j + 1) & mask;
        let m = d.meta[j];
        if m.tag == 0 { break; }
        var h = (m.tag as i64) & mask;
        if mask >= 2147483648 { h = (d.entries[m.idx as i64].key.hash() & (mask as u64)) as i64; }
        // An entry whose home is not in the cyclic range (i, j] can move up
        // into the hole without leaving its probe sequence.
        if ((j - h) & mask) >= ((j - i) & mask) {
            d.meta[i] = m;
            i = j;
        }
    }
    d.meta[i] = od_meta { 0, 0 };
    return gone.idx as i64;
}

// Removes key; true if it was there. The last entry moves into its place
// (O(1)); remove_ordered keeps the order.
fn remove<K, V>(d: ordered_dictionary<K, V>&, key: K) -> bool {
    let e = od_unlink(d, key);
    if e < 0 { return false; }
    let last = d.entries.len - 1;
    if e != last {
        // The last entry's index slot, found from its key's hash.
        let mask = d.meta.len - 1;
        var q = (d.entries[last].key.hash() & (mask as u64)) as i64;
        while d.meta[q].tag == 0 || d.meta[q].idx as i64 != last { q = (q + 1) & mask; }
        d.meta[q].idx = e as! u32;
        d.entries[e] = d.entries[last];
    }
    d.entries.pop();
    return true;
}

// Removes key and keeps the order of the others; true if it was there. O(n):
// the entries after it shift down, and the index is walked to renumber them.
fn remove_ordered<K, V>(d: ordered_dictionary<K, V>&, key: K) -> bool {
    let e = od_unlink(d, key);
    if e < 0 { return false; }
    d.entries.remove_at(e);
    for &m in d.meta { if m.tag != 0 && m.idx as i64 > e { m.idx -= 1; } }
    return true;
}

fn clear<K, V>(d: ordered_dictionary<K, V>&) {
    for &m in d.meta { m.tag = 0; }
    d.entries.clear();
}

// Room for n entries without growing.
fn reserve<K, V>(d: ordered_dictionary<K, V>&, n: i64) {
    if n <= 0 { return; }
    let need = max(next_pow2((n * 3 + 1) / 2), 8);
    if need > d.meta.len { od_grow(d, need); }
}

// F(key, val&) for every entry, in insertion order (until a remove).
fn each<K, V, F>(d: ordered_dictionary<K, V>&) {
    for &e in d.entries { F(e.key, &e.val); }
}
