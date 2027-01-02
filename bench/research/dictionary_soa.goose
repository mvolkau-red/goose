// The Goose standard library: `dictionary` (docs/stdlib.md).
// Open addressing with linear probing over a power-of-two slot array,
// hash(key) & mask, backward-shift deletion (no tombstones). Keys and
// values are fixed-size; strings are keyed as u8[:] slices into text the
// caller owns, or as inline u8[..k]. A user key type provides
// `fn hash(k: key) -> u64` (and `==`), in its own namespace or the global
// one: `key.hash()` looks in the key type's namespace first (spec §11.1).
// A reference value is an optional one, plain or `in pool`: new slots hold
// default<V>(), which a non-optional reference has none of.
//
// Each slot has a tag: 0 when the slot is unused, else the low 31 bits of the
// key's hash with bit 31 set. A probe compares keys only where the tags agree,
// and while the table has at most 2^31 slots the tag holds the home slot, so
// growth and removal never hash a key again (a larger table hashes the keys it
// moves). The table doubles in place at 2/3 load.
//
// This is the experiment of docs/design/research_dictionary.md (Result, 1):
// the tags in an array of their own beside the slots, which makes the
// dictionary a root struct (no field of another struct, no result). To measure
// it, copy stdlib/ to a directory, put this file over dictionary.goose there
// and build a bench with `goose build --stdlib DIR`.

import std;

struct dictionary_slot<K, V> { key: K, val: V }
root struct dictionary<K, V> { count: i64 = 0, tags: u32[>..<] = [], slots: dictionary_slot<K, V>[>..<] = [] }

fn dict_tag(h: u64) -> u32 { (h as! u32) | 2147483648 }

// The slot holding key, or -1.
fn dict_probe<K, V>(d: dictionary<K, V>&, key: K) -> i64 {
    if d.count == 0 { return -1; }
    let h = key.hash();
    let tag = dict_tag(h);
    let mask = d.tags.len - 1;
    var i = (h & (mask as u64)) as i64;
    loop {
        let t = d.tags[i];
        if t == tag {
            if d.slots[i].key == key { return i; }
        } else if t == 0 {
            return -1;
        }
        i = (i + 1) & mask;
    }
}

// The slot holding key, or else the unused slot where it goes, for a table
// that has one.
fn dict_slot<K, V>(d: dictionary<K, V>&, key: K, h: u64) -> i64 {
    let tag = dict_tag(h);
    let mask = d.tags.len - 1;
    var i = (h & (mask as u64)) as i64;
    loop {
        let t = d.tags[i];
        if t == tag {
            if d.slots[i].key == key { return i; }
        } else if t == 0 {
            return i;
        }
        i = (i + 1) & mask;
    }
}

// Room for one more entry: the table starts at 8 slots and doubles at 2/3
// load. With its two calls dict_grow stays a function of its own rather than
// being inlined into each caller, which keeps the callers small, and the
// stack top that resize fills through stays in a register there
// (docs/implementation.md §6.10).
fn dict_room<K, V>(d: dictionary<K, V>&) {
    let n = d.tags.len;
    if n == 0 {
        dict_grow(d, 8);
    } else if (d.count + 1) * 3 > n * 2 {
        dict_grow(d, n * 2);
    }
}

// Grows the table to cap slots, a power of two above its length, in place:
// the new slots start unused, and every entry is re-placed by a walk over the
// old slots in cyclic order from just after an unused one. Each entry then
// lands within a run of slots that have all been walked already, so no
// entry yet to be moved ever lies on a moved entry's probe path.
fn dict_grow<K, V>(d: dictionary<K, V>&, cap: i64) {
    let old = d.tags.len;
    d.tags.resize(cap, 0);
    d.slots.resize(cap, dictionary_slot<K, V> { default<K>(), default<V>() });
    if d.count == 0 { return; }
    let mask = cap - 1;
    var s = 0;
    while d.tags[s] != 0 { s += 1; }
    for k in 1..old {
        var p = s + k;
        if p >= old { p -= old; }
        let t = d.tags[p];
        if t != 0 {
            var q = (t as i64) & mask;
            if mask >= 2147483648 { q = (d.slots[p].key.hash() & (mask as u64)) as i64; }
            let e = d.slots[p];
            d.tags[p] = 0;
            while d.tags[q] != 0 { q = (q + 1) & mask; }
            d.tags[q] = t;
            d.slots[q] = e;
        }
    }
}

// A reference to the value for key, or null.
fn get<K, V>(d: dictionary<K, V>&, key: K) -> V? {
    let i = dict_probe(d, key);
    if i < 0 { return null; }
    return d.slots[i].val;
}

fn contains<K, V>(d: dictionary<K, V>&, key: K) -> bool { dict_probe(d, key) >= 0 }

// Sets key to val; true if the key was new. Like get_or_insert and update,
// it makes room for the key before the one walk that finds it or the unused
// slot where it goes.
fn insert<K, V>(d: dictionary<K, V>&, key: K, val: V) -> bool {
    dict_room(d);
    let h = key.hash();
    let i = dict_slot(d, key, h);
    if d.tags[i] != 0 {
        // The whole slot, since `=` into a reference V would write its
        // pointee (§3.8); the stored key stays.
        d.slots[i] = dictionary_slot<K, V> { d.slots[i].key, val };
        return false;
    }
    d.tags[i] = dict_tag(h);
    d.slots[i] = dictionary_slot<K, V> { key, val };
    d.count += 1;
    return true;
}

// The value for key, inserted as v0 first if absent.
fn get_or_insert<K, V>(d: dictionary<K, V>&, key: K, v0: V) -> V& {
    dict_room(d);
    let h = key.hash();
    let i = dict_slot(d, key, h);
    if d.tags[i] == 0 {
        d.tags[i] = dict_tag(h);
        d.slots[i] = dictionary_slot<K, V> { key, v0 };
        d.count += 1;
    }
    return d.slots[i].val;
}

// F(val&) on the value for key, inserted as v0 first if absent.
fn update<K, V, F>(d: dictionary<K, V>&, key: K, v0: V) {
    dict_room(d);
    let h = key.hash();
    let i = dict_slot(d, key, h);
    if d.tags[i] == 0 {
        d.tags[i] = dict_tag(h);
        d.slots[i] = dictionary_slot<K, V> { key, v0 };
        d.count += 1;
    }
    F(&d.slots[i].val);
}

// Removes key; true if it was there.
fn remove<K, V>(d: dictionary<K, V>&, key: K) -> bool {
    var i = dict_probe(d, key);
    if i < 0 { return false; }
    let mask = d.tags.len - 1;
    var j = i;
    loop {
        j = (j + 1) & mask;
        let t = d.tags[j];
        if t == 0 { break; }
        var h = (t as i64) & mask;
        if mask >= 2147483648 { h = (d.slots[j].key.hash() & (mask as u64)) as i64; }
        // An entry whose home is not in the cyclic range (i, j] can move up
        // into the hole without leaving its probe sequence.
        if ((j - h) & mask) >= ((j - i) & mask) {
            d.tags[i] = t;
            d.slots[i] = d.slots[j];
            i = j;
        }
    }
    d.tags[i] = 0;
    d.slots[i] = dictionary_slot<K, V> { default<K>(), default<V>() };
    d.count -= 1;
    return true;
}

fn clear<K, V>(d: dictionary<K, V>&) {
    for &t in d.tags { t = 0; }
    d.count = 0;
}

// Room for n entries without growing.
fn reserve<K, V>(d: dictionary<K, V>&, n: i64) {
    let need = max(next_pow2((n * 3 + 1) / 2), 8);
    if need > d.tags.len { dict_grow(d, need); }
}

// F(key, val&) for every entry, in no particular order.
fn each<K, V, F>(d: dictionary<K, V>&) {
    for t, i in d.tags { if t != 0 { F(d.slots[i].key, &d.slots[i].val); } }
}
