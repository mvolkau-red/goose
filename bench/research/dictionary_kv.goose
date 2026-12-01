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
// Each slot keeps a tag: 0 when the slot is unused, else the low 31 bits of
// the key's hash with bit 31 set. A probe compares keys only where the tags
// agree, and while the table has at most 2^31 slots the tag holds the home
// slot, so growth and removal never hash a key again (a larger table hashes
// the keys it moves). The table doubles in place at 2/3 load.
//
// The variant of stdlib/dictionary.goose measured in docs/design/multi_column.md (Result): the key and the value in one
// column `kv` (the layout the design chose) rather than a column each, which keeps a hit on two cache lines. The existing tests
// read d.slots[i].key, so the stdlib keeps three columns. To measure it, copy stdlib/ to a directory, put this file over
// dictionary.goose there and build a bench with `goose build --stdlib DIR`.
//
// The slots are a columns array (spec §3.4): the tags, the keys and the
// values each have a run of their own, so a probe walks 4 bytes per slot
// until it finds the key's tag or an unused one, and a miss touches no key.
// A value that takes no bytes (`empty`, a set's) has no run at all, and a set
// of u64 costs 12 bytes a slot.
//
// The slot array is grow-shrink so that growth can resize it in place
// through a reference (spec §5.2); as a consequence a reference obtained
// from get/get_or_insert, or a binder inside each, may not be in scope at
// the next insert, update, remove or clear (the checker says so).

import std;

struct kvpair<K, V> { key: K, val: V }
columns struct dictionary_slot<K, V> { sealed tag: u32, kv: kvpair<K, V> }
struct dictionary<K, V> { count: i64 = 0, slots: dictionary_slot<K, V>[>..<] = [] }

// The value of a set, `dictionary<K, empty>`: it takes no bytes.
struct empty {}

fn dict_tag(h: u64) -> u32 { (h as! u32) | 2147483648 }

// The slot of the entry with hash h whose key F accepts, or else the unused
// slot where such an entry goes, for a table that has one. Keys are compared
// only where the tags agree.
fn dict_slot<K, V, F>(d: dictionary<K, V>&, h: u64) -> i64 {
    let tag = dict_tag(h);
    let mask = d.slots.len - 1;
    var i = (h & (mask as u64)) as i64;
    loop {
        let t = d.slots[i].tag;
        if t == tag {
            if F(d.slots[i].kv.key) { return i; }
        } else if t == 0 {
            return i;
        }
        i = (i + 1) & mask;
    }
}

// The slot holding key, or -1.
fn dict_probe<K, V>(d: dictionary<K, V>&, key: K) -> i64 {
    if d.count == 0 { return -1; }
    let i = dict_slot(d, key.hash()) { k => k == key };
    if d.slots[i].tag == 0 { return -1; }
    return i;
}

// Room for one more entry: the table starts at 8 slots and doubles at 2/3
// load. With its two calls dict_grow stays a function of its own rather than
// being inlined into each caller, which keeps the callers small, and the
// stack top that resize fills through stays in a register there
// (docs/implementation.md §6.10).
fn dict_room<K, V>(d: dictionary<K, V>&) {
    if d.slots.len == 0 {
        dict_grow(d, 8);
    } else if (d.count + 1) * 3 > d.slots.len * 2 {
        dict_grow(d, d.slots.len * 2);
    }
}

// Grows the table to cap slots, a power of two above its length, in place:
// the new slots start unused, and every entry is re-placed by a walk over the
// old slots in cyclic order from just after an unused one. Each entry then
// lands within a run of slots that have all been walked already, so no
// entry yet to be moved ever lies on a moved entry's probe path.
fn dict_grow<K, V>(d: dictionary<K, V>&, cap: i64) {
    let old = d.slots.len;
    d.slots.resize(cap, dictionary_slot<K, V> { 0, kvpair<K, V> { default<K>(), default<V>() } });
    if d.count == 0 { return; }
    let mask = cap - 1;
    var s = 0;
    while d.slots[s].tag != 0 { s += 1; }
    for k in 1..old {
        var p = s + k;
        if p >= old { p -= old; }
        let t = d.slots[p].tag;
        if t != 0 {
            var q = (t as i64) & mask;
            if mask >= 2147483648 { q = (d.slots[p].kv.key.hash() & (mask as u64)) as i64; }
            let e = d.slots[p];
            d.slots[p].tag = 0;
            while d.slots[q].tag != 0 { q = (q + 1) & mask; }
            d.slots[q] = e;
        }
    }
}

// A reference to the value for key, or null.
fn get<K, V>(d: dictionary<K, V>&, key: K) -> V? {
    let i = dict_probe(d, key);
    if i < 0 { return null; }
    return d.slots[i].kv.val;
}

fn contains<K, V>(d: dictionary<K, V>&, key: K) -> bool { dict_probe(d, key) >= 0 }

// Sets key to val; true if the key was new. Like get_or_insert and update,
// it makes room for the key before the one walk that finds it or the unused
// slot where it goes.
fn insert<K, V>(d: dictionary<K, V>&, key: K, val: V) -> bool {
    dict_room(d);
    let h = key.hash();
    let i = dict_slot(d, h) { k => k == key };
    if d.slots[i].tag != 0 {
        // The whole slot, since `=` into a reference V would write its
        // pointee (§3.8); the stored key stays.
        d.slots[i] = dictionary_slot<K, V> { d.slots[i].tag, kvpair<K, V> { d.slots[i].kv.key, val } };
        return false;
    }
    d.slots[i] = dictionary_slot<K, V> { dict_tag(h), kvpair<K, V> { key, val } };
    d.count += 1;
    return true;
}

// The value for key, inserted as v0 first if absent.
fn get_or_insert<K, V>(d: dictionary<K, V>&, key: K, v0: V) -> V& {
    dict_room(d);
    let h = key.hash();
    let i = dict_slot(d, h) { k => k == key };
    if d.slots[i].tag == 0 {
        d.slots[i] = dictionary_slot<K, V> { dict_tag(h), kvpair<K, V> { key, v0 } };
        d.count += 1;
    }
    return d.slots[i].kv.val;
}

// F(val&) on the value for key, inserted as v0 first if absent.
fn update<K, V, F>(d: dictionary<K, V>&, key: K, v0: V) {
    dict_room(d);
    let h = key.hash();
    let i = dict_slot(d, h) { k => k == key };
    if d.slots[i].tag == 0 {
        d.slots[i] = dictionary_slot<K, V> { dict_tag(h), kvpair<K, V> { key, v0 } };
        d.count += 1;
    }
    F(&d.slots[i].kv.val);
}

// The entries of a table whose caller computes the hashes (an interning table
// whose keys are ids of values stored elsewhere, a key that is its own hash):
// h is the hash and F(key) the equality, which the caller defines on the
// stored key, so the new key need not exist yet in a form K can compare. Use
// one hash function for the whole table: growth keeps the tags, and hashes
// the keys again only above 2^31 slots, which these refuse (the assert). K
// still needs `hash`, for that case.

// The slot of the entry with hash h whose key F accepts, or -1. Read the key
// and value through d.slots[i] before the next mutating call.
fn find_hashed<K, V, F>(d: dictionary<K, V>&, h: u64) -> i64 {
    if d.count == 0 { return -1; }
    let i = dict_slot(d, h, F);
    if d.slots[i].tag == 0 { return -1; }
    return i;
}

// The slot of the entry with hash h whose key F accepts; if there is none,
// (key, v0) is added first (d.count grows).
fn get_or_insert_hashed<K, V, F>(d: dictionary<K, V>&, h: u64, key: K, v0: V) -> i64 {
    assert(d.slots.len < 2147483648);
    dict_room(d);
    let i = dict_slot(d, h, F);
    if d.slots[i].tag == 0 {
        d.slots[i] = dictionary_slot<K, V> { dict_tag(h), kvpair<K, V> { key, v0 } };
        d.count += 1;
    }
    return i;
}

// Removes key; true if it was there.
fn remove<K, V>(d: dictionary<K, V>&, key: K) -> bool {
    var i = dict_probe(d, key);
    if i < 0 { return false; }
    let mask = d.slots.len - 1;
    var j = i;
    loop {
        j = (j + 1) & mask;
        let t = d.slots[j].tag;
        if t == 0 { break; }
        var h = (t as i64) & mask;
        if mask >= 2147483648 { h = (d.slots[j].kv.key.hash() & (mask as u64)) as i64; }
        // An entry whose home is not in the cyclic range (i, j] can move up
        // into the hole without leaving its probe sequence.
        if ((j - h) & mask) >= ((j - i) & mask) {
            d.slots[i] = d.slots[j];
            i = j;
        }
    }
    d.slots[i] = dictionary_slot<K, V> { 0, kvpair<K, V> { default<K>(), default<V>() } };
    d.count -= 1;
    return true;
}

fn clear<K, V>(d: dictionary<K, V>&) {
    for &t in d.slots.tag { t = 0; }
    d.count = 0;
}

// Room for n entries without growing.
fn reserve<K, V>(d: dictionary<K, V>&, n: i64) {
    let need = max(next_pow2((n * 3 + 1) / 2), 8);
    if need > d.slots.len { dict_grow(d, need); }
}

// F(key, val&) for every entry, in no particular order.
fn each<K, V, F>(d: dictionary<K, V>&) {
    for t, i in d.slots.tag { if t != 0 { F(d.slots[i].kv.key, &d.slots[i].kv.val); } }
}

// A set is a dictionary of `empty`: these are its names for insert, contains
// and remove (`contains` and `remove` are the dictionary's own). True if the
// key was new.
fn add<K>(s: dictionary<K, empty>&, key: K) -> bool { insert(s, key, empty {}) }
