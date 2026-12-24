// The Goose standard library: `ordered_dictionary` (docs/stdlib.md), a
// dictionary that keeps its entries in insertion order.
// Uses SwissTable 16-wide SIMD `soa struct` metadata (`tag: u8, idx: u32` —
// 5 B/slot, 37.5% smaller index, 87.5% max load factor, `match_byte16`
// triangular group probing) backed by dense insertion-ordered entries.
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

const OD_EMPTY:   u8 = 128;   // 0x80: MSB 1, never occupied since last rehash
const OD_DELETED: u8 = 254;   // 0xFE: MSB 1, tombstone (only when group was full)

soa struct od_meta { tag: u8, idx: u32 }
struct od_entry<K, V> { key: K, val: V }
root struct ordered_dictionary<K, V> {
    growth_left: i64                  = 0,
    meta:        od_meta[>..<]        = [],
    entries:     od_entry<K, V>[>..<] = [],
    hashes:      u64[>..<]            = [], // populated lazily only by `get_or_insert_hashed`
}

fn od_h2(h: u64) -> u8 { (h >> 57) as! u8 }
fn od_max_load(cap: i64) -> i64 { cap - (cap >> 3) }

// Returns the meta slot holding the entry with hash `h` whose key `F` accepts, or -1.
fn od_find_slot<K, V, F>(d: const ordered_dictionary<K, V>&, h: u64) -> i64 {
    if d.entries.len == 0 || d.meta.len == 0 { return -1; }
    let h2 = od_h2(h);
    let gmask = (d.meta.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step: i64 = 0;
    loop {
        let base = g << 4;
        var m = match_byte16(d.meta.tag, base, h2);
        while m != 0 {
            let slot = base + ctz(m);
            if F(d.entries[d.meta.idx[slot] as i64].key) { return slot; }
            m &= m - 1;
        }
        if match_byte16(d.meta.tag, base, OD_EMPTY) != 0 { return -1; }
        step += 1;
        g = (g + step) & gmask;
    }
}

// Returns the meta slot holding the matching key, or the first insertable slot (`EMPTY`/`DELETED`).
fn od_find_insert<K, V, F>(d: ordered_dictionary<K, V>&, h: u64) -> i64 {
    let h2 = od_h2(h);
    let gmask = (d.meta.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step:  i64 = 0;
    var first: i64 = -1;
    loop {
        let base = g << 4;
        var m = match_byte16(d.meta.tag, base, h2);
        while m != 0 {
            let slot = base + ctz(m);
            if F(d.entries[d.meta.idx[slot] as i64].key) { return slot; }
            m &= m - 1;
        }
        if first < 0 {
            let nf = match_high_bit16(d.meta.tag, base);
            if nf != 0 { first = base + ctz(nf); }
        }
        if match_byte16(d.meta.tag, base, OD_EMPTY) != 0 { return first; }
        step += 1;
        g = (g + step) & gmask;
    }
}

fn od_probe<K, V>(d: const ordered_dictionary<K, V>&, key: K) -> i64 {
    let slot = od_find_slot(d, key.hash()) { k => k == key };
    if slot < 0 { return -1; }
    return d.meta.idx[slot] as i64;
}

fn od_rehash<K, V>(d: ordered_dictionary<K, V>&, cap: i64) {
    d.meta.clear();
    d.meta.resize(cap, od_meta { tag: OD_EMPTY, idx: 0 });
    let gmask = (cap >> 4) - 1;
    let use_saved = d.hashes.len == d.entries.len && d.hashes.len > 0;
    for ei in 0..d.entries.len {
        let h = if use_saved { d.hashes[ei] } else { d.entries[ei].key.hash() };
        let h2 = od_h2(h);
        var g = (h as! i64) & gmask;
        var step: i64 = 0;
        loop {
            let base = g << 4;
            let em = match_byte16(d.meta.tag, base, OD_EMPTY);
            if em != 0 {
                let slot = base + ctz(em);
                d.meta.tag[slot] = h2;
                d.meta.idx[slot] = ei as! u32;
                break;
            }
            step += 1;
            g = (g + step) & gmask;
        }
    }
    d.growth_left = od_max_load(cap) - d.entries.len;
}

fn od_room<K, V>(d: ordered_dictionary<K, V>&) {
    if d.meta.len == 0 {
        od_rehash(d, 16);
    } else if d.growth_left == 0 {
        let n = d.meta.len;
        let cap = if d.entries.len * 2 < n { n } else { n * 2 };
        od_rehash(d, cap);
    }
}

fn od_add<K, V>(d: ordered_dictionary<K, V>&, slot: i64, h: u64, key: K, val: V) {
    if d.meta.tag[slot] == OD_EMPTY { d.growth_left -= 1; }
    d.meta.tag[slot] = od_h2(h);
    d.meta.idx[slot] = d.entries.len as! u32;
    if d.hashes.len == d.entries.len && d.hashes.len > 0 { d.hashes.push(h); }
    d.entries.push(od_entry<K, V> { key, val });
}

pure fn len<K, V>(d: const ordered_dictionary<K, V>&) -> i64 { d.entries.len }
pure fn is_empty<K, V>(d: const ordered_dictionary<K, V>&) -> bool { d.entries.len == 0 }

fn get<K, V>(d: const ordered_dictionary<K, V>&, key: K) -> V? {
    let e = od_probe(d, key);
    if e < 0 { return null; }
    return d.entries[e].val;
}

fn contains<K, V>(d: const ordered_dictionary<K, V>&, key: K) -> bool { od_probe(d, key) >= 0 }

fn insert<K, V>(d: ordered_dictionary<K, V>&, key: K, val: V) -> bool {
    od_room(d);
    let h = key.hash();
    let slot = od_find_insert(d, h) { k => k == key };
    if (d.meta.tag[slot] & 128) == 0 {
        let e = d.meta.idx[slot] as i64;
        d.entries[e] = od_entry<K, V> { d.entries[e].key, val };
        return false;
    }
    od_add(d, slot, h, key, val);
    return true;
}

fn get_or_insert<K, V>(d: ordered_dictionary<K, V>&, key: K, v0: V) -> V& {
    od_room(d);
    let h = key.hash();
    let slot = od_find_insert(d, h) { k => k == key };
    if (d.meta.tag[slot] & 128) != 0 { od_add(d, slot, h, key, v0); }
    return d.entries[d.meta.idx[slot] as i64].val;
}

// Single-probe projection lens (Hylo-style): inserts `v0` if absent, then invokes
// `F(val&, was_new)` in place with zero double hashing or extra table probes.
fn with_entry<K, V, F>(d: ordered_dictionary<K, V>&, key: K, v0: V) {
    od_room(d);
    let h = key.hash();
    let slot = od_find_insert(d, h) { k => k == key };
    let was_new = (d.meta.tag[slot] & 128) != 0;
    if was_new { od_add(d, slot, h, key, v0); }
    F(&d.entries[d.meta.idx[slot] as i64].val, was_new);
}

fn update<K, V, F>(d: ordered_dictionary<K, V>&, key: K, v0: V) {
    with_entry(d, key, v0) { v, _ => F(v); };
}

// Single-probe in-place mutation of an existing entry; returns false if absent.
fn with_existing<K, V, F>(d: ordered_dictionary<K, V>&, key: K) -> bool {
    let e = od_probe(d, key);
    if e < 0 { return false; }
    F(&d.entries[e].val);
    return true;
}

// Caller-hashed interning lookups (`h` supplied by caller, equality by block `F`).
fn find_hashed<K, V, F>(d: ordered_dictionary<K, V>&, h: u64) -> i64 {
    let slot = od_find_slot(d, h, F);
    if slot < 0 { return -1; }
    return d.meta.idx[slot] as i64;
}

fn get_or_insert_hashed<K, V, F>(d: ordered_dictionary<K, V>&, h: u64, key: K, v0: V) -> i64 {
    od_room(d);
    let slot = od_find_insert(d, h, F);
    if (d.meta.tag[slot] & 128) != 0 {
        if d.hashes.len == 0 {
            for ei in 0..d.entries.len { d.hashes.push(d.entries[ei].key.hash()); }
            d.hashes.push(h);
        }
        od_add(d, slot, h, key, v0);
    }
    return d.meta.idx[slot] as i64;
}

fn od_unlink<K, V>(d: ordered_dictionary<K, V>&, key: K) -> i64 {
    let slot = od_find_slot(d, key.hash()) { k => k == key };
    if slot < 0 { return -1; }
    let e = d.meta.idx[slot] as i64;
    let base = slot & ~15;
    if match_byte16(d.meta.tag, base, OD_EMPTY) != 0 {
        d.meta.tag[slot] = OD_EMPTY;
        d.growth_left += 1;
    } else {
        d.meta.tag[slot] = OD_DELETED;
    }
    return e;
}

fn remove<K, V>(d: ordered_dictionary<K, V>&, key: K) -> bool {
    let e = od_unlink(d, key);
    if e < 0 { return false; }
    let last = d.entries.len - 1;
    if e != last {
        let lh = if d.hashes.len == d.entries.len { d.hashes[last] } else { d.entries[last].key.hash() };
        let h2 = od_h2(lh);
        let gmask = (d.meta.len >> 4) - 1;
        var g = (lh as! i64) & gmask;
        var step: i64 = 0;
        loop {
            let base = g << 4;
            var m = match_byte16(d.meta.tag, base, h2);
            var found = false;
            while m != 0 {
                let slot = base + ctz(m);
                if d.meta.idx[slot] as i64 == last {
                    d.meta.idx[slot] = e as! u32;
                    found = true;
                    break;
                }
                m &= m - 1;
            }
            if found || match_byte16(d.meta.tag, base, OD_EMPTY) != 0 { break; }
            step += 1;
            g = (g + step) & gmask;
        }
        d.entries[e] = d.entries[last];
        if d.hashes.len == d.entries.len { d.hashes[e] = d.hashes[last]; }
    }
    if d.hashes.len == d.entries.len { d.hashes.pop(); }
    d.entries.pop();
    return true;
}

fn remove_ordered<K, V>(d: ordered_dictionary<K, V>&, key: K) -> bool {
    let e = od_unlink(d, key);
    if e < 0 { return false; }
    d.entries.remove_at(e);
    if d.hashes.len > e { d.hashes.remove_at(e); }
    for i in 0..d.meta.len {
        if (d.meta.tag[i] & 128) == 0 && (d.meta.idx[i] as i64) > e {
            d.meta.idx[i] -= 1;
        }
    }
    return true;
}

fn clear<K, V>(d: ordered_dictionary<K, V>&) {
    for i in 0..d.meta.len { d.meta.tag[i] = OD_EMPTY; }
    d.entries.clear();
    d.hashes.clear();
    d.growth_left = if d.meta.len > 0 { od_max_load(d.meta.len) } else { 0 };
}

fn reserve<K, V>(d: ordered_dictionary<K, V>&, n: i64) {
    if n <= 0 { return; }
    let need = max(next_pow2((n * 8 + 6) / 7), 16);
    if need > d.meta.len || d.entries.len + d.growth_left < n {
        od_rehash(d, max(need, d.meta.len));
    }
}

fn each<K, V, F>(d: ordered_dictionary<K, V>&) {
    for &e in d.entries { F(e.key, &e.val); }
}
