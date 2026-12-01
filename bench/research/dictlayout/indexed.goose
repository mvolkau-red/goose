// Variants B and C of docs/design/dictionary_layouts.md (Zig ArrayHashMap's
// layout): dense entries in insertion order plus a u32 hash column beside
// them, behind a meta array that holds only entry index + 1 (0 = unused).
// A probe step reads hashes[idx] to filter before comparing keys.
// C: the meta width follows the capacity, u8 up to 256 slots, u16 up to
// 65536, then u32; a growth that crosses a bound rebuilds into the wider
// array. B is this file with dict_min_width() = 4 (u32 always; dl_runs.py
// makes it). One body per width: each operation dispatches once on the width
// and runs a generic loop over the meta element type M.
// Three meta arrays + two columns make it a root struct; with column structs
// the entries and hashes would be one `columns struct {h: u32, e: entry}`.

import std;

fn dict_min_width() -> i64 { 1 }

struct dictionary_entry<K, V> { key: K, val: V }
root struct dictionary<K, V> {
    m8: u8[>..<] = [], m16: u16[>..<] = [], m32: u32[>..<] = [],
    hashes: u32[>..<] = [],
    entries: dictionary_entry<K, V>[>..<] = []
}

// The meta slot of the entry with hash h whose key F accepts, or the unused slot.
fn cw_slot<K, V, M, F>(m: M[>..<]&, hs: u32[>..<]&, es: dictionary_entry<K, V>[>..<]&, h: u64) -> i64 {
    let h32 = h as! u32;
    let mask = m.len - 1;
    var i = (h & (mask as u64)) as i64;
    loop {
        let x = m[i] as i64;
        if x == 0 { return i; }
        if hs[x - 1] == h32 { if F(es[x - 1].key) { return i; } }
        i = (i + 1) & mask;
    }
}

fn cw_find<K, V, M, F>(m: M[>..<]&, hs: u32[>..<]&, es: dictionary_entry<K, V>[>..<]&, h: u64) -> i64 {
    return (m[cw_slot(m, hs, es, h, F)] as i64) - 1;
}

// The entry index of the key F accepts; if absent, claims the slot for the
// entry the caller pushes next and returns -1.
fn cw_put<K, V, M, F>(m: M[>..<]&, hs: u32[>..<]&, es: dictionary_entry<K, V>[>..<]&, h: u64) -> i64 {
    let i = cw_slot(m, hs, es, h, F);
    let x = m[i] as i64;
    if x == 0 { m[i] = (es.len + 1) as! M; }
    return x - 1;
}

// Meta of cap slots built again from the hash column (growth, width switch).
fn cw_build<M>(m: M[>..<]&, hs: u32[>..<]&, cap: i64) {
    m.clear();
    m.resize(cap, 0 as! M);
    let mask = cap - 1;
    for h, e in hs {
        var i = (h as i64) & mask;
        while m[i] as i64 != 0 { i = (i + 1) & mask; }
        m[i] = (e + 1) as! M;
    }
}

// Backward shift from the slot of the key F accepts, then swap-remove.
fn cw_remove<K, V, M, F>(m: M[>..<]&, hs: u32[>..<]&, es: dictionary_entry<K, V>[>..<]&, h: u64) -> bool {
    var i = cw_slot(m, hs, es, h, F);
    let e = (m[i] as i64) - 1;
    if e < 0 { return false; }
    let mask = m.len - 1;
    var j = i;
    loop {
        j = (j + 1) & mask;
        let x = m[j] as i64;
        if x == 0 { break; }
        let home = (hs[x - 1] as i64) & mask;
        if ((j - home) & mask) >= ((j - i) & mask) { m[i] = m[j]; i = j; }
    }
    m[i] = 0 as! M;
    let last = es.len - 1;
    if e != last {
        var q = (hs[last] as i64) & mask;
        while m[q] as i64 != last + 1 { q = (q + 1) & mask; }
        m[q] = (e + 1) as! M;
        es[e] = es[last];
        hs[e] = hs[last];
    }
    es.pop();
    hs.pop();
    return true;
}

fn dict_cap<K, V>(d: dictionary<K, V>&) -> i64 { d.m8.len + d.m16.len + d.m32.len }

fn dict_build<K, V>(d: dictionary<K, V>&, cap: i64) {
    let w = dict_min_width();
    d.m8.clear(); d.m16.clear(); d.m32.clear();
    if w == 1 && cap <= 256 { cw_build(d.m8, d.hashes, cap); }
    else if w <= 2 && cap <= 65536 { cw_build(d.m16, d.hashes, cap); }
    else { cw_build(d.m32, d.hashes, cap); }
}

fn dict_room<K, V>(d: dictionary<K, V>&) {
    let n = dict_cap(d);
    if n == 0 { dict_build(d, 8); } else if (d.entries.len + 1) * 3 > n * 2 { dict_build(d, n * 2); }
}

// The entry index of key, or -1.
fn dict_probe<K, V>(d: dictionary<K, V>&, key: K) -> i64 {
    if d.entries.len == 0 { return -1; }
    let h = key.hash();
    if d.m8.len > 0 { return cw_find(d.m8, d.hashes, d.entries, h) { k => k == key }; }
    if d.m16.len > 0 { return cw_find(d.m16, d.hashes, d.entries, h) { k => k == key }; }
    return cw_find(d.m32, d.hashes, d.entries, h) { k => k == key };
}

fn get<K, V>(d: dictionary<K, V>&, key: K) -> V? {
    let e = dict_probe(d, key);
    if e < 0 { return null; }
    return d.entries[e].val;
}

fn contains<K, V>(d: dictionary<K, V>&, key: K) -> bool { dict_probe(d, key) >= 0 }

fn insert<K, V>(d: dictionary<K, V>&, key: K, val: V) -> bool {
    dict_room(d);
    let h = key.hash();
    var e = 0;
    if d.m8.len > 0 { e = cw_put(d.m8, d.hashes, d.entries, h) { k => k == key }; }
    else if d.m16.len > 0 { e = cw_put(d.m16, d.hashes, d.entries, h) { k => k == key }; }
    else { e = cw_put(d.m32, d.hashes, d.entries, h) { k => k == key }; }
    if e >= 0 {
        d.entries[e] = dictionary_entry<K, V> { d.entries[e].key, val };
        return false;
    }
    d.entries.push(dictionary_entry<K, V> { key, val });
    d.hashes.push(h as! u32);
    return true;
}

fn remove<K, V>(d: dictionary<K, V>&, key: K) -> bool {
    if d.entries.len == 0 { return false; }
    let h = key.hash();
    if d.m8.len > 0 { return cw_remove(d.m8, d.hashes, d.entries, h) { k => k == key }; }
    if d.m16.len > 0 { return cw_remove(d.m16, d.hashes, d.entries, h) { k => k == key }; }
    return cw_remove(d.m32, d.hashes, d.entries, h) { k => k == key };
}

fn clear<K, V>(d: dictionary<K, V>&) {
    for &x in d.m8 { x = 0; }
    for &x in d.m16 { x = 0; }
    for &x in d.m32 { x = 0; }
    d.entries.clear();
    d.hashes.clear();
}

fn reserve<K, V>(d: dictionary<K, V>&, n: i64) {
    let need = max(next_pow2((n * 3 + 1) / 2), 8);
    if need > dict_cap(d) { dict_build(d, need); }
}

fn each<K, V, F>(d: dictionary<K, V>&) {
    for &e in d.entries { F(e.key, &e.val); }
}

fn dl_bytes<K, V>(d: dictionary<K, V>&, kb: i64, vb: i64) -> i64 {
    d.m8.len + d.m16.len * 2 + d.m32.len * 4 + d.hashes.len * 4 + d.entries.len * ((kb + vb + 7) / 8 * 8)
}
