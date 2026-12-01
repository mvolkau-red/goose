// Variant A of docs/design/dictionary_layouts.md: dense entries in insertion
// order, behind an index of {tag, entry index} pairs (ankerl::unordered_dense,
// Roc Dict). Put over dictionary.goose next to dl_bench.goose (dl_runs.py does).
// The probe, tag, in-place growth and backward shift are stdlib/dictionary.goose's,
// moved from the slots to the 8-byte meta array. remove is a swap-remove: the
// last entry fills the hole, so the order is insertion order until a remove.
// Two growables make this a root struct (columns struct cannot hold it either:
// meta has the table's length, entries the count).

import std;

struct dict_meta { tag: u32, idx: u32 }
struct dictionary_entry<K, V> { key: K, val: V }
root struct dictionary<K, V> { meta: dict_meta[>..<] = [], entries: dictionary_entry<K, V>[>..<] = [] }

fn dict_tag(h: u64) -> u32 { (h as! u32) | 2147483648 }

// The meta slot of the entry with hash h whose key F accepts, or the unused
// slot where it goes.
fn dict_slot<K, V, F>(d: dictionary<K, V>&, h: u64) -> i64 {
    let tag = dict_tag(h);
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
fn dict_probe<K, V>(d: dictionary<K, V>&, key: K) -> i64 {
    if d.entries.len == 0 { return -1; }
    let m = d.meta[dict_slot(d, key.hash()) { k => k == key }];
    if m.tag == 0 { return -1; }
    return m.idx as i64;
}

fn dict_room<K, V>(d: dictionary<K, V>&) {
    let n = d.meta.len;
    if n == 0 { dict_grow(d, 8); } else if (d.entries.len + 1) * 3 > n * 2 { dict_grow(d, n * 2); }
}

// stdlib dict_grow on the meta array: no key is read or hashed below 2^31 slots.
fn dict_grow<K, V>(d: dictionary<K, V>&, cap: i64) {
    let old = d.meta.len;
    d.meta.resize(cap, dict_meta { 0, 0 });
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
            d.meta[p] = dict_meta { 0, 0 };
            while d.meta[q].tag != 0 { q = (q + 1) & mask; }
            d.meta[q] = m;
        }
    }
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
    let i = dict_slot(d, h) { k => k == key };
    let m = d.meta[i];
    if m.tag != 0 {
        let e = m.idx as i64;
        d.entries[e] = dictionary_entry<K, V> { d.entries[e].key, val };
        return false;
    }
    d.meta[i] = dict_meta { dict_tag(h), d.entries.len as! u32 };
    d.entries.push(dictionary_entry<K, V> { key, val });
    return true;
}

// Removes key by backward shift in meta and swap-remove in entries.
fn remove<K, V>(d: dictionary<K, V>&, key: K) -> bool {
    if d.entries.len == 0 { return false; }
    var i = dict_slot(d, key.hash()) { k => k == key };
    let gone = d.meta[i];
    if gone.tag == 0 { return false; }
    let mask = d.meta.len - 1;
    var j = i;
    loop {
        j = (j + 1) & mask;
        let m = d.meta[j];
        if m.tag == 0 { break; }
        var h = (m.tag as i64) & mask;
        if mask >= 2147483648 { h = (d.entries[m.idx as i64].key.hash() & (mask as u64)) as i64; }
        if ((j - h) & mask) >= ((j - i) & mask) { d.meta[i] = m; i = j; }
    }
    d.meta[i] = dict_meta { 0, 0 };
    let e = gone.idx as i64;
    let last = d.entries.len - 1;
    if e != last {
        // The last entry's meta slot, found by its key's hash (a rehash, as ankerl does).
        let lk = d.entries[last].key;
        var q = (lk.hash() & (mask as u64)) as i64;
        while d.meta[q].tag == 0 || d.meta[q].idx as i64 != last { q = (q + 1) & mask; }
        d.meta[q].idx = e as! u32;
        d.entries[e] = d.entries[last];
    }
    d.entries.pop();
    return true;
}

fn clear<K, V>(d: dictionary<K, V>&) {
    for &m in d.meta { m.tag = 0; }
    d.entries.clear();
}

fn reserve<K, V>(d: dictionary<K, V>&, n: i64) {
    let need = max(next_pow2((n * 3 + 1) / 2), 8);
    if need > d.meta.len { dict_grow(d, need); }
}

// F(key, val&) for every entry, in insertion order until the first remove.
fn each<K, V, F>(d: dictionary<K, V>&) {
    for &e in d.entries { F(e.key, &e.val); }
}

// Bytes held, for keys of kb and values of vb bytes (8-aligned entries).
fn dl_bytes<K, V>(d: dictionary<K, V>&, kb: i64, vb: i64) -> i64 {
    d.meta.len * 8 + d.entries.len * ((kb + vb + 7) / 8 * 8)
}
