// The Goose standard library: `string_dictionary` (docs/stdlib.md), an
// insertion-ordered dictionary from text to V that owns its keys. A key is
// copied into one byte arena of the table, so the caller's text need not
// outlive it, and the entries {start, len, val} are dense in insertion order
// behind the index of `ordered_dictionary` (docs/design/dictionary_layouts.md).
// Keys are appended and never move: the key slice `each` passes is valid
// until the next insert or clear.
//
// remove is a swap-remove (the last entry moves into the hole, so the order
// is the insertion order until the first remove). It leaves the key's bytes
// in the arena until clear.
// shortcut: no arena compaction, so a table that churns keeps its dead key
// bytes; upgrade with a rebuild once they pass the live ones.
//
// Three growables make this a root struct: a local or global variable, not a
// field or a result. A reference from get/get_or_insert, or an `each`
// binder, may not be in scope at the next insert, update, remove or clear.

import std;

struct sd_meta { tag: u32, idx: u32 }
struct sd_entry<V> { start: u32, len: u32, val: V }
root struct string_dictionary<V> { meta: sd_meta[>..<] = [], entries: sd_entry<V>[>..<] = [], bytes: u8[>..<] = [] }

fn sd_tag(h: u64) -> u32 { (h as! u32) | 2147483648 }

// The index slot of the entry for key (hash h), or else the unused slot where
// it goes, for a table that has one.
fn sd_slot<V>(d: string_dictionary<V>&, key: const u8[:], h: u64) -> i64 {
    let tag = sd_tag(h);
    let mask = d.meta.len - 1;
    var i = (h & (mask as u64)) as i64;
    loop {
        let m = d.meta[i];
        if m.tag == tag {
            let e = d.entries[m.idx as i64];
            let s = e.start as i64;
            if d.bytes[s..s + e.len as i64] == key { return i; }
        } else if m.tag == 0 {
            return i;
        }
        i = (i + 1) & mask;
    }
}

// The entry index of key, or -1.
fn sd_probe<V>(d: string_dictionary<V>&, key: const u8[:]) -> i64 {
    if d.entries.len == 0 { return -1; }
    let m = d.meta[sd_slot(d, key, hash(key))];
    if m.tag == 0 { return -1; }
    return m.idx as i64;
}

// Room for one more entry: the index starts at 8 slots and doubles at 2/3 load.
fn sd_room<V>(d: string_dictionary<V>&) {
    let n = d.meta.len;
    if n == 0 {
        sd_grow(d, 8);
    } else if (d.entries.len + 1) * 3 > n * 2 {
        sd_grow(d, n * 2);
    }
}

// Grows the index to cap slots, a power of two above its length, in place
// (dict_grow of dictionary.goose): the tags are the home slots, so no key is
// read or hashed below 2^31 slots.
fn sd_grow<V>(d: string_dictionary<V>&, cap: i64) {
    let old = d.meta.len;
    d.meta.resize(cap, sd_meta { 0, 0 });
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
            if mask >= 2147483648 {
                let e = d.entries[m.idx as i64];
                let b = e.start as i64;
                q = (hash(d.bytes[b..b + e.len as i64]) & (mask as u64)) as i64;
            }
            d.meta[p] = sd_meta { 0, 0 };
            while d.meta[q].tag != 0 { q = (q + 1) & mask; }
            d.meta[q] = m;
        }
    }
}

// Appends key (copied) and val as the last entry, whose index slot is i.
fn sd_add<V>(d: string_dictionary<V>&, i: i64, h: u64, key: const u8[:], val: V) {
    d.meta[i] = sd_meta { sd_tag(h), d.entries.len as! u32 };
    d.entries.push(sd_entry<V> { d.bytes.len as! u32, key.len as! u32, val });
    for b in key { d.bytes.push(b); }
}

// The number of entries.
fn len<V>(d: string_dictionary<V>&) -> i64 { d.entries.len }

// A reference to the value for key, or null.
fn get<V>(d: string_dictionary<V>&, key: const u8[:]) -> V? {
    let e = sd_probe(d, key);
    if e < 0 { return null; }
    return d.entries[e].val;
}

fn contains<V>(d: string_dictionary<V>&, key: const u8[:]) -> bool { sd_probe(d, key) >= 0 }

// Sets key to val; true if the key was new (it is then copied and goes last).
fn insert<V>(d: string_dictionary<V>&, key: const u8[:], val: V) -> bool {
    sd_room(d);
    let h = hash(key);
    let i = sd_slot(d, key, h);
    let m = d.meta[i];
    if m.tag != 0 {
        let e = m.idx as i64;
        // The whole entry, since `=` into a reference V would write its pointee (§3.8).
        d.entries[e] = sd_entry<V> { d.entries[e].start, d.entries[e].len, val };
        return false;
    }
    sd_add(d, i, h, key, val);
    return true;
}

// The value for key, inserted as v0 first if absent.
fn get_or_insert<V>(d: string_dictionary<V>&, key: const u8[:], v0: V) -> V& {
    sd_room(d);
    let h = hash(key);
    let i = sd_slot(d, key, h);
    if d.meta[i].tag == 0 { sd_add(d, i, h, key, v0); }
    return d.entries[d.meta[i].idx as i64].val;
}

// F(val&) on the value for key, inserted as v0 first if absent.
fn update<V, F>(d: string_dictionary<V>&, key: const u8[:], v0: V) {
    sd_room(d);
    let h = hash(key);
    let i = sd_slot(d, key, h);
    if d.meta[i].tag == 0 { sd_add(d, i, h, key, v0); }
    F(&d.entries[d.meta[i].idx as i64].val);
}

// Removes key; true if it was there. The last entry moves into its place.
fn remove<V>(d: string_dictionary<V>&, key: const u8[:]) -> bool {
    if d.entries.len == 0 { return false; }
    var i = sd_slot(d, key, hash(key));
    let gone = d.meta[i];
    if gone.tag == 0 { return false; }
    let mask = d.meta.len - 1;
    var j = i;
    loop {
        j = (j + 1) & mask;
        let m = d.meta[j];
        if m.tag == 0 { break; }
        let h = (m.tag as i64) & mask;
        // See `remove` of dictionary.goose: an entry whose home is not in (i, j] moves up.
        if ((j - h) & mask) >= ((j - i) & mask) {
            d.meta[i] = m;
            i = j;
        }
    }
    d.meta[i] = sd_meta { 0, 0 };
    let e = gone.idx as i64;
    let last = d.entries.len - 1;
    if e != last {
        // The last entry's index slot, found from its key's hash.
        let l = d.entries[last];
        let b = l.start as i64;
        var q = (hash(d.bytes[b..b + l.len as i64]) & (mask as u64)) as i64;
        while d.meta[q].tag == 0 || d.meta[q].idx as i64 != last { q = (q + 1) & mask; }
        d.meta[q].idx = e as! u32;
        d.entries[e] = l;
    }
    d.entries.pop();
    return true;
}

fn clear<V>(d: string_dictionary<V>&) {
    for &m in d.meta { m.tag = 0; }
    d.entries.clear();
    d.bytes.clear();
}

// Room for n entries without growing the index.
fn reserve<V>(d: string_dictionary<V>&, n: i64) {
    let need = max(next_pow2((n * 3 + 1) / 2), 8);
    if need > d.meta.len { sd_grow(d, need); }
}

// F(key, val&) for every entry, in insertion order (until a remove).
fn each<V, F>(d: string_dictionary<V>&) {
    for &e in d.entries {
        let b = e.start as i64;
        F(d.bytes[b..b + e.len as i64], &e.val);
    }
}
