// The Goose standard library: `string_dictionary` (docs/stdlib.md), an
// insertion-ordered dictionary from text to V that owns its keys.
// Uses SwissTable 16-wide SIMD `soa struct` metadata (`tag: u8, idx: u32` —
// 5 B/slot, 37.5% smaller index, 87.5% load factor, `match_byte16` probing)
// backed by dense insertion-ordered entries and a single key byte arena.

import std;

const SD_EMPTY:   u8 = 128;   // 0x80: MSB 1, never occupied since last rehash
const SD_DELETED: u8 = 254;   // 0xFE: MSB 1, tombstone (only when group was full)

soa struct sd_meta { tag: u8, idx: u32 }
struct sd_entry<V> { start: u32, len: u32, val: V }
root struct string_dictionary<V> {
    growth_left: i64               = 0,
    meta:        sd_meta[>..<]     = [],
    entries:     sd_entry<V>[>..<] = [],
    bytes:       u8[>..<]          = [],
}

fn sd_h2(h: u64) -> u8 { (h >> 57) as! u8 }
fn sd_max_load(cap: i64) -> i64 { cap - (cap >> 3) }

// Returns the meta slot holding `key`, or -1 if absent.
fn sd_find_slot<V>(d: const string_dictionary<V>&, key: const u8[:], h: u64) -> i64 {
    if d.entries.len == 0 || d.meta.len == 0 { return -1; }
    let h2 = sd_h2(h);
    let gmask = (d.meta.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step: i64 = 0;
    loop {
        let base = g << 4;
        var m = match_byte16(d.meta.tag, base, h2);
        while m != 0 {
            let slot = base + ctz(m as u64);
            let e = d.entries[d.meta.idx[slot] as i64];
            let s = e.start as i64;
            if d.bytes[s..s + e.len as i64] == key { return slot; }
            m &= m - 1;
        }
        if match_byte16(d.meta.tag, base, SD_EMPTY) != 0 { return -1; }
        step += 1;
        g = (g + step) & gmask;
    }
}

// Returns the meta slot holding `key`, or the first insertable slot (`EMPTY` or `DELETED`).
fn sd_find_insert<V>(d: string_dictionary<V>&, key: const u8[:], h: u64) -> i64 {
    let h2 = sd_h2(h);
    let gmask = (d.meta.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step:  i64 = 0;
    var first: i64 = -1;
    loop {
        let base = g << 4;
        var m = match_byte16(d.meta.tag, base, h2);
        while m != 0 {
            let slot = base + ctz(m as u64);
            let e = d.entries[d.meta.idx[slot] as i64];
            let s = e.start as i64;
            if d.bytes[s..s + e.len as i64] == key { return slot; }
            m &= m - 1;
        }
        if first < 0 {
            let nf = match_high_bit16(d.meta.tag, base);
            if nf != 0 { first = base + ctz(nf as u64); }
        }
        if match_byte16(d.meta.tag, base, SD_EMPTY) != 0 { return first; }
        step += 1;
        g = (g + step) & gmask;
    }
}

fn sd_probe<V>(d: const string_dictionary<V>&, key: const u8[:]) -> i64 {
    let slot = sd_find_slot(d, key, hash(key));
    if slot < 0 { return -1; }
    return d.meta.idx[slot] as i64;
}

// Rebuilds the `soa` SwissTable index to `cap` slots (a multiple of 16, power of two).
fn sd_rehash<V>(d: string_dictionary<V>&, cap: i64) {
    d.meta.clear();
    d.meta.resize(cap, sd_meta { tag: SD_EMPTY, idx: 0 });
    let gmask = (cap >> 4) - 1;
    for ei in 0..d.entries.len {
        let e = d.entries[ei];
        let s = e.start as i64;
        let h = hash(d.bytes[s..s + e.len as i64]);
        let h2 = sd_h2(h);
        var g = (h as! i64) & gmask;
        var step: i64 = 0;
        loop {
            let base = g << 4;
            let em = match_byte16(d.meta.tag, base, SD_EMPTY);
            if em != 0 {
                let slot = base + ctz(em as u64);
                d.meta.tag[slot] = h2;
                d.meta.idx[slot] = ei as! u32;
                break;
            }
            step += 1;
            g = (g + step) & gmask;
        }
    }
    d.growth_left = sd_max_load(cap) - d.entries.len;
}

fn sd_room<V>(d: string_dictionary<V>&) {
    if d.meta.len == 0 {
        sd_rehash(d, 16);
    } else if d.growth_left == 0 {
        let n = d.meta.len;
        let cap = if d.entries.len * 2 < n { n } else { n * 2 };
        sd_rehash(d, cap);
    }
}

fn sd_add<V>(d: string_dictionary<V>&, slot: i64, h: u64, key: const u8[:], val: V) {
    if d.meta.tag[slot] == SD_EMPTY { d.growth_left -= 1; }
    d.meta.tag[slot] = sd_h2(h);
    d.meta.idx[slot] = d.entries.len as! u32;
    d.entries.push(sd_entry<V> { d.bytes.len as! u32, key.len as! u32, val });
    d.bytes.append(key);
}

pure fn len<V>(d: const string_dictionary<V>&) -> i64 { d.entries.len }
pure fn is_empty<V>(d: const string_dictionary<V>&) -> bool { d.entries.len == 0 }

fn get<V>(d: const string_dictionary<V>&, key: const u8[:]) -> V? {
    let e = sd_probe(d, key);
    if e < 0 { return null; }
    return d.entries[e].val;
}

fn contains<V>(d: const string_dictionary<V>&, key: const u8[:]) -> bool { sd_probe(d, key) >= 0 }

fn insert<V>(d: string_dictionary<V>&, key: const u8[:], val: V) -> bool {
    sd_room(d);
    let h = hash(key);
    let slot = sd_find_insert(d, key, h);
    if (d.meta.tag[slot] & 128) == 0 {
        let e = d.meta.idx[slot] as i64;
        d.entries[e] = sd_entry<V> { d.entries[e].start, d.entries[e].len, val };
        return false;
    }
    sd_add(d, slot, h, key, val);
    return true;
}

fn get_or_insert<V>(d: string_dictionary<V>&, key: const u8[:], v0: V) -> V& {
    sd_room(d);
    let h = hash(key);
    let slot = sd_find_insert(d, key, h);
    if (d.meta.tag[slot] & 128) != 0 { sd_add(d, slot, h, key, v0); }
    return d.entries[d.meta.idx[slot] as i64].val;
}

fn with_entry<V, F>(d: string_dictionary<V>&, key: const u8[:], v0: V) {
    sd_room(d);
    let h = hash(key);
    let slot = sd_find_insert(d, key, h);
    let inserted = (d.meta.tag[slot] & 128) != 0;
    if inserted { sd_add(d, slot, h, key, v0); }
    F(&d.entries[d.meta.idx[slot] as i64].val, inserted);
}

fn with_existing<V, F>(d: string_dictionary<V>&, key: const u8[:]) -> bool {
    let e = sd_probe(d, key);
    if e < 0 { return false; }
    F(&d.entries[e].val);
    return true;
}

fn update<V, F>(d: string_dictionary<V>&, key: const u8[:], v0: V) {
    sd_room(d);
    let h = hash(key);
    let slot = sd_find_insert(d, key, h);
    if (d.meta.tag[slot] & 128) != 0 { sd_add(d, slot, h, key, v0); }
    F(&d.entries[d.meta.idx[slot] as i64].val);
}

// Removes key; true if it was there. The last entry moves into its place.
fn remove<V>(d: string_dictionary<V>&, key: const u8[:]) -> bool {
    let slot = sd_find_slot(d, key, hash(key));
    if slot < 0 { return false; }
    let e = d.meta.idx[slot] as i64;
    let base = slot & ~15;
    if match_byte16(d.meta.tag, base, SD_EMPTY) != 0 {
        d.meta.tag[slot] = SD_EMPTY;
        d.growth_left += 1;
    } else {
        d.meta.tag[slot] = SD_DELETED;
    }
    let last = d.entries.len - 1;
    if e != last {
        let l = d.entries[last];
        let b = l.start as i64;
        let lkey = d.bytes[b..b + l.len as i64];
        let lslot = sd_find_slot(d, lkey, hash(lkey));
        assert(lslot >= 0);
        d.meta.idx[lslot] = e as! u32;
        d.entries[e] = l;
    }
    d.entries.pop();
    if d.entries.len == 0 { d.bytes.clear(); }
    return true;
}

fn clear<V>(d: string_dictionary<V>&) {
    for i in 0..d.meta.len { d.meta.tag[i] = SD_EMPTY; }
    d.growth_left = sd_max_load(d.meta.len);
    d.entries.clear();
    d.bytes.clear();
}

fn reserve<V>(d: string_dictionary<V>&, n: i64) {
    if n <= 0 { return; }
    let need = max(next_pow2((n * 8 + 6) / 7), 16);
    if need > d.meta.len { sd_rehash(d, need); }
    else if d.entries.len + d.growth_left < n { sd_rehash(d, d.meta.len); }
}

fn each<V, F>(d: string_dictionary<V>&) {
    for &e in d.entries {
        let b = e.start as i64;
        F(d.bytes[b..b + e.len as i64], &e.val);
    }
}
