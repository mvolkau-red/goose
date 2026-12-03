// The Goose standard library: `swiss_dictionary`.
// Open addressing with aligned 16-byte SIMD control groups (1 byte/slot),
// triangular group probing, 87.5% (7/8) max load factor, single-group
// WasNeverFull tombstone-free deletion, and allocation-free in-place rehash.
//
// Each slot is stored in a 2-column `soa struct`: `ctrl: u8` (64-byte cache
// line aligned by the runtime's `gs_cols_place`) and `kv: { key, val }`.
// Probing tests 16 slots per group in 2 instructions via `match_byte16` /
// `match_high_bit16` (SSE2 on x86-64, NEON on ARM64, exact SWAR elsewhere)
// and prefetches the group's `kv` cache line before comparing keys.
//
// A set (`swiss_dictionary<K, swiss_empty>`) takes 9 bytes/slot (1 B ctrl +
// 8 B key for u64), vs 12 bytes/slot for `dictionary<u64, empty>`.
//
// Key and value rules match `dictionary` (`key.hash()` and `==`; optional
// references as values; references returned by `get`/`get_or_insert` or bound
// in `each` may not outlive the next mutating call). Unlike `dictionary`,
// growth rehashes with `key.hash()`, so use `dictionary` or
// `ordered_dictionary` for caller-hashed (`find_hashed`) interning tables.

import std;

const SWISS_EMPTY: u8   = 128;   // 0x80: MSB 1, never occupied since last rehash
const SWISS_DELETED: u8 = 254;   // 0xFE: MSB 1, tombstone (only if group was full)
// Occupied slots hold 7-bit H2 = (hash >> 57) in 0x00..0x7F (MSB 0).

struct swiss_entry<K, V> { key: K, val: V }
soa struct swiss_slot<K, V> { sealed ctrl: u8, kv: swiss_entry<K, V> }
struct swiss_dictionary<K, V> {
    count: i64 = 0,
    growth_left: i64 = 0,
    slots: swiss_slot<K, V>[>..<] = [],
}

// Zero-size value type for a Swiss set (`swiss_dictionary<K, swiss_empty>`).
struct swiss_empty {}

fn swiss_h2(h: u64) -> u8 { (h >> 57) as! u8 }
fn swiss_max_load(cap: i64) -> i64 { cap - (cap >> 3) }

// Slot holding `key`, or -1 if absent.
fn swiss_probe<K, V>(d: swiss_dictionary<K, V>&, key: K) -> i64 {
    if d.count == 0 { return -1; }
    let h = key.hash();
    let h2 = swiss_h2(h);
    let gmask = (d.slots.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step = 0;
    loop {
        let base = g << 4;
        var m = match_byte16(d.slots.ctrl, base, h2);
        while m != 0 {
            let idx = base + ctz(m as u64);
            if d.slots[idx].kv.key == key { return idx; }
            m &= m - 1;
        }
        if match_byte16(d.slots.ctrl, base, SWISS_EMPTY) != 0 { return -1; }
        step += 1;
        g = (g + step) & gmask;
    }
}

// Slot holding `key`, or the first insertable (`EMPTY` or `DELETED`) slot on
// its probe path. Caller guarantees the table has at least one `EMPTY` slot.
fn swiss_find_insert<K, V>(d: swiss_dictionary<K, V>&, key: K, h: u64) -> i64 {
    let h2 = swiss_h2(h);
    let gmask = (d.slots.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step = 0;
    var first = -1;
    loop {
        let base = g << 4;
        var m = match_byte16(d.slots.ctrl, base, h2);
        while m != 0 {
            let idx = base + ctz(m as u64);
            if d.slots[idx].kv.key == key { return idx; }
            m &= m - 1;
        }
        if first < 0 {
            let nf = match_high_bit16(d.slots.ctrl, base);
            if nf != 0 { first = base + ctz(nf as u64); }
        }
        if match_byte16(d.slots.ctrl, base, SWISS_EMPTY) != 0 { return first; }
        step += 1;
        g = (g + step) & gmask;
    }
}

// First non-FULL slot along `h`'s triangular probe path (used during rehash,
// where FULL slots are already placed and EMPTY/DELETED are open targets).
fn swiss_first_open<K, V>(d: swiss_dictionary<K, V>&, h: u64) -> i64 {
    let gmask = (d.slots.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step = 0;
    loop {
        let base = g << 4;
        let nf = match_high_bit16(d.slots.ctrl, base);
        if nf != 0 { return base + ctz(nf as u64); }
        step += 1;
        g = (g + step) & gmask;
    }
}

// In-place cycle-chasing rehash of entries in slots[0..old) into slots[0..cap)
// where cap >= old is a power of two >= 16 and slots[old..cap) are SWISS_EMPTY.
// Zero extra allocation; clears all tombstones and restores minimal probe paths.
fn swiss_rehash_range<K, V>(d: swiss_dictionary<K, V>&, old: i64) {
    let cap = d.slots.len;
    if d.count == 0 {
        for i in old { d.slots[i].ctrl = SWISS_EMPTY; }
        d.growth_left = swiss_max_load(cap);
        return;
    }
    // Mark live entries as SWISS_DELETED ("unmoved") and old tombstones as SWISS_EMPTY.
    for i in old {
        let c = d.slots[i].ctrl;
        if c < 128 {
            d.slots[i].ctrl = SWISS_DELETED;
        } else if c == SWISS_DELETED {
            d.slots[i].ctrl = SWISS_EMPTY;
        }
    }
    for i in old {
        if d.slots[i].ctrl != SWISS_DELETED { continue; }
        var cur = d.slots[i].kv;
        d.slots[i] = swiss_slot<K, V> { SWISS_EMPTY, swiss_entry<K, V> { default<K>(), default<V>() } };
        loop {
            let h = cur.key.hash();
            let h2 = swiss_h2(h);
            let j = swiss_first_open(d, h);
            if d.slots[j].ctrl == SWISS_EMPTY {
                d.slots[j] = swiss_slot<K, V> { h2, cur };
                break;
            }
            // j holds another unmoved entry (SWISS_DELETED): swap and keep chasing.
            let next = d.slots[j].kv;
            d.slots[j] = swiss_slot<K, V> { h2, cur };
            cur = next;
        }
    }
    d.growth_left = swiss_max_load(cap) - d.count;
}

// Grow the table in place to `cap` slots (a power of two >= 16 above len).
fn swiss_grow<K, V>(d: swiss_dictionary<K, V>&, cap: i64) {
    let old = d.slots.len;
    d.slots.resize(cap, swiss_slot<K, V> { SWISS_EMPTY, swiss_entry<K, V> { default<K>(), default<V>() } });
    swiss_rehash_range(d, old);
}

// Ensure at least one SWISS_EMPTY slot is available before an insert.
fn swiss_room<K, V>(d: swiss_dictionary<K, V>&) {
    let cap = d.slots.len;
    if cap == 0 {
        swiss_grow(d, 16);
    } else if d.growth_left == 0 {
        if d.count * 2 <= swiss_max_load(cap) {
            swiss_rehash_range(d, cap);
        } else {
            swiss_grow(d, cap * 2);
        }
    }
}

// A reference to the value for key, or null.
fn get<K, V>(d: swiss_dictionary<K, V>&, key: K) -> V? {
    let i = swiss_probe(d, key);
    if i < 0 { return null; }
    return d.slots[i].kv.val;
}

fn contains<K, V>(d: swiss_dictionary<K, V>&, key: K) -> bool { swiss_probe(d, key) >= 0 }

// Sets key to val; true if the key was new.
fn insert<K, V>(d: swiss_dictionary<K, V>&, key: K, val: V) -> bool {
    swiss_room(d);
    let h = key.hash();
    let i = swiss_find_insert(d, key, h);
    let c = d.slots[i].ctrl;
    if c < 128 {
        d.slots[i] = swiss_slot<K, V> { c, swiss_entry<K, V> { d.slots[i].kv.key, val } };
        return false;
    }
    if c == SWISS_EMPTY { d.growth_left -= 1; }
    d.slots[i] = swiss_slot<K, V> { swiss_h2(h), swiss_entry<K, V> { key, val } };
    d.count += 1;
    return true;
}

// The value for key, inserted as v0 first if absent.
fn get_or_insert<K, V>(d: swiss_dictionary<K, V>&, key: K, v0: V) -> V& {
    swiss_room(d);
    let h = key.hash();
    let i = swiss_find_insert(d, key, h);
    let c = d.slots[i].ctrl;
    if c >= 128 {
        if c == SWISS_EMPTY { d.growth_left -= 1; }
        d.slots[i] = swiss_slot<K, V> { swiss_h2(h), swiss_entry<K, V> { key, v0 } };
        d.count += 1;
    }
    return d.slots[i].kv.val;
}

// F(val&) on the value for key, inserted as v0 first if absent.
fn update<K, V, F>(d: swiss_dictionary<K, V>&, key: K, v0: V) {
    swiss_room(d);
    let h = key.hash();
    let i = swiss_find_insert(d, key, h);
    let c = d.slots[i].ctrl;
    if c >= 128 {
        if c == SWISS_EMPTY { d.growth_left -= 1; }
        d.slots[i] = swiss_slot<K, V> { swiss_h2(h), swiss_entry<K, V> { key, v0 } };
        d.count += 1;
    }
    F(&d.slots[i].kv.val);
}

// Removes key; true if it was there. Uses single-group WasNeverFull: if the
// aligned 16-slot group still contains any SWISS_EMPTY byte, no probe ever
// overflowed it, so we erase straight to SWISS_EMPTY with zero tombstones.
fn remove<K, V>(d: swiss_dictionary<K, V>&, key: K) -> bool {
    let i = swiss_probe(d, key);
    if i < 0 { return false; }
    let base = i & ~15;
    let empty_mask = match_byte16(d.slots.ctrl, base, SWISS_EMPTY);
    let next_ctrl = if empty_mask != 0 { SWISS_EMPTY } else { SWISS_DELETED };
    if empty_mask != 0 { d.growth_left += 1; }
    d.slots[i] = swiss_slot<K, V> { next_ctrl, swiss_entry<K, V> { default<K>(), default<V>() } };
    d.count -= 1;
    return true;
}

fn clear<K, V>(d: swiss_dictionary<K, V>&) {
    for &c in d.slots.ctrl { c = SWISS_EMPTY; }
    d.count = 0;
    d.growth_left = swiss_max_load(d.slots.len);
}

// Room for n entries without growing.
fn reserve<K, V>(d: swiss_dictionary<K, V>&, n: i64) {
    if n <= 0 { return; }
    let need = max(next_pow2((n * 8 + 6) / 7), 16);
    if need > d.slots.len {
        swiss_grow(d, need);
    } else if d.count + d.growth_left < n {
        swiss_rehash_range(d, d.slots.len);
    }
}

// F(key, val&) for every entry, skipping empty/deleted slots 16 at a time.
fn each<K, V, F>(d: swiss_dictionary<K, V>&) {
    var base = 0;
    while base < d.slots.len {
        var m = match_high_bit16(d.slots.ctrl, base) ^ 65535;
        while m != 0 {
            let idx = base + ctz(m as u64);
            F(d.slots[idx].kv.key, &d.slots[idx].kv.val);
            m &= m - 1;
        }
        base += 16;
    }
}

// Set helper for `swiss_dictionary<K, swiss_empty>`: true if key was new.
fn add<K>(s: swiss_dictionary<K, swiss_empty>&, key: K) -> bool {
    insert(s, key, swiss_empty {})
}
