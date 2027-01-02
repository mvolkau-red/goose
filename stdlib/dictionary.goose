// The Goose standard library: `dictionary` (docs/stdlib.md).
// SwissTable-style open addressing with aligned 16-byte SIMD control groups
// (1 byte/slot), triangular group probing, 87.5% (7/8) max load factor,
// single-group WasNeverFull tombstone-free deletion, and allocation-free
// in-place cycle-chasing rehash.
//
// Keys and values are fixed-size; strings are keyed as `u8[:]` slices into
// text the caller owns, or as inline `u8[..k]`. Struct keys automatically
// hash via `hash_fields(k)` unless a custom `fn hash(k: key) -> u64` overload
// is declared in the key type's namespace or the global namespace. A reference
// value is an optional one, plain or `in pool`: new slots hold `default<V>()`,
// which a non-optional reference has none of. An enum value's is its first
// variant, so one like `None` goes before `Some { v: T }`.
//
// The slots are a 2-column `soa struct` (spec §3.4): `sealed tag: u8` (64-byte
// cache-line aligned by the runtime) and `kv: { key, val }`. Probing tests 16
// slots per group via `match_byte16` / `match_high_bit16` (SSE2 on x86-64,
// NEON on ARM64, exact SWAR elsewhere), so a miss touches no key and a hit
// reads the key and value from one cache line. A value that takes no bytes
// (`empty`, a set's) leaves `kv` the keys alone: a set of `u64` takes 9 bytes
// per slot (1 B tag + 8 B key).
//
// For deterministic insertion order, dense indexable entries, or caller-hashed
// (`find_hashed` / `get_or_insert_hashed`) interning tables, use
// `ordered_dictionary`. For string-keyed tables that own their key bytes in an
// internal arena, use `string_dictionary`.
//
// The slot array is grow-shrink so that growth can resize it in place through
// a reference (spec §5.2); as a consequence a reference obtained from
// `get`/`get_or_insert`, or a binder inside `each`, may not be in scope at the
// next `insert`, `update`, `remove`, or `clear` (the checker says so).

import std;

const DICT_EMPTY: u8   = 128;   // 0x80: MSB 1, never occupied since last rehash
const DICT_DELETED: u8 = 254;   // 0xFE: MSB 1, tombstone (only if group was full)
// Occupied slots hold 7-bit H2 = (hash >> 57) in 0x00..0x7F (MSB 0).

struct dictionary_entry<K, V> { key: K, val: V }
soa struct dictionary_slot<K, V> { sealed tag: u8, kv: dictionary_entry<K, V> }
struct dictionary<K, V> {
    count: i64 = 0,
    growth_left: i64 = 0,
    slots: dictionary_slot<K, V>[>..<] = [],
}

// The value of a set, `dictionary<K, empty>`: it takes no bytes (9 B/slot for u64).
struct empty {}

pure fn dict_h2(h: u64) -> u8 { (h >> 57) as! u8 }
pure fn dict_max_load(cap: i64) -> i64 { cap - (cap >> 3) }
pure fn len<K, V>(d: const dictionary<K, V>&) -> i64 { d.count }
pure fn is_empty<K, V>(d: const dictionary<K, V>&) -> bool { d.count == 0 }

// The slot holding `key`, or -1 if absent.
fn dict_probe<K, V>(d: const dictionary<K, V>&, key: K) -> i64 {
    if d.count == 0 { return -1; }
    let h = key.hash();
    let h2 = dict_h2(h);
    let gmask = (d.slots.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step = 0;
    loop {
        let base = g << 4;
        var m = match_byte16(d.slots.tag, base, h2);
        while m != 0 {
            let idx = base + ctz(m as u64);
            if d.slots[idx].kv.key == key { return idx; }
            m &= m - 1;
        }
        if match_byte16(d.slots.tag, base, DICT_EMPTY) != 0 { return -1; }
        step += 1;
        g = (g + step) & gmask;
    }
}

// Slot holding `key`, or the first insertable (`EMPTY` or `DELETED`) slot on
// its probe path. Caller guarantees the table has at least one `EMPTY` slot.
fn dict_find_insert<K, V>(d: dictionary<K, V>&, key: K, h: u64) -> i64 {
    let h2 = dict_h2(h);
    let gmask = (d.slots.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step = 0;
    var first = -1;
    loop {
        let base = g << 4;
        var m = match_byte16(d.slots.tag, base, h2);
        while m != 0 {
            let idx = base + ctz(m as u64);
            if d.slots[idx].kv.key == key { return idx; }
            m &= m - 1;
        }
        if first < 0 {
            let nf = match_high_bit16(d.slots.tag, base);
            if nf != 0 { first = base + ctz(nf as u64); }
        }
        if match_byte16(d.slots.tag, base, DICT_EMPTY) != 0 { return first; }
        step += 1;
        g = (g + step) & gmask;
    }
}

// First non-FULL slot along `h`'s triangular probe path (used during rehash,
// where FULL slots are already placed and EMPTY/DELETED are open targets).
fn dict_first_open<K, V>(d: dictionary<K, V>&, h: u64) -> i64 {
    let gmask = (d.slots.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step = 0;
    loop {
        let base = g << 4;
        let nf = match_high_bit16(d.slots.tag, base);
        if nf != 0 { return base + ctz(nf as u64); }
        step += 1;
        g = (g + step) & gmask;
    }
}

// In-place cycle-chasing rehash of entries in slots[0..old) into slots[0..cap)
// where cap >= old is a power of two >= 16 and slots[old..cap) are DICT_EMPTY.
// Zero extra allocation; clears all tombstones and restores minimal probe paths.
fn dict_rehash_range<K, V>(d: dictionary<K, V>&, old: i64) {
    let cap = d.slots.len;
    if d.count == 0 {
        for i in old { d.slots[i].tag = DICT_EMPTY; }
        d.growth_left = dict_max_load(cap);
        return;
    }
    // Mark live entries as DICT_DELETED ("unmoved") and old tombstones as DICT_EMPTY.
    for i in old {
        let c = d.slots[i].tag;
        if c < 128 {
            d.slots[i].tag = DICT_DELETED;
        } else if c == DICT_DELETED {
            d.slots[i].tag = DICT_EMPTY;
        }
    }
    for i in old {
        if d.slots[i].tag != DICT_DELETED { continue; }
        var cur = d.slots[i].kv;
        d.slots[i] = dictionary_slot<K, V> { DICT_EMPTY, dictionary_entry<K, V> { default<K>(), default<V>() } };
        loop {
            let h = cur.key.hash();
            let h2 = dict_h2(h);
            let j = dict_first_open(d, h);
            if d.slots[j].tag == DICT_EMPTY {
                d.slots[j] = dictionary_slot<K, V> { h2, cur };
                break;
            }
            // j holds another unmoved entry (DICT_DELETED): swap and keep chasing.
            let next = d.slots[j].kv;
            d.slots[j] = dictionary_slot<K, V> { h2, cur };
            cur = next;
        }
    }
    d.growth_left = dict_max_load(cap) - d.count;
}

// Grow the table in place to `cap` slots (a power of two >= 16 above len).
fn dict_grow<K, V>(d: dictionary<K, V>&, cap: i64) {
    let old = d.slots.len;
    d.slots.resize(cap, dictionary_slot<K, V> { DICT_EMPTY, dictionary_entry<K, V> { default<K>(), default<V>() } });
    dict_rehash_range(d, old);
}

// Ensure at least one DICT_EMPTY slot is available before an insert.
fn dict_room<K, V>(d: dictionary<K, V>&) {
    let cap = d.slots.len;
    if cap == 0 {
        dict_grow(d, 16);
    } else if d.growth_left == 0 {
        if d.count * 2 <= dict_max_load(cap) {
            dict_rehash_range(d, cap);
        } else {
            dict_grow(d, cap * 2);
        }
    }
}

// A reference to the value for key, or null.
fn get<K, V>(d: dictionary<K, V>&, key: K) -> V? {
    let i = dict_probe(d, key);
    if i < 0 { return null; }
    return d.slots[i].kv.val;
}

fn contains<K, V>(d: const dictionary<K, V>&, key: K) -> bool { dict_probe(d, key) >= 0 }

// Sets key to val; true if the key was new.
fn insert<K, V>(d: dictionary<K, V>&, key: K, val: V) -> bool {
    dict_room(d);
    let h = key.hash();
    let i = dict_find_insert(d, key, h);
    let c = d.slots[i].tag;
    if c < 128 {
        d.slots[i] = dictionary_slot<K, V> { c, dictionary_entry<K, V> { d.slots[i].kv.key, val } };
        return false;
    }
    if c == DICT_EMPTY { d.growth_left -= 1; }
    d.slots[i] = dictionary_slot<K, V> { dict_h2(h), dictionary_entry<K, V> { key, val } };
    d.count += 1;
    return true;
}

// The value for key, inserted as v0 first if absent.
fn get_or_insert<K, V>(d: dictionary<K, V>&, key: K, v0: V) -> V& {
    dict_room(d);
    let h = key.hash();
    let i = dict_find_insert(d, key, h);
    let c = d.slots[i].tag;
    if c >= 128 {
        if c == DICT_EMPTY { d.growth_left -= 1; }
        d.slots[i] = dictionary_slot<K, V> { dict_h2(h), dictionary_entry<K, V> { key, v0 } };
        d.count += 1;
    }
    return d.slots[i].kv.val;
}

// Single-probe projection lens (Hylo-style): inserts `v0` if absent, then invokes
// `F(val&, was_new)` in place with zero double hashing or extra table probes.
fn with_entry<K, V, F>(d: dictionary<K, V>&, key: K, v0: V) {
    dict_room(d);
    let h = key.hash();
    let i = dict_find_insert(d, key, h);
    let c = d.slots[i].tag;
    let was_new = c >= 128;
    if was_new {
        if c == DICT_EMPTY { d.growth_left -= 1; }
        d.slots[i] = dictionary_slot<K, V> { dict_h2(h), dictionary_entry<K, V> { key, v0 } };
        d.count += 1;
    }
    F(&d.slots[i].kv.val, was_new);
}

// F(val&) on the value for key, inserted as v0 first if absent.
fn update<K, V, F>(d: dictionary<K, V>&, key: K, v0: V) {
    with_entry(d, key, v0) { v, _ => F(v); };
}

// Single-probe in-place mutation of an existing entry; returns false if absent.
fn with_existing<K, V, F>(d: dictionary<K, V>&, key: K) -> bool {
    let i = dict_probe(d, key);
    if i < 0 { return false; }
    F(&d.slots[i].kv.val);
    return true;
}

// Removes key; true if it was there. Uses single-group WasNeverFull: if the
// aligned 16-slot group still contains any DICT_EMPTY byte, no probe ever
// overflowed it, so we erase straight to DICT_EMPTY with zero tombstones.
fn remove<K, V>(d: dictionary<K, V>&, key: K) -> bool {
    let i = dict_probe(d, key);
    if i < 0 { return false; }
    let base = i & ~15;
    let empty_mask = match_byte16(d.slots.tag, base, DICT_EMPTY);
    let next_tag = if empty_mask != 0 { DICT_EMPTY } else { DICT_DELETED };
    if empty_mask != 0 { d.growth_left += 1; }
    d.slots[i] = dictionary_slot<K, V> { next_tag, dictionary_entry<K, V> { default<K>(), default<V>() } };
    d.count -= 1;
    return true;
}

fn clear<K, V>(d: dictionary<K, V>&) {
    for &c in d.slots.tag { c = DICT_EMPTY; }
    d.count = 0;
    d.growth_left = dict_max_load(d.slots.len);
}

// Room for n entries without growing.
fn reserve<K, V>(d: dictionary<K, V>&, n: i64) {
    if n <= 0 { return; }
    let need = max(next_pow2((n * 8 + 6) / 7), 16);
    if need > d.slots.len {
        dict_grow(d, need);
    } else if d.count + d.growth_left < n {
        dict_rehash_range(d, d.slots.len);
    }
}

// F(key, val&) for every entry, skipping empty/deleted slots 16 at a time.
fn each<K, V, F>(d: dictionary<K, V>&) {
    var base = 0;
    while base < d.slots.len {
        var m = match_high_bit16(d.slots.tag, base) ^ 65535;
        while m != 0 {
            let idx = base + ctz(m as u64);
            F(d.slots[idx].kv.key, &d.slots[idx].kv.val);
            m &= m - 1;
        }
        base += 16;
    }
}

// A set is a dictionary of `empty`: `contains` and `remove` are the
// dictionary's own. True if the key was new.
fn add<K>(s: dictionary<K, empty>&, key: K) -> bool { insert(s, key, empty {}) }

// Own byte-string keys and assign each distinct spelling a dense integer ID.
// The dictionary borrows keys only from this grow-only arena, never from the
// caller's input. ends[id] is the exclusive end of the corresponding spelling;
// storing only ends also handles empty keys. Treat all fields as bookkeeping.
root struct string_interner {
    bytes: u8[>..]                      = [],
    ends:  i64[>..]                     = [],
    index: dictionary<const u8[:], i64> = dictionary<const u8[:], i64> {},
}

// IDs are local to this owner and are never recycled in its lifetime.
fn count(p: string_interner&) -> i64 { p.ends.len }

// The ID for s, or -1 without inserting it.
fn lookup(p: string_interner&, s: const u8[:]) -> i64 {
    let id = p.index.get(s);
    if id { return id; }
    return -1;
}

// Assign an ID on the first insertion only; s need not outlive this call.
fn intern(p: string_interner&, s: const u8[:]) -> i64 {
    let old = p.lookup(s);
    if old >= 0 { return old; }
    let start = p.bytes.len;
    p.bytes.append(s);
    let id = p.ends.len;
    p.ends.push(p.bytes.len);
    p.index.insert(p.bytes[start..], id);
    return id;
}

// A read-only spelling, valid across later calls to intern on this owner.
fn resolve(p: string_interner&, id: i64) -> const u8[:] {
    if id < 0 || id >= p.ends.len { abort("string_interner.resolve: invalid symbol ID"); }
    let start = if id == 0 { 0 } else { p.ends[id - 1] };
    return p.bytes[start..p.ends[id]];
}
