// Variant A for string keys that the table owns (docs/design/dictionary_layouts.md):
// dense entries {start, len, val} into one byte arena, behind dense.goose's
// {tag, idx} meta. Keys are appended to the arena and never moved, so a
// [start, len] handle stays valid; remove is a swap-remove and leaves the
// key's bytes behind.
// shortcut: no arena compaction, dead key bytes stay until clear; upgrade
// with a rebuild when dead bytes pass the live ones.
// Three growables: a root struct (meta, entries, arena).

import std;

struct sd_meta { tag: u32, idx: u32 }
struct sd_entry<V> { start: u32, len: u32, val: V }
root struct sdict<V> { meta: sd_meta[>..<] = [], entries: sd_entry<V>[>..<] = [], bytes: u8[>..<] = [] }

fn sd_tag(h: u64) -> u32 { (h as! u32) | 2147483648 }

fn sd_slot<V>(d: sdict<V>&, key: u8[:], h: u64) -> i64 {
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

fn sd_probe<V>(d: sdict<V>&, key: u8[:]) -> i64 {
    if d.entries.len == 0 { return -1; }
    let m = d.meta[sd_slot(d, key, hash(key))];
    if m.tag == 0 { return -1; }
    return m.idx as i64;
}

// Doubles meta: the stdlib walk would also do; here the tags are re-placed
// from scratch since they are the home slots (below 2^31 slots).
fn sd_room<V>(d: sdict<V>&) {
    let n = d.meta.len;
    if n != 0 && (d.entries.len + 1) * 3 <= n * 2 { return; }
    let cap = if n == 0 { 8 } else { n * 2 };
    var old: sd_meta[>..] = [];
    for m in d.meta { if m.tag != 0 { old.push(m); } }
    d.meta.clear();
    d.meta.resize(cap, sd_meta { 0, 0 });
    let mask = cap - 1;
    for m in old {
        var q = (m.tag as i64) & mask;
        while d.meta[q].tag != 0 { q = (q + 1) & mask; }
        d.meta[q] = m;
    }
}

fn sd_get<V>(d: sdict<V>&, key: u8[:]) -> V? {
    let e = sd_probe(d, key);
    if e < 0 { return null; }
    return d.entries[e].val;
}

fn sd_contains<V>(d: sdict<V>&, key: u8[:]) -> bool { sd_probe(d, key) >= 0 }

fn sd_insert<V>(d: sdict<V>&, key: u8[:], val: V) -> bool {
    sd_room(d);
    let h = hash(key);
    let i = sd_slot(d, key, h);
    let m = d.meta[i];
    if m.tag != 0 {
        d.entries[m.idx as i64].val = val;
        return false;
    }
    d.meta[i] = sd_meta { sd_tag(h), d.entries.len as! u32 };
    d.entries.push(sd_entry<V> { d.bytes.len as! u32, key.len as! u32, val });
    for b in key { d.bytes.push(b); }
    return true;
}

fn sd_remove<V>(d: sdict<V>&, key: u8[:]) -> bool {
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
        if ((j - h) & mask) >= ((j - i) & mask) { d.meta[i] = m; i = j; }
    }
    d.meta[i] = sd_meta { 0, 0 };
    let e = gone.idx as i64;
    let last = d.entries.len - 1;
    if e != last {
        let l = d.entries[last];
        let s = l.start as i64;
        var q = (hash(d.bytes[s..s + l.len as i64]) & (mask as u64)) as i64;
        while d.meta[q].tag == 0 || d.meta[q].idx as i64 != last { q = (q + 1) & mask; }
        d.meta[q].idx = e as! u32;
        d.entries[e] = l;
    }
    d.entries.pop();
    return true;
}

fn sd_each<V, F>(d: sdict<V>&) {
    for &e in d.entries { let s = e.start as i64; F(d.bytes[s..s + e.len as i64], &e.val); }
}

// Bytes held, values of vb bytes, the arena included.
fn sd_bytes<V>(d: sdict<V>&, vb: i64) -> i64 {
    d.meta.len * 8 + d.entries.len * ((8 + vb + 7) / 8 * 8) + d.bytes.len
}
