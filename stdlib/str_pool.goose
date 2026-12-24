// Dense string interning pool: single contiguous byte arena + 5 B/slot SwissTable
// `soa struct` index (16-wide SIMD `match_byte16` at 87.5% load).
namespace str_pool;

import std;

const SP_EMPTY: u8 = 128;

soa struct sp_meta { tag: u8, idx: u32 }
soa struct sp_span { off: u32, sz: u32 }

root struct StrPool {
    growth_left: i64           = 0,
    meta:        sp_meta[>..<] = [],
    spans:       sp_span[>..]  = [],
    bytes:       u8[>..]       = [],
}

pure fn sp_h2(h: u64) -> u8 { (h >> 57) as! u8 }
pure fn sp_max_load(cap: i64) -> i64 { cap - (cap >> 3) }
pure fn len(p: const StrPool&) -> i64 { p.spans.len }
pure fn is_empty(p: const StrPool&) -> bool { p.spans.len == 0 }
fn contains(p: const StrPool&, s: const u8[:]) -> bool { find(p, s) >= 0 }

pure fn get(p: const StrPool&, id: i64) -> const u8[:] {
    let o = p.spans.off[id] as i64;
    let n = p.spans.sz[id] as i64;
    return p.bytes[o..o + n];
}

fn sp_rehash(p: StrPool&, cap: i64) {
    p.meta.clear();
    p.meta.resize(cap, sp_meta { tag: SP_EMPTY, idx: 0 });
    let gmask = (cap >> 4) - 1;
    for ei in 0..p.spans.len {
        let o = p.spans.off[ei] as i64;
        let n = p.spans.sz[ei] as i64;
        let h = p.bytes[o..o + n].hash();
        let h2 = sp_h2(h);
        var g = (h as! i64) & gmask;
        var step: i64 = 0;
        loop {
            let base = g << 4;
            let em = match_byte16(p.meta.tag, base, SP_EMPTY);
            if em != 0 {
                let slot = base + ctz(em);
                p.meta.tag[slot] = h2;
                p.meta.idx[slot] = ei as! u32;
                break;
            }
            step += 1;
            g = (g + step) & gmask;
        }
    }
    p.growth_left = sp_max_load(cap) - p.spans.len;
}

// Looks up `s` without inserting; returns its 0-based ID or -1 if absent.
fn find(p: const StrPool&, s: const u8[:]) -> i64 {
    if p.spans.len == 0 || p.meta.len == 0 { return -1; }
    let h = s.hash();
    let h2 = sp_h2(h);
    let gmask = (p.meta.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step: i64 = 0;
    loop {
        let base = g << 4;
        var m = match_byte16(p.meta.tag, base, h2);
        while m != 0 {
            let id = p.meta.idx[base + ctz(m)] as i64;
            let o = p.spans.off[id] as i64;
            let n = p.spans.sz[id] as i64;
            if n == s.len && p.bytes[o..o + n] == s { return id; }
            m &= m - 1;
        }
        if match_byte16(p.meta.tag, base, SP_EMPTY) != 0 { return -1; }
        step += 1;
        g = (g + step) & gmask;
    }
}

// Interns `s` and returns its stable 0-based ID (existing ID if already present).
fn intern(p: StrPool&, s: const u8[:]) -> i64 {
    if p.meta.len == 0 { sp_rehash(p, 16); }
    else if p.growth_left == 0 { sp_rehash(p, p.meta.len * 2); }
    let h = s.hash();
    let h2 = sp_h2(h);
    let gmask = (p.meta.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step: i64 = 0;
    loop {
        let base = g << 4;
        var m = match_byte16(p.meta.tag, base, h2);
        while m != 0 {
            let id = p.meta.idx[base + ctz(m)] as i64;
            let o = p.spans.off[id] as i64;
            let n = p.spans.sz[id] as i64;
            if n == s.len && p.bytes[o..o + n] == s { return id; }
            m &= m - 1;
        }
        let em = match_byte16(p.meta.tag, base, SP_EMPTY);
        if em != 0 {
            let slot = base + ctz(em);
            let id = p.spans.len;
            assert(id <= 0xFFFFFFFF && p.bytes.len <= 0xFFFFFFFF && s.len <= 0xFFFFFFFF);
            let off = p.bytes.len as! u32;
            p.bytes.append(s);
            p.spans.push(sp_span { off: off, sz: s.len as! u32 });
            p.meta.tag[slot] = h2;
            p.meta.idx[slot] = id as! u32;
            p.growth_left -= 1;
            return id;
        }
        step += 1;
        g = (g + step) & gmask;
    }
}

fn clear(p: StrPool&) {
    for i in 0..p.meta.len { p.meta.tag[i] = SP_EMPTY; }
    p.spans.clear();
    p.bytes.clear();
    p.growth_left = if p.meta.len > 0 { sp_max_load(p.meta.len) } else { 0 };
}

fn reserve(p: StrPool&, n: i64) {
    if n <= 0 { return; }
    if n > 0x0fffffffffffffff { abort("str_pool::reserve: size overflow"); }
    let need = max(next_pow2((n * 8 + 6) / 7), 16);
    if need > p.meta.len || p.spans.len + p.growth_left < n {
        sp_rehash(p, max(need, p.meta.len));
    }
}
