// Generic SwissTable hash set (5 B/slot `soa struct` metadata + dense key storage,
// 16-wide SIMD `match_byte16` triangular probing at 87.5% max load).
import std;

const SET_EMPTY:   u8 = 128;
const SET_DELETED: u8 = 254;

soa struct set_meta { tag: u8, idx: u32 }

root struct set<K> {
    growth_left: i64            = 0,
    meta:        set_meta[>..<] = [],
    keys:        K[>..<]        = [],
}

pure fn set_h2(h: u64) -> u8 { (h >> 57) as! u8 }
pure fn set_max_load(cap: i64) -> i64 { cap - (cap >> 3) }
pure fn len<K>(s: const set<K>&) -> i64 { s.keys.len }
pure fn is_empty<K>(s: const set<K>&) -> bool { s.keys.len == 0 }
fn add<K>(s: set<K>&, key: K) -> bool { insert(s, key) }

fn set_rehash<K>(s: set<K>&, cap: i64) {
    s.meta.clear();
    s.meta.resize(cap, set_meta { tag: SET_EMPTY, idx: 0 });
    let gmask = (cap >> 4) - 1;
    for ei in 0..s.keys.len {
        let h = s.keys[ei].hash();
        let h2 = set_h2(h);
        var g = (h as! i64) & gmask;
        var step: i64 = 0;
        loop {
            let base = g << 4;
            let em = match_byte16(s.meta.tag, base, SET_EMPTY);
            if em != 0 {
                let slot = base + ctz(em);
                s.meta.tag[slot] = h2;
                s.meta.idx[slot] = ei as! u32;
                break;
            }
            step += 1;
            g = (g + step) & gmask;
        }
    }
    s.growth_left = set_max_load(cap) - s.keys.len;
}

fn contains<K>(s: const set<K>&, key: K) -> bool {
    if s.keys.len == 0 || s.meta.len == 0 { return false; }
    let h = key.hash();
    let h2 = set_h2(h);
    let gmask = (s.meta.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step: i64 = 0;
    loop {
        let base = g << 4;
        var m = match_byte16(s.meta.tag, base, h2);
        while m != 0 {
            if s.keys[s.meta.idx[base + ctz(m)] as i64] == key { return true; }
            m &= m - 1;
        }
        if match_byte16(s.meta.tag, base, SET_EMPTY) != 0 { return false; }
        step += 1;
        g = (g + step) & gmask;
    }
}

fn insert<K>(s: set<K>&, key: K) -> bool {
    if s.meta.len == 0 { set_rehash(s, 16); }
    else if s.growth_left == 0 {
        let n = s.meta.len;
        set_rehash(s, if s.keys.len * 2 < n { n } else { n * 2 });
    }
    let h = key.hash();
    let h2 = set_h2(h);
    let gmask = (s.meta.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step:  i64 = 0;
    var first: i64 = -1;
    loop {
        let base = g << 4;
        var m = match_byte16(s.meta.tag, base, h2);
        while m != 0 {
            if s.keys[s.meta.idx[base + ctz(m)] as i64] == key { return false; }
            m &= m - 1;
        }
        if first < 0 {
            let nf = match_high_bit16(s.meta.tag, base);
            if nf != 0 { first = base + ctz(nf); }
        }
        if match_byte16(s.meta.tag, base, SET_EMPTY) != 0 {
            if s.meta.tag[first] == SET_EMPTY { s.growth_left -= 1; }
            s.meta.tag[first] = h2;
            s.meta.idx[first] = s.keys.len as! u32;
            s.keys.push(key);
            return true;
        }
        step += 1;
        g = (g + step) & gmask;
    }
}

fn remove<K>(s: set<K>&, key: K) -> bool {
    if s.keys.len == 0 || s.meta.len == 0 { return false; }
    let h = key.hash();
    let h2 = set_h2(h);
    let gmask = (s.meta.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step: i64 = 0;
    var slot: i64 = -1;
    loop {
        let base = g << 4;
        var m = match_byte16(s.meta.tag, base, h2);
        while m != 0 {
            let c = base + ctz(m);
            if s.keys[s.meta.idx[c] as i64] == key { slot = c; break; }
            m &= m - 1;
        }
        if slot >= 0 || match_byte16(s.meta.tag, base, SET_EMPTY) != 0 { break; }
        step += 1;
        g = (g + step) & gmask;
    }
    if slot < 0 { return false; }
    let e = s.meta.idx[slot] as i64;
    let base = slot & ~15;
    if match_byte16(s.meta.tag, base, SET_EMPTY) != 0 {
        s.meta.tag[slot] = SET_EMPTY;
        s.growth_left += 1;
    } else {
        s.meta.tag[slot] = SET_DELETED;
    }
    let last = s.keys.len - 1;
    if e != last {
        let lh = s.keys[last].hash();
        let lh2 = set_h2(lh);
        var lg = (lh as! i64) & gmask;
        var lstep: i64 = 0;
        var found = false;
        loop {
            let lbase = lg << 4;
            var lm = match_byte16(s.meta.tag, lbase, lh2);
            while lm != 0 {
                let c = lbase + ctz(lm);
                if s.meta.idx[c] as i64 == last {
                    s.meta.idx[c] = e as! u32;
                    found = true;
                    break;
                }
                lm &= lm - 1;
            }
            if found || match_byte16(s.meta.tag, lbase, SET_EMPTY) != 0 { break; }
            lstep += 1;
            lg = (lg + lstep) & gmask;
        }
        assert(found);
        s.keys[e] = s.keys[last];
    }
    s.keys.pop();
    return true;
}

fn clear<K>(s: set<K>&) {
    for i in 0..s.meta.len { s.meta.tag[i] = SET_EMPTY; }
    s.keys.clear();
    s.growth_left = if s.meta.len > 0 { set_max_load(s.meta.len) } else { 0 };
}

fn reserve<K>(s: set<K>&, n: i64) {
    if n <= 0 { return; }
    let need = max(next_pow2((n * 8 + 6) / 7), 16);
    if need > s.meta.len || s.keys.len + s.growth_left < n {
        set_rehash(s, max(need, s.meta.len));
    }
}

fn each<K, F>(s: const set<K>&) {
    for k in s.keys { F(k); }
}
