// The value & state layer shared by the interpreter, the compiler and the generated checkers:
// every value is hash-consed into one table and is a u32 id, plus search state & runtime helpers.
import std;
import comptime;
import vsimd;

// The state the engine searches and the code that expands it reads and writes: nv slots, each a number.
var nv: i64 = 0;
var cur_ver: i64 = 0; // state version counter shared by engine.goose & interp.goose Once memo
var cur: i64[>..<] = [];     // the state being expanded
var nxt: i64[>..<] = [];     // the successor being built, -1 = unassigned
var initmode = false;        // unprimed variables are assigned (Init)
var check_deadlock = true;   // false when CHECK_DEADLOCK FALSE or --no-deadlock
var sim_rng = rng { s: 0x9e3779b97f4a7c15 };

fn sim_next_u64() -> u64 { return rand_u64(sim_rng); }

// A line number carries its file: file index << 20 | line in that file.
var file_names: u8[>..] = [];
var file_ends: i64[>..] = [];

// Inside a #run (tla2goose_compile sets ct_fail) the error is the compiler's own, at the .tla line.
var ct_fail: bool = false;

fn fail(line: i64, what: const u8[:]) {
    let f = line >> 20;
    if line <= 0 || f >= file_ends.len { print("error: ", what); exit(2); }
    let from = if f == 0 { 0 } else { file_ends[f - 1] };
    if ct_fail { fail(what, file_names[from..file_ends[f]], line & 1048575); }
    print("error: ", file_names[from..file_ends[f]], ":", line & 1048575, ": ", what);
    exit(2);
}

// ---------------------------------------------------------------- values
// A value is an index into vh. Payloads: a set is a sorted run of element ids
// in words, a function (records and tuples too) a run of key, value pairs
// sorted by key id, a string a run of bytes in sbytes.
let V_BOOL = 0;
let V_INT = 1;
let V_STR = 2;
let V_SET = 3;
let V_FUN = 4;
let V_MVAL = 5;
// Rule INIT_PRED + i (hook_inv, hook_rule_name) is the i-th state predicate a property asks of the
// initial states (the Init of a refinement), not an invariant.
let INIT_PRED: i64 = 1048576;

// CP-200 (`S5a2`): 8-byte packed `VH` (3x denser L1/L2/L3 cache footprint vs 24 B!).
//   k_len = (k << 29) | len_or_bigflag; off = inline i32 (V_INT, flag=0) | big_int idx (V_INT, flag=1) | pool offset.
//   Hash `vh_h` stays in a cold parallel array (only touched during `intern()` collisions/rehash!).
struct VH { k_len: u32, off: u32 }
#assert sizeof<VH> == 8;
var vh: VH[>..] = [];
var vh_h: u64[>..] = [];
var v_big_ints: i64[>..] = [];
var words: u32[>..<] = [];
var sbytes: u8[>..<] = [];
// Hash-tagged open addressing: `(h & 0xFFFFFFFF00000000) | (id + 1)`, 0 = empty (eliminates `vh` cache misses on collisions!).
var vtab: u64[>..<] = [];
const SMALL_INT_MIN: i64 = -1024;
const SMALL_INT_LEN: i64 = 66560; // CP-199: [-1024..65535] O(1) small-int LUT
var small_int_lut: i64[66560] = [-1; 66560];
var tmp: i64[>..<] = [];       // scratch for building payloads (balanced use)

inline fn vk(v: i64) -> i64 { return vh[v].k_len >> 29; }
inline fn vlen(v: i64) -> i64 { return vh[v].k_len & 0x1FFFFFFF; }
inline fn voff(v: i64) -> i64 { return vh[v].off; }
inline fn vint(v: i64) -> i64 {
    let e = vh[v];
    return if (e.k_len & 0x1FFFFFFF) == 0 { e.off as! i32 } else { v_big_ints[e.off] };
}
inline fn velem(v: i64, i: i64) -> i64 { return words[voff(v) + i]; }
inline fn vstr(v: i64) -> const u8[:] { let o = voff(v); return sbytes[o..o + vlen(v)]; }

fn same_payload(k: i64, off: i64, len: i64, h: u64, w: i64) -> bool {
    if vk(w) != k || vh_h[w] != h { return false; }
    if k == V_BOOL { return voff(w) == off; }
    if k == V_INT { return vint(w) == off; }
    if vlen(w) != len { return false; }
    let wo = voff(w);
    if k == V_STR || k == V_MVAL { return sbytes[wo..wo + len] == sbytes[off..off + len]; }
    if len > 16 { return words[wo..wo + len] == words[off..off + len]; }
    // most payloads are a few words: a loop beats a call to memcmp
    for i in 0..len { if words[wo + i] != words[off + i] { return false; } }
    return true;
}

fn vtab_put(id: i64) {
    let mask = vtab.len - 1;
    let h = vh_h[id];
    var i = (h & (mask as! u64)) as! i64;
    while vtab[i] != 0 { i = (i + 1) & mask; }
    vtab[i] = (h & 0xFFFFFFFF00000000) | ((id + 1) as! u64);
}

// Interns the payload just placed at the top of words or sbytes (or the
// scalar in off) and returns its id; a duplicate payload is popped again.
fn intern(k: i64, off: i64, len: i64) -> i64 {
    var h = hash_mix((k as! u64) + 1);
    if k == V_BOOL || k == V_INT { h = hash_mix(h ^ (off as! u64)); }
    else if k == V_STR || k == V_MVAL { h = hash_mix(h ^ hash(sbytes[off..off + len])); }
    else { for j in off..off + len { h = hash_mix(h ^ words[j]); } }
    if vtab.len == 0 { vtab.resize(1024, 0); }
    let mask = vtab.len - 1;
    let htag = h & 0xFFFFFFFF00000000;
    var i = (h & (mask as! u64)) as! i64;
    loop {
        let e = vtab[i];
        if e == 0 { break; }
        if (e & 0xFFFFFFFF00000000) == htag {
            let wid = ((e & 0xFFFFFFFF) as i64) - 1;
            if same_payload(k, off, len, h, wid) {
                if k == V_STR || k == V_MVAL { sbytes.resize(off); } else if k == V_SET || k == V_FUN { words.resize(off); }
                return wid;
            }
        }
        i = (i + 1) & mask;
    }
    var kl: u32 = ((k as! u32) << 29);
    var vo: u32 = 0;
    if k == V_INT {
        if off >= -2147483648 && off <= 2147483647 {
            vo = (off as! i32) as! u32;
        } else {
            let bi = v_big_ints.len;
            v_big_ints.push(off);
            kl |= 1;
            vo = bi as! u32;
        }
    } else if k == V_BOOL {
        vo = off as! u32;
    } else {
        assert(len >= 0 && len <= 0x1FFFFFFF && off >= 0 && off <= 0xFFFFFFFF);
        kl |= len as! u32;
        vo = off as! u32;
    }
    vh.push(VH { k_len: kl, off: vo });
    vh_h.push(h);
    let id = vh.len - 1;
    assert(id < 4294967294);
    if k == V_INT && off >= SMALL_INT_MIN && off < SMALL_INT_MIN + SMALL_INT_LEN {
        small_int_lut[off - SMALL_INT_MIN] = id;
    }
    if vh.len * 2 > vtab.len {
        let n = vtab.len * 2;
        vtab.clear();
        vtab.resize(n, 0);
        for j in 0..vh.len { vtab_put(j); }
    } else {
        vtab[i] = htag | ((id + 1) as! u64);
    }
    return id;
}

fn mk_int(x: i64) -> i64 {
    if x >= SMALL_INT_MIN && x < SMALL_INT_MIN + SMALL_INT_LEN {
        let cached = small_int_lut[x - SMALL_INT_MIN];
        if cached >= 0 { return cached; }
    }
    return intern(V_INT, x, 0);
}
var v_false: i64 = 0;
var v_true: i64 = 0;
var v_empty: i64 = 0;
fn mk_bool(b: bool) -> i64 { if b { v_true } else { v_false } }
fn mk_str(s: const u8[:]) -> i64 {
    let off = sbytes.len;
    sbytes.append(s);
    return intern(V_STR, off, s.len);
}
fn mk_mval(s: const u8[:]) -> i64 {
    let off = sbytes.len;
    sbytes.append(s);
    return intern(V_MVAL, off, s.len);
}

// The set of the ids in tmp[mark..]: sorted, deduplicated, tmp popped back.
fn mk_set(mark: i64) -> i64 {
    let n = tmp.len - mark;
    if n > 32 {
        sort(tmp[mark..]);
    } else {
        for i in 1..n {             // insertion sort for small sets
            let x = tmp[mark + i];
            var j = i - 1;
            while j >= 0 && tmp[mark + j] > x { tmp[mark + j + 1] = tmp[mark + j]; j -= 1; }
            tmp[mark + j + 1] = x;
        }
    }
    let off = words.len;
    var last: i64 = -1;
    for i in 0..n {
        let x = tmp[mark + i];
        if x != last { words.push(x as! u32); last = x; }
    }
    tmp.resize(mark);
    return intern(V_SET, off, words.len - off);
}

// The function of the key, value pairs in tmp[mark..]; keys are distinct.
// Stage 47B (`CP-165`): insertion sort for `n <= 32`, Shell sort (Ciura gaps) for `n > 32`, bulk `words.resize`.
fn mk_fun(mark: i64) -> i64 {
    let n = (tmp.len - mark) / 2;
    if n <= 32 {
        for i in 1..n {
            let k = tmp[mark + 2 * i];
            let v = tmp[mark + 2 * i + 1];
            var j = i - 1;
            while j >= 0 && tmp[mark + 2 * j] > k {
                tmp[mark + 2 * j + 2] = tmp[mark + 2 * j];
                tmp[mark + 2 * j + 3] = tmp[mark + 2 * j + 1];
                j -= 1;
            }
            tmp[mark + 2 * j + 2] = k;
            tmp[mark + 2 * j + 3] = v;
        }
    } else {
        var gap: i64 = 1;
        while gap < n / 3 { gap = gap * 3 + 1; }
        while gap >= 1 {
            for i in gap..n {
                let k = tmp[mark + 2 * i];
                let v = tmp[mark + 2 * i + 1];
                var j = i;
                while j >= gap && tmp[mark + 2 * (j - gap)] > k {
                    tmp[mark + 2 * j] = tmp[mark + 2 * (j - gap)];
                    tmp[mark + 2 * j + 1] = tmp[mark + 2 * (j - gap) + 1];
                    j -= gap;
                }
                tmp[mark + 2 * j] = k;
                tmp[mark + 2 * j + 1] = v;
            }
            gap = gap / 3;
        }
    }
    let off = words.len;
    let cnt = tmp.len - mark;
    words.resize(off + cnt, 0);
    for i in 0..cnt { words[off + i] = tmp[mark + i] as! u32; }
    tmp.resize(mark);
    return intern(V_FUN, off, cnt);
}

// Stage 44A (`CP-124`) + 48A (`CP-167`) + 50C (`CP-200` S5a1):
// `n <= 8` AVX2 `cmpeq_u32x8 + movemask + ctz` (`6.18x`!), else branchless `select()` binary search.
fn set_pos(s: i64, x: i64) -> i64
    ensures result >= -1
{
    let n = vlen(s);
    if n == 0 { return -1; }
    let off = voff(s);
    if n <= 8 && off + 8 <= words.len && x >= 0 && x <= 4294967295 {
        let v = vsimd::load_u32x8(words[..], off);
        let vx = vsimd::splat_u32x8(x as! u32);
        let valid_mask: u32 = ((1 as u32) << (n as! u32)) - 1;
        let m = vsimd::movemask_u32x8(vsimd::cmpeq_u32x8(v, vx)) & valid_mask;
        return if m != 0 { ctz(m) } else { -1 };
    }
    var lo: i64 = 0;
    var hi = n;
    while lo < hi {
        let m = (lo + hi) >> 1;
        let lt = words[off + m] < x;
        lo = select(lt, m + 1, lo);
        hi = select(lt, hi, m);
    }
    return if lo < n && words[off + lo] == x { lo } else { -1 };
}

fn set_has(s: i64, x: i64) -> bool { return set_pos(s, x) >= 0; }

// f[x] for a function value, -1 when x is not in the domain.
fn fun_at(f: i64, x: i64) -> i64
    ensures result >= -1
{
    let n = vlen(f) >> 1;
    if n == 0 { return -1; }
    let off = voff(f);
    var lo: i64 = 0;
    var hi = n;
    while lo < hi {
        let m = (lo + hi) >> 1;
        let lt = words[off + 2 * m] < x;
        lo = select(lt, m + 1, lo);
        hi = select(lt, hi, m);
    }
    return if lo < n && words[off + 2 * lo] == x { words[off + 2 * lo + 1] } else { -1 };
}

// op 0 union, 1 intersection, 2 difference; direct merge of two sorted runs into `words`.
fn set_op(a: i64, b: i64, op: i64) -> i64 {
    let off = words.len;
    var i: i64 = 0;
    var j: i64 = 0;
    let na = vlen(a);
    let nb = vlen(b);
    while i < na || j < nb {
        let x = if i < na { velem(a, i) } else { 9223372036854775807 };
        let y = if j < nb { velem(b, j) } else { 9223372036854775807 };
        if x == y { if op != 2 { words.push(x as! u32); } i += 1; j += 1; }
        else if x < y { if op != 1 { words.push(x as! u32); } i += 1; }
        else { if op == 0 { words.push(y as! u32); } j += 1; }
    }
    return intern(V_SET, off, words.len - off);
}

// a with x added (add) or removed: one copy of the run, no singleton set, no merge.
fn set_with(a: i64, x: i64, add: bool) -> i64 {
    if set_has(a, x) == add { return a; }
    let off = words.len;
    var done = !add;
    for i in 0..vlen(a) {
        let y = velem(a, i);
        if !done && y > x { words.push(x as! u32); done = true; }
        if add || y != x { words.push(y as! u32); }
    }
    if !done { words.push(x as! u32); }
    return intern(V_SET, off, words.len - off);
}

fn subseteq(a: i64, b: i64) -> bool {
    // a few elements against a big set (opIntent ⊆ IntentRec): look each up, do not scan b
    if vlen(a) * 8 < vlen(b) {
        for i in 0..vlen(a) { if !set_has(b, velem(a, i)) { return false; } }
        return true;
    }
    var j: i64 = 0;
    let nb = vlen(b);
    for i in 0..vlen(a) {
        let x = velem(a, i);
        while j < nb && velem(b, j) < x { j += 1; }
        if j >= nb || velem(b, j) != x { return false; }
        j += 1;
    }
    return true;
}

// A hash of a value's structure (kind, numbers, bytes; sets and functions
// order-free), independent of value ids, so main and every worker agree.
var shash: u64[>..] = [];
recursive fn struct_hash(v: i64) -> u64 {
    while shash.len <= v { shash.push(0); }
    if shash[v] != 0 { return shash[v]; }
    let k = vk(v);
    var h = hash_mix((k as! u64) + 101);
    if k == V_BOOL { h = hash_mix(h ^ (voff(v) as! u64)); }
    else if k == V_INT { h = hash_mix(h ^ (vint(v) as! u64)); }
    else if k == V_STR || k == V_MVAL { h = hash_mix(h ^ hash(vstr(v))); }
    else if k == V_SET { var acc: u64 = 0; for i in 0..vlen(v) { acc += hash_mix(struct_hash(velem(v, i))); } h = hash_mix(h ^ acc); }
    else {
        var acc: u64 = 0;
        for i in 0..vlen(v) / 2 { acc += hash_mix(struct_hash(velem(v, 2 * i)) * 31 ^ struct_hash(velem(v, 2 * i + 1))); }
        h = hash_mix(h ^ acc);
    }
    shash[v] = h | 1;
    return h | 1;
}

var outb: u8[>..<] = [];
recursive fn fmt(v: i64) {
    let k = vk(v);
    if k == V_BOOL { outb.append(if v == v_true { "TRUE" } else { "FALSE" }); return; }
    if k == V_INT { format(outb, vint(v)); return; }
    if k == V_STR { outb.push('"'); outb.append(vstr(v)); outb.push('"'); return; }
    if k == V_MVAL { outb.append(vstr(v)); return; }
    if k == V_SET {
        outb.push('{');
        for i in 0..vlen(v) { if i > 0 { outb.append(", "); } fmt(velem(v, i)); }
        outb.push('}');
        return;
    }
    outb.push('[');
    for i in 0..vlen(v) / 2 {
        if i > 0 { outb.append(", "); }
        fmt(velem(v, 2 * i));
        outb.append(" |-> ");
        fmt(velem(v, 2 * i + 1));
    }
    outb.push(']');
}

// ---- helpers the generated code calls (the interpreter has its own inline versions)

// f with the value at key replaced, or -1 when f is not a function or key is not in its domain.
// Stage 47B (`CP-165`): branchless `select()` binary search + single `words.resize` copy.
fn fun_with(f: i64, key: i64, val: i64) -> i64 {
    if vk(f) != V_FUN { return -1; }
    let n = vlen(f) >> 1;
    if n == 0 { return -1; }
    let foff = voff(f);
    var lo: i64 = 0;
    var hi = n;
    while lo < hi {
        let m = (lo + hi) >> 1;
        let lt = words[foff + 2 * m] < key;
        lo = select(lt, m + 1, lo);
        hi = select(lt, hi, m);
    }
    if lo >= n || words[foff + 2 * lo] != key { return -1; }
    if words[foff + 2 * lo + 1] == val { return f; }
    let off = words.len;
    let wlen = 2 * n;
    words.resize(off + wlen, 0);
    for j in 0..wlen { words[off + j] = words[foff + j]; }
    words[off + 2 * lo + 1] = val as! u32;
    return intern(V_FUN, off, wlen);
}

// a \o b for strings.
fn str_cat(a: i64, b: i64) -> i64 {
    let off = sbytes.len;
    let ao = voff(a);
    let al = vlen(a);
    for j in ao..ao + al { sbytes.push(sbytes[j]); }
    let bo = voff(b);
    let bl = vlen(b);
    for j in bo..bo + bl { sbytes.push(sbytes[j]); }
    return intern(V_STR, off, sbytes.len - off);
}

// ToString of a value: a string as it is, a number in decimal, any other value as fmt prints it.
var tostr_cache: i64[>..<] = [];
fn to_string(x: i64) -> i64 {
    if vk(x) == V_STR { return x; }
    if vk(x) != V_INT {
        let om = outb.len;
        fmt(x);
        let off0 = sbytes.len;
        for j in om..outb.len { sbytes.push(outb[j]); }
        outb.resize(om);
        return intern(V_STR, off0, sbytes.len - off0);
    }
    if tostr_cache.len == 0 { tostr_cache.resize(2 * 256, 0); }
    let s = (x & 255) * 2;
    if tostr_cache[s] == x + 1 { return tostr_cache[s + 1]; }
    let off = sbytes.len;
    format(sbytes, vint(x));
    let r = intern(V_STR, off, sbytes.len - off);
    tostr_cache[s] = x + 1;
    tostr_cache[s + 1] = r;
    return r;
}

// Append(x, y) for a sequence x, or -1.
fn seq_append(x: i64, y: i64) -> i64 {
    if vk(x) != V_FUN { return -1; }
    let mark = tmp.len;
    for j in 0..vlen(x) { tmp.push(velem(x, j)); }
    tmp.push(mk_int(vlen(x) / 2 + 1));
    tmp.push(y);
    return mk_fun(mark);
}

// Runtime checks the generated code uses: each returns -1 (or -2) where the interpreter fails.
fn rt_apply(f: i64, x: i64) -> i64 {      // -1 not a function, -2 argument outside the domain
    if vk(f) != V_FUN { return -1; }
    let r = fun_at(f, x);
    if r < 0 { return -2; }
    return r;
}
fn rt_apply_fail(code: i64, loc: const u8[:]) {
    fail(0, str(loc, if code == -1 { "application of a non-function" } else { "argument outside the domain" }));
}
fn rt_card(x: i64) -> i64 { if vk(x) != V_SET { return -1; } return vlen(x); }
fn rt_len(x: i64) -> i64 {
    if vk(x) == V_STR { return vlen(x); }
    if vk(x) == V_FUN { return vlen(x) / 2; }
    return -1;
}
fn rt_set_op(a: i64, b: i64, op: i64) -> i64 {
    if vk(a) != V_SET || vk(b) != V_SET { return -1; }
    return set_op(a, b, op);
}
fn rt_set_with(a: i64, x: i64, add: bool) -> i64 {
    if vk(a) != V_SET { return -1; }
    return set_with(a, x, add);
}
fn rt_subseteq(a: i64, b: i64) -> i64 {
    if vk(a) != V_SET || vk(b) != V_SET { return -1; }
    return if subseteq(a, b) { 1 } else { 0 };
}
fn rt_union(s: i64) -> i64 {              // -1 not a set, -2 a member is not a set
    if vk(s) != V_SET { return -1; }
    let mark = tmp.len;
    for j in 0..vlen(s) {
        let x = velem(s, j);
        if vk(x) != V_SET { tmp.resize(mark); return -2; }
        for i in 0..vlen(x) { tmp.push(velem(x, i)); }
    }
    return mk_set(mark);
}
fn rt_domain(f: i64) -> i64 {
    if vk(f) != V_FUN { return -1; }
    let mark = tmp.len;
    for j in 0..vlen(f) / 2 { tmp.push(velem(f, 2 * j)); }
    return mk_set(mark);
}
// The same few concatenations come back (AmbiguityFact), so the last results are kept: a direct-mapped
// table by the two ids (ids of a thread never change meaning).
var cat_cache: i64[>..<] = [];
fn rt_cat(a: i64, b: i64) -> i64 {
    if vk(a) != V_STR || vk(b) != V_STR { return -1; }
    if cat_cache.len == 0 { cat_cache.resize(3 * 1024, 0); }
    let s = ((a * 31 + b) & 1023) * 3;
    if cat_cache[s] == a + 1 && cat_cache[s + 1] == b + 1 { return cat_cache[s + 2]; }
    let r = str_cat(a, b);
    cat_cache[s] = a + 1;
    cat_cache[s + 1] = b + 1;
    cat_cache[s + 2] = r;
    return r;
}
// x is a sequence (a function on 1..n) whose values all lie in the set s.
fn rt_in_seq(x: i64, s: i64) -> bool {
    if vk(x) != V_FUN { return false; }
    let n = vlen(x) / 2;
    for i in 0..n {
        let key = velem(x, 2 * i);
        if vk(key) != V_INT || vint(key) < 1 || vint(key) > n { return false; }
        if !set_has(s, velem(x, 2 * i + 1)) { return false; }
    }
    return true;
}
// The integers a..b as a set.
fn rt_range(a: i64, b: i64) -> i64 {
    let mark = tmp.len;
    if a <= b {
        var x = a;
        loop {
            tmp.push(mk_int(x));
            if x == b { break; }
            x += 1;
        }
    }
    return mk_set(mark);
}

// ---- Compiled checker & Tier-2 runtime helpers (also shared with the interpreter) ----

// A value does not fit the shape tla2goose read off TypeOK (a key outside a function's domain, an
// element outside a set's universe): stop with exit code 4 so caller can rerun at tier 1.
fn shape_escape(what: const u8[:]) {
    print("shape escape: ", what);
    exit(4);
}

fn rt_num(d: const u8[:], at: i64) -> i64, i64 {
    var i = at;
    if i < d.len && d[i] == '-' { i += 1; }
    while i < d.len && d[i] >= '0' && d[i] <= '9' { i += 1; }
    let x, _ = parse_int(d[at..i]);
    return x, i;
}

// Interns constant values of a generated checker from a compact data table (`I`, `S`, `M`, `E`, `F`).
fn rt_setup_table(d: const u8[:], first: i64) {
    var i: i64 = 0;
    var want = first;
    while i < d.len {
        let k = d[i];
        i += 1;
        let n, j = rt_num(d, i);
        var id: i64 = -1;
        if k == 'I' {
            i = j + 1;
            id = mk_int(n);
        } else if k == 'S' || k == 'M' {
            let s = d[j + 1..j + 1 + n];
            i = j + 1 + n;
            id = if k == 'S' { mk_str(s) } else { mk_mval(s) };
        } else {
            i = j + 1;
            let mark = tmp.len;
            var q: i64 = 0;
            while q < n {
                let r, j2 = rt_num(d, i);
                tmp.push(r);
                i = j2 + 1;
                q += 1;
            }
            id = if k == 'E' { mk_set(mark) } else { mk_fun(mark) };
        }
        if id != want { print("constant table: value ", want, " interned as ", id); exit(2); }
        want += 1;
    }
}

// SUBSET s (s a set of at most 20 elements): -1 if not a set, -2 if |s| > 20.
fn rt_powerset(s: i64) -> i64 {
    if vk(s) != V_SET { return -1; }
    let c = vlen(s);
    if c > 20 { return -2; }
    let mark = tmp.len;
    for m in 0..(1 << c) {
        let sm = tmp.len;
        for j in 0..c { if (m >> j) & 1 == 1 { tmp.push(velem(s, j)); } }
        let sub = mk_set(sm);
        tmp.push(sub);
    }
    return mk_set(mark);
}

fn rt_mask_to_set(m: u64, u: i64) -> i64 {
    let mark = tmp.len;
    var bits = m;
    while bits != 0 {
        let idx = ctz(bits);
        tmp.push(velem(u, idx));
        bits &= bits - 1;
    }
    return mk_set(mark);
}

fn rt_set_to_mask(s: i64, u: i64) -> i64
    requires s >= 0 && u >= 0
    ensures result >= -1
{
    if vk(s) != V_SET { return -1; }
    var m: i64 = 0;
    let n = vlen(s);
    for i in 0..n {
        let p = set_pos(u, velem(s, i));
        if p < 0 { return -1; }
        m |= (1 << p);
    }
    return m;
}

fn rt_fun_dom_ok(f: i64, dom: i64) -> bool {
    if vk(f) != V_FUN { return false; }
    let n = vlen(dom);
    if vlen(f) != n * 2 { return false; }
    for i in 0..n {
        if velem(f, 2 * i) != velem(dom, i) { return false; }
    }
    return true;
}

fn rt_seq_head(x: i64) -> i64 {
    if vk(x) != V_FUN || vlen(x) == 0 { return -1; }
    return fun_at(x, mk_int(1));
}

fn rt_seq_tail(x: i64) -> i64 {
    if vk(x) != V_FUN || vlen(x) == 0 { return -1; }
    let nlen = vlen(x) / 2;
    let mark = tmp.len;
    var i: i64 = 2;
    while i <= nlen {
        let v = fun_at(x, mk_int(i));
        if v < 0 { tmp.resize(mark); return -1; }
        tmp.push(mk_int(i - 1));
        tmp.push(v);
        i += 1;
    }
    return mk_fun(mark);
}

fn rt_seq_subseq(x: i64, lo: i64, hi: i64) -> i64 {
    if vk(x) != V_FUN { return -1; }
    let nlen = vlen(x) / 2;
    let mark = tmp.len;
    var i = lo;
    var k: i64 = 1;
    while i <= hi {
        if i < 1 || i > nlen { tmp.resize(mark); return -1; }
        let v = fun_at(x, mk_int(i));
        if v < 0 { tmp.resize(mark); return -1; }
        tmp.push(mk_int(k));
        tmp.push(v);
        i += 1;
        k += 1;
    }
    return mk_fun(mark);
}


// ---- Fixed 256-variable zero-alloc bitmask (lifts the 63-variable u64 limit) ----
const MAX_TLA_VARS: i64 = 256;

struct VMask {
    w: u64[4] = [0; 4],
}

pure fn vm_zero() -> VMask { return VMask { w: [0; 4] }; }

pure fn vm_all(n: i64) -> VMask
    requires n >= 0 && n <= MAX_TLA_VARS
{
    var m = VMask { w: [0; 4] };
    for v in 0..n { m.w[v >> 6] |= (1 as u64) << ((v & 63) as! u64); }
    return m;
}

pure fn vm_has(m: VMask, v: i64) -> bool {
    return ((m.w[v >> 6] >> ((v & 63) as! u64)) & 1) != 0;
}

pure fn vm_has_checked(m: VMask, v: i64) -> bool
    requires v >= 0 && v < MAX_TLA_VARS
{
    return ((m.w[v >> 6] >> ((v & 63) as! u64)) & 1) != 0;
}

fn vm_set(m: VMask&, v: i64) {
    m.w[v >> 6] |= (1 as u64) << ((v & 63) as! u64);
}

fn vm_clr(m: VMask&, v: i64) {
    m.w[v >> 6] &= ~((1 as u64) << ((v & 63) as! u64));
}

pure fn vm_or(a: VMask, b: VMask) -> VMask {
    return VMask { w: [a.w[0] | b.w[0], a.w[1] | b.w[1], a.w[2] | b.w[2], a.w[3] | b.w[3]] };
}

pure fn vm_and(a: VMask, b: VMask) -> VMask {
    return VMask { w: [a.w[0] & b.w[0], a.w[1] & b.w[1], a.w[2] & b.w[2], a.w[3] & b.w[3]] };
}

pure fn vm_andnot(a: VMask, b: VMask) -> VMask {
    return VMask { w: [a.w[0] & ~b.w[0], a.w[1] & ~b.w[1], a.w[2] & ~b.w[2], a.w[3] & ~b.w[3]] };
}

pure fn vm_any(m: VMask) -> bool {
    return (m.w[0] | m.w[1] | m.w[2] | m.w[3]) != 0;
}

pure fn vm_eq(a: VMask, b: VMask) -> bool {
    return a.w[0] == b.w[0] && a.w[1] == b.w[1] && a.w[2] == b.w[2] && a.w[3] == b.w[3];
}

// ---- Shared runtime helpers for interpreter & compiled Tier-1/Tier-2 checkers ----

// Stage 42A: Full checked 64-bit `i64` TLA+ integers by default (`0 B` RAM overhead: `VH.off` is already `i64`);
// pass `--int32` to opt into strict 32-bit TLC range checks `[-2147483648, 2147483647]`.
var tla_int32 = false;

const TLA_I64_MIN: i64 = -9223372036854775807 - 1;
const TLA_I64_MAX: i64 = 9223372036854775807;

pure fn rt_in_int_range(x: i64, int32: bool) -> bool {
    return !int32 || (x >= -2147483648 && x <= 2147483647);
}

// Checked `i64` addition; returns `(val, ok)`.
pure fn rt_add(a: i64, b: i64, int32: bool) -> i64, bool {
    if b > 0 && a > TLA_I64_MAX - b { return 0, false; }
    if b < 0 && a < TLA_I64_MIN - b { return 0, false; }
    let r = a + b;
    return r, rt_in_int_range(r, int32);
}

// Checked `i64` subtraction; returns `(val, ok)`.
pure fn rt_sub(a: i64, b: i64, int32: bool) -> i64, bool {
    if b < 0 && a > TLA_I64_MAX + b { return 0, false; }
    if b > 0 && a < TLA_I64_MIN + b { return 0, false; }
    let r = a - b;
    return r, rt_in_int_range(r, int32);
}

// Checked `i64` multiplication; returns `(val, ok)`.
pure fn rt_mul(a: i64, b: i64, int32: bool) -> i64, bool {
    // 53B-TLA-CPU1: 31-bit branchless fast path (max |a*b| <= 2^62 < 2^63, 0 divisions; Zen2 5.50x).
    if (((a as! u64) + 2147483648) | ((b as! u64) + 2147483648)) <= 4294967295 {
        let r = a * b;
        return r, rt_in_int_range(r, int32);
    }
    if a == 0 || b == 0 { return 0, true; }
    if (a == -1 && b == TLA_I64_MIN) || (b == -1 && a == TLA_I64_MIN) { return 0, false; }
    if a > 0 {
        if b > 0 {
            if a > TLA_I64_MAX / b { return 0, false; }
        } else {
            if b < TLA_I64_MIN / a { return 0, false; }
        }
    } else {
        if b > 0 {
            if a < TLA_I64_MIN / b { return 0, false; }
        } else {
            if a < TLA_I64_MAX / b { return 0, false; }
        }
    }
    let r = a * b;
    return r, rt_in_int_range(r, int32);
}

// Checked TLA+ floor division; returns `(val, err)` where `0` ok, `-1` div-by-zero, `-2` overflow.
pure fn rt_div(a: i64, b: i64, int32: bool) -> i64, i64 {
    if b == 0 { return 0, -1; }
    if a == TLA_I64_MIN && b == -1 { return 0, -2; }
    var q = a / b;
    let rem = a % b;
    if rem != 0 && ((a < 0) != (b < 0)) {
        if q == TLA_I64_MIN { return 0, -2; }
        q -= 1;
    }
    if !rt_in_int_range(q, int32) { return 0, -2; }
    return q, 0;
}

// Returns (value, err) where err == 0 ok, -1 negative exponent, -2 overflow.
pure fn rt_pow(a: i64, b: i64, int32: bool = false) -> i64, i64 {
    if b < 0 { return 0, -1; }
    var res: i64 = 1;
    var base = a;
    var exp = b;
    while exp > 0 {
        if (exp & 1) != 0 {
            let nr, ok = rt_mul(res, base, int32);
            if !ok { return 0, -2; }
            res = nr;
        }
        exp >>= 1;
        if exp > 0 {
            let nb, ok = rt_mul(base, base, int32);
            if !ok { return 0, -2; }
            base = nb;
        }
    }
    return res, 0;
}

// ---- Hoisted Stage 42A CommunityModules first-order runtime helpers (shared by interp & tla2goose) ----
// Error convention: returns value id >= 0 on success, or negative error code:
//   -1 = type/domain error, -2 = empty set/seq or OOB index, -3 = integer overflow.

fn rt_cm_minmax(x: i64, is_max: bool) -> i64 {
    if vk(x) != V_SET { return -1; }
    let slen = vlen(x);
    if slen == 0 { return -2; }
    let v0 = velem(x, 0);
    if vk(v0) != V_INT { return -1; }
    var best = vint(v0);
    for j in 1..slen {
        let vj = velem(x, j);
        if vk(vj) != V_INT { return -1; }
        let v = vint(vj);
        if (is_max && v > best) || (!is_max && v < best) { best = v; }
    }
    return mk_int(best);
}

fn rt_cm_sum(x: i64, int32: bool) -> i64 {
    if vk(x) != V_SET { return -1; }
    let slen = vlen(x);
    var acc: i64 = 0;
    for j in 0..slen {
        let vj = velem(x, j);
        if vk(vj) != V_INT { return -1; }
        let nr, ok = rt_add(acc, vint(vj), int32);
        if !ok { return -3; }
        acc = nr;
    }
    return mk_int(acc);
}

fn rt_cm_front(x: i64) -> i64 {
    if vk(x) != V_FUN { return -1; }
    let nlen = vlen(x) / 2;
    if nlen == 0 { return -2; }
    let mark = tmp.len;
    for j in 1..nlen {
        let k1 = mk_int(j);
        let el = fun_at(x, k1);
        if el < 0 { tmp.resize(mark); return -1; }
        tmp.push(k1);
        tmp.push(el);
    }
    return mk_fun(mark);
}

fn rt_cm_last(x: i64) -> i64 {
    if vk(x) != V_FUN { return -1; }
    let nlen = vlen(x) / 2;
    if nlen == 0 { return -2; }
    let el = fun_at(x, mk_int(nlen));
    if el < 0 { return -1; }
    return el;
}

fn rt_cm_cons(el: i64, s: i64) -> i64 {
    if vk(s) != V_FUN { return -1; }
    let nlen = vlen(s) / 2;
    let mark = tmp.len;
    tmp.push(mk_int(1));
    tmp.push(el);
    for j in 1..nlen + 1 {
        let v = fun_at(s, mk_int(j));
        if v < 0 { tmp.resize(mark); return -1; }
        tmp.push(mk_int(j + 1));
        tmp.push(v);
    }
    return mk_fun(mark);
}

fn rt_cm_reverse(x: i64) -> i64 {
    if vk(x) != V_FUN { return -1; }
    let nlen = vlen(x) / 2;
    let mark = tmp.len;
    for j in 1..nlen + 1 {
        let el = fun_at(x, mk_int(nlen - j + 1));
        if el < 0 { tmp.resize(mark); return -1; }
        tmp.push(mk_int(j));
        tmp.push(el);
    }
    return mk_fun(mark);
}

fn rt_cm_range(x: i64) -> i64 {
    if vk(x) != V_FUN { return -1; }
    let mark = tmp.len;
    let nlen = vlen(x) / 2;
    for j in 0..nlen { tmp.push(velem(x, j * 2 + 1)); }
    return mk_set(mark);
}

fn rt_cm_remove_at(x: i64, idx_v: i64) -> i64 {
    if vk(x) != V_FUN || vk(idx_v) != V_INT { return -1; }
    let idx = vint(idx_v);
    let nlen = vlen(x) / 2;
    if idx < 1 || idx > nlen { return -2; }
    let mark = tmp.len;
    var out_i: i64 = 1;
    for j in 1..nlen + 1 {
        if j == idx { continue; }
        let el = fun_at(x, mk_int(j));
        if el < 0 { tmp.resize(mark); return -1; }
        tmp.push(mk_int(out_i));
        tmp.push(el);
        out_i += 1;
    }
    return mk_fun(mark);
}

fn rt_cm_insert_at(x: i64, idx_v: i64, val: i64) -> i64 {
    if vk(x) != V_FUN || vk(idx_v) != V_INT { return -1; }
    let idx = vint(idx_v);
    let nlen = vlen(x) / 2;
    if idx < 1 || idx > nlen + 1 { return -2; }
    let mark = tmp.len;
    var out_i: i64 = 1;
    for j in 1..nlen + 1 {
        if j == idx { tmp.push(mk_int(out_i)); tmp.push(val); out_i += 1; }
        let el = fun_at(x, mk_int(j));
        if el < 0 { tmp.resize(mark); return -1; }
        tmp.push(mk_int(out_i));
        tmp.push(el);
        out_i += 1;
    }
    if idx == nlen + 1 { tmp.push(mk_int(out_i)); tmp.push(val); }
    return mk_fun(mark);
}

fn rt_cm_restrict(x: i64, dom_s: i64) -> i64 {
    if vk(x) != V_FUN || vk(dom_s) != V_SET { return -1; }
    let mark = tmp.len;
    let nlen = vlen(x) / 2;
    for j in 0..nlen {
        let k1 = velem(x, j * 2);
        if set_has(dom_s, k1) {
            tmp.push(k1);
            tmp.push(velem(x, j * 2 + 1));
        }
    }
    return mk_fun(mark);
}

fn rt_cm_is_injective(x: i64) -> i64 {
    if vk(x) != V_FUN { return -1; }
    let nlen = vlen(x) / 2;
    for i in 0..nlen {
        let vi = velem(x, i * 2 + 1);
        for j in i + 1..nlen {
            if velem(x, j * 2 + 1) == vi { return v_false; }
        }
    }
    return v_true;
}

// Stage 50A-1 (`B4`): BagsExt, FiniteSetsExt, SequencesExt runtime helpers.
fn rt_cm_bag_add(b: i64, e: i64) -> i64 {
    if vk(b) != V_FUN { return -1; }
    let n = vlen(b) / 2;
    let mark = tmp.len;
    var found = false;
    for i in 0..n {
        let k = velem(b, i * 2);
        let c = velem(b, i * 2 + 1);
        if vk(c) != V_INT || vint(c) < 1 { tmp.resize(mark); return -1; }
        tmp.push(k);
        if k == e {
            let nc, ok = rt_add(vint(c), 1, false);
            if !ok { tmp.resize(mark); return -3; }
            tmp.push(mk_int(nc));
            found = true;
        } else { tmp.push(c); }
    }
    if !found { tmp.push(e); tmp.push(mk_int(1)); }
    return mk_fun(mark);
}

fn rt_cm_bag_remove(b: i64, e: i64, remove_all: bool) -> i64 {
    if vk(b) != V_FUN { return -1; }
    let n = vlen(b) / 2;
    let mark = tmp.len;
    for i in 0..n {
        let k = velem(b, i * 2);
        let c = velem(b, i * 2 + 1);
        if vk(c) != V_INT || vint(c) < 1 { tmp.resize(mark); return -1; }
        if k == e {
            if !remove_all && vint(c) > 1 {
                tmp.push(k);
                tmp.push(mk_int(vint(c) - 1));
            }
        } else {
            tmp.push(k);
            tmp.push(c);
        }
    }
    return mk_fun(mark);
}

fn rt_cm_sum_bag(b: i64) -> i64 {
    if vk(b) != V_FUN { return -1; }
    let n = vlen(b) / 2;
    var acc: i64 = 0;
    for i in 0..n {
        let k = velem(b, i * 2);
        let c = velem(b, i * 2 + 1);
        if vk(k) != V_INT || vk(c) != V_INT || vint(c) < 1 { return -1; }
        let prod, ok_m = rt_mul(vint(k), vint(c), false);
        if !ok_m { return -3; }
        let nacc, ok_a = rt_add(acc, prod, false);
        if !ok_a { return -3; }
        acc = nacc;
    }
    return mk_int(acc);
}

fn rt_cm_ksubsets(s: i64, kv: i64) -> i64 {
    if vk(s) != V_SET || vk(kv) != V_INT { return -1; }
    let k = vint(kv);
    let n = vlen(s);
    if k < 0 || k > n { return mk_set(tmp.len); }
    if n > 24 { return -2; }
    let mark = tmp.len;
    let lim = (1 as i64) << n;
    for m in 0..lim {
        var bits: i64 = 0;
        var x = m;
        while x != 0 { x = x & (x - 1); bits += 1; }
        if bits != k { continue; }
        let sm = tmp.len;
        for i in 0..n {
            if ((m >> i) & 1) != 0 { tmp.push(velem(s, i)); }
        }
        tmp.push(mk_set(sm));
    }
    return mk_set(mark);
}

fn rt_cm_snoc(s: i64, e: i64) -> i64 {
    if vk(s) != V_FUN { return -1; }
    let n = vlen(s) / 2;
    let mark = tmp.len;
    for i in 0..n {
        tmp.push(velem(s, i * 2));
        tmp.push(velem(s, i * 2 + 1));
    }
    tmp.push(mk_int(n + 1));
    tmp.push(e);
    return mk_fun(mark);
}

fn rt_cm_is_prefix(a: i64, b: i64) -> i64 {
    if vk(a) != V_FUN || vk(b) != V_FUN { return -1; }
    let na = vlen(a) / 2;
    let nb = vlen(b) / 2;
    if na > nb { return v_false; }
    for i in 0..na {
        let va = fun_at(a, mk_int(i + 1));
        let vb = fun_at(b, mk_int(i + 1));
        if va < 0 || vb < 0 || va != vb { return v_false; }
    }
    return v_true;
}

fn rt_cm_is_suffix(a: i64, b: i64) -> i64 {
    if vk(a) != V_FUN || vk(b) != V_FUN { return -1; }
    let na = vlen(a) / 2;
    let nb = vlen(b) / 2;
    if na > nb { return v_false; }
    let off = nb - na;
    for i in 0..na {
        let va = fun_at(a, mk_int(i + 1));
        let vb = fun_at(b, mk_int(off + i + 1));
        if va < 0 || vb < 0 || va != vb { return v_false; }
    }
    return v_true;
}

fn rt_cm_remove_val(s: i64, e: i64) -> i64 {
    if vk(s) != V_FUN { return -1; }
    let n = vlen(s) / 2;
    let mark = tmp.len;
    var out_i: i64 = 1;
    for i in 0..n {
        let el = fun_at(s, mk_int(i + 1));
        if el < 0 { tmp.resize(mark); return -1; }
        if el != e {
            tmp.push(mk_int(out_i));
            tmp.push(el);
            out_i += 1;
        }
    }
    return mk_fun(mark);
}

fn rt_cm_replace_at(s: i64, idx_v: i64, val: i64) -> i64 {
    if vk(s) != V_FUN || vk(idx_v) != V_INT { return -1; }
    let n = vlen(s) / 2;
    let idx = vint(idx_v);
    if idx < 1 || idx > n { return -2; }
    let mark = tmp.len;
    for i in 0..n {
        let k = mk_int(i + 1);
        let el = fun_at(s, k);
        if el < 0 { tmp.resize(mark); return -1; }
        tmp.push(k);
        tmp.push(if i + 1 == idx { val } else { el });
    }
    return mk_fun(mark);
}

fn rt_cm_set_to_seq(s: i64) -> i64 {
    if vk(s) != V_SET { return -1; }
    let n = vlen(s);
    let mark = tmp.len;
    for i in 0..n {
        tmp.push(mk_int(i + 1));
        tmp.push(velem(s, i));
    }
    return mk_fun(mark);
}

fn rt_colongt(k: i64, v: i64) -> i64 {
    let mark = tmp.len;
    tmp.push(k);
    tmp.push(v);
    return mk_fun(mark);
}

fn rt_atat(a: i64, b: i64) -> i64 {
    if vk(a) != V_FUN || vk(b) != V_FUN { return -1; }
    let mark = tmp.len;
    for j in 0..vlen(a) / 2 {
        tmp.push(velem(a, 2 * j));
        tmp.push(velem(a, 2 * j + 1));
    }
    for j in 0..vlen(b) / 2 {
        let k = velem(b, 2 * j);
        if fun_at(a, k) < 0 {
            tmp.push(k);
            tmp.push(velem(b, 2 * j + 1));
        }
    }
    return mk_fun(mark);
}

fn rt_circ(a: i64, b: i64) -> i64 {
    if vk(a) == V_STR && vk(b) == V_STR { return rt_cat(a, b); }
    if vk(a) != V_FUN || vk(b) != V_FUN { return -1; }
    let na = vlen(a) / 2;
    let nb = vlen(b) / 2;
    let mark = tmp.len;
    for j in 1..na + 1 {
        let v = fun_at(a, mk_int(j));
        if v < 0 { tmp.resize(mark); return -1; }
        tmp.push(mk_int(j));
        tmp.push(v);
    }
    for j in 1..nb + 1 {
        let v = fun_at(b, mk_int(j));
        if v < 0 { tmp.resize(mark); return -1; }
        tmp.push(mk_int(na + j));
        tmp.push(v);
    }
    return mk_fun(mark);
}

fn rt_is_a_bag(x: i64) -> i64 {
    if vk(x) != V_FUN { return v_false; }
    for j in 0..vlen(x) / 2 {
        let v = velem(x, 2 * j + 1);
        if vk(v) != V_INT || vint(v) <= 0 { return v_false; }
    }
    return v_true;
}

fn rt_bag_to_set(x: i64) -> i64 { return rt_domain(x); }

fn rt_set_to_bag(x: i64) -> i64 {
    if vk(x) != V_SET { return -1; }
    let one = mk_int(1);
    let mark = tmp.len;
    for j in 0..vlen(x) {
        tmp.push(velem(x, j));
        tmp.push(one);
    }
    return mk_fun(mark);
}

fn rt_bag_in(e: i64, b: i64) -> i64 {
    if vk(b) != V_FUN { return -1; }
    return mk_bool(fun_at(b, e) >= 0);
}

fn rt_copies_in(e: i64, b: i64) -> i64 {
    if vk(b) != V_FUN { return -1; }
    let v = fun_at(b, e);
    return if v < 0 { mk_int(0) } else { v };
}

fn rt_bag_card(x: i64) -> i64 {
    if vk(x) != V_FUN { return -1; }
    var sum: i64 = 0;
    for j in 0..vlen(x) / 2 {
        let v = velem(x, 2 * j + 1);
        if vk(v) != V_INT { return -1; }
        let nsum, ok = rt_add(sum, vint(v), false);
        if !ok { return -3; }
        sum = nsum;
    }
    return mk_int(sum);
}

fn rt_bag_op(a: i64, b: i64, is_add: bool) -> i64 {
    if vk(a) != V_FUN || vk(b) != V_FUN { return -1; }
    let na = vlen(a) / 2;
    let nb = vlen(b) / 2;
    let mark = tmp.len;
    var i: i64 = 0;
    var j: i64 = 0;
    while i < na || j < nb {
        let ka = if i < na { velem(a, 2 * i) } else { 9223372036854775807 };
        let kb = if j < nb { velem(b, 2 * j) } else { 9223372036854775807 };
        if ka == kb {
            let va = velem(a, 2 * i + 1);
            let vb = velem(b, 2 * j + 1);
            if vk(va) != V_INT || vk(vb) != V_INT { tmp.resize(mark); return -1; }
            var c: i64 = 0;
            var ok_c = false;
            if is_add { c, ok_c = rt_add(vint(va), vint(vb), false); }
            else { c, ok_c = rt_sub(vint(va), vint(vb), false); }
            if !ok_c { tmp.resize(mark); return -3; }
            if c > 0 { tmp.push(ka); tmp.push(mk_int(c)); }
            i += 1; j += 1;
        } else if ka < kb {
            tmp.push(ka);
            tmp.push(velem(a, 2 * i + 1));
            i += 1;
        } else {
            if is_add {
                tmp.push(kb);
                tmp.push(velem(b, 2 * j + 1));
            }
            j += 1;
        }
    }
    return mk_fun(mark);
}

fn rt_bag_sqsubseteq(a: i64, b: i64) -> i64 {
    if vk(a) != V_FUN || vk(b) != V_FUN { return -1; }
    for i in 0..vlen(a) / 2 {
        let ka = velem(a, 2 * i);
        let va = velem(a, 2 * i + 1);
        let vb = fun_at(b, ka);
        if vk(va) != V_INT { return -1; }
        if vb < 0 { return v_false; }
        if vk(vb) != V_INT { return -1; }
        if vint(va) > vint(vb) { return v_false; }
    }
    return v_true;
}

fn rt_bag_union(x: i64) -> i64 {
    if vk(x) != V_SET { return -1; }
    var ks: i64[>..] = [];
    var cs: i64[>..] = [];
    for j in 0..vlen(x) {
        let b = velem(x, j);
        if vk(b) != V_FUN { return -1; }
        for i in 0..vlen(b) / 2 {
            let k0 = velem(b, 2 * i);
            let v0 = velem(b, 2 * i + 1);
            if vk(v0) != V_INT { return -1; }
            let c0 = vint(v0);
            var found = false;
            for q in 0..ks.len {
                if ks[q] == k0 {
                    let nc, ok = rt_add(cs[q], c0, false);
                    if !ok { return -3; }
                    cs[q] = nc;
                    found = true;
                    break;
                }
            }
            if !found { ks.push(k0); cs.push(c0); }
        }
    }
    let mark = tmp.len;
    for q in 0..ks.len {
        if cs[q] > 0 { tmp.push(ks[q]); tmp.push(mk_int(cs[q])); }
    }
    return mk_fun(mark);
}

fn rt_subbag(x: i64) -> i64 {
    if vk(x) != V_FUN { return -1; }
    let nb = vlen(x) / 2;
    var lim: i64[>..] = [];
    var cnt: i64[>..] = [];
    var total: i64 = 1;
    for j in 0..nb {
        let v0 = velem(x, 2 * j + 1);
        if vk(v0) != V_INT || vint(v0) < 0 { return -1; }
        let c0 = vint(v0);
        if c0 >= 1000000 { return -2; }
        lim.push(c0);
        cnt.push(0);
        let mul = c0 + 1;
        if total > 1000000 / mul { return -2; }
        total *= mul;
    }
    var out: i64[>..] = [];
    loop {
        let fm = tmp.len;
        for j in 0..nb {
            if cnt[j] > 0 { tmp.push(velem(x, 2 * j)); tmp.push(mk_int(cnt[j])); }
        }
        out.push(mk_fun(fm));
        var i = nb - 1;
        while i >= 0 {
            cnt[i] += 1;
            if cnt[i] <= lim[i] { break; }
            cnt[i] = 0;
            i -= 1;
        }
        if i < 0 { break; }
    }
    let mark = tmp.len;
    for b in out { tmp.push(b); }
    return mk_set(mark);
}

// Prints a TLC ALIAS value (record fields or plain value) identically for interpreter & compiled checkers.
fn print_alias_val(av: i64) {
    if vk(av) == V_FUN {
        for j in 0..vlen(av) / 2 {
            let kf = velem(av, 2 * j);
            let vf = velem(av, 2 * j + 1);
            outb.clear();
            fmt(vf);
            if vk(kf) == V_STR {
                print("/\\ ", vstr(kf), " = ", outb);
            } else {
                var kb: u8[>..] = [];
                let om = outb.len;
                fmt(kf);
                kb.append(outb[om..]);
                outb.resize(om);
                print("/\\ ", kb, " = ", outb);
            }
        }
    } else {
        outb.clear();
        fmt(av);
        print("/\\ ALIAS = ", outb);
    }
}
