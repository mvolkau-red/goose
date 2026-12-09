// The value & state layer shared by the interpreter, the compiler and the generated checkers:
// every value is hash-consed into one table and is a u32 id, plus search state & runtime helpers.
import std;
import comptime;

// The state the engine searches and the code that expands it reads and writes: nv slots, each a number.
var nv: i64 = 0;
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

struct VH { off: i64, h: u64, k: u32, len: u32 }
var vh: VH[>..] = [];
var words: u32[>..<] = [];
var sbytes: u8[>..<] = [];
var vtab: i64[>..<] = [];      // open addressing: value id + 1, 0 = empty
var tmp: i64[>..<] = [];       // scratch for building payloads (balanced use)

fn vk(v: i64) -> i64 { vh[v].k }
fn vlen(v: i64) -> i64 { vh[v].len }
fn velem(v: i64, i: i64) -> i64 { words[vh[v].off + i] }

fn same_payload(k: i64, off: i64, len: i64, h: u64, w: i64) -> bool {
    let o = vh[w];
    if o.k != k || o.len != len || o.h != h { return false; }
    if k == V_BOOL || k == V_INT { return o.off == off; }
    if k == V_STR || k == V_MVAL { return sbytes[o.off..o.off + len] == sbytes[off..off + len]; }
    if len > 16 { return words[o.off..o.off + len] == words[off..off + len]; }
    // most payloads are a few words: a loop beats a call to memcmp
    for i in 0..len { if words[o.off + i] != words[off + i] { return false; } }
    return true;
}

fn vtab_put(id: i64) {
    let mask = vtab.len - 1;
    var i = (vh[id].h & (mask as! u64)) as! i64;
    while vtab[i] != 0 { i = (i + 1) & mask; }
    vtab[i] = id + 1;
}

// Interns the payload just placed at the top of words or sbytes (or the
// scalar in off) and returns its id; a duplicate payload is popped again.
fn intern(k: i64, off: i64, len: i64) -> i64 {
    var h = hash_mix((k as! u64) + 1);
    if k == V_BOOL || k == V_INT { h = hash_mix(h ^ (off as! u64)); }
    else if k == V_STR || k == V_MVAL { for j in off..off + len { h = hash_mix(h ^ sbytes[j]); } }
    else { for j in off..off + len { h = hash_mix(h ^ words[j]); } }
    if vtab.len == 0 { vtab.resize(1024, 0); }
    let mask = vtab.len - 1;
    var i = (h & (mask as! u64)) as! i64;
    loop {
        let e = vtab[i];
        if e == 0 { break; }
        if same_payload(k, off, len, h, e - 1) {
            if k == V_STR || k == V_MVAL { sbytes.resize(off); } else if k == V_SET || k == V_FUN { words.resize(off); }
            return e - 1;
        }
        i = (i + 1) & mask;
    }
    vh.push(VH { off: off, h: h, k: k as! u32, len: len as! u32 });
    let id = vh.len - 1;
    if vh.len * 2 > vtab.len {
        let n = vtab.len * 2;
        vtab.clear();
        vtab.resize(n, 0);
        for j in 0..vh.len { vtab_put(j); }
    } else {
        vtab[i] = id + 1;
    }
    return id;
}

fn mk_int(x: i64) -> i64 { intern(V_INT, x, 0) }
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
fn mk_fun(mark: i64) -> i64 {
    let n = (tmp.len - mark) / 2;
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
    let off = words.len;
    for i in mark..tmp.len { words.push(tmp[i] as! u32); }
    tmp.resize(mark);
    return intern(V_FUN, off, words.len - off);
}

fn set_pos(s: i64, x: i64) -> i64 {
    var lo: i64 = 0;
    var hi = vlen(s);
    let off = vh[s].off;
    while lo < hi {
        let m = (lo + hi) / 2;
        let y = words[off + m] as i64;
        if y == x { return m; }
        if y < x { lo = m + 1; } else { hi = m; }
    }
    return -1;
}

fn set_has(s: i64, x: i64) -> bool { return set_pos(s, x) >= 0; }

// f[x] for a function value, -1 when x is not in the domain.
fn fun_at(f: i64, x: i64) -> i64 {
    var lo: i64 = 0;
    var hi = vlen(f) / 2;
    let off = vh[f].off;
    while lo < hi {
        let m = (lo + hi) / 2;
        let y = words[off + 2 * m] as i64;
        if y == x { return words[off + 2 * m + 1]; }
        if y < x { lo = m + 1; } else { hi = m; }
    }
    return -1;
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
    if k == V_BOOL || k == V_INT { h = hash_mix(h ^ (vh[v].off as! u64)); }
    else if k == V_STR || k == V_MVAL { for j in vh[v].off..vh[v].off + vh[v].len { h = hash_mix(h ^ sbytes[j]); } }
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
    if k == V_INT { format(outb, vh[v].off); return; }
    if k == V_STR { outb.push('"'); outb.append(sbytes[vh[v].off..vh[v].off + vh[v].len]); outb.push('"'); return; }
    if k == V_MVAL { outb.append(sbytes[vh[v].off..vh[v].off + vh[v].len]); return; }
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
fn fun_with(f: i64, key: i64, val: i64) -> i64 {
    if vk(f) != V_FUN { return -1; }
    let n = vlen(f) / 2;
    let foff = vh[f].off;
    var lo: i64 = 0;
    var hi = n;
    var p: i64 = -1;
    while lo < hi {
        let m = (lo + hi) / 2;
        let k = words[foff + 2 * m] as i64;
        if k == key { p = m; break; }
        if k < key { lo = m + 1; } else { hi = m; }
    }
    if p < 0 { return -1; }
    if words[foff + 2 * p + 1] == val { return f; }
    let off = words.len;
    for j in 0..2 * n { words.push(words[foff + j]); }
    words[off + 2 * p + 1] = val as! u32;
    return intern(V_FUN, off, 2 * n);
}

// a \o b for strings.
fn str_cat(a: i64, b: i64) -> i64 {
    let off = sbytes.len;
    let ao = vh[a].off;
    for j in ao..ao + vh[a].len { sbytes.push(sbytes[j]); }
    let bo = vh[b].off;
    for j in bo..bo + vh[b].len { sbytes.push(sbytes[j]); }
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
    format(sbytes, vh[x].off);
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
        if vk(key) != V_INT || vh[key].off < 1 || vh[key].off > n { return false; }
        if !set_has(s, velem(x, 2 * i + 1)) { return false; }
    }
    return true;
}
// The integers a..b as a set.
fn rt_range(a: i64, b: i64) -> i64 {
    let mark = tmp.len;
    var x = a;
    while x <= b { tmp.push(mk_int(x)); x += 1; }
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
    var neg = false;
    if i < d.len && d[i] == '-' { neg = true; i += 1; }
    var x: i64 = 0;
    while i < d.len && d[i] >= '0' && d[i] <= '9' { x = x * 10 + ((d[i] as i64) - 48); i += 1; }
    return if neg { -x } else { x }, i;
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

fn rt_set_to_mask(s: i64, u: i64) -> i64 {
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
