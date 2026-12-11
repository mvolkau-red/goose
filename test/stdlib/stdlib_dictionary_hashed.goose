// runtime-debug: ordered_dictionary's lookup by a hash the caller computes,
// with the equality as a block: an interning table in the style of the TLA+
// checker's `vals.goose`. A value is a run of u32 words pushed on `words`
// before it is looked up; the table holds ids (the key), and an equal value
// found there is popped again. Checked against a model: every run is also
// interned by a linear scan of the ids made so far. Hashes are masked to 6
// bits in half the runs, so every probe compares keys.
import ordered_dictionary;

struct VH { off: i64, len: i64, h: u64 }
var vh: VH[>..] = [];
var words: u32[>..<] = [];

fn same(id: i64, off: i64, len: i64) -> bool {
    let o = vh[id];
    return o.len == len && words[o.off..o.off + len] == words[off..off + len];
}

// The id of the run words[off..], a duplicate popped.
fn intern(tab: ordered_dictionary<i64, bool>&, off: i64, len: i64, mask: u64) -> i64 {
    var h: u64 = 1;
    for j in off..off + len { h = hash_mix(h ^ words[j]); }
    h = h & mask;
    let n = tab.len();
    let i = tab.get_or_insert_hashed(h, vh.len, true) { k => same(k, off, len) };
    if tab.len() == n {
        words.resize(off);
        return tab.entries[i].key;
    }
    vh.push(VH { off, len, h });
    return vh.len - 1;
}

fn drive(rounds: i64, mask: u64, seed: u64) -> bool {
    var tab = ordered_dictionary<i64, bool> {};
    vh.clear();
    words.clear();
    var made: i64[>..] = [];   // the model: first id of each distinct run, by scan
    var r = rng { seed };
    var ok = true;
    for step in rounds {
        let len = r.rand_int(4);
        let off = words.len;
        for j in len { words.push(r.rand_int(5) as! u32); }
        // The model's answer before the run can be popped.
        var want = -1;
        for id in made {
            if same(id, off, len) { want = id; break; }
        }
        let got = intern(tab, off, len, mask);
        if want >= 0 { if got != want { ok = false; } } else {
            if got != vh.len - 1 { ok = false; }
            made.push(got);
        }
        let seen = tab.find_hashed(vh[got].h) { k => same(k, vh[got].off, vh[got].len) };
        if seen < 0 { ok = false; } else if tab.entries[seen].key != got { ok = false; }
        if tab.len() != made.len || tab.len() != vh.len { ok = false; }
    }
    // What was never interned is not found.
    words.push(9);
    var h: u64 = hash_mix(1 ^ 9) & mask;
    let none = tab.find_hashed(h) { k => same(k, words.len - 1, 1) };
    if none >= 0 { ok = false; }
    return ok;
}

fn main() {
    print(drive(30000, 0xFFFFFFFFFFFFFFFF, 1), " ", drive(30000, 63, 2));   // true true
    var empty = ordered_dictionary<i64, bool> {};
    print(empty.find_hashed(5) { k => true });                                  // -1
}
