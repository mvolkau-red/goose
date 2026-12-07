// The search engine: breadth first by level, fingerprint seen set, worker threads,
// violation reports and traces. It knows the model only through hooks that the
// interpreter or a generated checker defines.

import std;
import os;
import vals;
import state;
import live;
import dictionary;

// ---------------------------------------------------------------- search
// One code path, inline or on worker threads. Expanding a chunk of states
// (expand_job) runs the action walker; each successor goes to emit(), which
// checks invariants on successors new to this expander (before the step
// properties, as TLC does), the [A]_v properties on every edge, and appends
// the new ones to wout. Main drains wout into the seen set. A worker is a
// separate program with a copy of the globals taken at its spawn (one spawn
// per BFS level), so value ids below that snapshot mean the same on both
// sides; values the worker creates travel once, structurally, in its batch.

// The model as the engine sees it: nv variables, each a value id. The interpreter or the
// generated code defines the hooks below.
// Versions of cur and nxt: they change whenever the state does, so the generated code can keep
// the value of an expression of the state until the version moves.
var cur_ver: i64 = 0;
var nxt_ver: i64 = 0;
// A generated program checks the invariants on a copy of the new state (chk), so that nothing
// is swapped; chk_ver is its version.
var inv_direct = false;
// the generated code assigns every slot before it calls emit (it checks that when it is generated)
var trust_assigned = false;
var chk: i64[>..<] = [];
var chk_ver: i64 = 0;
// hook_init()   : calls emit() for every initial state (nxt complete), with initmode set
// hook_next()   : calls emit() for every successor of cur
// hook_inv()    : with the state to check in cur and nxt all -1: the index of the first failing
//                 invariant, or -1
// hook_prop()   : with the step cur -> nxt: the index of the first failing action property, or -1
// hook_var_name(v), hook_rule_name(kind, i): names for reports (kind 1 invariant, 2 property)
// hook_sbits()  : with the state in cur (or chk): 2 bits per temporal property, P and Q (live.goose)
// hook_ebits()  : with the step cur -> nxt: bit i when it is a step of fairness action i
// live_checks, live_fair (live.goose): how many properties and fairness actions; 0 for none
// hook_nvars(), hook_var_value(v, st): the model's variables, and the value id of variable v in a
//                 state st of nv slots (a variable can be spread over several slots)
// raw_slot[s]   : slot s holds a raw number, not a value id (a worker's ids are not translated)
var raw_slot: bool[>..] = [];
var trace_mode = false;
var trace_target: i64[>..] = [];
var trace_matched = false;

// The states found, packed: slot v takes slot_bits[v] bits (32 when none is given), a state is row_words
// words, state i is sts[i*row_words ..]; also the BFS queue. A generated program says how many bits a
// slot needs (a mask: the size of its universe; a value id: idbits), so a state of 48 slots is 72 bytes.
var sts: u32[>..] = [];
var slot_bits: i64[>..] = [];
var row_words: i64 = 0;
var ubuf: u32[>..] = [];         // states unpacked: nv words each, for expand_job and the jobs

fn bits_of(v: i64) -> i64 { return if v < slot_bits.len { slot_bits[v] } else { 32 }; }

var pk_w: u64[>..<] = [];        // the bits of each slot, for pack_push (the one thread that stores states)

fn pack_init() {
    var b: i64 = 0;
    for v in 0..nv { b += bits_of(v); pk_w.push(bits_of(v) as! u64); }
    row_words = (b + 31) / 32;
}

// Appends the state s (nv slots, none negative) to sts. A 64-bit accumulator takes a slot at a time and a
// word is written when it is full: this runs on the main thread for every new state (13% of the search
// when it read and wrote the words with a shift per slot).
fn pack_push(s: i64[:]) {
    var acc: u64 = 0;
    var nb: u64 = 0;
    for v in 0..nv {
        let w = pk_w[v];
        let x = s[v] as! u64;
        if w < 32 && (x >> w) != 0 {
            print("shape escape: a value needs more than ", w, " bits in slot ", v);
            exit(4);
        }
        acc |= x << nb;
        nb += w;
        if nb >= 32 {
            sts.push((acc & 4294967295) as! u32);
            acc >>= 32;
            nb -= 32;
        }
    }
    if nb > 0 { sts.push(acc as! u32); }
}

// Appends the n packed states in src (row_words words each), unpacked, to out.
fn unpack_rows(src: u32[:], n: i64, out: u32[>..]&) {
    for i in 0..n {
        let base = i * row_words;
        var p: i64 = 0;
        for v in 0..nv {
            let w = bits_of(v);
            let word = p / 32;
            let off = (p % 32) as! u64;
            var y: u64 = (src[base + word] as u64) >> off;
            if off + (w as! u64) > 32 { y |= (src[base + word + 1] as u64) << (32 - off); }
            if w < 32 { y &= (((1 as u64) << (w as! u64)) - 1); }
            out.push(y as! u32);
            p += w;
        }
    }
}

// Appends states from .. from+n-1, unpacked, to out.
fn unpack_into(from: i64, n: i64, out: u32[>..]&) { unpack_rows(sts[from * row_words..(from + n) * row_words], n, out); }
var parent: u32[>..] = [];
// The seen set holds 64-bit fingerprints only, as TLC's FPSet does: a hit
// touches one slot, not the state. shortcut: two states with one fingerprint
// merge (TLC prints its estimate, about 1e-9 here); store states to make it exact.
var stab: u64[>..<] = [];      // open addressing, 0 = empty
var stab_n: i64 = 0;
var nstates: i64 = 0;
var generated: i64 = 0;
var sav: i64[>..<] = [];

// The expander's state (main's when inline, a worker's own copy otherwise).
var cur_index: i64 = -1;         // global index of the state being expanded
var nsucc: i64 = 0;
var ord: i64 = 0;                // successor ordinal within the current state
var wgen: i64 = 0;               // successors generated since the last drain
var wout: u32[>..] = [];         // per new successor: parent, then nv ids
var wseen: u64[>..<] = [];       // fingerprints this expander has seen this level
var wseen_n: i64 = 0;
var wseen_all = true;            // wseen holds every state generated so far (no level ran on workers)
var vio_kind: i64 = 0;           // 0 none, 1 invariant, 2 action property, 3 deadlock
var vio_parent: i64 = 0;
var vio_ord: i64 = 0;
var vio_rule: i64 = 0;
var vio_state: i64[>..] = [];

fn state_hash(s: i64[:]) -> u64 {
    // two slots (each below 2^32) per mix: half the dependent multiplications
    var h: u64 = 7;
    var i: i64 = 0;
    while i + 1 < s.len {
        h = hash_mix(h ^ (((s[i] as! u64) << 32) | ((s[i + 1] as! u64) & 4294967295)));
        i += 2;
    }
    if i < s.len { h = hash_mix(h ^ (s[i] as! u64)); }
    return h;
}

// True if fingerprint fp (never 0) was in the table; otherwise it is added.
// The table doubles at half load, rebuilt from its own slots.
fn fps_add(t: u64[>..<]&, count: i64&, fp: u64) -> bool {
    // fastrange: the slot is the top 32 bits of the fingerprint scaled to the size, so the size need not be a
    // power of two and the table can run at load 3/4 and grow by half (Lemire)
    if (count + 1) * 4 > t.len * 3 {
        var old: u64[>..] = [];
        for x in t { if x != 0 { old.push(x); } }
        let n = if t.len == 0 { 1024 } else { t.len * 3 / 2 };
        t.clear();
        t.resize(n, 0);
        for x in old {
            var i = ((((x >> 32) * (n as! u64)) >> 32)) as! i64;
            while t[i] != 0 { i += 1; if i == n { i = 0; } }
            t[i] = x;
        }
    }
    let n = t.len;
    var i = ((((fp >> 32) * (n as! u64)) >> 32)) as! i64;
    loop {
        let e = t[i];
        if e == fp { return true; }
        if e == 0 { t[i] = fp; count += 1; return false; }
        i += 1;
        if i == n { i = 0; }
    }
}

fn record_violation(kind: i64, rule: i64, with_nxt: bool) {
    vio_kind = kind;
    vio_parent = cur_index;
    vio_ord = ord;
    vio_rule = rule;
    vio_state.clear();
    if with_nxt { for v in 0..nv { vio_state.push(nxt[v]); } }
}

// Evaluates the invariants with nxt as the current state; the first that fails, or -1.
recursive fn failing_invariant() -> i64 {
    if inv_direct {
        for v in 0..nv { chk[v] = nxt[v]; }
        chk_ver += 1;
        let save_init = initmode;
        initmode = false;
        let bad = hook_inv();
        if bad < 0 && live_checks > 0 { last_sbits = hook_sbits(); }
        initmode = save_init;
        return bad;
    }
    sav.clear();
    for v in 0..nv { sav.push(cur[v]); cur[v] = nxt[v]; nxt[v] = -1; }
    cur_ver += 1;
    let save_init = initmode;
    initmode = false;
    let bad = hook_inv();
    if bad < 0 && live_checks > 0 { last_sbits = hook_sbits(); }
    initmode = save_init;
    for v in 0..nv { nxt[v] = cur[v]; cur[v] = sav[v]; }
    cur_ver += 1;
    return bad;
}

// todo: @optimize at 12 million successors the probe of wseen (a cache miss on a 32 MB table) and the hash of
// every slot are the biggest single costs left: pack the slots by their domain and index a bitmap when the
// product of the domains is small, or batch the probes and prefetch.
recursive fn emit() {
    if !trust_assigned { for v in 0..nv { if nxt[v] < 0 { fail(0, str("successor leaves ", hook_var_name(v), " unassigned")); } } }
    if trace_mode {
        if trace_matched { return; }
        var same = true;
        for v in 0..nv { if nxt[v] != trace_target[v] { same = false; break; } }
        if same { trace_matched = true; }
        return;
    }
    nxt_ver += 1;
    if !hook_constraint() { return; }
    wgen += 1;
    nsucc += 1;
    ord += 1;
    let vh_fp = hook_view();
    let fp = (if vh_fp != 0 { vh_fp } else { state_hash(nxt) }) | 1;
    let new_here = !fps_add(wseen, wseen_n, fp);
    if new_here {
        let d = failing_invariant();
        if d >= 0 { record_violation(1, d, true); return; }
    }
    if !initmode {
        let d = hook_prop();
        if d >= 0 { record_violation(2, d, true); return; }
    }
    if live_checks > 0 && cur_index >= 0 {
        e_src.push(cur_index as! u32);
        e_dst.push(fp);
        var changed = false;
        for v in 0..nv { if nxt[v] != cur[v] { changed = true; } }
        e_bits.push(if changed { hook_ebits() as! u32 } else { 0 });
    }
    if new_here {
        wout.push(if cur_index < 0 { 4294967295 } else { cur_index as! u32 });
        for v in 0..nv { wout.push(nxt[v] as! u32); }
        if live_checks > 0 { wout.push((last_sbits & 4294967295) as! u32); wout.push((last_sbits >> 32) as! u32); }
    }
}

// Expands n states (ids holds them, nv ids each) whose global indices start at first.
recursive fn expand_job(first: i64, n: i64, ids: u32[:]) {
    // the states expanded here were checked when found: a step back to one is old (when wseen
    // has seen every level, as it does while all of them run inline, it holds them already)
    if !wseen_all {
        for i in 0..n {
            for v in 0..nv { nxt[v] = ids[i * nv + v]; }
            fps_add(wseen, wseen_n, state_hash(nxt) | 1);
        }
    }
    for v in 0..nv { nxt[v] = -1; }
    for i in 0..n {
        for v in 0..nv { cur[v] = ids[i * nv + v]; }
        cur_index = first + i;
        cur_ver += 1;
        nsucc = 0;
        ord = 0;
        hook_next();
        if vio_kind != 0 { return; }
        if nsucc == 0 { record_violation(3, -1, false); return; }
    }
}

// ---- threads (persistent mput/mget sharded workers)
struct ValDelta { vstart: i64, vals: u32[] }
struct Job { first: i64, n: i64, has_delta: i64, rows: u32[] }   // rows: the n states, packed
struct Batch { wid: i64, first: i64, gen: i64, vbase: i64, vfrom: i64, vio_kind: i64, vio_parent: i64, vio_ord: i64, vio_rule: i64,
               vals: u32[], succ: u32[], vstate: u32[] }

var worker_ids: i64[>..] = [];
var worker_vh_sent: i64[>..] = [];
var worker_base: i64 = 0;
var emit_test_path: u8[>..] = [];

// New values since `from`, encoded: kind, payload length, payload words.
fn encode_values(from: i64, out: u32[>..]&) {
    for v in from..vh.len {
        let h = vh[v];
        out.push(h.k as! u32);
        if h.k == V_BOOL || h.k == V_INT {
            out.push(2);
            out.push((h.off & 4294967295) as! u32);
            out.push(((h.off >> 32) & 4294967295) as! u32);
        } else if h.k == V_STR || h.k == V_MVAL {
            out.push(h.len as! u32);
            for j in h.off..h.off + h.len { out.push(sbytes[j]); }
        } else {
            out.push(h.len as! u32);
            for j in h.off..h.off + h.len { out.push(words[j]); }
        }
    }
}

thread_fn worker(wid: i64) {
    let base = vh.len;   // the snapshot: ids below it are main's ids too
    var sent = base;
    var m2w = dictionary<i64, i64> {};
    fn local_id(x: i64) -> i64 {
        if x < base { return x; }
        let v = m2w.get(x);
        assert(v);
        return v;
    }
    var m2w_seeded = false;
    loop {
        let job = mget<Job>();
        if job.n < 0 { break; }
        if job.has_delta != 0 {
            let vd = mget<ValDelta>();
            var i: i64 = 0;
            var mid = vd.vstart;
            while i < vd.vals.len {
                let k = vd.vals[i] as i64;
                let n = vd.vals[i + 1] as i64;
                i += 2;
                var loc: i64 = 0;
                if k == V_BOOL || k == V_INT {
                    let lo: i64 = vd.vals[i];
                    let x = lo | ((vd.vals[i + 1] as i64) << 32);
                    loc = intern(k, x, 0);
                } else if k == V_STR || k == V_MVAL {
                    let off = sbytes.len;
                    for j in 0..n { sbytes.push(vd.vals[i + j] as! u8); }
                    loc = intern(k, off, n);
                } else {
                    let mark = tmp.len;
                    for j in 0..n { tmp.push(local_id(vd.vals[i + j])); }
                    loc = if k == V_SET { mk_set(mark) } else { mk_fun(mark) };
                }
                i += n;
                m2w.insert(mid, loc);
                m2w_seeded = true;
                mid += 1;
            }
        }
        wout.clear();
        wgen = 0;
        if vio_kind == 0 {
            ubuf.clear();
            unpack_rows(job.rows, job.n, ubuf);
            // Translate any post-spawn main value ids to this worker's local ids.
            if m2w_seeded {
                for r in 0..job.n {
                    for s in 0..nv {
                        if s < raw_slot.len && raw_slot[s] { continue; }
                        let idx = r * nv + s;
                        let v = ubuf[idx] as i64;
                        if v >= base { ubuf[idx] = local_id(v) as! u32; }
                    }
                }
            }
            expand_job(job.first, job.n, ubuf[0..job.n * nv]);
        }
        var vals: u32[>..] = [];
        let vfrom = sent;
        encode_values(sent, vals);
        sent = vh.len;
        var vs: u32[>..] = [];
        for x in vio_state { vs.push(x as! u32); }
        let _ = mput(-1, Batch { wid: wid, first: job.first, gen: wgen, vbase: base, vfrom: vfrom, vio_kind: vio_kind, vio_parent: vio_parent, vio_ord: vio_ord,
                     vio_rule: vio_rule, vals: copy(vals), succ: copy(wout), vstate: copy(vs) });
        vio_kind = 0;   // reported; this worker carries on with later jobs across all BFS levels
    }
}

// ---- main side
struct Staged { here: bool, wid: i64, vbase: i64, off: i64, len: i64 }
var staged: Staged[>..] = [];
var stage_words: u32[>..] = [];
var xlat = dictionary<u64, i64> {};   // (worker << 32 | worker's value id) -> main's id

fn global_id(wid: i64, vbase: i64, x: i64) -> i64 {
    if x < vbase { return x; }
    let g = xlat.get(((wid as! u64) << 32) | (x as! u64));
    assert(g);   // every worker id at or above its snapshot arrived in an earlier or the same batch
    return g;
}

// Interns a batch's new values in main's table, recording the id mapping.
fn decode_values(b: Batch&) {
    var i: i64 = 0;
    var local = b.vfrom;   // this batch's values are the worker's ids vfrom, vfrom+1, ...
    while i < b.vals.len {
        let k = b.vals[i] as i64;
        let n = b.vals[i + 1] as i64;
        i += 2;
        var g: i64 = 0;
        if k == V_BOOL || k == V_INT {
            let lo: i64 = b.vals[i];
            let x = lo | ((b.vals[i + 1] as i64) << 32);
            g = intern(k, x, 0);
        } else if k == V_STR || k == V_MVAL {
            let off = sbytes.len;
            for j in 0..n { sbytes.push(b.vals[i + j] as! u8); }
            g = intern(k, off, n);
        } else {
            let mark = tmp.len;
            for j in 0..n { tmp.push(global_id(b.wid, b.vbase, b.vals[i + j])); }
            g = if k == V_SET { mk_set(mark) } else { mk_fun(mark) };
        }
        i += n;
        xlat.insert(((b.wid as! u64) << 32) | (local as! u64), g);
        local += 1;
    }
}

// The pending violation with the smallest (parent, ordinal): TLC's BFS order.
var best_kind: i64 = 0;
var best_parent: i64 = 0;
var best_ord: i64 = 0;
var best_rule: i64 = 0;
var best_state: i64[>..] = [];

fn offer_violation(kind: i64, par: i64, o: i64, rule: i64, st: i64[:]) {
    if kind == 0 { return; }
    if best_kind != 0 && (par > best_parent || (par == best_parent && o >= best_ord)) { return; }
    best_kind = kind;
    best_parent = par;
    best_ord = o;
    best_rule = rule;
    best_state.clear();
    for x in st { best_state.push(x); }
}

// Successors (parent, nv ids) into the seen set and the queue.
fn drain(succ: u32[:], wid: i64, vbase: i64) {
    var i: i64 = 0;
    while i < succ.len {
        let par = succ[i];
        for v in 0..nv { nxt[v] = slot_gid(wid, vbase, v, succ[i + 1 + v]); }
        i += 1 + nv;
        var sb: u64 = 0;
        if live_checks > 0 { sb = succ[i] | ((succ[i + 1] as u64) << 32); i += 2; }
        let fp = state_hash(nxt) | 1;
        if fps_add(stab, stab_n, fp) { continue; }
        if live_checks > 0 { s_fp.push(fp); s_bits.push(sb); }
        pack_push(nxt);
        parent.push(par);
        nstates += 1;
    }
}

// A slot of a state a worker sent: a value id to translate, or a raw number.
fn slot_gid(wid: i64, vbase: i64, s: i64, x: i64) -> i64 {
    if s < raw_slot.len && raw_slot[s] { return x; }
    return global_id(wid, vbase, x);
}

fn print_vars(row: i64[:]) {
    for v in 0..hook_nvars() {
        outb.clear();
        fmt(hook_var_value(v, row));
        print("/\\ ", hook_var_name(v), " = ", outb);
    }
}

fn print_state(i: i64) {
    var u: u32[>..] = [];
    unpack_into(i, 1, u);
    var row: i64[>..] = [];
    for s in 0..nv { row.push(u[s]); }
    print_vars(row);
}

// The path from an initial state to `last` (or nothing for -1); st, when
// given, is the successor the violation is about.
fn trace_and_exit(last: i64, what: const u8[:], st: i64[:]) {
    print("Error: ", what);
    var chain: i64[>..] = [];
    var s = last;
    while s >= 0 {
        chain.push(s);
        let p = parent[s] as i64;
        s = if p == 4294967295 { -1 } else { p };
    }
    let total = chain.len + (if st.len > 0 { 1 } else { 0 });
    print("The behavior up to this point is (", total, " states):");
    var i = chain.len - 1;
    while i >= 0 { print("State ", chain.len - i, ":"); print_state(chain[i]); i -= 1; }
    if st.len > 0 {
        print("State ", total, ":");
        print_vars(st);
    }
    if emit_test_path.len > 0 {
        var replay: u8[>..] = [];
        format(replay, "// Auto-generated counterexample replay test from TLA+ violation:\n// ", what, "\nimport std;\nimport sim;\n\nfn main() {\n    var s = sim::Sim { .. };\n    sim::init(s);\n    sim::register_check(s, \"tla_counterexample\");\n");
        var k = chain.len - 1;
        var step_no: i64 = 1;
        while k >= 0 {
            var u: u32[>..] = [];
            unpack_into(chain[k], 1, u);
            var row: i64[>..] = [];
            for v in 0..nv { row.push(u[v]); }
            format(replay, "    // State ", step_no, "\n    print(\"replay state ", step_no, ":");
            for v in 0..hook_nvars() {
                outb.clear();
                fmt(hook_var_value(v, row));
                format(replay, " ", hook_var_name(v), "=");
                for c in outb {
                    if c == '"' || c == '\\' { replay.push('\\'); replay.push(c); } else { replay.push(c); }
                }
            }
            replay.append("\");\n");
            step_no += 1;
            k -= 1;
        }
        if st.len > 0 {
            format(replay, "    // Violating state ", step_no, "\n    print(\"replay violating state ", step_no, ":");
            for v in 0..hook_nvars() {
                outb.clear();
                fmt(hook_var_value(v, st));
                format(replay, " ", hook_var_name(v), "=");
                for c in outb {
                    if c == '"' || c == '\\' { replay.push('\\'); replay.push(c); } else { replay.push(c); }
                }
            }
            replay.append("\");\n");
        }
        replay.append("    sim::check(s, \"tla_counterexample\", false);\n}\n");
        let _ = write_file(emit_test_path, replay);
        print("wrote counterexample replay test: ", emit_test_path);
    }
    stop_workers();
    print(generated, " states generated, ", nstates, " distinct states found.");
    exit(12);
}

fn stop_workers() {
    for id in worker_ids {
        let _ = mput(id, Job { first: 0, n: -1, has_delta: 0, rows: [] });
    }
    for id in worker_ids { thread_wait(id); }
    worker_ids.clear();
    worker_vh_sent.clear();
}

fn report_violation() {
    if best_kind == 0 { return; }
    if best_kind == 3 { trace_and_exit(best_parent, "Deadlock reached.", best_state); }
    let what = if best_kind == 1 { "Invariant " } else { "Action property " };
    trace_and_exit(best_parent, str(what, hook_rule_name(best_kind, best_rule), " is violated."), best_state);
}

// One BFS level, states [from, to): inline, or dispatched over persistent mput/mget workers.
fn run_level(from: i64, to: i64, max_workers: i64) {
    let n = to - from;
    let workers = if worker_ids.len == 0 || n < max(16, max_workers * 4) { 0 } else { min(max_workers, worker_ids.len) };
    if workers == 0 {
        let chunk: i64 = 4096;
        var s = from;
        while s < to {
            let c = min(chunk, to - s);
            wout.clear();
            wgen = 0;
            ubuf.clear();
            unpack_into(s, c, ubuf);
            expand_job(s, c, ubuf[0..c * nv]);
            generated += wgen;
            offer_violation(vio_kind, vio_parent, vio_ord, vio_rule, vio_state);
            if vio_kind != 0 { return; }
            drain(wout, 0, 9223372036854775807);
            s += c;
        }
        return;
    }
    let chunk = max(8, min(65536, n / (workers * 4) + 1));
    var jobs: i64 = 0;
    var s = from;
    while s < to {
        let c = min(chunk, to - s);
        let w = jobs % workers;
        let has_delta = if vh.len > worker_vh_sent[w] { 1 } else { 0 };
        let _ = mput(worker_ids[w], Job { first: s, n: c, has_delta: has_delta, rows: sts[s * row_words..(s + c) * row_words] });
        if has_delta != 0 {
            var dvals: u32[>..] = [];
            encode_values(worker_vh_sent[w], dvals);
            let _ = mput(worker_ids[w], ValDelta { vstart: worker_vh_sent[w], vals: copy(dvals) });
            worker_vh_sent[w] = vh.len;
        }
        jobs += 1;
        s += c;
    }
    staged.clear();
    stage_words.clear();
    for j in 0..jobs { staged.push(Staged { here: false, wid: 0, vbase: 0, off: 0, len: 0 }); }
    var next_job: i64 = 0;
    for j in 0..jobs {
        let b = mget<Batch>();
        decode_values(b);
        generated += b.gen;
        if b.vio_kind != 0 {
            var st: i64[>..] = [];
            for sv in 0..b.vstate.len { st.push(slot_gid(b.wid, b.vbase, sv, b.vstate[sv])); }
            offer_violation(b.vio_kind, b.vio_parent, b.vio_ord, b.vio_rule, st);
        }
        let jb = (b.first - from) / chunk;
        staged[jb] = Staged { here: true, wid: b.wid, vbase: b.vbase, off: stage_words.len, len: b.succ.len };
        stage_words.append(b.succ);
        while next_job < jobs && staged[next_job].here {
            let st = staged[next_job];
            drain(stage_words[st.off..st.off + st.len], st.wid, st.vbase);
            next_job += 1;
        }
    }
}

// ---- the search
var t_init: f64 = 0.0;   // when the initial states were done
var t_end: f64 = 0.0;    // when the last level was done

// Initial states, then breadth first one level at a time (persistent mput/mget workers
// live across all levels); prints TLC's summary lines.
fn search(workers_asked: i64) {
    let workers = if live_checks > 0 { 0 } else { workers_asked };
    pack_init();
    initmode = true;
    cur_index = -1;
    hook_init();
    initmode = false;
    generated += wgen;
    offer_violation(vio_kind, vio_parent, vio_ord, vio_rule, vio_state);
    report_violation();
    drain(wout, 0, 9223372036854775807);
    t_init = clock();
    n_init = nstates;
    print("Finished computing initial states: ", nstates, " distinct state(s) generated.");
    // Spawn persistent sharded workers ONCE for the whole BFS search.
    worker_ids.clear();
    worker_vh_sent.clear();
    xlat.clear();
    if workers > 0 {
        wseen.clear();
        wseen_n = 0;
        wseen_all = false;
        worker_base = vh.len;
        for w in 0..workers {
            worker_ids.push(thread_spawn(worker, w));
            worker_vh_sent.push(worker_base);
        }
    }
    var depth: i64 = 0;
    var from: i64 = 0;
    while from < nstates {
        let to = nstates;
        depth += 1;
        run_level(from, to, workers);
        report_violation();
        from = to;
        if nstates > 1000000 {
            print("Progress: ", generated, " states generated, ", nstates, " distinct states found, ",
                  nstates - from, " states left on queue, depth ", depth, ", ", ((clock() - t_init) as! i64), " s");
        }
    }
    stop_workers();
    if live_checks > 0 { live_check(); }
    t_end = clock();
    print("Model checking completed. No error has been found.");
    print(generated + 0, " states generated, ", nstates, " distinct states found, 0 states left on queue.");
    print("The depth of the complete state graph search is ", depth, ".");
}
