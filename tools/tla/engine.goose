// The search engine: breadth first by level, fingerprint seen set, worker threads,
// violation reports and traces. It knows the model only through hooks that the
// interpreter or a generated checker defines.

import std;
import os;
import vals;
import live;
import dictionary;
import json;
import compress_core;
import zstd;
import checks;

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
// the value of an expression of the state until the version moves (`cur_ver` lives in `vals.goose`).
var nxt_ver: i64 = 0;
// A generated program checks the invariants on a copy of the new state (chk), so that nothing
// is swapped; chk_ver is its version.
var inv_direct = false;
// Zero-copy interpreter invariant evaluation: when true (no primes in state predicates),
// failing_invariant() sets initmode=true so interp reads nxt[v] directly (0 cur<->sav<->nxt copies).
var inv_nxt_direct = false;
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
var sometimes_count: i64 = 0;    // number of `\* @sometimes` reachability predicates (<= 64)
var sometimes_hit: u64 = 0;      // bit i set once sometimes predicate i held in any visited state
var track_post_fault: bool = false;
var action_is_fault: bool[>..] = [];
var state_post_fault: u8[>..] = [];
var pf_edge_src: u32[>..] = [];
var pf_edge_dst: u32[>..] = [];
var sometimes_post_fault_hit: u64 = 0;
var trace_mode = false;
var trace_coverage_mode = false;
var trace_collect: i64[>..] = [];      // collected successor slot rows during trace v2
var trace_collect_act: i64[>..] = [];  // action id for each collected successor
var trace_max_stutter: i64 = 1;        // max hidden/stutter transitions allowed between JSONL observations
var sim_mode = false;
var sim_succs: i64[>..] = [];

// Stage 31B modes: exact state comparison, static POR, action coverage, and unified JSON/SARIF verdicts.
var exact_mode = false;                // --exact: 0-collision state comparison against packed `sts`
var use_exact = false;                 // active exact mode (false when VIEW/SYMMETRY intentionally collapses states)
var exact_collisions: i64 = 0;         // count of 32-bit hash-prefix collisions resolved via exact compare
var exact_last_idx: i64 = -1;          // state index matched or inserted by exact_probe_or_add
var exact_last_slot: i64 = -1;         // reserved empty slot when exact_probe_or_add(..., -2) misses (CP-124)
var hunt_mode = false;                 // Stage 44A opt-in `--mode=hunt` best-first/beam frontier (fail-closed exit 13)
var qd_hunt_mode = false;              // Stage 51B opt-in `--mode=qd-hunt` QD/Max-PUCT/EFT frontier (fail-closed exit 13)
var hunt_beam_width: i64 = 256;        // beam width per wave in `--mode=hunt`
var is_worker = false;                 // true inside persistent level-BFS worker threads
var por_mode = false;                  // --por: static read/write-set ample-set POR with C3 cycle proviso
var por_saw_old = false;
var por_reduced_states: i64 = 0;
var coverage_mode = false;             // --coverage: per-action attempt/firing/distinct counters
var check_coverage = false;            // --check-coverage: fail with exit 12 if any action has 0 firings
var cur_action_id: i64 = -1;
var cur_action_weight: f64 = 1.0;
var act_attempts: i64[>..] = [];
var act_firings: i64[>..] = [];
var act_distinct: i64[>..] = [];
var output_format: i64 = 0;            // 0 = text, 1 = json, 2 = sarif
var tool_name_buf: u8[>..] = [];
var spec_label_buf: u8[>..] = [];
var final_depth: i64 = 0;
var final_dead_actions: i64 = 0;
// Stage 50A-1: in-process `--mutant-batch` exit capture (avoids `17 ms` Win32 subprocess spawns!).
var batch_capture_exit = false;
var batch_exit_code: i64 = -1;

fn reset_search_state() {
    sts.clear();
    parent.clear();
    sdepth.clear();
    stab.clear();
    stab_n = 0;
    wseen.clear();
    wseen_n = 0;
    wseen_all = true;
    w_ex_tab.clear();
    w_ex_n = 0;
    w_ex_sts.clear();
    w_ex_count = 0;
    cpu_bm_active = false;
    cpu_bm.clear();
    cpu_bm_cap = 0;
    cpu_bm_use_radix = false;
    cpu_bm_strides.clear();
    wout.clear();
    ubuf.clear();
    staged.clear();
    stage_words.clear();
    xlat.clear();
    nstates = 0;
    n_init = 0;
    generated = 0;
    wgen = 0;
    nsucc = 0;
    raw_emitted = 0;
    ord = 0;
    exact_collisions = 0;
    por_reduced_states = 0;
    vio_kind = 0;
    vio_parent = 0;
    vio_ord = 0;
    vio_rule = 0;
    vio_state.clear();
    best_kind = 0;
    best_parent = 0;
    best_ord = 0;
    best_rule = 0;
    best_state.clear();
    sometimes_hit = 0;
    sometimes_post_fault_hit = 0;
    state_post_fault.clear();
    pf_edge_src.clear();
    pf_edge_dst.clear();
    e_src.clear();
    e_dst.clear();
    e_bits.clear();
    e_weight.clear();
    e_act.clear();
    s_fp.clear();
    s_bits.clear();
    s_ap_bits.clear();
    g_off.clear();
    g_dst.clear();
    g_enab.clear();
    g_enab_true.clear();
    rg_off.clear();
    rg_dst.clear();
    verdict_trace_json.clear();
    verdict_status_override.clear();
    verdict_line = 0;
    cur_ver += 1;
    nxt_ver += 1;
    chk_ver += 1;
    eb_cnt = 0;
    eb_slots.clear();
    eb_packed.clear();
    eb_sav.clear();
    exact_last_idx = -1;
    exact_last_slot = -1;
    cur_index = -1;
    cur_action_id = -1;
    final_depth = 0;
    final_dead_actions = 0;
    trace_cand_cap_hits = 0;
    batch_exit_code = -1;
}

// The states found, packed: slot v takes slot_bits[v] bits (32 when none is given), a state is row_words
// words, state i is sts[i*row_words ..]; also the BFS queue. A generated program says how many bits a
// slot needs (a mask: the size of its universe; a value id: idbits), so a state of 48 slots is 72 bytes.
var sts: u32[>..] = [];
var slot_bits: i64[>..] = [];
var row_words: i64 = 0;
var ubuf: u32[>..] = [];         // states unpacked: nv words each, for expand_job and the jobs

fn bits_of(v: i64) -> i64 { return if v < slot_bits.len { slot_bits[v] } else { 32 }; }

var pk_w: u64[>..<] = [];        // the bits of each slot, for pack_push (the one thread that stores states)
var pack_total_bits: i64 = 0;
var pack64_fast = false;
var pack_ver: i64 = 0;
var worker_pack_ver: i64[>..] = [];
var save_sts_path: u8[>..] = [];

// Stage 48A (`CP-167`): Z3-verified packed layout descriptor.
sealed struct PackLayout invariant self.nv >= 0 && self.row_words >= 0 && self.total_bits >= 0 && self.row_words * 32 >= self.total_bits {
    nv:         i64,
    row_words:  i64,
    total_bits: i64,
}

fn pack_layout_current() -> PackLayout {
    return PackLayout {
        nv: if nv >= 0 { nv } else { 0 },
        row_words: if row_words >= 0 { row_words } else { 0 },
        total_bits: if pack_total_bits >= 0 { pack_total_bits } else { 0 },
    };
}

fn pack_init() {
    while slot_bits.len < nv { slot_bits.push(32); }
    pk_w.clear();
    var b: i64 = 0;
    for v in 0..nv {
        let w = slot_bits[v];
        b += w;
        pk_w.push(w as! u64);
    }
    pack_total_bits = b;
    row_words = (b + 31) / 32;
    pack64_fast = (b <= 64 && row_words > 0);
}

// Appends the n packed states in src (row_words words each), unpacked, to out.
fn unpack_rows(src: u32[:], n: i64, out: u32[>..]&) {
    if pack64_fast {
        for i in 0..n {
            let base = i * row_words;
            var acc: u64 = src[base];
            if row_words == 2 { acc |= (src[base + 1] as u64) << 32; }
            for v in 0..nv {
                let w = pk_w[v];
                let y = if w < 32 { acc & (((1 as u64) << w) - 1) } else { acc & 4294967295 };
                out.push(y as! u32);
                acc >>= w;
            }
        }
        return;
    }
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

var exact_cand: u32[>..] = [];

fn pack_fits(s: i64[:]) -> bool {
    for v in 0..nv {
        let w = pk_w[v];
        if w < 32 && ((s[v] as! u64) >> w) != 0 { return false; }
    }
    return true;
}

fn pack_state_to(s: i64[:], out: u32[>..]&) {
    if pack64_fast {
        var acc: u64 = 0;
        var nb: u64 = 0;
        for v in 0..nv {
            acc |= (s[v] as! u64) << nb;
            nb += pk_w[v];
        }
        out.push((acc & 4294967295) as! u32);
        if row_words == 2 { out.push((acc >> 32) as! u32); }
        return;
    }
    var acc: u64 = 0;
    var nb: u64 = 0;
    for v in 0..nv {
        let w = pk_w[v];
        let x = s[v] as! u64;
        acc |= x << nb;
        nb += w;
        if nb >= 32 {
            out.push((acc & 4294967295) as! u32);
            acc >>= 32;
            nb -= 32;
        }
    }
    if nb > 0 { out.push(acc as! u32); }
}

fn pack_push_unchecked(s: i64[:]) {
    pack_state_to(s, sts);
}

// 53B-TLA-CPU1 + 53C-TLA-FIX-TURBO: <=28-bit (<=32 MiB) 1-bit exact CPU seen bitmap + shared mixed-radix planner.
const CPU_BM_MAX_BITS: i64 = 28;
const CPU_BM_MAX_CAP:  i64 = 268435456; // 1 << 28 (32 MiB max)
var cpu_bm_active:    bool       = false;
var cpu_bm:           u64[>..]   = [];
var cpu_bm_cap:       i64        = 0;
var cpu_bm_use_radix: bool       = false;
var slot_radices:     i64[>..]   = [];
var cpu_bm_strides:   i64[>..]   = [];

// Overflow-safe mixed-radix capacity & stride planner (shared by CPU 1-bit bitmap and GPU Tier-A).
// Returns total product `<= max_cap` on success, or `0` if any radix <= 0 or product overflows `max_cap`.
fn mixed_radix_plan(radices: const i64[:], max_cap: i64, strides_out: i64[>..]&) -> i64 {
    strides_out.clear();
    if radices.len == 0 || max_cap <= 0 { return 0; }
    var prod: i64 = 1;
    for r in radices {
        if r <= 0 || prod > max_cap / r { strides_out.clear(); return 0; }
        strides_out.push(prod);
        prod *= r;
    }
    return prod;
}

fn cpu_bm_try_init() {
    cpu_bm_active = false;
    cpu_bm.clear();
    cpu_bm_cap = 0;
    cpu_bm_use_radix = false;
    cpu_bm_strides.clear();
    if nv <= 0 || hook_has_view_or_sym() { return; }
    if slot_radices.len == nv {
        let cap = mixed_radix_plan(slot_radices[..], CPU_BM_MAX_CAP, cpu_bm_strides);
        if cap > 0 {
            cpu_bm_cap = cap;
            cpu_bm_use_radix = true;
            cpu_bm.resize((cap + 63) >> 6, 0);
            cpu_bm_active = true;
            return;
        }
    }
    if pack_total_bits > 0 && pack_total_bits <= CPU_BM_MAX_BITS {
        let cap = (1 as! i64) << (pack_total_bits as! u64);
        cpu_bm_cap = cap;
        cpu_bm_use_radix = false;
        cpu_bm.resize((cap + 63) >> 6, 0);
        cpu_bm_active = true;
    }
}

fn cpu_bm_fits_state(s: i64[:]) -> bool {
    if cpu_bm_use_radix {
        for v in 0..nv {
            if s[v] < 0 || s[v] >= slot_radices[v] { return false; }
        }
        return true;
    }
    return pack_fits(s);
}

fn cpu_bm_key(s: i64[:]) -> u64 {
    if cpu_bm_use_radix {
        var key: i64 = 0;
        for v in 0..nv { key += s[v] * cpu_bm_strides[v]; }
        return key as! u64;
    }
    var key: u64 = 0;
    var sh: u64 = 0;
    for v in 0..nv {
        key |= (s[v] as! u64) << sh;
        sh += pk_w[v];
    }
    return key;
}

fn cpu_bm_disable_and_backfill() {
    if !cpu_bm_active { return; }
    cpu_bm_active = false;
    cpu_bm.clear();
    cpu_bm_cap = 0;
    cpu_bm_use_radix = false;
    cpu_bm_strides.clear();
    if nstates == 0 { return; }
    var old_u: u32[>..] = [];
    unpack_rows(sts[0..nstates * row_words], nstates, old_u);
    var row: i64[>..] = [];
    for v in 0..nv { row.push(0); }
    for i in 0..nstates {
        for v in 0..nv { row[v] = old_u[i * nv + v]; }
        // `cpu_bm_active` is only enabled when `!hook_has_view_or_sym()`, so `state_fp(row) == state_hash(row) | 1`.
        let fp = state_hash(row) | 1;
        if use_exact {
            let _ = exact_probe_or_add(stab, stab_n, fp, row, i);
        } else if wseen_all {
            let _ = fps_add(wseen, wseen_n, fp);
        } else {
            let _ = fps_add(wseen, wseen_n, fp);
            let _ = fps_add(stab, stab_n, fp);
        }
    }
}

// Dynamically widens overflowing slot bit widths in-place (repacking existing states)
// instead of aborting on shape escape.
fn pack_widen_for(s: i64[:]) {
    var nb: i64[>..] = [];
    for v in 0..nv {
        var w = slot_bits[v];
        let x = s[v] as! u64;
        while w < 32 && (x >> (w as! u64)) != 0 {
            w = min(32, w + 4);
        }
        nb.push(w);
    }
    var old_u: u32[>..] = [];
    if nstates > 0 { unpack_rows(sts[0..nstates * row_words], nstates, old_u); }
    for v in 0..nv { slot_bits[v] = nb[v]; }
    pack_init();
    pack_ver += 1;
    sts.clear();
    var row: i64[>..] = [];
    for v in 0..nv { row.push(0); }
    let rebuild_bm = cpu_bm_active && !cpu_bm_use_radix && pack_total_bits > 0 && pack_total_bits <= CPU_BM_MAX_BITS;
    let drop_bm = cpu_bm_active && !cpu_bm_use_radix && !rebuild_bm;
    if rebuild_bm {
        cpu_bm_cap = (1 as! i64) << (pack_total_bits as! u64);
        cpu_bm.clear();
        cpu_bm.resize((cpu_bm_cap + 63) >> 6, 0);
    }
    for i in 0..nstates {
        for v in 0..nv { row[v] = old_u[i * nv + v]; }
        pack_push_unchecked(row);
        if rebuild_bm {
            let k = cpu_bm_key(row);
            cpu_bm[(k >> 6) as! i64] |= (1 as! u64) << (k & 63);
        }
    }
    if drop_bm { cpu_bm_disable_and_backfill(); }
}

// Appends the state s (nv slots, none negative) to sts.
fn pack_push(s: i64[:]) {
    for v in 0..nv {
        let w = pk_w[v];
        let x = s[v] as! u64;
        if w < 32 && (x >> w) != 0 {
            pack_widen_for(s);
            break;
        }
    }
    pack_push_unchecked(s);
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
var raw_emitted: i64 = 0;        // pre-CONSTRAINT successor count for TLC-exact deadlock & states_generated
var ord: i64 = 0;                // successor ordinal within the current state
var wgen: i64 = 0;               // successors generated since the last drain
var wout: u32[>..] = [];         // per new successor: parent, then nv ids
var wseen: u64[>..<] = [];       // fingerprints this expander has seen this level
var wseen_n: i64 = 0;
var wseen_all = true;            // wseen holds every state generated so far (no level ran on workers)
// 53B-TLA-CPU1: Per-worker local exact seen-set (eliminates single-thread drain() funnel under --exact --workers N).
var w_ex_tab: u64[>..<] = [];
var w_ex_n: i64 = 0;
var w_ex_sts: u32[>..] = [];
var w_ex_count: i64 = 0;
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

// ---------------------------------------------------------------- symmetry
// SYMMETRY reduces a state to one fingerprint per orbit: the least hash of the state under every
// permutation of the group. Shared by the interpreter and the generated checkers (tier 1, whose
// state slots are value ids).
var sym_perms: i64[>..] = [];
var sym_ord_mode: i64 = 0; // M12: 0=off, 1=monotonic (-min gap-preserving, tlaplus#854), 2=ordinal (rank compression)
var ord_ints_scratch: i64[>..] = [];

// perm_val_hash of a set or function value v under permutation pi is at sym_memo[v * (perms + 1) + pi + 1]
// (0: not yet). Values are hash-consed, so a state shares most of its sub-values with the states before
// it, and without the memo each state rehashes its whole value tree once per permutation (3x slower
// on an 834k-state model with 4 permutations). Each worker keeps its own copy, like every global.
// shortcut: 8 bytes per value per permutation, so only below SYM_MEMO_MAX permutations; a hash map
// keyed by (value, permutation) would bound it when a model with many permutations is slow.
let SYM_MEMO_MAX = 32;
var sym_memo: u64[>..] = [];
// Stage 47B (`CP-165`): 64K direct-mapped `(v, pi) -> u64` cache for `>= 32` permutations (kills 5-node 120-perm cliff!).
const SYM_DM_SIZE: i64 = 65536;
var sym_dm_key: u64[>..] = [];
var sym_dm_val: u64[>..] = [];

// Order-free structural hash of value `v` under permutation pi (an index of sym_perms), or under the
// identity when pi < 0. The identity must hash with this same function, or a state and its image would
// not get the same least hash.
recursive fn perm_val_hash(v: i64, pi: i64) -> u64 {
    let k = vk(v);
    if k != V_SET && k != V_FUN {
        // Fast-skip `fun_at` on V_SET/V_FUN while preserving full soundness for V_MVAL, V_INT (`Permutations(1..N)`), V_STR!
        if pi >= 0 {
            let pv = fun_at(sym_perms[pi], v);
            if pv >= 0 { return struct_hash(pv); }
        }
        return struct_hash(v);
    }
    let memo = sym_perms.len < SYM_MEMO_MAX;
    let at = v * (sym_perms.len + 1) + pi + 1;
    // Collision-free bit-packed key: `(v + 1) in [1 .. 2^44 - 1]`, `(pi + 2) in [1 .. 2^20 - 1]` using `|`.
    let can_dm = !memo && v >= 0 && v < 17592186044415 && pi >= -1 && pi < 1048574;
    var dm_slot: i64 = 0;
    var dm_key: u64 = 0;
    if memo {
        if at < sym_memo.len && sym_memo[at] != 0 { return sym_memo[at]; }
    } else if can_dm {
        if sym_dm_key.len == 0 {
            sym_dm_key.resize(SYM_DM_SIZE, 0);
            sym_dm_val.resize(SYM_DM_SIZE, 0);
        }
        dm_key = (((v as! u64) + 1) << 20) | ((pi + 2) as! u64);
        dm_slot = (hash_mix(dm_key) & ((SYM_DM_SIZE - 1) as! u64)) as! i64;
        if sym_dm_key[dm_slot] == dm_key { return sym_dm_val[dm_slot]; }
    }
    var h = hash_mix((k as! u64) + 101);
    if k == V_SET {
        var acc: u64 = 0;
        for i in 0..vlen(v) { acc += hash_mix(perm_val_hash(velem(v, i), pi)); }
        h = hash_mix(h ^ acc);
    } else {
        var acc: u64 = 0;
        for i in 0..vlen(v) / 2 {
            acc += hash_mix(perm_val_hash(velem(v, 2 * i), pi) * 31 ^ perm_val_hash(velem(v, 2 * i + 1), pi));
        }
        h = hash_mix(h ^ acc);
    }
    let res = h | 1;
    if memo {
        while sym_memo.len <= at { sym_memo.push(0); }
        sym_memo[at] = res;
    } else if can_dm {
        sym_dm_key[dm_slot] = dm_key;
        sym_dm_val[dm_slot] = res;
    }
    return res;
}

// M12: Recursively collects all `V_INT` values in state value `v` for ordinal rank compression.
recursive fn ordinal_collect_ints(v: i64, out: i64[>..]&) {
    let k = vk(v);
    if k == V_INT { out.push(vint(v)); return; }
    if k == V_SET || k == V_FUN {
        for i in 0..vlen(v) { ordinal_collect_ints(velem(v, i), out); }
    }
}

recursive fn ordinal_val_hash(v: i64, pi: i64, ints: const i64[:]) -> u64 {
    let k = vk(v);
    if k == V_INT {
        if ints.len == 0 { return struct_hash(v); }
        let iv = vint(v);
        if sym_ord_mode == 1 {
            // Gap-preserving `-min` monotonic transposition (tlaplus#854, Hillel #8).
            let delta = (iv as! u64) - (ints[0] as! u64);
            return hash_mix(((V_INT as! u64) + 101) ^ hash_mix(delta + 0x9e3779b97f4a7c15)) | 1;
        }
        var lo: i64 = 0;
        var hi: i64 = ints.len - 1;
        while lo <= hi {
            let mid = lo + ((hi - lo) >> 1);
            if ints[mid] == iv {
                return hash_mix(((V_INT as! u64) + 101) ^ hash_mix((mid as! u64) + 0x517cc1b727220a95)) | 1;
            }
            if ints[mid] < iv { lo = mid + 1; } else { hi = mid - 1; }
        }
        return struct_hash(v);
    }
    if k != V_SET && k != V_FUN {
        if pi >= 0 {
            let pv = fun_at(sym_perms[pi], v);
            if pv >= 0 { return struct_hash(pv); }
        }
        return struct_hash(v);
    }
    var h = hash_mix((k as! u64) + 101);
    if k == V_SET {
        var acc: u64 = 0;
        for i in 0..vlen(v) { acc += hash_mix(ordinal_val_hash(velem(v, i), pi, ints)); }
        h = hash_mix(h ^ acc);
    } else {
        var acc: u64 = 0;
        for i in 0..vlen(v) / 2 {
            acc += hash_mix(ordinal_val_hash(velem(v, 2 * i), pi, ints) * 31 ^ ordinal_val_hash(velem(v, 2 * i + 1), pi, ints));
        }
        h = hash_mix(h ^ acc);
    }
    return h | 1;
}

// `53C-TLA-FIX-TURBO` + Absorbed `53C-TLA-AUTO-SYM`:
// 1-WL color-refinement orbit canonicalizer (`|G| > 24`, breaking the `N >= 5` factorial cliff!)
// + staged prefix pruning (`|G| <= 24`, skipping 90%+ of redundant variable hashes).
var sym_use_1wl: bool = false;
var sym_grp_atoms: i64[>..] = []; // concatenated symmetric atom value IDs across all full-S_k groups
var sym_grp_off: i64[>..] = [];   // start offsets per group (len = ngroups + 1)
var sym_atom_lut: i32[>..] = [];  // value ID -> local index `0..M-1` in `sym_grp_atoms`, or `-1`
var sym_atom_grp: i32[>..] = [];  // local index -> group index
var sym_pref_act: i32[>..] = [];  // scratch active permutation indices for staged prefix pruning
var sym_pref_h: u64[>..] = [];    // scratch per-permutation rolling hash

fn sym_reset_1wl() {
    sym_use_1wl = false;
    sym_grp_atoms.clear();
    sym_grp_off.clear();
    sym_atom_lut.clear();
    sym_atom_grp.clear();
}

// Install full symmetric group product `S_{k1} x S_{k2} x ...` directly into the 1-WL canonicalizer
// (avoids enumerating `N!` permutations for `N >= 5`!).
fn sym_load_1wl_groups(groups_flat: const i64[:], groups_off: const i64[:], clear_perms: bool = true) {
    sym_reset_1wl();
    if clear_perms {
        sym_perms.clear();
        sym_memo.clear();
        sym_dm_key.clear();
        sym_dm_val.clear();
    }
    var max_v: i64 = 0;
    for a in groups_flat { if a > max_v { max_v = a; } }
    sym_atom_lut.resize(max_v + 1, -1);
    sym_grp_off.push(0);
    let ng = groups_off.len - 1;
    for g in 0..ng {
        let lo = groups_off[g];
        let hi = groups_off[g + 1];
        if hi - lo < 2 { continue; }
        let gi = sym_grp_off.len - 1;
        for i in lo..hi {
            let a = groups_flat[i];
            let idx = sym_grp_atoms.len;
            sym_grp_atoms.push(a);
            sym_atom_grp.push(gi as! i32);
            sym_atom_lut[a] = idx as! i32;
        }
        sym_grp_off.push(sym_grp_atoms.len);
    }
    sym_use_1wl = sym_grp_atoms.len >= 2;
}

fn sym_atom_of(v: i64) -> i64 {
    return if v >= 0 && v < sym_atom_lut.len { sym_atom_lut[v] } else { -1 };
}

recursive fn val_mentions_atom(v: i64, atom: i64) -> bool {
    if v == atom { return true; }
    let k = vk(v);
    if k == V_SET || k == V_FUN {
        for i in 0..vlen(v) {
            if val_mentions_atom(velem(v, i), atom) { return true; }
        }
    }
    return false;
}

// Conservative M13 closure check for active 1-WL full S_k product groups:
// true iff value `v` is fixed by every permutation in the active 1-WL groups.
recursive fn val_is_1wl_invariant(v: i64) -> bool {
    if sym_atom_of(v) >= 0 { return false; }
    let k = vk(v);
    if k == V_SET {
        let ng = if sym_grp_off.len > 0 { sym_grp_off.len - 1 } else { 0 };
        for g in 0..ng {
            let lo = sym_grp_off[g];
            let hi = sym_grp_off[g + 1];
            var hit: i64 = 0;
            for j in lo..hi {
                if set_has(v, sym_grp_atoms[j]) { hit += 1; }
            }
            if hit > 0 && hit < hi - lo { return false; }
        }
        for i in 0..vlen(v) {
            let e = velem(v, i);
            let ek = vk(e);
            if (ek == V_SET || ek == V_FUN) && !val_is_1wl_invariant(e) { return false; }
        }
        return true;
    }
    if k == V_FUN {
        for i in 0..vlen(v) {
            if !val_is_1wl_invariant(velem(v, i)) { return false; }
        }
        return true;
    }
    return true;
}

// Zero-alloc exact transposition test: true iff applying swap `(a <-> b)` to `x` equals `y`.
recursive fn val_swap_eq(x: i64, y: i64, a: i64, b: i64) -> bool {
    if x == a { return y == b; }
    if x == b { return y == a; }
    if y == a || y == b { return false; }
    let k = vk(x);
    if k != vk(y) { return false; }
    if k != V_SET && k != V_FUN { return x == y; }
    let n = vlen(x);
    if n != vlen(y) { return false; }
    if k == V_SET {
        for i in 0..n {
            let ex = velem(x, i);
            var matched = false;
            for j in 0..n {
                if val_swap_eq(ex, velem(y, j), a, b) { matched = true; break; }
            }
            if !matched { return false; }
        }
        return true;
    }
    let m = n / 2;
    for i in 0..m {
        let kx = velem(x, 2 * i);
        let vx = velem(x, 2 * i + 1);
        var matched = false;
        for j in 0..m {
            if val_swap_eq(kx, velem(y, 2 * j), a, b) && val_swap_eq(vx, velem(y, 2 * j + 1), a, b) {
                matched = true;
                break;
            }
        }
        if !matched { return false; }
    }
    return true;
}

// True iff transposition `(a <-> b)` is an exact automorphism of `st` (O(1) twin pruning in McKay/nauty).
fn atoms_are_twins(st: i64[:], a: i64, b: i64) -> bool {
    for v in 0..st.len {
        if !val_swap_eq(st[v], st[v], a, b) { return false; }
    }
    return true;
}

// Equivariant structural hash of value `v` under current atom coloring `col[0..M]`.
// Also accumulates order-independent context hashes into `acc[i]` for every atom `i` occurring in `v`!
recursive fn wl_val_sig(v: i64, col: const u64[:], acc: u64[:], ctx: u64, collect: bool) -> u64 {
    let ai = sym_atom_of(v);
    if ai >= 0 {
        let gtag = (sym_atom_grp[ai] as! u64) * 0x517cc1b727220a95;
        if collect { acc[ai] += hash_mix(ctx ^ col[ai] ^ gtag); }
        return hash_mix(0x3c6ef372fe94f82b ^ col[ai] ^ gtag) | 1;
    }
    let k = vk(v);
    if k != V_SET && k != V_FUN { return struct_hash(v); }
    var h = hash_mix((k as! u64) + 101);
    if k == V_SET {
        var s_acc: u64 = 0;
        let sub_ctx = hash_mix(ctx ^ 0x243f6a8885a308d3);
        for i in 0..vlen(v) {
            s_acc += hash_mix(wl_val_sig(velem(v, i), col, acc, sub_ctx, collect));
        }
        h = hash_mix(h ^ s_acc);
    } else {
        var f_acc: u64 = 0;
        let n = vlen(v) / 2;
        for i in 0..n {
            let ek = velem(v, 2 * i);
            let ev = velem(v, 2 * i + 1);
            let kh = wl_val_sig(ek, col, acc, ctx, false);
            let vh2 = wl_val_sig(ev, col, acc, ctx, false);
            let same_tag: u64 = if ek == ev { 0x9e3779b97f4a7c15 } else { 0 };
            f_acc += hash_mix((kh * 31) ^ vh2 ^ same_tag);
        }
        if collect {
            let f_ctx = hash_mix(ctx ^ f_acc);
            for i in 0..n {
                let ek = velem(v, 2 * i);
                let ev = velem(v, 2 * i + 1);
                let kh = wl_val_sig(ek, col, acc, ctx, false);
                let vh2 = wl_val_sig(ev, col, acc, ctx, false);
                let same_tag: u64 = if ek == ev { 0x9e3779b97f4a7c15 } else { 0 };
                let _ = wl_val_sig(ek, col, acc, hash_mix(f_ctx ^ 0x13198a2e03707344 ^ vh2 ^ same_tag), true);
                let _ = wl_val_sig(ev, col, acc, hash_mix(f_ctx ^ 0xa4093822299f31d0 ^ kh ^ same_tag), true);
            }
        }
        h = hash_mix(h ^ f_acc);
    }
    return h | 1;
}

// Reusable per-search scratch buffers for 0-alloc 1-WL + recursive McKay/nauty canonicalization.
var wl_acc:       u64[>..] = [];
var wl_sorted:    u64[>..] = [];
var wl_stack:     u64[>..] = [];
var wl_cands:     i64[>..] = [];
var wl_h2:        u64[>..] = [];
var wl_nc2:       i64[>..] = [];
var wl_leaf_best: u64      = 0;
var wl_has_best:  bool     = false;

// 1-WL color refinement on `st` starting from `col[0..M]`; returns canonical state hash and updates `col` in-place.
fn wl_refine_and_hash(st: i64[:], col: u64[:], nclasses_out: i64&) -> u64 {
    let m = col.len;
    if wl_acc.len < m { wl_acc.resize(m, 0); }
    if wl_sorted.len < m { wl_sorted.resize(m, 0); }
    var prev_classes: i64 = 0;
    for _ in 0..m {
        for i in 0..m { wl_acc[i] = 0; }
        for v in 0..st.len {
            let ctx = hash_mix(((v as! u64) + 1) * 0x9e3779b97f4a7c15);
            let _ = wl_val_sig(st[v], col, wl_acc[0..m], ctx, true);
        }
        for i in 0..m {
            let nc = hash_mix((col[i] * 31) ^ wl_acc[i] ^ ((sym_atom_grp[i] as! u64) * 0x517cc1b727220a95));
            col[i] = nc;
            wl_sorted[i] = nc;
        }
        sort(wl_sorted[0..m]) { a, b => a < b };
        var uniq: i64 = 1;
        for i in 1..m {
            if wl_sorted[i] != wl_sorted[uniq - 1] { wl_sorted[uniq] = wl_sorted[i]; uniq += 1; }
        }
        // Compress to canonical dense ranks so colors depend ONLY on isomorphism class!
        for i in 0..m {
            var lo: i64 = 0;
            var hi = uniq - 1;
            let cv = col[i];
            while lo <= hi {
                let mid = (lo + hi) >> 1;
                if wl_sorted[mid] == cv { col[i] = hash_mix(((mid as! u64) + 1) * 0xbf58476d1ce4e5b9); break; }
                if wl_sorted[mid] < cv { lo = mid + 1; } else { hi = mid - 1; }
            }
        }
        if uniq <= prev_classes || uniq == m { prev_classes = uniq; break; }
        prev_classes = uniq;
    }
    nclasses_out = prev_classes;
    var h: u64 = 17;
    for v in 0..st.len {
        h = hash_mix(h ^ wl_val_sig(st[v], col, wl_acc[0..m], 0, false));
    }
    return hash_mix(h | 1) | 1;
}

// Complete recursive McKay/nauty individualization-refinement until discrete (`ncls == m`):
// selects canonical smallest non-singleton cell (tie-broken by smallest color), skips exact transposition twins,
// and narrows recursion to minimal post-refinement signature `C_min` -> 0 false collisions & 0 false splits!
recursive fn wl_canon_rec(st: i64[:], m: i64, depth: i64, ncls: i64, h: u64) {
    if ncls == m || depth >= m {
        if !wl_has_best || h < wl_leaf_best { wl_leaf_best = h; wl_has_best = true; }
        return;
    }
    let base = depth * m;
    let nxt_base = (depth + 1) * m;
    var best_c: u64 = 0;
    var best_sz: i64 = m + 1;
    for i in 0..m {
        let ci = wl_stack[base + i];
        var cnt: i64 = 0;
        for j in 0..m { if wl_stack[base + j] == ci { cnt += 1; } }
        if cnt >= 2 && (cnt < best_sz || (cnt == best_sz && ci < best_c)) {
            best_sz = cnt;
            best_c = ci;
        }
    }
    if best_sz > m {
        if !wl_has_best || h < wl_leaf_best { wl_leaf_best = h; wl_has_best = true; }
        return;
    }
    var ncand: i64 = 0;
    var min_h2: u64 = 0;
    for i in 0..m {
        if wl_stack[base + i] != best_c { continue; }
        var is_twin = false;
        for t in 0..ncand {
            if atoms_are_twins(st, sym_grp_atoms[wl_cands[base + t]], sym_grp_atoms[i]) {
                is_twin = true;
                break;
            }
        }
        if is_twin { continue; }
        for j in 0..m { wl_stack[nxt_base + j] = wl_stack[base + j]; }
        wl_stack[nxt_base + i] = hash_mix(best_c ^ 0xd1b54a32d192ed03);
        var nc2: i64 = 0;
        let h2 = wl_refine_and_hash(st, wl_stack[nxt_base..nxt_base + m], nc2);
        wl_cands[base + ncand] = i;
        wl_h2[base + ncand] = h2;
        wl_nc2[base + ncand] = nc2;
        if ncand == 0 || h2 < min_h2 { min_h2 = h2; }
        ncand += 1;
    }
    if ncand == 0 {
        if !wl_has_best || h < wl_leaf_best { wl_leaf_best = h; wl_has_best = true; }
        return;
    }
    if ncand == 1 {
        // `wl_stack[nxt_base..]` already holds the single non-twin child's refined coloring!
        wl_canon_rec(st, m, depth + 1, wl_nc2[base], wl_h2[base]);
        return;
    }
    for t in 0..ncand {
        if wl_h2[base + t] != min_h2 { continue; }
        let ci = wl_cands[base + t];
        for j in 0..m { wl_stack[nxt_base + j] = wl_stack[base + j]; }
        wl_stack[nxt_base + ci] = hash_mix(best_c ^ 0xd1b54a32d192ed03);
        var nc2: i64 = 0;
        let h2 = wl_refine_and_hash(st, wl_stack[nxt_base..nxt_base + m], nc2);
        wl_canon_rec(st, m, depth + 1, nc2, h2);
    }
}

fn sym_fp_1wl(st: i64[:]) -> u64 {
    let m = sym_grp_atoms.len;
    let need = (m + 1) * m;
    if wl_stack.len < need { wl_stack.resize(need, 0); }
    if wl_cands.len < need { wl_cands.resize(need, 0); }
    if wl_h2.len < need { wl_h2.resize(need, 0); }
    if wl_nc2.len < need { wl_nc2.resize(need, 0); }
    for i in 0..m { wl_stack[i] = hash_mix(0x517cc1b727220a95 ^ (sym_atom_grp[i] as! u64)); }
    var ncls: i64 = 0;
    let base_h = wl_refine_and_hash(st, wl_stack[0..m], ncls);
    if ncls == m { return base_h; }
    wl_has_best = false;
    wl_leaf_best = 0;
    wl_canon_rec(st, m, 0, ncls, base_h);
    return if wl_has_best { hash_mix(base_h ^ wl_leaf_best) | 1 } else { base_h };
}

// The fingerprint of state st under SYMMETRY / 1-WL / M12 monotonic (-min) or ordinal rank compression, or 0 without one.
fn sym_fp(st: i64[:]) -> u64 {
    if sym_ord_mode == 0 && sym_perms.len == 0 && !sym_use_1wl { return 0; }
    if sym_use_1wl && sym_ord_mode == 0 { return sym_fp_1wl(st); }
    if sym_ord_mode != 0 {
        ord_ints_scratch.clear();
        for v in 0..st.len { ordinal_collect_ints(st[v], ord_ints_scratch); }
        if sym_ord_mode == 1 {
            if ord_ints_scratch.len > 1 {
                var mn = ord_ints_scratch[0];
                for i in 1..ord_ints_scratch.len { if ord_ints_scratch[i] < mn { mn = ord_ints_scratch[i]; } }
                ord_ints_scratch[0] = mn;
                ord_ints_scratch.resize(1);
            }
        } else if ord_ints_scratch.len > 1 {
            sort(ord_ints_scratch[..]) { a, b => a < b };
            var w: i64 = 1;
            for i in 1..ord_ints_scratch.len { if ord_ints_scratch[i] != ord_ints_scratch[w - 1] { ord_ints_scratch[w] = ord_ints_scratch[i]; w += 1; } }
            ord_ints_scratch.resize(w);
        }
        var best: u64 = 0;
        for pi in -1..sym_perms.len {
            var h: u64 = 17;
            for v in 0..st.len { h = hash_mix(h ^ ordinal_val_hash(st[v], pi, ord_ints_scratch[..])); }
            let fp = h | 1;
            if pi < 0 || fp < best { best = fp; }
        }
        return hash_mix(best) | 1;
    }
    // Staged prefix pruning over `sym_perms` (`|G| <= 24` or cyclic `Z_N`):
    // keep only permutations tied for min hash at each variable slot `v = 0..nv-1` (cuts 90%+ redundant hashes!).
    let np = sym_perms.len + 1;
    if sym_pref_act.len < np {
        sym_pref_act.resize(np, 0);
        sym_pref_h.resize(np, 0);
    }
    var nact = np;
    for i in 0..np { sym_pref_act[i] = (i - 1) as! i32; sym_pref_h[i] = 17; }
    for v in 0..st.len {
        let sv = st[v];
        var min_vh: u64 = ~0 as u64;
        for ai in 0..nact {
            let pi = sym_pref_act[ai] as i64;
            let vh2 = perm_val_hash(sv, pi);
            let nh = hash_mix(sym_pref_h[ai] ^ vh2);
            sym_pref_h[ai] = nh;
            if nh < min_vh { min_vh = nh; }
        }
        var w: i64 = 0;
        for ai in 0..nact {
            if sym_pref_h[ai] == min_vh {
                sym_pref_act[w] = sym_pref_act[ai];
                sym_pref_h[w] = min_vh;
                w += 1;
            }
        }
        nact = w;
        if nact == 1 && v + 1 < st.len {
            let pi = sym_pref_act[0] as i64;
            var h = sym_pref_h[0];
            for v2 in v + 1..st.len { h = hash_mix(h ^ perm_val_hash(st[v2], pi)); }
            return hash_mix(h | 1) | 1;
        }
    }
    return hash_mix(sym_pref_h[0] | 1) | 1;
}

// M13: Exact canonical permutation application on hash-consed TLA+ values (`perm_apply_val(p, cv) == cv` iff `p` fixes `cv`!).
recursive fn perm_apply_val(p: i64, v: i64) -> i64 {
    let k = vk(v);
    if k != V_SET && k != V_FUN {
        let pv = fun_at(p, v);
        return if pv >= 0 { pv } else { v };
    }
    let mark = tmp.len;
    if k == V_SET {
        for i in 0..vlen(v) { tmp.push(perm_apply_val(p, velem(v, i))); }
        return mk_set(mark);
    }
    for i in 0..vlen(v) / 2 {
        tmp.push(perm_apply_val(p, velem(v, 2 * i)));
        tmp.push(perm_apply_val(p, velem(v, 2 * i + 1)));
    }
    return mk_fun(mark);
}

fn sym_perm_is_identity(p: i64) -> bool {
    for i in 0..vlen(p) / 2 {
        if velem(p, 2 * i) != velem(p, 2 * i + 1) { return false; }
    }
    return true;
}

// M13: Filters `sym_perms` to the exact Emerson-Sistla stabilizer subgroup `G_prop` fixing every value in `pinned_vals`
// (arbitrary domain size, no 64-element cap!). Clears `sym_perms` if only the identity remains.
fn sym_filter_stabilizer(pinned_vals: const i64[:]) -> i64 {
    if sym_perms.len == 0 {
        if !sym_use_1wl { return 0; }
        // Stabilizer of `pinned_vals` in active 1-WL full S_k product groups: remove any atom referenced by a non-invariant pinned value!
        var ng_flat: i64[>..] = [];
        var ng_off: i64[>..] = [];
        ng_off.push(0);
        let ng = if sym_grp_off.len > 0 { sym_grp_off.len - 1 } else { 0 };
        for g in 0..ng {
            let lo = sym_grp_off[g];
            let hi = sym_grp_off[g + 1];
            for j in lo..hi {
                let a = sym_grp_atoms[j];
                var pin = false;
                for cv in pinned_vals {
                    if !val_is_1wl_invariant(cv) && val_mentions_atom(cv, a) { pin = true; break; }
                }
                if !pin { ng_flat.push(a); }
            }
            ng_off.push(ng_flat.len);
        }
        sym_load_1wl_groups(ng_flat[..], ng_off[..], true);
        return sym_grp_atoms.len;
    }
    var keep: i64[>..] = [];
    var has_nontrivial = false;
    for p in sym_perms {
        var ok = true;
        for cv in pinned_vals {
            if perm_apply_val(p, cv) != cv { ok = false; break; }
        }
        if ok {
            keep.push(p);
            if !sym_perm_is_identity(p) { has_nontrivial = true; }
        }
    }
    sym_perms.clear();
    sym_memo.clear();
    sym_dm_key.clear();
    sym_dm_val.clear();
    sym_reset_1wl();
    if has_nontrivial { sym_perms.append(keep[..]); }
    return sym_perms.len;
}

// M13: Returns true iff every remaining permutation in `G_prop` (`sym_perms` or 1-WL groups) fixes every value in `atoms`.
fn sym_is_closed_for_vals(atoms: const i64[:]) -> bool {
    if sym_perms.len > 0 {
        for p in sym_perms {
            for cv in atoms {
                if perm_apply_val(p, cv) != cv { return false; }
            }
        }
        return true;
    }
    if sym_use_1wl {
        for cv in atoms {
            if !val_is_1wl_invariant(cv) { return false; }
        }
    }
    return true;
}

// Fills sym_perms with the group the permutations in set ps generate, as TLC reduces by it: "" or
// what is wrong. `Permutations(A) \cup Permutations(B)` lists the permutations of A and of B, not
// their products, so without this a state and its image under a product got two fingerprints.
// shortcut: takes ps as groups over pairwise disjoint domains (unions of Permutations) and multiplies
// them; overlapping domains fail, upgrade to a generic closure when a spec needs one.
fn sym_load(ps: i64) -> const u8[:] {
    sym_reset_1wl();
    sym_perms.clear();
    sym_memo.clear();
    sym_dm_key.clear();
    sym_dm_val.clear();
    // group the permutations by their domain: run r holds members[off[r]..off[r + 1]]
    var run_dom: i64[>..] = [];
    var perm_run: i64[>..] = [];
    for i in 0..vlen(ps) {
        let d = rt_domain(velem(ps, i));
        var r: i64 = 0;
        while r < run_dom.len && run_dom[r] != d { r += 1; }
        if r == run_dom.len { run_dom.push(d); }
        perm_run.push(r);
    }
    let nr = run_dom.len;
    for a in 0..nr {
        for b in a + 1..nr {
            for j in 0..vlen(run_dom[a]) {
                if set_has(run_dom[b], velem(run_dom[a], j)) { return "SYMMETRY over overlapping sets is not supported"; }
            }
        }
    }
    var off: i64[>..] = [];
    for r in 0..nr + 1 { off.push(0); }
    for r in perm_run { off[r + 1] += 1; }
    for r in 0..nr { off[r + 1] += off[r]; }
    var fill: i64[>..] = [];
    var members: i64[>..] = [];
    for r in 0..nr { fill.push(off[r]); }
    for i in 0..vlen(ps) { members.push(0); }
    for i in 0..vlen(ps) { members[fill[perm_run[i]]] = velem(ps, i); fill[perm_run[i]] += 1; }
    // every product of one permutation per run (mixed-radix counter idx)
    var idx: i64[>..] = [];
    for r in 0..nr { idx.push(0); }
    while true {
        let mark = tmp.len;
        for r in 0..nr {
            let p = members[off[r] + idx[r]];
            for j in 0..vlen(p) { tmp.push(velem(p, j)); }
        }
        sym_perms.push(mk_fun(mark));
        var r: i64 = 0;
        while r < nr {
            idx[r] += 1;
            if off[r] + idx[r] < off[r + 1] { break; }
            idx[r] = 0;
            r += 1;
        }
        if r == nr { break; }
    }
    // Auto-activate O(V + E log V) 1-WL canonicalizer whenever |G| > 24 and every run is a full S_k group!
    if sym_perms.len > 24 && nr > 0 {
        var all_full_sk = true;
        for r in 0..nr {
            let k = vlen(run_dom[r]);
            if k < 2 || k > 12 { all_full_sk = false; break; }
            var kf: i64 = 1;
            for j in 2..k + 1 { kf *= j; }
            if off[r + 1] - off[r] != kf { all_full_sk = false; break; }
        }
        if all_full_sk {
            var gflat: i64[>..] = [];
            var goff: i64[>..] = [];
            goff.push(0);
            for r in 0..nr {
                let d = run_dom[r];
                for j in 0..vlen(d) { gflat.push(velem(d, j)); }
                goff.push(gflat.len);
            }
            sym_load_1wl_groups(gflat[..], goff[..], false);
        }
    }
    return "";
}

recursive fn state_fp(s: i64[:]) -> u64 {
    let vh_fp = hook_view();
    if vh_fp != 0 { return vh_fp | 1; }
    let sf_fp = hook_sym_fp(s);
    if sf_fp != 0 { return sf_fp | 1; }
    return state_hash(s) | 1;
}

fn fps_has(t: u64[:], fp: u64) -> bool {
    if t.len == 0 { return false; }
    let n = t.len;
    var i = ((((fp >> 32) * (n as! u64)) >> 32)) as! i64;
    loop {
        let e = t[i];
        if e == fp { return true; }
        if e == 0 { return false; }
        i += 1;
        if i == n { i = 0; }
    }
}

// Stage 47B (`CP-165`): Shared 1-pass in-place cycle-following rehash (`1/64` bitset, ~50% lower peak RSS!).
fn u64_table_rehash(t: u64[>..<]&, old_n: i64, n: i64) {
    t.resize(n, 0);
    if old_n == 0 { return; }
    var placed: u64[>..] = [];
    placed.resize((n + 63) >> 6, 0);
    for start in 0..old_n {
        if ((placed[start >> 6] >> ((start & 63) as! u64)) & 1) != 0 { continue; }
        var cur = t[start];
        if cur == 0 { continue; }
        t[start] = 0;
        loop {
            var pos = ((((cur >> 32) * (n as! u64)) >> 32)) as! i64;
            while ((placed[pos >> 6] >> ((pos & 63) as! u64)) & 1) != 0 {
                pos += 1;
                if pos == n { pos = 0; }
            }
            let evicted = t[pos];
            t[pos] = cur;
            placed[pos >> 6] |= (1 as! u64) << ((pos & 63) as! u64);
            if evicted == 0 { break; }
            cur = evicted;
        }
    }
}

fn exact_ensure_cap(t: u64[>..<]&, count: i64&) {
    if (count + 1) * 4 <= t.len * 3 { return; }
    let old_n = t.len;
    let n = if old_n == 0 { 1024 } else { old_n * 3 / 2 };
    u64_table_rehash(t, old_n, n);
}

// Exact 0-collision seen-set table storing `(fp_top32 << 32) | (state_idx + 1)` in `t`,
// comparing packed `row_words` in `sts` on every top-32 hash match.
// `new_idx == -1`: read-only probe; `new_idx == -2`: probe + reserve `exact_last_slot` (CP-124, 1 probe!);
// `new_idx >= 0`: probe + insert immediately.
fn exact_probe_or_add(t: u64[>..<]&, count: i64&, fp: u64, s: i64[:], new_idx: i64) -> bool {
    if new_idx >= 0 || new_idx == -2 { exact_ensure_cap(t, count); }
    exact_last_idx = -1;
    exact_last_slot = -1;
    let n = t.len;
    if n == 0 { return false; }
    let fits = pack_fits(s);
    if fits {
        exact_cand.clear();
        pack_state_to(s, exact_cand);
    }
    let hi = fp >> 32;
    let hi_shifted = hi << 32;
    var i = (((hi * (n as! u64)) >> 32)) as! i64;
    loop {
        let e = t[i];
        if e == 0 {
            exact_last_slot = i;
            if new_idx >= 0 {
                assert(new_idx < 4294967294);
                t[i] = hi_shifted | ((new_idx + 1) as! u64);
                count += 1;
                exact_last_idx = new_idx;
            }
            return false;
        }
        if fits && (e >> 32) == hi {
            let idx = ((e & 4294967295) - 1) as! i64;
            let base = idx * row_words;
            var eq = true;
            for w in 0..row_words {
                if sts[base + w] != exact_cand[w] { eq = false; break; }
            }
            if eq { exact_last_idx = idx; return true; }
            exact_collisions += 1;
        }
        i += 1;
        if i == n { i = 0; }
    }
}

// Stage 44A (`CP-212`): 2-stage AMAC seen-table batch probe for `--exact` (overlaps `stab[slot]` + `sts[idx*rw]` DRAM misses!).
var eb_packed: u32[>..] = [];

fn exact_amac_probe_batch(t: const u64[:], n_b: i64, fps: const u64[:], packed: const u32[:],
                          rw: i64, out_hit: bool[:], out_idx: i64[:], out_slot: i64[:]) {
    let n = t.len;
    if n == 0 || n_b <= 0 {
        for bi in 0..n_b { out_hit[bi] = false; out_idx[bi] = -1; out_slot[bi] = -1; }
        return;
    }
    var lane_st: u8[16] = [0; 16]; // 0 = PROBE_STAB, 1 = COMPARE_STS, 2 = DONE
    var lane_slot: i64[16] = [0; 16];
    var lane_idx: i64[16] = [-1; 16];
    var lane_hi: u64[16] = [0; 16];
    var active = n_b;
    for bi in 0..n_b {
        let hi = fps[bi] >> 32;
        lane_hi[bi] = hi;
        let sl = (((hi * (n as! u64)) >> 32)) as! i64;
        lane_slot[bi] = sl;
        out_hit[bi] = false;
        out_idx[bi] = -1;
        out_slot[bi] = -1;
        prefetch_read(t[sl], 2);
    }
    while active > 0 {
        for bi in 0..n_b {
            let st = lane_st[bi];
            if st == 2 { continue; }
            if st == 0 {
                let sl = lane_slot[bi];
                let e = t[sl];
                if e == 0 {
                    out_slot[bi] = sl;
                    lane_st[bi] = 2;
                    active -= 1;
                } else if (e >> 32) == lane_hi[bi] {
                    let idx = ((e & 4294967295) - 1) as! i64;
                    lane_idx[bi] = idx;
                    lane_st[bi] = 1;
                    prefetch_read(sts[idx * rw], 2);
                } else {
                    var nsl = sl + 1;
                    if nsl == n { nsl = 0; }
                    lane_slot[bi] = nsl;
                    prefetch_read(t[nsl], 2);
                }
            } else {
                let idx = lane_idx[bi];
                let sbase = idx * rw;
                let pbase = bi * rw;
                var eq = true;
                for w in 0..rw {
                    if sts[sbase + w] != packed[pbase + w] { eq = false; break; }
                }
                if eq {
                    out_hit[bi] = true;
                    out_idx[bi] = idx;
                    lane_st[bi] = 2;
                    active -= 1;
                } else {
                    var nsl = lane_slot[bi] + 1;
                    if nsl == n { nsl = 0; }
                    lane_slot[bi] = nsl;
                    lane_st[bi] = 0;
                    prefetch_read(t[nsl], 2);
                }
            }
        }
    }
}

// 53B-TLA-CPU1: Per-worker local exact deduplication (0-collision packed comparison on w_ex_sts).
// Returns true if state `s` was already seen by this worker at the current `pack_ver`; otherwise adds it and returns false.
fn worker_exact_probe_or_add(fp: u64, s: i64[:]) -> bool {
    if !pack_fits(s) || w_ex_count >= 4294967294 { return false; }
    exact_ensure_cap(w_ex_tab, w_ex_n);
    exact_cand.clear();
    pack_state_to(s, exact_cand);
    let n = w_ex_tab.len;
    let hi = fp >> 32;
    let hi_shifted = hi << 32;
    var i = (((hi * (n as! u64)) >> 32)) as! i64;
    loop {
        let e = w_ex_tab[i];
        if e == 0 {
            for w in 0..row_words { w_ex_sts.push(exact_cand[w]); }
            w_ex_tab[i] = hi_shifted | ((w_ex_count + 1) as! u64);
            w_ex_n += 1;
            w_ex_count += 1;
            return false;
        }
        if (e >> 32) == hi {
            let idx = ((e & 4294967295) - 1) as! i64;
            let base = idx * row_words;
            var eq = true;
            for w in 0..row_words {
                if w_ex_sts[base + w] != exact_cand[w] { eq = false; break; }
            }
            if eq { return true; }
        }
        i += 1;
        if i == n { i = 0; }
    }
}

// True if fingerprint fp (never 0) was in the table; otherwise it is added.
fn fps_add(t: u64[>..<]&, count: i64&, fp: u64) -> bool {
    if (count + 1) * 4 > t.len * 3 {
        let old_n = t.len;
        let n = if old_n == 0 { 1024 } else { old_n * 3 / 2 };
        u64_table_rehash(t, old_n, n);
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
recursive fn eval_state_bits() {
    if sometimes_count > 0 { sometimes_hit |= hook_sometimes(); }
    if live_checks > 0 {
        last_sbits = hook_sbits();
        if live_words > 1 {
            last_sbits_ext.resize(live_words, 0);
            last_sbits_ext[0] = last_sbits;
            for w in 1..live_words { let sb = hook_sbits_word(w); last_sbits_ext[w] = sb; }
        }
    }
    if live_ap_words > 0 {
        last_apbits.resize(live_ap_words, 0);
        for w in 0..live_ap_words { let ap = hook_apbits_word(w); last_apbits[w] = ap; }
    }
}

recursive fn failing_invariant() -> i64 {
    if inv_direct {
        for v in 0..nv { chk[v] = nxt[v]; }
        chk_ver += 1;
        let save_init = initmode;
        initmode = false;
        let bad = hook_inv();
        if bad < 0 { eval_state_bits(); }
        initmode = save_init;
        return bad;
    }
    if inv_nxt_direct {
        let save_init = initmode;
        initmode = true;
        let bad = hook_inv();
        if bad < 0 { eval_state_bits(); }
        initmode = save_init;
        return bad;
    }
    sav.clear();
    for v in 0..nv { sav.push(cur[v]); cur[v] = nxt[v]; nxt[v] = -1; }
    cur_ver += 1;
    let save_init = initmode;
    initmode = false;
    let bad = hook_inv();
    if bad < 0 { eval_state_bits(); }
    initmode = save_init;
    for v in 0..nv { nxt[v] = cur[v]; cur[v] = sav[v]; }
    cur_ver += 1;
    return bad;
}

// Batched 16-ahead `prefetch_write` (PREFETCHW) queue in `emit()` (flushed per step for 100% deterministic FIFO order!).
const EMIT_BATCH: i64 = 16;
var eb_cnt:   i64       = 0;
var eb_fp:    u64[16]   = [0; 16];
var eb_ord:   i64[16]   = [0; 16];
var eb_act:   i64[16]   = [0; 16];
var eb_slots: i64[>..]  = [];
var eb_sav:   i64[>..]  = [];

inline fn shard_owner(fp: u64, nw: i64) -> i64 {
    // Lemire fastrange over low 32 bits (independent of `fps_add`'s top 32 bits, 0 division!).
    return (((fp & 0xFFFFFFFF) * (nw as! u64)) >> 32) as! i64;
}

inline fn commit_direct_state() {
    if coverage_mode && cur_action_id >= 0 && cur_action_id < act_distinct.len { act_distinct[cur_action_id] += 1; }
    pack_push(nxt);
    parent.push(if cur_index < 0 { 4294967295 } else { cur_index as! u32 });
    nstates += 1;
}

recursive fn flush_emit_batch() {
    if eb_cnt == 0 { return; }
    let n_b = eb_cnt;
    eb_cnt = 0;
    let save_ord = ord;
    let save_act = cur_action_id;
    if eb_sav.len < nv { eb_sav.resize(nv, 0); }
    for v in 0..nv { eb_sav[v] = nxt[v]; }
    if use_exact && !is_worker {
        // Stage 44A (`CP-212`): Batched AMAC probe overlapping `stab` & `sts` DRAM misses + single-pass direct commit!
        var all_fit = true;
        if eb_packed.len < n_b * row_words { eb_packed.resize(n_b * row_words, 0); }
        for bi in 0..n_b {
            let base = bi * nv;
            for v in 0..nv { nxt[v] = eb_slots[base + v]; }
            if !pack_fits(nxt) { all_fit = false; break; }
            exact_cand.clear();
            pack_state_to(nxt, exact_cand);
            let pbase = bi * row_words;
            for w in 0..row_words { eb_packed[pbase + w] = exact_cand[w]; }
        }
        // Stage 44A + 47B (`CP-165`): Single-probe AMAC returning `amac_slot[bi]` directly (eliminates 2nd `stab` probe!).
        var amac_hit: bool[16] = [false; 16];
        var amac_idx: i64[16] = [-1; 16];
        var amac_slot: i64[16] = [-1; 16];
        var stab_len_snap: i64 = 0;
        if all_fit {
            if (stab_n + n_b) * 4 > stab.len * 3 { exact_ensure_cap(stab, stab_n); }
            stab_len_snap = stab.len;
            exact_amac_probe_batch(stab[..], n_b, eb_fp[..], eb_packed[..], row_words, amac_hit[..], amac_idx[..], amac_slot[..]);
        }
        for bi in 0..n_b {
            if vio_kind != 0 { break; }
            let fp = eb_fp[bi];
            ord = eb_ord[bi];
            cur_action_id = eb_act[bi];
            let base = bi * nv;
            for v in 0..nv { nxt[v] = eb_slots[base + v]; }
            nxt_ver += 1;
            var new_here = false;
            if all_fit && amac_hit[bi] {
                new_here = false;
            } else if all_fit && stab.len == stab_len_snap && amac_slot[bi] >= 0 &&
                      stab[amac_slot[bi]] == 0 && (stab_n + 1) * 4 <= stab.len * 3 {
                // Single-probe fast commit: any earlier intra-batch duplicate or probe-chain collision
                // already populated `stab[amac_slot[bi]]`, forcing fallback to `exact_probe_or_add`!
                exact_last_slot = amac_slot[bi];
                new_here = true;
            } else {
                new_here = !exact_probe_or_add(stab, stab_n, fp, nxt, -2);
            }
            if new_here {
                let d = failing_invariant();
                if d >= 0 { record_violation(1, d, true); break; }
            }
            let dp = hook_prop();
            if dp >= 0 { record_violation(2, dp, true); break; }
            if new_here {
                assert(nstates < 4294967294);
                stab[exact_last_slot] = ((fp >> 32) << 32) | ((nstates + 1) as! u64);
                stab_n += 1;
                exact_last_idx = nstates;
                commit_direct_state();
            }
        }
    } else {
        for bi in 0..n_b {
            if vio_kind != 0 { break; }
            let fp = eb_fp[bi];
            ord = eb_ord[bi];
            cur_action_id = eb_act[bi];
            let base = bi * nv;
            for v in 0..nv { nxt[v] = eb_slots[base + v]; }
            nxt_ver += 1;
            let new_here = !fps_add(wseen, wseen_n, fp);
            if new_here {
                let d = failing_invariant();
                if d >= 0 { record_violation(1, d, true); break; }
            }
            let dp = hook_prop();
            if dp >= 0 { record_violation(2, dp, true); break; }
            if new_here {
                if !is_worker && wseen_all {
                    // 53B-TLA-CPU1: Zero-double-copy single-thread FP direct commit (skips wout + drain!).
                    commit_direct_state();
                } else {
                    wout.push(if cur_index < 0 { 4294967295 } else { cur_index as! u32 });
                    wout.push((fp & 4294967295) as! u32);
                    wout.push((fp >> 32) as! u32);
                    for v in 0..nv { wout.push(nxt[v] as! u32); }
                    if coverage_mode { wout.push((if cur_action_id < 0 { 4294967295 } else { cur_action_id as! u32 })); }
                }
            }
        }
    }
    ord = save_ord;
    cur_action_id = save_act;
    for v in 0..nv { nxt[v] = eb_sav[v]; }
    nxt_ver += 1;
}

// Owner-sharded distributed BFS state (active inside shard_worker when workers > 1 and all slots are raw).
const SHARD_BATCH: i64 = 64;
const SHARD_PAR_ROOT: u32 = 4294967295;
const SHARD_PAR_OVF: u32 = 4294967294;
var sharded_mode = false;
var shard_wid: i64 = 0;
var shard_nw: i64 = 0;
var shard_peers: i64[>..] = [];
var shard_out_cnt: i64[>..] = [];
var shard_out_buf: u32[>..] = [];
var shard_sent: i64 = 0;
var shard_recv: i64 = 0;
var shard_cur_depth: i64 = 0;
var shard_max_depth: i64 = 0;
var sdepth: u32[>..] = [];
var shard_vio_parent: u32 = SHARD_PAR_ROOT;

pure fn shard_pack_par(wid: i64, idx: i64) -> u32 {
    if wid < 0 || wid >= 63 || idx < 0 || idx >= 67108864 { return SHARD_PAR_OVF; }
    return ((wid as! u32) << 26) | (idx as! u32);
}
pure fn shard_par_wid(p: u32) -> i64 { return p >> 26; }
pure fn shard_par_idx(p: u32) -> i64 { return p & 67108863; }

pure fn shard_pack_par_bijective(wid: i64, idx: i64) -> u32
    requires wid >= 0 && wid < 63 && idx >= 0 && idx < 67108864
    ensures shard_par_wid(result) == wid && shard_par_idx(result) == idx
{
    return ((wid as! u32) << 26) | (idx as! u32);
}

struct ShardInit { nw: i64, peers: i64[] }
struct ShardMsg { kind: i64, count: i64, words: u32[] }
struct ShardReport { wid: i64, kind: i64, gen: i64, distinct: i64, max_depth: i64,
                     sent: i64, recv: i64, some_hit: u64, vio_kind: i64, vio_rule: i64,
                     vio_parent: u32, vstate: u32[] }

fn shard_flush_peer(ow: i64) {
    #if TARGET_OS != "wasi" {
        let cnt = shard_out_cnt[ow];
        if cnt == 0 { return; }
        let stride = 4 + nv;
        let base = ow * SHARD_BATCH * stride;
        let _ = mput(shard_peers[ow], ShardMsg {
            kind: 0, count: cnt, words: shard_out_buf[base..base + cnt * stride]
        });
        shard_sent += cnt;
        shard_out_cnt[ow] = 0;
    } else {
        let _ = ow;
    }
}

fn shard_route(ow: i64, fp: u64, d: i64, par: u32) {
    let stride = 4 + nv;
    let c = shard_out_cnt[ow];
    let base = (ow * SHARD_BATCH + c) * stride;
    shard_out_buf[base] = (fp & 4294967295) as! u32;
    shard_out_buf[base + 1] = (fp >> 32) as! u32;
    shard_out_buf[base + 2] = d as! u32;
    shard_out_buf[base + 3] = par;
    for v in 0..nv { shard_out_buf[base + 4 + v] = nxt[v] as! u32; }
    shard_out_cnt[ow] = c + 1;
    if c + 1 >= SHARD_BATCH { shard_flush_peer(ow); }
}

recursive fn emit() {
    if !trust_assigned {
        // Stage 50A-1 (`B5`): collect ALL unassigned variables and emit copy-paste `UNCHANGED <<...>>` + action name!
        var first_un: i64 = -1;
        for v in 0..nv { if nxt[v] < 0 { first_un = v; break; } }
        if first_un >= 0 {
            var umsg: u8[>..] = [];
            umsg.append("successor");
            if !initmode && cur_action_id >= 0 && cur_action_id < hook_nactions() {
                format(umsg, " in action `", hook_action_name(cur_action_id), "`");
            }
            umsg.append(" leaves unassigned: ");
            var n_un: i64 = 0;
            for v in first_un..nv {
                if nxt[v] < 0 {
                    if n_un > 0 { umsg.append(", "); }
                    umsg.append(hook_var_name(v));
                    n_un += 1;
                }
            }
            if n_un == 1 {
                format(umsg, " (fix: UNCHANGED ", hook_var_name(first_un), ")");
            } else {
                umsg.append(" (fix: UNCHANGED <<");
                var k: i64 = 0;
                for v in first_un..nv {
                    if nxt[v] < 0 {
                        if k > 0 { umsg.append(", "); }
                        umsg.append(hook_var_name(v));
                        k += 1;
                    }
                }
                umsg.append(">>)");
            }
            fail(0, umsg);
        }
    }
    nxt_ver += 1;
    if !trace_mode && (sim_mode || vio_kind == 0) {
        raw_emitted += 1;
        wgen += 1;
    }
    if !hook_constraint() { return; }
    if !initmode && !hook_action_constraint() { return; }
    if trace_mode {
        for v in 0..nv { trace_collect.push(nxt[v]); }
        trace_collect_act.push(cur_action_id);
        return;
    }
    if coverage_mode && !initmode && cur_action_id >= 0 && cur_action_id < act_firings.len {
        act_firings[cur_action_id] += 1;
    }
    if sim_mode {
        nsucc += 1;
        for v in 0..nv { sim_succs.push(nxt[v]); }
        return;
    }
    if vio_kind != 0 { return; }
    nsucc += 1;
    ord += 1;
    let rec_graph = live_need_graph();
    // 53B-TLA-CPU1: <=26-bit L3-resident 1-bit CPU bitmap fast path (exact, 0 hashing, 0 wout/drain!).
    if !sharded_mode && cpu_bm_active && !is_worker && !rec_graph && !track_post_fault {
        if !cpu_bm_fits_state(nxt) {
            if cpu_bm_use_radix {
                cpu_bm_disable_and_backfill();
            } else {
                pack_widen_for(nxt);
            }
        }
        if cpu_bm_active {
            let bkey = cpu_bm_key(nxt);
            let wi = (bkey >> 6) as! i64;
            let bit = (1 as! u64) << (bkey & 63);
            let old_w = cpu_bm[wi];
            let seen_bm = (old_w & bit) != 0;
            if por_mode && !initmode && seen_bm { por_saw_old = true; }
            if !seen_bm {
                let d = failing_invariant();
                if d >= 0 { record_violation(1, d, true); return; }
            }
            if !initmode {
                let dp = hook_prop();
                if dp >= 0 { record_violation(2, dp, true); return; }
            }
            if !seen_bm {
                cpu_bm[wi] = old_w | bit;
                commit_direct_state();
            }
            return;
        }
    }
    let fp = state_fp(nxt);
    if sharded_mode {
        let ow = shard_owner(fp, shard_nw);
        let nd = shard_cur_depth + 1;
        let cur_par = shard_pack_par(shard_wid, cur_index);
        var is_new = false;
        if ow == shard_wid {
            let seen = if use_exact { exact_probe_or_add(wseen, wseen_n, fp, nxt, nstates) } else { fps_add(wseen, wseen_n, fp) };
            if !seen {
                let d = failing_invariant();
                if d >= 0 { shard_vio_parent = cur_par; record_violation(1, d, true); return; }
                is_new = true;
            }
        }
        if !initmode {
            let dp = hook_prop();
            if dp >= 0 { shard_vio_parent = cur_par; record_violation(2, dp, true); return; }
        }
        if ow == shard_wid {
            if is_new { pack_push(nxt); sdepth.push(nd as! u32); parent.push(cur_par); nstates += 1; }
        } else {
            shard_route(ow, fp, nd, cur_par);
        }
        return;
    }
    // shortcut: up to 15 sibling successors of the same state may increment `wgen` before a mid-batch violation breaks in `flush_emit_batch()`.
    let can_batch_fp = !use_exact && wseen.len >= 4096;
    let can_batch_ex = use_exact && !is_worker && stab.len >= 4096;
    if !rec_graph && !initmode && !por_mode && !track_post_fault && (can_batch_fp || can_batch_ex) {
        let need_sl = EMIT_BATCH * nv;
        if eb_slots.len < need_sl { eb_slots.resize(need_sl, 0); }
        if can_batch_fp {
            let slot = ((((fp >> 32) * (wseen.len as! u64)) >> 32)) as! i64;
            prefetch_write(wseen[slot], 3);
        } else {
            let slot = ((((fp >> 32) * (stab.len as! u64)) >> 32)) as! i64;
            prefetch_write(stab[slot], 3);
        }
        let bi = eb_cnt;
        eb_fp[bi] = fp;
        eb_ord[bi] = ord;
        eb_act[bi] = cur_action_id;
        let base = bi * nv;
        for v in 0..nv { eb_slots[base + v] = nxt[v]; }
        eb_cnt = bi + 1;
        if eb_cnt >= EMIT_BATCH { flush_emit_batch(); }
        return;
    }
    if rec_graph && use_exact {
        // Exact graph mode (single-threaded): CP-124 single-probe reserve (`-2`) + O(1) commit!
        let seen = exact_probe_or_add(stab, stab_n, fp, nxt, -2);
        var dst_idx = exact_last_idx;
        if !seen {
            let d = failing_invariant();
            if d >= 0 { record_violation(1, d, true); return; }
        }
        if !initmode {
            let d = hook_prop();
            if d >= 0 { record_violation(2, d, true); return; }
        }
        if !seen {
            assert(nstates < 4294967294);
            stab[exact_last_slot] = ((fp >> 32) << 32) | ((nstates + 1) as! u64);
            stab_n += 1;
            exact_last_idx = nstates;
            dst_idx = nstates;
            if coverage_mode && cur_action_id >= 0 && cur_action_id < act_distinct.len { act_distinct[cur_action_id] += 1; }
            s_fp.push(fp);
            if live_checks > 0 {
                if live_words == 1 { s_bits.push(last_sbits); }
                else { for w in 0..live_words { s_bits.push(last_sbits_ext[w]); } }
            }
            for w in 0..live_ap_words { s_ap_bits.push(last_apbits[w]); }
            pack_push(nxt);
            parent.push(if cur_index < 0 { 4294967295 } else { cur_index as! u32 });
            if track_post_fault {
                let pf_rg: u8 = if (cur_index >= 0 && cur_index < state_post_fault.len && state_post_fault[cur_index] != 0) ||
                                   (cur_action_id >= 0 && cur_action_id < action_is_fault.len && action_is_fault[cur_action_id]) { 1 } else { 0 };
                state_post_fault.push(pf_rg);
            }
            nstates += 1;
        }
        if track_post_fault && cur_index >= 0 && dst_idx >= 0 {
            pf_edge_src.push(cur_index as! u32);
            pf_edge_dst.push(dst_idx as! u32);
            if cur_action_id >= 0 && cur_action_id < action_is_fault.len && action_is_fault[cur_action_id] &&
               dst_idx < state_post_fault.len {
                state_post_fault[dst_idx] = 1;
            }
        }
        if cur_index >= 0 {
            e_src.push(cur_index as! u32);
            e_dst.push(dst_idx as! u64);
            e_bits.push(if live_fair > 0 { hook_ebits() } else { 0 });
            if live_need_actions() {
                e_weight.push(cur_action_weight);
                e_act.push(if cur_action_id < 0 { 0 } else { cur_action_id as! i32 });
            }
        }
        return;
    }
    var new_here = false;
    if use_exact {
        if !is_worker {
            new_here = !exact_probe_or_add(stab, stab_n, fp, nxt, -1);
            if track_post_fault && !new_here && cur_index >= 0 && exact_last_idx >= 0 {
                pf_edge_src.push(cur_index as! u32);
                pf_edge_dst.push(exact_last_idx as! u32);
                if cur_action_id >= 0 && cur_action_id < action_is_fault.len && action_is_fault[cur_action_id] &&
                   exact_last_idx < state_post_fault.len {
                    state_post_fault[exact_last_idx] = 1;
                }
            }
        } else {
            // 53B-TLA-CPU1: Per-worker local exact dedup before sending to main's drain().
            new_here = !worker_exact_probe_or_add(fp, nxt);
        }
    } else {
        new_here = !fps_add(wseen, wseen_n, fp);
    }
    if por_mode && !initmode && !new_here {
        por_saw_old = true;
    }
    if new_here {
        let d = failing_invariant();
        if d >= 0 { record_violation(1, d, true); return; }
    }
    if !initmode {
        let d = hook_prop();
        if d >= 0 { record_violation(2, d, true); return; }
    }
    if rec_graph && cur_index >= 0 {
        e_src.push(cur_index as! u32);
        e_dst.push(fp);
        e_bits.push(if live_fair > 0 { hook_ebits() } else { 0 });
        if live_need_actions() {
            e_weight.push(cur_action_weight);
            e_act.push(if cur_action_id < 0 { 0 } else { cur_action_id as! i32 });
        }
    }
    if new_here {
        if !is_worker && !use_exact && !rec_graph && !por_mode && !track_post_fault && wseen_all {
            // 53B-TLA-CPU1: Zero-double-copy single-thread FP direct commit (skips wout + drain!).
            commit_direct_state();
            return;
        }
        wout.push(if cur_index < 0 { 4294967295 } else { cur_index as! u32 });
        wout.push((fp & 4294967295) as! u32);
        wout.push((fp >> 32) as! u32);
        for v in 0..nv { wout.push(nxt[v] as! u32); }
        if coverage_mode { wout.push((if cur_action_id < 0 { 4294967295 } else { cur_action_id as! u32 })); }
        if rec_graph {
            if live_checks > 0 {
                if live_words == 1 {
                    wout.push((last_sbits & 4294967295) as! u32);
                    wout.push((last_sbits >> 32) as! u32);
                } else {
                    for w in 0..live_words {
                        let word = last_sbits_ext[w];
                        wout.push((word & 4294967295) as! u32);
                        wout.push((word >> 32) as! u32);
                    }
                }
            }
            for w in 0..live_ap_words {
                let word = last_apbits[w];
                wout.push((word & 4294967295) as! u32);
                wout.push((word >> 32) as! u32);
            }
        }
    }
}

recursive fn run_action_step(a: i64) {
    cur_action_id = a;
    cur_action_weight = hook_action_weight(a);
    if coverage_mode && a >= 0 && a < act_attempts.len { act_attempts[a] += 1; }
    hook_next_action(a);
    if eb_cnt > 0 { flush_emit_batch(); }
}

recursive fn expand_cur_state() {
    let na = hook_nactions();
    if por_mode && hook_ncomps() > 1 && na > 1 {
        let nc = hook_ncomps();
        for cid in 0..nc {
            if !hook_comp_ample(cid) { continue; }
            let before = nsucc;
            por_saw_old = false;
            for a in 0..na {
                if hook_action_comp(a) == cid {
                    run_action_step(a);
                    if vio_kind != 0 { return; }
                }
            }
            if nsucc > before {
                if !por_saw_old {
                    por_reduced_states += 1;
                    return;   // Ample set satisfies C0 + C1 + C2 + C3!
                }
                // C3 proviso triggered: expand all remaining components (skip earlier disabled ample components).
                for a in 0..na {
                    let ac = hook_action_comp(a);
                    if ac != cid && !(ac < cid && hook_comp_ample(ac)) {
                        run_action_step(a);
                        if vio_kind != 0 { return; }
                    }
                }
                return;
            }
        }
        // All ample-eligible components were disabled: expand only non-ample components (avoid double attempts).
        for a in 0..na {
            if !hook_comp_ample(hook_action_comp(a)) {
                run_action_step(a);
                if vio_kind != 0 { return; }
            }
        }
        return;
    }
    if (coverage_mode || live_probs.len > 0 || live_record_actions) && na > 0 {
        for a in 0..na {
            run_action_step(a);
            if vio_kind != 0 { return; }
        }
        return;
    }
    cur_action_id = -1;
    cur_action_weight = 1.0;
    hook_next();
}

// Expands n states (ids holds them, nv ids each) whose global indices start at first.
recursive fn expand_job(first: i64, n: i64, ids: u32[:]) {
    // the states expanded here were checked when found: a step back to one is old (when wseen
    // has seen every level, as it does while all of them run inline, it holds them already)
    if !cpu_bm_active && !wseen_all && !use_exact {
        for i in 0..n {
            for v in 0..nv { nxt[v] = ids[i * nv + v]; }
            nxt_ver += 1;
            fps_add(wseen, wseen_n, state_fp(nxt));
        }
    } else if is_worker && use_exact {
        for i in 0..n {
            for v in 0..nv { nxt[v] = ids[i * nv + v]; }
            nxt_ver += 1;
            let _ = worker_exact_probe_or_add(state_fp(nxt), nxt);
        }
    }
    for v in 0..nv { nxt[v] = -1; }
    for i in 0..n {
        for v in 0..nv { cur[v] = ids[i * nv + v]; }
        cur_index = first + i;
        cur_ver += 1;
        nsucc = 0;
        raw_emitted = 0;
        ord = 0;
        expand_cur_state();
        if eb_cnt > 0 { flush_emit_batch(); }
        if vio_kind != 0 { return; }
        if check_deadlock && raw_emitted == 0 { record_violation(3, -1, false); return; }
    }
}

// ---- threads (persistent mput/mget sharded workers)
struct PackSpec { bits: u32[] }
struct ValDelta { vstart: i64, vals: u32[] }
struct Job { first: i64, n: i64, has_pack: i64, has_delta: i64, rows: u32[] }   // rows: the n states, packed
struct Batch { wid: i64, first: i64, gen: i64, vbase: i64, vfrom: i64, some_hit: u64, vio_kind: i64, vio_parent: i64, vio_ord: i64, vio_rule: i64,
               vals: u32[], succ: u32[], vstate: u32[] }

var worker_ids: i64[>..] = [];
var worker_vh_sent: i64[>..] = [];
var worker_base: i64 = 0;
var emit_test_path: u8[>..] = [];

// New values since `from`, encoded: kind, payload length, payload words.
fn encode_values(from: i64, out: u32[>..]&) {
    for v in from..vh.len {
        let k = vk(v);
        out.push(k as! u32);
        if k == V_BOOL || k == V_INT {
            let sv = if k == V_INT { vint(v) } else { voff(v) };
            out.push(2);
            out.push((sv & 4294967295) as! u32);
            out.push(((sv >> 32) & 4294967295) as! u32);
        } else if k == V_STR || k == V_MVAL {
            let l = vlen(v);
            let o = voff(v);
            out.push(l as! u32);
            for j in o..o + l { out.push(sbytes[j]); }
        } else {
            let l = vlen(v);
            let o = voff(v);
            out.push(l as! u32);
            for j in o..o + l { out.push(words[j]); }
        }
    }
}

#if TARGET_OS != "wasi" {
thread_fn worker(wid: i64) {
    is_worker = true;
    let base = vh.len;   // the snapshot: ids below it are main's ids too
    var sent = base;
    var m2w = dictionary<u64, i64> {};
    var delta_seeded = false;
    loop {
        let job = mget<Job>();
        if job.n < 0 { break; }
        if job.has_pack != 0 {
            let ps = mget<PackSpec>();
            slot_bits.clear();
            for b in ps.bits { slot_bits.push(b); }
            pack_init();
            w_ex_tab.clear();
            w_ex_n = 0;
            w_ex_sts.clear();
            w_ex_count = 0;
        }
        if job.has_delta != 0 {
            let vd = mget<ValDelta>();
            decode_values(m2w, 0, base, vd.vstart, vd.vals);
            if vd.vals.len > 0 { delta_seeded = true; }
        }
        wout.clear();
        wgen = 0;
        if vio_kind == 0 {
            ubuf.clear();
            unpack_rows(job.rows, job.n, ubuf);
            // Translate any post-spawn main value ids to this worker's local ids.
            if delta_seeded {
                for r in 0..job.n {
                    for s in 0..nv {
                        if s < raw_slot.len && raw_slot[s] { continue; }
                        let idx = r * nv + s;
                        let v = ubuf[idx] as i64;
                        if v >= base { ubuf[idx] = lookup_id(m2w, 0, base, v) as! u32; }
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
        let _ = mput(-1, Batch { wid: wid, first: job.first, gen: wgen, vbase: base, vfrom: vfrom, some_hit: sometimes_hit, vio_kind: vio_kind, vio_parent: vio_parent, vio_ord: vio_ord,
                     vio_rule: vio_rule, vals: copy(vals), succ: copy(wout), vstate: copy(vs) });
        vio_kind = 0;   // reported; this worker carries on with later jobs across all BFS levels
    }
}
}

// ---- main side
struct Staged { here: bool, wid: i64, vbase: i64, off: i64, len: i64 }
var staged: Staged[>..] = [];
var stage_words: u32[>..] = [];
var xlat = dictionary<u64, i64> {};   // (worker << 32 | worker's value id) -> main's id

fn lookup_id(dict: dictionary<u64, i64>&, wid: i64, vbase: i64, x: i64) -> i64 {
    if x < vbase { return x; }
    let g = dict.get(((wid as! u64) << 32) | (x as! u64));
    assert(g);   // every id at or above the snapshot arrived in an earlier or the same batch
    return g;
}

// Interns an encoded value stream (`ValDelta` on workers or `Batch` on main), recording id translations in `dict`.
fn decode_values(dict: dictionary<u64, i64>&, wid: i64, vbase: i64, vfrom: i64, vals: u32[:]) {
    var i: i64 = 0;
    var src_id = vfrom;
    while i < vals.len {
        let k = vals[i] as i64;
        let n = vals[i + 1] as i64;
        i += 2;
        var g: i64 = 0;
        if k == V_BOOL || k == V_INT {
            let lo: i64 = vals[i];
            let x = lo | ((vals[i + 1] as i64) << 32);
            g = intern(k, x, 0);
        } else if k == V_STR || k == V_MVAL {
            let off = sbytes.len;
            for j in 0..n { sbytes.push(vals[i + j] as! u8); }
            g = intern(k, off, n);
        } else {
            let mark = tmp.len;
            for j in 0..n { tmp.push(lookup_id(dict, wid, vbase, vals[i + j])); }
            g = if k == V_SET { mk_set(mark) } else { mk_fun(mark) };
        }
        i += n;
        dict.insert(((wid as! u64) << 32) | (src_id as! u64), g);
        src_id += 1;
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

// Successors (parent, fp_lo, fp_hi, nv ids, [act_id], [sbits words], [apbits words]) into seen set & queue.
// Uses 16-state-ahead `prefetch_write` (PREFETCHW) MLP into `stab` to overlap DRAM misses.
fn drain(succ: u32[:], wid: i64, vbase: i64) {
    let rec_graph = live_need_graph();
    let extra_sb = if rec_graph && live_checks > 0 { 2 * live_words } else { 0 };
    let extra_ap = if rec_graph { 2 * live_ap_words } else { 0 };
    let extra_cov = if coverage_mode { 1 } else { 0 };
    let stride = 3 + nv + extra_cov + extra_sb + extra_ap;
    var i: i64 = 0;
    while i < succ.len {
        let ahead = i + 16 * stride;
        if ahead + 2 < succ.len && stab.len > 0 {
            let pfp = succ[ahead + 1] | ((succ[ahead + 2] as u64) << 32);
            let pslot = (((pfp >> 32) * (stab.len as! u64)) >> 32) as! i64;
            prefetch_write(stab[pslot], 3);
        }
        let par = succ[i];
        let fp_lo = succ[i + 1] as u64;
        let fp_hi = succ[i + 2] as u64;
        i += 3;
        var remapped = false;
        for v in 0..nv {
            let raw = succ[i + v] as i64;
            let g = slot_gid(wid, vbase, v, raw);
            if g != raw { remapped = true; }
            nxt[v] = g;
        }
        i += nv;
        var act_id: i64 = -1;
        if coverage_mode {
            let ra = succ[i] as i64;
            if ra != 4294967295 { act_id = ra; }
            i += 1;
        }
        let sb_off = i;
        i += extra_sb;
        let ap_off = i;
        i += extra_ap;
        let fp = if !remapped { fp_lo | (fp_hi << 32) } else { nxt_ver += 1; state_fp(nxt) };
        if use_exact {
            if exact_probe_or_add(stab, stab_n, fp, nxt, nstates) {
                if track_post_fault && exact_last_idx >= 0 && exact_last_idx < state_post_fault.len {
                    let par_i: i64 = par;
                    if par != 4294967295 {
                        pf_edge_src.push(par);
                        pf_edge_dst.push(exact_last_idx as! u32);
                    }
                    let pf_old: u8 = if (par != 4294967295 && par_i < state_post_fault.len && state_post_fault[par_i] != 0) ||
                                        (act_id >= 0 && act_id < action_is_fault.len && action_is_fault[act_id]) { 1 } else { 0 };
                    if pf_old != 0 { state_post_fault[exact_last_idx] = 1; }
                }
                continue;
            }
        } else if !(wseen_all && !remapped && !por_mode) {
            if fps_add(stab, stab_n, fp) { continue; }
        }
        if coverage_mode && act_id >= 0 && act_id < act_distinct.len { act_distinct[act_id] += 1; }
        if rec_graph {
            s_fp.push(fp);
            if live_checks > 0 {
                for w in 0..live_words {
                    let word = succ[sb_off + 2 * w] | ((succ[sb_off + 2 * w + 1] as u64) << 32);
                    s_bits.push(word);
                }
            }
            for w in 0..live_ap_words {
                let word = succ[ap_off + 2 * w] | ((succ[ap_off + 2 * w + 1] as u64) << 32);
                s_ap_bits.push(word);
            }
        }
        pack_push(nxt);
        parent.push(par);
        if track_post_fault {
            let par_i: i64 = par;
            let pf_new: u8 = if (par != 4294967295 && par_i < state_post_fault.len && state_post_fault[par_i] != 0) ||
                                (act_id >= 0 && act_id < action_is_fault.len && action_is_fault[act_id]) { 1 } else { 0 };
            state_post_fault.push(pf_new);
        }
        nstates += 1;
    }
}

// A slot of a state a worker sent: a value id to translate, or a raw number.
fn slot_gid(wid: i64, vbase: i64, s: i64, x: i64) -> i64 {
    if s < raw_slot.len && raw_slot[s] { return x; }
    return lookup_id(xlat, wid, vbase, x);
}

fn print_vars(row: i64[:]) {
    if hook_alias(row) { return; }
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

fn json_escape_into(out: u8[>..]&, s: const u8[:]) {
    json::format_string(out, s);
}

var verdict_line: i64 = 1;
var verdict_trace_json: u8[>..] = [];
var verdict_status_override: u8[>..] = [];
var max_states_limit: i64 = 0;

var trace_cand_cap_hits: i64 = 0;
var suppress_pass_verdict = false;

// Lossless round-trippable JSON encoding matching `jread_val`:
//   V_BOOL -> true/false, V_INT -> number, V_STR -> "string", V_MVAL -> {"$mval":"..."},
//   V_SET -> {"$set":[...]}, V_FUN (1..n seq) -> [...], V_FUN (string-key record) -> {...},
//   V_FUN (general map) -> {"$fun":[[k,v],...]}.
recursive fn emit_val_json_rt(out: u8[>..]&, val_id: i64) {
    let k = vk(val_id);
    if k == V_BOOL { out.append(if val_id == v_true { "true" } else { "false" }); return; }
    if k == V_INT { format(out, vint(val_id)); return; }
    if k == V_STR {
        json_escape_into(out, vstr(val_id));
        return;
    }
    if k == V_MVAL {
        out.append("{\"$mval\":");
        json_escape_into(out, vstr(val_id));
        out.push('}');
        return;
    }
    if k == V_SET {
        out.append("{\"$set\":[");
        for i in 0..vlen(val_id) {
            if i > 0 { out.push(','); }
            emit_val_json_rt(out, velem(val_id, i));
        }
        out.append("]}");
        return;
    }
    let np = vlen(val_id) / 2;
    if np == 0 { out.append("[]"); return; }
    // Check 1..np integer keys via `fun_at` (independent of intern-ID sort order inside `mk_fun`).
    var is_seq = true;
    for i in 0..np {
        if fun_at(val_id, mk_int(i + 1)) < 0 { is_seq = false; break; }
    }
    if is_seq {
        out.push('[');
        for i in 0..np {
            if i > 0 { out.push(','); }
            emit_val_json_rt(out, fun_at(val_id, mk_int(i + 1)));
        }
        out.push(']');
        return;
    }
    var is_rec = true;
    for i in 0..np {
        if vk(velem(val_id, i * 2)) != V_STR { is_rec = false; break; }
    }
    if is_rec {
        out.push('{');
        for i in 0..np {
            if i > 0 { out.push(','); }
            let dk = velem(val_id, i * 2);
            json_escape_into(out, vstr(dk));
            out.push(':');
            emit_val_json_rt(out, velem(val_id, i * 2 + 1));
        }
        out.push('}');
        return;
    }
    out.append("{\"$fun\":[");
    for i in 0..np {
        if i > 0 { out.push(','); }
        out.push('[');
        emit_val_json_rt(out, velem(val_id, i * 2));
        out.push(',');
        emit_val_json_rt(out, velem(val_id, i * 2 + 1));
        out.push(']');
    }
    out.append("]}");
}

fn append_state_json_obj(out: u8[>..]&, step_no: i64, row: i64[:]) {
    format(out, "{\"state\":", step_no, ",\"vars\":{");
    for v in 0..hook_nvars() {
        if v > 0 { out.push(','); }
        json_escape_into(out, hook_var_name(v));
        out.push(':');
        emit_val_json_rt(out, hook_var_value(v, row));
    }
    out.append("}}");
}

fn emit_verdict_and_exit(pass: bool, rule: const u8[:], msg: const u8[:], code: i64) {
    if batch_capture_exit {
        if batch_exit_code < 0 { batch_exit_code = code; }
        return;
    }
    let v_str = if verdict_status_override.len > 0 { verdict_status_override[..] }
                else if pass { "PASS" } else { "FAIL" };
    let vline = if verdict_line > 0 { verdict_line } else { 1 };
    if output_format == 1 {
        var j: u8[>..] = [];
        let tool = if tool_name_buf.len > 0 { tool_name_buf[..] } else { "tlc" };
        let spec = if spec_label_buf.len > 0 { spec_label_buf[..] } else { "" };
        format(j, "{\"verdict\":\"", v_str, "\",\"tool\":");
        json_escape_into(j, tool);
        j.append(",\"spec\":");
        json_escape_into(j, spec);
        format(j, ",\"exact\":", if use_exact { "true" } else { "false" },
               ",\"por\":", if por_mode { "true" } else { "false" },
               ",\"states_generated\":", generated,
               ",\"states_distinct\":", nstates,
               ",\"depth\":", final_depth,
               ",\"dead_actions\":", final_dead_actions,
               ",\"cand_cap_hits\":", trace_cand_cap_hits,
               ",\"items\":[");
        if !pass && rule.len > 0 {
            j.append("{\"rule\":");
            json_escape_into(j, rule);
            j.append(",\"level\":\"error\",\"file\":");
            json_escape_into(j, spec);
            format(j, ",\"line\":", vline, ",\"col\":1,\"message\":");
            json_escape_into(j, msg);
            j.append("}");
        }
        j.append("]");
        if verdict_trace_json.len > 0 {
            j.append(",\"trace\":[");
            j.append(verdict_trace_json);
            j.append("]");
        }
        j.append("}");
        print(j);
    } else if output_format == 2 {
        var j: u8[>..] = [];
        let tool = if tool_name_buf.len > 0 { tool_name_buf[..] } else { "tlc" };
        let spec = if spec_label_buf.len > 0 { spec_label_buf[..] } else { "spec.tla" };
        j.append("{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":");
        json_escape_into(j, tool);
        j.append(",\"informationUri\":\"https://github.com/mvolkau-red/goose\",\"rules\":[{\"id\":\"tla/invariant/violated\"},{\"id\":\"tla/property/violated\"},{\"id\":\"tla/deadlock\"},{\"id\":\"tla/liveness/violated\"},{\"id\":\"tla/ctl/violated\"},{\"id\":\"tla/ltl/violated\"},{\"id\":\"tla/prob/violated\"},{\"id\":\"tla/prob/inconclusive\"},{\"id\":\"tla/sometimes/unreached\"},{\"id\":\"tla/coverage/dead-action\"},{\"id\":\"tla/trace/violated\"},{\"id\":\"tla/trace/inconclusive\"},{\"id\":\"tla/budget/exceeded\"},{\"id\":\"tla/qd_hunt/exhausted\"},{\"id\":\"tla/qd_hunt/frustration_stopped\"}]}},\"properties\":{\"verdict\":\"");
        format(j, v_str, "\",\"exact\":", if use_exact { "true" } else { "false" },
               ",\"statesGenerated\":", generated, ",\"statesDistinct\":", nstates,
               ",\"depth\":", final_depth, ",\"deadActions\":", final_dead_actions, "},\"results\":[");
        if !pass && rule.len > 0 {
            j.append("{\"ruleId\":");
            json_escape_into(j, rule);
            j.append(",\"level\":\"error\",\"message\":{\"text\":");
            json_escape_into(j, msg);
            j.append("},\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":");
            json_escape_into(j, spec);
            format(j, "},\"region\":{\"startLine\":", vline, ",\"startColumn\":1}}}]}");
        }
        j.append("]}]}");
        print(j);
    }
    if code != 0 { exit(code); }
}

// Emits a pre-collected reverse-order state chain (`chain_rows`: `n_chain * nv` unpacked u32 words,
// index `n_chain - 1` = initial state, `0` = immediate parent of `st`) in text, JSON/SARIF, and `--emit-test`.
fn finish_trace_rows(chain_rows: const u32[:], n_chain: i64, rule_id: const u8[:], what: const u8[:], st: i64[:]) {
    let total = n_chain + (if st.len > 0 { 1 } else { 0 });
    if output_format == 0 {
        print("Error: ", what);
        print("The behavior up to this point is (", total, " states):");
        var i = n_chain - 1;
        while i >= 0 {
            var row: i64[>..] = [];
            for v in 0..nv { row.push(chain_rows[i * nv + v]); }
            print("State ", n_chain - i, ":");
            print_vars(row);
            i -= 1;
        }
        if st.len > 0 {
            print("State ", total, ":");
            print_vars(st);
        }
    } else {
        verdict_trace_json.clear();
        var k = n_chain - 1;
        var step_no: i64 = 1;
        while k >= 0 {
            if step_no > 1 { verdict_trace_json.push(','); }
            var row: i64[>..] = [];
            for v in 0..nv { row.push(chain_rows[k * nv + v]); }
            append_state_json_obj(verdict_trace_json, step_no, row);
            step_no += 1;
            k -= 1;
        }
        if st.len > 0 {
            if step_no > 1 { verdict_trace_json.push(','); }
            append_state_json_obj(verdict_trace_json, step_no, st);
        }
    }
    if emit_test_path.len > 0 {
        var replay: u8[>..] = [];
        format(replay, "// Auto-generated counterexample replay test from TLA+ violation:\n// ", what, "\nimport std;\nimport sim;\n\nfn main() {\n    var s = sim::Sim { .. };\n    sim::init(s);\n    sim::register_check(s, \"tla_counterexample\");\n");
        fn emit_replay_row(tag: const u8[:], label: const u8[:], step_no: i64, row: i64[:]) {
            format(replay, "    // ", tag, " ", step_no, "\n    print(\"replay ", label, " ", step_no, ":");
            for v in 0..hook_nvars() {
                outb.clear();
                fmt(hook_var_value(v, row));
                format(replay, " ", hook_var_name(v), "=");
                for c in outb {
                    if c == '"' || c == '\\' { replay.push('\\'); replay.push(c); } else { replay.push(c); }
                }
            }
            replay.append("\");\n");
        }
        var k = n_chain - 1;
        var step_no: i64 = 1;
        while k >= 0 {
            var row: i64[>..] = [];
            for v in 0..nv { row.push(chain_rows[k * nv + v]); }
            emit_replay_row("State", "state", step_no, row);
            step_no += 1;
            k -= 1;
        }
        if st.len > 0 { emit_replay_row("Violating state", "violating state", step_no, st); }
        replay.append("    sim::check(s, \"tla_counterexample\", false);\n}\n");
        let _ = write_file(emit_test_path, replay);
        if output_format == 0 { print("wrote counterexample replay test: ", emit_test_path); }
    }
    stop_workers();
    if output_format == 0 { print(generated, " states generated, ", nstates, " distinct states found."); }
    emit_verdict_and_exit(false, rule_id, what, 12);
}

// The path from an initial state to `last` (or nothing for -1); st, when
// given, is the successor the violation is about.
fn trace_and_exit(last: i64, rule_id: const u8[:], what: const u8[:], st: i64[:]) {
    var chain_rows: u32[>..] = [];
    var n_chain: i64 = 0;
    var s = last;
    var u: u32[>..] = [];
    while s >= 0 {
        u.clear();
        unpack_into(s, 1, u);
        for v in 0..nv { chain_rows.push(u[v]); }
        n_chain += 1;
        let p = parent[s] as i64;
        s = if p == 4294967295 { -1 } else { p };
    }
    finish_trace_rows(chain_rows[..], n_chain, rule_id, what, st);
}

fn stop_workers() {
    #if TARGET_OS != "wasi" {
        for id in worker_ids {
            let _ = mput(id, Job { first: 0, n: -1, has_pack: 0, has_delta: 0, rows: [] });
        }
        for id in worker_ids { thread_wait(id); }
    }
    worker_ids.clear();
    worker_vh_sent.clear();
    worker_pack_ver.clear();
}

fn emit_inconclusive_and_exit(rule_id: const u8[:], msg: const u8[:], code: i64) {
    verdict_status_override.clear();
    verdict_status_override.append("INCONCLUSIVE");
    emit_verdict_and_exit(false, rule_id, msg, code);
}

fn report_violation() {
    if best_kind == 0 { return; }
    if best_kind == 3 { trace_and_exit(best_parent, "tla/deadlock", "Deadlock reached.", best_state); }
    if best_kind == 1 && best_rule >= INIT_PRED {   // a state predicate a property asks of the initial states
        let msg = str("Property ", hook_rule_name(1, best_rule), " is violated by the initial state.");
        if output_format == 0 {
            print("Error: Property ", hook_rule_name(1, best_rule), " is violated by the initial state:");
            print_vars(best_state);
            print(generated, " states generated, ", nstates, " distinct states found.");
        }
        stop_workers();
        emit_verdict_and_exit(false, "tla/property/violated", msg, 12);
    }
    let what = if best_kind == 1 { "Invariant " } else { "Action property " };
    let rule_id = if best_kind == 1 { "tla/invariant/violated" } else { "tla/property/violated" };
    trace_and_exit(best_parent, rule_id, str(what, hook_rule_name(best_kind, best_rule), " is violated."), best_state);
}

// One BFS level, states [from, to): inline, or dispatched over persistent mput/mget workers.
fn run_level(from: i64, to: i64, max_workers: i64) {
    let n = to - from;
    let workers = if worker_ids.len == 0 || n < max(16, max_workers * 4) { 0 } else { min(max_workers, worker_ids.len) };
    if workers == 0 {
        let chunk: i64 = if por_mode { 1 } else { 4096 };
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
    #if TARGET_OS != "wasi" {
        let chunk = max(8, min(65536, n / (workers * 4) + 1));
        var jobs: i64 = 0;
        var s = from;
        while s < to {
            let c = min(chunk, to - s);
            let w = jobs % workers;
            let has_pack = if pack_ver > worker_pack_ver[w] { 1 } else { 0 };
            let has_delta = if vh.len > worker_vh_sent[w] { 1 } else { 0 };
            let _ = mput(worker_ids[w], Job { first: s, n: c, has_pack: has_pack, has_delta: has_delta, rows: sts[s * row_words..(s + c) * row_words] });
            if has_pack != 0 {
                var pbits: u32[>..] = [];
                for b in slot_bits { pbits.push(b as! u32); }
                let _ = mput(worker_ids[w], PackSpec { bits: copy(pbits) });
                worker_pack_ver[w] = pack_ver;
            }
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
            decode_values(xlat, b.wid, b.vbase, b.vfrom, b.vals);
            generated += b.gen;
            sometimes_hit |= b.some_hit;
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
}

// ---- the search
var t_init: f64 = 0.0;   // when the initial states were done
var t_end: f64 = 0.0;    // when the last level was done

fn shard_ingest(msg: ShardMsg&) {
    let stride = 4 + nv;
    for i in 0..msg.count {
        if i + 16 < msg.count && wseen.len > 0 {
            let pbase = (i + 16) * stride;
            let pfp: u64 = msg.words[pbase] | ((msg.words[pbase + 1] as u64) << 32);
            let pslot = (((pfp >> 32) * (wseen.len as! u64)) >> 32) as! i64;
            prefetch_write(wseen[pslot], 3);
        }
        let base = i * stride;
        let fp: u64 = msg.words[base] | ((msg.words[base + 1] as u64) << 32);
        let d = msg.words[base + 2];
        let par = msg.words[base + 3];
        for v in 0..nv { nxt[v] = msg.words[base + 4 + v]; }
        nxt_ver += 1;
        let seen = if use_exact { exact_probe_or_add(wseen, wseen_n, fp, nxt, nstates) } else { fps_add(wseen, wseen_n, fp) };
        if !seen {
            let bad = failing_invariant();
            if bad >= 0 { shard_vio_parent = par; record_violation(1, bad, true); return; }
            pack_push(nxt);
            sdepth.push(d);
            parent.push(par);
            nstates += 1;
        }
    }
}

#if TARGET_OS != "wasi" {
fn shard_send_report(kind: i64) {
    var vs: u32[>..] = [];
    for x in vio_state { vs.push(x as! u32); }
    let _ = mput(-1, ShardReport {
        wid: shard_wid, kind: kind, gen: wgen, distinct: nstates, max_depth: shard_max_depth,
        sent: shard_sent, recv: shard_recv, some_hit: sometimes_hit, vio_kind: vio_kind, vio_rule: vio_rule,
        vio_parent: shard_vio_parent, vstate: copy(vs)
    });
}

fn shard_reply_parent(idx: i64) {
    var row: u32[>..] = [];
    var par: u32 = SHARD_PAR_OVF;
    if idx >= 0 && idx < nstates && idx < parent.len {
        unpack_into(idx, 1, row);
        par = parent[idx];
    }
    let _ = mput(-1, ShardReport {
        wid: shard_wid, kind: 3, gen: wgen, distinct: nstates, max_depth: shard_max_depth,
        sent: shard_sent, recv: shard_recv, some_hit: sometimes_hit, vio_kind: 0, vio_rule: 0,
        vio_parent: par, vstate: copy(row)
    });
}

fn shard_wait_stop() {
    shard_send_report(2);
    loop {
        let m2 = mget<ShardMsg>();
        if m2.kind == 2 { return; }
        if m2.kind == 3 { shard_reply_parent(m2.count); }
    }
}

thread_fn shard_worker(wid: i64) {
    let si = mget<ShardInit>();
    sharded_mode = true;
    shard_wid = wid;
    shard_nw = si.nw;
    shard_peers.clear();
    for p in si.peers { shard_peers.push(p); }
    let stride = 4 + nv;
    shard_out_cnt.clear();
    shard_out_cnt.resize(shard_nw, 0);
    shard_out_buf.clear();
    shard_out_buf.resize(shard_nw * SHARD_BATCH * stride, 0);
    sts.clear();
    sdepth.clear();
    parent.clear();
    wseen.clear();
    wseen_n = 0;
    nstates = 0;
    wgen = 0;
    shard_sent = 0;
    shard_recv = 0;
    shard_max_depth = 0;
    vio_kind = 0;
    shard_vio_parent = SHARD_PAR_ROOT;

    var qhead: i64 = 0;
    var pending_probe = false;
    var dirty = true;

    // Processes one ShardMsg; returns 2 on stop, 1 on violation, 0 to continue.
    fn handle_shard_msg(msg: const ShardMsg&) -> i64 {
        if msg.kind == 2 { return 2; }
        if msg.kind == 3 { shard_reply_parent(msg.count); return 0; }
        if msg.kind == 1 { pending_probe = true; return 0; }
        shard_recv += msg.count;
        shard_ingest(msg);
        dirty = true;
        if vio_kind != 0 { shard_wait_stop(); return 1; }
        return 0;
    }

    loop {
        // Drain any arrived batches without blocking.
        loop {
            let msg, got = mpoll<ShardMsg>();
            if !got { break; }
            if handle_shard_msg(msg) != 0 { return; }
        }
        // Expand a chunk of local owned states.
        if qhead < nstates {
            let c = min(64, nstates - qhead);
            ubuf.clear();
            unpack_into(qhead, c, ubuf);
            for v in 0..nv { nxt[v] = -1; }
            for i in 0..c {
                for v in 0..nv { cur[v] = ubuf[i * nv + v]; }
                cur_index = qhead + i;
                cur_ver += 1;
                shard_cur_depth = sdepth[cur_index];
                if shard_cur_depth > shard_max_depth { shard_max_depth = shard_cur_depth; }
                nsucc = 0;
                raw_emitted = 0;
                ord = 0;
                hook_next();
                if vio_kind != 0 { break; }
                if check_deadlock && raw_emitted == 0 {
                    vio_kind = 3;
                    vio_rule = -1;
                    shard_vio_parent = if cur_index < parent.len { parent[cur_index] } else { SHARD_PAR_ROOT };
                    vio_state.clear();
                    for v in 0..nv { vio_state.push(cur[v]); }
                    break;
                }
            }
            qhead += c;
            dirty = true;
            if vio_kind != 0 { shard_wait_stop(); return; }
            continue;
        }
        // Local queue empty: flush outgoing batches, re-poll, then report idle/probe & wait.
        for ow in 0..shard_nw { shard_flush_peer(ow); }
        let mpoll_msg, got2 = mpoll<ShardMsg>();
        if got2 {
            if handle_shard_msg(mpoll_msg) != 0 { return; }
            if mpoll_msg.kind == 0 { continue; }
        }
        if pending_probe {
            shard_send_report(1);
            pending_probe = false;
            dirty = false;
        } else if dirty {
            shard_send_report(0);
            dirty = false;
        }
        let wmsg = mget<ShardMsg>();
        if handle_shard_msg(wmsg) != 0 { return; }
    }
}
}

fn check_post_search() {
    for i in 0..sometimes_count {
        if i < 64 && ((sometimes_hit >> (i as! u64)) & 1) == 0 {
            let msg = str("Sometimes property ", hook_rule_name(3, i), " was never reached.");
            if output_format == 0 { print("Error: ", msg); }
            emit_verdict_and_exit(false, "tla/sometimes/unreached", msg, 12);
        }
    }
    if !hook_postcondition() {
        if output_format == 0 { print("Error: Postcondition is violated."); }
        emit_verdict_and_exit(false, "tla/property/violated", "Postcondition is violated.", 12);
    }
    final_dead_actions = 0;
    if coverage_mode {
        let na = hook_nactions();
        if output_format == 0 { print("Action coverage (", na, " action(s)):"); }
        var first_dead: u8[>..] = [];
        for a in 0..na {
            let nm = hook_action_name(a);
            let fir = act_firings[a];
            let dst = act_distinct[a];
            if fir == 0 {
                final_dead_actions += 1;
                if first_dead.len == 0 { first_dead.append(nm); }
                if output_format == 0 { print("  DEAD ACTION: ", nm, " (0 firings, ", act_attempts[a], " attempts)"); }
            } else if output_format == 0 {
                print("  ", nm, ": ", fir, " firings (", dst, " distinct, ", act_attempts[a], " attempts)");
            }
        }
        if check_coverage && final_dead_actions > 0 {
            emit_verdict_and_exit(false, "tla/coverage/dead-action",
                str("DEAD ACTION: ", first_dead, " (0 firings; ", final_dead_actions, " dead action(s) total)"), 12);
        }
    }
}

#if TARGET_OS != "wasi" {
fn search_sharded(workers: i64, init_gen: i64) {
    // Save unpacked initial states & clear large global tables before spawning workers
    // so workers do not inherit 8x copies of main's `sts`, `parent`, `stab`, `wout`.
    var init_u: u32[>..] = [];
    unpack_into(0, nstates, init_u);
    let n_init_local = nstates;
    sts.clear(); parent.clear(); stab.clear(); stab_n = 0; wout.clear(); wseen.clear(); wseen_n = 0;
    var peers: i64[>..] = [];
    for w in 0..workers { peers.push(thread_spawn(shard_worker, w)); }
    for w in 0..workers {
        let _ = mput(peers[w], ShardInit { nw: workers, peers: copy(peers) });
    }
    // Batch initial states per owning shard (`SHARD_BATCH`) instead of N individual 1-state messages.
    let stride = 4 + nv;
    var b_cnt: i64[>..] = [];
    b_cnt.resize(workers, 0);
    var b_buf: u32[>..] = [];
    b_buf.resize(workers * SHARD_BATCH * stride, 0);
    var init_sent: i64 = 0;
    for i in 0..n_init_local {
        for v in 0..nv { nxt[v] = init_u[i * nv + v]; }
        nxt_ver += 1;
        let fp = state_fp(nxt);
        let ow = shard_owner(fp, workers);
        let c = b_cnt[ow];
        let base = (ow * SHARD_BATCH + c) * stride;
        b_buf[base] = (fp & 4294967295) as! u32;
        b_buf[base + 1] = (fp >> 32) as! u32;
        b_buf[base + 2] = 0;
        b_buf[base + 3] = SHARD_PAR_ROOT;
        for v in 0..nv { b_buf[base + 4 + v] = nxt[v] as! u32; }
        b_cnt[ow] = c + 1;
        if c + 1 >= SHARD_BATCH {
            let p0 = ow * SHARD_BATCH * stride;
            let _ = mput(peers[ow], ShardMsg { kind: 0, count: SHARD_BATCH, words: b_buf[p0..p0 + SHARD_BATCH * stride] });
            b_cnt[ow] = 0;
        }
        init_sent += 1;
    }
    for ow in 0..workers {
        if b_cnt[ow] > 0 {
            let p0 = ow * SHARD_BATCH * stride;
            let _ = mput(peers[ow], ShardMsg { kind: 0, count: b_cnt[ow], words: b_buf[p0..p0 + b_cnt[ow] * stride] });
            b_cnt[ow] = 0;
        }
    }
    var w_idle: bool[>..] = [];
    var w_sent: i64[>..] = [];
    var w_recv: i64[>..] = [];
    var w_gen: i64[>..] = [];
    var w_dist: i64[>..] = [];
    var w_depth: i64[>..] = [];
    var snap_sent: i64[>..] = [];
    var snap_recv: i64[>..] = [];
    for w in 0..workers {
        w_idle.push(false); w_sent.push(0); w_recv.push(0);
        w_gen.push(0); w_dist.push(0); w_depth.push(0);
        snap_sent.push(0); snap_recv.push(0);
    }
    var probing = false;
    var probe_acks: i64 = 0;
    loop {
        let rep = mget<ShardReport>();
        if rep.kind == 2 {
            // Stage 42A: Cold-path `kind == 3` RPC trace reconstruction across shards BEFORE stop!
            var chain_rows: u32[>..] = [];
            var n_chain: i64 = 0;
            var cur_p = rep.vio_parent;
            var steps_guard: i64 = 0;
            while cur_p != SHARD_PAR_ROOT && cur_p != SHARD_PAR_OVF && steps_guard < 1000000 {
                let pw = shard_par_wid(cur_p);
                let pi = shard_par_idx(cur_p);
                if pw < 0 || pw >= workers { break; }
                let _ = mput(peers[pw], ShardMsg { kind: 3, count: pi, words: [] });
                var got_reply = false;
                loop {
                    let r3 = mget<ShardReport>();
                    if r3.kind == 3 && r3.wid == pw {
                        if r3.vstate.len == nv {
                            for x in r3.vstate { chain_rows.push(x); }
                            n_chain += 1;
                            cur_p = r3.vio_parent;
                            got_reply = true;
                        }
                        break;
                    }
                }
                if !got_reply { break; }
                steps_guard += 1;
            }
            if cur_p == SHARD_PAR_OVF && output_format == 0 {
                eprint("(trace truncated: sharded parent table exceeded 2^26 states/shard or 63 workers)");
            }
            for p in peers { let _ = mput(p, ShardMsg { kind: 2, count: 0, words: [] }); }
            for p in peers { thread_wait(p); }
            generated = init_gen + rep.gen;
            nstates = rep.distinct;
            for w in 0..workers {
                if w != rep.wid { generated += w_gen[w]; nstates += w_dist[w]; }
            }
            var st: i64[>..] = [];
            for x in rep.vstate { st.push(x); }
            if rep.vio_kind == 3 {
                finish_trace_rows(chain_rows[..], n_chain, "tla/deadlock", "Deadlock reached.", st);
            } else {
                let what = if rep.vio_kind == 1 { "Invariant " } else { "Action property " };
                let rule_id = if rep.vio_kind == 1 { "tla/invariant/violated" } else { "tla/property/violated" };
                let msg = str(what, hook_rule_name(rep.vio_kind, rep.vio_rule), " is violated.");
                finish_trace_rows(chain_rows[..], n_chain, rule_id, msg, st);
            }
        }
        w_sent[rep.wid] = rep.sent;
        w_recv[rep.wid] = rep.recv;
        w_gen[rep.wid] = rep.gen;
        w_dist[rep.wid] = rep.distinct;
        w_depth[rep.wid] = rep.max_depth;
        sometimes_hit |= rep.some_hit;
        if rep.kind == 1 {
            probe_acks += 1;
            if probe_acks == workers {
                var same = true;
                var ts = init_sent;
                var tr: i64 = 0;
                for w in 0..workers {
                    ts += w_sent[w];
                    tr += w_recv[w];
                    if w_sent[w] != snap_sent[w] || w_recv[w] != snap_recv[w] { same = false; }
                }
                if same && ts == tr { break; }
                if ts == tr {
                    for w in 0..workers { snap_sent[w] = w_sent[w]; snap_recv[w] = w_recv[w]; }
                    probe_acks = 0;
                    for p in peers { let _ = mput(p, ShardMsg { kind: 1, count: 0, words: [] }); }
                } else {
                    probing = false;
                    probe_acks = 0;
                }
            }
            continue;
        }
        w_idle[rep.wid] = true;
        if !probing {
            var all_idle = true;
            var ts = init_sent;
            var tr: i64 = 0;
            for w in 0..workers {
                if !w_idle[w] { all_idle = false; }
                ts += w_sent[w];
                tr += w_recv[w];
            }
            if all_idle && ts == tr {
                for w in 0..workers { snap_sent[w] = w_sent[w]; snap_recv[w] = w_recv[w]; }
                probing = true;
                probe_acks = 0;
                for p in peers { let _ = mput(p, ShardMsg { kind: 1, count: 0, words: [] }); }
            }
        }
    }
    for p in peers { let _ = mput(p, ShardMsg { kind: 2, count: 0, words: [] }); }
    for p in peers { thread_wait(p); }
    generated = init_gen;
    nstates = 0;
    var depth: i64 = 0;
    for w in 0..workers {
        generated += w_gen[w];
        nstates += w_dist[w];
        if w_depth[w] > depth { depth = w_depth[w]; }
    }
    final_depth = depth + 1;
    check_post_search();
    t_end = clock();
    if output_format == 0 {
        print("Model checking completed. No error has been found.");
        print(generated + 0, " states generated, ", nstates, " distinct states found, 0 states left on queue.");
        print("The depth of the complete state graph search is ", depth + 1, ".");
        if use_exact { print("Exact state comparison: enabled (sharded 0-collision mode)."); }
    } else if !suppress_pass_verdict {
        emit_verdict_and_exit(true, "", "", 0);
    }
}
}

// Initial states, then breadth first one level at a time (persistent mput/mget workers
// live across all levels); prints TLC's summary lines.
fn search(workers_asked: i64) {
    let rec_graph = live_need_graph();
    use_exact = exact_mode && !hook_has_view_or_sym();
    live_dst_is_idx = rec_graph && use_exact;
    if exact_mode && !use_exact && output_format == 0 {
        eprint("Note: --exact disabled automatically because VIEW/SYMMETRY collapses distinct states.\n");
    }
    if por_mode && rec_graph {
        por_mode = false;
        if output_format == 0 {
            eprint("Note: --por disabled automatically under temporal/CTL/DTMC properties.\n");
        }
    }
    if coverage_mode {
        let na = hook_nactions();
        act_attempts.clear(); act_attempts.resize(na, 0);
        act_firings.clear(); act_firings.resize(na, 0);
        act_distinct.clear(); act_distinct.resize(na, 0);
    }
    let workers = if rec_graph || por_mode || coverage_mode || track_post_fault || TARGET_OS == "wasi" { 0 } else { workers_asked };
    if workers > 0 || use_exact || por_mode { wseen_all = false; }
    pack_init();
    if workers == 0 && !rec_graph && !track_post_fault { cpu_bm_try_init(); }
    var all_raw = raw_slot.len >= nv && nv > 0;
    for s in 0..nv { if all_raw && !raw_slot[s] { all_raw = false; } }
    let use_sharded = workers > 1 && !rec_graph && !por_mode && !coverage_mode && !track_post_fault && !trace_mode && save_sts_path.len == 0 && all_raw;
    // Spawn persistent level-BFS workers BEFORE `hook_init()` populates `sts`/`parent`/`stab`/`wout`
    // so workers do not inherit 8x deep copies of 1M+ initial states (post-spawn values sync via ValDelta).
    worker_ids.clear();
    worker_vh_sent.clear();
    worker_pack_ver.clear();
    xlat.clear();
    #if TARGET_OS != "wasi" {
        if workers > 0 && !use_sharded {
            wseen.clear();
            wseen_n = 0;
            wseen_all = false;
            worker_base = vh.len;
            for w in 0..workers {
                worker_ids.push(thread_spawn(worker, w));
                worker_vh_sent.push(worker_base);
                worker_pack_ver.push(pack_ver);
            }
        }
    }
    initmode = true;
    cur_index = -1;
    cur_action_id = -1;
    hook_init();
    initmode = false;
    generated += wgen;
    offer_violation(vio_kind, vio_parent, vio_ord, vio_rule, vio_state);
    report_violation();
    if batch_capture_exit && batch_exit_code >= 0 { return; }
    drain(wout, 0, 9223372036854775807);
    wout.clear();
    t_init = clock();
    n_init = nstates;
    if output_format == 0 {
        print("Finished computing initial states: ", nstates, " distinct state(s) generated.");
    }
    #if TARGET_OS != "wasi" {
        if use_sharded {
            search_sharded(workers, generated);
            return;
        }
    }
    var depth: i64 = 0;
    var from: i64 = 0;
    var last_prog_t: f64 = 0.0;
    while from < nstates {
        let to = nstates;
        depth += 1;
        run_level(from, to, workers);
        report_violation();
        if batch_capture_exit && batch_exit_code >= 0 { return; }
        if max_states_limit > 0 && nstates >= max_states_limit {
            final_depth = depth;
            stop_workers();
            if output_format == 0 {
                print("State budget exceeded: ", nstates, " >= ", max_states_limit);
            }
            emit_inconclusive_and_exit("tla/budget/exceeded", str("State budget exceeded: ", nstates, " >= ", max_states_limit), 13);
            if batch_capture_exit && batch_exit_code >= 0 { return; }
        }
        from = to;
        if nstates > 1000000 && output_format == 0 {
            let now_t = clock();
            if last_prog_t == 0.0 || now_t - last_prog_t >= 2.0 {
                last_prog_t = now_t;
                print("Progress: ", generated, " states generated, ", nstates, " distinct states found, ",
                      nstates - from, " states left on queue, depth ", depth, ", ", ((now_t - t_init) as! i64), " s");
            }
        }
    }
    final_depth = depth;
    stop_workers();
    if live_defer_check { return; }
    if rec_graph { live_check(); if batch_capture_exit && batch_exit_code >= 0 { return; } }
    finish_search_after_live(depth);
}

fn finish_search_after_live(depth: i64) {
    check_post_search();
    if batch_capture_exit && batch_exit_code >= 0 { return; }
    if save_sts_path.len > 0 && nstates > 0 {
        let _ = save_sts_snapshot(save_sts_path[..]);
    }
    t_end = clock();
    if output_format == 0 {
        print("Model checking completed. No error has been found.");
        print(generated + 0, " states generated, ", nstates, " distinct states found, 0 states left on queue.");
        print("The depth of the complete state graph search is ", depth, ".");
        if use_exact { print("Exact state comparison: enabled (0 hash collisions missed, ", exact_collisions, " prefix collisions resolved)."); }
        if por_mode { print("Partial-order reduction: ", por_reduced_states, " state(s) reduced via ample sets."); }
    } else if !suppress_pass_verdict {
        emit_verdict_and_exit(true, "", "", 0);
    }
}

// ---- Stage 44A: Isolated Opt-In `--mode=hunt` Best-First / Beam Bug-Hunting Frontier ----
// Feeds exact `sts`/`parent` into `report_violation()` -> `trace_and_exit()` (0% false positives!),
// enforces deterministic `(score DESC, fp ASC, order ASC)` tie-breaking, and ALWAYS fails CLOSED
// with exit `13` (`tla/budget/exceeded`) when budget expires or any frontier state was pruned!
struct HuntNode {
    score: i64 = 0,
    fp:    u64 = 0,
    order: i64 = 0,
    idx:   u32 = 0,
    depth: u32 = 0,
}

pure inline fn hunt_better(a: HuntNode, b: HuntNode) -> bool {
    if a.score != b.score { return a.score > b.score; }
    if a.fp != b.fp { return a.fp < b.fp; }
    return a.order < b.order;
}

fn hunt_sort_nodes(arr: HuntNode[:]) {
    let n = arr.len;
    if n <= 1 { return; }
    var start = (n >> 1) - 1;
    while start >= 0 {
        var root = start;
        while root * 2 + 1 < n {
            var ch = root * 2 + 1;
            if ch + 1 < n && hunt_better(arr[ch], arr[ch + 1]) { ch += 1; }
            if hunt_better(arr[root], arr[ch]) {
                let t = arr[root]; arr[root] = arr[ch]; arr[ch] = t;
                root = ch;
            } else { break; }
        }
        start -= 1;
    }
    var end = n - 1;
    while end > 0 {
        let t = arr[end]; arr[end] = arr[0]; arr[0] = t;
        var root: i64 = 0;
        while root * 2 + 1 < end {
            var ch = root * 2 + 1;
            if ch + 1 < end && hunt_better(arr[ch], arr[ch + 1]) { ch += 1; }
            if hunt_better(arr[root], arr[ch]) {
                let t2 = arr[root]; arr[root] = arr[ch]; arr[ch] = t2;
                root = ch;
            } else { break; }
        }
        end -= 1;
    }
}

fn search_hunt() {
    let rec_graph = live_need_graph();
    use_exact = exact_mode && !hook_has_view_or_sym();
    live_dst_is_idx = rec_graph && use_exact;
    if por_mode && rec_graph { por_mode = false; }
    if coverage_mode {
        let na = hook_nactions();
        act_attempts.clear(); act_attempts.resize(na, 0);
        act_firings.clear(); act_firings.resize(na, 0);
        act_distinct.clear(); act_distinct.resize(na, 0);
    }
    wseen_all = false;
    pack_init();
    worker_ids.clear();
    initmode = true;
    cur_index = -1;
    cur_action_id = -1;
    hook_init();
    initmode = false;
    generated += wgen;
    offer_violation(vio_kind, vio_parent, vio_ord, vio_rule, vio_state);
    report_violation();
    if batch_capture_exit && batch_exit_code >= 0 { return; }
    drain(wout, 0, 9223372036854775807);
    wout.clear();
    t_init = clock();
    n_init = nstates;

    let eff_budget = if max_states_limit > 0 { max_states_limit } else { 50000 };
    let beam = if hunt_beam_width > 0 { hunt_beam_width } else { 256 };
    var frontier: HuntNode[>..] = [];
    var order_seq: i64 = 0;
    var prow: u32[>..] = [];
    var crow: u32[>..] = [];
    for s in 0..nstates {
        crow.clear();
        unpack_into(s, 1, crow);
        var fp_v: u64 = 14695981039346656037;
        for v in 0..nv { fp_v = (fp_v ^ crow[v]) * 1099511628211; }
        frontier.push(HuntNode { score: 0, fp: fp_v, order: order_seq, idx: s as! u32, depth: 0 });
        order_seq += 1;
    }

    var max_depth: i64 = 0;
    var beam_pruned = false;
    var next_front: HuntNode[>..] = [];
    var qd_visits: i64[64] = [0; 64];
    var ville_e: f64 = 1.0;
    while frontier.len > 0 {
        hunt_sort_nodes(frontier[..]);
        var k_exp = frontier.len;
        if k_exp > beam {
            k_exp = beam;
            beam_pruned = true;
        }
        next_front.clear();
        var level_novel: i64 = 0;
        for fi in 0..k_exp {
            let nd = frontier[fi];
            let s_idx: i64 = nd.idx;
            let n_depth: i64 = (nd.depth as i64) + 1;
            if n_depth > max_depth { max_depth = n_depth; }
            let before_n = nstates;
            let before_some = sometimes_hit;
            wout.clear();
            wgen = 0;
            ubuf.clear();
            unpack_into(s_idx, 1, ubuf);
            prow.clear();
            for v in 0..nv { prow.push(ubuf[v]); }
            expand_job(s_idx, 1, ubuf[0..nv]);
            generated += wgen;
            offer_violation(vio_kind, vio_parent, vio_ord, vio_rule, vio_state);
            report_violation();
            drain(wout, 0, 9223372036854775807);
            wout.clear();
            let some_bonus: i64 = if sometimes_hit != before_some { 1000 } else { 0 };
            if some_bonus > 0 { level_novel += 1; }
            for ns in before_n..nstates {
                crow.clear();
                unpack_into(ns, 1, crow);
                var diff_slots: i64 = 0;
                var val_sum: i64 = 0;
                var fp_v: u64 = 14695981039346656037;
                for v in 0..nv {
                    let cv: i64 = crow[v];
                    if cv != prow[v] { diff_slots += 1; }
                    val_sum += cv & 0xFFFF;
                    fp_v = (fp_v ^ (cv as! u64)) * 1099511628211;
                }
                var sc = some_bonus + n_depth * 16 + diff_slots * 8 + val_sum;
                if qd_hunt_mode {
                    let cell = ((fp_v ^ ((diff_slots as! u64) << 3)) & 63) as! i64;
                    let vis = qd_visits[cell];
                    qd_visits[cell] = vis + 1;
                    if vis == 0 { level_novel += 1; }
                    // Max-Child PUCT + QD archive novelty bonus (favors unvisited behavioral cells!)
                    let novelty: i64 = if vis == 0 { 256 } else { 64 / (1 + vis) };
                    sc += novelty;
                }
                next_front.push(HuntNode {
                    score: sc, fp: fp_v, order: order_seq,
                    idx: ns as! u32, depth: n_depth as! u32,
                });
                order_seq += 1;
            }
            if nstates >= eff_budget {
                final_depth = max_depth;
                let msg = str(if qd_hunt_mode { "QD-Hunt" } else { "Hunt mode" }, " budget exceeded (INCONCLUSIVE): ", nstates, " >= ", eff_budget);
                if output_format == 0 { print(msg); }
                emit_inconclusive_and_exit(if qd_hunt_mode { "tla/qd_hunt/exhausted" } else { "tla/budget/exceeded" }, msg, 13);
                return;
            }
        }
        if qd_hunt_mode {
            if level_novel > 0 {
                ville_e = max(1.0, ville_e * 0.5);
            } else {
                ville_e *= 1.25;
                if ville_e >= 20.0 {
                    final_depth = max_depth;
                    let msg = str("QD-Hunt Ville frustration stopped (INCONCLUSIVE): e=", ville_e, ", explored=", nstates, " states");
                    if output_format == 0 { print(msg); }
                    emit_inconclusive_and_exit("tla/qd_hunt/frustration_stopped", msg, 13);
                    return;
                }
            }
        }
        frontier.clear();
        for x in next_front { frontier.push(x); }
    }
    final_depth = max_depth;
    if qd_hunt_mode {
        // Strictly fail-closed (`exit 13`): bounded QD-Hunt NEVER claims an exhaustive safety proof!
        let msg = str("QD-Hunt exhausted frontier without finding a bug (INCONCLUSIVE): explored=", nstates, " states");
        if output_format == 0 { print(msg); }
        emit_inconclusive_and_exit("tla/qd_hunt/exhausted", msg, 13);
        return;
    }
    if beam_pruned {
        let msg = str("Hunt mode beam pruned (INCONCLUSIVE): beam=", beam, ", explored=", nstates, " states");
        if output_format == 0 { print(msg); }
        emit_inconclusive_and_exit("tla/budget/exceeded", msg, 13);
        return;
    }
    if rec_graph && !live_defer_check { live_check(); if batch_capture_exit && batch_exit_code >= 0 { return; } }
    check_post_search();
    if batch_capture_exit && batch_exit_code >= 0 { return; }
    t_end = clock();
    if output_format == 0 {
        print("Model checking completed (hunt exhausted full graph). No error has been found.");
        print(generated + 0, " states generated, ", nstates, " distinct states found, 0 states left on queue.");
    } else if !suppress_pass_verdict {
        emit_verdict_and_exit(true, "", "", 0);
    }
}

// ---------------------------------------------------------------- Production JSONL Trace Validator v2
// Works identically in both interpreted `tlc` and compiled Tier-2 `tla2goose` checkers!
// Supports partial state observations, `"_action"` labels, multi-step stuttering/hidden transitions,
// and field-level diff against the closest enabled `Next` transition.
recursive fn jread_val(r: json::Reader&, scratch: u8[>..]&) -> i64 {
    let c = json::peek(r);
    if c == '"' {
        scratch.clear();
        return mk_str(json::read_string(r, scratch));
    }
    if c == 't' || c == 'f' { return mk_bool(json::read_bool(r)); }
    if c == '-' || (c >= '0' && c <= '9') { return mk_int(json::read_int(r)); }
    if c == '[' {
        let mark = tmp.len;
        var idx: i64 = 1;
        json::each_element(r) {
            let v = jread_val(r, scratch);
            tmp.push(mk_int(idx));
            tmp.push(v);
            idx += 1;
        };
        return mk_fun(mark);
    }
    if c == '{' {
        let mark = tmp.len;
        var special: i64 = -1;
        var count: i64 = 0;
        json::each_member(r) { key =>
            if count == 0 && key == "$mval" {
                scratch.clear();
                special = mk_mval(json::read_string(r, scratch));
            } else if count == 0 && key == "$set" {
                let smark = tmp.len;
                json::each_element(r) { tmp.push(jread_val(r, scratch)); };
                special = mk_set(smark);
            } else if count == 0 && (key == "$fun" || key == "$fn") {
                let fmark = tmp.len;
                json::each_element(r) {
                    var ki: i64 = -1;
                    var vi: i64 = -1;
                    var pi: i64 = 0;
                    json::each_element(r) {
                        let ev = jread_val(r, scratch);
                        if pi == 0 { ki = ev; } else if pi == 1 { vi = ev; }
                        pi += 1;
                    };
                    if pi != 2 || ki < 0 || vi < 0 { json::fail(r, "$fun entry must be [key, val]"); }
                    tmp.push(ki);
                    tmp.push(vi);
                };
                special = mk_fun(fmark);
            } else {
                let kk = mk_str(key);
                let v = jread_val(r, scratch);
                tmp.push(kk);
                tmp.push(v);
            }
            count += 1;
        };
        if special >= 0 {
            if count != 1 { json::fail(r, "extra field in $mval/$set"); }
            return special;
        }
        return mk_fun(mark);
    }
    json::fail(r, "unexpected token");
    return v_false;
}

fn trace_state_matches(st: i64[:], obs: i64[:]) -> bool {
    let nuv = hook_user_nvars();
    for v in 0..nuv {
        if obs[v] >= 0 && hook_var_value(v, st) != obs[v] { return false; }
    }
    return true;
}

fn trace_push_unique(cands: i64[>..]&, hashes: u64[>..]&, st: i64[:]) {
    let n = hashes.len;
    if n >= 4096 { trace_cand_cap_hits += 1; return; }
    let h = state_hash(st);
    for i in 0..n {
        if hashes[i] != h { continue; }
        var eq = true;
        for s in 0..nv { if cands[i * nv + s] != st[s] { eq = false; break; } }
        if eq { return; }
    }
    hashes.push(h);
    for s in 0..nv { cands.push(st[s]); }
}

fn trace_fail(msg: const u8[:]) {
    if output_format == 0 { print(msg); }
    emit_verdict_and_exit(false, "tla/trace/violated", msg, 1);
}

fn validate_trace_v2(trace_path: const u8[:]) {
    var content: u8[>..] = [];
    if !read_file(trace_path, content) {
        trace_fail(str("trace error: cannot read ", trace_path));
    }
    trace_mode = true;
    let nuv = hook_user_nvars();
    let na = hook_nactions();
    var act_hits: i64[>..] = [];
    act_hits.resize(if na > 0 { na } else { 1 }, 0);
    var obs: i64[>..] = [];
    obs.resize(nuv, -1);
    var cands: i64[>..] = [];
    var cands_h: u64[>..] = [];
    var next_cands: i64[>..] = [];
    var next_cands_h: u64[>..] = [];
    var row: i64[>..] = [];
    row.resize(nv, 0);
    var scratch: u8[>..] = [];
    var step: i64 = 0;
    var pos0: i64 = 0;

    while pos0 < content.len {
        let rel = find_byte(content[pos0..], '\n');
        let eol = if rel < 0 { content.len } else { pos0 + rel };
        let line = content[pos0..eol];
        pos0 = if eol < content.len { eol + 1 } else { eol };
        var r = json::reader(line);
        if json::peek(r) == 0 { continue; }
        let rec = jread_val(r, scratch);
        if !json::finish(r) { trace_fail(str("trace error at step ", step, ": ", json::message(r))); }
        if vk(rec) != V_FUN { trace_fail(str("trace error at step ", step, ": each line must be a JSON object")); }

        var act_filter: i64 = -1;
        var act_filter_name: u8[>..] = [];
        let av = fun_at(rec, mk_str("_action"));
        if av >= 0 {
            if vk(av) != V_STR { trace_fail(str("trace error at step ", step, ": _action must be a string")); }
            act_filter_name.append(vstr(av));
            for a in 0..na {
                if hook_action_name(a) == act_filter_name { act_filter = a; break; }
            }
            if act_filter < 0 {
                var avail: u8[>..] = [];
                for a in 0..na { if a > 0 { avail.append(", "); } avail.append(hook_action_name(a)); }
                trace_fail(str("trace error at step ", step, ": unknown _action '", act_filter_name, "' (available: ", avail, ")"));
            }
        }
        for v in 0..nuv {
            obs[v] = fun_at(rec, mk_str(hook_var_name(v)));
        }

        next_cands.clear();
        next_cands_h.clear();
        cur_index = if step == 0 { -1 } else { step };
        if step == 0 {
            trace_collect.clear();
            trace_collect_act.clear();
            for s in 0..nv { cur[s] = -1; nxt[s] = -1; }
            initmode = true;
            cur_action_id = -1;
            hook_init();
            initmode = false;
            let nc = trace_collect.len / nv;
            for i in 0..nc {
                for s in 0..nv { row[s] = trace_collect[i * nv + s]; }
                if !trace_state_matches(row, obs) { continue; }
                for s in 0..nv { nxt[s] = row[s]; }
                nxt_ver += 1;
                let bad_inv = failing_invariant();
                if bad_inv >= 0 {
                    trace_fail(str("trace violation at step 0: invariant ", hook_rule_name(1, bad_inv), " failed"));
                }
                trace_push_unique(next_cands, next_cands_h, row);
            }
            if next_cands.len == 0 {
                trace_fail("trace violation at step 0: initial observation does not match any Init state");
            }
        } else {
            let nprev = cands_h.len;
            // 0-step stutter when no explicit _action was specified
            if act_filter < 0 {
                for pi in 0..nprev {
                    for s in 0..nv { row[s] = cands[pi * nv + s]; }
                    if trace_state_matches(row, obs) { trace_push_unique(next_cands, next_cands_h, row); }
                }
            }
            // 1..trace_max_stutter steps through Next (narrowed by _action on final step if given)
            var frontier: i64[>..] = [];
            frontier.append(cands);
            let max_d = if act_filter >= 0 { 1 } else { max(1, trace_max_stutter) };
            for d in 0..max_d {
                var next_front: i64[>..] = [];
                var next_front_h: u64[>..] = [];
                let nf = frontier.len / nv;
                for fi in 0..nf {
                    for s in 0..nv { cur[s] = frontier[fi * nv + s]; nxt[s] = -1; }
                    cur_ver += 1;
                    trace_collect.clear();
                    trace_collect_act.clear();
                    initmode = false;
                    if act_filter >= 0 {
                        cur_action_id = act_filter;
                        hook_next_action(act_filter);
                    } else if na > 0 {
                        for a in 0..na { cur_action_id = a; hook_next_action(a); }
                    } else {
                        cur_action_id = -1;
                        hook_next();
                    }
                    let ns = trace_collect.len / nv;
                    for si in 0..ns {
                        for s in 0..nv { row[s] = trace_collect[si * nv + s]; nxt[s] = row[s]; }
                        nxt_ver += 1;
                        if trace_state_matches(row, obs) {
                            let bad_inv = failing_invariant();
                            if bad_inv >= 0 {
                                trace_fail(str("trace violation at step ", step, ": invariant ", hook_rule_name(1, bad_inv), " failed"));
                            }
                            if trace_collect_act.len > si {
                                let aid = trace_collect_act[si];
                                if aid >= 0 && aid < act_hits.len { act_hits[aid] += 1; }
                            }
                            trace_push_unique(next_cands, next_cands_h, row);
                        } else if d + 1 < max_d && failing_invariant() < 0 {
                            trace_push_unique(next_front, next_front_h, row);
                        }
                    }
                }
                if next_cands.len > 0 { break; }
                frontier.clear();
                frontier.append(next_front);
                if frontier.len == 0 { break; }
            }
            if next_cands.len == 0 {
                // Compute closest enabled Next transition across candidate frontier for actionable field-level diff!
                var best_score: i64 = -1;
                var best_act: i64 = -1;
                var best_row: i64[>..] = [];
                var any_enabled = false;
                let max_inspect = min(nprev, 64);
                for ci in 0..max_inspect {
                    for s in 0..nv { cur[s] = cands[ci * nv + s]; nxt[s] = -1; }
                    cur_ver += 1;
                    trace_collect.clear();
                    trace_collect_act.clear();
                    initmode = false;
                    if act_filter >= 0 {
                        cur_action_id = act_filter;
                        hook_next_action(act_filter);
                    } else if na > 0 {
                        for a in 0..na { cur_action_id = a; hook_next_action(a); }
                    } else {
                        cur_action_id = -1;
                        hook_next();
                    }
                    let ns = trace_collect.len / nv;
                    for si in 0..ns {
                        any_enabled = true;
                        for s in 0..nv { row[s] = trace_collect[si * nv + s]; }
                        var sc: i64 = 0;
                        for v in 0..nuv { if obs[v] >= 0 && hook_var_value(v, row) == obs[v] { sc += 1; } }
                        if sc > best_score {
                            best_score = sc;
                            if si < trace_collect_act.len { best_act = trace_collect_act[si]; }
                            best_row.clear();
                            best_row.append(row);
                        }
                    }
                }
                var diag: u8[>..] = [];
                format(diag, "trace violation at step ", step);
                if act_filter >= 0 { format(diag, " (action ", act_filter_name, ")"); }
                diag.append(": transition not allowed by Next");
                if !any_enabled {
                    if act_filter >= 0 {
                        format(diag, "; action ", act_filter_name, " was not enabled (guard false)");
                    } else {
                        diag.append("; no Next transition enabled (deadlock)");
                    }
                } else {
                    diag.append("\n  closest enabled transition");
                    if best_act >= 0 && best_act < na { format(diag, " (", hook_action_name(best_act), ")"); }
                    diag.append(":");
                    for v in 0..nuv {
                        if obs[v] < 0 { continue; }
                        let exp_v = hook_var_value(v, best_row);
                        if exp_v != obs[v] {
                            outb.clear(); fmt(exp_v);
                            var es: u8[>..] = []; es.append(outb);
                            outb.clear(); fmt(obs[v]);
                            format(diag, "\n    ", hook_var_name(v), ": expected ", es, ", observed ", outb);
                        }
                    }
                }
                trace_fail(diag);
            }
        }
        cands.clear();
        cands.append(next_cands);
        cands_h.clear();
        cands_h.append(next_cands_h);
        step += 1;
    }
    trace_mode = false;
    if step == 0 { trace_fail(str("trace error: empty trace file ", trace_path)); }
    // Stage 50A-1 (`B3`): fail CLOSED when candidate-set cap (4096) truncated state tracking!
    if trace_cand_cap_hits > 0 {
        let imsg = str("trace INCONCLUSIVE: candidate set truncated ", trace_cand_cap_hits,
                       " time(s) at 4096-state cap in ", trace_path);
        if output_format == 0 { print(imsg); }
        emit_inconclusive_and_exit("tla/trace/inconclusive", imsg, 3);
    }
    generated = step;
    nstates = cands_h.len;
    final_depth = step;
    if output_format == 0 {
        print("trace ok: ", step, " states validated (", nstates, " consistent end state(s))");
        if trace_coverage_mode && na > 0 {
            var fired: i64 = 0;
            var cov_s: u8[>..] = [];
            for a in 0..na {
                if act_hits[a] > 0 { fired += 1; }
                if a > 0 { cov_s.append(", "); }
                format(cov_s, hook_action_name(a), "=", act_hits[a]);
            }
            print("trace_coverage: ", fired, "/", na, " actions fired (", cov_s, ")");
        }
    } else if !suppress_pass_verdict {
        emit_verdict_and_exit(true, "", "", 0);
    }
}

fn sim_trace_exit(hist: i64[:], nlen: i64, rule_id: const u8[:], what: const u8[:], extra: i64[:]) {
    let total = nlen + (if extra.len > 0 { 1 } else { 0 });
    final_depth = total;
    var row: i64[>..] = [];
    row.resize(nv, 0);
    if output_format == 0 {
        if batch_capture_exit {
            if batch_exit_code < 0 { batch_exit_code = 12; }
            return;
        }
        print("Error: ", what);
        print("The behavior up to this point is (", total, " states):");
        for i in 0..nlen {
            print("State ", i + 1, ":");
            for v in 0..nv { row[v] = hist[i * nv + v]; }
            print_vars(row);
        }
        if extra.len > 0 {
            print("State ", total, ":");
            print_vars(extra);
        }
        exit(12);
    }
    verdict_trace_json.clear();
    for i in 0..nlen {
        if i > 0 { verdict_trace_json.push(','); }
        for v in 0..nv { row[v] = hist[i * nv + v]; }
        append_state_json_obj(verdict_trace_json, i + 1, row);
    }
    if extra.len > 0 {
        if nlen > 0 { verdict_trace_json.push(','); }
        append_state_json_obj(verdict_trace_json, total, extra);
    }
    emit_verdict_and_exit(false, rule_id, what, 12);
}

// 54B-PBT-TLA-SIM: ChoiceTape-backed `--simulate` execution & in-process O(log D) shrinker.
// 0% tax when `--simulate` is off (never touched by `search()`, `search_hunt()`, `run_trace()`, or `emit()`).
const SIM_RES_OK:       i64 = 0;
const SIM_RES_INV:      i64 = 1;
const SIM_RES_PROP:     i64 = 2;
const SIM_RES_DEADLOCK: i64 = 3;
const SIM_RES_OVERRUN:  i64 = -1;
const SIM_RES_INVALID:  i64 = -2;

var sim_shrink_budget:     i64     = 256;
var sim_last_orig_len:     i64     = 0;
var sim_last_shrunk_len:   i64     = 0;
var sim_last_shrink_calls: i64     = 0;
var sim_last_replay_ok:    bool    = false;
var sim_last_tape:         u8[>..] = [];
var sim_last_hist:         i64[>..] = [];
var sim_last_extra:        i64[>..] = [];

pure fn sim_i64_eq(a: const i64[:], b: const i64[:]) -> bool {
    if a.len != b.len { return false; }
    for i in 0..a.len {
        if a[i] != b[i] { return false; }
    }
    return true;
}

// Single shared execution engine for both ChoiceTape recording and deterministic replay.
// Guarantees recording and replay consume identical spans/bytes and execute identical transitions.
// `step_offs` records the tape byte offset right before each state's outgoing transition choice.
fn sim_run_one_trace(tape: checks::ChoiceTape&, init_pool: const i64[:], ninit: i64,
                     max_depth: i64, record_stats: bool,
                     hist: i64[>..]&, extra: i64[>..]&, step_offs: i64[>..]&,
                     out_rule: i64&, out_steps: i64&) -> i64 {
    hist.clear();
    extra.clear();
    step_offs.clear();
    out_rule = -1;
    out_steps = 0;
    if ninit <= 0 { return SIM_RES_INVALID; }

    var pick0: i64 = 0;
    if ninit > 1 {
        let sp0 = checks::tape_begin_span(tape, 0);
        pick0 = checks::tape_draw_u64(tape, (ninit - 1) as! u64) as! i64;
        checks::tape_end_span(tape, sp0);
        if !checks::tape_ok(tape) {
            return if tape.status == checks::TAPE_OVERRUN { SIM_RES_OVERRUN } else { SIM_RES_INVALID };
        }
    }
    for v in 0..nv {
        let val = init_pool[pick0 * nv + v];
        cur[v] = val;
        nxt[v] = -1;
        hist.push(val);
    }
    step_offs.push(tape.pos);
    cur_ver += 1;
    let bad0 = hook_inv();
    if bad0 >= 0 {
        out_rule = bad0;
        return SIM_RES_INV;
    }
    if record_stats && sometimes_count > 0 { sometimes_hit |= hook_sometimes(); }

    let lim = if max_depth > 0 { max_depth } else { 0 };
    for step in 0..lim {
        sim_succs.clear();
        nsucc = 0;
        raw_emitted = 0;
        wgen = 0;
        for v in 0..nv { nxt[v] = -1; }
        hook_next();
        if record_stats { generated += wgen; }
        if raw_emitted == 0 && check_deadlock {
            out_steps = step;
            return SIM_RES_DEADLOCK;
        }
        if nsucc == 0 { break; }
        var pick: i64 = 0;
        if nsucc > 1 {
            let sp = checks::tape_begin_span(tape, 1);
            pick = checks::tape_draw_u64(tape, (nsucc - 1) as! u64) as! i64;
            checks::tape_end_span(tape, sp);
            if !checks::tape_ok(tape) {
                return if tape.status == checks::TAPE_OVERRUN { SIM_RES_OVERRUN } else { SIM_RES_INVALID };
            }
        }
        for v in 0..nv { nxt[v] = sim_succs[pick * nv + v]; }
        nxt_ver += 1;
        let badp = hook_prop();
        if badp >= 0 {
            for v in 0..nv { extra.push(nxt[v]); }
            out_rule = badp;
            out_steps = step + 1;
            return SIM_RES_PROP;
        }
        for v in 0..nv {
            cur[v] = nxt[v];
            nxt[v] = -1;
            hist.push(cur[v]);
        }
        step_offs.push(tape.pos);
        cur_ver += 1;
        out_steps = step + 1;
        let badi = hook_inv();
        if badi >= 0 {
            out_rule = badi;
            return SIM_RES_INV;
        }
        if record_stats && sometimes_count > 0 { sometimes_hit |= hook_sometimes(); }
    }
    return SIM_RES_OK;
}

pure fn sim_state_eq(hist: const i64[:], i: i64, j: i64, nvars: i64) -> bool {
    let bi = i * nvars;
    let bj = j * nvars;
    for v in 0..nvars {
        if hist[bi + v] != hist[bj + v] { return false; }
    }
    return true;
}

pure fn sim_state_hash(hist: const i64[:], idx: i64, nvars: i64) -> u64 {
    let base = idx * nvars;
    var h: u64 = 14695981039346656037;
    for v in 0..nvars {
        h = mix64(h ^ (hist[base + v] as! u64));
    }
    return h;
}

// Deterministic ChoiceTape in-process shrinker for failing `--simulate` traces.
// Fail-closed: verifies exact pre-shrink replay identity, runs O(D*nv) single-pass state-loop
// excision + bounded `checks::tape_shrink` capped to `cur_steps <= orig_steps`, enforces `budget`
// call cap, and double-verifies post-shrink bit-for-bit trace identity + exact `tape.pos` before accepting.
fn sim_shrink_failing_tape(orig_tape: const u8[:], init_pool: const i64[:], ninit: i64,
                           orig_kind: i64, orig_rule: i64, orig_steps: i64,
                           orig_hist: const i64[:], orig_extra: const i64[:],
                           budget: i64,
                           out_hist: i64[>..]&, out_extra: i64[>..]&, out_tape: u8[>..]&) -> bool {
    out_hist.clear();
    out_extra.clear();
    out_tape.clear();
    sim_last_orig_len = orig_steps + 1;
    sim_last_shrunk_len = orig_steps + 1;
    sim_last_shrink_calls = 0;
    sim_last_replay_ok = false;

    let replay_depth = if orig_kind == SIM_RES_DEADLOCK { orig_steps + 1 } else { orig_steps };
    var rt = checks::ChoiceTape {};
    var re_hist: i64[>..] = [];
    var re_extra: i64[>..] = [];
    var re_offs: i64[>..] = [];
    var re_rule: i64 = -1;
    var re_steps: i64 = 0;

    // 1. Pre-shrink determinism check: `orig_tape` MUST replay the exact same failing trace.
    checks::tape_init_replay(rt, orig_tape);
    let re_kind = sim_run_one_trace(rt, init_pool, ninit, replay_depth, false,
                                    re_hist, re_extra, re_offs, re_rule, re_steps);
    let pre_ok = checks::tape_ok(rt) && rt.pos == orig_tape.len &&
                 re_kind == orig_kind && re_rule == orig_rule &&
                 re_steps == orig_steps && sim_i64_eq(re_hist[..], orig_hist) &&
                 sim_i64_eq(re_extra[..], orig_extra);
    if !pre_ok {
        out_hist.append(orig_hist);
        out_extra.append(orig_extra);
        out_tape.append(orig_tape);
        return false;
    }

    if budget <= 0 || orig_tape.len == 0 {
        out_hist.append(orig_hist);
        out_extra.append(orig_extra);
        out_tape.append(orig_tape);
        sim_last_replay_ok = true;
        return true;
    }

    // 2a. O(D * nv) single-pass state-loop excision: hash each state row to its last occurrence,
    //     greedily skip every outermost cycle `S[i] == S[j]`, and verify all excised cycles in 1 replay!
    var seed_tape: u8[>..] = [];
    seed_tape.append(orig_tape);
    var loop_calls: i64 = 0;
    var cur_steps = orig_steps;
    var tmp_h: i64[>..] = [];
    var tmp_e: i64[>..] = [];
    var tmp_o: i64[>..] = [];
    let nst = if nv > 0 { re_hist.len / nv } else { 0 };
    if nst >= 2 && re_offs.len >= nst && budget >= 1 {
        var cap: i64 = 16;
        while cap < nst * 2 { cap *= 2; }
        var ht_idx: i64[>..] = [];
        ht_idx.resize(cap, -1);
        let mask = (cap - 1) as! u64;
        // Populate `ht_idx` in reverse so each unique state row stores its LAST occurrence index.
        var ri = nst - 1;
        while ri >= 0 {
            let h = sim_state_hash(re_hist[..], ri, nv);
            var sl = (h & mask) as! i64;
            while ht_idx[sl] >= 0 {
                if sim_state_eq(re_hist[..], ht_idx[sl], ri, nv) { break; }
                sl = (sl + 1) & (cap - 1);
            }
            if ht_idx[sl] < 0 { ht_idx[sl] = ri; }
            ri -= 1;
        }
        var cand_t: u8[>..] = [];
        if re_offs[0] > 0 && re_offs[0] <= seed_tape.len {
            cand_t.append(seed_tape[..re_offs[0]]);
        }
        var idx: i64 = 0;
        var excised = false;
        while idx < nst {
            let h = sim_state_hash(re_hist[..], idx, nv);
            var sl = (h & mask) as! i64;
            var last_j = idx;
            while ht_idx[sl] >= 0 {
                if sim_state_eq(re_hist[..], ht_idx[sl], idx, nv) { last_j = ht_idx[sl]; break; }
                sl = (sl + 1) & (cap - 1);
            }
            if last_j > idx && re_offs[last_j] > re_offs[idx] && re_offs[last_j] <= seed_tape.len {
                excised = true;
                idx = last_j;
            }
            if idx + 1 < nst {
                let b0 = re_offs[idx];
                let b1 = re_offs[idx + 1];
                if b0 >= 0 && b1 > b0 && b1 <= seed_tape.len {
                    cand_t.append(seed_tape[b0..b1]);
                }
            } else {
                let b0 = re_offs[idx];
                if b0 >= 0 && b0 < seed_tape.len {
                    cand_t.append(seed_tape[b0..]);
                }
            }
            idx += 1;
        }
        if excised && cand_t.len < seed_tape.len {
            var rr: i64 = -1;
            var rs: i64 = 0;
            checks::tape_init_replay(rt, cand_t[..]);
            loop_calls = 1;
            let rk = sim_run_one_trace(rt, init_pool, ninit, replay_depth, false,
                                       tmp_h, tmp_e, tmp_o, rr, rs);
            if checks::tape_ok(rt) && rk == orig_kind && rr == orig_rule && rs <= cur_steps {
                let eff = if rt.pos < cand_t.len { rt.pos } else { cand_t.len };
                seed_tape.clear();
                if eff > 0 { seed_tape.append(cand_t[..eff]); }
                cur_steps = rs;
            }
        }
    }

    // 2b. Bounded ChoiceTape shortlex shrink capped tightly to `shrink_depth` (`cur_steps <= orig_steps`).
    let shrink_depth = if orig_kind == SIM_RES_DEADLOCK { cur_steps + 1 } else { cur_steps };
    let rem_budget = budget - loop_calls;
    var best_tape: u8[>..] = [];
    var strict_ok = true;
    if rem_budget > 0 && seed_tape.len > 0 {
        let sr = checks::tape_shrink(seed_tape[..], rem_budget) { t =>
            var rr: i64 = -1;
            var rs: i64 = 0;
            let rk = sim_run_one_trace(t, init_pool, ninit, shrink_depth, false, tmp_h, tmp_e, tmp_o, rr, rs);
            checks::tape_ok(t) && rk == orig_kind && rr == orig_rule && rs <= cur_steps
        };
        sim_last_shrink_calls = loop_calls + sr.oracle_calls;
        strict_ok = sr.strict_descent_ok;
        best_tape.append(sr.shrunk[..]);
    } else {
        sim_last_shrink_calls = loop_calls;
        best_tape.append(seed_tape[..]);
    }

    // 3. Double-replay post-shrink verification: confirm deterministic bit-for-bit trace identity & exact `tape.pos`.
    var h1: i64[>..] = [];
    var e1: i64[>..] = [];
    var o1: i64[>..] = [];
    var r1: i64 = -1;
    var s1: i64 = 0;
    checks::tape_init_replay(rt, best_tape[..]);
    let k1 = sim_run_one_trace(rt, init_pool, ninit, shrink_depth, false, h1, e1, o1, r1, s1);
    let ok1 = checks::tape_ok(rt) && rt.pos == best_tape.len &&
              k1 == orig_kind && r1 == orig_rule && s1 <= orig_steps;

    var h2: i64[>..] = [];
    var e2: i64[>..] = [];
    var o2: i64[>..] = [];
    var r2: i64 = -1;
    var s2: i64 = 0;
    checks::tape_init_replay(rt, best_tape[..]);
    let k2 = sim_run_one_trace(rt, init_pool, ninit, shrink_depth, false, h2, e2, o2, r2, s2);
    let ok2 = checks::tape_ok(rt) && rt.pos == best_tape.len &&
              k2 == orig_kind && r2 == orig_rule && s2 == s1 &&
              sim_i64_eq(h1[..], h2[..]) && sim_i64_eq(e1[..], e2[..]);

    if strict_ok && ok1 && ok2 && best_tape.len <= orig_tape.len {
        out_hist.append(h1[..]);
        out_extra.append(e1[..]);
        out_tape.append(best_tape[..]);
        sim_last_shrunk_len = s1 + 1;
        sim_last_replay_ok = true;
        return true;
    }

    // Fail-closed fallback to verified original trace.
    out_hist.append(orig_hist);
    out_extra.append(orig_extra);
    out_tape.append(orig_tape);
    return false;
}

// Random simulation mode (`--simulate [--seed N] [--depth D] [--traces T]`).
fn simulate(seed: u64, max_depth: i64, max_traces: i64) {
    sim_rng.s = if seed == 0 { 0x9e3779b97f4a7c15 } else { seed };
    sim_mode = true;
    sim_succs.clear();
    sim_last_orig_len = 0;
    sim_last_shrunk_len = 0;
    sim_last_shrink_calls = 0;
    sim_last_replay_ok = false;
    sim_last_tape.clear();
    sim_last_hist.clear();
    sim_last_extra.clear();
    wgen = 0;
    nsucc = 0;
    raw_emitted = 0;
    initmode = true;
    for v in 0..nv { cur[v] = -1; nxt[v] = -1; }
    hook_init();
    initmode = false;
    let ninit = nsucc;
    if ninit <= 0 {
        sim_mode = false;
        if output_format == 0 {
            if batch_capture_exit {
                if batch_exit_code < 0 { batch_exit_code = 12; }
                return;
            }
            print("Error: No initial states found.");
            exit(12);
        }
        emit_verdict_and_exit(false, "tla/invariant/violated", "No initial states found.", 12);
        return;
    }
    var init_pool: i64[>..] = [];
    for x in sim_succs { init_pool.push(x); }
    t_init = clock();
    generated = ninit;
    var total_steps: i64 = 0;
    var hist: i64[>..] = [];
    var extra: i64[>..] = [];
    var step_offs: i64[>..] = [];
    var tape = checks::ChoiceTape {};
    let eff_depth = if max_depth > 0 { max_depth } else { 0 };
    // Overflow-safe tape cap: up to 16 MiB (2097150 steps * 8 B).
    let max_tape_bytes: i64 = if eff_depth >= 2097150 {
        16777216
    } else {
        let est = (eff_depth + 2) * 8;
        if est < 256 { 256 } else { est }
    };
    let eff_traces = if max_traces > 0 { max_traces } else { 0 };
    for _ in 0..eff_traces {
        let tr_seed = sim_next_u64();
        checks::tape_init_record(tape, tr_seed, max_tape_bytes);
        var fail_rule: i64 = -1;
        var steps: i64 = 0;
        let res = sim_run_one_trace(tape, init_pool[..], ninit, eff_depth, true,
                                    hist, extra, step_offs, fail_rule, steps);
        total_steps += steps;
        if res == SIM_RES_OVERRUN || res == SIM_RES_INVALID {
            sim_mode = false;
            let emsg = if res == SIM_RES_OVERRUN {
                "ChoiceTape overrun during simulation (depth exceeds 16 MiB tape cap)."
            } else {
                "ChoiceTape invalid draw during simulation."
            };
            if output_format == 0 {
                if batch_capture_exit {
                    if batch_exit_code < 0 { batch_exit_code = 12; }
                    return;
                }
                print("Error: ", emsg);
                exit(12);
            }
            emit_verdict_and_exit(false, "tla/simulate/tape_error", emsg, 12);
            return;
        }
        if res == SIM_RES_INV || res == SIM_RES_PROP || res == SIM_RES_DEADLOCK {
            let used = if tape.pos < tape.bytes.len { tape.pos } else { tape.bytes.len };
            var orig_tape: u8[>..] = [];
            if used > 0 { orig_tape.append(tape.bytes[..used]); }
            var sh_hist: i64[>..] = [];
            var sh_extra: i64[>..] = [];
            var sh_tape: u8[>..] = [];
            let _ = sim_shrink_failing_tape(orig_tape[..], init_pool[..], ninit,
                                            res, fail_rule, steps, hist[..], extra[..],
                                            sim_shrink_budget, sh_hist, sh_extra, sh_tape);
            sim_last_tape.append(sh_tape[..]);
            sim_last_hist.append(sh_hist[..]);
            sim_last_extra.append(sh_extra[..]);
            let sh_nlen = if nv > 0 { sh_hist.len / nv } else { 0 };
            sim_mode = false;
            if res == SIM_RES_DEADLOCK {
                sim_trace_exit(sh_hist[..], sh_nlen, "tla/deadlock", "Deadlock reached.", sh_extra[..]);
            } else if res == SIM_RES_PROP {
                sim_trace_exit(sh_hist[..], sh_nlen, "tla/property/violated",
                               str("Action property ", hook_rule_name(2, fail_rule), " is violated."), sh_extra[..]);
            } else {
                sim_trace_exit(sh_hist[..], sh_nlen, "tla/invariant/violated",
                               str("Invariant ", hook_rule_name(1, fail_rule), " is violated."), sh_extra[..]);
            }
            return;
        }
    }
    sim_mode = false;
    check_post_search();
    if batch_capture_exit && batch_exit_code >= 0 { return; }
    t_end = clock();
    final_depth = eff_depth;
    if output_format == 0 {
        print("Simulation completed. No error has been found.");
        print(eff_traces, " traces, ", total_steps, " steps, ", generated, " states generated.");
    } else if !suppress_pass_verdict {
        emit_verdict_and_exit(true, "", "", 0);
    }
}

// ---------------------------------------------------------------- Stage 48A (`CP-167`) + 54A (`54A-ZSTD-PARITY`): `tla_sts1`/`tla_sts2` Snapshot
// Writes `TSTS2` (4-byte-word AVX2 byte-stream split + Zstd = ~40x smaller) and loads both `TSTS1` & `TSTS2`
// cleanly into the live value table (0-copy fast path when IDs match!) and scans invariants + `@sometimes`
// linearly with 0 BFS transitions (>= 10x faster on 100k+ states!).
const STS_SNAP_MAX_RAW: i64 = 268435456; // 256 MiB raw safety cap

fn write_bss4_u32(src: const u32[:], raw: u8[:], woff: i64&) -> bool {
    if src.len == 0 { return true; }
    let nbytes = src.len * 4;
    if !compress_core::byte_stream_split_4(bytes_of(src), raw[woff..woff + nbytes]) { return false; }
    woff += nbytes;
    return true;
}

fn unsplit_sts_sec(raw: const u8[:], base: i64, nbytes: i64, is_v2: bool, scratch: u8[>..]&) -> bool {
    if !is_v2 || nbytes == 0 { return true; }
    scratch.resize(nbytes, 0);
    return compress_core::byte_stream_unsplit_4(raw[base..base + nbytes], scratch[..]);
}

fn save_sts_snapshot(path: const u8[:]) -> bool {
    if path.len == 0 || nv <= 0 || nstates <= 0 || row_words <= 0 { return false; }
    if sts.len < nstates * row_words { return false; }
    let est_raw = 52 + nv + vh.len * 13 + words.len * 4 + sbytes.len + nstates * row_words * 4 + parent.len * 4;
    if est_raw <= 0 || est_raw > STS_SNAP_MAX_RAW { return false; }

    var raw: u8[>..] = [];
    raw.resize(est_raw, 0);
    raw[0..8].copy_from("TSTS2\0\0\0");
    var woff: i64 = 8;
    store_le32(raw[..], woff, nv as! u32); woff += 4;
    store_le32(raw[..], woff, row_words as! u32); woff += 4;
    store_le32(raw[..], woff, nstates as! u32); woff += 4;
    store_le64(raw[..], woff, generated as! u64); woff += 8;
    store_le32(raw[..], woff, final_depth as! u32); woff += 4;
    store_le32(raw[..], woff, n_init as! u32); woff += 4;
    store_le32(raw[..], woff, vh.len as! u32); woff += 4;
    store_le32(raw[..], woff, words.len as! u32); woff += 4;
    store_le32(raw[..], woff, sbytes.len as! u32); woff += 4;
    store_le32(raw[..], woff, parent.len as! u32); woff += 4;

    for v in 0..nv { raw[woff] = bits_of(v) as! u8; woff += 1; }
    for i in 0..vh.len {
        let k = vk(i);
        let so = if k == V_INT { vint(i) } else { voff(i) };
        let sl = if k == V_BOOL || k == V_INT { 0 } else { vlen(i) };
        store_le64(raw[..], woff, so as! u64); woff += 8;
        raw[woff] = k as! u8; woff += 1;
        store_le32(raw[..], woff, sl as! u32); woff += 4;
    }
    if !write_bss4_u32(words[..], raw[..], woff) { return false; }
    if sbytes.len > 0 { raw[woff..woff + sbytes.len].copy_from(sbytes[..]); woff += sbytes.len; }
    let st_words = nstates * row_words;
    if !write_bss4_u32(sts[..st_words], raw[..], woff) { return false; }
    if !write_bss4_u32(parent[..], raw[..], woff) { return false; }
    if woff != est_raw { return false; }

    if raw.len > STS_SNAP_MAX_RAW { return false; }
    var comp: u8[>..] = [];
    zstd::compress(raw[..], comp);
    let tmp_p = str(path, ".", pid(), ".tmp");
    if !write_file(tmp_p, comp[..]) { return false; }
    if !rename_file(tmp_p, path) {
        let _ = delete_file(tmp_p);
        return write_file(path, comp[..]);
    }
    return true;
}

fn load_sts_snapshot(path: const u8[:]) -> bool {
    var comp: u8[>..] = [];
    if !read_file(path, comp) || comp.len < 8 { return false; }
    var raw: u8[>..] = [];
    if !zstd::decompress(comp[..], raw, STS_SNAP_MAX_RAW) { return false; }
    if raw.len < 52 { return false; }
    let is_v1 = raw[0..8] == "TSTS1\0\0\0";
    let is_v2 = raw[0..8] == "TSTS2\0\0\0";
    if !is_v1 && !is_v2 { return false; }

    var off: i64 = 8;
    let s_nv = load_le32(raw[..], off) as! i64; off += 4;
    let s_rw = load_le32(raw[..], off) as! i64; off += 4;
    let s_nst = load_le32(raw[..], off) as! i64; off += 4;
    let s_gen = load_le64(raw[..], off) as! i64; off += 8;
    let s_dep = load_le32(raw[..], off) as! i64; off += 4;
    let s_ninit = load_le32(raw[..], off) as! i64; off += 4;
    let s_vhn = load_le32(raw[..], off) as! i64; off += 4;
    let s_wn = load_le32(raw[..], off) as! i64; off += 4;
    let s_sbn = load_le32(raw[..], off) as! i64; off += 4;
    let s_parn = load_le32(raw[..], off) as! i64; off += 4;

    if s_nv != nv || s_rw <= 0 || s_nst <= 0 || s_vhn < 0 || s_wn < 0 || s_sbn < 0 || s_parn < 0 || s_parn > s_nst { return false; }
    if s_rw > 65536 || s_nst > STS_SNAP_MAX_RAW / 4 || s_vhn > STS_SNAP_MAX_RAW / 13 || s_wn > STS_SNAP_MAX_RAW / 4 || s_sbn > STS_SNAP_MAX_RAW { return false; }
    if s_nst > (STS_SNAP_MAX_RAW / 4) / s_rw { return false; }
    let st_words = s_nst * s_rw;
    let rem_after_hdr = raw.len - off;
    if s_nv > rem_after_hdr { return false; }
    let need_vh = s_vhn * 13;
    let need_w = s_wn * 4;
    let need_st = st_words * 4;
    let need_par = s_parn * 4;
    if need_vh > rem_after_hdr - s_nv { return false; }
    if need_w > rem_after_hdr - s_nv - need_vh { return false; }
    if s_sbn > rem_after_hdr - s_nv - need_vh - need_w { return false; }
    if need_st > rem_after_hdr - s_nv - need_vh - need_w - s_sbn { return false; }
    if need_par != rem_after_hdr - s_nv - need_vh - need_w - s_sbn - need_st { return false; }

    var s_bits: i64[>..] = [];
    for v in 0..s_nv {
        let bw = raw[off] as i64;
        off += 1;
        if bw < 1 || bw > 32 { return false; }
        s_bits.push(bw);
    }

    let vh_base = off;
    off += s_vhn * 13;
    let words_base = off;
    off += s_wn * 4;
    let sbytes_base = off;
    off += s_sbn;
    let sts_base = off;
    off += st_words * 4;
    let par_base = off;

    // For `TSTS2`, unsplit the 3 four-byte-word sections sequentially reusing one scratch buffer (0 redundant RAM!).
    var sec_u2: u8[>..] = [];
    if !unsplit_sts_sec(raw[..], words_base, need_w, is_v2, sec_u2) { return false; }
    var snap_to_live: u32[>..] = [];
    snap_to_live.resize(s_vhn, 0);
    var id_identity = true;
    {
        let words_src = if is_v2 { sec_u2[..need_w] } else { raw[words_base..words_base + need_w] };
        // Re-intern snapshot values bottom-up into live `vh` (topological order: children always < parent).
        for i in 0..s_vhn {
            let vo = vh_base + i * 13;
            let e_off = load_le64(raw[..], vo) as! i64;
            let e_k: i64 = raw[vo + 8];
            let e_len = load_le32(raw[..], vo + 9) as! i64;
            var lid: i64 = 0;
            if e_k == V_BOOL {
                lid = if e_off != 0 { v_true } else { v_false };
            } else if e_k == V_INT {
                lid = mk_int(e_off);
            } else if e_k == V_STR {
                if e_off < 0 || e_len < 0 || e_off > s_sbn || e_len > s_sbn - e_off { return false; }
                lid = mk_str(raw[sbytes_base + e_off..sbytes_base + e_off + e_len]);
            } else if e_k == V_MVAL {
                if e_off < 0 || e_len < 0 || e_off > s_sbn || e_len > s_sbn - e_off { return false; }
                lid = mk_mval(raw[sbytes_base + e_off..sbytes_base + e_off + e_len]);
            } else if e_k == V_SET {
                if e_off < 0 || e_len < 0 || e_off > s_wn || e_len > s_wn - e_off { return false; }
                let mark = tmp.len;
                for j in 0..e_len {
                    let cid = load_le32(words_src, (e_off + j) * 4) as! i64;
                    if cid < 0 || cid >= i { tmp.resize(mark); return false; }
                    tmp.push(snap_to_live[cid]);
                }
                lid = mk_set(mark);
            } else if e_k == V_FUN {
                if e_off < 0 || e_len < 0 || (e_len & 1) != 0 || e_off > s_wn || e_len > s_wn - e_off { return false; }
                let mark = tmp.len;
                for j in 0..e_len {
                    let cid = load_le32(words_src, (e_off + j) * 4) as! i64;
                    if cid < 0 || cid >= i { tmp.resize(mark); return false; }
                    tmp.push(snap_to_live[cid]);
                }
                lid = mk_fun(mark);
            } else {
                return false;
            }
            snap_to_live[i] = lid as! u32;
            if lid != i { id_identity = false; }
        }
    }

    slot_bits.clear();
    for v in 0..s_nv { slot_bits.push(s_bits[v]); }
    pack_init();
    if row_words != s_rw { return false; }

    if !unsplit_sts_sec(raw[..], sts_base, need_st, is_v2, sec_u2) { return false; }
    {
        let sts_src = if is_v2 { sec_u2[..need_st] } else { raw[sts_base..sts_base + need_st] };
        sts.clear();
        sts.resize(st_words, 0);
        for i in 0..st_words {
            sts[i] = load_le32(sts_src, i * 4) as! u32;
        }
    }
    if !unsplit_sts_sec(raw[..], par_base, need_par, is_v2, sec_u2) { return false; }
    {
        let par_src = if is_v2 { sec_u2[..need_par] } else { raw[par_base..par_base + need_par] };
        parent.clear();
        parent.resize(s_parn, 4294967295);
        for i in 0..s_parn {
            let pv = load_le32(par_src, i * 4) as! u32;
            if pv != 4294967295 && pv >= s_nst { return false; }
            parent[i] = pv;
        }
    }
    nstates = s_nst;
    generated = s_gen;
    final_depth = s_dep;
    n_init = s_ninit;

    // Validate unpacked non-raw value IDs (even when `id_identity == true`!) and remap if IDs shifted.
    if id_identity {
        var u_chk: u32[>..] = [];
        var base0: i64 = 0;
        while base0 < nstates {
            let cnt = min(256, nstates - base0);
            u_chk.clear();
            unpack_into(base0, cnt, u_chk);
            for k in 0..cnt {
                for v in 0..nv {
                    let is_raw = v < raw_slot.len && raw_slot[v];
                    if !is_raw && u_chk[k * nv + v] >= vh.len { return false; }
                }
            }
            base0 += cnt;
        }
    } else {
        var old_sts: u32[>..] = [];
        old_sts.append(sts[..]);
        sts.clear();
        let target_n = s_nst;
        let old_rw = row_words;
        nstates = 0;
        var u_chunk: u32[>..] = [];
        var row: i64[>..] = [];
        row.resize(nv, 0);
        var base: i64 = 0;
        while base < target_n {
            let cnt = min(256, target_n - base);
            u_chunk.clear();
            for ii in 0..cnt {
                let sbase = (base + ii) * old_rw;
                var p: i64 = 0;
                for v in 0..nv {
                    let w = s_bits[v];
                    let word = p / 32;
                    let off_b = (p % 32) as! u64;
                    var y: u64 = (old_sts[sbase + word] as u64) >> off_b;
                    if off_b + (w as! u64) > 32 { y |= (old_sts[sbase + word + 1] as u64) << (32 - off_b); }
                    if w < 32 { y &= (((1 as u64) << (w as! u64)) - 1); }
                    u_chunk.push(y as! u32);
                    p += w;
                }
            }
            for k in 0..cnt {
                for v in 0..nv {
                    let sv: i64 = u_chunk[k * nv + v];
                    let is_raw = v < raw_slot.len && raw_slot[v];
                    if is_raw {
                        row[v] = sv;
                    } else {
                        if sv < 0 || sv >= s_vhn { return false; }
                        row[v] = snap_to_live[sv];
                    }
                }
                pack_push(row);
                nstates += 1;
            }
            base += cnt;
        }
    }
    return true;
}

// Zero-BFS linear invariant & `@sometimes` scan over a loaded `tla_sts1` snapshot!
fn scan_invariants_from_snapshot() {
    let layout = pack_layout_current();
    assert(layout.nv == nv && layout.row_words == row_words);
    var u_chunk: u32[>..] = [];
    var base: i64 = 0;
    while base < nstates {
        let cnt = min(256, nstates - base);
        u_chunk.clear();
        unpack_into(base, cnt, u_chunk);
        for k in 0..cnt {
            let si = base + k;
            for v in 0..nv { nxt[v] = u_chunk[k * nv + v]; }
            nxt_ver += 1;
            cur_index = if si < n_init { -1 } else { si };
            let bad = failing_invariant();
            if bad >= 0 {
                let par_u = if si < parent.len { parent[si] } else { 4294967295 };
                vio_kind = 1;
                let par_i: i64 = par_u;
                vio_parent = if par_u == 4294967295 { -1 } else { par_i };
                vio_ord = 0;
                vio_rule = bad;
                vio_state.clear();
                for v in 0..nv { vio_state.push(nxt[v]); }
                offer_violation(vio_kind, vio_parent, vio_ord, vio_rule, vio_state);
                report_violation();
            }
        }
        base += cnt;
    }
    check_post_search();
    t_end = clock();
    if output_format == 0 {
        print("Model checking completed (tla_sts1 snapshot scan: 0 BFS transitions). No error has been found.");
        print(generated + 0, " states generated, ", nstates, " distinct states found, 0 states left on queue.");
        print("The depth of the complete state graph search is ", final_depth, ".");
    } else if !suppress_pass_verdict {
        emit_verdict_and_exit(true, "", "", 0);
    }
}
