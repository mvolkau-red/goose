// Deterministic simulation & VOPR harness for `goose sim` (Phases 19 + 33C).
//
// Provides:
//   - Seeded SplitMix64 PRNG (via `std::rng`; reads GOOSE_SIM_SEED / GOOSE_SIM_STEPS / GOOSE_SIM_TRACE /
//     GOOSE_SIM_CHECK_COV / GOOSE_SIM_SCHEDULE / GOOSE_SIM_EXPLORE_OUT / GOOSE_SIM_HASH_OUT / GOOSE_SIM_BUGGIFY)
//   - Virtual monotonic clock + deterministic min-heap event scheduler (`std::heap_push`/`heap_pop`)
//   - Swarm testing fault-subset bitmasks (`sim::swarm_init`, `sim::swarm`, `sim::swarm_enabled`)
//   - Named BUGGIFY fault sites (`sim::fault`, constant `false` in `--release` via `BUILD_RELEASE`)
//   - Systematic schedule-tree branching & choice-vector replay (`sim::choose`)
//   - V4 check fire counters, Stateright-style `sometimes` reachability, liveness monitors, & `--check-coverage`
//   - Deterministic state-hash export (`--verify-determinism`) & generic counterexample shrinkers (`sim::shrink_*`)
//   - JSONL trace recorder for TLA+ trace validation (`--verify-tla`)

import std;
import os;

namespace sim;

struct SimEvent {
    at_ms:   i64,
    seq:     i64,
    actor:   i64,
    kind:    i64,
    payload: i64,
}

const PROBE_CHECK: u8 = 0;
const PROBE_SOME:  u8 = 1;
const PROBE_MON:   u8 = 2;
const PROBE_FAULT: u8 = 3;

root struct Sim {
    seed:           u64           = 1,
    prng:           rng           = rng { s: 1 },
    now_ms:         i64           = 0,
    steps:          i64           = 0,
    max_steps:      i64           = 1000,
    fault_rate_ppm: i64           = 0,
    next_seq:       i64           = 0,
    swarm_mask:     u64           = 0xffffffffffffffff,
    swarm_bits:     i64           = 64,
    buggify_on:     bool          = true,
    check_cov:      bool          = true,
    state_hash:     u64           = 0xcbf29ce484222325,
    trace_path:     u8[>..]       = [],
    trace_buf:      u8[>..]       = [],
    hash_out_path:  u8[>..]       = [],
    explore_path:   u8[>..]       = [],
    sched_choices:  i64[>..]      = [],
    sched_pos:      i64           = 0,
    sched_taken:    i64[>..]      = [],
    sched_arity:    i64[>..]      = [],
    events:         SimEvent[>..] = [],
    // Unified named probe table (V4 check fires, `sometimes` hits, liveness monitors, BUGGIFY fault fires).
    probe_bytes:   u8[>..]   = [],
    probe_off:     i64[>..]  = [],
    probe_len:     i64[>..]  = [],
    probe_kind:    u8[>..]   = [],
    probe_val:     i64[>..]  = [], // fires / hits / deadline_ms
    probe_pending: bool[>..] = [],
    // Stage 47B (`CP-166`): open-addressed probe index (`0` = empty, `idx + 1` = occupied) for O(1) `probe_intern`.
    probe_ht_slots: i64[>..] = [],
    probe_ht_hash:  u64[>..] = [],
}

pure fn ev_before(a: SimEvent, b: SimEvent) -> bool {
    a.at_ms < b.at_ms || (a.at_ms == b.at_ms && a.seq < b.seq)
}

pure fn fnv1a_bytes(s: const u8[:]) -> u64 {
    var h: u64 = 0xcbf29ce484222325;
    for c in s {
        h ^= c;
        h *= 0x100000001b3;
    }
    return h;
}

fn parse_schedule_csv(raw: const u8[:], out: i64[>..]&) -> bool {
    out.clear();
    let s = trim(raw);
    if s.len == 0 { return true; }
    var ok_all = true;
    each_split(s, ',') { tok =>
        let t = trim(tok);
        if t.len == 0 {
            ok_all = false;
        } else {
            let v, ok = parse_int(t);
            if !ok || v < 0 { ok_all = false; }
            else { out.push(v); }
        }
    };
    if !ok_all { out.clear(); }
    return ok_all;
}

fn init_seed(s: Sim&, seed: u64, max_steps: i64) {
    s.seed = seed;
    s.prng.s = if seed == 0 { 0x9e3779b97f4a7c15 } else { seed };
    s.now_ms = 0;
    s.steps = 0;
    s.max_steps = max_steps;
    s.fault_rate_ppm = 0;
    s.next_seq = 0;
    s.swarm_mask = 0xffffffffffffffff;
    s.swarm_bits = 64;
    s.buggify_on = true;
    s.check_cov = true;
    s.state_hash = hash_combine(0xcbf29ce484222325, hash_mix(seed));
    s.trace_path.clear();
    s.trace_buf.clear();
    s.hash_out_path.clear();
    s.explore_path.clear();
    s.sched_choices.clear();
    s.sched_pos = 0;
    s.sched_taken.clear();
    s.sched_arity.clear();
    s.events.clear();
    s.probe_bytes.clear();
    s.probe_off.clear();
    s.probe_len.clear();
    s.probe_kind.clear();
    s.probe_ht_slots.clear();
    s.probe_ht_hash.clear();
    s.probe_val.clear();
    s.probe_pending.clear();
}

// Initialize from `goose sim` environment variables.
fn init(s: Sim&) {
    var buf:  u8[>..] = [];
    var seed: u64     = 1;
    if env("GOOSE_SIM_SEED", buf) {
        let v, ok = parse_uint(buf);
        if ok { seed = v; }
    }
    buf.clear();
    var max_steps: i64 = 1000;
    if env("GOOSE_SIM_STEPS", buf) {
        let v, ok = parse_int(buf);
        if ok { max_steps = v; }
    }
    init_seed(s, seed, max_steps);
    buf.clear();
    if env("GOOSE_SIM_TRACE", buf) { s.trace_path.append(buf); }
    buf.clear();
    if env("GOOSE_SIM_CHECK_COV", buf) && buf.len > 0 {
        s.check_cov = buf[0] != '0';
    }
    buf.clear();
    if env("GOOSE_SIM_BUGGIFY", buf) && buf.len > 0 && buf[0] == '0' { s.buggify_on = false; }
    buf.clear();
    if env("GOOSE_SIM_HASH_OUT", buf) { s.hash_out_path.append(buf); }
    buf.clear();
    if env("GOOSE_SIM_EXPLORE_OUT", buf) { s.explore_path.append(buf); }
    buf.clear();
    if env("GOOSE_SIM_SCHEDULE", buf) {
        if !parse_schedule_csv(buf[..], s.sched_choices) {
            print("invalid GOOSE_SIM_SCHEDULE: ", buf[..]);
            abort("invalid GOOSE_SIM_SCHEDULE");
        }
    }
}

fn next_u64(s: Sim&) -> u64 { return rand_u64(s.prng); }

fn next_range(s: Sim&, lo: i64, hi: i64) -> i64 {
    assert(hi > lo);
    return rand_range(s.prng, lo, hi - lo);
}

fn record_hash(s: Sim&, val: u64) {
    s.state_hash = hash_combine(s.state_hash, hash_mix(val));
}

// ---- Swarm Testing (FoundationDB / TigerBeetle fault-subset masks) ----

// Deterministically pick a non-empty random subset of `n_fault_kinds` (1..64) fault classes
// using Groce Stratified-Cardinality sampling (picks target cardinality `k in [1..n_fault_kinds]`
// uniformly first, then Fisher-Yates selects `k` distinct bits -> +84% deep bugs vs biased Binomial!).
fn swarm_init(s: Sim&, n_fault_kinds: i64) -> u64 {
    assert(n_fault_kinds >= 1 && n_fault_kinds <= 64);
    let k = 1 + rand_range(s.prng, 0, n_fault_kinds);
    var mask: u64 = 0;
    if k == n_fault_kinds {
        mask = if n_fault_kinds == 64 { 0xffffffffffffffff } else { ((1 as u64) << (n_fault_kinds as u64)) - 1 };
    } else {
        var idxs: i64[64] = [0; 64];
        for i in 0..n_fault_kinds { idxs[i] = i; }
        for i in 0..k {
            let j = i + rand_range(s.prng, 0, n_fault_kinds - i);
            let tmp = idxs[i];
            idxs[i] = idxs[j];
            idxs[j] = tmp;
            mask |= (1 as u64) << (idxs[i] as u64);
        }
    }
    s.swarm_mask = mask;
    s.swarm_bits = n_fault_kinds;
    record_hash(s, mask);
    return mask;
}

fn swarm(s: Sim&, mask: u64, n_fault_kinds: i64 = 64) {
    assert(n_fault_kinds >= 1 && n_fault_kinds <= 64);
    let full: u64 = if n_fault_kinds == 64 { 0xffffffffffffffff } else { ((1 as u64) << (n_fault_kinds as u64)) - 1 };
    let masked = mask & full;
    s.swarm_mask = masked;
    s.swarm_bits = n_fault_kinds;
    record_hash(s, masked);
}

pure fn swarm_enabled(s: const Sim&, bit: i64) -> bool {
    if bit < 0 || bit >= 64 || bit >= s.swarm_bits { return false; }
    return ((s.swarm_mask >> (bit as u64)) & 1) != 0;
}

fn inject_fault(s: Sim&) -> bool {
    if BUILD_RELEASE || !s.buggify_on { return false; }
    if s.fault_rate_ppm <= 0 { return false; }
    if s.fault_rate_ppm >= 1000000 { return true; }
    return rand_range(s.prng, 1000000) < s.fault_rate_ppm;
}

fn schedule(s: Sim&, delay_ms: i64, actor: i64, kind: i64, payload: i64) {
    assert(delay_ms >= 0);
    let ev = SimEvent { at_ms: s.now_ms + delay_ms, seq: s.next_seq, actor: actor, kind: kind, payload: payload };
    s.next_seq += 1;
    heap_push(s.events, ev) { a, b => ev_before(a, b) };
}

fn next_event(s: Sim&, out_actor: i64&, out_kind: i64&, out_payload: i64&) -> bool {
    if s.steps >= s.max_steps || s.events.len == 0 { return false; }
    let best = heap_pop(s.events) { a, b => ev_before(a, b) };
    s.now_ms = best.at_ms;
    s.steps += 1;
    out_actor = best.actor;
    out_kind = best.kind;
    out_payload = best.payload;
    return true;
}

// Deterministic scheduling choice point for both seeded VOPR and `goose sim --explore-schedules`.
// Consumes the next entry of `GOOSE_SIM_SCHEDULE` if present, else draws from the seeded PRNG
// (identical in both exploration and `--replay-schedule` runs so shortened prefixes reproduce identically).
fn choose(s: Sim&, n_choices: i64) -> i64 {
    assert(n_choices > 0);
    if n_choices == 1 { return 0; }
    var c: i64 = 0;
    if s.sched_pos < s.sched_choices.len {
        let raw = s.sched_choices[s.sched_pos];
        s.sched_pos += 1;
        let rem = raw % n_choices;
        c = if rem < 0 { rem + n_choices } else { rem };
    } else {
        c = rand_range(s.prng, 0, n_choices);
    }
    s.sched_taken.push(c);
    s.sched_arity.push(n_choices);
    record_hash(s, ((c as! u64) << 32) ^ (n_choices as! u64));
    return c;
}

fn probe_name(s: const Sim&, i: i64) -> const u8[:] {
    let o = s.probe_off[i];
    return s.probe_bytes[o..o + s.probe_len[i]];
}

pure fn probe_key_hash(kind: u8, name: const u8[:]) -> u64 {
    var h: u64 = 0xcbf29ce484222325 ^ (kind as u64);
    h *= 0x100000001b3;
    for c in name {
        h ^= c;
        h *= 0x100000001b3;
    }
    return h;
}

fn probe_ht_rehash(s: Sim&, new_cap: i64) {
    s.probe_ht_slots.clear();
    s.probe_ht_hash.clear();
    s.probe_ht_slots.resize(new_cap, 0);
    s.probe_ht_hash.resize(new_cap, 0);
    let mask = (new_cap - 1) as! u64;
    for i in 0..s.probe_kind.len {
        let h = probe_key_hash(s.probe_kind[i], probe_name(s, i));
        var pos = (h & mask) as! i64;
        while s.probe_ht_slots[pos] != 0 {
            pos = (((pos + 1) as! u64) & mask) as! i64;
        }
        s.probe_ht_slots[pos] = i + 1;
        s.probe_ht_hash[pos] = h;
    }
}

fn probe_ht_ensure(s: Sim&) {
    let need = (s.probe_kind.len + 1) * 2;
    if s.probe_ht_slots.len < need {
        var cap: i64 = if s.probe_ht_slots.len > 0 { s.probe_ht_slots.len } else { 32 };
        while cap < need { cap *= 2; }
        probe_ht_rehash(s, cap);
    }
}

fn probe_intern(s: Sim&, kind: u8, name: const u8[:]) -> i64 {
    probe_ht_ensure(s);
    let h = probe_key_hash(kind, name);
    let mask = (s.probe_ht_slots.len - 1) as! u64;
    var pos = (h & mask) as! i64;
    while s.probe_ht_slots[pos] != 0 {
        let idx = s.probe_ht_slots[pos] - 1;
        if s.probe_ht_hash[pos] == h && s.probe_kind[idx] == kind && probe_name(s, idx) == name {
            return idx;
        }
        pos = (((pos + 1) as! u64) & mask) as! i64;
    }
    let o = s.probe_bytes.len;
    s.probe_bytes.append(name);
    s.probe_off.push(o);
    s.probe_len.push(name.len);
    s.probe_kind.push(kind);
    s.probe_val.push(0);
    s.probe_pending.push(false);
    let new_idx = s.probe_kind.len - 1;
    s.probe_ht_slots[pos] = new_idx + 1;
    s.probe_ht_hash[pos] = h;
    return new_idx;
}

struct DecBuf {
    data: u8[24] = [0; 24],
    len:  i64    = 0,
}

// Allocation-free pure decimal formatting of `i64` into fixed value struct (safe for `INT64_MIN`!).
pure fn i64_to_dec(val: i64) -> DecBuf {
    var out = DecBuf {};
    var pos: i64 = 0;
    var u: u64 = 0;
    if val < 0 {
        out.data[0] = '-';
        pos = 1;
        u = 0 - (val as! u64);
    } else {
        u = val as! u64;
    }
    var tmp: u8[24] = [0; 24];
    var n: i64 = 0;
    if u == 0 {
        tmp[0] = '0';
        n = 1;
    } else {
        while u > 0 && n < 24 {
            tmp[n] = '0' + ((u % 10) as! u8);
            u = u / 10;
            n += 1;
        }
    }
    while n > 0 && pos < 24 {
        n -= 1;
        out.data[pos] = tmp[n];
        pos += 1;
    }
    out.len = pos;
    return out;
}

pure fn loc_site_eq(site: const u8[:], file: const u8[:], func: const u8[:], line: i64) -> bool {
    let p1 = file.len;
    let p2 = p1 + 1 + func.len;
    if site.len <= p2 + 1 { return false; }
    if site[..p1] != file || site[p1] != ':' { return false; }
    if site[p1 + 1..p2] != func || site[p2] != ':' { return false; }
    let d = i64_to_dec(line);
    return site[p2 + 1..] == d.data[..d.len];
}

pure fn fnv1a_loc_with_seed(seed: u64, file: const u8[:], func: const u8[:], line: i64) -> u64 {
    var h = seed;
    for c in file { h ^= c; h *= 0x100000001b3; }
    h ^= ':'; h *= 0x100000001b3;
    for c in func { h ^= c; h *= 0x100000001b3; }
    h ^= ':'; h *= 0x100000001b3;
    let d = i64_to_dec(line);
    for i in 0..d.len { h ^= d.data[i]; h *= 0x100000001b3; }
    return h;
}

pure fn fnv1a_loc_site(file: const u8[:], func: const u8[:], line: i64) -> u64 {
    return fnv1a_loc_with_seed(0xcbf29ce484222325, file, func, line);
}

fn probe_intern_loc(s: Sim&, loc: SrcLoc) -> i64 {
    probe_ht_ensure(s);
    let seed = (0xcbf29ce484222325 ^ (PROBE_FAULT as u64)) * 0x100000001b3;
    let h = fnv1a_loc_with_seed(seed, loc.file, loc.func, loc.line);
    let mask = (s.probe_ht_slots.len - 1) as! u64;
    var pos = (h & mask) as! i64;
    while s.probe_ht_slots[pos] != 0 {
        let idx = s.probe_ht_slots[pos] - 1;
        if s.probe_ht_hash[pos] == h && s.probe_kind[idx] == PROBE_FAULT &&
           loc_site_eq(probe_name(s, idx), loc.file, loc.func, loc.line) {
            return idx;
        }
        pos = (((pos + 1) as! u64) & mask) as! i64;
    }
    let o = s.probe_bytes.len;
    format(s.probe_bytes, loc.file, ":", loc.func, ":", loc.line);
    s.probe_off.push(o);
    s.probe_len.push(s.probe_bytes.len - o);
    s.probe_kind.push(PROBE_FAULT);
    s.probe_val.push(0);
    s.probe_pending.push(false);
    let new_idx = s.probe_kind.len - 1;
    s.probe_ht_slots[pos] = new_idx + 1;
    s.probe_ht_hash[pos] = h;
    return new_idx;
}

// ---- Named BUGGIFY Fault Injection (constant `false` in `--release`!) ----

fn register_fault(s: Sim&, site: const u8[:]) {
    if BUILD_RELEASE { return; }
    let _ = probe_intern(s, PROBE_FAULT, site);
}

fn fault(s: Sim&, site: const u8[:], ppm: i64 = 50000) -> bool {
    if BUILD_RELEASE { return false; }
    let idx = probe_intern(s, PROBE_FAULT, site);
    if !s.buggify_on || ppm <= 0 || s.swarm_bits <= 0 { return false; }
    let nbits: u64 = if s.swarm_bits > 64 { 64 } else { s.swarm_bits as u64 };
    let sh = fnv1a_bytes(site);
    let bit = (sh % nbits) as i64;
    if !swarm_enabled(s, bit) { return false; }
    let fired = ppm >= 1000000 || rand_range(s.prng, 1000000) < ppm;
    if fired {
        s.probe_val[idx] += 1;
        record_hash(s, hash_combine(sh, s.probe_val[idx] as! u64));
    }
    return fired;
}

// Caller-location named BUGGIFY fault (constant `false` in `--release`, 0 allocs on steady-state VOPR steps!).
inline fn fault_loc(s: Sim&, ppm: i64 = 50000, loc: SrcLoc = SrcLoc {}) -> bool {
    if BUILD_RELEASE { return false; }
    let idx = probe_intern_loc(s, loc);
    if !s.buggify_on || ppm <= 0 || s.swarm_bits <= 0 { return false; }
    let nbits: u64 = if s.swarm_bits > 64 { 64 } else { s.swarm_bits as u64 };
    let sh = fnv1a_loc_site(loc.file, loc.func, loc.line);
    let bit = (sh % nbits) as i64;
    if !swarm_enabled(s, bit) { return false; }
    let fired = ppm >= 1000000 || rand_range(s.prng, 1000000) < ppm;
    if fired {
        s.probe_val[idx] += 1;
        record_hash(s, hash_combine(sh, s.probe_val[idx] as! u64));
    }
    return fired;
}

// ---- Stage 38B F2: Unified Deterministic Fault Clock (`SimFaultClock`) ----
// Shared across `stdlib/sim.goose`, `stdlib/storage_sim.goose`, and `stdlib/spec.goose` ChaosDriver.
struct SimFaultClock {
    prng:            rng = rng { s: 0x9E3779B97F4A7C15 },
    now_ms:          i64 = 0,
    faults_injected: i64 = 0,
}

fn fault_clock_init(fc: SimFaultClock&, seed: u64 = 1, start_ms: i64 = 0) {
    fc.prng.s = if seed == 0 { 0x9E3779B97F4A7C15 } else { seed };
    fc.now_ms = start_ms;
    fc.faults_injected = 0;
}

fn fault_roll(fc: SimFaultClock&, ppm: i64) -> bool {
    if ppm <= 0 { return false; }
    let fired = ppm >= 1000000 || rand_range(fc.prng, 1000000) < ppm;
    if fired { fc.faults_injected += 1; }
    return fired;
}

fn fault_and_delay(fc: SimFaultClock&, ppm: i64, min_delay_ms: i64 = 0, max_delay_ms: i64 = 0) -> bool, i64 {
    var delay: i64 = min_delay_ms;
    if max_delay_ms > min_delay_ms {
        delay = min_delay_ms + rand_range(fc.prng, max_delay_ms - min_delay_ms + 1);
    }
    if delay > 0 { fc.now_ms += delay; }
    return fault_roll(fc, ppm), delay;
}

fn register_check(s: Sim&, name: const u8[:]) { let _ = probe_intern(s, PROBE_CHECK, name); }

fn check(s: Sim&, name: const u8[:], cond: bool) {
    let idx = probe_intern(s, PROBE_CHECK, name);
    s.probe_val[idx] += 1;
    if !cond {
        print("sim check failed: ", name, " seed=", s.seed, " step=", s.steps);
        abort("simulation check violated");
    }
}

fn verify_probe_nonzero(s: const Sim&, kind: u8, label: const u8[:]) -> bool {
    var ok = true;
    for i in 0..s.probe_kind.len {
        if s.probe_kind[i] == kind && s.probe_val[i] == 0 {
            print(label, probe_name(s, i));
            ok = false;
        }
    }
    return ok;
}

fn verify_fired(s: const Sim&) -> bool = verify_probe_nonzero(s, PROBE_CHECK, "sim vacuous check (0 fires): ");

fn register_sometimes(s: Sim&, name: const u8[:]) { let _ = probe_intern(s, PROBE_SOME, name); }

fn sometimes(s: Sim&, name: const u8[:], cond: bool) {
    let idx = probe_intern(s, PROBE_SOME, name);
    if cond { s.probe_val[idx] += 1; }
}

fn verify_sometimes(s: const Sim&) -> bool = verify_probe_nonzero(s, PROBE_SOME, "sim unreached sometimes property: ");

fn verify_faults(s: const Sim&) -> bool = verify_probe_nonzero(s, PROBE_FAULT, "sim unfired fault site: ");

fn monitor_expect(s: Sim&, name: const u8[:], timeout_ms: i64) {
    assert(timeout_ms >= 0);
    let idx = probe_intern(s, PROBE_MON, name);
    if !s.probe_pending[idx] {
        s.probe_pending[idx] = true;
        s.probe_val[idx] = s.now_ms + timeout_ms;
    }
}

fn monitor_satisfy(s: Sim&, name: const u8[:]) {
    let idx = probe_intern(s, PROBE_MON, name);
    s.probe_pending[idx] = false;
}

fn verify_monitors(s: const Sim&, require_settled: bool = true) -> bool {
    var ok = true;
    for i in 0..s.probe_kind.len {
        if s.probe_kind[i] == PROBE_MON && s.probe_pending[i] && (require_settled || s.now_ms > s.probe_val[i]) {
            print("sim liveness monitor violated: ", probe_name(s, i),
                  " now_ms=", s.now_ms, " deadline_ms=", s.probe_val[i]);
            ok = false;
        }
    }
    return ok;
}

fn report_coverage(s: const Sim&, out: u8[>..]&) {
    var n_chk: i64 = 0; var f_chk: i64 = 0;
    var n_som: i64 = 0; var f_som: i64 = 0;
    var n_flt: i64 = 0; var f_flt: i64 = 0;
    for i in 0..s.probe_kind.len {
        if s.probe_kind[i] == PROBE_CHECK { n_chk += 1; if s.probe_val[i] > 0 { f_chk += 1; } }
        else if s.probe_kind[i] == PROBE_SOME { n_som += 1; if s.probe_val[i] > 0 { f_som += 1; } }
        else if s.probe_kind[i] == PROBE_FAULT { n_flt += 1; if s.probe_val[i] > 0 { f_flt += 1; } }
    }
    format(out, "sim coverage: checks=", f_chk, "/", n_chk,
           " sometimes=", f_som, "/", n_som,
           " faults=", f_flt, "/", n_flt,
           " hash=", s.state_hash, "\n");
    for i in 0..s.probe_kind.len {
        let tag = if s.probe_kind[i] == PROBE_CHECK { "check" }
                  else if s.probe_kind[i] == PROBE_SOME { "sometimes" }
                  else if s.probe_kind[i] == PROBE_FAULT { "fault" }
                  else { "monitor" };
        format(out, "  [", tag, "] ", probe_name(s, i), " = ", s.probe_val[i], "\n");
    }
}

fn trace_record(s: Sim&, json_line: const u8[:]) {
    s.trace_buf.append(json_line);
    s.trace_buf.push('\n');
}

fn trace_flush(s: Sim&) -> bool {
    if s.trace_path.len == 0 { return true; }
    return write_file(s.trace_path, s.trace_buf);
}

// Flush trace/explore/determinism artifacts and enforce `--check-coverage` V4 probe checks.
fn finish(s: Sim&) -> bool {
    var ok = trace_flush(s);
    if s.explore_path.len > 0 {
        var ebuf: u8[>..] = [];
        for i in 0..s.sched_taken.len {
            if i > 0 { ebuf.push(','); }
            format(ebuf, s.sched_taken[i], "/", s.sched_arity[i]);
        }
        if !write_file(s.explore_path[..], ebuf[..]) { ok = false; }
    }
    if s.hash_out_path.len > 0 {
        var hbuf: u8[>..] = [];
        format(hbuf, s.state_hash);
        if !write_file(s.hash_out_path[..], hbuf[..]) { ok = false; }
    }
    if !verify_monitors(s, true) { ok = false; }
    if s.check_cov {
        var cov: u8[>..] = [];
        report_coverage(s, cov);
        print(cov[..]);
        if !verify_fired(s) { ok = false; }
        if !verify_sometimes(s) { ok = false; }
    }
    return ok;
}

// ---- Generic Failing-Seed & Operation-Sequence Delta Shrinkers ----

// Reverse-chronological 1-minimal delta shrinker over an op/fault sequence.
// `Run(ops)` returns `true` if PASS (no bug) and `false` if BUG REPRODUCED.
fn shrink_ops<Op, Run: fn(const Op[:]) -> bool>(src: const Op[:], out_min: Op[>..]&) -> bool {
    out_min.clear();
    for x in src { out_min.push(x); }
    if Run(out_min[..]) { return false; }

    var trial: Op[>..] = [];
    var progress = true;
    while progress && out_min.len > 0 {
        progress = false;
        let cur_n = out_min.len;
        for rskip in 0..cur_n {
            let skip = cur_n - 1 - rskip;
            trial.clear();
            for j in 0..cur_n {
                if j != skip { trial.push(out_min[j]); }
            }
            if !Run(trial[..]) {
                out_min.clear();
                for x in trial { out_min.push(x); }
                progress = true;
                break;
            }
        }
    }
    return true;
}

// Fast O(k * log N) Delta-Debugging (`ddmin`) shrinker for large traces (e.g. 50,000 -> <=5 ops in <2 ms).
// Uses overflow-free partitioning and is guaranteed 1-minimal on exit.
// `Run(ops)` returns `true` if PASS (no bug) and `false` if BUG REPRODUCED.
// Set `try_single_chunks = false` for stateful histories where dropping a prefix writer while keeping a
// suffix reader would create an artificial failure (complement-only reverse-chronological trimming!).
fn shrink_ops_ddmin<Op, Run: fn(const Op[:]) -> bool>(
    src: const Op[:], out_min: Op[>..]&, try_single_chunks: bool = true
) -> bool {
    out_min.clear();
    if src.len == 0 { return !Run(src); }
    for x in src { out_min.push(x); }
    if Run(out_min[..]) { return false; }

    var trial: Op[>..] = [];
    var n_chunks: i64 = 2;
    while out_min.len >= 2 {
        let cur_n = out_min.len;
        let parts = if n_chunks > cur_n { cur_n } else { n_chunks };
        let base = cur_n / parts;
        let rem = cur_n % parts;
        // Ceil chunking for `!try_single_chunks` places the shorter remainder at the tail so suffix noise
        // trims before splitting earlier writer/reader pairs (required by `linearize::shrink_counterexample`).
        let ceil_ch = (cur_n + parts - 1) / parts;
        var shrunk = false;

        // 1. Try single chunks in reverse order (tail bugs near LSN 50k collapse in log2(N) steps!).
        if try_single_chunks {
            var ri = parts - 1;
            while ri >= 0 {
                let lo = ri * base + min(ri, rem);
                let hi = lo + base + (if ri < rem { 1 } else { 0 });
                if lo < hi && hi - lo < cur_n {
                    if !Run(out_min[lo..hi]) {
                        let new_len = hi - lo;
                        if lo > 0 {
                            for j in 0..new_len { out_min[j] = out_min[lo + j]; }
                        }
                        out_min.pop_n(cur_n - new_len);
                        n_chunks = 2;
                        shrunk = true;
                        break;
                    }
                }
                ri -= 1;
            }
            if shrunk { continue; }
        }

        // 2. Try chunk complements (drop chunk `ci`) in reverse order.
        if parts > 2 || !try_single_chunks {
            var ci = parts - 1;
            while ci >= 0 {
                let lo = if try_single_chunks { ci * base + min(ci, rem) } else { ci * ceil_ch };
                let hi = if try_single_chunks {
                    lo + base + (if ci < rem { 1 } else { 0 })
                } else {
                    min(cur_n, lo + ceil_ch)
                };
                if lo < hi && hi - lo < cur_n {
                    trial.clear();
                    for j in 0..lo { trial.push(out_min[j]); }
                    for j in hi..cur_n { trial.push(out_min[j]); }
                    if !Run(trial[..]) {
                        out_min.clear();
                        for x in trial { out_min.push(x); }
                        n_chunks = if parts - 1 >= 2 { parts - 1 } else { 2 };
                        shrunk = true;
                        break;
                    }
                }
                ci -= 1;
            }
            if shrunk { continue; }
        }

        if parts >= cur_n { break; }
        n_chunks = if parts > cur_n / 2 { cur_n } else { parts * 2 };
    }
    if out_min.len == 1 && !Run(out_min[0..0]) {
        out_min.clear();
    }
    return true;
}

// Binary-search the minimal step count `k in 1..max_steps` at which `seed` fails (`Run(seed, k) == false`).
// Returns `-1` if `Run(seed, max_steps)` passes.
fn shrink_steps<Run: fn(u64, i64) -> bool>(seed: u64, max_steps: i64) -> i64 {
    if max_steps <= 0 || Run(seed, max_steps) { return -1; }
    var lo: i64 = 1;
    var hi: i64 = max_steps;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if !Run(seed, mid) { hi = mid; }
        else { lo = mid + 1; }
    }
    return lo;
}

// 53C-CAUSAL-CEX-V2: Shapiro (1982) Algorithmic Debugging Tree Centroid Bisection.
// Given a rooted tree (`parents[u] = parent of u`, `parents[root] = -1`) and monotone oracle
// `Oracle(u) -> bool` (`false` = buggy/failed, `true` = ok), locates the minimal failing node `u`
// (`!Oracle(u)` with every child `Oracle(c) == true`) in O(log N) oracle queries (`<= 14` on N=4096).
// Returns `-1` on invalid root or if `Oracle(root) == true`.
fn shapiro_next_gen(vis_gen: u32[>..]&, gen: u32&) -> u32 {
    if gen == 0xFFFFFFFF {
        for i in 0..vis_gen.len { vis_gen[i] = 0; }
        gen = 1;
    } else {
        gen += 1;
    }
    return gen;
}

fn shapiro_bisect_tree<Oracle: fn(i64) -> bool>(
    parents: const i32[:], root: i64, queries_out: i64&
) -> i64 {
    queries_out = 0;
    let n = parents.len;
    if n <= 0 || n > 0x7FFFFFFF || root < 0 || root >= n { return -1; }
    queries_out += 1;
    if Oracle(root) { return -1; }

    // Build flat child CSR `ch_off[0..n+1]`, `ch_dst[0..m]` in O(N).
    var deg: i64[>..] = [];
    deg.resize(n, 0);
    for u in 0..n {
        let p = parents[u] as i64;
        if u != root && p >= 0 && p < n { deg[p] += 1; }
    }
    var ch_off: i64[>..] = [];
    ch_off.resize(n + 1, 0);
    var acc: i64 = 0;
    for i in 0..n { ch_off[i] = acc; acc += deg[i]; }
    ch_off[n] = acc;
    var fill: i64[>..] = [];
    fill.resize(n, 0);
    for i in 0..n { fill[i] = ch_off[i]; }
    var ch_dst: i32[>..] = [];
    ch_dst.resize(acc, 0);
    for u in 0..n {
        let p = parents[u] as i64;
        if u != root && p >= 0 && p < n {
            ch_dst[fill[p]] = u as! i32;
            fill[p] += 1;
        }
    }

    // Mark only the tree component reachable from `root` as active (cycle/forest safe!).
    var active: u8[>..] = [];
    active.resize(n, 0);
    var order: i32[>..] = [];
    var sub_sz: i32[>..] = [];
    sub_sz.resize(n, 0);

    var vis_gen: u32[>..] = [];
    vis_gen.resize(n, 0);
    var gen: u32 = 1;
    active[root] = 1;
    vis_gen[root] = gen;
    order.push(root as! i32);
    var qh0: i64 = 0;
    while qh0 < order.len {
        let u = order[qh0] as i64;
        qh0 += 1;
        for ei in ch_off[u]..ch_off[u + 1] {
            let c = ch_dst[ei] as i64;
            if vis_gen[c] != gen {
                vis_gen[c] = gen;
                active[c] = 1;
                order.push(c as! i32);
            }
        }
    }

    var cur_root = root;
    loop {
        // BFS over active subtree rooted at `cur_root` -> reverse order gives exact bottom-up sizes.
        let g_bfs = shapiro_next_gen(vis_gen, gen);
        order.clear();
        order.push(cur_root as! i32);
        vis_gen[cur_root] = g_bfs;
        var qh: i64 = 0;
        while qh < order.len {
            let u = order[qh] as i64;
            qh += 1;
            for ei in ch_off[u]..ch_off[u + 1] {
                let c = ch_dst[ei] as i64;
                if active[c] != 0 && vis_gen[c] != g_bfs {
                    vis_gen[c] = g_bfs;
                    order.push(c as! i32);
                }
            }
        }
        let m = order.len;
        if m <= 1 { return cur_root; }
        var ri = m - 1;
        while ri >= 0 {
            let u = order[ri] as i64;
            var sz: i32 = 1;
            for ei in ch_off[u]..ch_off[u + 1] {
                let c = ch_dst[ei] as i64;
                if active[c] != 0 && vis_gen[c] == g_bfs { sz += sub_sz[c]; }
            }
            sub_sz[u] = sz;
            ri -= 1;
        }
        // Pick heavy-edge centroid `best != cur_root` minimizing worst-case remaining size `max(sz, m - sz)`.
        var best: i64 = order[1] as i64;
        var best_worst: i64 = m + 1;
        for oi in 1..m {
            let v = order[oi] as i64;
            let sz = sub_sz[v] as i64;
            let worst = if sz > m - sz { sz } else { m - sz };
            if worst < best_worst {
                best_worst = worst;
                best = v;
            }
        }
        queries_out += 1;
        if !Oracle(best) {
            cur_root = best;
        } else {
            // Prune `best`'s entire active subtree in O(|sub(best)|).
            let g_pr = shapiro_next_gen(vis_gen, gen);
            order.clear();
            order.push(best as! i32);
            active[best] = 0;
            vis_gen[best] = g_pr;
            var pqh: i64 = 0;
            while pqh < order.len {
                let u = order[pqh] as i64;
                pqh += 1;
                for ei in ch_off[u]..ch_off[u + 1] {
                    let c = ch_dst[ei] as i64;
                    if active[c] != 0 && vis_gen[c] != g_pr {
                        vis_gen[c] = g_pr;
                        active[c] = 0;
                        order.push(c as! i32);
                    }
                }
            }
        }
    }
}

// CP-204: Deterministic 1-thread `SimWorkerQueue<M>` fallback for `goose sim` & `wasm32`
// (same typed message discipline as `WorkerRef<M>` with zero OS threads!).
root struct SimWorkerQueue<M> {
    msgs: M[>..] = [],
    head: i64    = 0,
}

fn sim_worker_send<M>(q: SimWorkerQueue<M>&, msg: M) {
    q.msgs.push(msg);
}

pure fn sim_worker_pending<M>(q: const SimWorkerQueue<M>&) -> i64 {
    return if q.msgs.len > q.head { q.msgs.len - q.head } else { 0 };
}

fn sim_worker_step<M, F: fn(M)>(q: SimWorkerQueue<M>&) -> bool {
    if q.head >= q.msgs.len { return false; }
    let msg = q.msgs[q.head];
    q.head += 1;
    if q.head == q.msgs.len {
        q.msgs.clear();
        q.head = 0;
    } else if q.head >= 64 && q.head * 2 >= q.msgs.len {
        let rem = q.msgs.len - q.head;
        for i in 0..rem { q.msgs[i] = q.msgs[q.head + i]; }
        q.msgs.pop_n(q.head);
        q.head = 0;
    }
    F(msg);
    return true;
}

fn sim_worker_drain<M, F: fn(M)>(q: SimWorkerQueue<M>&, max_steps: i64 = 100000) -> i64 {
    var done: i64 = 0;
    while done < max_steps {
        let stepped = sim_worker_step(q) { m => F(m); };
        if !stepped { break; }
        done += 1;
    }
    return done;
}

// 53C-DST-LAW-SYNERGY: Zero-alloc Burckhardt PCT(d) bounded-preemption-depth concurrency scheduler.
// Copyable POD value struct (fits directly inside `gfork_opt::multiverse_hunt_pct` 64-slot snapshots):
// assigns random initial priorities in `[depth .. depth + n_tasks - 1]` and schedules `depth - 1`
// distinct sorted priority-drop points in `[0 .. max_steps)`, yielding P(find depth-d bug) >= 1/(n * k^(d-1)).
const PCT_MAX_TASKS: i64 = 32;
const PCT_MAX_DEPTH: i64 = 16;

struct PctScheduler {
    priorities:  i64[32] = [0; 32],
    drop_steps:  i64[16] = [0; 16],
    n_tasks:     i64     = 0,
    depth:       i64     = 1,
    max_steps:   i64     = 0,
    step:        i64     = 0,
    n_drops:     i64     = 0,
    next_drop_i: i64     = 0,
    preemptions: i64     = 0,
    last_task:   i64     = -1,
}

fn pct_init(p: PctScheduler&, n_tasks: i64, depth: i64, max_steps: i64, rng_s: u64&) -> bool {
    if n_tasks < 1 || n_tasks > PCT_MAX_TASKS || depth < 1 || depth > PCT_MAX_DEPTH || max_steps <= 0 {
        p = PctScheduler {};
        return false;
    }
    p = PctScheduler { n_tasks: n_tasks, depth: depth, max_steps: max_steps, last_task: -1, .. };
    for i in 0..n_tasks { p.priorities[i] = depth + i; }
    for i in 0..n_tasks {
        rng_s = mix64(rng_s + 0x9E3779B97F4A7C15);
        let j = i + ((rng_s % ((n_tasks - i) as! u64)) as i64);
        let tmp = p.priorities[i];
        p.priorities[i] = p.priorities[j];
        p.priorities[j] = tmp;
    }
    let nd = if depth - 1 < max_steps { depth - 1 } else { max_steps };
    p.n_drops = nd;
    for di in 0..nd {
        rng_s = mix64(rng_s + 0x9E3779B97F4A7C15);
        var k = (rng_s % (max_steps as! u64)) as i64;
        var tries: i64 = 0;
        while tries < max_steps {
            var dup = false;
            for prev in 0..di {
                if p.drop_steps[prev] == k { dup = true; break; }
            }
            if !dup { break; }
            k += 1;
            if k >= max_steps { k = 0; }
            tries += 1;
        }
        // Insertion-sort `k` into `drop_steps[0..di+1]`.
        var pos = di;
        while pos > 0 && p.drop_steps[pos - 1] > k {
            p.drop_steps[pos] = p.drop_steps[pos - 1];
            pos -= 1;
        }
        p.drop_steps[pos] = k;
    }
    return true;
}

// Selects the highest-priority runnable task in `runnable_mask` (`bit t == 1` => task `t` runnable),
// applies any scheduled PCT priority drop at `p.step`, and returns the chosen task id (or `-1` if none).
fn pct_next_task(p: PctScheduler&, runnable_mask: u32) -> i64 {
    if p.n_tasks <= 0 || p.n_tasks > PCT_MAX_TASKS { return -1; }
    let valid_mask: u32 = if p.n_tasks == 32 { 0xFFFFFFFF } else { ((1 as u32) << (p.n_tasks as! u32)) - 1 };
    let mask = runnable_mask & valid_mask;
    if mask == 0 { return -1; }
    var best: i64 = -1;
    var best_pri: i64 = -1;
    for t in 0..p.n_tasks {
        if ((mask >> (t as! u32)) & 1) != 0 && p.priorities[t] > best_pri {
            best_pri = p.priorities[t];
            best = t;
        }
    }
    if best < 0 { return -1; }
    if p.last_task >= 0 && p.last_task < p.n_tasks && best != p.last_task &&
       ((mask >> (p.last_task as! u32)) & 1) != 0 {
        p.preemptions += 1;
    }
    p.last_task = best;
    if p.next_drop_i >= 0 && p.next_drop_i < p.n_drops && p.next_drop_i < PCT_MAX_DEPTH &&
       p.step >= p.drop_steps[p.next_drop_i] {
        p.priorities[best] = p.n_drops - p.next_drop_i;
        p.next_drop_i += 1;
    }
    p.step += 1;
    return best;
}

// ============================================================================
// 54A-SIMPLEX-RV-DRIFT: Hostile-World Fault Profile (`0%` tax when off / `--release`)
// ============================================================================
// Composes directly with `sim::Sim` + existing `sim::verify_faults` (no duplicate fault-coverage helper!)
// to enforce non-vacuous deterministic fault injection across crash, fdatasync size-drop, EIO, and clock jumps.
struct HostileProfile {
    enabled:           bool = true,
    crash_ppm:         i64  = 100000, // 10% SIGKILL/crash injection per step
    drop_size_ppm:     i64  = 500000, // 50% fdatasync dirty-size drop on crash
    eio_write_ppm:     i64  = 50000,  // 5% transient write EIO
    eio_fsync_ppm:     i64  = 50000,  // 5% transient fsync EIO
    clock_jump_ppm:    i64  = 100000, // 10% deterministic clock jump
    min_crashes:       i64  = 10,     // fail-closed minimum SIGKILL cycles required
    max_clock_jump_ms: i64  = 5000,
}

pure fn hostile_profile_default() -> HostileProfile = HostileProfile {};

pure fn hostile_profile_off() -> HostileProfile = HostileProfile {
    enabled: false,
    crash_ppm: 0,
    drop_size_ppm: 0,
    eio_write_ppm: 0,
    eio_fsync_ppm: 0,
    clock_jump_ppm: 0,
    min_crashes: 0,
    max_clock_jump_ms: 0,
};

// Registers every enabled hostile fault site into `Sim`'s `PROBE_FAULT` table so
// `sim::verify_faults(s)` fails closed if any enabled fault class went unfired!
fn hostile_register_sites(s: Sim&, prof: const HostileProfile&) {
    if !prof.enabled || BUILD_RELEASE { return; }
    if prof.crash_ppm > 0      { register_fault(s, "hostile:crash"); }
    if prof.drop_size_ppm > 0  { register_fault(s, "hostile:drop_size"); }
    if prof.eio_write_ppm > 0  { register_fault(s, "hostile:eio_write"); }
    if prof.eio_fsync_ppm > 0  { register_fault(s, "hostile:eio_fsync"); }
    if prof.clock_jump_ppm > 0 && prof.max_clock_jump_ms > 0 { register_fault(s, "hostile:clock_jump"); }
}

inline fn hostile_fault(s: Sim&, prof: const HostileProfile&, site: const u8[:], ppm: i64) -> bool {
    if !prof.enabled || ppm <= 0 || BUILD_RELEASE { return false; }
    return fault(s, site, ppm);
}

fn hostile_maybe_clock_jump(s: Sim&, prof: const HostileProfile&) -> i64 {
    if !prof.enabled || prof.clock_jump_ppm <= 0 || prof.max_clock_jump_ms <= 0 || BUILD_RELEASE {
        return 0;
    }
    if !fault(s, "hostile:clock_jump", prof.clock_jump_ppm) { return 0; }
    let delta = 1 + rand_range(s.prng, 0, prof.max_clock_jump_ms);
    s.now_ms += delta;
    return delta;
}

pure fn hostile_site_fired(s: const Sim&, site: const u8[:]) -> bool {
    for i in 0..s.probe_kind.len {
        if s.probe_kind[i] == PROBE_FAULT && probe_name(s, i) == site {
            return s.probe_val[i] > 0;
        }
    }
    return false;
}

// Fail-closed hostile-world completion check: requires `crashes_done >= prof.min_crashes`,
// every enabled hostile fault class in `prof` fired >=1 time (even if `hostile_register_sites` was skipped),
// AND reuses `sim::verify_faults(s)` to verify 100% of registered fault sites fired.
fn hostile_verify(s: const Sim&, prof: const HostileProfile&, crashes_done: i64) -> bool {
    if !prof.enabled { return true; }
    if BUILD_RELEASE {
        print("hostile profile cannot be verified in --release build (BUGGIFY disabled)");
        return false;
    }
    if crashes_done < prof.min_crashes {
        print("hostile profile under-exercised crashes: ", crashes_done, " < ", prof.min_crashes);
        return false;
    }
    if prof.crash_ppm > 0 && !hostile_site_fired(s, "hostile:crash") { return false; }
    if prof.drop_size_ppm > 0 && !hostile_site_fired(s, "hostile:drop_size") { return false; }
    if prof.eio_write_ppm > 0 && !hostile_site_fired(s, "hostile:eio_write") { return false; }
    if prof.eio_fsync_ppm > 0 && !hostile_site_fired(s, "hostile:eio_fsync") { return false; }
    if prof.clock_jump_ppm > 0 && prof.max_clock_jump_ms > 0 && !hostile_site_fired(s, "hostile:clock_jump") { return false; }
    return verify_faults(s);
}
