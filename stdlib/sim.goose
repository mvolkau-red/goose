// Deterministic simulation harness for `goose sim`.
//
// Provides:
//   - Seeded SplitMix64 PRNG (reads GOOSE_SIM_SEED / GOOSE_SIM_STEPS / GOOSE_SIM_TRACE)
//   - Virtual monotonic clock + deterministic baton event scheduler
//   - Deterministic fault injection (parts-per-million rate)
//   - V4 check fire counters: checks must fire at least once (`verify_fired`)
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

root struct Sim {
    seed:           u64     = 1,
    rng_state:      u64     = 1,
    now_ms:         i64     = 0,
    steps:          i64     = 0,
    max_steps:      i64     = 1000,
    fault_rate_ppm: i64     = 0,
    next_seq:       i64     = 0,
    trace_path:     u8[>..] = [],
    trace_buf:      u8[>..] = [],
    // Binary min-heap event queue (O(log N) schedule/pop, O(pending) RAM, deterministic FIFO tie-break)
    events: SimEvent[>..] = [],
    // V4 check fire counters (flat byte pool for names)
    check_name_bytes: u8[>..]  = [],
    check_name_off:   i64[>..] = [],
    check_name_len:   i64[>..] = [],
    check_fires:      i64[>..] = [],
    // Stateright-style `sometimes` reachability counters
    some_name_bytes: u8[>..]  = [],
    some_name_off:   i64[>..] = [],
    some_name_len:   i64[>..] = [],
    some_hits:       i64[>..] = [],
    // P-style bounded-time liveness monitors (expect by deadline_ms, satisfy clears)
    mon_name_bytes: u8[>..]   = [],
    mon_name_off:   i64[>..]  = [],
    mon_name_len:   i64[>..]  = [],
    mon_deadline:   i64[>..]  = [],
    mon_pending:    bool[>..] = [],
}

pure fn ev_before(a: SimEvent, b: SimEvent) -> bool {
    a.at_ms < b.at_ms || (a.at_ms == b.at_ms && a.seq < b.seq)
}

fn init_seed(s: Sim&, seed: u64, max_steps: i64) {
    s.seed = seed;
    s.rng_state = if seed == 0 { 0x9e3779b97f4a7c15 } else { seed };
    s.now_ms = 0;
    s.steps = 0;
    s.max_steps = max_steps;
    s.fault_rate_ppm = 0;
    s.next_seq = 0;
    s.trace_path.clear();
    s.trace_buf.clear();
    s.events.clear();
    s.check_name_bytes.clear();
    s.check_name_off.clear();
    s.check_name_len.clear();
    s.check_fires.clear();
    s.some_name_bytes.clear();
    s.some_name_off.clear();
    s.some_name_len.clear();
    s.some_hits.clear();
    s.mon_name_bytes.clear();
    s.mon_name_off.clear();
    s.mon_name_len.clear();
    s.mon_deadline.clear();
    s.mon_pending.clear();
}

// Initialize from `goose sim` environment variables.
fn init(s: Sim&) {
    var seed_buf: u8[>..] = [];
    var seed:     u64     = 1;
    if env("GOOSE_SIM_SEED", seed_buf) {
        let v, ok = parse_uint(seed_buf);
        if ok { seed = v; }
    }
    var steps_buf: u8[>..] = [];
    var max_steps: i64     = 1000;
    if env("GOOSE_SIM_STEPS", steps_buf) {
        let v, ok = parse_int(steps_buf);
        if ok { max_steps = v; }
    }
    init_seed(s, seed, max_steps);
    var trace_buf: u8[>..] = [];
    if env("GOOSE_SIM_TRACE", trace_buf) {
        s.trace_path.append(trace_buf);
    }
}

fn next_u64(s: Sim&) -> u64 {
    s.rng_state += 0x9e3779b97f4a7c15;
    var z = s.rng_state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
    return z ^ (z >> 31);
}

fn next_range(s: Sim&, lo: i64, hi: i64) -> i64 {
    assert(hi > lo);
    let span = (hi as! u64) - (lo as! u64);
    let off = next_u64(s) % span;
    return ((lo as! u64) + off) as! i64;
}

fn inject_fault(s: Sim&) -> bool {
    if s.fault_rate_ppm <= 0 { return false; }
    if s.fault_rate_ppm >= 1000000 { return true; }
    return ((next_u64(s) % 1000000) as! i64) < s.fault_rate_ppm;
}

fn schedule(s: Sim&, delay_ms: i64, actor: i64, kind: i64, payload: i64) {
    assert(delay_ms >= 0);
    let ev = SimEvent {
        at_ms:   s.now_ms + delay_ms,
        seq:     s.next_seq,
        actor:   actor,
        kind:    kind,
        payload: payload,
    };
    s.next_seq += 1;
    var i = s.events.len;
    s.events.push(ev);
    while i > 0 {
        let p = (i - 1) >> 1;
        if !ev_before(s.events[i], s.events[p]) { break; }
        let tmp = s.events[p];
        s.events[p] = s.events[i];
        s.events[i] = tmp;
        i = p;
    }
}

fn next_event(s: Sim&, out_actor: i64&, out_kind: i64&, out_payload: i64&) -> bool {
    if s.steps >= s.max_steps || s.events.len == 0 { return false; }
    let best = s.events[0];
    let last = s.events.len - 1;
    if last > 0 {
        s.events[0] = s.events[last];
        s.events.pop();
        var i: i64 = 0;
        let n = s.events.len;
        loop {
            let l = i * 2 + 1;
            if l >= n { break; }
            var m = l;
            let r = l + 1;
            if r < n && ev_before(s.events[r], s.events[l]) { m = r; }
            if !ev_before(s.events[m], s.events[i]) { break; }
            let tmp = s.events[i];
            s.events[i] = s.events[m];
            s.events[m] = tmp;
            i = m;
        }
    } else {
        s.events.pop();
    }
    s.now_ms = best.at_ms;
    s.steps += 1;
    out_actor = best.actor;
    out_kind = best.kind;
    out_payload = best.payload;
    return true;
}

fn find_or_add_check(s: Sim&, name: const u8[:]) -> i64 {
    var i: i64 = 0;
    while i < s.check_name_off.len {
        let off = s.check_name_off[i];
        let n = s.check_name_len[i];
        if s.check_name_bytes[off..off + n] == name { return i; }
        i += 1;
    }
    let off = s.check_name_bytes.len;
    s.check_name_bytes.append(name);
    s.check_name_off.push(off);
    s.check_name_len.push(name.len);
    s.check_fires.push(0);
    return s.check_name_off.len - 1;
}

// Pre-register a check name so `verify_fired` rejects 0-fire vacuous runs.
fn register_check(s: Sim&, name: const u8[:]) {
    let _ = find_or_add_check(s, name);
}

// Record a check firing and assert `cond`.
fn check(s: Sim&, name: const u8[:], cond: bool) {
    let idx = find_or_add_check(s, name);
    s.check_fires[idx] += 1;
    if !cond {
        print("sim check failed: ", name, " seed=", s.seed, " step=", s.steps);
        abort("simulation check violated");
    }
}

// V4: every registered check must fire at least once.
fn verify_fired(s: Sim&) -> bool {
    var ok = true;
    var i: i64 = 0;
    while i < s.check_name_off.len {
        if s.check_fires[i] == 0 {
            let off = s.check_name_off[i];
            let n = s.check_name_len[i];
            print("sim vacuous check (0 fires): ", s.check_name_bytes[off..off + n]);
            ok = false;
        }
        i += 1;
    }
    return ok;
}

fn find_or_add_sometimes(s: Sim&, name: const u8[:]) -> i64 {
    for i in 0..s.some_name_off.len {
        let off = s.some_name_off[i];
        let n = s.some_name_len[i];
        if s.some_name_bytes[off..off + n] == name { return i; }
    }
    let off = s.some_name_bytes.len;
    s.some_name_bytes.append(name);
    s.some_name_off.push(off);
    s.some_name_len.push(name.len);
    s.some_hits.push(0);
    return s.some_name_off.len - 1;
}

// Pre-register a Stateright-style reachability property (`sometimes`).
fn register_sometimes(s: Sim&, name: const u8[:]) {
    let _ = find_or_add_sometimes(s, name);
}

// Record that an interesting system state `cond` was reached.
fn sometimes(s: Sim&, name: const u8[:], cond: bool) {
    let idx = find_or_add_sometimes(s, name);
    if cond { s.some_hits[idx] += 1; }
}

// Fails if any registered `sometimes` property was never reached (catches vacuous safety).
fn verify_sometimes(s: Sim&) -> bool {
    var ok = true;
    for i in 0..s.some_name_off.len {
        if s.some_hits[i] == 0 {
            let off = s.some_name_off[i];
            let n = s.some_name_len[i];
            print("sim unreached sometimes property: ", s.some_name_bytes[off..off + n]);
            ok = false;
        }
    }
    return ok;
}

fn find_or_add_monitor(s: Sim&, name: const u8[:]) -> i64 {
    for i in 0..s.mon_name_off.len {
        let off = s.mon_name_off[i];
        let n = s.mon_name_len[i];
        if s.mon_name_bytes[off..off + n] == name { return i; }
    }
    let off = s.mon_name_bytes.len;
    s.mon_name_bytes.append(name);
    s.mon_name_off.push(off);
    s.mon_name_len.push(name.len);
    s.mon_deadline.push(0);
    s.mon_pending.push(false);
    return s.mon_name_off.len - 1;
}

// P-style bounded-time liveness monitor: `name` must be satisfied within `timeout_ms`.
fn monitor_expect(s: Sim&, name: const u8[:], timeout_ms: i64) {
    let idx = find_or_add_monitor(s, name);
    if !s.mon_pending[idx] {
        s.mon_pending[idx] = true;
        s.mon_deadline[idx] = s.now_ms + timeout_ms;
    }
}

fn monitor_satisfy(s: Sim&, name: const u8[:]) {
    let idx = find_or_add_monitor(s, name);
    s.mon_pending[idx] = false;
}

// Checks that no liveness monitor is pending past its deadline (or left unsatisfied at end).
fn verify_monitors(s: Sim&, require_settled: bool = true) -> bool {
    var ok = true;
    for i in 0..s.mon_name_off.len {
        if s.mon_pending[i] && (require_settled || s.now_ms > s.mon_deadline[i]) {
            let off = s.mon_name_off[i];
            let n = s.mon_name_len[i];
            print("sim liveness monitor violated: ", s.mon_name_bytes[off..off + n],
                  " now_ms=", s.now_ms, " deadline_ms=", s.mon_deadline[i]);
            ok = false;
        }
    }
    return ok;
}

fn trace_record(s: Sim&, json_line: const u8[:]) {
    s.trace_buf.append(json_line);
    s.trace_buf.push('\n');
}

fn trace_flush(s: Sim&) -> bool {
    if s.trace_path.len == 0 { return true; }
    return write_file(s.trace_path, s.trace_buf);
}
