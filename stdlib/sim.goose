// Deterministic simulation harness for `goose sim`.
//
// Provides:
//   - Seeded SplitMix64 PRNG (via `std::rng`; reads GOOSE_SIM_SEED / GOOSE_SIM_STEPS / GOOSE_SIM_TRACE)
//   - Virtual monotonic clock + deterministic min-heap event scheduler (`std::heap_push`/`heap_pop`)
//   - Deterministic fault injection (parts-per-million rate)
//   - V4 check fire counters, Stateright-style `sometimes` reachability, and bounded liveness monitors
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

root struct Sim {
    seed:           u64           = 1,
    prng:           rng           = rng { s: 1 },
    now_ms:         i64           = 0,
    steps:          i64           = 0,
    max_steps:      i64           = 1000,
    fault_rate_ppm: i64           = 0,
    next_seq:       i64           = 0,
    trace_path:     u8[>..]       = [],
    trace_buf:      u8[>..]       = [],
    events:         SimEvent[>..] = [],
    // Unified named probe table (V4 check fires, Stateright `sometimes` hits, P-style liveness monitors).
    probe_bytes:   u8[>..]   = [],
    probe_off:     i64[>..]  = [],
    probe_len:     i64[>..]  = [],
    probe_kind:    u8[>..]   = [],
    probe_val:     i64[>..]  = [], // fires / hits / deadline_ms
    probe_pending: bool[>..] = [],
}

pure fn ev_before(a: SimEvent, b: SimEvent) -> bool {
    a.at_ms < b.at_ms || (a.at_ms == b.at_ms && a.seq < b.seq)
}

fn init_seed(s: Sim&, seed: u64, max_steps: i64) {
    s.seed = seed;
    s.prng.s = if seed == 0 { 0x9e3779b97f4a7c15 } else { seed };
    s.now_ms = 0;
    s.steps = 0;
    s.max_steps = max_steps;
    s.fault_rate_ppm = 0;
    s.next_seq = 0;
    s.trace_path.clear();
    s.trace_buf.clear();
    s.events.clear();
    s.probe_bytes.clear();
    s.probe_off.clear();
    s.probe_len.clear();
    s.probe_kind.clear();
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
}

fn next_u64(s: Sim&) -> u64 { return rand_u64(s.prng); }

fn next_range(s: Sim&, lo: i64, hi: i64) -> i64 {
    assert(hi > lo);
    return rand_range(s.prng, lo, hi - lo);
}

fn inject_fault(s: Sim&) -> bool {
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

fn probe_name(s: const Sim&, i: i64) -> const u8[:] {
    let o = s.probe_off[i];
    return s.probe_bytes[o..o + s.probe_len[i]];
}

fn probe_intern(s: Sim&, kind: u8, name: const u8[:]) -> i64 {
    for i in 0..s.probe_kind.len {
        if s.probe_kind[i] == kind && probe_name(s, i) == name { return i; }
    }
    let o = s.probe_bytes.len;
    s.probe_bytes.append(name);
    s.probe_off.push(o);
    s.probe_len.push(name.len);
    s.probe_kind.push(kind);
    s.probe_val.push(0);
    s.probe_pending.push(false);
    return s.probe_kind.len - 1;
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

fn verify_fired(s: Sim&) -> bool {
    var ok = true;
    for i in 0..s.probe_kind.len {
        if s.probe_kind[i] == PROBE_CHECK && s.probe_val[i] == 0 {
            print("sim vacuous check (0 fires): ", probe_name(s, i));
            ok = false;
        }
    }
    return ok;
}

fn register_sometimes(s: Sim&, name: const u8[:]) { let _ = probe_intern(s, PROBE_SOME, name); }

fn sometimes(s: Sim&, name: const u8[:], cond: bool) {
    let idx = probe_intern(s, PROBE_SOME, name);
    if cond { s.probe_val[idx] += 1; }
}

fn verify_sometimes(s: Sim&) -> bool {
    var ok = true;
    for i in 0..s.probe_kind.len {
        if s.probe_kind[i] == PROBE_SOME && s.probe_val[i] == 0 {
            print("sim unreached sometimes property: ", probe_name(s, i));
            ok = false;
        }
    }
    return ok;
}

fn monitor_expect(s: Sim&, name: const u8[:], timeout_ms: i64) {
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

fn verify_monitors(s: Sim&, require_settled: bool = true) -> bool {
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

fn trace_record(s: Sim&, json_line: const u8[:]) {
    s.trace_buf.append(json_line);
    s.trace_buf.push('\n');
}

fn trace_flush(s: Sim&) -> bool {
    if s.trace_path.len == 0 { return true; }
    return write_file(s.trace_path, s.trace_buf);
}
