// Mechanical Sympathy Tier A-Tooling: ILP / MLP prefetch pipeline, `#align(128)`
// cooperative shard-local `SingleFlight` request coalescing, and O(1)-rotating
// 2-generation `time::MonoNs` `RollingSet` (0 allocs after init, SimClock-safe).
import std, time;

namespace ilp;

const PREFETCH_DIST: i64 = 8;

// 8-in-flight software-pipelined hash-bucket / table prefetching for batched lookups.
// Issues `prefetch_read(..., 2)` (T1/L2) 8 steps ahead and calls trailing block `F(i)`
// for each item (zero overhead via monomorphization).
fn prefetch_pipeline<F>(hashes: const u64[:], slots: const i64[:]) {
    let n = slots.len;
    let hlen = hashes.len;
    if n <= 0 || hlen <= 0 { return; }
    let warm = min(PREFETCH_DIST, n);
    for w in 0..warm {
        let s = slots[w];
        let cs = select(s >= 0 && s < hlen, s, 0);
        prefetch_read(hashes[cs], 2);
    }
    for i in 0..n {
        let pf = i + PREFETCH_DIST;
        if pf < n {
            let ps = slots[pf];
            let pcs = select(ps >= 0 && ps < hlen, ps, 0);
            prefetch_read(hashes[pcs], 2);
        }
        F(i);
    }
}

// 8-in-flight software-pipelined gather over `table` using `prefetch_pipeline` and
// branchless `select` clamping (zero duplicate loop).
fn prefetch_gather_u64(table: const u64[:], indices: const i64[:], out: u64[:]) {
    let n = min(indices.len, out.len);
    let tlen = table.len;
    if n <= 0 { return; }
    if tlen <= 0 {
        for i in 0..n { out[i] = 0; }
        return;
    }
    prefetch_pipeline(table, indices[..n]) { i =>
        let idx = indices[i];
        let ok = idx >= 0 && idx < tlen;
        let safe_idx = select(ok, idx, 0);
        out[i] = select(ok, table[safe_idx], 0);
    };
}

// ---- `#align(128)` Cooperative Shard-Local SingleFlight Coalescer ----
// Each flight slot occupies its own 128-byte cache-line pair with acquire/release state
// visibility. Uses collision-safe linear probing across all 64 slots so concurrent
// in-flight keys never clobber each other; intended for shard-local / event-loop
// cooperative coalescing (single-owner shard thread).
const SF_SLOTS: i64 = 64;
const SF_IDLE:  u64 = 0;
const SF_RUN:   u64 = 1;
const SF_DONE:  u64 = 2;

#align(128)
struct FlightSlot {
    state:   u64 = 0, // 0=idle, 1=leader running, 2=result ready (protected until sf_reset)
    key_h:   u64 = 0,
    val:     i64 = 0,
    waiters: i64 = 0,
    epoch:   u64 = 0,
}

struct SingleFlight {
    slots:     FlightSlot[64] = [FlightSlot {}; 64],
    coalesced: i64            = 0,
    leaders:   i64            = 0,
}

fn single_flight_new() -> SingleFlight {
    return SingleFlight {};
}

// Begins or joins an in-flight computation for `key_hash`.
// Returns `(slot_idx, is_leader)`:
//   - `is_leader == true` and `slot_idx >= 0`: caller owns the flight and MUST call `sf_finish` + `sf_reset`.
//   - `is_leader == true` and `slot_idx == -1`: all 64 slots busy; run uncoalesced without clobbering.
//   - `is_leader == false`: coalesced onto existing in-flight leader at `slot_idx`.
fn sf_begin(sf: SingleFlight&, key_hash: u64) -> i64, bool {
    let base = (key_hash & 63) as! i64;
    var first_idle: i64 = -1;
    for step in 0..SF_SLOTS {
        let idx = (base + step) & 63;
        let st = atomic_detail::load_u64(sf.slots[idx].state);
        if st == SF_RUN && sf.slots[idx].key_h == key_hash {
            sf.slots[idx].waiters += 1;
            sf.coalesced += 1;
            return idx, false;
        }
        if st == SF_IDLE && first_idle < 0 { first_idle = idx; }
    }
    if first_idle < 0 {
        sf.leaders += 1;
        return -1, true;
    }
    sf.slots[first_idle].key_h = key_hash;
    sf.slots[first_idle].val = 0;
    sf.slots[first_idle].waiters = 0;
    sf.slots[first_idle].epoch += 1;
    atomic_detail::store_u64(sf.slots[first_idle].state, SF_RUN);
    sf.leaders += 1;
    return first_idle, true;
}

fn sf_finish(sf: SingleFlight&, slot_idx: i64, val: i64) {
    if slot_idx < 0 || slot_idx >= SF_SLOTS { return; }
    sf.slots[slot_idx].val = val;
    atomic_detail::store_u64(sf.slots[slot_idx].state, SF_DONE);
}

fn sf_value(sf: const SingleFlight&, slot_idx: i64) -> i64, bool {
    if slot_idx < 0 || slot_idx >= SF_SLOTS { return 0, false; }
    let st = atomic_detail::load_u64(sf.slots[slot_idx].state);
    if st != SF_DONE { return 0, false; }
    return sf.slots[slot_idx].val, true;
}

fn sf_reset(sf: SingleFlight&, slot_idx: i64) {
    if slot_idx < 0 || slot_idx >= SF_SLOTS { return; }
    sf.slots[slot_idx].waiters = 0;
    sf.slots[slot_idx].key_h = 0;
    atomic_detail::store_u64(sf.slots[slot_idx].state, SF_IDLE);
}

// ---- O(1)-Rotating 2-Generation `time::MonoNs` RollingSet (0 allocs after init) ----
// Tracks seen 64-bit hashes (rate-limit tokens, idempotency / DPoP `jti` replay keys)
// across `[window_ns, 2 * window_ns]` using two alternating generation-tagged tables
// (power-of-two capacity up to `RS_MAX_CAP = 1048576` slots per bank).
// Rotation flips `cur_bank` and increments `gen` in O(1) with zero copying or heap churn.
// Fail-closed: never silently evicts active replay-protection entries when saturated.
const RS_MAX_CAP: i64 = 1048576;

root struct RollingSet {
    window_ns:    i64      = 60000000000,
    cap:          i64      = 0,
    mask:         i64      = 0,
    cur_start_ns: i64      = 0,
    cur_bank:     i64      = 0,
    gen:          u64      = 1,
    keys0:        u64[>..] = [],
    gen0:         u64[>..] = [],
    keys1:        u64[>..] = [],
    gen1:         u64[>..] = [],
    active_count: i64      = 0,
    prev_count:   i64      = 0,
}

pure fn next_pow2_i64(n: i64) -> i64 {
    var p: i64 = 16;
    while p < n && p < RS_MAX_CAP { p <<= 1; }
    return p;
}

fn rolling_set_init(rs: RollingSet&, capacity: i64, window_ns: i64, start_ns: time::MonoNs) {
    let bounded = clamp(capacity, 8, RS_MAX_CAP / 2);
    let cap = next_pow2_i64(bounded * 2);
    rs.window_ns = max(window_ns, 1);
    rs.cap = cap;
    rs.mask = cap - 1;
    rs.cur_start_ns = start_ns.ns;
    rs.cur_bank = 0;
    rs.gen = 1;
    rs.active_count = 0;
    rs.prev_count = 0;
    rs.keys0.clear();
    rs.keys0.resize(cap, 0);
    rs.gen0.clear();
    rs.gen0.resize(cap, 0);
    rs.keys1.clear();
    rs.keys1.resize(cap, 0);
    rs.gen1.clear();
    rs.gen1.resize(cap, 0);
}

fn rolling_maybe_rotate(rs: RollingSet&, now: time::MonoNs) {
    if rs.cap <= 0 || now.ns <= rs.cur_start_ns { return; }
    // Safe subtraction: handle negative `cur_start_ns` without signed `i64` overflow.
    if rs.cur_start_ns < 0 && now.ns > 9223372036854775807 + rs.cur_start_ns {
        rs.gen += 2;
        rs.active_count = 0;
        rs.prev_count = 0;
        rs.cur_start_ns = now.ns;
        return;
    }
    let dt = now.ns - rs.cur_start_ns;
    if dt < rs.window_ns { return; }
    if (dt / 2) >= rs.window_ns {
        rs.gen += 2;
        rs.active_count = 0;
        rs.prev_count = 0;
        rs.cur_start_ns = now.ns;
        return;
    }
    rs.cur_bank = 1 - rs.cur_bank;
    rs.prev_count = rs.active_count;
    rs.gen += 1;
    rs.active_count = 0;
    rs.cur_start_ns += rs.window_ns;
}

pure fn rs_probe_contains(keys: const u64[:], gens: const u64[:], cap: i64, mask: i64, target_gen: u64, h: u64) -> bool {
    var idx = (h as! i64) & mask;
    for _ in 0..cap {
        if gens[idx] != target_gen { return false; }
        if keys[idx] == h { return true; }
        idx = (idx + 1) & mask;
    }
    return false;
}

fn rolling_contains(rs: RollingSet&, h: u64, now: time::MonoNs) -> bool {
    if rs.cap <= 0 { return false; }
    rolling_maybe_rotate(rs, now);
    if rs.cur_bank == 0 {
        if rs_probe_contains(rs.keys0[..], rs.gen0[..], rs.cap, rs.mask, rs.gen, h) { return true; }
        if rs.gen > 1 && rs_probe_contains(rs.keys1[..], rs.gen1[..], rs.cap, rs.mask, rs.gen - 1, h) { return true; }
    } else {
        if rs_probe_contains(rs.keys1[..], rs.gen1[..], rs.cap, rs.mask, rs.gen, h) { return true; }
        if rs.gen > 1 && rs_probe_contains(rs.keys0[..], rs.gen0[..], rs.cap, rs.mask, rs.gen - 1, h) { return true; }
    }
    return false;
}

fn rs_bank_insert(keys: u64[:], gens: u64[:], cap: i64, mask: i64, gen: u64, h: u64) -> bool {
    var idx = (h as! i64) & mask;
    for _ in 0..cap {
        if gens[idx] != gen {
            keys[idx] = h;
            gens[idx] = gen;
            return true;
        }
        if keys[idx] == h { return false; }
        idx = (idx + 1) & mask;
    }
    // Fail-closed: table is full; never silently overwrite active replay-protection keys.
    return false;
}

// Inserts `h` if not already present in the current or previous window.
// Returns `true` if `h` is newly inserted (not a replay and table has capacity),
// `false` if already seen (replay) or table is uninitialized/saturated (fail-closed).
fn rolling_insert(rs: RollingSet&, h: u64, now: time::MonoNs) -> bool {
    if rs.cap <= 0 { return false; }
    if rolling_contains(rs, h, now) { return false; }
    if rs.active_count >= rs.cap { return false; }
    let inserted = if rs.cur_bank == 0 {
        rs_bank_insert(rs.keys0[..], rs.gen0[..], rs.cap, rs.mask, rs.gen, h)
    } else {
        rs_bank_insert(rs.keys1[..], rs.gen1[..], rs.cap, rs.mask, rs.gen, h)
    };
    if inserted { rs.active_count += 1; }
    return inserted;
}
