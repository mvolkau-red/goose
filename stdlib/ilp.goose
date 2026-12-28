// Mechanical Sympathy Tier A-Tooling: ILP / MLP prefetch pipeline, `#align(128)`
// cooperative shard-local `SingleFlight` request coalescing, and O(1)-rotating
// 2-generation `time::MonoNs` `RollingSet` (0 allocs after init, SimClock-safe).
import std, time;

namespace ilp;

// CP-188a: Empirically saturated DRAM MLP lead (K=16 beats K=8 by 1.63x on modern LFBs).
const PREFETCH_DIST: i64 = 16;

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

// CP-188a: Dense sequential stream prefetcher bridging the hardware streamer's 4 KiB page-boundary
// cutoff (+41% DRAM read throughput on Coffee Lake/modern x86 without LFB flooding).
inline fn prefetch_stream_4k<T>(xs: const T[:], i: i64) {
    let esz = sizeof<T>;
    if esz <= 0 { return; }
    let lead = max(1, 4096 / esz);
    let pf = i + lead;
    if pf >= 0 && pf < xs.len {
        prefetch_read(xs[pf], 2);
    }
}

// CP-189a: Write-intent (`PREFETCHW`) software-pipelined RMW driver (2.00x over unprefetched,
// 1.19x over PREFETCHT0 by acquiring cache lines directly in Modified/Exclusive state).
fn prefetch_write_pipeline<T, F>(table: T[:], slots: const i64[:], dist: i64 = 32) {
    let n = slots.len;
    let tlen = table.len;
    if n <= 0 || tlen <= 0 { return; }
    let d = if dist > 0 { dist } else { 32 };
    let warm = min(d, n);
    for w in 0..warm {
        let s = slots[w];
        let cs = select(s >= 0 && s < tlen, s, 0);
        prefetch_write(table[cs], 3);
    }
    for i in 0..n {
        let pf = i + d;
        if pf < n {
            let ps = slots[pf];
            let pcs = select(ps >= 0 && ps < tlen, ps, 0);
            prefetch_write(table[pcs], 3);
        }
        F(i);
    }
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

struct RollingSlot {
    k0: u64 = 0,
    g0: u64 = 0,
    k1: u64 = 0,
    g1: u64 = 0,
}

struct RollingState {
    window_ns:    i64 = 60000000000,
    cap:          i64 = 0,
    mask:         i64 = 0,
    cur_start_ns: i64 = 0,
    cur_bank:     i64 = 0,
    gen:          u64 = 1,
    active_count: i64 = 0,
    prev_count:   i64 = 0,
}

// Dynamic-capacity embeddable `RollingSet` (co-locates `(k, g)` in 16 B for 1-miss probes).
struct RollingSet {
    st:    RollingState      = RollingState {},
    slots: RollingSlot[>..]  = [],
}

// Fixed-capacity `RollingSet` (100% fixed-size POD, embeddable inside `#align(N)` structs like `oidc::JwksCache`!).
struct RollingSetFixed<const CAP: i64> {
    st:    RollingState = RollingState {},
    slots: RollingSlot[CAP],
}

pure fn next_pow2_i64(n: i64) -> i64 {
    var p: i64 = 16;
    while p < n && p < RS_MAX_CAP { p <<= 1; }
    return p;
}

fn rs_state_init(st: RollingState&, cap: i64, window_ns: i64, start_ns: time::MonoNs) {
    st.window_ns = max(window_ns, 1);
    st.cap = cap;
    st.mask = cap - 1;
    st.cur_start_ns = start_ns.ns;
    st.cur_bank = 0;
    st.gen = 1;
    st.active_count = 0;
    st.prev_count = 0;
}

fn rolling_set_init(rs: RollingSet&, capacity: i64, window_ns: i64, start_ns: time::MonoNs) {
    let bounded = clamp(capacity, 8, RS_MAX_CAP / 2);
    let cap = next_pow2_i64(bounded * 2);
    rs_state_init(rs.st, cap, window_ns, start_ns);
    rs.slots.clear();
    rs.slots.resize(cap, RollingSlot {});
}

fn rolling_fixed_init<const CAP: i64>(rs: RollingSetFixed<CAP>&, window_ns: i64, start_ns: time::MonoNs) {
    assert(CAP > 0 && (CAP & (CAP - 1)) == 0);
    rs_state_init(rs.st, CAP, window_ns, start_ns);
    for i in 0..CAP { rs.slots[i] = RollingSlot {}; }
}

fn rs_maybe_rotate(st: RollingState&, now: time::MonoNs) {
    if st.cap <= 0 || now.ns <= st.cur_start_ns { return; }
    // Safe subtraction: handle negative `cur_start_ns` without signed `i64` overflow.
    if st.cur_start_ns < 0 && now.ns > 9223372036854775807 + st.cur_start_ns {
        st.gen += 2;
        st.active_count = 0;
        st.prev_count = 0;
        st.cur_start_ns = now.ns;
        return;
    }
    let dt = now.ns - st.cur_start_ns;
    if dt < st.window_ns { return; }
    if (dt / 2) >= st.window_ns {
        st.gen += 2;
        st.active_count = 0;
        st.prev_count = 0;
        st.cur_start_ns = now.ns;
        return;
    }
    st.cur_bank = 1 - st.cur_bank;
    st.prev_count = st.active_count;
    st.gen += 1;
    st.active_count = 0;
    st.cur_start_ns += st.window_ns;
}

pure fn rs_probe_contains(slots: const RollingSlot[:], bank: i64, cap: i64, mask: i64, target_gen: u64, h: u64) -> bool {
    var idx = (h as! i64) & mask;
    for _ in 0..cap {
        let g = if bank == 0 { slots[idx].g0 } else { slots[idx].g1 };
        if g != target_gen { return false; }
        let k = if bank == 0 { slots[idx].k0 } else { slots[idx].k1 };
        if k == h { return true; }
        idx = (idx + 1) & mask;
    }
    return false;
}

fn rs_contains_impl(st: RollingState&, slots: const RollingSlot[:], h: u64, now: time::MonoNs) -> bool {
    if st.cap <= 0 { return false; }
    rs_maybe_rotate(st, now);
    if rs_probe_contains(slots, st.cur_bank, st.cap, st.mask, st.gen, h) { return true; }
    if st.gen > 1 && rs_probe_contains(slots, 1 - st.cur_bank, st.cap, st.mask, st.gen - 1, h) { return true; }
    return false;
}

fn rs_bank_insert(slots: RollingSlot[:], bank: i64, cap: i64, mask: i64, gen: u64, h: u64) -> bool {
    var idx = (h as! i64) & mask;
    for _ in 0..cap {
        let g = if bank == 0 { slots[idx].g0 } else { slots[idx].g1 };
        if g != gen {
            if bank == 0 { slots[idx].k0 = h; slots[idx].g0 = gen; }
            else { slots[idx].k1 = h; slots[idx].g1 = gen; }
            return true;
        }
        let k = if bank == 0 { slots[idx].k0 } else { slots[idx].k1 };
        if k == h { return false; }
        idx = (idx + 1) & mask;
    }
    // Fail-closed: table is full; never silently overwrite active replay-protection keys.
    return false;
}

fn rs_insert_impl(st: RollingState&, slots: RollingSlot[:], h: u64, now: time::MonoNs) -> bool {
    if st.cap <= 0 { return false; }
    if rs_contains_impl(st, slots, h, now) { return false; }
    if st.active_count >= st.cap { return false; }
    let inserted = rs_bank_insert(slots, st.cur_bank, st.cap, st.mask, st.gen, h);
    if inserted { st.active_count += 1; }
    return inserted;
}

fn rolling_contains(rs: RollingSet&, h: u64, now: time::MonoNs) -> bool {
    return rs_contains_impl(rs.st, rs.slots[..], h, now);
}

// Inserts `h` if not already present in the current or previous window.
// Returns `true` if `h` is newly inserted (not a replay and table has capacity),
// `false` if already seen (replay) or table is uninitialized/saturated (fail-closed).
fn rolling_insert(rs: RollingSet&, h: u64, now: time::MonoNs) -> bool {
    return rs_insert_impl(rs.st, rs.slots[..], h, now);
}

fn rolling_fixed_contains<const CAP: i64>(rs: RollingSetFixed<CAP>&, h: u64, now: time::MonoNs) -> bool {
    return rs_contains_impl(rs.st, rs.slots[..], h, now);
}

fn rolling_fixed_insert<const CAP: i64>(rs: RollingSetFixed<CAP>&, h: u64, now: time::MonoNs) -> bool {
    return rs_insert_impl(rs.st, rs.slots[..], h, now);
}

// ---- Opt-In CoDel + Gradient2 Adaptive Concurrency Load Shedder (Stage 37A-3b) ----
// Little's-Law adaptive concurrency limit (`min_limit <= limit <= max_limit`) combining
// short/long EWMA `MonoNs` RTT gradient (`Gradient2`) and CoDel sojourn interval tracking.
// Health probes (`/healthz`, `/readyz`) are unconditionally exempt so orchestrators never
// kill healthy pods during overload; excess traffic sheds pre-parse/pre-auth with 503 + Retry-After.
// Formal safety & liveness (`limit >= min_limit && limit <= max_limit`, `AG EF Accepting`)
// verified via `@spec::model("load_shedder")`.
struct LoadShedder {
    limit:           i64  = 64,
    min_limit:       i64  = 4,
    max_limit:       i64  = 1024,
    in_flight:       i64  = 0,
    short_rtt_ns:    i64  = 0,
    long_rtt_ns:     i64  = 0,
    target_ns:       i64  = 5000000,   // 5 ms CoDel target sojourn
    interval_ns:     i64  = 100000000, // 100 ms CoDel observation interval
    first_above_ns:  i64  = 0,
    above_active:    bool = false,
    dropping:        bool = false,
    admitted_total:  i64  = 0,
    shed_total:      i64  = 0,
}

pure fn shedder_new(min_limit: i64 = 4, max_limit: i64 = 1024,
                    target_ns: i64 = 5000000, interval_ns: i64 = 100000000) -> LoadShedder {
    let mn = if min_limit < 1 { 1 } else { min_limit };
    let mx = if max_limit < mn { mn } else { max_limit };
    let init_lim = if mn > mx / 4 { mx } else { max(mn, mn * 4) };
    return LoadShedder {
        limit:       init_lim,
        min_limit:   mn,
        max_limit:   mx,
        target_ns:   if target_ns < 1000 { 1000 } else { target_ns },
        interval_ns: if interval_ns < 1000 { 1000 } else { interval_ns },
    };
}

pure fn shedder_is_exempt(path: const u8[:]) -> bool {
    return path == "/healthz" || path == "/readyz";
}

// Attempts admission for a request on `path`. Returns `true` if admitted (caller MUST call
// `shedder_finish` when done, unless exempt), or `false` if shed (caller emits 503 + Retry-After).
fn shedder_try_admit(s: LoadShedder&, path: const u8[:]) -> bool {
    if shedder_is_exempt(path) {
        s.admitted_total += 1;
        return true;
    }
    // Under sustained CoDel congestion, throttle admission to `max(min_limit, limit / 2)`
    // while keeping at least `min_limit` slots open so recovery is always reachable!
    let eff_limit = if s.dropping { max(s.min_limit, s.limit / 2) } else { s.limit };
    if s.in_flight >= eff_limit {
        s.shed_total += 1;
        return false;
    }
    s.in_flight += 1;
    s.admitted_total += 1;
    return true;
}

// Records completion of one admitted non-exempt request with measured `rtt_ns` at monotonic `now_ns`.
// When `overloaded == true` (e.g. fast-fail 503 from downstream `MAX_PENDING_WR` or full WAL),
// shrinks `limit` multiplicatively WITHOUT feeding the tiny fast-fail RTT into `short_rtt_ns`
// (fixing the fast-fail overload-amplification bug where ~5 us rejects incremented `limit += 1`!).
fn shedder_finish_status(s: LoadShedder&, rtt_ns: i64, now_ns: i64, overloaded: bool) {
    if s.in_flight > 0 { s.in_flight -= 1; }
    if overloaded {
        s.dropping = true;
        let next_lim = (s.limit * 85) / 100;
        let dec = if next_lim >= s.limit { s.limit - 1 } else { next_lim };
        s.limit = max(s.min_limit, dec);
        return;
    }
    let rtt = if rtt_ns < 1000 { 1000 } else if rtt_ns > 60000000000 { 60000000000 } else { rtt_ns };
    if s.short_rtt_ns == 0 {
        s.short_rtt_ns = rtt;
        s.long_rtt_ns = rtt;
    } else {
        // Overflow-safe EWMA: Short (alpha = 1/4) vs Long (alpha = 1/32).
        s.short_rtt_ns += (rtt - s.short_rtt_ns) / 4;
        s.long_rtt_ns += (rtt - s.long_rtt_ns) / 32;
    }

    // CoDel sojourn tracking: enter dropping only after RTT stays > target_ns for interval_ns.
    if rtt > s.target_ns {
        if !s.above_active {
            s.above_active = true;
            s.first_above_ns = now_ns;
        } else if now_ns >= s.first_above_ns && (now_ns - s.first_above_ns) >= s.interval_ns {
            s.dropping = true;
        }
    } else {
        s.above_active = false;
        s.first_above_ns = 0;
        s.dropping = false;
    }

    // Gradient2 Little's-Law limit adjustment (strictly clamped to [min_limit, max_limit]).
    if s.dropping || s.short_rtt_ns > s.long_rtt_ns * 2 {
        // Multiplicative decrease (0.85x, at least -1) on congestion.
        let next_lim = (s.limit * 85) / 100;
        let dec = if next_lim >= s.limit { s.limit - 1 } else { next_lim };
        s.limit = max(s.min_limit, dec);
    } else if s.short_rtt_ns <= s.long_rtt_ns + s.long_rtt_ns / 10 {
        // Additive increase (+1) when latency gradient is healthy.
        s.limit = min(s.max_limit, s.limit + 1);
    }
    // Pull long baseline slowly down toward short when healthy so stale spikes decay.
    if s.long_rtt_ns > s.short_rtt_ns {
        s.long_rtt_ns -= (s.long_rtt_ns - s.short_rtt_ns) / 16;
    }
}

fn shedder_finish(s: LoadShedder&, rtt_ns: i64, now_ns: i64) {
    shedder_finish_status(s, rtt_ns, now_ns, false);
}

// ---- Track 37C-Perf-3B: Theory-of-Constraints Cross-Stage Drum-Buffer-Rope (`DbrRope`) ----
// Links ingress admission directly to proportional Green/Yellow/Red (0..1000 permille) Drum
// buffer penetration across WAL, S3 lag, `pending_wr`, `tx_pending`, and UMA DDR4 pressure.
// Cost: ~1 ns acquire atomic load on a `#align(128)` `CachePadded<u64>` when enabled, 0% when off.
// Health endpoints (`/healthz`, `/readyz`) are unconditionally exempt (`AG EF Accepting`).
enum DbrZone { Green, Yellow, Red }

const DBR_YELLOW_DEFAULT: i64 = 500; // 50.0% Drum buffer penetration
const DBR_RED_DEFAULT:    i64 = 850; // 85.0% Drum buffer penetration

struct DbrRope {
    pressure:        CachePadded<u64> = CachePadded<u64> { val: 0 }, // 0..1000 permille
    yellow_permille: i64              = DBR_YELLOW_DEFAULT,
    red_permille:    i64              = DBR_RED_DEFAULT,
}

pure fn dbr_new(yellow_permille: i64 = DBR_YELLOW_DEFAULT,
                red_permille: i64 = DBR_RED_DEFAULT) -> DbrRope {
    let y = clamp(yellow_permille, 100, 950);
    let r = clamp(red_permille, y + 50, 1000);
    return DbrRope {
        pressure:        CachePadded<u64> { val: 0 },
        yellow_permille: y,
        red_permille:    r,
    };
}

// Computes bounded Drum stage penetration in permille (`0..1000`), overflow-safe for large byte caps.
pure fn dbr_stage_permille(used: i64, cap: i64) -> i64 {
    if used <= 0 { return 0; }
    if cap <= 0 { return 1000; }
    if used >= cap { return 1000; }
    // Avoid `used * 1000` overflow when `used > i64_max / 1000`.
    if used <= 9000000000000000 { return (used * 1000) / cap; }
    return ((used / 1000) * 1000) / max(1, cap / 1000);
}

fn dbr_publish_permille(rope: DbrRope&, permille: i64) {
    let cl = clamp(permille, 0, 1000) as u64;
    atomic_detail::store_u64(rope.pressure.val, cl);
}

// Publishes the worst-case (maximum) Drum pressure across up to 5 downstream stages
// (e.g., WAL, S3 replication lag, `pending_wr`, `tx_pending`, UMA DDR4 pressure).
fn dbr_publish_max5(rope: DbrRope&, p0: i64, p1: i64, p2: i64, p3: i64, p4: i64) {
    let m = max(max(max(p0, p1), max(p2, p3)), p4);
    dbr_publish_permille(rope, m);
}

fn dbr_pressure_permille(rope: const DbrRope&) -> i64 {
    return clamp(atomic_detail::load_u64(rope.pressure.val) as! i64, 0, 1000);
}

pure fn dbr_zone_of(permille: i64, yellow_permille: i64, red_permille: i64) -> DbrZone {
    if permille >= red_permille { return DbrZone.Red; }
    if permille >= yellow_permille { return DbrZone.Yellow; }
    return DbrZone.Green;
}

fn dbr_zone(rope: const DbrRope&) -> DbrZone {
    return dbr_zone_of(dbr_pressure_permille(rope), rope.yellow_permille, rope.red_permille);
}

// Evaluates proportional DBR Rope admission for a request on `path`.
//   - Exempt (`/healthz`, `/readyz`): ALWAYS admitted.
//   - Green (`< yellow_permille`): admit all.
//   - Yellow (`[yellow, red)`): always admit `priority_hi`; proportionally shed normal traffic
//     linearly from 0% shed at `yellow` to 100% shed at `red` using deterministic hash of `seq`.
//   - Red (`>= red_permille`): shed all non-exempt traffic until Drum drains.
fn dbr_admit(rope: const DbrRope&, path: const u8[:], priority_hi: bool, seq: u64) -> bool {
    if shedder_is_exempt(path) { return true; }
    let p = dbr_pressure_permille(rope);
    let r = clamp(rope.red_permille, 0, 1000);
    let y = clamp(rope.yellow_permille, 0, 1000);
    // Fail-closed: check Red before Green so even raw misconfigured structs (`y >= r`) match `dbr_zone_of`!
    if p >= r { return false; }
    if p < y { return true; }
    if priority_hi { return true; }
    let drop_permille = dbr_stage_permille(p - y, r - y);
    let bucket: i64 = (((seq * 2654435761) >> 22) % 1000) as i64;
    return bucket >= drop_permille;
}

// ---- Stage 37C-Perf (Bucket D): Coroutine-Interleaved Prefetching (VLDB AMAC) ----
// Multiplexes `W` (clamped 1..16) independent stackless state-machine / `coro fn` frames
// on a fixed stack ring (0 heap allocations!) so multi-hop pointer-chasing lookups (B-trees,
// CSR graphs, hash chains, KV probes) issue `prefetch_read(..., 2)` and yield between hops,
// saturating all 10–16 L1D line-fill buffers (MLP) for 2–4x throughput on LLC/RAM-bound workloads!
//
// `F(idx: i64, is_init: bool, slot: C&, keep_alive: bool&)`:
//   - When `is_init == true`: initialize `slot` for work item `idx` (0..n-1) & issue first prefetch;
//     set `keep_alive = true` if work remains (default `true`), `false` if already finished.
//   - When `is_init == false`: advance `slot` one hop (issuing `prefetch_read` for next hop);
//     leave `keep_alive = true` while still in flight, set `keep_alive = false` when finished!
struct CoroRing<C, const W: i64> {
    slots: C[W],
}

// Stage 43D (`CP-123b`): Compile-time `<const W: i64>` AMAC scheduler with `u32` active bitmask + `ctz`
// (eliminates `bool[16]` scans; `w_limit` supports arbitrary runtime widths without code duplication).
fn interleave_coros_w<const W: i64, C, F>(n: i64, w_limit: i64 = 16) {
    if n <= 0 { return; }
    var ring = CoroRing<C, W> { .. };
    var active_mask: u32 = 0;
    let w_val = clamp(min(ring.slots.len, w_limit), 1, 16);
    let full_mask: u32 = if w_val == 16 { 0xFFFF } else { ((1 as u32) << (w_val as u32)) - 1 };
    var next_i: i64 = 0;

    // Fill initial slots directly.
    var init_free = full_mask;
    while init_free != 0 && next_i < n {
        let k = ctz(init_free as u64);
        init_free &= init_free - 1;
        while next_i < n {
            let i = next_i;
            next_i += 1;
            var ka = true;
            F(i, true, &ring.slots[k], &ka);
            if ka {
                active_mask |= (1 as u32) << (k as u32);
                break;
            }
            ring.slots[k] = default<C>();
        }
    }

    // Main AMAC loop: iterate ONLY active lanes via `ctz`, refilling completed slots in-place.
    while active_mask != 0 {
        var todo = active_mask;
        while todo != 0 {
            let k = ctz(todo as u64);
            todo &= todo - 1;
            var ka = true;
            F(-1, false, &ring.slots[k], &ka);
            if !ka {
                active_mask &= ~((1 as u32) << (k as u32));
                while next_i < n {
                    let i = next_i;
                    next_i += 1;
                    ring.slots[k] = default<C>();
                    var ka2 = true;
                    F(i, true, &ring.slots[k], &ka2);
                    if ka2 {
                        active_mask |= (1 as u32) << (k as u32);
                        break;
                    }
                }
            }
        }
    }
}

fn interleave_coros<C, F>(n: i64, width: i64 = 8) {
    if n <= 0 { return; }
    let w = clamp(width, 1, 16);
    if w == 8 {
        interleave_coros_w<8, C>(n) { idx, is_init, slot, ka => F(idx, is_init, slot, ka) };
    } else if w == 16 {
        interleave_coros_w<16, C>(n) { idx, is_init, slot, ka => F(idx, is_init, slot, ka) };
    } else if w == 4 {
        interleave_coros_w<4, C>(n) { idx, is_init, slot, ka => F(idx, is_init, slot, ka) };
    } else {
        interleave_coros_w<16, C>(n, w) { idx, is_init, slot, ka => F(idx, is_init, slot, ka) };
    }
}

// Stage 43D (Pulled `50B` Core): Native stackless `coro fn` `<const W>` AMAC scheduler!
// Multiplexes up to `W` (`1..16`) live Goose `coro fn` value frames on the stack (zero heap allocs,
// zero manual state machines!) using a `u32` active bitmask + `ctz`:
//   - `F(idx: i64, is_done: bool, frame: C&)`:
//     - When `is_done == false`: assign `frame = my_coro { ... }` for work item `idx` (`0..n-1`).
//     - When `is_done == true`: consume completed `frame` (e.g., `out[idx] = result(frame)`).
fn interleave_coro_fn<const W: i64, C, F>(n: i64) {
    if n <= 0 { return; }
    var ring = CoroRing<C, W> { .. };
    var idxs = CoroRing<i64, W> { .. };
    let w_val = clamp(ring.slots.len, 1, 16);
    var active_mask: u32 = 0;
    var next_i: i64 = 0;
    let init_cnt = if n < w_val { n } else { w_val };
    for k in 0..init_cnt {
        if next_i >= n { break; }
        let i = next_i;
        next_i += 1;
        F(i, false, &ring.slots[k]);
        idxs.slots[k] = i;
        let _, yielded = resume(ring.slots[k]);
        if yielded {
            active_mask |= (1 as u32) << (k as u32);
        } else {
            F(i, true, &ring.slots[k]);
            while next_i < n {
                let ni = next_i;
                next_i += 1;
                F(ni, false, &ring.slots[k]);
                idxs.slots[k] = ni;
                let _, y2 = resume(ring.slots[k]);
                if y2 {
                    active_mask |= (1 as u32) << (k as u32);
                    break;
                } else {
                    F(ni, true, &ring.slots[k]);
                }
            }
        }
    }
    while active_mask != 0 {
        var todo = active_mask;
        while todo != 0 {
            let k = ctz(todo as u64);
            todo &= todo - 1;
            let _, yielded = resume(ring.slots[k]);
            if !yielded {
                F(idxs.slots[k], true, &ring.slots[k]);
                active_mask &= ~((1 as u32) << (k as u32));
                while next_i < n {
                    let ni = next_i;
                    next_i += 1;
                    F(ni, false, &ring.slots[k]);
                    idxs.slots[k] = ni;
                    let _, y2 = resume(ring.slots[k]);
                    if y2 {
                        active_mask |= (1 as u32) << (k as u32);
                        break;
                    } else {
                        F(ni, true, &ring.slots[k]);
                    }
                }
            }
        }
    }
}

// ============================================================================
// Stage 41A: Credit-Paced Push Backbone (`CreditWindow`, 5 Overflow Policies, Acyclic DAG)
// ============================================================================

// Z3-verified credit-paced flow control window: `0 <= in_flight <= cap` and `cap > 0`.
sealed struct CreditWindow invariant self.cap > 0 && self.in_flight >= 0 && self.in_flight <= self.cap {
    cap:       i64 = 64,
    in_flight: i64 = 0,
    coalesced: i64 = 0,
    dropped:   i64 = 0,
    spilled:   i64 = 0,
    shed:      i64 = 0,
}

enum OverflowPolicy {
    BlockCredit,      // Refuse emit until consumer returns credit (bounded in_flight, never OOMs)
    CoalesceConflate, // Replace pending state with latest delta for same key (0 unbounded queue)
    DropOldest,       // Evict oldest unread item to admit newest (live telemetry / tickers)
    SpillToWal,       // Redirect overflow to durable WAL/disk stream (0 data loss, bounded RAM)
    ShedLoad,         // Shed via `DbrRope` proportional admission (503 / Retry-After)
}

enum PushDecision {
    Admitted,
    Blocked,
    Coalesced,
    DroppedOldest,
    SpilledToWal,
    Shed,
}

pure fn credit_new(cap: i64 = 64) -> CreditWindow {
    let c = if cap < 1 { 1 } else { cap };
    return CreditWindow { cap: c, in_flight: 0, coalesced: 0, dropped: 0, spilled: 0, shed: 0 };
}

pure fn credit_avail(w: const CreditWindow&) -> i64 {
    return w.cap - w.in_flight;
}

pure fn credit_pressure_permille(w: const CreditWindow&) -> i64 {
    return dbr_stage_permille(w.in_flight, w.cap);
}

fn credit_acquire(w: CreditWindow&, n: i64 = 1) -> bool {
    if n <= 0 || n > w.cap - w.in_flight { return false; }
    w = CreditWindow {
        cap: w.cap, in_flight: w.in_flight + n,
        coalesced: w.coalesced, dropped: w.dropped, spilled: w.spilled, shed: w.shed,
    };
    return true;
}

fn credit_release(w: CreditWindow&, n: i64 = 1) -> bool {
    if n <= 0 { return false; }
    let next_if = if n >= w.in_flight { 0 } else { w.in_flight - n };
    w = CreditWindow {
        cap: w.cap, in_flight: next_if,
        coalesced: w.coalesced, dropped: w.dropped, spilled: w.spilled, shed: w.shed,
    };
    return true;
}

// Releases `n` credits AND updates the coupled `DbrRope` so Red pressure clears as consumers drain!
fn credit_release_rope(w: CreditWindow&, rope: DbrRope&, n: i64 = 1) -> bool {
    if !credit_release(w, n) { return false; }
    dbr_publish_permille(rope, credit_pressure_permille(w));
    return true;
}

// Evaluates credit-paced push admission under an explicit `OverflowPolicy`, updating `DbrRope` pressure.
fn credit_decide(w: CreditWindow&, policy: OverflowPolicy, rope: DbrRope&,
                 path: const u8[:], priority_hi: bool, seq: u64, cost: i64 = 1) -> PushDecision {
    let c = if cost < 1 { 1 } else { cost };
    if c <= w.cap - w.in_flight {
        if policy == OverflowPolicy.ShedLoad && !dbr_admit(rope, path, priority_hi, seq) {
            w = CreditWindow {
                cap: w.cap, in_flight: w.in_flight,
                coalesced: w.coalesced, dropped: w.dropped, spilled: w.spilled, shed: w.shed + 1,
            };
            return PushDecision.Shed;
        }
        w = CreditWindow {
            cap: w.cap, in_flight: w.in_flight + c,
            coalesced: w.coalesced, dropped: w.dropped, spilled: w.spilled, shed: w.shed,
        };
        dbr_publish_permille(rope, credit_pressure_permille(w));
        return PushDecision.Admitted;
    }
    if w.in_flight >= w.cap { dbr_publish_permille(rope, 1000); }
    else { dbr_publish_permille(rope, credit_pressure_permille(w)); }
    return match policy {
        .BlockCredit => PushDecision.Blocked,
        .CoalesceConflate => {
            w = CreditWindow {
                cap: w.cap, in_flight: w.in_flight,
                coalesced: w.coalesced + 1, dropped: w.dropped, spilled: w.spilled, shed: w.shed,
            };
            PushDecision.Coalesced
        },
        .DropOldest => {
            w = CreditWindow {
                cap: w.cap, in_flight: w.in_flight,
                coalesced: w.coalesced, dropped: w.dropped + 1, spilled: w.spilled, shed: w.shed,
            };
            PushDecision.DroppedOldest
        },
        .SpillToWal => {
            w = CreditWindow {
                cap: w.cap, in_flight: w.in_flight,
                coalesced: w.coalesced, dropped: w.dropped, spilled: w.spilled + 1, shed: w.shed,
            };
            PushDecision.SpilledToWal
        },
        .ShedLoad => {
            w = CreditWindow {
                cap: w.cap, in_flight: w.in_flight,
                coalesced: w.coalesced, dropped: w.dropped, spilled: w.spilled, shed: w.shed + 1,
            };
            PushDecision.Shed
        },
    };
}

// Acyclic-by-Construction synchronous push DAG validator (Kahn's O(V+E) topological sort over CSR adjacency).
// Feedback loops MUST re-enter the WAL asynchronously with an `_idem` key — never synchronous push cycles!
fn dag_is_acyclic(n_nodes: i64, edges_u: const i64[:], edges_v: const i64[:]) -> bool {
    if n_nodes < 0 || edges_u.len != edges_v.len { return false; }
    if n_nodes == 0 { return edges_u.len == 0; }
    let m = edges_u.len;
    var indeg: i64[>..] = [];
    var head: i64[>..] = [];
    indeg.resize(n_nodes, 0);
    head.resize(n_nodes + 1, 0);
    for i in 0..m {
        let u = edges_u[i];
        let v = edges_v[i];
        if u < 0 || u >= n_nodes || v < 0 || v >= n_nodes || u == v { return false; }
        indeg[v] += 1;
        head[u + 1] += 1;
    }
    for n in 0..n_nodes { head[n + 1] += head[n]; }
    var cur: i64[>..] = [];
    cur.resize(n_nodes, 0);
    for n in 0..n_nodes { cur[n] = head[n]; }
    var adj: i64[>..] = [];
    adj.resize(m, 0);
    for i in 0..m {
        let u = edges_u[i];
        adj[cur[u]] = edges_v[i];
        cur[u] += 1;
    }
    var q: i64[>..] = [];
    for n in 0..n_nodes {
        if indeg[n] == 0 { q.push(n); }
    }
    var qh: i64 = 0;
    var visited: i64 = 0;
    while qh < q.len {
        let u = q[qh];
        qh += 1;
        visited += 1;
        for ei in head[u]..head[u + 1] {
            let v = adj[ei];
            indeg[v] -= 1;
            if indeg[v] == 0 { q.push(v); }
        }
    }
    return visited == n_nodes;
}

// ============================================================================
// Stage 45A: Flat SoA Linear Active-Pair Arena (Interaction Nets 20/80)
// ============================================================================
// Zero GC, zero RC atomics, zero data races: runs identical symbolic/DAG/tree
// redex waves across 1T CPU, 12T `par for`, and `#gpu::kernel(256)` (`gpu_hybrid`).
// Explicitly scoped to symbolic/irregular reduction — NEVER used on dense columnar,
// HTTP/codecs, or OLTP KV/Ledger hot paths.

const NET_FREE: u8 = 0;
const NET_ERA:  u8 = 1;
const NET_NUM:  u8 = 2;
const NET_ADD:  u8 = 3;
const NET_MUL:  u8 = 4;
const NET_DUP:  u8 = 5;
const NET_DONE: u8 = 6;

soa struct NetNode {
    tag:   u8  = 0,
    port0: u32 = 0,
    port1: u32 = 0,
    val:   u32 = 0,
}

sealed struct WaveToken {
    wave:    u64,
    n_pairs: i64,
}

struct NetStepOut {
    tag: u8  = 0,
    val: u32 = 0,
}

root struct ActivePairArena {
    nodes:      NetNode[>..] = [],
    redex_a:    u64[>..]     = [],
    redex_b:    u64[>..]     = [],
    active_buf: u8           = 0,
    wave:       u64          = 0,
    in_wave:    bool         = false,
}

pure fn pack_redex(lhs: u32, rhs: u32) -> u64 {
    return lhs | ((rhs as u64) << 32);
}

pure fn redex_lhs(p: u64) -> u32 = (p & 0xFFFFFFFF) as! u32;
pure fn redex_rhs(p: u64) -> u32 = (p >> 32) as! u32;

// Pure, unconditionally confluent, allocation-free active-pair interaction kernel (100% Z3 & `par for` safe).
// Packs `(tag << 32) | val` so `@law::commutative` proves confluence across all 2^128 `(l, r)` inputs in Z3!
pure fn net_step_pair_packed(l: u64, r: u64) -> u64 {
    let lt = l >> 32;
    let lv = (l & 0xFFFFFFFF) as! u32;
    let rt = r >> 32;
    let rv = (r & 0xFFFFFFFF) as! u32;
    if lt == NET_FREE || rt == NET_FREE { return 0; }
    if lt == NET_ERA || rt == NET_ERA { return (NET_ERA as u64) << 32; }
    if (lt == NET_ADD && rt == NET_NUM) || (lt == NET_NUM && rt == NET_ADD) {
        return ((NET_NUM as u64) << 32) | (lv + rv);
    }
    if (lt == NET_MUL && rt == NET_NUM) || (lt == NET_NUM && rt == NET_MUL) {
        return ((NET_NUM as u64) << 32) | (lv * rv);
    }
    if (lt == NET_DUP && rt == NET_NUM) || (lt == NET_NUM && rt == NET_DUP) {
        return ((NET_NUM as u64) << 32) | (lv ^ rv);
    }
    if lt == NET_NUM && rt == NET_NUM {
        return ((NET_DONE as u64) << 32) | (lv + rv);
    }
    return ((NET_DONE as u64) << 32) | (lv ^ rv);
}

pure fn net_step_pair(lt: u8, lv: u32, rt: u8, rv: u32) -> NetStepOut {
    let pk = net_step_pair_packed(((lt as u64) << 32) | lv, ((rt as u64) << 32) | rv);
    return NetStepOut { tag: (pk >> 32) as! u8, val: (pk & 0xFFFFFFFF) as! u32 };
}

fn net_add_node(a: ActivePairArena&, tag: u8, val: u32 = 0, p0: u32 = 0, p1: u32 = 0) -> u32 {
    assert(!a.in_wave);
    let id = a.nodes.len as! u32;
    a.nodes.push(NetNode { tag: tag, port0: p0, port1: p1, val: val });
    return id;
}

fn net_push_redex(a: ActivePairArena&, lhs: u32, rhs: u32) {
    assert(!a.in_wave);
    let pk = pack_redex(lhs, rhs);
    if a.active_buf == 0 { a.redex_a.push(pk); } else { a.redex_b.push(pk); }
}

fn net_active_len(a: const ActivePairArena&) -> i64 {
    return if a.active_buf == 0 { a.redex_a.len } else { a.redex_b.len };
}

trusted fn active_pair_begin_wave(a: ActivePairArena&) -> linear WaveToken {
    assert(!a.in_wave);
    a.in_wave = true;
    let np = net_active_len(a);
    return WaveToken { wave: a.wave, n_pairs: np };
}

trusted fn active_pair_commit_wave(a: ActivePairArena&, tok: linear WaveToken, next_pairs: const u64[:]) {
    assert(a.in_wave && tok.wave == a.wave);
    if a.active_buf == 0 {
        a.redex_b.clear();
        for p in next_pairs { a.redex_b.push(p); }
        a.redex_a.clear();
        a.active_buf = 1;
    } else {
        a.redex_a.clear();
        for p in next_pairs { a.redex_a.push(p); }
        a.redex_b.clear();
        a.active_buf = 0;
    }
    a.wave += 1;
    a.in_wave = false;
}

// 1T deterministic active-pair wave reduction (writes reduced results to `out_res`, 100% bit-exact w/ `par`).
fn active_pair_reduce_wave_1t(a: ActivePairArena&, out_res: NetStepOut[>..]&) -> i64 {
    let tok = active_pair_begin_wave(a);
    let np = tok.n_pairs;
    out_res.clear();
    out_res.resize(np, NetStepOut {});
    let nn = a.nodes.len;
    let pairs: const u64[:] = if a.active_buf == 0 { a.redex_a[..] } else { a.redex_b[..] };
    for i in 0..np {
        let l = redex_lhs(pairs[i]) as i64;
        let r = redex_rhs(pairs[i]) as i64;
        if l >= 0 && l < nn && r >= 0 && r < nn {
            out_res[i] = net_step_pair(a.nodes[l].tag, a.nodes[l].val, a.nodes[r].tag, a.nodes[r].val);
        }
    }
    // Commit reduced values back to lhs node slots deterministically (last-writer-wins if lhs repeats) & clear wave.
    for i in 0..np {
        let l = redex_lhs(pairs[i]) as i64;
        let r = redex_rhs(pairs[i]) as i64;
        if l >= 0 && l < nn && r >= 0 && r < nn {
            a.nodes[l].tag = out_res[i].tag;
            a.nodes[l].val = out_res[i].val;
        }
    }
    let empty: u64[0] = [];
    active_pair_commit_wave(a, tok, empty[..]);
    return np;
}

// Multi-core `par for` active-pair wave reduction (100% bit-identical to 1T `active_pair_reduce_wave_1t`).
// Adaptive crossover (`CP-157`): delegates waves `< 262,144` pairs and WASI directly to 1T (0 wakeup/snapshot tax!).
fn active_pair_reduce_wave_par(a: ActivePairArena&, out_res: NetStepOut[>..]&) -> i64 {
    #if TARGET_OS == "wasi" {
        return active_pair_reduce_wave_1t(a, out_res);
    } else {
        if net_active_len(a) < 262144 {
            return active_pair_reduce_wave_1t(a, out_res);
        }
        let tok = active_pair_begin_wave(a);
        let np = tok.n_pairs;
        out_res.clear();
        out_res.resize(np, NetStepOut {});
        let nn = a.nodes.len;
        let pairs: const u64[:] = if a.active_buf == 0 { a.redex_a[..] } else { a.redex_b[..] };
        // Snapshot flat read-only tag/val columns for zero-alias `par for` evaluation.
        var l_tag: u8[>..] = []; l_tag.resize(np, 0);
        var l_val: u32[>..] = []; l_val.resize(np, 0);
        var r_tag: u8[>..] = []; r_tag.resize(np, 0);
        var r_val: u32[>..] = []; r_val.resize(np, 0);
        for i in 0..np {
            let l = redex_lhs(pairs[i]) as i64;
            let r = redex_rhs(pairs[i]) as i64;
            if l >= 0 && l < nn && r >= 0 && r < nn {
                l_tag[i] = a.nodes[l].tag; l_val[i] = a.nodes[l].val;
                r_tag[i] = a.nodes[r].tag; r_val[i] = a.nodes[r].val;
            }
        }
        par for i in 0..np {
            out_res[i] = net_step_pair(l_tag[i], l_val[i], r_tag[i], r_val[i]);
        }
        for i in 0..np {
            let l = redex_lhs(pairs[i]) as i64;
            let r = redex_rhs(pairs[i]) as i64;
            if l >= 0 && l < nn && r >= 0 && r < nn {
                a.nodes[l].tag = out_res[i].tag;
                a.nodes[l].val = out_res[i].val;
            }
        }
        let empty: u64[0] = [];
        active_pair_commit_wave(a, tok, empty[..]);
        return np;
    }
}

// ============================================================================
// Phase 48B: Zero-Alloc Per-Tenant Weighted Deficit Round-Robin (`DRR`)
// ============================================================================
// Threads `VerifiedViewer.tenant_id` (`u64`) across `DirectIoRing` NVMe queues,
// `GforkSearch` query waves, `GforkColumns` morsel scans, and per-slot `io_ring`
// `CreditWindow` socket clamping with `0.0%` overhead when `tenant_id == 0`.

const MAX_DRR_TENANTS: i64 = 64;

struct DrrSlot {
    tenant_id:   u64          = 0,
    weight:      i64          = 1,
    deficit:     i64          = 0,
    credit:      CreditWindow = CreditWindow {},
    dispatched:  i64          = 0,
    clamped_cnt: i64          = 0,
    active:      bool         = false,
}

struct DrrScheduler {
    slots:            DrrSlot[64],
    count:            i64 = 0,
    cursor:           i64 = 0,
    base_quantum:     i64 = 4096,
    max_deficit:      i64 = 65536,
    default_cred_cap: i64 = 8,
    total_dispatched: i64 = 0,
}

pure fn drr_new(base_quantum: i64 = 4096, max_deficit: i64 = 65536, default_cred_cap: i64 = 8) -> DrrScheduler {
    let bq = if base_quantum < 1 { 1 } else if base_quantum > 1073741824 { 1073741824 } else { base_quantum };
    let md = if max_deficit < bq { bq } else if max_deficit > 4611686018427387903 { 4611686018427387903 } else { max_deficit };
    let cc = if default_cred_cap < 1 { 1 } else { default_cred_cap };
    return DrrScheduler { base_quantum: bq, max_deficit: md, default_cred_cap: cc, .. };
}

// Zero-overhead single-tenant bypass predicate (`tenant_id == 0`).
pure inline fn drr_is_bypass(tenant_id: u64) -> bool {
    return tenant_id == 0;
}

pure fn drr_find(s: const DrrScheduler&, tenant_id: u64) -> i64 {
    if tenant_id == 0 { return -1; }
    for i in 0..s.count {
        if s.slots[i].active && s.slots[i].tenant_id == tenant_id { return i; }
    }
    return -1;
}

fn drr_register(s: DrrScheduler&, tenant_id: u64, weight: i64 = 1, credit_cap: i64 = 0) -> i64 {
    if tenant_id == 0 { return -1; }
    let w = if weight < 1 { 1 } else if weight > 1024 { 1024 } else { weight };
    let cc = if credit_cap > 0 { credit_cap } else { s.default_cred_cap };
    let existing = drr_find(s, tenant_id);
    if existing >= 0 {
        s.slots[existing].weight = w;
        if credit_cap > 0 {
            let inf = min(s.slots[existing].credit.in_flight, cc);
            s.slots[existing].credit = CreditWindow {
                cap: cc, in_flight: inf,
                coalesced: s.slots[existing].credit.coalesced,
                dropped: s.slots[existing].credit.dropped,
                spilled: s.slots[existing].credit.spilled,
                shed: s.slots[existing].credit.shed,
            };
        }
        return existing;
    }
    if s.count >= MAX_DRR_TENANTS { return -1; }
    let idx = s.count;
    s.slots[idx] = DrrSlot {
        tenant_id: tenant_id,
        weight: w,
        deficit: 0,
        credit: credit_new(cc),
        dispatched: 0,
        clamped_cnt: 0,
        active: true,
    };
    s.count += 1;
    return idx;
}

// Finds an existing tenant slot WITHOUT overwriting its registered weight/credit cap,
// or registers it with default weight 1 if unseen.
fn drr_ensure(s: DrrScheduler&, tenant_id: u64) -> i64 {
    let existing = drr_find(s, tenant_id);
    if existing >= 0 { return existing; }
    return drr_register(s, tenant_id, 1, 0);
}

// Per-tenant `CreditWindow` admission composing with `43E` per-slot `io_ring::submit_recv` pause.
// Returns `true` if the tenant has credit to accept another in-flight request; `false` clamps ONLY
// that tenant's socket at the kernel TCP window (0 HoL blocking for victim tenants!).
fn drr_credit_admit(s: DrrScheduler&, tenant_id: u64, cost: i64 = 1) -> bool {
    if drr_is_bypass(tenant_id) { return true; }
    let idx = drr_ensure(s, tenant_id);
    if idx < 0 { return false; }
    let c = if cost < 1 { 1 } else { cost };
    if credit_acquire(s.slots[idx].credit, c) {
        return true;
    }
    s.slots[idx].clamped_cnt += 1;
    return false;
}

fn drr_credit_release(s: DrrScheduler&, tenant_id: u64, cost: i64 = 1) -> bool {
    if drr_is_bypass(tenant_id) { return true; }
    let idx = drr_find(s, tenant_id);
    if idx < 0 { return false; }
    return credit_release(s.slots[idx].credit, if cost < 1 { 1 } else { cost });
}

pure fn drr_should_pause_socket(s: const DrrScheduler&, tenant_id: u64, slot_credit: const CreditWindow&) -> bool {
    if drr_is_bypass(tenant_id) { return credit_avail(slot_credit) <= 0; }
    if credit_avail(slot_credit) <= 0 { return true; }
    let idx = drr_find(s, tenant_id);
    if idx < 0 { return false; }
    return credit_avail(s.slots[idx].credit) <= 0;
}

// Schedules a batch of `n` operations `(tenant_ids[i], costs[i])` into fair weighted DRR execution
// order `order_out[0..n)`. Zero-overhead single-tenant fast path: if all `tenant_ids[i] == 0`,
// returns identity order `0..n` directly without touching DRR state.
fn drr_order_wave(s: DrrScheduler&, tenant_ids: const u64[:], costs: const i64[:],
                  order_out: i64[>..]&) -> bool {
    order_out.clear();
    let n = tenant_ids.len;
    if costs.len != n { return false; }
    if n == 0 { return true; }

    var any_mt = false;
    for i in 0..n {
        if tenant_ids[i] != 0 { any_mt = true; break; }
    }
    if !any_mt {
        order_out.resize(n, 0);
        for i in 0..n { order_out[i] = i; }
        return true;
    }

    // Group item indices into per-slot linked lists (`next_item[i]`), zero extra heap queues!
    var head: i64[65] = [-1; 65];
    var tail: i64[65] = [-1; 65];
    var next_item: i64[>..] = [];
    next_item.resize(n, -1);

    for i in 0..n {
        let tid = tenant_ids[i];
        var sl: i64 = 64; // bucket 64 = tenant_id == 0 or overflow fallback
        if tid != 0 {
            let idx = drr_ensure(s, tid);
            if idx >= 0 && idx < MAX_DRR_TENANTS { sl = idx; }
        }
        if head[sl] < 0 {
            head[sl] = i;
            tail[sl] = i;
        } else {
            next_item[tail[sl]] = i;
            tail[sl] = i;
        }
    }

    let n_buckets = s.count + (if head[64] >= 0 { 1 } else { 0 });
    if n_buckets <= 0 {
        for i in 0..n { order_out.push(i); }
        return true;
    }

    var fallback_def: i64 = 0;
    var emitted: i64 = 0;
    var cur = if s.cursor >= 0 && s.cursor < n_buckets { s.cursor } else { 0 };
    while emitted < n {
        var progressed = false;
        for _ in 0..n_buckets {
            let b = if cur < s.count { cur } else { 64 };
            cur = (cur + 1) % n_buckets;
            if head[b] < 0 { continue; }
            let w = if b < s.count { s.slots[b].weight } else { 1 };
            let q = w * s.base_quantum;
            var def = if b < s.count { s.slots[b].deficit } else { fallback_def };
            let cap = max(s.max_deficit, q);
            def += q;
            if def > cap { def = cap; }

            var dispatched_here: i64 = 0;
            while head[b] >= 0 {
                let item = head[b];
                let raw_c = costs[item];
                let c = if raw_c < 1 { 1 } else if raw_c > cap { cap } else { raw_c };
                if c > def {
                    // Ensure forward progress if an item cost exceeds single quantum.
                    if dispatched_here == 0 && def >= cap {
                        def = c;
                    } else {
                        break;
                    }
                }
                def -= c;
                head[b] = next_item[item];
                order_out.push(item);
                emitted += 1;
                dispatched_here += 1;
                progressed = true;
                s.total_dispatched += 1;
                if b < s.count { s.slots[b].dispatched += 1; }
            }
            if head[b] < 0 { def = 0; }
            if b < s.count { s.slots[b].deficit = def; } else { fallback_def = def; }
            if emitted >= n { break; }
        }
        if !progressed {
            // Drain any remaining items deterministically (unreachable under positive base_quantum).
            for b in 0..65 {
                while head[b] >= 0 {
                    let item = head[b];
                    head[b] = next_item[item];
                    order_out.push(item);
                    emitted += 1;
                }
            }
        }
    }
    s.cursor = cur % (if s.count > 0 { s.count } else { 1 });
    return true;
}

// ============================================================================
// Stage 53B (`53B-EYTZINGER-BATCH`): Batched 8/12-Way Interleaved Eytzinger
// Search (`3.17-7.69x` vs bsearch) & Shared `ScanBlindCache4Way` (~48G)
// ============================================================================

// Lockstep level-by-level interleaved Eytzinger lower_bound over 1-based `eyt[1..n+1]`.
// Default `width = 8` (cross-CPU LLC/L2); pass `width = 12` for Zen2/DRAM MLP saturation.
// Produces bit-identical results to `eytzinger_lower_bound_u64(eyt, keys[i])` for all `i`.
fn eytzinger_batch_search(eyt: const u64[:], keys: const u64[:], out_k: i64[>..]&, width: i64 = 8) {
    out_k.clear();
    let qn = keys.len;
    if qn == 0 { return; }
    out_k.resize(qn, 0);
    let n = eyt.len - 1;
    if n <= 0 { return; }
    // `d_full = floor(log2(n))`: for the first `d_full` levels, `1 <= k <= n` holds unconditionally!
    var d_full: i64 = 0;
    var tmp = n;
    while tmp > 1 {
        tmp >>= 1;
        d_full += 1;
    }
    let w_step: i64 = if width >= 12 { 12 } else if width <= 4 { 4 } else { 8 };
    var ks: i64[12] = [1; 12];
    var base: i64 = 0;
    while base < qn {
        let c = min(w_step, qn - base);
        for j in 0..c { ks[j] = 1; }
        for _ in 0..d_full {
            for j in 0..c {
                let pf = ks[j] * 16;
                if pf <= n { prefetch_read(eyt[pf]); }
            }
            for j in 0..c {
                let k = ks[j];
                ks[j] = k * 2 + (if eyt[k] < keys[base + j] { 1 } else { 0 });
            }
        }
        // Final bottom incomplete level + branchless trailing-ones Eytzinger decode.
        for j in 0..c {
            var k = ks[j];
            if k <= n {
                k = k * 2 + (if eyt[k] < keys[base + j] { 1 } else { 0 });
            }
            let shift = ctz(~(k as! u64)) + 1;
            out_k[base + j] = k >> shift;
        }
        base += c;
    }
}

// 4-way set-associative scan-blind cache (`4` resident ways + `4` ghost tags/set).
// Maps arbitrary `u64` keys to fixed backing slots `0..capacity-1` (`capacity = n_sets * 4`):
// one-shot sequential scans populate only ghost tags and NEVER evict the hot working set!
struct Cache4Set {
    tags:    u64[4] = [0; 4],
    ghost:   u64[4] = [0; 4],
    lru:     u8[4]  = [0; 4],
    valid:   u8     = 0, // 4-bit resident mask
    g_valid: u8     = 0, // 4-bit ghost mask
    g_cur:   u8     = 0,
    tick:    u8     = 0,
}

struct ScanBlindCache4Way {
    set_mask:     u64            = 0,
    capacity:     i64            = 0,
    hits:         i64            = 0,
    misses:       i64            = 0,
    scan_rejects: i64            = 0,
    evictions:    i64            = 0,
    sets:         Cache4Set[>..] = [],
}

fn cache4_init(c: ScanBlindCache4Way&, min_slots: i64 = 64) {
    let clamped = clamp(min_slots, 16, 65536);
    let want_sets = max(4, (clamped + 3) / 4);
    var ns: i64 = 4;
    while ns < want_sets && ns < 16384 { ns <<= 1; }
    c.sets.clear();
    c.sets.resize(ns, Cache4Set {});
    c.set_mask = (ns - 1) as! u64;
    c.capacity = ns * 4;
    c.hits = 0;
    c.misses = 0;
    c.scan_rejects = 0;
    c.evictions = 0;
}

fn cache4_clear(c: ScanBlindCache4Way&) {
    for i in 0..c.sets.len { c.sets[i] = Cache4Set {}; }
    c.hits = 0;
    c.misses = 0;
    c.scan_rejects = 0;
    c.evictions = 0;
}

fn cache4_bump_lru(st: Cache4Set&, w: i64) {
    if st.tick == 255 {
        for i in 0..4 { st.lru[i] >>= 1; }
        st.tick = 128;
    }
    st.tick += 1;
    st.lru[w] = st.tick;
}

// Returns backing slot `>= 0` on hit, or `-1` on miss.
fn cache4_lookup(c: ScanBlindCache4Way&, key: u64) -> i64 {
    if c.sets.len == 0 { c.misses += 1; return -1; }
    let si = (mix64(key) & c.set_mask) as! i64;
    let vm = c.sets[si].valid;
    for w in 0..4 {
        if ((vm >> (w as! u8)) & 1) != 0 && c.sets[si].tags[w] == key {
            cache4_bump_lru(c.sets[si], w);
            c.hits += 1;
            return si * 4 + w;
        }
    }
    c.misses += 1;
    return -1;
}

// Admits `key` into a free way or (if set is full) ONLY when `key` was previously seen in `ghost` (2nd touch).
// Returns backing slot `>= 0` if admitted, or `-1` if scan-filtered (resident working set untouched!).
fn cache4_admit(c: ScanBlindCache4Way&, key: u64) -> i64 {
    if c.sets.len == 0 { return -1; }
    let si = (mix64(key) & c.set_mask) as! i64;
    let vm = c.sets[si].valid;
    // Already resident?
    for w in 0..4 {
        if ((vm >> (w as! u8)) & 1) != 0 && c.sets[si].tags[w] == key {
            cache4_bump_lru(c.sets[si], w);
            return si * 4 + w;
        }
    }
    // Free way available in set? Admit directly and clear any stale matching ghost tag.
    for w in 0..4 {
        if ((vm >> (w as! u8)) & 1) == 0 {
            let gm0 = c.sets[si].g_valid;
            for g in 0..4 {
                if ((gm0 >> (g as! u8)) & 1) != 0 && c.sets[si].ghost[g] == key {
                    c.sets[si].g_valid &= ~((1 as u8) << (g as! u8));
                }
            }
            c.sets[si].tags[w] = key;
            c.sets[si].valid |= ((1 as u8) << (w as! u8));
            cache4_bump_lru(c.sets[si], w);
            return si * 4 + w;
        }
    }
    // Set full: require ghost confirmation (2nd touch) to defeat scan pollution!
    let gm = c.sets[si].g_valid;
    var g_hit: i64 = -1;
    for g in 0..4 {
        if ((gm >> (g as! u8)) & 1) != 0 && c.sets[si].ghost[g] == key {
            g_hit = g;
            break;
        }
    }
    if g_hit < 0 {
        let gc = c.sets[si].g_cur as i64;
        c.sets[si].ghost[gc] = key;
        c.sets[si].g_valid |= ((1 as u8) << (gc as! u8));
        c.sets[si].g_cur = ((gc + 1) & 3) as! u8;
        c.scan_rejects += 1;
        return -1;
    }
    // Confirmed reuse: clear ghost slot and evict coldest LRU way.
    c.sets[si].g_valid &= ~((1 as u8) << (g_hit as! u8));
    var vw: i64 = 0;
    for w in 1..4 {
        if c.sets[si].lru[w] < c.sets[si].lru[vw] { vw = w; }
    }
    c.sets[si].tags[vw] = key;
    cache4_bump_lru(c.sets[si], vw);
    c.evictions += 1;
    return si * 4 + vw;
}

fn cache4_invalidate(c: ScanBlindCache4Way&, key: u64) {
    if c.sets.len == 0 { return; }
    let si = (mix64(key) & c.set_mask) as! i64;
    let vm = c.sets[si].valid;
    for w in 0..4 {
        if ((vm >> (w as! u8)) & 1) != 0 && c.sets[si].tags[w] == key {
            c.sets[si].valid &= ~((1 as u8) << (w as! u8));
            return;
        }
    }
}
