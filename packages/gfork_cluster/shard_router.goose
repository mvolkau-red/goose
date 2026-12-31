// Phase 35 / Stage 35B Track 2: Opt-In Static Hash-Sharded Client Router
// (`packages/gfork_cluster/shard_router.goose`).
//
// Deliberately static multi-VSR-group tenant scaling (~140 LOC; explicitly NO dynamic
// online auto-rebalancer!):
//   - Fixed hash ring (`shard_of_key`) mapping tenant/key -> VSR shard group in O(1)
//   - Causal `min_lsn` learner read routing with automatic primary fallback
//   - Strictly bounded `ST_MOVED(epoch, target_shard, addr)` redirect handling with per-shard
//     epoch monotonicity and loop protection!
namespace shard_router;

import std, time, binary, csr, tcp, gfork_wire;

const MAX_SHARDS:                i64 = 64;
const MAX_LEARNERS_PER_SHARD:    i64 = 8;
const LEARNER_PROBATION_BASE_NS: i64 = 250000000;  // 250 ms initial cooldown on timeout/error
const LEARNER_PROBATION_MAX_NS:  i64 = 4000000000; // 4 s bounded max cooldown (allows healed recovery)
const LEARNER_DECAY_WINDOW_NS:   i64 = 2000000000; // 2 s idle half-life for stale Peak-EWMA decay
const HEDGE_TOKEN_COST:          i64 = 10;         // +1/read, -10/hedge => strict <=10% steady-state hedge rate

struct ShardEndpoint {
    shard_id:                u32     = 0,
    primary_id:              i64     = 0,
    learner_id:              i64     = -1,          // Legacy slot-0 mirror (100% compat)
    learner_lsn:             u64     = 0,           // Legacy slot-0 mirror (100% compat)
    learner_alive:           bool    = false,       // Legacy slot-0 mirror (100% compat)
    learner_ids:             i64[8]  = [-1; 8],     // Stage 41B multi-learner pool (up to 8 read replicas/shard)
    learner_lsns:            u64[8]  = [0; 8],
    learner_alives:          bool[8] = [false; 8],
    learner_ewma_us:         i64[8]  = [0; 8],      // 53C-SHARD-GRAY-FAILURE: Peak-EWMA RTT (us; 0 = unobserved)
    learner_probation_until: i64[8]  = [0; 8],      // Bounded fail-open probation deadline (ns)
    learner_strikes:         i32[8]  = [0; 8],      // Consecutive fail/timeout strikes (exponential backoff)
    learner_last_probe_ns:   i64[8]  = [0; 8],      // Last observation timestamp for idle EWMA decay
    learner_count:           i64     = 0,
    learner_rr:              i64     = 0,
    primary_alive:           bool    = true,
    epoch:                   u64     = 1,
}

enum RouteTargetKind {
    Primary,
    Learner,
    Unavailable,
}

struct RouteDecision {
    kind:     RouteTargetKind = RouteTargetKind.Unavailable,
    shard_id: u32             = 0,
    node_id:  i64             = -1,
    epoch:    u64             = 0,
}

struct StaticShardRouter {
    n_shards:       i64               = 0,
    global_epoch:   u64               = 1,
    max_moved_hops: i64               = 3,
    shards:         ShardEndpoint[64] = [ShardEndpoint {}; 64],
    moved_retries:  i64               = 0,
    fallbacks:      i64               = 0,
}

// Deterministic FNV-1a 64-bit hash mapping key -> static shard index in `0..n_shards`.
pure fn shard_of_key(key: const u8[:], n_shards: i64) -> u32 {
    if n_shards <= 1 { return 0; }
    return (fnv1a_64(key) % (n_shards as! u64)) as! u32;
}

fn router_init(rt: StaticShardRouter&, n_shards: i64, epoch: u64 = 1) {
    assert(n_shards >= 1 && n_shards <= MAX_SHARDS);
    rt.n_shards = n_shards;
    rt.global_epoch = epoch;
    rt.max_moved_hops = 3;
    rt.moved_retries = 0;
    rt.fallbacks = 0;
    for i in 0..n_shards {
        rt.shards[i] = ShardEndpoint {
            shard_id:      i as! u32,
            primary_id:    i * 10,
            learner_id:    -1,
            learner_lsn:   0,
            learner_alive: false,
            primary_alive: true,
            epoch:         epoch,
        };
    }
}

fn router_set_shard(rt: StaticShardRouter&, shard_id: u32, primary_id: i64,
                    learner_id: i64, learner_alive: bool, primary_alive: bool = true) {
    let idx = shard_id as i64;
    assert(rt.n_shards >= 1 && rt.n_shards <= MAX_SHARDS && idx >= 0 && idx < rt.n_shards);
    let prev_lid = rt.shards[idx].learner_id;
    rt.shards[idx].primary_id = primary_id;
    rt.shards[idx].learner_id = learner_id;
    rt.shards[idx].learner_alive = learner_alive;
    rt.shards[idx].primary_alive = primary_alive;
    if learner_id < 0 || learner_id != prev_lid {
        rt.shards[idx].learner_lsn = 0;
    }
    for j in 0..MAX_LEARNERS_PER_SHARD {
        rt.shards[idx].learner_ids[j] = -1;
        rt.shards[idx].learner_lsns[j] = 0;
        rt.shards[idx].learner_alives[j] = false;
        rt.shards[idx].learner_ewma_us[j] = 0;
        rt.shards[idx].learner_probation_until[j] = 0;
        rt.shards[idx].learner_strikes[j] = 0;
        rt.shards[idx].learner_last_probe_ns[j] = 0;
    }
    if learner_id >= 0 {
        rt.shards[idx].learner_ids[0] = learner_id;
        rt.shards[idx].learner_lsns[0] = rt.shards[idx].learner_lsn;
        rt.shards[idx].learner_alives[0] = learner_alive;
        rt.shards[idx].learner_count = 1;
    } else {
        rt.shards[idx].learner_count = 0;
    }
    rt.shards[idx].learner_rr = 0;
}

fn router_reset_learner_health(ep: ShardEndpoint&, slot: i64) {
    ep.learner_ewma_us[slot] = 0;
    ep.learner_probation_until[slot] = 0;
    ep.learner_strikes[slot] = 0;
    ep.learner_last_probe_ns[slot] = 0;
}

fn router_update_learner_slot(ep: ShardEndpoint&, slot: i64, alive: bool, lsn: u64) {
    let was_alive = ep.learner_alives[slot];
    ep.learner_alives[slot] = alive;
    if lsn > ep.learner_lsns[slot] { ep.learner_lsns[slot] = lsn; }
    if alive && !was_alive { router_reset_learner_health(ep, slot); }
    if slot == 0 {
        ep.learner_alive = alive;
        ep.learner_lsn = ep.learner_lsns[0];
    }
}

// Adds a non-voting WAL learner to a shard's multi-learner pool (up to `MAX_LEARNERS_PER_SHARD = 8`).
fn router_add_learner(rt: StaticShardRouter&, shard_id: u32, learner_id: i64, alive: bool = true, lsn: u64 = 0) -> bool {
    let idx = shard_id as i64;
    if rt.n_shards < 1 || rt.n_shards > MAX_SHARDS || idx < 0 || idx >= rt.n_shards || learner_id < 0 { return false; }
    for j in 0..rt.shards[idx].learner_count {
        if rt.shards[idx].learner_ids[j] == learner_id {
            router_update_learner_slot(rt.shards[idx], j, alive, lsn);
            return true;
        }
    }
    let cnt = rt.shards[idx].learner_count;
    if cnt >= MAX_LEARNERS_PER_SHARD { return false; }
    rt.shards[idx].learner_ids[cnt] = learner_id;
    rt.shards[idx].learner_lsns[cnt] = lsn;
    rt.shards[idx].learner_alives[cnt] = alive;
    router_reset_learner_health(rt.shards[idx], cnt);
    rt.shards[idx].learner_count = cnt + 1;
    if cnt == 0 {
        rt.shards[idx].learner_id = learner_id;
        rt.shards[idx].learner_lsn = lsn;
        rt.shards[idx].learner_alive = alive;
    }
    return true;
}

fn router_set_learner_status(rt: StaticShardRouter&, shard_id: u32, learner_id: i64, alive: bool, lsn: u64) {
    let idx = shard_id as i64;
    if rt.n_shards < 1 || rt.n_shards > MAX_SHARDS || idx < 0 || idx >= rt.n_shards { return; }
    for j in 0..rt.shards[idx].learner_count {
        if rt.shards[idx].learner_ids[j] == learner_id {
            router_update_learner_slot(rt.shards[idx], j, alive, lsn);
            return;
        }
    }
}

fn router_update_learner_lsn(rt: StaticShardRouter&, shard_id: u32, lsn: u64) {
    let idx = shard_id as i64;
    if rt.n_shards >= 1 && rt.n_shards <= MAX_SHARDS && idx >= 0 && idx < rt.n_shards && lsn > rt.shards[idx].learner_lsn {
        rt.shards[idx].learner_lsn = lsn;
        if rt.shards[idx].learner_count > 0 { rt.shards[idx].learner_lsns[0] = lsn; }
    }
}

fn router_update_learner_node_lsn(rt: StaticShardRouter&, shard_id: u32, learner_id: i64, lsn: u64) {
    let idx = shard_id as i64;
    if rt.n_shards < 1 || rt.n_shards > MAX_SHARDS || idx < 0 || idx >= rt.n_shards { return; }
    for j in 0..rt.shards[idx].learner_count {
        if rt.shards[idx].learner_ids[j] == learner_id {
            if lsn > rt.shards[idx].learner_lsns[j] { rt.shards[idx].learner_lsns[j] = lsn; }
            if j == 0 { rt.shards[idx].learner_lsn = rt.shards[idx].learner_lsns[0]; }
            return;
        }
    }
}

// Routes a write strictly to the shard's VSR primary.
fn route_write(rt: const StaticShardRouter&, key: const u8[:]) -> RouteDecision {
    if rt.n_shards <= 0 || rt.n_shards > MAX_SHARDS { return RouteDecision {}; }
    let sid = shard_of_key(key, rt.n_shards);
    let ep = rt.shards[sid as i64];
    if !ep.primary_alive {
        return RouteDecision { kind: RouteTargetKind.Unavailable, shard_id: sid, node_id: -1, epoch: ep.epoch };
    }
    return RouteDecision { kind: RouteTargetKind.Primary, shard_id: sid, node_id: ep.primary_id, epoch: ep.epoch };
}

// Computes idle time-decayed Peak-EWMA RTT (us) so a healed learner's stale high peak decays
// over idle windows (`LEARNER_DECAY_WINDOW_NS`) and earns a periodic canary probe.
pure fn learner_effective_ewma_us(ewma_us: i64, last_probe_ns: i64, now_ns: i64) -> i64 {
    if ewma_us <= 0 { return 0; }
    if last_probe_ns <= 0 || now_ns <= last_probe_ns { return ewma_us; }
    let dt = now_ns - last_probe_ns;
    let shifts = dt / LEARNER_DECAY_WINDOW_NS;
    if shifts <= 0 { return ewma_us; }
    if shifts >= 20 { return 0; }
    return ewma_us >> shifts;
}

// Records a learner RPC outcome into Peak-EWMA + bounded fail-open probation cooldown.
// Instant Peak-EWMA rise catches 14ms gray-slow learners immediately; exponential cooldown
// (`250ms -> 4s` cap) eliminates 20ms timeout/error reconnect storms without permanent ejection.
fn router_observe_learner(rt: StaticShardRouter&, shard_id: u32, learner_id: i64,
                          rtt_us: i64, ok: bool, now_ns: i64 = 0) {
    let idx = shard_id as i64;
    if rt.n_shards < 1 || rt.n_shards > MAX_SHARDS || idx < 0 || idx >= rt.n_shards { return; }
    let ts = if now_ns > 0 { now_ns } else { clock_ns() };
    let sample = max(1, rtt_us);
    for j in 0..rt.shards[idx].learner_count {
        if rt.shards[idx].learner_ids[j] != learner_id { continue; }
        let base = learner_effective_ewma_us(rt.shards[idx].learner_ewma_us[j],
                                             rt.shards[idx].learner_last_probe_ns[j], ts);
        rt.shards[idx].learner_last_probe_ns[j] = ts;
        if ok {
            if base <= 0 || sample >= base {
                rt.shards[idx].learner_ewma_us[j] = sample;
            } else {
                rt.shards[idx].learner_ewma_us[j] = base - max(1, (base - sample) / 4);
            }
            rt.shards[idx].learner_strikes[j] = 0;
            rt.shards[idx].learner_probation_until[j] = 0;
        } else {
            // Never reward fast errors (`ECONNREFUSED` / instant `ST_ERR`) by decaying Peak-EWMA downward!
            rt.shards[idx].learner_ewma_us[j] = max(base, sample);
            let st: i32 = if rt.shards[idx].learner_strikes[j] < 5 {
                rt.shards[idx].learner_strikes[j] + 1
            } else {
                5
            };
            rt.shards[idx].learner_strikes[j] = st;
            let shift = (st - 1) as i64;
            let cd = min(LEARNER_PROBATION_MAX_NS, LEARNER_PROBATION_BASE_NS << shift);
            rt.shards[idx].learner_probation_until[j] = ts + cd;
        }
        return;
    }
}

// Shared pure P2C-lowest-Peak-EWMA + fail-open probation target picker for both `route_read_at`
// and wait-free `route_read_snap`. Returns `(decision, used_ready_pool)`.
pure fn pick_read_target(ep: const ShardEndpoint&, sid: u32, min_lsn: u64,
                         prefer_learner: bool, rr_seed: i64, ts: i64) -> RouteDecision, bool {
    let cnt = ep.learner_count;
    if prefer_learner && cnt > 0 {
        var ready: i64[8] = [0; 8];
        var n_ready: i64 = 0;
        var failopen_slot: i64 = -1;
        var failopen_score: i64 = 0;
        for slot in 0..cnt {
            if !ep.learner_alives[slot] || ep.learner_ids[slot] < 0 || ep.learner_lsns[slot] < min_lsn {
                continue;
            }
            let prob = ep.learner_probation_until[slot];
            let eff = learner_effective_ewma_us(ep.learner_ewma_us[slot], ep.learner_last_probe_ns[slot], ts);
            if prob <= ts {
                ready[n_ready] = slot;
                n_ready += 1;
            } else if failopen_slot < 0 || eff < failopen_score ||
                      (eff == failopen_score && prob < ep.learner_probation_until[failopen_slot]) {
                failopen_slot = slot;
                failopen_score = eff;
            }
        }
        if n_ready > 0 {
            let rr = if rr_seed >= 0 { rr_seed } else { 0 };
            var pick = ready[rr % n_ready];
            if n_ready >= 2 {
                let i1 = rr % n_ready;
                let step = 1 + ((rr / n_ready) % (n_ready - 1));
                let i2 = (i1 + step) % n_ready;
                let s1 = ready[i1];
                let s2 = ready[i2];
                let e1 = learner_effective_ewma_us(ep.learner_ewma_us[s1], ep.learner_last_probe_ns[s1], ts);
                let e2 = learner_effective_ewma_us(ep.learner_ewma_us[s2], ep.learner_last_probe_ns[s2], ts);
                pick = if e2 < e1 { s2 } else { s1 };
            }
            return RouteDecision {
                kind: RouteTargetKind.Learner,
                shard_id: sid,
                node_id: ep.learner_ids[pick],
                epoch: ep.epoch,
            }, true;
        }
        // Fail-open guard: never return Unavailable while an alive causal learner exists!
        if !ep.primary_alive && failopen_slot >= 0 {
            return RouteDecision {
                kind: RouteTargetKind.Learner,
                shard_id: sid,
                node_id: ep.learner_ids[failopen_slot],
                epoch: ep.epoch,
            }, false;
        }
    }
    if !ep.primary_alive {
        return RouteDecision { kind: RouteTargetKind.Unavailable, shard_id: sid, node_id: -1, epoch: ep.epoch }, false;
    }
    return RouteDecision { kind: RouteTargetKind.Primary, shard_id: sid, node_id: ep.primary_id, epoch: ep.epoch }, false;
}

// Routes a causal `min_lsn` read across the shard's multi-learner pool (`learner_ids[0..8]`) via
// Power-of-Two-Choices (P2C) lowest Peak-EWMA over non-probation healthy learners with `lsn >= min_lsn`.
// Fails open to the best alive learner if all learners are on probation and primary is unavailable!
fn route_read_at(rt: StaticShardRouter&, key: const u8[:], min_lsn: u64,
                 prefer_learner: bool = true, now_ns: i64 = 0) -> RouteDecision {
    if rt.n_shards <= 0 || rt.n_shards > MAX_SHARDS { return RouteDecision {}; }
    let sid = shard_of_key(key, rt.n_shards);
    let sidx = sid as i64;
    let ts = if now_ns > 0 { now_ns } else { clock_ns() };
    let rr = if rt.shards[sidx].learner_rr >= 0 { rt.shards[sidx].learner_rr } else { 0 };
    let dec, used_ready = pick_read_target(rt.shards[sidx], sid, min_lsn, prefer_learner, rr, ts);
    if used_ready {
        rt.shards[sidx].learner_rr = rr + 1;
    } else if prefer_learner && dec.kind == RouteTargetKind.Primary {
        rt.fallbacks += 1;
    }
    return dec;
}

fn route_read(rt: StaticShardRouter&, key: const u8[:], min_lsn: u64, prefer_learner: bool = true) -> RouteDecision {
    return route_read_at(rt, key, min_lsn, prefer_learner, 0);
}

// Applies a `gfork_wire::ST_MOVED` redirect payload (`epoch, target_shard, addr`) with per-shard
// epoch monotonicity, bounded-hop guard (`hop < rt.max_moved_hops`), and redirected `addr_out`.
// Returns `(accepted, next_decision)`.
fn handle_moved(rt: StaticShardRouter&, payload: const u8[:], hop: i64,
                addr_out: u8[>..]&) -> bool, RouteDecision {
    addr_out.clear();
    let empty = RouteDecision {};
    if rt.n_shards <= 0 || rt.n_shards > MAX_SHARDS || hop < 0 || hop >= rt.max_moved_hops {
        return false, empty;
    }
    var new_epoch: u64 = 0;
    var target_sid: u32 = 0;
    if !gfork_wire::decode_moved_payload(payload, new_epoch, target_sid, addr_out) {
        addr_out.clear();
        return false, empty;
    }
    let tidx = target_sid as i64;
    if tidx < 0 || tidx >= rt.n_shards || new_epoch <= rt.shards[tidx].epoch {
        addr_out.clear();
        return false, empty;
    }
    rt.shards[tidx].epoch = new_epoch;
    if new_epoch > rt.global_epoch { rt.global_epoch = new_epoch; }
    rt.moved_retries += 1;
    let ep = rt.shards[tidx];
    if !ep.primary_alive {
        return true, RouteDecision { kind: RouteTargetKind.Unavailable, shard_id: target_sid, node_id: -1, epoch: new_epoch };
    }
    return true, RouteDecision { kind: RouteTargetKind.Primary, shard_id: target_sid, node_id: ep.primary_id, epoch: new_epoch };
}

// Stage 43D (`CP-127c`): Wait-free `AtomicSnap<RoutingTableSnap>` publication & read-only concurrent routing!
struct RoutingTableSnap {
    n_shards:     i64             = 0,
    global_epoch: u64             = 1,
    shards:       ShardEndpoint[64] = [ShardEndpoint {}; 64],
}

fn router_snap_init(rt: const StaticShardRouter&) -> AtomicSnap<RoutingTableSnap> {
    return atomic_snap_init(RoutingTableSnap {
        n_shards:     rt.n_shards,
        global_epoch: rt.global_epoch,
        shards:       rt.shards,
    });
}

fn router_snap_publish(snap: AtomicSnap<RoutingTableSnap>&, rt: const StaticShardRouter&) -> u64 {
    return atomic_snap_publish(snap, RoutingTableSnap {
        n_shards:     rt.n_shards,
        global_epoch: rt.global_epoch,
        shards:       rt.shards,
    });
}

fn route_write_snap(snap: const AtomicSnap<RoutingTableSnap>&, key: const u8[:]) -> RouteDecision {
    let rt = atomic_snap_read(snap);
    if rt.n_shards <= 0 || rt.n_shards > MAX_SHARDS { return RouteDecision {}; }
    let sid = shard_of_key(key, rt.n_shards);
    let ep = rt.shards[sid as i64];
    if !ep.primary_alive {
        return RouteDecision { kind: RouteTargetKind.Unavailable, shard_id: sid, node_id: -1, epoch: ep.epoch };
    }
    return RouteDecision { kind: RouteTargetKind.Primary, shard_id: sid, node_id: ep.primary_id, epoch: ep.epoch };
}

fn route_read_snap(snap: const AtomicSnap<RoutingTableSnap>&, key: const u8[:],
                   min_lsn: u64, prefer_learner: bool = true, rr_hint: i64 = 0,
                   now_ns: i64 = 0) -> RouteDecision {
    let rt = atomic_snap_read(snap);
    if rt.n_shards <= 0 || rt.n_shards > MAX_SHARDS { return RouteDecision {}; }
    let sid = shard_of_key(key, rt.n_shards);
    let ep = rt.shards[sid as i64];
    var ts = now_ns;
    if ts <= 0 && prefer_learner && ep.learner_count > 0 {
        for slot in 0..ep.learner_count {
            if ep.learner_probation_until[slot] > 0 || ep.learner_ewma_us[slot] > 0 {
                ts = clock_ns();
                break;
            }
        }
    }
    let dec, _ = pick_read_target(ep, sid, min_lsn, prefer_learner, rr_hint, ts);
    return dec;
}

// ============================================================================
// Stage 45B (`CP-146`): Turnkey `ClusterClient` (Jump/Rendezvous Hash, `host:port`
// Pool, Static/DNS/S3-Manifest Discovery, `ST_MOVED` Retry, Hedged Reads,
// `scatter_fold<M>`, Keyed Virtual-Actor Forwarding) & `S3Lease` Scatter-Gather!
// ============================================================================

const MAX_CLUSTER_NODES: i64 = 128;

// Lamping-Veach Jump Consistent Hash: O(ln N), 0 memory, minimal key movement on resize.
pure fn jump_hash(key_hash: u64, n_buckets: i64) -> u32 {
    if n_buckets <= 1 { return 0; }
    let lim = if n_buckets > 2147483647 { 2147483647 } else { n_buckets };
    var k = key_hash;
    var b: i64 = -1;
    var j: i64 = 0;
    while j < lim {
        b = j;
        k = k * 2862933555777941757 + 1;
        let denom = ((k >> 33) + 1) as f64;
        j = ((b + 1) * (2147483648.0 / denom)) as! i64;
    }
    return b as! u32;
}

pure fn fnv1a_u64(data: const u8[:]) -> u64 {
    return fnv1a_64(data);
}

// HRW Rendezvous hash: picks the highest-scoring ALIVE node ID (tolerates heterogeneous drops with 0 ring rebuild).
pure fn rendezvous_shard(key: const u8[:], node_ids: const u64[:], alive: const bool[:]) -> i64 {
    if node_ids.len == 0 || node_ids.len != alive.len { return -1; }
    let kh = fnv1a_u64(key);
    var best_idx: i64 = -1;
    var best_score: u64 = 0;
    for i in 0..node_ids.len {
        if !alive[i] { continue; }
        var x = kh ^ (node_ids[i] * 0x9E3779B97F4A7C15);
        x ^= x >> 33;
        x *= 0xFF51AFD7ED558CCD;
        x ^= x >> 33;
        x *= 0xC4CEB9FE1A85EC53;
        x ^= x >> 33;
        if best_idx < 0 || x > best_score {
            best_score = x;
            best_idx = i;
        }
    }
    return best_idx;
}

struct NodeAddr {
    in_use:   bool    = false,
    node_id:  i64     = -1,
    host_buf: u8[128] = [0; 128],
    host_len: i32     = 0,
    port:     i64     = 0,
    sock:     i64     = -1,
    alive:    bool    = true,
}

root struct ClusterClient {
    router:          StaticShardRouter = StaticShardRouter {},
    nodes:           NodeAddr[128]     = [NodeAddr {}; 128],
    node_count:      i64               = 0,
    next_req_id:     u32               = 1,
    timeout_ms:      i64               = 2000,
    hedge_delay_ms:  i64               = 15,
    max_moved_hops:  i64               = 3,
    auth_token:       u8[>..]           = [],
    rpc_calls:        i64               = 0,
    moved_retries:    i64               = 0,
    hedged_wins:      i64               = 0,
    hedge_tokens:     i64               = 50,  // 53C-SHARD-GRAY-FAILURE: <=10% retry-storm budget (10 tok/hedge, +1/read)
    hedge_max_tokens: i64               = 100, // Max burst = 10 hedges
    hedge_suppressed: i64               = 0,   // Count of hedges suppressed by token bucket
}

fn parse_host_port(addr: const u8[:], host_out: u8[>..]&, port_out: i64&) -> bool {
    host_out.clear();
    port_out = 0;
    if addr.len < 3 { return false; }
    var h_start: i64 = 0;
    var h_end: i64 = 0;
    var p_start: i64 = 0;
    if addr[0] == '[' {
        let rb = find_byte(addr, ']');
        if rb <= 1 || rb + 2 >= addr.len || addr[rb + 1] != ':' { return false; }
        h_start = 1; h_end = rb; p_start = rb + 2;
    } else {
        let col = find_byte(addr, ':');
        if col <= 0 || col + 1 >= addr.len || find_byte(addr[col + 1..], ':') >= 0 { return false; }
        h_start = 0; h_end = col; p_start = col + 1;
    }
    if h_end - h_start > 128 { return false; }
    var p: i64 = 0;
    for i in p_start..addr.len {
        let b = addr[i];
        if b < '0' || b > '9' { return false; }
        p = p * 10 + (b - '0');
        if p > 65535 { return false; }
    }
    if p <= 0 { return false; }
    host_out.append(addr[h_start..h_end]);
    port_out = p;
    return true;
}

fn cluster_close(cc: ClusterClient&) {
    for i in 0..cc.node_count {
        if cc.nodes[i].sock >= 0 {
            let _ = tcp::close(cc.nodes[i].sock);
            cc.nodes[i].sock = -1;
        }
    }
}

fn cluster_register_node(cc: ClusterClient&, node_id: i64, host: const u8[:], port: i64) -> bool {
    if host.len <= 0 || host.len > 128 || port <= 0 || port > 65535 { return false; }
    for i in 0..cc.node_count {
        if cc.nodes[i].node_id == node_id {
            if cc.nodes[i].sock >= 0 { let _ = tcp::close(cc.nodes[i].sock); cc.nodes[i].sock = -1; }
            cc.nodes[i].host_len = host.len as! i32;
            copy_from(cc.nodes[i].host_buf[..host.len], host);
            cc.nodes[i].port = port;
            cc.nodes[i].alive = true;
            return true;
        }
    }
    if cc.node_count >= MAX_CLUSTER_NODES { return false; }
    let idx = cc.node_count;
    cc.node_count += 1;
    cc.nodes[idx].in_use = true;
    cc.nodes[idx].node_id = node_id;
    cc.nodes[idx].host_len = host.len as! i32;
    copy_from(cc.nodes[idx].host_buf[..host.len], host);
    cc.nodes[idx].port = port;
    cc.nodes[idx].sock = -1;
    cc.nodes[idx].alive = true;
    return true;
}

// Static topology init: validates all `host:port` entries before atomically replacing `cc` topology!
fn cluster_init_static(cc: ClusterClient&, shard_addrs: const (const u8[:])[:], epoch: u64 = 1) -> bool {
    if shard_addrs.len <= 0 || shard_addrs.len > MAX_SHARDS { return false; }
    var hosts = csr::CsrBytes {};
    var ports: i64[>..] = [];
    var host: u8[>..] = [];
    for s in 0..shard_addrs.len {
        var port: i64 = 0;
        if !parse_host_port(shard_addrs[s], host, port) { return false; }
        let _ = csr::csr_push(hosts, host[..]);
        ports.push(port);
    }
    cluster_close(cc);
    cc.node_count = 0;
    router_init(cc.router, shard_addrs.len, epoch);
    for s in 0..shard_addrs.len {
        if !cluster_register_node(cc, s, csr::csr_get(hosts, s), ports[s]) { return false; }
        router_set_shard(cc.router, s as! u32, s, -1, false, true);
    }
    return true;
}

// S3-manifest discovery (0 Etcd!): validates all lines before atomically swapping `cc` topology!
fn cluster_discover_s3<C>(cc: ClusterClient&, store: C&, manifest_key: const u8[:], epoch: u64 = 1) -> bool {
    var raw: u8[>..] = [];
    var etag_ig: u8[>..] = [];
    if !::obj_get(store, manifest_key, raw, etag_ig) || raw.len == 0 { return false; }
    var hosts = csr::CsrBytes {};
    var ports: i64[>..] = [];
    var host: u8[>..] = [];
    var p: i64 = 0;
    while p < raw.len {
        let nl = find_byte(raw[p..], '\n');
        let e = if nl < 0 { raw.len } else { p + nl };
        var line = raw[p..e];
        if line.len > 0 && line[line.len - 1] == '\r' { line = line[..line.len - 1]; }
        if line.len > 0 && line[0] != '#' {
            var port: i64 = 0;
            if !parse_host_port(line, host, port) { return false; }
            let _ = csr::csr_push(hosts, host[..]);
            ports.push(port);
        }
        p = if nl < 0 { raw.len } else { e + 1 };
    }
    let nh = csr::csr_len(hosts);
    if nh <= 0 || nh > MAX_SHARDS { return false; }
    cluster_close(cc);
    cc.node_count = 0;
    router_init(cc.router, nh, epoch);
    for s in 0..nh {
        if !cluster_register_node(cc, s, csr::csr_get(hosts, s), ports[s]) { return false; }
        router_set_shard(cc.router, s as! u32, s, -1, false, true);
    }
    return true;
}

// DNS seed-host discovery (`tcp::resolve` A/AAAA -> shard ring on `default_port`, 0 Etcd!).
fn cluster_discover_dns(cc: ClusterClient&, hostname: const u8[:], default_port: i64, epoch: u64 = 1) -> bool {
    if hostname.len == 0 || default_port <= 0 || default_port > 65535 { return false; }
    var ips: u8[>..] = [];
    if !tcp::resolve(hostname, ips) || ips.len == 0 { return false; }
    var hosts = csr::CsrBytes {};
    var p: i64 = 0;
    while p < ips.len && csr::csr_len(hosts) < MAX_SHARDS {
        let nl = find_byte(ips[p..], '\n');
        let e = if nl < 0 { ips.len } else { p + nl };
        let ip = ips[p..e];
        p = if nl < 0 { ips.len } else { e + 1 };
        if ip.len == 0 || ip.len > 128 { continue; }
        let _ = csr::csr_push(hosts, ip);
    }
    let nh = csr::csr_len(hosts);
    if nh == 0 { return false; }
    cluster_close(cc);
    cc.node_count = 0;
    router_init(cc.router, nh, epoch);
    for s in 0..nh {
        if !cluster_register_node(cc, s, csr::csr_get(hosts, s), default_port) { return false; }
        router_set_shard(cc.router, s as! u32, s, -1, false, true);
    }
    return true;
}

fn cluster_find_node(cc: const ClusterClient&, node_id: i64) -> i64 {
    for i in 0..cc.node_count {
        if cc.nodes[i].node_id == node_id { return i; }
    }
    return -1;
}

fn cluster_recv_wire_resp(fd: i64, rx: u8[>..]&, timeout_ms: i64) -> bool {
    rx.clear();
    let deadline = clock_ns() + max(1, timeout_ms) * time::NS_PER_MS;
    loop {
        if rx.len >= gfork_wire::RESP_HDR_BYTES {
            let vl = binary::u32le(rx[..], 16) as i64;
            if vl < 0 || vl > gfork_wire::MAX_WIRE_VAL { return false; }
            if rx.len >= gfork_wire::RESP_HDR_BYTES + vl { return true; }
        }
        let rem = (deadline - clock_ns()) / time::NS_PER_MS;
        if rem <= 0 { return false; }
        let n = tcp::recv(fd, rx, max(1, rem));
        if n <= 0 { return false; }
        if rx.len > gfork_wire::MAX_RX_BUF { return false; }
    }
}

pure fn cluster_op_idempotent(op: u8) -> bool {
    return op == gfork_wire::OP_PING || op == gfork_wire::OP_GET || op == gfork_wire::OP_LSN ||
           op == gfork_wire::OP_INFO || op == gfork_wire::OP_CRDT_GET || op == gfork_wire::OP_SCATTER_OP ||
           op == gfork_wire::OP_SET || op == gfork_wire::OP_DEL;
}

// Ensures `cc.nodes[idx].sock` is connected (and authenticated if `auth_token` is set).
fn cluster_ensure_conn(cc: ClusterClient&, idx: i64, tmo: i64) -> bool {
    if cc.nodes[idx].sock >= 0 { return true; }
    let host = cc.nodes[idx].host_buf[..cc.nodes[idx].host_len];
    let fd, ok_c = tcp::connect(host, cc.nodes[idx].port, tmo);
    if !ok_c { cc.nodes[idx].alive = false; return false; }
    cc.nodes[idx].sock = fd;
    cc.nodes[idx].alive = true;
    if cc.auth_token.len > 0 {
        var tx: u8[>..] = [];
        var rx: u8[>..] = [];
        let arid = cc.next_req_id; cc.next_req_id += 1;
        gfork_wire::encode_req(gfork_wire::OP_AUTH, arid, cc.auth_token[..], "", tx);
        var ast: u8 = 0; var arr: u32 = 0; var alsn: u64 = 0; var apos: i64 = 0;
        var aval: u8[>..] = [];
        if !tcp::send(fd, tx[..], tmo) || !cluster_recv_wire_resp(fd, rx, tmo) ||
           !gfork_wire::decode_resp_val(rx[..], apos, ast, arr, alsn, aval) ||
           apos != rx.len || arr != arid || ast != gfork_wire::ST_OK {
            let _ = tcp::close(fd); cc.nodes[idx].sock = -1;
            return false;
        }
    }
    return true;
}

fn cluster_rpc_node(cc: ClusterClient&, node_id: i64, op: u8, key: const u8[:], val: const u8[:],
                    resp_val_out: u8[>..]&, lsn_out: u64&, custom_timeout_ms: i64 = 0,
                    allow_retry: bool = true) -> u8 {
    resp_val_out.clear();
    lsn_out = 0;
    let idx = cluster_find_node(cc, node_id);
    if idx < 0 { return gfork_wire::ST_ERR; }
    let tmo = if custom_timeout_ms > 0 { custom_timeout_ms } else { cc.timeout_ms };
    var tx: u8[>..] = [];
    var rx: u8[>..] = [];
    for attempt in 0..2 {
        let was_pooled = cc.nodes[idx].sock >= 0;
        if !was_pooled && !cluster_ensure_conn(cc, idx, tmo) {
            return gfork_wire::ST_ERR;
        }
        tx.clear();
        let rid = cc.next_req_id; cc.next_req_id += 1;
        gfork_wire::encode_req(op, rid, key, val, tx);
        let fd = cc.nodes[idx].sock;
        let sent_ok = tcp::send(fd, tx[..], tmo);
        if !sent_ok || !cluster_recv_wire_resp(fd, rx, tmo) {
            let _ = tcp::close(fd);
            cc.nodes[idx].sock = -1;
            let can_retry = allow_retry && attempt == 0 && was_pooled && (!sent_ok || cluster_op_idempotent(op));
            if can_retry { continue; }
            cc.nodes[idx].alive = false;
            return gfork_wire::ST_ERR;
        }
        var st: u8 = gfork_wire::ST_ERR;
        var rrid: u32 = 0;
        var rpos: i64 = 0;
        if !gfork_wire::decode_resp_val(rx[..], rpos, st, rrid, lsn_out, resp_val_out) ||
           rpos != rx.len || rrid != rid {
            let _ = tcp::close(fd);
            cc.nodes[idx].sock = -1;
            resp_val_out.clear();
            return gfork_wire::ST_ERR;
        }
        cc.rpc_calls += 1;
        return st;
    }
    return gfork_wire::ST_ERR;
}

// Adaptive hedge delay (`ms`): scales to `2 * min_healthy_learner_ewma + 2ms` clamped to
// `[1, cc.hedge_delay_ms]`, falling back to `cc.hedge_delay_ms` when unobserved.
fn cluster_adaptive_hedge_ms(cc: const ClusterClient&, shard_id: u32, now_ns: i64 = 0) -> i64 {
    let base_ms = max(1, cc.hedge_delay_ms);
    let idx = shard_id as i64;
    if cc.router.n_shards < 1 || cc.router.n_shards > MAX_SHARDS || idx < 0 || idx >= cc.router.n_shards {
        return base_ms;
    }
    let ts = if now_ns > 0 { now_ns } else { clock_ns() };
    let cnt = cc.router.shards[idx].learner_count;
    var best_us: i64 = 0;
    for j in 0..cnt {
        if !cc.router.shards[idx].learner_alives[j] || cc.router.shards[idx].learner_probation_until[j] > ts {
            continue;
        }
        let eff = learner_effective_ewma_us(cc.router.shards[idx].learner_ewma_us[j],
                                            cc.router.shards[idx].learner_last_probe_ns[j], ts);
        if eff > 0 && (best_us == 0 || eff < best_us) { best_us = eff; }
    }
    if best_us <= 0 { return base_ms; }
    let adapt_ms = (best_us * 2) / 1000 + 2;
    return max(1, min(base_ms, adapt_ms));
}

// Replenishes +1 hedge token per read (clamped to `hedge_max_tokens`) and returns whether
// budget allows firing a hedge (`>= HEDGE_TOKEN_COST = 10`, enforcing <=10% steady-state rate).
fn cluster_hedge_budget_ready(cc: ClusterClient&) -> bool {
    cc.hedge_tokens = min(cc.hedge_max_tokens, cc.hedge_tokens + 1);
    return cc.hedge_tokens >= HEDGE_TOKEN_COST;
}

fn cluster_call_from_dec(cc: ClusterClient&, dec_in: RouteDecision, key: const u8[:], op: u8,
                         val: const u8[:], resp_val_out: u8[>..]&, lsn_out: u64&) -> u8 {
    var dec = dec_in;
    if dec.kind == RouteTargetKind.Unavailable { return gfork_wire::ST_ERR; }
    cc.router.max_moved_hops = cc.max_moved_hops;
    var hop: i64 = 0;
    while hop <= cc.max_moved_hops {
        let is_lr = dec.kind == RouteTargetKind.Learner;
        let t0 = if is_lr { clock_ns() } else { 0 };
        let st = cluster_rpc_node(cc, dec.node_id, op, key, val, resp_val_out, lsn_out);
        if is_lr && st != gfork_wire::ST_MOVED {
            let now = clock_ns();
            let ok_l = st == gfork_wire::ST_OK || st == gfork_wire::ST_NOT_FOUND;
            router_observe_learner(cc.router, dec.shard_id, dec.node_id, max(1, (now - t0) / 1000), ok_l, now);
            if ok_l { router_update_learner_node_lsn(cc.router, dec.shard_id, dec.node_id, lsn_out); }
        }
        if st != gfork_wire::ST_MOVED { return st; }
        var new_addr: u8[>..] = [];
        let ok_m, ndec = handle_moved(cc.router, resp_val_out[..], hop, new_addr);
        if !ok_m || ndec.kind == RouteTargetKind.Unavailable { return gfork_wire::ST_ERR; }
        if new_addr.len > 0 {
            var h: u8[>..] = []; var p: i64 = 0;
            if !parse_host_port(new_addr[..], h, p) { return gfork_wire::ST_ERR; }
            if !cluster_register_node(cc, ndec.node_id, h[..], p) { return gfork_wire::ST_ERR; }
        }
        cc.moved_retries += 1;
        dec = ndec;
        hop += 1;
    }
    return gfork_wire::ST_ERR;
}

// Turnkey routed RPC with automatic `ST_MOVED` redirect & endpoint refresh!
fn cluster_call(cc: ClusterClient&, key: const u8[:], op: u8, val: const u8[:],
                min_lsn: u64, is_write: bool, resp_val_out: u8[>..]&, lsn_out: u64&) -> u8 {
    let dec = if is_write { route_write(cc.router, key) } else { route_read(cc.router, key, min_lsn, true) };
    return cluster_call_from_dec(cc, dec, key, op, val, resp_val_out, lsn_out);
}

// Hedged read (`CP-146` + `53C-SHARD-GRAY-FAILURE`): P2C-EWMA learner selection, adaptive hedge delay,
// <=10% retry-storm token-bucket cap, & Peak-EWMA + bounded probation feedback eliminating reconnect storms!
fn cluster_read_hedged(cc: ClusterClient&, key: const u8[:], min_lsn: u64,
                       resp_val_out: u8[>..]&, lsn_out: u64&) -> u8 {
    let now0 = clock_ns();
    let d1 = route_read_at(cc.router, key, min_lsn, true, now0);
    if d1.kind == RouteTargetKind.Unavailable { return gfork_wire::ST_ERR; }
    let d2 = route_write(cc.router, key);
    let has_distinct_hedge = d2.kind != RouteTargetKind.Unavailable && d2.node_id != d1.node_id;
    let budget_ok = cluster_hedge_budget_ready(cc);
    let can_hedge = has_distinct_hedge && budget_ok;
    let adapt_ms = if has_distinct_hedge { cluster_adaptive_hedge_ms(cc, d1.shard_id, now0) } else { cc.timeout_ms };
    let t1 = if can_hedge { adapt_ms } else { cc.timeout_ms };
    let st1 = cluster_rpc_node(cc, d1.node_id, gfork_wire::OP_GET, key, "", resp_val_out, lsn_out, t1, false);
    let t_done = clock_ns();
    let rtt_us = max(1, (t_done - now0) / 1000);
    if st1 == gfork_wire::ST_MOVED {
        let stm = cluster_call_from_dec(cc, d1, key, gfork_wire::OP_GET, "", resp_val_out, lsn_out);
        if (stm == gfork_wire::ST_OK || stm == gfork_wire::ST_NOT_FOUND) && lsn_out >= min_lsn {
            return stm;
        }
        resp_val_out.clear();
        return gfork_wire::ST_ERR;
    }
    let fresh_ok = (st1 == gfork_wire::ST_OK || st1 == gfork_wire::ST_NOT_FOUND) && lsn_out >= min_lsn;
    if has_distinct_hedge && !budget_ok && (!fresh_ok || rtt_us >= adapt_ms * 1000) {
        cc.hedge_suppressed += 1;
    }
    if d1.kind == RouteTargetKind.Learner {
        router_observe_learner(cc.router, d1.shard_id, d1.node_id, rtt_us, fresh_ok, t_done);
        if fresh_ok { router_update_learner_node_lsn(cc.router, d1.shard_id, d1.node_id, lsn_out); }
    }
    if fresh_ok { return st1; }
    if !can_hedge {
        resp_val_out.clear();
        return gfork_wire::ST_ERR;
    }
    // Spend <=10% retry-storm budget token and hedge to owning shard primary (guaranteed fresh LSN)!
    cc.hedge_tokens -= HEDGE_TOKEN_COST;
    let st2 = cluster_call_from_dec(cc, d2, key, gfork_wire::OP_GET, "", resp_val_out, lsn_out);
    if (st2 == gfork_wire::ST_OK || st2 == gfork_wire::ST_NOT_FOUND) && lsn_out >= min_lsn {
        cc.hedged_wins += 1;
        return st2;
    }
    resp_val_out.clear();
    return gfork_wire::ST_ERR;
}

// Generic `scatter_fold<M, F>` (`CP-157`): 2-phase pipelined fan-out across all alive shards
// (Phase 1: send all distinct-node shard requests back-to-back in `O(1 * RTT)`; Phase 2: receive
// & fold in deterministic shard order `0..n_shards`, cleanly serializing shards co-hosted on the same node!).
fn scatter_fold<M, F>(cc: ClusterClient&, op: u8, key_prefix: const u8[:], val: const u8[:], acc: M&) -> i64 {
    let ns = cc.router.n_shards;
    if ns <= 0 || ns > MAX_SHARDS { return 0; }
    let tmo = cc.timeout_ms;
    var nidxs:          i64[64]  = [-1; 64];
    var rids:           u32[64]  = [0; 64];
    var was_p:          bool[64] = [false; 64];
    var deferred:       bool[64] = [false; 64];
    var node_in_flight: bool[128] = [false; 128];
    var tx: u8[>..] = [];
    // Phase 1: Send to every alive distinct-node shard concurrently (overlap all N shard latencies into 1 RTT!).
    for s in 0..ns {
        let ep = cc.router.shards[s];
        if !ep.primary_alive { continue; }
        let idx = cluster_find_node(cc, ep.primary_id);
        if idx < 0 || idx >= MAX_CLUSTER_NODES { continue; }
        // Never pipeline two frames onto one socket: defer co-hosted shards until Phase 2 drains the socket!
        if node_in_flight[idx] {
            deferred[s] = true;
            continue;
        }
        let pooled = cc.nodes[idx].sock >= 0;
        if !cluster_ensure_conn(cc, idx, tmo) { continue; }
        tx.clear();
        let rid = cc.next_req_id; cc.next_req_id += 1;
        gfork_wire::encode_req(op, rid, key_prefix, val, tx);
        if !tcp::send(cc.nodes[idx].sock, tx[..], tmo) {
            let _ = tcp::close(cc.nodes[idx].sock);
            cc.nodes[idx].sock = -1;
            if pooled && cluster_ensure_conn(cc, idx, tmo) && tcp::send(cc.nodes[idx].sock, tx[..], tmo) {
                nidxs[s] = idx; rids[s] = rid; was_p[s] = false; node_in_flight[idx] = true;
            } else {
                cc.nodes[idx].alive = false;
            }
            continue;
        }
        nidxs[s] = idx;
        rids[s] = rid;
        was_p[s] = pooled;
        node_in_flight[idx] = true;
    }
    // Phase 2: Collect replies in deterministic shard order (retrying stale pooled sockets & running deferred co-hosted shards).
    var ok_shards: i64 = 0;
    var rx: u8[>..] = [];
    var rbuf: u8[>..] = [];
    for s in 0..ns {
        if deferred[s] {
            let ep = cc.router.shards[s];
            var dlsn: u64 = 0;
            let dst = cluster_rpc_node(cc, ep.primary_id, op, key_prefix, val, rbuf, dlsn, tmo, true);
            if dst == gfork_wire::ST_OK {
                F(acc, s as! u32, dst, dlsn, rbuf[..]);
                ok_shards += 1;
            }
            continue;
        }
        let idx = nidxs[s];
        if idx < 0 { continue; }
        let fd = cc.nodes[idx].sock;
        var st: u8 = gfork_wire::ST_ERR;
        var lsn: u64 = 0;
        var ok_r = fd >= 0 && cluster_recv_wire_resp(fd, rx, tmo);
        if ok_r {
            var rrid: u32 = 0; var rpos: i64 = 0;
            rbuf.clear();
            ok_r = gfork_wire::decode_resp_val(rx[..], rpos, st, rrid, lsn, rbuf) &&
                   rpos == rx.len && rrid == rids[s];
        }
        if !ok_r {
            if fd >= 0 { let _ = tcp::close(fd); cc.nodes[idx].sock = -1; }
            if was_p[s] && cluster_op_idempotent(op) {
                st = cluster_rpc_node(cc, cc.nodes[idx].node_id, op, key_prefix, val, rbuf, lsn, tmo, false);
                ok_r = st == gfork_wire::ST_OK;
            } else {
                cc.nodes[idx].alive = false;
            }
        } else {
            cc.rpc_calls += 1;
        }
        if ok_r && st == gfork_wire::ST_OK {
            F(acc, s as! u32, st, lsn, rbuf[..]);
            ok_shards += 1;
        }
    }
    return ok_shards;
}

// Keyed virtual-actor forwarding: maps `actor_key` via Jump Consistent Hash to owning shard primary with `ST_MOVED` retry!
fn cluster_actor_forward(cc: ClusterClient&, actor_key: const u8[:], payload: const u8[:],
                         resp_val_out: u8[>..]&, lsn_out: u64&) -> u8 {
    if cc.router.n_shards <= 0 || cc.router.n_shards > MAX_SHARDS { return gfork_wire::ST_ERR; }
    let sid = jump_hash(fnv1a_u64(actor_key), cc.router.n_shards);
    let ep = cc.router.shards[sid as i64];
    if !ep.primary_alive { return gfork_wire::ST_ERR; }
    let dec = RouteDecision { kind: RouteTargetKind.Primary, shard_id: sid, node_id: ep.primary_id, epoch: ep.epoch };
    return cluster_call_from_dec(cc, dec, actor_key, gfork_wire::OP_SET, payload, resp_val_out, lsn_out);
}

// ---- `S3Lease`: Zero-Coordinator Stateless Scatter-Gather Lease over S3 CAS (`If-None-Match` / `If-Match`) ----
struct S3Lease {
    key_buf:          u8[256] = [0; 256],
    key_len:          i32     = 0,
    owner_id:         u64     = 0,
    fence_token:      u64     = 0,
    expires_wall_sec: i64     = 0,
    etag_buf:         u8[128] = [0; 128],
    etag_len:         i32     = 0,
}

fn s3_lease_set_meta(out: S3Lease&, key: const u8[:], etag: const u8[:],
                     owner_id: u64, fence: u64, exp: i64) -> bool {
    if key.len == 0 || key.len > 256 || etag.len == 0 || etag.len > 128 { return false; }
    out.key_len = key.len as! i32;
    copy_from(out.key_buf[..key.len], key);
    out.etag_len = etag.len as! i32;
    copy_from(out.etag_buf[..etag.len], etag);
    out.owner_id = owner_id;
    out.fence_token = fence;
    out.expires_wall_sec = exp;
    return true;
}

fn s3_lease_encode(owner_id: u64, fence: u64, expires_sec: i64, out: u8[>..]&) {
    out.clear();
    out.resize(24, 0);
    binary::put_u64le(out[..], 0, owner_id);
    binary::put_u64le(out[..], 8, fence);
    binary::put_u64le(out[..], 16, expires_sec as! u64);
}

pure fn s3_lease_decode(raw: const u8[:]) -> u64, u64, i64, bool {
    if raw.len != 24 { return 0, 0, 0, false; }
    return binary::u64le(raw, 0), binary::u64le(raw, 8), binary::u64le(raw, 16) as! i64, true;
}

// Acquires an exclusive fenced lease key over any `ObjectStore` (`SimS3` / `s3::S3Client`).
// Unclaimed -> `If-None-Match: *` (`obj_put_if_absent`); expired/released -> atomic CAS takeover (`obj_put_cas`) bumping `fence_token`!
fn s3_lease_acquire<C>(store: C&, lease_key: const u8[:], owner_id: u64, ttl_sec: i64,
                       now: time::WallSec, out: S3Lease&) -> bool {
    if lease_key.len == 0 || lease_key.len > 256 || owner_id == 0 || ttl_sec <= 0 ||
       now.sec > 9223372036854775807 - ttl_sec { return false; }
    let exp = now.sec + ttl_sec;
    var body: u8[>..] = [];
    s3_lease_encode(owner_id, 1, exp, body);
    var etag: u8[>..] = [];
    let st = ::obj_put_if_absent(store, lease_key, body[..], etag);
    if st == 0 {
        return s3_lease_set_meta(out, lease_key, etag[..], owner_id, 1, exp);
    }
    var cur_raw: u8[>..] = [];
    var cur_etag: u8[>..] = [];
    if !::obj_get(store, lease_key, cur_raw, cur_etag) || cur_etag.len == 0 { return false; }
    let _, cur_fence, cur_exp, ok_d = s3_lease_decode(cur_raw[..]);
    if !ok_d || now.sec < cur_exp || cur_fence == 0xFFFFFFFFFFFFFFFF { return false; }
    let next_fence = cur_fence + 1;
    s3_lease_encode(owner_id, next_fence, exp, body);
    var new_etag: u8[>..] = [];
    if ::obj_put_cas(store, lease_key, cur_etag[..], body[..], new_etag) != 0 { return false; }
    return s3_lease_set_meta(out, lease_key, new_etag[..], owner_id, next_fence, exp);
}

fn s3_lease_renew<C>(store: C&, lease: S3Lease&, ttl_sec: i64, now: time::WallSec) -> bool {
    if lease.key_len <= 0 || lease.etag_len <= 0 || ttl_sec <= 0 ||
       now.sec > 9223372036854775807 - ttl_sec { return false; }
    let exp = now.sec + ttl_sec;
    var body: u8[>..] = [];
    s3_lease_encode(lease.owner_id, lease.fence_token, exp, body);
    var new_etag: u8[>..] = [];
    if ::obj_put_cas(store, lease.key_buf[..lease.key_len], lease.etag_buf[..lease.etag_len], body[..], new_etag) != 0 {
        return false;
    }
    if new_etag.len == 0 || new_etag.len > 128 { return false; }
    lease.expires_wall_sec = exp;
    lease.etag_len = new_etag.len as! i32;
    copy_from(lease.etag_buf[..new_etag.len], new_etag[..]);
    return true;
}

// Atomic CAS release (0 TOCTOU split-brain!): writes an expired tombstone (`owner=0, expires=0`) preserving monotonic `fence_token`!
fn s3_lease_release<C>(store: C&, lease: S3Lease&) -> bool {
    if lease.key_len <= 0 || lease.etag_len <= 0 { return false; }
    var body: u8[>..] = [];
    s3_lease_encode(0, lease.fence_token, 0, body);
    var new_etag: u8[>..] = [];
    if ::obj_put_cas(store, lease.key_buf[..lease.key_len], lease.etag_buf[..lease.etag_len], body[..], new_etag) != 0 {
        return false;
    }
    lease.etag_len = 0;
    lease.expires_wall_sec = 0;
    return true;
}

// Claims up to `max_claims` stateless scatter-gather partitions under `<prefix>/part-<i>` via `S3Lease`!
fn s3_scatter_claim_partitions<C>(store: C&, prefix: const u8[:], n_parts: i64, owner_id: u64,
                                  ttl_sec: i64, now: time::WallSec, max_claims: i64,
                                  claimed_parts_out: i64[>..]&, leases_out: S3Lease[>..]&) -> i64 {
    claimed_parts_out.clear();
    leases_out.clear();
    var k: u8[>..] = [];
    for p in 0..n_parts {
        if claimed_parts_out.len >= max_claims { break; }
        k.clear();
        format(k, prefix, "/part-", p);
        var ls = S3Lease {};
        if s3_lease_acquire(store, k[..], owner_id, ttl_sec, now, ls) {
            claimed_parts_out.push(p);
            leases_out.push(ls);
        }
    }
    return claimed_parts_out.len;
}
