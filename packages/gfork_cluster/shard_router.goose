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

import gfork_wire;

const MAX_SHARDS:             i64 = 64;
const MAX_LEARNERS_PER_SHARD: i64 = 8;

struct ShardEndpoint {
    shard_id:       u32     = 0,
    primary_id:     i64     = 0,
    learner_id:     i64     = -1,          // Legacy slot-0 mirror (100% compat)
    learner_lsn:    u64     = 0,           // Legacy slot-0 mirror (100% compat)
    learner_alive:  bool    = false,       // Legacy slot-0 mirror (100% compat)
    learner_ids:    i64[8]  = [-1; 8],     // Stage 41B multi-learner pool (up to 8 read replicas/shard)
    learner_lsns:   u64[8]  = [0; 8],
    learner_alives: bool[8] = [false; 8],
    learner_count:  i64     = 0,
    learner_rr:     i64     = 0,
    primary_alive:  bool    = true,
    epoch:          u64     = 1,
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

root struct StaticShardRouter {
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
    var h: u64 = 14695981039346656037;
    for b in key {
        h ^= b;
        h *= 1099511628211;
    }
    return (h % (n_shards as! u64)) as! u32;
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

// Adds a non-voting WAL learner to a shard's multi-learner pool (up to `MAX_LEARNERS_PER_SHARD = 8`).
fn router_add_learner(rt: StaticShardRouter&, shard_id: u32, learner_id: i64, alive: bool = true, lsn: u64 = 0) -> bool {
    let idx = shard_id as i64;
    if rt.n_shards < 1 || rt.n_shards > MAX_SHARDS || idx < 0 || idx >= rt.n_shards || learner_id < 0 { return false; }
    for j in 0..rt.shards[idx].learner_count {
        if rt.shards[idx].learner_ids[j] == learner_id {
            rt.shards[idx].learner_alives[j] = alive;
            if lsn > rt.shards[idx].learner_lsns[j] { rt.shards[idx].learner_lsns[j] = lsn; }
            if j == 0 {
                rt.shards[idx].learner_alive = alive;
                rt.shards[idx].learner_lsn = rt.shards[idx].learner_lsns[0];
            }
            return true;
        }
    }
    let cnt = rt.shards[idx].learner_count;
    if cnt >= MAX_LEARNERS_PER_SHARD { return false; }
    rt.shards[idx].learner_ids[cnt] = learner_id;
    rt.shards[idx].learner_lsns[cnt] = lsn;
    rt.shards[idx].learner_alives[cnt] = alive;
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
            rt.shards[idx].learner_alives[j] = alive;
            if lsn > rt.shards[idx].learner_lsns[j] { rt.shards[idx].learner_lsns[j] = lsn; }
            if j == 0 {
                rt.shards[idx].learner_alive = alive;
                rt.shards[idx].learner_lsn = rt.shards[idx].learner_lsns[0];
            }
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

// Routes a causal `min_lsn` read across the shard's multi-learner pool (`learner_ids[0..8]`) via round-robin
// over healthy learners with `lsn >= min_lsn`, automatically falling back to primary otherwise!
fn route_read(rt: StaticShardRouter&, key: const u8[:], min_lsn: u64, prefer_learner: bool = true) -> RouteDecision {
    if rt.n_shards <= 0 || rt.n_shards > MAX_SHARDS { return RouteDecision {}; }
    let sid = shard_of_key(key, rt.n_shards);
    let sidx = sid as i64;
    let cnt = rt.shards[sidx].learner_count;
    if prefer_learner && cnt > 0 {
        let start = rt.shards[sidx].learner_rr % cnt;
        for step in 0..cnt {
            let slot = (start + step) % cnt;
            if rt.shards[sidx].learner_alives[slot] &&
               rt.shards[sidx].learner_ids[slot] >= 0 &&
               rt.shards[sidx].learner_lsns[slot] >= min_lsn {
                rt.shards[sidx].learner_rr = (slot + 1) % cnt;
                return RouteDecision {
                    kind: RouteTargetKind.Learner,
                    shard_id: sid,
                    node_id: rt.shards[sidx].learner_ids[slot],
                    epoch: rt.shards[sidx].epoch,
                };
            }
        }
    }
    let ep = rt.shards[sidx];
    if !ep.primary_alive {
        return RouteDecision { kind: RouteTargetKind.Unavailable, shard_id: sid, node_id: -1, epoch: ep.epoch };
    }
    if prefer_learner { rt.fallbacks += 1; }
    return RouteDecision { kind: RouteTargetKind.Primary, shard_id: sid, node_id: ep.primary_id, epoch: ep.epoch };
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
                   min_lsn: u64, prefer_learner: bool = true, rr_hint: i64 = 0) -> RouteDecision {
    let rt = atomic_snap_read(snap);
    if rt.n_shards <= 0 || rt.n_shards > MAX_SHARDS { return RouteDecision {}; }
    let sid = shard_of_key(key, rt.n_shards);
    let ep = rt.shards[sid as i64];
    if prefer_learner && ep.learner_count > 0 {
        let start = (if rr_hint >= 0 { rr_hint } else { 0 }) % ep.learner_count;
        for step in 0..ep.learner_count {
            let slot = (start + step) % ep.learner_count;
            if ep.learner_alives[slot] && ep.learner_ids[slot] >= 0 && ep.learner_lsns[slot] >= min_lsn {
                return RouteDecision {
                    kind: RouteTargetKind.Learner,
                    shard_id: sid,
                    node_id: ep.learner_ids[slot],
                    epoch: ep.epoch,
                };
            }
        }
    }
    if !ep.primary_alive {
        return RouteDecision { kind: RouteTargetKind.Unavailable, shard_id: sid, node_id: -1, epoch: ep.epoch };
    }
    return RouteDecision { kind: RouteTargetKind.Primary, shard_id: sid, node_id: ep.primary_id, epoch: ep.epoch };
}
