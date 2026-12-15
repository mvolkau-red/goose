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

import std, gfork_wire;

const MAX_SHARDS: i64 = 64;

struct ShardEndpoint {
    shard_id:      u32  = 0,
    primary_id:    i64  = 0,
    learner_id:    i64  = -1,
    learner_lsn:   u64  = 0,
    learner_alive: bool = false,
    primary_alive: bool = true,
    epoch:         u64  = 1,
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
    rt.shards[idx].primary_id = primary_id;
    rt.shards[idx].learner_id = learner_id;
    rt.shards[idx].learner_alive = learner_alive;
    rt.shards[idx].primary_alive = primary_alive;
}

fn router_update_learner_lsn(rt: StaticShardRouter&, shard_id: u32, lsn: u64) {
    let idx = shard_id as i64;
    if rt.n_shards >= 1 && rt.n_shards <= MAX_SHARDS && idx >= 0 && idx < rt.n_shards && lsn > rt.shards[idx].learner_lsn {
        rt.shards[idx].learner_lsn = lsn;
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

// Routes a causal `min_lsn` read: uses the shard's non-voting WAL learner when healthy and
// caught up (`learner_lsn >= min_lsn`), automatically falling back to primary otherwise!
fn route_read(rt: StaticShardRouter&, key: const u8[:], min_lsn: u64, prefer_learner: bool = true) -> RouteDecision {
    if rt.n_shards <= 0 || rt.n_shards > MAX_SHARDS { return RouteDecision {}; }
    let sid = shard_of_key(key, rt.n_shards);
    let ep = rt.shards[sid as i64];
    if prefer_learner && ep.learner_alive && ep.learner_id >= 0 && ep.learner_lsn >= min_lsn {
        return RouteDecision { kind: RouteTargetKind.Learner, shard_id: sid, node_id: ep.learner_id, epoch: ep.epoch };
    }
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
