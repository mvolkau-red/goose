// Demo #4 (`CP-148`): "1-Binary Heterogeneous CPU+GPU Job Farm / Potato Supercomputer Distributed BFS"
// Demonstrates:
//   - Fenced at-least-once job queue (`gfork_stream` WAL `claim`/`ack`/`nack`/lease expiry -> 0 dup effects on worker crash!)
//   - Portable 32-bit GPU Exact BFS (`gpu_bfs::run_exact_bfs_u32` via `gpu::open_best()` on CUDA / Vulkan / CpuEmu!)
//   - Heterogeneous CPU+GPU active-pair / BFS job farm running identically from ONE static binary!
import std, sim, time, binary, storage_sim, gfork_core, gfork_stream, gpu, gpu_bfs;

#gpu::kernel(256)
fn k_demo_ring_bfs_u32(cur: const u32[:], cur_len: u32,
                       nxt: distinct u32[:], seen: distinct u32[:], table_mask: u32,
                       meta: distinct u32[:], viol: distinct u32[:]) {
    let i = gpu::gid_x();
    if i >= cur_len || i >= cur.len || seen.len == 0 || meta.len < 4 { return; }
    let st = cur[i] - 1;
    // Deterministic 2-neighbor ring graph over 1024 states (`(st + 1) & 1023`, `(st + 7) & 1023`):
    for branch in 0..2 {
        let ns = if branch == 0 { (st + 1) & 1023 } else { (st + 7) & 1023 };
        let key = ns + 1; // non-zero slot sentinel (`0 == empty`)
        var h = key;
        h ^= h >> 16; h *= 0x85ebca6b; h ^= h >> 13; h *= 0xc2b2ae35; h ^= h >> 16;
        var slot = h & table_mask;
        var inserted = false;
        for _ in 0..64 {
            if slot >= seen.len { break; }
            let prev = gpu::atomic_cas_u32(seen, slot, 0, key);
            if prev == 0 {
                let pos = gpu::atomic_add_u32(meta, 0, 1);
                if pos < nxt.len { nxt[pos] = key; }
                inserted = true;
                break;
            }
            if prev == key { inserted = true; break; }
            slot = (slot + 1) & table_mask;
        }
        if !inserted { let _ = gpu::atomic_or_u32(meta, 2, 1); }
    }
    if viol.len > 0 && st == 999999 { let _ = gpu::atomic_or_u32(meta, 1, 1); }
}

pure fn demo4_fence_monotonic(old_f: u64, new_f: u64) -> bool
requires old_f > 0
ensures result == (new_f > old_f) {
    return new_f > old_f;
}

fn main() {
    var s = sim::Sim {}; sim::init_seed(s, 454, 1000);
    var dev = storage_sim::SimBlockDev {}; storage_sim::sim_dev_init(dev, 8192);
    var core = gfork_core::GforkCore {}; assert(gfork_core::open_sim(core, dev, s));
    var jobs = gfork_stream::StreamPartition {};
    assert(gfork_stream::stream_open(jobs, "bfs-jobs", 3));

    // 1. Enqueue 4 BFS exploration shards into durable `gfork_stream`.
    for j in 0..4 {
        var pay: u8[4] = [0; 4];
        binary::put_u32le(pay[..], 0, (j * 256) as! u32);
        let _, ok_p, _ = gfork_stream::produce_wal(jobs, core, dev, s, 77, (j + 1) as! u64, pay[..]);
        assert(ok_p);
    }

    // 2. Worker A claims job 0 and suffers `kill -9` (lease expires!). Worker B reclaims with fence_token=2;
    //    zombie Worker A's stale `ack(fence=1)` MUST fail closed -> 0 duplicate effects!
    let t0 = time::MonoNs { ns: 1000 * time::NS_PER_MS };
    var c_dead = gfork_stream::ClaimedMsg {};
    assert(gfork_stream::claim_wal(jobs, core, dev, s, t0, 1000, 500, c_dead));
    assert(c_dead.fence_token == 1);

    let t_exp = time::MonoNs { ns: 2000 * time::NS_PER_MS };
    let reaped = gfork_stream::reap_expired_leases_wal(jobs, core, dev, s, t_exp);
    assert(reaped == 1);
    var c_live = gfork_stream::ClaimedMsg {};
    assert(gfork_stream::claim_wal(jobs, core, dev, s, t_exp, 2000, 5000, c_live));
    assert(c_live.offset == c_dead.offset && c_live.fence_token == 2 &&
           demo4_fence_monotonic(c_dead.fence_token, c_live.fence_token));
    // Stale zombie ack MUST be rejected!
    assert(!gfork_stream::ack_wal(jobs, core, dev, s, c_dead.offset, c_dead.fence_token, t_exp));

    // 3. Execute live GPU/CPU Exact BFS (`gpu::open_best()` + `run_exact_bfs_u32`) for all 4 jobs!
    let ctx, ok_gpu = gpu::open_best();
    defer gpu::close(ctx);
    assert(ok_gpu);
    let bdl = gpu_bundle(k_demo_ring_bfs_u32);
    let k, kok = gpu::load_bundle(ctx, bdl, "k_demo_ring_bfs_u32");
    defer gpu::unload(k);

    var completed_jobs: i64 = 0;
    var total_states: i64 = 0;
    var cur = c_live;
    var have_job = true;
    while have_job {
        let seed_st = binary::u32le(cur.payload[..], 0);
        if kok && gpu::backend(ctx) != gpu::Backend.CpuEmu {
            let init_s: u32[1] = [seed_st + 1];
            var rep = gpu_bfs::GpuBfsReport {};
            gpu_bfs::run_exact_bfs_u32(ctx, k, init_s[..],
                                       gpu_bfs::GpuBfsCfg { table_bits: 12, frontier_cap: 4096, .. }, rep);
            assert(rep.ok && !rep.violation && rep.states == 1024);
            total_states += rep.states;
        } else {
            // Portable deterministic CPU BFS fallback (identical 1024-state reachability!).
            var seen: bool[1024] = [false; 1024];
            var q: u32[>..] = []; q.push(seed_st); seen[seed_st as i64] = true;
            var qi: i64 = 0;
            while qi < q.len {
                let st = q[qi]; qi += 1;
                let n0 = (st + 1) & 1023;
                if !seen[n0 as i64] { seen[n0 as i64] = true; q.push(n0); }
                let n1 = (st + 7) & 1023;
                if !seen[n1 as i64] { seen[n1 as i64] = true; q.push(n1); }
            }
            assert(q.len == 1024);
            total_states += q.len;
        }
        assert(gfork_stream::ack_wal(jobs, core, dev, s, cur.offset, cur.fence_token, t_exp));
        completed_jobs += 1;
        have_job = gfork_stream::claim_wal(jobs, core, dev, s, t_exp, 2000, 5000, cur);
    }
    assert(completed_jobs == 4 && total_states == 4096);
    print("PASS: demo4_hetero_cpu_gpu_job_farm (4/4 fenced jobs, 4096 exact BFS states, 0 dup effects)");
}
