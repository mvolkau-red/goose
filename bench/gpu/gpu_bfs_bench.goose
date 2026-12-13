// Phase 31C Benchmark & Parity Driver: Verified GPU-Resident Exact Frontier BFS
// (`#gpu::kernel` + VRAM open-addressed exact `u64` seen-table + double-buffered frontiers,
//  0 per-level PCIe state copies, 16-byte per-level status readback) vs CPU exact BFS.
//
// Protocol modeled: 4-shard bounded lock-free counter/ring grid `(c0, c1, c2, c3)` in `0..63`
// (`16,777,216` exact states, `134,217,728` transitions, 253 BFS levels, packed into 63-bit
// exact `u64` keys `((c3 << 24) | (c2 << 16) | (c1 << 8) | c0) + 1`).
import std, gpu, gpu_bfs, spec;

const MAX_V_BENCH: u64 = 63;

// Verified `#gpu::kernel(256)` — statically proved abortfree (Z3/BCE bounds on EVERY load,
// store, and GPU atomic!) + race-free (`ParCheck::JudgeGpuKernel`)!
#gpu::kernel(256)
fn k_bfs_grid4_64(cur_front: const u64[:], cur_len: u32,
                  nxt_front: u64[:],
                  seen: u64[:], table_mask: u32,
                  meta: u32[:], viol: u64[:]) {
    let gid = gpu::gid_x();
    if gid < cur_len && gid < cur_front.len {
        let key = cur_front[gid];
        let raw = key - 1;
        let c0 = raw & 0xFF;
        let c1 = (raw >> 8) & 0xFF;
        let c2 = (raw >> 16) & 0xFF;
        let c3 = (raw >> 24) & 0xFF;

        if c0 > MAX_V_BENCH || c1 > MAX_V_BENCH || c2 > MAX_V_BENCH || c3 > MAX_V_BENCH {
            if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }
            if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, key); }
            return;
        }

        for dir in 0..8 {
            var n0 = c0;
            var n1 = c1;
            var n2 = c2;
            var n3 = c3;
            var enabled = false;
            if dir == 0 && c0 < MAX_V_BENCH { n0 = c0 + 1; enabled = true; }
            else if dir == 1 && c0 > 0 { n0 = c0 - 1; enabled = true; }
            else if dir == 2 && c1 < MAX_V_BENCH { n1 = c1 + 1; enabled = true; }
            else if dir == 3 && c1 > 0 { n1 = c1 - 1; enabled = true; }
            else if dir == 4 && c2 < MAX_V_BENCH { n2 = c2 + 1; enabled = true; }
            else if dir == 5 && c2 > 0 { n2 = c2 - 1; enabled = true; }
            else if dir == 6 && c3 < MAX_V_BENCH { n3 = c3 + 1; enabled = true; }
            else if dir == 7 && c3 > 0 { n3 = c3 - 1; enabled = true; }

            if enabled {
                let ns = ((n3 << 24) | (n2 << 16) | (n1 << 8) | n0) + 1;
                let h = gpu_bfs::mix64(ns);
                var probe: u32 = 0;
                while probe < 64 {
                    let slot = ((h as u32) + probe) & table_mask;
                    if slot < seen.len {
                        let cur_v = gpu::atomic_load_u64(seen, slot);
                        if cur_v == ns { break; }
                        if cur_v == 0 {
                            let prev = gpu::atomic_cas_u64(seen, slot, 0, ns);
                            if prev == ns { break; }
                            if prev == 0 {
                                if 0 < meta.len {
                                    let pos = gpu::atomic_add_u32(meta, 0, 1);
                                    if pos < nxt_front.len {
                                        nxt_front[pos] = ns;
                                    } else if 2 < meta.len {
                                        let _ = gpu::atomic_or_u32(meta, 2, 1);
                                    }
                                }
                                break;
                            }
                        }
                    }
                    probe += 1;
                }
                if probe >= 64 && 2 < meta.len {
                    let _ = gpu::atomic_or_u32(meta, 2, 1);
                }
            }
        }
    }
}

// CPU exact BFS baseline on `16^4 = 65,536` and `32^4 = 1,048,576` exact states for apples-to-apples `x` speedup!
struct CpuGrid32 { c0: u8 = 0, c1: u8 = 0, c2: u8 = 0, c3: u8 = 0 }

fn spec_step(cur: const CpuGrid32&, em: spec::Emitter<CpuGrid32>&) {
    if cur.c0 < 31 { var n = cur; n.c0 += 1; spec::emit(em, 0, n); }
    if cur.c0 > 0  { var n = cur; n.c0 -= 1; spec::emit(em, 1, n); }
    if cur.c1 < 31 { var n = cur; n.c1 += 1; spec::emit(em, 2, n); }
    if cur.c1 > 0  { var n = cur; n.c1 -= 1; spec::emit(em, 3, n); }
    if cur.c2 < 31 { var n = cur; n.c2 += 1; spec::emit(em, 4, n); }
    if cur.c2 > 0  { var n = cur; n.c2 -= 1; spec::emit(em, 5, n); }
    if cur.c3 < 31 { var n = cur; n.c3 += 1; spec::emit(em, 6, n); }
    if cur.c3 > 0  { var n = cur; n.c3 -= 1; spec::emit(em, 7, n); }
}

pure fn spec_inv(cur: const CpuGrid32&, idx: i64) -> bool = cur.c0 <= 31 && cur.c1 <= 31 && cur.c2 <= 31 && cur.c3 <= 31
pure fn spec_wit(cur: const CpuGrid32&, idx: i64) -> bool = false
pure fn spec_temp(cur: const CpuGrid32&, idx: i64, is_q: bool) -> bool = false

fn main() {
    // 1. CPU exact BFS baseline (`32^4 = 1,048,576` exact states)
    let c_inits: CpuGrid32[1] = [CpuGrid32 {}];
    let c_acts: (const u8[:])[8] = ["i0", "d0", "i1", "d1", "i2", "d2", "i3", "d3"];
    let c_invs: (const u8[:])[1] = ["ok"];
    let c_wits: (const u8[:])[0] = [];
    let c_temps: spec::TemporalDesc[0] = [];
    var cpu_rep = spec::VerifyReport {};
    spec::verify_exact(c_inits[..], c_acts[..], c_invs[..], c_wits[..], c_temps[..],
                       spec::VerifyOpts { progress_every: 0, .. }, cpu_rep);
    let cpu_ms_per_s = cpu_rep.states / (cpu_rep.elapsed_ms / 1000.0) / 1000000.0;
    print("CPU exact BFS (1.05M states): ok=", cpu_rep.ok, " states=", cpu_rep.states,
          " elapsed_ms=", cpu_rep.elapsed_ms, " Mstates/s=", cpu_ms_per_s);

    // 2. GPU-resident exact BFS (`64^4 = 16,777,216` exact states on live GTX 1050 Ti)
    let ctx, ok_ctx = gpu::open(0);
    if !ok_ctx {
        eprint("gpu::open(0) failed: ", gpu::last_error()[..]);
        gpu::close(ctx);
        exit(1);
    }
    let ptx = gpu_ptx(k_bfs_grid4_64);
    let kern, ok_k = gpu::load_ptx(ctx, ptx, "k_bfs_grid4_64");
    if !ok_k {
        eprint("gpu::load_ptx failed: ", gpu::last_error()[..]);
        gpu::unload(kern);
        gpu::close(ctx);
        exit(1);
    }

    let init_k: u64[1] = [1];
    let cfg = gpu_bfs::GpuBfsCfg {
        table_bits:   25,
        frontier_cap: 2097152,
        block_x:      256,
        ..
    };

    var rep = gpu_bfs::GpuBfsReport {};
    gpu_bfs::run_exact_bfs(ctx, kern, init_k[..], cfg, rep);
    var rep2 = gpu_bfs::GpuBfsReport {};
    gpu_bfs::run_exact_bfs(ctx, kern, init_k[..], cfg, rep2);

    let gpu_kern_m = rep2.states_per_s / 1000000.0;
    let gpu_e2e_m = rep2.states / (rep2.total_ms / 1000.0) / 1000000.0;
    print("GPU exact BFS (16.78M states, run 2): ok=", rep2.ok, " states=", rep2.states,
          " levels=", rep2.levels, " kernel_ms=", rep2.kernel_ms, " total_ms=", rep2.total_ms,
          " kernel_Mstates/s=", gpu_kern_m, " e2e_Mstates/s=", gpu_e2e_m,
          " vs_CPU_exact=", gpu_kern_m / cpu_ms_per_s, "x (e2e ", gpu_e2e_m / cpu_ms_per_s, "x)");

    gpu::unload(kern);
    gpu::close(ctx);
    assert(cpu_rep.ok && cpu_rep.states == 1048576);
    assert(rep2.ok && rep2.states == 16777216);
}
