// Phase 53C Benchmark & Parity Driver (`53B-TLA-GPU1` Multi-Backend 2x32 Batched Exact BFS):
// Runs the exact same 4-shard bounded lock-free grid `(c0, c1, c2, c3)` across:
//   1. CPU exact BFS (`32^4 = 1,048,576` exact states)
//   2. Live `53B-TLA-GPU1` 16-level `ws_step` batched `2x32` CAS kernel (`gpu_bundle` -> CUDA & Vulkan,
//      ZERO 64-bit atomics!) on `32^4 = 1,048,576` exact states (1:1 CPU parity across all GPU backends)!
import std, gpu, gpu_bfs, spec;

const MAX_V_32: u32 = 31;

// Multi-backend `53B-TLA-GPU1` `#gpu::kernel(256)` (`2x32` CAS table, 0 u64 atomics -> runs on CUDA & Vulkan!).
#gpu::kernel(256)
fn k_bfs_grid4_32_2x32(fa_lo: const u32[:], fa_hi: const u32[:],
                       fb_lo: distinct u32[:], fb_hi: distinct u32[:],
                       tab_w0: distinct u32[:], tab_w1: distinct u32[:],
                       table_bits: u32, ctrl: distinct u32[:]) {
    let gid = gpu::gid_x();
    if ctrl.len < 8 { return; }
    let cur_len = gpu::atomic_load_u32(ctrl, 0);
    let viol = gpu::atomic_load_u32(ctrl, 2);
    let ovf = gpu::atomic_load_u32(ctrl, 3);
    if cur_len == 0 || viol != 0 || ovf != 0 || gid >= cur_len { return; }
    if gid >= fa_lo.len || gid >= fa_hi.len || table_bits < 6 || table_bits > 28 { return; }
    let raw = fa_lo[gid];
    let kh = fa_hi[gid];
    let c0 = raw & 0xFF;
    let c1 = (raw >> 8) & 0xFF;
    let c2 = (raw >> 16) & 0xFF;
    let c3 = (raw >> 24) & 0xFF;
    if c0 > MAX_V_32 || c1 > MAX_V_32 || c2 > MAX_V_32 || c3 > MAX_V_32 {
        let _ = gpu::atomic_cas_u32(ctrl, 2, 0, 1);
        let _ = gpu::atomic_cas_u32(ctrl, 6, 0, raw);
        let _ = gpu::atomic_cas_u32(ctrl, 7, 0, kh);
        return;
    }
    let cap: u32 = 1 << table_bits;
    let mask = cap - 1;
    for dir in 0..8 {
        var n0 = c0; var n1 = c1; var n2 = c2; var n3 = c3;
        var enabled = false;
        if dir == 0 && c0 < MAX_V_32 { n0 = c0 + 1; enabled = true; }
        else if dir == 1 && c0 > 0 { n0 = c0 - 1; enabled = true; }
        else if dir == 2 && c1 < MAX_V_32 { n1 = c1 + 1; enabled = true; }
        else if dir == 3 && c1 > 0 { n1 = c1 - 1; enabled = true; }
        else if dir == 4 && c2 < MAX_V_32 { n2 = c2 + 1; enabled = true; }
        else if dir == 5 && c2 > 0 { n2 = c2 - 1; enabled = true; }
        else if dir == 6 && c3 < MAX_V_32 { n3 = c3 + 1; enabled = true; }
        else if dir == 7 && c3 > 0 { n3 = c3 - 1; enabled = true; }
        if !enabled { continue; }
        let nxt_lo = (n3 << 24) | (n2 << 16) | (n1 << 8) | n0;
        let nxt_hi = kh;
        let h_hi = nxt_hi ^ gpu_bfs::ws_mix32(nxt_lo);
        let h_lo = nxt_lo ^ gpu_bfs::ws_mix32(h_hi);
        let w1 = (h_lo >> table_bits) | (h_hi << (32 - table_bits));
        let rem_hi = (h_hi >> table_bits) & 0x03FFFFFF;
        var slot = h_lo & mask;
        var is_new = false;
        var ok_ins = false;
        for p_i in 0..62 {
            let p = p_i as! u32;
            let w0 = ((p + 1) << 26) | rem_hi;
            if slot < tab_w0.len && slot < tab_w1.len {
                var cur0 = gpu::atomic_load_u32(tab_w0, slot);
                if cur0 == 0 {
                    let prev = gpu::atomic_cas_u32(tab_w0, slot, 0, 0xFFFFFFFF);
                    if prev == 0 {
                        let _ = gpu::atomic_cas_u32(tab_w1, slot, 0, w1);
                        let _ = gpu::atomic_cas_u32(tab_w0, slot, 0xFFFFFFFF, w0);
                        is_new = true;
                        ok_ins = true;
                    } else {
                        cur0 = prev;
                    }
                }
                if ok_ins { break; }
                for _ in 0..1024 {
                    if cur0 != 0xFFFFFFFF { break; }
                    cur0 = gpu::atomic_load_u32(tab_w0, slot);
                }
                if cur0 == 0xFFFFFFFF { break; }
                if cur0 == w0 {
                    let cur1 = gpu::atomic_or_u32(tab_w1, slot, 0);
                    if cur1 == w1 { ok_ins = true; break; }
                }
            }
            slot = (slot + 1) & mask;
        }
        if !ok_ins {
            let _ = gpu::atomic_cas_u32(ctrl, 3, 0, 1);
        } else if is_new {
            let out_idx = gpu::atomic_add_u32(ctrl, 1, 1);
            if out_idx < fb_lo.len && out_idx < fb_hi.len {
                fb_lo[out_idx] = nxt_lo;
                fb_hi[out_idx] = nxt_hi;
            } else {
                let _ = gpu::atomic_cas_u32(ctrl, 3, 0, 1);
            }
        }
    }
}

// CPU exact BFS baseline on `32^4 = 1,048,576` exact states for 1:1 apples-to-apples speedup!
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

fn bench_backend_2x32(label: const u8[:], b: gpu::Backend, dev_idx: i32, cpu_ms_per_s: f64) {
    let ctx, ok_ctx = gpu::open_backend(dev_idx, b);
    defer gpu::close(ctx);
    if !ok_ctx { return; }
    let dname = gpu::device_name_for(b, dev_idx);
    let bdl = gpu_bundle(k_bfs_grid4_32_2x32);
    let kern, ok_k = gpu::load_bundle(ctx, bdl, "k_bfs_grid4_32_2x32");
    if !ok_k { gpu::unload(kern); return; }
    let init_lo: u32[1] = [0];
    let init_hi: u32[1] = [0x53B00001];
    var rep = gpu_bfs::GpuBfsReport {};
    gpu_bfs::run_exact_bfs_2x32_batched(ctx, kern, init_lo[..], init_hi[..], 21, 262144, 16, 256, rep);
    var rep2 = gpu_bfs::GpuBfsReport {};
    gpu_bfs::run_exact_bfs_2x32_batched(ctx, kern, init_lo[..], init_hi[..], 21, 262144, 16, 256, rep2);
    gpu::unload(kern);
    let gpu_e2e_m = if rep2.total_ms > 0.0 { rep2.states / (rep2.total_ms / 1000.0) / 1e6 } else { 0.0 };
    print("GPU 53B-TLA-GPU1 2x32 [", label, " ", dname, "] (1.05M states, 1:1 CPU parity): ok=", rep2.ok,
          " states=", rep2.states, " total_ms=", rep2.total_ms, " e2e_Mstates/s=", gpu_e2e_m,
          " vs_CPU_exact=", gpu_e2e_m / max(cpu_ms_per_s, 1e-6), "x");
    assert(rep2.ok && !rep2.violation && !rep2.overflowed && rep2.states == 1048576);
}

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
    assert(cpu_rep.ok && cpu_rep.states == 1048576);

    // 2. Live `53B-TLA-GPU1` multi-backend `2x32` batched BFS across ALL CUDA & Vulkan devices!
    if gpu::device_count_for(gpu::Backend.Cuda) > 0 {
        bench_backend_2x32("cuda0", gpu::Backend.Cuda, 0, cpu_ms_per_s);
    }
    let n_vk = gpu::device_count_for(gpu::Backend.Vulkan);
    for d in 0..(n_vk as i32) {
        bench_backend_2x32(str("vulkan", d), gpu::Backend.Vulkan, d, cpu_ms_per_s);
    }
}
