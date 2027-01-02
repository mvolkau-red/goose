// VRAM-Resident `GpuColCache`, SMEM-DFA Multi-Pattern Filter, Warp/SharedTile Bitonic Sorts,
// & Zero-OLTP-Tax Async WAL -> GforkColumns CDC (Phase 35 / Stage 35B).
// Keeps `stdlib/gfork_columns.goose` 100% zero-CUDA-dep while unifying VRAM `#gpu::kernel`
// analytics (`select`/`selp`, `warp_shfl_xor`, `popcount_u32`, `warp_ballot`, `@monoid`)
// with `Backend.CpuEmu` differential parity.
namespace gpu_col;

import std, binary, gpu, sort_simd, gfork_columns, gfork_core;

// ---- 1. Z3-Verified `@monoid(0)` Reduction & Fused VRAM Filter + GroupBy Kernels ----

@monoid(0)
pure fn col_add_u32(a: u32, b: u32) -> u32 = a + b;

// 2-pass companion kernel: branchless filter+project (`selp.b32`) feeding `gpu_reduce_ptx`.
#gpu::kernel(256)
fn k_filter_project_u32(n: u32, thresh: f32, metrics: const f32[:], vals: const u32[:], out_vals: u32[:]) {
    let i = gpu::gid_x();
    if i < n && i < metrics.len && i < vals.len && i < out_vals.len {
        out_vals[i] = select(metrics[i] > thresh, vals[i], 0 as u32);
    }
}

// Single-pass grid-stride fused Filter + Sum (64-bit u64, overflow-free) + Count:
// 8 B/row VRAM read, 0 intermediate VRAM writes -> saturates GDDR5 bandwidth (>= 80 GB/s).
// Grid stride is derived dynamically from `block_sums.len * 256` (`gx == block_sums.len`).
#gpu::kernel(256)
fn k_fused_filter_sum_u32(n: u32, thresh: f32, metrics: const f32[:], vals: const u32[:],
                          block_sums: distinct u64[:], block_cnts: distinct u32[:]) {
    if block_sums.len == 0 { return; }
    var s_sum: gpu::SharedTile<u64, 256> = gpu::SharedTile<u64, 256> { data: [0; 256] };
    var s_cnt: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] };
    let tid = gpu::tid_x();
    let bid = gpu::bid_x();
    let grid_stride: u64 = (block_sums.len as! u64) * 256;
    let n64: u64 = n;
    let mlen64: u64 = metrics.len as! u64;
    let vlen64: u64 = vals.len as! u64;
    var acc_s: u64 = 0;
    var acc_c: u32 = 0;
    var i: u64 = (bid as u64) * 256 + tid;
    while i < n64 && i < mlen64 && i < vlen64 {
        let hit = metrics[i] > thresh;
        let vv: u64 = vals[i];
        acc_s += select(hit, vv, 0 as u64);
        acc_c += select(hit, 1 as u32, 0 as u32);
        i += grid_stride;
    }
    // Warp-level `shfl.sync.bfly` 64-bit + 32-bit reduction cuts block barriers from 17 -> 1!
    var s_lo: u32 = (acc_s & 0xffffffff) as! u32;
    var s_hi: u32 = (acc_s >> 32) as! u32;
    var c_w: u32 = acc_c;
    var sh_m: u32 = 16;
    while sh_m > 0 {
        let p_lo = gpu::warp_shfl_xor(s_lo, sh_m);
        let p_hi = gpu::warp_shfl_xor(s_hi, sh_m);
        let p_c  = gpu::warp_shfl_xor(c_w, sh_m);
        let n_lo = s_lo + p_lo;
        let cry  = select(n_lo < s_lo, 1 as u32, 0 as u32);
        s_lo = n_lo;
        s_hi = s_hi + p_hi + cry;
        c_w  = c_w + p_c;
        sh_m = sh_m >> 1;
    }
    if tid < 256 {
        s_sum.data[tid] = ((s_hi as u64) << 32) | s_lo;
        s_cnt.data[tid] = c_w;
    }
    gpu::workgroup_barrier();
    if tid == 0 {
        var tot_s: u64 = 0;
        var tot_c: u32 = 0;
        var w: u32 = 0;
        while w < 256 {
            tot_s += s_sum.data[w];
            tot_c += s_cnt.data[w];
            w += 32;
        }
        if bid < block_sums.len && bid < block_cnts.len {
            block_sums[bid] = tot_s;
            block_cnts[bid] = tot_c;
        }
    }
}

// Single-pass grid-stride fused 8-Group Filter + GroupBy (64-bit u64 sums, 12 B/row VRAM read,
// 100% branchless `selp`, 40 PTX launch args > 32 exercising lifted `cuda_rt::launch` arg cap!).
#gpu::kernel(256)
fn k_fused_filter_groupby8_u32(
    n: u32, thresh: f32,
    grps: const u32[:], metrics: const f32[:], vals: const u32[:],
    out_s0: distinct u64[:], out_s1: distinct u64[:], out_s2: distinct u64[:], out_s3: distinct u64[:],
    out_s4: distinct u64[:], out_s5: distinct u64[:], out_s6: distinct u64[:], out_s7: distinct u64[:],
    out_c0: distinct u32[:], out_c1: distinct u32[:], out_c2: distinct u32[:], out_c3: distinct u32[:],
    out_c4: distinct u32[:], out_c5: distinct u32[:], out_c6: distinct u32[:], out_c7: distinct u32[:]
) {
    if out_s0.len == 0 { return; }
    var s_a: gpu::SharedTile<u64, 256> = gpu::SharedTile<u64, 256> { data: [0; 256] };
    var s_b: gpu::SharedTile<u32, 256> = gpu::SharedTile<u32, 256> { data: [0; 256] };
    let tid = gpu::tid_x();
    let bid = gpu::bid_x();
    let grid_stride: u64 = (out_s0.len as! u64) * 256;
    let n64: u64 = n;
    let glen64: u64 = grps.len as! u64;
    let mlen64: u64 = metrics.len as! u64;
    let vlen64: u64 = vals.len as! u64;
    var s0: u64 = 0; var s1: u64 = 0; var s2: u64 = 0; var s3: u64 = 0;
    var s4: u64 = 0; var s5: u64 = 0; var s6: u64 = 0; var s7: u64 = 0;
    var c0: u32 = 0; var c1: u32 = 0; var c2: u32 = 0; var c3: u32 = 0;
    var c4: u32 = 0; var c5: u32 = 0; var c6: u32 = 0; var c7: u32 = 0;
    var i: u64 = (bid as u64) * 256 + tid;
    while i < n64 && i < glen64 && i < mlen64 && i < vlen64 {
        let hit = metrics[i] > thresh;
        let g = grps[i];
        let v: u64 = select(hit, vals[i] as u64, 0 as u64);
        let one = select(hit, 1 as u32, 0 as u32);
        s0 += select(g == 0, v, 0 as u64); c0 += select(g == 0, one, 0 as u32);
        s1 += select(g == 1, v, 0 as u64); c1 += select(g == 1, one, 0 as u32);
        s2 += select(g == 2, v, 0 as u64); c2 += select(g == 2, one, 0 as u32);
        s3 += select(g == 3, v, 0 as u64); c3 += select(g == 3, one, 0 as u32);
        s4 += select(g == 4, v, 0 as u64); c4 += select(g == 4, one, 0 as u32);
        s5 += select(g == 5, v, 0 as u64); c5 += select(g == 5, one, 0 as u32);
        s6 += select(g == 6, v, 0 as u64); c6 += select(g == 6, one, 0 as u32);
        s7 += select(g == 7, v, 0 as u64); c7 += select(g == 7, one, 0 as u32);
        i += grid_stride;
    }
    // Warp-level `shfl.sync.bfly` reduction across all 8 groups + lane-indexed SMEM write:
    // cuts workgroup barriers from 144 -> 1 while keeping SharedTile usage at only 3 KiB!
    var lane_s: u64 = 0;
    var lane_c: u32 = 0;
    let lane = tid & 31;
    var g_idx: u32 = 0;
    while g_idx < 8 {
        var sv: u64 = s0; var cv: u32 = c0;
        if g_idx == 1 { sv = s1; cv = c1; }
        else if g_idx == 2 { sv = s2; cv = c2; }
        else if g_idx == 3 { sv = s3; cv = c3; }
        else if g_idx == 4 { sv = s4; cv = c4; }
        else if g_idx == 5 { sv = s5; cv = c5; }
        else if g_idx == 6 { sv = s6; cv = c6; }
        else if g_idx == 7 { sv = s7; cv = c7; }
        var glo: u32 = (sv & 0xffffffff) as! u32;
        var ghi: u32 = (sv >> 32) as! u32;
        var gc: u32 = cv;
        var sh_m: u32 = 16;
        while sh_m > 0 {
            let plo = gpu::warp_shfl_xor(glo, sh_m);
            let phi = gpu::warp_shfl_xor(ghi, sh_m);
            let pc  = gpu::warp_shfl_xor(gc, sh_m);
            let nlo = glo + plo;
            let cry = select(nlo < glo, 1 as u32, 0 as u32);
            glo = nlo;
            ghi = ghi + phi + cry;
            gc  = gc + pc;
            sh_m = sh_m >> 1;
        }
        let wsum: u64 = ((ghi as u64) << 32) | glo;
        if lane == g_idx {
            lane_s = wsum;
            lane_c = gc;
        }
        g_idx += 1;
    }
    if tid < 256 {
        s_a.data[tid] = lane_s;
        s_b.data[tid] = lane_c;
    }
    gpu::workgroup_barrier();
    if tid == 0 {
        var g_out: u32 = 0;
        while g_out < 8 {
            var rs: u64 = 0;
            var rc: u32 = 0;
            var w: u32 = 0;
            while w < 256 {
                let slot = w + g_out;
                if slot < 256 {
                    rs += s_a.data[slot];
                    rc += s_b.data[slot];
                }
                w += 32;
            }
            if g_out == 0 && bid < out_s0.len && bid < out_c0.len { out_s0[bid] = rs; out_c0[bid] = rc; }
            else if g_out == 1 && bid < out_s1.len && bid < out_c1.len { out_s1[bid] = rs; out_c1[bid] = rc; }
            else if g_out == 2 && bid < out_s2.len && bid < out_c2.len { out_s2[bid] = rs; out_c2[bid] = rc; }
            else if g_out == 3 && bid < out_s3.len && bid < out_c3.len { out_s3[bid] = rs; out_c3[bid] = rc; }
            else if g_out == 4 && bid < out_s4.len && bid < out_c4.len { out_s4[bid] = rs; out_c4[bid] = rc; }
            else if g_out == 5 && bid < out_s5.len && bid < out_c5.len { out_s5[bid] = rs; out_c5[bid] = rc; }
            else if g_out == 6 && bid < out_s6.len && bid < out_c6.len { out_s6[bid] = rs; out_c6[bid] = rc; }
            else if g_out == 7 && bid < out_s7.len && bid < out_c7.len { out_s7[bid] = rs; out_c7[bid] = rc; }
            g_out += 1;
        }
    }
}

// ---- 2. Zero-Divergence SMEM-DFA Multi-Pattern String Filter + Warp Compaction ----

const DFA_CLASSES:    i64 = 8;
const DFA_MAX_STATES: i64 = 32;

struct SmemDfa {
    cls_tbl:     u32[256] = [0; 256], // byte -> class in 0..7
    dfa_tbl:     u32[256] = [0; 256], // state * 8 + cls -> next_state (absorbing once accepted)
    accept_mask: u64      = 0,
    num_states:  i64      = 1,
    num_classes: i64      = 1,
}

// Compiles a small multi-literal substring matcher (e.g. `{"eu-west", "us-west"}` or `{"err", "crit"}`)
// into a 2 KiB SMEM-resident DFA (`<= 32` states, `<= 8` compressed character classes).
// Absorbing accept states mean zero inner-loop branches on GPU!
fn build_multi_literal_dfa(patterns: const u8[:][:]) -> SmemDfa, bool {
    var dfa = SmemDfa {};
    var next_cls: u32 = 1;
    for p in patterns {
        if p.len == 0 { return dfa, false; }
        for b in p {
            if dfa.cls_tbl[b] == 0 {
                if next_cls >= (DFA_CLASSES as! u32) { return dfa, false; }
                dfa.cls_tbl[b] = next_cls;
                next_cls += 1;
            }
        }
    }
    dfa.num_classes = next_cls;

    // Build Aho-Corasick trie over compressed classes (0..7).
    var goto_tbl: i32[256] = [-1; 256];
    var fail:     i32[32]  = [0; 32];
    var out_mask: u64      = 0;
    var nstates:  i64      = 1;

    for p in patterns {
        var cur: i64 = 0;
        for b in p {
            let c = dfa.cls_tbl[b] as i64;
            let idx = cur * DFA_CLASSES + c;
            if goto_tbl[idx] < 0 {
                if nstates >= DFA_MAX_STATES { return dfa, false; }
                goto_tbl[idx] = nstates as! i32;
                nstates += 1;
            }
            cur = goto_tbl[idx];
        }
        out_mask |= (1 as u64) << (cur as! u64);
    }

    // BFS failure links + full transition table completion.
    var q: i64[32] = [0; 32];
    var qh: i64 = 0;
    var qt: i64 = 0;
    for c in 0..DFA_CLASSES {
        let nxt = goto_tbl[c];
        if nxt >= 0 {
            dfa.dfa_tbl[c] = nxt as! u32;
            fail[nxt] = 0;
            q[qt] = nxt;
            qt += 1;
        } else {
            dfa.dfa_tbl[c] = 0;
        }
    }
    while qh < qt {
        let r = q[qh];
        qh += 1;
        for c in 0..DFA_CLASSES {
            let nxt = goto_tbl[r * DFA_CLASSES + c];
            if nxt >= 0 {
                let f = dfa.dfa_tbl[fail[r] * DFA_CLASSES + c];
                fail[nxt] = f as! i32;
                if ((out_mask >> f) & 1) != 0 {
                    out_mask |= (1 as u64) << (nxt as! u64);
                }
                dfa.dfa_tbl[r * DFA_CLASSES + c] = nxt as! u32;
                q[qt] = nxt;
                qt += 1;
            } else {
                dfa.dfa_tbl[r * DFA_CLASSES + c] = dfa.dfa_tbl[fail[r] * DFA_CLASSES + c];
            }
        }
    }
    // Make accepting states absorbing so the GPU inner loop stays 100% branch-free!
    for st in 0..nstates {
        if ((out_mask >> (st as! u64)) & 1) != 0 {
            for c in 0..DFA_CLASSES { dfa.dfa_tbl[st * DFA_CLASSES + c] = st as! u32; }
        }
    }
    dfa.accept_mask = out_mask;
    dfa.num_states = nstates;
    return dfa, true;
}

pure fn smem_dfa_match_cpu(dfa: const SmemDfa&, s: const u8[:]) -> bool {
    var st: u32 = 0;
    for b in s {
        let cls = dfa.cls_tbl[b];
        st = dfa.dfa_tbl[st * 8 + cls];
    }
    return ((dfa.accept_mask >> st) & 1) != 0;
}

#gpu::kernel(256)
fn k_smem_dfa_filter(n: u32, accept_mask: u64,
                     cls_tbl: const u32[:], dfa_tbl: const u32[:],
                     str_offs: const u32[:], str_data: const u8[:],
                     hit_cnt: distinct u32[:], out_hits: distinct u32[:], warp_pop_out: distinct u32[:]) {
    if hit_cnt.len == 0 { return; }
    var s_cls = gpu::SharedTile<u32, 256> { data: [0; 256] };
    var s_dfa = gpu::SharedTile<u32, 256> { data: [0; 256] };
    let tid = gpu::tid_x();
    let gid = gpu::gid_x();
    if tid < cls_tbl.len { s_cls.data[tid] = cls_tbl[tid]; } else { s_cls.data[tid] = 0; }
    if tid < dfa_tbl.len { s_dfa.data[tid] = dfa_tbl[tid]; } else { s_dfa.data[tid] = 0; }
    gpu::workgroup_barrier();

    var matched = false;
    if gid < n && (gid + 1) < str_offs.len {
        let s0 = str_offs[gid];
        let s1 = str_offs[gid + 1];
        var st: u32 = 0;
        var p = s0;
        while p < s1 && p < str_data.len {
            let b: u32 = str_data[p];
            if b < 256 {
                let cls = s_cls.data[b];
                let idx = st * 8 + cls;
                if idx < 256 { st = s_dfa.data[idx]; }
            }
            p += 1;
        }
        matched = ((accept_mask >> st) & 1) != 0;
    }

    // Warp-uniform ballot + hardware `popc.b32` + 1-atomic/warp compacted hit allocation.
    let ballot = gpu::warp_ballot(matched);
    let wpop = gpu::popcount_u32(ballot);
    if gid < warp_pop_out.len {
        warp_pop_out[gid] = wpop;
    }
    let slot = gpu::warp_alloc_u32(hit_cnt, 0, matched);
    if matched && slot < out_hits.len {
        out_hits[slot] = gid;
    }
}

// ---- 3. Shared `#comptime` Bitonic Schedule -> Warp `warp_shfl_xor` & `SharedTile` Sorts ----

// Warp-resident 32-element comparator-network sort: 0 SMEM, 0 barriers, 0 branches!
// Uses Stage 35A's shared `sort_simd::bitonic_schedule(32)` + `gpu::warp_shfl_xor` + `select` (`selp`).
#gpu::kernel(256)
fn k_warp_sort32_u32(n: u32, src: const u32[:], dst: u32[:]) {
    let gid = gpu::gid_x();
    let lane = gpu::warp_lane();
    var v: u32 = 0xffffffff;
    if gid < n && gid < src.len { v = src[gid]; }
    #insert #run sort_simd::emit_gpu_warp_bitonic_stages(32);
    if gid < n && gid < dst.len { dst[gid] = v; }
}

// Workgroup-resident 256-element `SharedTile<u32, 256>` comparator-network sort: 0 branch divergence!
#gpu::kernel(256)
fn k_tile_sort256_u32(n: u32, src: const u32[:], dst: u32[:]) {
    var tile = gpu::SharedTile<u32, 256> { data: [0; 256] };
    let tid = gpu::tid_x();
    let gid = gpu::gid_x();
    var init_v: u32 = 0xffffffff;
    if gid < n && gid < src.len { init_v = src[gid]; }
    tile.data[tid] = init_v;
    gpu::workgroup_barrier();
    var k: u32 = 2;
    while k <= 256 {
        var j: u32 = k >> 1;
        while j > 0 {
            var cur: u32 = 0xffffffff;
            var p: u32 = 0xffffffff;
            if tid < 256 {
                cur = tile.data[tid];
                let pi = (tid ^ j) & 255;
                p = tile.data[pi];
            }
            gpu::workgroup_barrier();
            let lo = select(cur < p, cur, p);
            let hi = select(cur < p, p, cur);
            let keep_lo = ((tid & j) == 0) == ((tid & k) == 0);
            if tid < 256 {
                tile.data[tid] = select(keep_lo, lo, hi);
            }
            gpu::workgroup_barrier();
            j = j >> 1;
        }
        k = k << 1;
    }
    let out_v = tile.data[tid];
    if gid < n && gid < dst.len { dst[gid] = out_v; }
}

// ---- 4. VRAM-Resident `GpuColCache` Lifecycle & High-Level Drivers ----

sealed struct GpuColCache {
    r_grp:      gpu::RawBuf,
    r_metric:   gpu::RawBuf,
    r_val:      gpu::RawBuf,
    r_bsums:    gpu::RawBuf,
    r_bcnts:    gpu::RawBuf,
    p_grp:      u64,
    p_metric:   u64,
    p_val:      u64,
    row_count:  i64,
    synced_lsn: u64,
}

trusted fn cache_upload(ctx: const gpu::DeviceContext&,
                        grps: const u32[:], metrics: const f32[:], vals: const u32[:],
                        lsn: u64 = 0) -> linear GpuColCache, gpu::Synced, bool {
    let n = grps.len;
    assert(n > 0 && n <= 0xffffffff && metrics.len == n && vals.len == n);
    let bg, okg = gpu::alloc_shared<u32>(ctx, n);
    let bm, okm = gpu::alloc_shared<f32>(ctx, n);
    let bv, okv = gpu::alloc_shared<u32>(ctx, n);
    let bs, oks = gpu::alloc<u64>(ctx, 256);
    let bc, okc = gpu::alloc<u32>(ctx, 256);
    if !okg || !okm || !okv || !oks || !okc {
        gpu::free<u32>(bg);
        gpu::free<f32>(bm);
        gpu::free<u32>(bv);
        gpu::free<u64>(bs);
        gpu::free<u32>(bc);
        let empty = gpu::raw_empty();
        let cache = GpuColCache {
            r_grp: empty, r_metric: empty, r_val: empty, r_bsums: empty, r_bcnts: empty,
            p_grp: 0, p_metric: 0, p_val: 0, row_count: 0, synced_lsn: 0,
        };
        return cache, gpu::Synced {}, false;
    }
    let pg = gpu::upload_async<u32>(ctx, bg, grps);
    let pm = gpu::upload_async<f32>(ctx, bm, metrics);
    let pv = gpu::upload_async<u32>(ctx, bv, vals);
    let bg2, _ = gpu::await_upload<u32>(pg);
    let bm2, _ = gpu::await_upload<f32>(pm);
    let bv2, syn = gpu::await_upload<u32>(pv);
    let rg = gpu::into_raw<u32>(bg2);
    let rm = gpu::into_raw<f32>(bm2);
    let rv = gpu::into_raw<u32>(bv2);
    let rs = gpu::into_raw<u64>(bs);
    let rc = gpu::into_raw<u32>(bc);
    return GpuColCache {
        r_grp: rg, r_metric: rm, r_val: rv, r_bsums: rs, r_bcnts: rc,
        p_grp: gpu::raw_ptr(rg), p_metric: gpu::raw_ptr(rm), p_val: gpu::raw_ptr(rv),
        row_count: n, synced_lsn: lsn,
    }, syn, true;
}

trusted fn cache_free(c: linear GpuColCache) {
    var r0 = c.r_grp;    gpu::free_raw(r0);
    var r1 = c.r_metric; gpu::free_raw(r1);
    var r2 = c.r_val;    gpu::free_raw(r2);
    var r3 = c.r_bsums;  gpu::free_raw(r3);
    var r4 = c.r_bcnts;  gpu::free_raw(r4);
    let _ .= c;
}

// Runs fused VRAM Filter + Sum (64-bit u64) + Count on CUDA (or exact CPU twin on `Backend.CpuEmu`,
// reading directly from `cache.r_metric` and `cache.r_val`). Returns `(sum, count, kernel_ms)`.
fn run_filter_sum_u32(ctx: const gpu::DeviceContext&, k: const gpu::Kernel&,
                      cache: const GpuColCache&, thresh: f32) -> u64, u64, f32 {
    if cache.row_count <= 0 { return 0, 0, 0.0; }
    assert(cache.row_count <= 0xffffffff && gpu::kernel_valid(k));
    if gpu::backend(ctx) == gpu::Backend.CpuEmu {
        let n = cache.row_count;
        var hm: f32[>..] = [];
        var hv: u32[>..] = [];
        hm.resize(n, 0.0);
        hv.resize(n, 0);
        gpu::readback_raw_f32s(ctx, cache.r_metric, hm[..]);
        gpu::readback_raw_u32s(ctx, cache.r_val, hv[..]);
        var s: u64 = 0;
        var c: u64 = 0;
        for i in 0..n {
            if hm[i] > thresh {
                s += hv[i];
                c += 1;
            }
        }
        return s, c, 0.0;
    }
    let n32 = cache.row_count as! u32;
    let nb: u32 = if cache.row_count < 65536 { gpu::grid_1d(n32, 256) } else { 256 };
    gpu::memset_raw_u32(ctx, cache.r_bsums, 0);
    gpu::memset_raw_u32(ctx, cache.r_bcnts, 0);
    let args: u64[10] = [
        gpu::arg_u32(n32),
        gpu::arg_f32(thresh),
        cache.p_metric,            cache.row_count as! u64,
        cache.p_val,               cache.row_count as! u64,
        gpu::raw_ptr(cache.r_bsums), nb,
        gpu::raw_ptr(cache.r_bcnts), nb,
    ];
    var pass = gpu::begin_compute(ctx);
    gpu::dispatch(pass, k, nb, 1, 1, 256, 1, 1, 0, args[..]);
    let _, kms = gpu::end_compute(pass);
    var hs: u64[256] = [0; 256];
    var hc: u32[256] = [0; 256];
    gpu::readback_raw_u64s(ctx, cache.r_bsums, hs[..nb]);
    gpu::readback_raw_u32s(ctx, cache.r_bcnts, hc[..nb]);
    var tot_s: u64 = 0;
    var tot_c: u64 = 0;
    for i in 0..nb { tot_s += hs[i]; tot_c += hc[i]; }
    return tot_s, tot_c, kms;
}

// ---- 5. Zero-OLTP-Tax Async WAL -> GforkColumns CDC Tailer ----
// Polls `gfork_core::watch_from` + O(delta) CRC32C-verified `wal_archive` frames completely off
// the OLTP write path, decoding committed 16B `(u32 grp, f32 metric, f64 val)` records into
// 2,048-row immutable `GforkColumns` row-groups.
root struct WalCdcTailer {
    sub:           gfork_core::SubRing = gfork_core::sub_new(64),
    last_lsn:      u64                 = 0,
    wal_base_lsn:  u64                 = 0,
    wal_pos:       i64                 = 0,
    wal_crc:       u32                 = 0,
    ingested_rows: i64                 = 0,
    resyncs:       i64                 = 0,
    crc_errors:    i64                 = 0,
    lsn_gaps:      i64                 = 0,
    st_grp:        u32[>..]            = [],
    st_met:        f32[>..]            = [],
    st_val:        f64[>..]            = [],
}

fn cdc_init_table(tbl: gfork_columns::Table&) {
    gfork_columns::table_reset(tbl);
    gfork_columns::table_add_col(tbl, "grp",    gfork_columns::ColType.U32, false);
    gfork_columns::table_add_col(tbl, "metric", gfork_columns::ColType.F32, false);
    gfork_columns::table_add_col(tbl, "val",    gfork_columns::ColType.F64, false);
}

fn cdc_encode_row(grp: u32, metric: f32, val: f64, out: u8[>..]&) {
    out.clear();
    binary::write_u32le(out, grp);
    binary::write_f32le(out, metric);
    binary::write_f64le(out, val);
}

fn cdc_flush_staging(tailer: WalCdcTailer&, tbl: gfork_columns::Table&) {
    let n = tailer.st_grp.len;
    if n == 0 { return; }
    assert(tbl.schema.len == 3 &&
           tbl.schema[0].col_type == gfork_columns::ColType.U32 &&
           tbl.schema[1].col_type == gfork_columns::ColType.F32 &&
           tbl.schema[2].col_type == gfork_columns::ColType.F64);
    gfork_columns::push_rg_header(tbl, n);
    gfork_columns::append_u32_chunk(tbl, tailer.st_grp[..]);
    gfork_columns::append_f32_chunk(tbl, tailer.st_met[..]);
    gfork_columns::append_f64_chunk(tbl, tailer.st_val[..]);
    tailer.st_grp.clear();
    tailer.st_met.clear();
    tailer.st_val.clear();
}

// Resets a `NeedResync`-evicted CDC tailer after the caller has caught up from a snapshot at `synced_lsn`.
fn cdc_resync(core: const gfork_core::GforkCore&, tailer: WalCdcTailer&, synced_lsn: u64) {
    gfork_core::sub_reset_after_resync(tailer.sub, synced_lsn);
    tailer.last_lsn = synced_lsn;
    tailer.wal_base_lsn = core.wal_archive_base_lsn;
    tailer.wal_pos = 0;
    tailer.wal_crc = core.wal_archive_base_crc;
    tailer.st_grp.clear();
    tailer.st_met.clear();
    tailer.st_val.clear();
    // Fast-forward archive cursor past any frames <= synced_lsn in the current WAL window.
    while tailer.wal_pos < core.wal_archive.len {
        let fr = gfork_core::decode_wal_frame(core.wal_archive[tailer.wal_pos..], tailer.wal_crc);
        if !fr.ok || fr.total_len <= 0 { break; }
        if fr.lsn > synced_lsn { break; }
        tailer.wal_crc = fr.frame_crc;
        tailer.wal_pos += fr.total_len;
    }
}

// Polls `core` WAL notices after `tailer.last_lsn`, batching decoded rows into `tbl`.
// Handles `gfork_core::rotate_wal`, `table_mask` filtering, CRC/LSN verification, and `NeedResync`.
// Returns number of newly ingested rows. Zero locks or columnar work on OLTP commit path!
fn cdc_poll(core: const gfork_core::GforkCore&, tailer: WalCdcTailer&,
            tbl: gfork_columns::Table&, flush_partial: bool = false) -> i64 {
    if core.wal_archive_base_lsn != tailer.wal_base_lsn {
        if tailer.last_lsn < core.wal_archive_base_lsn {
            tailer.resyncs += 1;
            if flush_partial && tailer.st_grp.len > 0 { cdc_flush_staging(tailer, tbl); }
            return 0;
        }
        tailer.wal_pos = 0;
        tailer.wal_crc = core.wal_archive_base_crc;
        tailer.wal_base_lsn = core.wal_archive_base_lsn;
    }
    var notices: gfork_core::CommitNotice[>..] = [];
    let st = gfork_core::watch_from(core, tailer.sub, tailer.last_lsn, 0, notices);
    if st == gfork_core::WatchStatus.NeedResync {
        tailer.resyncs += 1;
        if flush_partial && tailer.st_grp.len > 0 { cdc_flush_staging(tailer, tbl); }
        return 0;
    }
    var max_notice_lsn = tailer.last_lsn;
    for notice in notices {
        if notice.lsn > max_notice_lsn { max_notice_lsn = notice.lsn; }
    }
    var added: i64 = 0;
    let wlen = core.wal_archive.len;
    while tailer.wal_pos < wlen && max_notice_lsn > tailer.last_lsn {
        let fr = gfork_core::decode_wal_frame(core.wal_archive[tailer.wal_pos..], tailer.wal_crc);
        if !fr.ok || fr.total_len <= 0 {
            tailer.crc_errors += 1;
            break;
        }
        if fr.lsn > max_notice_lsn { break; }
        if fr.lsn > tailer.last_lsn + 1 {
            tailer.lsn_gaps += 1;
            tailer.resyncs += 1;
            break;
        }
        let v_off = tailer.wal_pos + gfork_core::WAL_REC_HDR + fr.key_len;
        let v_end = tailer.wal_pos + fr.total_len;
        let tbl_match = fr.table_id < 64 && ((tailer.sub.table_mask & ((1 as u64) << fr.table_id)) != 0);
        if fr.lsn > tailer.last_lsn && tbl_match && fr.op == gfork_core::OP_PUT && (v_end - v_off) == 16 {
            let v = core.wal_archive[v_off..v_end];
            tailer.st_grp.push(binary::u32le(v, 0));
            tailer.st_met.push(binary::f32_of_bits(binary::u32le(v, 4)));
            tailer.st_val.push(binary::f64_of_bits(binary::u64le(v, 8)));
            added += 1;
            tailer.ingested_rows += 1;
            if tailer.st_grp.len >= gfork_columns::RG_ROWS {
                cdc_flush_staging(tailer, tbl);
            }
        }
        tailer.wal_crc = fr.frame_crc;
        tailer.wal_pos += fr.total_len;
        if fr.lsn > tailer.last_lsn { tailer.last_lsn = fr.lsn; }
    }
    if flush_partial && tailer.st_grp.len > 0 {
        cdc_flush_staging(tailer, tbl);
    }
    return added;
}
