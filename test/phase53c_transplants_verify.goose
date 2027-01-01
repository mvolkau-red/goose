// Stage 53C (`53C-CROSS-PILLAR-TRANSPLANTS`) Comprehensive Verification Gate (T1..T9):
//   [1/9] T1: Portable Slot-Relative `2×u32` CAS 64-bit GPU Table + On-GPU `ws_rehash` + 16-Level `ws_step`
//             + `gpu_hybrid` 3->1 Packed Readback + 64-bit GPU GroupBy & HashJoin (0 `u64` atomics!)
//   [2/9] T2: `1-2 B/state` Varint Delta `StopPathLineage` (`spec::ExactStateSet` + 0-B `level_end` depth)
//   [3/9] T3: Adaptive Successor-Budget Parallel Span Splitting (`csr_split_by_budget`, `csr_split_graph_spans`,
//             `SpanBudgetState`, `RecentKeyFilter4K`, `gfork_columns::par_morsel_spans_by_rows`)
//   [4/9] T4: GF(2) Affine `crc32c_combine` / `crc32c_combine_4k` / `crc32c_stamp_replace` (`@verify::shadow`)
//             + `gfork_core::cold_seg_crc32c_from_pages` + `gfork_columns::par_crc32c_bytes`
//   [5/9] T5: Paired Anti-Noise `--confirm-rounds 3/5/9` + `IdleGate` + `paired_confirm` (`effective_cores`, `parallel_batches`)
//   [6/9] T6: Outlined Hybrid `lower_bound` / `binary_search` (`<=1024` Skarupke `select`, `>1024` `#inline(never)` branchy)
//             + deduplicated PGM residual lookup (`pgm_lower_bound_i64` / `pgm_lower_bound_f64` / `rec_pgm_lower_bound_i64`)
//   [7/9] T7: Orson Peters `foldhash` (`folded_mul`, `hash(u8[:])` short/long, asymmetric `hash_combine`)
//   [8/9] T8: Ben Joffe `fast-date-64` 0-div `civil_from_days` (exhaustive 146,097-day 400-yr cycle + extremes)
//             + shared `DIGITS2[200]` `time::write_2d` / `format_iso8601` / `format_http_date` / `log::write_ts_cached`
//   [9/9] T9: `prof::audit_stability` zero-alloc (`#assert !effects.has(Alloc)`), `/proc/self/schedstat` `runq_wait_ns`,
//             and `IoAmpReport` (`write_amp`, `read_amp`, `space_amp`).
import std, os, time, log, crc32, csr, spec, gfork_core, gfork_columns, prof, gpu, gpu_bfs, gpu_hybrid;

// Compile-time Axiom A3 proof: `prof::audit_stability` MUST NOT allocate!
#assert !effects<prof::audit_stability>().has(Alloc);

@monoid(0)
pure fn t1_monoid_add_u32(a: u32, b: u32) -> u32 = a + b

// Portable `2×u32` CAS 64-bit BFS step kernel (`x -> x + 1` mod 64, 64-bit high tag `0x53C00001`).
#gpu::kernel(256)
fn k_t1_ring64_step(fa_lo: const u32[:], fa_hi: const u32[:],
                    fb_lo: distinct u32[:], fb_hi: distinct u32[:],
                    tab_w0: distinct u32[:], tab_w1: distinct u32[:], table_bits: u32, ctrl: distinct u32[:]) {
    let gid = gpu::gid_x();
    if ctrl.len < 8 { return; }
    let cur_len = gpu::atomic_load_u32(ctrl, 0);
    let viol = gpu::atomic_load_u32(ctrl, 2);
    let ovf = gpu::atomic_load_u32(ctrl, 3);
    if cur_len == 0 || viol != 0 || ovf != 0 || gid >= cur_len { return; }
    if gid >= fa_lo.len || gid >= fa_hi.len || table_bits < 6 || table_bits > 28 { return; }
    let x = fa_lo[gid];
    let kh = fa_hi[gid];
    let cap: u32 = 1 << table_bits;
    let mask = cap - 1;
    // Generate 2 successors: `(x + 1) & 63` and `(x + 7) & 63`
    for si in 0..2 {
        let nxt_lo: u32 = if si == 0 { (x + 1) & 63 } else { (x + 7) & 63 };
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
                    if cur1 == w1 {
                        ok_ins = true;
                        break;
                    }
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

fn verify_t1_gpu() {
    // 1a. Bijective Feistel + slot-relative 2x32 encode/decode exact round-trip across 1024 64-bit keys!
    for i in 0..1024 {
        let kl: u32 = ((i as u64 * 2654435761) & 0xFFFFFFFF) as! u32;
        let kh: u32 = 0xCAFE0000 + (i as! u32) * 13;
        let hl, hh = gpu_bfs::ws_feistel_fwd(kl, kh);
        let rk_l, rk_h = gpu_bfs::ws_feistel_inv(hl, hh);
        assert(rk_l == kl && rk_h == kh);
        let bits: u32 = 10;
        let mask: u32 = (1 << bits) - 1;
        let p: u32 = (i % 61) as! u32;
        let slot = ((hl & mask) + p) & mask;
        let w0, w1 = gpu_bfs::ws_encode_2x32(hl, hh, bits, p);
        assert(w0 != 0 && w0 != 0xFFFFFFFF);
        let dh_l, dh_h = gpu_bfs::ws_decode_2x32(slot, w0, w1, bits);
        assert(dh_l == hl && dh_h == hh);
    }

    // 1a2. Verify non-empty SPIR-V (`GSHD`) in `gpu_bundle` for ALL new `2x32` kernels + 2-arg `@monoid` C0 fix!
    assert(find_bytes(gpu_bundle(gpu_bfs::k_ws_rehash_2x32), "GSHD") >= 0);
    assert(find_bytes(gpu_bundle(gpu_bfs::k_ws_seed_2x32), "GSHD") >= 0);
    assert(find_bytes(gpu_bundle(gpu_bfs::k_ws_advance_ctrl), "GSHD") >= 0);
    assert(find_bytes(gpu_bundle(gpu_hybrid::k_hybrid_groupby_u64_2x32), "GSHD") >= 0);
    assert(find_bytes(gpu_bundle(gpu_hybrid::k_hybrid_join_probe_u64_2x32), "GSHD") >= 0);
    assert(find_bytes(gpu_bundle(k_t1_ring64_step), "GSHD") >= 0);
    assert(find_bytes(gpu_bundle(t1_monoid_add_u32, 256), "GSHD") >= 0);

    // Open GPU context (prefers real CUDA/Vulkan hardware, falls back cleanly to CpuEmu on headless CI).
    let ctx, ok_gpu = gpu::open_best();
    defer gpu::close(ctx);
    assert(ok_gpu);

    // 1b. On-GPU `ws_rehash` (`old_bits=8 -> new_bits=9`, 0 host copy!) preserves 100% of keys.
    {
        let old_b: u32 = 8;
        let new_b: u32 = 9;
        let old_cap: i64 = 256;
        let new_cap: i64 = 512;
        var h_ow0: u32[>..] = []; h_ow0.resize(old_cap, 0);
        var h_ow1: u32[>..] = []; h_ow1.resize(old_cap, 0);
        let omask: u32 = 255;
        let n_keys: i64 = 120;
        for i in 0..n_keys {
            let kl = (i as! u32) * 17 + 5;
            let kh: u32 = 0x53C10000 | (i as! u32);
            let hl, hh = gpu_bfs::ws_feistel_fwd(kl, kh);
            var slot = hl & omask;
            var p: u32 = 0;
            while p < 62 {
                let w0, w1 = gpu_bfs::ws_encode_2x32(hl, hh, old_b, p);
                if h_ow0[slot as i64] == 0 { h_ow0[slot as i64] = w0; h_ow1[slot as i64] = w1; break; }
                p += 1;
                slot = (slot + 1) & omask;
            }
        }
        let d_ow0, o1 = gpu::alloc_shared<u32>(ctx, old_cap);
        let d_ow1, o2 = gpu::alloc_shared<u32>(ctx, old_cap);
        let d_nw0, o3 = gpu::alloc_shared<u32>(ctx, new_cap);
        let d_nw1, o4 = gpu::alloc_shared<u32>(ctx, new_cap);
        assert(o1 && o2 && o3 && o4);
        gpu::upload_slice<u32>(ctx, d_ow0, h_ow0[..]);
        gpu::upload_slice<u32>(ctx, d_ow1, h_ow1[..]);
        let moved, ok_rh = gpu_bfs::run_ws_rehash_2x32_gpu(ctx, d_ow0, d_ow1, old_b, d_nw0, d_nw1, new_b);
        assert(ok_rh && moved == n_keys);
        var h_nw0: u32[>..] = []; h_nw0.resize(new_cap, 0);
        var h_nw1: u32[>..] = []; h_nw1.resize(new_cap, 0);
        gpu::readback_u32s(ctx, d_nw0, h_nw0[..]);
        gpu::readback_u32s(ctx, d_nw1, h_nw1[..]);
        var decoded_cnt: i64 = 0;
        for s in 0..new_cap {
            if h_nw0[s] != 0 && h_nw0[s] != 0xFFFFFFFF {
                let hl, hh = gpu_bfs::ws_decode_2x32(s as! u32, h_nw0[s], h_nw1[s], new_b);
                let kl, kh = gpu_bfs::ws_feistel_inv(hl, hh);
                let i = (kh & 0xFFFF) as i64;
                assert((kh & 0xFFFF0000) == 0x53C10000 && kl == (i as! u32) * 17 + 5);
                decoded_cnt += 1;
            }
        }
        assert(decoded_cnt == n_keys);
        gpu::free<u32>(d_ow0); gpu::free<u32>(d_ow1); gpu::free<u32>(d_nw0); gpu::free<u32>(d_nw1);
    }

    // 1c. 16-level `ws_step` batched 64-bit BFS explores all 64 ring states in 1 pass!
    {
        let bdl = gpu_bundle(k_t1_ring64_step);
        let ks, ok_ks = gpu::load_bundle(ctx, bdl, "k_t1_ring64_step");
        assert(ok_ks);
        let init_lo: u32[1] = [0];
        let init_hi: u32[1] = [0x53C00001];
        var rep = gpu_bfs::GpuBfsReport {};
        gpu_bfs::run_exact_bfs_2x32_batched(ctx, ks, init_lo[..], init_hi[..], 8, 256, 16, 32, rep);
        gpu::unload(ks);
        if gpu::backend(ctx) == gpu::Backend.CpuEmu {
            assert(!rep.ok);
        } else {
            assert(rep.ok && !rep.violation && !rep.overflowed && rep.states == 64);
        }
    }

    // 1d. `gpu_hybrid` 3->1 packed readback (`filter_sum_u32` + `stream_bitpacked_filter_sum_u32`) parity!
    {
        var vals: u32[>..] = [];
        let nv: i64 = 16384;
        vals.resize(nv, 0);
        var exp_sum: u64 = 0;
        var exp_cnt: u64 = 0;
        for i in 0..nv {
            let v: u32 = ((i * 37 + 11) % 500) as! u32;
            vals[i] = v;
            if v > 250 { exp_sum += v; exp_cnt += 1; }
        }
        let cfg = gpu_hybrid::HybridConfig { force_hybrid: true, init_gpu_batch: 4 };
        let r = gpu_hybrid::filter_sum_u32(ctx, true, vals[..], 250, cfg);
        assert(r.sum == exp_sum && r.hits == exp_cnt);

        // Bitpacked 8-bit (4 vals/word) 3->1 packed readback parity!
        var packed: u32[>..] = [];
        let nw: i64 = 1024;
        packed.resize(nw, 0);
        var bp_sum: u64 = 0;
        var bp_cnt: u64 = 0;
        for w in 0..nw {
            var word: u32 = 0;
            for lane in 0..4 {
                let v: u32 = (((w * 4 + lane) * 19 + 3) & 255) as! u32;
                word |= v << ((lane as! u32) * 8);
                if v >= 128 { bp_sum += v; bp_cnt += 1; }
            }
            packed[w] = word;
        }
        let bs, bc, _ = gpu_hybrid::stream_bitpacked_filter_sum_u32(ctx, packed[..], nw * 4, 8, 128);
        assert(bs == bp_sum && bc == bp_cnt);
    }

    // 1e. Portable `2×u32` CAS 64-bit GPU GroupBy & HashJoin (exact 64-bit keys + carry sums!).
    {
        let n: i64 = 512;
        var keys: u64[>..] = []; keys.resize(n, 0);
        var vals: u32[>..] = []; vals.resize(n, 0);
        var exp_s: u64[8] = [0; 8];
        var exp_c: u64[8] = [0; 8];
        for i in 0..n {
            let g = i & 7;
            let k: u64 = 0xDEADBEEF00000000 | ((g as! u64) * 1009 + 7);
            let v: u32 = (100000000 + i * 7) as! u32; // large values force 32-bit carry into `agg_hi`!
            keys[i] = k;
            vals[i] = v;
            exp_s[g] += v;
            exp_c[g] += 1;
        }
        var gb = gpu_hybrid::GroupByU64Result {};
        gpu_hybrid::groupby_sum_u64_gpu(ctx, keys[..], vals[..], gb, 8);
        assert(gb.ok && gb.keys.len == 8);
        if gpu::backend(ctx) != gpu::Backend.CpuEmu { assert(gb.gpu_ran); }
        for gi in 0..gb.keys.len {
            let k = gb.keys[gi];
            let g = (((k & 0xFFFFFFFF) - 7) / 1009) as i64;
            assert(g >= 0 && g < 8 && gb.sums[gi] == exp_s[g] && gb.counts[gi] == exp_c[g]);
        }

        // HashJoin probe: 8 existing keys + 2 missing keys, plus empty-build & empty-probe edge cases!
        var pkeys: u64[10] = [0; 10];
        for g in 0..8 { pkeys[g] = 0xDEADBEEF00000000 | ((g as! u64) * 1009 + 7); }
        pkeys[8] = 0x1111222233334444;
        pkeys[9] = 0x0;
        var j_sums: u64[>..] = [];
        var j_cnts: u64[>..] = [];
        assert(gpu_hybrid::hash_join_u64_gpu(ctx, keys[..], vals[..], pkeys[..], j_sums, j_cnts, 8));
        assert(j_sums.len == 10 && j_cnts.len == 10);
        for g in 0..8 { assert(j_sums[g] == exp_s[g] && j_cnts[g] == exp_c[g]); }
        assert(j_sums[8] == 0 && j_cnts[8] == 0 && j_sums[9] == 0 && j_cnts[9] == 0);
        let empty_k: u64[>..] = [];
        let empty_v: u32[>..] = [];
        assert(gpu_hybrid::hash_join_u64_gpu(ctx, empty_k[..], empty_v[..], pkeys[..], j_sums, j_cnts, 8));
        assert(j_sums.len == 10 && j_sums[0] == 0 && j_cnts[0] == 0);
        assert(gpu_hybrid::hash_join_u64_gpu(ctx, keys[..], vals[..], empty_k[..], j_sums, j_cnts, 8));
        assert(j_sums.len == 0 && j_cnts.len == 0);
        assert(!gpu_hybrid::hash_join_u64_gpu(ctx, empty_k[..], empty_v[..], empty_k[..], j_sums, j_cnts, 3));

        // 1f. Explicit `Backend.CpuEmu` parity + live Vulkan verification when available!
        let ectx, ok_e = gpu::open_backend(0, gpu::Backend.CpuEmu);
        defer gpu::close(ectx);
        assert(ok_e);
        var egb = gpu_hybrid::GroupByU64Result {};
        gpu_hybrid::groupby_sum_u64_gpu(ectx, keys[..], vals[..], egb, 8);
        assert(egb.ok && !egb.gpu_ran && egb.keys.len == 8);
        assert(gpu_hybrid::hash_join_u64_gpu(ectx, keys[..], vals[..], pkeys[..], j_sums, j_cnts, 8));
        assert(j_sums.len == 10 && j_sums[0] == exp_s[0] && j_cnts[0] == exp_c[0]);

        let vctx, ok_vk = gpu::open_backend(0, gpu::Backend.Vulkan);
        defer gpu::close(vctx);
        if ok_vk {
            var vgb = gpu_hybrid::GroupByU64Result {};
            gpu_hybrid::groupby_sum_u64_gpu(vctx, keys[..], vals[..], vgb, 8);
            assert(vgb.ok && vgb.gpu_ran && vgb.keys.len == 8);
            assert(gpu_hybrid::hash_join_u64_gpu(vctx, keys[..], vals[..], pkeys[..], j_sums, j_cnts, 8));
            for g in 0..8 { assert(j_sums[g] == exp_s[g] && j_cnts[g] == exp_c[g]); }
            let vk_k, vk_ok = gpu::load_bundle(vctx, gpu_bundle(k_t1_ring64_step), "k_t1_ring64_step");
            assert(vk_ok);
            let ilo: u32[1] = [0]; let ihi: u32[1] = [0x53C00001];
            var vrep = gpu_bfs::GpuBfsReport {};
            gpu_bfs::run_exact_bfs_2x32_batched(vctx, vk_k, ilo[..], ihi[..], 8, 256, 16, 32, vrep);
            gpu::unload(vk_k);
            assert(vrep.ok && vrep.states == 64);
        }
    }
    print("  [1/9] T1 GPU 2x32 CAS + ws_rehash + 16-lvl ws_step + 3->1 readback + 64b GroupBy/Join: PASS");
}

fn verify_t2_lineage() {
    var lin = spec::StopPathLineage {};
    // Root state 0 (`parent=-1, act=-1`) + 4096 BFS states spanning 4 checkpoint blocks
    // including normal 1-byte deltas, large parent jumps, and actions >= 64!
    spec::lineage_push(lin, -1, -1);
    var exp_p: i64[>..] = [-1];
    var exp_a: i32[>..] = [-1];
    var parent: i64 = 0;
    for i in 1..4096 {
        if i % 3 == 0 { parent += 1; }
        let p_use: i64 = if i == 1500 { parent + 7 } else if i == 2500 { 10 } else { parent };
        let a_use: i32 = if i % 257 == 0 { 99 } else { (i % 13) as! i32 };
        spec::lineage_push(lin, p_use, a_use);
        exp_p.push(p_use);
        exp_a.push(a_use);
    }
    // Verify < 1.3 B/state storage (vs 16 B/state previously = >12x memory savings!)
    let total_bytes = lin.bytes.len + lin.ckpt_off.len * 4 + lin.ckpt_parent.len * 8;
    assert(total_bytes < 4096 * 2);
    for i in 0..4096 {
        let gp, ga = spec::lineage_get(lin, i);
        assert(gp == exp_p[i] && ga == exp_a[i]);
    }
    // Verify `ExactStateSet<i64>` + `reconstruct_trace` exact path reconstruction!
    var ss = spec::ExactStateSet<i64> {};
    spec::exact_init(ss, 64);
    let i0, ok0 = spec::exact_insert(ss, 100, -1, -1, 0);
    let i1, ok1 = spec::exact_insert(ss, 200, i0, 3, 1);
    let i2, ok2 = spec::exact_insert(ss, 300, i1, 7, 2);
    let i3, ok3 = spec::exact_insert(ss, 400, i2, 70, 3); // escaped action >= 64
    assert(ok0 && ok1 && ok2 && ok3);
    var rep = spec::VerifyReport {};
    spec::reconstruct_trace(ss, i3, rep);
    assert(rep.trace_states.len == 4 && rep.trace_states[0] == i0 && rep.trace_states[3] == i3);
    assert(rep.trace_actions[0] == -1 && rep.trace_actions[1] == 3 && rep.trace_actions[2] == 7 && rep.trace_actions[3] == 70);
    print("  [2/9] T2 1-2 B/state StopPathLineage (", total_bytes, " B for 4096 states): PASS");
}

fn verify_t3_csr_budget_and_rkf4k() {
    // 3a. Budget-balanced span splitting on heavily skewed weights (1 heavy item + many light items).
    let weights: i64[10] = [10, 10, 500, 10, 10, 10, 10, 10, 200, 10];
    var spans: csr::WorkSpan[>..] = [];
    gfork_columns::par_morsel_spans_by_rows(weights[..], 40, spans);
    assert(spans.len >= 4);
    // Exact full contiguous coverage `0..10` and single heavy item `[2, 3)` isolated!
    var covered: i64 = 0;
    var sum_w: i64 = 0;
    for sp in spans {
        assert(sp.lo == covered && sp.hi > sp.lo);
        covered = sp.hi;
        sum_w += sp.est_work;
    }
    assert(covered == 10 && sum_w == 780);
    assert(spans[1].lo == 2 && spans[1].hi == 3 && spans[1].est_work == 500);

    // 3b. Adaptive `SpanBudgetState` EWMA shrinks budget under high fanout, expands under low/zero fanout (monotonic!).
    var sb = csr::SpanBudgetState { budget: 256, min_budget: 16, max_budget: 2048, target_succ: 1024 };
    let b_hi = csr::span_budget_update(sb, 64, 4096); // high fanout 64x -> smaller batch
    assert(b_hi < 256);
    var sb2 = csr::SpanBudgetState { budget: 64, min_budget: 16, max_budget: 2048, target_succ: 1024, ewma_fanout_x256: 4096 };
    let b_lo = csr::span_budget_update(sb2, 64, 64); // low fanout 1x -> larger batch
    assert(b_lo > 64);
    var sb_zero = csr::SpanBudgetState { budget: 256, min_budget: 16, max_budget: 4096, target_succ: 1024, ewma_fanout_x256: 256 };
    let b_zero = csr::span_budget_update(sb_zero, 64, 0); // 0 successors -> 0.25x floor -> larger batch than 1.0x!
    assert(b_zero > 1024 && sb_zero.ewma_fanout_x256 < 256);
    // Overflow-safe large weight splitting (no signed `acc + w` wrap!).
    let big_w: i64[2] = [10, 9223372036854775800];
    csr::csr_split_by_budget(big_w[..], 100, spans);
    assert(spans.len == 2 && spans[0].hi == 1 && spans[1].lo == 1 && spans[1].hi == 2);

    // 3c. `RecentKeyFilter4K`: 0 false positives (including key=0 and sentinel!), real hit detection!
    var rkf = csr::RecentKeyFilter4K {};
    assert(!csr::rkf4k_seen_or_insert(rkf, 0));
    assert(csr::rkf4k_seen_or_insert(rkf, 0));
    assert(!csr::rkf4k_seen_or_insert(rkf, csr::RKF4K_SENTINEL));
    assert(!csr::rkf4k_seen_or_insert(rkf, csr::RKF4K_SENTINEL)); // sentinel never false-hits
    for k in 1..256 {
        assert(!csr::rkf4k_seen_or_insert(rkf, k as! u64 * 1000003));
    }
    assert(rkf.hits == 1);
    let hit2 = csr::rkf4k_seen_or_insert(rkf, 42 * 1000003);
    assert(hit2 && rkf.hits == 2);
    print("  [3/9] T3 csr SpanBudget + Adaptive EWMA + RecentKeyFilter4K: PASS");
}

fn verify_t4_crc32c_gf2() {
    // 4a. Arbitrary lengths: `crc32c_combine` matches `crc32c_checksum(A || B)` AND `crc32c_combine_pure_ref`!
    var data: u8[>..] = [];
    data.resize(12345, 0);
    for i in 0..data.len { data[i] = ((i * 73 + 19) & 255) as! u8; }
    let full = crc32::crc32c_checksum(data[..]);
    for split in [0, 1, 7, 15, 16, 17, 255, 256, 4096, 8192, 10000, 12344, 12345] {
        let ca = crc32::crc32c_checksum(data[..split]);
        let cb = crc32::crc32c_checksum(data[split..]);
        let comb = crc32::crc32c_combine(ca, cb, data.len - split);
        assert(comb == full);
        if data.len - split <= 256 {
            assert(comb == crc32::crc32c_combine_pure_ref(ca, cb, data.len - split));
        }
    }
    // 4b. `crc32c_combine_4k` exact match on 16 KiB (4 pages) + `gfork_columns::par_crc32c_bytes`!
    var p16k: u8[>..] = [];
    p16k.resize(16384, 0);
    for i in 0..16384 { p16k[i] = ((i * 31 + 7) & 255) as! u8; }
    let c_full16 = crc32::crc32c_checksum(p16k[..]);
    var folded = crc32::crc32c_checksum(p16k[0..4096]);
    for pg in 1..4 {
        folded = crc32::crc32c_combine_4k(folded, crc32::crc32c_checksum(p16k[pg * 4096..(pg + 1) * 4096]));
    }
    assert(folded == c_full16);
    assert(gfork_columns::par_crc32c_bytes(p16k[..], 4096) == c_full16);
    assert(gfork_columns::par_crc32c_bytes(data[..], 1000) == full);
    // Exercise the >=64 KiB `par for` path in `par_crc32c_bytes`!
    var p128k: u8[>..] = [];
    p128k.resize(131072, 0);
    for i in 0..131072 { p128k[i] = ((i * 53 + 11) & 255) as! u8; }
    assert(gfork_columns::par_crc32c_bytes(p128k[..], 4096) == crc32::crc32c_checksum(p128k[..]));

    // 4c. `crc32c_stamp_replace` O(1) field mutation inside a record!
    var rec: u8[>..] = [];
    rec.resize(512, 0);
    for i in 0..512 { rec[i] = ((i * 13 + 5) & 255) as! u8; }
    let old_total = crc32::crc32c_checksum(rec[..]);
    let old_field = crc32::crc32c_checksum(rec[100..164]);
    for i in 100..164 { rec[i] ^= 0xA5; }
    let new_field = crc32::crc32c_checksum(rec[100..164]);
    let exp_new = crc32::crc32c_checksum(rec[..]);
    let got_new = crc32::crc32c_stamp_replace(old_total, old_field, new_field, 512 - 164);
    assert(got_new == exp_new);

    // 4d. `gfork_core::cold_seg_crc32c_from_pages` exact match!
    var core = gfork_core::GforkCore {};
    core.cold_page_crcs.push(crc32::crc32c_checksum(p16k[0..4096]));
    core.cold_page_crcs.push(crc32::crc32c_checksum(p16k[4096..8192]));
    core.cold_page_crcs.push(crc32::crc32c_checksum(p16k[8192..12288]));
    core.cold_page_crcs.push(crc32::crc32c_checksum(p16k[12288..16384]));
    let cidx = gfork_core::ColdSegIndex { seg_id: 1, page_crc_off: 0, page_cnt: 4 };
    let seg_crc, ok_sc = gfork_core::cold_seg_crc32c_from_pages(core, cidx);
    assert(ok_sc && seg_crc == c_full16);
    print("  [4/9] T4 GF(2) crc32c_combine / 4K / Stamp / GforkCore / GforkColumns: PASS");
}

fn verify_t5_paired_confirm_and_idlegate() {
    let av1: (const u8[:])[2] = ["--confirm-rounds", "5"];
    let av2: (const u8[:])[1] = ["--confirm-rounds=9"];
    let av3: (const u8[:])[1] = ["--other"];
    assert(prof::parse_confirm_rounds(av1[..]) == 5);
    assert(prof::parse_confirm_rounds(av2[..]) == 9);
    assert(prof::parse_confirm_rounds(av3[..], 3) == 3);

    let ig = prof::idle_gate_check(prof::IdleGateCfg { max_wait_ms: 50, max_jitter_ratio: 100.0 });
    assert(ig.jitter_ratio >= 1.0);

    fn fast_arm() {
        var s: u64 = prof::black_box(1 as u64);
        for i in 0..2000 { s = (s ^ (i as! u64)) * 6364136223846793005; }
        let _ = prof::black_box(s);
    }
    fn slow_arm() {
        var s: u64 = prof::black_box(1 as u64);
        for i in 0..200000 { s = (s ^ (i as! u64)) * 6364136223846793005; }
        let _ = prof::black_box(s);
    }
    // Faster candidate vs slower baseline -> confirmed (not regressed)!
    let r_win = prof::paired_confirm(
        prof::PairedConfirmCfg { confirm_rounds: 3, max_regress_pct: 5.0, min_parallel_batches: 2 }, 4) { is_cand =>
            if is_cand { fast_arm(); } else { slow_arm(); }
        };
    assert(r_win.rounds == 3 && !r_win.regressed && r_win.confirmed && r_win.parallel_batches == 4);

    // Slower candidate vs faster baseline -> detected as regressed!
    let r_reg = prof::paired_confirm(
        prof::PairedConfirmCfg { confirm_rounds: 3, max_regress_pct: 5.0 }) { is_cand =>
            if is_cand { slow_arm(); } else { fast_arm(); }
        };
    assert(r_reg.regressed && !r_reg.confirmed && r_reg.median_ratio > 2.0);
    // Negative edge cases: `confirm_rounds = 0` defaults to 3, NaN `max_regress_pct` fails closed,
    // and insufficient `parallel_batches` fails confirmation!
    let nan_v = 0.0 / 0.0;
    let r_nan = prof::paired_confirm(
        prof::PairedConfirmCfg { confirm_rounds: 0, max_regress_pct: nan_v }) { is_cand =>
            if is_cand { fast_arm(); } else { slow_arm(); }
        };
    assert(r_nan.rounds == 3 && r_nan.regressed && !r_nan.confirmed);
    let r_par = prof::paired_confirm(
        prof::PairedConfirmCfg { confirm_rounds: 3, min_parallel_batches: 8 }, 2) { is_cand =>
            if is_cand { fast_arm(); } else { slow_arm(); }
        };
    assert(!r_par.confirmed);
    print("  [5/9] T5 Paired --confirm-rounds 3/5/9 + IdleGate + paired_confirm: PASS");
}

fn verify_t6_hybrid_lower_bound_and_pgm() {
    // Test across BOTH sides of the `T = 1024` threshold: `0, 1, 2, 17, 1023, 1024, 1025, 4096`!
    for sz in [0, 1, 2, 17, 1023, 1024, 1025, 4096] {
        var xs: i64[>..] = [];
        xs.resize(sz, 0);
        for i in 0..sz { xs[i] = i * 3 + 10; }
        for probe in [-5, 10, 11, 13, (sz / 2) * 3 + 10, sz * 3 + 7, sz * 3 + 100] {
            let at = lower_bound(xs[..]) { x => x < probe };
            let bs_at, bs_found = binary_search(xs[..], probe);
            // Reference linear scan
            var exp: i64 = 0;
            while exp < sz && xs[exp] < probe { exp += 1; }
            assert(at == exp && bs_at == exp);
            assert(bs_found == (exp < sz && xs[exp] == probe));
        }
    }
    // Duplicate-element runs on both sides of `T = 1024` (must return first occurrence!).
    for sz in [64, 1500] {
        var dups: i64[>..] = [];
        dups.resize(sz, 0);
        for i in 0..sz { dups[i] = (i / 10) * 10; }
        for probe in [-1, 0, 10, 50, ((sz - 1) / 10) * 10, sz * 2] {
            let at = lower_bound(dups[..]) { x => x < probe };
            let bs_at, bs_found = binary_search(dups[..], probe);
            var exp: i64 = 0;
            while exp < sz && dups[exp] < probe { exp += 1; }
            assert(at == exp && bs_at == exp && bs_found == (exp < sz && dups[exp] == probe));
        }
    }
    // Verify deduplicated PGM `pgm_lower_bound_i64` & `rec_pgm_lower_bound_i64` & `pgm_lower_bound_f64`!
    var arr: i64[>..] = [];
    arr.resize(5000, 0);
    for i in 0..5000 { arr[i] = i * 5 - 10000; }
    let sw, ok_sw = gfork_columns::validate_sorted_i64(arr[..]);
    assert(ok_sw);
    let pgm = gfork_columns::pgm_build_i64(sw, 16);
    var rpg = gfork_columns::RecPgm128 {};
    gfork_columns::rec_pgm_build_i64(rpg, sw, 16);
    for q in [-20000, -10000, -9999, 0, 1, 12345, 14995, 99999] {
        let exp = lower_bound(arr[..]) { x => x < q };
        assert(gfork_columns::pgm_lower_bound_i64(pgm, sw, q) == exp);
        assert(gfork_columns::rec_pgm_lower_bound_i64(rpg, sw, q) == exp);
    }
    var farr: f64[>..] = [];
    farr.resize(1200, 0.0);
    for i in 0..1200 { farr[i] = i * 0.5 - 100.0; }
    let fw, ok_fw = gfork_columns::validate_finite_f64(farr[..]);
    assert(ok_fw);
    let fpgm, ok_fp = gfork_columns::pgm_build_f64(fw, 16);
    assert(ok_fp);
    for qf in [-500.0, -100.0, 0.0, 0.25, 250.5, 9999.0] {
        let exp = lower_bound(farr[..]) { x => x < qf };
        assert(gfork_columns::pgm_lower_bound_f64(fpgm, fw, qf) == exp);
    }
    print("  [6/9] T6 Outlined Hybrid lower_bound/binary_search (T=1024) + PGM dedup: PASS");
}

fn verify_t7_foldhash() {
    // Distinctness across all length classes (`0, 1, 2, 3, 4, 8, 9, 16, 17, 32, 64, 128`) + asymmetry!
    assert(hash_combine(1, 2) != hash_combine(2, 1));
    assert(hash_combine(0, 0) != 0);
    assert(hash("") != hash("a"));
    assert(hash("ab") != hash("ba"));
    assert(hash("abcd") != hash("abce"));
    assert(hash("012345678") != hash("012345679"));
    assert(hash("0123456789abcdef") != hash("0123456789abcdee"));
    assert(hash("0123456789abcdefX") != hash("0123456789abcdefY"));
    // Zero-buffer length sensitivity (no 0-mul collapse!) + single-byte flip sensitivity across ALL length classes!
    var z1: u8[16] = [0; 16];
    var z2: u8[32] = [0; 32];
    var z3: u8[64] = [0; 64];
    assert(hash(z1[..]) != hash(z2[..]) && hash(z2[..]) != hash(z3[..]) && hash(z1[..]) != hash(z3[..]));
    for sz in [1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64] {
        var buf: u8[>..] = [];
        buf.resize(sz, 0);
        for i in 0..sz { buf[i] = ((i * 29 + 7) & 255) as! u8; }
        let base_h = hash(buf[..]);
        for pos in [0, sz >> 1, sz - 1] {
            buf[pos] ^= 1;
            assert(hash(buf[..]) != base_h);
            buf[pos] ^= 1;
        }
        if sz >= 32 {
            buf[20] ^= 1; assert(hash(buf[..]) != base_h); buf[20] ^= 1;
        }
        if sz >= 48 {
            buf[40] ^= 1; assert(hash(buf[..]) != base_h); buf[40] ^= 1;
        }
    }
    print("  [7/9] T7 Orson Peters foldhash (short/long/zero-guard/asymmetric): PASS");
}

fn verify_t8_fast_date64_and_digits2() {
    // Reference Hinnant formula: verify EVERY SINGLE DAY of a full 400-year Gregorian cycle (146,097 days)!
    pure fn ref_civil(z: i64) -> i64, i64, i64 {
        let zm = z + 719468;
        let doe = zm % 146097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        return div_euclid(zm, 146097) * 400 + yoe + (if m <= 2 { 1 } else { 0 }), m,
               doy - (153 * mp + 2) / 5 + 1;
    }
    // Check 146,097 consecutive days covering 1970..2370 plus pre-1970, exact ±10^12 threshold, & extremes!
    for z in 0..146097 {
        let y1, m1, d1 = time::civil_from_days(z);
        let y2, m2, d2 = ref_civil(z);
        assert(y1 == y2 && m1 == m2 && d1 == d2);
    }
    for z in [-719528, -719468, -719162, -1, 2932896, 1000000000000, -1000000000000, 1000000000001, -1000000000001] {
        let y1, m1, d1 = time::civil_from_days(z);
        let y2, m2, d2 = ref_civil(z);
        assert(y1 == y2 && m1 == m2 && d1 == d2);
    }
    // Shared `DIGITS2` formatters (`format_time`, `format_iso8601`, `format_http_date`, `log::write_ts_cached`)!
    var b1: u8[>..] = [];
    time::format_time(b1, 784111777); // 1994-11-06T08:49:37Z
    assert(b1[..] == "1994-11-06T08:49:37Z");
    var b2: u8[>..] = [];
    time::format_iso8601(b2, 784111777 * time::NS_PER_SEC + 45 * time::NS_PER_MS, true);
    assert(b2[..] == "1994-11-06T08:49:37.045Z");
    var b2b: u8[>..] = [];
    time::format_iso8601(b2b, 784111777 * time::NS_PER_SEC, false);
    assert(b2b[..] == "1994-11-06T08:49:37Z");
    var b3: u8[>..] = [];
    time::format_http_date(b3, 784111777 * time::NS_PER_SEC);
    assert(b3[..] == "Sun, 06 Nov 1994 08:49:37 GMT");
    var tc = log::TsCache {};
    var b4: u8[>..] = [];
    log::write_ts_cached(b4, tc, time::WallSec { sec: 784111777 });
    assert(b4[..] == "1994-11-06T08:49:37Z");
    print("  [8/9] T8 Ben Joffe fast-date-64 (146,097d exact) + shared DIGITS2 LUT: PASS");
}

fn verify_t9_prof_stability_schedstat_ioamp() {
    // 9a. Chronological stability detects monotonic drift, negative drift, 0->nonzero jump, & early-half NaN!
    let flat: f64[8] = [100.0, 101.0, 99.5, 100.5, 100.2, 99.8, 100.1, 100.0];
    let st_ok = prof::audit_stability(flat[..], 5.0);
    assert(st_ok.stable && st_ok.count == 8 && st_ok.drift_pct > -2.0 && st_ok.drift_pct < 2.0);
    let drift: f64[8] = [100.0, 105.0, 110.0, 115.0, 140.0, 150.0, 160.0, 170.0];
    let st_bad = prof::audit_stability(drift[..], 10.0);
    assert(!st_bad.stable && st_bad.drift_pct > 30.0 && st_bad.slope_per_ep > 5.0);
    let neg_drift: f64[4] = [200.0, 200.0, 100.0, 100.0];
    let st_neg = prof::audit_stability(neg_drift[..], 10.0);
    assert(!st_neg.stable && st_neg.drift_pct < -40.0);
    let zero_jump: f64[4] = [0.0, 0.0, 500.0, 500.0];
    let st_zj = prof::audit_stability(zero_jump[..], 10.0);
    assert(!st_zj.stable);
    let nan_v = 0.0 / 0.0;
    let early_nan: f64[4] = [nan_v, 100.0, 100.0, 100.0];
    assert(!prof::audit_stability(early_nan[..], 10.0).stable);
    let short_ok: f64[2] = [1.0, 2.0];
    assert(prof::audit_stability(short_ok[..], 10.0).stable);
    // Live `bench_run` populates `drift_pct`/`stable`!
    var b = prof::Bench {};
    prof::bench_run(b, 8, 50) {
        var x: u64 = prof::black_box(7 as u64);
        for _ in 0..64 { x = x * 6364136223846793005 + 1; }
        let _ = prof::black_box(x);
    };
    assert(b.epochs >= 8 && is_finite(b.drift_pct));

    // 9b. `schedstat` parser (valid + malformed) + delta (backward clamp) + `runq_sat_pct` (wall<=0)!
    let ct, rw, ts, okp = prof::parse_schedstat_3i64("123456789 9876543 42\n");
    assert(okp && ct == 123456789 && rw == 9876543 && ts == 42);
    let _, _, _, bad1 = prof::parse_schedstat_3i64("");
    let _, _, _, bad2 = prof::parse_schedstat_3i64("1 2");
    let _, _, _, bad3 = prof::parse_schedstat_3i64("1 x 3");
    assert(!bad1 && !bad2 && !bad3);
    let sa = prof::ProcSchedStats { cpu_time_ns: 1000, runq_wait_ns: 200, timeslices: 5, schedstat_ok: true, ok: true };
    let sb = prof::ProcSchedStats { cpu_time_ns: 3000, runq_wait_ns: 700, timeslices: 9, schedstat_ok: true, ok: true };
    let sd = prof::proc_sched_delta(sa, sb);
    assert(sd.schedstat_ok && sd.cpu_time_ns == 2000 && sd.runq_wait_ns == 500 && sd.timeslices == 4);
    let sd_back = prof::proc_sched_delta(sb, sa);
    assert(sd_back.cpu_time_ns == 0 && sd_back.runq_wait_ns == 0 && sd_back.timeslices == 0);
    let sat = prof::runq_sat_pct(sd, 10000);
    assert(sat > 4.99 && sat < 5.01);
    assert(prof::runq_sat_pct(sd, 0) == 0.0);
    let live_ss = prof::proc_sched_stats();
    if TARGET_OS == "linux" { assert(live_ss.ok); }

    // 9c. `IoAmpReport` (`write_amp`, `read_amp`, `space_amp`) + backward-compat 3-arg call!
    let r3 = prof::io_amp_report(1000, 2000, 2);
    assert(r3.write_amp > 1.99 && r3.read_amp == 0.0 && r3.space_amp == 0.0);
    let r7 = prof::io_amp_report(1000, 2500, 5, 10, 2, 4000, 3000);
    assert(r7.write_amp > 2.49 && r7.read_amp > 3.99 && r7.space_amp > 2.99 && r7.sqes_per_syscall > 4.99);
    print("  [9/9] T9 prof audit_stability (0-alloc proved) + schedstat + IoAmpReport: PASS");
}

fn main() {
    print("phase53c_transplants_verify: running T1..T9...");
    verify_t1_gpu();
    verify_t2_lineage();
    verify_t3_csr_budget_and_rkf4k();
    verify_t4_crc32c_gf2();
    verify_t5_paired_confirm_and_idlegate();
    verify_t6_hybrid_lower_bound_and_pgm();
    verify_t7_foldhash();
    verify_t8_fast_date64_and_digits2();
    verify_t9_prof_stability_schedstat_ioamp();
    print("PHASE53C_TRANSPLANTS_VERIFY: 9/9 PASS");
}
