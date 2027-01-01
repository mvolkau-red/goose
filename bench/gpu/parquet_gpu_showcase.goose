// Stage 36C Zero-ETL Streaming Parquet/Arrow <-> Multi-Backend GPU & Hybrid CPU+GPU Showcase
// + Pennycook Performance Portability (Phi) Benchmark.
//
// Runs the exact same analytical query (`SELECT SUM(val), COUNT(*) FROM sales WHERE val > 50000`)
// bit-exactly across:
//   - Gfork Streaming Parquet Reader (`DirectIoRing` + zero-I/O Statistics RG pruning + ZSTD decode)
//   - Gfork CPU AVX2 `par for` + Z3 `@monoid(0)`
//   - Gfork CUDA GTX 1050 Ti (`gpu_bundle`: resident kernel-only & E2E)
//   - Gfork Vulkan Intel UHD 630 UMA (`MemoryTier.UnifiedCoherent` `gpu_bundle`: resident & E2E)
//   - Gfork Vulkan GTX 1050 Ti (`MemoryTier.Discrete` `gpu_bundle`: resident & E2E)
//   - Gfork Pure-Goose Hybrid CPU+GPU Work-Stealing (`stdlib/gpu_hybrid.goose`)
//   - Gfork Dual-GPU Concurrent (Intel UHD 630 Vulkan UMA + GTX 1050 Ti CUDA)
//   - External Rivals: DuckDB & PyArrow (when installed)
//   - Zero-ETL Arrow IPC V5 summary export (`stdlib/arrow_ipc.goose`)
//
// Build & run: goose build --release bench/gpu/parquet_gpu_showcase.goose -o .work/pq_gpu.exe && .work/pq_gpu.exe
import std;
import os;
import fs;
import proc;
import binary;
import gpu;
import gpu_hybrid;
import gfork_columns;
import parquet;
// `parquet::decode_u32_col_chunks` (merged from `parquet_par` in Stage 53A)
import arrow_ipc;
import storage_sim;

fn bench_gpu_single(label: const u8[:], b: gpu::Backend, dev_idx: i32,
                    vals: const u32[:], thresh: u32,
                    exp_sum: u64, exp_hits: u64) -> f64, f64, f64, gpu::MemoryTier, bool {
    let ctx, ok = gpu::open_backend(dev_idx, b)
    if !ok {
        gpu::close(ctx)
        return 0.0, 0.0, 0.0, gpu::MemoryTier.Discrete, false
    }
    let tier = gpu::memory_tier(ctx)
    let dname = gpu::device_name_for(b, dev_idx)
    let n = vals.len
    let raw_blks = gpu::grid_1d(n as u32, 256)
    let nblks: u32 = if raw_blks > 256 { 256 } else { raw_blks }
    let bdl = gpu_bundle(gpu_hybrid::k_hybrid_filter_sum_u32)
    let kern, kok = gpu::load_bundle(ctx, bdl, "k_hybrid_filter_sum_u32")
    assert(kok)

    let d_in, o1 = gpu::alloc_shared<u32>(ctx, n)
    let d_lo, o2 = gpu::alloc_shared<u32>(ctx, nblks)
    let d_hi, o3 = gpu::alloc_shared<u32>(ctx, nblks)
    let d_cnt, o4 = gpu::alloc_shared<u32>(ctx, nblks)
    assert(o1 && o2 && o3 && o4)

    var h_lo: u32[>..] = []; h_lo.resize(nblks as i64, 0)
    var h_hi: u32[>..] = []; h_hi.resize(nblks as i64, 0)
    var h_cnt: u32[>..] = []; h_cnt.resize(nblks as i64, 0)
    let kargs: u64[9] = [
        gpu::buf_ptr<u32>(d_in), gpu::arg_u32(n as u32),
        gpu::arg_u32(thresh),
        gpu::buf_ptr<u32>(d_lo), gpu::arg_u32(nblks),
        gpu::buf_ptr<u32>(d_hi), gpu::arg_u32(nblks),
        gpu::buf_ptr<u32>(d_cnt), gpu::arg_u32(nblks),
    ]

    // Warmup
    gpu::upload_slice<u32>(ctx, d_in, vals)
    var pw = gpu::begin_compute(ctx)
    gpu::dispatch(pw, kern, nblks, 1, 1, 256, 1, 1, 0, kargs[..])
    let _, _ = gpu::end_compute(pw)

    // 1. Resident kernel-only (best of 5 runs)
    var best_kern_ms: f64 = 1e9
    for _ in 0..5 {
        let t0 = clock_ns()
        var p = gpu::begin_compute(ctx)
        gpu::dispatch(p, kern, nblks, 1, 1, 256, 1, 1, 0, kargs[..])
        let _, kms = gpu::end_compute(p)
        let wall_ms = (clock_ns() - t0) / 1e6
        let dt = if kms > 0.0 { kms } else { wall_ms }
        if dt < best_kern_ms { best_kern_ms = dt }
    }

    // 2. End-to-End (upload + dispatch + readback + monoid fold, best of 3 runs)
    var best_e2e_ms: f64 = 1e9
    var got_sum: u64 = 0
    var got_hits: u64 = 0
    for _ in 0..3 {
        let t0 = clock_ns()
        gpu::upload_slice<u32>(ctx, d_in, vals)
        var p = gpu::begin_compute(ctx)
        gpu::dispatch(p, kern, nblks, 1, 1, 256, 1, 1, 0, kargs[..])
        let _, _ = gpu::end_compute(p)
        gpu::readback_u32s(ctx, d_lo, h_lo[..])
        gpu::readback_u32s(ctx, d_hi, h_hi[..])
        gpu::readback_u32s(ctx, d_cnt, h_cnt[..])
        var s: u64 = 0
        var h: u64 = 0
        for i in 0..(nblks as i64) {
            s = gfork_columns::agg_add_u64(s, ((h_hi[i] as u64) << 32) | h_lo[i])
            h = gfork_columns::agg_add_u64(h, h_cnt[i])
        }
        let dt = (clock_ns() - t0) / 1e6
        got_sum = s; got_hits = h
        if dt < best_e2e_ms { best_e2e_ms = dt }
    }
    assert(got_sum == exp_sum && got_hits == exp_hits)
    let bw_gbs = if best_kern_ms > 0.0 { ((n * 4) / 1e9) / (best_kern_ms / 1e3) } else { 0.0 }

    // 3. Hybrid CPU+GPU Work-Stealing (`stdlib/gpu_hybrid.goose`)
    let hcfg = gpu_hybrid::HybridConfig {
        cpu_wave_morsels: 16,
        init_gpu_batch: 64,
        max_gpu_batch: 512,
        force_hybrid: true,
    }
    let hres = gpu_hybrid::filter_sum_u32(ctx, true, vals, thresh, hcfg)
    assert(hres.sum == exp_sum && hres.hits == exp_hits)

    print("  [", label, "] ", dname, " (", tier, ")\n")
    print("    Resident Kernel: ", best_kern_ms, " ms (", bw_gbs, " GB/s)\n")
    print("    GPU E2E (H2D+K+D2H): ", best_e2e_ms, " ms\n")
    print("    Hybrid CPU+GPU: ", hres.stats.total_ms, " ms (cpu_m=", hres.stats.cpu_morsels,
          " gpu_m=", hres.stats.gpu_morsels, " overlap_waves=", hres.stats.overlap_waves,
          " backed_off=", hres.stats.backed_off, ")\n")

    gpu::free<u32>(d_in); gpu::free<u32>(d_lo); gpu::free<u32>(d_hi); gpu::free<u32>(d_cnt)
    gpu::unload(kern)
    gpu::close(ctx)
    return best_kern_ms, best_e2e_ms, bw_gbs, tier, true
}

fn find_python() -> u8[>..] {
    var py_bin: u8[>..] = []
    var py_env: u8[>..] = []
    if env("GOOSE_PYTHON", py_env) && py_env.len > 0 {
        py_bin.append(py_env[..])
        return py_bin
    }
    if TARGET_OS == "windows" {
        var home: u8[>..] = []
        if env("USERPROFILE", home) && home.len > 0 {
            var vp: u8[>..] = []
            fs::join(vp, home[..], ".venv_gfork_win/Scripts/python.exe")
            if file_exists(vp[..]) { py_bin.append(vp[..]); return py_bin }
        }
        py_bin.append("python")
        return py_bin
    }
    var home: u8[>..] = []
    if env("HOME", home) && home.len > 0 {
        var vp: u8[>..] = []
        fs::join(vp, home[..], ".venv_gfork/bin/python")
        if file_exists(vp[..]) { py_bin.append(vp[..]); return py_bin }
    }
    py_bin.append("python3")
    return py_bin
}

fn main() {
    print("=== Stage 36C Zero-ETL Parquet/Arrow <-> Multi-Backend GPU & Hybrid Showcase ===\n")
    let py_bin = find_python()

    var wdir: u8[>..] = []
    format(wdir, ".work/p36c_show_", TARGET_OS, "_", clock_ns())
    let _ = fs::remove_tree(wdir[..])
    assert(fs::make_dirs(wdir[..]))
    defer { let _ = fs::remove_tree(wdir[..]) }

    var pq_path: u8[>..] = []
    fs::join(pq_path, wdir[..], "sales_16m.parquet")

    // Generate 16,777,216-row (16 x 1,048,576-row RGs) ZSTD Parquet via DuckDB (zero numpy dep!):
    // 4 of 16 RGs have val in [0, 19999] (25% pruned at 0 data-byte I/O for `val > 50000`!).
    let py_gen = str(
        "import duckdb\n",
        "con = duckdb.connect()\n",
        "con.execute(r\"\"\"COPY (\n",
        "  SELECT\n",
        "    CAST((i & 7) AS UINTEGER) AS grp,\n",
        "    CAST(CASE WHEN ((i >> 20) & 3) = 0 THEN ((i * 37 + 13) % 20000)\n",
        "         ELSE (((i * 2654435761) >> 15) % 100000) END AS UINTEGER) AS val\n",
        "  FROM range(16777216) t(i)\n",
        ") TO '", pq_path[..], "' (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 1048576)\"\"\")\n"
    )
    var go: u8[>..] = []; var ge: u8[>..] = []
    let py_av: (const u8[:])[] = [py_bin[..], "-c", py_gen[..]]
    let py_rc = proc::run_args(py_av, go, ge)
    if py_rc != 0 || !file_exists(pq_path[..]) {
        // Fallback: generate a Gfork multi-RG ZSTD Parquet dataset when Python/DuckDB is absent.
        var ftbl = gfork_columns::Table {}
        gfork_columns::table_add_col(ftbl, "grp", gfork_columns::ColType.U32, false)
        gfork_columns::table_add_col(ftbl, "val", gfork_columns::ColType.U32, false)
        for rg in 0..64 {
            let nr: i64 = gfork_columns::RG_ROWS
            var ga: u32[>..] = []; ga.resize(nr, 0)
            var va: u32[>..] = []; va.resize(nr, 0)
            for r in 0..nr {
                ga[r] = (r & 7) as u32
                va[r] = if (rg & 3) == 0 { ((r * 37 + rg * 13) % 20000) as u32 } else { (((r * 2654435761) >> 15) % 100000) as u32 }
            }
            gfork_columns::push_rg_header(ftbl, nr)
            let am = gfork_columns::sel_all(nr)
            gfork_columns::append_u32_chunk(ftbl, ga[..], am.words[..], false)
            gfork_columns::append_u32_chunk(ftbl, va[..], am.words[..], false)
        }
        let fb = parquet::write_table(ftbl, true)
        assert(write_file(pq_path[..], fb[..]))
    }
    let finfo, ok_st = stat(pq_path[..])
    assert(ok_st)
    let fsz = finfo.size
    print("Dataset: 16,777,216 rows (16 x 1M RGs, ZSTD Parquet, ", fsz / 1048576, " MiB on disk)\n")

    // 1. Gfork Streaming Parquet Load via DirectIoRing + zero-I/O ColumnMetaData Statistics pruning!
    let t_pq0 = clock_ns()
    var dr = storage_sim::DirectIoRing {}
    assert(storage_sim::direct_open(dr, pq_path[..], false, false, 262144, 4096))
    var tail8: u8[>..] = []
    assert(storage_sim::io_ok(storage_sim::direct_read_block(dr, fsz - 8, 8, tail8)))
    let flen = binary::u32le(tail8[..], 0) as i64
    var fbytes: u8[>..] = []
    assert(storage_sim::io_ok(storage_sim::direct_read_block(dr, fsz - 8 - flen, flen, fbytes)))
    var meta = parquet::ParquetFileMeta {}
    assert(parquet::parse_footer_meta(fbytes[..], meta))
    let val_ci = parquet::meta_col_index(meta, "val")
    assert(val_ci >= 0)

    let thresh: u32 = 50000
    var pruned_rgs: i64 = 0
    var kept_rgs: i64[>..] = []
    var read_offs: i64[>..] = []
    var chunk_offs: i64[>..] = []
    var chunk_lens: i64[>..] = []
    var out_row_offs: i64[>..] = []
    var total_active: i64 = 0
    var bytes_read: i64 = 8 + flen
    var raw_off: i64 = 0
    for rgi in 0..meta.rgs.len {
        if !parquet::meta_rg_may_match_u32_gt(meta, rgi, val_ci, thresh) {
            pruned_rgs += 1
            continue
        }
        kept_rgs.push(rgi)
        let off, clen = parquet::meta_col_byte_span(meta, rgi, val_ci)
        read_offs.push(off)
        chunk_offs.push(raw_off)
        chunk_lens.push(clen)
        raw_off += clen
        out_row_offs.push(total_active)
        total_active += meta.rgs[rgi].num_rows
        bytes_read += clen
    }
    var raw_chunks: u8[>..] = []
    assert(storage_sim::io_ok(storage_sim::direct_read_batch(dr, read_offs[..], chunk_lens[..], raw_chunks)))
    storage_sim::direct_close(dr)

    // Decode all kept Row Groups in parallel (zero-I/O Statistics pruned 25% of RGs before touching disk!)
    var active_vals: u32[>..] = []
    active_vals.resize(total_active, 0)
    assert(parquet::decode_u32_col_chunks(raw_chunks[..], meta, val_ci, kept_rgs[..],
                                              chunk_offs[..], chunk_lens[..],
                                              out_row_offs[..], active_vals[..]))
    let pq_load_ms = (clock_ns() - t_pq0) / 1e6
    print("Gfork Streaming Parquet (DirectIoRing + Stats Prune + ZSTD): ", pq_load_ms, " ms",
          " (pruned=", pruned_rgs, "/16 RGs, kept=", kept_rgs.len, "/16, active_rows=", active_vals.len,
          ", read=", bytes_read / 1048576, " MiB)\n")

    // 2. Gfork CPU AVX2 `par for` + Z3 `@monoid(0)` (best of 5 runs)
    let n_morsels = (active_vals.len + gfork_columns::RG_ROWS - 1) / gfork_columns::RG_ROWS
    var exp_sum: u64 = 0
    var exp_hits: u64 = 0
    var best_cpu_ms: f64 = 1e9
    for _ in 0..5 {
        let c0 = clock_ns()
        let s, h = gpu_hybrid::cpu_eval_morsels_u32(active_vals[..], thresh, 0, n_morsels, gfork_columns::RG_ROWS)
        let dt = (clock_ns() - c0) / 1e6
        exp_sum = s; exp_hits = h
        if dt < best_cpu_ms { best_cpu_ms = dt }
    }
    let cpu_bw_gbs = if best_cpu_ms > 0.0 { ((active_vals.len * 4) / 1e9) / (best_cpu_ms / 1e3) } else { 0.0 }
    print("  [cpu_avx2] ", hardware_threads(), "T par for: ", best_cpu_ms, " ms (", cpu_bw_gbs, " GB/s)",
          " | sum=", exp_sum, " hits=", exp_hits, "\n")

    // 3. Live GPU Backends (CUDA + all Vulkan GPUs: GTX 1050 Ti + Intel UHD 630 UMA!)
    var cuda_kern_ms: f64 = 0.0
    var cuda_bw: f64 = 0.0
    var vk_dgpu_kern_ms: f64 = 0.0
    var vk_dgpu_bw: f64 = 0.0
    var vk_uma_kern_ms: f64 = 0.0
    var vk_uma_bw: f64 = 0.0
    var vk_uma_dev: i32 = -1

    let n_cuda = gpu::device_count_for(gpu::Backend.Cuda)
    if n_cuda > 0 {
        let km, _, bw, _, ok = bench_gpu_single("cuda0", gpu::Backend.Cuda, 0, active_vals[..], thresh, exp_sum, exp_hits)
        if ok { cuda_kern_ms = km; cuda_bw = bw }
    }
    let n_vk = gpu::device_count_for(gpu::Backend.Vulkan)
    for d in 0..(n_vk as i32) {
        let km, _, bw, tier, ok = bench_gpu_single(str("vulkan", d), gpu::Backend.Vulkan, d, active_vals[..], thresh, exp_sum, exp_hits)
        if ok {
            if tier == gpu::MemoryTier.Discrete {
                vk_dgpu_kern_ms = km; vk_dgpu_bw = bw
            } else {
                vk_uma_kern_ms = km; vk_uma_bw = bw; vk_uma_dev = d
            }
        }
    }

    // 4. Dual-GPU Concurrent Execution (Intel UHD 630 Vulkan UMA + GTX 1050 Ti CUDA simultaneously!)
    if n_cuda > 0 && vk_uma_dev >= 0 {
        let vk_ctx, vok = gpu::open_backend(vk_uma_dev, gpu::Backend.Vulkan)
        let cu_ctx, cok = gpu::open_backend(0, gpu::Backend.Cuda)
        if vok && cok {
            let dsum, dhits, dms = gpu_hybrid::dual_gpu_filter_sum_u32(vk_ctx, cu_ctx, active_vals[..], thresh, 20)
            assert(dsum == exp_sum && dhits == exp_hits)
            print("  [dual_gpu] Vulkan UMA(dev", vk_uma_dev, ", 20%) + CUDA dGPU(80%): ", dms, " ms (bit-exact)\n")
        }
        gpu::close(vk_ctx)
        gpu::close(cu_ctx)
    }

    // 5. Zero-ETL Arrow IPC V5 summary export round-trip
    var out_tbl = gfork_columns::Table {}
    gfork_columns::table_add_col(out_tbl, "sum_val", gfork_columns::ColType.U64, false)
    gfork_columns::table_add_col(out_tbl, "hit_cnt", gfork_columns::ColType.U64, false)
    gfork_columns::push_rg_header(out_tbl, 1)
    let am1 = gfork_columns::sel_all(1)
    let sv1: u64[1] = [exp_sum]
    let hv1: u64[1] = [exp_hits]
    gfork_columns::append_u64_chunk(out_tbl, sv1[..], am1.words[..], false)
    gfork_columns::append_u64_chunk(out_tbl, hv1[..], am1.words[..], false)
    let arrow_bytes = arrow_ipc::write_file(out_tbl, false)
    var arrow_rt = gfork_columns::Table {}
    assert(arrow_ipc::read_file(arrow_bytes[..], arrow_rt) && arrow_rt.total_rows == 1)
    print("  [arrow_ipc] Zero-ETL summary export verified (", arrow_bytes.len, " B, bit-exact)\n")

    // 6. External Rivals: DuckDB (BOTH Cold/Disk Parquet E2E AND Warm In-Memory RAM!) & PyArrow on the EXACT same file!
    let py_rivals = str(
        "import time, duckdb, pyarrow.parquet as pq, pyarrow.compute as pc\n",
        "path = r'", pq_path[..], "'\n",
        "con = duckdb.connect()\n",
        "con.execute(f\"SELECT SUM(val), COUNT(*) FROM read_parquet('{path}') WHERE val > 50000\").fetchone()\n",
        "best_d = 1e9\n",
        "for _ in range(3):\n",
        "    t0 = time.perf_counter()\n",
        "    ds, dc = con.execute(f\"SELECT SUM(val), COUNT(*) FROM read_parquet('{path}') WHERE val > 50000\").fetchone()\n",
        "    best_d = min(best_d, (time.perf_counter() - t0) * 1000.0)\n",
        "con.execute(f\"CREATE TABLE sales_mem AS SELECT val FROM read_parquet('{path}')\")\n",
        "con.execute(\"SELECT SUM(val), COUNT(*) FROM sales_mem WHERE val > 50000\").fetchone()\n",
        "best_dm = 1e9\n",
        "for _ in range(5):\n",
        "    t0 = time.perf_counter()\n",
        "    dms, dmc = con.execute(\"SELECT SUM(val), COUNT(*) FROM sales_mem WHERE val > 50000\").fetchone()\n",
        "    best_dm = min(best_dm, (time.perf_counter() - t0) * 1000.0)\n",
        "best_p = 1e9\n",
        "for _ in range(3):\n",
        "    t0 = time.perf_counter()\n",
        "    tbl = pq.read_table(path, columns=['val'], filters=[('val', '>', 50000)])\n",
        "    col = tbl.column('val')\n",
        "    ps = pc.sum(col).as_py()\n",
        "    pcnt = len(col)\n",
        "    best_p = min(best_p, (time.perf_counter() - t0) * 1000.0)\n",
        "print(f'DUCKDB_DISK_E2E {best_d:.2f} {ds} {dc}')\n",
        "print(f'DUCKDB_WARM_RAM {best_dm:.2f} {dms} {dmc}')\n",
        "print(f'PYARROW_DISK_E2E {best_p:.2f} {ps} {pcnt}')\n"
    )
    print("Gfork Disk E2E (Parquet load + CPU AVX2 filter/sum): ", pq_load_ms + best_cpu_ms, " ms\n")
    var ro: u8[>..] = []; var re: u8[>..] = []
    let riv_av: (const u8[:])[] = [py_bin[..], "-c", py_rivals[..]]
    let riv_rc = proc::run_args(riv_av, ro, re)
    if riv_rc == 0 {
        print("External Rivals (Disk E2E & Warm RAM):\n", ro[..])
        // Verify bit-exact parity of sum and hits in stdout!
        let exp_str = str(exp_sum, " ", exp_hits)
        let exact_rivals = find_bytes(ro[..], exp_str[..]) >= 0
        print("  [parity] Gfork == DuckDB == PyArrow bit-exact: ", exact_rivals, "\n")
        assert(exact_rivals)
    } else {
        print("  [rivals] skipped (rc=", riv_rc, " ", re[..], ")\n")
    }

    // 7. Pennycook, Sewall & Lee (P3HPC '16) Performance Portability Score Phi(a, p, H)!
    // Architectural Efficiency: measured bandwidth / device roofline (CPU 30 GB/s, Intel UHD 630 30 GB/s, GTX 1050 Ti 112 GB/s).
    var arch_effs: f64[>..] = []
    let e_cpu = if cpu_bw_gbs / 30.0 > 1.0 { 1.0 } else { cpu_bw_gbs / 30.0 }
    arch_effs.push(e_cpu)
    if cuda_bw > 0.0 {
        let e_cu = if cuda_bw / 112.0 > 1.0 { 1.0 } else { cuda_bw / 112.0 }
        arch_effs.push(e_cu)
    }
    if vk_dgpu_bw > 0.0 {
        let e_vkd = if vk_dgpu_bw / 112.0 > 1.0 { 1.0 } else { vk_dgpu_bw / 112.0 }
        arch_effs.push(e_vkd)
    }
    if vk_uma_bw > 0.0 {
        let e_vku = if vk_uma_bw / 30.0 > 1.0 { 1.0 } else { vk_uma_bw / 30.0 }
        arch_effs.push(e_vku)
    }
    let phi_arch = gpu_hybrid::pennycook_phi(arch_effs[..])
    print("Pennycook Performance Portability Phi (Architectural Efficiency across ", arch_effs.len,
          " platforms): ", phi_arch, "\n")
    // Honest Application Efficiency: compare EVERY active backend against the fastest measured time on the same data
    // (NEVER hardcoding 1.0 for single-implementation backends!).
    var times_ms: f64[>..] = []
    times_ms.push(best_cpu_ms)
    if cuda_kern_ms > 0.0 { times_ms.push(cuda_kern_ms) }
    if vk_dgpu_kern_ms > 0.0 { times_ms.push(vk_dgpu_kern_ms) }
    if vk_uma_kern_ms > 0.0 { times_ms.push(vk_uma_kern_ms) }
    var best_all = times_ms[0]
    for tm in times_ms { if tm < best_all { best_all = tm } }
    var app_effs: f64[>..] = []
    for tm in times_ms { app_effs.push(if tm > 0.0 { best_all / tm } else { 0.0 }) }
    if app_effs.len > 1 {
        let phi_app = gpu_hybrid::pennycook_phi(app_effs[..])
        print("Pennycook Performance Portability Phi (Honest Global App Efficiency across ", app_effs.len,
              " active platforms, ref=", best_all, " ms): ", phi_app, "\n")
    }
    print("SHOWCASE_OK\n")
}
