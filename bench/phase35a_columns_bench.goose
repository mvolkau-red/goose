// Phase 35 / Stage 35A Benchmark Suite:
//   1. Track 1 Tier B SIMD vs Scalar: zero-pext `compact_u32` (50% selectivity),
//      2,048-row L1D `sort_simd::sort_u32` vs scalar `radix_sort_u32`,
//      Auto 4x CPU ILP `@monoid` vs non-annotated scalar loop.
//   2. Track 2 `GforkColumns` 10M-row Filter + GroupBy (128B `soa` morsels & flat-slab `Table`
//      with `par for` + zone-map skip), Parquet v2 Zstd & Arrow IPC File write/read throughput.
//   3. Stage 35A §6 SIMD/SWAR non-regression spot check (`crc32c`, `search::scan_fast` CSV, `zstd`).
import std;
import os;
import prof;
import sort_simd;
import gfork_columns;
import parquet;
import arrow_ipc;
import search;
import regex;

@monoid(0)
pure fn b_add_u64(a: u64, b: u64) -> u64 { return a + b; }

#noinline
fn sum_u64_monoid_4x(xs: const u64[:]) -> u64 {
    var acc: u64 = 0;
    for x in xs { acc = b_add_u64(acc, x); }
    return acc;
}

#noinline
fn sum_u64_scalar_plain(xs: const u64[:]) -> u64 {
    // Identical `acc + x` addition without `@monoid` annotation (apples-to-apples!).
    var acc: u64 = 0;
    for x in xs { acc += x; }
    return acc;
}

#noinline
fn compact_u32_scalar(src: const u32[:], mask: const u64[:], dst: u32[:]) -> i64 {
    var out: i64 = 0;
    for i in 0..src.len {
        if ((mask[i >> 6] >> ((i & 63) as! u64)) & 1) != 0 {
            dst[out] = src[i];
            out += 1;
        }
    }
    return out;
}

fn main() {
    print("=== Stage 35A Mechanical Sympathy Tier B & GforkColumns Benchmark ===\n");

    // 1. Zero-pext AVX2 `compact_u32` vs scalar (65,536 u32 = 256 KiB, 50% selectivity)
    let CN: i64 = 65536;
    var csrc:  u32[>..] = [];
    var cdst:  u32[>..] = [];
    var cmask: u64[>..] = [];
    csrc.resize(CN, 0);
    cdst.resize(CN, 0);
    cmask.resize(CN >> 6, 0xAAAAAAAAAAAAAAAA);
    var crng: u64 = 0x123456789ABCDEF0;
    for i in 0..CN { csrc[i] = (i * 2654435761) as! u32; }
    for w in 0..(CN >> 6) {
        crng = crng * 6364136223846793005 + 1442695040888963407;
        cmask[w] = crng; // unpredictable 50% random selectivity!
    }
    var c_sink: i64 = 0;
    let r_cmp_sc = prof::repeat_test(CN * 4, 32, 400, 1000) {
        c_sink ^= compact_u32_scalar(csrc[..], cmask[..], cdst[..]);
    };
    let r_cmp_simd = prof::repeat_test(CN * 4, 32, 400, 1000) {
        c_sink ^= sort_simd::compact_u32(csrc[..], cmask[..], cdst[..]);
    };
    print("compact_u32_rand50 scalar: ", r_cmp_sc.gb_per_sec, " GB/s (", (r_cmp_sc.min_ns as f64) / 1000.0, " us)  |  SIMD: ",
          r_cmp_simd.gb_per_sec, " GB/s (", (r_cmp_simd.min_ns as f64) / 1000.0, " us)  |  speedup: ",
          r_cmp_simd.gb_per_sec / r_cmp_sc.gb_per_sec, "x");

    // 2. 2,048-row GforkColumns block sort: `sort_simd::sort_u32` vs `radix_sort_u32` vs `std::sort`
    var blk_orig: u32[2048] = [0; 2048];
    var blk_work: u32[2048] = [0; 2048];
    var rng:      u64       = 0x9E3779B97F4A7C15;
    for i in 0..2048 {
        rng = rng * 6364136223846793005 + 1442695040888963407;
        blk_orig[i] = (rng >> 32) as! u32;
    }
    var s_sink: u32 = 0;
    let r_sort_std = prof::repeat_test(2048 * 4, 32, 400, 1000) {
        copy_from(blk_work[..], blk_orig[..]);
        sort(blk_work[..]);
        s_sink ^= blk_work[0];
    };
    let r_sort_rad = prof::repeat_test(2048 * 4, 32, 400, 1000) {
        copy_from(blk_work[..], blk_orig[..]);
        radix_sort_u32(blk_work[..]);
        s_sink ^= blk_work[0];
    };
    let r_sort_simd = prof::repeat_test(2048 * 4, 32, 400, 1000) {
        copy_from(blk_work[..], blk_orig[..]);
        sort_simd::sort_u32(blk_work[..]);
        s_sink ^= blk_work[0];
    };
    print("block_sort_2048    std::sort: ", (r_sort_std.min_ns as f64) / 1000.0, " us  |  radix: ",
          (r_sort_rad.min_ns as f64) / 1000.0, " us  |  sort_simd: ",
          (r_sort_simd.min_ns as f64) / 1000.0, " us  (radix vs std::sort ", (r_sort_std.min_ns as f64) / r_sort_rad.min_ns, "x)");

    // 2b. N=32 register-resident SIMD comparator network vs std::sort
    var net_orig: u32[32] = [0; 32];
    var net_work: u32[32] = [0; 32];
    for i in 0..32 { net_orig[i] = blk_orig[i]; }
    let r_n32_std = prof::repeat_test(32 * 4, 128, 300, 5000) {
        copy_from(net_work[..], net_orig[..]);
        sort(net_work[..]);
        s_sink ^= net_work[0];
    };
    let r_n32_simd = prof::repeat_test(32 * 4, 128, 300, 5000) {
        copy_from(net_work[..], net_orig[..]);
        sort_simd::sort_net_u32(net_work[..]);
        s_sink ^= net_work[0];
    };
    print("sort_net_u32_N32   std::sort: ", r_n32_std.min_ns, " ns  |  sort_net_u32: ",
          r_n32_simd.min_ns, " ns  |  speedup: ", (r_n32_std.min_ns as f64) / r_n32_simd.min_ns, "x");

    // 3. Auto 4x CPU ILP `@monoid` vs identical plain `acc += x` over 1M u64 (8 MiB)
    let MN: i64 = 1048576;
    var mxs: u64[>..] = [];
    mxs.resize(MN, 0);
    for i in 0..MN { mxs[i] = (i as! u64) * 13 + 7; }
    let exp_sum = sum_u64_scalar_plain(mxs[..]);
    assert(exp_sum == sum_u64_monoid_4x(mxs[..]));
    var m_sink: u64 = 0;
    let r_m_sc = prof::repeat_test(MN * 8, 16, 400, 200) { m_sink ^= sum_u64_scalar_plain(mxs[..]); };
    let r_m_4x = prof::repeat_test(MN * 8, 16, 400, 200) { m_sink ^= sum_u64_monoid_4x(mxs[..]); };
    print("monoid_4x_ilp_1M   plain_add: ", r_m_sc.gb_per_sec, " GB/s  |  @monoid 4x: ",
          r_m_4x.gb_per_sec, " GB/s  |  speedup: ", r_m_4x.gb_per_sec / r_m_sc.gb_per_sec, "x");

    // 4. GforkColumns 10,000,000-row (4,883 morsels) Filter + 8-Group GroupBy
    //    (metric: f32 in [0..100), thresh=50.0 => 50% selectivity, val: f64, grp: u32 in 0..8)
    var TOTAL_ROWS: i64 = 10000000;
    let av = args();
    if av.len >= 2 {
        let v, ok = parse_int(av[1]);
        if ok && v >= 4096 { TOTAL_ROWS = v; }
    }
    let RG: i64 = gfork_columns::RG_ROWS;
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "grp", gfork_columns::ColType.U32, false);
    gfork_columns::table_add_col(tbl, "metric", gfork_columns::ColType.F32, false);
    gfork_columns::table_add_col(tbl, "val", gfork_columns::ColType.F64, false);
    var soa_t = gfork_columns::SoaMorselTable {};

    var b_grp: u32[2048] = [0; 2048];
    var b_met: f32[2048] = [0.0; 2048];
    var b_val: f64[2048] = [0.0; 2048];
    var built: i64       = 0;
    while built < TOTAL_ROWS {
        let n = if TOTAL_ROWS - built < RG { TOTAL_ROWS - built } else { RG };
        for i in 0..n {
            let rid = built + i;
            b_grp[i] = (rid & 7) as! u32;
            b_met[i] = (rid % 100);
            b_val[i] = (rid % 1000) * 0.25;
        }
        gfork_columns::push_rg_header(tbl, n);
        gfork_columns::append_u32_chunk(tbl, b_grp[..n]);
        gfork_columns::append_f32_chunk(tbl, b_met[..n]);
        gfork_columns::append_f64_chunk(tbl, b_val[..n]);
        gfork_columns::append_soa_morsel(soa_t, b_grp[..n], b_met[..n], b_val[..n]);
        built += n;
    }

    var g_sums: f64[>..] = [];
    var g_cnts: i64[>..] = [];
    // Periodic arm (`rid % 100 >= 50` hits contiguous 50-row runs -> ~51% of `vals`/`grps` cache lines skipped!).
    // Physical bytes touched on periodic 50% selectivity: 4B metric + ~0.5 * 12B (grp+val) = 10 B/row vs 16 B/row logical!
    let r_col_gb = prof::repeat_test(TOTAL_ROWS * 16, 12, 800, 60) {
        gfork_columns::par_filter_groupby_u32_f64(tbl, 1, 50.0, 0, 8, 2, g_sums, g_cnts);
    };
    let r_soa_gb = prof::repeat_test(TOTAL_ROWS * 16, 12, 800, 60) {
        gfork_columns::par_soa_filter_groupby(soa_t, 50.0, 8, g_sums, g_cnts);
    };
    var tot_cnt: i64 = 0;
    for gi in 0..g_cnts.len { tot_cnt += g_cnts[gi]; }

    // 4a-Shuffled (`54A-ANTI-OVERFIT-BENCH-GATE` V1+V3): Fisher-Yates shuffled rows inside each 2,048-row morsel
    // so every cache line is touched honestly (phys == logical == 16 B/row = 160 MB DRAM) + exact per-group parity!
    var soa_shuf = gfork_columns::SoaMorselTable {};
    var shuf_prep_ns: f64 = 0.0;
    var shuf_rng:     u64 = 0x54A35A1122334455;
    built = 0;
    while built < TOTAL_ROWS {
        let n = if TOTAL_ROWS - built < RG { TOTAL_ROWS - built } else { RG };
        for i in 0..n {
            let rid = built + i;
            b_grp[i] = (rid & 7) as! u32;
            b_met[i] = (rid % 100);
            b_val[i] = (rid % 1000) * 0.25;
        }
        var si = n - 1;
        while si > 0 {
            shuf_rng = shuf_rng * 6364136223846793005 + 1442695040888963407;
            let j = ((shuf_rng >> 33) as i64) % (si + 1);
            let tg = b_grp[si]; b_grp[si] = b_grp[j]; b_grp[j] = tg;
            let tm = b_met[si]; b_met[si] = b_met[j]; b_met[j] = tm;
            let tv = b_val[si]; b_val[si] = b_val[j]; b_val[j] = tv;
            si -= 1;
        }
        let tp0 = clock_ns();
        gfork_columns::append_soa_morsel(soa_shuf, b_grp[..n], b_met[..n], b_val[..n]);
        shuf_prep_ns += clock_ns() - tp0;
        built += n;
    }
    var s_sums: f64[>..] = [];
    var s_cnts: i64[>..] = [];
    let r_soa_shuf = prof::repeat_test(TOTAL_ROWS * 16, 12, 800, 60) {
        gfork_columns::par_soa_filter_groupby(soa_shuf, 50.0, 8, s_sums, s_cnts);
    };
    var grp_parity = s_cnts.len == g_cnts.len && s_sums.len == g_sums.len && g_cnts.len == 8;
    if grp_parity {
        for gi in 0..g_cnts.len {
            if s_cnts[gi] != g_cnts[gi] || abs(s_sums[gi] - g_sums[gi]) >= 1e-3 { grp_parity = false; }
        }
    }
    assert(grp_parity);

    let mc = prof::metal_caps();
    let ws_bytes = TOTAL_ROWS * 16;
    let per_phys_bytes = TOTAL_ROWS * 10; // ~4B metric + 50% of 12B (grp+val) cache-line skip on periodic runs
    let rf_per = prof::audit_roofline(mc, ws_bytes, per_phys_bytes, ws_bytes, r_soa_gb.min_ns);
    let rf_shuf = prof::audit_roofline(mc, ws_bytes, ws_bytes, ws_bytes, r_soa_shuf.min_ns);
    let cliff_ratio = (r_soa_shuf.min_ns as f64) / max(1, r_soa_gb.min_ns);
    print("GforkColumns_10M_FilterGroupBy(Table,Periodic)  : ", r_col_gb.min_ns / 1000000.0, " ms  (",
          r_col_gb.gb_per_sec, " GB/s logical, ", TOTAL_ROWS / (r_col_gb.min_ns / 1e9) / 1e6, " M rows/s, hits=", tot_cnt, ")");
    print("GforkColumns_10M_FilterGroupBy(128BSoA,Periodic): ", r_soa_gb.min_ns / 1000000.0, " ms  (",
          rf_per.phys_gbps, " GB/s phys / ", rf_per.logical_gbps, " GB/s logical [", prof::cache_tier_name(rf_per.tier), "])");
    print("GforkColumns_10M_FilterGroupBy(128BSoA,Shuffled): ", r_soa_shuf.min_ns / 1000000.0, " ms  (",
          rf_shuf.phys_gbps, " GB/s phys [", prof::cache_tier_name(rf_shuf.tier), "], shuf/per=", cliff_ratio, "x, parity=EXACT)");
    var bcard_out: u8[>..] = [];
    let _ = prof::emit_bench_card_jsonl(bcard_out, prof::BenchCard {
        bench_name:         "phase35a_columns_10m_filter_groupby_shuffled",
        mechanism_tag:      "128B_soa_morsel_par_filter_groupby_dense_tile",
        scope_tag:          "[DRAM 160MiB, Compiled Kernel, no in-process external rival; num_groups<=256 dense tile; sparse >256 tracked in 54B-COLUMNAR-SIMD-CODECS]",
        when_rival_wins:    "DuckDB/Umbra win on arbitrary SQL planning, high-cardinality sparse num_groups>256 (until 54B), and cold compressed Parquet disk scans.",
        mem_tier:           rf_shuf.tier,
        phys_gbps:          rf_shuf.phys_gbps,
        logical_gbps:       rf_shuf.logical_gbps,
        roofline_pct:       rf_shuf.roofline_pct,
        prep_ns:            shuf_prep_ns,
        exec_ns:            r_soa_shuf.min_ns,
        perturbation_cliff: cliff_ratio,
        rival_speedup:      1.0,
        physics_ok:         rf_shuf.passed,
        perturbation_ok:    cliff_ratio <= 3.0,
        parity_ok:          grp_parity,
    });
    print(bcard_out[..]);

    // 4b. `RawVarlen` Contiguous RG-Slab 2B Rare-Pair AVX2 Prefilter (`filter_str_contains` & `filter_str_regex`)
    var stbl = gfork_columns::Table {};
    gfork_columns::table_add_col(stbl, "msg", gfork_columns::ColType.Str, false);
    var raw_rows:  (const u8[:])[>..] = [];
    var row_arena: u8[>..]            = [];
    var r_offs:    i64[>..]           = [];
    var r_lens:    i64[>..]           = [];
    for i in 0..RG {
        let o0 = row_arena.len;
        if (i % 100) == 17 {
            format(row_arena, "2026-12-31T12:00:00Z ERROR shard=", i, " QUORUM_FENCE_BREACH code=E", i % 97);
        } else {
            format(row_arena, "2026-12-31T12:00:00Z INFO  shard=", i, " heartbeat_ok seq=", i * 13);
        }
        r_offs.push(o0);
        r_lens.push(row_arena.len - o0);
    }
    for i in 0..RG { raw_rows.push(row_arena[r_offs[i]..r_offs[i] + r_lens[i]]); }
    gfork_columns::push_rg_header(stbl, RG);
    gfork_columns::append_str_chunk(stbl, raw_rows[..]);
    let s_cm = stbl.chunks[0];
    assert(s_cm.codec == gfork_columns::Codec.RawVarlen);
    let re_fence = regex::compile("QUORUM_FENCE_BREACH code=E[0-9]+");
    let m_c = gfork_columns::filter_str_contains(stbl, s_cm, "QUORUM_FENCE_BREACH");
    let m_r = gfork_columns::filter_str_regex(stbl, s_cm, re_fence);
    assert(gfork_columns::sel_count(m_c) == 21 && gfork_columns::sel_count(m_r) == 21);
    let r_str_c = prof::repeat_test(row_arena.len, 32, 300, 1000) {
        let mc = gfork_columns::filter_str_contains(stbl, s_cm, "QUORUM_FENCE_BREACH");
        c_sink ^= gfork_columns::sel_count(mc);
    };
    let r_str_r = prof::repeat_test(row_arena.len, 32, 300, 1000) {
        let mr = gfork_columns::filter_str_regex(stbl, s_cm, re_fence);
        c_sink ^= gfork_columns::sel_count(mr);
    };
    print("RawVarlen_SlabPrefilter_2048 contains: ", r_str_c.gb_per_sec, " GB/s (", (r_str_c.min_ns as f64) / 1000.0,
          " us)  |  regex(PrefixLit): ", r_str_r.gb_per_sec, " GB/s (", (r_str_r.min_ns as f64) / 1000.0, " us)");

    // 5. Parquet v2 (ZSTD) & Arrow IPC File throughput over 200k rows (3.2 MB raw)
    var io_t = gfork_columns::Table {};
    gfork_columns::table_add_col(io_t, "grp", gfork_columns::ColType.U32, false);
    gfork_columns::table_add_col(io_t, "metric", gfork_columns::ColType.F32, false);
    gfork_columns::table_add_col(io_t, "val", gfork_columns::ColType.F64, false);
    var io_rows: i64 = 0;
    while io_rows < 204800 {
        for i in 0..RG {
            let rid = io_rows + i;
            b_grp[i] = (rid & 7) as! u32;
            b_met[i] = (rid % 100);
            b_val[i] = (rid % 1000) * 0.25;
        }
        gfork_columns::push_rg_header(io_t, RG);
        gfork_columns::append_u32_chunk(io_t, b_grp[..]);
        gfork_columns::append_f32_chunk(io_t, b_met[..]);
        gfork_columns::append_f64_chunk(io_t, b_val[..]);
        io_rows += RG;
    }
    let pq_bytes = parquet::write_table(io_t, true);
    let ar_bytes = arrow_ipc::write_file(io_t, false);
    var tmp_t = gfork_columns::Table {};
    let r_pq_r = prof::repeat_test(io_rows * 16, 8, 500, 40) { assert(parquet::read_table(pq_bytes[..], tmp_t)); };
    let r_ar_r = prof::repeat_test(io_rows * 16, 8, 500, 40) { assert(arrow_ipc::read_file(ar_bytes[..], tmp_t)); };
    print("ParquetV2_Zstd_Read_200k : ", r_pq_r.min_ns / 1000000.0, " ms (", r_pq_r.gb_per_sec, " GB/s raw, size=", pq_bytes.len / 1024, " KiB)");
    print("ArrowIPC_File_Read_200k  : ", r_ar_r.min_ns / 1000000.0, " ms (", r_ar_r.gb_per_sec, " GB/s raw, size=", ar_bytes.len / 1024, " KiB)");

    // 6. §6 SIMD/SWAR Non-Regression Check (`crc32c_64k`, `search::scan_fast` CSV 64k)
    var buf64k: u8[65536] = [0; 65536];
    for i in 0..65536 { buf64k[i] = if (i & 31) == 31 { ',' } else { 'a' }; }
    let csv_lut = search::build_nibble_lut([',', '"', '\n', '\r']);
    var x_sink: u64 = 0;
    let r_crc = prof::repeat_test(65536, 64, 400, 2000) { x_sink ^= crc32c(buf64k[..]); };
    let r_csv = prof::repeat_test(65536, 64, 400, 2000) {
        var pos: i64 = 0;
        while pos < 65536 {
            let d = search::scan_fast(csv_lut, buf64k[pos..]);
            if d < 0 { break; }
            pos += d + 1;
            x_sink += 1;
        }
    };
    print("Sec6_crc32c_64k : ", r_crc.gb_per_sec, " GB/s  |  Sec6_csv_scan_64k : ", r_csv.gb_per_sec, " GB/s");
    print("(sinks: ", c_sink, " ", s_sink, " ", m_sink, " ", x_sink, ")");
}
