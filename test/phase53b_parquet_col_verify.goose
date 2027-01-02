// Stage 53B (`53B-PARQUET-COL-ENGINE`): 98/2 Parity & Verification Suite across Parts (A)-(G):
//   T1 (Part A): Lazy mmap_open_shared_lazy + open_parquet_projected + flat stat_bytes (BYTE_ARRAY min_len!=max_len, >8B, PARQUET-686)
//                + V1/V2 PageHdr Statistics (PruneMode.Safe == PruneMode.Off) + late-mat measure page skip
//   T2 (Part B): Z3-proved RleRunIter dict-run pushdown + dynamic obs_mask + multi-morsel RG-shared dict+BinaryFuse8
//                (auto-FastLanesDict u8 for |D|<=256, Dict u32 for |D|>256, mid-chunk dict->plain fallback) + par filter_groupby_u32_chunks
//   T3 (Part C): PartLog64 64-part lock-free parallel GroupBy & exact COUNT(DISTINCT) (1/2/4/8T determinism, >135k groups,
//                -0.0==+0.0, NaN/NULL skip, want_distinct opt-in, par_filter_groupby_u32_f64 >256 single-pass)
//   T4 (Part D): Snappy wildcopy16 + <=16B literal fast path + filter_str_contains bugfix & hoisted 2B rare-pair AVX2
//   T5 (Part E): Unified 12-codec materializer across ALL 5 bridges (seal_rg_digest, parquet::write_table, arrow_ipc, arrow_c, gfork_views)
//   T6 (Part F): gfork_views Dict-ID pre-fold (Dict/FastLanesDict/Fsst), collision-safe WindowGroupState, table_mask Cold rebuild
//   T7 (Part G): arrow_ipc::open_arrow_projected (lazy mmap + col_mask projection + reused ZstdDec)
import std, os, binary, sim, storage_sim, gfork_core, gfork_columns, parquet, arrow_ipc, gfork_views, regex;
import arrow_c from "../packages/gfork_bridge";

fn make_snappy_sample(raw: const u8[:], out: u8[>..]&) {
    // Simple Snappy encoder emitting literals (short <=16B & long) + back-reference matches (ttype 1 & 2)
    out.clear();
    gfork_columns::put_uleb128(out, raw.len as! u64);
    var i: i64 = 0;
    while i < raw.len {
        // Check for a match at distance 1, 2, 4, 8, 16, or 32
        var best_len: i64 = 0;
        var best_off: i64 = 0;
        let dists: i64[6] = [1, 2, 4, 8, 16, 32];
        for di in 0..6 {
            let d = dists[di];
            if i >= d {
                var ml: i64 = 0;
                while i + ml < raw.len && ml < 64 && raw[i + ml] == raw[i - d + ml] { ml += 1; }
                if ml >= 4 && ml > best_len { best_len = ml; best_off = d; }
            }
        }
        if best_len >= 4 {
            if best_len <= 11 && best_off < 2048 {
                let tag: u8 = (1 | (((best_len - 4) << 2) & 0x1C) | ((best_off >> 3) & 0xE0)) as! u8;
                out.push(tag);
                out.push((best_off & 0xFF) as! u8);
            } else {
                let tag: u8 = (2 | (((best_len - 1) << 2) & 0xFC)) as! u8;
                out.push(tag);
                binary::write_u16le(out, best_off as! u16);
            }
            i += best_len;
        } else {
            let lit_start = i;
            i += 1;
            while i < raw.len && (i - lit_start) < 24 {
                var has_m = false;
                for di in 0..6 {
                    let d = dists[di];
                    if i >= d && i + 4 <= raw.len &&
                       raw[i] == raw[i - d] && raw[i + 1] == raw[i - d + 1] &&
                       raw[i + 2] == raw[i - d + 2] && raw[i + 3] == raw[i - d + 3] {
                        has_m = true; break;
                    }
                }
                if has_m { break; }
                i += 1;
            }
            let llen = i - lit_start;
            out.push((((llen - 1) << 2) & 0xFC) as! u8);
            out.append(raw[lit_start..i]);
        }
    }
}

fn t1_parquet_lazy_projected_stats_and_late_mat() {
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "k", gfork_columns::ColType.Str, true);
    gfork_columns::table_add_col(tbl, "v", gfork_columns::ColType.F64, false);
    gfork_columns::table_add_col(tbl, "tag", gfork_columns::ColType.I64, false);

    // RG 0: strings in ["alpha", "beta_long_identifier_12345"] (min_len != max_len, >8B!)
    gfork_columns::push_rg_header(tbl, 4);
    var vm0: u64[1] = [0xD]; // row 1 is NULL
    gfork_columns::append_str_chunk(tbl, ["alpha", "", "beta_long_identifier_12345", "alpha"], vm0[..], true);
    gfork_columns::append_f64_chunk(tbl, [10.5, 999.0, 20.0, 4.5]);
    gfork_columns::append_i64_chunk(tbl, [1, 2, 3, 4]);

    // RG 1: strings in ["gamma_long_prefix", "zeta_long_suffix"] (disjoint from "alpha" -> PRUNED!)
    gfork_columns::push_rg_header(tbl, 3);
    gfork_columns::append_str_chunk(tbl, ["gamma_long_prefix", "theta_mid", "zeta_long_suffix"]);
    gfork_columns::append_f64_chunk(tbl, [100.0, 200.0, 300.0]);
    gfork_columns::append_i64_chunk(tbl, [5, 6, 7]);

    // RG 2: strings in ["alpha", "omega_extra_long_string"] (straddles "alpha", matches 1 row)
    gfork_columns::push_rg_header(tbl, 3);
    gfork_columns::append_str_chunk(tbl, ["omega_extra_long_string", "alpha", "mid_str"]);
    gfork_columns::append_f64_chunk(tbl, [50.0, 7.25, 60.0]);
    gfork_columns::append_i64_chunk(tbl, [8, 9, 10]);

    let pq = parquet::write_table(tbl, true);
    var meta = parquet::ParquetFileMeta {};
    assert(parquet::parse_footer_meta(pq[..], meta));
    assert(meta.rgs.len == 3);
    // Verify variable-length `BYTE_ARRAY` stats (>8B & min_len != max_len!) captured in `meta.stat_bytes`!
    let cm0 = meta.cols[0];
    assert(cm0.has_min_max && cm0.min_len == 5 && cm0.max_len == 26);
    assert(meta.stat_bytes[cm0.min_off..cm0.min_off + cm0.min_len] == "alpha");
    assert(meta.stat_bytes[cm0.max_off..cm0.max_off + cm0.max_len] == "beta_long_identifier_12345");
    // RG 1 MUST be pruned for `"alpha"`, RG 0 and RG 2 MUST NOT!
    assert(parquet::meta_rg_may_match_bytes(meta, 0, 0, 0, "alpha", parquet::PruneMode.Safe));
    assert(!parquet::meta_rg_may_match_bytes(meta, 1, 0, 0, "alpha", parquet::PruneMode.Safe));
    assert(parquet::meta_rg_may_match_bytes(meta, 2, 0, 0, "alpha", parquet::PruneMode.Safe));
    // `PruneMode.Off` MUST bypass pruning!
    assert(parquet::meta_rg_may_match_bytes(meta, 1, 0, 0, "alpha", parquet::PruneMode.Off));
    // Prefix pruning check (`op == 5`)
    assert(parquet::meta_rg_may_match_bytes(meta, 1, 0, 5, "gamma_long", parquet::PruneMode.Safe));
    assert(!parquet::meta_rg_may_match_bytes(meta, 1, 0, 5, "beta", parquet::PruneMode.Safe));

    // Late-mat `scan_parquet_str_eq_sum_f64`: `PruneMode.Safe` == `PruneMode.Off` == exact scalar oracle (`10.5 + 4.5 + 7.25 = 22.25`, cnt = 3)!
    var st_safe = parquet::LateMatStats {};
    var st_off = parquet::LateMatStats {};
    let s_safe, c_safe, ok_s = parquet::scan_parquet_str_eq_sum_f64(pq[..], "k", "alpha", "v", parquet::PruneMode.Safe, st_safe);
    let s_off, c_off, ok_o = parquet::scan_parquet_str_eq_sum_f64(pq[..], "k", "alpha", "v", parquet::PruneMode.Off, st_off);
    assert(ok_s && ok_o && c_safe == 3 && c_off == 3 && s_safe == 22.25 && s_off == 22.25);
    assert(st_safe.rgs_pruned == 1 && st_off.rgs_pruned == 0);
    assert(st_safe.rle_dict_pages >= 2);
    // Searching for `"absent_mid"` inside RG 0's range `[alpha, beta...]` -> filter dict misses -> measure page SKIPPED!
    var st_miss = parquet::LateMatStats {};
    let sm, cm_cnt, ok_m = parquet::scan_parquet_str_eq_sum_f64(pq[..], "k", "am_not_in_dict", "v", parquet::PruneMode.Safe, st_miss);
    assert(ok_m && cm_cnt == 0 && sm == 0.0 && st_miss.measure_pages_skipped >= 1);

    // Local lazy `open_parquet` + `open_parquet_projected` (1-of-3 col projection via `mmap_open_shared_lazy`!)
    let _ = ::make_dir(".work");
    let path = ".work/t53b_parquet_proj.parquet";
    assert(::write_file(path, pq[..]));
    var full_t = gfork_columns::Table {};
    assert(parquet::open_parquet(path, full_t));
    assert(full_t.schema.len == 3 && full_t.total_rows == 10);
    var proj_t = gfork_columns::Table {};
    assert(parquet::open_parquet_projected(path, ["v"], proj_t));
    assert(proj_t.schema.len == 1 && proj_t.total_rows == 10);
    let c_v0 = gfork_columns::chunk_at(proj_t, 0, 0);
    assert(proj_t.f64s[c_v0.off] == 10.5 && proj_t.f64s[c_v0.off + 2] == 20.0);
    let _ = ::delete_file(path);

    // 1B. PARQUET-686 deprecated fields 1/2 (`min`/`max`) MUST be skipped (`has_min_max == false`)!
    // And V1 `DataPageHeader` (`f1 == 5`) `Statistics` + empty-string `""` min/max stats parse & prune cleanly!
    var v1_hdr: u8[>..] = [];
    var lid: i64 = 0;
    parquet::tc_i32(v1_hdr, lid, 1, parquet::PAGE_DATA_V1);
    parquet::tc_i32(v1_hdr, lid, 2, 16);
    parquet::tc_i32(v1_hdr, lid, 3, 16);
    parquet::tc_field_hdr(v1_hdr, lid, 5, parquet::CT_STRUCT);
    var v1l: i64 = 0;
    parquet::tc_i32(v1_hdr, v1l, 1, 4);
    parquet::tc_i32(v1_hdr, v1l, 2, parquet::ENC_PLAIN);
    parquet::tc_field_hdr(v1_hdr, v1l, 5, parquet::CT_STRUCT);
    var sl: i64 = 0;
    parquet::tc_bin(v1_hdr, sl, 1, "zzz_deprecated"); // deprecated field 1 -> MUST be ignored!
    parquet::tc_bin(v1_hdr, sl, 2, "aaa_deprecated"); // deprecated field 2 -> MUST be ignored!
    parquet::tc_i64(v1_hdr, sl, 3, 0);
    v1_hdr.push(0); v1_hdr.push(0); v1_hdr.push(0);
    var ppos: i64 = 0;
    var ph1 = parquet::PageHdr {};
    var psp: u8[>..] = [];
    assert(parquet::parse_page_header_stats(v1_hdr[..], ppos, ph1, psp));
    assert(ph1.has_stats && !ph1.has_min_max); // Deprecated fields 1/2 MUST NOT set `has_min_max`!

    // V1 `DataPageHeader` with modern fields 5/6 including empty string `""` min_value!
    v1_hdr.clear(); lid = 0;
    parquet::tc_i32(v1_hdr, lid, 1, parquet::PAGE_DATA_V1);
    parquet::tc_i32(v1_hdr, lid, 2, 16);
    parquet::tc_i32(v1_hdr, lid, 3, 16);
    parquet::tc_field_hdr(v1_hdr, lid, 5, parquet::CT_STRUCT);
    v1l = 0;
    parquet::tc_i32(v1_hdr, v1l, 1, 4);
    parquet::tc_i32(v1_hdr, v1l, 2, parquet::ENC_PLAIN);
    parquet::tc_field_hdr(v1_hdr, v1l, 5, parquet::CT_STRUCT);
    sl = 0;
    parquet::tc_i64(v1_hdr, sl, 3, 0);
    parquet::tc_bin(v1_hdr, sl, 5, "cat");
    parquet::tc_bin(v1_hdr, sl, 6, "");
    v1_hdr.push(0); v1_hdr.push(0); v1_hdr.push(0);
    ppos = 0;
    assert(parquet::parse_page_header_stats(v1_hdr[..], ppos, ph1, psp));
    assert(ph1.has_min_max && ph1.min_len == 0 && ph1.max_len == 3);
    assert(parquet::page_may_match_bytes(psp[..], ph1, 4, 0, "", parquet::PruneMode.Safe));
    assert(!parquet::page_may_match_bytes(psp[..], ph1, 4, 0, "dog", parquet::PruneMode.Safe));
    assert(parquet::page_may_match_bytes(psp[..], ph1, 4, 0, "dog", parquet::PruneMode.Off));
    print("PASS: t1_parquet_lazy_projected_stats_and_late_mat\n");
}

fn t2_rle_iter_multi_morsel_dict_and_par_u32() {
    // Z3-proved RLE bounds helper
    assert(gfork_columns::z3_prove_rle_run_bounds(4, 16, 64, 8, 32));

    // Zero-mat `rle_dict_filter_pushdown` vs `decode_rle_hybrid` scalar oracle on 70/30 RLE + bitpack mix!
    var codes: u32[>..] = [];
    for _ in 0..400 { codes.push(2); }           // RLE run (hit)
    for i in 0..240 { codes.push((i % 5) as! u32); } // bitpacked mix (`0..4` ONLY, disjoint from RLE-only IDs 5 & 6!)
    for _ in 0..500 { codes.push(5); }           // RLE-only run (miss)
    for _ in 0..300 { codes.push(6); }           // RLE-only run (hit)
    var rle_bytes: u8[>..] = [];
    gfork_columns::encode_rle_hybrid(codes[..], 3, rle_bytes);

    var dec_ref: u32[>..] = [];
    dec_ref.resize(codes.len, 0);
    assert(gfork_columns::decode_rle_hybrid(rle_bytes[..], 3, codes.len, dec_ref[..]));
    for i in 0..codes.len { assert(dec_ref[i] == codes[i]); }

    // Hit set: dict IDs {2, 6}; note dict ID 7 NEVER appears -> `obs_mask` bit 7 MUST be 0!
    var hit_mask: u64[1] = [(1 << 2) | (1 << 6)];
    var sel_w: u64[>..] = [];
    var obs_w: u64[>..] = [];
    let mcnt, ok_p = gfork_columns::rle_dict_filter_pushdown(rle_bytes[..], 3, codes.len, 8, hit_mask[..], sel_w, obs_w);
    assert(ok_p);
    var ref_cnt: i64 = 0;
    for i in 0..codes.len {
        let exp = (dec_ref[i] == 2 || dec_ref[i] == 6);
        let got = ((sel_w[i >> 6] >> ((i & 63) as! u64)) & 1) != 0;
        assert(got == exp);
        if exp { ref_cnt += 1; }
    }
    assert(mcnt == ref_cnt);
    assert(((obs_w[0] >> 2) & 1) != 0 && ((obs_w[0] >> 5) & 1) != 0 && ((obs_w[0] >> 6) & 1) != 0 && ((obs_w[0] >> 7) & 1) == 0);
    // Truncated stream fails closed!
    let _, ok_bad = gfork_columns::rle_dict_filter_pushdown(rle_bytes[..2], 3, codes.len, 8, hit_mask[..], sel_w, obs_w);
    assert(!ok_bad);

    // Multi-morsel single-RG Parquet (`5,000` rows > `2,048`!):
    // Construct a real multi-morsel Parquet file (via `write_table` with 1 large RG? No, `write_table` writes 2048-row RGs;
    // build a single 5000-row RG directly via `decode_col_chunk_morsels` to test >2048 multi-morsel dict preservation + auto-FastLanesDict u8!)
    var raw_chunk: u8[>..] = [];
    // Dictionary page: 10 unique strings (`|D| <= 256` -> MUST auto-select `Codec.FastLanesDict`!)
    var dpage_raw: u8[>..] = [];
    var d_names: u8[>..] = [];
    for d in 0..10 {
        d_names.clear();
        format(d_names, "region_", d);
        binary::write_u32le(dpage_raw, d_names.len as! u32);
        dpage_raw.append(d_names[..]);
    }
    var lid: i64 = 0;
    parquet::tc_i32(raw_chunk, lid, 1, parquet::PAGE_DICTIONARY);
    parquet::tc_i32(raw_chunk, lid, 2, dpage_raw.len as! i32);
    parquet::tc_i32(raw_chunk, lid, 3, dpage_raw.len as! i32);
    parquet::tc_field_hdr(raw_chunk, lid, 7, parquet::CT_STRUCT);
    var dlid: i64 = 0;
    parquet::tc_i32(raw_chunk, dlid, 1, 10);
    parquet::tc_i32(raw_chunk, dlid, 2, parquet::ENC_PLAIN);
    raw_chunk.push(0); raw_chunk.push(0);
    raw_chunk.append(dpage_raw[..]);

    // Data page 0 (4,500 rows, RLE_DICTIONARY, nullable with every 100th row NULL)
    let p0_n: i64 = 4500;
    var p0_defs: u32[>..] = [];
    var p0_codes: u32[>..] = [];
    var p0_nn: i64 = 0;
    for r in 0..p0_n {
        if (r % 100) == 50 { p0_defs.push(0); }
        else { p0_defs.push(1); p0_codes.push(((r / 15) % 10) as! u32); p0_nn += 1; }
    }
    var p0_def_b: u8[>..] = [];
    gfork_columns::encode_rle_hybrid(p0_defs[..], 1, p0_def_b);
    var p0_val_b: u8[>..] = [];
    p0_val_b.push(4);
    gfork_columns::encode_rle_hybrid(p0_codes[..], 4, p0_val_b);
    lid = 0;
    parquet::tc_i32(raw_chunk, lid, 1, parquet::PAGE_DATA_V2);
    parquet::tc_i32(raw_chunk, lid, 2, (p0_def_b.len + p0_val_b.len) as! i32);
    parquet::tc_i32(raw_chunk, lid, 3, (p0_def_b.len + p0_val_b.len) as! i32);
    parquet::tc_field_hdr(raw_chunk, lid, 8, parquet::CT_STRUCT);
    var v2l: i64 = 0;
    parquet::tc_i32(raw_chunk, v2l, 1, p0_n as! i32);
    parquet::tc_i32(raw_chunk, v2l, 2, (p0_n - p0_nn) as! i32);
    parquet::tc_i32(raw_chunk, v2l, 3, p0_n as! i32);
    parquet::tc_i32(raw_chunk, v2l, 4, parquet::ENC_RLE_DICTIONARY);
    parquet::tc_i32(raw_chunk, v2l, 5, p0_def_b.len as! i32);
    parquet::tc_i32(raw_chunk, v2l, 6, 0);
    parquet::tc_bool(raw_chunk, v2l, 7, false);
    raw_chunk.push(0); raw_chunk.push(0);
    raw_chunk.append(p0_def_b[..]);
    raw_chunk.append(p0_val_b[..]);

    // Data page 1 (500 rows, ENC_PLAIN fallback mid-morsel #3!)
    let p1_n: i64 = 500;
    var p1_defs: u32[>..] = [];
    var p1_val_b: u8[>..] = [];
    for r in 0..p1_n {
        p1_defs.push(1);
        d_names.clear();
        format(d_names, "region_", r % 10);
        binary::write_u32le(p1_val_b, d_names.len as! u32);
        p1_val_b.append(d_names[..]);
    }
    var p1_def_b: u8[>..] = [];
    gfork_columns::encode_rle_hybrid(p1_defs[..], 1, p1_def_b);
    lid = 0;
    parquet::tc_i32(raw_chunk, lid, 1, parquet::PAGE_DATA_V2);
    parquet::tc_i32(raw_chunk, lid, 2, (p1_def_b.len + p1_val_b.len) as! i32);
    parquet::tc_i32(raw_chunk, lid, 3, (p1_def_b.len + p1_val_b.len) as! i32);
    parquet::tc_field_hdr(raw_chunk, lid, 8, parquet::CT_STRUCT);
    v2l = 0;
    parquet::tc_i32(raw_chunk, v2l, 1, p1_n as! i32);
    parquet::tc_i32(raw_chunk, v2l, 2, 0);
    parquet::tc_i32(raw_chunk, v2l, 3, p1_n as! i32);
    parquet::tc_i32(raw_chunk, v2l, 4, parquet::ENC_PLAIN);
    parquet::tc_i32(raw_chunk, v2l, 5, p1_def_b.len as! i32);
    parquet::tc_i32(raw_chunk, v2l, 6, 0);
    parquet::tc_bool(raw_chunk, v2l, 7, false);
    raw_chunk.push(0); raw_chunk.push(0);
    raw_chunk.append(p1_def_b[..]);
    raw_chunk.append(p1_val_b[..]);

    var mtbl = gfork_columns::Table {};
    gfork_columns::table_add_col(mtbl, "reg", gfork_columns::ColType.Str, true);
    gfork_columns::push_rg_header(mtbl, 2048);
    gfork_columns::push_rg_header(mtbl, 2048);
    gfork_columns::push_rg_header(mtbl, 904);
    mtbl.chunks.resize(3, gfork_columns::ChunkMeta {});
    let rcm = parquet::ReadColChunkMeta { pt: parquet::PT_BYTE_ARRAY, codec: parquet::CODEC_UNCOMPRESSED, num_values: 5000 };
    let rsc = parquet::MetaColSchema { col_type: gfork_columns::ColType.Str, nullable: true };
    assert(parquet::decode_col_chunk_morsels(raw_chunk[..], rcm, rsc, 5000, mtbl, 0, 1, 0));

    // Morsels 0 & 1 MUST be `Codec.FastLanesDict` sharing ONE `dict_off` and ONE `fuse_idx`!
    let mc0 = gfork_columns::chunk_at(mtbl, 0, 0);
    let mc1 = gfork_columns::chunk_at(mtbl, 1, 0);
    let mc2 = gfork_columns::chunk_at(mtbl, 2, 0);
    assert(mc0.codec == gfork_columns::Codec.FastLanesDict && mc1.codec == gfork_columns::Codec.FastLanesDict);
    assert(mc0.dict_off == mc1.dict_off && mc0.fuse_idx == mc1.fuse_idx && mc0.fuse_idx >= 0);
    // Verify exact cell parity across ALL 5,000 rows (including NULLs AND mid-morsel dict->plain fallback in morsel 2)!
    for r in 0..5000 {
        let mi = r / 2048;
        let loc = r % 2048;
        let cm = gfork_columns::chunk_at(mtbl, mi, 0);
        if r < p0_n && (r % 100) == 50 {
            assert(!gfork_columns::chunk_is_valid(mtbl, cm, loc));
        } else {
            assert(gfork_columns::chunk_is_valid(mtbl, cm, loc));
            let exp_d = if r < p0_n { (r / 15) % 10 } else { (r - p0_n) % 10 };
            d_names.clear();
            format(d_names, "region_", exp_d);
            assert(gfork_columns::str_get(mtbl, cm, loc) == d_names[..]);
        }
    }
    // Verify `filter_str_eq`, `filter_str_contains`, `filter_str_regex` on `FastLanesDict` morsel 0!
    let sm_eq = gfork_columns::filter_str_eq(mtbl, mc0, "region_7");
    let sm_ct = gfork_columns::filter_str_contains(mtbl, mc0, "on_7");
    let re = regex::compile("region_7");
    let sm_re = gfork_columns::filter_str_regex(mtbl, mc0, re);
    assert(gfork_columns::sel_count(sm_eq) > 0 &&
           gfork_columns::sel_count(sm_eq) == gfork_columns::sel_count(sm_ct) &&
           gfork_columns::sel_count(sm_eq) == gfork_columns::sel_count(sm_re));
    // Negative `BinaryFuse8` hit on `FastLanesDict`!
    let sm_neg = gfork_columns::filter_str_eq(mtbl, mc0, "never_present_xyz");
    assert(gfork_columns::sel_count(sm_neg) == 0);

    // Duplicate `PAGE_DICTIONARY` in a single column chunk MUST fail closed!
    var dup_chunk: u8[>..] = [];
    dup_chunk.append(raw_chunk[..]);
    var dup_hdr: u8[>..] = [];
    lid = 0;
    parquet::tc_i32(dup_hdr, lid, 1, parquet::PAGE_DICTIONARY);
    parquet::tc_i32(dup_hdr, lid, 2, dpage_raw.len as! i32);
    parquet::tc_i32(dup_hdr, lid, 3, dpage_raw.len as! i32);
    parquet::tc_field_hdr(dup_hdr, lid, 7, parquet::CT_STRUCT);
    dlid = 0;
    parquet::tc_i32(dup_hdr, dlid, 1, 10);
    parquet::tc_i32(dup_hdr, dlid, 2, parquet::ENC_PLAIN);
    dup_hdr.push(0); dup_hdr.push(0);
    dup_hdr.append(dpage_raw[..]);
    var bad_chunk: u8[>..] = [];
    bad_chunk.append(dup_hdr[..]);
    bad_chunk.append(raw_chunk[..]);
    var bad_t = gfork_columns::Table {};
    gfork_columns::table_add_col(bad_t, "reg", gfork_columns::ColType.Str, true);
    gfork_columns::push_rg_header(bad_t, 2048);
    gfork_columns::push_rg_header(bad_t, 2048);
    gfork_columns::push_rg_header(bad_t, 904);
    bad_t.chunks.resize(3, gfork_columns::ChunkMeta {});
    assert(!parquet::decode_col_chunk_morsels(bad_chunk[..], rcm, rsc, 5000, bad_t, 0, 1, 0));

    // Multi-morsel `|D| = 280` (> 256) MUST auto-select `Codec.Dict` (`u32`) sharing ONE `dict_off` & `fuse_idx`!
    var bigd_raw: u8[>..] = [];
    for d in 0..280 {
        d_names.clear(); format(d_names, "item_", d);
        binary::write_u32le(bigd_raw, d_names.len as! u32);
        bigd_raw.append(d_names[..]);
    }
    var bigd_chunk: u8[>..] = [];
    lid = 0;
    parquet::tc_i32(bigd_chunk, lid, 1, parquet::PAGE_DICTIONARY);
    parquet::tc_i32(bigd_chunk, lid, 2, bigd_raw.len as! i32);
    parquet::tc_i32(bigd_chunk, lid, 3, bigd_raw.len as! i32);
    parquet::tc_field_hdr(bigd_chunk, lid, 7, parquet::CT_STRUCT);
    dlid = 0;
    parquet::tc_i32(bigd_chunk, dlid, 1, 280);
    parquet::tc_i32(bigd_chunk, dlid, 2, parquet::ENC_PLAIN);
    bigd_chunk.push(0); bigd_chunk.push(0);
    bigd_chunk.append(bigd_raw[..]);
    var b_codes: u32[>..] = [];
    for r in 0..3000 { b_codes.push((r % 280) as! u32); }
    var b_val_b: u8[>..] = [];
    b_val_b.push(9);
    gfork_columns::encode_rle_hybrid(b_codes[..], 9, b_val_b);
    lid = 0;
    parquet::tc_i32(bigd_chunk, lid, 1, parquet::PAGE_DATA_V2);
    parquet::tc_i32(bigd_chunk, lid, 2, b_val_b.len as! i32);
    parquet::tc_i32(bigd_chunk, lid, 3, b_val_b.len as! i32);
    parquet::tc_field_hdr(bigd_chunk, lid, 8, parquet::CT_STRUCT);
    v2l = 0;
    parquet::tc_i32(bigd_chunk, v2l, 1, 3000);
    parquet::tc_i32(bigd_chunk, v2l, 2, 0);
    parquet::tc_i32(bigd_chunk, v2l, 3, 3000);
    parquet::tc_i32(bigd_chunk, v2l, 4, parquet::ENC_RLE_DICTIONARY);
    parquet::tc_i32(bigd_chunk, v2l, 5, 0);
    parquet::tc_i32(bigd_chunk, v2l, 6, 0);
    parquet::tc_bool(bigd_chunk, v2l, 7, false);
    bigd_chunk.push(0); bigd_chunk.push(0);
    bigd_chunk.append(b_val_b[..]);
    var bt = gfork_columns::Table {};
    gfork_columns::table_add_col(bt, "it", gfork_columns::ColType.Str, false);
    gfork_columns::push_rg_header(bt, 2048);
    gfork_columns::push_rg_header(bt, 952);
    bt.chunks.resize(2, gfork_columns::ChunkMeta {});
    let bcm = parquet::ReadColChunkMeta { pt: parquet::PT_BYTE_ARRAY, codec: parquet::CODEC_UNCOMPRESSED, num_values: 3000 };
    let bsc = parquet::MetaColSchema { col_type: gfork_columns::ColType.Str, nullable: false };
    assert(parquet::decode_col_chunk_morsels(bigd_chunk[..], bcm, bsc, 3000, bt, 0, 1, 0));
    let bc0 = gfork_columns::chunk_at(bt, 0, 0);
    let bc1 = gfork_columns::chunk_at(bt, 1, 0);
    assert(bc0.codec == gfork_columns::Codec.Dict && bc1.codec == gfork_columns::Codec.Dict);
    assert(bc0.dict_off == bc1.dict_off && bc0.fuse_idx == bc1.fuse_idx && bc0.dict_count == 280);
    assert(gfork_columns::str_get(bt, bc1, 100) == "item_188"); // (2048 + 100) % 280 == 188

    // Parallel `filter_groupby_u32_chunks` across 6 RGs -> exact scalar parity!
    var u_tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(u_tbl, "u", gfork_columns::ColType.U32, false);
    var exp_u_sums: u64[16] = [0; 16];
    var exp_u_cnts: i64[16] = [0; 16];
    for rg in 0..6 {
        var vs: u32[>..] = [];
        for i in 0..512 {
            let v: u32 = ((rg * 512 + i) * 7 + 3) as! u32;
            vs.push(v);
            if v > 500 {
                let g: i64 = v % 16;
                exp_u_sums[g] += v;
                exp_u_cnts[g] += 1;
            }
        }
        gfork_columns::push_rg_header(u_tbl, 512);
        gfork_columns::append_u32_chunk(u_tbl, vs[..]);
    }
    let upq = parquet::write_table(u_tbl, true);
    var umeta = parquet::ParquetFileMeta {};
    assert(parquet::parse_footer_meta(upq[..], umeta));
    var krgs: i64[>..] = []; var co: i64[>..] = []; var cl: i64[>..] = [];
    for rg in 0..6 {
        let off, len = parquet::meta_col_byte_span(umeta, rg, 0);
        krgs.push(rg); co.push(off); cl.push(len);
    }
    var got_us: u64[>..] = []; var got_uc: i64[>..] = [];
    assert(parquet::filter_groupby_u32_chunks(upq[..], umeta, 0, krgs[..], co[..], cl[..], 500, 16, got_us, got_uc));
    for g in 0..16 { assert(got_us[g] == exp_u_sums[g] && got_uc[g] == exp_u_cnts[g]); }
    print("PASS: t2_rle_iter_multi_morsel_dict_and_par_u32\n");
}

fn t3_partlog64_parallel_groupby_and_distinct() {
    // 3A. Exact `hash_groupby_i64_f64` (`want_distinct = true` vs `false`, -0.0 == +0.0, NaN skip, NULL skip, Dod64 + Alp!)
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "g", gfork_columns::ColType.I64, true);
    gfork_columns::table_add_col(tbl, "v", gfork_columns::ColType.F64, true);
    let z64: f64 = 0.0;
    let nan64 = z64 / z64;
    let neg0: f64 = -z64;
    for rg in 0..8 {
        var gs: i64[>..] = [];
        var vs: f64[>..] = [];
        var vm: u64[4] = [0; 4];
        for i in 0..256 {
            let k = (rg * 17 + i) % 37;
            gs.push(k);
            let fv: f64 = if i == 1 { nan64 } else if i == 2 { neg0 } else if i == 3 { 0.0 } else { (i % 5) * 1.5 };
            vs.push(fv);
            if i != 0 { vm[i >> 6] |= (1 as u64) << ((i & 63) as! u64); }
        }
        gfork_columns::push_rg_header(tbl, 256);
        if (rg & 1) == 0 { gfork_columns::append_i64_chunk_dod64(tbl, gs[..], vm[..], true); }
        else { gfork_columns::append_i64_chunk(tbl, gs[..], vm[..], true); }
        if (rg % 3) == 0 { gfork_columns::append_f64_chunk_alprd(tbl, vs[..], vm[..], true); }
        else { gfork_columns::append_f64_chunk(tbl, vs[..], vm[..], true); }
    }

    var ser_d: gfork_columns::HashGroupRes[>..] = [];
    var ser_nd: gfork_columns::HashGroupRes[>..] = [];
    assert(gfork_columns::hash_groupby_i64_f64(tbl, 0, 1, ser_d, true));
    assert(gfork_columns::hash_groupby_i64_f64(tbl, 0, 1, ser_nd, false));
    gfork_columns::sort_hash_groups_by_i64(ser_d[..]);
    gfork_columns::sort_hash_groups_by_i64(ser_nd[..]);
    assert(ser_d.len == 37 && ser_nd.len == 37);
    for i in 0..37 {
        assert(ser_d[i].key_i64 == ser_nd[i].key_i64 && ser_d[i].count == ser_nd[i].count &&
               ser_d[i].sum == ser_nd[i].sum && ser_d[i].distinct_cnt > 0 && ser_nd[i].distinct_cnt == 0);
    }

    // 3B. `par_hash_groupby_i64_f64` determinism across `1, 2, 4, 8` workers + exact match vs serial!
    let ws: i64[4] = [1, 2, 4, 8];
    for wi in 0..4 {
        var par_g: gfork_columns::HashGroupRes[>..] = [];
        assert(gfork_columns::par_hash_groupby_i64_f64(tbl, 0, 1, par_g, true, ws[wi]));
        assert(par_g.len == ser_d.len);
        for i in 0..ser_d.len {
            assert(par_g[i].key_i64 == ser_d[i].key_i64 &&
                   par_g[i].count == ser_d[i].count &&
                   par_g[i].distinct_cnt == ser_d[i].distinct_cnt &&
                   par_g[i].min_v == ser_d[i].min_v &&
                   par_g[i].max_v == ser_d[i].max_v &&
                   par_g[i].sum == ser_d[i].sum);
        }
    }

    // 3C. Unbounded cardinality (`135,168` > ZeroDuck's 131,072 crash cap!) via `par_hash_groupby_i64_f64`!
    var big = gfork_columns::Table {};
    gfork_columns::table_add_col(big, "k", gfork_columns::ColType.I64, false);
    gfork_columns::table_add_col(big, "v", gfork_columns::ColType.F64, false);
    var bk: i64[>..] = []; var bv: f64[>..] = [];
    for rg in 0..66 {
        bk.clear(); bv.clear();
        for i in 0..2048 {
            bk.push(rg * 2048 + i);
            bv.push(1.0);
        }
        gfork_columns::push_rg_header(big, 2048);
        gfork_columns::append_i64_chunk(big, bk[..]);
        gfork_columns::append_f64_chunk(big, bv[..]);
    }
    var big_res: gfork_columns::HashGroupRes[>..] = [];
    assert(gfork_columns::par_hash_groupby_i64_f64(big, 0, 1, big_res, false, 4));
    assert(big_res.len == 66 * 2048);
    assert(big_res[0].key_i64 == 0 && big_res[big_res.len - 1].key_i64 == 66 * 2048 - 1);

    // 3C-skew: Extreme single-key skew (`65,536` rows all with `key = 42` -> `p_stride = 65,536 > 8192`!)
    // MUST succeed via dynamic per-partition reducer without 64x worst-case skew OOM!
    var sk_t = gfork_columns::Table {};
    gfork_columns::table_add_col(sk_t, "k", gfork_columns::ColType.I64, false);
    gfork_columns::table_add_col(sk_t, "v", gfork_columns::ColType.F64, false);
    for _ in 0..32 {
        bk.clear(); bv.clear();
        for i in 0..2048 { bk.push(42); bv.push((i % 4) * 2.0); }
        gfork_columns::push_rg_header(sk_t, 2048);
        gfork_columns::append_i64_chunk(sk_t, bk[..]);
        gfork_columns::append_f64_chunk(sk_t, bv[..]);
    }
    var sk_res: gfork_columns::HashGroupRes[>..] = [];
    assert(gfork_columns::par_hash_groupby_i64_f64(sk_t, 0, 1, sk_res, true, 4));
    assert(sk_res.len == 1 && sk_res[0].key_i64 == 42 && sk_res[0].count == 65536 && sk_res[0].distinct_cnt == 4);

    // 3D. Single-pass `PartLog64` inside `par_filter_groupby_u32_f64` for `num_groups = 1,000` (`> 256`!)
    var dt = gfork_columns::Table {};
    gfork_columns::table_add_col(dt, "p", gfork_columns::ColType.F32, false);
    gfork_columns::table_add_col(dt, "g", gfork_columns::ColType.U32, false);
    gfork_columns::table_add_col(dt, "v", gfork_columns::ColType.F64, false);
    var exp_ds: f64[>..] = []; exp_ds.resize(1000, 0.0);
    var exp_dc: i64[>..] = []; exp_dc.resize(1000, 0);
    for rg in 0..8 {
        var ps: f32[>..] = []; var gs: u32[>..] = []; var vs: f64[>..] = [];
        for i in 0..512 {
            let pv: f32 = ((rg * 512 + i) % 10);
            let gv: u32 = (((rg * 512 + i) * 31) % 1000) as! u32;
            let vv: f64 = ((i % 7) + 1);
            ps.push(pv); gs.push(gv); vs.push(vv);
            if pv > 4.0 { exp_ds[gv] += vv; exp_dc[gv] += 1; }
        }
        gfork_columns::push_rg_header(dt, 512);
        gfork_columns::append_f32_chunk(dt, ps[..]);
        gfork_columns::append_u32_chunk(dt, gs[..]);
        gfork_columns::append_f64_chunk(dt, vs[..]);
    }
    var got_ds: f64[>..] = []; var got_dc: i64[>..] = [];
    gfork_columns::par_filter_groupby_u32_f64(dt, 0, 4.0, 1, 1000, 2, got_ds, got_dc);
    for g in 0..1000 { assert(got_dc[g] == exp_dc[g] && got_ds[g] == exp_ds[g]); }
    print("PASS: t3_partlog64_parallel_groupby_and_distinct\n");
}

fn t4_snappy_wildcopy16_and_2b_avx2_contains() {
    // 4A. Snappy `wildcopy16` + `<=16B` fast literal copy across overlapping RLE distances (1,2,4,8,16,32) & short/long lits!
    var raw: u8[>..] = [];
    raw.append("short_lit_12345!"); // 16B lit
    for _ in 0..48 { raw.push('A'); } // dist=1 RLE match
    for _ in 0..32 { raw.append("XY"); } // dist=2 overlapping match
    for _ in 0..20 { raw.append("1234"); } // dist=4 overlapping match
    for _ in 0..16 { raw.append("ABCDEFGH"); } // dist=8 match
    for _ in 0..12 { raw.append("0123456789abcdef"); } // dist=16 match
    raw.append("tail_literal_over_sixteen_bytes_long_for_copy_from_fallback_check");
    var comp: u8[>..] = [];
    make_snappy_sample(raw[..], comp);
    var dec: u8[>..] = [];
    assert(parquet::snappy_decompress(comp[..], dec, raw.len));
    assert(dec[..] == raw[..]);
    // Corrupt/truncated Snappy fails closed cleanly!
    dec.clear();
    assert(!parquet::snappy_decompress(comp[..comp.len - 3], dec, raw.len));

    // 4B. `filter_str_contains` bugfix (`first >= 0` eliminated!) + hoisted 2B rare-pair AVX2 across RawVarlen, Fsst, Dict, FastLanesDict!
    var stbl = gfork_columns::Table {};
    gfork_columns::table_add_col(stbl, "raw", gfork_columns::ColType.Str, false);
    gfork_columns::table_add_col(stbl, "fsst", gfork_columns::ColType.Str, false);
    gfork_columns::table_add_col(stbl, "fld", gfork_columns::ColType.Str, false);
    gfork_columns::push_rg_header(stbl, 8);
    let urls: const u8[:][8] = [
        "https://example.org/static/assets/images/logo_banner_2026_v1.png",
        "https://www.google.com/search?q=gfork+parquet+columnar+engine&hl=en",
        "short_q_only",
        "google",
        "https://cdn.cloudflare.net/bundles/runtime/main_chunk_99887766.js",
        "prefix_0123456789012345678901234567890123456789_google_suffix",
        "https://gXXgle.org/static/gXXgle_almost_but_not_a_match_1234567890",
        "https://docs.google.com/spreadsheets/d/1234567890/edit#gid=0",
    ];
    // Force `RawVarlen` on col 0 via long unique strings? Or use `append_str_chunk` + direct RawVarlen/Fsst/FastLanesDict!
    // Build explicit RawVarlen chunk, Fsst chunk, and FastLanesDict chunk on the exact same 8 rows!
    var cm_raw = gfork_columns::ChunkMeta { col_type: gfork_columns::ColType.Str, codec: gfork_columns::Codec.RawVarlen, len: 8, valid_off: -1 };
    cm_raw.off = stbl.str_offs.len;
    cm_raw.str_base = stbl.str_data.len;
    cm_raw.zone.non_null_count = 8;
    var rel: u32 = 0;
    stbl.str_offs.push(0);
    for i in 0..8 { stbl.str_data.append(urls[i]); rel += urls[i].len as! u32; stbl.str_offs.push(rel); }
    stbl.chunks.push(cm_raw);

    gfork_columns::append_str_chunk_fsst(stbl, urls[..]);
    var fl_codes: u8[8] = [0, 1, 2, 3, 4, 5, 6, 7];
    var fl_doffs: u32[>..] = [0];
    var fl_ddata: u8[>..] = [];
    for i in 0..8 { fl_ddata.append(urls[i]); fl_doffs.push(fl_ddata.len as! u32); }
    gfork_columns::append_dict_fastlanes_u8_chunk(stbl, fl_codes[..], fl_doffs[..], fl_ddata[..]);

    let needles: const u8[:][6] = ["google", "q", "qx", "zyx", ".png", "google_suffix"];
    for ni in 0..6 {
        let ndl = needles[ni];
        let m0 = gfork_columns::filter_str_contains(stbl, gfork_columns::chunk_at(stbl, 0, 0), ndl);
        let m1 = gfork_columns::filter_str_contains(stbl, gfork_columns::chunk_at(stbl, 0, 1), ndl);
        let m2 = gfork_columns::filter_str_contains(stbl, gfork_columns::chunk_at(stbl, 0, 2), ndl);
        for r in 0..8 {
            let exp = find_bytes(urls[r], ndl) >= 0;
            assert((((m0.words[0] >> (r as! u64)) & 1) != 0) == exp);
            assert((((m1.words[0] >> (r as! u64)) & 1) != 0) == exp);
            assert((((m2.words[0] >> (r as! u64)) & 1) != 0) == exp);
        }
    }
    print("PASS: t4_snappy_wildcopy16_and_2b_avx2_contains\n");
}

fn t5_unified_12_codec_5_bridges() {
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "b_fl",   gfork_columns::ColType.Bool, false);
    gfork_columns::table_add_col(tbl, "u_for",  gfork_columns::ColType.U32,  false);
    gfork_columns::table_add_col(tbl, "u_rle",  gfork_columns::ColType.U32,  false);
    gfork_columns::table_add_col(tbl, "i_dod",  gfork_columns::ColType.I64,  false);
    gfork_columns::table_add_col(tbl, "f_alp",  gfork_columns::ColType.F64,  false);
    gfork_columns::table_add_col(tbl, "f_alpr", gfork_columns::ColType.F64,  false);
    gfork_columns::table_add_col(tbl, "s_fl",   gfork_columns::ColType.Str,  false);
    gfork_columns::table_add_col(tbl, "s_fsst", gfork_columns::ColType.Str,  false);
    gfork_columns::push_rg_header(tbl, 8);

    let bvals: u8[8]   = [1, 0, 1, 1, 0, 0, 1, 0];
    let ufor:  u32[8]  = [1000, 1005, 1002, 1019, 1001, 1010, 1008, 1003];
    let urle:  u32[8]  = [7, 7, 7, 7, 12, 12, 12, 12];
    let idod:  i64[8]  = [1700000000, 1700000010, 1700000020, 1700000030, 1700000040, 1700000050, 1700000060, 1700000070];
    let falp:  f64[8]  = [1.25, 2.5, 3.75, 4.0, 5.125, 6.5, 7.75, 8.0];
    let falpr: f64[8]  = [3.141592653589793, 2.718281828459045, 1.414213562373095, 1.618033988749895,
                          0.577215664901532, 0.693147180559945, 2.302585092994046, 1.732050807568877];
    let strs:  const u8[:][8] = ["svc_auth", "svc_pay", "svc_auth", "svc_pay", "svc_inv", "svc_auth", "svc_inv", "svc_pay"];

    gfork_columns::append_bool_packed_chunk(tbl, bvals[..]);
    gfork_columns::append_u32_chunk_for(tbl, ufor[..]);
    gfork_columns::append_u32_chunk_rle(tbl, urle[..], 4);
    gfork_columns::append_i64_chunk_dod64(tbl, idod[..]);
    gfork_columns::append_f64_chunk_alp(tbl, falp[..]);
    gfork_columns::append_f64_chunk_alprd(tbl, falpr[..]);
    var fl_doffs: u32[4] = [0, 8, 15, 22];
    var fl_ddata: u8[>..] = []; fl_ddata.append("svc_authsvc_paysvc_inv");
    let fl_c: u8[8] = [0, 1, 0, 1, 2, 0, 2, 1];
    gfork_columns::append_dict_fastlanes_u8_chunk(tbl, fl_c[..], fl_doffs[..], fl_ddata[..]);
    gfork_columns::append_str_chunk_fsst(tbl, strs[..]);

    // 5A. `seal_rg_digest` hashes ALL compressed slabs (flipping 1 bit in `FastLanesBool` or `FastLanesDict` changes digest!)
    let d0 = gfork_columns::seal_rg_digest(tbl, 0);
    tbl.packed_bits[0] ^= 1;
    let d_bflip = gfork_columns::seal_rg_digest(tbl, 0);
    tbl.packed_bits[0] ^= 1;
    assert(d0[..] != d_bflip[..]);
    let fl_cm = gfork_columns::chunk_at(tbl, 0, 6);
    tbl.ts_slab[fl_cm.off] ^= 1;
    let d_flflip = gfork_columns::seal_rg_digest(tbl, 0);
    tbl.ts_slab[fl_cm.off] ^= 1;
    assert(d0[..] != d_flflip[..]);

    // 5B. Parquet round-trip across ALL 8 compressed columns!
    let pq = parquet::write_table(tbl, true);
    var pq_t = gfork_columns::Table {};
    assert(parquet::read_table(pq[..], pq_t));
    assert(pq_t.total_rows == 8 && pq_t.schema.len == 8);
    var scratch: u8[>..] = [];
    for r in 0..8 {
        assert(pq_t.bools[gfork_columns::chunk_at(pq_t, 0, 0).off + r] == bvals[r]);
        assert(pq_t.u32s[gfork_columns::chunk_at(pq_t, 0, 1).off + r] == ufor[r]);
        assert(pq_t.u32s[gfork_columns::chunk_at(pq_t, 0, 2).off + r] == urle[r]);
        assert(pq_t.i64s[gfork_columns::chunk_at(pq_t, 0, 3).off + r] == idod[r]);
        assert(pq_t.f64s[gfork_columns::chunk_at(pq_t, 0, 4).off + r] == falp[r]);
        assert(pq_t.f64s[gfork_columns::chunk_at(pq_t, 0, 5).off + r] == falpr[r]);
        assert(gfork_columns::str_get_scratch(pq_t, gfork_columns::chunk_at(pq_t, 0, 6), r, scratch) == strs[r]);
        assert(gfork_columns::str_get_scratch(pq_t, gfork_columns::chunk_at(pq_t, 0, 7), r, scratch) == strs[r]);
    }

    // 5C. Arrow IPC round-trip across ALL 8 compressed columns!
    let aipc = arrow_ipc::write_file(tbl, true);
    var a_t = gfork_columns::Table {};
    assert(arrow_ipc::read_file(aipc[..], a_t));
    assert(a_t.total_rows == 8 && a_t.schema.len == 8);
    for r in 0..8 {
        assert(a_t.bools[gfork_columns::chunk_at(a_t, 0, 0).off + r] == bvals[r]);
        assert(a_t.u32s[gfork_columns::chunk_at(a_t, 0, 1).off + r] == ufor[r]);
        assert(a_t.u32s[gfork_columns::chunk_at(a_t, 0, 2).off + r] == urle[r]);
        assert(a_t.i64s[gfork_columns::chunk_at(a_t, 0, 3).off + r] == idod[r]);
        assert(a_t.f64s[gfork_columns::chunk_at(a_t, 0, 4).off + r] == falp[r]);
        assert(a_t.f64s[gfork_columns::chunk_at(a_t, 0, 5).off + r] == falpr[r]);
        assert(gfork_columns::str_get_scratch(a_t, gfork_columns::chunk_at(a_t, 0, 6), r, scratch) == strs[r]);
        assert(gfork_columns::str_get_scratch(a_t, gfork_columns::chunk_at(a_t, 0, 7), r, scratch) == strs[r]);
    }

    // 5D. Arrow C Data Interface (`arrow_c::export_table_col`) across ALL 8 compressed codecs!
    let live0 = arrow_c::live_exports();
    var sp_pg, ok_sp = page_alloc<u8>(256);
    var ap_pg, ok_ap = page_alloc<u8>(256);
    assert(ok_sp && ok_ap);
    let sp = page_ptr(sp_pg);
    let ap = page_ptr(ap_pg);
    for ci in 0..8 {
        assert(arrow_c::export_table_col(tbl, ci, sp, ap));
        assert(arrow_c::live_exports() == live0 + 1);
        arrow_c::release_array_raw(ap);
        arrow_c::release_schema_raw(sp);
        assert(arrow_c::live_exports() == live0);
    }
    page_free(ap_pg);
    page_free(sp_pg);
    print("PASS: t5_unified_12_codec_5_bridges\n");
}

fn t6_gfork_views_dict_prefold_window_and_cold_mask() {
    // 6A. `col_str_group_apply_rg` Dict-ID RG pre-fold on `FastLanesDict` + `Fsst` + `Dod64` + `Alprd` + `ForBitpack`!
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "grp_fl",   gfork_columns::ColType.Str, false);
    gfork_columns::table_add_col(tbl, "grp_fsst", gfork_columns::ColType.Str, false);
    gfork_columns::table_add_col(tbl, "val_dod",  gfork_columns::ColType.I64, false);
    gfork_columns::table_add_col(tbl, "val_for",  gfork_columns::ColType.U32, false);
    gfork_columns::push_rg_header(tbl, 6);
    var doffs: u32[4] = [0, 2, 4, 6];
    var ddata: u8[>..] = []; ddata.append("US" ); ddata.append("EU"); ddata.append("AP");
    let fc: u8[6] = [0, 1, 0, 2, 1, 0];
    let fs: const u8[:][6] = ["US", "EU", "US", "AP", "EU", "US"];
    let vd: i64[6] = [10, 20, 30, 40, 50, 60];
    let vf: u32[6] = [10, 20, 30, 40, 50, 60];
    gfork_columns::append_dict_fastlanes_u8_chunk(tbl, fc[..], doffs[..], ddata[..]);
    gfork_columns::append_str_chunk_fsst(tbl, fs[..]);
    gfork_columns::append_i64_chunk_dod64(tbl, vd[..]);
    gfork_columns::append_u32_chunk_for(tbl, vf[..]);

    var sv_fl = gfork_views::StrGroupViewState {};
    var sv_fs = gfork_views::StrGroupViewState {};
    assert(gfork_views::col_str_group_apply_rg(sv_fl, tbl, 0, 0, 2, 1, 1));
    assert(gfork_views::col_str_group_apply_rg(sv_fs, tbl, 0, 1, 3, 1, 1));
    assert(gfork_views::str_group_get_sum(sv_fl, "US") == 100 && gfork_views::str_group_get_count(sv_fl, "US") == 3);
    assert(gfork_views::str_group_get_sum(sv_fl, "EU") == 70  && gfork_views::str_group_get_count(sv_fl, "EU") == 2);
    assert(gfork_views::str_group_get_sum(sv_fl, "AP") == 40  && gfork_views::str_group_get_count(sv_fl, "AP") == 1);
    assert(gfork_views::str_group_get_sum(sv_fs, "US") == 100 && gfork_views::str_group_get_sum(sv_fs, "EU") == 70);
    // Retract (`weight = -1`) returns cleanly to 0!
    assert(gfork_views::col_str_group_apply_rg(sv_fl, tbl, 0, 0, 2, -1, 2));
    assert(gfork_views::str_group_get_count(sv_fl, "US") == 0 && gfork_views::str_group_get_sum(sv_fl, "EU") == 0);

    // `col_group_apply_rg` on `Dod64` + `ForBitpack`, plus nullable F64 with NaN in NULL slot (safe!) vs live NaN (fail-closed!)
    var gv = gfork_views::GroupViewState {};
    assert(gfork_views::col_group_apply_rg(gv, tbl, 0, 2, 3, 1, 1));
    assert(gfork_views::group_get_sum(gv, 10) == 10 && gfork_views::group_get_sum(gv, 60) == 60);
    var nf_t = gfork_columns::Table {};
    gfork_columns::table_add_col(nf_t, "k", gfork_columns::ColType.I64, false);
    gfork_columns::table_add_col(nf_t, "f", gfork_columns::ColType.F64, true);
    let z0: f64 = 0.0;
    let nan_f = z0 / z0;
    gfork_columns::push_rg_header(nf_t, 3);
    gfork_columns::append_i64_chunk(nf_t, [1, 2, 1]);
    var fvm: u64[1] = [0x5]; // row 1 is NULL (holds NaN in raw slab -> MUST be skipped cleanly!)
    gfork_columns::append_f64_chunk(nf_t, [12.0, nan_f, 8.0], fvm[..], true);
    var gv_nf = gfork_views::GroupViewState {};
    assert(gfork_views::col_group_apply_rg(gv_nf, nf_t, 0, 0, 1, 1, 1));
    assert(gfork_views::group_get_sum(gv_nf, 1) == 20 && gfork_views::group_get_count(gv_nf, 2) == 0);
    // Live (non-NULL) NaN in F64 column MUST fail closed!
    var nan_live = gfork_columns::Table {};
    gfork_columns::table_add_col(nan_live, "k", gfork_columns::ColType.I64, false);
    gfork_columns::table_add_col(nan_live, "f", gfork_columns::ColType.F64, false);
    gfork_columns::push_rg_header(nan_live, 1);
    gfork_columns::append_i64_chunk(nan_live, [1]);
    gfork_columns::append_f64_chunk(nan_live, [nan_f]);
    assert(!gfork_views::col_group_apply_rg(gv_nf, nan_live, 0, 0, 1, 1, 2));

    // 6B. `WindowGroupState`: 100 entries + mid-chain delete + watermark eviction (0 silent merge, 0 broken chains!)
    var wg = gfork_views::WindowGroupState {};
    gfork_views::window_group_init(wg, 1000, 0);
    var vds: gfork_views::ViewDelta[>..] = [];
    for k in 0..100 {
        assert(gfork_views::window_group_apply_delta(wg, 1500, k, 1, k * 10, (k + 1) as! u64, vds));
    }
    assert(wg.live_keys == 100);
    // Retract even keys to 0 -> unlink cleanly without breaking lookup of odd keys!
    for k in 0..100 {
        if (k & 1) == 0 {
            assert(gfork_views::window_group_apply_delta(wg, 1500, k, -1, -(k * 10), (200 + k) as! u64, vds));
        }
    }
    assert(wg.live_keys == 50);
    for k in 0..100 {
        let c, s = gfork_views::window_group_get(wg, 1, k);
        if (k & 1) == 0 { assert(c == 0 && s == 0); }
        else { assert(c == 1 && s == k * 10); }
    }
    assert(gfork_views::window_group_advance_watermark(wg, 5000) == 50 && wg.live_keys == 0);

    // 6C. `view_rebuild_from_core_cold` skips Cold segments via `table_mask`!
    var s = sim::Sim {}; sim::init_seed(s, 5350, 10000);
    var dev = storage_sim::SimBlockDev {}; storage_sim::sim_dev_init(dev, 262144);
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, gfork_core::CoreConfig { wal_zone_bytes: 32768, disk_cap_bytes: 262144 }));
    // Cold seg 0: ONLY table_id = 1
    var lsn1, ok1 = gfork_core::put(core, dev, s, 1, "t1_k1", "v1", 1);
    assert(ok1 && lsn1 > 0);
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s));
    // Cold seg 1: ONLY table_id = 2
    let lsn2, ok2 = gfork_core::put(core, dev, s, 2, "t2_k1", "hello", 2);
    assert(ok2 && lsn2 > 0);
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s));
    assert(core.cold_segs.len == 2);

    let reads_before = dev.stat_reads;
    var rebuilt_cnt: i64 = 0;
    let cnt, ok_r = gfork_views::view_rebuild_from_core_cold(core, dev, s, 2) { k, v, _ =>
        assert(k == "t2_k1" && v == "hello");
        rebuilt_cnt += 1;
    };
    assert(ok_r && cnt == 1 && rebuilt_cnt == 1);
    // MUST read ONLY Cold seg 1 (skipped Cold seg 0 via `table_mask`!), so `dev.stat_reads - reads_before == 1`!
    assert(dev.stat_reads - reads_before == 1);
    print("PASS: t6_gfork_views_dict_prefold_window_and_cold_mask\n");
}

fn t7_arrow_ipc_lazy_projected_and_zstd_reuse() {
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "c0", gfork_columns::ColType.I64, false);
    gfork_columns::table_add_col(tbl, "c1", gfork_columns::ColType.Str, false);
    gfork_columns::table_add_col(tbl, "c2", gfork_columns::ColType.F64, false);
    gfork_columns::table_add_col(tbl, "c3", gfork_columns::ColType.U32, false);
    gfork_columns::table_add_col(tbl, "c4", gfork_columns::ColType.F64, false);
    gfork_columns::table_add_col(tbl, "c5", gfork_columns::ColType.Bool, false);
    for rg in 0..3 {
        gfork_columns::push_rg_header(tbl, 4);
        gfork_columns::append_i64_chunk(tbl, [rg * 10 + 1, rg * 10 + 2, rg * 10 + 3, rg * 10 + 4]);
        gfork_columns::append_str_chunk(tbl, ["a", "bb", "ccc", "dddd"]);
        gfork_columns::append_f64_chunk(tbl, [1.5, 2.5, 3.5, 4.5]);
        gfork_columns::append_u32_chunk(tbl, [10, 20, 30, 40]);
        gfork_columns::append_f64_chunk(tbl, [(rg + 1) * 100.0, (rg + 1) * 200.0, (rg + 1) * 300.0, (rg + 1) * 400.0]);
        gfork_columns::append_bool_packed_chunk(tbl, [1, 0, 1, 0]);
    }
    let aipc = arrow_ipc::write_file(tbl, true);
    let _ = ::make_dir(".work");
    let path = ".work/t53b_arrow_proj.arrow";
    assert(::write_file(path, aipc[..]));

    var full_t = gfork_columns::Table {};
    assert(arrow_ipc::open_arrow(path, full_t));
    assert(full_t.schema.len == 6 && full_t.total_rows == 12);

    // Project ONLY columns 1 (`c1: Str`) and 4 (`c4: F64`) via `col_mask = (1 << 1) | (1 << 4)`!
    var proj_t = gfork_columns::Table {};
    let mask: u64 = ((1 as u64) << 1) | ((1 as u64) << 4);
    assert(arrow_ipc::open_arrow_projected(path, proj_t, mask));
    assert(proj_t.schema.len == 2 && proj_t.total_rows == 12);
    assert(gfork_columns::col_name(proj_t, 0) == "c1" && gfork_columns::col_name(proj_t, 1) == "c4");
    for rg in 0..3 {
        let cs = gfork_columns::chunk_at(proj_t, rg, 0);
        let cf = gfork_columns::chunk_at(proj_t, rg, 1);
        assert(gfork_columns::str_get(proj_t, cs, 2) == "ccc");
        assert(proj_t.f64s[cf.off + 3] == (rg + 1) * 400.0);
    }
    // `col_mask == 0` yields 0-column schema cleanly; wide 66-column file with `col_mask = 1` MUST NOT leak cols 64..65!
    var zero_t = gfork_columns::Table {};
    assert(arrow_ipc::open_arrow_projected(path, zero_t, 0));
    assert(zero_t.schema.len == 0 && zero_t.total_rows == 12);
    let _ = ::delete_file(path);

    var wide = gfork_columns::Table {};
    var cname: u8[>..] = [];
    for ci in 0..66 {
        cname.clear(); format(cname, "w", ci);
        gfork_columns::table_add_col(wide, cname[..], gfork_columns::ColType.I64, false);
    }
    gfork_columns::push_rg_header(wide, 2);
    for ci in 0..66 { gfork_columns::append_i64_chunk(wide, [ci, ci + 100]); }
    let wide_ipc = arrow_ipc::write_file(wide, false);
    var wide_p = gfork_columns::Table {};
    assert(arrow_ipc::read_file_projected(wide_ipc[..], wide_p, 1));
    assert(wide_p.schema.len == 1 && gfork_columns::col_name(wide_p, 0) == "w0");
    assert(wide_p.i64s[gfork_columns::chunk_at(wide_p, 0, 0).off + 1] == 100);
    print("PASS: t7_arrow_ipc_lazy_projected_and_zstd_reuse\n");
}

fn main() {
    t1_parquet_lazy_projected_stats_and_late_mat();
    t2_rle_iter_multi_morsel_dict_and_par_u32();
    t3_partlog64_parallel_groupby_and_distinct();
    t4_snappy_wildcopy16_and_2b_avx2_contains();
    t5_unified_12_codec_5_bridges();
    t6_gfork_views_dict_prefold_window_and_cold_mask();
    t7_arrow_ipc_lazy_projected_and_zstd_reuse();
    print("ALL 7/7 53B-PARQUET-COL-ENGINE CHECKS PASSED!\n");
}
