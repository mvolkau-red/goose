// Phase 35 / Stage 35A Track 2 Verification Suite:
//   1. GforkColumns flat-slab immutable 2,048-row row-groups + 128B-aligned `soa struct` morsels
//   2. NaN-safe totalOrder zone maps + SQL `-0.0 == +0.0` canonicalization
//   3. Codecs: FOR+BitPack (1/4/8/13-bit), Hybrid RLE/BitPack, Adaptive Bounded Streaming Dict
//      (1-entry MRU + max_str_len=32 + max_cap=4096 + max_probe=16 -> RAW_VARLEN auto-bailout), Zstd
//   4. Tier B AVX2/SWAR predicate filters == scalar parity + zero-pext compaction + dict-pushed search/regex
//   5. Zero-SQL `par for` morsel aggregations, GroupBy, Inner Hash Join, TopK, and `@monoid` 4x ILP sum
//   6. Zero-ETL Apache Parquet v2 round-trip (UNCOMPRESSED + ZSTD, all 9 ColTypes, nulls, RLE_DICTIONARY,
//      NaN/-0.0, Dec128/U128, multi-row-group, malformed input rejection)
//   7. Zero-ETL Apache Arrow IPC V5 File (`.arrow`) & Stream round-trip (raw + ZSTD BodyCompression,
//      all 9 ColTypes, nulls, strings, Dec128/U128, multi-batch, malformed input rejection)
import std;
import os;
import test;
import regex;
import gfork_columns;
import parquet;
import arrow_ipc;

fn populate_rich_table(tbl: gfork_columns::Table&) {
    gfork_columns::table_reset(tbl);
    gfork_columns::table_add_col(tbl, "id",      gfork_columns::ColType.I64,    false);
    gfork_columns::table_add_col(tbl, "grp",     gfork_columns::ColType.U32,    true);
    gfork_columns::table_add_col(tbl, "i32_v",   gfork_columns::ColType.I32,    true);
    gfork_columns::table_add_col(tbl, "u64_v",   gfork_columns::ColType.U64,    false);
    gfork_columns::table_add_col(tbl, "metric",  gfork_columns::ColType.F32,    true);
    gfork_columns::table_add_col(tbl, "amount",  gfork_columns::ColType.F64,    true);
    gfork_columns::table_add_col(tbl, "flag",    gfork_columns::ColType.Bool,   true);
    gfork_columns::table_add_col(tbl, "region",  gfork_columns::ColType.Str,    true);
    gfork_columns::table_add_col(tbl, "raw_str", gfork_columns::ColType.Str,    false);
    gfork_columns::table_add_col(tbl, "dec128",  gfork_columns::ColType.Dec128, true);

    let sizes: i64[2] = [2048, 317];
    let regions: const u8[:][4] = ["us-east", "eu-west", "ap-south", "us-west"];
    var row_id: i64 = 0;
    for rgi in 0..2 {
        let n = sizes[rgi];
        var ids: i64[>..] = [];
        var grps: u32[>..] = [];
        var i32s: i32[>..] = [];
        var u64s: u64[>..] = [];
        var mets: f32[>..] = [];
        var amts: f64[>..] = [];
        var flgs: u8[>..] = [];
        var regs: const u8[:][>..] = [];
        var raws: const u8[:][>..] = [];
        var decs: U128[>..] = [];
        var vmask: u64[32] = [0; 32];
        for i in 0..n {
            let gid = row_id;
            row_id += 1;
            if (gid % 11) != 3 { vmask[i >> 6] |= (1 as u64) << ((i & 63) as! u64); }
            ids.push(gid - 500);
            grps.push((gid % 8) as! u32);
            i32s.push(((gid * 17) - 10000) as! i32);
            u64s.push((gid as! u64) * 1000003 + 7);
            var mf: f32 = if rgi == 0 { i % 100 } else { 200.0 + (i % 50) };
            var af: f64 = ((gid % 200) - 50);
            if gid == 5 { af = float_text::f64_from_bits(0x8000000000000000); } // -0.0
            if gid == 6 { af = 0.0; }                                           // +0.0
            if gid == 7 { af = float_text::f64_from_bits(0x7FF8000000000001); } // +NaN
            if gid == 8 { mf = float_text::f32_from_bits(0x7FC00001); }         // f32 NaN
            mets.push(mf);
            amts.push(af);
            flgs.push(if (gid & 1) == 0 { 1 } else { 0 });
            regs.push(regions[gid % 4]);
            if i == 0 { raws.push("this-string-exceeds-32-bytes-to-trigger-raw-varlen-bailout"); }
            else { raws.push(regions[(gid + 1) % 4]); }
            decs.push(U128 { lo: (gid as! u64) * 999983, hi: (gid as! u64) + 1 });
        }
        gfork_columns::push_rg_header(tbl, n);
        gfork_columns::append_i64_chunk(tbl, ids[..]);
        gfork_columns::append_u32_chunk(tbl, grps[..], vmask[..], true);
        gfork_columns::append_i32_chunk(tbl, i32s[..], vmask[..], true);
        gfork_columns::append_u64_chunk(tbl, u64s[..]);
        gfork_columns::append_f32_chunk(tbl, mets[..], vmask[..], true);
        gfork_columns::append_f64_chunk(tbl, amts[..], vmask[..], true);
        gfork_columns::append_bool_chunk(tbl, flgs[..], vmask[..], true);
        gfork_columns::append_str_chunk(tbl, regs[..], vmask[..], true);
        gfork_columns::append_str_chunk(tbl, raws[..], [], false);
        gfork_columns::append_dec128_chunk(tbl, decs[..], vmask[..], true);
    }
}

fn tables_bit_equal(a: const gfork_columns::Table&, b: const gfork_columns::Table&) -> bool {
    if a.total_rows != b.total_rows || a.schema.len != b.schema.len ||
       a.rg_rows.len != b.rg_rows.len { return false; }
    for ci in 0..a.schema.len {
        if a.schema[ci].col_type != b.schema[ci].col_type { return false; }
        if a.schema[ci].nullable != b.schema[ci].nullable { return false; }
        if compare(gfork_columns::col_name(a, ci), gfork_columns::col_name(b, ci)) != 0 { return false; }
    }
    for rgi in 0..a.rg_rows.len {
        let nrows = a.rg_rows[rgi];
        if nrows != b.rg_rows[rgi] { return false; }
        for ci in 0..a.schema.len {
            let ca = gfork_columns::chunk_at(a, rgi, ci);
            let cb = gfork_columns::chunk_at(b, rgi, ci);
            for r in 0..nrows {
                let va = gfork_columns::chunk_is_valid(a, ca, r);
                let vb = gfork_columns::chunk_is_valid(b, cb, r);
                if va != vb { return false; }
                if !va { continue; }
                match a.schema[ci].col_type {
                    .Bool => { if a.bools[ca.off + r] != b.bools[cb.off + r] { return false; } },
                    .I32  => { if a.i32s[ca.off + r] != b.i32s[cb.off + r] { return false; } },
                    .U32  => { if a.u32s[ca.off + r] != b.u32s[cb.off + r] { return false; } },
                    .I64  => { if a.i64s[ca.off + r] != b.i64s[cb.off + r] { return false; } },
                    .U64  => { if a.u64s[ca.off + r] != b.u64s[cb.off + r] { return false; } },
                    .F32  => {
                        if float_text::f32_to_bits(a.f32s[ca.off + r]) != float_text::f32_to_bits(b.f32s[cb.off + r]) { return false; }
                    },
                    .F64  => {
                        if float_text::f64_to_bits(a.f64s[ca.off + r]) != float_text::f64_to_bits(b.f64s[cb.off + r]) { return false; }
                    },
                    .Str  => {
                        if compare(gfork_columns::str_get(a, ca, r), gfork_columns::str_get(b, cb, r)) != 0 { return false; }
                    },
                    .Dec128 => {
                        if !u128_eq(a.decs[ca.off + r], b.decs[cb.off + r]) { return false; }
                    },
                }
            }
        }
    }
    return true;
}

fn test_codecs_and_dict(s: test::Suite&) {
    var v1: u32[>..] = [];
    var v4: u32[>..] = [];
    var v8: u32[>..] = [];
    var v13: u32[>..] = [];
    for i in 0..517 {
        v1.push(1000 + ((i & 1) as! u32));
        v4.push(50000 + ((i * 7 % 16) as! u32));
        v8.push(900000 + ((i * 13 % 256) as! u32));
        v13.push(4000000 + ((i * 37 % 8000) as! u32));
    }
    var enc: u8[>..] = [];
    var dec: u32[>..] = [];
    var for_ok = true;
    gfork_columns::encode_for_u32(v1[..], enc);
    if !gfork_columns::decode_for_u32(enc[..], dec) || dec.len != v1.len { for_ok = false; }
    for i in 0..v1.len { if dec[i] != v1[i] { for_ok = false; } }
    enc.clear(); gfork_columns::encode_for_u32(v4[..], enc);
    if !gfork_columns::decode_for_u32(enc[..], dec) || dec.len != v4.len { for_ok = false; }
    for i in 0..v4.len { if dec[i] != v4[i] { for_ok = false; } }
    enc.clear(); gfork_columns::encode_for_u32(v8[..], enc);
    if !gfork_columns::decode_for_u32(enc[..], dec) || dec.len != v8.len { for_ok = false; }
    for i in 0..v8.len { if dec[i] != v8[i] { for_ok = false; } }
    enc.clear(); gfork_columns::encode_for_u32(v13[..], enc);
    if !gfork_columns::decode_for_u32(enc[..], dec) || dec.len != v13.len { for_ok = false; }
    for i in 0..v13.len { if dec[i] != v13[i] { for_ok = false; } }
    test::check(s, "codec_for_bitpack_1_4_8_13bit", for_ok);

    var rle_in: u32[>..] = [];
    for _ in 0..40 { rle_in.push(3); }
    for i in 0..25 { rle_in.push((i % 7) as! u32); }
    for _ in 0..64 { rle_in.push(0); }
    for i in 0..11 { rle_in.push((i % 5) as! u32); }
    var rle_enc: u8[>..] = [];
    gfork_columns::encode_rle_hybrid(rle_in[..], 3, rle_enc);
    var rle_dec: u32[>..] = [];
    rle_dec.resize(rle_in.len, 99);
    let rle_ok = gfork_columns::decode_rle_hybrid(rle_enc[..], 3, rle_in.len, rle_dec[..]);
    var rle_eq = rle_ok;
    for i in 0..rle_in.len { if rle_dec[i] != rle_in[i] { rle_eq = false; } }
    test::check(s, "codec_hybrid_rle_bitpack_roundtrip", rle_eq);

    var pool = gfork_columns::DictPool {};
    gfork_columns::dict_pool_init(pool);
    let c0 = gfork_columns::dict_intern(pool, "alpha");
    let c1 = gfork_columns::dict_intern(pool, "alpha");
    let c2 = gfork_columns::dict_intern(pool, "beta");
    test::check(s, "dict_pool_mru_and_intern", c0 == 0 && c1 == 0 && c2 == 1 && !pool.bailed);
    let c_long = gfork_columns::dict_intern(pool, "012345678901234567890123456789012");
    test::check(s, "dict_pool_max_str_len_32_bailout", c_long == -1 && pool.bailed);

    var pool2 = gfork_columns::DictPool {};
    gfork_columns::dict_pool_init(pool2);
    var bailed_cap = false;
    var tmp_s: u8[8] = ['k', '0', '0', '0', '0', '0', '0', '0'];
    for i in 0..4200 {
        tmp_s[1] = ('a' + ((i >> 0) & 15)) as! u8;
        tmp_s[2] = ('a' + ((i >> 4) & 15)) as! u8;
        tmp_s[3] = ('a' + ((i >> 8) & 15)) as! u8;
        tmp_s[4] = ('a' + ((i >> 12) & 15)) as! u8;
        if gfork_columns::dict_intern(pool2, tmp_s[..]) < 0 {
            bailed_cap = true;
            break;
        }
    }
    test::check(s, "dict_pool_max_cap_4096_bailout", bailed_cap && pool2.bailed && pool2.dict_count <= 4096);

    // Edge cases: bitpack/bitunpack bw=0, bw=32, count=0; sel_or mismatched lengths;
    // malformed decode_for_u32 OOM bomb & decode_rle_hybrid overflow bombs.
    var bp_buf: u8[>..] = [];
    var bp_in32: u32[5] = [0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF];
    var bp_out32: u32[5] = [9, 9, 9, 9, 9];
    gfork_columns::bitpack_u32(bp_in32[..], 32, bp_buf);
    var bp_pos: i64 = 0;
    let ok_bw32 = gfork_columns::bitunpack_u32(bp_buf[..], bp_pos, 5, 32, bp_out32[..]);
    var ok_bp_edge = ok_bw32 && bp_pos == 20;
    for i in 0..5 { if bp_out32[i] != bp_in32[i] { ok_bp_edge = false; } }
    bp_pos = 0;
    let ok_bw0 = gfork_columns::bitunpack_u32(bp_buf[..], bp_pos, 5, 0, bp_out32[..]);
    if !ok_bw0 || bp_out32[0] != 0 || bp_out32[4] != 0 { ok_bp_edge = false; }
    let ok_cnt0 = gfork_columns::bitunpack_u32(bp_buf[..], bp_pos, 0, 8, bp_out32[..]);
    if !ok_cnt0 { ok_bp_edge = false; }
    test::check(s, "bitpack_edge_bw0_bw32_cnt0", ok_bp_edge);

    let sm_a = gfork_columns::sel_all(100);
    let sm_b = gfork_columns::sel_all(70);
    let sm_or = gfork_columns::sel_or(sm_a, sm_b);
    test::check(s, "sel_or_mismatched_len_masks_tail", sm_or.len == 70 && gfork_columns::sel_count(sm_or) == 70);

    var for_bomb: u8[9] = [0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 1];
    var for_bomb0: u8[9] = [0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0];
    var bad_for_out: u32[>..] = [];
    let ok_for_bomb = !gfork_columns::decode_for_u32(for_bomb[..], bad_for_out) &&
                      !gfork_columns::decode_for_u32(for_bomb0[..], bad_for_out);
    // RLE run = INT64_MAX (ULEB128 = 0xFE 0xFF..0xFF 0x01) after 1 written element & huge groups overflow
    var rle_run_bomb: u8[>..] = [2, 1, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 1];
    var rle_grp_bomb: u8[>..] = [0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x40];
    var rle_bad_dst: u32[8] = [0; 8];
    let ok_rle_run = gfork_columns::decode_rle_hybrid(rle_run_bomb[..], 1, 8, rle_bad_dst[..]);
    let ok_rle_grp = gfork_columns::decode_rle_hybrid(rle_grp_bomb[..], 1, 8, rle_bad_dst[..]);
    var uleb_pos: i64 = 0;
    var uleb_over: u8[10] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
    let _, uleb_ok = gfork_columns::read_uleb128(uleb_over[..], uleb_pos);
    test::check(s, "codecs_reject_oom_and_overflow_bombs",
                ok_for_bomb && ok_rle_run && rle_bad_dst[7] == 1 && !ok_rle_grp && !uleb_ok);
}

fn test_filters_zonemaps_and_par_exec(s: test::Suite&, tbl: const gfork_columns::Table&) {
    let c_reg0 = gfork_columns::chunk_at(tbl, 0, 7);
    let c_raw0 = gfork_columns::chunk_at(tbl, 0, 8);
    test::check(s, "str_col_selected_dict", c_reg0.codec == gfork_columns::Codec.Dict);
    test::check(s, "str_col_bailed_raw_varlen", c_raw0.codec == gfork_columns::Codec.RawVarlen);

    let amt_c = gfork_columns::chunk_at(tbl, 0, 5);
    test::check(s, "zonemap_tracks_nan_separately", amt_c.zone.has_nan && amt_c.zone.non_null_count > 0);
    let m_eq0 = gfork_columns::filter_eq_f64(tbl, amt_c, 0.0);
    test::check(s, "filter_eq_f64_matches_neg0_and_pos0",
                gfork_columns::sel_get(m_eq0, 5) && gfork_columns::sel_get(m_eq0, 6) &&
                !gfork_columns::sel_get(m_eq0, 7));

    let met0 = gfork_columns::chunk_at(tbl, 0, 4);
    let met1 = gfork_columns::chunk_at(tbl, 1, 4);
    test::check(s, "zonemap_prunes_rg0_metric_gt_150",
                !gfork_columns::zone_may_match_gt(met0.zone, gfork_columns::f32_to_zone_u64(150.0)));
    test::check(s, "zonemap_keeps_rg1_metric_gt_150",
                gfork_columns::zone_may_match_gt(met1.zone, gfork_columns::f32_to_zone_u64(150.0)));

    let grp0 = gfork_columns::chunk_at(tbl, 0, 1);
    let m_u32 = gfork_columns::filter_gt_u32(tbl, grp0, 4);
    var exp_u32: u32[>..] = [];
    for r in 0..grp0.len {
        if gfork_columns::chunk_is_valid(tbl, grp0, r) && tbl.u32s[grp0.off + r] > 4 {
            exp_u32.push(tbl.u32s[grp0.off + r]);
        }
    }
    var cmp_u32: u32[>..] = [];
    cmp_u32.resize(grp0.len, 0);
    let cn = gfork_columns::compact_col_u32(tbl, grp0, m_u32, cmp_u32[..]);
    var ok_cmp = cn == exp_u32.len && gfork_columns::sel_count(m_u32) == exp_u32.len;
    for i in 0..cn { if cmp_u32[i] != exp_u32[i] { ok_cmp = false; } }
    test::check(s, "simd_filter_gt_u32_and_compact_parity", ok_cmp);

    var idx_out: u32[2048] = [0; 2048];
    let ni = gfork_columns::sel_to_indices(m_u32, idx_out[..]);
    test::eq_i64(s, "sel_to_indices_count", ni, cn);

    let m_reg_eq = gfork_columns::filter_str_eq(tbl, c_reg0, "eu-west");
    let m_reg_ct = gfork_columns::filter_str_contains(tbl, c_reg0, "west");
    let re = regex::compile("^(us|eu)-west$");
    let m_reg_re = gfork_columns::filter_str_regex(tbl, c_reg0, re);
    var exp_eq: i64 = 0;
    var exp_west: i64 = 0;
    for r in 0..c_reg0.len {
        if gfork_columns::chunk_is_valid(tbl, c_reg0, r) {
            let sv = gfork_columns::str_get(tbl, c_reg0, r);
            if compare(sv, "eu-west") == 0 { exp_eq += 1; }
            if find_bytes(sv, "west") >= 0 { exp_west += 1; }
        }
    }
    test::eq_i64(s, "dict_filter_str_eq", gfork_columns::sel_count(m_reg_eq), exp_eq);
    test::eq_i64(s, "dict_filter_str_contains", gfork_columns::sel_count(m_reg_ct), exp_west);
    test::eq_i64(s, "dict_filter_str_regex", gfork_columns::sel_count(m_reg_re), exp_west);

    let m_raw_ct = gfork_columns::filter_str_contains(tbl, c_raw0, "bailout");
    test::eq_i64(s, "raw_varlen_filter_contains", gfork_columns::sel_count(m_raw_ct), 1);

    let u64_0 = gfork_columns::chunk_at(tbl, 0, 3);
    var exp_sum64: u64 = 0;
    for v in tbl.u64s[u64_0.off..u64_0.off + u64_0.len] { exp_sum64 += v; }
    test::check(s, "monoid_4x_sum_u64_chunk",
                gfork_columns::sum_u64_chunk_ilp(tbl.u64s[u64_0.off..u64_0.off + u64_0.len]) == exp_sum64);

    let psum, pcnt = gfork_columns::par_filter_sum_f64(tbl, 5, 80.0, 5);
    var esum: f64 = 0.0;
    var ecnt: i64 = 0;
    for rgi in 0..tbl.rg_rows.len {
        let ac = gfork_columns::chunk_at(tbl, rgi, 5);
        for r in 0..ac.len {
            if gfork_columns::chunk_is_valid(tbl, ac, r) && tbl.f64s[ac.off + r] > 80.0 {
                esum += tbl.f64s[ac.off + r];
                ecnt += 1;
            }
        }
    }
    test::check(s, "par_filter_sum_f64_exact", pcnt == ecnt && abs(psum - esum) < 1e-6);

    var gsums: f64[>..] = [];
    var gcnts: i64[>..] = [];
    gfork_columns::par_filter_groupby_u32_f64(tbl, 4, 150.0, 1, 8, 5, gsums, gcnts);
    var gcnt_total: i64 = 0;
    var gsum_total: f64 = 0.0;
    for g in 0..8 { gcnt_total += gcnts[g]; gsum_total += gsums[g]; }
    var egcnt: i64 = 0;
    var egsum: f64 = 0.0;
    let grp1 = gfork_columns::chunk_at(tbl, 1, 1);
    let amt1 = gfork_columns::chunk_at(tbl, 1, 5);
    for r in 0..met1.len {
        if gfork_columns::chunk_is_valid(tbl, met1, r) && tbl.f32s[met1.off + r] > 150.0 &&
           gfork_columns::chunk_is_valid(tbl, grp1, r) && gfork_columns::chunk_is_valid(tbl, amt1, r) {
            egcnt += 1;
            egsum += tbl.f64s[amt1.off + r];
        }
    }
    test::check(s, "par_filter_groupby_with_zone_prune", gcnt_total == egcnt && abs(gsum_total - egsum) < 1e-6);

    var soa_tbl = gfork_columns::SoaMorselTable {};
    for rgi in 0..tbl.rg_rows.len {
        let gc = gfork_columns::chunk_at(tbl, rgi, 1);
        let mc = gfork_columns::chunk_at(tbl, rgi, 4);
        let ac = gfork_columns::chunk_at(tbl, rgi, 5);
        var grps: u32[>..] = [];
        var mets: f32[>..] = [];
        var vals: f64[>..] = [];
        for r in 0..gc.len {
            grps.push(tbl.u32s[gc.off + r]);
            mets.push(if gfork_columns::chunk_is_valid(tbl, mc, r) { tbl.f32s[mc.off + r] } else { -1.0 });
            vals.push(if gfork_columns::chunk_is_valid(tbl, ac, r) { tbl.f64s[ac.off + r] } else { 0.0 });
        }
        gfork_columns::append_soa_morsel(soa_tbl, grps[..], mets[..], vals[..]);
    }
    var ssums: f64[>..] = [];
    var scnts: i64[>..] = [];
    gfork_columns::par_soa_filter_groupby(soa_tbl, 150.0, 8, ssums, scnts);
    var scnt: i64 = 0;
    for g in 0..8 { scnt += scnts[g]; }
    test::check(s, "par_soa_morsel_groupby_zone_prune", scnt >= egcnt && scnt > 0);

    var dim = gfork_columns::Table {};
    gfork_columns::table_add_col(dim, "k", gfork_columns::ColType.I64, false);
    gfork_columns::push_rg_header(dim, 4);
    gfork_columns::append_i64_chunk(dim, [-500, 0, 0, 999999]);
    let matches = gfork_columns::par_hash_join_i64(tbl, 0, dim, 0);
    test::eq_i64(s, "par_hash_join_i64_with_dups", matches.len, 3);

    var top10: i64[>..] = [];
    gfork_columns::topk_rows_f64(tbl, 5, 10, top10);
    var top_ok = top10.len == 10;
    var prev_v: f64 = 1e300;
    for r in top10 {
        let rgi = if r < 2048 { 0 } else { 1 };
        let loc = if r < 2048 { r } else { r - 2048 };
        let c5 = gfork_columns::chunk_at(tbl, rgi, 5);
        if !gfork_columns::chunk_is_valid(tbl, c5, loc) { top_ok = false; }
        else {
            let v = tbl.f64s[c5.off + loc];
            if v != v || v > prev_v { top_ok = false; }
            prev_v = v;
        }
    }
    test::check(s, "topk_rows_f64_skips_null_nan_desc", top_ok);

    // GroupBy edge cases: num_groups <= 0 and multi-tile num_groups = 13 (> 8)
    var neg_s: f64[>..] = [];
    var neg_c: i64[>..] = [];
    gfork_columns::par_filter_groupby_u32_f64(tbl, 4, 150.0, 1, -3, 5, neg_s, neg_c);
    gfork_columns::par_soa_filter_groupby(soa_tbl, 150.0, 0, neg_s, neg_c);
    var mt_tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(mt_tbl, "g", gfork_columns::ColType.U32, false);
    gfork_columns::table_add_col(mt_tbl, "p", gfork_columns::ColType.F32, false);
    gfork_columns::table_add_col(mt_tbl, "v", gfork_columns::ColType.F64, false);
    gfork_columns::push_rg_header(mt_tbl, 13);
    var mg: u32[13] = [0; 13];
    var mp: f32[13] = [10.0; 13];
    var mv: f64[13] = [0.0; 13];
    for i in 0..13 { mg[i] = i as! u32; mv[i] = i + 1; }
    gfork_columns::append_u32_chunk(mt_tbl, mg[..]);
    gfork_columns::append_f32_chunk(mt_tbl, mp[..]);
    gfork_columns::append_f64_chunk(mt_tbl, mv[..]);
    var mt_s: f64[>..] = [];
    var mt_c: i64[>..] = [];
    gfork_columns::par_filter_groupby_u32_f64(mt_tbl, 1, 5.0, 0, 13, 2, mt_s, mt_c);
    var mt_ok = neg_s.len == 0 && neg_c.len == 0 && mt_s.len == 13 && mt_c.len == 13;
    for i in 0..13 { if mt_c[i] != 1 || mt_s[i] != i + 1 { mt_ok = false; } }
    test::check(s, "groupby_neg_groups_and_multitile_13", mt_ok);
}

fn test_parquet_and_arrow_ipc(s: test::Suite&, tbl: const gfork_columns::Table&) {
    var out_t = gfork_columns::Table {};

    let pq_raw = parquet::write_table(tbl, false);
    test::check(s, "parquet_raw_magic",
                pq_raw.len >= 12 && pq_raw[0] == 'P' && pq_raw[3] == '1' &&
                pq_raw[pq_raw.len - 4] == 'P' && pq_raw[pq_raw.len - 1] == '1');
    let ok_pq_raw = parquet::read_table(pq_raw[..], out_t);
    test::check(s, "parquet_v2_uncompressed_roundtrip", ok_pq_raw && tables_bit_equal(tbl, out_t));

    let pq_zstd = parquet::write_table(tbl, true);
    let ok_pq_zstd = parquet::read_table(pq_zstd[..], out_t);
    test::check(s, "parquet_v2_zstd_roundtrip", ok_pq_zstd && tables_bit_equal(tbl, out_t));
    test::check(s, "parquet_v2_zstd_shrinks", pq_zstd.len < pq_raw.len);

    let bad_pq1 = parquet::read_table("NOT_PARQUET", out_t);
    let bad_pq2 = parquet::read_table(pq_raw[0..16], out_t);
    test::check(s, "parquet_rejects_malformed", !bad_pq1 && !bad_pq2);

    let ar_file = arrow_ipc::write_file(tbl, false);
    test::check(s, "arrow_file_magic",
                ar_file.len >= 22 && ar_file[0] == 'A' && ar_file[5] == '1' &&
                ar_file[ar_file.len - 6] == 'A' && ar_file[ar_file.len - 1] == '1');
    let ok_af = arrow_ipc::read_file(ar_file[..], out_t);
    test::check(s, "arrow_ipc_file_raw_roundtrip", ok_af && tables_bit_equal(tbl, out_t));

    let ar_file_z = arrow_ipc::write_file(tbl, true);
    let ok_afz = arrow_ipc::read_file(ar_file_z[..], out_t);
    test::check(s, "arrow_ipc_file_zstd_roundtrip", ok_afz && tables_bit_equal(tbl, out_t));
    test::check(s, "arrow_ipc_file_zstd_shrinks", ar_file_z.len < ar_file.len);

    let ar_stream = arrow_ipc::write_stream(tbl, false);
    let ok_as = arrow_ipc::read_stream(ar_stream[..], out_t);
    test::check(s, "arrow_ipc_stream_raw_roundtrip", ok_as && tables_bit_equal(tbl, out_t));

    let ar_stream_z = arrow_ipc::write_stream(tbl, true);
    let ok_asz = arrow_ipc::read_stream(ar_stream_z[..], out_t);
    test::check(s, "arrow_ipc_stream_zstd_roundtrip", ok_asz && tables_bit_equal(tbl, out_t));

    let bad_af = arrow_ipc::read_file("ARROW1_CORRUPT_DATA_BYTES", out_t);
    let bad_as = arrow_ipc::read_stream("NOT_A_STREAM", out_t);
    test::check(s, "arrow_ipc_rejects_malformed", !bad_af && !bad_as);

    // Edge cases: empty table (0 RGs), 0-row RG/batch, all-null Str + Bool (raw & Zstd)
    var empty_t = gfork_columns::Table {};
    gfork_columns::table_add_col(empty_t, "a", gfork_columns::ColType.I64, false);
    gfork_columns::table_add_col(empty_t, "s", gfork_columns::ColType.Str, true);
    var edge_ok = true;
    for use_z in [false, true] {
        let epq = parquet::write_table(empty_t, use_z);
        if !parquet::read_table(epq[..], out_t) || !tables_bit_equal(empty_t, out_t) { edge_ok = false; }
        let eaf = arrow_ipc::write_file(empty_t, use_z);
        if !arrow_ipc::read_file(eaf[..], out_t) || !tables_bit_equal(empty_t, out_t) { edge_ok = false; }
        let eas = arrow_ipc::write_stream(empty_t, use_z);
        if !arrow_ipc::read_stream(eas[..], out_t) || !tables_bit_equal(empty_t, out_t) { edge_ok = false; }
    }
    var null_t = gfork_columns::Table {};
    gfork_columns::table_add_col(null_t, "b", gfork_columns::ColType.Bool, true);
    gfork_columns::table_add_col(null_t, "s", gfork_columns::ColType.Str, true);
    gfork_columns::push_rg_header(null_t, 0);
    gfork_columns::append_bool_chunk(null_t, [], [], false);
    gfork_columns::append_str_chunk(null_t, [], [], false);
    gfork_columns::push_rg_header(null_t, 4);
    var zmask: u64[1] = [0];
    var zbools: u8[4] = [0, 0, 0, 0];
    var zstrs: const u8[:][4] = ["", "", "", ""];
    gfork_columns::append_bool_chunk(null_t, zbools[..], zmask[..], true);
    gfork_columns::append_str_chunk(null_t, zstrs[..], zmask[..], true);
    for use_z in [false, true] {
        let npq = parquet::write_table(null_t, use_z);
        if !parquet::read_table(npq[..], out_t) || !tables_bit_equal(null_t, out_t) { edge_ok = false; }
        let naf = arrow_ipc::write_file(null_t, use_z);
        if !arrow_ipc::read_file(naf[..], out_t) || !tables_bit_equal(null_t, out_t) { edge_ok = false; }
        let nas = arrow_ipc::write_stream(null_t, use_z);
        if !arrow_ipc::read_stream(nas[..], out_t) || !tables_bit_equal(null_t, out_t) { edge_ok = false; }
    }
    test::check(s, "parquet_and_arrow_empty_0row_allnull_roundtrip", edge_ok);

    // Malformed P0 DoS / overflow payload rejection tests:
    // 1. Parquet Thrift footer containing unknown field 9: LIST<BOOL> with count = 0x7FFFFFFFFFFFFFFF
    var pq_dos: u8[>..] = ['P', 'A', 'R', '1'];
    let dos_fstart = pq_dos.len;
    pq_dos.push(0x99); // delta=9, type=CT_LIST(9)
    pq_dos.push(0xF1); // size=15 (read varint), etype=CT_BOOL_TRUE(1)
    for _ in 0..8 { pq_dos.push(0xFF); }
    pq_dos.push(0x7F); // varint = 0x7FFFFFFFFFFFFFFF
    pq_dos.push(0x00); // struct stop
    let dos_flen = (pq_dos.len - dos_fstart) as! u32;
    pq_dos.push((dos_flen & 0xFF) as! u8); pq_dos.push(((dos_flen >> 8) & 0xFF) as! u8);
    pq_dos.push(0); pq_dos.push(0);
    pq_dos.push('P'); pq_dos.push('A'); pq_dos.push('R'); pq_dos.push('1');
    let rej_pq_dos = !parquet::read_table(pq_dos[..], out_t);
    // 2. Arrow IPC Zstd huge ulen bomb (ulen = 0x7FFFFFFFFFFFFFFF in first RecordBatch body) & duplicate Schema
    var ar_z_bomb: u8[>..] = [];
    for b in ar_stream_z { ar_z_bomb.push(b); }
    let sm_len: i64 = ar_z_bomb[4] | ((ar_z_bomb[5] as i64) << 8) |
                      ((ar_z_bomb[6] as i64) << 16) | ((ar_z_bomb[7] as i64) << 24);
    let b_hdr = 8 + sm_len;
    let bm_len: i64 = ar_z_bomb[b_hdr + 4] | ((ar_z_bomb[b_hdr + 5] as i64) << 8) |
                      ((ar_z_bomb[b_hdr + 6] as i64) << 16) | ((ar_z_bomb[b_hdr + 7] as i64) << 24);
    let b_body = b_hdr + 8 + bm_len;
    for k in 0..7 { ar_z_bomb[b_body + k] = 0xFF; }
    ar_z_bomb[b_body + 7] = 0x7F; // ulen = INT64_MAX -> must reject (0 OOM, 0 overflow!)
    let rej_ar_bomb = !arrow_ipc::read_stream(ar_z_bomb[..], out_t);
    let rej_ar_dup_sch = !arrow_ipc::read_stream(str(ar_stream[..ar_stream.len - 8], ar_stream[..]), out_t);
    test::check(s, "parquet_list_bool_dos_and_arrow_bomb_dup_rejected", rej_pq_dos && rej_ar_bomb && rej_ar_dup_sch);

    let argv = args();
    if argv.len >= 3 && compare(argv[1], "--dump-dir") == 0 {
        let dir = argv[2];
        let _ = write_file(str(dir, "/sample_raw.parquet"), pq_raw[..]);
        let _ = write_file(str(dir, "/sample_zstd.parquet"), pq_zstd[..]);
        let _ = write_file(str(dir, "/sample_raw.arrow"), ar_file[..]);
        let _ = write_file(str(dir, "/sample_zstd.arrow"), ar_file_z[..]);
        let _ = write_file(str(dir, "/sample_raw.arrows"), ar_stream[..]);
        let _ = write_file(str(dir, "/sample_zstd.arrows"), ar_stream_z[..]);
    }
    if argv.len >= 3 && compare(argv[1], "--verify-external") == 0 {
        let dir = argv[2];
        let pa_pq, ok1 = read_file(str(dir, "/pyarrow_v2.parquet"));
        test::check(s, "read_pyarrow_parquet_v2", ok1 && parquet::read_table(pa_pq[..], out_t) && tables_bit_equal(tbl, out_t));
        let pa_af, ok2 = read_file(str(dir, "/pyarrow_file.arrow"));
        test::check(s, "read_pyarrow_arrow_file", ok2 && arrow_ipc::read_file(pa_af[..], out_t) && tables_bit_equal(tbl, out_t));
        let pa_as, ok3 = read_file(str(dir, "/pyarrow_stream.arrows"));
        test::check(s, "read_pyarrow_arrow_stream", ok3 && arrow_ipc::read_stream(pa_as[..], out_t) && tables_bit_equal(tbl, out_t));
    }
}

fn main() {
    var s = test::begin();
    test_codecs_and_dict(s);
    var tbl = gfork_columns::Table {};
    populate_rich_table(tbl);
    test_filters_zonemaps_and_par_exec(s, tbl);
    test_parquet_and_arrow_ipc(s, tbl);
    if test::finish(s, "phase35a_track2") != 0 { exit(1); }
}
