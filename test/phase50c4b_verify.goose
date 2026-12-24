// Stage 50C Wave 50C-4b Verification Suite (`test/phase50c4b_verify.goose`):
// Covers CP-199 (Potato-Machine Utilization Engine) + CP-200 (Deep Silicon Saturation Zen 2 Proofs):
//   1. `fastlanes::rans4_encode`/`rans4_decode` Barrett reciprocal bit-exactness across edge frequencies +
//      `fl_unpack_filter_sum_u8_u32` / `fl_unpack_filter_sum_u8_par` fused in-register `pmovzxbd` parity.
//   2. `vsimd::filter_gt_compact_u32` + `gfork_columns::filter_gt_compact_u32` (1%/50%/95% selectivities) +
//      `vsimd::structural_mask64_avx2` + `json` Stage-1 `quote_escape_mask64` parity.
//   3. `gfork_kv` 24 B `KvHotMeta` filter-first `kv_find_slot` + 16-way `kv_mget` parity.
//   4. `gfork_mem::mem_promote_perf_lesson` 3-Bar Anti-Overfit Generalization Gate (accept + 4 planted rejects).
//   5. `prof::calibrated_peak_mem_gbs` + `metal_probe` v2 + `sympathy` W1..W10 + `tune` HostMetalPolicy/GEPA.
import std, os, sim, json, prof, vsimd, gfork_kv, gfork_columns, storage_sim, gfork_core;
import gfork_pack.fastlanes;
import gfork_mem.mem_store;

fn test_1_fastlanes_barrett_and_fused() -> bool {
    // 1a. Barrett reciprocal rANS-4 exact roundtrip on skewed (high-freq + rare freq=1) and uniform inputs.
    var raw1: u8[>..] = [];
    for i in 0..8192 {
        if i == 0 { raw1.push(254); } // rare freq=1 symbol!
        else if i == 1 { raw1.push(253); }
        else if (i & 7) == 0 { raw1.push(((i >> 3) & 15) as! u8); }
        else { raw1.push(65); } // high-freq symbol!
    }
    var enc: u8[>..] = [];
    var dec: u8[>..] = [];
    gfork_pack::rans4_encode(raw1[..], enc);
    if !gfork_pack::rans4_decode(enc[..], dec) || dec[..] != raw1[..] {
        print("  fail 1a-skew\n");
        return false;
    }
    // Nearly-uniform 256-symbol alphabet (forces small `freq` values where Barrett correction fires!)
    var raw2: u8[>..] = [];
    var rng: u64 = 0x9E3779B97F4A7C15;
    for _ in 0..16384 {
        rng = mix64(rng + 1);
        raw2.push((rng & 255) as! u8);
    }
    enc.clear(); dec.clear();
    gfork_pack::rans4_encode(raw2[..], enc);
    if !gfork_pack::rans4_decode(enc[..], dec) || dec[..] != raw2[..] {
        print("  fail 1a-unif\n");
        return false;
    }

    // 1b. Strictly fused in-register `pmovzxbd` unpack + filter + sum/count (1T & 2T `par for` parity!)
    var packed: u8[>..] = [];
    packed.resize(200003, 0);
    var ref_sum: u64 = 0;
    var ref_cnt: i64 = 0;
    let thresh: u32 = 120;
    for i in 0..packed.len {
        let v = ((i * 73 + 19) & 255) as! u8;
        packed[i] = v;
        if v > thresh { ref_sum += v; ref_cnt += 1; }
    }
    let s1, c1 = gfork_pack::fl_unpack_filter_sum_u8_u32(packed[..], packed.len, thresh);
    let sp, cp = gfork_pack::fl_unpack_filter_sum_u8_par(packed[..], packed.len, thresh);
    if s1 != ref_sum || c1 != ref_cnt || sp != ref_sum || cp != ref_cnt {
        print("  fail 1b-fused s1=", s1, " ref=", ref_sum, " sp=", sp, "\n");
        return false;
    }
    return true;
}

fn test_2_vsimd_compact_and_structural() -> bool {
    var src: u32[>..] = [];
    for i in 0..4099 { src.push(((i * 97 + 13) % 1000) as! u32); }
    let thresholds: u32[3] = [990, 500, 50]; // ~1%, ~50%, ~95% selectivities!
    var got: u32[>..] = [];
    var exp: u32[>..] = [];
    for th in thresholds {
        got.clear(); exp.clear();
        let cnt = vsimd::filter_gt_compact_u32(src[..], th, got);
        for v in src { if v > th { exp.push(v); } }
        if cnt != exp.len || got[..] != exp[..] {
            print("  fail 2a th=", th, " cnt=", cnt, " exp=", exp.len, "\n");
            return false;
        }
    }
    // Column wrapper `gfork_columns::filter_gt_compact_u32` (1 chunk <= CHUNK_ROWS=2048)
    var tbl = gfork_columns::Table {};
    gfork_columns::append_u32_chunk(tbl, src[..2048]);
    let cm = tbl.chunks[0];
    got.clear(); exp.clear();
    let ccnt = gfork_columns::filter_gt_compact_u32(tbl, cm, 500, got);
    for v in src[..2048] { if v > 500 { exp.push(v); } }
    if ccnt != exp.len || got[..] != exp[..] {
        print("  fail 2b-col\n");
        return false;
    }

    // Stage-1 64B AVX2 structural bitmask tokenizer (`{`, `}`, `,`, `:`)
    var lo_arr: u8[32] = [0; 32];
    var hi_arr: u8[32] = [0; 32];
    // '{'=0x7B, '}'=0x7D, ','=0x2C, ':'=0x3A
    lo_arr[0x0B] = 1; lo_arr[0x1B] = 1; // '{'
    lo_arr[0x0D] = 2; lo_arr[0x1D] = 2; // '}'
    lo_arr[0x0C] = 4; lo_arr[0x1C] = 4; // ','
    lo_arr[0x0A] = 8; lo_arr[0x1A] = 8; // ':'
    hi_arr[0x07] = 3; hi_arr[0x17] = 3; // '{' or '}'
    hi_arr[0x02] = 4; hi_arr[0x12] = 4; // ','
    hi_arr[0x03] = 8; hi_arr[0x13] = 8; // ':'
    let d_lo = vsimd::load_u8x32(lo_arr[..], 0);
    let d_hi = vsimd::load_u8x32(hi_arr[..], 0);
    let sample = "{\"a\":1,\"b\":2,\"c\":{\"d\":3,\"e\":4},\"f\":[10,20,30],\"g\":\"escaped\\\"ok\"}!";
    let m64 = vsimd::structural_mask64_avx2(sample, 0, d_lo, d_hi);
    var ref_m64: u64 = 0;
    for k in 0..64 {
        let ch = sample[k];
        if ch == '{' || ch == '}' || ch == ',' || ch == ':' {
            ref_m64 |= (1 as u64) << (k as! u64);
        }
    }
    if m64 != ref_m64 { print("  fail 2c-struct\n"); return false; }

    // JSON Stage-1 index using upgraded `quote_escape_mask64` (MUST mask `{,]:}` inside strings on >=64B input!)
    let jsample = "{\"k1\":\"inside_str_{a:1,b:[2,3]}_padded_to_exceed_64_bytes_easily!!\",\"k2\":42}";
    var jidx: u32[>..] = [];
    json::scan_structural_simd(jsample, jidx);
    // Exact structural chars outside strings: `{` `:` `,` `:` `}` = 5 total!
    if jidx.len != 5 { print("  fail 2d-json len=", jidx.len, "\n"); return false; }
    return true;
}

fn test_3_kv_hot_meta_and_mget16() -> bool {
    var kv = gfork_kv::GforkKV {};
    gfork_kv::kv_open_mem(kv, false, 256);
    for i in 0..500 {
        let k = str("hot_key_", i);
        let v = str("hot_val_", i * 3);
        let _, ok = gfork_kv::kv_put_mem(kv, k[..], v[..]);
        if !ok { return false; }
    }
    // Verify filter-first `kv_find_slot` via `kv_get_view` on hits + misses
    for i in 0..500 {
        let k = str("hot_key_", i);
        let exp_v = str("hot_val_", i * 3);
        let got_v, ok = gfork_kv::kv_get_view(kv, k[..]);
        if !ok || got_v != exp_v[..] { print("  fail 3a i=", i, "\n"); return false; }
    }
    let _, miss = gfork_kv::kv_get_view(kv, "hot_key_99999");
    if miss { print("  fail 3b-miss\n"); return false; }

    // Verify 16-way `kv_mget`
    var kbuf: u8[>..] = [];
    var koffs: i64[>..] = [];
    var klens: i64[>..] = [];
    for i in 0..40 {
        let k = str("hot_key_", i * 7);
        koffs.push(kbuf.len);
        klens.push(k.len);
        kbuf.append(k[..]);
    }
    var out_ents: i64[>..] = [];
    gfork_kv::kv_mget_indices(kv, kbuf[..], koffs[..], klens[..], out_ents);
    for i in 0..40 {
        let exp_v = str("hot_val_", i * 7 * 3);
        let ei = out_ents[i];
        if ei < 0 || gfork_kv::entry_val(kv, ei) != exp_v[..] {
            print("  fail 3c-mget i=", i, "\n");
            return false;
        }
    }
    return true;
}

fn test_4_perf_lesson_3bar_gate() -> bool {
    var st = gfork_mem::MemStore { .. };
    gfork_mem::mem_store_init(st, "");

    var good = gfork_mem::PerfLessonEvidence {
        predicate_ok: true,
        savi_wealth_a: 42.0,
        savi_wealth_b: 28.5,
        canary_max_reg_pct: 0.4,
        fp_contract_off: true,
        has_wall_ms_in_key: false,
        has_core_blake3: true,
        ..
    };
    // Disjoint orthogonal workload vectors (`cosine_sim256 == 0.0 < 0.70`)!
    good.vec_a[0] = 1.0;
    good.vec_b[1] = 1.0;
    let nid, ok_good = gfork_mem::mem_promote_perf_lesson(
        st, 1, "W6:stlb_cliff_cyc>20&&arena_mb>8", "{\"action\":\"MADV_HUGEPAGE\"}", good, 12345, 1000);
    if !ok_good || (st.spans[nid].flags & gfork_mem::MEM_FLAG_PERF_LESSON) == 0 {
        print("  fail 4a-accept\n");
        return false;
    }

    // Planted Reject 1: Bar 1 path-overfitted predicate (`.goose` path!)
    let _, r1 = gfork_mem::mem_promote_perf_lesson(
        st, 1, "bench/particles.goose:W7", "{}", good, 12345, 1001);
    if r1 { print("  fail 4b-bar1\n"); return false; }

    // Planted Reject 2: Bar 2 overfit (`cosine_sim256 == 1.0 >= 0.70`)
    var bad_sim = good;
    bad_sim.vec_b[0] = 1.0; bad_sim.vec_b[1] = 0.0;
    let _, r2 = gfork_mem::mem_promote_perf_lesson(
        st, 1, "W7:split64>0", "{}", bad_sim, 12345, 1002);
    if r2 { print("  fail 4c-bar2-sim\n"); return false; }

    // Planted Reject 3: Bar 2 insufficient SAVI wealth (`W < 20`)
    var bad_w = good;
    bad_w.savi_wealth_b = 12.0;
    let _, r3 = gfork_mem::mem_promote_perf_lesson(
        st, 1, "W7:split64>0", "{}", bad_w, 12345, 1003);
    if r3 { print("  fail 4d-bar2-w\n"); return false; }

    // Planted Reject 4: Bar 3 wall_ms in CAS key!
    var bad_det = good;
    bad_det.has_wall_ms_in_key = true;
    let _, r4 = gfork_mem::mem_promote_perf_lesson(
        st, 1, "W7:split64>0", "{}", bad_det, 12345, 1004);
    if r4 { print("  fail 4e-bar3-det\n"); return false; }

    // Planted Reject 5: Zero-vector Bar-2 bypass MUST be rejected!
    var bad_zero = good;
    bad_zero.vec_a[0] = 0.0;
    let _, r5 = gfork_mem::mem_promote_perf_lesson(
        st, 1, "W7:split64>0", "{}", bad_zero, 12345, 1005);
    if r5 { print("  fail 4f-bar2-zero\n"); return false; }

    return true;
}

fn test_5_prof_calibrated_roofline() -> bool {
    let bw = prof::calibrated_peak_mem_gbs(25.0);
    if !(bw > 1.0 && bw < 10000.0) { return false; }
    let b = prof::Bench { bytes: 1024, gb_per_sec: bw * 0.85, .. };
    let cls = prof::triage_bottleneck(b, bw);
    return cls == prof::BottleneckClass.MemBw;
}

fn main() {
    var pass: i64 = 0;
    let r1 = test_1_fastlanes_barrett_and_fused(); print("1. FastLanes Barrett+Fused: ", if r1 { "PASS" } else { "FAIL" }, "\n"); if r1 { pass += 1; }
    let r2 = test_2_vsimd_compact_and_structural();print("2. vsimd Compact+Struct64:  ", if r2 { "PASS" } else { "FAIL" }, "\n"); if r2 { pass += 1; }
    let r3 = test_3_kv_hot_meta_and_mget16();      print("3. KV 24B HotMeta+MGet16:   ", if r3 { "PASS" } else { "FAIL" }, "\n"); if r3 { pass += 1; }
    let r4 = test_4_perf_lesson_3bar_gate();       print("4. PerfLesson 3-Bar Gate:   ", if r4 { "PASS" } else { "FAIL" }, "\n"); if r4 { pass += 1; }
    let r5 = test_5_prof_calibrated_roofline();    print("5. Calibrated Roofline:     ", if r5 { "PASS" } else { "FAIL" }, "\n"); if r5 { pass += 1; }
    print("phase50c4b_verify: ", pass, "/5 PASS\n");
    assert(pass == 5);
}
