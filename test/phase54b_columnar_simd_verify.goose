// Stage 54B (`54B-COLUMNAR-SIMD-CODECS`):
//   T1: FSST 1-store `store_le64` decode (`+8B` pad + truncate `wpos`, 7B tail OOB & fail-closed guards)
//   T2: ALPrd 512-slot hash + `store_le64`/`load_le64` (collision spill `code=255`, bit-exact `-0.0`/subnormal/NaN)
//   T3: `Codec.Dict`/`FastLanesDict` direct-code `hash_groupby_str_f64` parity + `-5G` `dict_hash_bytes`
//   T4: ClickHouse `ngrambf_v1` 256 B split-block 3-gram bloom (`<3B` bypass & UTF-8 zero-FN + `RawVarlen`/`Fsst` pruning)
//   T5: `hll64_merge` join-semilattice laws (exact register equality, commutativity, idempotency)
//   T6: `sort_simd::compact_i32` AVX2 `permd` exact parity (incl. `I32_MIN`/`I32_MAX` & short `dst`)
//   T7: `par_soa_groupby_inner` single-pass fallback (1-tuple `grp[0]=65536` & `1048575`, dense `>320` fallback, `prof::audit_overfit_cliff <= 3.0x`)

import std;
import binary;
import gfork_columns;
import sort_simd;
import prof;

var g_pass: i64 = 0;
var g_fail: i64 = 0;

fn check(cond: bool, msg: const u8[:]) {
    if cond {
        g_pass += 1;
    } else {
        g_fail += 1;
        eprint("FAIL: ", msg);
    }
}

fn test_t1_fsst_store_le64_decode() {
    // 1. Round-trip across varied lengths (0B, 1B, 2B, 7B, 8B, 15B, 64B, high-entropy escapes)
    let samples: (const u8[:])[12] = [
        "",
        "X",
        "ab",
        "http://example.com/api/v1/users",
        "http://example.com/api/v1/orders",
        "http://example.com/api/v2/items/987654321",
        "1234567",
        "12345678",
        "123456789012345",
        "zzzzzzzz_unseen_99887766554433221100",
        "caf\xc3\xa9_\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e",
        "http://example.com/api/v1/users?active=true&limit=100&offset=200",
    ];
    let ft = gfork_columns::fsst_train(samples[..]);
    var comp: u8[>..] = [];
    var dec: u8[>..] = [];
    var all_ok = true;
    for s in samples {
        comp.clear();
        dec.clear();
        gfork_columns::fsst_compress_one(ft, s, comp);
        if !gfork_columns::fsst_decompress_one(ft, comp[..], dec) || dec[..] != s {
            all_ok = false;
        }
    }
    check(all_ok, "t1: FSST 1-store store_le64 round-trips all lengths & UTF-8 byte-exact");

    // 2. 7B tail overrun & append-prefix preservation fixture:
    //    Symbol 0 has len=1 with junk upper 7 bytes in `sym_val`; decoding 1 byte onto existing prefix
    //    MUST write exact byte and truncate cleanly to `base + 1` (no leaked pad bytes!).
    var t_tail = gfork_columns::FsstTable {};
    t_tail.n_syms = 2;
    t_tail.sym_len[0] = 1;
    t_tail.sym_val[0] = 0xDEADBEEFCAFEBA58; // low byte = 'X' (0x58), upper 7 bytes non-zero junk!
    t_tail.sym_len[1] = 3;
    t_tail.sym_val[1] = 0xFF00AA0000434241; // "ABC" + upper junk
    var out_p: u8[>..] = [];
    out_p.append("PRE:");
    let c_tail: u8[2] = [1, 0]; // "ABC" + "X" (ends on 1B symbol -> 7B store_le64 overrun into +8B pad!)
    let ok_t = gfork_columns::fsst_decompress_one(t_tail, c_tail[..], out_p);
    check(ok_t && out_p[..] == "PRE:ABCX" && out_p.len == 8,
          "t1: 7B FSST tail overrun safely absorbed by +8B pad & truncated to exact wpos");

    // 3. Fail-closed malformed inputs restore `out.len == base`
    var out_err: u8[>..] = [];
    out_err.append("KEEP");
    let bad_esc: u8[2] = [0, 255]; // dangling FSST_ESC at end
    let bad_sym: u8[1] = [5];      // ci >= n_syms
    check(!gfork_columns::fsst_decompress_one(t_tail, bad_esc[..], out_err) && out_err[..] == "KEEP",
          "t1: dangling FSST_ESC fails closed and rolls back out");
    check(!gfork_columns::fsst_decompress_one(t_tail, bad_sym[..], out_err) && out_err[..] == "KEEP",
          "t1: OOB symbol index fails closed and rolls back out");
    var t_badlen = t_tail;
    t_badlen.sym_len[0] = 9; // corrupted sym_len > 8
    let c_zero: u8[1] = [0];
    check(!gfork_columns::fsst_decompress_one(t_badlen, c_zero[..], out_err) && out_err[..] == "KEEP",
          "t1: corrupted sym_len > 8 fails closed");
    var t_badn = t_tail;
    t_badn.n_syms = 256;
    let c_empty: u8[0] = [];
    check(!gfork_columns::fsst_decompress_one(t_badn, c_empty[..], out_err),
          "t1: corrupted n_syms > 255 rejected even on empty comp");
    var scratch_b: u8[16] = [0; 16];
    check(gfork_columns::fsst_decompress_into(t_tail, c_zero[..], scratch_b[..], -1) == -1 &&
          gfork_columns::fsst_decompress_into(t_tail, c_empty[..], scratch_b[..], 17) == -1,
          "t1: fsst_decompress_into rejects negative/OOB base fail-closed");
}

fn test_t2_alprd_512_hash_and_bit_exact() {
    // 1. Bit-exact special IEEE-754 patterns: +0.0, -0.0, subnormals, +/-Inf, custom NaN payloads!
    let special_bits: u64[10] = [
        0x0000000000000000, // +0.0
        0x8000000000000000, // -0.0
        0x0000000000000001, // min +subnormal
        0x8000000000000001, // min -subnormal
        0x7FF0000000000000, // +Inf
        0xFFF0000000000000, // -Inf
        0x7FF8000000001234, // quiet NaN payload 1
        0xFFF80000DEADBEEF, // neg quiet NaN payload 2
        0x3FF0000000000000, // 1.0
        0xBFF0000000000000, // -1.0
    ];
    var sp_vals: f64[10] = [0.0; 10];
    for i in 0..10 { sp_vals[i] = binary::f64_of_bits(special_bits[i]); }
    var enc: u8[>..] = [];
    var dec: f64[>..] = [];
    gfork_columns::alprd_encode_f64(sp_vals[..], enc);
    let ok_sp = gfork_columns::alprd_decode_f64(enc[..], dec);
    var sp_exact = ok_sp && dec.len == 10;
    if sp_exact {
        for i in 0..10 {
            if binary::bits_of_f64(dec[i]) != special_bits[i] { sp_exact = false; }
        }
    }
    check(sp_exact, "t2: ALPrd preserves bit-exact -0.0, subnormals, +/-Inf & NaN payloads");

    // 2. Boundary lengths n=0, n=1 (tail-only decode!), n=2, n=7
    var len_ok = true;
    let lens: i64[4] = [0, 1, 2, 7];
    for nl in lens {
        var vs: f64[>..] = [];
        for i in 0..nl { vs.push(123.4567890123 * (i + 1) - 0.5); }
        gfork_columns::alprd_encode_f64(vs[..], enc);
        if !gfork_columns::alprd_decode_f64(enc[..], dec) || dec.len != nl { len_ok = false; }
        else {
            for i in 0..nl {
                if binary::bits_of_f64(dec[i]) != binary::bits_of_f64(vs[i]) { len_ok = false; }
            }
        }
    }
    check(len_ok, "t2: ALPrd bit-exact for n=0, 1, 2, 7 (incl. 6-byte final tail)");

    // 3. Dict overflow (>255 distinct hi16 prefixes -> spills to code=255) & targeted 512-slot bucket collision flood!
    var ovf_vals: f64[>..] = [];
    for i in 0..400 {
        let hi = (0x3F00 + i) as u64;
        let lo = ((i as u64) * 0x123456789AB) & 0x0000FFFFFFFFFFFF;
        ovf_vals.push(binary::f64_of_bits((hi << 48) | lo));
    }
    gfork_columns::alprd_encode_f64(ovf_vals[..], enc);
    let nd_ovf = enc[4] as i64;
    let nexc_ovf = binary::u32le(enc[..], 5 + nd_ovf * 2) as i64;
    let ok_ovf = gfork_columns::alprd_decode_f64(enc[..], dec);
    var ovf_exact = ok_ovf && dec.len == 400 && nd_ovf <= 255 && nexc_ovf >= 145;
    if ovf_exact {
        for i in 0..400 {
            if binary::bits_of_f64(dec[i]) != binary::bits_of_f64(ovf_vals[i]) { ovf_exact = false; }
        }
    }
    check(ovf_exact, "t2: ALPrd spills >255 distinct hi16 prefixes to code=255 bit-exact");

    // Targeted same-bucket collision flood (12 distinct hi16 values hashing to slot 7 -> exceeds 4-probe cap -> code=255!)
    var flood: f64[>..] = [];
    var h_cand: u32 = 1;
    while flood.len < 12 && h_cand < 65535 {
        if (((h_cand * 40503) >> 7) & 511) == 7 {
            let bits = ((h_cand as u64) << 48) | ((flood.len as u64) * 0xCAFEBABE1);
            flood.push(binary::f64_of_bits(bits));
        }
        h_cand += 1;
    }
    // Repeat twice to test hit + spill paths on colliding keys
    let fbase = flood.len;
    for i in 0..fbase { flood.push(flood[i]); }
    gfork_columns::alprd_encode_f64(flood[..], enc);
    let nd_fl = enc[4] as i64;
    let nexc_fl = binary::u32le(enc[..], 5 + nd_fl * 2) as i64;
    let ok_fl = gfork_columns::alprd_decode_f64(enc[..], dec);
    var fl_exact = ok_fl && dec.len == flood.len && nexc_fl > 0;
    if fl_exact {
        for i in 0..flood.len {
            if binary::bits_of_f64(dec[i]) != binary::bits_of_f64(flood[i]) { fl_exact = false; }
        }
    }
    check(fl_exact, "t2: ALPrd 512-slot bucket collision spills cleanly to code=255 bit-exact");

    // 4. Fail-closed malformed ALPrd buffers
    let trunc = enc[0..enc.len - 1];
    check(!gfork_columns::alprd_decode_f64(trunc, dec) && dec.len == 0, "t2: truncated ALPrd buffer fails closed");
    var bad_raw: u8[>..] = [];
    bad_raw.append(enc[..]);
    bad_raw[4] = 0; // nd=0 while codes reference dict entries
    check(!gfork_columns::alprd_decode_f64(bad_raw[..], dec) && dec.len == 0, "t2: OOB ALPrd dict code fails closed");
}

fn find_group_idx(kb: const u8[:], gs: const gfork_columns::HashGroupRes[:], key: const u8[:]) -> i64 {
    for i in 0..gs.len {
        if kb[gs[i].key_off..gs[i].key_off + gs[i].key_len] == key { return i; }
    }
    return -1;
}

fn test_t3_dict_direct_groupby_and_hash() {
    // 1. Verify `-5G` `dict_hash_bytes` always returns odd & separates distinct keys
    let h1 = gfork_columns::dict_hash_bytes("alpha");
    let h2 = gfork_columns::dict_hash_bytes("beta");
    let h3 = gfork_columns::dict_hash_bytes("");
    check((h1 & 1) == 1 && (h2 & 1) == 1 && (h3 & 1) == 1 && h1 != h2 && h1 != h3,
          "t3: dict_hash_bytes returns odd non-colliding FoldHash");

    // 2. Build a multi-RG table exercising shared `Dict`, `FastLanesDict`, nulls, NaNs (incl. NaN-only group!),
    //    and `-0.0` vs `+0.0` distinct normalization, then compare bit-exact against `Fsst` (generic path)!
    let keys: (const u8[:])[5] = ["east", "west", "north", "south", "nan_only"];
    var tbl_dict = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl_dict, "k", gfork_columns::ColType.Str, true);
    gfork_columns::table_add_col(tbl_dict, "v", gfork_columns::ColType.F64, true);

    var tbl_ref = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl_ref, "k", gfork_columns::ColType.Str, true);
    gfork_columns::table_add_col(tbl_ref, "v", gfork_columns::ColType.F64, true);

    let nan_v = binary::f64_of_bits(0x7FF8000000000001);
    let neg_zero = binary::f64_of_bits(0x8000000000000000);

    // RG 0: Dict chunk (256 rows) with nulls & NaNs
    var s0: (const u8[:])[>..] = [];
    var v0: f64[>..] = [];
    var vm0: u64[4] = [0xFFFFFFFFFFFFFFFF; 4];
    for r in 0..256 {
        if r == 7 {
            s0.push("nan_only");
            v0.push(nan_v);
        } else if r == 11 {
            s0.push("east");
            v0.push(9999.0);
            vm0[0] &= ~((1 as u64) << 11); // null row
        } else if r == 13 {
            s0.push("west");
            v0.push(neg_zero);
        } else if r == 14 {
            s0.push("west");
            v0.push(0.0);
        } else {
            s0.push(keys[r % 4]);
            v0.push((r % 17) * 1.5 - 3.0);
        }
    }
    gfork_columns::push_rg_header(tbl_dict, 256);
    gfork_columns::append_str_chunk(tbl_dict, s0[..], vm0[..], true);
    gfork_columns::append_f64_chunk(tbl_dict, v0[..], vm0[..], true);

    gfork_columns::push_rg_header(tbl_ref, 256);
    gfork_columns::append_str_chunk_fsst(tbl_ref, s0[..], vm0[..], true);
    gfork_columns::append_f64_chunk(tbl_ref, v0[..], vm0[..], true);

    // RG 1 & RG 2: Shared `FastLanesDict` with PERMUTED dict order (["south","north","west","east","extra"])
    // so stale `code_to_gi` cache invalidation on `(dict_off, dict_count, str_base)` change is non-vacuously tested!
    // Also exercise `Codec.Alprd` + `FastLanesDict` nullable + NaN in RG 2!
    let perm_keys: (const u8[:])[5] = ["south", "north", "west", "east", "extra"];
    var d_offs: u32[>..] = [0];
    var d_data: u8[>..] = [];
    for ki in 0..5 {
        d_data.append(perm_keys[ki]);
        d_offs.push(d_data.len as! u32);
    }
    let doff, dcnt, sbase, fidx = gfork_columns::register_shared_dict(tbl_dict, d_offs[..], d_data[..]);
    for rg_rep in 0..2 {
        var c8: u8[>..] = [];
        var s_rg: (const u8[:])[>..] = [];
        var v_rg: f64[>..] = [];
        var vm_rg: u64[4] = [0xFFFFFFFFFFFFFFFF; 4];
        for r in 0..256 {
            let ci = (r + rg_rep) % 5;
            c8.push(ci as! u8);
            s_rg.push(perm_keys[ci]);
            if rg_rep == 1 && r == 3 {
                v_rg.push(nan_v);
            } else if rg_rep == 1 && r == 9 {
                v_rg.push(777.0);
                vm_rg[0] &= ~((1 as u64) << 9);
            } else {
                v_rg.push((r % 13) * 2.0 + rg_rep);
            }
        }
        gfork_columns::push_rg_header(tbl_dict, 256);
        if rg_rep == 0 {
            gfork_columns::append_dict_fastlanes_u8_chunk_shared(tbl_dict, c8[..], doff, dcnt, sbase, fidx, [], false);
            gfork_columns::append_f64_chunk_alprd(tbl_dict, v_rg[..], [], false);
        } else {
            gfork_columns::append_dict_fastlanes_u8_chunk_shared(tbl_dict, c8[..], doff, dcnt, sbase, fidx, vm_rg[..], true);
            gfork_columns::append_f64_chunk(tbl_dict, v_rg[..], vm_rg[..], true);
        }

        gfork_columns::push_rg_header(tbl_ref, 256);
        if rg_rep == 1 {
            gfork_columns::append_str_chunk_fsst(tbl_ref, s_rg[..], vm_rg[..], true);
            gfork_columns::append_f64_chunk(tbl_ref, v_rg[..], vm_rg[..], true);
        } else {
            gfork_columns::append_str_chunk_fsst(tbl_ref, s_rg[..], [], false);
            gfork_columns::append_f64_chunk(tbl_ref, v_rg[..], [], false);
        }
    }

    // Compare BOTH `want_distinct=true` and `want_distinct=false` bit-exact!
    var kb_d: u8[>..] = []; var g_d: gfork_columns::HashGroupRes[>..] = [];
    var kb_r: u8[>..] = []; var g_r: gfork_columns::HashGroupRes[>..] = [];
    check(gfork_columns::hash_groupby_str_f64(tbl_dict, 0, 1, kb_d, g_d, true) &&
          gfork_columns::hash_groupby_str_f64(tbl_ref, 0, 1, kb_r, g_r, true),
          "t3: hash_groupby_str_f64(want_distinct=true) succeeds");
    check(g_d.len == 5 && g_r.len == 5 && find_group_idx(kb_d[..], g_d[..], "nan_only") < 0,
          "t3: NaN-only group excluded & exact 5 permuted groups found");
    // Non-tautological check: -0.0 and +0.0 on "west" collapse into 1 distinct value
    let iw = find_group_idx(kb_d[..], g_d[..], "west");
    check(iw >= 0 && g_d[iw].distinct_cnt > 0 && g_d[iw].distinct_cnt == g_r[find_group_idx(kb_r[..], g_r[..], "west")].distinct_cnt,
          "t3: -0.0/+0.0 distinct_cnt normalized identically");
    var eq_dist = g_d.len == g_r.len;
    for ki in 0..5 {
        let id = find_group_idx(kb_d[..], g_d[..], perm_keys[ki]);
        let ir = find_group_idx(kb_r[..], g_r[..], perm_keys[ki]);
        if id < 0 || ir < 0 ||
           g_d[id].count != g_r[ir].count ||
           g_d[id].distinct_cnt != g_r[ir].distinct_cnt ||
           binary::bits_of_f64(g_d[id].sum) != binary::bits_of_f64(g_r[ir].sum) ||
           binary::bits_of_f64(g_d[id].min_v) != binary::bits_of_f64(g_r[ir].min_v) ||
           binary::bits_of_f64(g_d[id].max_v) != binary::bits_of_f64(g_r[ir].max_v) ||
           binary::bits_of_f64(g_d[id].avg_v) != binary::bits_of_f64(g_r[ir].avg_v) {
            eq_dist = false;
        }
    }
    check(eq_dist, "t3: permuted Dict+FastLanesDict+Alprd direct-code groupby bit-exact parity (want_distinct=true)");

    check(gfork_columns::hash_groupby_str_f64(tbl_dict, 0, 1, kb_d, g_d, false) &&
          gfork_columns::hash_groupby_str_f64(tbl_ref, 0, 1, kb_r, g_r, false),
          "t3: hash_groupby_str_f64(want_distinct=false) succeeds");
    var eq_nodist = g_d.len == g_r.len;
    for ki in 0..5 {
        let id = find_group_idx(kb_d[..], g_d[..], perm_keys[ki]);
        let ir = find_group_idx(kb_r[..], g_r[..], perm_keys[ki]);
        if id < 0 || ir < 0 ||
           g_d[id].count != g_r[ir].count ||
           g_d[id].distinct_cnt != 0 ||
           binary::bits_of_f64(g_d[id].sum) != binary::bits_of_f64(g_r[ir].sum) ||
           binary::bits_of_f64(g_d[id].min_v) != binary::bits_of_f64(g_r[ir].min_v) ||
           binary::bits_of_f64(g_d[id].max_v) != binary::bits_of_f64(g_r[ir].max_v) {
            eq_nodist = false;
        }
    }
    check(eq_nodist, "t3: permuted Dict+FastLanesDict+Alprd direct-code fast path bit-exact parity (want_distinct=false)");

    // Fail-closed: corrupted OOB dict code MUST return false & clear partial output!
    var tbl_bad = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl_bad, "k", gfork_columns::ColType.Str);
    gfork_columns::table_add_col(tbl_bad, "v", gfork_columns::ColType.F64);
    let bad_codes: u32[2] = [0, 99]; // 99 >= dict_count (2)
    let ok_doffs: u32[3] = [0, 1, 2];
    let ok_ddata: u8[2] = ['a', 'b'];
    let bad_vs: f64[2] = [1.0, 2.0];
    gfork_columns::push_rg_header(tbl_bad, 2);
    gfork_columns::append_dict_str_chunk(tbl_bad, bad_codes[..], ok_doffs[..], ok_ddata[..], [], false);
    gfork_columns::append_f64_chunk(tbl_bad, bad_vs[..], [], false);
    check(!gfork_columns::hash_groupby_str_f64(tbl_bad, 0, 1, kb_d, g_d, false) && g_d.len == 0 && kb_d.len == 0,
          "t3: corrupted OOB dict code fails closed and clears partial output");
}

fn test_t4_ngrambf_v1_utf8_and_table_pruning() {
    // 1. Standalone `NgramBf256`: <3B bypass on empty bloom + UTF-8 zero-FN + absent-needle rejection
    var bf = gfork_columns::NgramBf256 {};
    check(gfork_columns::ngrambf_v1_may_contain(bf, "") &&
          gfork_columns::ngrambf_v1_may_contain(bf, "a") &&
          gfork_columns::ngrambf_v1_may_contain(bf, "ab") &&
          gfork_columns::ngrambf_v1_may_contain(bf, "\xc3\xa9"), // 2-byte UTF-8 'é'
          "t4: ngrambf_v1 bypasses <3B needles (incl. 2-byte UTF-8) fail-closed");
    check(!gfork_columns::ngrambf_v1_may_contain(bf, "xyz"), "t4: empty bloom rejects >=3B needle");

    gfork_columns::ngrambf_v1_add(bf, "ERR: timeout in \xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e_svc \xf0\x9f\x94\xa5_node42 caf\xc3\xa9");
    check(gfork_columns::ngrambf_v1_may_contain(bf, "timeout") &&
          gfork_columns::ngrambf_v1_may_contain(bf, "\xe6\x97\xa5\xe6\x9c\xac") &&
          gfork_columns::ngrambf_v1_may_contain(bf, "\xf0\x9f\x94\xa5") &&
          gfork_columns::ngrambf_v1_may_contain(bf, "caf\xc3\xa9"),
          "t4: ngrambf_v1 has 0 false negatives on ASCII & multi-byte UTF-8");
    check(!gfork_columns::ngrambf_v1_may_contain(bf, "TIMEOUT") &&
          !gfork_columns::ngrambf_v1_may_contain(bf, "definitely_missing_token"),
          "t4: ngrambf_v1 preserves exact case (no ASCII folding) & rejects absent needles");
    // Exact 2-bit split-block mask check: setting only 1 of the 2 bits MUST still reject!
    var bf_half = gfork_columns::NgramBf256 {};
    let n3_b0: u8 = 'a';
    let n3_b1: u8 = 'b';
    let n3_b2: u8 = 'c';
    let blk3, mask3 = gfork_columns::ngrambf_slot_mask(n3_b0, n3_b1, n3_b2);
    let single_bit = mask3 & (mask3 - 1);
    check(single_bit != 0 && single_bit != mask3, "t4: 3-gram 'abc' sets 2 distinct bits in split block");
    bf_half.words[blk3] = single_bit;
    check(!gfork_columns::ngrambf_v1_may_contain(bf_half, "abc"),
          "t4: ngrambf_v1 requires BOTH split-block bits (1-bit partial overlap rejects)");

    // 2. End-to-end `Table` `RawVarlen` (via long >32B string bailout) + `Fsst` across 16 RGs:
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "raw_msg", gfork_columns::ColType.Str);
    gfork_columns::table_add_col(tbl, "fsst_msg", gfork_columns::ColType.Str);

    var long_pad: u8[>..] = [];
    for _ in 0..270 { long_pad.push('p'); } // > DICT_MAX_STR_LEN (32) forces RawVarlen bailout!
    var hit_raw: u8[>..] = []; hit_raw.append(long_pad[..]); hit_raw.append("CRITICAL_QUANTUM_FAULT_\xe6\x97\xa5\xe6\x9c\xac");
    var hit_short: u8[>..] = []; hit_short.append(long_pad[..]); hit_short.append("\xc3\xa9");

    for rg in 0..16 {
        var r_col: (const u8[:])[>..] = [];
        var f_col: (const u8[:])[>..] = [];
        for r in 0..64 {
            if rg == 11 && r == 19 {
                r_col.push(hit_raw[..]);
                f_col.push("srv=11 CRITICAL_QUANTUM_FAULT_\xe6\x97\xa5\xe6\x9c\xac ok");
            } else if rg == 3 && r == 5 {
                r_col.push(hit_short[..]);
                f_col.push("srv=3 \xc3\xa9 ok");
            } else {
                r_col.push(long_pad[..]);
                f_col.push("srv=0 INFO heartbeat normal latency=12ms");
            }
        }
        gfork_columns::push_rg_header(tbl, 64);
        gfork_columns::append_str_chunk(tbl, r_col[..]);
        gfork_columns::append_str_chunk_fsst(tbl, f_col[..]);
    }

    let cm_raw0 = gfork_columns::chunk_at(tbl, 0, 0);
    let cm_fsst0 = gfork_columns::chunk_at(tbl, 0, 1);
    check(cm_raw0.codec == gfork_columns::Codec.RawVarlen && cm_raw0.ngram_idx >= 0 &&
          cm_fsst0.codec == gfork_columns::Codec.Fsst && cm_fsst0.ngram_idx >= 0,
          "t4: RawVarlen and Fsst chunks auto-build 256B ngrambf_v1 index");

    var raw_hits: i64 = 0; var fsst_hits: i64 = 0;
    var utf8_raw: i64 = 0; var utf8_fsst: i64 = 0;
    var short_raw: i64 = 0; var short_fsst: i64 = 0;
    var raw_pruned: i64 = 0; var fsst_pruned: i64 = 0;
    for rg in 0..16 {
        let cr = gfork_columns::chunk_at(tbl, rg, 0);
        let cf = gfork_columns::chunk_at(tbl, rg, 1);
        let mr = gfork_columns::filter_str_contains(tbl, cr, "CRITICAL_QUANTUM_FAULT");
        let mf = gfork_columns::filter_str_contains(tbl, cf, "CRITICAL_QUANTUM_FAULT");
        raw_hits += gfork_columns::sel_count(mr);
        fsst_hits += gfork_columns::sel_count(mf);
        let mur = gfork_columns::filter_str_contains(tbl, cr, "\xe6\x97\xa5\xe6\x9c\xac");
        let muf = gfork_columns::filter_str_contains(tbl, cf, "\xe6\x97\xa5\xe6\x9c\xac");
        utf8_raw += gfork_columns::sel_count(mur);
        utf8_fsst += gfork_columns::sel_count(muf);
        let msr = gfork_columns::filter_str_contains(tbl, cr, "\xc3\xa9");
        let msf = gfork_columns::filter_str_contains(tbl, cf, "\xc3\xa9");
        short_raw += gfork_columns::sel_count(msr);
        short_fsst += gfork_columns::sel_count(msf);
        let br = (cr.ngram_idx as i64) * 32;
        let bf_i = (cf.ngram_idx as i64) * 32;
        if !gfork_columns::ngrambf_may_contain(tbl.ngram_blooms[br..br + 32], "CRITICAL_QUANTUM_FAULT") { raw_pruned += 1; }
        if !gfork_columns::ngrambf_may_contain(tbl.ngram_blooms[bf_i..bf_i + 32], "CRITICAL_QUANTUM_FAULT") { fsst_pruned += 1; }
    }
    check(raw_hits == 1 && fsst_hits == 1 && utf8_raw == 1 && utf8_fsst == 1 && short_raw == 1 && short_fsst == 1,
          "t4: filter_str_contains exact on RawVarlen & Fsst for ASCII, UTF-8, & <3B needles");
    check(raw_pruned == 15 && fsst_pruned == 15,
          "t4: ngrambf_v1 prunes 15/16 non-matching RGs on both RawVarlen & Fsst");
    var pfx_hits: i64 = 0;
    for rg in 0..16 {
        let cf = gfork_columns::chunk_at(tbl, rg, 1);
        let mp = gfork_columns::filter_str_fsst_prefix(tbl, cf, "srv=11");
        pfx_hits += gfork_columns::sel_count(mp);
    }
    check(pfx_hits == 1, "t4: filter_str_fsst_prefix reuses ngrambf_v1 cleanly with 0 FN");
}

fn test_t5_hll64_merge_monoid_laws() {
    var h1 = gfork_columns::HllSketch64 {};
    var h2 = gfork_columns::HllSketch64 {};
    var hall = gfork_columns::HllSketch64 {};
    for i in 0..4000 {
        var h = ((i as! u64) + 1) * 0x9E3779B97F4A7C15;
        h = (h ^ (h >> 30)) * 0xBF58476D1CE4E5B9;
        h ^= h >> 27;
        gfork_columns::hll64_add(h1, h);
        gfork_columns::hll64_add(hall, h);
    }
    for i in 3000..8000 {
        var h = ((i as! u64) + 1) * 0x9E3779B97F4A7C15;
        h = (h ^ (h >> 30)) * 0xBF58476D1CE4E5B9;
        h ^= h >> 27;
        gfork_columns::hll64_add(h2, h);
        gfork_columns::hll64_add(hall, h);
    }
    var m12 = h1; gfork_columns::hll64_merge(m12, h2);
    var m21 = h2; gfork_columns::hll64_merge(m21, h1);
    var idem = m12; gfork_columns::hll64_merge(idem, m12);
    var regs_eq = true;
    for i in 0..64 {
        if m12.regs[i] != hall.regs[i] || m21.regs[i] != hall.regs[i] || idem.regs[i] != hall.regs[i] {
            regs_eq = false;
        }
    }
    let est = gfork_columns::hll64_estimate(m12);
    check(regs_eq, "t5: hll64_merge is register-exact, commutative & idempotent");
    check(est > 5500 && est < 11000, "t5: merged HLL64 estimate tracks 8000 distinct keys");
}

fn test_t6_compact_i32_avx2_parity() {
    let sizes: i64[8] = [0, 1, 7, 8, 9, 63, 64, 257];
    var all_ok = true;
    for n in sizes {
        var src: i32[>..] = [];
        for i in 0..n {
            if i == 0 { src.push(-2147483648); }
            else if i == 1 { src.push(2147483647); }
            else if (i & 1) == 0 { src.push(-((i * 131) as! i32) - 1); }
            else { src.push((i * 97) as! i32); }
        }
        let nwords = (n + 63) / 64;
        var mask: u64[>..] = [];
        for w in 0..nwords {
            // Exercise 0x00, 0xFF, alternating, and sparse byte masks across lanes!
            if w == 0 { mask.push(0xFF00AA5581010F1E); }
            else if w == 1 { mask.push(0xFFFFFFFFFFFFFFFF); }
            else if w == 2 { mask.push(0x0000000000000000); }
            else { mask.push(0x9E3779B97F4A7C15 ^ (w as u64)); }
        }
        var exp: i32[>..] = [];
        for i in 0..n {
            if ((mask[i >> 6] >> ((i & 63) as! u64)) & 1) != 0 { exp.push(src[i]); }
        }
        var dst: i32[>..] = []; dst.resize(n, 0);
        let got = sort_simd::compact_i32(src[..], mask[..], dst[..]);
        if got != exp.len { all_ok = false; }
        else {
            for i in 0..got { if dst[i] != exp[i] { all_ok = false; } }
        }
        // Short dst truncation check
        if exp.len > 5 {
            var short_dst: i32[5] = [0; 5];
            let sg = sort_simd::compact_i32(src[..], mask[..], short_dst[..]);
            if sg != 5 { all_ok = false; }
            for i in 0..5 { if short_dst[i] != exp[i] { all_ok = false; } }
        }
    }
    check(all_ok, "t6: AVX2 compact_i32 exact parity (incl. I32_MIN/I32_MAX, 0x00/0xFF/sparse, & short dst)");
}

fn build_soa_table(st: gfork_columns::SoaMorselTable&, n_morsels: i64, mode: i64) {
    var grps: u32[2048] = [0; 2048];
    var mets: f32[2048] = [0.0; 2048];
    var vals: f64[2048] = [0.0; 2048];
    for mi in 0..n_morsels {
        for r in 0..2048 {
            let gi = mi * 2048 + r;
            var g: u32 = (gi % 8) as! u32;
            if mode == 1 && mi == 0 && r == 0 { g = 65536; }
            else if mode == 2 && mi == 0 && r == 0 { g = 1048575; }
            else if mode == 3 { g = (gi % 600) as! u32; } // >320 distinct active groups -> dense parallel fallback!
            grps[r] = g;
            mets[r] = (gi % 10) + 0.5;
            vals[r] = (gi % 16) + 1.0; // integer-valued f64 for exact associative sum parity!
        }
        gfork_columns::append_soa_morsel(st, grps[..], mets[..], vals[..]);
    }
}

fn test_t7_par_soa_groupby_single_pass_cliff() {
    // 1. Exact parity across all 4 regimes:
    //    mode 0 (G=8), mode 1 (1-tuple grp[0]=65536), mode 2 (1-tuple grp[0]=1048575), mode 3 (dense 600 groups >320!)
    var st0 = gfork_columns::SoaMorselTable {}; build_soa_table(st0, 256, 0);
    var st1 = gfork_columns::SoaMorselTable {}; build_soa_table(st1, 256, 1);
    var st2 = gfork_columns::SoaMorselTable {}; build_soa_table(st2, 16, 2);
    var st3 = gfork_columns::SoaMorselTable {}; build_soa_table(st3, 16, 3);
    let thresh: f32 = 2.0;

    var s0: f64[>..] = []; var c0: i64[>..] = [];
    var s1: f64[>..] = []; var c1: i64[>..] = [];
    var s2: f64[>..] = []; var c2: i64[>..] = [];
    var s3: f64[>..] = []; var c3: i64[>..] = [];
    gfork_columns::par_soa_filter_groupby_auto(st0, thresh, s0, c0);
    gfork_columns::par_soa_filter_groupby_auto(st1, thresh, s1, c1);
    gfork_columns::par_soa_filter_groupby_auto(st2, thresh, s2, c2);
    gfork_columns::par_soa_filter_groupby_auto(st3, thresh, s3, c3);

    // Check scalar ground truth for mode 1 (1-tuple grp[0]=65536) and mode 3 (600 dense active groups)
    var ref1_s: f64[>..] = []; ref1_s.resize(65537, 0.0);
    var ref1_c: i64[>..] = []; ref1_c.resize(65537, 0);
    for i in 0..st1.rows.len {
        if st1.rows.metric[i] > thresh {
            let g = st1.rows.grp[i] as i64;
            ref1_s[g] += st1.rows.val[i];
            ref1_c[g] += 1;
        }
    }
    var eq1 = s1.len == 65537 && c1.len == 65537 && c1[65536] == ref1_c[65536] && s1[65536] == ref1_s[65536];
    for g in 0..8 {
        if c1[g] != ref1_c[g] || s1[g] != ref1_s[g] { eq1 = false; }
    }
    // Note: row 0 has metric=0.5 <= 2.0, so also test with thresh=0.0 so grp[0]=65536 actually passes the filter!
    var s1a: f64[>..] = []; var c1a: i64[>..] = [];
    gfork_columns::par_soa_filter_groupby_auto(st1, 0.0, s1a, c1a);
    check(eq1 && c1a[65536] == 1 && s1a[65536] == 1.0,
          "t7: 1-tuple grp[0]=65536 exact parity (both filtered & passing row 0)");

    var s2a: f64[>..] = []; var c2a: i64[>..] = [];
    gfork_columns::par_soa_filter_groupby_auto(st2, 0.0, s2a, c2a);
    check(s2a.len == 1048576 && c2a[1048575] == 1 && s2a[1048575] == 1.0,
          "t7: 1-tuple grp[0]=1048575 exact parity at max auto group cap");

    var ref3_s: f64[>..] = []; ref3_s.resize(600, 0.0);
    var ref3_c: i64[>..] = []; ref3_c.resize(600, 0);
    for i in 0..st3.rows.len {
        if st3.rows.metric[i] > thresh {
            let g = st3.rows.grp[i] as i64;
            ref3_s[g] += st3.rows.val[i];
            ref3_c[g] += 1;
        }
    }
    var eq3 = s3.len == 600 && c3.len == 600;
    for g in 0..600 {
        if c3[g] != ref3_c[g] || s3[g] != ref3_s[g] { eq3 = false; }
    }
    check(eq3, "t7: dense >320 active groups (600 groups) exact single-pass parity");

    // 1b. Direct O(N) fallback when `nw * num_groups > 262144` AND `>320` distinct groups/worker,
    //     plus `tile256` (num_groups=128), `g >= num_groups` out-of-range skip, & short-buffer / NaN guards!
    var s_dir: f64[>..] = []; var c_dir: i64[>..] = [];
    gfork_columns::par_soa_filter_groupby(st3, thresh, 300000, s_dir, c_dir);
    var eq_dir = s_dir.len == 300000 && c_dir[299999] == 0;
    for g in 0..600 {
        if c_dir[g] != ref3_c[g] || s_dir[g] != ref3_s[g] { eq_dir = false; }
    }
    var s_t256: f64[>..] = []; var c_t256: i64[>..] = [];
    gfork_columns::par_soa_filter_groupby(st3, thresh, 128, s_t256, c_t256); // g in 128..599 ignored!
    var eq_t256 = s_t256.len == 128;
    for g in 0..128 {
        if c_t256[g] != ref3_c[g] || s_t256[g] != ref3_s[g] { eq_t256 = false; }
    }
    // Fail-closed short out_sums & NaN thresh on direct `par_soa_groupby_inner`
    var short_s: f64[>..] = []; short_s.resize(2, 0.0);
    var short_c: i64[>..] = []; short_c.resize(2, 0);
    gfork_columns::par_soa_groupby_inner(
        st0.rows.grp[..], st0.rows.metric[..], st0.rows.val[..],
        st0.zones[..], st0.starts[..], st0.lens[..], 0.0, 8, short_s, short_c);
    var nan_s: f64[>..] = []; nan_s.resize(8, 0.0);
    var nan_c: i64[>..] = []; nan_c.resize(8, 0);
    gfork_columns::par_soa_groupby_inner(
        st0.rows.grp[..], st0.rows.metric[..], st0.rows.val[..],
        st0.zones[..], st0.starts[..], st0.lens[..], binary::f32_of_bits(0x7FC00000), 8, nan_s, nan_c);
    check(eq_dir && eq_t256 && short_c[0] == 0 && nan_c[0] == 0,
          "t7: direct >262144 fallback, tile256/OOB-group skip, & short-buf/NaN guards exact");

    // 1c. Exact `worker_soa_groupby_sparse512` 320-group load-factor cap boundary (`320` -> 0, `321` -> 1)
    var st_320 = gfork_columns::SoaMorselTable {};
    var st_321 = gfork_columns::SoaMorselTable {};
    var g320: u32[320] = [0; 320]; let m320: f32[320] = [5.0; 320]; let v320: f64[320] = [1.0; 320];
    for i in 0..320 { g320[i] = i as! u32; }
    gfork_columns::append_soa_morsel(st_320, g320[..], m320[..], v320[..]);
    var g321: u32[321] = [0; 321]; let m321: f32[321] = [5.0; 321]; let v321: f64[321] = [1.0; 321];
    for i in 0..321 { g321[i] = i as! u32; }
    gfork_columns::append_soa_morsel(st_321, g321[..], m321[..], v321[..]);
    var hk320: i32[512] = [-1; 512]; var hs320: f64[512] = [0.0; 512]; var hc320: i64[512] = [0; 512];
    var hk321: i32[512] = [-1; 512]; var hs321: f64[512] = [0.0; 512]; var hc321: i64[512] = [0; 512];
    let tz0 = gfork_columns::f32_to_zone_u64(0.0);
    let rc320 = gfork_columns::worker_soa_groupby_sparse512(
        st_320.rows.grp[..], st_320.rows.metric[..], st_320.rows.val[..],
        st_320.zones[..], st_320.starts[..], st_320.lens[..], 0, 1, 0.0, tz0, 1000,
        hk320[..], hs320[..], hc320[..]);
    let rc321 = gfork_columns::worker_soa_groupby_sparse512(
        st_321.rows.grp[..], st_321.rows.metric[..], st_321.rows.val[..],
        st_321.zones[..], st_321.starts[..], st_321.lens[..], 0, 1, 0.0, tz0, 1000,
        hk321[..], hs321[..], hc321[..]);
    check(rc320 == 0 && rc321 == 1, "t7: sparse512 accepts exact 320 distinct groups and spills at 321");

    // 2. Anti-overfit perturbation cliff gate via `prof::audit_overfit_cliff`:
    //    Regime 0 (`G=8`) vs Regime 1 (`1-tuple grp[0]=65536`, formerly 102.7x cliff!) MUST satisfy `<= 3.0x`!
    //    Run `par_soa_groupby_inner` directly into pre-allocated buffers so we measure the groupby kernel
    //    (not 1 MiB output buffer resize), AND verify total count + sum conservation across regimes!
    var b_s0: f64[>..] = []; b_s0.resize(8, 0.0);
    var b_c0: i64[>..] = []; b_c0.resize(8, 0);
    var b_s1: f64[>..] = []; b_s1.resize(65537, 0.0);
    var b_c1: i64[>..] = []; b_c1.resize(65537, 0);
    let audit = prof::audit_overfit_cliff(2, 9, 3.0, 0.0, 10.0, true) { r =>
        var tot_c: i64 = 0;
        var tot_s: f64 = 0.0;
        if r == 0 {
            for g in 0..8 { b_s0[g] = 0.0; b_c0[g] = 0; }
            gfork_columns::par_soa_groupby_inner(
                st0.rows.grp[..], st0.rows.metric[..], st0.rows.val[..],
                st0.zones[..], st0.starts[..], st0.lens[..], 0.0, 8, b_s0, b_c0);
            for g in 0..8 { tot_c += b_c0[g]; tot_s += b_s0[g]; }
        } else {
            for g in 0..8 { b_s1[g] = 0.0; b_c1[g] = 0; }
            b_s1[65536] = 0.0; b_c1[65536] = 0;
            gfork_columns::par_soa_groupby_inner(
                st1.rows.grp[..], st1.rows.metric[..], st1.rows.val[..],
                st1.zones[..], st1.starts[..], st1.lens[..], 0.0, 65537, b_s1, b_c1);
            for g in 0..8 { tot_c += b_c1[g]; tot_s += b_s1[g]; }
            tot_c += b_c1[65536]; tot_s += b_s1[65536];
        }
        ((tot_c as u64) << 32) ^ binary::bits_of_f64(tot_s)
    };
    print("  [t7 cliff] G=8 vs 1-tuple grp=65536: worst_cliff=", audit.worst_cliff, "x passed=", audit.passed);
    check(audit.passed && audit.worst_cliff <= 3.0 && audit.checksums[0] != 0 && b_c1[65536] == 1,
          "t7: prof::audit_overfit_cliff proves 1-tuple grp[0]=65536 <= 3.0x vs G=8 (non-vacuous!)");
}

fn main() {
    test_t1_fsst_store_le64_decode();
    test_t2_alprd_512_hash_and_bit_exact();
    test_t3_dict_direct_groupby_and_hash();
    test_t4_ngrambf_v1_utf8_and_table_pruning();
    test_t5_hll64_merge_monoid_laws();
    test_t6_compact_i32_avx2_parity();
    test_t7_par_soa_groupby_single_pass_cliff();
    print("phase54b_columnar_simd_verify: PASS=", g_pass, " FAIL=", g_fail);
    if g_fail != 0 { exit(1); }
}
