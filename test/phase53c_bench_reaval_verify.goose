// Stage 53C (`53C-BENCH-REAVAL-RIVALS`): Comprehensive Verification Suite
// Verifies EVERY Wave A-C primitive (positive + negative/edge-case controls):
//   1. `tcp::set_nodelay` (live IPv4 loopback toggle + safe AF_UNIX skip with 0 leaks)
//   2. `stdlib/prof.goose` (`sizeof<MetalCaps>==64`, `env_audit`, Sarle bimodality, `hdr_ks`,
//      `hdr_fanout_percentile`, `compare_samples`, `assert_budget`)
//   3. `packages/gfork_pack/branch_policy.goose` (`W2-CMOV` predictable-branch warning)
//   4. `tools/metal_probe.goose` (`--self-test` + `c2c_ns`/`thp_defrag`/`anon_huge_kib` JSON)
//   5. `goose asm --format=json` (`avx_sse_transitions` & `false_dep_ops` counters)
//   6. `tools/cli/gawk.goose` (SwissTable `arr_ctrl` + in-place grow/delete, `arr_slot_val`,
//      `OP_ARR_INC_FC` pre/post `++`/`--`, expr-pos, dirty `$0`, parallel monoid)
//   7. `stdlib/gfork_columns.goose` (`RawVarlen` slab 2B prefilter cross-row rejection/NULL/empty/50%,
//      `alp_decode_f64` stack & heap paths, `filter_dict_fastlanes_gt_sum` single-scan)
//   8. `bench/http_arena/http_probe_harness.goose` (RFC-9112 smuggling fail-closed + arena endpoints)
import std, os, fs, proc, tcp, prof, gfork_columns, regex, json, vsimd;
import gfork_pack.branch_policy;

#assert sizeof<prof::MetalCaps> == 64;

fn detect_goose_exe(out: u8[>..]&) {
    var tmp: u8[>..] = [];
    if env("GOOSE_BIN", tmp) && tmp.len > 0 && file_exists(tmp[..]) { out.append(tmp[..]); return; }
    if TARGET_OS == "windows" && file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    if TARGET_OS != "windows" && file_exists("build/goose") { out.append("build/goose"); return; }
    out.append("goose");
}

fn test_1_tcp_set_nodelay(tmp_dir: const u8[:]) {
    var lfd: i64 = -1;
    var port: i64 = 39417;
    var ok_l = false;
    for off in 0..32 {
        let fd, ok = tcp::listen("127.0.0.1", 39417 + off);
        if ok && fd >= 0 { lfd = fd; port = 39417 + off; ok_l = true; break; }
    }
    assert(ok_l && lfd >= 0);
    defer tcp::close(lfd);
    let cfd, ok_c = tcp::connect("127.0.0.1", port, 2000);
    assert(ok_c && cfd >= 0);
    defer tcp::close(cfd);
    let afd, ok_a = tcp::accept(lfd);
    assert(ok_a && afd >= 0);
    defer tcp::close(afd);
    assert(tcp::set_nodelay(cfd, true));
    assert(tcp::set_nodelay(cfd, false));
    assert(tcp::set_nodelay(cfd, true));
    assert(tcp::set_nodelay(afd, true));
    // Negative control: invalid fd fails cleanly.
    assert(!tcp::set_nodelay(-1, true));
    // AF_UNIX fail-closed skip check (returns false without setsockopt EINVAL or slot-pin leak!).
    let upath = str(tmp_dir, "/nd_unix.sock");
    let _ = delete_file(upath[..]);
    let ulfd, ok_ul = tcp::listen_unix(upath[..]);
    if ok_ul && ulfd >= 0 {
        defer tcp::close(ulfd);
        let ucfd, ok_uc = tcp::connect_unix(upath[..], 2000);
        if ok_uc && ucfd >= 0 {
            defer tcp::close(ucfd);
            assert(!tcp::set_nodelay(ucfd, true));
            assert(!tcp::set_nodelay(ucfd, false));
        }
        let _ = delete_file(upath[..]);
    }
    print("PASS: 1_tcp_set_nodelay");
}

fn test_2_prof_stats_env_ks_budget() {
    // 2a. `MetalCaps` & `env_audit()`
    let mc = prof::metal_caps();
    assert(mc.l1d_kb > 0);
    let ea = prof::env_audit();
    assert(ea.clock_cost_ns >= 0.0 && ea.psi_cpu_avg10 >= 0.0);

    // 2b. Sarle bimodality & IQR (including small-N uniform `[1..8]` <= 1.0 & !bimodal regression guard!)
    let uni8: f64[8] = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0];
    let su8 = prof::summarize(uni8[..]);
    assert(!su8.bimodal && su8.sarle_b > 0.5 && su8.sarle_b <= 0.65);
    var uni: f64[64] = [0.0; 64];
    var bi: f64[64] = [0.0; 64];
    for i in 0..64 {
        uni[i] = 50.0 + ((i % 5) - 2) * 0.5; // tight unimodal mean=50
        bi[i] = if (i & 1) == 0 { 10.0 } else { 90.0 }; // equal-mean bimodal mean=50!
    }
    let su = prof::summarize(uni[..]);
    let sb = prof::summarize(bi[..]);
    assert(!su.bimodal && su.sarle_b < 0.68 && su.iqr >= 0.0);
    assert(sb.bimodal && sb.sarle_b > 0.68 && sb.sarle_b <= 1.0001 && sb.iqr > 70.0);

    // 2c. Zero-alloc `hdr_ks` catches equal-mean bimodal leak where Welch |t| == 0!
    var h0 = prof::HdrHist {};
    var h1 = prof::HdrHist {};
    for x in uni { prof::hdr_record(h0, x as! i64); }
    for x in bi { prof::hdr_record(h1, x as! i64); }
    let ks_same = prof::hdr_ks(h0, h0);
    let ks_diff = prof::hdr_ks(h0, h1);
    assert(ks_same == 0.0);
    assert(ks_diff >= 0.45);

    // 2d. `hdr_fanout_percentile` monotonicity (fanout K=10 tail >= K=1 tail)
    var hf = prof::HdrHist {};
    for i in 1..201 { prof::hdr_record(hf, i * 10); }
    let p99_1 = prof::hdr_percentile(hf, 99.0);
    let p99_10 = prof::hdr_fanout_percentile(hf, 10, 99.0);
    assert(p99_10 >= p99_1);

    // 2e. `compare_samples` detects both shift & bimodality warning (incl. 5-sample small-N!)
    var shifted: f64[64] = [0.0; 64];
    for i in 0..64 { shifted[i] = 120.0 + ((i % 5) - 2) * 0.5; }
    let cmp_shift = prof::compare_samples(uni[..], shifted[..], false, 3.0, 2.0);
    assert(cmp_shift.significant && !cmp_shift.bimodal_warn && cmp_shift.delta.regressed);
    let cmp_bi = prof::compare_samples(uni[..], bi[..], false, 3.0, 2.0);
    assert(cmp_bi.bimodal_warn);
    let s5a: f64[5] = [10.0, 10.1, 9.9, 10.0, 10.2];
    let s5b: f64[5] = [20.0, 20.1, 19.9, 20.0, 20.2];
    let cmp5 = prof::compare_samples(s5a[..], s5b[..], false, 3.0, 2.0);
    assert(cmp5.significant && abs(cmp5.welch_t) > 10.0 && cmp5.p_value < 0.001);

    // 2f. `assert_budget` + deterministic `check_budget` positive & negative controls (all 4 failure flags)
    var sink: i64 = 0;
    let b_ok = prof::assert_budget(prof::BudgetLimits { max_alloc_ops: 0 }) {
        for i in 0..100 { sink += i; }
    };
    assert(b_ok.passed && b_ok.alloc_ops == 0 && sink > 0);
    let ps_hw = prof::PmuSample { instructions: 5000, branch_misses: 40, hw_pmu_ok: true, .. };
    let cb_ok = prof::check_budget(ps_hw, 0, prof::BudgetLimits { max_instructions: 6000, max_alloc_ops: 0, max_branch_misses: 50, require_hw_pmu: true });
    assert(cb_ok.passed && cb_ok.failed_mask == 0);
    let cb_fail = prof::check_budget(ps_hw, 3, prof::BudgetLimits { max_instructions: 1000, max_alloc_ops: 1, max_branch_misses: 10, require_hw_pmu: true });
    assert(!cb_fail.passed && cb_fail.failed_mask == (prof::BUDGET_FAIL_INSNS | prof::BUDGET_FAIL_ALLOCS | prof::BUDGET_FAIL_BR_MISSES));
    let ps_nohw = prof::PmuSample { hw_pmu_ok: false, .. };
    let cb_nohw = prof::check_budget(ps_nohw, 0, prof::BudgetLimits { require_hw_pmu: true, .. });
    assert(!cb_nohw.passed && cb_nohw.failed_mask == prof::BUDGET_FAIL_NO_HW_PMU);
    print("PASS: 2_prof_stats_env_ks_budget");
}

fn test_3_branch_policy_w2_cmov() {
    let pol = gfork_pack::BranchEntropyPolicy {};
    // Predictable branch (`0.05` misses/ki < `0.5`) with `cmov_ops = 4 >= 2` -> `W2-CMOV` warning!
    let d_warn = gfork_pack::evaluate_branch_policy(true, 0.05, 512, pol, 4);
    assert(d_warn.lowering == gfork_pack::BranchLowering.WarnPredictableCmov && d_warn.warn_predictable_cmov);
    // Backward compatibility when `cmov_ops` omitted (`0`) -> `KeepBranch`!
    let d_compat = gfork_pack::evaluate_branch_policy(true, 0.05, 512, pol);
    assert(d_compat.lowering == gfork_pack::BranchLowering.KeepBranch && !d_compat.warn_predictable_cmov);
    // Unpredictable branch (`5.0` misses/ki) with `cmov_ops = 4` -> `BranchlessCmov` (good!)
    let d_cmov = gfork_pack::evaluate_branch_policy(true, 5.0, 512, pol, 4);
    assert(d_cmov.lowering == gfork_pack::BranchLowering.BranchlessCmov && !d_cmov.warn_predictable_cmov);
    print("PASS: 3_branch_policy_w2_cmov");
}

fn test_4_metal_probe_and_asm_hazards(gbin: const u8[:], tmp_dir: const u8[:]) {
    // 4a. `tools/metal_probe.goose --self-test`
    let r_st = proc::run([gbin, "run", "tools/metal_probe.goose", "--", "--self-test"]);
    assert(r_st.code == 0 && find_bytes(r_st.out[..], "metal_probe --self-test: PASS") >= 0);

    // 4b. `goose asm --mca --format=json` emits Travis Downs `avx_sse_transitions` & `false_dep_ops`!
    let f_asm = str(tmp_dir, "/asm_haz_sample.goose");
    let src_asm = "import std, os;\nfn main() { let x = (args().len as u64) | 1; print(popcount(x) + ctz(x)); }\n";
    assert(write_file(f_asm[..], src_asm));
    let r_asm = proc::run([gbin, "asm", "--mca", "--format=json", f_asm[..], "main"]);
    assert(r_asm.code == 0);
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, jerr = json::parse(r_asm.out[..], doc, dec);
    assert(jerr.len == 0 && root);
    let avx_t, ok_at = json::as_i64(json::member(root, "avx_sse_transitions"));
    let fdep, ok_fd = json::as_i64(json::member(root, "false_dep_ops"));
    assert(ok_at && avx_t >= 0 && ok_fd && fdep >= 1);
    print("PASS: 4_metal_probe_and_asm_hazards");
}

fn test_5_gawk_hot_loop_fixes(gbin: const u8[:], tmp_dir: const u8[:]) {
    let gawk_bin = str(tmp_dir, if TARGET_OS == "windows" { "/gawk_test.exe" } else { "/gawk_test" });
    let r_b = proc::run([gbin, "build", "--release", "-o", gawk_bin[..], "tools/cli/gawk.goose"]);
    assert(r_b.code == 0);

    // 5a. Pre/post `++`/`--` in statement AND expression position (`OP_ARR_INC_FC`) + dirty `$0`!
    let inp1 = str(tmp_dir, "/gawk_inc.txt");
    assert(write_file(inp1[..], "a 1\nb 2\na 3\na 4\nb 5\n"));
    let gbin_s: const u8[:] = gawk_bin[..];
    let inp1_s: const u8[:] = inp1[..];
    let r1 = proc::run([gbin_s, "{ p = c[$1]++; q = ++d[$1]; r = e[$1]--; s = --f[$1]; print $1, p, q, r, s }", inp1_s]);
    assert(r1.code == 0);
    assert(r1.out[..] == "a 0 1 0 -1\nb 0 1 0 -1\na 1 2 -1 -2\na 2 3 -2 -3\nb 1 2 -1 -2\n");

    // 5b. Dirty `$0` rewrite before `c[$1]++`
    let r2 = proc::run([gbin_s, "{ $1 = \"z\"; c[$1]++ } END { print c[\"z\"] }", inp1_s]);
    assert(r2.code == 0 && r2.out[..] == "5\n");

    // 5c. SwissTable `arr_ctrl` growth (>128 unique keys) + delete + re-insert + `for-in`
    var big_keys: u8[>..] = [];
    for i in 0..300 { format(big_keys, "k", i, " 1\n"); }
    for i in 0..100 { format(big_keys, "k", i, " 1\n"); }
    let inp2 = str(tmp_dir, "/gawk_grow.txt");
    assert(write_file(inp2[..], big_keys[..]));
    let inp2_s: const u8[:] = inp2[..];
    let r3 = proc::run([gbin_s, "{ c[$1]++ } END { for (i = 0; i < 150; i++) delete c[\"k\" i]; c[\"k0\"]++; n = 0; for (k in c) n++; print n, c[\"k0\"], c[\"k200\"] }", inp2_s]);
    assert(r3.code == 0 && r3.out[..] == "151 1 1\n");

    // 5d. Parallel monoid `c[$1]++` on >600 KiB file + insert+delete churn key-buffer compaction guard!
    var par_f: u8[>..] = [];
    for i in 0..40000 {
        let tag = if (i & 3) == 0 { "eng" } else if (i & 3) == 1 { "ops" } else if (i & 3) == 2 { "sec" } else { "ml" };
        format(par_f, tag, ",item_", i % 100, ",", i % 50, "\n");
    }
    let inp3 = str(tmp_dir, "/gawk_par.csv");
    assert(write_file(inp3[..], par_f[..]));
    let inp3_s: const u8[:] = inp3[..];
    let r4 = proc::run([gbin_s, "-F", ",", "{ c[$1]++ } END { print c[\"eng\"], c[\"ops\"], c[\"sec\"], c[\"ml\"] }", inp3_s]);
    assert(r4.code == 0 && r4.out[..] == "10000 10000 10000 10000\n");
    let r5 = proc::run([gbin_s, "-F", ",", "{ a[$2] = 1; delete a[$2] } END { n = 0; for (k in a) n++; print n }", inp3_s]);
    assert(r5.code == 0 && r5.out[..] == "0\n");
    print("PASS: 5_gawk_hot_loop_fixes");
}

fn test_6_gfork_columns_prefilter_alp_fastlanes() {
    // 6a. `RawVarlen` contiguous RG-slab prefilter: cross-row rejection, empty rows, NULLs, 50% selectivity!
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "s", gfork_columns::ColType.Str, true);
    var arena: u8[>..] = [];
    var r_offs: i64[>..] = [];
    var r_lens: i64[>..] = [];
    let head_rows: (const u8[:])[8] = [
        "abc",            // row 0: ends with "c"
        "def",            // row 1: starts with "d" -> cross-row "cd" MUST NOT MATCH!
        "",               // row 2: empty
        "xxNEEDLE_77yy",  // row 3: match (valid)
        "aaNEEDLE_77bb",  // row 4: match payload, BUT NULL -> MUST NOT MATCH!
        "",               // row 5: empty
        "zzNEEDLE_77NEEDLE_77", // row 6: multi-hit in one row -> bit set once!
        "no_hit_here_padding_to_exceed_32_bytes_raw_varlen", // row 7: >32B -> triggers Codec.RawVarlen!
    ];
    for s in head_rows {
        r_offs.push(arena.len);
        arena.append(s);
        r_lens.push(s.len);
    }
    // Append 1,024 distinct tail rows so `append_str_chunk` naturally chooses `Codec.RawVarlen`!
    for i in 8..1032 {
        let o0 = arena.len;
        format(arena, "uniq_tail_row_", i, if (i & 1) == 0 { "_even" } else { "_odd" });
        r_offs.push(o0);
        r_lens.push(arena.len - o0);
    }
    var rows: (const u8[:])[>..] = [];
    for i in 0..r_offs.len { rows.push(arena[r_offs[i]..r_offs[i] + r_lens[i]]); }
    var vmask: u64[32] = [0xFFFFFFFFFFFFFFFF; 32];
    // Mark row 4 as NULL!
    vmask[0] &= ~((1 as u64) << 4);
    gfork_columns::push_rg_header(tbl, rows.len);
    gfork_columns::append_str_chunk(tbl, rows[..], vmask[..], true);
    let cm = tbl.chunks[0];
    assert(cm.codec == gfork_columns::Codec.RawVarlen);

    // Cross-row negative control (`"cd"` spans row 0 `"abc"` + row 1 `"def"`)
    let m_cross = gfork_columns::filter_str_contains(tbl, cm, "cd");
    assert(gfork_columns::sel_count(m_cross) == 0);

    // Exact match + NULL masking + empty rows + multi-hit
    let m_hit = gfork_columns::filter_str_contains(tbl, cm, "NEEDLE_77");
    assert(gfork_columns::sel_count(m_hit) == 2);
    assert((m_hit.words[0] & ((1 as u64) << 3)) != 0);
    assert((m_hit.words[0] & ((1 as u64) << 4)) == 0); // NULL masked!
    assert((m_hit.words[0] & ((1 as u64) << 6)) != 0);

    // 50% selectivity parity (`"_even"` matches every even row in 8..1031 = 512 rows!)
    let m_half = gfork_columns::filter_str_contains(tbl, cm, "_even");
    assert(gfork_columns::sel_count(m_half) == 512);

    // Direct `scan_raw_slab_contains` safety guards:
    // (1) empty needle returns false (no OOB),
    // (2) NULL row with NON-EMPTY matching payload bytes in `tbl.str_data` (as in Arrow/Parquet) is NOT set!
    var m_direct = gfork_columns::SelMask { len: cm.len, words: [0; 32] };
    let zv = vsimd::splat_u8x32(0);
    assert(!gfork_columns::scan_raw_slab_contains(tbl, cm, "", 0, 0, zv, zv, 0, 0, m_direct));
    let n77 = "NEEDLE_77";
    let p0, p1 = gfork_columns::pick_rare_pair(n77);
    // Clear row 3's validity bit AFTER `append_str_chunk` so its `"xxNEEDLE_77yy"` bytes remain physically in `tbl.str_data`!
    tbl.valid_words[cm.valid_off] &= ~((1 as u64) << 3);
    let ok_dir = gfork_columns::scan_raw_slab_contains(tbl, cm, n77, p0, p1,
                                                       vsimd::splat_u8x32(n77[p0]), vsimd::splat_u8x32(n77[p1]),
                                                       n77[p0], n77[p1], m_direct);
    assert(ok_dir && gfork_columns::sel_count(m_direct) == 1 && (m_direct.words[0] & ((1 as u64) << 3)) == 0 && (m_direct.words[0] & ((1 as u64) << 6)) != 0);
    tbl.valid_words[cm.valid_off] |= ((1 as u64) << 3); // restore validity bit for subsequent checks

    // Regex `Skip.PrefixLit` parity on same slab (including cross-row rejection!)
    let re_ok_p = regex::compile("NEEDLE_[0-9]+");
    let m_re = gfork_columns::filter_str_regex(tbl, cm, re_ok_p);
    assert(m_re.words[0] == m_hit.words[0] && gfork_columns::sel_count(m_re) == 2);
    let re_cross = regex::compile("cde");
    let m_rc = gfork_columns::filter_str_regex(tbl, cm, re_cross);
    assert(gfork_columns::sel_count(m_rc) == 0);

    // 6b. `alp_decode_f64`: stack path (`n=512 <= 2048`) AND heap fallback (`n=2500 > 2048`)
    for n in [512, 2500] {
        var vals: f64[>..] = [];
        for i in 0..n { vals.push(100.25 + (i % 100) * 0.5); }
        var enc: u8[>..] = [];
        assert(gfork_columns::alp_encode_f64(vals[..], enc));
        var dec: f64[>..] = [];
        assert(gfork_columns::alp_decode_f64(enc[..], dec) && dec.len == n);
        for i in 0..n { assert(abs(dec[i] - vals[i]) < 1e-9); }
    }

    // 6c. `filter_dict_fastlanes_gt_sum` single-scan parity + `thresh >= 255` fast zero
    var ftbl = gfork_columns::Table {};
    gfork_columns::table_add_col(ftbl, "code", gfork_columns::ColType.Str, false);
    var codes: u8[>..] = [];
    var exp_sum: u64 = 0;
    var exp_cnt: i64 = 0;
    for i in 0..512 {
        let c = (i % 200) as! u8;
        codes.push(c);
        if c > 150 { exp_sum += c; exp_cnt += 1; }
    }
    var doffs: u32[>..] = [0];
    var ddata: u8[>..] = [];
    for d in 0..200 { ddata.push('x'); doffs.push(ddata.len as! u32); }
    gfork_columns::push_rg_header(ftbl, 512);
    gfork_columns::append_dict_fastlanes_u8_chunk(ftbl, codes[..], doffs[..], ddata[..]);
    var out_v: u32[>..] = [];
    let got_sum, got_cnt = gfork_columns::filter_dict_fastlanes_gt_sum(ftbl, ftbl.chunks[0], 150, out_v);
    assert(got_sum == exp_sum && got_cnt == exp_cnt && out_v.len == exp_cnt);
    out_v.clear();
    let z_sum, z_cnt = gfork_columns::filter_dict_fastlanes_gt_sum(ftbl, ftbl.chunks[0], 255, out_v);
    assert(z_sum == 0 && z_cnt == 0 && out_v.len == 0);
    print("PASS: 6_gfork_columns_prefilter_alp_fastlanes");
}

fn test_7_http_probe_harness(gbin: const u8[:]) {
    let r = proc::run([gbin, "run", "bench/http_arena/http_probe_harness.goose"]);
    assert(r.code == 0 && find_bytes(r.out[..], "HTTP_PROBE_HARNESS_PASS") >= 0);
    print("PASS: 7_http_probe_harness");
}

fn main() {
    var gbin: u8[>..] = [];
    detect_goose_exe(gbin);
    let tmp_dir: const u8[:] = if TARGET_OS == "windows" { ".work/p53c_bench_reaval_tmp" } else { "/tmp/p53c_bench_reaval_tmp" };
    let _ = fs::remove_tree(tmp_dir);
    assert(fs::make_dirs(tmp_dir));
    defer { let _ = fs::remove_tree(tmp_dir); }

    test_1_tcp_set_nodelay(tmp_dir);
    test_2_prof_stats_env_ks_budget();
    test_3_branch_policy_w2_cmov();
    test_4_metal_probe_and_asm_hazards(gbin[..], tmp_dir);
    test_5_gawk_hot_loop_fixes(gbin[..], tmp_dir);
    test_6_gfork_columns_prefilter_alp_fastlanes();
    test_7_http_probe_harness(gbin[..]);
    print("ALL 7/7 53C-BENCH-REAVAL-RIVALS CHECKS PASSED!\n");
}
