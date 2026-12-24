// Phase 35C Track 2 Verification Suite:
// Verifies CLI Frontier Wave 2 + stdlib SIMD bleed-down:
//   1. `vsimd::count_byte` + `vsimd::verify_clmul_prefix_xor` (Z3 QF_BV proof)
//   2. `std::each_line` persistent 64B bitmask (LF, CRLF, long >1 KiB lines, empty lines, no trailing LF)
//   3. `csv::scan_tape` 3-tier AVX2+clmul64, `csv::unescape_in_place`, `csv::scan_delim_nl_64`
//   4. `json::scan_structural` AVX2+clmul64 & `json::skip_container_simd` (incl. bracket mismatch rejection)
//   5. `search::Teddy` Slim (2..8 pats) & FatTeddy (9..64 pats) under `--profile checked` (`@verify::shadow`)
//   6. `regex` `Skip.Teddy` alternation prefilter + leftmost-first `a|ab` tie-break
//   7. `os::dir_open`/`dir_openat`/`read_dir_fast_fd`/`read_dir_du_fd`, Windows `NtQueryDirectoryFile`,
//      & `fs_par::walk_parallel` pull work-stealing on skewed trees (incl. `.ignore` handling)
//   8. End-to-end CLI tools (`ggrep`, `gjq`, `gawk`, `gfd`, `gdu`) built `--profile checked`:
//      - `ggrep -e` (Teddy) / `-c` / `-n` (`vsimd::count_byte`) / deep `openat` dir walk
//      - `gjq` >16-key dup-key O(1) hash dedup + >512 KiB ordered parallel NDJSON + malformed rollback
//      - `gawk` 1-pass `parse_flt_prefix` (`"1e"`, `".5"`, `"info"`) + long single-byte `FS` (`scan_delim_nl_64`)
//        + `/^lit/` `\nprefix` skip preserving `NR`/`FNR`/`END $0`
//        + hardened `@monoid` parallel sum/group-sum, `BEGIN`-init-once, float/overflow fallback, `END $0`
//      - `gfd` & `gdu` (pull work-stealing + `openat` / `NtQueryDirectoryFile`)
import std, os, fs, fs_par, vsimd, csv, json, search, regex, proc, test;

fn build_tool(exe_s: const u8[:], src: const u8[:], out_bin: const u8[:], env_s: const u8[:]) -> bool {
    let r = proc::run([exe_s, "build", "--profile", "checked", src, "-o", out_bin], "", env_s);
    if r.code != 0 {
        print("BUILD FAIL ", src, ": ", r.err[..]);
        return false;
    }
    return true;
}

fn run_stdin(av: (const u8[:])[:], input: const u8[:]) -> proc::Out {
    var argv: u8[>..] = [];
    for a in av {
        argv.append(a);
        argv.push(0);
    }
    return proc::run(proc::Cmd {
        argv: argv[..], cwd_dir: [], env_buf: [], stdin_buf: input, has_stdin: true,
    });
}

fn main() {
    var t = test::begin(20261217);

    var exe: u8[>..] = [];
    let av = args();
    if av.len > 1 { exe.append(av[1]); }
    else if !env("GOOSE_EXE", exe) || exe.len == 0 {
        exe.clear();
        if !env("GOOSE_BIN", exe) || exe.len == 0 { exe.clear(); exe.append("build/goose"); }
    }
    let exe_s: const u8[:] = exe[..];
    let ext:   const u8[:] = if TARGET_OS == "windows" { ".exe" } else { "" };

    let uid = clock_ns();
    let root = str(".work/p35c_t2_", uid);
    let _ = make_dir(".work");
    let _ = fs::remove_tree(root[..]);
    let _ = make_dir(root[..]);

    var gh_val: u8[>..] = [];
    let gh_ok = env("GOOSE_HOME", gh_val) && gh_val.len > 0;
    let env_s = if gh_ok { str("GOOSE_HOME=", gh_val[..]) } else { str("GOOSE_HOME=", root[..], "/gh") };
    if !gh_ok { let _ = make_dir(str(root[..], "/gh")[..]); }

    // ---- Test 1: vsimd::count_byte + verify_clmul_prefix_xor ----
    var cb_ok = vsimd::count_byte("", '\n') == 0 && vsimd::count_byte("abc", '\n') == 0
                && vsimd::count_byte("\n\n\n", '\n') == 3;
    var big_cb: u8[>..] = [];
    var exp_nl: i64 = 0;
    for i in 0..1031 {
        if i % 17 == 0 || i == 63 || i == 64 || i == 127 || i == 1030 {
            big_cb.push('\n');
            exp_nl += 1;
        } else {
            big_cb.push('a' + ((i % 26) as! u8));
        }
    }
    cb_ok = cb_ok && vsimd::count_byte(big_cb[..], '\n') == exp_nl;
    cb_ok = cb_ok && vsimd::verify_clmul_prefix_xor(0)
            && vsimd::verify_clmul_prefix_xor(1)
            && vsimd::verify_clmul_prefix_xor(0x8000000000000001)
            && vsimd::verify_clmul_prefix_xor(0x55AA33CC11223344);
    test::check(t, "1_vsimd_count_byte_and_clmul_prop", cb_ok);

    // ---- Test 2: std::each_line (LF, CRLF, empty lines, >1 KiB line, no trailing LF) ----
    var el_buf: u8[>..] = [];
    el_buf.append("first\r\n\n");
    for _ in 0..1200 { el_buf.push('x'); }
    el_buf.append("\nlast_no_nl");
    var el_lens: i64[>..] = [];
    var el_first: u8[>..] = [];
    var el_last:  u8[>..] = [];
    each_line(el_buf[..]) { ln =>
        el_lens.push(ln.len);
        if el_lens.len == 1 { el_first.append(ln); }
        el_last.clear();
        el_last.append(ln);
    };
    let el_ok = el_lens.len == 4 && el_lens[0] == 5 && el_lens[1] == 0
                && el_lens[2] == 1200 && el_lens[3] == 10
                && el_first[..] == "first" && el_last[..] == "last_no_nl";
    test::check(t, "2_std_each_line_simd", el_ok);

    // ---- Test 3: csv::scan_tape 3-tier + unescape_in_place + scan_delim_nl_64 ----
    var csv_in: u8[>..] = [];
    // Tier 0 (no seps/quotes/nl > 64B), Tier 1a (sep only), Tier 1b (sep+nl), Tier 2 (quoted with embedded `,` & `\n`)
    for _ in 0..70 { csv_in.push('A'); }
    csv_in.append(",b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t,u,v,w,x,y,z,0,1,2,3,4,5,6,7,8\n");
    csv_in.append("\"hello, \"\"world\"\"\",\n\"multi\nline\",end");
    var tape: u32[>..] = [];
    csv::scan_tape(csv_in[..], ',', tape);
    // Row 1: 35 cols (34 commas + 1 nl); Row 2: 2 cols (1 comma + 1 nl); Row 3: 2 cols (1 comma + synthetic eof nl)
    var n_rows: i64 = 0;
    for tok in tape {
        if (tok & 0x80000000) != 0 { n_rows += 1; }
    }
    var unesc_buf: u8[>..] = [];
    unesc_buf.append("say \"\"hi\"\" and \"\"bye\"\"!");
    let ulen = csv::unescape_in_place(unesc_buf[..]);
    var d64_buf: u8[>..] = [];
    for i in 0..64 {
        if i == 3 || i == 31 || i == 32 || i == 63 { d64_buf.push(','); }
        else if i == 10 || i == 40 { d64_buf.push('\n'); }
        else { d64_buf.push('z'); }
    }
    let sm64, nm64 = csv::scan_delim_nl_64(d64_buf[..], 0, ',');
    let exp_sm: u64 = ((1 as u64) << 3) | ((1 as u64) << 31) | ((1 as u64) << 32) | ((1 as u64) << 63);
    let exp_nm: u64 = ((1 as u64) << 10) | ((1 as u64) << 40);
    let csv_ok = n_rows == 3 && tape.len == 39
                 && unesc_buf[..ulen] == "say \"hi\" and \"bye\"!"
                 && sm64 == exp_sm && nm64 == exp_nm;
    test::check(t, "3_csv_scan_tape_unescape_delim64", csv_ok);

    // ---- Test 4: json::scan_structural + json::skip_container_simd ----
    var j_in: u8[>..] = [];
    j_in.append("{\"pad\":\"");
    for _ in 0..70 { j_in.push('x'); }
    j_in.append("\\\"}\\\"\",\"nest\":{\"a\":[1,2,{\"b\":\"[}]\"}],\"c\":true},\"tail\":42}");
    var st_idx: u32[>..] = [];
    json::scan_structural(j_in[..], st_idx);
    let nest_pos = find_bytes(j_in[..], "{\"a\":");
    let skip_end = json::skip_container_simd(j_in[..], nest_pos);
    let bad_mis = json::skip_container_simd("{\"a\":[1,2}", 0);
    let bad_unterm = json::skip_container_simd("{\"a\":[1,2]", 0);
    let json_ok = st_idx.len > 10 && nest_pos > 0 && skip_end > nest_pos
                  && j_in[skip_end] == ',' && j_in[skip_end + 1..skip_end + 7] == "\"tail\""
                  && bad_mis == -1 && bad_unterm == -1;
    test::check(t, "4_json_structural_and_skip_container", json_ok);

    // ---- Test 5: search::Teddy Slim (2..8) & FatTeddy (9..32) + @verify::shadow ----
    let slim_pats: (const u8[:])[] = ["alpha", "beta", "gamma", "delta", "epsilon", "zeta"];
    let t_slim = search::teddy_build(slim_pats[..]);
    let ok_slim = t_slim.n_pats == 6;
    var hay: u8[>..] = [];
    for _ in 0..100 { hay.push(' '); }
    hay.append("xxepsilon_and_beta_end");
    let sp1, si1 = search::teddy_find(t_slim, hay[..], 0);
    let sp2, si2 = search::teddy_find(t_slim, hay[..], sp1 + 1);
    let sp3, si3 = search::teddy_find(t_slim, hay[..], sp2 + 1);

    // 14 patterns -> FatTeddy (16-bucket lo/hi lanes)
    let fat_pats: (const u8[:])[] = [
        "kw01", "kw02", "kw03", "kw04", "kw05", "kw06", "kw07",
        "kw08", "kw09", "kw10", "kw11", "kw12", "kw13", "kw14",
    ];
    let t_fat = search::teddy_build(fat_pats[..]);
    let ok_fat = t_fat.n_pats == 14;
    var hay2: u8[>..] = [];
    for _ in 0..80 { hay2.push('.'); }
    hay2.append("..kw13..kw02..");
    let fp1, fi1 = search::teddy_find(t_fat, hay2[..], 0);
    let fp2, fi2 = search::teddy_find(t_fat, hay2[..], fp1 + 1);
    let teddy_ok = ok_slim && !t_slim.is_fat && sp1 == 102 && si1 == 4
                   && sp2 == 114 && si2 == 1 && sp3 == -1 && si3 == -1
                   && ok_fat && t_fat.is_fat && fp1 == 82 && fi1 == 12
                   && fp2 == 88 && fi2 == 1;
    test::check(t, "5_search_teddy_slim_and_fat", teddy_ok);

    // ---- Test 6: regex Skip.Teddy + leftmost-first tie-break `a|ab` / `foo|foobar` ----
    var rerr: u8[>..] = [];
    var re_alt = regex::compile("alpha|beta|gamma|delta", rerr);
    let ms1, me1 = regex::find(re_alt, hay[..]);
    var re_tie = regex::compile("foo|foobar", rerr);
    let ts1, te1 = regex::find(re_tie, "xxfoobarxx");
    var re_tie2 = regex::compile("foobar|foo", rerr);
    let ts2, te2 = regex::find(re_tie2, "xxfoobarxx");
    let re_ok = rerr.len == 0 && ms1 == 114 && me1 == 118
                && ts1 == 2 && te1 == 5 && ts2 == 2 && te2 == 8;
    test::check(t, "6_regex_teddy_and_leftmost_first", re_ok);

    // ---- Test 7: OS dir_open/openat/NtQueryDirectoryFile + fs_par::walk_parallel on skewed tree ----
    let tree = str(root[..], "/tree");
    let _ = make_dir(tree[..]);
    let _ = make_dir(str(tree[..], "/heavy")[..]);
    let _ = make_dir(str(tree[..], "/heavy/sub1")[..]);
    let _ = make_dir(str(tree[..], "/heavy/sub2")[..]);
    let _ = make_dir(str(tree[..], "/heavy/sub2/deep")[..]);
    let _ = make_dir(str(tree[..], "/ignored_dir")[..]);
    let _ = write_file(str(tree[..], "/heavy/.ignore")[..], "skip.txt\n");
    let _ = write_file(str(tree[..], "/heavy/skip.txt")[..], "ignored");
    let _ = write_file(str(tree[..], "/heavy/keep.txt")[..], "kept alpha\n");
    let _ = write_file(str(tree[..], "/heavy/sub1/a.txt")[..], "beta line\n");
    let _ = write_file(str(tree[..], "/heavy/sub2/deep/b.txt")[..], "gamma line\n");
    let _ = write_file(str(tree[..], "/ignored_dir/c.txt")[..], "delta line\n");

    var pa = fs::PathArena { .. };
    let w_ok = fs_par::walk_parallel(tree[..], fs::WalkOpts { respect_gitignore: true, .. }, pa);
    var saw_keep = false;
    var saw_skip = false;
    var saw_deep = false;
    for i in 0..pa.offs.len {
        let p = pa.text[pa.offs[i]..pa.offs[i] + pa.lens[i]];
        if find_bytes(p, "keep.txt") >= 0 { saw_keep = true; }
        if find_bytes(p, "skip.txt") >= 0 { saw_skip = true; }
        if find_bytes(p, "deep/b.txt") >= 0 || find_bytes(p, "deep\\b.txt") >= 0 { saw_deep = true; }
    }
    var fd_ok = true;
    if TARGET_OS == "linux" {
        let rfd = dir_open(tree[..]);
        if rfd < 0 { fd_ok = false; }
        else {
            let hfd = dir_openat(rfd, "heavy");
            var r_raw: u8[>..] = [];
            var d_dirs: u8[>..] = [];
            var d_hl: u8[>..] = [];
            var db: i64 = 0;
            var dd: i64 = 0;
            var df: i64 = 0;
            fd_ok = hfd >= 0 && read_dir_fast_fd(hfd, r_raw) && find_bytes(r_raw[..], "keep.txt") >= 0;
            if hfd >= 0 { dir_close(hfd); }
            let hfd2 = dir_openat(rfd, "heavy");
            fd_ok = fd_ok && hfd2 >= 0 && read_dir_du_fd(hfd2, d_dirs, db, dd, df, d_hl) && df >= 2;
            if hfd2 >= 0 { dir_close(hfd2); }
            dir_close(rfd);
        }
    }
    test::check(t, "7_fs_par_work_steal_and_openat", w_ok && saw_keep && !saw_skip && saw_deep && fd_ok);

    // ---- Test 8: Build all 5 CLI tools with `--profile checked` ----
    let ggrep_b = str(root[..], "/ggrep", ext);
    let gjq_b   = str(root[..], "/gjq", ext);
    let gawk_b  = str(root[..], "/gawk", ext);
    let gfd_b   = str(root[..], "/gfd", ext);
    let gdu_b   = str(root[..], "/gdu", ext);
    let ggrep_s: const u8[:] = ggrep_b[..];
    let gjq_s:   const u8[:] = gjq_b[..];
    let gawk_s:  const u8[:] = gawk_b[..];
    let gfd_s:   const u8[:] = gfd_b[..];
    let gdu_s:   const u8[:] = gdu_b[..];
    let tree_s:  const u8[:] = tree[..];
    let b_ok = build_tool(exe_s, "tools/cli/ggrep.goose", ggrep_s, env_s[..])
               && build_tool(exe_s, "tools/cli/gjq.goose", gjq_s, env_s[..])
               && build_tool(exe_s, "tools/cli/gawk.goose", gawk_s, env_s[..])
               && build_tool(exe_s, "tools/cli/gfd.goose", gfd_s, env_s[..])
               && build_tool(exe_s, "tools/cli/gdu.goose", gdu_s, env_s[..]);
    test::check(t, "8_build_5_cli_tools_checked", b_ok);
    if !b_ok {
        let _ = fs::remove_tree(root[..]);
        exit(test::finish(t, "phase35c_track2_verify"));
    }

    // ---- Test 9: ggrep -e (Teddy) / -n (count_byte) / openat walk ----
    let gr1 = proc::run([ggrep_s, "-n", "-e", "alpha", "-e", "beta", "-e", "gamma", tree_s]);
    let ggrep_ok = gr1.code == 0 && find_bytes(gr1.out[..], "keep.txt:1:kept alpha") >= 0
                   && find_bytes(gr1.out[..], "a.txt:1:beta line") >= 0
                   && find_bytes(gr1.out[..], "b.txt:1:gamma line") >= 0
                   && find_bytes(gr1.out[..], "skip.txt") < 0;
    test::check(t, "9_ggrep_teddy_count_byte_openat", ggrep_ok);

    // ---- Test 10: gjq >16-key dup-key O(1) hash + >512 KiB ordered parallel NDJSON ----
    var wide_obj: u8[>..] = [];
    wide_obj.push('{');
    for i in 0..40 {
        if i > 0 { wide_obj.push(','); }
        format(wide_obj, "\"k", i, "\":", i);
    }
    wide_obj.append(",\"k0\":999,\"k25\":888,\"k39\":777}\n");
    let jq_wide = run_stdin([gjq_s, "-c", "[.k0, .k25, .k39, (. | length)]"], wide_obj[..]);

    let par_ndjson = str(root[..], "/par.ndjson");
    let par_nd_s: const u8[:] = par_ndjson[..];
    var nd_buf: u8[>..] = [];
    var exp_nd: u8[>..] = [];
    for i in 0..10000 {
        format(nd_buf, "{\"id\":", i, ",\"tag\":\"row_", i, "\",\"pad\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}\n");
        if i % 1000 == 0 {
            format(exp_nd, "row_", i, "\n");
        }
    }
    let _ = write_file(par_nd_s, nd_buf[..]);
    // Ordered parallel NDJSON (>650 KiB): verify EXACT row order preserved!
    let jq_par1 = proc::run([gjq_s, "-r", ".id", par_nd_s]);
    var exp_ids: u8[>..] = [];
    for i in 0..10000 { format(exp_ids, i, "\n"); }
    let jq_par2 = proc::run([gjq_s, "-r", "select(.id == 9999) | .tag", par_nd_s]);
    // Parallel NDJSON `-e` exit status + malformed-chunk rollback:
    let jq_par_e0 = proc::run([gjq_s, "-e", "-r", "select(.id == 9999) | .id", par_nd_s]);
    let jq_par_e4 = proc::run([gjq_s, "-e", "-r", "select(.id == 99999) | .id", par_nd_s]);
    let bad_par_nd = str(root[..], "/par_bad.ndjson");
    let bad_par_s: const u8[:] = bad_par_nd[..];
    var bad_nd: u8[>..] = [];
    bad_nd.append(nd_buf[..]);
    bad_nd.append("{\"id\":broken}\n");
    let _ = write_file(bad_par_s, bad_nd[..]);
    let jq_par_bad = proc::run([gjq_s, "-r", ".id", bad_par_s]);
    let gjq_ok = jq_wide.code == 0 && jq_wide.out[..] == "[999,888,777,40]\n"
                 && jq_par1.code == 0 && jq_par1.out[..] == exp_ids[..]
                 && jq_par2.code == 0 && jq_par2.out[..] == "row_9999\n"
                 && jq_par_e0.code == 0 && jq_par_e4.code == 4 && jq_par_bad.code == 5;
    test::check(t, "10_gjq_wide_dup_and_par_ndjson", gjq_ok);

    // ---- Test 11: gawk parse_flt_prefix + scan_delim_nl_64 + /^lit/ skip + @monoid parallel ----
    let aw_num = run_stdin([gawk_s, "{ print $1 + 0, $2 + 0, $3 + 0, $4 + 0 }"], ".5 1e info -3.25e1\n");
    var long_csv: u8[>..] = [];
    for i in 0..25 {
        if i > 0 { long_csv.push(','); }
        format(long_csv, "col_", i);
    }
    long_csv.append(",\n");
    let aw_lcsv = run_stdin([gawk_s, "-F", ",", "{ print NF, $1, $15, $25, ($26 == \"\" ? 1 : 0) }"], long_csv[..]);

    // `/^HIT/` `\nprefix` skip: verify NR, FNR, and END `$0` are exact!
    let aw_pf = run_stdin([gawk_s, "/^HIT/ { print NR, FNR, $2 } END { print \"END\", NR, $0 }"],
                          "miss 1\nmiss 2\nHIT 3\nmiss 4\nmiss 5\nHIT 6\nlast 7\n");

    // >512 KiB CSV for hardened `@monoid` parallel aggregation:
    let big_csv = str(root[..], "/big_monoid.csv");
    let big_csv_s: const u8[:] = big_csv[..];
    var mc_buf: u8[>..] = [];
    var exp_sum: i64 = 100; // BEGIN { s = 100 }
    var exp_g0:  i64 = 0;
    var exp_g1:  i64 = 0;
    for i in 0..16000 {
        let g = i % 2;
        let v = (i % 97) + 1;
        format(mc_buf, "grp", g, ",", v, ",padding_text_for_size_threshold_xxxx\n");
        exp_sum += v;
        if g == 0 { exp_g0 += v; } else { exp_g1 += v; }
    }
    let _ = write_file(big_csv_s, mc_buf[..]);
    let aw_par1 = proc::run([
        gawk_s, "-F", ",",
        "BEGIN { s = 100 } { s += $2; g[$1] += $2 } END { print s, g[\"grp0\"], g[\"grp1\"], NR, $1 }",
        big_csv_s,
    ]);
    let exp_par1 = str(exp_sum, " ", exp_g0, " ", exp_g1, " 16000 grp1\n");

    // Float fallback test (>512 KiB with fractional values): must NOT lose precision or fail!
    let flt_csv = str(root[..], "/big_flt.csv");
    let flt_csv_s: const u8[:] = flt_csv[..];
    var fc_buf: u8[>..] = [];
    for i in 0..16000 {
        format(fc_buf, "k,0.5,padding_text_for_size_threshold_xxxx\n");
    }
    let _ = write_file(flt_csv_s, fc_buf[..]);
    let aw_par_flt = proc::run([gawk_s, "-F", ",", "{ s += $2 } END { print s, NR }", flt_csv_s]);

    // Multi-file float + int monoid test: small float file followed by >512 KiB int file must NOT wipe 0.5!
    let sm_flt = str(root[..], "/sm_flt.csv");
    let sm_flt_s: const u8[:] = sm_flt[..];
    let _ = write_file(sm_flt_s, "grp0,0.5,pad\n");
    let aw_multi = proc::run([gawk_s, "-F", ",", "{ s += $2 } END { print s, NR }", sm_flt_s, big_csv_s]);
    let exp_multi = str(exp_sum - 100, ".5 16001\n");

    // Numeric `BEGIN { FS = 0 }` parallel monoid test:
    let numfs_csv = str(root[..], "/numfs.csv");
    let numfs_s: const u8[:] = numfs_csv[..];
    var nf_buf: u8[>..] = [];
    for _ in 0..16000 {
        nf_buf.append("a070padding_text_for_size_threshold_xxxx\n");
    }
    let _ = write_file(numfs_s, nf_buf[..]);
    let aw_numfs = proc::run([gawk_s, "BEGIN { FS = 0 } { s += $2 } END { print s, NR }", numfs_s]);

    let gawk_ok = aw_num.code == 0 && aw_num.out[..] == "0.5 1 0 -32.5\n"
                  && aw_lcsv.code == 0 && aw_lcsv.out[..] == "26 col_0 col_14 col_24 1\n"
                  && aw_pf.code == 0 && aw_pf.out[..] == "3 3 3\n6 6 6\nEND 7 last 7\n"
                  && aw_par1.code == 0 && aw_par1.out[..] == exp_par1[..]
                  && aw_par_flt.code == 0 && aw_par_flt.out[..] == "8000 16000\n"
                  && aw_multi.code == 0 && aw_multi.out[..] == exp_multi[..]
                  && aw_numfs.code == 0 && aw_numfs.out[..] == "112000 16000\n";
    if !gawk_ok {
        print("gawk debug num=", aw_num.out[..], " lcsv=", aw_lcsv.out[..], " pf=", aw_pf.out[..],
              " par1=", aw_par1.out[..], " exp1=", exp_par1[..], " flt=", aw_par_flt.out[..],
              " multi=", aw_multi.out[..], " expm=", exp_multi[..], " numfs=", aw_numfs.out[..]);
    }
    test::check(t, "11_gawk_flt_simd_prefix_par_monoid", gawk_ok);

    // ---- Test 12: gfd & gdu (work-stealing + openat / NtQueryDirectoryFile) ----
    let fd_r = proc::run([gfd_s, "-e", "txt", "", tree_s]);
    let du_r = proc::run([gdu_s, "-s", "-b", tree_s]);
    let fd_du_ok = fd_r.code == 0 && find_bytes(fd_r.out[..], "keep.txt") >= 0
                   && find_bytes(fd_r.out[..], "b.txt") >= 0 && find_bytes(fd_r.out[..], "skip.txt") < 0
                   && du_r.code == 0 && du_r.out.len > 0;
    if !fd_du_ok {
        print("fd_du debug fd_code=", fd_r.code, " fd_out=", fd_r.out[..], " du_code=", du_r.code, " du_out=", du_r.out[..]);
    }
    test::check(t, "12_gfd_and_gdu_work_stealing", fd_du_ok);

    let _ = fs::remove_tree(root[..]);
    let rc = test::finish(t, "phase35c_track2_verify");
    if rc != 0 { exit(rc); }
}
