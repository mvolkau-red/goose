// Track 37C-Perf-2 Wave 2B-2 Verification Suite:
//   1. 1/2/3/4-byte Slim & Fat Teddy bit-exact leftmost-first parity (`@verify::shadow`)
//   2. `regex::Regex` `pure_teddy` DFA-skipping multi-literal alternations (incl. captures)
//   3. `ggrep` E2E: pull work-stealing (`min(hw,8)`), `-e` pure Teddy, `-l`, Linux `openat`
//   4. `gawk` E2E: cached 64B `(sm,nm)` block scanner (`\r\n`/empty/`FS` mutation guards) + dynamic regex cache
//   5. `gjq` E2E: RFC-strict iterative `fast_skip_value` + pre-escaped output keys (`-c`)
import std, os, fs, proc, search, regex, test;

fn exe_path(out: u8[>..]&) {
    if env("GOOSE_EXE", out) && out.len > 0 { return; }
    if env("GOOSE_BIN", out) && out.len > 0 { return; }
    if TARGET_OS == "windows" { out.append("build_win\\goose.exe"); }
    else { out.append("build/goose"); }
}

fn test_1_teddy_3b_4b_slim_and_fat(s: test::Suite&) {
    var ok = true;
    // 1-byte, 2-byte, 3-byte, 4-byte Slim (<=8) and 4-byte Fat (12 pats)
    let p1: (const u8[:])[3] = ["x", "yy", "zzz"];
    let t1 = search::teddy_build(p1[..]);
    if t1.fp_len != 1 || t1.is_fat || !search::teddy_verify_masks(t1) { ok = false; }

    let p2: (const u8[:])[3] = ["ab", "cdx", "efgh"];
    let t2 = search::teddy_build(p2[..]);
    if t2.fp_len != 2 || t2.is_fat || !search::teddy_verify_masks(t2) { ok = false; }

    let p3: (const u8[:])[4] = ["foo", "foobar", "bar", "bazqux"];
    let t3 = search::teddy_build(p3[..]);
    if t3.fp_len != 3 || t3.is_fat || !search::teddy_verify_masks(t3) { ok = false; }

    let p4: (const u8[:])[4] = ["foobar", "foo1", "alpha", "omega99"];
    let t4 = search::teddy_build(p4[..]);
    if t4.fp_len != 4 || t4.is_fat || !search::teddy_verify_masks(t4) { ok = false; }

    let pfat: (const u8[:])[12] = [
        "alpha1", "bravo2", "charlie", "delta4", "echo55", "foxtrot",
        "golf77", "hotel8", "india9", "juliet", "kilo11", "lima12",
    ];
    let tf = search::teddy_build(pfat[..]);
    if tf.fp_len != 4 || !tf.is_fat || !search::teddy_verify_masks(tf) { ok = false; }

    // Boundary-length sweep (0..130 bytes) comparing `teddy_find` against `teddy_find_ref`
    var hay: u8[>..] = [];
    for n in 0..130 {
        hay.clear();
        for i in 0..n { hay.push(('a' + ((i * 7 + n) % 26)) as! u8); }
        if n >= 12 {
            let pos = n - 7;
            if pos >= 0 && pos + 6 <= n {
                hay[pos..pos + 6].copy_from("foobar");
            }
        }
        let a1, i1 = search::teddy_find(t3, hay[..], 0);
        let r1, ri1 = search::teddy_find_ref(t3, hay[..], 0);
        if a1 != r1 || i1 != ri1 { ok = false; break; }

        let a2, i2 = search::teddy_find(t4, hay[..], 0);
        let r2, ri2 = search::teddy_find_ref(t4, hay[..], 0);
        if a2 != r2 || i2 != ri2 { ok = false; break; }

        if n >= 18 {
            let p2x = n - 9;
            hay[p2x..p2x + 6].copy_from("kilo11");
        }
        let a3, i3 = search::teddy_find(tf, hay[..], 0);
        let r3, ri3 = search::teddy_find_ref(tf, hay[..], 0);
        if a3 != r3 || i3 != ri3 { ok = false; break; }
    }

    // Leftmost-first priority tie-break (`foo|foobar` -> "foo", `foobar|foo` -> "foobar")
    let tp_a: (const u8[:])[2] = ["foo", "foobar"];
    let ta = search::teddy_build(tp_a[..]);
    let pos_a, pid_a = search::teddy_find(ta, "xxx foobar yyy", 0);
    if pos_a != 4 || pid_a != 0 { ok = false; }

    let tp_b: (const u8[:])[2] = ["foobar", "foo"];
    let tb = search::teddy_build(tp_b[..]);
    let pos_b, pid_b = search::teddy_find(tb, "xxx foobar yyy", 0);
    if pos_b != 4 || pid_b != 0 { ok = false; }

    test::check(s, "teddy_3b_4b_slim_fat_and_leftmost_first", ok);
}

fn test_2_regex_pure_teddy_skips_dfa(s: test::Suite&) {
    var ok = true;
    var err: u8[>..] = [];
    var re_pure = regex::compile("(?:alpha1)|(?:bravo2)|(?:charlie)|(?:delta4)", err);
    if err.len > 0 || !re_pure.pure_teddy { ok = false; }

    var re_mixed = regex::compile("alpha[0-9]+|bravo.*", err);
    if err.len > 0 || re_mixed.pure_teddy { ok = false; }

    var re_anc = regex::compile("^alpha|bravo$", err);
    if err.len > 0 || re_anc.pure_teddy { ok = false; }

    let text = "00000000000000000000000000000000 alpha1 --- charlie --- bravo2 --- delta4";
    let ms, me = regex::find(re_pure, text);
    if ms != 33 || me != 39 { ok = false; }
    if regex::find_start(re_pure, text, 0, me) != 33 { ok = false; }
    if regex::find_start(re_pure, text, 34, me) != -1 { ok = false; }
    if regex::count(re_pure, text) != 4 { ok = false; }

    var got_cnt: i64 = 0;
    regex::each_match(re_pure, text) { a, b =>
        if b <= a { ok = false; }
        got_cnt += 1;
    };
    if got_cnt != 4 { ok = false; }

    // Captures on pure-Teddy pattern still work via backtracking over `re.prog`
    var re_cap = regex::compile("(foo|foobar)", err);
    if err.len > 0 || !re_cap.pure_teddy { ok = false; }
    var cap_hits: i64 = 0;
    regex::each_captures(re_cap, "zz foobar ww") { c =>
        if regex::group(c, 1) != "foo" { ok = false; }
        cap_hits += 1;
    };
    if cap_hits != 1 { ok = false; }

    test::check(s, "regex_pure_teddy_skips_dfa_and_captures", ok);
}

fn test_3_cli_ggrep_gawk_gjq_e2e(s: test::Suite&) {
    var goose: u8[>..] = [];
    exe_path(goose);

    var wdir: u8[>..] = [];
    format(wdir, ".work/w2b2_", TARGET_OS, "_", clock_ns());
    let _ = fs::remove_tree(wdir[..]);
    assert(fs::make_dirs(wdir[..]));
    defer { let _ = fs::remove_tree(wdir[..]); }

    let ggrep_bin = fs::join(wdir[..], if TARGET_OS == "windows" { "ggrep.exe" } else { "ggrep" });
    let gawk_bin = fs::join(wdir[..], if TARGET_OS == "windows" { "gawk.exe" } else { "gawk" });
    let gjq_bin = fs::join(wdir[..], if TARGET_OS == "windows" { "gjq.exe" } else { "gjq" });

    let g_s: const u8[:] = goose[..];
    let ggrep_s: const u8[:] = ggrep_bin[..];
    let gawk_s: const u8[:] = gawk_bin[..];
    let gjq_s: const u8[:] = gjq_bin[..];
    let rb1 = proc::run([g_s, "build", "tools/cli/ggrep.goose", "-o", ggrep_s], "", "");
    let rb2 = proc::run([g_s, "build", "tools/cli/gawk.goose", "-o", gawk_s], "", "");
    let rb3 = proc::run([g_s, "build", "tools/cli/gjq.goose", "-o", gjq_s], "", "");

    // 3a. ggrep: 10 subdirs (pull work-stealing + Linux openat) + multi-literal `-e` (pure Teddy)
    var ok_grep = rb1.code == 0;
    if ok_grep {
        let tree = fs::join(wdir[..], "tree");
        let tree_s: const u8[:] = tree[..];
        for d in 0..10 {
            var dname: u8[>..] = [];
            format(dname, "sub_", d);
            let sd = fs::join(tree_s, dname[..]);
            assert(fs::make_dirs(sd[..]));
            let fp = fs::join(sd[..], "data.txt");
            var content: u8[>..] = [];
            if d % 2 == 0 {
                format(content, "header line\npadding0123456789012345678901234567890 needle_", d, " tail\nfooter\n");
            } else {
                content.append("unrelated line 1\nunrelated line 2\n");
            }
            assert(write_file(fp[..], content[..]));
        }
        let rg = proc::run([
            ggrep_s, "-c", "-j", "4",
            "-e", "needle_0", "-e", "needle_2", "-e", "needle_4", "-e", "needle_6", "-e", "needle_8",
            tree_s,
        ], "", "");
        if rg.code != 0 { ok_grep = false; }
        // Exactly 5 files matched, each with count 1 and expected even subdirs
        var lines: i64 = 0;
        for b in rg.out[..] { if b == '\n' { lines += 1; } }
        if lines != 5 || find_bytes(rg.out[..], "sub_0") < 0 || find_bytes(rg.out[..], "sub_8") < 0
           || find_bytes(rg.out[..], "sub_1") >= 0 { ok_grep = false; }
        let rgl = proc::run([
            ggrep_s, "-l", "-e", "needle_0", "-e", "needle_4", tree_s,
        ], "", "");
        if rgl.code != 0 { ok_grep = false; }
        var l_lines: i64 = 0;
        for b in rgl.out[..] { if b == '\n' { l_lines += 1; } }
        if l_lines != 2 || find_bytes(rgl.out[..], "sub_0") < 0 || find_bytes(rgl.out[..], "sub_4") < 0 { ok_grep = false; }
    }
    test::check(s, "ggrep_pull_steal_pure_teddy_and_openat", ok_grep);

    // 3b. gawk: cached 64B (sm,nm) scanner with CRLF (incl. 63/64 straddle), empty lines, exact 64B, no trailing NL, FS mutation, dyn regex cache
    var ok_awk = rb2.code == 0;
    if ok_awk {
        let csv_p = fs::join(wdir[..], "mix.csv");
        let csv_s: const u8[:] = csv_p[..];
        var csv_data: u8[>..] = [];
        csv_data.append("a,10,foo\r\n");
        csv_data.append("\r\n");
        csv_data.append("b,20,bar\n");
        // Line whose `\r\n` straddles byte 63/64 (exact 64B prefix before `\n`!)
        csv_data.append("x,1,01234567890123456789012345678901234567890123456789012345678\r\n");
        csv_data.append("c|40|qux"); // no trailing newline + FS mutated to "|"
        assert(write_file(csv_s, csv_data[..]));

        let prog = "NR==5 { FS=\"|\" } { if (NF==0) { print \"EMPTY\" } else { gsub(\"a\", \"A\", $3); print $1 \":\" $2 \":\" $3 \":\" NF } }";
        let ra = proc::run([gawk_s, "-F,", prog, csv_s], "", "");
        let want = "a:10:foo:3\nEMPTY\nb:20:bAr:3\nx:1:01234567890123456789012345678901234567890123456789012345678:3\nc:40:qux:3\n";
        if ra.code != 0 || ra.out[..] != want { ok_awk = false; }

        // Also test `$2` limit truncation (no `NF`), `$0` mutation, and invalid dynamic regex
        let ra2 = proc::run([gawk_s, "-F,", "{ $0=$0; sub(\"[bad\", \"X\", $2); print $2 }", csv_s], "", "");
        if ra2.code != 0 || ra2.out[..] != "10\n\n20\n1\n\n" { ok_awk = false; }
    }
    test::check(s, "gawk_cached_64b_scanner_guards_and_dyn_re_cache", ok_awk);

    // 3c. gjq: RFC-strict iterative `fast_skip_value` + pre-escaped output keys (`-c`) + malformed rejections
    var ok_jq = rb3.code == 0;
    if ok_jq {
        let nd_p = fs::join(wdir[..], "rows.ndjson");
        let nd_s: const u8[:] = nd_p[..];
        let nd = "{\"skip\":{\"nested\":[1,true,false,null,[],{\"z\":\"ok\"}]},\"id\":1,\"name\":\"alice\",\"score\":95}\n{\"skip\":[{\"a\":2}],\"id\":2,\"name\":\"bob\",\"score\":50}\n{\"skip\":{},\"id\":3,\"name\":\"carol\",\"score\":88}\n";
        assert(write_file(nd_s, nd));

        let rj = proc::run([
            gjq_s, "-c", "select(.score >= 80) | {\"k\\\"1\": .id, user: .name}", nd_s,
        ], "", "");
        let jwant = "{\"k\\\"1\":1,\"user\":\"alice\"}\n{\"k\\\"1\":3,\"user\":\"carol\"}\n";
        if rj.code != 0 || rj.out[..] != jwant { ok_jq = false; }

        // Strict RFC-8259 malformed inputs inside skipped values MUST all fail!
        let bad_cases: (const u8[:])[6] = [
            "{\"skip\":[01],\"id\":1}\n",
            "{\"skip\":[1,],\"id\":1}\n",
            "{\"skip\":{\"a\":1,},\"id\":1}\n",
            "{\"skip\":{a:1},\"id\":1}\n",
            "{\"skip\":-01,\"id\":1}\n",
            "{\"skip\":trueX,\"id\":1}\n",
        ];
        let bad_p = fs::join(wdir[..], "bad.ndjson");
        let bad_s: const u8[:] = bad_p[..];
        for bc in bad_cases {
            assert(write_file(bad_s, bc));
            let rbad = proc::run([gjq_s, "-c", ".id", bad_s], "", "");
            if rbad.code == 0 { ok_jq = false; }
        }
    }
    test::check(s, "gjq_iterative_rfc_skip_and_preescaped_keys", ok_jq);
}

fn test_4_tla_prefetch_sharding_and_vals_lut(s: test::Suite&) {
    var goose: u8[>..] = [];
    exe_path(goose);
    let g_s: const u8[:] = goose[..];

    var wdir: u8[>..] = [];
    format(wdir, ".work/w2b2_tla_", TARGET_OS, "_", clock_ns());
    let _ = fs::remove_tree(wdir[..]);
    assert(fs::make_dirs(wdir[..]));
    defer { let _ = fs::remove_tree(wdir[..]); }

    // 8192-state spec exercising `small_int_lut` (-64..1023 + outside -65/1024), hash-tagged `vtab`,
    // `wseen.len >= 4096` batched 16-ahead `prefetch_read` in `emit()`, and Lemire `shard_owner`!
    let spec_p = fs::join(wdir[..], "W2B2Grid.tla");
    let cfg_p = fs::join(wdir[..], "W2B2Grid.cfg");
    let spec_s: const u8[:] = spec_p[..];
    let cfg_s: const u8[:] = cfg_p[..];
    let spec = "---- MODULE W2B2Grid ----\nEXTENDS Integers\nVARIABLES x, y\nInit == x = -65 /\\ y = 0\nNext ==\n  \\/ (x < 1025 /\\ x' = x + 1 /\\ y' = y)\n  \\/ (y < 7 /\\ x' = x /\\ y' = y + 1)\nInv == x >= -65 /\\ x <= 1025 /\\ y >= 0 /\\ y <= 7\n====\n";
    let cfg = "INIT Init\nNEXT Next\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n";
    assert(write_file(spec_s, spec));
    assert(write_file(cfg_s, cfg));

    let r1 = proc::run([g_s, "tla", "check", "--no-exact", spec_s, cfg_s], "", "");
    let r2 = proc::run([g_s, "tla", "check", "--no-exact", "--workers", "2", spec_s, cfg_s], "", "");
    // 1091 values of x (-65..1025) * 8 values of y (0..7) = 8728 distinct states
    let ok = r1.code == 0 && r2.code == 0
             && find_bytes(r1.out[..], "8728 distinct states") >= 0
             && find_bytes(r2.out[..], "8728 distinct states") >= 0;
    test::check(s, "tla_batched_prefetch_lemire_shard_and_vals_lut", ok);
}

fn main() {
    var s = test::begin();
    test_1_teddy_3b_4b_slim_and_fat(s);
    test_2_regex_pure_teddy_skips_dfa(s);
    test_3_cli_ggrep_gawk_gjq_e2e(s);
    test_4_tla_prefetch_sharding_and_vals_lut(s);
    if test::finish(s, "phase37c_perf2_w2b2") != 0 { exit(1); }
}
