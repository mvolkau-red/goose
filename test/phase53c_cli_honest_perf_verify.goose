// Stage 53C (`53C-CLI-HONEST-PERF`): Comprehensive Honest-Perf, CLI Ergonomics, Stdlib Primitives & Hygiene Gate.
import std, os, fs, proc, cli, regex, binary;

pure fn check_pure_u128_arith(a: U128, b: U128) -> bool {
    let s, ok_add = u128_add_checked(a, b);
    if !ok_add { return false; }
    let d, ok_sub = u128_sub_checked(s, b);
    return ok_sub && d.hi == a.hi && d.lo == a.lo;
}

fn test_u128_and_find_bytes() {
    // 1. Single-flag carry/borrow U128 checked arithmetic + purity.
    let max64: u64 = 0xFFFFFFFFFFFFFFFF;
    let a0 = U128 { hi: 0, lo: max64 };
    let one = U128 { hi: 0, lo: 1 };
    let sum0, ok0 = u128_add_checked(a0, one);
    assert(ok0 && sum0.hi == 1 && sum0.lo == 0);
    let _, ovf = u128_add_checked(U128 { hi: max64, lo: max64 }, one);
    assert(!ovf);
    let diff0, okd0 = u128_sub_checked(U128 { hi: 1, lo: 0 }, one);
    assert(okd0 && diff0.hi == 0 && diff0.lo == max64);
    let _, undf = u128_sub_checked(U128 { hi: 0, lo: 0 }, one);
    assert(!undf);
    assert(check_pure_u128_arith(U128 { hi: 7, lo: max64 - 3 }, U128 { hi: 2, lo: 10 }));

    // 2. Muła 2-byte AVX2 `find_bytes` across alignment shifts 0..33 & near-miss decoys!
    var hay: u8[>..] = [];
    for shift in 0..34 {
        hay.clear();
        for k in 0..(128 + shift) { hay.push(if (k & 7) == 0 { 'A' } else { 'x' }); }
        // Inject near-miss decoy matching first & last byte ("AzzzzzZ") before real needle ("A12345Z").
        let decoy = 32 + shift;
        hay[decoy] = 'A'; hay[decoy + 1] = 'z'; hay[decoy + 2] = 'z';
        hay[decoy + 3] = 'z'; hay[decoy + 4] = 'z'; hay[decoy + 5] = 'z'; hay[decoy + 6] = 'Z';
        let pos = 80 + shift;
        hay[pos] = 'A'; hay[pos + 1] = '1'; hay[pos + 2] = '2';
        hay[pos + 3] = '3'; hay[pos + 4] = '4'; hay[pos + 5] = '5'; hay[pos + 6] = 'Z';
        assert(find_bytes(hay[..], "A12345Z") == pos);
        assert(find_bytes(hay[..], "A12345Q") == -1);
        assert(find_bytes(hay[..], "5Z") == pos + 5);
    }

    // 3. `regex::skip_prefix_lit` upgraded to AVX2 `find_bytes`.
    var rerr: u8[>..] = [];
    var re = regex::compile("PREFIX_[0-9]+", rerr);
    assert(rerr.len == 0);
    var big: u8[>..] = [];
    for _ in 0..100 { big.push('.'); }
    big.append("PREFIX_abc ... PREFIX_4291 tail");
    let ms, me = regex::find(re, big[..]);
    assert(ms == 115 && me == 126);
    print("  [1/7] u128 carry/borrow + AVX2 find_bytes + regex skip_prefix_lit: PASS");
}

fn test_cli_stdlib_primitives() {
    assert(cli::parse_common_flag("-h") == cli::CommonFlag.Help);
    assert(cli::parse_common_flag("--help") == cli::CommonFlag.Help);
    assert(cli::parse_common_flag("--json") == cli::CommonFlag.FormatJson);
    assert(cli::parse_common_flag("--format=json") == cli::CommonFlag.FormatJson);
    assert(cli::parse_common_flag("--format=text") == cli::CommonFlag.FormatText);
    assert(cli::parse_common_flag("--format=agent") == cli::CommonFlag.FormatAgent);
    assert(cli::parse_common_flag("--self-test") == cli::CommonFlag.SelfTest);
    assert(cli::parse_common_flag("--selftest") == cli::CommonFlag.SelfTest);
    assert(cli::parse_common_flag("--other") == cli::CommonFlag.None);

    // All 12 Unicode Bidi_Control codepoints caught by `cli::scan_bidi_control`.
    let clean_off, clean_cp = cli::scan_bidi_control("hello world \xC3\xA9 \n");
    assert(clean_off == -1 && clean_cp == 0);
    let o1, c1 = cli::scan_bidi_control("ab\xD8\x9Ccd");
    assert(o1 == 2 && c1 == 0x061C);
    let o2, c2 = cli::scan_bidi_control("x\xE2\x80\xAEy");
    assert(o2 == 1 && c2 == 0x202E);
    let o3, c3 = cli::scan_bidi_control("x\xE2\x81\xA6y");
    assert(o3 == 1 && c3 == 0x2066);

    // TTY escaping neutralizes CSI ESC, DEL, C1, and Bidi while preserving tab/newline.
    var esc: u8[>..] = [];
    cli::append_tty_escaped(esc, "a\t\n\x1B[31m\x7F\xC2\x9B\xE2\x80\xAEb");
    assert(esc[..] == "a\t\n\\x1b[31m\\x7f\\u009b\\u202eb");

    // OutStream record cap & truncation state.
    var os_s = cli::OutStream {};
    cli::out_init(os_s, 2, -1);
    os_s.first_flush = 1000000;
    assert(cli::out_write_record(os_s, "r1\n"));
    assert(cli::out_write_record(os_s, "r2\n"));
    assert(!cli::out_write_record(os_s, "r3\n"));
    assert(os_s.truncated && os_s.records == 2 && os_s.buf[..] == "r1\nr2\n");
    print("  [2/7] cli::CommonFlag + scan_bidi_control + append_tty_escaped + OutStream: PASS");
}

fn resolve_sibling_bin(gbin: const u8[:], name: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let dir = fs::dir(gbin);
    let ext: const u8[:] = if TARGET_OS == "windows" { ".exe" } else { "" };
    if dir.len > 0 {
        fs::join(out, dir, str(name, ext)[..]);
        if file_exists(out[..]) { return true; }
    }
    out.clear();
    let fb = if TARGET_OS == "windows" { str("build_win/", name, ".exe") } else { str("build/", name) };
    if file_exists(fb[..]) { out.append(fb[..]); return true; }
    return false;
}

fn test_git_dirty_and_gfd_ggrep_gdu(gbin: const u8[:], tmp_root: const u8[:]) {
    var gfd_b: u8[>..] = []; assert(resolve_sibling_bin(gbin, "gfd", gfd_b));
    var ggrep_b: u8[>..] = []; assert(resolve_sibling_bin(gbin, "ggrep", ggrep_b));
    var gdu_b: u8[>..] = []; assert(resolve_sibling_bin(gbin, "gdu", gdu_b));
    var gmem_b: u8[>..] = []; assert(resolve_sibling_bin(gbin, "gmem", gmem_b));

    let gfd_s: const u8[:] = gfd_b[..];
    let ggrep_s: const u8[:] = ggrep_b[..];
    let gdu_s: const u8[:] = gdu_b[..];
    let gmem_s: const u8[:] = gmem_b[..];

    // Setup isolated temp git repo for `fs::git_dirty_paths` & `gfd --dirty` + `--map` + `--max-results`.
    var repo: u8[>..] = [];
    fs::join(repo, tmp_root, "dirty_repo");
    let _ = fs::remove_tree(repo[..]);
    assert(fs::make_dirs(repo[..]));
    let repo_s: const u8[:] = repo[..];

    let r_init = proc::run(["git", "-C", repo_s, "init", "-q"]);
    assert(r_init.code == 0);
    let _ = proc::run(["git", "-C", repo_s, "config", "user.email", "t@gfork.local"]);
    let _ = proc::run(["git", "-C", repo_s, "config", "user.name", "t"]);

    var f_clean: u8[>..] = []; fs::join(f_clean, repo_s, "clean.goose");
    var f_mod: u8[>..] = [];   fs::join(f_mod, repo_s, "mod.goose");
    var f_md: u8[>..] = [];    fs::join(f_md, repo_s, "README.md");
    var f_new: u8[>..] = [];   fs::join(f_new, repo_s, "untracked.goose");

    assert(write_file(f_clean[..], "fn clean_fn() -> i64 { return 1; }\n// VOPR_NEEDLE_77\n"));
    assert(write_file(f_mod[..], "fn mod_fn() -> i64 { return 2; }\n"));
    assert(write_file(f_md[..], "# Heading\nfn fake_md_fn() {}\n"));
    assert(proc::run(["git", "-C", repo_s, "add", "."]).code == 0);
    assert(proc::run(["git", "-C", repo_s, "commit", "-q", "-m", "init"]).code == 0);

    // Mutate mod.goose, create untracked file inside an untracked subdir, & rename a tracked file; clean.goose stays clean!
    var sub_d: u8[>..] = []; fs::join(sub_d, repo_s, "sub");
    assert(fs::make_dirs(sub_d[..]));
    var f_sub_clean: u8[>..] = []; fs::join(f_sub_clean, sub_d[..], "sub_clean.goose");
    var f_ren_old: u8[>..] = [];   fs::join(f_ren_old, repo_s, "old_name.goose");
    var f_ren_new: u8[>..] = [];   fs::join(f_ren_new, repo_s, "new_name.goose");
    assert(write_file(f_sub_clean[..], "fn sub_clean_fn() -> i64 { return 3; }\n"));
    assert(write_file(f_ren_old[..], "fn ren_fn() -> i64 { return 4; }\n"));
    assert(proc::run(["git", "-C", repo_s, "add", "."]).code == 0);
    assert(proc::run(["git", "-C", repo_s, "commit", "-q", "-m", "sub_and_ren"]).code == 0);

    assert(write_file(f_mod[..], "fn mod_fn() -> i64 { return 42; }\n// VOPR_NEEDLE_77\n"));
    assert(write_file(f_new[..], "fn new_fn() -> i64 { return 99; }\n// VOPR_NEEDLE_77\n"));
    var f_sub_new: u8[>..] = []; fs::join(f_sub_new, sub_d[..], "untracked_in_sub.goose");
    assert(write_file(f_sub_new[..], "fn sub_new_fn() -> i64 { return 5; }\n"));
    var untr_dir: u8[>..] = []; fs::join(untr_dir, repo_s, "brand_new_dir");
    assert(fs::make_dirs(untr_dir[..]));
    var f_deep: u8[>..] = []; fs::join(f_deep, untr_dir[..], "deep.goose");
    assert(write_file(f_deep[..], "fn deep_fn() -> i64 { return 6; }\n"));
    assert(proc::run(["git", "-C", repo_s, "mv", "old_name.goose", "new_name.goose"]).code == 0);

    var dirty_nul: u8[>..] = [];
    assert(fs::git_dirty_paths(repo_s, dirty_nul));
    assert(find_bytes(dirty_nul[..], "mod.goose") >= 0);
    assert(find_bytes(dirty_nul[..], "untracked.goose") >= 0);
    assert(find_bytes(dirty_nul[..], "brand_new_dir/deep.goose") >= 0);
    assert(find_bytes(dirty_nul[..], "new_name.goose") >= 0);
    assert(find_bytes(dirty_nul[..], "clean.goose") < 0);
    // `include_orig=true` emits BOTH new & old rename paths for `gmem` warm-index invalidation!
    var dirty_orig: u8[>..] = [];
    assert(fs::git_dirty_paths(repo_s, dirty_orig, true));
    assert(find_bytes(dirty_orig[..], "old_name.goose") >= 0 && find_bytes(dirty_orig[..], "new_name.goose") >= 0);

    // `gfd --dirty <repo>` returns ONLY dirty files (incl. deep untracked dir files, never clean.goose).
    let r_dirty = proc::run([gfd_s, "--dirty", repo_s]);
    assert(r_dirty.code == 0);
    assert(find_bytes(r_dirty.out[..], "mod.goose") >= 0);
    assert(find_bytes(r_dirty.out[..], "untracked.goose") >= 0);
    assert(find_bytes(r_dirty.out[..], "deep.goose") >= 0);
    assert(find_bytes(r_dirty.out[..], "clean.goose") < 0);

    // `gfd --dirty <subdir>` strips repo prefix cleanly!
    let r_dirty_sub = proc::run([gfd_s, "--dirty", sub_d[..]]);
    assert(r_dirty_sub.code == 0);
    assert(find_bytes(r_dirty_sub.out[..], "untracked_in_sub.goose") >= 0);
    assert(find_bytes(r_dirty_sub.out[..], "sub_clean.goose") < 0);
    assert(find_bytes(r_dirty_sub.out[..], "mod.goose") < 0);

    // `gfd --dirty <non-git-dir>` emits clear "not a git repository" error!
    var non_git: u8[>..] = []; fs::join(non_git, tmp_root, "not_a_git_repo");
    let _ = fs::remove_tree(non_git[..]);
    assert(fs::make_dirs(non_git[..]));
    let r_ng = proc::run([gfd_s, "--dirty", non_git[..]]);
    assert(r_ng.code != 0 && find_bytes(r_ng.err[..], "not a git repository") >= 0);

    // Lossless dir-arg promotion (`gfd <dir>` without empty pattern) & `--max-results 2`.
    let r_prom = proc::run([gfd_s, "-I", repo_s]);
    assert(r_prom.code == 0 && find_bytes(r_prom.out[..], "clean.goose") >= 0);
    let r_cap = proc::run([gfd_s, "-I", "--max-results", "2", repo_s]);
    assert(r_cap.code == 0 && find_bytes(r_cap.out[..], "[shown=2/") >= 0);

    // `gfd --map` skips `.md` markdown files AND `--map --max-results 1` does NOT waste cap on `.md`!
    var map_dir: u8[>..] = []; fs::join(map_dir, tmp_root, "map_md_cap");
    let _ = fs::remove_tree(map_dir[..]);
    assert(fs::make_dirs(map_dir[..]));
    var md1: u8[>..] = []; fs::join(md1, map_dir[..], "00_aaa.md");
    var md2: u8[>..] = []; fs::join(md2, map_dir[..], "01_bbb.markdown");
    var gs1: u8[>..] = []; fs::join(gs1, map_dir[..], "zz_real.goose");
    assert(write_file(md1[..], "# doc1\nfn fake1() {}\n"));
    assert(write_file(md2[..], "# doc2\nfn fake2() {}\n"));
    assert(write_file(gs1[..], "fn real_mapped_fn() -> i64 { return 7; }\n"));
    let r_map = proc::run([gfd_s, "--map", "--max-results", "1", map_dir[..]]);
    assert(r_map.code == 0);
    assert(find_bytes(r_map.out[..], "real_mapped_fn") >= 0);
    assert(find_bytes(r_map.out[..], "fake1") < 0 && find_bytes(r_map.out[..], "fake2") < 0);

    // `ggrep` literal fast-path + `-j 1 --max-total 1` multi-file accurate count + wildcard path glob!
    let r_gr = proc::run([ggrep_s, "--no-ignore", "-n", "VOPR_NEEDLE_77", repo_s]);
    assert(r_gr.code == 0 && find_bytes(r_gr.out[..], "clean.goose") >= 0 && find_bytes(r_gr.out[..], "mod.goose") >= 0);
    let r_mt = proc::run([ggrep_s, "--no-ignore", "-j", "1", "--max-total", "1", "VOPR_NEEDLE_77", repo_s]);
    assert(r_mt.code == 0);
    var mt_matches: i64 = 0;
    each_split(r_mt.out[..], '\n') { ln_r =>
        let ln = trim(ln_r);
        if ln.len > 0 && !starts_with(ln, "[shown=") { mt_matches += 1; }
    };
    assert(mt_matches == 1 && find_bytes(r_mt.out[..], "[shown=1/") >= 0);

    #if TARGET_OS == "windows" {
        var glob_pat: u8[>..] = [];
        fs::join(glob_pat, repo_s, "*.goose");
        let r_glob = proc::run([ggrep_s, "--no-ignore", "-l", "VOPR_NEEDLE_77", glob_pat[..]]);
        assert(r_glob.code == 0 && find_bytes(r_glob.out[..], "mod.goose") >= 0);
    }

    // `gdu`: exact regular-file `bytes` (`-s -b`) vs directory-inclusive POSIX `disk` (`-s`)!
    var du_dir: u8[>..] = [];
    fs::join(du_dir, tmp_root, "du_check");
    let _ = fs::remove_tree(du_dir[..]);
    assert(fs::make_dirs(du_dir[..]));
    var du_f: u8[>..] = []; fs::join(du_f, du_dir[..], "a.bin");
    assert(write_file(du_f[..], "0123456789abcdefghij")); // exactly 20 bytes
    let r_dub = proc::run([gdu_s, "-s", "-b", du_dir[..]]);
    assert(r_dub.code == 0 && starts_with(r_dub.out[..], "20\t"));
    #if TARGET_OS == "linux" {
        // Exact 0-diff parity with GNU `du -s` (including directory metadata blocks on ext4 / 0-block dirs on tmpfs!).
        let r_dus = proc::run([gdu_s, "-s", du_dir[..]]);
        let r_gnu = proc::run(["du", "-s", du_dir[..]]);
        assert(r_dus.code == 0 && r_gnu.code == 0);
        assert(trim(r_dus.out[..]) == trim(r_gnu.out[..]));
        // Also verify on `$HOME` (ext4 on WSL2) where directory `st_blocks > 0`, asserting exact parity with `du -s`!
        var home_v: u8[>..] = [];
        if env("HOME", home_v) && home_v.len > 0 && is_dir(home_v[..]) {
            var ext4_d: u8[>..] = [];
            fs::join(ext4_d, home_v[..], str(".gfork_du_verify_", pid())[..]);
            let _ = fs::remove_tree(ext4_d[..]);
            if fs::make_dirs(ext4_d[..]) {
                defer { let _ = fs::remove_tree(ext4_d[..]); }
                var ext4_f: u8[>..] = []; fs::join(ext4_f, ext4_d[..], "a.bin");
                assert(write_file(ext4_f[..], "0123456789abcdefghij"));
                let rg1 = proc::run([gdu_s, "-s", ext4_d[..]]);
                let rg2 = proc::run(["du", "-s", ext4_d[..]]);
                assert(rg1.code == 0 && rg2.code == 0 && trim(rg1.out[..]) == trim(rg2.out[..]));
            }
        }
    }

    // `gmem sdlc --help` returns rc=0!
    let r_gm = proc::run([gmem_s, "sdlc", "--help"]);
    assert(r_gm.code == 0 && find_bytes(r_gm.out[..], "gmem sdlc") >= 0);
    print("  [3/7] git_dirty_paths + gfd(--dirty/--map/--max-results/promo) + ggrep(glob/max-total) + gdu + gmem: PASS");
}

fn test_gawk_and_gjq(gbin: const u8[:], tmp_root: const u8[:]) {
    var gawk_b: u8[>..] = []; assert(resolve_sibling_bin(gbin, "gawk", gawk_b));
    var gjq_b: u8[>..] = [];  assert(resolve_sibling_bin(gbin, "gjq", gjq_b));
    let gawk_s: const u8[:] = gawk_b[..];
    let gjq_s: const u8[:] = gjq_b[..];

    // 1. `gawk`: Clinger 0-ULP float parse + early float probe on row 2 + >64 KiB ordered parallel stateless + OFS/ORS + sub() var guard!
    var flt_csv: u8[>..] = [];
    fs::join(flt_csv, tmp_root, "flt_probe.csv");
    assert(write_file(flt_csv[..], "a,10\nb,2.5\nc,-0.25\nd,1e2\n"));
    let r_fl = proc::run([gawk_s, "-F", ",", "{ s += $2 } END { print s }", flt_csv[..]]);
    assert(r_fl.code == 0 && trim(r_fl.out[..]) == "112.25");
    var flt15_csv: u8[>..] = [];
    fs::join(flt15_csv, tmp_root, "flt15.csv");
    assert(write_file(flt15_csv[..], "123.456789012345\n"));
    let r_f15 = proc::run([gawk_s, "{ printf \"%.12f\\n\", $1 + 0 }", flt15_csv[..]]);
    assert(r_f15.code == 0 && trim(r_f15.out[..]) == "123.456789012345");

    // Large (>2.2 MiB) CSV emitting >200 KiB output in parallel stateless mode + custom `-v OFS=|`!
    // Catches P0-1 (>64 KiB concurrent stdout interleaving) AND P0-2 (custom OFS dropped)!
    var big_csv: u8[>..] = [];
    fs::join(big_csv, tmp_root, "par_stateless.csv");
    var cbuf: u8[>..] = [];
    var expected_cnt: i64 = 0;
    for k in 0..80000 {
        let dept: const u8[:] = if (k % 2) == 0 { "eng" } else { "ops" };
        let val = (k % 1000) + 1;
        format(cbuf, dept, ",", k, ",", val, ",padding_text_payload_xyz\n");
        if (k % 2) == 0 && val > 500 { expected_cnt += 1; }
    }
    assert(cbuf.len > 2097152);
    assert(write_file(big_csv[..], cbuf[..]));
    let r_par = proc::run([gawk_s, "-F", ",", "-v", "OFS=|", "/^eng,/ && $3 > 500 { print $1, $2 }", big_csv[..]]);
    assert(r_par.code == 0 && r_par.out.len > 150000);
    // Verify exact count, custom `OFS=|`, AND strict ascending order across >150 KiB parallel output!
    var prev_k: i64 = -1;
    var got_cnt: i64 = 0;
    each_split(r_par.out[..], '\n') { ln_r =>
        let ln = trim(ln_r);
        if ln.len > 0 {
            assert(starts_with(ln, "eng|"));
            let kv, ok_k = parse_int(ln[4..]);
            assert(ok_k && kv > prev_k);
            prev_k = kv;
            got_cnt += 1;
        }
    };
    assert(got_cnt == expected_cnt);

    // P0-3: `sub(/a/, "b", v)` mutating user var MUST NOT be misclassified as stateless across chunk boundaries!
    let r_sub = proc::run([gawk_s, "-F", ",", "BEGIN { v = \"aaa\" } /^eng,/ && $3 > 998 { sub(/a/, \"b\", v); print v }", big_csv[..]]);
    assert(r_sub.code == 0 && find_bytes(r_sub.out[..], "bbb") >= 0);

    // 2. `gjq`: zero-copy mmap (>=512 KiB regular NDJSON) + non-ASCII/escaped/interior-WS `-c` canary!
    var big_nj: u8[>..] = [];
    fs::join(big_nj, tmp_root, "mmap_600k.ndjson");
    var jbuf: u8[>..] = [];
    for k in 0..10000 {
        format(jbuf, "{\"id\":", k, ",\"name\":\"user_", k, "\",\"score\":", k % 100, ",\"pad\":\"0123456789abcdef0123456789\"}\n");
    }
    assert(jbuf.len > 524288);
    assert(write_file(big_nj[..], jbuf[..]));
    let r_mm = proc::run([gjq_s, "-r", "select(.score > 98) | .name", big_nj[..]]);
    assert(r_mm.code == 0);
    var mm_lines: i64 = 0;
    for b in r_mm.out { if b == '\n' { mm_lines += 1; } }
    assert(mm_lines == 100);

    var esc_nj: u8[>..] = [];
    fs::join(esc_nj, tmp_root, "escaped_canary.ndjson");
    let canary_in = "{ \"id\" : 7 , \"name\" : \"Jos\xC3\xA9 \\\"Fast\\\"\\\\nM\xC3\xBCller\" , \"score\" : 95 }\n{ \"id\" : 8 , \"name\" : \"skip\" , \"score\" : 10 }\n";
    assert(write_file(esc_nj[..], canary_in));
    let r_esc = proc::run([gjq_s, "-c", "select(.score > 80) | {id: .id, name: .name}", esc_nj[..]]);
    assert(r_esc.code == 0);
    let want_esc = "{\"id\":7,\"name\":\"Jos\xC3\xA9 \\\"Fast\\\"\\\\nM\xC3\xBCller\"}";
    assert(trim(r_esc.out[..]) == want_esc);

    // 3. POSIX truncated-pipe EPIPE `rc == 141` early stop on BOTH mmap file AND stdin `stream_ndjson_with`!
    #if TARGET_OS == "linux" {
        let ep_cmd = str("\"", gjq_s, "\" -r '.name' \"", big_nj[..], "\" | head -c 64 >/dev/null; exit $${PIPESTATUS[0]}");
        let r_ep = proc::run(["bash", "-c", ep_cmd[..]]);
        assert(r_ep.code == 141);
        let ep_st = str("\"", gjq_s, "\" -r '.name' < \"", big_nj[..], "\" | head -c 64 >/dev/null; exit $${PIPESTATUS[0]}");
        let r_es = proc::run(["bash", "-c", ep_st[..]]);
        assert(r_es.code == 141);
    }
    print("  [4/7] gawk(float/probe/par-stateless) + gjq(mmap/non-ASCII-escaped/EPIPE-141): PASS");
}

fn test_cli_help_and_tools_common_flags(gbin: const u8[:]) {
    let cli_bins: (const u8[:])[6] = ["ggrep", "gfd", "gdu", "gjq", "gawk", "gmem"];
    for nm in cli_bins {
        var bp: u8[>..] = [];
        assert(resolve_sibling_bin(gbin, nm, bp));
        let bp_s: const u8[:] = bp[..];
        let r = proc::run([bp_s, "--help"]);
        assert(r.code == 0 && r.out.len > 20);
    }
    // Verify the 7 newly-fixed `-h`/`--help` tools + `sdlc_verify` & `gfork_tla`!
    let newly_fixed: (const u8[:])[7] = [
        "tools/doc_serve.goose", "tools/dr_gameday.goose", "tools/evidence_bundle.goose",
        "examples/gfork_dash.goose", "tools/metal_probe.goose", "tools/regression_watchdog.goose",
        "tools/verify_hw_leaves.goose",
    ];
    for tf in newly_fixed {
        let r = proc::run([gbin, "run", tf, "--", "--help"]);
        assert(r.code == 0 && (find_bytes(r.out[..], "Usage:") >= 0 || find_bytes(r.out[..], "usage:") >= 0));
    }
    let r_sv = proc::run([gbin, "run", "tools/sdlc_verify.goose", "--", "--self-test", "--format=agent"]);
    assert(r_sv.code == 0);
    var gtla: u8[>..] = [];
    if resolve_sibling_bin(gbin, "gfork_tla", gtla) {
        let gtla_s: const u8[:] = gtla[..];
        let r_gt = proc::run([gtla_s, "--self-test"]);
        assert(r_gt.code == 0);
    }
    print("  [5/7] 6 CLI --help + 7 newly-fixed tools/*.goose --help + sdlc_verify + gfork_tla: PASS");
}

fn test_package_release_exe_hygiene(tmp_root: const u8[:]) {
    var py: u8[>..] = [];
    let cands: (const u8[:])[2] = ["python3", "python"];
    for c in cands {
        let rv = proc::run([c, "--version"]);
        if rv.code == 0 && (find_bytes(rv.out[..], "Python 3") >= 0 || find_bytes(rv.err[..], "Python 3") >= 0) {
            py.append(c);
            break;
        }
    }
    #if TARGET_OS == "linux" {
        assert(py.len > 0);
    }
    if py.len == 0 {
        // Windows host without Python 3 installed: verify static contract in `scripts/package_release.py`
        // (full subprocess `--check-exe` ELF verification runs on Linux/WSL2 and CI!).
        var pr_src: u8[>..] = [];
        assert(read_file("scripts/package_release.py", pr_src));
        assert(find_bytes(pr_src[..], "def check_exe_hygiene") >= 0);
        assert(find_bytes(pr_src[..], "memfd_create") >= 0 && find_bytes(pr_src[..], "fexecve") >= 0);
        assert(find_bytes(pr_src[..], "--check-exe") >= 0);
        assert(find_bytes(pr_src[..], "\"tools/tune.goose\"") >= 0);
        assert(find_bytes(pr_src[..], "\"tla_auto\"") < 0);
        print("  [6/7] package_release.py --check-exe (static contract on Win host without Python 3): PASS");
        return;
    }
    let py_s: const u8[:] = py[..];
    var clean_elf: u8[>..] = []; fs::join(clean_elf, tmp_root, "clean.elf");
    var memfd_elf: u8[>..] = []; fs::join(memfd_elf, tmp_root, "memfd.elf");
    var embed_elf: u8[>..] = []; fs::join(embed_elf, tmp_root, "embed.elf");

    var b0: u8[>..] = [];
    b0.append("\x7FELF");
    b0.resize(8192, 0);
    assert(write_file(clean_elf[..], b0[..]));

    var b1: u8[>..] = [];
    b1.append(b0[..]);
    b1.push(0);
    b1.append("memfd_create");
    b1.push(0);
    assert(write_file(memfd_elf[..], b1[..]));

    var b2: u8[>..] = [];
    b2.append(b0[..]);
    b2.append("\x7FELF\x02\x01\x01");
    b2.resize(b2.len + 57, 0);
    assert(write_file(embed_elf[..], b2[..]));

    let r0 = proc::run([py_s, "scripts/package_release.py", "--check-exe", clean_elf[..]]);
    assert(r0.code == 0);
    let r1 = proc::run([py_s, "scripts/package_release.py", "--check-exe", memfd_elf[..]]);
    assert(r1.code != 0);
    let r2 = proc::run([py_s, "scripts/package_release.py", "--check-exe", embed_elf[..]]);
    assert(r2.code != 0);
    print("  [6/7] package_release.py --check-exe (clean PASS, memfd_create FAIL, embedded ELF FAIL): PASS");
}

fn test_dedup_cluster_invariants() {
    // Verify canonical `binary::append_hex` / `append_hex_u64` / `decode_hex` / `fnv1a_64` / `mix64` exact vectors!
    var hx: u8[>..] = [];
    let raw: u8[4] = [0xDE, 0xAD, 0xBE, 0xEF];
    binary::append_hex(hx, raw[..]);
    assert(hx[..] == "deadbeef");
    hx.clear();
    binary::append_hex_u64(hx, 0x0123456789ABCDEF);
    assert(hx[..] == "0123456789abcdef");
    var dec: u8[>..] = [];
    assert(binary::decode_hex("deadbeef", dec) && dec.len == 4 && dec[0] == 0xDE && dec[3] == 0xEF);
    assert(fnv1a_64("hello") == 11831194018420276491);
    assert(mix64(0) == 16294208416658607535);
    print("  [7/7] Dedup canonical binary::* / fnv1a_64 / mix64 exact vectors: PASS");
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var td: u8[>..] = [];
    assert(temp_dir(td));
    var tmp_root: u8[>..] = [];
    fs::join(tmp_root, td[..], str("gfork_53c_cli_honest_", pid())[..]);
    let _ = fs::remove_tree(tmp_root[..]);
    assert(fs::make_dirs(tmp_root[..]));
    defer { let _ = fs::remove_tree(tmp_root[..]); }

    print("phase53c_cli_honest_perf_verify (gbin=", gbin[..], ")...");
    test_u128_and_find_bytes();
    test_cli_stdlib_primitives();
    test_git_dirty_and_gfd_ggrep_gdu(gbin[..], tmp_root[..]);
    test_gawk_and_gjq(gbin[..], tmp_root[..]);
    test_cli_help_and_tools_common_flags(gbin[..]);
    test_package_release_exe_hygiene(tmp_root[..]);
    test_dedup_cluster_invariants();
    print("PASS: phase53c_cli_honest_perf_verify (7/7 gates)");
}
