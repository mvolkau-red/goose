// Phase 32B Verification Suite: Pure-Goose Agent CLI Tools (`ggrep`, `gfd`, `gdu`).
// Builds all three tools with `--profile checked` (full bounds/overflow/contracts live)
// and verifies literal/regex/FastPath2/CRLF/anchor/invert/count/max-count/multi-e/files/glob/
// dir-pruning/zip(`.zst`,`.gz`,`.lz4` frame & raw)/binary/stdin/JSON/exit-code behavior for `ggrep`,
// multi-dot ext/type/glob/full-path/smart-case/hidden/no-ignore/print0/JSON/missing-root for `gfd`,
// and multi-sibling rollup/apparent/disk/human/depth/total/sort/JSON/parallel for `gdu`.
import std, os, fs, proc, test, gzip, lz4;

// Real `libzstd` compressed frame of: "alpha zstd_magic_line omega\nsecond line\n"
const ZST_SAMPLE: u8[49] = [
    40, 181, 47, 253, 32, 40, 65, 1, 0, 97, 108, 112, 104, 97, 32, 122,
    115, 116, 100, 95, 109, 97, 103, 105, 99, 95, 108, 105, 110, 101, 32, 111,
    109, 101, 103, 97, 10, 115, 101, 99, 111, 110, 100, 32, 108, 105, 110, 101,
    10,
];

fn count_lines(s: const u8[:]) -> i64 {
    var n: i64 = 0;
    for b in s { if b == '\n' { n += 1; } }
    return n;
}

fn build_tool(exe_s: const u8[:], src: const u8[:], out_bin: const u8[:], env_s: const u8[:]) -> bool {
    let r = proc::run([exe_s, "build", "--profile", "checked", src, "-o", out_bin], "", env_s);
    if r.code != 0 {
        print("BUILD FAIL ", src, ": ", r.err[..]);
        return false;
    }
    return true;
}

fn make_lz4_frame(payload: const u8[:], out: u8[>..]&) {
    // Standard LZ4 Frame header: magic 0x184D2204, FLG=0x60 (v1, B.Indep=1), BD=0x40, HC=0x82.
    out.push(0x04);
    out.push(0x22);
    out.push(0x4D);
    out.push(0x18);
    out.push(0x60);
    out.push(0x40);
    out.push(0x82);
    var blk: u8[>..] = [];
    lz4::compress_block(payload, blk);
    let bsz = blk.len as! u32;
    out.push((bsz & 255) as! u8);
    out.push(((bsz >> 8) & 255) as! u8);
    out.push(((bsz >> 16) & 255) as! u8);
    out.push(((bsz >> 24) & 255) as! u8);
    out.append(blk[..]);
    // EndMark = 0
    for _ in 0..4 { out.push(0); }
}

fn test_ggrep(r: test::Suite&, ggrep: const u8[:], tree: const u8[:]) {
    // 1. Literal search with `-n` + `.gitignore` respected + parallel `-j 2`.
    let r1 = proc::run([ggrep, "-n", "-j", "2", "needle_hit", tree]);
    let ok1 = r1.code == 0
              && test::contains(r1.out[..], "a.txt:2:found needle_hit here")
              && test::contains(r1.out[..], "b.goose:3:needle_hit in goose")
              && !test::contains(r1.out[..], "ignored.log")
              && !test::contains(r1.out[..], "binary.bin")
              && !test::contains(r1.out[..], ".hidden");

    // 2. Regex (Fast Path 2 unanchored + anchored), `-w`, `-i`, `-v`, `-c`, `-l`, `-m 0/1`, multi `-e`, `-g` dir prune.
    let r_fp2 = proc::run([ggrep, "-n", "err_[0-9]+", fs::join(tree, "a.txt")[..]]);
    let r_re = proc::run([ggrep, "-n", "^err_[0-9]+$", tree]);
    let r_ic = proc::run([ggrep, "-i", "-l", "NEEDLE_HIT", tree]);
    let r_wd = proc::run([ggrep, "-w", "-c", "foo", fs::join(tree, "src/b.goose")[..]]);
    let r_iv = proc::run([ggrep, "-v", "-c", "needle_hit", fs::join(tree, "a.txt")[..]]);
    let r_m0 = proc::run([ggrep, "-m", "0", "needle_hit", fs::join(tree, "a.txt")[..]]);
    let r_m1 = proc::run([ggrep, "-m", "1", "line", fs::join(tree, "a.txt")[..]]);
    let r_me = proc::run([ggrep, "-e", "err_404", "-e", "needle_hit", fs::join(tree, "a.txt")[..]]);
    let r_be = proc::run([ggrep, "-e"]);
    let r_gl = proc::run([ggrep, "-l", "-g", "*.goose", "needle_hit", tree]);
    let r_gl2 = proc::run([ggrep, "-l", "-g", "!*", "-g", "*.goose", "needle_hit", tree]);
    let r_pr = proc::run([ggrep, "-l", "-g", "!vendor/**", "vendor_tok", tree]);
    let r_pr_keep = proc::run([ggrep, "-l", "-g", "!vendor/**", "nested_keep_tok", tree]);
    let r_no = proc::run([ggrep, "definitely_missing_xyz_999", tree]);
    let r_nf = proc::run([ggrep, "x", fs::join(tree, "no_such_file")[..]]);
    let r_flnf = proc::run([ggrep, "--files", fs::join(tree, "no_such_file")[..]]);
    let r_crlf = proc::run([ggrep, "-c", ".", fs::join(tree, "crlf.txt")[..]]);

    // Stdin pipe via `proc::spawn`.
    let ch, ok_sp = proc::spawn([ggrep, "-n", "pipe_ok"]);
    var st_line: u8[>..] = [];
    if ok_sp {
        let _ = proc::write(ch, "first\npipe_ok here\nlast\n");
        proc::close_stdin(ch);
        let _ = proc::read_line(ch, st_line);
    }
    let st_rc = proc::wait(ch);
    let r_js = proc::run([ggrep, "--json", "needle_hit", fs::join(tree, "a.txt")[..]]);
    let r_fl = proc::run([ggrep, "--files", tree]);

    // 3. In-process compressed search `-z` across `.zst`, `.gz`, `.lz4` raw & `.lz4` standard Frame.
    let r_zst = proc::run([ggrep, "-z", "-n", "zstd_magic_line", fs::join(tree, "pack.zst")[..]]);
    let r_gz = proc::run([ggrep, "-z", "-n", "gzip_secret_tok", fs::join(tree, "pack.gz")[..]]);
    let r_lz4 = proc::run([ggrep, "-z", "-n", "lz4_payload_tok", fs::join(tree, "pack.lz4")[..]]);
    let r_lz4f = proc::run([ggrep, "-z", "-n", "lz4_frame_tok", fs::join(tree, "pack_frame.lz4")[..]]);

    // 4. Multi-line `\s` regex must NOT spuriously match across line breaks!
    let r_nl = proc::run([ggrep, "line1\\s+line2", fs::join(tree, "a.txt")[..]]);

    test::check(r, "1_ggrep_literal_regex_fp2_crlf_flags_zip_json_stdin_gitignore",
                ok1 &&
                r_fp2.code == 0 && r_fp2.out[..] == "4:err_404\n" &&
                r_re.code == 0 && test::contains(r_re.out[..], ":err_404") &&
                r_ic.code == 0 && count_lines(r_ic.out[..]) == 2 &&
                r_wd.code == 0 && r_wd.out[..] == "1\n" &&
                r_iv.code == 0 && r_iv.out[..] == "3\n" &&
                r_m0.code == 1 && r_m0.out.len == 0 &&
                r_m1.code == 0 && count_lines(r_m1.out[..]) == 1 &&
                r_me.code == 0 && count_lines(r_me.out[..]) == 2 &&
                r_be.code == 2 &&
                r_gl.code == 0 && count_lines(r_gl.out[..]) == 1 && test::contains(r_gl.out[..], "b.goose") &&
                r_gl2.code == 0 && count_lines(r_gl2.out[..]) == 1 && test::contains(r_gl2.out[..], "b.goose") &&
                r_pr.code == 1 && r_pr_keep.code == 0 && test::contains(r_pr_keep.out[..], "keep.txt") &&
                r_no.code == 1 && r_nf.code == 2 && r_flnf.code == 2 &&
                r_crlf.code == 0 && r_crlf.out[..] == "2\n" &&
                ok_sp && st_rc == 0 && st_line[..] == "2:pipe_ok here" &&
                r_js.code == 0 && test::contains(r_js.out[..], "\"type\":\"match\"") &&
                test::contains(r_js.out[..], "\"line\":2") &&
                r_fl.code == 0 && count_lines(r_fl.out[..]) >= 6 &&
                r_zst.code == 0 && test::contains(r_zst.out[..], "1:alpha zstd_magic_line omega") &&
                r_gz.code == 0 && test::contains(r_gz.out[..], "2:gzip_secret_tok") &&
                r_lz4.code == 0 && test::contains(r_lz4.out[..], "1:lz4_payload_tok") &&
                r_lz4f.code == 0 && test::contains(r_lz4f.out[..], "2:lz4_frame_tok") &&
                r_nl.code == 1,
                str("ok1=", ok1, " fp2=", r_fp2.out[..], " m0/1=", r_m0.code, "/", count_lines(r_m1.out[..]),
                    " me=", count_lines(r_me.out[..]), " pr=", r_pr.code, " nf=", r_nf.code, "/", r_flnf.code,
                    " crlf=", r_crlf.out[..], " lz4f=", r_lz4f.code));
}

fn test_gfd(r: test::Suite&, gfd: const u8[:], tree: const u8[:]) {
    let r_ext = proc::run([gfd, "-j", "2", "-e", "goose", ".", tree]);
    let r_mdot = proc::run([gfd, "-e", "tar.gz", ".", tree]);
    let r_dir = proc::run([gfd, "-t", "d", ".", tree]);
    let r_glb = proc::run([gfd, "-g", "*.txt", tree]);
    let r_fp = proc::run([gfd, "-p", "-g", "**/sub/*.txt", tree]);
    let r_sc = proc::run([gfd, "README", tree]); // uppercase => case-sensitive smart-case
    let r_ci = proc::run([gfd, "readme", tree]); // lowercase => case-insensitive smart-case
    let r_s = proc::run([gfd, "-s", "readme", tree]); // explicit case-sensitive misses `ReadMe.md`
    let r_i = proc::run([gfd, "-i", "README", tree]); // explicit case-insensitive matches `ReadMe.md`
    let r_hid = proc::run([gfd, "-H", "-I", "-F", "ignored", tree]);
    let r_d1 = proc::run([gfd, "-d", "1", "-t", "d", ".", tree]);
    let r_js = proc::run([gfd, "--json", "-e", "goose", ".", tree]);
    let r_z0 = proc::run([gfd, "-0", "-e", "goose", ".", tree]);
    let r_miss = proc::run([gfd, ".", fs::join(tree, "no_such_dir")[..]]);

    test::check(r, "2_gfd_ext_multidot_type_glob_fullpath_smartcase_hidden_depth_json_err",
                r_ext.code == 0 && count_lines(r_ext.out[..]) == 1 && test::contains(r_ext.out[..], "b.goose") &&
                r_mdot.code == 0 && count_lines(r_mdot.out[..]) == 1 && test::contains(r_mdot.out[..], "arc.tar.gz") &&
                r_dir.code == 0 && test::contains(r_dir.out[..], "src") && test::contains(r_dir.out[..], "sub") &&
                r_glb.code == 0 && test::contains(r_glb.out[..], "a.txt") &&
                r_fp.code == 0 && count_lines(r_fp.out[..]) == 1 && test::contains(r_fp.out[..], "c.txt") &&
                r_sc.code == 0 && count_lines(r_sc.out[..]) == 0 &&
                r_ci.code == 0 && test::contains(r_ci.out[..], "ReadMe.md") &&
                r_s.code == 0 && count_lines(r_s.out[..]) == 0 &&
                r_i.code == 0 && test::contains(r_i.out[..], "ReadMe.md") &&
                r_hid.code == 0 && test::contains(r_hid.out[..], "ignored.log") &&
                r_d1.code == 0 && count_lines(r_d1.out[..]) == 2 &&
                r_js.code == 0 && test::contains(r_js.out[..], "\"kind\":\"f\"") &&
                r_z0.code == 0 && find_byte(r_z0.out[..], 0) >= 0 &&
                r_miss.code == 1,
                str("ext=", count_lines(r_ext.out[..]), " mdot=", count_lines(r_mdot.out[..]),
                    " fp=", count_lines(r_fp.out[..]), " s/i=", count_lines(r_s.out[..]), "/", count_lines(r_i.out[..]),
                    " d1=", count_lines(r_d1.out[..]), " miss=", r_miss.code));
}

fn test_gdu(r: test::Suite&, gdu: const u8[:], du_dir: const u8[:]) {
    // `du_dir`:
    //   x.bin (1000 B)
    //   s1/a.bin (1100 B), s1/deep/d.bin (400 B) => s1 total = 1500 B, 2 files
    //   s2/b.bin (2200 B)                        => s2 total = 2200 B, 1 file
    //   s3/c.bin (3300 B)                        => s3 total = 3300 B, 1 file
    //   root total = 1000 + 1500 + 2200 + 3300   => 8000 B, 5 files
    let r_sb = proc::run([gdu, "-sb", "-j", "2", du_dir]);
    let r_sh = proc::run([gdu, "-sh", "-a", du_dir]);
    let r_js = proc::run([gdu, "--json", "-d", "1", "--sort", "-j", "2", du_dir]);
    let r_js1 = proc::run([gdu, "--json", "-d", "1", "-j", "1", du_dir]);
    let r_tc = proc::run([gdu, "-sbc", du_dir]);
    let r_bad = proc::run([gdu, fs::join(du_dir, "nonexistent_xyz")[..]]);

    // Verify exact per-sibling totals (no sibling rollup corruption in either -j 1 or -j 2!).
    let ok_sibs = count_lines(r_js.out[..]) == 4
                  && test::contains(r_js.out[..], "\"bytes\":8000")
                  && test::contains(r_js.out[..], "\"bytes\":3300")
                  && test::contains(r_js.out[..], "\"bytes\":2200")
                  && test::contains(r_js.out[..], "\"bytes\":1500")
                  && count_lines(r_js1.out[..]) == 4
                  && test::contains(r_js1.out[..], "\"bytes\":8000")
                  && test::contains(r_js1.out[..], "\"bytes\":3300")
                  && test::contains(r_js1.out[..], "\"bytes\":2200")
                  && test::contains(r_js1.out[..], "\"bytes\":1500")
                  && test::contains(r_js.out[..], "\"files\":5");

    test::check(r, "3_gdu_multisibling_rollup_apparent_human_depth_sort_total_json",
                r_sb.code == 0 && test::contains(r_sb.out[..], "8000\t") &&
                r_sh.code == 0 && test::contains(r_sh.out[..], "7.8K\t") &&
                r_js.code == 0 && r_js1.code == 0 && ok_sibs &&
                r_tc.code == 0 && test::contains(r_tc.out[..], "8000\ttotal\n") &&
                r_bad.code == 1,
                str("sb=", r_sb.out[..], " sh=", r_sh.out[..], " js=", r_js.out[..], " js1=", r_js1.out[..]));
}

fn main() {
    var r = test::begin(20261215);
    var exe: u8[>..] = [];
    let av = args();
    if av.len > 1 { exe.append(av[1]); }
    else if !env("GOOSE_BIN", exe) || exe.len == 0 { exe.clear(); exe.append("build/goose"); }
    let exe_s: const u8[:] = exe[..];

    var td: u8[>..] = []; let ok_td = temp_dir(td);
    assert(ok_td);
    var wdir: u8[>..] = [];
    fs::join(wdir, td[..], str("goose_p32b_", pid())[..]);
    let _ = fs::remove_tree(wdir[..]);
    assert(fs::make_dirs(wdir[..]));
    var ghome: u8[>..] = [];
    fs::join(ghome, wdir[..], "ghome");
    assert(fs::make_dirs(ghome[..]));
    let env_s = str("GOOSE_HOME=", ghome[..]);

    let ext = if TARGET_OS == "windows" { ".exe" } else { "" };
    var b_ggrep: u8[>..] = [];
    var b_gfd:   u8[>..] = [];
    var b_gdu:   u8[>..] = [];
    fs::join(b_ggrep, wdir[..], str("ggrep", ext)[..]);
    fs::join(b_gfd, wdir[..], str("gfd", ext)[..]);
    fs::join(b_gdu, wdir[..], str("gdu", ext)[..]);

    let ok_b1 = build_tool(exe_s, "tools/cli/ggrep.goose", b_ggrep[..], env_s[..]);
    let ok_b2 = build_tool(exe_s, "tools/cli/gfd.goose", b_gfd[..], env_s[..]);
    let ok_b3 = build_tool(exe_s, "tools/cli/gdu.goose", b_gdu[..], env_s[..]);
    test::check(r, "0_build_ggrep_gfd_gdu_profile_checked", ok_b1 && ok_b2 && ok_b3);

    if ok_b1 && ok_b2 && ok_b3 {
        var tree: u8[>..] = [];
        fs::join(tree, wdir[..], "tree");
        assert(fs::make_dirs(fs::join(tree[..], "src/sub")[..]));
        assert(fs::make_dirs(fs::join(tree[..], "src/vendor")[..]));
        assert(fs::make_dirs(fs::join(tree[..], "vendor/pkg")[..]));
        let _ = write_file(fs::join(tree[..], ".gitignore")[..], "*.log\n");
        let _ = write_file(fs::join(tree[..], "a.txt")[..], "line1\nfound needle_hit here\nline2\nerr_404\n");
        let _ = write_file(fs::join(tree[..], "crlf.txt")[..], "one\r\n\r\ntwo\r\n");
        let _ = write_file(fs::join(tree[..], "ReadMe.md")[..], "hello docs\n");
        let _ = write_file(fs::join(tree[..], "arc.tar.gz")[..], "dummy\n");
        let _ = write_file(fs::join(tree[..], "ignored.log")[..], "needle_hit ignored\n");
        let _ = write_file(fs::join(tree[..], ".hidden")[..], "needle_hit hidden\n");
        let _ = write_file(fs::join(tree[..], "src/b.goose")[..], "foobar\nfoo\nneedle_hit in goose\n");
        let _ = write_file(fs::join(tree[..], "src/sub/c.txt")[..], "deep file\n");
        let _ = write_file(fs::join(tree[..], "src/vendor/keep.txt")[..], "nested_keep_tok ok\n");
        let _ = write_file(fs::join(tree[..], "vendor/pkg/v.txt")[..], "vendor_tok here\n");

        var bin_data: u8[>..] = [];
        bin_data.append("needle_hit");
        bin_data.push(0);
        bin_data.append("binary");
        let _ = write_file(fs::join(tree[..], "binary.bin")[..], bin_data[..]);

        // Write `.zst`, `.gz`, `.lz4` raw & `.lz4` standard Frame archives for `ggrep -z` testing.
        let _ = write_file(fs::join(tree[..], "pack.zst")[..], ZST_SAMPLE[..]);
        var gz_buf: u8[>..] = [];
        gzip::compress("head\ngzip_secret_tok ok\ntail\n", gz_buf);
        let _ = write_file(fs::join(tree[..], "pack.gz")[..], gz_buf[..]);
        var lz4_buf: u8[>..] = [];
        lz4::compress_block("lz4_payload_tok verified\nsecond\n", lz4_buf);
        let _ = write_file(fs::join(tree[..], "pack.lz4")[..], lz4_buf[..]);
        var lz4f_buf: u8[>..] = [];
        make_lz4_frame("hdr\nlz4_frame_tok ok\n", lz4f_buf);
        let _ = write_file(fs::join(tree[..], "pack_frame.lz4")[..], lz4f_buf[..]);

        test_ggrep(r, b_ggrep[..], tree[..]);
        test_gfd(r, b_gfd[..], tree[..]);

        var du_dir: u8[>..] = [];
        fs::join(du_dir, wdir[..], "du_tree");
        assert(fs::make_dirs(fs::join(du_dir[..], "s1/deep")[..]));
        assert(fs::make_dirs(fs::join(du_dir[..], "s2")[..]));
        assert(fs::make_dirs(fs::join(du_dir[..], "s3")[..]));
        var fx: u8[>..] = []; fx.resize(1000, 'X');
        var fa: u8[>..] = []; fa.resize(1100, 'A');
        var fd: u8[>..] = []; fd.resize(400, 'D');
        var fb: u8[>..] = []; fb.resize(2200, 'B');
        var fc: u8[>..] = []; fc.resize(3300, 'C');
        let _ = write_file(fs::join(du_dir[..], "x.bin")[..], fx[..]);
        let _ = write_file(fs::join(du_dir[..], "s1/a.bin")[..], fa[..]);
        let _ = write_file(fs::join(du_dir[..], "s1/deep/d.bin")[..], fd[..]);
        let _ = write_file(fs::join(du_dir[..], "s2/b.bin")[..], fb[..]);
        let _ = write_file(fs::join(du_dir[..], "s3/c.bin")[..], fc[..]);

        test_gdu(r, b_gdu[..], du_dir[..]);
    }

    let _ = fs::remove_tree(wdir[..]);
    exit(test::finish(r, "phase32b_verify"));
}
