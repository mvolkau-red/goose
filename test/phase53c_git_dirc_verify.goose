// `53C-GIT-DIRC-FASTWALK` Verification:
// 1. Synthetic DIRC v2, v3 (extended flags), v4 (single- & multi-byte offset varint prefix compression)
// 2. Merge-conflict stage (1/2/3) deduplication + symlink ('l') & gitlink ('d') mode classification
// 3. `.git` file `gitdir:` worktree resolution (both relative & absolute) + subdir prefix stripping
// 4. Fail-closed rejection of corrupt/truncated/bad-magic/bad-version/OOB-varint/bad-padding DIRC blobs
// 5. Live 100% set + FNV-1a hash parity against `git ls-files -z` on this repo (root & subdir)
// 6. Opt-in `gfd --tracked` & `ggrep --tracked` parity + proving default walk STILL sees untracked files
import std, os, fs, proc;

fn push_u32_be(out: u8[>..]&, v: i64) {
    out.push(((v >> 24) & 0xFF) as u8);
    out.push(((v >> 16) & 0xFF) as u8);
    out.push(((v >> 8) & 0xFF) as u8);
    out.push((v & 0xFF) as u8);
}

fn push_u16_be(out: u8[>..]&, v: i64) {
    out.push(((v >> 8) & 0xFF) as u8);
    out.push((v & 0xFF) as u8);
}

// Git offset-encoding varint encoder (`varint.c:encode_varint`).
fn push_git_varint(out: u8[>..]&, val_in: i64) {
    var tmp: u8[16] = [0; 16];
    var v = val_in;
    var pos: i64 = 15;
    tmp[pos] = (v & 0x7F) as u8;
    while (v >> 7) != 0 {
        v = (v >> 7) - 1;
        pos -= 1;
        tmp[pos] = (0x80 | (v & 0x7F)) as u8;
    }
    for i in pos..16 { out.push(tmp[i]); }
}

fn push_dirc_hdr(out: u8[>..]&, ver: i64, count: i64) {
    out.append("DIRC");
    push_u32_be(out, ver);
    push_u32_be(out, count);
}

fn push_dirc_v23_entry(out: u8[>..]&, ver: i64, mode: i64, stage: i64,
                       ext: bool, path: const u8[:]) {
    let start = out.len;
    for _ in 0..24 { out.push(0); } // ctime/mtime/dev/ino
    push_u32_be(out, mode);
    for _ in 0..32 { out.push(0); } // uid/gid/size/oid(20B)
    let len_bits = if path.len < 0x0FFF { path.len } else { 0x0FFF };
    var flags = ((stage & 3) << 12) | len_bits;
    if ext && ver >= 3 { flags |= 0x4000; }
    push_u16_be(out, flags);
    if ext && ver >= 3 { push_u16_be(out, 0x2000); }
    out.append(path);
    let raw_len = out.len - start;
    let padded = (raw_len + 8) & ~7;
    for _ in raw_len..padded { out.push(0); }
}

fn push_dirc_v4_entry(out: u8[>..]&, mode: i64, stage: i64, ext: bool,
                      strip_len: i64, suffix: const u8[:], full_len: i64) {
    for _ in 0..24 { out.push(0); }
    push_u32_be(out, mode);
    for _ in 0..32 { out.push(0); }
    let len_bits = if full_len < 0x0FFF { full_len } else { 0x0FFF };
    var flags = ((stage & 3) << 12) | len_bits;
    if ext { flags |= 0x4000; }
    push_u16_be(out, flags);
    if ext { push_u16_be(out, 0x4000); }
    push_git_varint(out, strip_len);
    out.append(suffix);
    out.push(0);
}

fn fnv1a_nul_dedup(buf: const u8[:]) -> i64, u64 {
    var cnt: i64 = 0;
    var h: u64 = 14695981039346656037;
    var prev_s: i64 = 0;
    var prev_e: i64 = 0;
    var has_prev = false;
    var pos: i64 = 0;
    while pos < buf.len {
        let z = find_byte(buf[pos..], 0);
        let end = if z < 0 { buf.len } else { pos + z };
        let rec = buf[pos..end];
        pos = if z < 0 { buf.len } else { end + 1 };
        if rec.len == 0 { continue; }
        if has_prev && buf[prev_s..prev_e] == rec { continue; }
        prev_s = end - rec.len;
        prev_e = end;
        has_prev = true;
        cnt += 1;
        for b in rec {
            h ^= b;
            h = h * 1099511628211;
        }
        h ^= 0xFF;
        h = h * 1099511628211;
    }
    return cnt, h;
}

fn count_lines_nonempty(s: const u8[:]) -> i64 {
    var cnt: i64 = 0;
    var pos: i64 = 0;
    while pos < s.len {
        let nl = find_byte(s[pos..], '\n');
        let end = if nl >= 0 { pos + nl } else { s.len };
        if end > pos { cnt += 1; }
        pos = if nl >= 0 { end + 1 } else { s.len };
    }
    return cnt;
}

fn check(cond: bool, msg: const u8[:]) {
    if !cond {
        write_stderr(str("FAIL: ", msg, "\n")[..]);
        exit(1);
    }
}

fn main() {
    // 1. DIRC v2 + merge-stage dedup + mode classification + subdir prefix (slash & non-slash boundary)
    var d2: u8[>..] = [];
    push_dirc_hdr(d2, 2, 6);
    push_dirc_v23_entry(d2, 2, 0x81A4, 0, false, "a.txt");          // regular file (len 5)
    push_dirc_v23_entry(d2, 2, 0x81A4, 1, false, "dir/conflict.g"); // stage 1
    push_dirc_v23_entry(d2, 2, 0x81A4, 2, false, "dir/conflict.g"); // stage 2 (dedup!)
    push_dirc_v23_entry(d2, 2, 0xA000, 0, false, "dir/link.lnk");   // symlink ('l')
    push_dirc_v23_entry(d2, 2, 0x81A4, 0, false, "dir2/sib.txt");   // sibling prefix boundary test
    push_dirc_v23_entry(d2, 2, 0xE000, 0, false, "submod");         // gitlink ('d')
    var out: u8[>..] = [];
    check(fs::parse_git_index(d2[..], out, "", false), "v2 parse");
    check(out[..] == "a.txt\0dir/conflict.g\0dir/link.lnk\0dir2/sib.txt\0submod\0", "v2 stage dedup exact");
    check(fs::parse_git_index(d2[..], out, "", true), "v2 parse with_kind");
    check(out[..] == "fa.txt\0fdir/conflict.g\0ldir/link.lnk\0fdir2/sib.txt\0dsubmod\0", "v2 kinds exact");
    check(fs::parse_git_index(d2[..], out, "dir/", false), "v2 subdir prefix");
    check(out[..] == "conflict.g\0link.lnk\0", "v2 subdir stripped exact");
    check(fs::parse_git_index(d2[..], out, "dir", false), "v2 non-slash prefix boundary");
    check(out[..] == "conflict.g\0link.lnk\0", "v2 non-slash prefix excludes dir2/sib.txt");

    // Empty DIRC (0 entries, bare & with 20B checksum) + optional TREE extension + 20B checksum
    var d_empty: u8[>..] = [];
    push_dirc_hdr(d_empty, 2, 0);
    check(fs::parse_git_index(d_empty[..], out) && out.len == 0, "empty v2 bare");
    for _ in 0..20 { d_empty.push(0xAA); }
    check(fs::parse_git_index(d_empty[..], out) && out.len == 0, "empty v2 with 20B checksum");
    var d2_ext = copy(d2);
    d2_ext.append("TREE"); push_u32_be(d2_ext, 4); d2_ext.append("abcd");
    for _ in 0..20 { d2_ext.push(0xBB); }
    check(fs::parse_git_index(d2_ext[..], out) &&
          out[..] == "a.txt\0dir/conflict.g\0dir/link.lnk\0dir2/sib.txt\0submod\0",
          "v2 optional TREE extension + 20B checksum accepted");

    // Long path (>= 0x0FFF bytes) in DIRC v2 (`hint == 0x0FFF`) and v4
    var huge_p: u8[>..] = [];
    for _ in 0..4100 { huge_p.push('p'); }
    var d2_long: u8[>..] = [];
    push_dirc_hdr(d2_long, 2, 1);
    push_dirc_v23_entry(d2_long, 2, 0x81A4, 0, false, huge_p[..]);
    check(fs::parse_git_index(d2_long[..], out) && out.len == 4101 && out[..4100] == huge_p[..],
          "v2 long path >=0x0FFF accepted");
    var d4_long: u8[>..] = [];
    push_dirc_hdr(d4_long, 4, 1);
    push_dirc_v4_entry(d4_long, 0x81A4, 0, false, 0, huge_p[..], huge_p.len);
    check(fs::parse_git_index(d4_long[..], out) && out.len == 4101 && out[..4100] == huge_p[..],
          "v4 long path >=0x0FFF accepted");

    // 2. DIRC v3 with extended flags (+2B header) + exact 8-byte boundary path lengths (1..10)
    var d3: u8[>..] = [];
    push_dirc_hdr(d3, 3, 4);
    push_dirc_v23_entry(d3, 3, 0x81ED, 0, true,  "a");
    push_dirc_v23_entry(d3, 3, 0x81A4, 0, true,  "abcdefgh"); // raw_len = 72 -> 8 NUL pad -> 80B!
    push_dirc_v23_entry(d3, 3, 0x81A4, 0, false, "bc");       // raw_len = 64 -> 8 NUL pad -> 72B!
    push_dirc_v23_entry(d3, 3, 0x81A4, 3, true,  "bc");       // stage 3 dedup
    check(fs::parse_git_index(d3[..], out, "", false), "v3 extended flags parse");
    check(out[..] == "a\0abcdefgh\0bc\0", "v3 extended flags & padding exact");

    // 3. DIRC v4 with single-byte AND multi-byte (>127) Git offset-varint prefix decompression + stage dedup
    var long_a: u8[>..] = [];
    long_a.append("pkg/");
    for _ in 0..140 { long_a.push('x'); }
    long_a.append("/alpha.goose");
    var long_b: u8[>..] = [];
    long_b.append("pkg/beta.goose");
    let strip_multi = long_a.len - 4; // 152 (> 127 -> 2-byte Git offset varint [0x80, 0x18]!)
    var d4: u8[>..] = [];
    push_dirc_hdr(d4, 4, 4);
    push_dirc_v4_entry(d4, 0x81A4, 0, false, 0, long_a[..], long_a.len);
    push_dirc_v4_entry(d4, 0x81A4, 0, true,  11, "omega.goose", long_a.len); // strip "alpha.goose" (11) -> ".../omega.goose"
    push_dirc_v4_entry(d4, 0x81A4, 1, false, 0, "", long_a.len);             // identical path stage 1 (dedup!)
    push_dirc_v4_entry(d4, 0x81A4, 0, false, strip_multi, "beta.goose", long_b.len);
    check(fs::parse_git_index(d4[..], out, "", false), "v4 parse");
    var exp4: u8[>..] = [];
    exp4.append(long_a[..]); exp4.push(0);
    exp4.append(long_a[..long_a.len - 11]); exp4.append("omega.goose"); exp4.push(0);
    exp4.append(long_b[..]); exp4.push(0);
    check(out[..] == exp4[..], "v4 multi-byte varint & dedup exact");

    // 4. Fail-closed negative/corrupt DIRC tests
    check(!fs::parse_git_index("DIRC", out), "reject short header");
    var bad_magic = copy(d2); bad_magic[0] = 'X';
    check(!fs::parse_git_index(bad_magic[..], out), "reject bad magic");
    var bad_ver = copy(d2); bad_ver[7] = 5;
    check(!fs::parse_git_index(bad_ver[..], out), "reject version 5");
    var bad_v2_ext = copy(d2); bad_v2_ext[12 + 60] |= 0x40;
    check(!fs::parse_git_index(bad_v2_ext[..], out), "reject v2 extended flag");
    var bad_pad = copy(d2); bad_pad[12 + 62 + 6] = 0x55;
    check(!fs::parse_git_index(bad_pad[..], out), "reject non-zero v2 padding");
    check(!fs::parse_git_index(d2[..d2.len - 4], out), "reject truncated v2");
    var bad_v4_oob: u8[>..] = [];
    push_dirc_hdr(bad_v4_oob, 4, 1);
    push_dirc_v4_entry(bad_v4_oob, 0x81A4, 0, false, 1, "a", 1); // strip_len=1 > prev_path.len=0
    check(!fs::parse_git_index(bad_v4_oob[..], out), "reject v4 OOB strip_len");
    var bad_cnt: u8[>..] = [];
    push_dirc_hdr(bad_cnt, 2, 1000000);
    check(!fs::parse_git_index(bad_cnt[..], out), "reject giant entry count");
    // Reject mandatory split-index (`link`), sparse-index (`sdir`), invalid mode (`040000`), bad 0x0FFF hint, trailing garbage, v4 varint overflow/missing-NUL/empty-first
    var bad_link = copy(d2);
    bad_link.append("link"); push_u32_be(bad_link, 4); bad_link.append("0123");
    for _ in 0..20 { bad_link.push(0); }
    check(!fs::parse_git_index(bad_link[..], out), "reject mandatory split-index link extension");
    var bad_sdir = copy(d2);
    bad_sdir.append("sdir"); push_u32_be(bad_sdir, 0);
    for _ in 0..20 { bad_sdir.push(0); }
    check(!fs::parse_git_index(bad_sdir[..], out), "reject mandatory sparse-index sdir extension");
    var bad_mode: u8[>..] = [];
    push_dirc_hdr(bad_mode, 2, 1);
    push_dirc_v23_entry(bad_mode, 2, 0x4000, 0, false, "sparse_dir/");
    check(!fs::parse_git_index(bad_mode[..], out), "reject sparse 040000 tree mode");
    var bad_hint = copy(d2);
    bad_hint[12 + 60] = (bad_hint[12 + 60] & 0xF0) | 0x0F;
    bad_hint[12 + 61] = 0xFF;
    check(!fs::parse_git_index(bad_hint[..], out), "reject 0x0FFF hint on short path");
    var bad_trail = copy(d2);
    bad_trail.append("JUNK");
    check(!fs::parse_git_index(bad_trail[..], out), "reject short trailing garbage");
    var bad_v4_ovf: u8[>..] = [];
    push_dirc_hdr(bad_v4_ovf, 4, 1);
    for _ in 0..24 { bad_v4_ovf.push(0); }
    push_u32_be(bad_v4_ovf, 0x81A4);
    for _ in 0..34 { bad_v4_ovf.push(0); }
    for _ in 0..10 { bad_v4_ovf.push(0x80); }
    bad_v4_ovf.push(0x00); bad_v4_ovf.push('a'); bad_v4_ovf.push(0);
    check(!fs::parse_git_index(bad_v4_ovf[..], out), "reject v4 varint overflow");
    var bad_v4_nonul: u8[>..] = [];
    push_dirc_hdr(bad_v4_nonul, 4, 1);
    for _ in 0..24 { bad_v4_nonul.push(0); }
    push_u32_be(bad_v4_nonul, 0x81A4);
    for _ in 0..34 { bad_v4_nonul.push(0); }
    bad_v4_nonul.push(0); bad_v4_nonul.append("no_nul");
    check(!fs::parse_git_index(bad_v4_nonul[..], out), "reject v4 missing NUL");
    var bad_v4_empty: u8[>..] = [];
    push_dirc_hdr(bad_v4_empty, 4, 1);
    push_dirc_v4_entry(bad_v4_empty, 0x81A4, 0, false, 0, "", 0);
    check(!fs::parse_git_index(bad_v4_empty[..], out), "reject v4 empty first path");

    // 5. Worktree `.git` file `gitdir:` resolution (both relative & absolute) + subdir + fail-closed non-repo
    var tmp_dir: u8[>..] = [];
    check(fs::make_temp_dir("gfork_dirc_test", tmp_dir), "make_temp_dir");
    defer { let _ = fs::remove_tree(tmp_dir[..]); }
    let wt_gitdir = fs::join(tmp_dir[..], "real_git/worktrees/wt1");
    let wt_root   = fs::join(tmp_dir[..], "wt_rel");
    let wt_sub    = fs::join(wt_root[..], "dir");
    let wt_abs    = fs::join(tmp_dir[..], "wt_abs");
    let non_repo  = fs::join(tmp_dir[..], "not_a_repo");
    check(fs::make_dirs(wt_gitdir[..]), "mkdir wt_gitdir");
    check(fs::make_dirs(wt_sub[..]), "mkdir wt_sub");
    check(fs::make_dirs(wt_abs[..]), "mkdir wt_abs");
    check(fs::make_dirs(non_repo[..]), "mkdir non_repo");
    check(write_file(fs::join(wt_gitdir[..], "index")[..], d2[..]), "write wt index");
    check(write_file(fs::join(wt_root[..], ".git")[..], "gitdir: ../real_git/worktrees/wt1\n"), "write rel .git");
    var abs_gd_line: u8[>..] = [];
    abs_gd_line.append("gitdir: ");
    abs_gd_line.append(wt_gitdir[..]);
    abs_gd_line.append("\r\n");
    check(write_file(fs::join(wt_abs[..], ".git")[..], abs_gd_line[..]), "write abs .git");
    check(write_file(fs::join(wt_root[..], "a.txt")[..], "TRACKED_NEEDLE_53C\n"), "write tracked file");
    check(write_file(fs::join(wt_root[..], "untracked_only.txt")[..], "TRACKED_NEEDLE_53C UNTRACKED_ONLY_53C\n"), "write untracked file");
    let wt_sub2   = fs::join(wt_root[..], "dir2");
    check(fs::make_dirs(wt_sub2[..]), "mkdir wt_sub2");
    check(write_file(fs::join(wt_sub[..], "conflict.g")[..], "SUBDIR_NEEDLE_53C\n"), "write subdir tracked");
    check(write_file(fs::join(wt_sub2[..], "sib.txt")[..], "TRACKED_NEEDLE_53C SIB_NEEDLE_53C\n"), "write sib tracked");

    check(fs::read_git_index(wt_root[..], out, false), "read rel worktree");
    check(out[..] == "a.txt\0dir/conflict.g\0dir/link.lnk\0dir2/sib.txt\0submod\0", "rel worktree exact");
    check(fs::read_git_index(wt_sub[..], out, false), "read rel worktree subdir");
    check(out[..] == "conflict.g\0link.lnk\0", "rel worktree subdir exact");
    check(fs::read_git_index(wt_abs[..], out, false), "read abs worktree");
    check(out[..] == "a.txt\0dir/conflict.g\0dir/link.lnk\0dir2/sib.txt\0submod\0", "abs worktree exact");
    check(!fs::read_git_index(non_repo[..], out, false), "fail closed on non-repo");

    // 6. Live 100% parity vs `git ls-files -z` on this repo (root & `stdlib` subdir)
    check(fs::read_git_index(".", out, false), "read live repo .git/index");
    let dirc_cnt, dirc_hash = fnv1a_nul_dedup(out[..]);
    let gls = proc::run(["git", "ls-files", "-z"], ".", [], 15000);
    check(gls.code == 0, "git ls-files -z ok");
    let git_cnt, git_hash = fnv1a_nul_dedup(gls.out[..]);
    check(dirc_cnt > 1000 && dirc_cnt == git_cnt && dirc_hash == git_hash,
          "live repo root 100% count+FNV1a parity vs git ls-files");

    var out_sub: u8[>..] = [];
    check(fs::read_git_index("stdlib", out_sub, false), "read live repo stdlib subdir");
    let sub_cnt, sub_hash = fnv1a_nul_dedup(out_sub[..]);
    let gls_sub = proc::run(["git", "-C", "stdlib", "ls-files", "-z"], ".", [], 15000);
    check(gls_sub.code == 0, "git -C stdlib ls-files -z ok");
    let git_sub_cnt, git_sub_hash = fnv1a_nul_dedup(gls_sub.out[..]);
    check(sub_cnt >= 90 && sub_cnt == git_sub_cnt && sub_hash == git_sub_hash,
          "live repo stdlib subdir 100% count+FNV1a parity vs git ls-files");

    // 7. End-to-end CLI tests (`gfd --tracked` & `ggrep --tracked`, opt-in only, 0 silent untracked omission)
    var goose_bin: u8[>..] = [];
    if !env("GOOSE_BIN", goose_bin) || goose_bin.len == 0 {
        if TARGET_OS == "windows" { goose_bin.append("build_win/goose.exe"); }
        else { goose_bin.append("/home/dadhi/goose_wsl_mod/goose"); }
    }
    let gfd_bin = fs::join(tmp_dir[..], if TARGET_OS == "windows" { "gfd_t.exe" } else { "gfd_t" });
    let ggrep_bin = fs::join(tmp_dir[..], if TARGET_OS == "windows" { "ggrep_t.exe" } else { "ggrep_t" });
    let gbin_s: const u8[:] = goose_bin[..];
    let gfd_s: const u8[:] = gfd_bin[..];
    let ggrep_s: const u8[:] = ggrep_bin[..];
    let wt_s: const u8[:] = wt_root[..];
    let non_s: const u8[:] = non_repo[..];

    let b1 = proc::run([gbin_s, "build", "tools/cli/gfd.goose", "-o", gfd_s], ".", [], 120000);
    if b1.code != 0 { write_stderr(b1.err[..]); }
    check(b1.code == 0, "build gfd");
    let b2 = proc::run([gbin_s, "build", "tools/cli/ggrep.goose", "-o", ggrep_s], ".", [], 120000);
    if b2.code != 0 { write_stderr(b2.err[..]); }
    check(b2.code == 0, "build ggrep");

    // gfd --tracked matches exact live git ls-files count & filters; default gfd STILL finds untracked!
    let r_gfd_live = proc::run([gfd_s, "--tracked", "-0", "."], ".", [], 15000);
    check(r_gfd_live.code == 0, "gfd --tracked -0 live repo");
    let gfd_live_cnt, gfd_live_hash = fnv1a_nul_dedup(r_gfd_live.out[..]);
    check(gfd_live_cnt == git_cnt && gfd_live_hash == git_hash,
          "gfd --tracked -0 100% parity vs git ls-files");

    let r_gfd_tr = proc::run([gfd_s, "--tracked", "-t", "f", wt_s], ".", [], 15000);
    check(r_gfd_tr.code == 0, "gfd --tracked -t f worktree");
    check(find_bytes(r_gfd_tr.out[..], "a.txt") >= 0 &&
          find_bytes(r_gfd_tr.out[..], "conflict.g") >= 0 &&
          find_bytes(r_gfd_tr.out[..], "untracked_only.txt") < 0 &&
          find_bytes(r_gfd_tr.out[..], "link.lnk") < 0,
          "gfd --tracked -t f includes tracked files & excludes untracked/symlinks");

    let r_gfd_def = proc::run([gfd_s, wt_s], ".", [], 15000);
    check(r_gfd_def.code == 0 && find_bytes(r_gfd_def.out[..], "untracked_only.txt") >= 0,
          "default gfd without --tracked STILL finds untracked files (0 silent omission)");

    let r_gfd_d1 = proc::run([gfd_s, "--tracked", "-d", "1", wt_s], ".", [], 15000);
    check(r_gfd_d1.code == 0 &&
          find_bytes(r_gfd_d1.out[..], "a.txt") >= 0 &&
          find_bytes(r_gfd_d1.out[..], "conflict.g") < 0,
          "gfd --tracked -d 1 respects max-depth");

    let r_gfd_bad = proc::run([gfd_s, "--tracked", non_s], ".", [], 15000);
    check(r_gfd_bad.code != 0, "gfd --tracked fails closed on non-repo");

    let r_gfd_excl = proc::run([gfd_s, "--tracked", "-E", "dir", wt_s], ".", [], 15000);
    check(r_gfd_excl.code == 0 &&
          find_bytes(r_gfd_excl.out[..], "a.txt") >= 0 &&
          find_bytes(r_gfd_excl.out[..], "sib.txt") >= 0 &&
          find_bytes(r_gfd_excl.out[..], "conflict.g") < 0,
          "gfd --tracked -E dir prunes files inside excluded dir");

    let r_gfd_cap = proc::run([gfd_s, "--tracked", "--max-results", "1", "-0", wt_s], ".", [], 15000);
    check(r_gfd_cap.code == 0 && r_gfd_cap.out.len > 0, "gfd --tracked --max-results 1");
    let cap_cnt, _ = fnv1a_nul_dedup(r_gfd_cap.out[..]);
    check(cap_cnt == 1, "gfd --tracked --max-results 1 emits exactly 1 record");

    let r_gfd_combo = proc::run([gfd_s, "--tracked", "--dirty", "."], ".", [], 15000);
    check(r_gfd_combo.code == 2, "gfd --tracked --dirty fails closed with exit 2");

    let r_gfd_pat = proc::run([gfd_s, "--tracked", "test", "stdlib"], ".", [], 15000);
    check(r_gfd_pat.code == 0 && find_bytes(r_gfd_pat.out[..], "stdlib/") >= 0 &&
          find_bytes(r_gfd_pat.out[..], "test/") < 0,
          "gfd --tracked test stdlib keeps test as pattern");

    // ggrep --tracked finds tracked file only; default ggrep STILL finds untracked file!
    let r_gg_tr = proc::run([ggrep_s, "--tracked", "-j", "2", "TRACKED_NEEDLE_53C", wt_s], ".", [], 15000);
    check(r_gg_tr.code == 0 &&
          find_bytes(r_gg_tr.out[..], "a.txt") >= 0 &&
          find_bytes(r_gg_tr.out[..], "sib.txt") >= 0 &&
          find_bytes(r_gg_tr.out[..], "untracked_only.txt") < 0,
          "ggrep --tracked -j 2 searches tracked only");

    let r_gg_neg1 = proc::run([ggrep_s, "--tracked", "-g", "!dir/", "SUBDIR_NEEDLE_53C", wt_s], ".", [], 15000);
    check(r_gg_neg1.code == 1 && r_gg_neg1.out.len == 0, "ggrep --tracked -g !dir/ prunes dir");
    let r_gg_neg2 = proc::run([ggrep_s, "--tracked", "-g", "!dir2", "SIB_NEEDLE_53C", wt_s], ".", [], 15000);
    check(r_gg_neg2.code == 1 && r_gg_neg2.out.len == 0, "ggrep --tracked -g !dir2 prunes dir2");
    let r_gg_neg3 = proc::run([ggrep_s, "--tracked", "-g", "!dir/**", "SUBDIR_NEEDLE_53C", wt_s], ".", [], 15000);
    check(r_gg_neg3.code == 1 && r_gg_neg3.out.len == 0, "ggrep --tracked -g !dir/** prunes dir");

    let r_gg_nontty = proc::run([ggrep_s, "--tracked", "TRACKED_NEEDLE_53C"], wt_s, [], 15000);
    check(r_gg_nontty.code == 0 && find_bytes(r_gg_nontty.out[..], "a.txt") >= 0,
          "ggrep --tracked <pat> without path defaults to . even on non-TTY stdin");

    let r_gg_def = proc::run([ggrep_s, "UNTRACKED_ONLY_53C", wt_s], ".", [], 15000);
    check(r_gg_def.code == 0 && find_bytes(r_gg_def.out[..], "untracked_only.txt") >= 0,
          "default ggrep without --tracked STILL finds untracked files");

    let r_gg_mat = proc::run([ggrep_s, "--tracked", "--matrix", "-g", "!dir/", "-e", "TRACKED_NEEDLE_53C", "-e", "SUBDIR_NEEDLE_53C", wt_s], ".", [], 15000);
    check(r_gg_mat.code == 0 &&
          find_bytes(r_gg_mat.out[..], "a.txt") >= 0 &&
          find_bytes(r_gg_mat.out[..], "conflict.g") < 0 &&
          find_bytes(r_gg_mat.out[..], "untracked_only.txt") < 0,
          "ggrep --tracked --matrix -g !dir/ prunes dir & excludes untracked");

    let r_gg_bad = proc::run([ggrep_s, "--tracked", "TRACKED_NEEDLE_53C", non_s], ".", [], 15000);
    check(r_gg_bad.code == 2, "ggrep --tracked fails closed on non-repo");

    let r_gg_live = proc::run([ggrep_s, "--tracked", "--files", "stdlib"], ".", [], 15000);
    check(r_gg_live.code == 0 && count_lines_nonempty(r_gg_live.out[..]) == sub_cnt,
          "ggrep --tracked --files stdlib matches exact git ls-files count");

    var msg: u8[>..] = [];
    format(msg, "PHASE53C_GIT_DIRC_VERIFY: 7/7 PASS (live_files=", dirc_cnt, ", stdlib=", sub_cnt, ")\n");
    write_stdout(msg[..]);
}
