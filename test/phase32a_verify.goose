// Phase 32A Verification Suite:
//   1. Parallel multi-assign `a, b = x, y` (swaps, 3-way rotation, struct fields, flexint literals,
//      narrowed optional, array swaps, call multi-ret, `--roundtrip`, fail-closed guards)
//   2. `stdlib/regex.goose` (upstream DFA + captures + `regex"""..."""`, exact-literal AVX2 fast path,
//      new anchors `^`/`$`/`\A`/`\z`/`\b`/`\B`/`(?m)`, lazy quantifiers `a.*?b`, zero-width `each_match`/
//      `format_replaced`, linear-time ReDoS guard, multi-threaded `thread_fn`)
//   3. `stdlib/zstd.goose` (RFC 8878 real libzstd vectors: empty/raw/RLE/Huffman+FSE weights/checksum,
//      skippable + multi-frame, xxHash64 vectors, corruption & negative/small `max_out` fail-closed guards)
//   4. Fast `d_type`-aware `os::read_dir_fast` / `os::read_dir_du` + `fs::walk_parallel` +
//      hierarchical `.gitignore` matcher (nested `.gitignore`, `foo/**` vs `foo`, `dir/**.o`, Windows `\`,
//      negation, dir-only, rooted, `**`, hidden, `max_depth == 0/1`)
import std, os, fs, fs_par, proc, test, regex, zstd;

struct Lot {
    high_bid: i64 = 0,
    winner:   i64 = 0,
    tag:      u8  = 0,
    flags:    u32 = 0,
}

pure fn pair_fn(x: i64) -> i64, i64 { return x + 1, x * 2; }

thread_fn regex_worker(n_iters: i64) {
    var re = mget<regex::Regex>();
    var cnt: i64 = 0;
    for _ in 0..n_iters {
        if regex::is_match(re, "prefix err_503 suffix") { cnt += 1; }
    }
    let _ = mput(-1, cnt);
}

struct WalkCallMsg {
    root: u8[>..],
}

thread_fn nested_walk_caller(_dummy: i64) {
    let msg = mget<WalkCallMsg>();
    var a = fs::PathArena { .. };
    let ok = fs_par::walk_parallel(msg.root[..], fs::WalkOpts { .. }, a);
    let _ = mput(-1, if ok { a.offs.len } else { -1 });
}

// Self-contained real `libzstd` (Python 3.14 compression.zstd) RFC 8878 vectors with checksums.
const ZST_EMPTY: u8[13] = [40, 181, 47, 253, 36, 0, 1, 0, 0, 153, 233, 216, 81];
const ZST_SHORT: u8[30] = [
    40, 181, 47, 253, 36, 17, 137, 0, 0, 104, 101, 108, 108, 111, 32, 122,
    115, 116, 100, 32, 119, 111, 114, 108, 100, 33, 165, 28, 12, 182,
];
const ZST_RLE: u8[23] = [
    40, 181, 47, 253, 100, 0, 3, 77, 0, 0, 16, 90, 90, 1, 0, 251,
    43, 128, 5, 77, 150, 116, 18,
];
const ZST_COMP: u8[92] = [
    40, 181, 47, 253, 100, 173, 1, 117, 2, 0, 84, 4, 84, 104, 101, 32,
    113, 117, 105, 99, 107, 32, 98, 114, 111, 119, 110, 32, 102, 111, 120, 32,
    106, 117, 109, 112, 115, 32, 111, 118, 101, 114, 32, 116, 104, 101, 32, 108,
    97, 122, 121, 32, 100, 111, 103, 32, 48, 49, 50, 51, 52, 53, 54, 55,
    56, 57, 33, 32, 69, 78, 68, 95, 90, 83, 84, 68, 95, 84, 69, 83,
    84, 1, 0, 88, 102, 87, 10, 10, 226, 61, 232, 112,
];
// Real libzstd vector exercising Huffman literals + FSE-compressed Huffman weights + FSE sequences + checksum.
const ZST_HUFF_FSE: u8[682] = [
    40, 181, 47, 253, 100, 187, 9, 229, 20, 0, 146, 136, 28, 29, 80, 117, 58, 128, 157, 145, 220, 185, 219, 222,
    121, 34, 66, 18, 45, 216, 204, 76, 63, 164, 254, 80, 210, 195, 131, 163, 170, 170, 135, 215, 68, 187, 61, 139,
    139, 136, 136, 184, 139, 184, 126, 207, 96, 164, 62, 148, 108, 178, 230, 114, 144, 125, 181, 105, 73, 148, 75,
    183, 87, 105, 62, 159, 177, 67, 148, 131, 160, 48, 48, 16, 36, 147, 141, 198, 82, 9, 0, 244, 82, 61, 165, 174,
    43, 157, 181, 219, 227, 8, 228, 225, 104, 48, 22, 138, 4, 194, 215, 73, 242, 53, 125, 6, 73, 148, 239, 220, 49,
    126, 228, 214, 237, 246, 4, 129, 39, 168, 97, 83, 146, 36, 53, 134, 61, 3, 33, 4, 13, 5, 194, 180, 169, 30, 17,
    64, 32, 12, 73, 164, 32, 154, 81, 73, 50, 28, 182, 36, 14, 160, 238, 54, 173, 91, 118, 171, 69, 29, 40, 95, 140,
    180, 189, 28, 127, 78, 206, 190, 142, 120, 21, 147, 242, 25, 139, 9, 198, 49, 168, 134, 79, 250, 99, 227, 75,
    247, 13, 26, 12, 152, 106, 23, 210, 245, 220, 162, 46, 67, 107, 238, 39, 4, 241, 60, 229, 230, 19, 42, 28, 228,
    235, 116, 10, 244, 211, 46, 78, 225, 144, 145, 68, 199, 95, 91, 125, 254, 110, 192, 10, 177, 65, 215, 2, 252,
    168, 14, 136, 137, 164, 235, 177, 120, 196, 163, 240, 64, 225, 127, 50, 41, 159, 77, 34, 226, 106, 9, 102, 7,
    171, 141, 228, 218, 32, 181, 240, 170, 99, 236, 8, 20, 159, 176, 172, 94, 200, 169, 215, 10, 238, 119, 198, 117,
    44, 99, 214, 71, 188, 3, 83, 195, 74, 214, 117, 223, 239, 10, 105, 180, 47, 43, 91, 67, 209, 23, 251, 133, 142,
    36, 48, 150, 200, 41, 43, 115, 226, 176, 121, 202, 106, 139, 71, 108, 77, 35, 3, 242, 225, 31, 9, 210, 78, 73,
    159, 4, 209, 159, 194, 55, 63, 81, 202, 197, 91, 131, 128, 217, 65, 230, 176, 167, 103, 169, 201, 46, 93, 50,
    225, 51, 122, 205, 203, 130, 185, 28, 198, 11, 139, 238, 94, 52, 204, 217, 68, 66, 53, 152, 86, 60, 252, 80, 69,
    239, 246, 57, 238, 89, 93, 194, 236, 165, 56, 184, 5, 66, 227, 87, 143, 202, 99, 46, 192, 219, 237, 203, 84,
    189, 30, 33, 10, 132, 70, 233, 144, 108, 216, 244, 226, 27, 88, 98, 42, 105, 48, 90, 186, 252, 25, 122, 246,
    226, 35, 170, 106, 105, 142, 57, 100, 219, 117, 232, 197, 8, 151, 81, 86, 152, 174, 10, 206, 70, 147, 200, 8, 6,
    179, 9, 140, 141, 170, 201, 245, 68, 127, 185, 9, 18, 134, 48, 1, 145, 251, 32, 238, 95, 195, 187, 169, 149,
    140, 36, 34, 80, 22, 19, 113, 213, 191, 1, 208, 137, 31, 130, 206, 205, 165, 98, 51, 41, 70, 82, 23, 110, 95,
    131, 137, 166, 124, 178, 101, 20, 163, 182, 163, 98, 142, 100, 6, 132, 80, 205, 210, 178, 48, 160, 37, 42, 114,
    28, 213, 60, 140, 170, 56, 54, 122, 11, 97, 94, 75, 62, 142, 178, 230, 117, 15, 114, 125, 219, 117, 21, 212,
    255, 136, 85, 65, 115, 207, 190, 204, 46, 231, 21, 38, 70, 201, 71, 120, 72, 183, 165, 139, 113, 205, 156, 72,
    48, 166, 190, 29, 180, 91, 82, 133, 29, 44, 94, 228, 58, 39, 48, 76, 165, 78, 57, 29, 2, 0, 116, 37, 108, 250,
    20, 109, 25, 76, 143, 183, 145, 240, 96, 153, 197, 220, 21, 169, 23, 2, 144, 156, 29, 216, 122, 2, 200, 8, 122,
    204, 149, 13, 75, 159, 76, 165, 184, 170, 232, 225, 46, 23, 65, 230, 163, 190, 56, 80, 137, 6, 119, 199, 148,
    46, 112, 43, 160, 161, 150, 11, 246, 81, 240, 154, 92, 241, 188, 10, 85, 253, 187, 152, 141,
];

fn arena_has(a: const fs::PathArena&, suffix: const u8[:]) -> bool {
    for i in 0..a.offs.len {
        let p = fs::arena_path(a, i);
        if p.len >= suffix.len && p[p.len - suffix.len..] == suffix { return true; }
    }
    return false;
}

fn run_multi_assign_test(r: test::Suite&, exe_s: const u8[:], wdir: const u8[:], env_s: const u8[:]) {
    var a: i64 = 10;
    var b: i64 = 20;
    a, b = b, a;
    var c: i64 = 30;
    a, b, c = b, c, a; // (10, 30, 20)

    var lot = Lot { high_bid: 5, winner: 1 };
    lot.high_bid, lot.winner = 99, 7;
    lot.tag, lot.flags = 5, 1024;

    var bytes: u8[2] = [0, 0];
    bytes[0], bytes[1] = 3, 9;

    var u: u8  = 0;
    var v: u32 = 0;
    u, v = 7, 42;

    // Narrowed optional target `p: u8?&` must write pointee cleanly with flexint literal.
    var cell: u8   = 0;
    var p:    u8?& = cell;
    var q_v:  u8   = 0;
    if p != null { p, q_v = 11, 22; }

    var arr: i64[3] = [100, 200, 300];
    arr[0], arr[2] = arr[2], arr[0];

    var p1: i64 = 0;
    var p2: i64 = 0;
    p1, p2 = pair_fn(10);

    var sp: u8[>..] = [];
    fs::join(sp, wdir, "ma_rt.goose");
    let _ = write_file(sp[..], "fn main() { var x = 1; var y = 2; x, y = y, x; }\n");
    let ok_rt = proc::run([exe_s, "check", "--roundtrip", sp[..]], "", env_s).code == 0;

    var ba: u8[>..] = [];
    fs::join(ba, wdir, "ma_bad_arity.goose");
    let _ = write_file(ba[..], "fn main() { var x = 1; var y = 2; x, y = 1, 2, 3; }\n");
    let bad_arity = proc::run([exe_s, "check", ba[..]], "", env_s).code != 0;

    var bo: u8[>..] = [];
    fs::join(bo, wdir, "ma_bad_op.goose");
    let _ = write_file(bo[..], "fn main() { var x = 1; var y = 2; x, y += 1, 2; }\n");
    let bad_op = proc::run([exe_s, "check", bo[..]], "", env_s).code != 0;

    test::check(r, "1_parallel_multi_assign_swaps_fields_literals_narrowed_guards",
                a == 10 && b == 30 && c == 20 &&
                lot.high_bid == 99 && lot.winner == 7 &&
                lot.tag == 5 && lot.flags == 1024 &&
                bytes[0] == 3 && bytes[1] == 9 &&
                u == 7 && v == 42 && cell == 11 && q_v == 22 &&
                arr[0] == 300 && arr[2] == 100 &&
                p1 == 11 && p2 == 20 &&
                ok_rt && bad_arity && bad_op,
                str("abc=", a, "/", b, "/", c, " cell=", cell, "/", q_v,
                    " rt=", ok_rt, " guards=", bad_arity, "/", bad_op));
}

fn run_regex_test(r: test::Suite&) {
    var r_lit = regex::compile("needle");
    var r_pfx = regex::compile("err_[0-9]{2,4}");
    var r_anc = regex::compile("(?m)^\\bfoo\\b$");
    var r_ml = regex::compile("(?m:^foo)");
    var r_lzy = regex::compile("^a.*?b");
    var r_end = regex::compile("$");
    var r_wb = regex::compile("\\b");
    var r_q = regex"""(?m)^([a-z]+)=([0-9]+)$""";

    var bad_err: u8[>..] = [];
    let _ = regex::compile("[unclosed", bad_err);

    let s1, e1 = regex::find(r_lit, "haystack needle end");
    let s2, e2 = regex::find(r_pfx, "ok err_404 done");
    let m_anc_a = regex::is_match(r_anc, "bar\nfoo\nbaz");
    let m_anc_b = regex::is_match(r_anc, "bar\nfoobar\nbaz");
    let sml, eml = regex::find(r_ml, "bar\nfoo\nbaz");
    let slz, elz = regex::find(r_lzy, "axbxb");

    // Zero-width `each_match` and `format_replaced` must NOT emit duplicate empty matches.
    var rep_end: u8[>..] = [];
    regex::format_replaced(rep_end, r_end, "abc") { _c => "!" };
    let wb_cnt = regex::count(r_wb, "ab cd");

    // Anchored capture groups via `regex"""..."""`!
    var cap_out: u8[>..] = [];
    regex::each_captures(r_q, "nope\nk1=99\nport=8080\n") { c =>
        format(cap_out, regex::group(c, 1), ":", regex::group(c, 2), ";");
    };

    // Pathological ReDoS pattern `^a?^25 a^25$` stays strictly linear-time (< 50 ms).
    var pat_dos: u8[>..] = [];
    var txt_dos: u8[>..] = [];
    pat_dos.push('^');
    for _ in 0..25 { pat_dos.append("a?"); txt_dos.push('a'); }
    for _ in 0..25 { pat_dos.push('a'); }
    pat_dos.push('$');
    var r_dos = regex::compile(pat_dos[..]);
    let t0 = clock_ns();
    let dos_hit = regex::is_match(r_dos, txt_dos[..]);
    let dos_ms = (clock_ns() - t0) as f64 / 1000000.0;

    // Unanchored non-matching anchored-end ReDoS guard: `.*needle$` on 16 KiB of 'a' stays O(N*M) (< 50 ms).
    var r_unanc = regex::compile(".*needle$");
    var big_a: u8[>..] = [];
    big_a.resize(16384, 'a');
    let t1 = clock_ns();
    let unanc_hit = regex::is_match(r_unanc, big_a[..]);
    let unanc_ms = (clock_ns() - t1) as f64 / 1000000.0;

    // Multi-threaded `thread_fn` regex execution (compiled once in main, sent to each worker via mput).
    var wids: i64[>..] = [];
    for _ in 0..4 {
        let tid = thread_spawn(regex_worker, 50);
        wids.push(tid);
        let _ = mput(tid, copy(r_pfx));
    }
    var par_sum: i64 = 0;
    for _ in 0..4 { par_sum += mget<i64>(); }
    for id in wids { thread_wait(id); }

    test::check(r, "2_regex_dfa_literal_anchors_lazy_zerowidth_captures_threads",
                r_lit.literal[..] == "needle" && r_lit.fwd.trans.len == 0 &&
                r_anc.anchored_bo == 2 && r_ml.anchored_bo == 2 &&
                bad_err.len > 0 &&
                s1 == 9 && e1 == 15 && s2 == 3 && e2 == 10 &&
                m_anc_a && !m_anc_b &&
                sml == 4 && eml == 7 &&
                slz == 0 && elz == 3 &&
                rep_end[..] == "abc!" && wb_cnt == 4 &&
                cap_out[..] == "port:8080;" &&
                dos_hit && dos_ms < 50.0 && !unanc_hit && unanc_ms < 50.0 && par_sum == 200,
                str("lit=", s1, "..", e1, " bo=", r_anc.anchored_bo, "/", r_ml.anchored_bo,
                    " ml=", sml, "..", eml, " lzy=", slz, "..", elz,
                    " end=", rep_end[..], " wb=", wb_cnt, " cap=", cap_out[..],
                    " dos_ms=", dos_ms, " unanc_ms=", unanc_ms, " par=", par_sum));
}

fn run_zstd_test(r: test::Suite&) {
    let h_empty = zstd::xxhash64("", 0);
    let d_emp, ok_emp = zstd::decompress(ZST_EMPTY[..]);
    let d_sho, ok_sho = zstd::decompress(ZST_SHORT[..]);
    let d_rle, ok_rle = zstd::decompress(ZST_RLE[..]);
    let d_cmp, ok_cmp = zstd::decompress(ZST_COMP[..]);
    let d_hf, ok_hf = zstd::decompress(ZST_HUFF_FSE[..]);

    var want_rle: u8[>..] = [];
    want_rle.resize(1024, 'Z');
    var want_cmp: u8[>..] = [];
    for _ in 0..12 { want_cmp.append("The quick brown fox jumps over the lazy dog 0123456789! "); }
    want_cmp.append("END_ZSTD_TEST");

    // Multi-frame + skippable frame (`0x184D2A55`, payload "SKIP").
    var multi: u8[>..] = [];
    multi.append(ZST_SHORT[..]);
    multi.push(85);
    multi.push(42);
    multi.push(77);
    multi.push(24);
    multi.push(4);
    multi.push(0);
    multi.push(0);
    multi.push(0);
    multi.append("SKIP");
    multi.append(ZST_RLE[..]);
    let d_mul, ok_mul = zstd::decompress(multi[..]);

    // Corruption, truncation, small cap & negative `max_out` must fail closed.
    var bad_ck: u8[>..] = [];
    bad_ck.append(ZST_SHORT[..]);
    bad_ck[bad_ck.len - 1] ^= 1;
    let _, ok_bad_ck = zstd::decompress(bad_ck[..]);
    let _, ok_trunc = zstd::decompress(ZST_COMP[..20]);
    let _, ok_cap = zstd::decompress(ZST_RLE[..], 512);
    let _, ok_neg = zstd::decompress(ZST_SHORT[..], -1);

    test::check(r, "3_zstd_rfc8878_vectors_huff_fse_multiframe_xxhash_guards",
                h_empty == 17241709254077376921 &&
                zstd::is_zstd(ZST_COMP[..]) && !zstd::is_zstd("not_zst") &&
                ok_emp && d_emp.len == 0 &&
                ok_sho && d_sho[..] == "hello zstd world!" &&
                ok_rle && d_rle[..] == want_rle[..] &&
                ok_cmp && d_cmp[..] == want_cmp[..] &&
                ok_hf && d_hf.len == 2747 &&
                d_hf[..16] == "fn  alpha kappa " &&
                ok_mul && d_mul.len == 17 + 1024 &&
                !ok_bad_ck && !ok_trunc && !ok_cap && !ok_neg,
                str("emp=", ok_emp, " sho=", ok_sho, " rle=", ok_rle,
                    " cmp=", ok_cmp, " hf=", ok_hf, "/", d_hf.len,
                    " mul=", ok_mul, "/", d_mul.len,
                    " guards=", !ok_bad_ck, "/", !ok_trunc, "/", !ok_cap, "/", !ok_neg));
}

fn run_walk_test(r: test::Suite&, wdir: const u8[:]) {
    var tree: u8[>..] = [];
    fs::join(tree, wdir, "walk_tree");
    assert(fs::make_dirs(fs::join(tree[..], "src/sub")[..]));
    assert(fs::make_dirs(fs::join(tree[..], "docs")[..]));
    assert(fs::make_dirs(fs::join(tree[..], "build")[..]));
    assert(fs::make_dirs(fs::join(tree[..], ".git")[..]));

    let _ = write_file(fs::join(tree[..], ".gitignore")[..],
                       "*.log\n!keep.log\nbuild/\n/root_only.txt\n**/*.tmp\n");
    let _ = write_file(fs::join(tree[..], "src/.gitignore")[..], "local_only.txt\n");
    let _ = write_file(fs::join(tree[..], "keep.log")[..], "keep me");
    let _ = write_file(fs::join(tree[..], "drop.log")[..], "drop me");
    let _ = write_file(fs::join(tree[..], "root_only.txt")[..], "root ignored");
    let _ = write_file(fs::join(tree[..], ".secret")[..], "hidden");
    let _ = write_file(fs::join(tree[..], ".git/HEAD")[..], "ref: fork");
    let _ = write_file(fs::join(tree[..], "build/out.bin")[..], "ignored dir");
    let _ = write_file(fs::join(tree[..], "src/main.goose")[..], "fn main() {}");
    let _ = write_file(fs::join(tree[..], "src/root_only.txt")[..], "not at root!");
    let _ = write_file(fs::join(tree[..], "src/local_only.txt")[..], "nested ignored");
    let _ = write_file(fs::join(tree[..], "src/sub/a.tmp")[..], "tmp ignored");
    let _ = write_file(fs::join(tree[..], "src/sub/b.goose")[..], "let x = 1;");
    let _ = write_file(fs::join(tree[..], "docs/readme.md")[..], "hello docs");
    let _ = write_file(fs::join(tree[..], "docs/local_only.txt")[..], "sibling kept");

    var arena = fs::PathArena { .. };
    let ok_w = fs_par::walk_parallel(tree[..], fs::WalkOpts { .. }, arena);

    var arena_d0 = fs::PathArena { .. };
    let ok_d0 = fs_par::walk_parallel(tree[..], fs::WalkOpts { max_depth: 0, .. }, arena_d0);
    var arena_d1 = fs::PathArena { .. };
    let ok_d1 = fs_par::walk_parallel(tree[..], fs::WalkOpts { max_depth: 1, .. }, arena_d1);

    var arena_hid = fs::PathArena { .. };
    let ok_wh = fs_par::walk_parallel(tree[..], fs::WalkOpts {
        respect_gitignore: false,
        include_hidden:    true,
        ..
    }, arena_hid);

    // Edge-case `.gitignore` glob rules: `foo/**` vs `foo`, `dir/**.o`, Windows `\`, `./` base_dir.
    var gi_edge = fs::GitIgnore { .. };
    fs::ignore_add_content(gi_edge, "./", "foo/**\ndir/**.o\n");
    fs::ignore_add_content(gi_edge, "sub", "*.bak\n");
    let e_foo_self = fs::is_ignored(gi_edge, "foo", false);
    let e_foo_child = fs::is_ignored(gi_edge, "foo/bar.txt", false);
    let e_star_o = fs::is_ignored(gi_edge, "dir/hello.o", false);
    let e_win_sep = fs::is_ignored(gi_edge, "sub\\old.bak", false);

    // Calling `fs_par::walk_parallel` from inside a `thread_fn` must reply to `worker_id()`, never deadlock.
    let wtid = thread_spawn(nested_walk_caller, 0);
    let _ = mput(wtid, WalkCallMsg { root: copy(tree) });
    let nested_n = mget<i64>();
    thread_wait(wtid);

    // Check `read_dir_du` exact apparent bytes on `docs` ("hello docs" = 10 + "sibling kept" = 12 => 22 B, 2 files).
    var du_dirs: u8[>..] = [];
    var du_hl:   u8[>..] = [];
    var du_b:    i64     = 0;
    var du_d:    i64     = 0;
    var du_f:    i64     = 0;
    let ok_du = read_dir_du(fs::join(tree[..], "docs")[..], du_dirs, du_b, du_d, du_f, du_hl);

    test::check(r, "4_fast_parallel_fs_walk_gitignore_edge_cases_and_read_dir_du",
                ok_w && ok_d0 && ok_d1 && ok_wh && ok_du &&
                arena_has(arena, "keep.log") &&
                !arena_has(arena, "drop.log") &&
                !arena_has(arena, "build/out.bin") &&
                !arena_has(arena, "walk_tree/root_only.txt") &&
                arena_has(arena, "src/root_only.txt") &&
                !arena_has(arena, "src/local_only.txt") &&
                arena_has(arena, "docs/local_only.txt") &&
                !arena_has(arena, "a.tmp") &&
                !arena_has(arena, ".secret") &&
                !arena_has(arena, ".git/HEAD") &&
                arena_has(arena, "src/main.goose") &&
                arena_has(arena, "src/sub/b.goose") &&
                arena_has(arena, "docs/readme.md") &&
                arena.offs.len == 6 && nested_n == 6 &&
                arena_d0.offs.len == 0 && arena_d1.offs.len == 1 &&
                !e_foo_self && e_foo_child && e_star_o && e_win_sep &&
                arena_has(arena_hid, ".secret") &&
                arena_has(arena_hid, "build/out.bin") &&
                du_b == 22 && du_f == 2 && du_dirs.len == 0,
                str("n=", arena.offs.len, " d0/1=", arena_d0.offs.len, "/", arena_d1.offs.len,
                    " edge=", !e_foo_self, "/", e_foo_child, "/", e_star_o, "/", e_win_sep,
                    " du=", ok_du, "/", du_b, "/", du_f));
}

fn main() {
    var r = test::begin(20261214);
    var exe: u8[>..] = [];
    let av = args();
    if av.len > 1 { exe.append(av[1]); }
    else if !env("GOOSE_BIN", exe) || exe.len == 0 { exe.clear(); exe.append("build/goose"); }
    let exe_s: const u8[:] = exe[..];

    let td, ok_td = temp_dir();
    assert(ok_td);
    var wdir: u8[>..] = [];
    fs::join(wdir, td[..], str("goose_p32a_", pid())[..]);
    let _ = fs::remove_tree(wdir[..]);
    assert(fs::make_dirs(wdir[..]));
    var ghome: u8[>..] = [];
    fs::join(ghome, wdir[..], "ghome");
    assert(fs::make_dirs(ghome[..]));
    let env_s = str("GOOSE_HOME=", ghome[..]);

    run_multi_assign_test(r, exe_s, wdir[..], env_s[..]);
    run_regex_test(r);
    run_zstd_test(r);
    run_walk_test(r, wdir[..]);

    let _ = fs::remove_tree(wdir[..]);
    exit(test::finish(r, "phase32a_verify"));
}
