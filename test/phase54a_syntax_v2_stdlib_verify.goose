// Phase 54A (`54A-SYNTAX-V2-STDLIB-ERGO`) Verification Suite:
//   T1. `contains(const u8[:], const u8[:])` (SIMD `find_bytes` fast path, `str`/`buf` UFCS, & `contains<T>` non-ambiguity).
//   T2. `split_once` widened to `const u8[:]` (single-byte & multi-byte, `pure fn`, hit/miss/empty sep).
//   T3. `strip_utf8_bom` (exact BOM, len 0/1/2 no over-slice, near-miss, double BOM strips exactly one).
//   T4. `set(dst: u8[>..]&, src: const u8[:])` (replaces `clear(); append()`).
//   T5. Zero-alloc `.lines().trim()` (`LinesView`, `next`, `each`, LF/CRLF, trailing LF, `#assert` noalloc).
//   T6. `format_table<T>` / `table<T>` (aligned columns, empty slice, zero-field struct, no trailing spaces).
//   T7. `fs::with_temp_dir` (normal cleanup, early-return cleanup w/ nested files, fail-closed bad prefixes).
//   T8. `.probe()` & `.tap()` live metal check: emits in dev/debug, compiles to `0 B` (strings + code stripped) in `--release`.
import std, os, fs, proc, test;

struct BenchRow {
    name: const u8[:],
    ms:   i64,
    ok:   bool,
}

struct EmptyRow {}

struct SingleCol {
    id: i64,
}

struct BufRow {
    tag: u8[..16],
    n:   i64,
}

pure fn pure_split_pair(s: const u8[:]) -> const u8[:], const u8[:], bool {
    return split_once(s, "::");
}

fn count_trimmed_lines_noalloc(s: const u8[:]) -> i64 {
    var it = s.lines().trim();
    var n: i64 = 0;
    loop {
        let ln, ok = it.next();
        if !ok { break; }
        if ln.len > 0 { n += 1; }
    }
    return n;
}

// Compile-time zero-alloc proof for `.lines().trim()` + `next`!
#assert !effects<count_trimmed_lines_noalloc>().has(Alloc);

fn helper_early_return_temp(captured: u8[>..]&) -> i64 {
    let ok = fs::with_temp_dir("gfork_54a_early") { d =>
        captured.set(d);
        let sub = fs::join(d, "nested/sub");
        assert(fs::make_dirs(sub[..]));
        let f = fs::join(sub[..], "payload.txt");
        assert(write_file(f[..], "clean me up"));
        assert(file_exists(f[..]));
        return 77 from helper_early_return_temp;
    };
    if !ok { return -1; }
    return 0;
}

fn get_goose_bin() -> u8[>..] {
    var p: u8[>..] = [];
    if env("GOOSE_BIN", p) && p.len > 0 { return p; }
    p.clear();
    resolve_goose_bin(p);
    return p;
}

fn main() {
    var st = test::begin();

    // ---- T1: `contains(const u8[:], const u8[:])` & `contains<T>` non-ambiguity ----
    {
        let s: const u8[:] = "hello clearwater world";
        test::check(st, "contains literal hit", s.contains("clearwater"));
        test::check(st, "contains literal miss", !s.contains("missing"));
        test::check(st, "contains empty needle", s.contains("") && "".contains(""));
        test::check(st, "contains empty haystack", !"".contains("a"));
        test::check(st, "contains needle longer than haystack", !"hi".contains("hello"));
        var b: u8[>..] = [];
        b.append("0123456789abcdef0123456789abcdef_NEEDLE_tail");
        test::check(st, "contains buf >32B AVX2 hit", b.contains("_NEEDLE_"));
        test::check(st, "contains buf >32B AVX2 miss", !b.contains("_ABSENT_"));
        // Verify single-byte `contains<u8>` and generic `contains<i64>` remain unambiguous
        let nums: i64[3] = [10, 20, 30];
        test::check(st, "contains<i64> still works", nums[..].contains(20) && !nums[..].contains(99));
        test::check(st, "contains<u8> single byte still works", s.contains('w') && !s.contains('z'));
        let strs: (const u8[:])[2] = ["alpha", "beta"];
        test::check(st, "contains<const u8[:]> slice still works", strs[..].contains("beta"));
        let sub_nums: i64[2] = [20, 30];
        let sub_miss: i64[2] = [10, 30];
        test::check(st, "contains<i64> subsequence works", nums[..].contains(sub_nums[..]) && !nums[..].contains(sub_miss[..]));
    }

    // ---- T2: `split_once` widened to `const u8[:]` & `pure` ----
    {
        let k, v, ok = split_once("host=localhost", '=');
        test::check(st, "split_once byte hit", ok && k == "host" && v == "localhost");
        let k2, v2, ok2 = split_once("no_sep", '=');
        test::check(st, "split_once byte miss", !ok2 && k2 == "no_sep" && v2.len == 0);
        let a, b, ok3 = pure_split_pair("std::contains::fast");
        test::check(st, "split_once multi-byte pure hit", ok3 && a == "std" && b == "contains::fast");
        let a2, b2, ok4 = split_once("abc", "");
        test::check(st, "split_once empty sep false", !ok4 && a2 == "abc" && b2.len == 0);
        let a3, b3, ok5 = split_once("::lead", "::");
        test::check(st, "split_once leading sep", ok5 && a3.len == 0 && b3 == "lead");
        let a4, b4, ok6 = split_once("trail::", "::");
        test::check(st, "split_once trailing sep", ok6 && a4 == "trail" && b4.len == 0);
    }

    // ---- T3: `strip_utf8_bom` (fail-closed on len < 3!) ----
    {
        let empty:   const u8[:] = "";
        let b1:      u8[1]       = [0xEF];
        let b2:      u8[2]       = [0xEF, 0xBB];
        let b3_only: u8[3]       = [0xEF, 0xBB, 0xBF];
        let b3_miss: u8[4]       = [0xEF, 0xBB, 0xBE, 'x'];
        let b_txt:   u8[8]       = [0xEF, 0xBB, 0xBF, 'h', 'e', 'l', 'l', 'o'];
        let b_dbl:   u8[6]       = [0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF];
        test::check(st, "bom len=0 unchanged", strip_utf8_bom(empty).len == 0);
        test::check(st, "bom len=1 no overslice", strip_utf8_bom(b1[..]).len == 1 && strip_utf8_bom(b1[..])[0] == 0xEF);
        test::check(st, "bom len=2 no overslice", strip_utf8_bom(b2[..]).len == 2);
        test::check(st, "bom len=3 exact -> empty", strip_utf8_bom(b3_only[..]).len == 0);
        test::check(st, "bom near-miss unchanged", strip_utf8_bom(b3_miss[..]).len == 4);
        test::check(st, "bom+text stripped", strip_utf8_bom(b_txt[..]) == "hello");
        test::check(st, "plain text unchanged", strip_utf8_bom("plain") == "plain");
        test::check(st, "double bom strips exactly one", strip_utf8_bom(b_dbl[..]).len == 3);
    }

    // ---- T4: `set(dst, src)` ----
    {
        var b: u8[>..] = [];
        b.set("first_value");
        test::check(st, "set initial", b[..] == "first_value");
        b.set("short");
        test::check(st, "set shorter", b[..] == "short");
        b.set("");
        test::check(st, "set empty", b.len == 0);
    }

    // ---- T5: Zero-alloc `.lines().trim()` ----
    {
        let doc = "  alpha  \r\n\tbeta\t\n   \n gamma \r\n";
        var acc: u8[>..] = [];
        doc.lines().trim().each() { ln =>
            if acc.len > 0 { acc.push('|'); }
            acc.append(ln);
        };
        test::check(st, "lines().trim().each LF+CRLF", acc[..] == "alpha|beta||gamma");
        test::check(st, "lines().trim().next noalloc count", count_trimmed_lines_noalloc(doc) == 3);

        // Untrimmed `.lines()` preserves whitespace and handles missing final LF
        var raw_acc: u8[>..] = [];
        " a \n b ".lines().each() { ln =>
            if raw_acc.len > 0 { raw_acc.push('|'); }
            raw_acc.append(ln);
        };
        test::check(st, "untrimmed lines preserves spaces", raw_acc[..] == " a | b ");

        // Empty string yields 0 lines
        var empty_n: i64 = 0;
        "".lines().trim().each() { _ => empty_n += 1; };
        test::check(st, "empty lines yields 0", empty_n == 0);

        // Edge cases: leading CRLF/LF, lone CR, partial next() then each(), and out-of-range pos
        var crlf_it = "\r\nfoo".lines();
        let cl0, cok0 = crlf_it.next();
        let cl1, cok1 = crlf_it.next();
        let _, cok2 = crlf_it.next();
        test::check(st, "leading CRLF produces empty then foo", cok0 && cl0.len == 0 && cok1 && cl1 == "foo" && !cok2);

        var lf_it = "\n".lines();
        let ll0, lok0 = lf_it.next();
        let _, lok1 = lf_it.next();
        test::check(st, "single LF produces one empty line", lok0 && ll0.len == 0 && !lok1);

        var cr_it = "a\rb\r".lines();
        let rl0, rok0 = cr_it.next();
        let _, rok1 = cr_it.next();
        test::check(st, "lone CR preserved without split", rok0 && rl0 == "a\rb\r" && !rok1);

        var part_it = "one\n two \n three ".lines().trim();
        let p0, pok0 = part_it.next();
        var rest_acc: u8[>..] = [];
        part_it.each() { ln =>
            if rest_acc.len > 0 { rest_acc.push(','); }
            rest_acc.append(ln);
        };
        test::check(st, "partial next() then each()", pok0 && p0 == "one" && rest_acc[..] == "two,three");

        var neg_v = LinesView { src: "a\nb", pos: -1, trimmed: false };
        let _, nok = neg_v.next();
        var oob_v = LinesView { src: "a\nb", pos: 99, trimmed: false };
        let _, ook = oob_v.next();
        var oob_cnt: i64 = 0;
        neg_v.each() { _ => oob_cnt += 1; };
        oob_v.each() { _ => oob_cnt += 1; };
        test::check(st, "out-of-range LinesView pos fails closed", !nok && !ook && oob_cnt == 0);
    }

    // ---- T6: `format_table<T>` / `table<T>` ----
    {
        let rows: BenchRow[2] = [
            BenchRow { name: "gfork", ms: 4, ok: true },
            BenchRow { name: "baseline_x", ms: 120, ok: false },
        ];
        let tbl = table(rows[..]);
        let expected = "name       | ms  | ok\n-----------+-----+------\ngfork      | 4   | true\nbaseline_x | 120 | false\n";
        test::check(st, "table<BenchRow> exact alignment", tbl[..] == expected);

        let empty_rows: BenchRow[0] = [];
        let tbl_empty = table(empty_rows[..]);
        test::check(st, "table empty slice header+sep", tbl_empty[..] == "name | ms | ok\n-----+----+---\n");

        let zero_rows: EmptyRow[1] = [EmptyRow {}];
        let tbl_zero = table(zero_rows[..]);
        test::check(st, "table zero-field struct empty", tbl_zero.len == 0);

        let one_col: SingleCol[2] = [SingleCol { id: 7 }, SingleCol { id: 420 }];
        let tbl_one = table(one_col[..]);
        test::check(st, "table single-column no sep", tbl_one[..] == "id\n---\n7\n420\n");

        var r0 = BufRow { tag: [], n: 1 };
        r0.tag.append("hi");
        let b_rows: BufRow[1] = [r0];
        var fmt_out: u8[>..] = [];
        fmt_out.set("HDR\n");
        format_table(fmt_out, b_rows[..]);
        test::check(st, "format_table appends & handles u8[..16] field", fmt_out[..] == "HDR\ntag | n\n----+--\nhi  | 1\n");
    }

    // ---- T7: `fs::with_temp_dir` (normal, early return, & fail-closed prefixes) ----
    {
        var seen_dir: u8[>..] = [];
        let ok_norm = fs::with_temp_dir("gfork_54a_norm") { d =>
            seen_dir.set(d);
            assert(is_dir(d));
            let f = fs::join(d, "a.txt");
            assert(write_file(f[..], "hi"));
            assert(file_exists(f[..]));
        };
        test::check(st, "with_temp_dir normal ok & cleaned", ok_norm && seen_dir.len > 0 && !is_dir(seen_dir[..]));

        var early_dir: u8[>..] = [];
        let rv = helper_early_return_temp(early_dir);
        test::check(st, "with_temp_dir early return value=77", rv == 77);
        test::check(st, "with_temp_dir early return cleaned", early_dir.len > 0 && !is_dir(early_dir[..]));

        var bad_called = false;
        test::check(st, "with_temp_dir rejects empty prefix", !fs::with_temp_dir("") { _ => bad_called = true; });
        test::check(st, "with_temp_dir rejects dot", !fs::with_temp_dir(".") { _ => bad_called = true; });
        test::check(st, "with_temp_dir rejects dotdot", !fs::with_temp_dir("..") { _ => bad_called = true; });
        test::check(st, "with_temp_dir rejects slash", !fs::with_temp_dir("a/b") { _ => bad_called = true; });
        test::check(st, "with_temp_dir rejects backslash", !fs::with_temp_dir("a\\b") { _ => bad_called = true; });
        test::check(st, "with_temp_dir rejects colon", !fs::with_temp_dir("C:foo") { _ => bad_called = true; });
        let nul_pfx: u8[3] = ['a', 0, 'b'];
        test::check(st, "with_temp_dir rejects NUL byte", !fs::with_temp_dir(nul_pfx[..]) { _ => bad_called = true; });
        test::check(st, "with_temp_dir bad prefix never calls F", !bad_called);
    }

    // ---- T8: `.probe()` & `.tap()` dev emit + `--release` 0-byte stripping proof ----
    {
        let gbin = get_goose_bin();
        var t8_ok = false;
        let td_ok = fs::with_temp_dir("gfork_54a_probe") { d =>
            let src_p = fs::join(d, "probe_test.goose");
            let exe_p = fs::join(d, "probe_rel.exe");
            assert(write_file(src_p[..], """
import std;
fn main() {
    let n = 42.probe("UNIQUE_PROBE_SENTINEL_54A").tap() { v =>
        eprint("UNIQUE_TAP_SENTINEL_54A=", v, "\n");
    };
    let n_def = 99.probe();
    let s = "hello".probe("UNIQUE_STR_PROBE_54A").tap() { v =>
        eprint("UNIQUE_STR_TAP_SENTINEL_54A=", v, "\n");
    };
    var b: u8[>..] = [];
    b.append("bufval");
    let _ = b.probe("UNIQUE_BUF_PROBE_54A");
    // Mutable `u8[:]` round-trip MUST preserve writability through both `.probe()` and `.tap()`!
    var mut_s: u8[:] = b[..];
    var m1: u8[:] = mut_s.probe("UNIQUE_MUT_PROBE_54A");
    m1[0] = 'Z';
    var m2: u8[:] = mut_s.tap() { _ => };
    m2[1] = 'Y';
    print("OUT=", n, ":", n_def, ":", s, ":", mut_s, "\n");
}
"""));
            // 1. Dev/debug run MUST print both probe and tap sentinels to stderr and preserve values
            var av_dev: (const u8[:])[5] = [gbin[..], "run", "-O0", "--no-z3", src_p[..]];
            let r_dev = proc::run(av_dev[..]);
            let dev_ok = r_dev.code == 0
                      && r_dev.out[..].contains("OUT=42:99:hello:ZYfval")
                      && r_dev.err[..].contains("UNIQUE_PROBE_SENTINEL_54A")
                      && r_dev.err[..].contains("UNIQUE_TAP_SENTINEL_54A=42")
                      && r_dev.err[..].contains("UNIQUE_STR_PROBE_54A")
                      && r_dev.err[..].contains("UNIQUE_STR_TAP_SENTINEL_54A=hello")
                      && r_dev.err[..].contains("UNIQUE_BUF_PROBE_54A")
                      && r_dev.err[..].contains("UNIQUE_MUT_PROBE_54A")
                      && r_dev.err[..].contains("] 99");

            // 2. `--release` build MUST strip probe & tap code AND sentinel strings to 0 bytes!
            var av_bld: (const u8[:])[6] = [gbin[..], "build", "--release", src_p[..], "-o", exe_p[..]];
            let r_bld = proc::run(av_bld[..]);
            var rel_ok = false;
            if r_bld.code == 0 && file_exists(exe_p[..]) {
                var av_run: (const u8[:])[1] = [exe_p[..]];
                let r_run = proc::run(av_run[..]);
                var bin: u8[>..] = [];
                let rd_ok = read_file(exe_p[..], bin);
                rel_ok = rd_ok
                      && r_run.code == 0
                      && r_run.out[..].contains("OUT=42:99:hello:ZYfval")
                      && r_run.err.len == 0
                      && !bin[..].contains("UNIQUE_PROBE_SENTINEL_54A")
                      && !bin[..].contains("UNIQUE_TAP_SENTINEL_54A")
                      && !bin[..].contains("UNIQUE_STR_PROBE_54A")
                      && !bin[..].contains("UNIQUE_STR_TAP_SENTINEL_54A")
                      && !bin[..].contains("UNIQUE_BUF_PROBE_54A")
                      && !bin[..].contains("UNIQUE_MUT_PROBE_54A")
                      && !bin[..].contains("[probe ");
            }
            t8_ok = dev_ok && rel_ok;
            if !dev_ok { print("DEV_FAIL rc=", r_dev.code, " out=", r_dev.out[..], " err=", r_dev.err[..]); }
            if !rel_ok { print("REL_FAIL bld_rc=", r_bld.code, " err=", r_bld.err[..]); }
        };
        test::check(st, "probe/tap dev emit & --release 0B stripping", td_ok && t8_ok);
    }

    let rc = test::finish(st, "54A-SYNTAX-V2-STDLIB-ERGO");
    exit(rc);
}
