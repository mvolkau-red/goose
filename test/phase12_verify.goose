// Phase 12 verification & microbenchmark suite:
//   1. Spin-then-futex par for pool (correctness, reduce, nested par for, latency)
//   2. Read-only scalar `let` capture by value (nested fn + par for) vs `var` capture
//   3. SWAR SSE2 GS_API kernels (html_escape_scan, http_find_crlf) & html::escape / append_hole
//   4. Dictionary SwissTable match_byte16 / match_high_bit16 (JIT + AOT)
import std;
import os;
import swar;
import html;
import dictionary;
import test;

thread_fn par_abort_worker(bad: i64) {
    var arr: i64[>..] = [];
    arr.resize(2048, 0);
    par for i in 0..arr.len {
        if i == bad { abort("par_abort_ok"); }
        arr[i] = i;
    }
}

fn test_par_pool(t: test::Suite&) {
    // 1. Disjoint writes + FvByValue captures (let scale, let bias, let flag)
    let n: i64 = 4096;
    var out: i64[>..] = [];
    out.resize(n, 0);
    let scale: i64 = 3;
    let bias: i64 = 7;
    let invert = false;
    par for i in 0..n {
        let v = i * scale + bias;
        out[i] = if invert { -v } else { v };
    }
    var ok = true;
    for i in 0..n {
        if out[i] != i * 3 + 7 { ok = false; break; }
    }
    test::check(t, "par_for_disjoint_and_fv_by_val", ok);

    // 2. par for reduce(+)
    let total = par for i in 0..n reduce(+) {
        i * scale + bias
    };
    let expected = (n * (n - 1) / 2) * 3 + n * 7;
    test::eq_i64(t, "par_for_reduce_sum", total, expected);

    // 3. Contained worker abort inside par for (FirstAbortWins) + clean completion after abort
    var msg_bad: u8[>..] = [];
    let ok_bad = thread_wait(thread_spawn_contained(par_abort_worker, 777), msg_bad);
    test::check(t, "par_for_contained_abort", !ok_bad && test::contains(msg_bad, "par_abort_ok"));
    var msg_good: u8[>..] = [];
    let ok_good = thread_wait(thread_spawn_contained(par_abort_worker, -1), msg_good);
    test::check(t, "par_for_clean_after_abort", ok_good);

    // 4. Nested local fn capturing mix of `let` scalars (by value) and `var` (by ptr)
    let mul: i64 = 5;
    let add_f: f64 = 0.5;
    let flag = true;
    var acc: i64 = 0;
    fn step(x: i64) -> i64 {
        if flag {
            acc += x * mul;
            return acc + (add_f as! i64);
        }
        return 0;
    }
    let r1 = step(4);
    let r2 = step(6);
    test::eq_i64(t, "nested_fn_mixed_let_var_capture", r1 + r2, 20 + 50);
    test::eq_i64(t, "nested_fn_var_mutated", acc, 50);

    // 5. Small-loop par for wakeup benchmark (200 waves x 2048 elems)
    let t0 = clock();
    var sink: i64 = 0;
    for w in 0..200 {
        let s = par for i in 0..2048 reduce(+) { i + w };
        sink += s;
    }
    let dt_ms = (clock() - t0) * 1000.0;
    test::check(t, "par_for_200_small_waves_ok", sink > 0);
    print("  [bench] par_for 200x2048 reduce: ", dt_ms, " ms (", dt_ms * 5.0, " us/wave)");
}

fn test_swar_and_html(t: test::Suite&) {
    // Boundary tests for swar::html_escape_scan
    test::eq_i64(t, "html_scan_empty", swar::html_escape_scan(""), 0);
    test::eq_i64(t, "html_scan_clean_short", swar::html_escape_scan("hello world"), 11);
    test::eq_i64(t, "html_scan_clean_35", swar::html_escape_scan("0123456789abcdef0123456789abcdefXYZ"), 35);
    test::eq_i64(t, "html_scan_at_0", swar::html_escape_scan("<script>"), 0);
    test::eq_i64(t, "html_scan_at_15", swar::html_escape_scan("0123456789abcde&tail"), 15);
    test::eq_i64(t, "html_scan_at_16", swar::html_escape_scan("0123456789abcdef\"tail"), 16);
    let s17 = "<123456789abcdef'tail";
    test::eq_i64(t, "html_scan_at_17_from_1", swar::html_escape_scan(s17[1..]), 15);
    test::eq_i64(t, "html_scan_at_32", swar::html_escape_scan("0123456789abcdef0123456789abcdef>"), 32);

    // Boundary tests for swar::http_find_crlf
    test::eq_i64(t, "crlf_empty", swar::http_find_crlf(""), -1);
    test::eq_i64(t, "crlf_lone_cr", swar::http_find_crlf("abc\r"), -1);
    test::eq_i64(t, "crlf_at_0", swar::http_find_crlf("\r\nHost: x\r\n"), 0);
    test::eq_i64(t, "crlf_cr_cr_lf", swar::http_find_crlf("abc\r\r\ndef"), 4);
    let req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    test::eq_i64(t, "crlf_second_header", swar::http_find_crlf(req[16..]), 17);
    test::eq_i64(t, "crlf_none", swar::http_find_crlf("no line endings here\nonly lf"), -1);

    // html::escape & direct append_hole overloads
    var buf: u8[>..] = [];
    html::escape(buf, "hello <a href=\"x\">Tom & 'Jerry'</a>!");
    test::eq_str(t, "html_escape_exact", buf, "hello &lt;a href=&quot;x&quot;&gt;Tom &amp; &#39;Jerry&#39;&lt;/a&gt;!");

    var hbuf: u8[>..] = [];
    html::append_hole(hbuf, 42);
    hbuf.push(',');
    html::append_hole(hbuf, -7 as i32);
    hbuf.push(',');
    html::append_hole(hbuf, true);
    hbuf.push(',');
    html::append_hole(hbuf, "<ok>");
    test::eq_str(t, "html_append_hole_overloads", hbuf, "42,-7,true,&lt;ok&gt;");

    // Throughput benchmark for html::escape on realistic 8 KB template text
    var doc: u8[>..] = [];
    for i in 0..100 {
        doc.append("<tr><td>Product Name #12345</td><td>Clean description with no specials mostly</td><td>A & B < C</td></tr>\n");
    }
    var out: u8[>..] = [];
    let t0 = clock();
    var total_bytes: i64 = 0;
    for r in 0..400 {
        out.clear();
        html::escape(out, doc);
        total_bytes += doc.len;
    }
    let dt = clock() - t0;
    let mb_s = if dt > 0.0 { total_bytes / (1048576.0 * dt) } else { 0.0 };
    test::check(t, "html_escape_bench_nonempty", out.len > doc.len);
    print("  [bench] html::escape: ", mb_s as! i64, " MB/s (", (dt * 1000.0) as! i64, " ms for ", total_bytes / 1048576, " MB)");
}

fn test_dictionary_simd(t: test::Suite&) {
    var d = dictionary<i64, i64> {};
    for i in 0..2000 { d.insert(i * 17, i * 31 + 1); }
    var sum: i64 = 0;
    for i in 0..2000 {
        let v = d.get(i * 17);
        if v { sum += v; }
    }
    test::eq_i64(t, "dict_2000_hits", sum, (2000 * 1999 / 2) * 31 + 2000);
    test::check(t, "dict_miss", !d.get(9999999));
}

fn main() {
    var t = test::begin();
    test_par_pool(t);
    test_swar_and_html(t);
    test_dictionary_simd(t);
    let rc = test::finish(t, "phase12");
    if rc != 0 { exit(rc); }
}
