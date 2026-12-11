// Phase 18 verification & benchmark suite (Coroutine MLP, gs_lut16, Linear Ports, Eytzinger & Radix Sort):
//   1. `swar::lut16` (SSSE3 pshufb / NEON / portable parity) + `hex_encode_lut16`
//   2. Flat `coro fn` + `prefetch_read` 16-wide MLP ring benchmark over a 2M-entry DRAM-scale table
//   3. Zero-cost `linear ResponsePort`/`StreamPort` & `sealed` proof witnesses (+ 3 negative compile tests!)
//   4. Eytzinger branchless BFS search (`eytzinger_build`/`eytzinger_lower_bound`) + benchmark
//   5. 8-bit LSD Radix Sort (`radix_sort_u32`/`radix_sort_u64`) + benchmark vs comparison `sort`
import std;
import os;
import proc;
import fs;
import swar;
import crypto;
import html;
import http;
import test;

fn test_lut16(t: test::Suite&) {
    let lut = "0123456789abcdef";
    var idx: u8[32] = [0; 32];
    for i in 0..16 { idx[i] = i as! u8; }
    for i in 16..32 { idx[i] = (0x80 | (i - 16)) as! u8; } // MSB set -> must output 0!
    var out: u8[32] = [99; 32];
    swar::lut16(lut, idx[..], out[..]);
    var ok = true;
    for i in 0..16 { if out[i] != lut[i] { ok = false; } }
    for i in 16..32 { if out[i] != 0 { ok = false; } }
    test::check(t, "lut16_pshufb_semantics_and_msb_zero", ok);

    var hex: u8[>..] = [];
    let raw: u8[4] = [0xDE, 0xAD, 0xBE, 0xEF];
    crypto::to_hex(raw[..], hex);
    test::eq_str(t, "hex_encode_lut16_exact", hex, "deadbeef");
}

// Flat value-frame coroutine for VLDB-2018 Memory-Level Parallelism (MLP) over a large hash table.
coro fn probe_coro(tab: const u64[:], key: u64) -> u64 {
    let mask = (tab.len - 1) as! u64;
    let slot = (key & mask) as! i64;
    prefetch_read(tab[slot]);
    yield (0 as u64);
    let v = tab[slot];
    let slot2 = ((v ^ (key >> 17)) & mask) as! i64;
    prefetch_read(tab[slot2]);
    yield 0;
    return tab[slot2];
}

fn test_coro_mlp(t: test::Suite&) {
    let n: i64 = 1 << 22; // 4M entries = 32 MB (> L3 cache!)
    var tab: u64[>..] = [];
    tab.resize(n, 0);
    var s: u64 = 0x9E3779B97F4A7C15;
    for i in 0..n {
        s = (s ^ (s >> 30)) * 0xBF58476D1CE4E5B9;
        tab[i] = s;
    }

    let queries: i64 = 262144;
    var keys: u64[>..] = [];
    for i in 0..queries {
        s = (s ^ (s >> 27)) * 0x94D049BB133111EB;
        keys.push(s);
    }

    // 1. Serial baseline (2 dependent cache misses per query)
    let mask = (n - 1) as! u64;
    let t0 = clock();
    var sum_seq: u64 = 0;
    for q in keys {
        let v1 = tab[(q & mask) as! i64];
        sum_seq += tab[((v1 ^ (q >> 17)) & mask) as! i64];
    }
    let dt_seq = clock() - t0;

    // 2. 16-wide flat `coro fn` + `prefetch_read` MLP ring (zero heap alloc!)
    let t1 = clock();
    var sum_mlp: u64 = 0;
    var ring: probe_coro[>..] = [];
    var i: i64 = 0;
    while i + 16 <= queries {
        ring.clear();
        for k in 0..16 { ring.push(probe_coro { tab: tab[..], key: keys[i + k] }); }
        for k in 0..16 { let _, _ = resume(ring[k]); }
        for k in 0..16 { let _, _ = resume(ring[k]); }
        for k in 0..16 {
            let _, _ = resume(ring[k]);
            sum_mlp += result(ring[k]);
        }
        i += 16;
    }
    let dt_mlp = clock() - t1;
    test::check(t, "coro_mlp_exact_result", sum_mlp == sum_seq);
    print("  [bench] 2-hop 32MB probe (262K queries): seq=", (dt_seq * 1000.0) as! i64,
          " ms, coro_mlp_16=", (dt_mlp * 1000.0) as! i64, " ms");
}

fn handle_linear_ok(port: linear http::ResponsePort, out: u8[>..]&, want_sse: bool) {
    if want_sse {
        let sp = http::start_sse_response(port, out);
        http::write_chunk(out, "data: ok\n\n");
        http::finish_stream(sp, out);
    } else {
        http::send_response(port, out, 200, "text/plain", "ok");
    }
}

fn test_linear_ports_and_witnesses(t: test::Suite&, goose: const u8[:]) {
    var out: u8[>..] = [];
    handle_linear_ok(http::open_response(1), out, false);
    test::check(t, "linear_response_port_ok", test::contains(out, "200 OK"));
    out.clear();
    handle_linear_ok(http::open_response(2), out, true);
    test::check(t, "linear_stream_port_ok", test::contains(out, "text/event-stream") && test::contains(out, "0\r\n\r\n"));

    let _, u_ok = http::prove_utf8("hello goose");
    let _, h_ok = html::prove_safe_html("hello goose");
    let _, h_bad = html::prove_safe_html("<script>");
    test::check(t, "sealed_witnesses_validate", u_ok && h_ok && !h_bad);

    var td: u8[>..] = []; let _ = temp_dir(td);
    var pout: u8[>..] = []; var perr: u8[>..] = [];

    // Negative 1: forgetting to reply on early return is a compile error!
    var f1: u8[>..] = []; fs::join(f1, td, "phase18_drop_port.goose");
    let _ = write_file(f1,
        "import http;\nfn bad(p: linear http::ResponsePort, err: bool, out: u8[>..]&) {\n    if err { return; }\n    http::send_response(p, out, 200, \"text/plain\", \"hi\");\n}\nfn main() { var o: u8[>..] = []; bad(http::open_response(1), true, o); }\n");
    let f1s: const u8[:] = f1;
    let rc1 = proc::run_args([goose, "check", f1s], pout, perr);
    test::check(t, "linear_port_rejects_forgotten_reply", rc1 != 0, str("rc=", rc1, " err=", perr));
    let _ = delete_file(f1);

    // Negative 2: double-reply is a compile error!
    var f2: u8[>..] = []; fs::join(f2, td, "phase18_double_reply.goose");
    let _ = write_file(f2,
        "import http;\nfn main() {\n    var o: u8[>..] = [];\n    let p = http::open_response(1);\n    http::send_response(p, o, 200, \"text/plain\", \"a\");\n    http::send_response(p, o, 200, \"text/plain\", \"b\");\n}\n");
    pout.clear(); perr.clear();
    let f2s: const u8[:] = f2;
    let rc2 = proc::run_args([goose, "check", f2s], pout, perr);
    test::check(t, "linear_port_rejects_double_reply", rc2 != 0, str("rc=", rc2, " err=", perr));
    let _ = delete_file(f2);

    // Negative 3: forging sealed SafeHtmlWitness outside html is a compile error!
    var f3: u8[>..] = []; fs::join(f3, td, "phase18_forge_witness.goose");
    let _ = write_file(f3,
        "import html;\nfn main() { let w = html::SafeHtmlWitness { ok: 1 }; print(w.ok); }\n");
    pout.clear(); perr.clear();
    let f3s: const u8[:] = f3;
    let rc3 = proc::run_args([goose, "check", f3s], pout, perr);
    test::check(t, "sealed_witness_rejects_forgery", rc3 != 0, str("rc=", rc3, " err=", perr));
    let _ = delete_file(f3);
}

fn test_eytzinger_and_radix_sort(t: test::Suite&) {
    // 1. Eytzinger lower_bound exactness across 5000 sorted keys
    var sorted: i64[>..] = [];
    for i in 0..5000 { sorted.push(i * 3 + 10); }
    var eyt: i64[>..] = [];
    eytzinger_build(sorted[..], eyt);

    var eyt_ok = true;
    // Below min -> 10
    let k_lo = eytzinger_lower_bound(eyt[..], 0);
    if k_lo == 0 || eyt[k_lo] != 10 { eyt_ok = false; }
    // Above max -> 0 (not found)
    if eytzinger_lower_bound(eyt[..], 999999) != 0 { eyt_ok = false; }
    // Exact & between hits
    for i in 0..5000 {
        let target = i * 3 + 10;
        let k1 = eytzinger_lower_bound(eyt[..], target);
        if k1 == 0 || eyt[k1] != target { eyt_ok = false; break; }
        let k2 = eytzinger_lower_bound(eyt[..], target - 1);
        if k2 == 0 || eyt[k2] != target { eyt_ok = false; break; }
    }
    test::check(t, "eytzinger_lower_bound_exact_10002_queries", eyt_ok);

    // 2. LSD Radix Sort u32 & u64 exactness + benchmark vs `sort`
    let n: i64 = 200000;
    var a1: u32[>..] = [];
    var a2: u32[>..] = [];
    var st: u64 = 123456789;
    for i in 0..n {
        st = (st ^ (st >> 12)) * 0x2545F4914F6CDD1D;
        let v = (st >> 32) as! u32;
        a1.push(v);
        a2.push(v);
    }
    let t0 = clock();
    radix_sort_u32(a1[..]);
    let dt_rad = clock() - t0;

    let t1 = clock();
    sort(a2[..]);
    let dt_cmp = clock() - t1;

    var eq_u32 = true;
    for i in 0..n { if a1[i] != a2[i] { eq_u32 = false; break; } }
    test::check(t, "radix_sort_u32_matches_sort_200k", eq_u32);
    print("  [bench] sort 200K u32: radix_sort_u32=", (dt_rad * 1000.0) as! i64,
          " ms vs std::sort=", (dt_cmp * 1000.0) as! i64, " ms");

    // u64 radix sort with constant high bytes (exercises pass-skipping!)
    var b1: u64[>..] = [];
    var b2: u64[>..] = [];
    for i in 0..10000 {
        st = (st ^ (st >> 12)) * 0x2545F4914F6CDD1D;
        let v: u64 = 0xCAFE000000000000 | (st & 0xFFFF);
        b1.push(v); b2.push(v);
    }
    radix_sort_u64(b1[..]);
    sort(b2[..]);
    var eq_u64 = true;
    for i in 0..b1.len { if b1[i] != b2[i] { eq_u64 = false; break; } }
    test::check(t, "radix_sort_u64_pass_skip_exact", eq_u64);
}

fn main() {
    let av = args();
    var goose: u8[>..] = [];
    if av.len > 1 { goose.append(av[1]); } else { goose.append("build_win/goose.exe"); }

    var t = test::begin();
    test_lut16(t);
    test_coro_mlp(t);
    test_linear_ports_and_witnesses(t, goose);
    test_eytzinger_and_radix_sort(t);
    let rc = test::finish(t, "phase18");
    if rc != 0 { exit(rc); }
}
