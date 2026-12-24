// Phase 37 / Stage 37C — Track 37C-Perf Verification Suite (Buckets A, B, C, D):
//   [1] Bucket A: Reusable `PmuGroup`, `prof::black_box<T>`, O(1) blittable `from_bytes` (`VerifyFn`),
//       fixed `json::skip_unchecked` (`depth > 64` + out-of-string `\` + strict `json::skip` preserved).
//   [2] Bucket B (SIMD & Sort): `ws::mask_payload` AVX2/SWAR boundary parity (0..131 B),
//       `gfork_records::adt_count_tag` AVX2 `vsimd::count_byte` parity, `sort_simd::sort_f64` small-N & NaN parity.
//   [3] Bucket B (Algorithmic): `learner` single-pass CRC32C + O(N+M) resync, `gfork_stream` O(1) `prod_tab` +
//       `first_active` cursor, `gfork_ckpt` batched WAL chunks.
//   [4] Bucket B (Observability): `log::debug_fmt` / `info_fmt` lazy 0-eval proof + `trace_ir::emit_chrome_trace`
//       Perfetto JSON validity.
//   [5] Bucket C: Live `goose bench --alloc --deterministic` execution on `#platform bench;` + `@bench_zero_alloc`
//       compile-fail (`EF_ALLOC`) + `goose asm --ct=strict` on `select()` (`cmov` on GCC & Clang!).
//   [6] Bucket D: `ilp::interleave_coros` 4-hop AMAC pointer-chasing parity + `checks::no_false_sharing()` &
//       `checks::secret_zero_check()` compile-pass/fail barriers.
import std, os, sim, time, json, prof, ws, ilp, log, trace_ir, sort_simd, gfork_core, gfork_kv, gfork_records, gfork_ckpt, storage_sim, learner, gfork_stream, test;

struct BlitRow {
    a: u64 = 0,
    b: i64 = 0,
}

struct BoolRow {
    flag: bool = false,
    x:    u64  = 0,
}

struct LogMeta {
    req_id: i64 = 0,
}

struct HopFrame {
    item_idx: i64 = 0,
    node:     i64 = 0,
    hops_rem: i64 = 0,
    acc:      u64 = 0,
}

fn run_cmd_capture(argv: const u8[:], out_all: u8[>..]&) -> i64 {
    out_all.clear();
    var out_s: u8[>..] = [];
    var err_s: u8[>..] = [];
    let rc = exec_raw(argv, "", "", 60000, out_s, err_s);
    out_all.append(out_s[..]);
    if err_s.len > 0 {
        if out_all.len > 0 { out_all.push('\n'); }
        out_all.append(err_s[..]);
    }
    return rc;
}

fn resolve_goose_bin() -> u8[>..] {
    var p: u8[>..] = [];
    if env("GOOSE_BIN", p) && p.len > 0 { return p; }
    if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { p.append("build_win/goose.exe"); return p; }
        p.append("build/goose.exe");
    } else {
        if file_exists("build/goose") { p.append("build/goose"); return p; }
        if file_exists("/home/dadhi/goose_wsl_unity/goose") { p.append("/home/dadhi/goose_wsl_unity/goose"); return p; }
        p.append("goose");
    }
    return p;
}

fn run_goose_check(goose_bin: const u8[:], tmp_dir: const u8[:], name: const u8[:],
                   src: const u8[:], out_err: u8[>..]&) -> i64 {
    let p = str(tmp_dir, "/", name, ".goose");
    assert(write_file(p[..], src));
    defer { let _ = delete_file(p[..]); }
    var argv: u8[>..] = [];
    argv.append(goose_bin); argv.push(0);
    argv.append("check"); argv.push(0);
    argv.append(p[..]); argv.push(0);
    return run_cmd_capture(argv[..], out_err);
}

fn main() {
    var t = test::begin(20261216);

    // -------------------------------------------------------------------------
    // Test 1: Bucket A — PmuGroup + black_box + O(1) VerifyFn + json::skip_unchecked
    // -------------------------------------------------------------------------
    {
        let grp = prof::pmu_group_open();
        var acc: u64 = 0;
        var any_cyc = false;
        for iter in 0..32 {
            prof::pmu_group_begin(grp);
            var x: u64 = (iter as! u64) + 1;
            for k in 0..64 { x = x * 6364136223846793005 + (k as! u64); }
            acc ^= prof::black_box(x);
            let s = prof::pmu_group_end(grp);
            if s.cycles > 0 || s.elapsed_ns > 0 { any_cyc = true; }
        }
        prof::pmu_group_close(grp);
        let bb_ok = prof::black_box(42) == 42 && prof::black_box(true) &&
                    prof::black_box(3.5) == 3.5 && prof::black_box(1.25 as f32) == 1.25 &&
                    acc != 0 && any_cyc;

        // O(1) blittable `from_bytes` (`VerifyFn`) + strict `bool` validation preserved!
        var rows: BlitRow[>..] = [];
        for i in 0..256 { rows.push(BlitRow { a: (i as! u64) * 3, b: i - 10 }); }
        let raw_b = to_bytes(rows[..]);
        let dec_b, ok_b = from_bytes<BlitRow[]>(raw_b);
        let _, bad_len = from_bytes<BlitRow[]>(raw_b[..raw_b.len - 1]);
        let blit_ok = ok_b && dec_b.len == 256 && dec_b[255].a == 765 && dec_b[255].b == 245 && !bad_len;

        var brows: BoolRow[>..] = [BoolRow { flag: true, x: 7 }];
        var raw_bool: u8[>..] = [];
        raw_bool.append(to_bytes(brows[..]));
        raw_bool[0] = 2; // invalid bool value (must still be rejected by VerifyFn!)
        let _, bad_bool = from_bytes<BoolRow[]>(raw_bool[..]);

        // `json::skip_unchecked` parity: depth 80 (> 64 spill!), escaped quotes across 64B blocks,
        // and out-of-string stray `\` safety, while `json::skip` stays RFC 8259 strict!
        var deep: u8[>..] = [];
        for _ in 0..80 { deep.append("{\"a\":"); }
        deep.append("\"hello \\\"world\\\" \\\\ tail 0123456789012345678901234567890123456789\"");
        for _ in 0..80 { deep.push('}'); }
        var r1 = json::reader(deep[..]);
        var r2 = json::reader(deep[..]);
        json::skip(r1);
        json::skip_unchecked(r2);
        let deep_ok = json::finish(r1) && json::finish(r2) && r1.pos == r2.pos;

        // Out-of-string `\` before `"`: must NOT desync `in_str` and skip past closing `}`!
        let stray_bs = "{\\\"a\":\"012345678901234567890123456789012345678901234567890123456789\"}tail";
        let end_bs = json::skip_container_simd(stray_bs, 0);
        let bs_ok = end_bs == stray_bs.len - 4 && stray_bs[end_bs..] == "tail";

        // Strict `json::skip` MUST still reject missing colon!
        var r_bad = json::reader("{\"a\" 1}");
        json::skip(r_bad);
        let strict_ok = !json::finish(r_bad);

        test::check(t, "bucket_a_pmu_group_black_box_verifyfn_and_skip_unchecked",
                    bb_ok && blit_ok && !bad_bool && deep_ok && bs_ok && strict_ok,
                    str("bb=", bb_ok, " blit=", blit_ok, "/", !bad_bool, " deep=", deep_ok, " bs=", bs_ok, " strict=", strict_ok));
    }

    // -------------------------------------------------------------------------
    // Test 2: Bucket B (SIMD & Sort) — ws::mask_payload, adt_count_tag, sort_f64
    // -------------------------------------------------------------------------
    {
        let lens: i64[15] = [0, 1, 7, 8, 15, 16, 31, 32, 33, 63, 64, 65, 127, 128, 131];
        let mask: u8[4] = [0xDE, 0xAD, 0xBE, 0xEF];
        var ws_ok = true;
        var adt_ok = true;
        for n in lens {
            var buf: u8[>..] = [];
            var ref_b: u8[>..] = [];
            var col = gfork_records::AdtCol {};
            var expected_cnt: i64 = 0;
            for i in 0..n {
                let b = ((i * 37 + 11) & 255) as! u8;
                buf.push(b);
                ref_b.push(b ^ mask[i & 3]);
                let tag = ((i * 7) & 3) as! u8;
                let _ = gfork_records::adt_push_unit(col, tag);
                if tag == 2 { expected_cnt += 1; }
            }
            ws::mask_payload(buf[..], mask);
            if buf[..] != ref_b[..] { ws_ok = false; break; }
            // Self-inverse property!
            ws::mask_payload(buf[..], mask);
            for i in 0..n {
                if buf[i] != (((i * 37 + 11) & 255) as! u8) { ws_ok = false; break; }
            }
            if gfork_records::adt_count_tag(col, 2) != expected_cnt { adt_ok = false; break; }
        }

        // `sort_simd::sort_f64`: small-N clean + small-N with NaN + large-N!
        var sf: f64[>..] = [];
        for i in 0..37 { sf.push((37 - i) * 0.5 - 10.0); }
        sort_simd::sort_f64(sf[..]);
        var sort_ok = true;
        for i in 1..sf.len { if sf[i] < sf[i - 1] { sort_ok = false; break; } }

        let nan_v: f64 = 0.0 / 0.0;
        var nf: f64[5] = [3.0, nan_v, -1.0, 2.0, 0.0];
        sort_simd::sort_f64(nf[..]);
        // IEEE-754 totalOrder: sortable u64 keys must be strictly non-decreasing (NaNs never corrupt finite order!)
        for i in 1..nf.len {
            if f64_to_sortable_u64(nf[i]) < f64_to_sortable_u64(nf[i - 1]) { sort_ok = false; break; }
        }
        // Check all 4 finite elements are in sorted contiguous order (whether NaN is at index 0 or 4).
        let foff: i64 = if nf[0] != nf[0] { 1 } else { 0 };
        if !(nf[foff] == -1.0 && nf[foff + 1] == 0.0 && nf[foff + 2] == 2.0 && nf[foff + 3] == 3.0) {
            sort_ok = false;
        }
        // Verify IEEE-754 totalOrder on -0.0 vs +0.0 at small-N (N <= 64) matches radix_sort_f64!
        var zf: f64[4] = [0.0, -0.0, 0.0, -0.0];
        sort_simd::sort_f64(zf[..]);
        if !(f64_to_sortable_u64(zf[0]) < f64_to_sortable_u64(zf[2]) &&
             f64_to_sortable_u64(zf[1]) < f64_to_sortable_u64(zf[2]) &&
             f64_to_sortable_u64(zf[2]) == f64_to_sortable_u64(zf[3])) {
            sort_ok = false;
        }
        // Also test N > 64 radix path (N = 200)
        var lf: f64[>..] = [];
        for i in 0..200 { lf.push((100 - i) * 0.25); }
        sort_simd::sort_f64(lf[..]);
        for i in 1..lf.len { if f64_to_sortable_u64(lf[i]) < f64_to_sortable_u64(lf[i - 1]) { sort_ok = false; break; } }

        test::check(t, "bucket_b_simd_ws_mask_adt_count_tag_and_sort_f64",
                    ws_ok && adt_ok && sort_ok,
                    str("ws=", ws_ok, " adt=", adt_ok, " sort=", sort_ok));
    }

    // -------------------------------------------------------------------------
    // Test 3: Bucket B (Algorithmic) — Learner Resync, Stream O(1) Dedup/Cursor, Ckpt Batching
    // -------------------------------------------------------------------------
    {
        var s = sim::Sim {};
        sim::init_seed(s, 37303, 1000000);
        var p_kv = gfork_kv::GforkKV {}; var p_core = gfork_core::GforkCore {}; var p_dev = storage_sim::SimBlockDev {};
        var l_kv = gfork_kv::GforkKV {}; var l_core = gfork_core::GforkCore {}; var l_dev = storage_sim::SimBlockDev {};
        assert(gfork_kv::kv_open_sim(p_kv, p_core, p_dev, s, gfork_kv::KvConfig { .. }));
        assert(gfork_kv::kv_open_sim(l_kv, l_core, l_dev, s, gfork_kv::KvConfig { .. }));

        for i in 0..16 {
            let k = str("k:", i);
            let v = str("v:", i);
            let _, _ = gfork_kv::kv_put(p_kv, p_core, p_dev, s, k[..], v[..]);
        }
        var lr = learner::WalLearner {};
        let st1, n1 = learner::learner_pull_sim(lr, l_kv, l_core, l_dev, s, p_core);
        // Write 24 more keys (crossing WAL checkpoint), delete first 20 keys, and test O(N+M) `learner_resync_from_core`!
        for i in 16..40 {
            let k = str("k:", i);
            let v = str("v:", i);
            let _, _ = gfork_kv::kv_put(p_kv, p_core, p_dev, s, k[..], v[..]);
        }
        for i in 0..20 {
            let k = str("k:", i);
            let _, _ = gfork_kv::kv_del(p_kv, p_core, p_dev, s, k[..]);
        }
        let resync_ok = learner::learner_resync_from_core(lr, l_kv, l_core, l_dev, s, p_core, p_dev);
        var val_out: u8[>..] = [];
        let f_del, _ = gfork_kv::kv_get(l_kv, l_core, l_dev, s, "k:5", val_out);
        let f_live, _ = gfork_kv::kv_get(l_kv, l_core, l_dev, s, "k:25", val_out);
        let lr_ok = st1 == learner::LearnerPullStatus.Ok && n1 == 16 && resync_ok && !f_del && f_live && val_out[..] == "v:25";

        // `gfork_stream`: O(1) `prod_tab` across 64 producers + `first_active` cursor!
        var sp = gfork_stream::StreamPartition {};
        assert(gfork_stream::partition_init(sp, "perf_q", 2));
        var strm_ok = true;
        for pid_i in 1..65 {
            let _, app1, dup1 = gfork_stream::produce(sp, pid_i as! u64, 1, "msg1");
            let _, app2, dup2 = gfork_stream::produce(sp, pid_i as! u64, 1, "msg1"); // dup!
            let _, app3, dup3 = gfork_stream::produce(sp, pid_i as! u64, 2, "msg2");
            if !app1 || dup1 || app2 || !dup2 || !app3 || dup3 { strm_ok = false; break; }
        }
        let t0 = time::mono_from_ns(1000000);
        var cm = gfork_stream::ClaimedMsg {};
        for _ in 0..64 {
            if !gfork_stream::claim(sp, t0, 0, 5000, cm) { strm_ok = false; break; }
            if !gfork_stream::ack(sp, cm.offset, cm.fence_token, t0) { strm_ok = false; break; }
        }
        // Claiming #65 triggers `advance_first_active` skipping all 64 acked prefix entries!
        if !gfork_stream::claim(sp, t0, 0, 5000, cm) || sp.first_active < 64 { strm_ok = false; }
        // Exercise nack -> redelivery -> DLQ -> seal_cold_segment resetting `first_active`!
        let _ = gfork_stream::nack(sp, cm.offset, cm.fence_token, t0, 0);
        if !gfork_stream::claim(sp, t0, 0, 5000, cm) { strm_ok = false; }
        let _ = gfork_stream::nack(sp, cm.offset, cm.fence_token, t0, 0); // 2nd delivery -> DLQ (max_deliveries=2)
        var cold_obj = gfork_core::ContentStore {};
        if !gfork_stream::seal_cold_segment(sp, cold_obj, cm.offset) || sp.first_active != 0 { strm_ok = false; }

        // `gfork_ckpt` batched multi-chunk roundtrip (12 KiB -> shrinking 4 KiB -> inline overwrite!)
        var tmp_dir: u8[>..] = [];
        assert(temp_dir(tmp_dir));
        let ck_dir = str(tmp_dir[..], "/gfork_37c_ckpt_", pid());
        defer {
            let _ = delete_file(str(ck_dir[..], "/batch_test.gforkkv")[..]);
            let _ = delete_dir(ck_dir[..]);
        }
        var big_val: u8[>..] = [];
        for i in 0..12000 { big_val.push(((i * 13 + 7) & 255) as! u8); }
        let ck_put = gfork_ckpt::ckpt_put_at(ck_dir[..], "batch_test", "blob1", big_val[..]);
        var ck_got: u8[>..] = [];
        let ck_found, ck_ok = gfork_ckpt::ckpt_get_at(ck_dir[..], "batch_test", "blob1", ck_got);
        let ck_put2 = gfork_ckpt::ckpt_put_at(ck_dir[..], "batch_test", "blob1", big_val[..4000]);
        var ck_got2: u8[>..] = [];
        let ck_f2, ck_ok2 = gfork_ckpt::ckpt_get_at(ck_dir[..], "batch_test", "blob1", ck_got2);
        let ck_put3 = gfork_ckpt::ckpt_put_at(ck_dir[..], "batch_test", "blob1", "tiny_inline");
        var ck_got3: u8[>..] = [];
        let ck_f3, ck_ok3 = gfork_ckpt::ckpt_get_at(ck_dir[..], "batch_test", "blob1", ck_got3);
        let ck_match = ck_put && ck_ok && ck_found && ck_got[..] == big_val[..] &&
                       ck_put2 && ck_ok2 && ck_f2 && ck_got2[..] == big_val[..4000] &&
                       ck_put3 && ck_ok3 && ck_f3 && ck_got3[..] == "tiny_inline";

        test::check(t, "bucket_b_learner_stream_and_batched_ckpt",
                    lr_ok && strm_ok && ck_match,
                    str("lr=", lr_ok, "(n1=", n1, ",rs=", resync_ok, ",fdel=", f_del, ",flive=", f_live, ") strm=", strm_ok, " ckpt=", ck_match));
    }

    // -------------------------------------------------------------------------
    // Test 4: Bucket B (Observability) — Lazy `log::debug_fmt` & Perfetto `emit_chrome_trace`
    // -------------------------------------------------------------------------
    {
        var out_log: u8[>..] = [];
        let lg_info = log::Logger { min_level: log::Level.Info, .. };
        let lg_dbg  = log::Logger { min_level: log::Level.Debug, .. };
        let now_w = time::wall_from_sec(1700000000);
        var eval_cnt: i64 = 0;
        let m1 = LogMeta { req_id: 1 };
        let m2 = LogMeta { req_id: 2 };
        log::debug_fmt(out_log, lg_info, now_w, m1) { mb =>
            eval_cnt += 1;
            format(mb, "should_not_run");
        };
        let lazy_skipped = eval_cnt == 0 && out_log.len == 0;
        log::debug_fmt(out_log, lg_dbg, now_w, m2) { mb =>
            eval_cnt += 1;
            format(mb, "ran_once_", 2);
        };
        let lazy_ran = eval_cnt == 1 && find(out_log[..], "ran_once_2") >= 0;
        let lg_warn = log::Logger { min_level: log::Level.Warn, .. };
        log::info_fmt(out_log, lg_warn, now_w, m1) { mb =>
            eval_cnt += 1;
            format(mb, "skip_info");
        };
        log::info_fmt(out_log, lg_info, now_w, m2) { mb =>
            eval_cnt += 1;
            format(mb, "info_ok");
        };
        let info_ok = eval_cnt == 2 && find(out_log[..], "info_ok") >= 0;

        var tl = trace_ir::TraceLog {};
        trace_ir::record(tl, 1000000, 1, 10, 1, trace_ir::EventKind.Commit, "pri\"mary", "w\\al", "batch\n\"1\"", 0, 1);
        trace_ir::record(tl, 2500000, 2, 10, 2, trace_ir::EventKind.Call, "web", "client", "GET /items", 1, 1);
        var jl: u8[>..] = [];
        trace_ir::emit_jsonl(tl, jl);
        var ct: u8[>..] = [];
        trace_ir::emit_chrome_trace(tl, ct, "GPU\"0\"");
        var rct = json::reader(ct[..]);
        json::skip(rct);
        let perf_ok = json::finish(rct) &&
                      find(ct[..], "\"traceEvents\":[") >= 0 &&
                      find(ct[..], "\"pid\":\"GPU\\\"0\\\"\"") >= 0 &&
                      find(jl[..], "\"cause_lsn\":1") >= 0;

        test::check(t, "bucket_b_lazy_log_fmt_and_perfetto_chrome_trace",
                    lazy_skipped && lazy_ran && info_ok && perf_ok,
                    str("skip=", lazy_skipped, " ran=", lazy_ran, " info=", info_ok, " perfetto=", perf_ok));
    }

    // -------------------------------------------------------------------------
    // Test 5: Bucket C — Live `goose bench --alloc --deterministic` + Zero-Alloc Compile-Fail + `cmov` Audit
    // -------------------------------------------------------------------------
    {
        let goose_bin = resolve_goose_bin();
        var tmp_dir: u8[>..] = [];
        assert(temp_dir(tmp_dir));
        let sub = str(tmp_dir[..], "/gfork_37c_bench_", pid());
        assert(make_dir(sub[..]));
        defer { let _ = delete_dir(sub[..]); }

        // 5a. Live `goose bench --alloc --deterministic --save-baseline` + `--baseline` roundtrip
        //     with BOTH `#bench(zero_alloc = true)` and `#bench` (also proves `GS_BUMP` single-eval!).
        let bench_src = "#platform bench;\n#bench(zero_alloc = true)\nfn b_zero(b: prof::Bench&) {\n    b.bytes = 64;\n    prof::bench_run(b, 4, 20) {\n        var x: u64 = 1;\n        for i in 0..16 { x = x * 3 + (i as! u64); }\n        let _ = prof::black_box(x);\n    };\n}\n#bench\nfn b_alloc(b: prof::Bench&) {\n    prof::bench_run(b, 4, 20) {\n        var tmp: i64[>..] = [];\n        for i in 0..32 { tmp.push(i); }\n        let _ = prof::black_box(tmp[31]);\n    };\n}\n";
        let bp = str(sub[..], "/sample_bench.goose");
        let base_p = str(sub[..], "/base.json");
        assert(write_file(bp[..], bench_src));
        defer { let _ = delete_file(bp[..]); let _ = delete_file(base_p[..]); }
        var bav: u8[>..] = [];
        bav.append(goose_bin[..]); bav.push(0);
        bav.append("bench"); bav.push(0);
        bav.append("--alloc"); bav.push(0);
        bav.append("--deterministic"); bav.push(0);
        bav.append("--save-baseline"); bav.push(0);
        bav.append(base_p[..]); bav.push(0);
        bav.append(bp[..]); bav.push(0);
        var bout: u8[>..] = [];
        let brc = run_cmd_capture(bav[..], bout);
        var bav2: u8[>..] = [];
        bav2.append(goose_bin[..]); bav2.push(0);
        bav2.append("bench"); bav2.push(0);
        bav2.append("--baseline"); bav2.push(0);
        bav2.append(base_p[..]); bav2.push(0);
        bav2.append("--max-regress"); bav2.push(0);
        bav2.append("10000"); bav2.push(0);
        bav2.append(bp[..]); bav2.push(0);
        var bout2: u8[>..] = [];
        let brc2 = run_cmd_capture(bav2[..], bout2);
        let bench_ok = brc == 0 && brc2 == 0 && file_exists(base_p[..]) &&
                       find(bout[..], "b_zero |") >= 0 && find(bout[..], "b_alloc |") >= 0 &&
                       find(bout[..], "bench: 2 completed") >= 0 && find(bout2[..], "| b_zero |") >= 0;

        // 5b. Compile-fail: `#bench(zero_alloc = true)` function that allocates MUST fail Axiom A3!
        let bad_za_src = "#platform bench;\n#bench(zero_alloc = true)\nfn b_lies(b: prof::Bench&) {\n    let _ = b;\n    var v: i64[>..] = [];\n    v.push(1);\n}\n";
        var za_err: u8[>..] = [];
        let za_rc = run_goose_check(goose_bin[..], sub[..], "bad_zero_alloc", bad_za_src, za_err);
        let za_fail_ok = za_rc != 0 && find(za_err[..], "#bench(zero_alloc=true) violated") >= 0;

        // 5c. `goose asm --ct=strict` on `select()` proves branchless `cmov` on BOTH Clang & GCC!
        let sel_src = "import std, prof;\n#inline(never)\n@constant_time(\"strict\")\nfn ct_pick(cond: bool, a: u64, b: u64) -> u64 {\n    return select(cond, a, b);\n}\nfn main() {\n    var acc: u64 = 0;\n    for i in 0..8 {\n        let c = prof::black_box((i & 1) == 0);\n        let x = prof::black_box((i as! u64) * 11 + 3);\n        let y = prof::black_box((i as! u64) * 29 + 7);\n        acc += ct_pick(c, x, y);\n    }\n    print(prof::black_box(acc));\n}\n";
        let sp_f = str(sub[..], "/ct_pick.goose");
        assert(write_file(sp_f[..], sel_src));
        defer { let _ = delete_file(sp_f[..]); }
        var aav: u8[>..] = [];
        aav.append(goose_bin[..]); aav.push(0);
        aav.append("asm"); aav.push(0);
        aav.append("--ct=strict"); aav.push(0);
        aav.append(sp_f[..]); aav.push(0);
        aav.append("ct_pick"); aav.push(0);
        var aout: u8[>..] = [];
        let arc = run_cmd_capture(aav[..], aout);
        let has_cmov = find(aout[..], "cmov") >= 0 || find(aout[..], "csel") >= 0;
        let ct_cmov_ok = arc == 0 && find(aout[..], "[goose asm --ct=strict] PASS") >= 0 && has_cmov;

        test::check(t, "bucket_c_goose_bench_alloc_zero_alloc_fail_and_cmov_ct",
                    bench_ok && za_fail_ok && ct_cmov_ok,
                    str("bench=", brc, " za_fail=", za_fail_ok, " ct=", ct_cmov_ok, "\n  bout=", bout[..], "\n  za=", za_err[..], "\n  asm=", aout[..]));
    }

    // -------------------------------------------------------------------------
    // Test 6: Bucket D — `ilp::interleave_coros` + `checks::no_false_sharing()` & `secret_zero_check()`
    // -------------------------------------------------------------------------
    {
        // Build a 1024-node pseudorandom pointer-chasing table & compare 4-hop AMAC vs sequential!
        var nxt: i64[1024] = [0; 1024];
        var val: u64[1024] = [0; 1024];
        for i in 0..1024 {
            nxt[i] = ((i * 293 + 17) & 1023);
            val[i] = ((i as! u64) * 0x9E3779B97F4A7C15) ^ 0xA5A5;
        }
        var seq_sum: u64 = 0;
        for q in 0..256 {
            var nd = (q * 7) & 1023;
            var acc: u64 = 0;
            for _ in 0..4 {
                acc ^= val[nd];
                nd = nxt[nd];
            }
            seq_sum += acc;
        }
        var amac_sum: u64 = 0;
        ilp::interleave_coros<HopFrame>(256, 8) { idx, is_init, fr, ka =>
            if is_init {
                // Intentionally rely on `fr.acc == 0` default reset on lane reuse!
                let start_nd = (idx * 7) & 1023;
                prefetch_read(val[start_nd], 2);
                prefetch_read(nxt[start_nd], 2);
                fr.item_idx = idx;
                fr.node = start_nd;
                fr.hops_rem = 4;
            } else {
                fr.acc ^= val[fr.node];
                fr.hops_rem -= 1;
                if fr.hops_rem <= 0 {
                    amac_sum += fr.acc;
                    ka = false;
                } else {
                    let nn = nxt[fr.node];
                    fr.node = nn;
                    prefetch_read(val[nn], 2);
                    prefetch_read(nxt[nn], 2);
                }
            }
        };
        let amac_ok = amac_sum == seq_sum && seq_sum != 0;

        // `checks::no_false_sharing()` & `checks::secret_zero_check()` compile-pass/fail tests!
        let goose_bin = resolve_goose_bin();
        var tmp_dir: u8[>..] = [];
        assert(temp_dir(tmp_dir));
        let sub = str(tmp_dir[..], "/gfork_37c_chk_", pid());
        assert(make_dir(sub[..]));
        defer { let _ = delete_dir(sub[..]); }

        let nfs_pass = "import std;\n#import checks;\n#align(64)\n@shared\nstruct GoodSlot { c: u64 = 0 }\n#check #run checks::no_false_sharing(64);\nfn main() { let s = GoodSlot {}; let _ = s; }\n";
        let nfs_fail = "import std;\n#import checks;\n@shared\nstruct BadGen<T> { c: T }\n#check #run checks::no_false_sharing(64);\nfn main() { let s = BadGen<u64> { c: 1 }; let _ = s; }\n";
        let sz_pass  = "import std;\n#import checks;\n#secret struct Key { b: u8[32] = [0; 32] }\nfn do_zero(k: Key&) { secure_zero(k.b[..]); }\nfn wipe_ok(k: Key&) { for i in 0..1 { let _ = i; } do_zero(k); }\nfn read_ok(k: Key) -> u64 { var s: u64 = 0; for i in 0..32 { s += k.b[i]; } return s; }\n#check #run checks::secret_zero_check();\nfn main() { var k = Key {}; let _ = read_ok(k); wipe_ok(k); }\n";
        let sz_fail  = "import std;\n#import checks;\n#secret struct Key { b: u8[32] = [0; 32] }\nfn wipe_bad(k: Key&) { for i in 0..32 { k.b[i] = 0; } }\n#check #run checks::secret_zero_check();\nfn main() { var k = Key {}; wipe_bad(k); }\n";

        var e1: u8[>..] = []; var e2: u8[>..] = []; var e3: u8[>..] = []; var e4: u8[>..] = [];
        let r1 = run_goose_check(goose_bin[..], sub[..], "nfs_pass", nfs_pass, e1);
        let r2 = run_goose_check(goose_bin[..], sub[..], "nfs_fail", nfs_fail, e2);
        let r3 = run_goose_check(goose_bin[..], sub[..], "sz_pass", sz_pass, e3);
        let r4 = run_goose_check(goose_bin[..], sub[..], "sz_fail", sz_fail, e4);
        let chk_ok = r1 == 0 && r2 != 0 && find(e2[..], "no_false_sharing") >= 0 &&
                     r3 == 0 && r4 != 0 && find(e4[..], "secret_zero_check") >= 0;

        test::check(t, "bucket_d_interleave_coros_no_false_sharing_and_secret_zero_lint",
                    amac_ok && chk_ok,
                    str("amac=", amac_ok, " r=", r1, "/", r2, "/", r3, "/", r4, " e1=", e1[..], " e2=", e2[..], " e3=", e3[..], " e4=", e4[..]));
    }

    let rc = test::finish(t, "phase37c_perf_verify");
    if rc != 0 { exit(rc); }
}
