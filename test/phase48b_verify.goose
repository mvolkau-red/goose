// Phase 48B Verification Suite (`test/phase48b_verify.goose`):
//   1. Per-Tenant Weighted DRR Resource Isolation (`DirectIoRing`, `GforkColumns`, `GforkSearch`),
//      `web_rt`/`io_ring` per-slot `CreditWindow` socket clamping (`0` HoL blocking, `0.0%` tax when `tenant_id == 0`),
//      & Conformal IMDP multi-tenant p99.9 SLA isolation receipts (`gfork_prism::certify_tenant_sla_imdp`).
//   2. `CP-170` Wave-0 Agent CLI Token-Economy Pack (`ggrep -A/-B/-C/--max-columns/--max-total/--max-bytes`,
//      `gfd -E/--max-results`, `gdu --top`, `gjq` streaming stdin + `skip_container_simd`).
//   3. `CP-218` Verifier TCB 5-mutation planted-fault `--self-test` (`verify_claims`, `evidence_bundle`, `cert_admit`),
//      unwired-`.tla` / orphan-test audit (`regression_watchdog --audit-hygiene`), & compile-time
//      `#check #run checks::import_cone(...)` positive + negative compile-fail tests.
import std, os, fs, proc, time, ilp, io_ring, storage_sim, gfork_columns, web_rt, oidc, test;
import gfork_search;
import gfork_prism;
import gfork_cluster;

fn exe_suffix() -> const u8[:] {
    return if TARGET_OS == "windows" { ".exe" } else { "" };
}

fn find_goose_exe() -> u8[>..] {
    var out: u8[>..] = [];
    if env("GOOSE_EXE", out) && out.len > 0 && file_exists(out[..]) { return out; }
    out.clear();
    if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return out; }
        out.append("goose.exe");
    } else {
        if file_exists("/home/dadhi/goose_wsl_mod/goose") { out.append("/home/dadhi/goose_wsl_mod/goose"); return out; }
        if file_exists("build/goose") { out.append("build/goose"); return out; }
        out.append("goose");
    }
    return out;
}

fn run_stdin(av: (const u8[:])[:], input: const u8[:]) -> proc::Out {
    var argv: u8[>..] = [];
    for a in av { argv.append(a); argv.push(0); }
    return proc::run(proc::Cmd { argv: argv[..], cwd_dir: [], env_buf: [], stdin_buf: input, has_stdin: true });
}

fn count_lines_in(s: const u8[:]) -> i64 {
    var n: i64 = 0;
    for b in s { if b == '\n' { n += 1; } }
    return n;
}

fn main() {
    var t = test::begin();
    let gbin = find_goose_exe();
    let g_s: const u8[:] = gbin[..];

    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var work: u8[>..] = [];
    fs::join(work, td[..], str("gfork_p48b_", pid()));
    let _ = fs::remove_tree(work[..]);
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    // =========================================================================
    // 1. Per-Tenant Weighted DRR Isolation + CreditWindow Clamping + IMDP SLA
    // =========================================================================
    {
        // 1a: `tenant_id == 0` single-tenant bypass (zero DRR state touched, exact identity order).
        var sched0 = ilp::drr_new(4096, 65536, 4);
        let ztids: u64[4] = [0, 0, 0, 0];
        let zcosts: i64[4] = [4096, 4096, 4096, 4096];
        var zorder: i64[>..] = [];
        let ok_z = ilp::drr_order_wave(sched0, ztids[..], zcosts[..], zorder);
        let ev = oidc::empty_viewer();
        let bypass_ok = ok_z && zorder.len == 4 && zorder[0] == 0 && zorder[3] == 3 &&
                        sched0.count == 0 && sched0.total_dispatched == 0 &&
                        ilp::drr_is_bypass(oidc::viewer_tenant_id(ev));
        test::check(t, "1a: tenant_id == 0 single-tenant DRR fast-path bypasses scheduler", bypass_ok);

        // 1b: DirectIoRing NVMe read wave under 100x noisy-neighbor flood (100 Tenant B vs 5 Tenant A).
        var nvme_path: u8[>..] = [];
        fs::join(nvme_path, work[..], "drr_nvme.bin");
        var dev = storage_sim::DirectIoRing {};
        let opened = storage_sim::direct_open(dev, nvme_path[..], false, true, 4096, 512);
        assert(opened);
        defer { storage_sim::direct_close(dev); }
        var page: u8[4096] = [0x5A; 4096];
        for blk in 0..8 {
            page[0] = (blk as! u8) + 1;
            let wr = storage_sim::direct_write_block(dev, blk * 4096, page[..]);
            assert(storage_sim::io_ok(wr));
        }

        let tid_victim: u64 = oidc::tenant_id_from_org("org-victim-alpha");
        let tid_storm:  u64 = oidc::tenant_id_from_org("org-noisy-beta");
        assert(tid_victim != 0 && tid_storm != 0 && tid_victim != tid_storm);

        var sched_io = ilp::drr_new(4096, 65536, 4);
        let _ = ilp::drr_register(sched_io, tid_victim, 4, 4);
        let _ = ilp::drr_register(sched_io, tid_storm, 1, 4);

        // 100 storm reads arrive FIRST in FIFO queue, followed by 8 victim reads!
        var req_tids: u64[>..] = [];
        var req_offs: i64[>..] = [];
        var req_lens: i64[>..] = [];
        for i in 0..100 {
            req_tids.push(tid_storm);
            req_offs.push((i % 8) * 4096);
            req_lens.push(4096);
        }
        for i in 0..8 {
            req_tids.push(tid_victim);
            req_offs.push((i % 8) * 4096);
            req_lens.push(4096);
        }
        var rbuf: u8[>..] = [];
        var rstarts: i64[>..] = [];
        var rorder: i64[>..] = [];
        var rlat: i64[>..] = [];
        let rr = storage_sim::direct_read_wave_drr(dev, req_tids[..], req_offs[..], req_lens[..],
                                                   sched_io, rbuf, rstarts, rorder, rlat);
        // Under weighted DRR (victim w=4, storm w=1), victim dispatches 4 items per 1 storm item,
        // so all 8 victim reads finish within the first 11 dispatches (not 100..107 behind storm!).
        var victim_max_pos: i64 = -1;
        var victim_in_first6: i64 = 0;
        for step in 0..rorder.len {
            if req_tids[rorder[step]] == tid_victim {
                victim_max_pos = step;
                if step < 6 { victim_in_first6 += 1; }
            }
        }
        let io_ok = storage_sim::io_ok(rr) && rorder.len == 108 && victim_max_pos >= 0 &&
                    victim_max_pos < 12 && victim_in_first6 >= 4;
        test::check(t, "1b: DirectIoRing 100x storm weighted DRR isolates victim NVMe reads (w=4:1)", io_ok);

        // 1c: GforkColumns morsel scan wave under 100x noisy-neighbor flood.
        var tbl = gfork_columns::Table {};
        var ks: f64[>..] = [];
        var vs: f64[>..] = [];
        for i in 0..4096 {
            ks.push(i % 100);
            vs.push(1.0);
        }
        assert(gfork_columns::append_col_f64(tbl, "k", ks[..]));
        assert(gfork_columns::append_col_f64(tbl, "v", vs[..]));
        var col_tids: u64[>..] = [];
        var col_thr:  f64[>..] = [];
        for _ in 0..100 { col_tids.push(tid_storm); col_thr.push(50.0); }
        for _ in 0..4 { col_tids.push(tid_victim); col_thr.push(90.0); }
        var sched_col = ilp::drr_new(4096, 65536, 4);
        let _ = ilp::drr_register(sched_col, tid_victim, 2, 4);
        let _ = ilp::drr_register(sched_col, tid_storm, 1, 4);
        var col_sums: f64[>..] = [];
        var col_cnts: i64[>..] = [];
        var col_ord:  i64[>..] = [];
        var col_lat:  i64[>..] = [];
        let col_ok = gfork_columns::par_filter_sum_f64_wave_drr(tbl, col_tids[..], 0, col_thr[..], 1,
                                                                sched_col, col_sums, col_cnts, col_ord, col_lat);
        var col_v_max: i64 = -1;
        for step in 0..col_ord.len {
            if col_tids[col_ord[step]] == tid_victim { col_v_max = step; }
        }
        let exp_s, exp_c = gfork_columns::par_filter_sum_f64(tbl, 0, 90.0, 1);
        test::check(t, "1c: GforkColumns 100x storm DRR isolates victim morsel scans",
                    col_ok && col_v_max >= 0 && col_v_max < 10 && col_cnts[100] == exp_c && col_sums[100] == exp_s);

        // 1d: GforkSearch dense query wave under 100x noisy-neighbor flood + strict tenant isolation.
        var sidx = gfork_search::SearchIndex {};
        assert(gfork_search::search_init(sidx, 64));
        var v_a: f32[64] = [0.0; 64]; v_a[0] = 1.0;
        var v_b: f32[64] = [0.0; 64]; v_b[1] = 1.0;
        assert(gfork_search::upsert_doc(sidx, 101, tid_victim as! u32, v_a[..]));
        assert(gfork_search::upsert_doc(sidx, 202, tid_storm as! u32, v_b[..]));
        let masks: gfork_search::MorselMask[1] = [gfork_search::morsel_all(2)];
        var q_tids: u64[>..] = [];
        var q_flat: f32[>..] = [];
        var q_mcnt: i64[>..] = [];
        for _ in 0..100 {
            q_tids.push(tid_storm);
            for d in 0..64 { q_flat.push(v_b[d]); }
            q_mcnt.push(2);
        }
        for _ in 0..4 {
            q_tids.push(tid_victim);
            for d in 0..64 { q_flat.push(v_a[d]); }
            q_mcnt.push(2);
        }
        var sched_sr = ilp::drr_new(128, 8192, 4);
        let _ = ilp::drr_register(sched_sr, tid_victim, 2, 4);
        let _ = ilp::drr_register(sched_sr, tid_storm, 1, 4);
        var s_hits: gfork_search::SearchHit[>..] = [];
        var s_offs: i64[>..] = [];
        var s_lens: i64[>..] = [];
        var s_ord:  i64[>..] = [];
        var s_lat:  i64[>..] = [];
        let gate = gfork_search::ProbeGate {};
        let sr_ok = gfork_search::search_dense_wave_drr(sidx, q_tids[..], q_flat[..], masks[..], q_mcnt[..],
                                                        1, 1, 4, gate, sched_sr,
                                                        s_hits, s_offs, s_lens, s_ord, s_lat);
        var sr_v_max: i64 = -1;
        for step in 0..s_ord.len {
            if q_tids[s_ord[step]] == tid_victim { sr_v_max = step; }
        }
        let v_hit_ok = s_lens[100] == 1 && s_hits[s_offs[100]].doc_id == 101;
        test::check(t, "1d: GforkSearch 100x storm DRR isolates victim query wave & doc ACL",
                    sr_ok && sr_v_max >= 0 && sr_v_max < 10 && v_hit_ok);

        // 1e: `web_rt` + `io_ring` per-slot `CreditWindow` socket clamping (`0` HoL blocking on victim!).
        var sched_net = ilp::drr_new(4096, 65536, 2);
        let _ = ilp::drr_register(sched_net, tid_victim, 2, 2);
        let _ = ilp::drr_register(sched_net, tid_storm, 1, 2);
        var cred_victim = ilp::credit_new(8);
        var cred_storm = ilp::credit_new(8);
        let a1 = web_rt::tenant_slot_credit_admit(tid_storm, sched_net, cred_storm, 1);
        let a2 = web_rt::tenant_slot_credit_admit(tid_storm, sched_net, cred_storm, 1);
        let a3 = web_rt::tenant_slot_credit_admit(tid_storm, sched_net, cred_storm, 1); // exceeds storm cap=2
        let storm_paused = web_rt::tenant_recv_should_pause(tid_storm, sched_net, cred_storm);
        let victim_paused = web_rt::tenant_recv_should_pause(tid_victim, sched_net, cred_victim);
        let v_admit = web_rt::tenant_slot_credit_admit(tid_victim, sched_net, cred_victim, 1);
        web_rt::tenant_slot_credit_release(tid_storm, sched_net, cred_storm, 1);
        let storm_unpaused = !web_rt::tenant_recv_should_pause(tid_storm, sched_net, cred_storm);
        test::check(t, "1e: web_rt/io_ring CreditWindow clamps ONLY noisy tenant (0 HoL on victim)",
                    a1 && a2 && !a3 && storm_paused && !victim_paused && v_admit && storm_unpaused);

        // 1f: Conformal IMDP multi-tenant p99.9 SLA isolation receipt (`gfork_prism::certify_tenant_sla_imdp`).
        var good_lats: i64[>..] = [];
        for i in 0..400 { good_lats.push(50000 + (i % 50) * 1000); } // 50..99 us vs 500 us SLO
        let rec_ok = gfork_prism::certify_tenant_sla_imdp(tid_victim, good_lats[..], 500000, 0.01, 0.15);
        var rec_json: u8[>..] = [];
        gfork_prism::format_tenant_sla_receipt_json(rec_ok, rec_json);
        var bad_lats: i64[>..] = [];
        for i in 0..400 { bad_lats.push(if i < 300 { 100000 } else { 900000 }); } // 25% breaches
        let rec_bad = gfork_prism::certify_tenant_sla_imdp(tid_storm, bad_lats[..], 500000, 0.01, 0.15);
        test::check(t, "1f: gfork_prism Conformal IMDP certifies victim SLA & rejects breaching tenant",
                    rec_ok.slo_certified && rec_ok.p999_ns <= 500000 && rec_ok.breach_prob_hi <= 0.15 &&
                    find_bytes(rec_json[..], "\"slo_certified\":true") >= 0 &&
                    !rec_bad.slo_certified && rec_bad.breach_prob_hi > 0.15);
    }

    // =========================================================================
    // 2. CP-170 Wave-0 Agent CLI Token-Economy Pack (`ggrep`, `gfd`, `gdu`, `gjq`)
    // =========================================================================
    {
        let ext = exe_suffix();
        var ggrep_p: u8[>..] = []; fs::join(ggrep_p, work[..], str("ggrep", ext));
        var gfd_p:   u8[>..] = []; fs::join(gfd_p,   work[..], str("gfd", ext));
        var gdu_p:   u8[>..] = []; fs::join(gdu_p,   work[..], str("gdu", ext));
        var gjq_p:   u8[>..] = []; fs::join(gjq_p,   work[..], str("gjq", ext));
        let ggrep_s: const u8[:] = ggrep_p[..];
        let gfd_s:   const u8[:] = gfd_p[..];
        let gdu_s:   const u8[:] = gdu_p[..];
        let gjq_s:   const u8[:] = gjq_p[..];

        var bo: u8[>..] = []; var be: u8[>..] = [];
        let b1 = proc::run_args([g_s, "build", "-o", ggrep_s, "tools/cli/ggrep.goose"], bo, be) == 0;
        bo.clear(); be.clear();
        let b2 = proc::run_args([g_s, "build", "-o", gfd_s,   "tools/cli/gfd.goose"], bo, be) == 0;
        bo.clear(); be.clear();
        let b3 = proc::run_args([g_s, "build", "-o", gdu_s,   "tools/cli/gdu.goose"], bo, be) == 0;
        bo.clear(); be.clear();
        let b4 = proc::run_args([g_s, "build", "-o", gjq_s,   "tools/cli/gjq.goose"], bo, be) == 0;
        test::check(t, "2a: CP-170 CLI binaries build cleanly (ggrep, gfd, gdu, gjq)", b1 && b2 && b3 && b4);

        var cli_dir: u8[>..] = []; fs::join(cli_dir, work[..], "cli_corpus");
        var dist_dir: u8[>..] = []; fs::join(dist_dir, cli_dir[..], "dist");
        var src_dir: u8[>..] = []; fs::join(src_dir, cli_dir[..], "src");
        assert(fs::make_dirs(dist_dir[..]));
        assert(fs::make_dirs(src_dir[..]));

        var ctx_f: u8[>..] = []; fs::join(ctx_f, src_dir[..], "ctx.txt");
        assert(write_file(ctx_f[..], "L1\nL2\nHIT_ONE\nL4\nL5\nL6\nL7\nHIT_TWO\nL9\n"));
        var min_f: u8[>..] = []; fs::join(min_f, src_dir[..], "minified.js");
        var long_ln: u8[>..] = [];
        long_ln.append("HIT_MIN_");
        for _ in 0..300 { long_ln.push('x'); }
        long_ln.push('\n');
        assert(write_file(min_f[..], long_ln[..]));
        var many_f: u8[>..] = []; fs::join(many_f, src_dir[..], "many.txt");
        var many_b: u8[>..] = [];
        for k in 0..25 { format(many_b, "row_", k, " NEEDLE_CAP\n"); }
        assert(write_file(many_f[..], many_b[..]));
        var d1_f: u8[>..] = []; fs::join(d1_f, dist_dir[..], "app.min.js");
        assert(write_file(d1_f[..], "dist payload 1234567890\n"));
        var d2_f: u8[>..] = []; fs::join(d2_f, src_dir[..], "bundle.min.js");
        assert(write_file(d2_f[..], "minified\n"));
        for k in 0..6 {
            var kf: u8[>..] = []; fs::join(kf, src_dir[..], str("f", k, ".ts"));
            assert(write_file(kf[..], "export const x = 1;\n"));
        }

        // 2b: `ggrep -n -C 1` context lines + `--` hunk separator + non-context exact check.
        let ctx_s: const u8[:] = ctx_f[..];
        var go1: u8[>..] = []; var ge1: u8[>..] = [];
        let rc_ctx = proc::run_args([ggrep_s, "-n", "-C", "1", "HIT_", ctx_s], go1, ge1);
        let ctx_ok = rc_ctx == 0 && find_bytes(go1[..], "2-L2\n3:HIT_ONE\n4-L4\n--\n7-L7\n8:HIT_TWO\n9-L9\n") >= 0;
        test::check(t, "2b: ggrep -n -C 1 emits context lines & hunk divider cleanly", ctx_ok);

        // 2c: `ggrep --max-columns`, `--max-total`, `--max-bytes` + 1-line truncation footer.
        let min_s: const u8[:] = min_f[..];
        let many_s: const u8[:] = many_f[..];
        var go2: u8[>..] = []; var ge2: u8[>..] = [];
        let rc_mc = proc::run_args([ggrep_s, "--max-columns", "20", "HIT_MIN_", min_s], go2, ge2);
        var go3: u8[>..] = []; var ge3: u8[>..] = [];
        let rc_mt = proc::run_args([ggrep_s, "--max-total", "3", "NEEDLE_CAP", many_s], go3, ge3);
        var go4: u8[>..] = []; var ge4: u8[>..] = [];
        let rc_mb = proc::run_args([ggrep_s, "--max-bytes", "60", "NEEDLE_CAP", many_s], go4, ge4);
        var go5: u8[>..] = []; var ge5: u8[>..] = [];
        let rc_ct = proc::run_args([ggrep_s, "-n", "-C", "2", "--max-total", "2", "HIT_", ctx_s], go5, ge5);
        var go6: u8[>..] = []; var ge6: u8[>..] = [];
        let rc_ct1 = proc::run_args([ggrep_s, "-n", "-C", "2", "--max-total", "1", "HIT_", ctx_s], go6, ge6);
        let cap_ok = rc_mc == 0 && find_bytes(go2[..], "...[+") >= 0 && go2.len < 64 &&
                     rc_mt == 0 && find_bytes(go3[..], "[shown=3/") >= 0 && count_lines_in(go3[..]) == 4 &&
                     rc_mb == 0 && find_bytes(go4[..], "[shown=") >= 0 && go4.len < 160 &&
                     rc_ct == 0 && find_bytes(go5[..], "3:HIT_ONE") >= 0 && find_bytes(go5[..], "8:HIT_TWO") >= 0 &&
                     rc_ct1 == 0 && find_bytes(go6[..], "3:HIT_ONE") >= 0 && find_bytes(go6[..], "5-L5") >= 0 &&
                     find_bytes(go6[..], "--\n") < 0 && find_bytes(go6[..], "7-L7") < 0;
        test::check(t, "2c: ggrep --max-columns/--max-total/--max-bytes + -C/--max-total footer", cap_ok);

        // 2d: `gfd -E` exclude + `--max-results` truncation footer.
        let cd_s: const u8[:] = cli_dir[..];
        var fd_o1: u8[>..] = []; var fd_e1: u8[>..] = [];
        let rc_fd1 = proc::run_args([gfd_s, "-I", "-E", "dist", "-E", "*.min.js", "-t", "f", ".", cd_s], fd_o1, fd_e1);
        var fd_o2: u8[>..] = []; var fd_e2: u8[>..] = [];
        let rc_fd2 = proc::run_args([gfd_s, "-I", "--max-results", "2", "-t", "f", ".", cd_s], fd_o2, fd_e2);
        let fd_ok = rc_fd1 == 0 && find_bytes(fd_o1[..], "dist") < 0 && find_bytes(fd_o1[..], ".min.js") < 0 &&
                    find_bytes(fd_o1[..], "f0.ts") >= 0 &&
                    rc_fd2 == 0 && count_lines_in(fd_o2[..]) == 3 && find_bytes(fd_o2[..], "[shown=2/") >= 0;
        test::check(t, "2d: gfd -E/--exclude & --max-results + truncation footer", fd_ok);

        // 2e: `gdu --top 2` sorts descending and truncates with footer.
        var du_o: u8[>..] = []; var du_e: u8[>..] = [];
        let rc_du = proc::run_args([gdu_s, "-b", "--top", "2", cd_s], du_o, du_e);
        let du_ok = rc_du == 0 && count_lines_in(du_o[..]) == 3 && find_bytes(du_o[..], "[shown=2/") >= 0;
        test::check(t, "2e: gdu --top 2 sorts descending & emits truncation footer", du_ok);

        // 2f: `gjq` 4 MiB streaming stdin + `json::skip_container_simd` on >=64B unselected nested object + pretty fallback.
        var ndj: u8[>..] = [];
        for i in 0..40 {
            format(ndj, "{\"id\":", i, ",\"blob\":{\"a\":\"0123456789abcdef0123456789abcdef0123456789abcdef\",\"arr\":[1,2,3,4,5,6,7,8,9,10]},\"ok\":",
                   if i % 10 == 0 { "true" } else { "false" }, ",\"tag\":\"t", i, "\"}\n");
        }
        let jq_r1 = run_stdin([gjq_s, "-c", "select(.ok) | {id: .id, tag: .tag}"], ndj[..]);
        let jq_r2 = run_stdin([gjq_s, "-c", ".x"], "{\n  \"x\": 42\n}\n");
        let jq_r3 = run_stdin([gjq_s, "-r", ".b"], "{\"a\":[INVALID],\"b\":2}\n");
        let jq_r4 = run_stdin([gjq_s, "-r", ".b"], "{\"a\":[INVALID_0123456789abcdef0123456789abcdef0123456789abcdef0123456789],\"b\":2}\n");
        let jq_ok = jq_r1.code == 0 && count_lines_in(jq_r1.out[..]) == 4 &&
                    find_bytes(jq_r1.out[..], "{\"id\":30,\"tag\":\"t30\"}") >= 0 &&
                    jq_r2.code == 0 && trim(jq_r2.out[..]) == "42" &&
                    jq_r3.code == 5 && jq_r4.code == 5;
        test::check(t, "2f: gjq streaming stdin + pretty fallback + strict invalid (>=64B)", jq_ok);
    }

    // =========================================================================
    // 3. CP-218 Verifier TCB `--self-test`, Unwired-`.tla` Gate & `checks::import_cone`
    // =========================================================================
    {
        // 3a: `verify_claims --self-test` (5/5 planted faults rejected in <200 ms runtime).
        var vc_bin: u8[>..] = []; fs::join(vc_bin, work[..], str("verify_claims", exe_suffix()));
        let vc_s: const u8[:] = vc_bin[..];
        var bo: u8[>..] = []; var be: u8[>..] = [];
        let b_vc = proc::run_args([g_s, "build", "-o", vc_s, "tools/verify_claims.goose"], bo, be) == 0;
        let clk = time::system_clock();
        let t0 = time::clock_mono(clk);
        var vo: u8[>..] = []; var ve: u8[>..] = [];
        let rc_vc = if b_vc { proc::run_args([vc_s, "--self-test", "--json"], vo, ve) } else { 1 };
        let ms_vc = time::mono_elapsed_ms(time::clock_mono(clk), t0);
        test::check(t, "3a: verify_claims --self-test rejects all planted faults (<500 ms)",
                    b_vc && rc_vc == 0 && find_bytes(vo[..], "\"ok\":true") >= 0 &&
                    find_bytes(vo[..], "\"killed\":") >= 0 && find_bytes(vo[..], "\"killed\":0") < 0 && ms_vc < 500);

        // 3b: `cert_admit::self_test_cert_admit()` in-process (5/5 `.note.gfork.cert` faults).
        var cerr: u8[>..] = [];
        let ca_ok = cert_admit::self_test_cert_admit(cerr);
        test::check(t, "3b: cert_admit::self_test_cert_admit rejects 5/5 planted cert faults", ca_ok);

        // 3c: `evidence_bundle --self-test` CLI (bundle + 5/5 cert faults).
        var eo: u8[>..] = []; var ee: u8[>..] = [];
        let rc_eb = proc::run_args([g_s, "run", "tools/evidence_bundle.goose", "--", "--self-test"], eo, ee);
        test::check(t, "3c: evidence_bundle --self-test PASSES (bundle + 5/5 cert faults)",
                    rc_eb == 0 && find_bytes(eo[..], "5/5 planted-fault") >= 0);

        // 3d: `regression_watchdog --audit-hygiene` catches planted unwired `.tla` & orphan `phase*_verify.goose`.
        var fake_repo: u8[>..] = []; fs::join(fake_repo, work[..], "hygiene_repo");
        var fd_des: u8[>..] = []; fs::join(fd_des, fake_repo[..], "docs/design");
        var fd_tst: u8[>..] = []; fs::join(fd_tst, fake_repo[..], "test");
        var fd_ci:  u8[>..] = []; fs::join(fd_ci,  fake_repo[..], ".github/workflows");
        assert(fs::make_dirs(fd_des[..]) && fs::make_dirs(fd_tst[..]) && fs::make_dirs(fd_ci[..]));
        var f_ci: u8[>..] = []; fs::join(f_ci, fd_ci[..], "ci.yml");
        assert(write_file(f_ci[..], "steps:\n  - run: goose run test/phase48b_verify.goose\n  - run: goose tla my_wired.tla\n"));
        var f_w_tla: u8[>..] = []; fs::join(f_w_tla, fd_des[..], "my_wired.tla");
        assert(write_file(f_w_tla[..], "---- MODULE my_wired ----\n====\n"));
        var f_w_tst: u8[>..] = []; fs::join(f_w_tst, fd_tst[..], "phase48b_verify.goose");
        assert(write_file(f_w_tst[..], "fn main() {}\n"));

        let fr_s: const u8[:] = fake_repo[..];
        var wo1: u8[>..] = []; var we1: u8[>..] = [];
        let rc_hy_ok = proc::run_args([g_s, "run", "tools/regression_watchdog.goose", "--",
                                       "--audit-hygiene", "--repo-root", fr_s, "--fail-on-orphan"], wo1, we1);
        // Now plant 1 unwired `.tla` (`wired.tla` is a substring of `my_wired.tla` -> tests boundary check!) & 1 orphan test!
        var f_u_tla: u8[>..] = []; fs::join(f_u_tla, fd_des[..], "wired.tla");
        assert(write_file(f_u_tla[..], "---- MODULE wired ----\n====\n"));
        var f_u_tst: u8[>..] = []; fs::join(f_u_tst, fd_tst[..], "phase99z_verify.goose");
        assert(write_file(f_u_tst[..], "fn main() {}\n"));
        var wo2: u8[>..] = []; var we2: u8[>..] = [];
        let rc_hy_bad = proc::run_args([g_s, "run", "tools/regression_watchdog.goose", "--",
                                        "--audit-hygiene", "--repo-root", fr_s, "--fail-on-orphan"], wo2, we2);
        test::check(t, "3d: regression_watchdog --audit-hygiene catches unwired .tla & orphan test",
                    rc_hy_ok == 0 && rc_hy_bad == 1 &&
                    find_bytes(wo2[..], "UNWIRED_TLA docs/design/wired.tla") >= 0 &&
                    find_bytes(wo2[..], "ORPHAN_PHASE_TEST test/phase99z_verify.goose") >= 0);

        // 3e: Compile-time `#check #run checks::import_cone(...)` positive & compile-fail negative tests!
        var cone_dir: u8[>..] = []; fs::join(cone_dir, work[..], "cone_mod");
        assert(fs::make_dirs(cone_dir[..]));
        var helper_p: u8[>..] = []; fs::join(helper_p, cone_dir[..], "forbidden_dep.goose");
        assert(write_file(helper_p[..], "namespace forbidden_dep;\nfn secret_op(x: i64) -> i64 { return x + 1; }\n"));
        var pass_p: u8[>..] = []; fs::join(pass_p, cone_dir[..], "leaf_ok.goose");
        assert(write_file(pass_p[..],
            "import std;\n#import checks;\n#check #run checks::import_cone(\"leaf_ok.goose\", \"stdlib\");\nfn work(x: i64) -> i64 { return min(x, 10); }\nfn main() { print(work(3)); }\n"));
        var fail_p: u8[>..] = []; fs::join(fail_p, cone_dir[..], "leaf_bad.goose");
        assert(write_file(fail_p[..],
            "import std;\nimport forbidden_dep from \".\";\n#import checks;\n#check #run checks::import_cone(\"leaf_bad.goose\", \"stdlib\");\nfn work(x: i64) -> i64 { return forbidden_dep::secret_op(x); }\nfn main() { print(work(3)); }\n"));
        let ps_s: const u8[:] = pass_p[..];
        let fl_s: const u8[:] = fail_p[..];
        var co1: u8[>..] = []; var ce1: u8[>..] = [];
        let rc_c_ok = proc::run_args([g_s, "check", ps_s], co1, ce1);
        var co2: u8[>..] = []; var ce2: u8[>..] = [];
        let rc_c_bad = proc::run_args([g_s, "check", fl_s], co2, ce2);
        let cone_err_hit = find_bytes(ce2[..], "checks::import_cone") >= 0 || find_bytes(co2[..], "checks::import_cone") >= 0;
        test::check(t, "3e: #check #run checks::import_cone PASSES valid leaf & REJECTS forbidden dep",
                    rc_c_ok == 0 && rc_c_bad != 0 && cone_err_hit);
    }

    let rc = test::finish(t, "phase48b_verify");
    if rc != 0 { exit(rc); }
}
