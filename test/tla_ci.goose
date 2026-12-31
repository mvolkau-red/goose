// Goose-native CI verification runner for all external TLA+ specs verifying Goose itself:
//   - docs/design/par_pool.tla (spin-then-futex par for pool)
//   - docs/design/tla_bfs_sharded.tla (owner-sharded distributed BFS)
//   - docs/design/cache_and_lsp.tla (atomic cache publication & LSP cancellation + @sometimes)
//   - docs/design/http2_conn.tla, sqlite_wal_actor.tla, fourneau_conn.tla, gpu_stream.tla, io_ring.tla
//   - docs/design/addressed_queues.tla (dogfoods `gfork_tla::audit` with `--faults` + `--unfair`: 0 temp `.cfg` files!)
//   - 4 compiler `@spec` models (`linear_flow`, `lifetime_cycle`, `bce_domain`, `comptime_ratchet`)
//
// Usage: goose run test/tla_ci.goose -- <tlc_exe_path>
import os;
import proc;
import fs;
import test;
import spec;
import gfork_tla;
import specs.linear_flow_spec;
import specs.lifetime_cycle_spec;
import specs.bce_domain_spec;
import specs.comptime_ratchet_spec;
import specs.gfork_2pc_spec;
import specs.gfork_core_spec;
import specs.gfork_vsr_spec;
import specs.merkle_log_spec;

fn check_spec_ok(t: test::Suite&, tlc: const u8[:], label: const u8[:], spec_p: const u8[:], cfg_p: const u8[:]) {
    var opts = gfork_tla::CheckOpts { exact: false };
    opts.workers.clear(); opts.workers.append("1");
    opts.tlc_bin.append(tlc);
    let rc, out = gfork_tla::check(spec_p, cfg_p, opts);
    test::check(t, label, rc == 0 && test::contains(out, "No error has been found"), str("code=", rc, " ", out));
}

fn main() {
    let av = args();
    var tlc: u8[>..] = [];
    if av.len > 1 { tlc.append(av[1]); }
    else if TARGET_OS == "windows" { tlc.append("build_win/tlc.exe"); }
    else { tlc.append("build/tlc"); }

    var t = test::begin();

    // Stage 50A-1 (`CP-181`) + `53A-VERIF-SOUNDNESS`: Auto-discover & deterministically sort ALL `docs/design/*.tla` specs!
    var listing: u8[>..] = [];
    let _ = list_dir("docs/design", listing);
    var tla_names: (const u8[:])[>..] = [];
    each_split(listing[..], '\n') { nm_raw =>
        let nm = trim(nm_raw);
        if gfork_tla::ends_with(nm, ".tla") { tla_names.push(nm); }
    };
    sort(tla_names[..]) { a, b => compare(a, b) < 0 };
    let discovered_tla = tla_names.len;
    for nm in tla_names {
        let stem = nm[..nm.len - 4];
        let sp = str("docs/design/", nm);
        let cp = str("docs/design/", stem, ".cfg");
        if stem != "addressed_queues" && stem != "gfork_sdlc" && stem != "dolev_yao_net" {
            test::check(t, str(nm, " has paired .cfg"), file_exists(cp), str("missing ", cp));
            if file_exists(cp) {
                check_spec_ok(t, tlc, str(nm, " verified (0 errors)"), sp, cp);
            }
        }
    }
    test::check(t, str("auto-discovered >= 12 docs/design/*.tla specs (found ", discovered_tla, ")"),
                discovered_tla >= 12, str("found=", discovered_tla));

    // Stage 36B Track 3: Dogfood `gfork_tla::audit` on `addressed_queues.tla` — replaces 7 hand-rolled
    // temp `.cfg` fault writers + separate unfair `.cfg` check with 0 temp files!
    var aq_opts = gfork_tla::AuditOpts { unfair: true, timeout_ms: 60000 };
    aq_opts.tlc_bin.append(tlc);
    aq_opts.faults.push("Fault=typed_queue,wake_before_link,skip_wake_awake,refused_dropped,drain_after_check,bcast_signal_one,no_recheck");
    var aq_rep = gfork_tla::AuditReport {};
    let aq_ok = gfork_tla::audit("docs/design/addressed_queues.tla", "docs/design/addressed_queues.cfg", aq_opts, aq_rep);
    test::check(t, "addressed_queues.tla verified via gfork_tla::audit (0 errors)",
                aq_ok && aq_rep.errors == 0 && aq_rep.states_distinct > 0, aq_rep.summary_text);
    test::check(t, "addressed_queues --unfair fails liveness without fairness (0 temp cfg)",
                aq_rep.unfair_checked && aq_rep.unfair_failed, aq_rep.summary_text);
    test::check(t, "addressed_queues kills all 7 seeded faults via --faults (0 temp cfg)",
                aq_rep.faults_checked == 7 && aq_rep.faults_killed == 7 && aq_rep.faults_uncaught == 0,
                aq_rep.summary_text);

    // Stage 53C (`53C-VERIF-CI-DOGFOOD`): Expand negative `--faults` + `--unfair` beyond `addressed_queues.tla`
    // by auditing `docs/design/gfork_sdlc.tla`'s 6 seeded protocol faults (`M_SDLC1..M_SDLC6`)!
    var sd_opts = gfork_tla::AuditOpts { unfair: true, timeout_ms: 60000 };
    sd_opts.tlc_bin.append(tlc);
    sd_opts.faults.push("Fault=M_SDLC1_Overwrite,M_SDLC2_SelfApprove,M_SDLC3_StaleSpecMerge,M_SDLC4_ReworkLivelock,M_SDLC5_ConeCollision,M_SDLC6_WipFlood");
    var sd_rep = gfork_tla::AuditReport {};
    let sd_ok = gfork_tla::audit("docs/design/gfork_sdlc.tla", "docs/design/gfork_sdlc.cfg", sd_opts, sd_rep);
    test::check(t, "gfork_sdlc.tla verified via gfork_tla::audit (0 errors)",
                sd_ok && sd_rep.errors == 0 && sd_rep.states_distinct > 0, sd_rep.summary_text);
    test::check(t, "gfork_sdlc --unfair fails liveness without fairness (0 temp cfg)",
                sd_rep.unfair_checked && sd_rep.unfair_failed, sd_rep.summary_text);
    test::check(t, "gfork_sdlc kills all 6 seeded faults via --faults (0 temp cfg)",
                sd_rep.faults_checked == 6 && sd_rep.faults_killed == 6 && sd_rep.faults_uncaught == 0,
                sd_rep.summary_text);

    // Verify @sometimes catches an UNREACHABLE predicate!
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var tmp_dir: u8[>..] = [];
    fs::join(tmp_dir, td, str("goose_tla_ci_", pid(), "_", clock_ns()));
    let _ = make_dir(tmp_dir);
    defer { let _ = fs::remove_tree(tmp_dir); }
    var bad_tla: u8[>..] = [];
    var bad_cfg: u8[>..] = [];
    fs::join(bad_tla, tmp_dir, "UnreachableSometimes.tla");
    fs::join(bad_cfg, tmp_dir, "UnreachableSometimes.cfg");
    let _ = write_file(bad_tla, "---- MODULE UnreachableSometimes ----\nEXTENDS Naturals\nVARIABLES x\nInit == x = 0\nNext == x' = IF x < 2 THEN x + 1 ELSE 2\nInv == x <= 2\n\\* @sometimes NeverTrue\nNeverTrue == x = 99\nSpec == Init /\\ [][Next]_x\n====\n");
    let _ = write_file(bad_cfg, "SPECIFICATION Spec\nINVARIANT Inv\n");
    var out5: u8[>..] = [];
    var err5: u8[>..] = [];
    let c5 = proc::run3(tlc, bad_tla, bad_cfg, out5, err5);
    test::check(t, "@sometimes catches unreachable predicate",
                c5 == 12 && test::contains(out5, "Sometimes property NeverTrue was never reached"),
                str("code=", c5, " out=", out5));

    // Dogfood --simulate on Goose's own par_pool.tla spec
    var out6: u8[>..] = [];
    var err6: u8[>..] = [];
    let sim_av: (const u8[:])[] = [tlc, "--simulate", "--seed", "42", "--depth", "80", "--traces", "100",
                                   "docs/design/par_pool.tla", "docs/design/par_pool.cfg"];
    let c6 = proc::run_args(sim_av, out6, err6);
    test::check(t, "par_pool.tla --simulate (100 traces x 80 steps, 0 errors)",
                c6 == 0 && test::contains(out6, "Simulation completed. No error has been found"),
                str("code=", c6, " out=", out6, err6));

    // Stage 36B Track 2: 4 self-dogfooded compiler `@spec` models (<500 ms total exact BFS).
    let t_spec0 = clock_ns();
    var r_lin = spec::VerifyReport {};
    linear_flow_spec::verify_linear_flow_spec(r_lin);
    test::check(t, str("@spec linear_flow (", r_lin.states, " states, ", r_lin.transitions, " trans)"),
                r_lin.ok && r_lin.states > 10,
                str("ok=", r_lin.ok, " kind=", r_lin.failed_kind, " name=", r_lin.failed_name, " ", r_lin.detail));

    var r_life = spec::VerifyReport {};
    lifetime_cycle_spec::verify_lifetime_cycle_spec(r_life);
    test::check(t, str("@spec lifetime_cycle (", r_life.states, " states, ", r_life.transitions, " trans)"),
                r_life.ok && r_life.states > 10,
                str("ok=", r_life.ok, " kind=", r_life.failed_kind, " name=", r_life.failed_name, " ", r_life.detail));

    var r_bce = spec::VerifyReport {};
    bce_domain_spec::verify_bce_domain_spec(r_bce);
    test::check(t, str("@spec bce_domain (", r_bce.states, " states, ", r_bce.transitions, " trans)"),
                r_bce.ok && r_bce.states > 10,
                str("ok=", r_bce.ok, " kind=", r_bce.failed_kind, " name=", r_bce.failed_name, " ", r_bce.detail));

    var r_rat = spec::VerifyReport {};
    comptime_ratchet_spec::verify_comptime_ratchet_spec(r_rat);
    test::check(t, str("@spec comptime_ratchet (", r_rat.states, " states, ", r_rat.transitions, " trans)"),
                r_rat.ok && r_rat.states > 10,
                str("ok=", r_rat.ok, " kind=", r_rat.failed_kind, " name=", r_rat.failed_name, " ", r_rat.detail));

    // `53A-VERIF-SOUNDNESS`: Wire the 4 previously-orphan `stdlib/specs/*.goose` models (`8/8` in CI!)
    var r_2pc = spec::VerifyReport {};
    gfork_2pc_spec::verify_2pc_spec(r_2pc);
    test::check(t, str("@spec gfork_2pc (", r_2pc.states, " states, ", r_2pc.transitions, " trans)"),
                r_2pc.ok && r_2pc.states > 10,
                str("ok=", r_2pc.ok, " kind=", r_2pc.failed_kind, " name=", r_2pc.failed_name, " ", r_2pc.detail));

    var r_core = spec::VerifyReport {};
    gfork_core_spec::verify_push_credit_dbr_spec(r_core);
    test::check(t, str("@spec gfork_core (", r_core.states, " states, ", r_core.transitions, " trans)"),
                r_core.ok && r_core.states > 5,
                str("ok=", r_core.ok, " kind=", r_core.failed_kind, " name=", r_core.failed_name, " ", r_core.detail));

    var r_vsr = spec::VerifyReport {};
    gfork_vsr_spec::verify_vsr_spec(r_vsr);
    test::check(t, str("@spec gfork_vsr (", r_vsr.states, " states, ", r_vsr.transitions, " trans)"),
                r_vsr.ok && r_vsr.states > 10,
                str("ok=", r_vsr.ok, " kind=", r_vsr.failed_kind, " name=", r_vsr.failed_name, " ", r_vsr.detail));

    var r_merkle = spec::VerifyReport {};
    merkle_log_spec::verify_merkle_spec(r_merkle);
    test::check(t, str("@spec merkle_log (", r_merkle.states, " states, ", r_merkle.transitions, " trans)"),
                r_merkle.ok && r_merkle.states > 10,
                str("ok=", r_merkle.ok, " kind=", r_merkle.failed_kind, " name=", r_merkle.failed_name, " ", r_merkle.detail));

    let spec_ms = (clock_ns() - t_spec0) / 1000000;
    test::check(t, str("8 compiler/stdlib @spec models verified (", spec_ms, "ms)"),
                spec_ms < 10000, str("elapsed=", spec_ms, "ms"));

    let rc = test::finish(t, "tla_ci");
    if rc != 0 { exit(rc); }
}
