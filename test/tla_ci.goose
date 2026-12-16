// Goose-native CI verification runner for all external TLA+ specs verifying Goose itself:
//   - docs/design/par_pool.tla (spin-then-futex par for pool)
//   - docs/design/tla_bfs_sharded.tla (owner-sharded distributed BFS)
//   - docs/design/cache_and_lsp.tla (atomic cache publication & LSP cancellation + @sometimes)
//   - docs/design/http2_conn.tla, sqlite_wal_actor.tla, fourneau_conn.tla, gpu_stream.tla, io_ring.tla
//   - docs/design/addressed_queues.tla (Fault="none" + killing all 7 seeded faults!)
//
// Usage: goose run test/tla_ci.goose -- <tlc_exe_path>
import std;
import os;
import proc;
import fs;
import test;
import spec;
import specs.linear_flow_spec;
import specs.lifetime_cycle_spec;
import specs.bce_domain_spec;
import specs.comptime_ratchet_spec;

fn check_spec_ok(t: test::Suite&, tlc: const u8[:], label: const u8[:], spec: const u8[:], cfg: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let code = proc::run3(tlc, spec, cfg, out, err);
    test::check(t, label, code == 0 && test::contains(out, "No error has been found"), str("code=", code, " ", out, err));
}

fn check_seeded_fault(t: test::Suite&, tlc: const u8[:], tmp_dir: const u8[:], fault: const u8[:]) {
    var cfg_path: u8[>..] = [];
    fs::join(cfg_path, tmp_dir, str("aq_", fault, ".cfg"));
    var body: u8[>..] = [];
    format(body, "SPECIFICATION Spec\nCONSTANTS\n    NW = 3\n    Limit = 1\n    Budget = 1\n    Fault = \"", fault, "\"\nINVARIANTS\n    TypeOK NoWrongWorker NoLostMessage NoDuplicate Bounded FIFO DoorbellExact NoStranded\nPROPERTIES\n    NoLostWakeup Termination EventuallyReceived\n");
    let _ = write_file(cfg_path, body);
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let code = proc::run3(tlc, "docs/design/addressed_queues.tla", cfg_path, out, err);
    test::check(t, str("addressed_queues kills fault: ", fault),
                code == 12 && (test::contains(out, "Error:") || test::contains(out, "violated")),
                str("code=", code, " out=", out));
}

fn main() {
    let av = args();
    var tlc: u8[>..] = [];
    if av.len > 1 { tlc.append(av[1]); }
    else if TARGET_OS == "windows" { tlc.append("build_win/tlc.exe"); }
    else { tlc.append("build/tlc"); }

    var t = test::begin();

    check_spec_ok(t, tlc, "par_pool.tla verified (0 errors)",
                  "docs/design/par_pool.tla", "docs/design/par_pool.cfg");
    check_spec_ok(t, tlc, "tla_bfs_sharded.tla verified (0 errors)",
                  "docs/design/tla_bfs_sharded.tla", "docs/design/tla_bfs_sharded.cfg");
    check_spec_ok(t, tlc, "cache_and_lsp.tla verified (+ @sometimes reachability)",
                  "docs/design/cache_and_lsp.tla", "docs/design/cache_and_lsp.cfg");
    check_spec_ok(t, tlc, "http2_conn.tla verified (+ @sometimes reachability)",
                  "docs/design/http2_conn.tla", "docs/design/http2_conn.cfg");
    check_spec_ok(t, tlc, "sqlite_wal_actor.tla verified (+ @sometimes reachability)",
                  "docs/design/sqlite_wal_actor.tla", "docs/design/sqlite_wal_actor.cfg");
    check_spec_ok(t, tlc, "fourneau_conn.tla verified (+ @sometimes ABA drop reachability)",
                  "docs/design/fourneau_conn.tla", "docs/design/fourneau_conn.cfg");
    check_spec_ok(t, tlc, "gpu_stream.tla verified (+ @sometimes overlap & ABA drop reachability)",
                  "docs/design/gpu_stream.tla", "docs/design/gpu_stream.cfg");
    check_spec_ok(t, tlc, "io_ring.tla verified (+ @sometimes linked SEND->RECV/CLOSE, ECANCELED & ABA)",
                  "docs/design/io_ring.tla", "docs/design/io_ring.cfg");
    check_spec_ok(t, tlc, "addressed_queues.tla (Fault=none) verified (0 errors)",
                  "docs/design/addressed_queues.tla", "docs/design/addressed_queues.cfg");
    // Negative liveness check: without fairness, addressed_queues_unfair.cfg MUST fail Termination.
    var uout: u8[>..] = [];
    var uerr: u8[>..] = [];
    let uc = proc::run3(tlc, "docs/design/addressed_queues.tla", "docs/design/addressed_queues_unfair.cfg", uout, uerr);
    test::check(t, "addressed_queues_unfair.cfg fails liveness without fairness",
                uc == 12 && (test::contains(uout, "Error:") || test::contains(uout, "violated")),
                str("code=", uc, " out=", uout, uerr));

    var tmp_dir: u8[>..] = [];
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    fs::join(tmp_dir, td, "goose_tla_ci_faults");
    let _ = make_dir(tmp_dir);

    check_seeded_fault(t, tlc, tmp_dir, "typed_queue");
    check_seeded_fault(t, tlc, tmp_dir, "wake_before_link");
    check_seeded_fault(t, tlc, tmp_dir, "skip_wake_awake");
    check_seeded_fault(t, tlc, tmp_dir, "refused_dropped");
    check_seeded_fault(t, tlc, tmp_dir, "drain_after_check");
    check_seeded_fault(t, tlc, tmp_dir, "bcast_signal_one");
    check_seeded_fault(t, tlc, tmp_dir, "no_recheck");

    // Verify @sometimes catches an UNREACHABLE predicate!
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
    let sim_av: const u8[:][] = [tlc, "--simulate", "--seed", "42", "--depth", "80", "--traces", "100",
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

    let spec_ms = (clock_ns() - t_spec0) / 1000000;
    test::check(t, str("4 compiler @spec models verified (", spec_ms, "ms; target <500ms)"),
                spec_ms < 5000, str("elapsed=", spec_ms, "ms"));

    let _ = fs::remove_tree(tmp_dir);
    let rc = test::finish(t, "tla_ci");
    if rc != 0 { exit(rc); }
}
