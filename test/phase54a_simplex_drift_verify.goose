// Stage 54A (`54A-SIMPLEX-RV-DRIFT`): SimplexMonitor<S> Self-Heal, Counters,
// HostileProfile over SimPosixFs, Endive/Daikon Drift & S3-DR Admission Verification.
import std, os, sim, spec, trace_ir, metrics, time, binary, blake3, base64, tls_crypto;
import storage_sim, gfork_core, gfork_kv;
import gfork_cluster.fs_oracle, gfork_cluster.s3_dr, gfork_cluster.cert_admit;
import gfork_tla;
import gfork_tla.endive;

pure fn fast_step_ok(x: i64) -> i64 = x + 1;
pure fn fast_step_bad(x: i64) -> i64 = -42;
pure fn fast_step_disarmed(x: i64) -> i64 = x - 999;
pure fn inv_monotonic(prev: i64, nxt: i64) -> bool = nxt == prev + 1;
pure fn safe_step(x: i64) -> i64 = x + 1;

fn test_simplex_monitor_and_counters() -> bool {
    var flight = trace_ir::TraceLog {};
    trace_ir::init_flight_ring(flight, 64, 4096, 64);

    // 1. Disarmed monitor: 0% hot tax (no counter traffic, no breaker check).
    var off_mon = spec::simplex_init<i64>(0, false);
    let r_off, f_off = spec::simplex_step(
        off_mon, flight, "off_actor", "disarmed", 10,
        fast_step_disarmed, inv_monotonic, safe_step,
    );
    if r_off != -989 || !f_off || spec::simplex_calls(off_mon) != 0 ||
       spec::simplex_is_degraded(off_mon) || trace_ir::event_count(flight) != 0 {
        print("FAIL T1.1 disarmed\n");
        return false;
    }

    // 2. Armed healthy path + injected fault -> verified fallback (0 corrupt), breaker latches, flight ring freezes.
    var mon = spec::simplex_init<i64>(0, true, 1, true);
    var cur: i64 = 1;
    var corrupt: i64 = 0;
    for step in 0..20 {
        var out_v: i64 = 0;
        var used_fast = false;
        if step == 10 {
            out_v, used_fast = spec::simplex_step(
                mon, flight, "pricing_eng", "monotonic_tick", cur,
                fast_step_bad, inv_monotonic, safe_step,
            );
        } else {
            out_v, used_fast = spec::simplex_step(
                mon, flight, "pricing_eng", "monotonic_tick", cur,
                fast_step_ok, inv_monotonic, safe_step,
            );
        }
        if out_v != cur + 1 { corrupt += 1; }
        if step < 10 && !used_fast { print("FAIL T1.2 early fallback\n"); return false; }
        if step >= 10 && used_fast { print("FAIL T1.2 missed fallback\n"); return false; }
        cur = out_v;
    }
    if corrupt != 0 || !spec::simplex_is_degraded(mon) || flight.enabled {
        print("FAIL T1.2 breaker/freeze corrupt=", corrupt, " deg=", spec::simplex_is_degraded(mon), "\n");
        return false;
    }
    if spec::simplex_calls(mon) != 20 || metrics::counter_get(mon.fast_ok) != 10 ||
       metrics::counter_get(mon.fallbacks) != 10 || metrics::counter_get(mon.faults) != 1 ||
       metrics::counter_get(mon.trips) != 1 || trace_ir::event_count(flight) != 1 {
        print("FAIL T1.2 counters calls=", spec::simplex_calls(mon),
              " fast=", metrics::counter_get(mon.fast_ok),
              " fb=", metrics::counter_get(mon.fallbacks),
              " flt=", metrics::counter_get(mon.faults),
              " trp=", metrics::counter_get(mon.trips),
              " ev=", trace_ir::event_count(flight), "\n");
        return false;
    }
    let ev0 = trace_ir::event_at(flight, 0);
    if trace_ir::kind_name(ev0.kind) != "fault" ||
       trace_ir::span_str(flight.pool[..], ev0.peer_off, ev0.peer_len) != "simplex_fallback" ||
       trace_ir::span_str(flight.pool[..], ev0.label_off, ev0.label_len) != "monotonic_tick" {
        print("FAIL T1.2 flight event fields\n");
        return false;
    }

    // 3. Prometheus exposition check.
    var prom: u8[>..] = [];
    spec::simplex_format_prometheus(mon, "orders_simplex", prom, "svc=\"core\"");
    if find(prom[..], "orders_simplex_calls_total{svc=\"core\"} 20\n") < 0 ||
       find(prom[..], "orders_simplex_fast_ok_total{svc=\"core\"} 10\n") < 0 ||
       find(prom[..], "orders_simplex_fallbacks_total{svc=\"core\"} 10\n") < 0 ||
       find(prom[..], "orders_simplex_faults_total{svc=\"core\"} 1\n") < 0 ||
       find(prom[..], "orders_simplex_trips_total{svc=\"core\"} 1\n") < 0 ||
       find(prom[..], "orders_simplex_degraded{svc=\"core\"} 1\n") < 0 {
        print("FAIL T1.3 prometheus:\n", prom[..], "\n");
        return false;
    }

    // 4. Reset re-arms breaker & unfreezes flight ring; threshold=2 requires 2 faults to latch.
    spec::simplex_reset(mon, flight);
    if spec::simplex_is_degraded(mon) || !flight.enabled {
        print("FAIL T1.4 reset\n");
        return false;
    }
    var mon2 = spec::simplex_init<i64>(0, true, 2, true);
    var fl2 = trace_ir::TraceLog {};
    trace_ir::init_flight_ring(fl2, 32, 2048, 32);
    let v1, ok1 = spec::simplex_check_value(mon2, fl2, "chk", "b1", -5, 100) { v => v >= 0 };
    if v1 != 100 || ok1 || spec::simplex_is_degraded(mon2) || !fl2.enabled {
        print("FAIL T1.4 thresh1\n");
        return false;
    }
    let v2, ok2 = spec::simplex_check_value(mon2, fl2, "chk", "b2", -6, 200) { v => v >= 0 };
    if v2 != 200 || ok2 || !spec::simplex_is_degraded(mon2) || fl2.enabled ||
       metrics::counter_get(mon2.trips) != 1 || trace_ir::event_count(fl2) != 2 {
        print("FAIL T1.4 thresh2\n");
        return false;
    }
    // Reset `mon2` (trip_threshold=2): MUST require 2 fresh faults to re-trip, while lifetime `faults` stays monotonic!
    spec::simplex_reset(mon2, fl2);
    let v3, ok3 = spec::simplex_check_value(mon2, fl2, "chk", "b3", -7, 300) { v => v >= 0 };
    if v3 != 300 || ok3 || spec::simplex_is_degraded(mon2) || !fl2.enabled ||
       metrics::counter_get(mon2.faults) != 3 {
        print("FAIL T1.4 post-reset thresh1\n");
        return false;
    }
    let v4, ok4 = spec::simplex_check_value(mon2, fl2, "chk", "b4", -8, 400) { v => v >= 0 };
    if v4 != 400 || ok4 || !spec::simplex_is_degraded(mon2) || fl2.enabled ||
       metrics::counter_get(mon2.faults) != 4 || metrics::counter_get(mon2.trips) != 2 {
        print("FAIL T1.4 post-reset thresh2\n");
        return false;
    }
    // Reset on `freeze_on_trip=false` monitor MUST NOT unexpectedly re-enable a disabled `TraceLog`.
    var mon_nof = spec::simplex_init<i64>(0, true, 1, false);
    var fl_off = trace_ir::TraceLog {};
    trace_ir::init_flight_ring(fl_off, 16, 1024, 16);
    fl_off.enabled = false;
    spec::simplex_reset(mon_nof, fl_off);
    if fl_off.enabled {
        print("FAIL T1.4 reset re-enabled flight when freeze_on_trip=false\n");
        return false;
    }

    // 5. Prove `SimplexMonitor<S>` is a fixed-size POD value struct (allowed directly inside `par for`!)
    //    AND verify nested-function capture + rapid 64-call storm produces 0 corrupt outputs!
    var pod_ok: i64[64] = [0; 64];
    par for i in 0..64 {
        let wmon = spec::simplex_init<i64>(1000 + i, true, 1, true);
        pod_ok[i] = if wmon.breaker == 0 && wmon.safe_default == 1000 + i { 1 } else { 0 };
    }
    for i in 0..64 {
        if pod_ok[i] != 1 { print("FAIL T1.5 par POD check at ", i, "\n"); return false; }
    }
    var smon = spec::simplex_init<i64>(777, true, 1, true);
    var sfl = trace_ir::TraceLog {};
    trace_ir::init_flight_ring(sfl, 16, 1024, 16);
    let bias: i64 = 1000;
    fn biased_safe(x: i64) -> i64 = x + bias;
    for i in 0..64 {
        let ov, used_fast = spec::simplex_step(smon, sfl, "storm", "bad_cand", i,
                                               fast_step_bad, inv_monotonic, biased_safe);
        if ov != i + 1000 || used_fast { print("FAIL T1.5 storm corrupt at ", i, "\n"); return false; }
    }
    if !spec::simplex_is_degraded(smon) || sfl.enabled ||
       spec::simplex_calls(smon) != 64 || metrics::counter_get(smon.fallbacks) != 64 ||
       metrics::counter_get(smon.faults) != 1 || metrics::counter_get(smon.trips) != 1 ||
       trace_ir::event_count(sfl) != 1 {
        print("FAIL T1.5 storm counters\n");
        return false;
    }
    return true;
}

fn test_hostile_profile_over_fs_oracle() -> bool {
    // 1. Fail-closed anti-vacuity: 0 crashes / unfired sites MUST fail `fs_verify_hostile`!
    var s0 = sim::Sim {};
    sim::init_seed(s0, 54001, 10000);
    var fs0 = fs_oracle::SimPosixFs {};
    assert(fs_oracle::sim_posix_dev_open(fs0, 65536));
    let prof = sim::hostile_profile_default();
    fs_oracle::fs_enable_hostile(fs0, s0, prof);
    if fs_oracle::fs_verify_hostile(fs0, s0) {
        print("FAIL T2.1 vacuous hostile_verify passed with 0 faults/crashes\n");
        return false;
    }
    // Unregistered direct `sim::hostile_verify` MUST also fail closed even if `min_crashes` is met!
    var s_unreg = sim::Sim {};
    sim::init_seed(s_unreg, 54005, 1000);
    if sim::hostile_verify(s_unreg, prof, 20) {
        print("FAIL T2.1b unregistered hostile_verify passed vacuously\n");
        return false;
    }

    // 2. Disabled profile (`hostile_profile_off`) injects 0 EIOs and passes cleanly.
    var s_off = sim::Sim {};
    sim::init_seed(s_off, 54002, 10000);
    var fs_off = fs_oracle::SimPosixFs {};
    assert(fs_oracle::sim_posix_dev_open(fs_off, 65536));
    fs_oracle::fs_enable_hostile(fs_off, s_off, sim::hostile_profile_off());
    let wr_off = ::bio_write(fs_off, s_off, 0, "CLEAN");
    let fs_ok_off = ::bio_fsync(fs_off, s_off);
    if !storage_sim::io_ok(wr_off) || !storage_sim::io_ok(fs_ok_off) ||
       !fs_oracle::fs_verify_hostile(fs_off, s_off) {
        print("FAIL T2.2 disabled hostile profile\n");
        return false;
    }

    // 3. Full hostile-world run over `SimPosixFs`: >=10 SIGKILL crashes + EIO write/fsync + drop_size + clock jumps.
    var s = sim::Sim {};
    sim::init_seed(s, 54003, 50000);
    var cur_fs = fs_oracle::SimPosixFs {};
    assert(fs_oracle::sim_posix_dev_open(cur_fs, 65536));
    fs_oracle::fs_enable_hostile(cur_fs, s, prof);

    var committed_ver: i64 = 0;
    var tmp_buf: u8[>..] = [];
    for step in 0..300 {
        // Exercise `bio_write` / `bio_fsync` hostile EIO injection (retriable storage I/O).
        let _ = ::bio_write(cur_fs, s, (step % 16) * 16, "BLOCK_DATA_01234");
        let _ = ::bio_fsync(cur_fs, s);

        // Proper POSIX atomic publish: `create(tmp) -> write -> fsync(tmp) -> rename(tmp, state) -> dir_fsync`.
        let nxt_ver = committed_ver + 1;
        tmp_buf.clear();
        format(tmp_buf, "v=", nxt_ver);
        let t_ino = fs_oracle::fs_create(cur_fs, "state.tmp");
        let _ = fs_oracle::fs_pwrite(cur_fs, t_ino, 0, tmp_buf[..]);
        let _ = fs_oracle::fs_fsync(cur_fs, t_ino);
        let _ = fs_oracle::fs_rename(cur_fs, "state.tmp", "state.bin");
        fs_oracle::fs_dir_fsync(cur_fs);
        committed_ver = nxt_ver;

        // Also plant a fresh per-step un-dir-fsynced volatile file AFTER `fs_dir_fsync` that MUST be wiped by crash recovery.
        let vname = str("vol_", step, ".tmp");
        let v_ino = fs_oracle::fs_create(cur_fs, vname[..]);
        let _ = fs_oracle::fs_pwrite(cur_fs, v_ino, 0, "UNSYNCED");

        if fs_oracle::fs_hostile_crash_in_place(cur_fs, s) {
            var read_v: u8[>..] = [];
            if !fs_oracle::fs_read_all(cur_fs, "state.bin", read_v) || read_v[..] != tmp_buf[..] {
                print("FAIL T2.3 durable state lost after crash #", cur_fs.hostile_crashes, "\n");
                return false;
            }
            var vol_v: u8[>..] = [];
            if fs_oracle::fs_read_all(cur_fs, vname[..], vol_v) {
                print("FAIL T2.3 unsynced volatile file survived crash\n");
                return false;
            }
        }
    }
    if cur_fs.hostile_crashes < 10 || cur_fs.hostile_eio_writes == 0 ||
       cur_fs.hostile_eio_fsyncs == 0 || cur_fs.hostile_clock_jumps == 0 || s.now_ms <= 0 {
        print("FAIL T2.3 counters crashes=", cur_fs.hostile_crashes,
              " eio_w=", cur_fs.hostile_eio_writes, " eio_f=", cur_fs.hostile_eio_fsyncs,
              " clk=", cur_fs.hostile_clock_jumps, " now=", s.now_ms, "\n");
        return false;
    }
    if !fs_oracle::fs_verify_hostile(cur_fs, s) {
        print("FAIL T2.3 fs_verify_hostile returned false after full hostile run\n");
        return false;
    }

    // 4. `fs_hostile_crash_step(..., force=true)` + `fdatasync` size-drop + `fs_init` clears stale hostile state!
    var s4 = sim::Sim {};
    sim::init_seed(s4, 54004, 10000);
    var fs4 = fs_oracle::SimPosixFs {};
    fs_oracle::fs_init(fs4);
    let drop_prof = sim::HostileProfile {
        enabled: true, crash_ppm: 1000000, drop_size_ppm: 1000000,
        eio_write_ppm: 0, eio_fsync_ppm: 0, clock_jump_ppm: 0,
        min_crashes: 1, max_clock_jump_ms: 0,
    };
    fs_oracle::fs_enable_hostile(fs4, s4, drop_prof);
    let w_ino = fs_oracle::fs_create(fs4, "wal.log");
    fs_oracle::fs_dir_fsync(fs4);
    let _ = fs_oracle::fs_pwrite(fs4, w_ino, 0, "UNFLUSHED_EXTEND");
    let _ = fs_oracle::fs_fdatasync(fs4, w_ino, false);
    var rec4 = fs_oracle::SimPosixFs {};
    if !fs_oracle::fs_hostile_crash_step(fs4, s4, rec4, true) || rec4.hostile_crashes != 1 {
        print("FAIL T2.4 force crash step\n");
        return false;
    }
    var wal_out: u8[>..] = [];
    if !fs_oracle::fs_read_all(rec4, "wal.log", wal_out) || wal_out.len != 0 {
        print("FAIL T2.4 fdatasync size-drop did not truncate dirty size\n");
        return false;
    }
    if !fs_oracle::fs_verify_hostile(rec4, s4) {
        print("FAIL T2.4 drop_prof verify failed\n");
        return false;
    }
    fs_oracle::fs_init(rec4);
    if rec4.hostile.enabled || rec4.hostile_crashes != 0 || rec4.bio_ino != -1 {
        print("FAIL T2.4 fs_init leaked stale hostile state\n");
        return false;
    }
    return true;
}

fn test_endive_drift_bidirectional() -> bool {
    var det = gfork_tla::EndiveDriftDetector {};
    gfork_tla::endive_drift_init(det);
    var flight = trace_ir::TraceLog {};
    trace_ir::init_flight_ring(flight, 64, 4096, 64);

    // Fail-closed: empty finalize & empty predicate rejected.
    if gfork_tla::endive_drift_add_pred(det, "") >= 0 || gfork_tla::endive_drift_finalize_staging(det) {
        print("FAIL T3.1 fail-closed empty\n");
        return false;
    }
    let p0 = gfork_tla::endive_drift_add_pred(det, "NonNegativeBalance"); // always true in staging
    let p1 = gfork_tla::endive_drift_add_pred(det, "IsLeader");           // implies HasQuorum
    let p2 = gfork_tla::endive_drift_add_pred(det, "HasQuorum");          // true whenever p1 true
    let p3 = gfork_tla::endive_drift_add_pred(det, "NeverSeenInStaging"); // never true -> vacuous LHS pruned!
    let p4 = gfork_tla::endive_drift_add_pred(det, "VolatileFlag");       // flips freely
    if p0 != 0 || p1 != 1 || p2 != 2 || p3 != 3 || p4 != 4 ||
       gfork_tla::endive_drift_add_pred(det, "IsLeader") >= 0 {
        print("FAIL T3.1 add_pred indices/dup\n");
        return false;
    }
    // Unsealed production check returns 0 (fail-closed until sealed).
    if gfork_tla::endive_drift_check(det, 0, flight, "prod") != 0 {
        print("FAIL T3.1 unsealed check\n");
        return false;
    }

    // Staging observations:
    // S0: p0=1, p1=0, p2=0, p3=0, p4=0 -> 0x01
    // S1: p0=1, p1=1, p2=1, p3=0, p4=1 -> 0x17
    // S2: p0=1, p1=0, p2=1, p3=0, p4=1 -> 0x15
    // S3: p0=1, p1=1, p2=1, p3=0, p4=0 -> 0x07 (refutes p1 => p4 while preserving p1 => p2!)
    assert(gfork_tla::endive_drift_observe_staging(det, 0x01));
    if gfork_tla::endive_drift_add_pred(det, "MidStaging") >= 0 {
        print("FAIL T3.1 mid-staging add_pred allowed\n");
        return false;
    }
    assert(gfork_tla::endive_drift_observe_staging(det, 0x17));
    assert(gfork_tla::endive_drift_observe_staging(det, 0x15));
    assert(gfork_tla::endive_drift_observe_staging(det, 0x07));
    assert(gfork_tla::endive_drift_finalize_staging(det));
    // Further staging writes/adds rejected after seal.
    if gfork_tla::endive_drift_observe_staging(det, 0x1F) || gfork_tla::endive_drift_add_pred(det, "Late") >= 0 {
        print("FAIL T3.1 post-seal mutation allowed\n");
        return false;
    }

    // Export Z3/Houdini proposals: must contain `INV NonNegativeBalance` and `IMP IsLeader => HasQuorum`,
    // and MUST NOT contain vacuous `NeverSeenInStaging =>` or redundant `=> NonNegativeBalance`.
    var props: u8[>..] = [];
    let n_props = gfork_tla::endive_drift_export_proposals(det, props);
    if n_props < 2 || find(props[..], "INV NonNegativeBalance") < 0 ||
       find(props[..], "IMP IsLeader => HasQuorum") < 0 ||
       find(props[..], "NeverSeenInStaging =>") >= 0 ||
       find(props[..], "=> NonNegativeBalance") >= 0 {
        print("FAIL T3.2 proposals:\n", props[..], "\n");
        return false;
    }

    // Clean production samples: 0 alerts, 0 flight events!
    if gfork_tla::endive_drift_check(det, 0x01, flight, "prod") != 0 ||
       gfork_tla::endive_drift_check(det, 0x17, flight, "prod") != 0 ||
       det.drift_alerts != 0 || trace_ir::event_count(flight) != 0 {
        print("FAIL T3.3 false positive on clean prod\n");
        return false;
    }

    // Production drift #1: unary invariant `NonNegativeBalance` broken!
    let v_u = gfork_tla::endive_drift_check(det, 0x00, flight, "prod_node");
    if v_u != 1 || det.drift_alerts != 1 || trace_ir::event_count(flight) != 1 {
        print("FAIL T3.4 unary drift v=", v_u, " alerts=", det.drift_alerts, "\n");
        return false;
    }
    let dev0 = trace_ir::event_at(flight, 0);
    if trace_ir::span_str(flight.pool[..], dev0.peer_off, dev0.peer_len) != "endive_drift" ||
       trace_ir::span_str(flight.pool[..], dev0.label_off, dev0.label_len) != "drift:NonNegativeBalance" {
        print("FAIL T3.4 unary flight label\n");
        return false;
    }

    // Production drift #2: implication `IsLeader => HasQuorum` broken (`p0=1, p1=1, p2=0`)!
    let v_i = gfork_tla::endive_drift_check(det, 0x03, flight, "prod_node");
    if v_i != 4 || det.drift_alerts != 2 || trace_ir::event_count(flight) != 2 {
        print("FAIL T3.5 implication drift v=", v_i, "\n");
        return false;
    }
    let dev1 = trace_ir::event_at(flight, 1);
    if trace_ir::span_str(flight.pool[..], dev1.label_off, dev1.label_len) != "drift:HasQuorum" {
        print("FAIL T3.5 imp flight label\n");
        return false;
    }

    // Production drift #3: multi-predicate drift (`p0=0, p1=1, p2=0` -> breaks `P0` + `P1=>P2` = 0x05)!
    let v_m = gfork_tla::endive_drift_check(det, 0x02, flight, "prod_node");
    if v_m != 0x05 || det.drift_alerts != 3 || trace_ir::event_count(flight) != 3 {
        print("FAIL T3.5b multi-pred drift v=", v_m, "\n");
        return false;
    }
    let dev2 = trace_ir::event_at(flight, 2);
    if trace_ir::span_str(flight.pool[..], dev2.label_off, dev2.label_len) != "drift:NonNegativeBalance(+1)" {
        print("FAIL T3.5b multi-pred flight label\n");
        return false;
    }

    // Bidirectional bridge from `ParamProtocol` (LockServer): bit 0 (`Prov_LockImpliesNoSem`) is staging-stable;
    // distractors (bits 1..3) are refuted!
    var proto = gfork_tla::ParamProtocol {};
    gfork_tla::make_flagship_param_protocol(proto, gfork_tla::PROTO_LOCK_SERVER, false);
    var pdet = gfork_tla::EndiveDriftDetector {};
    if !gfork_tla::endive_drift_from_protocol(proto, pdet) || pdet.baseline_mask != 1 {
        print("FAIL T3.6 protocol bridge mask=", pdet.baseline_mask, "\n");
        return false;
    }
    let pv = gfork_tla::endive_drift_check(pdet, 0, flight, "lock_srv");
    if pv != 1 || pdet.drift_alerts != 1 {
        print("FAIL T3.6 protocol drift detect\n");
        return false;
    }

    // 7. Edge cases: 64 predicates (bit 63), 65th rejected, bits above n_preds ignored, multi-word protocol (n_words=2),
    //    and malformed `n_reach_states > n_words * 64` rejected fail-closed!
    var det64 = gfork_tla::EndiveDriftDetector {};
    gfork_tla::endive_drift_init(det64);
    for i in 0..64 {
        if gfork_tla::endive_drift_add_pred(det64, str("P", i)[..]) != i {
            print("FAIL T3.7 64-pred add at ", i, "\n");
            return false;
        }
    }
    if gfork_tla::endive_drift_add_pred(det64, "P64") >= 0 {
        print("FAIL T3.7 65th pred accepted\n");
        return false;
    }
    let bit63: u64 = (1 as u64) << 63;
    assert(gfork_tla::endive_drift_observe_staging(det64, bit63));
    assert(gfork_tla::endive_drift_finalize_staging(det64));
    if gfork_tla::endive_drift_check(det64, bit63, flight, "p64") != 0 ||
       gfork_tla::endive_drift_check(det64, 0, flight, "p64") != bit63 {
        print("FAIL T3.7 bit 63 drift check\n");
        return false;
    }
    // Unused high bits in `prod_obs_mask` must not cause false positives on 5-pred `det`.
    if gfork_tla::endive_drift_check(det, 0xFFFFFFFFFFFFFF01, flight, "hi_bits") != 0 {
        print("FAIL T3.7 high bits caused false drift\n");
        return false;
    }
    // Multi-word `ParamProtocol` (`n_reach_states = 70`, `n_words = 2`): state 69 breaks pred 1 while pred 0 holds on all 70.
    var mw_p = gfork_tla::ParamProtocol {};
    gfork_tla::param_protocol_clear(mw_p);
    gfork_tla::add_pcand(mw_p, "Always70", "true", true);
    gfork_tla::add_pcand(mw_p, "FailsAt69", "false", false);
    mw_p.n_reach_states = 70;
    mw_p.n_words = 2;
    mw_p.cand_bits.resize(4, 0);
    for st in 0..70 {
        gfork_tla::bv_set_bit(mw_p.cand_bits[..], 0, 2, st);
        if st < 69 { gfork_tla::bv_set_bit(mw_p.cand_bits[..], 1, 2, st); }
    }
    var mw_d = gfork_tla::EndiveDriftDetector {};
    if !gfork_tla::endive_drift_from_protocol(mw_p, mw_d) || mw_d.baseline_mask != 1 {
        print("FAIL T3.7 multi-word protocol bridge\n");
        return false;
    }
    // Malformed `n_reach_states > n_words * 64` MUST fail closed (no OOB)!
    mw_p.n_reach_states = 129;
    if gfork_tla::endive_drift_from_protocol(mw_p, mw_d) {
        print("FAIL T3.7 malformed n_reach_states accepted\n");
        return false;
    }
    return true;
}

fn build_signed_standby_bin(bin_out: u8[>..]&, pol_out: cert_admit::CertAdmitPolicy&) -> bool {
    var priv: u8[>..] = [];
    var pub:  u8[>..] = [];
    if tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, priv, pub) != 1 { return false; }
    let text_b = "\x55\x48\x89\xE5\xB8\x2A\x00\x00\x00\x5D\xC3\x90\x90\x90\x90\x90";
    var text_hex: u8[>..] = [];
    blake3::hash_hex(text_b, text_hex);
    var sl_hex: u8[>..] = [];
    blake3::hash_hex("gfork.s3dr.standby.spec_lock.v1", sl_hex);
    var rcpt_hex: u8[>..] = [];
    blake3::hash_hex("gfork.s3dr.standby.rcpt.v1", rcpt_hex);

    var ci = cert_admit::CertInfo { .. };
    ci.schema.append("gfork.cert.v1");
    ci.verdict.append("PASS");
    ci.mode.append("full");
    ci.text_blake3.append(text_hex[..]);
    ci.spec_lock_blake3.append(sl_hex[..]);
    ci.hardened_spec_lock.append(sl_hex[..]);
    ci.claims_receipt_blake3.append(rcpt_hex[..]);
    ci.cas_merkle_root.append(rcpt_hex[..]);
    ci.asm_verify_blake3.append(cert_admit::CERT_ZERO_HEX64);
    ci.model_mmr_blake3.append(cert_admit::CERT_ZERO_HEX64);
    ci.fp_contract.append("off");
    cert_admit::derive_cert_dice_cdi(ci, ci.dice_cdi_blake3);

    var sign_in: u8[>..] = [];
    format(sign_in, "gfork.cert.v1\n", ci.dice_cdi_blake3[..]);
    var sig_raw: u8[>..] = [];
    if !tls_crypto::jws_sign(tls_crypto::JwsAlg.Ed25519, priv[..], sign_in[..], sig_raw) { return false; }
    ci.sig_alg.append("Ed25519");
    base64::encode(ci.sig_b64, sig_raw[..]);

    var cert_json: u8[>..] = [];
    cert_admit::format_cert_json(ci, cert_json);
    cert_admit::build_synthetic_elf64_cert_bin(text_b, cert_json[..], bin_out);

    pol_out.trusted_pub_pem.clear();
    pol_out.trusted_pub_pem.append(pub[..]);
    pol_out.expected_spec_lock.clear();
    pol_out.expected_spec_lock.append(sl_hex[..]);
    pol_out.expected_cas_root.clear();
    pol_out.expected_cas_root.append(rcpt_hex[..]);
    pol_out.require_signature = true;
    return true;
}

fn test_s3_dr_admission_gate() -> bool {
    var s = sim::Sim {};
    sim::init_seed(s, 54010, 100000);
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    let ccfg = gfork_core::CoreConfig { wal_zone_bytes: 4096 * 32, .. };
    assert(gfork_core::open_sim(core, dev, s, ccfg));
    var kv = gfork_kv::GforkKV {};
    let kcfg = gfork_kv::KvConfig { durability: gfork_kv::Durability.QuorumSync, ordered: true, .. };
    gfork_kv::kv_reset_mem(kv, kcfg);
    for i in 0..20 {
        let _, ok = gfork_kv::kv_put(kv, core, dev, s, str("dr_k:", i)[..], str("dr_v:", i)[..]);
        assert(ok);
    }
    assert(gfork_kv::kv_flush_cold(kv, core, dev, s, true));

    var store = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(store, 54010, storage_sim::SimS3Faults {});
    let signer, ok_sig = tls_crypto::ed25519_signer_generate();
    defer tls_crypto::ed25519_signer_zeroize(signer);
    var aead = s3_dr::AeadCfg { enabled: tls_crypto::available() != 0, tenant_id: 54, epoch: 1 };
    for i in 0..32 { aead.key32[i] = (0x54 + i) as! u8; }
    var man = s3_dr::DrManifest {};
    assert(ok_sig && s3_dr::backup_to_s3(core, dev, s, store, signer, aead, "dr-admit", time::wall_from_sec(1700000000), man));

    var valid_bin: u8[>..] = [];
    var pol = cert_admit::CertAdmitPolicy { .. };
    assert(build_signed_standby_bin(valid_bin, pol));

    // 1. Unsigned stub standby binary MUST be rejected BEFORE touching `core` or `lh.ready`!
    var core_bad = gfork_core::GforkCore {};
    var dev_bad = storage_sim::SimBlockDev {};
    assert(gfork_core::open_sim(core_bad, dev_bad, s, ccfg));
    let tail_before = core_bad.bounds.tail;
    var lh_bad = s3_dr::LazyDrHandle {};
    var err_bad: u8[>..] = [];
    if s3_dr::open_lazy_restore(lh_bad, core_bad, dev_bad, s, store, signer, aead, "dr-admit", man.max_lsn,
                                "unsigned_standby_stub", pol, err_bad) {
        print("FAIL T4.1 unsigned standby admitted!\n");
        return false;
    }
    if lh_bad.ready || err_bad.len == 0 || core_bad.bounds.tail != tail_before {
        print("FAIL T4.1 dirty state after rejection\n");
        return false;
    }

    // 2. Tampered `.text` (1-byte flip in signed standby binary) MUST fail closed!
    var tampered_text = copy(valid_bin);
    tampered_text[64] ^= 0x01;
    if s3_dr::open_lazy_restore(lh_bad, core_bad, dev_bad, s, store, signer, aead, "dr-admit", man.max_lsn,
                                tampered_text[..], pol, err_bad) || lh_bad.ready || err_bad.len == 0 {
        print("FAIL T4.2 tampered .text standby admitted!\n");
        return false;
    }

    // 3. Wrong pinned Ed25519 key MUST fail closed!
    var bad_pol = cert_admit::CertAdmitPolicy { .. };
    var other_priv: u8[>..] = [];
    var other_pub: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, other_priv, other_pub) == 1);
    bad_pol.trusted_pub_pem.append(other_pub[..]);
    bad_pol.require_signature = true;
    if s3_dr::open_lazy_restore(lh_bad, core_bad, dev_bad, s, store, signer, aead, "dr-admit", man.max_lsn,
                                valid_bin[..], bad_pol, err_bad) || lh_bad.ready || err_bad.len == 0 {
        print("FAIL T4.3 wrong-key standby admitted!\n");
        return false;
    }

    // 3b. Policy with `require_signature=false` MUST fail closed (no unsigned self-forged bypass!).
    var weak_pol = cert_admit::CertAdmitPolicy { .. };
    weak_pol.trusted_pub_pem.append(pol.trusted_pub_pem[..]);
    weak_pol.require_signature = false;
    if s3_dr::open_lazy_restore(lh_bad, core_bad, dev_bad, s, store, signer, aead, "dr-admit", man.max_lsn,
                                valid_bin[..], weak_pol, err_bad) || lh_bad.ready || err_bad.len == 0 {
        print("FAIL T4.3b require_signature=false bypass admitted!\n");
        return false;
    }

    // 3c. Valid cert + nonexistent S3 branch fails cleanly (`!lh.ready`, `admit_err` stays empty!).
    if s3_dr::open_lazy_restore(lh_bad, core_bad, dev_bad, s, store, signer, aead, "no-such-branch", man.max_lsn,
                                valid_bin[..], pol, err_bad) || lh_bad.ready || err_bad.len != 0 {
        print("FAIL T4.3c valid cert + missing branch state\n");
        return false;
    }

    // 4. Valid Ed25519-signed + DICE* CDI standby binary passes admission AND hydrates data cleanly!
    var core_ok = gfork_core::GforkCore {};
    var dev_ok = storage_sim::SimBlockDev {};
    assert(gfork_core::open_sim(core_ok, dev_ok, s, ccfg));
    var lh_ok = s3_dr::LazyDrHandle {};
    var err_ok: u8[>..] = [];
    if !s3_dr::open_lazy_restore(lh_ok, core_ok, dev_ok, s, store, signer, aead, "dr-admit", man.max_lsn,
                                 valid_bin[..], pol, err_ok) {
        print("FAIL T4.4 valid standby rejected: ", err_ok[..], "\n");
        return false;
    }
    if !lh_ok.ready || err_ok.len != 0 {
        print("FAIL T4.4 post-admit state\n");
        return false;
    }
    var got: u8[>..] = [];
    let found, gok = s3_dr::lazy_get(lh_ok, store, 1, "dr_k:12", got);
    if !gok || !found || got[..] != "dr_v:12" {
        print("FAIL T4.4 lazy_get mismatch\n");
        return false;
    }
    return true;
}

fn main() {
    var ok_all = true;
    let r1 = test_simplex_monitor_and_counters();
    print("1. SimplexMonitor<S>+Counters+ParFor: ", if r1 { "PASS" } else { "FAIL" }, "\n");
    if !r1 { ok_all = false; }

    let r2 = test_hostile_profile_over_fs_oracle();
    print("2. HostileProfile+SimPosixFs(>=10xSIGKILL): ", if r2 { "PASS" } else { "FAIL" }, "\n");
    if !r2 { ok_all = false; }

    let r3 = test_endive_drift_bidirectional();
    print("3. EndiveDrift(Bidirectional+ParamProto): ", if r3 { "PASS" } else { "FAIL" }, "\n");
    if !r3 { ok_all = false; }

    let r4 = test_s3_dr_admission_gate();
    print("4. S3-DR AdmissionGate(CertAdmit): ", if r4 { "PASS" } else { "FAIL" }, "\n");
    if !r4 { ok_all = false; }

    if !ok_all { exit(1); }
    print("ALL 54A-SIMPLEX-RV-DRIFT TESTS PASSED (4/4)\n");
}
