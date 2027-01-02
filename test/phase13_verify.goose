// Phase 13 verification suite (Beyond-TLA Self-Verification):
//   L1: par.h rejects non-local `return ... from` escaping `par for`
//   L2: Z3 proves struct field invariants & QF_ABV fixed array contracts + --contracts=prove|check|off
//   L3: TLA+ @sometimes reachability, LOCAL, ACTION_CONSTRAINT, POSTCONDITION
//   L4: stdlib/linearize.goose (linearizable + non-linearizable + ASCII timeline)
//       + sim::sometimes + P-style bounded-time liveness monitors
import std;
import os;
import proc;
import fs;
import sim;
import linearize;
import test;

// ---- L2: Struct field & QF_ABV fixed array contracts (proved by Z3!) ----
struct Range { lo: i64, hi: i64 }

pure fn range_step(r: Range) -> i64
    requires r.lo <= r.hi && r.lo >= 0 && r.hi < 1000000
    ensures result >= 0
{
    var cur = r;
    cur.hi += 1;
    return cur.hi - cur.lo;
}

pure fn array_roundtrip(i: i64, val: i64) -> i64
    requires i >= 0 && i < 8
    ensures result == val
{
    var a: i64[8] = [0; 8];
    a[i] = val;
    return a[i];
}

pure fn array_non_interfere(v1: i64, v2: i64) -> i64
    ensures result == v1 + v2
{
    var a: i64[4] = [0; 4];
    a[1] = v1;
    a[2] = v2;
    return a[1] + a[2];
}

// ---- L4: Sequential reference model for atomic register (kind 0=READ, 1=WRITE) ----
struct RegOp { kind: i64, arg: i64 }

pure fn reg_step(st: i64, op: RegOp) -> linearize::StepRes<i64, i64> {
    if op.kind == 0 {
        return linearize::StepRes<i64, i64> { next: st, res: st, ok: true };
    }
    return linearize::StepRes<i64, i64> { next: op.arg, res: 0, ok: true };
}
pure fn reg_eq(a: i64, b: i64) -> bool { return a == b; }
pure fn reg_hash(st: i64) -> u64 { return hash_mix(st as! u64); }
fn reg_fmt(op: RegOp, res: i64, indet: bool, out: u8[>..]&) {
    if op.kind == 0 { format(out, "READ()->", res); }
    else { format(out, "WRITE(", op.arg, ")"); }
    if indet { out.append("?"); }
}

fn test_linearizability(t: test::Suite&) {
    // 1. Concurrent linearizable history:
    //    c0: WRITE(10) [0..10]
    //    c1: READ() -> 10 [5..15]  (overlaps write, linearizes after WRITE(10))
    //    c2: READ() -> 0  [2..8]   (overlaps write, linearizes before WRITE(10))
    //    c1: WRITE(20) [16..25]
    //    c0: READ() -> 20 [20..30]
    var h1 = linearize::History<RegOp, i64> { .. };
    linearize::record(h1, 0, 0, 10, RegOp { kind: 1, arg: 10 }, 0);
    linearize::record(h1, 1, 5, 15, RegOp { kind: 0, arg: 0 }, 10);
    linearize::record(h1, 2, 2, 8, RegOp { kind: 0, arg: 0 }, 0);
    linearize::record(h1, 1, 16, 25, RegOp { kind: 1, arg: 20 }, 0);
    linearize::record(h1, 0, 20, 30, RegOp { kind: 0, arg: 0 }, 20);

    var order: i64[>..] = [];
    let ok1 = linearize::check(h1, 0, order, reg_step, reg_eq, reg_hash).linearizable;
    test::check(t, "linearizability_accepts_valid_concurrent_history", ok1 && order.len == 5);

    // 2. Non-linearizable stale-read history:
    //    c0: WRITE(10) [0..5]
    //    c1: READ() -> 10 [6..10]
    //    c2: READ() -> 0  [12..15]   (invoked strictly AFTER WRITE(10) returned!)
    var h2 = linearize::History<RegOp, i64> { .. };
    linearize::record(h2, 0, 0, 5, RegOp { kind: 1, arg: 10 }, 0);
    linearize::record(h2, 1, 6, 10, RegOp { kind: 0, arg: 0 }, 10);
    linearize::record(h2, 2, 12, 15, RegOp { kind: 0, arg: 0 }, 0);

    let ok2 = linearize::check(h2, 0, order, reg_step, reg_eq, reg_hash).linearizable;
    test::check(t, "linearizability_rejects_stale_read_history", !ok2);

    var tl: u8[>..] = [];
    linearize::format_timeline(h2, tl, reg_fmt);
    test::check(t, "linearizability_formats_ascii_timeline",
                test::contains(tl, "#0") && test::contains(tl, "#2") && test::contains(tl, "[0..5]"));
}

fn test_sim_sometimes_and_monitors(t: test::Suite&) {
    var s = sim::Sim { .. };
    sim::init_seed(s, 42, 100);
    sim::register_check(s, "pos_clock");
    sim::register_sometimes(s, "batch_ge_2");
    sim::register_sometimes(s, "never_happens");

    sim::monitor_expect(s, "req_ack", 50);
    sim::schedule(s, 10, 1, 1, 2);
    sim::schedule(s, 30, 1, 2, 0);

    var act: i64 = 0;
    var kind: i64 = 0;
    var payload: i64 = 0;
    while sim::next_event(s, act, kind, payload) {
        sim::check(s, "pos_clock", s.now_ms >= 0);
        if kind == 1 { sim::sometimes(s, "batch_ge_2", payload >= 2); }
        if kind == 2 { sim::monitor_satisfy(s, "req_ack"); }
    }
    test::check(t, "sim_verify_fired_passes", sim::verify_fired(s));
    test::check(t, "sim_monitor_satisfied_passes", sim::verify_monitors(s, true));
    test::check(t, "sim_sometimes_catches_unreached", !sim::verify_sometimes(s));

    // Satisfy the second sometimes property and verify monitors catch a deadline miss
    sim::sometimes(s, "never_happens", true);
    test::check(t, "sim_sometimes_passes_when_all_reached", sim::verify_sometimes(s));
    sim::monitor_expect(s, "stalled_op", 10);
    s.now_ms += 25;
    test::check(t, "sim_monitor_catches_timeout", !sim::verify_monitors(s, false));
}

fn test_compiler_l1_l2(t: test::Suite&, goose: const u8[:]) {
    // Run the in-file Z3 contracts at runtime too
    test::eq_i64(t, "z3_struct_field_runtime", range_step(Range { lo: 3, hi: 10 }), 8);
    test::eq_i64(t, "z3_qfabv_array_roundtrip", array_roundtrip(5, 99), 99);
    test::eq_i64(t, "z3_qfabv_non_interfere", array_non_interfere(11, 22), 33);

    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var tmp_dir: u8[>..] = [];
    fs::join(tmp_dir, td, "goose_phase13_tests");
    let _ = make_dir(tmp_dir);

    // 1. L1: par.h rejects non-local `return ... from` escaping `par for`
    var par_bad: u8[>..] = [];
    fs::join(par_bad, tmp_dir, "par_escape.goose");
    let _ = write_file(par_bad, "fn f() -> i64 {\n    par for i in 0..16 {\n        if i == 5 { return i from f; }\n    }\n    return -1;\n}\nfn main() { print(f()); }\n");
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let c_par = proc::run3(goose, "check", par_bad, out, err);
    test::check(t, "l1_par_for_rejects_nonlocal_return_from",
                c_par != 0 && test::contains(err, "cannot leave a par for"),
                str("code=", c_par, " err=", err));

    // 2. L2: --contracts=prove proves struct field, struct copy, & QF_ABV fixed array contracts (exits 0!)
    var z3_ok: u8[>..] = [];
    fs::join(z3_ok, tmp_dir, "z3_struct_arr_ok.goose");
    let _ = write_file(z3_ok, "struct Pair { lo: i64, hi: i64 }\npure fn span(lo: i64, hi: i64) -> i64\n    requires lo <= hi && lo >= 0 && hi < 1000\n    ensures result >= 1\n{\n    var p = Pair { lo: lo, hi: hi };\n    var q = p;\n    q.hi += 1;\n    return q.hi - q.lo;\n}\npure fn arr_rw(i: i64, v: i64) -> i64\n    requires i >= 0 && i < 4\n    ensures result == v\n{\n    var a: i64[4] = [0; 4];\n    a[i] = v;\n    return a[i];\n}\nfn main() {\n    print(span(1, 5), \" \", arr_rw(2, 7));\n}\n");
    out.clear(); err.clear();
    let z3_ok_s: const u8[:] = z3_ok;
    let c_prove = proc::run_args([goose, "check", "-O0", "--contracts=prove", "--contracts-report", z3_ok_s], out, err);
    test::check(t, "l2_contracts_prove_struct_and_qfabv_array",
                c_prove == 0 && test::contains(err, "ensures proved"),
                str("code=", c_prove, " out=", out, " err=", err));

    // 3. L2: --contracts=prove FAILS when an ensures cannot be proved
    var z3_bad: u8[>..] = [];
    fs::join(z3_bad, tmp_dir, "z3_unproved.goose");
    let _ = write_file(z3_bad, "fn bad(x: i64) -> i64\n    ensures result > 0\n{\n    return x;\n}\nfn main() { print(bad(1)); }\n");
    out.clear(); err.clear();
    let z3_bad_s: const u8[:] = z3_bad;
    let c_fail = proc::run_args([goose, "check", "-O0", "--contracts=prove", z3_bad_s], out, err);
    test::check(t, "l2_contracts_prove_rejects_unproved",
                c_fail != 0 && test::contains(err, "contracts=prove"),
                str("code=", c_fail, " err=", err));

    // 4. L2: --contracts=off drops runtime check
    out.clear(); err.clear();
    let c_off = proc::run_args([goose, "run", "--no-cache", "--contracts=off", z3_bad_s], out, err);
    test::check(t, "l2_contracts_off_elides_check", c_off == 0,
                str("code=", c_off, " err=", err));

    let _ = fs::remove_tree(tmp_dir);
}

fn main() {
    let av = args();
    var goose: u8[>..] = [];
    if av.len > 1 { goose.append(av[1]); } else { goose.append("build_win/goose.exe"); }

    var t = test::begin();
    test_linearizability(t);
    test_sim_sometimes_and_monitors(t);
    test_compiler_l1_l2(t, goose);
    let rc = test::finish(t, "phase13");
    if rc != 0 { exit(rc); }
}
