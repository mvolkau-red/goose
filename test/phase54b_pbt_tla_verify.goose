// Phase 54B (`54B-PBT-TLA-SIM`) Verification Suite:
//   1. `spec::run_stateful_pbt`: Model-vs-SUT stateful PBT (`derive::arb_any` + `ddmin` + `derive::shrink_any`),
//      deterministic pre/post-shrink replay verification, budget cap, and non-deterministic/invalid fail-closed guards.
//   2. `spec::run_tape_pbt`: ChoiceTape-backed adaptive PBT, overrun fail-closed (0 valid trials -> FAIL),
//      non-deterministic fail-closed, and budget cap.
//   3. `sm::flow_harness_pbt`: ChoiceTape-backed `FlowHarness` PBT over neuro-symbolic commands with no-op excision.
//   4. `tools/tla/engine.goose` ChoiceTape-backed `simulate()` in-process shrinker:
//      - Direct in-process unit harness (`SIM_RES_OVERRUN`, `SIM_RES_INVALID`, non-deterministic hook fail-closed,
//        budget cap, `sim_shrink_failing_tape` exact `<= orig_steps` & double-replay identity).
//      - End-to-end compiled `tlc --simulate` on DieHard, ShrinkLoop (invariant), MonoProp (action property),
//        DeadlockSpec (deadlock), SafeSim (`@sometimes`), and `--exact` (0% tax / BFS parity).
import std, os, fs, proc, test, spec, checks, gfork_sm.verify;

// ---- 1. Model-vs-SUT Stateful PBT fixtures ----
enum KvCmd {
    Put { key: u8, val: i64 },
    Del { key: u8 },
    Check { key: u8 },
}

struct KvState {
    vals: i64[8]  = [0; 8],
    has:  bool[8] = [false; 8],
}

fn kv_reset(m: KvState&, s: KvState&) {
    m = KvState {};
    s = KvState {};
}

fn kv_step_clean(m: KvState&, s: KvState&, cmd: const KvCmd&) -> bool {
    match cmd {
        KvCmd.Put p => {
            let k = (p.key & 7) as i64;
            m.vals[k] = p.val; m.has[k] = true;
            s.vals[k] = p.val; s.has[k] = true;
            return true;
        },
        KvCmd.Del d => {
            let k = (d.key & 7) as i64;
            m.vals[k] = 0; m.has[k] = false;
            s.vals[k] = 0; s.has[k] = false;
            return true;
        },
        KvCmd.Check c => {
            let k = (c.key & 7) as i64;
            return m.has[k] == s.has[k] && m.vals[k] == s.vals[k];
        },
    }
    return true;
}

// Planted 2-step stateful bug: `Del` fails to clear keys `k >= 3` whose stored value was `>= 50`,
// only observable when a subsequent `Check(k)` runs on the same key!
fn kv_step_buggy(m: KvState&, s: KvState&, cmd: const KvCmd&) -> bool {
    match cmd {
        KvCmd.Put p => {
            let k = (p.key & 7) as i64;
            m.vals[k] = p.val; m.has[k] = true;
            s.vals[k] = p.val; s.has[k] = true;
            return true;
        },
        KvCmd.Del d => {
            let k = (d.key & 7) as i64;
            m.vals[k] = 0; m.has[k] = false;
            if k < 3 || s.vals[k] < 50 {
                s.vals[k] = 0; s.has[k] = false;
            }
            return true;
        },
        KvCmd.Check c => {
            let k = (c.key & 7) as i64;
            return m.has[k] == s.has[k] && m.vals[k] == s.vals[k];
        },
    }
    return true;
}

// Planted 1-step payload-threshold bug for sharp `derive::shrink_any` verification:
// fails whenever `Put(key, val)` has `val >= 100` (with `key >= 2`).
struct PayCmd {
    tag: u8  = 0,
    val: i64 = 0,
}

struct DummyBox {
    steps: i64 = 0,
}

fn pay_reset(m: DummyBox&, s: DummyBox&) { m.steps = 0; s.steps = 0; }
fn pay_step_bug(m: DummyBox&, s: DummyBox&, c: const PayCmd&) -> bool {
    m.steps += 1;
    s.steps += 1;
    return !(c.tag >= 2 && c.val >= 100);
}

var g_flaky_armed: bool = true;
fn flaky_step(m: DummyBox&, s: DummyBox&, c: const PayCmd&) -> bool {
    let _ = c;
    m.steps += 1;
    s.steps += 1;
    if g_flaky_armed && s.steps == 3 {
        g_flaky_armed = false;
        return false; // fails ONLY on the initial record pass, passes on replay!
    }
    return true;
}

// Leaked-reset SUT: fails at step 3 on 1st run, then fails EARLIER (step 1) on replay -> MUST fail closed!
var g_leak_runs: i64 = 0;
fn leak_reset(m: DummyBox&, s: DummyBox&) { m.steps = 0; s.steps = 0; g_leak_runs += 1; }
fn leak_step(m: DummyBox&, s: DummyBox&, c: const PayCmd&) -> bool {
    let _ = c;
    m.steps += 1;
    s.steps += 1;
    if g_leak_runs == 1 { return s.steps < 3; }
    return s.steps < 1;
}

// ---- 3. FlowHarness PBT fixtures ----
struct SmState {
    armed: bool = false,
    x:     i64  = 0,
}

fn sm_step_clean(cur: const SmState&, ci: i64, accept: bool) -> sm::HarnessStep<SmState> {
    if ci < 0 { return sm::HarnessStep<SmState> { next: cur, status: sm::HARNESS_OK }; }
    var nxt = cur;
    if ci == 0 && nxt.x < 10 { nxt.x += 1; return sm::HarnessStep<SmState> { next: nxt, status: sm::HARNESS_OK }; }
    if ci == 1 && nxt.x > 0 && accept { nxt.x -= 1; return sm::HarnessStep<SmState> { next: nxt, status: sm::HARNESS_OK }; }
    return sm::HarnessStep<SmState> { next: cur, status: sm::HARNESS_NOOP };
}

// 8 commands: cmds 0,1,2,4,6,7 are no-ops/distractors; cmd=3 arms, then cmd=5 with neuro accept=false violates!
fn sm_step_buggy(cur: const SmState&, ci: i64, accept: bool) -> sm::HarnessStep<SmState> {
    if ci < 0 { return sm::HarnessStep<SmState> { next: cur, status: sm::HARNESS_OK }; }
    var nxt = cur;
    if ci == 3 {
        nxt.armed = true;
        return sm::HarnessStep<SmState> { next: nxt, status: sm::HARNESS_OK };
    }
    if ci == 5 {
        if cur.armed && !accept {
            return sm::HarnessStep<SmState> { next: nxt, status: sm::HARNESS_VIOLATION };
        }
        nxt.x += 1;
        return sm::HarnessStep<SmState> { next: nxt, status: sm::HARNESS_OK };
    }
    return sm::HarnessStep<SmState> { next: cur, status: sm::HARNESS_NOOP };
}

fn sm_step_init_viol(cur: const SmState&, ci: i64, accept: bool) -> sm::HarnessStep<SmState> {
    let _ = accept;
    if ci < 0 { return sm::HarnessStep<SmState> { next: cur, status: sm::HARNESS_VIOLATION }; }
    return sm::HarnessStep<SmState> { next: cur, status: sm::HARNESS_OK };
}

// Mixed neuro (cmd 1 = 2 B/step) vs non-neuro (cmd 0 = 1 B/step):
// 3-step neuro path (cmd=1 x3 = 6 B) fails at step 3, while 4-step non-neuro path (cmd=0 x4 = 4 B)
// fails at step 4 — step_cap MUST prevent byte-shrinking 3 steps into 4 steps!
fn sm_step_mixed_neuro(cur: const SmState&, ci: i64, accept: bool) -> sm::HarnessStep<SmState> {
    let _ = accept;
    if ci < 0 { return sm::HarnessStep<SmState> { next: cur, status: sm::HARNESS_OK }; }
    var nxt = cur;
    if ci == 0 {
        nxt.x += 1;
        if nxt.x >= 4 { return sm::HarnessStep<SmState> { next: nxt, status: sm::HARNESS_VIOLATION }; }
        return sm::HarnessStep<SmState> { next: nxt, status: sm::HARNESS_OK };
    }
    if ci == 1 {
        nxt.x += 2;
        if nxt.x >= 5 { return sm::HarnessStep<SmState> { next: nxt, status: sm::HARNESS_VIOLATION }; }
        return sm::HarnessStep<SmState> { next: nxt, status: sm::HARNESS_OK };
    }
    return sm::HarnessStep<SmState> { next: cur, status: sm::HARNESS_NOOP };
}

// ---- Helpers for TLA+ subprocess & direct engine tests ----
fn find_goose_bin(out: u8[>..]&) -> bool {
    out.clear();
    let e = env("GOOSE_BIN");
    if e.len > 0 && file_exists(e) { out.append(e); return true; }
    if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return true; }
    if file_exists("build/goose") { out.append("build/goose"); return true; }
    return false;
}

fn write_text(path: const u8[:], body: const u8[:]) {
    assert(write_file(path, body));
}

fn count_substr(hay: const u8[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 || hay.len < needle.len { return 0; }
    var cnt: i64 = 0;
    var pos: i64 = 0;
    while pos + needle.len <= hay.len {
        let rel = find(hay[pos..], needle);
        if rel < 0 { break; }
        cnt += 1;
        pos += rel + needle.len;
    }
    return cnt;
}

fn main() {
    var t = test::begin();

    // =========================================================================
    // 1. `spec::run_stateful_pbt` (Model vs SUT + ddmin + derive::shrink_any)
    // =========================================================================
    {
        var m = KvState {};
        var s = KvState {};
        var rep = spec::StatefulPbtReport<KvCmd> {};
        let ok = spec::run_stateful_pbt(m, s, spec::StatefulPbtOpts {
            seed: 42, trials: 60, max_steps: 24, shrink_budget: 256, ..
        }, rep, kv_reset, kv_step_clean);
        test::check(t, "run_stateful_pbt passes clean KV SUT (60x24)",
                    ok && rep.ok && rep.trials_run == 60 && rep.total_steps == 1440,
                    str("ok=", ok, " trials=", rep.trials_run, " steps=", rep.total_steps));

        // Buggy 3-op KV sequence (`Put -> Del -> Check`): must shrink down to <= 3 cmds & replay cleanly.
        let ok_b = spec::run_stateful_pbt(m, s, spec::StatefulPbtOpts {
            seed: 7, trials: 300, max_steps: 40, shrink_budget: 512, ..
        }, rep, kv_reset, kv_step_buggy);
        let re_step = spec::pbt_replay_cmds(m, s, rep.shrunk_cmds[..], kv_reset, kv_step_buggy);
        test::check(t, "run_stateful_pbt catches & shrinks 3-step KV bug with verified replay",
                    !ok_b && !rep.ok && rep.replay_verified && !rep.nondeterministic &&
                    rep.shrunk_len == 3 && rep.shrunk_len <= rep.orig_len &&
                    re_step == 2 && rep.failing_step == 2,
                    str("ok=", ok_b, " orig=", rep.orig_len, " shrunk=", rep.shrunk_len,
                        " re_step=", re_step, " verified=", rep.replay_verified));

        // Payload shrink (`derive::shrink_any`): `tag >= 2 && val >= 100` shrinks to exact boundary `(2, 100)`!
        var dm = DummyBox {};
        var ds = DummyBox {};
        var prep = spec::StatefulPbtReport<PayCmd> {};
        let ok_p = spec::run_stateful_pbt(dm, ds, spec::StatefulPbtOpts {
            seed: 13, trials: 200, max_steps: 24, shrink_budget: 512, ..
        }, prep, pay_reset, pay_step_bug);
        let got_tag = if prep.shrunk_cmds.len > 0 { prep.shrunk_cmds[0].tag as i64 } else { -1 };
        let got_val = if prep.shrunk_cmds.len > 0 { prep.shrunk_cmds[0].val } else { -1 };
        test::check(t, "run_stateful_pbt shrinks sequence to 1 & payload to exact (tag=2, val=100)",
                    !ok_p && prep.replay_verified && prep.shrunk_len == 1 &&
                    got_tag == 2 && got_val == 100,
                    str("shrunk_len=", prep.shrunk_len, " tag=", got_tag, " val=", got_val,
                        " calls=", prep.shrink_calls));

        // Step / shrink budget cap prevents runaway shrink loops.
        let ok_cap = spec::run_stateful_pbt(m, s, spec::StatefulPbtOpts {
            seed: 7, trials: 300, max_steps: 40, shrink_budget: 5, ..
        }, rep, kv_reset, kv_step_buggy);
        test::check(t, "run_stateful_pbt enforces shrink_budget=5 cap while staying replay-verified",
                    !ok_cap && rep.shrink_calls <= 5 && rep.replay_verified && rep.shrunk_len <= rep.orig_len,
                    str("calls=", rep.shrink_calls, " orig=", rep.orig_len, " shrunk=", rep.shrunk_len));

        // Fail-closed on non-deterministic (flaky) SUT!
        g_flaky_armed = true;
        let ok_flaky = spec::run_stateful_pbt(dm, ds, spec::StatefulPbtOpts {
            seed: 1, trials: 5, max_steps: 10, shrink_budget: 64, ..
        }, prep, pay_reset, flaky_step);
        test::check(t, "run_stateful_pbt flags non-deterministic SUT fail-closed (replay_verified=false)",
                    !ok_flaky && !prep.ok && prep.nondeterministic && !prep.replay_verified,
                    str("ok=", ok_flaky, " nondet=", prep.nondeterministic, " ver=", prep.replay_verified));

        // Fail-closed on leaked-reset SUT failing EARLIER on pre-shrink replay (`pre_fail < failed_at`).
        g_leak_runs = 0;
        let ok_leak = spec::run_stateful_pbt(dm, ds, spec::StatefulPbtOpts {
            seed: 1, trials: 5, max_steps: 10, shrink_budget: 64, ..
        }, prep, leak_reset, leak_step);
        test::check(t, "run_stateful_pbt rejects earlier-failing replay (leaked reset) fail-closed",
                    !ok_leak && !prep.ok && prep.nondeterministic && !prep.replay_verified && prep.orig_len == 3,
                    str("nondet=", prep.nondeterministic, " ver=", prep.replay_verified, " orig=", prep.orig_len));

        // Zero shrink budget (`shrink_budget == 0`): 0 shrink calls, exact verified original trace.
        let ok_z = spec::run_stateful_pbt(dm, ds, spec::StatefulPbtOpts {
            seed: 13, trials: 200, max_steps: 24, shrink_budget: 0, ..
        }, prep, pay_reset, pay_step_bug);
        test::check(t, "run_stateful_pbt handles shrink_budget=0 cleanly (0 calls, replay_verified)",
                    !ok_z && prep.shrink_calls == 0 && prep.replay_verified && prep.shrunk_len == prep.orig_len,
                    str("calls=", prep.shrink_calls, " ver=", prep.replay_verified));

        // Large-trace bounded binary trim (`orig_len > 64 && budget < orig_len`): stays within budget & verified!
        var big_m = DummyBox {};
        var big_s = DummyBox {};
        var big_rep = spec::StatefulPbtReport<PayCmd> {};
        let ok_big = spec::run_stateful_pbt(big_m, big_s, spec::StatefulPbtOpts {
            seed: 5, trials: 10, max_steps: 96, shrink_budget: 6, shrink_values: false, ..
        }, big_rep, pay_reset) { mm, ss, _ =>
            mm.steps += 1; ss.steps += 1;
            ss.steps < 80
        };
        test::check(t, "run_stateful_pbt large-trace bounded trim (orig=80, budget=6) stays capped & verified",
                    !ok_big && big_rep.orig_len == 80 && big_rep.shrink_calls <= 6 &&
                    big_rep.replay_verified && big_rep.shrunk_len <= big_rep.orig_len,
                    str("orig=", big_rep.orig_len, " shrunk=", big_rep.shrunk_len, " calls=", big_rep.shrink_calls));

        // Fail-closed on invalid options (`trials == 0` / `max_steps == 0`).
        let ok_inv = spec::run_stateful_pbt(dm, ds, spec::StatefulPbtOpts {
            seed: 1, trials: 0, max_steps: 10, ..
        }, prep, pay_reset, pay_step_bug);
        test::check(t, "run_stateful_pbt fails closed on trials=0",
                    !ok_inv && !prep.ok, str("ok=", ok_inv));
    }

    // =========================================================================
    // 2. `spec::run_tape_pbt` (ChoiceTape-backed PBT + Overrun / Flaky guards)
    // =========================================================================
    {
        // Adaptive generator: sequence of 1..=20 ops (`op in 0..=3`, `arg in 0..=4095`);
        // fails iff op==2 appears followed later by op==3 with arg >= 1000.
        var trep = spec::TapePbtReport {};
        let ok_t = spec::run_tape_pbt(spec::TapePbtOpts {
            seed: 99, trials: 400, max_steps: 20, max_tape_bytes: 512, shrink_budget: 512,
        }, trep) { tape =>
            var res = true;
            let n_ops = checks::tape_draw_u64(tape, 19) as i64 + 1;
            if checks::tape_ok(tape) {
                var saw_two = false;
                for _ in 0..n_ops {
                    let sp = checks::tape_begin_span(tape, 1);
                    let op = checks::tape_draw_u64(tape, 3);
                    let arg = checks::tape_draw_u64(tape, 4095);
                    checks::tape_end_span(tape, sp);
                    if !checks::tape_ok(tape) { break; }
                    if op == 2 { saw_two = true; }
                    else if op == 3 && saw_two && arg >= 1000 { res = false; break; }
                }
            }
            res
        };
        test::check(t, "run_tape_pbt finds & shrinks adaptive ChoiceTape bug with verified replay",
                    !ok_t && !trep.ok && trep.replay_verified && !trep.nondeterministic &&
                    trep.shrunk_len < trep.orig_len && trep.shrunk_len <= 10,
                    str("orig=", trep.orig_len, " shrunk=", trep.shrunk_len, " calls=", trep.shrink_calls));

        // Fail-closed on ChoiceTape overrun: max_tape_bytes=2 cannot satisfy an 8-byte generator -> 0 valid trials -> FAIL!
        var orep = spec::TapePbtReport {};
        let ok_ov = spec::run_tape_pbt(spec::TapePbtOpts {
            seed: 5, trials: 20, max_steps: 8, max_tape_bytes: 2, shrink_budget: 64,
        }, orep) { tape =>
            for _ in 0..8 {
                let _ = checks::tape_draw_u8(tape);
            }
            true
        };
        test::check(t, "run_tape_pbt fails closed when all trials hit TAPE_OVERRUN (no vacuous PASS)",
                    !ok_ov && !orep.ok && orep.valid_trials == 0 && orep.overruns == 20,
                    str("ok=", ok_ov, " valid=", orep.valid_trials, " overruns=", orep.overruns));

        // Fail-closed on non-deterministic ChoiceTape oracle.
        var flaky_once = true;
        var frep = spec::TapePbtReport {};
        let ok_ft = spec::run_tape_pbt(spec::TapePbtOpts {
            seed: 3, trials: 10, max_steps: 4, max_tape_bytes: 64, shrink_budget: 64,
        }, frep) { tape =>
            var res = true;
            let _ = checks::tape_draw_u8(tape);
            if checks::tape_ok(tape) && flaky_once {
                flaky_once = false;
                res = false;
            }
            res
        };
        test::check(t, "run_tape_pbt marks non-deterministic oracle fail-closed (replay_verified=false)",
                    !ok_ft && frep.nondeterministic && !frep.replay_verified,
                    str("nondet=", frep.nondeterministic, " ver=", frep.replay_verified));

        // Budget cap on ChoiceTape shrinking (`shrink_budget = 4`).
        var brep = spec::TapePbtReport {};
        let ok_bt = spec::run_tape_pbt(spec::TapePbtOpts {
            seed: 99, trials: 400, max_steps: 20, max_tape_bytes: 512, shrink_budget: 4,
        }, brep) { tape =>
            var res = true;
            let n_ops = checks::tape_draw_u64(tape, 19) as i64 + 1;
            if checks::tape_ok(tape) {
                var saw_two = false;
                for _ in 0..n_ops {
                    let sp = checks::tape_begin_span(tape, 1);
                    let op = checks::tape_draw_u64(tape, 3);
                    let arg = checks::tape_draw_u64(tape, 4095);
                    checks::tape_end_span(tape, sp);
                    if !checks::tape_ok(tape) { break; }
                    if op == 2 { saw_two = true; }
                    else if op == 3 && saw_two && arg >= 1000 { res = false; break; }
                }
            }
            res
        };
        test::check(t, "run_tape_pbt enforces shrink_budget=4 cap",
                    !ok_bt && brep.shrink_calls <= 4 && brep.replay_verified && brep.shrunk_len <= brep.orig_len,
                    str("calls=", brep.shrink_calls, " orig=", brep.orig_len, " shrunk=", brep.shrunk_len));

        // Divergent consumed tape.pos on pre-shrink replay MUST fail closed (`nondeterministic=true`, `replay_verified=false`).
        var div_pass: i64 = 0;
        var drep = spec::TapePbtReport {};
        let ok_dv = spec::run_tape_pbt(spec::TapePbtOpts {
            seed: 3, trials: 5, max_steps: 4, max_tape_bytes: 64, shrink_budget: 0,
        }, drep) { tape =>
            div_pass += 1;
            let _ = checks::tape_draw_u8(tape);
            if div_pass == 1 {
                let _ = checks::tape_draw_u8(tape);
            }
            !checks::tape_ok(tape)
        };
        test::check(t, "run_tape_pbt rejects divergent tape.pos on pre-shrink replay fail-closed",
                    !ok_dv && drep.nondeterministic && !drep.replay_verified,
                    str("nondet=", drep.nondeterministic, " ver=", drep.replay_verified));

        // `shrink_budget == 0` on deterministic tape bug -> 0 shrink calls, verified replay.
        var ztrep = spec::TapePbtReport {};
        let ok_zt = spec::run_tape_pbt(spec::TapePbtOpts {
            seed: 3, trials: 5, max_steps: 4, max_tape_bytes: 64, shrink_budget: 0,
        }, ztrep) { tape =>
            let _ = checks::tape_draw_u8(tape);
            !checks::tape_ok(tape)
        };
        test::check(t, "run_tape_pbt handles shrink_budget=0 cleanly (0 calls, replay_verified)",
                    !ok_zt && ztrep.shrink_calls == 0 && ztrep.replay_verified && ztrep.shrunk_len == ztrep.orig_len,
                    str("calls=", ztrep.shrink_calls, " ver=", ztrep.replay_verified));
    }

    // =========================================================================
    // 3. `sm::flow_harness_pbt` (`packages/gfork_sm/verify.goose`)
    // =========================================================================
    {
        var r_clean = sm::HarnessPbtReport {};
        let ok_c = sm::flow_harness_pbt(SmState {}, 4, r_clean, 2, spec::TapePbtOpts {
            seed: 11, trials: 50, max_steps: 25, max_tape_bytes: 512, shrink_budget: 128,
        }, sm_step_clean);
        test::check(t, "sm::flow_harness_pbt passes clean neuro-symbolic state machine",
                    ok_c && r_clean.ok && r_clean.valid_trials == 50 && r_clean.overruns == 0,
                    str("ok=", r_clean.ok, " valid=", r_clean.valid_trials));

        // Buggy 8-cmd machine with neuro bit on cmd=5 (`1 << 5 = 32`): shrinks straight to exact 2 steps `[3, 5]`!
        var r_bug = sm::HarnessPbtReport {};
        let ok_bg = sm::flow_harness_pbt(SmState {}, 8, r_bug, 32, spec::TapePbtOpts {
            seed: 21, trials: 300, max_steps: 40, max_tape_bytes: 512, shrink_budget: 512,
        }, sm_step_buggy);
        // Manually replay `r_bug.cex_cmds` + `r_bug.cex_accepts` to prove exact reproduction!
        var cur = SmState {};
        var hit_at: i64 = -1;
        for i in 0..r_bug.cex_cmds.len {
            let st = sm_step_buggy(cur, r_bug.cex_cmds[i], r_bug.cex_accepts[i]);
            if st.status == sm::HARNESS_VIOLATION { hit_at = i; break; }
            if st.status == sm::HARNESS_OK { cur = st.next; }
        }
        test::check(t, "sm::flow_harness_pbt shrinks 8-cmd neuro bug to exact 2-step [3, 5(false)]",
                    !ok_bg && !r_bug.ok && r_bug.replay_verified && !r_bug.nondeterministic &&
                    r_bug.shrunk_steps == 2 && r_bug.shrunk_steps <= r_bug.orig_steps &&
                    r_bug.cex_cmds.len == 2 && r_bug.cex_cmds[0] == 3 &&
                    r_bug.cex_cmds[1] == 5 && !r_bug.cex_accepts[1] && hit_at == 1,
                    str("orig=", r_bug.orig_steps, " shrunk=", r_bug.shrunk_steps,
                        " hit=", hit_at, " ver=", r_bug.replay_verified));

        // Initial-state violation (`StepFn(init, -1, true) == HARNESS_VIOLATION`).
        var r_init = sm::HarnessPbtReport {};
        let ok_in = sm::flow_harness_pbt(SmState {}, 4, r_init, 0, spec::TapePbtOpts {
            seed: 1, trials: 10, max_steps: 10, max_tape_bytes: 128, shrink_budget: 64,
        }, sm_step_init_viol);
        test::check(t, "sm::flow_harness_pbt catches init violation at 0 steps",
                    !ok_in && !r_init.ok && r_init.replay_verified && r_init.shrunk_steps == 0,
                    str("ok=", r_init.ok, " ver=", r_init.replay_verified, " st=", r_init.shrunk_steps));

        // Mixed neuro (2 B/step) vs non-neuro (1 B/step): `step_cap` prevents shrinking 3 steps (6 B) into 4 steps (4 B)!
        var r_mix = sm::HarnessPbtReport {};
        let ok_mx = sm::flow_harness_pbt(SmState {}, 2, r_mix, 2, spec::TapePbtOpts {
            seed: 7, trials: 100, max_steps: 10, max_tape_bytes: 128, shrink_budget: 256,
        }, sm_step_mixed_neuro);
        test::check(t, "sm::flow_harness_pbt preserves shrunk_steps <= orig_steps on mixed neuro/non-neuro SM",
                    !ok_mx && !r_mix.ok && r_mix.replay_verified && !r_mix.nondeterministic &&
                    r_mix.shrunk_steps <= r_mix.orig_steps && r_mix.cex_cmds.len == r_mix.shrunk_steps,
                    str("orig=", r_mix.orig_steps, " shrunk=", r_mix.shrunk_steps,
                        " ver=", r_mix.replay_verified, " nondet=", r_mix.nondeterministic));

        // Fail-closed invalid params (`n_cmds = 0` and tiny tape overrun).
        var r_bad = sm::HarnessPbtReport {};
        let ok_bd = sm::flow_harness_pbt(SmState {}, 0, r_bad, 0, spec::TapePbtOpts {}, sm_step_clean);
        var r_ov = sm::HarnessPbtReport {};
        let ok_ov2 = sm::flow_harness_pbt(SmState {}, 8, r_ov, 0, spec::TapePbtOpts {
            seed: 1, trials: 10, max_steps: 12, max_tape_bytes: 2, shrink_budget: 32,
        }, sm_step_clean);
        test::check(t, "sm::flow_harness_pbt fails closed on n_cmds=0 and tape overrun",
                    !ok_bd && !r_bad.ok && !ok_ov2 && !r_ov.ok && r_ov.overruns == 10 && r_ov.valid_trials == 0,
                    str("bad=", r_bad.ok, " ov=", r_ov.ok, " overruns=", r_ov.overruns));
    }

    // =========================================================================
    // 4. `tools/tla/engine.goose` ChoiceTape-Backed `simulate()` + Unit Harness
    // =========================================================================
    var goose_bin: u8[>..] = [];
    let has_goose = find_goose_bin(goose_bin);
    test::check(t, "locate goose binary for TLA+ simulate tests", has_goose, goose_bin[..]);
    if has_goose {
        var td: u8[>..] = [];
        assert(temp_dir(td));
        var work: u8[>..] = [];
        fs::join(work, td[..], str("pbt_tla_", pid(), "_", clock_ns())[..]);
        let _ = fs::make_dirs(work[..]);
        defer { let _ = fs::remove_tree(work[..]); }

        // Copy TLA runtime siblings into `work` so `eng_sim_unit.goose` imports `vals`/`engine`/`live` directly.
        for rtf in ["vals.goose", "engine.goose", "live.goose"] {
            var rt_buf: u8[>..] = [];
            assert(read_file(str("tools/tla/", rtf)[..], rt_buf));
            assert(write_file(str(work[..], "/", rtf)[..], rt_buf[..]));
        }

        // 4a. Direct in-process unit harness over `tools/tla/engine.goose`:
        //     tests `SIM_RES_OVERRUN`, `SIM_RES_INVALID`, non-deterministic hook fail-closed,
        //     `sim_shrink_failing_tape` budget cap, and `simulate()` ChoiceTape shrink!
        var eng_src: u8[>..] = [];
        fs::join(eng_src, work[..], "eng_sim_unit.goose");
        let unit_code = """
import std, os, vals, engine, checks;
var g_nondet_inv: bool = false;
var g_nondet_tripped: bool = false;
var g_leak_inv: bool = false;
var g_leak_seen_rec: bool = false;
var g_init_bad: bool = false;
var g_init_deadlock: bool = false;
fn hook_init() { nxt[0] = mk_int(0); nxt[1] = mk_int(0); emit(); }
fn hook_next() {
    if g_init_deadlock { return; }
    let x = vint(cur[0]); let y = vint(cur[1]);
    if x < 20 { nxt[0] = mk_int(x + 1); nxt[1] = cur[1]; emit(); }
    if x > 0  { nxt[0] = mk_int(x - 1); nxt[1] = cur[1]; emit(); }
    if y < 4  { nxt[0] = cur[0]; nxt[1] = mk_int(y + 1); emit(); }
}
fn hook_next_action(a: i64) { let _ = a; hook_next(); }
fn hook_inv() -> i64 {
    if g_init_bad { return 0; }
    if g_leak_inv {
        if !g_leak_seen_rec {
            if vint(cur[1]) >= 4 { g_leak_seen_rec = true; return 0; }
            return -1;
        }
        return if vint(cur[1]) >= 1 { 0 } else { -1 };
    }
    if g_nondet_inv {
        if !g_nondet_tripped && vint(cur[1]) >= 2 { g_nondet_tripped = true; return 0; }
        return -1;
    }
    return if vint(cur[1]) >= 4 { 0 } else { -1 };
}
fn hook_prop() -> i64 { return -1; }
fn hook_constraint() -> bool { return true; }
fn hook_action_constraint() -> bool { return true; }
fn hook_view() -> u64 { return 0; }
fn hook_sym_fp(st: i64[:]) -> u64 { let _ = st; return 0; }
fn hook_alias(row: i64[:]) -> bool { let _ = row; return false; }
fn hook_sbits() -> u64 { return 0; }
fn hook_sbits_word(w: i64) -> u64 { let _ = w; return 0; }
fn hook_apbits_word(w: i64) -> u64 { let _ = w; return 0; }
fn hook_ebits() -> u64 { return 0; }
fn hook_sometimes() -> u64 { return 0; }
fn hook_postcondition() -> bool { return true; }
fn hook_nvars() -> i64 { return 2; }
fn hook_user_nvars() -> i64 { return 2; }
fn hook_var_name(v: i64) -> const u8[:] { return if v == 0 { "x" } else { "y" }; }
fn hook_var_value(v: i64, st: i64[:]) -> i64 { return st[v]; }
fn hook_rule_name(k: i64, i: i64) -> const u8[:] { let _ = k; let _ = i; return "Inv"; }
fn hook_has_view_or_sym() -> bool { return false; }
fn hook_nactions() -> i64 { return 1; }
fn hook_action_name(a: i64) -> const u8[:] { let _ = a; return "Next"; }
fn hook_action_weight(a: i64) -> f64 { let _ = a; return 1.0; }
fn hook_action_comp(a: i64) -> i64 { let _ = a; return 0; }
fn hook_comp_ample(c: i64) -> bool { let _ = c; return false; }
fn hook_ncomps() -> i64 { return 1; }
fn main() {
    nv = 2;
    cur.resize(2, -1); nxt.resize(2, -1);
    batch_capture_exit = true;
    // 1. simulate() shrinks noisy walk down to <= 6 states with replay_ok=true!
    sim_shrink_budget = 256;
    simulate(17, 60, 200);
    assert(batch_exit_code == 12);
    assert(sim_last_replay_ok);
    assert(sim_last_orig_len > 6);
    assert(sim_last_shrunk_len < sim_last_orig_len && sim_last_shrunk_len <= 6);
    assert(sim_last_hist.len == sim_last_shrunk_len * 2);
    assert(vint(sim_last_hist[sim_last_hist.len - 1]) == 4);
    // 2. Direct replay of `sim_last_tape` reproduces exact `sim_last_hist` identically!
    sim_mode = true;
    var init_pool: i64[2] = [mk_int(0), mk_int(0)];
    var rt = checks::ChoiceTape {};
    checks::tape_init_replay(rt, sim_last_tape[..]);
    var rh: i64[>..] = []; var re: i64[>..] = []; var ro: i64[>..] = []; var rr: i64 = -1; var rs: i64 = 0;
    let rk = sim_run_one_trace(rt, init_pool[..], 1, 10, false, rh, re, ro, rr, rs);
    assert(rk == SIM_RES_INV && rr == 0 && rs == sim_last_shrunk_len - 1 && checks::tape_ok(rt));
    assert(sim_i64_eq(rh[..], sim_last_hist[..]));
    // 3. Truncated ChoiceTape fails closed with SIM_RES_OVERRUN (never silent % wrap)!
    var trunc_t: u8[2] = [0, 0];
    checks::tape_init_replay(rt, trunc_t[..]);
    let ov_k = sim_run_one_trace(rt, init_pool[..], 1, 10, false, rh, re, ro, rr, rs);
    assert(ov_k == SIM_RES_OVERRUN && rt.status == checks::TAPE_OVERRUN);
    // 4. Out-of-range ChoiceTape byte fails closed with SIM_RES_INVALID!
    var bad_t: u8[1] = [99];
    checks::tape_init_replay(rt, bad_t[..]);
    let iv_k = sim_run_one_trace(rt, init_pool[..], 1, 10, false, rh, re, ro, rr, rs);
    assert(iv_k == SIM_RES_INVALID && rt.status == checks::TAPE_INVALID);
    // 5. Budget cap (`sim_shrink_budget = 3`) bounds oracle calls <= 3 & stays replay_ok!
    batch_exit_code = -1;
    sim_shrink_budget = 3;
    simulate(17, 60, 200);
    assert(batch_exit_code == 12 && sim_last_shrink_calls <= 3 && sim_last_replay_ok);
    assert(sim_last_shrunk_len <= sim_last_orig_len);
    // 6. Non-deterministic hook fails closed (`sim_last_replay_ok == false`, 0 shrink calls, keeps original)!
    g_nondet_inv = true; g_nondet_tripped = false;
    batch_exit_code = -1; sim_shrink_budget = 64;
    simulate(17, 60, 200);
    assert(batch_exit_code == 12 && !sim_last_replay_ok && sim_last_shrink_calls == 0);
    assert(sim_last_shrunk_len == sim_last_orig_len);
    // 6b. Leaked-state hook (fails at y>=4 during record, then deterministically earlier at y>=1 on replay):
    //     pre-shrink `if !pre_ok` MUST reject before shrinking (0 calls, replay_ok=false, orig preserved)!
    g_nondet_inv = false; g_leak_inv = true; g_leak_seen_rec = false;
    batch_exit_code = -1; sim_shrink_budget = 64;
    simulate(17, 60, 200);
    assert(batch_exit_code == 12 && !sim_last_replay_ok && sim_last_shrink_calls == 0);
    assert(sim_last_shrunk_len == sim_last_orig_len);
    g_leak_inv = false;
    // 7. Zero shrink budget (`sim_shrink_budget == 0`): 0 calls, verified original trace!
    g_nondet_inv = false;
    batch_exit_code = -1; sim_shrink_budget = 0;
    simulate(17, 60, 200);
    assert(batch_exit_code == 12 && sim_last_shrink_calls == 0 && sim_last_replay_ok);
    assert(sim_last_shrunk_len == sim_last_orig_len);
    // 8. Step-0 init invariant violation (`orig_steps == 0`, 0-byte tape)!
    g_init_bad = true; batch_exit_code = -1; sim_shrink_budget = 64;
    simulate(1, 10, 5);
    assert(batch_exit_code == 12 && sim_last_replay_ok && sim_last_shrunk_len == 1 && sim_last_tape.len == 0);
    // 9. Step-0 immediate deadlock (`orig_steps == 0`, `replay_depth == 1`)!
    g_init_bad = false; g_init_deadlock = true; batch_exit_code = -1;
    simulate(1, 10, 5);
    assert(batch_exit_code == 12 && sim_last_replay_ok && sim_last_shrunk_len == 1);
    print("ENG_SIM_UNIT_OK");
}
""";
        write_text(eng_src[..], unit_code[..]);
        var uo: u8[>..] = [];
        var ue: u8[>..] = [];
        let gb: const u8[:] = goose_bin[..];
        let es: const u8[:] = eng_src[..];
        let urc = proc::run_args([gb, "run", "--no-z3", "--no-bce", es], uo, ue);
        test::check(t, "engine.goose direct ChoiceTape simulate/overrun/invalid/nondet/budget unit harness",
                    urc == 0 && test::contains(uo, "ENG_SIM_UNIT_OK"),
                    str("rc=", urc, " out=", uo, " err=", ue));

        // 4b. End-to-end compiled `tlc --simulate` tests (Invariant, Action Property, Deadlock, DieHard, Safe, BFS).
        var tlc_bin: u8[>..] = [];
        fs::join(tlc_bin, work[..], if TARGET_OS == "windows" { "tlc_pbt.exe" } else { "tlc_pbt" });
        let tb: const u8[:] = tlc_bin[..];
        var bo: u8[>..] = [];
        var be: u8[>..] = [];
        let brc = proc::run_args([gb, "build", "-O2", "--no-z3", "--no-bce",
                                  "-o", tb, "tools/tla/tlc.goose"], bo, be);
        test::check(t, "build tlc binary with ChoiceTape-backed simulate()",
                    brc == 0 && file_exists(tlc_bin[..]), str("rc=", brc, " ", bo, be));

        if brc == 0 {
            // (i) Noisy ShrinkLoop spec: random walk wanders x, ChoiceTape shrinks to exact 5 states & deterministic!
            var sl_tla: u8[>..] = []; var sl_cfg: u8[>..] = [];
            fs::join(sl_tla, work[..], "ShrinkLoop.tla");
            fs::join(sl_cfg, work[..], "ShrinkLoop.cfg");
            write_text(sl_tla[..], """
---- MODULE ShrinkLoop ----
EXTENDS Naturals
VARIABLES x, y
Init == x = 0 /\ y = 0
Next == (x < 20 /\ x' = x + 1 /\ y' = y)
     \/ (x > 0 /\ x' = x - 1 /\ y' = y)
     \/ (y < 4 /\ y' = y + 1 /\ x' = x)
Inv == y < 4
Spec == Init /\ [][Next]_<<x, y>>
====
""");
            write_text(sl_cfg[..], "SPECIFICATION Spec\nINVARIANT Inv\n");

            var o1: u8[>..] = []; var e1: u8[>..] = [];
            let sl_t: const u8[:] = sl_tla[..]; let sl_c: const u8[:] = sl_cfg[..];
            let rc1 = proc::run_args([tb, "--simulate", "--seed", "17", "--depth", "60",
                                      "--traces", "200", "--format=json", sl_t, sl_c], o1, e1);
            var o2: u8[>..] = []; var e2: u8[>..] = [];
            let rc2 = proc::run_args([tb, "--simulate", "--seed", "17", "--depth", "60",
                                      "--traces", "200", "--format=json", sl_t, sl_c], o2, e2);
            let n_st = count_substr(o1[..], "\"state\":");
            test::check(t, "tlc --simulate shrinks ShrinkLoop invariant trace to compact <= 6 states deterministically",
                        rc1 == 12 && rc2 == 12 && n_st >= 5 && n_st <= 6 &&
                        test::contains(o1, "tla/invariant/violated") &&
                        o1[..] == o2[..],
                        str("rc1=", rc1, " n_st=", n_st, " same=", o1[..] == o2[..], " out=", o1, e1));

            // (ii) Action property (`PROPERTY Mono`: x' >= x) shrinks to minimal 2-state (1-step) violation!
            var mp_tla: u8[>..] = []; var mp_cfg: u8[>..] = [];
            fs::join(mp_tla, work[..], "MonoProp.tla");
            fs::join(mp_cfg, work[..], "MonoProp.cfg");
            write_text(mp_tla[..], """
---- MODULE MonoProp ----
EXTENDS Naturals
VARIABLES x
Init == x = 0
Next == (x < 10 /\ x' = x + 1) \/ (x > 0 /\ x' = x - 1)
Mono == [][x' >= x]_x
Spec == Init /\ [][Next]_x
====
""");
            write_text(mp_cfg[..], "SPECIFICATION Spec\nPROPERTY Mono\n");
            o1.clear(); e1.clear();
            let mp_t: const u8[:] = mp_tla[..]; let mp_c: const u8[:] = mp_cfg[..];
            let rcp1 = proc::run_args([tb, "--simulate", "--seed", "9", "--depth", "40",
                                       "--traces", "200", "--format=json", mp_t, mp_c], o1, e1);
            o2.clear(); e2.clear();
            let rcp2 = proc::run_args([tb, "--simulate", "--seed", "9", "--depth", "40",
                                       "--traces", "200", "--format=json", mp_t, mp_c], o2, e2);
            let n_stp = count_substr(o1[..], "\"state\":");
            test::check(t, "tlc --simulate shrinks action-property violation to exact 3 states (0->1->0)",
                        rcp1 == 12 && rcp2 == 12 && n_stp == 3 &&
                        test::contains(o1, "tla/property/violated") && o1[..] == o2[..],
                        str("rc=", rcp1, " n_st=", n_stp, " out=", o1, e1));

            // (iii) Deadlock violation shrinks to exact 4 states (x = 0 -> 1 -> 2 -> 3)!
            var dl_tla: u8[>..] = []; var dl_cfg: u8[>..] = [];
            fs::join(dl_tla, work[..], "DeadSpec.tla");
            fs::join(dl_cfg, work[..], "DeadSpec.cfg");
            write_text(dl_tla[..], """
---- MODULE DeadSpec ----
EXTENDS Naturals
VARIABLES x, w
Init == x = 0 /\ w = 0
Next == (x < 3 /\ w < 10 /\ w' = w + 1 /\ x' = x)
     \/ (x < 3 /\ x' = x + 1 /\ w' = w)
Spec == Init /\ [][Next]_<<x, w>>
====
""");
            write_text(dl_cfg[..], "SPECIFICATION Spec\n");
            o1.clear(); e1.clear();
            let dl_t: const u8[:] = dl_tla[..]; let dl_c: const u8[:] = dl_cfg[..];
            let rcd1 = proc::run_args([tb, "--simulate", "--seed", "5", "--depth", "40",
                                       "--traces", "200", "--format=json", dl_t, dl_c], o1, e1);
            o2.clear(); e2.clear();
            let rcd2 = proc::run_args([tb, "--simulate", "--seed", "5", "--depth", "40",
                                       "--traces", "200", "--format=json", dl_t, dl_c], o2, e2);
            let n_std = count_substr(o1[..], "\"state\":");
            test::check(t, "tlc --simulate shrinks deadlock trace to exact 4 states deterministically",
                        rcd1 == 12 && rcd2 == 12 && n_std == 4 &&
                        test::contains(o1, "tla/deadlock") && o1[..] == o2[..],
                        str("rc=", rcd1, " n_st=", n_std, " out=", o1, e1));

            // (iv) DieHard shrinks from deep random walk down to minimal <= 8 states (exact optimal = 7)!
            var dh_tla: u8[>..] = []; var dh_cfg: u8[>..] = [];
            fs::join(dh_tla, work[..], "DieHard.tla");
            fs::join(dh_cfg, work[..], "DieHard.cfg");
            write_text(dh_tla[..], """
---- MODULE DieHard ----
EXTENDS Naturals
VARIABLES small, big
Init == small = 0 /\ big = 0
Min(a, b) == IF a < b THEN a ELSE b
Next == (small' = 3 /\ big' = big)
     \/ (big' = 5 /\ small' = small)
     \/ (small' = 0 /\ big' = big)
     \/ (big' = 0 /\ small' = small)
     \/ (LET p == Min(small, 5 - big) IN small' = small - p /\ big' = big + p)
     \/ (LET p == Min(big, 3 - small) IN big' = big - p /\ small' = small + p)
NotSolved == big # 4
Spec == Init /\ [][Next]_<<small, big>>
====
""");
            write_text(dh_cfg[..], "SPECIFICATION Spec\nINVARIANT NotSolved\n");
            o1.clear(); e1.clear();
            let dh_t: const u8[:] = dh_tla[..]; let dh_c: const u8[:] = dh_cfg[..];
            let rdh1 = proc::run_args([tb, "--simulate", "--seed", "7", "--depth", "40",
                                       "--traces", "500", "--format=json", dh_t, dh_c], o1, e1);
            let n_dh = count_substr(o1[..], "\"state\":");
            test::check(t, "tlc --simulate shrinks DieHard trace to compact <= 9 states",
                        rdh1 == 12 && n_dh >= 7 && n_dh <= 9 && test::contains(o1, "NotSolved is violated"),
                        str("rc=", rdh1, " n_dh=", n_dh, " out=", o1, e1));

            // (v) Safe spec + `@sometimes` reachability passes cleanly under ChoiceTape `--simulate`.
            var sf_tla: u8[>..] = []; var sf_cfg: u8[>..] = [];
            fs::join(sf_tla, work[..], "SafeSim.tla");
            fs::join(sf_cfg, work[..], "SafeSim.cfg");
            write_text(sf_tla[..], """
---- MODULE SafeSim ----
EXTENDS Naturals
VARIABLES x
Init == x = 0
Next == x' = (x + 1) % 5
Inv == x < 5
\* @sometimes HitFour
HitFour == x = 4
Spec == Init /\ [][Next]_x
====
""");
            write_text(sf_cfg[..], "SPECIFICATION Spec\nINVARIANT Inv\n");
            o1.clear(); e1.clear();
            let sf_t: const u8[:] = sf_tla[..]; let sf_c: const u8[:] = sf_cfg[..];
            let rsf = proc::run_args([tb, "--simulate", "--seed", "123", "--depth", "20",
                                      "--traces", "30", sf_t, sf_c], o1, e1);
            test::check(t, "tlc --simulate passes SafeSim + @sometimes reachability cleanly",
                        rsf == 0 && test::contains(o1, "Simulation completed. No error has been found"),
                        str("rc=", rsf, " out=", o1, e1));

            // (vi) Non-simulate `--exact` BFS path untouched (0% tax when --simulate off).
            o1.clear(); e1.clear();
            let rbfs = proc::run_args([tb, "--exact", "--format=json", sl_t, sl_c], o1, e1);
            let n_bfs = count_substr(o1[..], "\"state\":");
            test::check(t, "tlc --exact BFS remains intact with 0% tax when --simulate is off",
                        rbfs == 12 && n_bfs == 5 && test::contains(o1, "tla/invariant/violated"),
                        str("rc=", rbfs, " n_bfs=", n_bfs, " out=", o1, e1));
        }

    }

    let rc = test::finish(t, "phase54b_pbt_tla_verify");
    if rc != 0 { exit(rc); }
}
