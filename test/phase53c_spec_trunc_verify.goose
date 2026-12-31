// `53C-SPEC-TRUNC-FAILCLOSED` Verification:
// P0 Soundness Fix — `spec::verify_exact` fails closed on `max_states` truncation:
// 1. Default (`allow_truncated: false`): truncated model returns `rep.truncated == true`, `rep.ok == false`,
//    `rep.failed_kind == "budget_exceeded"`, `rep.failed_name == "max_states"`, and JSON/text/SARIF report
//    `INCONCLUSIVE` / `"exact":false` / `"truncated":true` (never silent false-PASS!).
// 2. Explicit 5% opt-in (`allow_truncated: true`): bounded smoke run returns `rep.ok == true` AND still
//    sets `rep.truncated == true` (`"exact":false,"truncated":true`, `"bounded states"`).
// 3. Exact boundary (`max_states == total_states`) + report reuse + `TEMP_RESETTABLE` back-edge check:
//    completes WITHOUT truncation (`rep.truncated == false`, `rep.ok == true`, `"exact":true`) and preserves
//    exact-boundary CSR back-edges in `g_dst`!
// 4. Multi-init cap handling: duplicate inits AFTER cap is reached do NOT falsely truncate, AND closed
//    self-looping components with an overflow init DO fail closed on the dropped init!
// 5. Queued-state safety violations AND queued-state deadlocks under `allow_truncated: true` still fail
//    with `"verdict":"FAIL"` while accurately preserving `rep.truncated == true`!
// 6. Boundary opts: `max_states == 1` (truncating & 1-state self-loop), `max_states == 0`, `inits.len == 0`.
import std, spec;

struct CounterModel {
    x: i64 = 0,
}

fn spec_step(cur: const CounterModel&, em: spec::Emitter<CounterModel>&) {
    if cur.x < 0 {
        return; // deadlock state (e.g. x == -1)
    } else if cur.x >= 100 {
        spec::emit(em, 0, CounterModel { x: cur.x }); // closed self-looping component (for init-only overflow test!)
    } else if cur.x < 5 {
        spec::emit(em, 0, CounterModel { x: cur.x + 1 });
    } else {
        spec::emit(em, 1, CounterModel { x: 0 });
    }
}

pure fn spec_inv(cur: const CounterModel&, idx: i64) -> bool {
    if idx == 0 { return cur.x <= 200; } // always holds
    return cur.x < 2;                    // fails at x == 2
}

pure fn spec_wit(cur: const CounterModel&, idx: i64) -> bool {
    if idx == 0 { return cur.x == 5; }
    return false;
}

pure fn spec_temp(cur: const CounterModel&, idx: i64, is_q: bool) -> bool {
    if idx == 0 {
        if is_q { return cur.x == 5; }
        return cur.x == 0;
    }
    return cur.x == 0; // TEMP_RESETTABLE: AG EF (x == 0) — depends on 5 -> 0 back-edge!
}

fn check(cond: bool, msg: const u8[:]) {
    if !cond {
        write_stderr(str("FAIL: ", msg, "\n")[..]);
        exit(1);
    }
}

fn main() {
    let init1: CounterModel[1] = [CounterModel { x: 0 }];
    let acts: (const u8[:])[2] = ["inc", "reset"];
    let inv_ok: (const u8[:])[1] = ["le200"];
    let inv_bad: (const u8[:])[2] = ["le200", "lt2"];
    let wits_reach: (const u8[:])[1] = ["reached_5"];
    let wits_unreach: (const u8[:])[2] = ["reached_5", "never"];
    let temps: spec::TemporalDesc[2] = [
        spec::TemporalDesc { name: "zero_leadsto_5", kind: spec::TEMP_LEADSTO },
        spec::TemporalDesc { name: "resettable_0",   kind: spec::TEMP_RESETTABLE },
    ];
    let no_temps: spec::TemporalDesc[0] = [];
    let no_wits: (const u8[:])[0] = [];

    // 1. Default (`allow_truncated: false`): max_states=3 truncates 6-state model -> FAIL-CLOSED!
    var rep = spec::VerifyReport {};
    spec::verify_exact(init1[..], acts[..], inv_ok[..], wits_unreach[..], temps[..],
                       spec::VerifyOpts { max_states: 3, check_deadlock: true, check_coverage: true, progress_every: 0, .. },
                       rep);
    check(!rep.ok && rep.truncated && rep.states == 3 &&
          rep.failed_kind[..] == "budget_exceeded" && rep.failed_name[..] == "max_states",
          "default truncated run fails closed with budget_exceeded");

    var j_tr: u8[>..] = [];
    spec::format_verdict(j_tr, "CounterModel", rep, "json");
    check(find_bytes(j_tr[..], "\"verdict\":\"INCONCLUSIVE\"") >= 0 &&
          find_bytes(j_tr[..], "\"exact\":false") >= 0 &&
          find_bytes(j_tr[..], "\"truncated\":true") >= 0 &&
          find_bytes(j_tr[..], "\"failed_kind\":\"budget_exceeded\"") >= 0,
          "JSON verdict marks truncated failure INCONCLUSIVE & exact:false & truncated:true");

    var s_tr: u8[>..] = [];
    spec::format_verdict(s_tr, "CounterModel", rep, "sarif");
    check(find_bytes(s_tr[..], "goose/spec/budget_exceeded") >= 0 &&
          find_bytes(s_tr[..], "\"level\":\"error\"") >= 0,
          "SARIF emits error rule goose/spec/budget_exceeded");

    var t_tr: u8[>..] = [];
    spec::format_verdict(t_tr, "CounterModel", rep, "text");
    check(find_bytes(t_tr[..], "INCONCLUSIVE [budget_exceeded]") >= 0,
          "text verdict emits INCONCLUSIVE [budget_exceeded]");

    // 2. Explicit 5% opt-in (`allow_truncated: true`): bounded smoke run passes AND flags `truncated == true`!
    var rep_allow = spec::VerifyReport {};
    spec::verify_exact(init1[..], acts[..], inv_ok[..], wits_unreach[..], temps[..],
                       spec::VerifyOpts {
                           max_states: 3, check_deadlock: true, check_coverage: true,
                           progress_every: 0, allow_truncated: true, ..
                       }, rep_allow);
    check(rep_allow.ok && rep_allow.truncated && rep_allow.states == 3 && rep_allow.failed_kind.len == 0,
          "allow_truncated: true passes bounded smoke run while keeping rep.truncated == true");
    var j_al: u8[>..] = []; spec::format_verdict(j_al, "CounterModel", rep_allow, "json");
    var t_al: u8[>..] = []; spec::format_verdict(t_al, "CounterModel", rep_allow, "text");
    check(find_bytes(j_al[..], "\"verdict\":\"PASS\"") >= 0 &&
          find_bytes(j_al[..], "\"exact\":false") >= 0 &&
          find_bytes(j_al[..], "\"truncated\":true") >= 0 &&
          find_bytes(t_al[..], "bounded states") >= 0,
          "allow_truncated PASS still reports exact:false, truncated:true & bounded states");

    // 3. Exact boundary (`max_states == 6`) + report reuse + `TEMP_RESETTABLE` (verifies 5->0 CSR back-edge in g_dst!):
    spec::verify_exact(init1[..], acts[..], inv_ok[..], wits_reach[..], temps[..],
                       spec::VerifyOpts { max_states: 6, check_deadlock: true, check_coverage: true, progress_every: 0, .. },
                       rep);
    check(rep.ok && !rep.truncated && rep.states == 6,
          "exact boundary max_states==6 completes without truncation, resets rep.truncated & proves AG EF (x==0)");
    var j_ex: u8[>..] = []; spec::format_verdict(j_ex, "CounterModel", rep, "json");
    check(find_bytes(j_ex[..], "\"verdict\":\"PASS\",\"exact\":true,\"states\":6") >= 0 &&
          find_bytes(j_ex[..], "\"truncated\":false") >= 0,
          "exact boundary JSON reports PASS, exact:true, truncated:false");

    // 4a. Duplicate inits placed AFTER `ss.states.len == max_states` MUST NOT falsely truncate!
    let init_dup_at_cap: CounterModel[4] = [
        CounterModel { x: 100 }, CounterModel { x: 101 },
        CounterModel { x: 100 }, CounterModel { x: 101 }, // both hit `ss.states.len >= max_states`!
    ];
    var rep_dup = spec::VerifyReport {};
    spec::verify_exact(init_dup_at_cap[..], acts[..], inv_ok[..], no_wits[..], no_temps[..],
                       spec::VerifyOpts { max_states: 2, progress_every: 0, .. }, rep_dup);
    check(rep_dup.ok && !rep_dup.truncated && rep_dup.states == 2,
          "duplicate inits after cap is reached do not falsely truncate");

    // 4b. Closed-component multi-init overflow (`100` & `101` only self-loop, so ONLY dropped init `102` triggers truncation!):
    let init_closed_ovf: CounterModel[3] = [
        CounterModel { x: 100 }, CounterModel { x: 101 }, CounterModel { x: 102 },
    ];
    var rep_mi = spec::VerifyReport {};
    spec::verify_exact(init_closed_ovf[..], acts[..], inv_ok[..], no_wits[..], no_temps[..],
                       spec::VerifyOpts { max_states: 2, progress_every: 0, .. }, rep_mi);
    check(!rep_mi.ok && rep_mi.truncated && rep_mi.states == 2 && rep_mi.failed_kind[..] == "budget_exceeded",
          "closed-component multi-init > max_states caps states at max_states and fails closed");

    // 5a. Queued-state safety violation beats `allow_truncated: true`, preserves `rep.truncated == true`,
    //     and formats JSON as `"verdict":"FAIL"` (NOT `"INCONCLUSIVE"`) with `"exact":false,"truncated":true`!
    let init_vio: CounterModel[2] = [CounterModel { x: 0 }, CounterModel { x: 2 }];
    var rep_vio = spec::VerifyReport {};
    spec::verify_exact(init_vio[..], acts[..], inv_bad[..], no_wits[..], no_temps[..],
                       spec::VerifyOpts { max_states: 2, progress_every: 0, allow_truncated: true, .. }, rep_vio);
    var j_vio: u8[>..] = []; spec::format_verdict(j_vio, "CounterModel", rep_vio, "json");
    check(!rep_vio.ok && rep_vio.failed_kind[..] == "invariant" &&
          rep_vio.failed_name[..] == "lt2" && rep_vio.truncated &&
          find_bytes(j_vio[..], "\"verdict\":\"FAIL\"") >= 0 &&
          find_bytes(j_vio[..], "\"exact\":false") >= 0 &&
          find_bytes(j_vio[..], "\"truncated\":true") >= 0,
          "queued-state invariant failure beats allow_truncated, preserves truncated & emits FAIL");

    // 5b. Queued-state deadlock after truncation under `check_deadlock: true, allow_truncated: true` MUST be caught!
    //     Case A (frontier deadlock): `0` overflows cap trying to emit `1` -> sets truncated, then queued `-1` deadlocks!
    let init_dl1: CounterModel[2] = [CounterModel { x: 0 }, CounterModel { x: -1 }];
    var rep_dl1 = spec::VerifyReport {};
    spec::verify_exact(init_dl1[..], acts[..], inv_ok[..], no_wits[..], no_temps[..],
                       spec::VerifyOpts {
                           max_states: 2, check_deadlock: true, progress_every: 0, allow_truncated: true, ..
                       }, rep_dl1);
    check(!rep_dl1.ok && rep_dl1.failed_kind[..] == "deadlock" && rep_dl1.truncated,
          "frontier deadlock after truncation is still caught under allow_truncated: true");

    //     Case B (multi-init overflow with deadlock at idx 0):
    let init_dl2: CounterModel[3] = [CounterModel { x: -1 }, CounterModel { x: 100 }, CounterModel { x: 101 }];
    var rep_dl2 = spec::VerifyReport {};
    spec::verify_exact(init_dl2[..], acts[..], inv_ok[..], no_wits[..], no_temps[..],
                       spec::VerifyOpts {
                           max_states: 2, check_deadlock: true, progress_every: 0, allow_truncated: true, ..
                       }, rep_dl2);
    check(!rep_dl2.ok && rep_dl2.failed_kind[..] == "deadlock" && rep_dl2.truncated,
          "init-0 deadlock after multi-init truncation is still caught under allow_truncated: true");

    // 6. Boundary opts: `max_states == 1` (truncating & exact 1-state self-loop), `max_states == 0`, `inits.len == 0`!
    var rep_m1_tr = spec::VerifyReport {};
    spec::verify_exact(init1[..], acts[..], inv_ok[..], no_wits[..], no_temps[..],
                       spec::VerifyOpts { max_states: 1, progress_every: 0, .. }, rep_m1_tr);
    check(!rep_m1_tr.ok && rep_m1_tr.truncated && rep_m1_tr.states == 1, "max_states==1 truncates 6-state model");

    let init_self1: CounterModel[1] = [CounterModel { x: 100 }];
    var rep_m1_ok = spec::VerifyReport {};
    spec::verify_exact(init_self1[..], acts[..], inv_ok[..], no_wits[..], no_temps[..],
                       spec::VerifyOpts { max_states: 1, progress_every: 0, .. }, rep_m1_ok);
    check(rep_m1_ok.ok && !rep_m1_ok.truncated && rep_m1_ok.states == 1, "max_states==1 exact 1-state self-loop passes");

    var rep_unlim = spec::VerifyReport {};
    spec::verify_exact(init1[..], acts[..], inv_ok[..], wits_reach[..], temps[..],
                       spec::VerifyOpts { max_states: 0, check_deadlock: true, check_coverage: true, progress_every: 0, .. },
                       rep_unlim);
    check(rep_unlim.ok && !rep_unlim.truncated && rep_unlim.states == 6, "max_states==0 unlimited completes all 6 states");

    let init0: CounterModel[0] = [];
    var rep_empty = spec::VerifyReport {};
    spec::verify_exact(init0[..], acts[..], inv_ok[..], no_wits[..], no_temps[..],
                       spec::VerifyOpts { max_states: 1, progress_every: 0, .. }, rep_empty);
    check(rep_empty.ok && !rep_empty.truncated && rep_empty.states == 0, "empty inits completes cleanly with 0 states");

    write_stdout("PHASE53C_SPEC_TRUNC_VERIFY: 6/6 PASS\n");
}
