// Phase 54B (`54B-DECISION-META-LAWS`) Verification Suite:
//   [1] `gfork_records` <=6-var `PolicyBdd` Decision Table verifier + branchless `u8[64]` LUT compiler
//       (gaps, pairwise conflicts vs benign overlap, shadowed rules, redundant columns, 7-var fail-closed!)
//   [2] `derive::shrink_any<T>` for ints, INT64_MIN, floats/NaN/Inf, nested structs, enums, arrays & `u8[>..]`
//   [3] `checks::ChoiceTape` fail-closed overrun/out-of-range (`TAPE_OVERRUN`/`TAPE_INVALID`, zero `%` wrap)
//       + Conjecture span-structured shortlex `(len, lex)` shrinker (PILOT-MX2 20->2 ops, 3891->1001 exact min!)

import std, test, gfork_records, derive, checks;

// ---- [1] Decision Table Verifier & Branchless LUT Tests ----

fn verify_decision_table_lut(t: test::Suite&) {
    // Hazard #1: >6 vars & negative vars MUST fail closed (0 u64 shift wrap!).
    let d7, ok7 = gfork_records::dt_domain_mask(7);
    let dm1, okm1 = gfork_records::dt_domain_mask(-1);
    test::check(t, "dt_domain_mask(7) and (-1) fail closed", !ok7 && d7 == 0 && !okm1 && dm1 == 0);
    test::check(t, "dt_var out-of-range fails closed",
                gfork_records::dt_var(-1) == 0 && gfork_records::dt_var(6) == 0 && gfork_records::dt_var(7) == 0);

    let r_simple: gfork_records::DecisionRule[1] = [gfork_records::DecisionRule { cond_tt: gfork_records::BDD_TRUE, action: 1 }];
    let rep7 = gfork_records::dt_verify_and_compile(7, r_simple[..]);
    test::check(t, "7-condition DecisionTable fails closed (ok=false)",
                !rep7.ok && !rep7.well_formed && gfork_records::dt_eval_lut(rep7, 0) == gfork_records::DT_UNMATCHED);

    let empty_rules: gfork_records::DecisionRule[>..] = [];
    let rep_empty = gfork_records::dt_verify_and_compile(2, empty_rules[..]);
    test::check(t, "empty rule list fails closed", !rep_empty.ok);

    let bad_act: gfork_records::DecisionRule[1] = [gfork_records::DecisionRule { cond_tt: gfork_records::BDD_TRUE, action: gfork_records::DT_UNMATCHED }];
    let rep_bad_act = gfork_records::dt_verify_and_compile(2, bad_act[..]);
    test::check(t, "DT_UNMATCHED action sentinel rejected fail-closed", !rep_bad_act.ok);

    // Gap / Incompleteness detection: 3 vars, rules cover v0 | v1 | v2 (misses cube 0: 000).
    let v0 = gfork_records::dt_var(0);
    let v1 = gfork_records::dt_var(1);
    let v2 = gfork_records::dt_var(2);
    let gap_rules: gfork_records::DecisionRule[3] = [
        gfork_records::DecisionRule { cond_tt: v0, action: 1 },
        gfork_records::DecisionRule { cond_tt: ~v0 & v1, action: 2 },
        gfork_records::DecisionRule { cond_tt: ~v0 & ~v1 & v2, action: 3 },
    ];
    let rep_gap = gfork_records::dt_verify_and_compile(3, gap_rules[..]);
    test::check(t, "incomplete 3-var table flags gap at cube 0",
                rep_gap.ok && !rep_gap.complete && rep_gap.deterministic && !rep_gap.well_formed &&
                rep_gap.gap_count == 1 && rep_gap.gap_witness.found && rep_gap.gap_witness.cube_idx == 0 &&
                gfork_records::dt_eval_lut(rep_gap, 0) == gfork_records::DT_UNMATCHED &&
                gfork_records::dt_eval_lut(rep_gap, 1) == 1 &&
                gfork_records::dt_eval_lut(rep_gap, 8) == gfork_records::DT_UNMATCHED);

    // Pairwise conflict vs benign overlap + shadowed dead rule.
    let conf_rules: gfork_records::DecisionRule[4] = [
        gfork_records::DecisionRule { cond_tt: v0, action: 1 },         // cubes 1,3
        gfork_records::DecisionRule { cond_tt: v1, action: 2 },         // cube 3 conflicts (1 vs 2), cube 2 fresh
        gfork_records::DecisionRule { cond_tt: ~v0 & ~v1, action: 0 },  // cube 0 fresh
        gfork_records::DecisionRule { cond_tt: v0 & v1, action: 1 },    // completely shadowed by rule 0!
    ];
    let rep_conf = gfork_records::dt_verify_and_compile(2, conf_rules[..]);
    test::check(t, "conflict & shadowed rule detected with minimal witness and first-match LUT",
                rep_conf.ok && rep_conf.complete && !rep_conf.deterministic && !rep_conf.well_formed &&
                rep_conf.conflict_count == 1 && rep_conf.conflict_witness.found &&
                rep_conf.conflict_witness.cube_idx == 3 &&
                (rep_conf.shadowed_rule_mask & (1 << 3)) != 0 &&
                gfork_records::dt_eval_lut(rep_conf, 3) == 1 &&
                gfork_records::dt_eval_lut(rep_conf, 2) == 2 &&
                gfork_records::dt_eval_lut(rep_conf, 0) == 0);

    // Benign overlap (same action -> overlap_mask != 0, conflict_mask == 0, deterministic == true).
    let benign_rules: gfork_records::DecisionRule[3] = [
        gfork_records::DecisionRule { cond_tt: v0, action: 1 },
        gfork_records::DecisionRule { cond_tt: v1, action: 1 },
        gfork_records::DecisionRule { cond_tt: ~v0 & ~v1, action: 0 },
    ];
    let rep_ben = gfork_records::dt_verify_and_compile(2, benign_rules[..]);
    test::check(t, "same-action overlap stays deterministic (conflict_count=0)",
                rep_ben.ok && rep_ben.complete && rep_ben.deterministic && rep_ben.overlap_mask != 0 && rep_ben.conflict_count == 0);

    // Redundant condition column: 3 vars, action depends ONLY on v0 and v1 (v2 is redundant!).
    let red_rules: gfork_records::DecisionRule[3] = [
        gfork_records::DecisionRule { cond_tt: v0, action: 1 },
        gfork_records::DecisionRule { cond_tt: ~v0 & v1, action: 2 },
        gfork_records::DecisionRule { cond_tt: ~v0 & ~v1, action: 0 },
    ];
    let rep_red = gfork_records::dt_verify_and_compile(3, red_rules[..]);
    test::check(t, "redundant condition column v2 detected cleanly (mask=4)",
                rep_red.ok && rep_red.well_formed && rep_red.redundant_var_mask == 4);

    // 6-var `dt_policy_lut` 64/64 exact parity against `PolicyBdd`!
    let expr = "owner_or_admin && acr >= 2";
    let bdd = gfork_records::parse_policy_bdd(expr);
    let rep_pol = gfork_records::dt_policy_lut(expr);
    let dom = gfork_records::policy_domain_mask(bdd.has_role, bdd.req_role, bdd.has_acr, bdd.min_acr);
    var pol_match = rep_pol.ok && rep_pol.well_formed;
    for c in 0..64 {
        let in_dom = ((dom >> (c as! u64)) & 1) != 0;
        let got = gfork_records::dt_eval_lut(rep_pol, c as! u64);
        if in_dom {
            let want: u8 = if gfork_records::bdd_eval_cube(bdd.tt, c) { 1 } else { 0 };
            if got != want { pol_match = false; break; }
        } else {
            if got != gfork_records::DT_UNMATCHED { pol_match = false; break; }
        }
    }
    test::check(t, "dt_policy_lut 6-var 64/64 exact parity with PolicyBdd over reachable domain", pol_match);

    let rep_bad_pol = gfork_records::dt_policy_lut("invalid$$$expr");
    test::check(t, "dt_policy_lut invalid expr fails closed", !rep_bad_pol.ok);

    // Constant policies ("allow"/"deny"), n_vars=0, and rules.len=64 vs 65 boundary!
    let rep_allow = gfork_records::dt_policy_lut("allow");
    let rep_deny = gfork_records::dt_policy_lut("deny");
    test::check(t, "dt_policy_lut allow/deny are well_formed with 0 shadowed rules & 0x3F redundant vars",
                rep_allow.ok && rep_allow.well_formed && rep_allow.shadowed_rule_mask == 0 &&
                rep_allow.redundant_var_mask == 0x3F && gfork_records::dt_eval_lut(rep_allow, 0) == 1 &&
                rep_deny.ok && rep_deny.well_formed && rep_deny.shadowed_rule_mask == 0 &&
                rep_deny.redundant_var_mask == 0x3F && gfork_records::dt_eval_lut(rep_deny, 0) == 0);

    let rep0 = gfork_records::dt_verify_and_compile(0, r_simple[..]);
    test::check(t, "n_vars=0 single-cell DecisionTable compiles cleanly",
                rep0.ok && rep0.well_formed && gfork_records::dt_eval_lut(rep0, 0) == 1 &&
                gfork_records::dt_eval_lut(rep0, 1) == gfork_records::DT_UNMATCHED);

    var rules64: gfork_records::DecisionRule[>..] = [];
    for c in 0..64 {
        rules64.push(gfork_records::DecisionRule { cond_tt: (1 as u64) << (c as! u64), action: (c & 7) as! u8 });
    }
    let rep64 = gfork_records::dt_verify_and_compile(6, rules64[..]);
    rules64.push(gfork_records::DecisionRule { cond_tt: 1, action: 0 });
    let rep65 = gfork_records::dt_verify_and_compile(6, rules64[..]);
    test::check(t, "rules.len=64 well_formed & rules.len=65 fails closed",
                rep64.ok && rep64.well_formed && gfork_records::dt_eval_lut(rep64, 63) == 7 && !rep65.ok);
}

// ---- [2] `derive::shrink_any<T>` Tests ----

struct SampleOrder {
    id:   i64  = 0,
    qty:  u32  = 0,
    flag: bool = false,
    tag:  u8   = 0,
}

enum SampleCmd {
    Noop,
    Set { k: u8, v: i32 },
    Crash { code: i32, extra: i32 },
}

fn pred_i64_ge_1001(x: const i64&) -> bool { return x >= 1001; }
fn pred_i64_abs_ge_13(x: const i64&) -> bool { return x <= -13 || x >= 13; }
fn pred_i64_nonzero(x: const i64&) -> bool { return x != 0; }
fn pred_f64_ge_1_5(x: const f64&) -> bool { return !is_finite(x) || x >= 1.5; }
fn pred_order_bug(o: const SampleOrder&) -> bool { return o.qty >= 17 && o.flag; }
fn pred_cmd_any(c: const SampleCmd&) -> bool { let _ = c; return true; }
fn pred_cmd_crash42(c: const SampleCmd&) -> bool {
    return match c {
        .Crash cr => cr.code >= 42,
        _ => false,
    };
}
fn pred_bytes_has_xy(b: const u8[>..]&) -> bool {
    var saw_x = false;
    for ch in b {
        if ch == 'X' { saw_x = true; }
        else if saw_x && ch == 'Y' { return true; }
    }
    return false;
}
fn pred_i8_le_m100(x: const i8&) -> bool { return x <= -100; }
fn pred_f32_ge_33m(x: const f32&) -> bool { return x >= 33554432.0; }
fn pred_u128_hi_ge_5(x: const U128&) -> bool { return x.hi >= 5; }
fn pred_arr4_sum_ge_10(a: const i32[4]&) -> bool { return a[0] + a[1] + a[2] + a[3] >= 10; }
fn pred_never_i64(x: const i64&) -> bool { let _ = x; return false; }

fn verify_derive_shrink_any(t: test::Suite&) {
    var x: i64 = 3891;
    let st_x = derive::shrink_any(x, 256, pred_i64_ge_1001);
    test::check(t, "shrink_any i64 3891 -> exact 1001", x == 1001 && st_x > 0 && st_x <= 128);

    var y: i64 = -5000;
    let st_y = derive::shrink_any(y, 256, pred_i64_abs_ge_13);
    test::check(t, "shrink_any negative i64 mirrors to positive exact 13", y == 13 && st_y > 0);

    var imin: i64 = -9223372036854775807 - 1;
    let st_min = derive::shrink_any(imin, 256, pred_i64_nonzero);
    test::check(t, "shrink_any INT64_MIN terminates safely without overflow",
                (imin == 1 || imin == -1) && st_min > 0 && st_min <= 256);

    // Regression: narrow signed MIN (-128) & large f32 (33554432.0) must NOT emit self-candidates or spin!
    var i8m: i8 = -128;
    let st_i8 = derive::shrink_any(i8m, 128, pred_i8_le_m100);
    test::check(t, "shrink_any i8(-128) shrinks to exact -100 without self-wrap spin",
                i8m == -100 && st_i8 > 0 && st_i8 < 64);

    var f32big: f32 = 33554432.0;
    let st_f32 = derive::shrink_any(f32big, 64, pred_f32_ge_33m);
    test::check(t, "shrink_any f32(2^25) terminates immediately without rounding self-spin",
                f32big == 33554432.0 && st_f32 > 0 && st_f32 < 10);

    var u128v = U128 { lo: 99999, hi: 200 };
    let _ = derive::shrink_any(u128v, 256, pred_u128_hi_ge_5);
    test::check(t, "shrink_any U128 shrinks to {lo:0, hi:5}", u128v.lo == 0 && u128v.hi == 5);

    var arr4: i32[4] = [50, 40, 30, 20];
    let _ = derive::shrink_any(arr4, 256, pred_arr4_sum_ge_10);
    test::check(t, "shrink_any fixed array i32[4] shrinks to sum == 10",
                arr4[0] + arr4[1] + arr4[2] + arr4[3] == 10 && arr4[0] == 0);

    var f_nan: f64 = 0.0 / 0.0;
    let st_fn = derive::shrink_any(f_nan, 64, pred_f64_ge_1_5);
    test::check(t, "shrink_any NaN stays valid & bounded", st_fn > 0 && st_fn <= 64);

    var f_val: f64 = 42.5;
    let st_fv = derive::shrink_any(f_val, 64, pred_f64_ge_1_5);
    test::check(t, "shrink_any finite f64 shrinks monotonically toward 1.5",
                f_val >= 1.5 && f_val < 3.0 && st_fv > 0 && st_fv <= 64);

    var ord = SampleOrder { id: 99999, qty: 4123, flag: true, tag: 200 };
    let st_ord = derive::shrink_any(ord, 256, pred_order_bug);
    test::check(t, "shrink_any nested struct shrinks to (0, 17, true, 0)",
                ord.id == 0 && ord.qty == 17 && ord.flag && ord.tag == 0 && st_ord > 0);

    var c1: SampleCmd = .Crash { code: 50, extra: 99 };
    let _ = derive::shrink_any(c1, 64, pred_cmd_any);
    let is_noop = match c1 { .Noop => true, _ => false };
    test::check(t, "shrink_any enum shrinks to earlier variant (Noop)", is_noop);

    var c2: SampleCmd = .Crash { code: 999, extra: 777 };
    let _ = derive::shrink_any(c2, 256, pred_cmd_crash42);
    let c2_min = match c2 { .Crash cr => cr.code == 42 && cr.extra == 0, _ => false };
    test::check(t, "shrink_any enum payload shrinks Crash{999,777} -> Crash{42,0}", c2_min);

    var bv: u8[>..] = [];
    bv.append("aaaaaaXbbbbbbbbbbbbbYcccccccccccc");
    let st_bv = derive::shrink_any(bv, 256, pred_bytes_has_xy);
    test::check(t, "shrink_any u8[>..] shrinks 33B -> exact 2B XY", bv[..] == "XY" && st_bv > 0);

    // Fail-closed: non-failing input or max_steps <= 0 leaves value untouched and returns 0.
    var untouched: i64 = 777;
    let s0 = derive::shrink_any(untouched, 64, pred_never_i64);
    let s_zero = derive::shrink_any(x, 0, pred_i64_ge_1001);
    test::check(t, "shrink_any fail-closed on non-failing input and max_steps=0",
                s0 == 0 && untouched == 777 && s_zero == 0 && x == 1001);
}

// ---- [3] `checks::ChoiceTape` & Shortlex `(len, lex)` Shrinker Tests ----

// PILOT-MX2 stateful oracle: sequence of spans (`op`: 0=noop, 1=put(u16 val), 2=trigger).
// Fails iff `put(val >= 1001)` happened before `trigger()`.
fn pilot_mx2_oracle(t: checks::ChoiceTape&) -> bool {
    var armed = false;
    var triggered = false;
    var steps: i64 = 0;
    while t.pos < t.bytes.len && steps < 64 {
        let sp = checks::tape_begin_span(t, 1);
        let op = checks::tape_draw_u64(t, 2);
        if !checks::tape_ok(t) { return false; }
        if op == 1 {
            let v = checks::tape_draw_u64(t, 65535);
            if !checks::tape_ok(t) { return false; }
            if v >= 1001 { armed = true; }
        } else if op == 2 {
            if armed { triggered = true; }
        }
        checks::tape_end_span(t, sp);
        steps += 1;
    }
    return checks::tape_ok(t) && triggered;
}

// Adversarial oracle that tries to return `true` even on overrun (shrinker MUST still reject it!).
fn lying_overrun_oracle(t: checks::ChoiceTape&) -> bool {
    let a = checks::tape_draw_u8(t);
    let b = checks::tape_draw_u8(t);
    let _ = a + b;
    return true;
}

fn verify_choice_tape_and_shrinker(t: test::Suite&) {
    // Hazard #2: Truncated / overrun replay MUST set TAPE_OVERRUN (NEVER silent `%` wrap!).
    var tp = checks::ChoiceTape {};
    let two_b: u8[2] = [0x11, 0x22];
    checks::tape_init_replay(tp, two_b[..]);
    let b0 = checks::tape_draw_u8(tp);
    let b1 = checks::tape_draw_u8(tp);
    let ok_before = checks::tape_ok(tp);
    let b2 = checks::tape_draw_u8(tp);
    test::check(t, "truncated tape u8 overrun sets TAPE_OVERRUN (never wraps)",
                ok_before && b0 == 0x11 && b1 == 0x22 && b2 == 0 && tp.status == checks::TAPE_OVERRUN && !checks::tape_ok(tp));

    let one_b: u8[1] = [0x01];
    checks::tape_init_replay(tp, one_b[..]);
    let _ = checks::tape_draw_u64(tp, 1000);
    test::check(t, "truncated tape 2B u64 draw sets TAPE_OVERRUN", tp.status == checks::TAPE_OVERRUN);

    let oob_u64: u8[1] = [16];
    checks::tape_init_replay(tp, oob_u64[..]);
    let v_oob = checks::tape_draw_u64(tp, 5);
    test::check(t, "replay val > max_val sets TAPE_INVALID (zero silent modulo wrap)",
                v_oob == 0 && tp.status == checks::TAPE_INVALID && !checks::tape_ok(tp));

    let bad_bool: u8[1] = [2];
    checks::tape_init_replay(tp, bad_bool[..]);
    let _ = checks::tape_draw_bool(tp);
    test::check(t, "replay bool > 1 sets TAPE_INVALID", tp.status == checks::TAPE_INVALID);

    checks::tape_init_record(tp, 42, 3);
    let _ = checks::tape_draw_u8(tp);
    let _ = checks::tape_draw_u8(tp);
    let _ = checks::tape_draw_u8(tp);
    let ok_at_3 = checks::tape_ok(tp);
    let _ = checks::tape_draw_u8(tp);
    test::check(t, "record overrun past max_bytes sets TAPE_OVERRUN", ok_at_3 && tp.status == checks::TAPE_OVERRUN);

    checks::tape_init_record(tp, 99, 64);
    let _ = checks::tape_draw_i64(tp, 10, 5);
    test::check(t, "tape_draw_i64(hi < lo) sets TAPE_INVALID", tp.status == checks::TAPE_INVALID);

    // Deterministic Record -> Replay bit-exact parity (1B, 2B, 4B, 8B UINT64_MAX & full INT64_MIN..INT64_MAX!).
    checks::tape_init_record(tp, 0xCAFEBABE, 256);
    let rb0 = checks::tape_draw_bool(tp);
    let ru8 = checks::tape_draw_u8(tp);
    let ru16 = checks::tape_draw_u64(tp, 5000);
    let ru32 = checks::tape_draw_u64(tp, 0x12345678);
    let ru64 = checks::tape_draw_u64(tp, 0xFFFFFFFFFFFFFFFF);
    let ri64 = checks::tape_draw_i64(tp, -9223372036854775807 - 1, 9223372036854775807);
    let rec_ok = checks::tape_ok(tp);
    var saved: u8[>..] = [];
    saved.append(tp.bytes[..]);

    checks::tape_init_replay(tp, saved[..]);
    let pb0 = checks::tape_draw_bool(tp);
    let pu8 = checks::tape_draw_u8(tp);
    let pu16 = checks::tape_draw_u64(tp, 5000);
    let pu32 = checks::tape_draw_u64(tp, 0x12345678);
    let pu64 = checks::tape_draw_u64(tp, 0xFFFFFFFFFFFFFFFF);
    let pi64 = checks::tape_draw_i64(tp, -9223372036854775807 - 1, 9223372036854775807);
    test::check(t, "ChoiceTape record->replay bit-exact parity (1B/2B/4B/8B/full i64)",
                rec_ok && checks::tape_ok(tp) && tp.pos == saved.len &&
                rb0 == pb0 && ru8 == pu8 && ru16 == pu16 && ru32 == pu32 && ru64 == pu64 && ri64 == pi64);

    // Lying overrun oracle: tape_shrink MUST NOT shrink below the 2 valid bytes needed!
    let orig_two: u8[2] = [0x09, 0x05];
    let lie_res = checks::tape_shrink(orig_two[..], 128, lying_overrun_oracle);
    test::check(t, "tape_shrink rejects overrun even if oracle lies and returns true",
                lie_res.final_len == 2 && lie_res.shrunk[0] == 0 && lie_res.shrunk[1] == 0 && lie_res.strict_descent_ok);

    // PILOT-MX2: 20-op stateful sequence with put(3891) at op 14 & trigger() at op 18 -> shrinks to EXACT 2 ops put(1001) + trigger()!
    var mx2: u8[>..] = [];
    for i in 0..20 {
        if i == 14 {
            mx2.push(1);
            mx2.push(15);
            mx2.push(51);
        } else if i == 18 {
            mx2.push(2);
        } else if (i % 3) == 0 {
            mx2.push(1);
            mx2.push(0);
            mx2.push((i * 7) as! u8);
        } else {
            mx2.push(0);
        }
    }
    let sr = checks::tape_shrink(mx2[..], 512, pilot_mx2_oracle);
    // Exact global minimum is 4 bytes: [1, 0x03, 0xE9, 2] == put(1001) + trigger()!
    let exact_min = sr.final_len == 4 && sr.shrunk[0] == 1 &&
                    ((((sr.shrunk[1] as u64) << 8) | sr.shrunk[2]) == 1001) &&
                    sr.shrunk[3] == 2;
    checks::tape_init_replay(tp, sr.shrunk[..]);
    let replays_ok = pilot_mx2_oracle(tp) && checks::tape_ok(tp) && tp.pos == sr.shrunk.len;
    var mx2_msg: u8[>..] = [];
    format(mx2_msg, "orig_len=", sr.orig_len, " final_len=", sr.final_len, " calls=", sr.oracle_calls);
    test::check(t, "PILOT-MX2 ChoiceTape shrinks 20 ops + 3891 -> exact 2 ops + 1001 global min",
                exact_min && replays_ok && sr.strict_descent_ok &&
                checks::tape_is_strictly_smaller(sr.shrunk[..], mx2[..]) &&
                sr.oracle_calls <= 200, mx2_msg[..]);

    // Step cap strictly enforced & non-failing orig fails closed cleanly!
    let cap_res = checks::tape_shrink(mx2[..], 3, pilot_mx2_oracle);
    let noop_tape: u8[2] = [0, 0];
    let nf_res = checks::tape_shrink(noop_tape[..], 64, pilot_mx2_oracle);
    test::check(t, "tape_shrink enforces max_calls=3 cap & fails closed on non-failing orig",
                cap_res.oracle_calls <= 3 && cap_res.strict_descent_ok &&
                nf_res.oracle_calls == 1 && nf_res.steps_accepted == 0 && nf_res.shrunk[..] == noop_tape[..]);
}

fn main() {
    var t = test::begin(20270102);
    verify_decision_table_lut(t);
    verify_derive_shrink_any(t);
    verify_choice_tape_and_shrinker(t);
    exit(test::finish(t, "54B-DECISION-META-LAWS"));
}
