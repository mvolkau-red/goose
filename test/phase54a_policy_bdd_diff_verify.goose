// `54A-POLICY-BDD-DIFF` Verification:
//   T1: Exhaustive 64/64 oracle parity of `policy_bdd_diff` & `bdd_decode_witness` across all 6 variables
//   T2: Policy evolution scenarios: pure escalation, pure regression, mixed escalation+regression,
//       semantic equivalence (`unchanged == true` despite syntactic rewrite)
//   T3: `policy_expr_diff` fail-closed guards (invalid syntax, mismatched `role(...)` / `acr >= N` atoms)
//   T4: `format_policy_witness` exact 1-line CI diagnostic formatting + `abortfree` proof
import gfork_records;

fn check(cond: bool, msg: const u8[:]) {
    if !cond {
        write_stderr(str("FAIL: ", msg, "\n")[..]);
        exit(1);
    }
}

pure fn eval_policy_row(tt: u64, sa: bool, oa: bool, own: bool, au: bool, rl: bool, ac: bool) -> bool {
    let idx: i64 = (if sa { 1 } else { 0 }) | (if oa { 2 } else { 0 }) | (if own { 4 } else { 0 }) |
                   (if au { 8 } else { 0 }) | (if rl { 16 } else { 0 }) | (if ac { 32 } else { 0 });
    return gfork_records::bdd_eval_cube(tt, idx);
}

abortfree fn diff_abortfree(a: u64, b: u64) -> i64 {
    let d = gfork_records::policy_bdd_diff(a, b);
    return d.escalation_n * 100 + d.regression_n + (if d.esc_witness.found { d.esc_witness.cube_idx } else { 0 });
}

fn verify_diff_oracle(old_tt: u64, new_tt: u64) {
    let d = gfork_records::policy_bdd_diff(old_tt, new_tt);
    var exp_esc_n: i64 = 0;
    var exp_reg_n: i64 = 0;
    var first_esc: i64 = -1;
    var first_reg: i64 = -1;
    for i in 0..64 {
        let sa = (i & 1) != 0;
        let oa = (i & 2) != 0;
        let own = (i & 4) != 0;
        let au = (i & 8) != 0;
        let rl = (i & 16) != 0;
        let ac = (i & 32) != 0;
        let o = eval_policy_row(old_tt, sa, oa, own, au, rl, ac);
        let n = eval_policy_row(new_tt, sa, oa, own, au, rl, ac);
        check(gfork_records::bdd_eval_cube(d.escalations, i) == (!o && n), "escalation bit oracle");
        check(gfork_records::bdd_eval_cube(d.regressions, i) == (o && !n), "regression bit oracle");
        if !o && n {
            exp_esc_n += 1;
            if first_esc < 0 { first_esc = i; }
        }
        if o && !n {
            exp_reg_n += 1;
            if first_reg < 0 { first_reg = i; }
        }
    }
    check(d.escalation_n == exp_esc_n && d.regression_n == exp_reg_n, "popcount mismatch");
    check(d.unchanged == (exp_esc_n == 0 && exp_reg_n == 0), "unchanged flag mismatch");
    if first_esc >= 0 {
        let w = d.esc_witness;
        check(w.found && w.cube_idx == first_esc, "minimal esc witness index");
        check(!eval_policy_row(old_tt, w.super_admin, w.org_admin, w.owner, w.auth, w.role_ok, w.acr_ok) &&
              eval_policy_row(new_tt, w.super_admin, w.org_admin, w.owner, w.auth, w.role_ok, w.acr_ok),
              "esc witness must deny under old and allow under new");
    } else {
        check(!d.esc_witness.found && d.esc_witness.cube_idx == -1, "empty esc witness");
    }
    if first_reg >= 0 {
        let w = d.reg_witness;
        check(w.found && w.cube_idx == first_reg, "minimal reg witness index");
        check(eval_policy_row(old_tt, w.super_admin, w.org_admin, w.owner, w.auth, w.role_ok, w.acr_ok) &&
              !eval_policy_row(new_tt, w.super_admin, w.org_admin, w.owner, w.auth, w.role_ok, w.acr_ok),
              "reg witness must allow under old and deny under new");
    } else {
        check(!d.reg_witness.found && d.reg_witness.cube_idx == -1, "empty reg witness");
    }
}

fn t1_exhaustive_64_oracle() {
    let tts: u64[8] = [
        gfork_records::BDD_FALSE,
        gfork_records::BDD_TRUE,
        gfork_records::BDD_AUTH & gfork_records::BDD_OWNER,
        gfork_records::BDD_AUTH & (gfork_records::BDD_OWNER | gfork_records::BDD_SUPER_ADMIN),
        gfork_records::BDD_AUTH & gfork_records::BDD_ROLE_OK & gfork_records::BDD_ACR_OK,
        gfork_records::BDD_AUTH & (gfork_records::BDD_ORG_ADMIN | gfork_records::BDD_ROLE_OK),
        0x8000000000000001,
        0x0123456789ABCDEF,
    ];
    for a in tts {
        for b in tts { verify_diff_oracle(a, b); }
    }
    // Single-bit witness decode check for all 64 cubes (kills every bit-index typo in `bdd_decode_witness`!)
    for bit in 0..64 {
        let w = gfork_records::bdd_decode_witness((1 as u64) << (bit as! u64));
        check(w.found && w.cube_idx == bit &&
              w.super_admin == ((bit & 1) != 0) &&
              w.org_admin == ((bit & 2) != 0) &&
              w.owner == ((bit & 4) != 0) &&
              w.auth == ((bit & 8) != 0) &&
              w.role_ok == ((bit & 16) != 0) &&
              w.acr_ok == ((bit & 32) != 0),
              "64/64 single-bit witness decode mismatch");
    }
    check(!gfork_records::bdd_eval_cube(gfork_records::BDD_TRUE, -1) &&
          !gfork_records::bdd_eval_cube(gfork_records::BDD_TRUE, 64),
          "out-of-range cube_idx must return false");
    print("  [1/4] exhaustive 64x64 oracle + 64/64 single-bit witness decode OK\n");
}

fn t2_policy_evolution_scenarios() {
    // 2a. Pure escalation: `self_only` -> `owner` (reachable domain masks out impossible `org_admin && !owner`: 4 esc!)
    let d_esc, ok1 = gfork_records::policy_expr_diff("self_only", "owner");
    check(ok1 && !d_esc.unchanged && d_esc.escalation_n == 4 && d_esc.regression_n == 0,
          "self_only -> owner must have 4 reachable escalations, 0 regressions");
    check(d_esc.esc_witness.found && d_esc.esc_witness.super_admin && !d_esc.esc_witness.owner &&
          !d_esc.esc_witness.org_admin && d_esc.esc_witness.auth && d_esc.esc_witness.cube_idx == 9,
          "self_only -> owner minimal escalation witness must be cube=9 (super_admin=1,org_admin=0,owner=0,auth=1)");

    // 2b. Pure regression: `authenticated` -> `authenticated && acr >= 2` (12 reachable regressions)
    let d_reg, ok2 = gfork_records::policy_expr_diff("authenticated", "authenticated && acr >= 2");
    check(ok2 && !d_reg.unchanged && d_reg.escalation_n == 0 && d_reg.regression_n == 12,
          "adding acr >= 2 must have 0 escalations, 12 reachable regressions");
    check(d_reg.reg_witness.found && d_reg.reg_witness.auth && !d_reg.reg_witness.acr_ok &&
          d_reg.reg_witness.cube_idx == 8,
          "adding acr >= 2 minimal regression witness must be cube=8 (auth=1,acr=0)");

    // 2c. Runtime coupling (`org_admin => owner`): `self_only -> org_admin` is a PURE regression (0 escalations, 8 regressions)!
    let d_oa, ok_oa = gfork_records::policy_expr_diff("self_only", "org_admin");
    check(ok_oa && !d_oa.unchanged && d_oa.escalation_n == 0 && d_oa.regression_n == 8 &&
          !d_oa.esc_witness.found && d_oa.reg_witness.owner && !d_oa.reg_witness.org_admin,
          "self_only -> org_admin must have 0 false-positive escalations (org_admin => owner)");

    // 2d. Genuinely mixed escalation + regression: `self_only` -> `super_admin` (4 esc, 8 reg)
    let d_mix, ok3 = gfork_records::policy_expr_diff("self_only", "super_admin");
    check(ok3 && !d_mix.unchanged && d_mix.escalation_n == 4 && d_mix.regression_n == 8,
          "self_only -> super_admin must have 4 escalations and 8 regressions");
    check(d_mix.esc_witness.super_admin && !d_mix.esc_witness.owner &&
          d_mix.reg_witness.owner && !d_mix.reg_witness.super_admin,
          "mixed witnesses must separate super_admin vs owner");

    // 2e. Runtime role & acr couplings: `role(admin) <-> super_admin` & `authenticated <-> acr >= 0` are unchanged,
    //     and `super_admin -> role(3)` has 0 regressions (`super_admin => (roles & 3) != 0`)!
    let d_ra, ok_ra = gfork_records::policy_expr_diff("role(admin)", "super_admin");
    check(ok_ra && d_ra.unchanged && d_ra.escalation_n == 0 && d_ra.regression_n == 0,
          "role(admin) <-> super_admin must be unchanged over reachable domain");
    let d_r3, ok_r3 = gfork_records::policy_expr_diff("super_admin", "role(3)");
    check(ok_r3 && !d_r3.unchanged && d_r3.regression_n == 0 && d_r3.escalation_n > 0,
          "super_admin -> role(3) must have 0 regressions");
    let d_ro, ok_ro = gfork_records::policy_expr_diff("org_admin", "role(org_admin)");
    check(ok_ro && !d_ro.unchanged && d_ro.regression_n == 0 && d_ro.escalation_n == 8,
          "org_admin -> role(org_admin) must have 0 regressions and 8 escalations");
    let d_a0, ok_a0 = gfork_records::policy_expr_diff("authenticated", "acr >= 0");
    check(ok_a0 && d_a0.unchanged && d_a0.escalation_n == 0 && d_a0.regression_n == 0,
          "authenticated <-> acr >= 0 must be unchanged (acr is u8)");
    let d_a2_rel, ok_a2_rel = gfork_records::policy_expr_diff("acr >= 2", "authenticated");
    check(ok_a2_rel && !d_a2_rel.unchanged && d_a2_rel.escalation_n == 12 && d_a2_rel.regression_n == 0,
          "relaxing acr >= 2 -> authenticated must have 12 escalations and 0 regressions");

    // 2f. Semantic equivalence (De Morgan / absorption rewrite) -> unchanged!
    let d_eq, ok4 = gfork_records::policy_expr_diff(
        "owner || (self_only && role(editor))",
        "authenticated && (super_admin || owner)",
    );
    check(ok4 && d_eq.unchanged && d_eq.escalation_n == 0 && d_eq.regression_n == 0 &&
          !d_eq.esc_witness.found && !d_eq.reg_witness.found,
          "semantically equivalent rewrite must report unchanged");

    // 2g. Anon escalation check: `self_only` -> `allow` catches cube=0 (all false, unauthenticated!)
    let d_anon, ok5 = gfork_records::policy_expr_diff("self_only", "allow");
    check(ok5 && d_anon.esc_witness.found && d_anon.esc_witness.cube_idx == 0 && !d_anon.esc_witness.auth,
          "self_only -> allow must catch cube=0 anonymous escalation");
    print("  [2/4] policy evolution (reachable couplings, escalation/regression/mixed/equivalence/anon) OK\n");
}

fn t3_fail_closed_guards() {
    let d_bad1, ok_bad1 = gfork_records::policy_expr_diff("not_a_policy", "owner");
    let d_bad2, ok_bad2 = gfork_records::policy_expr_diff("owner", "(((");
    check(!ok_bad1 && !d_bad1.unchanged && !ok_bad2 && !d_bad2.unchanged,
          "invalid syntax must fail closed with unchanged=false");

    // Different `role(...)` atoms reuse v4 (`BDD_ROLE_OK`) -> MUST fail closed with unchanged=false!
    let d_rd, ok_role_diff = gfork_records::policy_expr_diff("role(admin)", "role(viewer)");
    check(!ok_role_diff && !d_rd.unchanged, "mismatched role(...) atoms must fail closed");
    // Same `role(...)` atom across old & new IS comparable!
    let d_role_same, ok_role_same = gfork_records::policy_expr_diff("role(editor) && self_only", "role(editor)");
    check(ok_role_same && d_role_same.escalation_n == 4 && d_role_same.regression_n == 0,
          "matching role(editor) must diff cleanly");

    // Different `acr >= N` thresholds reuse v5 (`BDD_ACR_OK`) -> MUST fail closed with unchanged=false!
    let d_ad, ok_acr_diff = gfork_records::policy_expr_diff("acr >= 2", "acr >= 1");
    check(!ok_acr_diff && !d_ad.unchanged, "mismatched acr >= N thresholds must fail closed");
    let d_acr_same, ok_acr_same = gfork_records::policy_expr_diff("acr >= 2", "acr >= 2 && owner");
    check(ok_acr_same && d_acr_same.escalation_n == 0 && d_acr_same.regression_n == 2,
          "matching acr >= 2 must diff cleanly");
    print("  [3/4] policy_expr_diff fail-closed guards (syntax + role/acr mismatch + unchanged=false) OK\n");
}

fn t4_format_and_abortfree() {
    var s0: u8[>..] = [];
    gfork_records::format_policy_witness(s0, gfork_records::bdd_decode_witness(0));
    check(s0[..] == "none", "empty witness formats as none");

    // Separating cubes (9, 21, 38, 56): every pair of the 6 variable columns is distinct and non-constant!
    var s1: u8[>..] = [];
    gfork_records::format_policy_witness(s1, gfork_records::bdd_decode_witness((1 as u64) << 9));
    check(s1[..] == "cube=9(super_admin=1,org_admin=0,owner=0,auth=1,role=0,acr=0)", "cube=9 format");
    var s2: u8[>..] = [];
    gfork_records::format_policy_witness(s2, gfork_records::bdd_decode_witness((1 as u64) << 21));
    check(s2[..] == "cube=21(super_admin=1,org_admin=0,owner=1,auth=0,role=1,acr=0)", "cube=21 format");
    var s3: u8[>..] = [];
    gfork_records::format_policy_witness(s3, gfork_records::bdd_decode_witness((1 as u64) << 38));
    check(s3[..] == "cube=38(super_admin=0,org_admin=1,owner=1,auth=0,role=0,acr=1)", "cube=38 format");
    var s4: u8[>..] = [];
    gfork_records::format_policy_witness(s4, gfork_records::bdd_decode_witness((1 as u64) << 56));
    check(s4[..] == "cube=56(super_admin=0,org_admin=0,owner=0,auth=1,role=1,acr=1)", "cube=56 format");

    check(diff_abortfree(gfork_records::BDD_FALSE, gfork_records::BDD_TRUE) == 6400, "abortfree diff check");
    print("  [4/4] format_policy_witness (separating cubes) + abortfree OK\n");
}

fn main() {
    print("=== 54A-POLICY-BDD-DIFF Verification ===\n");
    t1_exhaustive_64_oracle();
    t2_policy_evolution_scenarios();
    t3_fail_closed_guards();
    t4_format_and_abortfree();
    print("PASS: 54A-POLICY-BDD-DIFF (4/4)\n");
}
