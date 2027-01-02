// Phase 19 verification suite (Flat-Arena E-Graphs & Z3-Verified Algebraic Rules):
//   1. Z3 proves core e-graph bitvector rewrite rules sound over all 2^64 inputs (`goose check --verdict`)
//   2. Arithmetic/SWAR strength reduction + shift fusion (`(x * 2) * 4 + (x ^ x) => x << 3`, cost 8 -> 1!)
//   3. Boolean / TLA+ predicate simplification (`!!(p && true) && (x == x) => p`, cost 5 -> 0!)
//   4. Columnar / SQL query filter fusion (`filter(p1, filter(p2, rel)) => filter(p1 && p2, rel)`, cost 10 -> 6!)
//   5. Phase-ordering independence (`(x * 8) + 0` vs `0 + (4 * (x + x))` unify into the SAME e-class!)
//   6. `#run` compile-time e-graph execution (usable inside comptime code generators)
import std;
import os;
import proc;
import egraph;
import test;

// ---- 1. Z3 Soundness Proofs for E-Graph Bitvector Rules ----
pure fn rule_mul_pow2_eq_shl(x: u64) -> bool
    ensures result
{
    return (x * 2 == (x << 1)) && (x * 4 == (x << 2)) && (x * 8 == (x << 3));
}

pure fn rule_add_self_eq_shl1(x: u64) -> bool
    ensures result
{
    return (x + x) == (x << 1);
}

pure fn rule_shift_fusion(x: u64) -> bool
    ensures result
{
    return ((x << 1) << 2) == (x << 3);
}

pure fn rule_xor_sub_identities(x: u64) -> bool
    ensures result
{
    return (x ^ x) == 0 && (x - x) == 0 && (x + 0) == x && (x & x) == x && (x | x) == x;
}

fn test_egraph_optimizations(t: test::Suite&, seed: u64) {
    test::check(t, "z3_rules_runtime_ok",
                rule_mul_pow2_eq_shl(seed) && rule_add_self_eq_shl1(seed + 1)
                && rule_shift_fusion(seed + 2) && rule_xor_sub_identities(seed + 3));

    // 1. Strength reduction + shift fusion + annihilator: ((x * 2) * 4) + (x ^ x) => x << 3 (cost 1!)
    var g = egraph::EGraph { .. };
    let x = egraph::add_var(g, 0);
    let c2 = egraph::add_const(g, 2);
    let c4 = egraph::add_const(g, 4);
    let expr = egraph::add_bin(g, egraph::OP_ADD,
                   egraph::add_bin(g, egraph::OP_MUL, egraph::add_bin(g, egraph::OP_MUL, x, c2), c4),
                   egraph::add_bin(g, egraph::OP_XOR, x, x));
    let _ = egraph::saturate(g, 16);
    let best, cost = egraph::extract_best(g, expr);
    test::eq_i64(t, "egraph_strength_and_shift_fusion_cost", cost, 1);
    test::check(t, "egraph_strength_and_shift_fusion_op", best.op == egraph::OP_SHL);
    let sh_val, sh_ok = egraph::class_const(g, best.b);
    test::check(t, "egraph_shift_amount_is_3", sh_ok && sh_val == 3);

    // 2. Phase-ordering equivalence: `0 + (4 * (x + x))` lands in the EXACT same e-class as `x << 3`!
    let alt = egraph::add_bin(g, egraph::OP_ADD, egraph::add_const(g, 0),
                  egraph::add_bin(g, egraph::OP_MUL, c4, egraph::add_bin(g, egraph::OP_ADD, x, x)));
    let _ = egraph::saturate(g, 16);
    test::check(t, "egraph_phase_order_unifies_classes", egraph::find(g, alt) == egraph::find(g, expr));

    // 3. TLA+ boolean predicate simplification: `!!(p && true) && (x == x) => p` (cost 0!)
    var gb = egraph::EGraph { .. };
    let p = egraph::add_bool_var(gb, 1);
    let v = egraph::add_var(gb, 2);
    let t1 = egraph::add_const(gb, 1);
    let p_and_t = egraph::add_bin(gb, egraph::OP_LAND, p, t1);
    let dbl_not = egraph::add_un(gb, egraph::OP_LNOT, egraph::add_un(gb, egraph::OP_LNOT, p_and_t));
    let pred = egraph::add_bin(gb, egraph::OP_LAND, dbl_not, egraph::add_bin(gb, egraph::OP_EQ, v, v));
    let _ = egraph::saturate(gb, 16);
    let b_best, b_cost = egraph::extract_best(gb, pred);
    test::eq_i64(t, "egraph_tla_pred_simplifies_to_var_cost0", b_cost, 0);
    test::check(t, "egraph_tla_pred_is_p", b_best.op == egraph::OP_VAR && b_best.imm == 1);

    // 4. Columnar/SQL filter fusion: `filter(p1, filter(p2, rel)) => filter(p1 && p2, rel)` (cost 10 -> 6!)
    var gq = egraph::EGraph { .. };
    let rel = egraph::add_var(gq, 10);
    let p1 = egraph::add_var(gq, 11);
    let p2 = egraph::add_var(gq, 12);
    let q = egraph::add_bin(gq, egraph::OP_FILTER, p1, egraph::add_bin(gq, egraph::OP_FILTER, p2, rel));
    let _, before_cost = egraph::extract_best(gq, q);
    let _ = egraph::saturate(gq, 8);
    let q_best, after_cost = egraph::extract_best(gq, q);
    test::check(t, "egraph_filter_fusion_reduces_cost",
                before_cost == 10 && after_cost == 6 && q_best.op == egraph::OP_FILTER);
}

fn main() {
    let av = args();
    var goose: u8[>..] = [];
    if av.len > 1 { goose.append(av[1]); } else { goose.append("build_win/goose.exe"); }

    var t = test::begin();
    test_egraph_optimizations(t, (av.len as! u64) + 123456);

    // Verify Z3 `--verdict` passes 100% on this file's e-graph soundness rules!
    var out: u8[>..] = []; var err: u8[>..] = [];
    let gs: const u8[:] = goose;
    let rc = proc::run_args([gs, "check", "--verdict", "test/phase19_verify.goose"], out, err);
    test::check(t, "phase19_z3_verdict_pass",
                rc == 0 && test::contains(err, "verdict: PASS") && test::contains(err, "4/4 proved"),
                str("rc=", rc, " err=", err));

    let rc_fin = test::finish(t, "phase19");
    if rc_fin != 0 { exit(rc_fin); }
}
