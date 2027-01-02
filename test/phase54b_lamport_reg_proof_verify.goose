// Phase 54B (`54B-LAMPORT-REGISTERS-AND-PROOFS`) Verification Suite:
//   [1] `linearize::sweep_line_reg` O(N log N + N*active) Lamport SWMR Register Hierarchy
//       (`Broken < Safe < Regular < Atomic` + Sequential Consistency, closed `[call_t, ret_t]`,
//       10,000-op shuffled read-heavy verification, fail-closed on `ret_t < call_t` / >1 writer / overlapping writes)
//   [2] `law::proof_step` scoped 21st-Century `@law::proof_step("1.2", "1.1")` emitting Z3-proved
//       isolated `@verify_only` lemmas + fail-closed cycle/unknown/unverified/duplicate DAG rejection

import std, test, linearize, law;
#import law;

// Live comptime Z3-proved `@law::proof_step` chains:
//   Chain 1 (1.1 -> 1.2 -> 1.3): renamed 1-arg params (`x`/`y`/`z`)
//   Chain 2 (2.0 -> 2.1): 0-arg axiom lemma cited by 1-arg step
//   Chain 3 (3.0 -> 3.1): 2-arg swapped params `(a, b)` -> `(b, a)` proving capture-free substitution
//   Chain 4 (4.0 -> 4.1): cited-`requires` implication soundness (`!(creq) || (cens)` prevents Ex Falso!)
@law::proof_step("1.1")
pure fn ps_base(x: i64) -> i64
    requires x >= 0
    requires x <= 1000
    ensures result >= 1
    ensures result <= 1001
{
    return x + 1;
}

@law::proof_step("1.2", "1.1")
pure fn ps_mid(y: i64) -> i64
    requires y >= 0
    requires y <= 1000
    ensures result >= 2
    ensures result <= 1002
{
    return ps_base(y) + 1;
}

@law::proof_step("1.3", "1.1, 1.2")
pure fn ps_qed(z: i64) -> i64
    requires z >= 0
    requires z <= 1000
    ensures result >= 3
    ensures result <= 1003
{
    let a = ps_base(z);
    let b = ps_mid(z);
    return if b > a { b + 1 } else { a + 2 };
}

@law::proof_step("2.0")
pure fn ps_axiom() -> i64
    ensures result == 7
{
    return 7;
}

@law::proof_step("2.1", "2.0")
pure fn ps_use_axiom(k: i64) -> i64
    requires k >= 0
    requires k <= 100
    ensures result >= 7
    ensures result <= 107
{
    return k + ps_axiom();
}

@law::proof_step("3.0")
pure fn ps_pair_sum(a: i64, b: i64) -> i64
    requires a >= 0
    requires a <= 10
    requires b >= 100
    requires b <= 200
    ensures result >= 100
    ensures result <= 210
{
    return a + b;
}

@law::proof_step("3.1", "3.0")
pure fn ps_pair_swap(b: i64, a: i64) -> i64
    requires b >= 0
    requires b <= 10
    requires a >= 100
    requires a <= 200
    ensures result >= 101
    ensures result <= 211
{
    return ps_pair_sum(b, a) + 1;
}

@law::proof_step("4.0")
pure fn ps_pos_only(x: i64) -> i64
    requires x >= 1
    requires x <= 100
    ensures result >= 2
    ensures result <= 101
{
    return x + 1;
}

@law::proof_step("4.1", "4.0")
pure fn ps_wide_domain(w: i64) -> i64
    requires w >= -10
    requires w <= 100
    ensures result >= 0
    ensures result <= 101
{
    return if w >= 1 { ps_pos_only(w) } else { 0 };
}

#insert #run law::emit_proofs();

fn verify_lamport_register_hierarchy(t: test::Suite&) {
    // 1. Fail-closed input validation: ret_t < call_t, >1 writer, overlapping writes, unknown kind.
    let bad_time: linearize::RegOp[1] = [
        linearize::RegOp { client: 1, call_t: 10, ret_t: 5, kind: linearize::REG_READ, val: 0 },
    ];
    let r_bt = linearize::sweep_line_reg(bad_time[..], 0);
    test::check(t, "sweep_line_reg rejects ret_t < call_t fail-closed",
                !r_bt.valid_input && r_bt.cls == linearize::REG_CLS_INVALID && r_bt.diag == "invalid:ret_before_call");

    let multi_w: linearize::RegOp[2] = [
        linearize::RegOp { client: 1, call_t: 0, ret_t: 2, kind: linearize::REG_WRITE, val: 1 },
        linearize::RegOp { client: 2, call_t: 4, ret_t: 6, kind: linearize::REG_WRITE, val: 2 },
    ];
    let r_mw = linearize::sweep_line_reg(multi_w[..], 0);
    test::check(t, "sweep_line_reg rejects >1 SWMR writer fail-closed",
                !r_mw.valid_input && r_mw.cls == linearize::REG_CLS_INVALID && r_mw.diag == "invalid:multi_writer");

    let ov_w: linearize::RegOp[2] = [
        linearize::RegOp { client: 1, call_t: 0, ret_t: 5, kind: linearize::REG_WRITE, val: 1 },
        linearize::RegOp { client: 1, call_t: 5, ret_t: 8, kind: linearize::REG_WRITE, val: 2 },
    ];
    let r_ovw = linearize::sweep_line_reg(ov_w[..], 0);
    test::check(t, "sweep_line_reg rejects overlapping closed-interval writes fail-closed",
                !r_ovw.valid_input && r_ovw.diag == "invalid:overlapping_writes");

    let bad_k: linearize::RegOp[1] = [
        linearize::RegOp { client: 1, call_t: 0, ret_t: 1, kind: 9, val: 0 },
    ];
    test::check(t, "sweep_line_reg rejects unknown op kind", !linearize::sweep_line_reg(bad_k[..], 0).valid_input);

    // 2. Empty history is vacuously Atomic.
    let empty_ops: linearize::RegOp[>..] = [];
    let r_emp = linearize::sweep_line_reg(empty_ops[..], 42);
    test::check(t, "empty history is valid Atomic", r_emp.valid_input && r_emp.atomic && r_emp.seq_consistent);

    // 3. Closed interval boundary `[1, 5]` & `[5, 8]` overlap -> legally Atomic (not false new-old inversion!).
    let closed_ov: linearize::RegOp[3] = [
        linearize::RegOp { client: 0, call_t: 0, ret_t: 10, kind: linearize::REG_WRITE, val: 1 },
        linearize::RegOp { client: 1, call_t: 1, ret_t: 5,  kind: linearize::REG_READ,  val: 1 },
        linearize::RegOp { client: 2, call_t: 5, ret_t: 8,  kind: linearize::REG_READ,  val: 0 },
    ];
    let r_cov = linearize::sweep_line_reg(closed_ov[..], 0);
    test::check(t, "closed-interval boundary [1,5] & [5,8] overlap stays Atomic",
                r_cov.valid_input && r_cov.atomic && r_cov.cls == linearize::REG_CLS_ATOMIC);

    // 4. Hazard #1: Classic Lamport New-Old Inversion (`R1 [1,4] -> 1`, `R2 [5,8] -> 0` during `W [0,10] = 1`).
    let noi: linearize::RegOp[3] = [
        linearize::RegOp { client: 0, call_t: 0, ret_t: 10, kind: linearize::REG_WRITE, val: 1 },
        linearize::RegOp { client: 1, call_t: 1, ret_t: 4,  kind: linearize::REG_READ,  val: 1 },
        linearize::RegOp { client: 2, call_t: 5, ret_t: 8,  kind: linearize::REG_READ,  val: 0 },
    ];
    let r_noi = linearize::sweep_line_reg(noi[..], 0);
    test::check(t, "new-old inversion classified Regular-not-Atomic with exact first_fail_idx & max_seen_w_ord",
                r_noi.valid_input && r_noi.safe && r_noi.regular && !r_noi.atomic &&
                r_noi.cls == linearize::REG_CLS_REGULAR && r_noi.first_fail_idx == 2 &&
                r_noi.max_seen_w_ord == 1 && r_noi.diag == "regular_not_atomic:new_old_inversion");

    // 5. Safe but NOT Regular (arbitrary value 999 returned during overlapping write).
    let safe_only: linearize::RegOp[2] = [
        linearize::RegOp { client: 0, call_t: 0, ret_t: 10, kind: linearize::REG_WRITE, val: 1 },
        linearize::RegOp { client: 1, call_t: 2, ret_t: 8,  kind: linearize::REG_READ,  val: 999 },
    ];
    let r_safe = linearize::sweep_line_reg(safe_only[..], 0);
    test::check(t, "overlapping garbage value classified Safe-not-Regular",
                r_safe.valid_input && r_safe.safe && !r_safe.regular && !r_safe.atomic && !r_safe.seq_consistent &&
                r_safe.cls == linearize::REG_CLS_SAFE && r_safe.first_fail_idx == 1 &&
                r_safe.diag == "safe_not_regular:non_concurrent_val");

    // 6. Violates Safe (stale read strictly after write finishes), YET Sequentially Consistent across clients!
    // Also verify `max_seen_w_ord == 0` (stale read must NOT inflate `max_seen_w_ord` to 1!).
    let stale_sc: linearize::RegOp[2] = [
        linearize::RegOp { client: 0, call_t: 0, ret_t: 2, kind: linearize::REG_WRITE, val: 1 },
        linearize::RegOp { client: 1, call_t: 5, ret_t: 6, kind: linearize::REG_READ,  val: 0 },
    ];
    let r_st = linearize::sweep_line_reg(stale_sc[..], 0);
    test::check(t, "stale read violates Safe, stays SC across clients, & keeps max_seen_w_ord=0",
                r_st.valid_input && !r_st.safe && !r_st.regular && !r_st.atomic && r_st.seq_consistent &&
                r_st.cls == linearize::REG_CLS_BROKEN && r_st.max_seen_w_ord == 0 &&
                r_st.diag == "violates_safe:stale_read");

    // 7. Same-client inversion (client 1 reads 1 then reads 0 when 0 never re-written) violates SC too!
    let non_sc: linearize::RegOp[3] = [
        linearize::RegOp { client: 0, call_t: 0, ret_t: 2,  kind: linearize::REG_WRITE, val: 1 },
        linearize::RegOp { client: 1, call_t: 3, ret_t: 4,  kind: linearize::REG_READ,  val: 1 },
        linearize::RegOp { client: 1, call_t: 5, ret_t: 6,  kind: linearize::REG_READ,  val: 0 },
    ];
    let r_nsc = linearize::sweep_line_reg(non_sc[..], 0);
    test::check(t, "same-client new-old read inversion violates both Safe and Sequential Consistency",
                r_nsc.valid_input && !r_nsc.safe && !r_nsc.seq_consistent);

    // 8. Duplicate written values (`W1:1`, `W2:2`, `W3:1`): greedy sweep-line must NOT false-reject Atomic!
    let dup_vals: linearize::RegOp[6] = [
        linearize::RegOp { client: 0, call_t: 0,  ret_t: 2,  kind: linearize::REG_WRITE, val: 1 },
        linearize::RegOp { client: 0, call_t: 4,  ret_t: 6,  kind: linearize::REG_WRITE, val: 2 },
        linearize::RegOp { client: 0, call_t: 8,  ret_t: 10, kind: linearize::REG_WRITE, val: 1 },
        linearize::RegOp { client: 1, call_t: 1,  ret_t: 3,  kind: linearize::REG_READ,  val: 1 },
        linearize::RegOp { client: 2, call_t: 5,  ret_t: 7,  kind: linearize::REG_READ,  val: 2 },
        linearize::RegOp { client: 3, call_t: 9,  ret_t: 11, kind: linearize::REG_READ,  val: 1 },
    ];
    let r_dup = linearize::sweep_line_reg(dup_vals[..], 0);
    test::check(t, "duplicate written values W1=1,W2=2,W3=1 accepted as Atomic with max_seen_w_ord=3",
                r_dup.valid_input && r_dup.atomic && r_dup.max_seen_w_ord == 3);

    // 8b. Edge cases: INT64_MIN timestamp, zero-write history, write-only history, writer reading own writes!
    let t_min: i64 = -9223372036854775807 - 1;
    let imin_ops: linearize::RegOp[2] = [
        linearize::RegOp { client: 0, call_t: t_min,     ret_t: t_min + 2, kind: linearize::REG_WRITE, val: 9 },
        linearize::RegOp { client: 1, call_t: t_min + 3, ret_t: t_min + 4, kind: linearize::REG_READ,  val: 9 },
    ];
    let r_imin = linearize::sweep_line_reg(imin_ops[..], 0);
    test::check(t, "INT64_MIN timestamp does not collide with virtual init_val slot 0",
                r_imin.valid_input && r_imin.atomic && r_imin.max_seen_w_ord == 1);

    let zero_w_ok: linearize::RegOp[1] = [
        linearize::RegOp { client: 1, call_t: 0, ret_t: 1, kind: linearize::REG_READ, val: 42 },
    ];
    let zero_w_bad: linearize::RegOp[1] = [
        linearize::RegOp { client: 1, call_t: 0, ret_t: 1, kind: linearize::REG_READ, val: 99 },
    ];
    let w_only: linearize::RegOp[2] = [
        linearize::RegOp { client: 0, call_t: 0, ret_t: 1, kind: linearize::REG_WRITE, val: 1 },
        linearize::RegOp { client: 0, call_t: 2, ret_t: 3, kind: linearize::REG_WRITE, val: 2 },
    ];
    test::check(t, "zero-write & write-only histories classified cleanly",
                linearize::sweep_line_reg(zero_w_ok[..], 42).atomic &&
                !linearize::sweep_line_reg(zero_w_bad[..], 42).safe &&
                linearize::sweep_line_reg(w_only[..], 0).atomic);

    let wr_self_ok: linearize::RegOp[3] = [
        linearize::RegOp { client: 0, call_t: 0, ret_t: 1, kind: linearize::REG_WRITE, val: 5 },
        linearize::RegOp { client: 0, call_t: 2, ret_t: 3, kind: linearize::REG_READ,  val: 5 },
        linearize::RegOp { client: 0, call_t: 4, ret_t: 5, kind: linearize::REG_WRITE, val: 6 },
    ];
    let wr_self_stale: linearize::RegOp[2] = [
        linearize::RegOp { client: 0, call_t: 0, ret_t: 1, kind: linearize::REG_WRITE, val: 5 },
        linearize::RegOp { client: 0, call_t: 2, ret_t: 3, kind: linearize::REG_READ,  val: 0 },
    ];
    test::check(t, "writer reading own write passes Atomic/SC; writer stale self-read fails both Safe & SC",
                linearize::sweep_line_reg(wr_self_ok[..], 0).atomic &&
                !linearize::sweep_line_reg(wr_self_stale[..], 0).safe &&
                !linearize::sweep_line_reg(wr_self_stale[..], 0).seq_consistent);

    // 9. 10,000-op shuffled read-heavy history (100 writes + 9,900 reads) verifies cleanly at sweep-line speed!
    var big_ops: linearize::RegOp[>..] = [];
    for w in 0..100 {
        let t0 = w * 100 + 10;
        big_ops.push(linearize::RegOp {
            client: 0, call_t: t0, ret_t: t0 + 10, kind: linearize::REG_WRITE, val: w + 1,
        });
        for r in 0..99 {
            let rt = t0 + 15 + (r / 2);
            big_ops.push(linearize::RegOp {
                client: 1 + (r % 8), call_t: rt, ret_t: rt + 2, kind: linearize::REG_READ, val: w + 1,
            });
        }
    }
    // Deterministic Fisher-Yates shuffle to stress heap-sort & sweep-line ordering.
    var rng: u64 = 0x54B1A3001;
    var si = big_ops.len - 1;
    while si > 0 {
        rng = mix64(rng + 0x9E3779B97F4A7C15);
        let j = (rng % ((si + 1) as! u64)) as i64;
        let tmp = big_ops[si];
        big_ops[si] = big_ops[j];
        big_ops[j] = tmp;
        si -= 1;
    }
    let r_big = linearize::sweep_line_reg(big_ops[..], 0);
    test::check(t, "10,000-op shuffled read-heavy SWMR history verified Atomic",
                r_big.valid_input && r_big.atomic && r_big.ops_checked == 10000 && r_big.max_seen_w_ord == 100 &&
                linearize::check_safe(big_ops[..], 0) && linearize::check_regular(big_ops[..], 0) &&
                linearize::check_atomic(big_ops[..], 0));
}

fn verify_proof_step_dag_and_z3(t: test::Suite&) {
    // 1. Live Z3-verified `@law::proof_step` chains emitted all 9 isolated `@verify_only` lemmas!
    test::check(t, "comptime @law::proof_step emitted all 9 Z3-verified steps (1-arg, 0-arg axiom, 2-arg swap, guarded req)",
                LAW_PROOF_STEPS == 9 && ps_base(0) == 1 && ps_mid(0) == 2 && ps_qed(0) == 3 &&
                ps_use_axiom(3) == 10 && ps_pair_swap(4, 150) == 155 && ps_wide_domain(-5) == 0 && ps_wide_domain(5) == 6);

    // 1b. Direct capture-free 2-pass substitution check (`(a, b) -> (b, a)` must produce `"b - a == __ps_c_0"`, NOT `"a - a"`!).
    let cp_ab: (const u8[:])[2] = ["a", "b"];
    let sp_ba: (const u8[:])[2] = ["b", "a"];
    var sub_swap: u8[>..] = [];
    law::ps_subst_clause("a - b == result", cp_ab[..], sp_ba[..], "__ps_c_0", sub_swap);
    test::check(t, "ps_subst_clause capture-free swap (a,b)->(b,a) preserves both operands",
                sub_swap[..] == "b - a == __ps_c_0");

    // 2. Valid diamond DAG passes (incl. whitespace-padded step ID `" 1.1 "` regression!).
    let diamond: law::ProofStepNode[4] = [
        law::ProofStepNode { id: " 1.1 ", by_csv: "",          has_ensures: true },
        law::ProofStepNode { id: "1.2",   by_csv: "1.1",       has_ensures: true },
        law::ProofStepNode { id: "1.3",   by_csv: " 1.1 ",     has_ensures: true },
        law::ProofStepNode { id: "1.4",   by_csv: "1.2, 1.3",  has_ensures: true },
    ];
    let d_ok = law::validate_proof_dag(diamond[..]);
    test::check(t, "valid diamond @law::proof_step DAG with padded IDs passes", d_ok.ok && d_ok.err_kind == "ok");

    // 3. Hazard #2: 2-node cycle `1.1 <-> 1.2` fails closed (`cycle`)!
    let cyc2: law::ProofStepNode[2] = [
        law::ProofStepNode { id: "1.1", by_csv: "1.2", has_ensures: true },
        law::ProofStepNode { id: "1.2", by_csv: "1.1", has_ensures: true },
    ];
    let r_c2 = law::validate_proof_dag(cyc2[..]);
    test::check(t, "1.1 <-> 1.2 cyclic proof citation fails closed (cycle)", !r_c2.ok && r_c2.err_kind == "cycle");

    // 4. Self-loop `1.1 -> 1.1` & 3-node cycle `1.1 -> 1.2 -> 1.3 -> 1.1` fail closed!
    let cyc1: law::ProofStepNode[1] = [
        law::ProofStepNode { id: "1.1", by_csv: "1.1", has_ensures: true },
    ];
    let cyc3: law::ProofStepNode[3] = [
        law::ProofStepNode { id: "1.1", by_csv: "1.2", has_ensures: true },
        law::ProofStepNode { id: "1.2", by_csv: "1.3", has_ensures: true },
        law::ProofStepNode { id: "1.3", by_csv: "1.1", has_ensures: true },
    ];
    test::check(t, "self-loop and 3-node proof cycle fail closed",
                !law::validate_proof_dag(cyc1[..]).ok && law::validate_proof_dag(cyc1[..]).err_kind == "cycle" &&
                !law::validate_proof_dag(cyc3[..]).ok && law::validate_proof_dag(cyc3[..]).err_kind == "cycle");

    // 5. Unknown citation, unverified step (`!has_ensures`), duplicate ID, empty ID, empty citation all fail closed!
    let unk: law::ProofStepNode[2] = [
        law::ProofStepNode { id: "1.1", by_csv: "",    has_ensures: true },
        law::ProofStepNode { id: "1.2", by_csv: "9.9", has_ensures: true },
    ];
    let r_unk = law::validate_proof_dag(unk[..]);
    test::check(t, "unknown citation fails closed", !r_unk.ok && r_unk.err_kind == "unknown_citation");

    let unv: law::ProofStepNode[2] = [
        law::ProofStepNode { id: "1.1", by_csv: "",    has_ensures: false },
        law::ProofStepNode { id: "1.2", by_csv: "1.1", has_ensures: true },
    ];
    let r_unv = law::validate_proof_dag(unv[..]);
    test::check(t, "unverified step (no ensures) fails closed", !r_unv.ok && r_unv.err_kind == "unverified_step");

    let dup: law::ProofStepNode[2] = [
        law::ProofStepNode { id: "1.1", by_csv: "", has_ensures: true },
        law::ProofStepNode { id: "1.1", by_csv: "", has_ensures: true },
    ];
    let r_dup = law::validate_proof_dag(dup[..]);
    test::check(t, "duplicate step ID fails closed", !r_dup.ok && r_dup.err_kind == "duplicate_id");

    let emp_id: law::ProofStepNode[1] = [
        law::ProofStepNode { id: "   ", by_csv: "", has_ensures: true },
    ];
    test::check(t, "empty step ID fails closed", !law::validate_proof_dag(emp_id[..]).ok && law::validate_proof_dag(emp_id[..]).err_kind == "empty_id");

    let trailing_comma: law::ProofStepNode[2] = [
        law::ProofStepNode { id: "1.1", by_csv: "",     has_ensures: true },
        law::ProofStepNode { id: "1.2", by_csv: "1.1,", has_ensures: true },
    ];
    test::check(t, "malformed empty citation token fails closed",
                !law::validate_proof_dag(trailing_comma[..]).ok &&
                law::validate_proof_dag(trailing_comma[..]).err_kind == "empty_citation");
}

fn main() {
    var t = test::begin(20270102);
    verify_lamport_register_hierarchy(t);
    verify_proof_step_dag_and_z3(t);
    exit(test::finish(t, "54B-LAMPORT-REGISTERS-AND-PROOFS"));
}
