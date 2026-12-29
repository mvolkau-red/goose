// Stage 53C (`53C-CAUSAL-CEX-V2`) End-to-End Verification Suite:
//   1. `stdlib/linearize.goose`: post-`req_mask` indeterminate soundness under `collect_all`,
//      Lowe/Wing-Gong τ-reduction (`2^K -> K` for `K=20`, both automatic & `read_only`, plus
//      `[Write(0), Write(1), Read(0)]` soundness guard & 150-trial `N <= 6` `N!` oracle),
//      `check_partitioned` multi-segment indeterminate tracking (>256 ops + no-double-exec guard),
//      and `shrink_counterexample` -> `sim::shrink_ops_ddmin` delegation.
//   2. `packages/gfork_bridge/formal_oracle.goose`: O(N) `N = 2000` interleaved tx grouping &
//      `ORACLE_FLAG_BUDGET_HIT (1 << 16)` vs proven non-linearizable bit 0.
//   3. `packages/gfork_sm/verify.goose`: `SM_MAT_MULTI` + `sm_populate_transition_csr`,
//      `cex_len > 16` replayable prefix from `init`, `deadlock_states`/`dead_cmds`/`dead_cmd_mask`,
//      and cycle-safe `ct_type_has_note` / `ct_type_has_io_or_cb` on mutually recursive `A <-> B`.
//   4. `stdlib/elle.goose` & `packages/gfork_tla/refine.goose`: minimal elementary cycle via
//      `csr::csr_shortest_cycle` (2-cycle inside 30-node SCC!) & CSR Tarjan U14 livelocks.
//   5. `stdlib/trace_ir.goose` & `stdlib/sim.goose`: 4096 -> 20 (`204.8x`) backward causal slicing
//      (unbounded & circular flight ring) + Shapiro centroid bisection (`<= 14` queries on `N=4096`).
//   6. `tools/replay.goose` (`GFTBLv1\0` slab + Shapiro) & `tools/sympathy.goose` (O(N) slab + CHR collapse).

import std, os, fs, proc, comptime, csr, sim, linearize, elle, trace_ir, gfork_sm, gfork_tla;
import gfork_bridge.formal_oracle;

// ---- Part 1 models ----
struct RegOp {
    kind: i64 = 0, // 0 = write(val), 1 = read(), 2 = inc(val)
    key:  i64 = 0,
    val:  i64 = 0,
}

pure fn reg_step_auto(st: i64, op: RegOp) -> linearize::StepRes<i64, i64> {
    if op.kind == 0 { return linearize::StepRes<i64, i64> { next: op.val, res: 0, ok: true }; }
    if op.kind == 2 { return linearize::StepRes<i64, i64> { next: st + op.val, res: st + op.val, ok: true }; }
    return linearize::StepRes<i64, i64> { next: st, res: st, ok: true };
}

pure fn reg_step_ro(st: i64, op: RegOp) -> linearize::StepRes<i64, i64> {
    if op.kind == 0 { return linearize::StepRes<i64, i64> { next: op.val, res: 0, ok: true }; }
    if op.kind == 2 { return linearize::StepRes<i64, i64> { next: st + op.val, res: st + op.val, ok: true }; }
    return linearize::StepRes<i64, i64> { next: st, res: st, ok: true, read_only: true };
}

pure fn eq_i64(a: i64, b: i64) -> bool = a == b;
pure fn hash_i64(s: i64) -> u64 = mix64(s as! u64);
pure fn key_of_op(op: RegOp) -> i64 = op.key;

// Helper to append strings to a synthetic `DeclPool` for `ct_type_has_note` / `ct_type_has_io_or_cb` unit tests.
fn push_dstr(pool: u8[>..]&, s: const u8[:]) -> DeclStr {
    let off = pool.len;
    pool.append(s);
    return DeclStr { off: off, len: s.len };
}

fn main() {
    // ========================================================================
    // 1. `stdlib/linearize.goose`
    // ========================================================================
    {
        // 1a. Post-`req_mask` indeterminate soundness under `collect_segment_finals`:
        //     `Read(0)` completes [0..1], indeterminate `Write(7)` starts at t=0.
        //     Both final states `0` (Write(7) omitted) AND `7` (Write(7) linearized AFTER Read(0)) MUST be returned!
        var h_ind = linearize::History<RegOp, i64> {};
        linearize::record(h_ind, 0, 0, 1, RegOp { kind: 1 }, 0);
        linearize::record_indeterminate(h_ind, 1, 0, RegOp { kind: 0, val: 7 }, 0);
        let in0: i64[1] = [0];
        var finals: i64[>..] = [];
        let r_ind = linearize::collect_segment_finals(h_ind, in0[..], finals, 1000,
                                                      reg_step_auto, eq_i64, hash_i64, eq_i64);
        assert(r_ind.linearizable && !r_ind.budget_hit && finals.len == 2);
        var has_0 = false; var has_7 = false;
        for f in finals { if f == 0 { has_0 = true; } if f == 7 { has_7 = true; } }
        assert(has_0 && has_7);

        // 1b. Lowe/Wing-Gong τ-reduction (`2^20 -> 20`):
        //     20 concurrent `Read(0)` ops [0..10] + subsequent `Write(9)` [11..12] + `Read(9)` [13..14].
        var h_tau = linearize::History<RegOp, i64> {};
        for k in 0..20 {
            linearize::record(h_tau, k, 0, 10, RegOp { kind: 1 }, 0);
        }
        linearize::record(h_tau, 20, 11, 12, RegOp { kind: 0, val: 9 }, 0);
        linearize::record(h_tau, 21, 13, 14, RegOp { kind: 1 }, 9);
        var ord: i64[>..] = [];
        let r_tau_auto = linearize::check_bounded(h_tau, 0, ord, 500, reg_step_auto, eq_i64, hash_i64);
        assert(r_tau_auto.linearizable && !r_tau_auto.budget_hit && r_tau_auto.states_seen <= 30 && ord.len == 22);

        // Overlapping `Write(1)` [0..10] with 20 concurrent `Read(0)` [0..10] using `read_only: true`!
        var h_tau_w = linearize::History<RegOp, i64> {};
        linearize::record(h_tau_w, 99, 0, 10, RegOp { kind: 0, val: 1 }, 0);
        for k in 0..20 {
            linearize::record(h_tau_w, k, 0, 10, RegOp { kind: 1 }, 0);
        }
        linearize::record(h_tau_w, 100, 11, 12, RegOp { kind: 1 }, 1);
        let r_tau_ro = linearize::check_bounded(h_tau_w, 0, ord, 500, reg_step_ro, eq_i64, hash_i64);
        assert(r_tau_ro.linearizable && !r_tau_ro.budget_hit && r_tau_ro.states_seen <= 35 && ord.len == 22);

        // 1c. CRITICAL τ-reduction soundness counterexample:
        //     `Write(0) [0..10]`, `Write(1) [0..10]`, `Read(0) [11..12]` starting from `init = 0`.
        //     `Write(0)` preserves `0 -> 0` locally, so naive τ-reduction would prune `Write(1)` first and
        //     FALSELY fail! Must return `linearizable == true` (`Write(1) -> Write(0) -> Read(0)`).
        var h_cex = linearize::History<RegOp, i64> {};
        linearize::record(h_cex, 0, 0, 10, RegOp { kind: 0, val: 0 }, 0);
        linearize::record(h_cex, 1, 0, 10, RegOp { kind: 0, val: 1 }, 0);
        linearize::record(h_cex, 2, 11, 12, RegOp { kind: 1 }, 0);
        let r_cex1 = linearize::check_bounded(h_cex, 0, ord, 1000, reg_step_auto, eq_i64, hash_i64);
        let r_cex2 = linearize::check_exact_bounded(h_cex, 0, ord, 1000, reg_step_ro, eq_i64, hash_i64, eq_i64);
        assert(r_cex1.linearizable && r_cex2.linearizable);

        // 1d. 150-trial brute-force `N <= 6` `N!` oracle differential check (both `auto` and `read_only`!).
        var rng: u64 = mix64(0x53CCA05A1CE00001);
        var lin_c: i64 = 0; var nonlin_c: i64 = 0;
        for _ in 0..150 {
            var hr = linearize::History<RegOp, i64> {};
            rng = mix64(rng + 1);
            let n = 2 + ((rng % 5) as! i64);
            for i in 0..n {
                rng = mix64(rng + 1); let ct = (rng % 7) as! i64;
                rng = mix64(rng + 1); let rt = ct + ((rng % 5) as! i64);
                rng = mix64(rng + 1); let knd = (rng % 3) as! i64;
                rng = mix64(rng + 1); let v = (rng % 3) as! i64;
                rng = mix64(rng + 1); let ind = (rng % 6) == 0;
                if ind {
                    linearize::record_indeterminate(hr, i, ct, RegOp { kind: knd, val: v }, 0);
                } else {
                    let res = if knd == 0 { 0 } else { v };
                    linearize::record(hr, i, ct, rt, RegOp { kind: knd, val: v }, res);
                }
            }
            let oracle = linearize::check_oracle_small(hr, 0, reg_step_auto, eq_i64);
            let ra = linearize::check_bounded(hr, 0, ord, 50000, reg_step_auto, eq_i64, hash_i64);
            let rb = linearize::check_exact_bounded(hr, 0, ord, 50000, reg_step_ro, eq_i64, hash_i64, eq_i64);
            assert(!ra.budget_hit && !rb.budget_hit);
            assert(ra.linearizable == oracle && rb.linearizable == oracle);
            if oracle { lin_c += 1; } else { nonlin_c += 1; }
        }
        assert(lin_c > 15 && nonlin_c > 15);

        // 1e. `check_partitioned` multi-segment indeterminate tracking (> 256 ops + no double-execution!):
        //     1 indeterminate `Inc(+1)` at t=0 + 320 sequential completed reads (`0..159` see 0, `160..319` see 1).
        var h_part = linearize::History<RegOp, i64> {};
        linearize::record_indeterminate(h_part, 0, 0, RegOp { kind: 2, key: 1, val: 1 }, 0);
        for i in 0..320 {
            let t = (i + 1) * 2;
            let want = if i < 160 { 0 } else { 1 };
            linearize::record(h_part, 1, t, t + 1, RegOp { kind: 1, key: 1 }, want);
        }
        let rp_ok = linearize::check_partitioned(h_part, 0, 50000, reg_step_ro, eq_i64, hash_i64, eq_i64, key_of_op);
        assert(rp_ok.linearizable && !rp_ok.budget_hit);

        // Negative no-double-execution guard: observing `2` later would require firing the SAME indeterminate
        // `Inc(+1)` TWICE across quiescent cuts -> MUST be rejected (`linearizable == false`)!
        linearize::record(h_part, 1, 700, 701, RegOp { kind: 1, key: 1 }, 2);
        let rp_bad = linearize::check_partitioned(h_part, 0, 50000, reg_step_ro, eq_i64, hash_i64, eq_i64, key_of_op);
        assert(!rp_bad.linearizable && !rp_bad.budget_hit);

        // 1f. `shrink_counterexample` delegating to `sim::shrink_ops_ddmin` (60 ops -> 2 minimal ops).
        var h_sh = linearize::History<RegOp, i64> {};
        for i in 0..58 {
            let t = i * 2;
            linearize::record(h_sh, 0, t, t + 1, RegOp { kind: 1 }, 0);
        }
        linearize::record(h_sh, 1, 200, 201, RegOp { kind: 0, val: 5 }, 0);
        linearize::record(h_sh, 2, 202, 203, RegOp { kind: 1 }, 0); // stale read after Write(5)!
        var h_min = linearize::History<RegOp, i64> {};
        assert(linearize::shrink_counterexample(h_sh, 0, h_min, 50000, reg_step_ro, eq_i64, hash_i64));
        assert(h_min.events.len == 2);
    }
    print("[53C-CAUSAL-CEX 1/6] linearize (post-req indet, tau 2^20->20, 150x N! oracle, >256 indet cut, ddmin) PASS\n"); flush_stdout();

    // ========================================================================
    // 2. `packages/gfork_bridge/formal_oracle.goose`
    // ========================================================================
    {
        // 2a. O(N) `N = 2000` interleaved transactions (`1000` unique txs x 2 ops each, interleaved `[0..999, 0..999]`).
        let n_tx: i64 = 1000;
        let n_ops = n_tx * 2;
        var tids: i64[>..] = []; var kinds: i64[>..] = []; var keys: i64[>..] = [];
        var vals: i64[>..] = []; var ress: i64[>..] = []; var ct: i64[>..] = []; var rt: i64[>..] = [];
        for i in 0..n_tx {
            tids.push(i); kinds.push(0); keys.push(i); vals.push(i + 1); ress.push(i + 1);
            ct.push(i * 4); rt.push(i * 4 + 1);
        }
        for i in 0..n_tx {
            tids.push(i); kinds.push(1); keys.push(i); vals.push(0); ress.push(i + 1);
            ct.push(i * 4 + 2); rt.push(i * 4 + 3);
        }
        let empty_dk: i64[0] = [];
        let t0 = clock_ns();
        let m_ok = formal_oracle::gfork_oracle_check_session_trace(
            tids[..], kinds[..], keys[..], vals[..], ress[..], ct[..], rt[..], -1, empty_dk[..], empty_dk[..]);
        let ms_2k = (clock_ns() - t0) / 1000000;
        assert(m_ok == 0 && ms_2k < 2000);

        // 2b. `ORACLE_FLAG_BUDGET_HIT (1 << 16)`: 260 mutually overlapping ops on key 0 (> MAX_OPS = 256)
        //     MUST set `ORACLE_FLAG_BUDGET_HIT` and MUST NOT falsely set bit 0 (proven non-linearizable)!
        var b_tid: i64[>..] = []; var b_knd: i64[>..] = []; var b_key: i64[>..] = [];
        var b_val: i64[>..] = []; var b_res: i64[>..] = []; var b_ct: i64[>..] = []; var b_rt: i64[>..] = [];
        for i in 0..260 {
            b_tid.push(i); b_knd.push(1); b_key.push(7); b_val.push(0); b_res.push(0);
            b_ct.push(0); b_rt.push(1000);
        }
        let m_bh = formal_oracle::gfork_oracle_check_session_trace(
            b_tid[..], b_knd[..], b_key[..], b_val[..], b_res[..], b_ct[..], b_rt[..], -1, empty_dk[..], empty_dk[..]);
        assert((m_bh & formal_oracle::ORACLE_FLAG_BUDGET_HIT) != 0 && (m_bh & 1) == 0);

        // 2c. Proven non-linearizable trace sets bit 0 and NOT `ORACLE_FLAG_BUDGET_HIT`.
        let p_tid: i64[2] = [0, 1];
        let p_knd: i64[2] = [0, 1];
        let p_key: i64[2] = [1, 1];
        let p_val: i64[2] = [42, 0];
        let p_res: i64[2] = [42, 0]; // stale read after write!
        let p_ct:  i64[2] = [0, 10];
        let p_rt:  i64[2] = [5, 15];
        let m_nl = formal_oracle::gfork_oracle_check_session_trace(
            p_tid[..], p_knd[..], p_key[..], p_val[..], p_res[..], p_ct[..], p_rt[..], -1, empty_dk[..], empty_dk[..]);
        assert((m_nl & 1) != 0 && (m_nl & formal_oracle::ORACLE_FLAG_BUDGET_HIT) == 0);
    }
    print("[53C-CAUSAL-CEX 2/6] formal_oracle O(N) N=2000 & ORACLE_FLAG_BUDGET_HIT PASS\n"); flush_stdout();

    // ========================================================================
    // 3. `packages/gfork_sm/verify.goose`
    // ========================================================================
    {
        // 3a. `SM_MAT_MULTI` sentinel & lossless `sm_populate_transition_csr`
        let sp: i64[4] = [0, 0, 0, 1];
        let cm: i64[4] = [0, 0, 0, 0];
        let dp: i64[4] = [1, 2, 1, 2]; // (0,0) -> {1, 2} (guarded multi-target!), (1,0) -> {2}
        var mat: i16[>..] = [];
        let live_e = sm::sm_populate_dense_matrix(3, 2, sp[..], cm[..], dp[..], mat);
        assert(live_e == 2);
        assert(mat[0] == sm::SM_MAT_MULTI); // NEVER silently overwritten with `2`!
        assert(mat[1] == sm::SM_MAT_ILLEGAL);
        assert(mat[2] == 2);
        var tcsr = csr::CsrSlice<u32> {};
        let uniq_e = sm::sm_populate_transition_csr(3, 2, sp[..], cm[..], dp[..], tcsr);
        assert(uniq_e == 3);
        let row0 = csr::slice_get(tcsr, 0);
        assert(row0.len == 2 && row0[0] == 1 && row0[1] == 2);
        let row2 = csr::slice_get(tcsr, 2);
        assert(row2.len == 1 && row2[0] == 2);

        // 3b. `cex_len > 16` replayable PREFIX from `init` (20-step chain using cmd `x % 4`!).
        let r20 = sm::flow_harness_bfs(0 as i64, 4, 0, 256) { cur, ci, _ =>
            if ci < 0 { sm::HarnessStep<i64> { next: cur, status: sm::HARNESS_OK } }
            else if ci == (cur % 4) {
                let nx = cur + 1;
                let st = if nx == 20 { sm::HARNESS_VIOLATION } else { sm::HARNESS_OK };
                sm::HarnessStep<i64> { next: nx, status: st }
            } else { sm::HarnessStep<i64> { next: cur, status: sm::HARNESS_NOOP } }
        };
        assert(!r20.ok && r20.cex_total_len == 20 && r20.cex_len == 16 && r20.cex_truncated);
        // Verify prefix replays cleanly from `init = 0` (`0, 1, 2, 3, 0, 1, ...`, NOT suffix `4..19`)!
        var replay_st: i64 = 0;
        for k in 0..16 {
            assert(r20.cex_cmds[k] == ((replay_st % 4) as! i32));
            replay_st += 1;
        }
        assert(replay_st == 16);

        // 3c. Deadlock state & unreachable dead command tracking (`deadlock_states`, `dead_cmds`, `dead_cmd_mask`).
        let r_dl = sm::flow_harness_bfs(0 as i64, 3, 0, 64) { cur, ci, _ =>
            if ci < 0 { sm::HarnessStep<i64> { next: cur, status: sm::HARNESS_OK } }
            else if ci == 0 && cur == 0 { sm::HarnessStep<i64> { next: 1, status: sm::HARNESS_OK } }
            else if ci == 1 && cur == 1 { sm::HarnessStep<i64> { next: 2, status: sm::HARNESS_OK } }
            // state 2 has 0 outgoing transitions (deadlock); cmd 2 NEVER fires (dead_cmd_mask bit 2 = 4)!
            else { sm::HarnessStep<i64> { next: cur, status: sm::HARNESS_NOOP } }
        };
        assert(r_dl.ok && r_dl.states == 3 && r_dl.deadlock_states == 1 &&
               r_dl.dead_cmds == 1 && r_dl.dead_cmd_mask == 4);

        // `n_cmds = 70 > 64` guard (no UB shift on `dead_cmd_mask`) + `mv_bfs_core` `cex_len > 16` prefix check!
        let r70 = sm::flow_harness_bfs(0 as i64, 70, 0, 16) { cur, ci, _ =>
            if ci < 0 { sm::HarnessStep<i64> { next: cur, status: sm::HARNESS_OK } }
            else if ci == 68 && cur == 0 { sm::HarnessStep<i64> { next: 1, status: sm::HARNESS_OK } }
            else { sm::HarnessStep<i64> { next: cur, status: sm::HARNESS_NOOP } }
        };
        assert(r70.ok && r70.dead_cmds == 69 && r70.dead_cmd_mask == 0xFFFFFFFFFFFFFFFF);
        let mv63 = sm::mv_bfs_core(sm::MixedVerBfsConfig {
            n_replicas: 63, has_version_fence: true, fence_require_all: false, ..
        }, 63);
        assert(!mv63.safe && mv63.cex_truncated && mv63.cex_len == 16 &&
               mv63.cex_steps[0] == sm::MV_STEP_UPGRADE_NODE);

        // 3d. Cycle-safe `ct_type_has_note` & `ct_type_has_io_or_cb` on benign mutually recursive `A <-> B`,
        //     cyclic aliases `AliasA <-> AliasB`, generic `Box<D>`, namespace-scoped types, and 12-deep chain!
        var pool: u8[>..] = [];
        var fds: DeclField[>..] = [];
        let empty_vars: DeclVariant[0] = [];
        var als: DeclAlias[>..] = [];
        var rnotes: DeclNote[>..] = [];
        let s_file = push_dstr(pool, "t.goose");
        // Benign cycle `A <-> B`:
        fds.push(DeclField { owner: push_dstr(pool, "A"), name: push_dstr(pool, "b"), ty: push_dstr(pool, "B"), file: s_file, line: 1 });
        fds.push(DeclField { owner: push_dstr(pool, "B"), name: push_dstr(pool, "a"), ty: push_dstr(pool, "A"), file: s_file, line: 2 });
        // Cyclic type aliases `AliasA -> AliasB -> AliasA`:
        als.push(DeclAlias { name: push_dstr(pool, "AliasA"), target: push_dstr(pool, "AliasB") });
        als.push(DeclAlias { name: push_dstr(pool, "AliasB"), target: push_dstr(pool, "AliasA") });
        // Namespace-scoped types: `ns1::Rec` holds `#secret`, `ns2::Rec` is benign!
        fds.push(DeclField { owner: push_dstr(pool, "ns1::Rec"), name: push_dstr(pool, "k"), ty: push_dstr(pool, "i64"), file: s_file, line: 15 });
        rnotes.push(DeclNote { owner: push_dstr(pool, "ns1::Rec.k"), name: push_dstr(pool, "secret"), args: push_dstr(pool, ""), file: s_file, line: 15 });
        fds.push(DeclField { owner: push_dstr(pool, "ns2::Rec"), name: push_dstr(pool, "x"), ty: push_dstr(pool, "i64"), file: s_file, line: 16 });
        // Benign 12-deep chain `S0 -> S1 -> ... -> S11`:
        for k in 0..11 {
            let ow = str("S", k);
            let nt = str("S", k + 1);
            fds.push(DeclField { owner: push_dstr(pool, ow[..]), name: push_dstr(pool, "nxt"), ty: push_dstr(pool, nt[..]), file: s_file, line: k + 3 });
        }
        // Cyclic `C <-> D` where `D` DOES hold a `#secret` field `tok` & `E` holds `TcpStream`:
        fds.push(DeclField { owner: push_dstr(pool, "C"), name: push_dstr(pool, "d"), ty: push_dstr(pool, "D"), file: s_file, line: 20 });
        fds.push(DeclField { owner: push_dstr(pool, "D"), name: push_dstr(pool, "c"), ty: push_dstr(pool, "C"), file: s_file, line: 21 });
        fds.push(DeclField { owner: push_dstr(pool, "D"), name: push_dstr(pool, "tok"), ty: push_dstr(pool, "i64"), file: s_file, line: 22 });
        rnotes.push(DeclNote { owner: push_dstr(pool, "D.tok"), name: push_dstr(pool, "secret"), args: push_dstr(pool, ""), file: s_file, line: 22 });
        fds.push(DeclField { owner: push_dstr(pool, "E"), name: push_dstr(pool, "sock"), ty: push_dstr(pool, "TcpStream"), file: s_file, line: 25 });

        assert(!sm::ct_type_has_note(pool[..], fds[..], empty_vars[..], als[..], rnotes[..], "A", "A", "secret", 0));
        assert(!sm::ct_type_has_io_or_cb(pool[..], fds[..], empty_vars[..], als[..], "A", "A", 0));
        assert(!sm::ct_type_has_note(pool[..], fds[..], empty_vars[..], als[..], rnotes[..], "AliasA", "AliasA", "secret", 0));
        assert(!sm::ct_type_has_note(pool[..], fds[..], empty_vars[..], als[..], rnotes[..], "S0", "S0", "secret", 0));
        assert(!sm::ct_type_has_io_or_cb(pool[..], fds[..], empty_vars[..], als[..], "S0", "S0", 0));
        assert(sm::ct_type_has_note(pool[..], fds[..], empty_vars[..], als[..], rnotes[..], "C", "C", "secret", 0));
        assert(sm::ct_type_has_note(pool[..], fds[..], empty_vars[..], als[..], rnotes[..], "Box", "Box<D>", "secret", 0));
        assert(sm::ct_type_has_note(pool[..], fds[..], empty_vars[..], als[..], rnotes[..], "ns1::Use", "Rec", "secret", 0));
        assert(!sm::ct_type_has_note(pool[..], fds[..], empty_vars[..], als[..], rnotes[..], "ns2::Use", "Rec", "secret", 0));
        assert(sm::ct_type_has_io_or_cb(pool[..], fds[..], empty_vars[..], als[..], "E", "E", 0));
    }
    print("[53C-CAUSAL-CEX 3/6] gfork_sm (SM_MAT_MULTI/CSR, prefix CEX>16, deadlocks/dead cmds, cycle-safe walker) PASS\n"); flush_stdout();

    // ========================================================================
    // 4. `stdlib/elle.goose` & `packages/gfork_tla/refine.goose`
    // ========================================================================
    {
        // 4a. Embed a 2-tx G0 dirty-write cycle `(t0 <-> t1)` inside a 30-tx SCC!
        //     Old Tarjan returned all 30 nodes; `csr_shortest_cycle` returns the minimal 2-tx cycle!
        var eh = elle::ElleHistory {};
        for i in 0..30 {
            let tx = elle::tx_begin(eh, i, i * 2, i * 2 + 1);
            // Key `100 + i` links `i -> (i+1)%30` via version order (forming a 30-node SCC)
            elle::tx_write_reg(eh, tx, 100 + i, 1);
            elle::tx_write_reg(eh, tx, 100 + ((i + 29) % 30), 2);
            // Extra key `1` & `2` creating a tight 2-tx G0 cycle between tx 0 and tx 1!
            if i == 0 {
                elle::tx_write_reg(eh, tx, 1, 10);
                elle::tx_write_reg(eh, tx, 2, 20);
            } else if i == 1 {
                elle::tx_write_reg(eh, tx, 1, 11);
                elle::tx_write_reg(eh, tx, 2, 19);
            }
        }
        for i in 0..30 {
            let vs: i64[2] = [1, 2];
            elle::record_version_order(eh, 100 + i, vs[..]);
        }
        let v1: i64[2] = [10, 11]; // t0 -> t1 on key 1
        let v2: i64[2] = [19, 20]; // t1 -> t0 on key 2
        elle::record_version_order(eh, 1, v1[..]);
        elle::record_version_order(eh, 2, v2[..]);
        var erep = elle::ElleReport {};
        elle::check(eh, erep);
        assert(!erep.ok && (erep.anomalies & elle::ANOM_G0) != 0);
        assert(erep.cycle_txs.len == 2); // 15x smaller than the 30-node SCC!

        // Multi-rw G-single (`is_tgt` cleanup guard across non-matching & matching `rw` edges!):
        var eh_gs = elle::ElleHistory {};
        let t_a = elle::tx_begin(eh_gs, 0, 0, 10);
        elle::tx_read_reg(eh_gs, t_a, 10, 0); // benign rw to t_c (no path back)
        elle::tx_read_reg(eh_gs, t_a, 1, 0);  // rw t_a -> t_b
        elle::tx_read_reg(eh_gs, t_a, 2, 1);  // wr t_b -> t_a -> G-single cycle `(t_a --rw--> t_b --wr--> t_a)`!
        let t_b = elle::tx_begin(eh_gs, 1, 0, 10);
        elle::tx_write_reg(eh_gs, t_b, 1, 1);
        elle::tx_write_reg(eh_gs, t_b, 2, 1);
        let t_c = elle::tx_begin(eh_gs, 2, 0, 10);
        elle::tx_write_reg(eh_gs, t_c, 10, 1);
        var erep_gs = elle::ElleReport {};
        elle::check(eh_gs, erep_gs);
        assert(!erep_gs.ok && (erep_gs.anomalies & elle::ANOM_G_SINGLE) != 0 && erep_gs.cycle_txs.len == 2);

        // 4b. `gfork_tla::run_semantic_unslop` CSR-backed U14 livelock SCCs (2-cycle + self-loop vs goal SCC).
        //     Nodes 0<->1 (no goal -> livelock #1), node 2->2 (self-loop, no goal -> livelock #2),
        //     nodes 3<->4 (node 4 is goal -> NOT livelock!).
        let g_off: i64[6] = [0, 1, 2, 3, 4, 5];
        let g_dst: i64[5] = [1, 0, 2, 4, 3];
        let g_act: i64[5] = [0, 0, 1, 1, 0];
        let is_term: bool[5] = [false, false, false, false, false];
        let is_goal: bool[5] = [false, false, false, false, true];
        let has_abs: bool[5] = [true, true, true, true, true];
        let phits:   i64[5]  = [1, 1, 1, 1, 1];
        let bnd:     bool[5] = [false, false, false, false, false];
        let urep = gfork_tla::run_semantic_unslop(5, 2, g_off[..], g_dst[..], g_act[..],
                                                  is_term[..], is_goal[..], has_abs[..], phits[..], bnd[..]);
        assert(urep.u14_livelock_sccs == 2 && urep.u12_dead_actions == 0 && urep.u12_zombie_states == 0);
    }
    print("[53C-CAUSAL-CEX 4/6] elle shortest elementary cycle (30->2) & refine CSR U14 livelocks PASS\n"); flush_stdout();

    // ========================================================================
    // 5. `stdlib/trace_ir.goose` & `stdlib/sim.goose`
    // ========================================================================
    {
        // 5a. 4096-event noisy trace with a 20-event causal chain via `cause_lsn` + `parent_span_id` (204.8x shrink!).
        var tlog = trace_ir::TraceLog {};
        var prev_lsn: u64 = 0;
        var prev_span: u64 = 0;
        var last_chain_idx: i64 = -1;
        for i in 0..4096 {
            let lsn = (i + 1) as u64;
            let sid = (10000 + i) as u64;
            if (i % 205) == 0 {
                // Alternate `cause_lsn` and `parent_span_id` links across the 20-node causal spine!
                let clsn = if (i % 410) == 0 { prev_lsn } else { 0 as u64 };
                let psp  = if (i % 410) != 0 { prev_span } else { 0 as u64 };
                trace_ir::record(tlog, lsn * 10, lsn, 1, sid, trace_ir::EventKind.Call,
                                 "svc", "db", "causal_op", psp, clsn);
                prev_lsn = lsn;
                prev_span = sid;
                last_chain_idx = i;
            } else {
                trace_ir::record(tlog, lsn * 10, lsn, 2, sid, trace_ir::EventKind.Note,
                                 "bg", "", "noise", 0, 0);
            }
        }
        assert(last_chain_idx == 19 * 205);
        var slice_idxs: i64[>..] = [];
        let scnt = trace_ir::causal_slice_to(tlog, last_chain_idx, slice_idxs);
        assert(scnt == 20 && slice_idxs.len == 20 && slice_idxs[0] == 0 && slice_idxs[19] == last_chain_idx);
        var sliced_log = trace_ir::TraceLog {};
        assert(trace_ir::causal_slice_log(tlog, last_chain_idx, sliced_log) == 20);
        assert(trace_ir::event_count(sliced_log) == 20);

        // Also verify `causal_slice_to` works identically on a wrapped circular flight-recorder ring!
        var ring = trace_ir::TraceLog {};
        trace_ir::init_flight_ring(ring, 32, 8192, 256);
        for i in 0..50 {
            let lsn = (i + 1) as u64;
            let clsn = if i == 29 || i == 39 || i == 49 { lsn - 10 } else { 0 as u64 };
            trace_ir::record(ring, lsn, lsn, 1, lsn, trace_ir::EventKind.Note, "r", "", "ev", 0, clsn);
        }
        // Ring holds logical events for LSN 19..50 (`event_count == 32`). Target = idx 31 (LSN 50 -> 40 -> 30 -> 20!).
        assert(trace_ir::event_count(ring) == 32);
        let rcnt = trace_ir::causal_slice_to(ring, 31, slice_idxs);
        assert(rcnt == 4 && trace_ir::event_at(ring, slice_idxs[0]).lsn == 20 &&
               trace_ir::event_at(ring, slice_idxs[3]).lsn == 50);

        // P0-1 regression guard: Call/Child/Return shared `span_id` MUST slice backward to opening `Call`,
        // NEVER pull future `Return` into the slice! Also verify self-edges & OOB `target_idx`.
        var span_log = trace_ir::TraceLog {};
        trace_ir::record(span_log, 1, 1, 1, 5, trace_ir::EventKind.Call, "root", "a", "r_call", 0, 0);
        trace_ir::record(span_log, 2, 2, 1, 10, trace_ir::EventKind.Call, "a", "b", "p_call", 5, 0);
        trace_ir::record(span_log, 3, 3, 1, 20, trace_ir::EventKind.Call, "b", "c", "c_call", 10, 3); // self cause_lsn=3!
        trace_ir::record(span_log, 4, 4, 1, 10, trace_ir::EventKind.Return, "a", "b", "p_ret", 0, 0); // future Return sharing span_id=10!
        let sc_cr = trace_ir::causal_slice_to(span_log, 2, slice_idxs);
        assert(sc_cr == 3 && slice_idxs[0] == 0 && slice_idxs[1] == 1 && slice_idxs[2] == 2);
        assert(trace_ir::causal_slice_to(span_log, -1, slice_idxs) == 0);
        assert(trace_ir::causal_slice_to(span_log, 4, slice_idxs) == 0);

        // 5b. Shapiro tree centroid bisection on BOTH skewed 4096-chain and balanced 4096-binary tree (`<= 14` queries!),
        //     plus invalid roots & disconnected cyclic forest guard.
        var chain_p: i32[>..] = [];
        chain_p.resize(4096, -1);
        for i in 1..4096 { chain_p[i] = (i - 1) as! i32; }
        var q1: i64 = 0;
        let hit1 = sim::shapiro_bisect_tree(chain_p[..], 0, q1) { u => u > 2777 };
        assert(hit1 == 2777 && q1 <= 14);

        var bin_p: i32[>..] = [];
        bin_p.resize(4096, -1);
        for i in 1..4096 { bin_p[i] = ((i - 1) / 2) as! i32; }
        var q2: i64 = 0;
        let target_b: i64 = 2999;
        let hit2 = sim::shapiro_bisect_tree(bin_p[..], 0, q2) { u =>
            var cur = target_b;
            var anc = false;
            while cur >= 0 {
                if cur == u { anc = true; break; }
                cur = bin_p[cur] as i64;
            }
            !anc
        };
        assert(hit2 == target_b && q2 <= 14);
        // Clean root returns `-1` in 1 query; invalid roots / empty parents return `-1` in 0 queries;
        // disconnected cyclic component `{2 <-> 3}` does NOT affect root `0 -> 1`.
        var q3: i64 = 0;
        assert(sim::shapiro_bisect_tree(bin_p[..], 0, q3) { _ => true } == -1 && q3 == 1);
        let empty_p: i32[0] = [];
        assert(sim::shapiro_bisect_tree(empty_p[..], 0, q3) { _ => false } == -1 && q3 == 0);
        assert(sim::shapiro_bisect_tree(bin_p[..], -1, q3) { _ => false } == -1 && q3 == 0);
        assert(sim::shapiro_bisect_tree(bin_p[..], 4096, q3) { _ => false } == -1 && q3 == 0);
        let disc_p: i32[4] = [-1, 0, 3, 2];
        assert(sim::shapiro_bisect_tree(disc_p[..], 0, q3) { u => u == 1 } == 0 && q3 == 2);
    }
    print("[53C-CAUSAL-CEX 5/6] trace_ir causal_slice_to (4096->20 + ring) & sim shapiro_bisect_tree PASS\n"); flush_stdout();

    // ========================================================================
    // 6. `tools/replay.goose` & `tools/sympathy.goose` CLIs
    // ========================================================================
    {
        var gbin: u8[>..] = [];
        resolve_goose_bin(gbin);
        let gb: const u8[:] = gbin[..];

        let r_rep = proc::run([gb, "run", "--no-z3", "tools/replay.goose", "--", "--selftest"], "", "", 30000);
        assert(r_rep.code == 0 && find(r_rep.out[..], "REPLAY_SELFTEST: PASS") >= 0 && find(r_rep.out[..], "shapiro_q=") >= 0);

        let r_sym_st = proc::run([gb, "run", "--no-z3", "tools/sympathy.goose", "--", "--self-test"], "", "", 30000);
        assert(r_sym_st.code == 0 && find(r_sym_st.out[..], "CHR collapse ok") >= 0);

        let r_sym_j = proc::run([gb, "run", "--no-z3", "tools/sympathy.goose", "--",
                                 "test/phase53c_causal_cex_verify.goose", "--format=json"], "", "", 30000);
        assert(r_sym_j.code == 0 && find(r_sym_j.out[..], "\"root_causes\":") >= 0 &&
               find(r_sym_j.out[..], "\"collapsed_symptoms\":") >= 0 &&
               find(r_sym_j.out[..], "\"root_cause_mask\":") >= 0);
    }
    print("[53C-CAUSAL-CEX 6/6] replay (GFTBLv1 slab + Shapiro) & sympathy (O(N) slab + CHR collapse) PASS\n"); flush_stdout();
    print("ALL 53C-CAUSAL-CEX-V2 VERIFICATIONS PASSED (6/6)\n");
}
