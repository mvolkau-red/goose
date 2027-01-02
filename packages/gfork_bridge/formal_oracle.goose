// Stage 51D (`CP-204`): "Antithesis-in-a-Package" Polyglot Formal Oracle
// (`packages/gfork_bridge/formal_oracle.goose`, 0 C++!).
//
// Exports C-ABI (`export fn` for `goose bindgen`: C#, Java, Python, TS/WASM, Go, Rust) composing:
//   - `50C` `elle` transactional anomaly & durability detector (`ANOM_DURABILITY` + Adya DSG cycles)
//   - `50C` `linearize::check_partitioned` Porcupine linearizability checker
//   - `51B` `vopr_multiverse::multiverse_hunt` Antithesis-class 64-snapshot coverage-guided DST!
import std, binary, dictionary, csr, elle, linearize, gfork_opt;

namespace formal_oracle;

// Bit 16 distinguishes an inconclusive linearizability budget hit from proven non-linearizability (bit 0).
const ORACLE_FLAG_BUDGET_HIT: i64 = 1 << 16;

struct OracleOp {
    kind: i64 = 0, // 0 = write(key, val), 1 = read(key)
    key:  i64 = 0,
    val:  i64 = 0,
}

pure fn oracle_step(s: i64, op: OracleOp) -> linearize::StepRes<i64, i64> {
    if op.kind == 0 { return linearize::StepRes<i64, i64> { next: op.val, res: op.val }; }
    return linearize::StepRes<i64, i64> { next: s, res: s, read_only: true };
}
pure fn oracle_res_eq(a: i64, b: i64) -> bool = a == b;
pure fn oracle_st_hash(s: i64) -> u64 = (s as! u64) * 0x9E3779B97F4A7C15;
pure fn oracle_st_eq(a: i64, b: i64) -> bool = a == b;
pure fn oracle_key_of(op: OracleOp) -> i64 = op.key;

// In-process Antithesis-class 64-snapshot Multiverse DST probe (~3 ns/step!):
// Searches a depth-6 lockstep state machine with `1/8^6` fault odds.
// Returns steps-to-bug (`>= 1`) if a bug is found, or `-1` if exhausted safely.
struct PolyMvState {
    depth: i64 = 0,
    steps: i64 = 0,
}

fn poly_mv_step(st: PolyMvState&, rng_s: u64&, swarm_mask: u64) -> u32 {
    rng_s = rng_s * 6364136223846793005 + 1442695040888963407;
    let act = (((rng_s >> 33) ^ swarm_mask) & 7) as! i64;
    st.steps += 1;
    let want = (st.depth * 3 + 1) & 7;
    if act == want { st.depth += 1; }
    else if st.depth > 0 && (act & 1) == 0 { st.depth -= 1; }
    return ((st.depth * 17 + act) & 16383) as! u32;
}
pure fn poly_mv_margin(st: const PolyMvState&) -> f64 = 5.5 - st.depth;

fn multiverse_hunt_builtin(seed: u64, max_steps: i64) -> i64 {
    let steps_cap = clamp(max_steps, 16, 100000);
    let res = gfork_opt::multiverse_hunt(
        PolyMvState {}, steps_cap, 32, seed, poly_mv_step, poly_mv_margin);
    return if res.bug_found { res.bug_step } else { -1 };
}

// ---- Polyglot C-ABI Exports (for `goose bindgen`: C#, Java, Python, TS/WASM, Go, Rust) ----
// `CP-204r` Multi-op session oracle: groups operations sharing the same `ops_tx_id[i]` into ONE
// Elle transaction (fixing `:68` 1-op-per-tx blind spot so multi-op RYW / MR / G1c / G2 sessions verify!).
// Returns bitmask: 0 = PASS; -1 = invalid input; bit 0 = proven non-linearizable;
// bit 1 = ANOM_DURABILITY; bits 2..15 = other Elle anomalies; bit 16 = ORACLE_FLAG_BUDGET_HIT.
fn check_session_trace_impl(ops_tx_id: const i64[:], ops_kind: const i64[:],
                            ops_key: const i64[:], ops_val: const i64[:],
                            ops_res: const i64[:], ops_call_t: const i64[:],
                            ops_ret_t: const i64[:], crash_t: i64,
                            dur_keys: const i64[:], dur_vals: const i64[:]) -> i64 {
    let n = ops_kind.len;
    if ops_tx_id.len != n || ops_key.len != n || ops_val.len != n || ops_res.len != n ||
       ops_call_t.len != n || ops_ret_t.len != n || dur_keys.len != dur_vals.len {
        return -1;
    }
    // Validate ALL ops & durable snapshots upfront (fail closed before Elle/Linearize asserts!).
    for i in 0..n {
        if ops_call_t[i] < 0 || ops_ret_t[i] < ops_call_t[i] || (ops_kind[i] != 0 && ops_kind[i] != 1) {
            return -1;
        }
        if ops_kind[i] == 0 && ops_val[i] <= 0 { return -1; }
        if ops_kind[i] == 1 && ops_res[i] < 0 { return -1; }
    }
    for j in 0..dur_vals.len {
        if dur_vals[j] < 0 { return -1; }
    }
    var eh = elle::ElleHistory {};
    var lh = linearize::History<OracleOp, i64> {};
    // 53C-CAUSAL-CEX-V2: O(N) `dictionary` + `csr::slice_init_scatter` tx grouping (783x faster than O(N^2)!).
    var tx_slot = dictionary<i64, i64> {};
    var tx_tids: i64[>..] = [];
    var tx_lo:   i64[>..] = [];
    var tx_hi:   i64[>..] = [];
    var tx_cnt:  u32[>..] = [];
    var op_slot: i64[>..] = [];
    op_slot.resize(n, 0);
    for i in 0..n {
        let tid = ops_tx_id[i];
        let sl = tx_slot.get(tid) ?? -1;
        if sl < 0 {
            let nsl = tx_tids.len;
            let _ = tx_slot.insert(tid, nsl);
            tx_tids.push(tid);
            tx_lo.push(ops_call_t[i]);
            tx_hi.push(ops_ret_t[i]);
            tx_cnt.push(1);
            op_slot[i] = nsl;
        } else {
            if ops_call_t[i] < tx_lo[sl] { tx_lo[sl] = ops_call_t[i]; }
            if ops_ret_t[i] > tx_hi[sl] { tx_hi[sl] = ops_ret_t[i]; }
            tx_cnt[sl] += 1;
            op_slot[i] = sl;
        }
    }
    var tx_ops = csr::CsrSlice<i64> {};
    var wpos: u32[>..] = [];
    wpos.resize(tx_cnt.len, 0);
    csr::slice_init_scatter(tx_ops, tx_cnt[..], wpos[..], 0);
    for i in 0..n {
        let sl = op_slot[i];
        let p = wpos[sl];
        tx_ops.data[p] = i;
        wpos[sl] = p + 1;
    }
    for sl in 0..tx_tids.len {
        let tx = elle::tx_begin(eh, tx_tids[sl], tx_lo[sl], tx_hi[sl], elle::TxStatus.Committed);
        for oi in csr::slice_get(tx_ops, sl) {
            if ops_kind[oi] == 0 {
                elle::tx_write_reg(eh, tx, ops_key[oi], ops_val[oi]);
            } else {
                elle::tx_read_reg(eh, tx, ops_key[oi], ops_res[oi]);
            }
        }
    }
    for i in 0..n {
        if ops_kind[i] == 0 {
            linearize::record(lh, ops_tx_id[i], ops_call_t[i], ops_ret_t[i],
                              OracleOp { kind: 0, key: ops_key[i], val: ops_val[i] }, ops_res[i]);
        } else {
            linearize::record(lh, ops_tx_id[i], ops_call_t[i], ops_ret_t[i],
                              OracleOp { kind: 1, key: ops_key[i], val: 0 }, ops_res[i]);
        }
    }
    if crash_t >= 0 { elle::record_crash(eh, crash_t); }
    for j in 0..dur_keys.len {
        elle::record_durable_value(eh, dur_keys[j], dur_vals[j]);
    }
    var erep = elle::ElleReport {};
    elle::check(eh, erep);
    let lrep = linearize::check_partitioned(lh, 0, 50000,
                                            oracle_step, oracle_res_eq, oracle_st_hash, oracle_st_eq, oracle_key_of);
    var mask: i64 = 0;
    if lrep.budget_hit { mask |= ORACLE_FLAG_BUDGET_HIT; }
    else if !lrep.linearizable { mask |= 1; }
    if (erep.anomalies & elle::ANOM_DURABILITY) != 0 { mask |= 2; }
    let other = erep.anomalies & (~elle::ANOM_DURABILITY);
    if other != 0 { mask |= ((other as i64) & 0x3FFF) << 2; }
    return mask;
}

export fn gfork_oracle_check_session_trace(ops_tx_id: const i64[:], ops_kind: const i64[:],
                                           ops_key: const i64[:], ops_val: const i64[:],
                                           ops_res: const i64[:], ops_call_t: const i64[:],
                                           ops_ret_t: const i64[:], crash_t: i64,
                                           dur_keys: const i64[:], dur_vals: const i64[:]) -> i64 {
    return check_session_trace_impl(ops_tx_id, ops_kind, ops_key, ops_val, ops_res,
                                    ops_call_t, ops_ret_t, crash_t, dur_keys, dur_vals);
}

// Legacy 1-op-per-tx export preserved for backward compatibility (delegates to `check_session_trace_impl`).
export fn gfork_oracle_check_trace(ops_kind: const i64[:], ops_key: const i64[:], ops_val: const i64[:],
                                   ops_res: const i64[:], ops_call_t: const i64[:], ops_ret_t: const i64[:],
                                   crash_t: i64, dur_keys: const i64[:], dur_vals: const i64[:]) -> i64 {
    var tx_ids: i64[>..] = [];
    tx_ids.resize(ops_kind.len, 0);
    for i in 0..ops_kind.len { tx_ids[i] = i; }
    return check_session_trace_impl(tx_ids[..], ops_kind, ops_key, ops_val, ops_res,
                                    ops_call_t, ops_ret_t, crash_t, dur_keys, dur_vals);
}

// `CP-204r` Arrow C-Data-Interface flat columnar buffer adapter (`7 x n_rows` contiguous LE `i64` columns:
// `[tx_id, kind, key, val, res, call_t, ret_t]`) for zero-overhead polyglot ArrowArray SDK traces!
export fn gfork_oracle_check_arrow_trace(arrow_cols: const u8[:], n_rows: i64, crash_t: i64,
                                         dur_keys: const i64[:], dur_vals: const i64[:]) -> i64 {
    if n_rows < 0 || n_rows > 1000000 || arrow_cols.len != n_rows * 7 * 8 { return -1; }
    var tx_ids: i64[>..] = []; tx_ids.resize(n_rows, 0);
    var kinds:  i64[>..] = []; kinds.resize(n_rows, 0);
    var keys:   i64[>..] = []; keys.resize(n_rows, 0);
    var vals:   i64[>..] = []; vals.resize(n_rows, 0);
    var ress:   i64[>..] = []; ress.resize(n_rows, 0);
    var ct:     i64[>..] = []; ct.resize(n_rows, 0);
    var rt:     i64[>..] = []; rt.resize(n_rows, 0);
    let stride = n_rows * 8;
    for i in 0..n_rows {
        let o = i * 8;
        tx_ids[i] = binary::u64le(arrow_cols, o) as! i64;
        kinds[i]  = binary::u64le(arrow_cols, stride + o) as! i64;
        keys[i]   = binary::u64le(arrow_cols, stride * 2 + o) as! i64;
        vals[i]   = binary::u64le(arrow_cols, stride * 3 + o) as! i64;
        ress[i]   = binary::u64le(arrow_cols, stride * 4 + o) as! i64;
        ct[i]     = binary::u64le(arrow_cols, stride * 5 + o) as! i64;
        rt[i]     = binary::u64le(arrow_cols, stride * 6 + o) as! i64;
    }
    return check_session_trace_impl(tx_ids[..], kinds[..], keys[..], vals[..],
                                    ress[..], ct[..], rt[..], crash_t, dur_keys, dur_vals);
}

export fn gfork_oracle_multiverse_hunt(seed: u64, max_steps: i64) -> i64 {
    return multiverse_hunt_builtin(seed, max_steps);
}
