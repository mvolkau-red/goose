// Stateright / Porcupine-inspired linearizability checker for concurrent histories.
//
// Records concurrent client invoke/return histories (from `goose sim` or multi-thread
// stress tests) and verifies linearizability against a caller-supplied `pure fn`
// sequential reference model using iterative Wing-Gong DFS with visited-state
// memoization, plus an ASCII timeline formatter for counterexample diagnosis.
import std;
import dictionary;

namespace linearizability;

struct StepResult<S> {
    next: S,
    ret:  i64,
    ok:   bool = true,
}

root struct History {
    op_client: i64[>..] = [],
    op_kind:   i64[>..] = [],
    op_arg:    i64[>..] = [],
    op_ret:    i64[>..] = [],
    op_inv:    i64[>..] = [],
    op_fin:    i64[>..] = [],
}

fn begin_op(h: History&, client: i64, kind: i64, arg: i64, t: i64) -> i64 {
    let idx = h.op_kind.len;
    h.op_client.push(client);
    h.op_kind.push(kind);
    h.op_arg.push(arg);
    h.op_ret.push(0);
    h.op_inv.push(t);
    h.op_fin.push(9223372036854775807);
    return idx;
}

fn end_op(h: History&, idx: i64, ret: i64, t: i64) {
    assert(idx >= 0 && idx < h.op_fin.len);
    assert(t >= h.op_inv[idx]);
    h.op_ret[idx] = ret;
    h.op_fin[idx] = t;
}

fn record(h: History&, client: i64, kind: i64, arg: i64, ret: i64, inv_t: i64, fin_t: i64) {
    assert(fin_t >= inv_t);
    h.op_client.push(client);
    h.op_kind.push(kind);
    h.op_arg.push(arg);
    h.op_ret.push(ret);
    h.op_inv.push(inv_t);
    h.op_fin.push(fin_t);
}

// Verifies whether `h` (up to 64 operations) is linearizable with respect to
// sequential model `Step(state, op_kind, arg) -> StepResult<S>` starting from `init`.
// Returns true iff a valid linearization order exists; writes the witness order into
// `order_out` when linearizable. `S` must support `.hash()` (all scalars & hashed structs).
fn check<S, Step: fn(S, i64, i64) -> StepResult<S>>(
    h: const History&, init: S, order_out: i64[>..]&) -> bool {
    order_out.clear();
    let n = h.op_kind.len;
    if n == 0 { return true; }
    assert(n <= 64);

    let full_mask: u64 = if n == 64 { ~0 } else { ((1 as u64) << (n as! u64)) - 1 };
    var visited = dictionary<u64, empty> {};

    // Iterative DFS stack: parallel arrays for (done_mask, state, next_candidate, chosen_op).
    var st_mask:   u64[>..] = [];
    var st_val:    S[>..]   = [];
    var st_cand:   i64[>..] = [];
    var st_chosen: i64[>..] = [];

    st_mask.push(0);
    st_val.push(init);
    st_cand.push(0);
    st_chosen.push(-1);

    while st_mask.len > 0 {
        let top = st_mask.len - 1;
        let mask = st_mask[top];
        if mask == full_mask {
            for k in 1..st_chosen.len { order_out.push(st_chosen[k]); }
            return true;
        }
        // Wing-Gong rule: compute earliest return timestamp among all unlinearized ops using ctz.
        var min_fin: i64 = 9223372036854775807;
        var rem_m = full_mask & ~mask;
        while rem_m != 0 {
            let i = ctz(rem_m);
            if h.op_fin[i] < min_fin { min_fin = h.op_fin[i]; }
            rem_m &= rem_m - 1;
        }
        var found = false;
        var cand = st_cand[top];
        var cand_m = if cand >= 64 { 0 as u64 } else { (full_mask & ~mask) & (~0 << (cand as! u64)) };
        while cand_m != 0 {
            let i = ctz(cand_m);
            cand_m &= cand_m - 1;
            cand = i + 1;
            // Only ops invoked at or before `min_fin` can legally linearize next.
            if h.op_inv[i] > min_fin { continue; }
            let res = Step(st_val[top], h.op_kind[i], h.op_arg[i]);
            if !res.ok || res.ret != h.op_ret[i] { continue; }
            let nmask = mask | ((1 as u64) << (i as! u64));
            let key = hash_combine(hash_mix(nmask), res.next.hash());
            if !visited.insert(key, empty {}) { continue; }
            st_cand[top] = cand;
            st_mask.push(nmask);
            st_val.push(res.next);
            st_cand.push(0);
            st_chosen.push(i);
            found = true;
            break;
        }
        if !found {
            st_mask.pop();
            st_val.pop();
            st_cand.pop();
            st_chosen.pop();
        }
    }
    return false;
}

// Formats an ASCII timeline diagram of `h` for diagnosing non-linearizable histories.
fn format_timeline(h: const History&, out: u8[>..]&) {
    let n = h.op_kind.len;
    if n == 0 { out.append("(empty history)\n"); return; }
    let max_i64: i64 = 9223372036854775807;
    var min_t = h.op_inv[0];
    var max_t = if h.op_fin[0] == max_i64 { h.op_inv[0] } else { h.op_fin[0] };
    for i in 1..n {
        if h.op_inv[i] < min_t { min_t = h.op_inv[i]; }
        let ef = if h.op_fin[i] == max_i64 { h.op_inv[i] } else { h.op_fin[i] };
        if ef > max_t { max_t = ef; }
    }
    let span = max(1, max_t - min_t) as f64;
    let width: i64 = 40;
    format(out, "Linearizability History (", n, " ops, t=", min_t, "..", max_t, "):\n");
    for i in 0..n {
        let s = ((((h.op_inv[i] - min_t) as f64) * width) / span) as! i64;
        let e = if h.op_fin[i] == max_i64 { width }
                else { max(s, ((((h.op_fin[i] - min_t) as f64) * width) / span) as! i64) };
        format(out, "  op#", i, " c=", h.op_client[i], " [", h.op_inv[i], "..", h.op_fin[i], "] ");
        for col in 0..width + 1 {
            if col < s || col > e { out.push(' '); }
            else if col == s && col == e { out.push('*'); }
            else if col == s { out.push('['); }
            else if col == e { out.push(']'); }
            else { out.push('-'); }
        }
        format(out, " kind=", h.op_kind[i], "(", h.op_arg[i], ") -> ", h.op_ret[i], "\n");
    }
}
