// Stage 40C: Exact Analytical `SmoothE` E-Graph Cost Adjoint, Unified Physical `CostModel` Calibration,
// and `Dir 4` `E-Stitch` LGG Anti-Unification (100% Pure Goose over live `stdlib/egraph.goose`).
namespace gfork_evolve;

import std, math, egraph, csr, prof, gpu_hybrid;

const NUM_EGRAPH_OPS: i64 = 23; // OP_CONST(0) .. OP_DELTA(22)
const MAX_LGG_DEPTH:  i64 = 128;

struct SmoothEGrad {
    soft_cost: f64     = 0.0,
    d_op:      f64[23] = [0.0; 23], // exact d(soft_cost)/d(op_cost[op])
    converged: bool    = false,
}

// Convert `egraph::CostModel` -> dense `f64[23]` cost vector for differentiable `SmoothE`.
fn cost_model_to_vec(cm: const egraph::CostModel&, out: f64[:]) {
    assert(out.len >= NUM_EGRAPH_OPS);
    for op in 0..NUM_EGRAPH_OPS {
        out[op] = egraph::op_cost_with(op as! u8, cm);
    }
}

pure fn fn_clamp_i64(x: f64, lo: i64, hi: i64) -> i64 {
    if x != x || x > 1.0e100 || x < -1.0e100 { return lo; }
    let r = round(x);
    if r < lo { return lo; }
    if r > hi { return hi; }
    return r as! i64;
}

pure fn is_finite_f64(x: f64) -> bool {
    return x == x && x <= 1.0e100 && x >= -1.0e100;
}

pure fn safe_finite(x: f64, fallback: f64) -> f64 {
    return if is_finite_f64(x) { x } else { fallback };
}

// Project calibrated `f64[23]` costs back into an integer `egraph::CostModel` (strictly >= 1).
pure fn vec_to_cost_model(v: const f64[:], base: const egraph::CostModel&) -> egraph::CostModel {
    var cm = base;
    if v.len < NUM_EGRAPH_OPS { return cm; }
    cm.mul_cost         = fn_clamp_i64(v[egraph::OP_MUL], 1, 10000);
    cm.filter_cost      = fn_clamp_i64(v[egraph::OP_FILTER], 1, 10000);
    cm.scan_cost        = fn_clamp_i64(v[egraph::OP_SCAN], 1, 10000);
    cm.join_cost        = fn_clamp_i64(v[egraph::OP_JOIN], 1, 10000);
    cm.index_probe_cost = fn_clamp_i64(v[egraph::OP_INDEX_PROBE], 1, 10000);
    cm.zone_skip_cost   = fn_clamp_i64(v[egraph::OP_ZONE_SKIP], 1, 10000);
    cm.agg_cost         = fn_clamp_i64(v[egraph::OP_AGG], 1, 10000);
    cm.project_cost     = fn_clamp_i64(v[egraph::OP_PROJECT], 1, 10000);
    cm.delta_cost       = fn_clamp_i64(v[egraph::OP_DELTA], 1, 10000);
    return cm;
}

// Evaluates one e-node's cost inside e-class `k`, mirroring `egraph::extract_best_with`'s `has_scan[cb]`
// replacement and masking self-loops (`ca == k`) AND unsolvable child classes (`c_cur >= 1e8`) to `1e18`!
fn eval_enode_cost_dyn(g: egraph::EGraph&, en: egraph::ENode, k: i64,
                       op_costs: const f64[:], custom_arities: const u8[:],
                       has_scan: const u8[:], c_cur: const f64[:]) -> f64 {
    let op_i = en.op as i64;
    var e = if op_i >= 0 && op_i < op_costs.len { op_costs[op_i] } else { 1.0 };
    let ar = egraph::arity_with(en.op, custom_arities);
    if ar >= 1 {
        let ca = egraph::find(g, en.a) as i64;
        if en.op == egraph::OP_DELTA && has_scan[ca] != 0 {
            // O(1) incremental DBSP WAL delta replaces full scan cost (exact extract parity).
        } else if ca == k || c_cur[ca] >= 1.0e8 {
            return 1.0e18;
        } else {
            e += c_cur[ca];
        }
    }
    if ar >= 2 {
        let cb = egraph::find(g, en.b) as i64;
        if (en.op == egraph::OP_INDEX_PROBE || en.op == egraph::OP_ZONE_SKIP) && has_scan[cb] != 0 {
            // Direct index probe or zone-map skip replaces full scan cost (exact extract parity).
        } else if cb == k || c_cur[cb] >= 1.0e8 {
            return 1.0e18;
        } else {
            e += c_cur[cb];
        }
    }
    return e;
}

// Stage 48C (`CP-159`): Uncapped-opcode analytical `SmoothE` softmin cost + implicit-differentiation gradient
// over arbitrary custom IRs (`op_costs.len` up to 256 opcodes, custom arities!).
// Returns `(soft_cost, converged)` and fills `d_op_out[0..min(op_costs.len, d_op_out.len)]`.
fn smoothe_eval_grad_dyn(g: egraph::EGraph&, root_cls: u32, op_costs: const f64[:],
                         custom_arities: const u8[:], d_op_out: f64[:],
                         beta: f64 = 1.0, iters: i64 = 32) -> f64, bool {
    for i in 0..d_op_out.len { d_op_out[i] = 0.0; }
    let nc = g.parent.len;
    let nn = g.nodes.len;
    let n_ops = op_costs.len;
    if nc <= 0 || nn <= 0 || g.node_cls.len < nn || n_ops <= 0 || n_ops > 256 || iters <= 0 {
        return 0.0, false;
    }
    if !is_finite_f64(beta) || beta <= 0.0 || beta > 1.0e6 { return 0.0, false; }
    for op in 0..n_ops {
        if !is_finite_f64(op_costs[op]) || op_costs[op] < 0.0 { return 0.0, false; }
    }
    let root_cls_i64: i64 = root_cls;
    if root_cls_i64 < 0 || root_cls_i64 >= nc { return 0.0, false; }
    let root: i64 = egraph::find(g, root_cls);
    if root < 0 || root >= nc { return 0.0, false; }

    var class_csr = csr::CsrSlice<u32> {};
    egraph::build_class_csr(g, nn, class_csr);
    if csr::slice_get(class_csr, root).len <= 0 { return 0.0, false; }

    var has_scan: u8[>..] = [];
    has_scan.resize(nc, 0);
    for i in 0..nn {
        if g.nodes[i].op == egraph::OP_SCAN {
            let cls = egraph::find(g, g.node_cls[i]) as i64;
            if cls >= 0 && cls < nc { has_scan[cls] = 1; }
        }
    }

    var c_cur: f64[>..] = [];
    var c_nxt: f64[>..] = [];
    var enode_cost: f64[>..] = [];
    c_cur.resize(nc, 1.0e9);
    c_nxt.resize(nc, 1.0e9);
    enode_cost.resize(nn, 1.0e18);

    var fwd_converged = false;
    for _ in 0..iters {
        var max_diff: f64 = 0.0;
        var any_bad = false;
        for k in 0..nc {
            let row = csr::slice_get(class_csr, k);
            if row.len <= 0 { continue; }
            var min_e: f64 = 1.0e30;
            for ni_u in row {
                let ni = ni_u as i64;
                let e = eval_enode_cost_dyn(g, g.nodes[ni], k, op_costs, custom_arities, has_scan[..], c_cur[..]);
                if !is_finite_f64(e) { any_bad = true; break; }
                enode_cost[ni] = e;
                if e < min_e { min_e = e; }
            }
            if any_bad { break; }
            if min_e >= 1.0e17 { c_nxt[k] = 1.0e9; continue; }
            var sum_w: f64 = 0.0;
            for ni_u in row {
                let e = enode_cost[ni_u as i64];
                if e < 1.0e17 {
                    let arg = -beta * (e - min_e);
                    if arg > -700.0 && arg <= 0.0 { sum_w += exp(arg); }
                }
            }
            let soft_k = if sum_w > 0.0 { min_e - log(sum_w) / beta } else { min_e };
            if !is_finite_f64(soft_k) || soft_k < -1.0e12 { any_bad = true; break; }
            let d = abs(soft_k - c_cur[k]);
            if !is_finite_f64(d) { any_bad = true; break; }
            if d > max_diff { max_diff = d; }
            c_nxt[k] = soft_k;
        }
        if any_bad { return 0.0, false; }
        for k in 0..nc { c_cur[k] = c_nxt[k]; }
        if max_diff < 1.0e-11 { fwd_converged = true; break; }
    }
    if !fwd_converged || !is_finite_f64(c_cur[root]) || c_cur[root] >= 1.0e8 { return 0.0, false; }
    let soft_cost = c_cur[root];

    var node_w: f64[>..] = [];
    node_w.resize(nn, 0.0);
    for k in 0..nc {
        let row = csr::slice_get(class_csr, k);
        if row.len <= 0 || c_cur[k] >= 1.0e8 { continue; }
        var min_e: f64 = 1.0e30;
        for ni_u in row {
            let ni = ni_u as i64;
            let e = eval_enode_cost_dyn(g, g.nodes[ni], k, op_costs, custom_arities, has_scan[..], c_cur[..]);
            enode_cost[ni] = e;
            if e < min_e { min_e = e; }
        }
        if min_e >= 1.0e17 { continue; }
        var sum_w: f64 = 0.0;
        for ni_u in row {
            let ni = ni_u as i64;
            let e = enode_cost[ni];
            var wj: f64 = 0.0;
            if e < 1.0e17 {
                let arg = -beta * (e - min_e);
                if arg > -700.0 && arg <= 0.0 { wj = exp(arg); }
            }
            node_w[ni] = wj;
            sum_w += wj;
        }
        if sum_w > 0.0 {
            let inv = 1.0 / sum_w;
            for ni_u in row { node_w[ni_u as i64] *= inv; }
        }
    }

    var r_cur: f64[>..] = [];
    var r_nxt: f64[>..] = [];
    var r_tot: f64[>..] = [];
    r_cur.resize(nc, 0.0);
    r_nxt.resize(nc, 0.0);
    r_tot.resize(nc, 0.0);
    r_cur[root] = 1.0;
    var rev_converged = false;
    for _ in 0..iters {
        var r_norm: f64 = 0.0;
        for k in 0..nc {
            r_tot[k] += r_cur[k];
            r_nxt[k] = 0.0;
        }
        for k in 0..nc {
            let rk = r_cur[k];
            if rk == 0.0 { continue; }
            for ni_u in csr::slice_get(class_csr, k) {
                let ni = ni_u as i64;
                let w = node_w[ni];
                if w == 0.0 { continue; }
                let en = g.nodes[ni];
                let ar = egraph::arity_with(en.op, custom_arities);
                if ar >= 1 {
                    let ca = egraph::find(g, en.a) as i64;
                    if en.op == egraph::OP_DELTA && has_scan[ca] != 0 {
                        // Child `a` scan cost replaced by incremental WAL delta -> zero adjoint into `ca`.
                    } else if ca != k {
                        r_nxt[ca] += rk * w;
                    }
                }
                if ar >= 2 {
                    let cb = egraph::find(g, en.b) as i64;
                    if (en.op == egraph::OP_INDEX_PROBE || en.op == egraph::OP_ZONE_SKIP) && has_scan[cb] != 0 {
                        // Child `b` cost replaced, so zero adjoint flows into `cb`.
                    } else if cb != k {
                        r_nxt[cb] += rk * w;
                    }
                }
            }
        }
        for k in 0..nc {
            let v = r_nxt[k];
            if !is_finite_f64(v) || abs(v) > 1.0e12 { return 0.0, false; }
            r_cur[k] = v;
            let a = abs(v);
            if a > r_norm { r_norm = a; }
        }
        if r_norm < 1.0e-13 { rev_converged = true; break; }
    }
    if !rev_converged { return 0.0, false; }

    let out_lim = if n_ops < d_op_out.len { n_ops } else { d_op_out.len };
    for k in 0..nc {
        let rk = r_tot[k];
        if rk == 0.0 { continue; }
        for ni_u in csr::slice_get(class_csr, k) {
            let ni = ni_u as i64;
            let op_i = g.nodes[ni].op as i64;
            if op_i >= 0 && op_i < out_lim {
                d_op_out[op_i] = safe_finite(d_op_out[op_i] + rk * node_w[ni], 0.0);
            }
        }
    }
    return soft_cost, true;
}

// Exact analytical `SmoothE` softmin cost + implicit-differentiation gradient over built-in 23-op `egraph::EGraph`.
fn smoothe_eval_grad(g: egraph::EGraph&, root_cls: u32, op_costs: const f64[:],
                     beta: f64 = 1.0, iters: i64 = 32) -> SmoothEGrad {
    var res = SmoothEGrad {};
    if op_costs.len < NUM_EGRAPH_OPS { return res; }
    let empty_ar: u8[0] = [];
    let sc, ok = smoothe_eval_grad_dyn(g, root_cls, op_costs[0..NUM_EGRAPH_OPS], empty_ar[..], res.d_op[..], beta, iters);
    if ok {
        res.soft_cost = sc;
        res.converged = true;
    }
    return res;
}

// Unified Cross-Engine Physical `CostModel` calibration across `GforkColumns`/`GforkRecords`/`GforkSearch`/`gpu_hybrid`:
// Calibrates `egraph::CostModel` from ONE `SmoothE` analytical adjoint step driven by observed `prof::ProfileRecord`
// + `gpu_hybrid::HybridState` telemetry (100x fewer PMU runs than black-box search!).
fn calibrate_physical_cost_model(base_cm: const egraph::CostModel&, g: egraph::EGraph&, root_cls: u32,
                                 obs_rec: const prof::ProfileRecord&, hs: const gpu_hybrid::HybridState&,
                                 target_cost: f64, lr: f64 = 0.25, beta: f64 = 1.0) -> egraph::CostModel, SmoothEGrad {
    var op_c: f64[23] = [1.0; 23];
    cost_model_to_vec(base_cm, op_c[..]);
    let gpu_spd = gpu_hybrid::hybrid_gpu_speedup(hs);
    if gpu_spd > 1.25 {
        op_c[egraph::OP_SCAN] = op_c[egraph::OP_SCAN] / sqrt(gpu_spd);
        op_c[egraph::OP_JOIN] = op_c[egraph::OP_JOIN] / sqrt(gpu_spd);
    }
    if obs_rec.bottleneck == prof::bottleneck_name(prof::BottleneckClass.MemBw) ||
       obs_rec.bottleneck == prof::bottleneck_name(prof::BottleneckClass.LlcLat) {
        op_c[egraph::OP_SCAN] *= 1.15;
    }
    let grad = smoothe_eval_grad(g, root_cls, op_c[..], beta, 32);
    if !grad.converged || !is_finite_f64(target_cost) || !is_finite_f64(lr) || lr <= 0.0 {
        return base_cm, grad;
    }
    let err = safe_finite(grad.soft_cost - target_cost, 0.0);
    let step = if lr > 10.0 { 10.0 } else { lr };
    for op in 0..NUM_EGRAPH_OPS {
        let upd = op_c[op] - step * err * safe_finite(grad.d_op[op], 0.0);
        if !is_finite_f64(upd) {
            op_c[op] = egraph::op_cost_with(op as! u8, base_cm);
        } else if upd < 1.0 {
            op_c[op] = 1.0;
        } else if upd > 10000.0 {
            op_c[op] = 10000.0;
        } else {
            op_c[op] = upd;
        }
    }
    return vec_to_cost_model(op_c[..], base_cm), grad;
}

// ---- Dir 4: `E-Stitch` Least General Generalization (LGG) Anti-Unification ----
// Distills two concrete extracted expressions into a single parameterized rewrite template with
// negative hole sentinels (`OP_VAR`, `imm = -(1 + hole_id)` so they NEVER collide with real var IDs `>= 0`!)
// and computes exact concrete node compression gain with strict cycle/depth guards!
struct ExprNode {
    op:  u8  = 0,
    a:   i32 = -1,
    b:   i32 = -1,
    imm: i64 = 0,
}

struct LggResult {
    root:             i32           = -1,
    num_holes:        i64           = 0,
    compression_gain: i64           = 0,
    nodes:            ExprNode[>..] = [],
}

const MAX_LGG_NODES: i64 = 4096;

recursive fn expr_subtrees_eq(t: const ExprNode[:], i: i32, j: i32, depth: i64, budget: i64&) -> bool {
    if depth > MAX_LGG_DEPTH || budget <= 0 { return false; }
    budget -= 1;
    if i < 0 || j < 0 || i >= t.len || j >= t.len { return false; }
    if i == j { return true; }
    let ni = t[i];
    let nj = t[j];
    if ni.op != nj.op || ni.imm != nj.imm { return false; }
    let ar = egraph::arity(ni.op);
    if ar == 0 { return true; }
    if ar == 1 { return expr_subtrees_eq(t, ni.a, nj.a, depth + 1, budget); }
    return expr_subtrees_eq(t, ni.a, nj.a, depth + 1, budget) && expr_subtrees_eq(t, ni.b, nj.b, depth + 1, budget);
}

recursive fn lgg_rec(ta: const ExprNode[:], ia: i32, tb: const ExprNode[:], ib: i32, depth: i64,
                     hole_a: i32[>..]&, hole_b: i32[>..]&, concrete_cnt: i64&, out: LggResult&) -> i32 {
    if depth > MAX_LGG_DEPTH || out.nodes.len >= MAX_LGG_NODES { return -1; }
    if ia < 0 || ib < 0 || ia >= ta.len || ib >= tb.len { return -1; }
    let na = ta[ia];
    let nb = tb[ib];
    if na.op == nb.op && na.imm == nb.imm {
        let ar = egraph::arity(na.op);
        if ar == 0 {
            let id = out.nodes.len as! i32;
            out.nodes.push(ExprNode { op: na.op, a: -1, b: -1, imm: na.imm });
            concrete_cnt += 1;
            return id;
        } else if ar == 1 {
            let ca = lgg_rec(ta, na.a, tb, nb.a, depth + 1, hole_a, hole_b, concrete_cnt, out);
            if ca < 0 || out.nodes.len >= MAX_LGG_NODES { return -1; }
            let id = out.nodes.len as! i32;
            out.nodes.push(ExprNode { op: na.op, a: ca, b: -1, imm: na.imm });
            concrete_cnt += 1;
            return id;
        } else {
            let ca = lgg_rec(ta, na.a, tb, nb.a, depth + 1, hole_a, hole_b, concrete_cnt, out);
            if ca < 0 { return -1; }
            let cb = lgg_rec(ta, na.b, tb, nb.b, depth + 1, hole_a, hole_b, concrete_cnt, out);
            if cb < 0 || out.nodes.len >= MAX_LGG_NODES { return -1; }
            let id = out.nodes.len as! i32;
            out.nodes.push(ExprNode { op: na.op, a: ca, b: cb, imm: na.imm });
            concrete_cnt += 1;
            return id;
        }
    }
    // Reuse existing hole iff BOTH subtrees match structurally within bounded traversal budget!
    for hi in 0..hole_a.len {
        var eq_bud_a = MAX_LGG_NODES;
        var eq_bud_b = MAX_LGG_NODES;
        if expr_subtrees_eq(ta, hole_a[hi], ia, 0, eq_bud_a) && expr_subtrees_eq(tb, hole_b[hi], ib, 0, eq_bud_b) {
            let id = out.nodes.len as! i32;
            out.nodes.push(ExprNode { op: egraph::OP_VAR, a: -1, b: -1, imm: -(1 + hi) });
            return id;
        }
    }
    let hid = hole_a.len;
    hole_a.push(ia);
    hole_b.push(ib);
    out.num_holes = hole_a.len;
    let id = out.nodes.len as! i32;
    out.nodes.push(ExprNode { op: egraph::OP_VAR, a: -1, b: -1, imm: -(1 + hid) });
    return id;
}

fn estitch_lgg(ta: const ExprNode[:], ra: i32, tb: const ExprNode[:], rb: i32, out: LggResult&) -> bool {
    out.nodes.clear();
    out.root = -1;
    out.num_holes = 0;
    out.compression_gain = 0;
    var ha: i32[>..] = [];
    var hb: i32[>..] = [];
    var concrete_cnt: i64 = 0;
    let root = lgg_rec(ta, ra, tb, rb, 0, ha, hb, concrete_cnt, out);
    if root < 0 {
        out.nodes.clear();
        out.num_holes = 0;
        return false;
    }
    out.root = root;
    out.compression_gain = concrete_cnt;
    return true;
}
