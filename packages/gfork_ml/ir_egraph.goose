// Stage 44B: Comptime ML Operator Fusion over `stdlib/egraph.goose` (`0` edits to `egraph.goose`,
// keeping `NUM_EGRAPH_OPS == 23` completely untouched!).
// Fuses:
//   - `Add(MatMul(x, w), b)`         -> `ML_FUSED_MATMUL_BIAS(MatMul, b)`
//   - `Relu(FusedMatMulBias)`        -> `ML_FUSED_MATMUL_BIAS_RELU`
//   - `QuantQ8(RMSNorm(x))`          -> `ML_FUSED_RMSNORM_Q8(x)`
//   - `MatMul(x, Dequant(qw))`       -> `ML_FUSED_QMATMUL(x, qw)`
namespace gfork_ml;

import egraph, csr;

// Custom ML opcodes (`>= 32`, arity 2 in `egraph::arity`; unary ops use `egraph::OP_PROJECT` + `imm` tag!).
const ML_TAG_RELU:     i64 = 101;
const ML_TAG_RMSNORM:  i64 = 102;
const ML_TAG_QUANT_Q8: i64 = 103;
const ML_TAG_DEQUANT:  i64 = 104;
const ML_TAG_FUSED_RMS_Q8: i64 = 105;

const ML_OP_MATMUL:              u8 = 32;
const ML_OP_ADD:                 u8 = 33;
const ML_OP_FUSED_MATMUL_BIAS:   u8 = 34;
const ML_OP_FUSED_MM_BIAS_RELU:  u8 = 35;
const ML_OP_FUSED_QMATMUL:       u8 = 36;

fn ml_add_tensor(g: egraph::EGraph&, tid: i64) -> u32 { return egraph::add_var(g, tid); }
fn ml_add_matmul(g: egraph::EGraph&, x: u32, w: u32, layer_id: i64 = 0) -> u32 {
    return egraph::add(g, egraph::ENode { op: ML_OP_MATMUL, a: x, b: w, imm: layer_id });
}
fn ml_add_bias(g: egraph::EGraph&, mm: u32, b: u32) -> u32 {
    return egraph::add(g, egraph::ENode { op: ML_OP_ADD, a: mm, b: b, imm: 0 });
}
fn ml_add_unary(g: egraph::EGraph&, tag: i64, x: u32) -> u32 {
    return egraph::add(g, egraph::ENode { op: egraph::OP_PROJECT, a: x, b: 0, imm: tag });
}

pure fn ml_op_cost(en: egraph::ENode) -> i64 {
    if en.op == egraph::OP_VAR || en.op == egraph::OP_CONST { return 1; }
    if en.op == egraph::OP_PROJECT {
        if en.imm == ML_TAG_FUSED_RMS_Q8 { return 7; }
        if en.imm == ML_TAG_RMSNORM { return 6; }
        if en.imm == ML_TAG_QUANT_Q8 { return 5; }
        if en.imm == ML_TAG_DEQUANT { return 8; }
        if en.imm == ML_TAG_RELU { return 3; }
        return 4;
    }
    return match en.op {
        ML_OP_MATMUL => 20,
        ML_OP_ADD => 4,
        ML_OP_FUSED_MATMUL_BIAS => 21,       // saves 3 vs 20 + 4 = 24
        ML_OP_FUSED_MM_BIAS_RELU => 22,      // saves 5 vs 20 + 4 + 3 = 27
        ML_OP_FUSED_QMATMUL => 14,           // saves 14 vs 20 + 8 = 28
        _ => 10,
    };
}

// Deterministic ML fusion saturation + cost-guided extraction + opt-in `CP-183` `ProofForest` witness!
// Returns `(best_root_node, best_cost, fusions_applied)`.
fn ml_fuse_and_extract_proved<const PROVE: bool>(g: egraph::EGraph&, pf: egraph::ProofForest&,
                                                 root_cls: u32, max_rounds: i64 = 4) -> egraph::ENode, i64, i64 {
    var fusions: i64 = 0;
    var cls_csr = csr::CsrSlice<u32> {};
    for _ in 0..max_rounds {
        let nn = g.nodes.len;
        if nn <= 0 { break; }
        egraph::flatten_parents(g);
        egraph::build_class_csr(g, nn, cls_csr);
        var added_any = false;
        for i in 0..nn {
            let en = g.nodes[i];
            let cls = egraph::find(g, g.node_cls[i]);
            // Rule 1: `Add(MatMul(x, w), b)` -> `FusedMatMulBias(MatMul(x, w), b)` (O(1) CSR class lookup!)
            if en.op == ML_OP_ADD {
                let ca = egraph::find(g, en.a);
                let ca_i = ca as i64;
                if ca_i >= 0 && ca_i < csr::slice_len(cls_csr) {
                    for j_u in csr::slice_get(cls_csr, ca_i) {
                        let j = j_u as i64;
                        if g.nodes[j].op == ML_OP_MATMUL {
                            let fused = egraph::add(g, egraph::ENode {
                                op: ML_OP_FUSED_MATMUL_BIAS, a: ca, b: egraph::find(g, en.b), imm: g.nodes[j].imm,
                            });
                            if egraph::find(g, fused) != cls {
                                let _ = egraph::merge_proved<PROVE>(g, pf, cls, fused, 1);
                                fusions += 1;
                                added_any = true;
                            }
                            break;
                        }
                    }
                }
            }
            // Rule 2: `Relu(FusedMatMulBias(mm, b))` -> `FusedMatMulBiasRelu(mm, b)` (O(1) CSR lookup!)
            if en.op == egraph::OP_PROJECT && en.imm == ML_TAG_RELU {
                let ca = egraph::find(g, en.a);
                let ca_i = ca as i64;
                if ca_i >= 0 && ca_i < csr::slice_len(cls_csr) {
                    for j_u in csr::slice_get(cls_csr, ca_i) {
                        let j = j_u as i64;
                        if g.nodes[j].op == ML_OP_FUSED_MATMUL_BIAS {
                            let fused = egraph::add(g, egraph::ENode {
                                op: ML_OP_FUSED_MM_BIAS_RELU, a: g.nodes[j].a, b: g.nodes[j].b, imm: g.nodes[j].imm,
                            });
                            if egraph::find(g, fused) != cls {
                                let _ = egraph::merge_proved<PROVE>(g, pf, cls, fused, 2);
                                fusions += 1;
                                added_any = true;
                            }
                            break;
                        }
                    }
                }
            }
            // Rule 3: `QuantQ8(RMSNorm(x))` -> `FusedRMSNormQ8(x)` (O(1) CSR lookup!)
            if en.op == egraph::OP_PROJECT && en.imm == ML_TAG_QUANT_Q8 {
                let ca = egraph::find(g, en.a);
                let ca_i = ca as i64;
                if ca_i >= 0 && ca_i < csr::slice_len(cls_csr) {
                    for j_u in csr::slice_get(cls_csr, ca_i) {
                        let j = j_u as i64;
                        if g.nodes[j].op == egraph::OP_PROJECT && g.nodes[j].imm == ML_TAG_RMSNORM {
                            let fused = egraph::add(g, egraph::ENode {
                                op: egraph::OP_PROJECT, a: g.nodes[j].a, b: 0, imm: ML_TAG_FUSED_RMS_Q8,
                            });
                            if egraph::find(g, fused) != cls {
                                let _ = egraph::merge_proved<PROVE>(g, pf, cls, fused, 3);
                                fusions += 1;
                                added_any = true;
                            }
                            break;
                        }
                    }
                }
            }
            // Rule 4: `MatMul(x, Dequant(qw))` -> `FusedQMatMul(x, qw)` (O(1) CSR lookup!)
            if en.op == ML_OP_MATMUL {
                let cb = egraph::find(g, en.b);
                let cb_i = cb as i64;
                if cb_i >= 0 && cb_i < csr::slice_len(cls_csr) {
                    for j_u in csr::slice_get(cls_csr, cb_i) {
                        let j = j_u as i64;
                        if g.nodes[j].op == egraph::OP_PROJECT && g.nodes[j].imm == ML_TAG_DEQUANT {
                            let fused = egraph::add(g, egraph::ENode {
                                op: ML_OP_FUSED_QMATMUL, a: egraph::find(g, en.a), b: g.nodes[j].a, imm: en.imm,
                            });
                            if egraph::find(g, fused) != cls {
                                let _ = egraph::merge_proved<PROVE>(g, pf, cls, fused, 4);
                                fusions += 1;
                                added_any = true;
                            }
                            break;
                        }
                    }
                }
            }
        }
        if !added_any { break; }
        egraph::rebuild_proved<PROVE>(g, pf);
    }

    // Unified bottom-up extraction via `egraph::extract_best_custom` (0 duplicate DP loop!).
    // Fix (`54B-UNSLOP-CALM-CLP-V2`): for `FusedMatMulBias` / `FusedMatMulBiasRelu`, NEVER subtract
    // hardcoded `-20` from `best_c[ca]` (which phantom-drops cost when `ca` holds cheaper `FusedQMatMul`!);
    // compute exact minimum operand cost `best_c[mm.a] + best_c[mm.b]` across actual `ML_OP_MATMUL` nodes in `ca`!
    let nn_final = g.nodes.len;
    if g.parent.len <= 0 || root_cls >= g.parent.len {
        return egraph::ENode { op: 0, a: 0, b: 0, imm: 0 }, 0, fusions;
    }
    egraph::flatten_parents(g);
    egraph::build_class_csr(g, nn_final, cls_csr);
    let inf: i64 = 1000000000;
    let best_n, best_c = egraph::extract_best_custom(g, root_cls) { eg, i, bc =>
        let en = eg.nodes[i];
        let cls = eg.parent[eg.node_cls[i] as i64] as i64;
        let ar = egraph::arity(en.op);
        var cost = ml_op_cost(en);
        var ok_n = true;
        if ar >= 1 {
            let ca = eg.parent[en.a as i64] as i64;
            if ca == cls {
                ok_n = false;
            } else if en.op == ML_OP_FUSED_MATMUL_BIAS || en.op == ML_OP_FUSED_MM_BIAS_RELU {
                var min_mm_ops = inf;
                if ca >= 0 && ca < csr::slice_len(cls_csr) {
                    for j_u in csr::slice_get(cls_csr, ca) {
                        let mm = eg.nodes[j_u as i64];
                        if mm.op != ML_OP_MATMUL { continue; }
                        let ma = eg.parent[mm.a as i64] as i64;
                        let mb = eg.parent[mm.b as i64] as i64;
                        if ma == cls || mb == cls || bc[ma] >= inf || bc[mb] >= inf { continue; }
                        let ops_c = bc[ma] + bc[mb];
                        if ops_c < min_mm_ops { min_mm_ops = ops_c; }
                    }
                }
                if min_mm_ops >= inf { ok_n = false; } else { cost += min_mm_ops; }
            } else if bc[ca] >= inf {
                ok_n = false;
            } else {
                cost += bc[ca];
            }
        }
        if ok_n && ar >= 2 {
            let cb = eg.parent[en.b as i64] as i64;
            if cb == cls || bc[cb] >= inf { ok_n = false; } else { cost += bc[cb]; }
        }
        if ok_n { cost } else { inf }
    };
    return best_n, best_c, fusions;
}

// Zero-proof-overhead default wrapper (`PROVE = false` compiles `ProofForest` completely away).
fn ml_fuse_and_extract(g: egraph::EGraph&, root_cls: u32, max_rounds: i64 = 4) -> egraph::ENode, i64, i64 {
    var dummy_pf = egraph::ProofForest {};
    return ml_fuse_and_extract_proved<false>(g, dummy_pf, root_cls, max_rounds);
}
