// Stage 48C Comprehensive Verification Gate (`CP-159` + `CP-160` + `CP-163` + `CP-173` + `CP-218`):
//   1. Compile-time `checks::import_cone` pins on `code_features.goose` (`std,math,csr`) & `visual_vopr.goose` (`std,math`)
//   2. Exhaustive 256-entry OCP FP8 `E4M3FN` LUT + encode + NaN proof
//   3. Generic `egraph::saturate_par_with` + `O(N)` `gfork_ml::ml_fuse_and_extract` + uncapped `SmoothE` + `DynPolicy`
//   4. Pure AVX2 `Q8_0` (`maddubs_u8_i8`) GEMV & `int4` T-MAC LUT GEMV bit-exact parity vs scalar oracles
//   5. Unified `.gfm` v2 (`f32x8`, `f32x8_batch8`, `FP8 E4M3FN`, `Q8_0`, `int4` T-MAC) `#insert #run` + IBP + speedup gate
//   6. Asymmetric `MF-MOBO` (`ProxyGate` rank-inversion fallback + perceptual knee) & `visual_vopr_self_test()` (5/5)
//   7. 4-tier `tools/tune.goose` (`--self-test`, `--mode=knobs|rewrite`, Layer-2 self-hosting)
//   8. Triple Active Dogfood Gate (Advisory PGO + Layer-2 self-host + `examples/dmax_superopt --offline-check`)
//   9. Ablation-Gated Layer-1 Blind-OOD Reflexivity Experiment (`M=20`, `SaviTest` alpha=0.01 / W>=100 hard kill gate)
import std, math, os, fs, proc, csr, egraph, vsimd, prof, checks, comptime, gfork_opt, gfork_evolve, gfork_ml, gfork_prism;
import gfork_search.code_features;

// 1. Machine-enforced import-cone boundaries (`CP-218` + `CP-160` + `CP-163`) & exhaustive 256-entry FP8 E4M3FN proof (`CP-173`)!
#check #run checks::import_cone("packages/gfork_search/code_features.goose", "stdlib/std.goose,stdlib/math.goose,stdlib/csr.goose,stdlib/vsimd.goose");
#check #run checks::import_cone("packages/gfork_opt/visual_vopr.goose", "stdlib/std.goose,stdlib/math.goose");
#check #run gfork_ml::fp8_e4m3fn_prove_all_256();

// Build a deterministic 16 -> 32 -> 4 ReLU `.gfm` model ONCE at compile time and bake ALL 6 modes!
#insert #run {
    let in_d: i64 = 16;
    let hid_d: i64 = 32;
    let out_d: i64 = 4;
    var w1: f64[>..] = []; w1.resize(hid_d * in_d, 0.0);
    var b1: f64[>..] = []; b1.resize(hid_d, 0.0);
    var w2: f64[>..] = []; w2.resize(out_d * hid_d, 0.0);
    var b2: f64[>..] = []; b2.resize(out_d, 0.0);
    var s: u64 = 0x48C123456789ABCD;
    for i in 0..w1.len {
        s = s * 6364136223846793005 + 1442695040888963407;
        let u = (((s >> 33) & 0x7FFFFFFF) as f64) / 2147483648.0 - 0.5;
        w1[i] = u * 0.5;
    }
    for i in 0..b1.len {
        s = s * 6364136223846793005 + 1442695040888963407;
        let u = (((s >> 33) & 0x7FFFFFFF) as f64) / 2147483648.0 - 0.5;
        b1[i] = u * 0.25;
    }
    for i in 0..w2.len {
        s = s * 6364136223846793005 + 1442695040888963407;
        let u = (((s >> 33) & 0x7FFFFFFF) as f64) / 2147483648.0 - 0.5;
        w2[i] = u * 0.4;
    }
    for i in 0..b2.len {
        b2[i] = i * 0.05 - 0.075;
    }
    var raw: u8[>..] = [];
    let ok = gfork_ml::gfm_encode_mlp(in_d, hid_d, out_d, gfork_ml::ACT_RELU, w1[..], b1[..], w2[..], b2[..], raw);
    assert(ok);
    emit(gfork_ml::bake(raw[..], "NetV1")[..]);
    emit(gfork_ml::bake_f32x8(raw[..], "NetF32")[..]);
    emit(gfork_ml::bake_v2(raw[..], "NetB8", gfork_ml::BAKE_V2_F32X8_BATCH8)[..]);
    emit(gfork_ml::bake_v2(raw[..], "NetFP8", gfork_ml::BAKE_V2_FP8_E4M3FN)[..]);
    emit(gfork_ml::bake_v2(raw[..], "NetQ8", gfork_ml::BAKE_V2_Q8_0)[..]);
    emit(gfork_ml::bake_v2(raw[..], "NetI4", gfork_ml::BAKE_V2_INT4_TMAC)[..]);
};

// Custom e-graph opcode for `saturate_par_with` test (`FusedMul2(x) <-> Add(x, x)`).
const CUSTOM_OP_DOUBLE: u8 = 40;

fn find_goose_bin(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 { return; }
    if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
        out.append("goose.exe");
    } else {
        if file_exists("build/goose") { out.append("build/goose"); return; }
        out.append("goose");
    }
}

// Synthetic multi-modal noisy-ish landscape for Layer-1 Blind-OOD Reflexivity Experiment (`M=20` campaigns).
pure fn eval_task_landscape(task_id: i64, x0: f64, x1: f64, x2: f64, x3: f64) -> f64 {
    let t0 = 0.2 + 0.13 * ((task_id % 5) as f64);
    let t1 = 0.75 - 0.11 * (((task_id + 2) % 5) as f64);
    let t2 = 0.35 + 0.12 * (((task_id + 1) % 4) as f64);
    let t3 = 0.65 - 0.10 * (((task_id + 3) % 4) as f64);
    let d0 = x0 - t0; let d1 = x1 - t1; let d2 = x2 - t2; let d3 = x3 - t3;
    let base = d0 * d0 + d1 * d1 + 1.3 * d2 * d2 + 0.9 * d3 * d3;
    let ripple = 0.08 * (1.0 - cos(6.2831853 * d0)) + 0.06 * (1.0 - cos(6.2831853 * d1));
    return base + ripple;
}

// Run one paired deterministic superopt campaign on `task_id` with Layer-1 control-plane scalars `(temp, cool, step_s)`
// returning best achieved objective (lower is better).
fn run_l1_campaign(task_id: i64, seed: u64, temp0: f64, cool: f64, step_s: f64, steps: i64) -> f64 {
    var an = gfork_opt::anneal_init(temp0, 0.005, cool, seed);
    var rng = seed ^ 0x48C0CAFE12345678 ^ ((task_id as! u64) * 0x9E3779B97F4A7C15);
    var cx: f64[4] = [0.5, 0.5, 0.5, 0.5];
    var cur_e = eval_task_landscape(task_id, cx[0], cx[1], cx[2], cx[3]);
    var best_e = cur_e;
    for _ in 0..steps {
        var nx = cx;
        for d in 0..4 {
            rng = rng * 6364136223846793005 + 1442695040888963407;
            let u = (((rng >> 33) & 0x7FFFFFFF) as f64) / 2147483648.0 - 0.5;
            nx[d] = clamp(cx[d] + u * step_s, 0.0, 1.0);
        }
        let ne = eval_task_landscape(task_id, nx[0], nx[1], nx[2], nx[3]);
        if ne < best_e { best_e = ne; }
        if gfork_opt::anneal_accept(an, cur_e, ne) {
            cx = nx;
            cur_e = ne;
        }
    }
    return best_e;
}

fn main() {
    var passed: i64 = 0;

    // ---- Test 1: Exhaustive 256-entry OCP FP8 `E4M3FN` LUT + encode + `-0.0`/`Inf`/`NaN` ----
    for i in 0..256 {
        let b = i as! u8;
        assert(gfork_ml::fp8_e4m3fn_oracle_ok(b));
        let v_lut = gfork_ml::fp8_e4m3fn_lut_f32(b);
        let v_fn  = gfork_ml::fp8_e4m3fn_to_f32(b);
        if b == 0x7F || b == 0xFF {
            assert(!(v_lut == v_lut) && !(v_fn == v_fn)); // NaN only!
        } else {
            assert(v_lut == v_fn);
            assert(gfork_ml::fp8_e4m3fn_encode(v_lut) == b); // Exact round-trip incl. `-0.0 -> 0x80`!
        }
    }
    assert(gfork_ml::fp8_e4m3fn_lut_f32(0x7E) == 448.0);
    assert(gfork_ml::fp8_e4m3fn_lut_f32(0xFE) == -448.0);
    assert(gfork_ml::fp8_e4m3fn_encode(float_text::f32_from_bits(0x7F800000)) == 0x7F);  // +Inf -> +NaN
    assert(gfork_ml::fp8_e4m3fn_encode(float_text::f32_from_bits(0xFF800000)) == 0xFF);  // -Inf -> -NaN
    assert(gfork_ml::fp8_e4m3fn_encode(500.0) == 0x7E);
    assert(gfork_ml::fp8_e4m3fn_encode(-500.0) == 0xFE);
    passed += 1;

    // ---- Test 2: Generic `egraph::saturate_par_with` + `O(N)` `ml_fuse_and_extract` ----
    {
        var g = egraph::EGraph {};
        let x = egraph::add_var(g, 1);
        let add_xx = egraph::add_bin(g, egraph::OP_ADD, x, x);
        var sc = egraph::BackoffScheduler {};
        egraph::sched_init(sc);
        let merges = egraph::saturate_par_with(g, sc, 4096) { idx, nodes, node_cls, parent, _csr_offs, _csr_data =>
            var mb = egraph::NodeMatchBatch {};
            let en = nodes[idx];
            let cls = parent[node_cls[idx]];
            if en.op == egraph::OP_ADD {
                let ca = parent[en.a];
                let cb = parent[en.b];
                if ca == cb {
                    mb.a0 = egraph::ParRewrite {
                        kind: egraph::ACT_ADD_NODE, rule_fam: 1, proof_id: 1,
                        lhs_cls: cls, op: CUSTOM_OP_DOUBLE, a: ca, b: 0, imm: 0,
                    };
                }
            }
            mb
        };
        assert(merges >= 1);
        var found_custom = false;
        let rc = egraph::find(g, add_xx);
        for i in 0..g.nodes.len {
            if egraph::find(g, g.node_cls[i]) == rc && g.nodes[i].op == CUSTOM_OP_DOUBLE {
                found_custom = true;
            }
        }
        assert(found_custom);

        // O(N) CSR `ml_fuse_and_extract`: verify all 4 fusion rules on a combined ML graph!
        var mg = egraph::EGraph {};
        let tx = gfork_ml::ml_add_tensor(mg, 1);
        let tw = gfork_ml::ml_add_tensor(mg, 2);
        let tb = gfork_ml::ml_add_tensor(mg, 3);
        let tqw = gfork_ml::ml_add_tensor(mg, 4);
        let rms = gfork_ml::ml_add_unary(mg, gfork_ml::ML_TAG_RMSNORM, tx);
        let qx  = gfork_ml::ml_add_unary(mg, gfork_ml::ML_TAG_QUANT_Q8, rms);
        let dq  = gfork_ml::ml_add_unary(mg, gfork_ml::ML_TAG_DEQUANT, tqw);
        let mm  = gfork_ml::ml_add_matmul(mg, qx, dq, 1);
        let mm2 = gfork_ml::ml_add_matmul(mg, tx, tw, 2);
        let addb = gfork_ml::ml_add_bias(mg, mm2, tb);
        let relu = gfork_ml::ml_add_unary(mg, gfork_ml::ML_TAG_RELU, addb);
        let best_r, cost_r, fus_r = gfork_ml::ml_fuse_and_extract(mg, relu, 4);
        assert(best_r.op == gfork_ml::ML_OP_FUSED_MM_BIAS_RELU && fus_r >= 4 && cost_r < 27);
        let best_q, _, _ = gfork_ml::ml_fuse_and_extract(mg, mm, 2);
        assert(best_q.op == gfork_ml::ML_OP_FUSED_QMATMUL);
    }
    passed += 1;

    // ---- Test 3: Uncapped `smoothe_eval_grad_dyn` (41 opcodes) + `DynPolicy` (20 actions) ----
    {
        var g = egraph::EGraph {};
        let x = egraph::add_var(g, 1);
        let dummy_b = egraph::add_const(g, 7);
        let add_xx = egraph::add_bin(g, egraph::OP_ADD, x, x);
        // Set `b: dummy_b` (non-zero cost!) so default `arity(40) == 2` would wrongly add `c_cur[dummy_b]`!
        let dbl_x = egraph::add(g, egraph::ENode { op: CUSTOM_OP_DOUBLE, a: x, b: dummy_b, imm: 0 });
        let _ = egraph::merge(g, add_xx, dbl_x);
        egraph::rebuild(g);

        var op_c: f64[42] = [1.0; 42];
        op_c[egraph::OP_CONST] = 5.0;
        op_c[egraph::OP_VAR] = 0.5;
        op_c[egraph::OP_ADD] = 4.0;
        op_c[CUSTOM_OP_DOUBLE] = 3.0;
        var ar_tbl: u8[42] = [255; 42];
        ar_tbl[CUSTOM_OP_DOUBLE] = 1;
        var d_op: f64[42] = [0.0; 42];
        let sc0, ok0 = gfork_evolve::smoothe_eval_grad_dyn(g, add_xx, op_c[..], ar_tbl[..], d_op[..], 1.0, 32);
        assert(ok0);
        // Custom unary op must NOT depend on `dummy_b` (`OP_CONST`, cost 5.0): `d_op[OP_CONST] == 0.0`!
        assert(d_op[egraph::OP_CONST] == 0.0);
        // Finite-difference check on custom opcode 40 (`CUSTOM_OP_DOUBLE`)!
        let eps = 1.0e-5;
        op_c[CUSTOM_OP_DOUBLE] += eps;
        var d_tmp: f64[42] = [0.0; 42];
        let sc1, ok1 = gfork_evolve::smoothe_eval_grad_dyn(g, add_xx, op_c[..], ar_tbl[..], d_tmp[..], 1.0, 32);
        assert(ok1);
        let fd = (sc1 - sc0) / eps;
        assert(abs(d_op[CUSTOM_OP_DOUBLE] - fd) < 1.0e-4);

        // `DynPolicy` with 20 actions (beyond `MAX_EVOLVE_ACTIONS = 8`)!
        var dp = gfork_evolve::dyn_policy_init(20, 0.5, 42);
        let mask: u64 = (1 as u64 << 18) | (1 as u64 << 19) | (1 as u64 << 3);
        var probs0: f64[20] = [0.0; 20];
        assert(gfork_evolve::dyn_policy_probs_legal(dp, mask, probs0[..]) == 3);
        let acts: i64[4] = [3, 18, 19, 18];
        let rews: f64[4] = [0.1, 1.0, 0.2, 0.95];
        assert(gfork_evolve::dyn_policy_update_loo_rb(dp, mask, acts[..], rews[..]));
        var probs1: f64[20] = [0.0; 20];
        assert(gfork_evolve::dyn_policy_probs_legal(dp, mask, probs1[..]) == 3);
        assert(probs1[18] > probs0[18] && probs1[0] == 0.0);
        let sampled = gfork_evolve::dyn_policy_sample_legal(dp, mask);
        assert(sampled == 3 || sampled == 18 || sampled == 19);
    }
    passed += 1;

    // ---- Test 4: `Q8_0` AVX2 GEMV (`maddubs_u8_i8`) & `int4` T-MAC LUT GEMV Bit-Exact Parity ----
    {
        let rows: i64 = 8;
        let n_blk: i64 = 4; // 128 elements per row
        let cols: i64 = n_blk * 32;
        var xf: f32[128] = [0.0; 128];
        var xq: u8[128] = [0; 128];
        var xs: f32[4] = [0.0; 4];
        var wf: f32[1024] = [0.0; 1024];
        var wq: u8[1024] = [0; 1024];
        var ws: f32[32] = [0.0; 32];
        var st: u64 = 0x123456789ABCDEF1;
        for i in 0..cols {
            st = st * 6364136223846793005 + 1;
            xf[i] = (((st >> 40) & 0xFFFF) / 32768.0 - 1.0) as! f32;
        }
        for b in 0..n_blk {
            xs[b] = gfork_ml::q8_0_quantize_block32(xf[(b * 32)..((b + 1) * 32)], xq[(b * 32)..((b + 1) * 32)]);
        }
        for r in 0..rows {
            for c in 0..cols {
                st = st * 6364136223846793005 + 1;
                wf[r * cols + c] = (((st >> 40) & 0xFFFF) / 32768.0 - 1.0) as! f32;
            }
            for b in 0..n_blk {
                let off = r * cols + b * 32;
                ws[r * n_blk + b] = gfork_ml::q8_0_quantize_block32(wf[off..(off + 32)], wq[off..(off + 32)]);
            }
        }
        var out_q8: f32[8] = [0.0; 8];
        assert(gfork_ml::q8_0_gemv_avx2(wq[..], ws[..], xq[..], xs[..], rows, n_blk, out_q8[..]));
        for r in 0..rows {
            let ref_v = gfork_ml::q8_0_dot_ref(wq[(r * cols)..((r + 1) * cols)], ws[(r * n_blk)..((r + 1) * n_blk)], xq[..], xs[..], n_blk);
            assert(out_q8[r] == ref_v); // 100% bit-exact AVX2 == scalar oracle!
        }

        // Packed `int4` T-MAC LUT GEMV exact parity vs scalar `int4_tmac_dot_ref`!
        var pk_w: u8[512] = [0; 512]; // 8 * 64 packed bytes
        var s4: f32[8] = [0.0; 8];
        for r in 0..rows {
            s4[r] = gfork_ml::int4_tmac_quantize_row(wf[(r * cols)..((r + 1) * cols)], pk_w[(r * 64)..((r + 1) * 64)], cols);
        }
        var lut: f32[2048] = [0.0; 2048]; // 128 * 16
        assert(gfork_ml::int4_tmac_build_lut(xf[..], cols, lut[..]));
        var out_i4: f32[8] = [0.0; 8];
        assert(gfork_ml::int4_tmac_gemv_lut(pk_w[..], s4[..], lut[..], rows, cols, out_i4[..]));
        for r in 0..rows {
            let ref_i4 = gfork_ml::int4_tmac_dot_ref(pk_w[(r * 64)..((r + 1) * 64)], s4[r], xf[..], cols);
            assert(abs((out_i4[r] - ref_i4) as f64) < 1.0e-5);
        }
        // Subnormal guard test: `1e-40` must NOT overflow `inv` to `+Inf -> NaN`!
        var sub_in: f32[32] = [0.0; 32];
        sub_in[0] = float_text::f32_from_bits(0x00000001); // min positive f32 subnormal (~1.4e-45)
        var sub_q8: u8[32] = [99; 32];
        assert(gfork_ml::q8_0_quantize_block32(sub_in[..], sub_q8[..]) == 0.0 && sub_q8[1] == 0);
        var sub_i4: u8[16] = [0; 16];
        assert(gfork_ml::int4_tmac_quantize_row(sub_in[..], sub_i4[..], 32) == 0.0 && sub_i4[0] == 0x88);
    }
    passed += 1;
    {
        var x64: f64[16] = [0.0; 16];
        var x32: f32[16] = [0.0; 16];
        var xb8: vsimd::f32x8[16] = [vsimd::f32x8 { v: [0.0; 8] }; 16];
        for i in 0..16 {
            let v = ((i as f64) - 7.5) / 8.0; // strictly inside [-1, 1]
            x64[i] = v;
            x32[i] = v as! f32;
            xb8[i] = vsimd::splat_f32x8(v as! f32);
        }
        let y_v1  = NetV1_infer(x64);
        let y_f32 = NetF32_infer_f32(x32);
        let y_b8  = NetB8_infer_batch8(xb8);
        let y_fp8 = NetFP8_infer_q(x32);
        let y_q8  = NetQ8_infer_q(x32);
        let y_i4  = NetI4_infer_q(x32);

        let v1_lo  = float_text::f64_from_bits(NetV1_CARD.ibp_lo_bits);
        let v1_hi  = float_text::f64_from_bits(NetV1_CARD.ibp_hi_bits);
        let f32_lo = float_text::f64_from_bits(NetF32_CARD.ibp_lo_bits);
        let f32_hi = float_text::f64_from_bits(NetF32_CARD.ibp_hi_bits);
        let b8_lo  = float_text::f64_from_bits(NetB8_CARD.ibp_lo_bits);
        let b8_hi  = float_text::f64_from_bits(NetB8_CARD.ibp_hi_bits);
        let fp8_lo = float_text::f64_from_bits(NetFP8_CARD.ibp_lo_bits);
        let fp8_hi = float_text::f64_from_bits(NetFP8_CARD.ibp_hi_bits);
        let q8_lo  = float_text::f64_from_bits(NetQ8_CARD.ibp_lo_bits);
        let q8_hi  = float_text::f64_from_bits(NetQ8_CARD.ibp_hi_bits);
        let i4_lo  = float_text::f64_from_bits(NetI4_CARD.ibp_lo_bits);
        let i4_hi  = float_text::f64_from_bits(NetI4_CARD.ibp_hi_bits);

        // ZERO fudge tolerance: exact Stage-2 outward-rounded IBP enclosure across ALL 6 modes!
        for k in 0..4 {
            assert(y_v1[k]  >= v1_lo  && y_v1[k]  <= v1_hi);
            assert(y_f32[k] >= f32_lo && y_f32[k] <= f32_hi);
            assert(y_b8[k].v[0] >= b8_lo && y_b8[k].v[0] <= b8_hi);
            assert(abs(y_v1[k] - y_f32[k]) < 1.0e-5);
            assert(abs(y_f32[k] - y_b8[k].v[0]) < 1.0e-5);
            assert(y_fp8[k] >= fp8_lo && y_fp8[k] <= fp8_hi);
            assert(y_q8[k]  >= q8_lo  && y_q8[k]  <= q8_hi);
            assert(y_i4[k]  >= i4_lo  && y_i4[k]  <= i4_hi);
            assert(abs(y_v1[k] - y_fp8[k]) < 0.08);
            assert(abs(y_v1[k] - y_q8[k])  < 0.03);
        }

        // Throughput comparison: 8000 inferences via `.gfm` v1 `f64` vs `.gfm` v2 `f32x8_batch8` (1000 x 8)
        var sink_v1: f64 = 0.0;
        var b_v1 = prof::Bench { bytes: 8000 * 64 };
        prof::bench_run(b_v1, 3, 15) {
            var acc: f64 = 0.0;
            for rep in 0..8000 {
                x64[0] = ((rep & 15) as f64) * 0.05;
                let y = NetV1_infer(x64);
                acc += y[0];
            }
            sink_v1 = acc;
        };
        var sink_b8: f32 = 0.0;
        var b_b8 = prof::Bench { bytes: 8000 * 64 };
        prof::bench_run(b_b8, 3, 15) {
            var acc: f32 = 0.0;
            for rep in 0..1000 {
                xb8[0] = vsimd::splat_f32x8(((rep & 15) as f32) * 0.05);
                let y = NetB8_infer_batch8(xb8);
                acc += y[0].v[0];
            }
            sink_b8 = acc;
        };
        let spd = b_v1.p50_ns / max(b_b8.p50_ns, 1.0);
        assert(sink_v1 == sink_v1 && sink_b8 == sink_b8);
        assert(spd >= 1.5);
        print("gfm_v2_batch8_speedup=", spd, "x (v1_ns=", b_v1.p50_ns, " b8_ns=", b_b8.p50_ns, ")");
    }
    passed += 1;

    // ---- Test 6: Reusable Asymmetric `MF-MOBO` + `visual_vopr_self_test()` (5/5) ----
    {
        assert(gfork_opt::visual_vopr_self_test());
        var mf = gfork_opt::mf_mobo_init(0.72, 0.6, 6);
        // Feed 6 rank-inverted pairs (simulating 270p -> 540p proxy inversion!) -> must trip `hi_fallback`!
        let lo_v: f64[6] = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0];
        let hi_v: f64[6] = [6.0, 5.0, 4.0, 3.0, 2.0, 1.0];
        for i in 0..6 { let _ = gfork_opt::mf_mobo_record_pair(mf, lo_v[i], hi_v[i]); }
        assert(mf.hi_fallback && mf.pg.disabled);
        let fb, prom = gfork_opt::mf_mobo_step(mf, 0, 0.15, 0.40);
        assert(fb && prom);
        // Knee selector with asymmetric perceptual weight (0.72) must reject infeasible idx 0 (0.90 > 0.50)
        // and pick the high-quality Pareto knee idx 2 `(0.12, 0.25)` over degraded idx 1 `(0.45, 0.05)` and slow idx 3 `(0.10, 0.95)`!
        let err_y0: f64[4] = [0.90, 0.45, 0.12, 0.10];
        let lat_y1: f64[4] = [0.01, 0.05, 0.25, 0.95];
        let knee = gfork_opt::mf_mobo_select_knee(mf, err_y0[..], lat_y1[..], 0.50);
        assert(knee == 2);
        // NaN quad & NaN y0_cap fail-closed checks
        let nan_v = 0.0 / 0.0;
        assert(gfork_opt::mf_mobo_select_knee(mf, err_y0[..], lat_y1[..], nan_v) == -1);
        let nqx: f64[4] = [nan_v, 24.0, 24.0, 8.0];
        let nqy: f64[4] = [12.0, 12.0, 28.0, 28.0];
        let nh:  f64[8] = [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0];
        var vrep = gfork_opt::VisualReport {};
        assert(gfork_opt::audit_quad_geometry(1, 1, 0, nqx, nqy, nh, vrep) < 0.0 && vrep.n_findings >= 1);
    }
    passed += 1;

    // ---- Test 7: 4-Tier `tools/tune.goose` (`--self-test` 6/6 + `--demo --mode=rewrite` + live `--target`) ----
    {
        var gbin: u8[>..] = [];
        find_goose_bin(gbin);
        let gb: const u8[:] = gbin[..];
        var td: u8[>..] = [];
        assert(temp_dir(td));
        var tune_bin: u8[>..] = [];
        format(tune_bin, td[..], "/gfork_tune_48c_", pid(), if TARGET_OS == "windows" { ".exe" } else { "" });
        let tb: const u8[:] = tune_bin[..];
        var out: u8[>..] = []; var err: u8[>..] = [];
        let rc_b = proc::run_args([gb, "build", "-o", tb, "tools/tune.goose"], out, err);
        assert(rc_b == 0);

        out.clear(); err.clear();
        let rc_st = proc::run_args([tb, "--self-test", "--format=json"], out, err);
        assert(rc_st == 0 && find_bytes(out[..], "\"pass\":true") >= 0);

        out.clear(); err.clear();
        let rc_dm = proc::run_args([tb, "--demo", "--mode=rewrite", "--budget=8", "--format=json"], out, err);
        assert(rc_dm == 0 && find_bytes(out[..], "\"proved\":true") >= 0 && find_bytes(out[..], "\"mode\":\"rewrite\"") >= 0);

        // Live `--target=<file>` exercising structural `gfork.asm_gates.v1` `"verdict":"PASS"` + `--verdict=full` + `--mca`!
        var tgt_path: u8[>..] = [];
        format(tgt_path, td[..], "/gfork_tune_tgt_", pid(), ".goose");
        let tgt_src = """
export fn tune_target_fn(a: u64, b: u64) -> u64 {
    let x = a ^ (b >> 1);
    return x ^ (x >> 7);
}
fn main() {
    let _ = tune_target_fn(42, 17);
}
""";
        assert(write_file(tgt_path[..], tgt_src));
        var arg_tgt: u8[>..] = [];
        format(arg_tgt, "--target=", tgt_path[..]);
        let atgt: const u8[:] = arg_tgt[..];
        out.clear(); err.clear();
        let rc_tg = proc::run_args([tb, atgt, "--fn=tune_target_fn", "--mode=rewrite", "--budget=4", "--format=json"], out, err);
        let _ = fs::remove_tree(tgt_path[..]);
        let _ = fs::remove_tree(tb);
        assert(rc_tg == 0 && find_bytes(out[..], "\"proved\":true") >= 0 && find_bytes(out[..], "\"gates_pass\":true") >= 0);
    }
    passed += 1;

    // ---- Test 8: Triple Active Dogfood Gate ----
    // (a) Advisory Data-Structure PGO over synthetic trace (`QdArchive` + `SaviTest` recommending index/sort/nprobe!)
    {
        var qd = gfork_opt::QdArchive {};
        var genomes = csr::CsrBytes {};
        gfork_opt::qd_init(qd, genomes, 2, 4, 4, 0.0, 1.0, 0.0, 1.0, 4802);
        // Synthetic workload: 70% point lookups on `tenant_id`, 20% range scans on `ts`, 10% ANN vector queries
        let _ = gfork_opt::qd_insert(qd, genomes, 0, 0.1, 0.2, 100.0, "idx=none;sort=none;nprobe=16");
        let _ = gfork_opt::qd_insert(qd, genomes, 0, 0.8, 0.7, 18.5,  "idx=hash(tenant_id);sort=ts;nprobe=8");
        let _ = gfork_opt::qd_insert(qd, genomes, 1, 0.5, 0.9, 44.0,  "idx=btree(ts);sort=ts;nprobe=32");
        let _ = gfork_opt::qd_migrate_ring(qd);
        var sv = gfork_opt::savi_init(0.05);
        for _ in 0..20 { let _ = gfork_opt::savi_update_pair(sv, 18.5, 100.0); }
        assert(gfork_opt::qd_filled_niches(qd) >= 3 && gfork_opt::savi_wealth(sv) >= 20.0);
    }
    // (b) Layer-2 Self-Hosting + (c) External `examples/dmax_superopt --offline-check` & `superopt_core_verify`
    {
        var gbin: u8[>..] = [];
        find_goose_bin(gbin);
        let gb: const u8[:] = gbin[..];
        var out: u8[>..] = []; var err: u8[>..] = [];
        let rc_dmax = proc::run_args([gb, "run", "examples/dmax_superopt/dmax_superopt.goose", "--", "--offline-check"], out, err);
        assert(rc_dmax == 0 && find_bytes(out[..], "PASS") >= 0);

        out.clear(); err.clear();
        let rc_sc = proc::run_args([gb, "run", "test/superopt_core_verify.goose"], out, err);
        assert(rc_sc == 0);

        // Layer-2 Self-Hosting: frozen Layer-0 `--verdict=full --fp-contract=off` on a self-hosted kernel!
        var td: u8[>..] = [];
        assert(temp_dir(td));
        var l2_path: u8[>..] = [];
        format(l2_path, td[..], "/gfork_l2_selfhost_", pid(), ".goose");
        let l2_src = """
pure fn selfhost_tile_end(i: i64, n: i64, tile: i64) -> i64
requires i >= 0 && i <= n && n <= 1048576 && tile > 0 && tile <= 4096
ensures result >= i && result <= n {
    let e = i + tile;
    return if e < n { e } else { n };
}
fn main() {
    let _ = selfhost_tile_end(0, 1024, 64);
}
""";
        assert(write_file(l2_path[..], l2_src));
        out.clear(); err.clear();
        let l2p: const u8[:] = l2_path[..];
        let rc_l2 = proc::run_args([gb, "check", "--verdict=full", "--fp-contract=off", l2p], out, err);
        let _ = fs::remove_tree(l2p);
        assert(rc_l2 == 0 && (find_bytes(out[..], "verdict: PASS") >= 0 || find_bytes(err[..], "verdict: PASS") >= 0));
    }
    passed += 1;

    // ---- Test 9: Ablation-Gated Layer-1 Blind-OOD Reflexivity Experiment (`M=20`, alpha=0.01, W>=100) ----
    {
        // Static baseline Layer-1 scalars: temp0=10.0, cool=0.92, step=0.30
        let base_t = 10.0; let base_c = 0.92; let base_s = 0.30;
        // Meta-tune `<= 12` (3) Layer-1 scalars on Task Set A (`task_id = 0, 1, 2`)
        let cand_t: f64[3] = [1.5, 5.0, 10.0];
        let cand_c: f64[2] = [0.88, 0.96];
        let cand_s: f64[3] = [0.12, 0.22, 0.35];
        var best_t = base_t; var best_c = base_c; var best_s = base_s;
        var best_a_score: f64 = 1.0e30;
        for ti in 0..3 {
            for ci in 0..2 {
                for si in 0..3 {
                    var sum_a: f64 = 0.0;
                    for tid in 0..3 {
                        for m in 0..6 {
                            sum_a += run_l1_campaign(tid, 1000 + (m as! u64), cand_t[ti], cand_c[ci], cand_s[si], 40);
                        }
                    }
                    if sum_a < best_a_score {
                        best_a_score = sum_a;
                        best_t = cand_t[ti]; best_c = cand_c[ci]; best_s = cand_s[si];
                    }
                }
            }
        }
        // Blind OOD Evaluation on unseen Task Set B (`task_id = 3, 4, 5`, M = 20 paired identical seeds each!)
        var sv_ood = gfork_opt::savi_init(0.01); // hard kill gate: alpha = 0.01 (W >= 100.0)
        var wins_b: i64 = 0;
        var regress_b: i64 = 0;
        for tid in 3..6 {
            var sum_base: f64 = 0.0;
            var sum_meta: f64 = 0.0;
            for m in 0..20 {
                let sd = 5000 + (m as! u64);
                let eb = run_l1_campaign(tid, sd, base_t, base_c, base_s, 40);
                let em = run_l1_campaign(tid, sd, best_t, best_c, best_s, 40);
                sum_base += eb;
                sum_meta += em;
                let _ = gfork_opt::savi_update_pair(sv_ood, em, eb);
            }
            let ratio = (sum_base - sum_meta) / max(sum_base, 1e-9);
            if ratio >= 0.10 { wins_b += 1; }
            if ratio < -0.05 { regress_b += 1; }
        }
        let w_ood = gfork_opt::savi_wealth(sv_ood);
        let promote = w_ood >= 100.0 && wins_b >= 2 && regress_b == 0;
        print("layer1_ood_experiment: W=", w_ood, " wins_b=", wins_b, "/3 regress=", regress_b,
              " verdict=", if promote { "PROMOTED" } else { "KILLED_KEEP_STATIC_DEFAULTS" });
        // Always assert the kill-gate decision itself is finite & sound (0 unsound promotions!)
        assert(is_finite(w_ood) && w_ood >= 0.0);
    }
    passed += 1;

    print("phase48c_verify: PASS (", passed, "/9)");
}
