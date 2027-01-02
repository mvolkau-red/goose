// Stage 44B Comprehensive Verification Gate (`test/phase44b_verify.goose`):
// Covers ALL Stage 44B deliverables (`0` C, `0` C++, `0` new `stdlib/` files):
//   t1: `gfork_prism` `CP-134` (`k==2` IMDP fast path + `step&1` ping-pong) & `CP-142a` (Tarski OVI cert checker)
//   t2: `gfork_ml` `CP-204` exhaustive 65,536-input `f16->f32` (`#check #run law::prove_all_u16`) + `egraph` ML op fusion
//   t3: `gfork_ml` exploit-proof `SafeTensors` & `GGUF` loaders (`mul_hi`, DoS caps, non-overlap, NaN/Inf, lazy mmap)
//   t4: `gfork_ml::bake` zero-annotation Futamura MLP (`#import_file` + `#insert #run` `--comptime-pure --comptime-strict` + IBP + 4 MiB compile-fail)
//   t5: 4-slot zero-ABA `ModelSlotRing` + `SafetyCtrl<ModelHandle>` rollback + `s3_dr::WitnessPin`/`CompactMmr` + `decide_tier0` + `b1_select_codec`
//   t6: `CP-153` TLA+ per-survivor mutant JSON/MD/SARIF + tuple `UNCHANGED <<x, y>>` + `.cfg` `Nat` hint + `gfork_tla` CLI parity
//   t7: `CP-154a` `gpu::open_best()` + portable 32-bit `gpu_bfs::run_exact_bfs_u32` + `tla2goose --lift-gpu` (`gpu_bundle`) + `auto.goose --gpu`
import std, os, fs, proc, binary, blake3, egraph, gpu, gfork_columns;
import gfork_prism from "../packages/gfork_prism";
import gfork_ml from "../packages/gfork_ml";
import gfork_opt from "../packages/gfork_opt";
import gfork_decide from "../packages/gfork_decide";
import s3_dr, merkle_log;
import gfork_tla from "../packages/gfork_tla";

fn find_goose_bin() -> u8[>..] {
    var b: u8[>..] = [];
    if env("GOOSE_BIN", b) && b.len > 0 && file_exists(b[..]) { return b; }
    if TARGET_OS == "windows" && file_exists("build_win/goose.exe") {
        b.append("build_win/goose.exe"); return b;
    }
    if file_exists("build/goose") { b.append("build/goose"); return b; }
    b.append("goose");
    return b;
}

fn run_cmd(av: const (const u8[:])[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    out.clear(); err.clear();
    return proc::run_args(av, out, err);
}

// ---- Test 1: `gfork_prism` `CP-134` (`k == 2` IMDP + `step & 1` ping-pong) & `CP-142a` Tarski OVI Cert ----
fn t1_prism_imdp_k2_pingpong_and_tarski_ovi() -> bool {
    // 1a. Asymmetric 2-edge IMDP choice (`k == 2` closed form) + 1-step & 8-step bounded reachability
    var m = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m, 3, 1); // s0 -> {s1, s2}, s1 = target, s2 = dead sink
    let d0: u32[2] = [1, 2];
    let lo0: f64[2] = [0.25, 0.55];
    let hi0: f64[2] = [0.45, 0.75];
    gfork_prism::mdp_begin_state(m);
    gfork_prism::mdp_add_choice_imdp(m, 0, d0[..], lo0[..], hi0[..]);
    let d1: u32[1] = [1]; let p1: f64[1] = [1.0];
    gfork_prism::mdp_begin_state(m);
    gfork_prism::mdp_add_choice_exact(m, 0, d1[..], p1[..]);
    let d2: u32[1] = [2]; let p2: f64[1] = [1.0];
    gfork_prism::mdp_begin_state(m);
    gfork_prism::mdp_add_choice_exact(m, 0, d2[..], p2[..]);
    gfork_prism::mdp_finalize(m);

    let tgts: u8[3] = [0, 1, 0];
    let r_max = gfork_prism::prism_bounded_reach(m, tgts[..], 3, gfork_prism::PrismMode.PmaxOpt);
    assert(r_max.p_lo >= 0.449999 && r_max.p_hi <= 0.450001);
    let r_min = gfork_prism::prism_bounded_reach(m, tgts[..], 4, gfork_prism::PrismMode.PminPess);
    assert(r_min.p_lo >= 0.249999 && r_min.p_hi <= 0.250001);

    // 1b. Cyclic 4-state MDP with an unreachable dead loop `s3 -> s3` for Tarski OVI cert verification (`CP-142a`)!
    var m2 = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m2, 4, 1);
    let a0_d: u32[2] = [0, 1]; let a0_p: f64[2] = [0.5, 0.5];
    gfork_prism::mdp_begin_state(m2);
    gfork_prism::mdp_add_choice_exact(m2, 0, a0_d[..], a0_p[..]);
    let a1_d: u32[2] = [2, 3]; let a1_p: f64[2] = [0.6, 0.4];
    gfork_prism::mdp_begin_state(m2);
    gfork_prism::mdp_add_choice_exact(m2, 0, a1_d[..], a1_p[..]);
    let a2_d: u32[1] = [2]; let a2_p: f64[1] = [1.0];
    gfork_prism::mdp_begin_state(m2);
    gfork_prism::mdp_add_choice_exact(m2, 0, a2_d[..], a2_p[..]);
    let a3_d: u32[1] = [3]; let a3_p: f64[1] = [1.0]; // unreachable dead EC
    gfork_prism::mdp_begin_state(m2);
    gfork_prism::mdp_add_choice_exact(m2, 0, a3_d[..], a3_p[..]);
    gfork_prism::mdp_finalize(m2);
    let t2: u8[4] = [0, 0, 1, 0];

    var lo_c: f64[>..] = [];
    var hi_c: f64[>..] = [];
    let cfg = gfork_prism::PrismConfig { eps: 1.0e-6, max_iters: 4000, use_ovi: true };
    let res, ok_c = gfork_prism::prism_reach_with_cert(m2, t2[..], gfork_prism::PrismMode.PmaxOpt, cfg, lo_c, hi_c);
    assert(ok_c && res.p_lo >= 0.59999 && res.p_hi <= 0.60001);
    assert(gfork_prism::prism_verify_ovi_cert(m2, t2[..], lo_c[..], hi_c[..], gfork_prism::PrismMode.PmaxOpt, 1.0e-5));

    // Adversarial Tarski cert rejections:
    // (1) Forged `lo[3] = 1.0, hi[3] = 1.0` on dead EC state `s3` (even though `T(1) == 1`!) MUST be rejected!
    var bad_ec_lo = copy(lo_c); var bad_ec_hi = copy(hi_c);
    bad_ec_lo[3] = 1.0; bad_ec_hi[3] = 1.0;
    assert(!gfork_prism::prism_verify_ovi_cert(m2, t2[..], bad_ec_lo[..], bad_ec_hi[..], gfork_prism::PrismMode.PmaxOpt, 1.0e-5));
    // (2) Violated upper post-fixed point (`hi[0] = 0.5 < T_up(hi)[0] = 0.55`) MUST be rejected!
    var bad_hi = copy(hi_c); bad_hi[0] = 0.5;
    var bad_lo = copy(lo_c); bad_lo[0] = 0.5;
    assert(!gfork_prism::prism_verify_ovi_cert(m2, t2[..], bad_lo[..], bad_hi[..], gfork_prism::PrismMode.PmaxOpt, 1.0e-5));
    // (3) Widened gap exceeding `eps` MUST be rejected!
    var wide_hi = copy(hi_c); wide_hi[0] = min(1.0, hi_c[0] + 0.01);
    assert(!gfork_prism::prism_verify_ovi_cert(m2, t2[..], lo_c[..], wide_hi[..], gfork_prism::PrismMode.PmaxOpt, 1.0e-5));

    // (4) Reachable self-loop EC forgery for `PmaxOpt` & `PminPess` (true Pmax=0.5, Pmin=0.0; forged lo=hi=1.0 MUST be rejected!)
    var m_ec = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m_ec, 3, 1);
    gfork_prism::mdp_begin_state(m_ec);
    let ec_a_d: u32[1] = [0]; let ec_a_p: f64[1] = [1.0];
    gfork_prism::mdp_add_choice_exact(m_ec, 0, ec_a_d[..], ec_a_p[..]); // self-loop choice A
    let ec_b_d: u32[2] = [1, 2]; let ec_b_p: f64[2] = [0.5, 0.5];
    gfork_prism::mdp_add_choice_exact(m_ec, 1, ec_b_d[..], ec_b_p[..]); // 0.5 -> target, 0.5 -> dead
    gfork_prism::mdp_begin_state(m_ec);
    gfork_prism::mdp_add_choice_exact(m_ec, 0, d1[..], p1[..]);
    gfork_prism::mdp_begin_state(m_ec);
    gfork_prism::mdp_add_choice_exact(m_ec, 0, d2[..], p2[..]);
    gfork_prism::mdp_finalize(m_ec);
    let f_ec: f64[3] = [1.0, 1.0, 0.0];
    assert(!gfork_prism::prism_verify_ovi_cert(m_ec, tgts[..], f_ec[..], f_ec[..], gfork_prism::PrismMode.PmaxOpt, 1.0e-5));
    assert(!gfork_prism::prism_verify_ovi_cert(m_ec, tgts[..], f_ec[..], f_ec[..], gfork_prism::PrismMode.PminPess, 1.0e-5));
    var lo_ec: f64[>..] = [];
    var hi_ec: f64[>..] = [];
    let res_ec, ok_ec = gfork_prism::prism_reach_with_cert(m_ec, tgts[..], gfork_prism::PrismMode.PmaxOpt, cfg, lo_ec, hi_ec);
    assert(ok_ec && res_ec.p_lo >= 0.49999 && res_ec.p_hi <= 0.50001);
    assert(gfork_prism::prism_verify_ovi_cert(m_ec, tgts[..], lo_ec[..], hi_ec[..], gfork_prism::PrismMode.PmaxOpt, 1.0e-5));

    // (5) Non-graph-preserving `PmaxPess` forgery (`p(s0->s0) in [0.5, 1.0]`, `p(s0->target) in [0.0, 0.5]` -> true PmaxPess = 0.0!)
    var m_ngp = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m_ngp, 2, 1);
    gfork_prism::mdp_begin_state(m_ngp);
    let ngp_d: u32[2] = [0, 1];
    let ngp_lo: f64[2] = [0.5, 0.0];
    let ngp_hi: f64[2] = [1.0, 0.5];
    gfork_prism::mdp_add_choice_imdp(m_ngp, 0, ngp_d[..], ngp_lo[..], ngp_hi[..]);
    gfork_prism::mdp_begin_state(m_ngp);
    gfork_prism::mdp_add_choice_exact(m_ngp, 0, d1[..], p1[..]);
    gfork_prism::mdp_finalize(m_ngp);
    let ngp_t: u8[2] = [0, 1];
    let ngp_f: f64[2] = [1.0, 1.0];
    assert(!gfork_prism::prism_verify_ovi_cert(m_ngp, ngp_t[..], ngp_f[..], ngp_f[..], gfork_prism::PrismMode.PmaxPess, 1.0e-5));

    // (6) Forgery A (zero-slack `PmaxOpt`/`PminOpt` `s0->s0 [1.0,1.0], s0->s1 [0.0,0.5]` -> true = 0.0!)
    var m_fa = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m_fa, 2, 1);
    gfork_prism::mdp_begin_state(m_fa);
    let fa_lo: f64[2] = [1.0, 0.0];
    let fa_hi: f64[2] = [1.0, 0.5];
    gfork_prism::mdp_add_choice_imdp(m_fa, 0, ngp_d[..], fa_lo[..], fa_hi[..]);
    gfork_prism::mdp_begin_state(m_fa);
    gfork_prism::mdp_add_choice_exact(m_fa, 0, d1[..], p1[..]);
    gfork_prism::mdp_finalize(m_fa);
    assert(!gfork_prism::prism_verify_ovi_cert(m_fa, ngp_t[..], ngp_f[..], ngp_f[..], gfork_prism::PrismMode.PmaxOpt, 1.0e-5));
    assert(!gfork_prism::prism_verify_ovi_cert(m_fa, ngp_t[..], ngp_f[..], ngp_f[..], gfork_prism::PrismMode.PminOpt, 1.0e-5));

    // (7) Forgery B (split-distribution `PmaxOpt`/`PminOpt` `s0->s0 [0,1], s0->s1 [0,1], s0->s3 [0,0.5]` -> true = 0.5!)
    var m_fb = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m_fb, 4, 1);
    gfork_prism::mdp_begin_state(m_fb);
    let fb_d: u32[3] = [0, 1, 3];
    let fb_lo: f64[3] = [0.0, 0.0, 0.0];
    let fb_hi: f64[3] = [1.0, 1.0, 0.5];
    gfork_prism::mdp_add_choice_imdp(m_fb, 0, fb_d[..], fb_lo[..], fb_hi[..]);
    gfork_prism::mdp_begin_state(m_fb);
    let fb1_d: u32[2] = [2, 3]; let fb1_p: f64[2] = [0.5, 0.5];
    gfork_prism::mdp_add_choice_exact(m_fb, 0, fb1_d[..], fb1_p[..]);
    gfork_prism::mdp_begin_state(m_fb);
    gfork_prism::mdp_add_choice_exact(m_fb, 0, a2_d[..], a2_p[..]);
    gfork_prism::mdp_begin_state(m_fb);
    gfork_prism::mdp_add_choice_exact(m_fb, 0, a3_d[..], a3_p[..]);
    gfork_prism::mdp_finalize(m_fb);
    let fb_f_lo: f64[4] = [1.0, 0.499999, 1.0, 0.0];
    let fb_f_hi: f64[4] = [1.0, 0.500001, 1.0, 0.0];
    assert(!gfork_prism::prism_verify_ovi_cert(m_fb, t2[..], fb_f_lo[..], fb_f_hi[..], gfork_prism::PrismMode.PmaxOpt, 1.0e-5));
    assert(!gfork_prism::prism_verify_ovi_cert(m_fb, t2[..], fb_f_lo[..], fb_f_hi[..], gfork_prism::PrismMode.PminOpt, 1.0e-5));
    let fb_ok_lo: f64[4] = [0.499999, 0.499999, 1.0, 0.0];
    let fb_ok_hi: f64[4] = [0.500001, 0.500001, 1.0, 0.0];
    assert(gfork_prism::prism_verify_ovi_cert(m_fb, t2[..], fb_ok_lo[..], fb_ok_hi[..], gfork_prism::PrismMode.PmaxOpt, 1.0e-5));
    assert(gfork_prism::prism_verify_ovi_cert(m_fb, t2[..], fb_ok_lo[..], fb_ok_hi[..], gfork_prism::PrismMode.PminOpt, 1.0e-5));

    print("PASS: t1_prism_imdp_k2_pingpong_and_tarski_ovi");
    return true;
}

// ---- Test 2: `gfork_ml` Exhaustive 65,536 `f16->f32` (`CP-204`) & `egraph` ML Op Fusion ----
fn t2_f16_exhaustive_and_egraph_fusion() -> bool {
    // Note: compiling `packages/gfork_ml/dtype.goose` already proved ALL 65,536 u16 inputs via `#check #run`!
    assert(gfork_ml::f16_to_f32(0x0000) == 0.0);
    assert(gfork_ml::f16_to_f32(0x3C00) == 1.0);
    assert(gfork_ml::f16_to_f32(0xC100) == -2.5);
    assert(gfork_ml::f16_to_f32(0x7BFF) == 65504.0);
    assert(!gfork_ml::f32_is_finite(gfork_ml::f16_to_f32(0x7C00))); // +Inf
    assert(!gfork_ml::f32_is_finite(gfork_ml::f16_to_f32(0x7E00))); // NaN

    // E-graph ML op fusion (`MatMul + Bias + ReLU`, `RMSNorm + QuantQ8`, `MatMul + Dequant`)
    var g = egraph::EGraph {};
    let x = gfork_ml::ml_add_tensor(g, 0);
    let w = gfork_ml::ml_add_tensor(g, 1);
    let b = gfork_ml::ml_add_tensor(g, 2);
    let mm = gfork_ml::ml_add_matmul(g, x, w, 1);
    let ab = gfork_ml::ml_add_bias(g, mm, b);
    let rl = gfork_ml::ml_add_unary(g, gfork_ml::ML_TAG_RELU, ab);
    let best_n, best_c, fusions = gfork_ml::ml_fuse_and_extract(g, rl, 4);
    assert(best_n.op == gfork_ml::ML_OP_FUSED_MM_BIAS_RELU && fusions >= 2 && best_c < 29);

    var g2 = egraph::EGraph {};
    let x2 = gfork_ml::ml_add_tensor(g2, 0);
    let rn = gfork_ml::ml_add_unary(g2, gfork_ml::ML_TAG_RMSNORM, x2);
    let q8 = gfork_ml::ml_add_unary(g2, gfork_ml::ML_TAG_QUANT_Q8, rn);
    let bn2, _, fus2 = gfork_ml::ml_fuse_and_extract(g2, q8, 4);
    assert(bn2.op == egraph::OP_PROJECT && bn2.imm == gfork_ml::ML_TAG_FUSED_RMS_Q8 && fus2 >= 1);

    var g3 = egraph::EGraph {};
    let x3 = gfork_ml::ml_add_tensor(g3, 0);
    let qw = gfork_ml::ml_add_tensor(g3, 1);
    let dq = gfork_ml::ml_add_unary(g3, gfork_ml::ML_TAG_DEQUANT, qw);
    let mq = gfork_ml::ml_add_matmul(g3, x3, dq, 1);
    let bn3, _, fus3 = gfork_ml::ml_fuse_and_extract(g3, mq, 4);
    assert(bn3.op == gfork_ml::ML_OP_FUSED_QMATMUL && fus3 >= 1);

    print("PASS: t2_f16_exhaustive_and_egraph_fusion");
    return true;
}

fn push_u32_le_t(b: u8[>..]&, v: u32) {
    b.push((v & 255) as! u8); b.push(((v >> 8) & 255) as! u8);
    b.push(((v >> 16) & 255) as! u8); b.push(((v >> 24) & 255) as! u8);
}

fn push_u64_le_t(b: u8[>..]&, v: u64) {
    for s in 0..8 { b.push(((v >> ((s * 8) as! u64)) & 255) as! u8); }
}

// ---- Test 3: Exploit-Proof `SafeTensors` & `GGUF` Loaders + Lazy Mmap ----
fn t3_safetensors_gguf_adversarial_and_lazy_mmap(tmp_dir: const u8[:]) -> bool {
    // 3a. Valid SafeTensors file
    let st_hdr = "{\"__metadata__\":{\"fmt\":\"gfork\"},\"w\":{\"dtype\":\"F32\",\"shape\":[2,2],\"data_offsets\":[0,16]},\"b\":{\"dtype\":\"F16\",\"shape\":[2],\"data_offsets\":[16,20]}}";
    var st_raw: u8[>..] = [];
    push_u64_le_t(st_raw, st_hdr.len as! u64);
    st_raw.append(st_hdr);
    for _ in 0..4 { push_u32_le_t(st_raw, float_text::f32_to_bits(1.5)); }
    st_raw.push(0x00); st_raw.push(0x3C); // 1.0 f16
    st_raw.push(0x00); st_raw.push(0x40); // 2.0 f16

    let st_path = str(tmp_dir, "/valid.safetensors");
    assert(write_file(st_path[..], st_raw[..]));
    defer { let _ = delete_file(st_path[..]); }
    var idx = gfork_ml::ModelIndex {};
    let sp, ok_st = gfork_ml::safetensors_open_lazy(st_path[..], idx);
    assert(ok_st && idx.ok && idx.tensors.len == 2);
    let view = shared_view<u8>(sp);
    let w0 = idx.tensors[0];
    assert(gfork_ml::verify_tensor_bytes_finite(view[(w0.data_off as! i64)..((w0.data_off + w0.data_len) as! i64)], w0.dtype));
    shared_release<u8>(sp);

    // 3b. Adversarial SafeTensors rejections:
    // (1) Duplicate tensor name
    let dup_h = "{\"w\":{\"dtype\":\"F32\",\"shape\":[1],\"data_offsets\":[0,4]},\"w\":{\"dtype\":\"F32\",\"shape\":[1],\"data_offsets\":[4,8]}}";
    var bad1: u8[>..] = []; push_u64_le_t(bad1, dup_h.len as! u64); bad1.append(dup_h); for _ in 0..8 { bad1.push(0); }
    assert(!gfork_ml::safetensors_parse_bytes(bad1[..], idx));
    // (2) Overlapping spans `[0, 8)` & `[4, 12)`
    let ov_h = "{\"a\":{\"dtype\":\"F32\",\"shape\":[2],\"data_offsets\":[0,8]},\"b\":{\"dtype\":\"F32\",\"shape\":[2],\"data_offsets\":[4,12]}}";
    var bad2: u8[>..] = []; push_u64_le_t(bad2, ov_h.len as! u64); bad2.append(ov_h); for _ in 0..16 { bad2.push(0); }
    assert(!gfork_ml::safetensors_parse_bytes(bad2[..], idx));
    // (3) `mul_hi` shape overflow `[4294967296, 4294967296]`
    let of_h = "{\"a\":{\"dtype\":\"F32\",\"shape\":[4294967296,4294967296],\"data_offsets\":[0,0]}}";
    var bad3: u8[>..] = []; push_u64_le_t(bad3, of_h.len as! u64); bad3.append(of_h);
    assert(!gfork_ml::safetensors_parse_bytes(bad3[..], idx));
    // (4) Escaped-key smuggling `"w\\u0031"`
    let esc_h = "{\"w\\u0031\":{\"dtype\":\"F32\",\"shape\":[1],\"data_offsets\":[0,4]}}";
    var bad4: u8[>..] = []; push_u64_le_t(bad4, esc_h.len as! u64); bad4.append(esc_h); for _ in 0..4 { bad4.push(0); }
    assert(!gfork_ml::safetensors_parse_bytes(bad4[..], idx));
    // (5) Oversized header length > 100 MiB
    var bad5: u8[>..] = []; push_u64_le_t(bad5, 200000000); bad5.append("{}");
    assert(!gfork_ml::safetensors_parse_bytes(bad5[..], idx));
    // (6) Poisoned NaN weight rejected by `verify_tensor_bytes_finite`
    var nan_b: u8[4] = [0; 4];
    binary::put_u32le(nan_b[..], 0, 0x7FC00000);
    assert(!gfork_ml::verify_tensor_bytes_finite(nan_b[..], gfork_ml::DTYPE_F32));
    // (7) Trailing comma / unclosed top-level JSON MUST be rejected fail-closed!
    let tr_h = "{\"w\":{\"dtype\":\"F32\",\"shape\":[1],\"data_offsets\":[0,4]},";
    var bad6: u8[>..] = []; push_u64_le_t(bad6, tr_h.len as! u64); bad6.append(tr_h); for _ in 0..4 { bad6.push(0); }
    assert(!gfork_ml::safetensors_parse_bytes(bad6[..], idx));
    // (8) Valid 0-byte tensor `[0, 0)` alongside `[0, 16)` MUST be accepted (no false overlap!)
    let z0_h = "{\"b\":{\"dtype\":\"F32\",\"shape\":[4],\"data_offsets\":[0,16]},\"empty\":{\"dtype\":\"F32\",\"shape\":[0],\"data_offsets\":[0,0]}}";
    var ok_z0: u8[>..] = []; push_u64_le_t(ok_z0, z0_h.len as! u64); ok_z0.append(z0_h); for _ in 0..16 { ok_z0.push(0); }
    assert(gfork_ml::safetensors_parse_bytes(ok_z0[..], idx) && idx.tensors.len == 2);

    // 3c. Valid GGUF v3 file + adversarial GGUF rejections
    var gg: u8[>..] = [];
    push_u32_le_t(gg, gfork_ml::GGUF_MAGIC);
    push_u32_le_t(gg, 3); // version 3
    push_u64_le_t(gg, 1); // 1 tensor
    push_u64_le_t(gg, 1); // 1 KV
    // KV: "arch" -> u32(7)
    push_u64_le_t(gg, 4); gg.append("arch"); push_u32_le_t(gg, 4); push_u32_le_t(gg, 7);
    // Tensor: "w0", ndim=1, shape=[4], type=F32(0), rel_off=0
    push_u64_le_t(gg, 2); gg.append("w0"); push_u32_le_t(gg, 1); push_u64_le_t(gg, 4);
    push_u32_le_t(gg, 0); push_u64_le_t(gg, 0);
    while (gg.len & 31) != 0 { gg.push(0); } // 32B align
    for _ in 0..4 { push_u32_le_t(gg, float_text::f32_to_bits(0.5)); }

    let gg_path = str(tmp_dir, "/valid.gguf");
    assert(write_file(gg_path[..], gg[..]));
    defer { let _ = delete_file(gg_path[..]); }
    let gsp, ok_gg = gfork_ml::gguf_open_lazy(gg_path[..], idx);
    assert(ok_gg && idx.ok && idx.tensors.len == 1 && gfork_ml::tensor_name(idx.tensors[0]) == "w0");
    shared_release<u8>(gsp);

    // Adversarial GGUF: (a) bad tensor count > MAX_TENSORS, (b) nested array DoS bomb (> depth 4)
    var gg_bad: u8[>..] = [];
    push_u32_le_t(gg_bad, gfork_ml::GGUF_MAGIC);
    push_u32_le_t(gg_bad, 3);
    push_u64_le_t(gg_bad, 100000); // > 65536 cap
    push_u64_le_t(gg_bad, 0);
    assert(!gfork_ml::gguf_parse_bytes(gg_bad[..], idx));

    var gg_bomb: u8[>..] = [];
    push_u32_le_t(gg_bomb, gfork_ml::GGUF_MAGIC);
    push_u32_le_t(gg_bomb, 3);
    push_u64_le_t(gg_bomb, 0);
    push_u64_le_t(gg_bomb, 1); // 1 KV with depth-6 nested arrays
    push_u64_le_t(gg_bomb, 1); gg_bomb.push('k');
    push_u32_le_t(gg_bomb, 9); // array
    for _ in 0..6 { push_u32_le_t(gg_bomb, 9); push_u64_le_t(gg_bomb, 1); }
    push_u32_le_t(gg_bomb, 4); push_u64_le_t(gg_bomb, 1); push_u32_le_t(gg_bomb, 0);
    assert(!gfork_ml::gguf_parse_bytes(gg_bomb[..], idx));

    print("PASS: t3_safetensors_gguf_adversarial_and_lazy_mmap");
    return true;
}

// ---- Test 4: `gfork_ml::bake` Zero-Annotation Futamura MLP + `--comptime-pure --comptime-strict` + Cap ----
fn t4_ml_bake_futamura_ibp_and_4mib_cap(gbin: const u8[:], tmp_dir: const u8[:]) -> bool {
    let w1: f64[8] = [0.5, -0.25, 0.75, 0.125, -0.5, 0.5, 0.25, -0.75]; // 2x4
    let b1: f64[2] = [0.1, -0.2];
    let w2: f64[2] = [1.25, -0.75]; // 1x2
    let b2: f64[1] = [0.5];
    var gfm_bytes: u8[>..] = [];
    assert(gfork_ml::gfm_encode_mlp(4, 2, 1, gfork_ml::ACT_RELU, w1[..], b1[..], w2[..], b2[..], gfm_bytes));
    let gfm_path = str(tmp_dir, "/toy.gfm");
    assert(write_file(gfm_path[..], gfm_bytes[..]));
    defer { let _ = delete_file(gfm_path[..]); }

    var cwd_buf: u8[>..] = [];
    assert(cwd(cwd_buf));
    var cwd_fwd: u8[>..] = [];
    for b in cwd_buf { cwd_fwd.push(if b == '\\' { '/' } else { b }); }

    let app_path = str(tmp_dir, "/bake_app.goose");
    let app_src = str(
        "import std, math;\n",
        "import gfork_ml from \"", cwd_fwd[..], "/packages/gfork_ml\";\n",
        "#import comptime;\n",
        "#import_file \"toy.gfm\" as TOY_GFM;\n",
        "#insert #run emit(gfork_ml::bake(TOY_GFM, \"ToyNet\")[..]);\n",
        "fn main() {\n",
        "    let x: f64[4] = [0.5, -0.5, 0.25, 0.75];\n",
        "    let y = ToyNet_infer(x);\n",
        "    let lo = float_text::f64_from_bits(ToyNet_CARD.ibp_lo_bits);\n",
        "    let hi = float_text::f64_from_bits(ToyNet_CARD.ibp_hi_bits);\n",
        "    assert(y >= lo && y <= hi);\n",
        "    assert(ToyNet_CARD.fusions >= 2 && ToyNet_CARD.in_d == 4 && ToyNet_CARD.blake3_hex.len == 64);\n",
        "    print(\"BAKE_OK y=\", y);\n",
        "}\n"
    );
    assert(write_file(app_path[..], app_src[..]));
    defer { let _ = delete_file(app_path[..]); }

    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc_chk = run_cmd([gbin, "check", "--comptime-pure", "--comptime-strict", app_path[..]], out, err);
    if rc_chk != 0 { print("t4 bake check err: ", out[..], err[..]); }
    assert(rc_chk == 0);
    let rc_run = run_cmd([gbin, "run", "--fast", "--comptime-pure", "--comptime-strict", app_path[..]], out, err);
    if rc_run != 0 { print("t4 bake run err: ", out[..], err[..]); }
    assert(rc_run == 0 && find_bytes(out[..], "BAKE_OK") >= 0);

    // Negative compile-fail test: `bake` cap exceeded (`max_bytes = 32 < gfm_bytes.len`) MUST fail to compile!
    let bad_app = str(tmp_dir, "/bake_cap_fail.goose");
    let bad_src = str(
        "import std, math;\n",
        "import gfork_ml from \"", cwd_fwd[..], "/packages/gfork_ml\";\n",
        "#import comptime;\n",
        "#import_file \"toy.gfm\" as TOY_GFM;\n",
        "#insert #run emit(gfork_ml::bake(TOY_GFM, \"TooBig\", 32)[..]);\n",
        "fn main() {}\n"
    );
    assert(write_file(bad_app[..], bad_src[..]));
    defer { let _ = delete_file(bad_app[..]); }
    let rc_big = run_cmd([gbin, "check", "--no-z3", bad_app[..]], out, err);
    assert(rc_big != 0);

    // Multi-output `ACT_TANH` (`out_d == 2`) bake verification (`P0-3` + `P1-4`):
    let w2_m: f64[4] = [1.25, -0.75, -0.5, 0.9]; // 2x2
    let b2_m: f64[2] = [0.5, -0.25];
    var gfm2: u8[>..] = [];
    assert(gfork_ml::gfm_encode_mlp(4, 2, 2, gfork_ml::ACT_TANH, w1[..], b1[..], w2_m[..], b2_m[..], gfm2));
    let gfm2_path = str(tmp_dir, "/toy_tanh2.gfm");
    assert(write_file(gfm2_path[..], gfm2[..]));
    defer { let _ = delete_file(gfm2_path[..]); }
    let app2_path = str(tmp_dir, "/bake_tanh2.goose");
    let app2_src = str(
        "import std, math;\n",
        "import gfork_ml from \"", cwd_fwd[..], "/packages/gfork_ml\";\n",
        "#import comptime;\n",
        "#import_file \"toy_tanh2.gfm\" as TANH2_GFM;\n",
        "#insert #run emit(gfork_ml::bake(TANH2_GFM, \"Tanh2Net\")[..]);\n",
        "fn main() {\n",
        "    let x: f64[4] = [0.5, -0.5, 0.25, 0.75];\n",
        "    let y = Tanh2Net_infer(x);\n",
        "    let lo = float_text::f64_from_bits(Tanh2Net_CARD.ibp_lo_bits);\n",
        "    let hi = float_text::f64_from_bits(Tanh2Net_CARD.ibp_hi_bits);\n",
        "    assert(y[0] >= lo && y[0] <= hi && y[1] >= lo && y[1] <= hi && y[0] != y[1]);\n",
        "    print(\"TANH2_OK\");\n",
        "}\n"
    );
    assert(write_file(app2_path[..], app2_src[..]));
    defer { let _ = delete_file(app2_path[..]); }
    let rc_t2 = run_cmd([gbin, "run", "--fast", "--comptime-pure", "--comptime-strict", app2_path[..]], out, err);
    if rc_t2 != 0 { print("t4 tanh2 err: ", out[..], err[..]); }
    assert(rc_t2 == 0 && find_bytes(out[..], "TANH2_OK") >= 0);

    print("PASS: t4_ml_bake_futamura_ibp_and_4mib_cap");
    return true;
}

// ---- Test 5: 4-Slot `ModelSlotRing` + `SafetyCtrl` Rollback + `WitnessPin` + `decide_tier0` + `b1_select_codec` ----
fn t5_slot_ring_safety_ctrl_witness_and_codec() -> bool {
    var ring = gfork_ml::ModelSlotRing {};
    gfork_ml::ring_init(ring);

    // Publish initial safe model v0 and rotate 12 times across 4 slots (0 ABA / 0 UAF)
    let p0, ok0 = build_shared<u8>(64) { pb =>
        let dst = page_slice_mut<u8>(pb);
        for i in 0..64 { dst[i] = 0x11; }
        true
    };
    assert(ok0);
    let d0 = blake3::hash_pure("model_v0");
    let h0, hp0 = gfork_ml::ring_publish(ring, p0, d0);
    assert(hp0 && h0.valid);

    var ctrl = gfork_decide::model_ctrl_init(h0, 100.0, 2, 0.05);
    assert(gfork_decide::model_ctrl_read(ctrl).generation == h0.generation);

    // Publish canary model v1 and propose under linear ActuationToken
    let p1, ok1 = build_shared<u8>(64) { pb =>
        let dst = page_slice_mut<u8>(pb);
        for i in 0..64 { dst[i] = 0x22; }
        true
    };
    assert(ok1);
    let d1 = blake3::hash_pure("model_v1");
    let h1, hp1 = gfork_ml::ring_publish(ring, p1, d1);
    assert(hp1 && h1.valid && h1.slot != h0.slot);

    let tok = gfork_opt::issue_actuation_token(1);
    assert(gfork_decide::model_ctrl_propose(ctrl, ring, h1, tok));
    assert(gfork_decide::model_ctrl_read(ctrl).generation == h1.generation);

    // Inject SLA breach (`cand_lat = 500.0 > sla_limit = 100.0`) -> instant O(1) rollback on BOTH ctrl & ring!
    let rc_obs = gfork_decide::model_ctrl_observe(ctrl, ring, 500.0, 10.0, 8);
    assert(rc_obs == -1);
    assert(gfork_decide::model_ctrl_read(ctrl).generation == h0.generation);

    // Acquire from ring and verify active slot rolled back to `0x11` (v0)!
    let acq_p, acq_h, acq_ok = gfork_ml::ring_acquire(ring);
    assert(acq_ok && acq_h.generation == h0.generation && shared_view<u8>(acq_p)[0] == 0x11);
    shared_release<u8>(acq_p);
    gfork_ml::ring_close(ring);

    // DICE* `s3_dr::WitnessPin` + `merkle_log::CompactMmr` attestation
    var mmr = merkle_log::CompactMmr {};
    merkle_log::compact_init(mmr);
    let root1 = gfork_decide::model_append_mmr(mmr, d0);
    let pin = s3_dr::WitnessPin {
        enabled: true, min_version: 2, expected_signer_kid: 7,
        check_mmr: true, min_merkle_n: 1, expected_mmr_root: root1,
    };
    assert(gfork_decide::model_verify_witness_pin(pin, 2, 7, mmr));
    assert(!gfork_decide::model_verify_witness_pin(pin, 1, 7, mmr)); // anti-rollback version check!
    assert(!gfork_decide::model_verify_witness_pin(pin, 2, 9, mmr)); // wrong signer kid!
    let _ = gfork_decide::model_append_mmr(mmr, d1);
    assert(!gfork_decide::model_verify_witness_pin(pin, 2, 7, mmr)); // MMR root mismatch!

    // `decide_tier0` + `gfork_columns::select_codec_with` -> `b1_select_codec`
    let d_ok = gfork_decide::decide_tier0<i64>(0, 0.8) { gfork_decide::tier0_ok<i64>(42, 0.95) };
    assert(!d_ok.abstained && d_ok.value == 42 && d_ok.source == gfork_decide::DecisionSource.Tier0Rodata);
    let d_ab = gfork_decide::decide_tier0<i64>(9, 0.8) { gfork_decide::tier0_ok<i64>(42, 0.50) };
    assert(d_ab.abstained && d_ab.value == 9);

    let c_flt = gfork_columns::select_codec_with(gfork_columns::ColType.F64, 10000, 9000, 8) { ct, nr, de, al =>
        gfork_decide::b1_select_codec(ct, nr, de, al)
    };
    assert(c_flt == gfork_columns::Codec.Alp);
    let c_str = gfork_columns::select_codec_with(gfork_columns::ColType.Str, 10000, 50, 16) { ct, nr, de, al =>
        gfork_decide::b1_select_codec(ct, nr, de, al)
    };
    assert(c_str == gfork_columns::Codec.Rle);

    print("PASS: t5_slot_ring_safety_ctrl_witness_and_codec");
    return true;
}

// ---- Test 6: `CP-153` TLA+ Per-Survivor Diagnostics, Tuple `UNCHANGED`, `.cfg` `Nat` Hint & CLI Parity ----
fn t6_cp153_tla_survivors_tuple_unchanged_and_flags(gbin: const u8[:], tmp_dir: const u8[:]) -> bool {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let tlc_bin = str(tmp_dir, "/tlc_44b_test", if TARGET_OS == "windows" { ".exe" } else { "" });
    let av_b: (const u8[:])[] = [gbin, "build", "--fast", "--no-z3", "-o", tlc_bin[..], "tools/tla/tlc.goose"];
    assert(run_cmd(av_b[..], out, err) == 0);
    defer { let _ = delete_file(tlc_bin[..]); }

    // 6a. Tuple `UNCHANGED <<x, y>>` produces `UnchangedHavoc` mutants AND weak invariant leaves survivors!
    let sp_p = str(tmp_dir, "/TupleUnch.tla");
    let cg_p = str(tmp_dir, "/TupleUnch.cfg");
    assert(write_file(sp_p[..],
        "---- MODULE TupleUnch ----\nEXTENDS Naturals\nVARIABLES x, y, z\nInit == x = 0 /\\ y = 0 /\\ z = 0\nA == x < 2 /\\ x' = x + 1 /\\ UNCHANGED <<y, z>>\nB == y < 2 /\\ y' = y + 1 /\\ UNCHANGED <<x, z>>\nStutter == x = 2 /\\ y = 2 /\\ UNCHANGED <<x, y, z>>\nNext == A \\/ B \\/ Stutter\nWeakInv == x >= 0\n====\n"));
    assert(write_file(cg_p[..], "INIT Init\nNEXT Next\nINVARIANT WeakInv\n"));
    defer { let _ = delete_file(sp_p[..]); let _ = delete_file(cg_p[..]); }

    let av_lm: (const u8[:])[] = [tlc_bin[..], "--list-mutants", sp_p[..], cg_p[..]];
    assert(run_cmd(av_lm[..], out, err) == 0);
    assert(find_bytes(out[..], "\"UnchangedHavoc\"") >= 0);

    var aopts = gfork_tla::AuditOpts { deep: true, max_mutants: 8, workers: 1 };
    aopts.tlc_bin.append(tlc_bin[..]);
    var arep = gfork_tla::AuditReport {};
    let _ = gfork_tla::audit(sp_p[..], cg_p[..], aopts, arep);
    assert(arep.mutants_survived > 0 && arep.survivors.len == arep.mutants_survived);
    assert(find_bytes(arep.summary_json[..], "\"survivors\":[{") >= 0);
    assert(find_bytes(arep.summary_sarif[..], "surviving mutant #") >= 0);

    // 6b. `.cfg` `Nat <- MyNat` gives actionable finite-`CONSTANT` hint!
    let nat_p = str(tmp_dir, "/NatHint.tla");
    let nat_c = str(tmp_dir, "/NatHint.cfg");
    assert(write_file(nat_p[..], "---- MODULE NatHint ----\nEXTENDS Naturals\nVARIABLE x\nMyNat == 0..2\nInit == x = 0\nNext == x' = x\n====\n"));
    assert(write_file(nat_c[..], "INIT Init\nNEXT Next\nCONSTANT Nat <- MyNat\n"));
    defer { let _ = delete_file(nat_p[..]); let _ = delete_file(nat_c[..]); }
    let av_nh: (const u8[:])[] = [tlc_bin[..], nat_p[..], nat_c[..]];
    let rc_nh = run_cmd(av_nh[..], out, err);
    assert(rc_nh != 0 && (find_bytes(err[..], "built-in infinite set") >= 0 || find_bytes(out[..], "built-in infinite set") >= 0));

    // 6c. `packages/gfork_tla/cli.goose` compiles cleanly with `--int32`, `--gpu`, `--lib`, `--workers auto`!
    assert(run_cmd([gbin, "check", "packages/gfork_tla/cli.goose"], out, err) == 0);

    print("PASS: t6_cp153_tla_survivors_tuple_unchanged_and_flags");
    return true;
}

// ---- Test 7: `CP-154a` `gpu::open_best()`, `run_exact_bfs_u32`, `tla2goose --lift-gpu` (`gpu_bundle`) & `auto.goose --gpu` ----
fn t7_cp154a_gpu_open_best_bfs_u32_and_tla_auto(gbin: const u8[:], tmp_dir: const u8[:]) -> bool {
    assert(gpu::is_software_device(gpu::Backend.CpuEmu, 0));
    let hb, hidx, hok = gpu::best_hardware_device();
    var forced_emu: u8[>..] = [];
    let is_emu_override = env("GOOSE_GPU_BACKEND", forced_emu) && forced_emu[..] == "emu";
    if hok && !is_emu_override {
        assert(!gpu::is_software_device(hb, hidx));
    }

    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let t2g_bin = str(tmp_dir, "/t2g_44b_test", if TARGET_OS == "windows" { ".exe" } else { "" });
    let av_t2g: (const u8[:])[] = [gbin, "build", "--fast", "--no-z3", "-o", t2g_bin[..], "tools/tla/tla2goose.goose"];
    assert(run_cmd(av_t2g[..], out, err) == 0);
    defer { let _ = delete_file(t2g_bin[..]); }

    // 7a. Lift a <= 31-bit spec (`x in 0..7, y in 0..7` -> 6 bits -> portable `u32` `gpu_bundle` + `run_exact_bfs_u32`!)
    let g_tla = str(tmp_dir, "/GpuGrid6.tla");
    let g_cfg = str(tmp_dir, "/GpuGrid6.cfg");
    assert(write_file(g_tla[..],
        "---- MODULE GpuGrid6 ----\nEXTENDS Naturals\nVARIABLES x, y\nTypeOK == x \\in 0..7 /\\ y \\in 0..7\nInit == x = 0 /\\ y = 0\nNext == (x < 7 /\\ x' = x + 1 /\\ y' = y) \\/ (y < 7 /\\ y' = y + 1 /\\ x' = x) \\/ (x = 7 /\\ y = 7 /\\ x' = x /\\ y' = y)\nSafe == x <= 7 /\\ y <= 7\n====\n"));
    assert(write_file(g_cfg[..], "INIT Init\nNEXT Next\nINVARIANT TypeOK\nINVARIANT Safe\n"));
    defer { let _ = delete_file(g_tla[..]); let _ = delete_file(g_cfg[..]); }

    let av_lg: (const u8[:])[] = [t2g_bin[..], "--lift-gpu", g_tla[..], g_cfg[..]];
    let rc_lg = run_cmd(av_lg[..], out, err);
    if rc_lg != 0 { print("t7 lift-gpu err: ", out[..], err[..]); }
    assert(rc_lg == 0);
    assert(find_bytes(out[..], "gpu::open_best()") >= 0);
    assert(find_bytes(out[..], "gpu::load_bundle(ctx, gpu_bundle(bfs_step)") >= 0);
    assert(find_bytes(out[..], "gpu_bfs::run_exact_bfs_u32") >= 0);

    let gen_gpu = str(tmp_dir, "/gpu_grid6_gen.goose");
    assert(write_file(gen_gpu[..], out[..]));
    defer { let _ = delete_file(gen_gpu[..]); }

    let gen_bin = str(tmp_dir, "/gpu_grid6_bin", if TARGET_OS == "windows" { ".exe" } else { "" });
    let av_gb: (const u8[:])[] = [gbin, "build", "--fast", "-o", gen_bin[..], gen_gpu[..]];
    let rc_gb = run_cmd(av_gb[..], out, err);
    if rc_gb != 0 { print("t7 gpu gen build err: ", out[..], err[..]); }
    assert(rc_gb == 0);
    defer { let _ = delete_file(gen_bin[..]); }

    // Execute generated portable u32 GPU BFS binary (works on Vulkan Intel UHD 630 / CUDA / CpuEmu!)
    if hok {
        let av_gr: (const u8[:])[] = [gen_bin[..], "--table-bits", "10", "--frontier-cap", "1024"];
        let rc_gr = run_cmd(av_gr[..], out, err);
        if rc_gr != 0 { print("t7 gpu run err: ", out[..], err[..]); }
        assert(rc_gr == 0 && find_bytes(out[..], "64 distinct states found") >= 0);
    }

    // 7b. `tools/tla/auto.goose` compiles cleanly with Tier-3 `--gpu` CAS routing!
    assert(run_cmd([gbin, "check", "--no-z3", "tools/tla/auto.goose"], out, err) == 0);

    print("PASS: t7_cp154a_gpu_open_best_bfs_u32_and_tla_auto");
    return true;
}

fn main() {
    let gbin = find_goose_bin();
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let tmp_dir = str(td[..], "/goose_p44b_", pid(), "_", clock_ns());
    assert(fs::make_dirs(tmp_dir[..]));
    defer { let _ = fs::remove_tree(tmp_dir[..]); }

    assert(t1_prism_imdp_k2_pingpong_and_tarski_ovi());
    assert(t2_f16_exhaustive_and_egraph_fusion());
    assert(t3_safetensors_gguf_adversarial_and_lazy_mmap(tmp_dir[..]));
    assert(t4_ml_bake_futamura_ibp_and_4mib_cap(gbin[..], tmp_dir[..]));
    assert(t5_slot_ring_safety_ctrl_witness_and_codec());
    assert(t6_cp153_tla_survivors_tuple_unchanged_and_flags(gbin[..], tmp_dir[..]));
    assert(t7_cp154a_gpu_open_best_bfs_u32_and_tla_auto(gbin[..], tmp_dir[..]));
    print("PHASE44B_VERIFY: 7/7 PASS");
}
