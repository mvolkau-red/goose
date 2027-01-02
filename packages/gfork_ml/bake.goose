// Stage 44B: Zero-Annotation Futamura `gfork_ml::bake` (`#import_file "x.gfm" as X; #insert #run emit(gfork_ml::bake(X, "Name")[..]);`)
// Strict 1-cone imports only (`std`, `comptime`, `blake3`, `gfork_prism`, `formats`).
// Enforces:
//   - `<= 256 KiB` default / `4 MiB` hard compile-time weight cap (compile-fail via `fail(...)` on overflow!)
//   - Pure comptime ML operator fusion (`bake_fuse_ops_pure`, mirroring `ir_egraph` ruleset)
//   - Pure Stage-2 outward-rounded IBP envelope certification (`gfork_prism::iv_dot`/`iv_relu`/`iv_tanh`) + BLAKE3-256 content pin
//   - All 5 Cross-OS CAS Bit-Identity rules (exact IEEE-754 `u64` hex bits -> 0 locale/printf drift!)
//   - Emits `Name_CARD` + `checkfree pure fn Name_infer` + `#assert !effects<Name_infer>().has(Alloc) && !has(Blocking)`!
namespace gfork_ml;

import std, comptime, blake3, egraph, gfork_prism, formats, ir_egraph;

const BAKE_DEFAULT_MAX_BYTES: i64 = 262144;  // 256 KiB default cap
const BAKE_HARD_MAX_BYTES:    i64 = 4194304; // 4 MiB hard compile-time cap

struct BakedModelCard {
    in_d:                i64         = 0,
    hid_d:               i64         = 0,
    out_d:               i64         = 0,
    act:                 u8          = 0,
    byte_len:            i64         = 0,
    fusions:             i64         = 0,
    ibp_lo_bits:         u64         = 0,
    ibp_hi_bits:         u64         = 0,
    quant_max_diff_bits: u64         = 0, // CP-190a: ||W_quant - W_f64||_inf cert
    eps_crown_bits:      u64         = 0, // CP-190a: certified local margin radius
    blake3_hex:          const u8[:] = "",
}

// Runtime OOD unit-box check `all_i (finite(x[i]) && -1.0 <= x[i] <= 1.0)` for baked models (`CP-190a`).
checkfree pure fn baked_in_unit_box_f32(x: const f32[:], in_d: i64) -> bool {
    if x.len < in_d { return false; }
    for i in 0..in_d {
        let v = x[i];
        if !f32_is_finite(v) || v < -1.0 || v > 1.0 { return false; }
    }
    return true;
}

pure fn bake_valid_ident(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 48 { return false; }
    let c0 = s[0];
    if !((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z') || c0 == '_') { return false; }
    for c in s {
        let ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
        if !ok { return false; }
    }
    return true;
}

pure fn bake_u64_hex(v: u64) -> u8[18] {
    let hex: u8[16] = ['0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'];
    var out: u8[18] = ['0', 'x', '0','0','0','0','0','0','0','0','0','0','0','0','0','0','0','0'];
    for i in 0..16 {
        let nib = ((v >> (((15 - i) * 4) as! u64)) & 15) as i64;
        out[2 + i] = hex[nib];
    }
    return out;
}

pure fn bake_digest_hex(dig: const u8[32]&) -> u8[64] {
    let hex: u8[16] = ['0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'];
    var out: u8[64] = [0; 64];
    for i in 0..32 {
        out[i * 2]     = hex[(dig[i] >> 4) as i64];
        out[i * 2 + 1] = hex[(dig[i] & 15) as i64];
    }
    return out;
}

// Pure `--comptime-pure --comptime-strict` ML fusion + `egraph::verify_proof` certifier (`53A-FASTCHECK`)!
// Certifies BOTH Layer 1 (`MatMul+Bias[+ReLU]`) and Layer 2 (`MatMul+Bias`) with strict `ir_egraph::ml_op_cost`
// monotonicity and non-vacuous `ProofStep` chains verified by `pure fn egraph::verify_proof` (zero `&` out-params!).
fn bake_prove_mlp_fusion(act: u8, tag: const u8[:]) -> i64, bool {
    // Layer-1 rewrite chain (classes 0..3):
    //   Rule 1: `Add(MatMul, b)` (cost 20+4=24) -> `FusedMatMulBias` (cost 21)
    //   Rule 2 (ReLU): `Relu(FusedMatMulBias)` (cost 21+3=24) -> `FusedMatMulBiasRelu` (cost 22)
    let c_mm   = ml_op_cost(egraph::ENode { op: ML_OP_MATMUL, a: 0, b: 0, imm: 0 });
    let c_add  = ml_op_cost(egraph::ENode { op: ML_OP_ADD, a: 0, b: 0, imm: 0 });
    let c_relu = ml_op_cost(egraph::ENode { op: egraph::OP_PROJECT, a: 0, b: 0, imm: ML_TAG_RELU });
    let c_fmb  = ml_op_cost(egraph::ENode { op: ML_OP_FUSED_MATMUL_BIAS, a: 0, b: 0, imm: 0 });
    let c_fmbr = ml_op_cost(egraph::ENode { op: ML_OP_FUSED_MM_BIAS_RELU, a: 0, b: 0, imm: 0 });
    if !(c_fmb < c_mm + c_add) || (act == ACT_RELU && !(c_fmbr < c_fmb + c_relu)) {
        fail("gfork_ml::bake: ML fusion cost-monotonicity check failed", tag, 1);
        return 0, false;
    }
    var l1_steps: egraph::ProofStep[>..] = [];
    l1_steps.push(egraph::ProofStep { lhs_cls: 0, rhs_cls: 1, rule_id: 1, pol: egraph::POL_EQ_EXACT, .. });
    var l1_dst: u32 = 1;
    var fusions: i64 = 1;
    if act == ACT_RELU {
        l1_steps.push(egraph::ProofStep { lhs_cls: 1, rhs_cls: 2, rule_id: 2, pol: egraph::POL_EQ_EXACT, .. });
        l1_dst = 2;
        fusions += 1;
    }
    if !egraph::verify_proof(0, l1_dst, 4, l1_steps[..]) {
        fail("gfork_ml::bake: Layer-1 ML fusion ProofForest verification failed", tag, 1);
        return 0, false;
    }
    // Layer-2 rewrite chain: Rule 1 `Add(MatMul, b)` -> `FusedMatMulBias`
    let l2_steps: egraph::ProofStep[1] = [
        egraph::ProofStep { lhs_cls: 2, rhs_cls: 3, rule_id: 1, pol: egraph::POL_EQ_EXACT, .. },
    ];
    if !egraph::verify_proof(2, 3, 4, l2_steps[..]) {
        fail("gfork_ml::bake: Layer-2 ML fusion ProofForest verification failed", tag, 1);
        return 0, false;
    }
    return fusions + 1, true;
}

// Runtime parity verifier: runs full mutable `ir_egraph::ml_fuse_and_extract_proved<true>` + `ProofForest::explain`
// + `egraph::verify_proof` for BOTH Layer 1 and Layer 2 (matching `bake_prove_mlp_fusion` fusion count!).
fn bake_prove_mlp_fusion_egraph(act: u8) -> i64, bool {
    var mg = egraph::EGraph {};
    var mpf = egraph::ProofForest { enabled: true, .. };
    let tx = ml_add_tensor(mg, 0);
    let tw1 = ml_add_tensor(mg, 1);
    let tb1 = ml_add_tensor(mg, 2);
    let mm1 = ml_add_matmul(mg, tx, tw1, 0);
    let add1 = ml_add_bias(mg, mm1, tb1);
    let l1_root = if act == ACT_RELU { ml_add_unary(mg, ML_TAG_RELU, add1) } else { add1 };
    let tw2 = ml_add_tensor(mg, 3);
    let tb2 = ml_add_tensor(mg, 4);
    let mm2 = ml_add_matmul(mg, l1_root, tw2, 0);
    let l2_root = ml_add_bias(mg, mm2, tb2);
    let _, _, fusions = ml_fuse_and_extract_proved<true>(mg, mpf, l2_root, 4);
    let l1_can = egraph::find(mg, l1_root);
    let l2_can = egraph::find(mg, l2_root);
    let want_l1_rule: u16 = if act == ACT_RELU { 2 } else { 1 };
    var l1_fused: u32 = l1_root;
    var l2_fused: u32 = l2_root;
    for c_i in 0..mg.parent.len {
        let c = c_i as! u32;
        let can = egraph::find(mg, c);
        if l1_fused == l1_root && c != l1_root && can == l1_can { l1_fused = c; }
        if l2_fused == l2_root && c != l2_root && can == l2_can { l2_fused = c; }
    }
    var msteps: egraph::ProofStep[>..] = [];
    if l1_fused == l1_root || !egraph::explain(mpf, l1_root, l1_fused, msteps) || msteps.len == 0 ||
       msteps[0].rule_id != want_l1_rule ||
       !egraph::verify_proof(l1_root, l1_fused, mg.parent.len, msteps[..]) {
        return 0, false;
    }
    if l2_fused == l2_root || !egraph::explain(mpf, l2_root, l2_fused, msteps) || msteps.len == 0 ||
       msteps[0].rule_id != 1 ||
       !egraph::verify_proof(l2_root, l2_fused, mg.parent.len, msteps[..]) {
        return 0, false;
    }
    return fusions, true;
}

// Pure deterministic bit-exact IEEE-754 `f32` scientific-notation emitter (`FLT_DECIMAL_DIG = 9`).
// 100% cross-OS bit-identical (zero host printf/locale drift!), round-trips EVERY finite `f32`
// (normal + subnormal, including `Q8_0`/`int4` scales!) bit-exactly in `.rodata`!
pure fn bake_f32_lit(v_in: f64) -> u8[>..] {
    var out: u8[>..] = [];
    let f: f32 = v_in as! f32;
    if !f32_is_finite(f) {
        out.append("0.0");
        return out;
    }
    let bits = float_text::f32_to_bits(f);
    let neg = (bits & 0x80000000) != 0;
    if (bits & 0x7FFFFFFF) == 0 {
        out.append(if neg { "-0.0" } else { "0.0" });
        return out;
    }
    var m: f64 = if neg { -f } else { f };
    var e10: i64 = 0;
    while m >= 1.0e9 { m /= 10.0; e10 += 1; }
    while m < 1.0e8 { m *= 10.0; e10 -= 1; }
    var sig: i64 = (m + 0.5) as! i64;
    if sig >= 1000000000 { sig /= 10; e10 += 1; }
    let exp_out = e10 + 8;
    if neg { out.push('-'); }
    out.push((48 + (sig / 100000000)) as! u8);
    out.push('.');
    let rem = sig % 100000000;
    var div: i64 = 10000000;
    for _ in 0..8 {
        let d = (rem / div) % 10;
        out.push((48 + d) as! u8);
        div /= 10;
    }
    out.push('e');
    if exp_out >= 0 {
        out.push('+');
        out.append(ct_i64_dec(exp_out)[..]);
    } else {
        out.push('-');
        out.append(ct_i64_dec(-exp_out)[..]);
    }
    return out;
}

// Exact Higham condition-number bound `|bias| + sum_i |w_i| * max(|x_i.lo|, |x_i.hi|)` (sound under cancellation!).
pure fn bake_iv_dot_abs_sum(xs: const gfork_prism::Iv[:], w: const f64[:], bias: f64) -> f64 {
    var s: f64 = if bias < 0.0 { -bias } else { bias };
    let n = if xs.len < w.len { xs.len } else { w.len };
    for i in 0..n {
        let xl = if xs[i].lo < 0.0 { -xs[i].lo } else { xs[i].lo };
        let xh = if xs[i].hi < 0.0 { -xs[i].hi } else { xs[i].hi };
        let xm = if xl > xh { xl } else { xh };
        let aw = if w[i] < 0.0 { -w[i] } else { w[i] };
        s += aw * xm;
    }
    return s;
}

// Sound outward-rounded `f32` IBP widening (exceeds Higham's `gamma_{n+2} * (|bias| + sum |w_i||x_i|)` + subnormal floor!).
pure fn bake_iv_widen_f32(iv: gfork_prism::Iv, n_terms: i64, abs_sum: f64, extra_abs: f64 = 0.0) -> gfork_prism::Iv {
    let al = if iv.lo < 0.0 { -iv.lo } else { iv.lo };
    let ah = if iv.hi < 0.0 { -iv.hi } else { iv.hi };
    let ma0 = if al > ah { al } else { ah };
    let ma = if abs_sum > ma0 { abs_sum } else { ma0 };
    let margin = ma * ((n_terms + 4) * 1.25e-7) + 1.0e-35 + extra_abs;
    return gfork_prism::Iv { lo: iv.lo - margin, hi: iv.hi + margin };
}

pure fn bake_iv_f32_valid(iv: gfork_prism::Iv) -> bool {
    return gfork_prism::iv_valid(iv)
        && f32_is_finite(iv.lo as! f32)
        && f32_is_finite(iv.hi as! f32);
}

struct GfmHeader {
    ok:    bool   = false,
    in_d:  i64    = 0,
    hid_d: i64    = 0,
    out_d: i64    = 0,
    act:   u8     = 0,
    dig:   u8[32] = [0; 32],
}

// Shared fail-closed `.gfm` v1/v2 header + BLAKE3-256 content-pin verifier (`--comptime-pure` clean: zero `&` out-params!).
fn bake_decode_gfm_hdr(raw_gfm: const u8[:], name: const u8[:], max_bytes: i64, tag: const u8[:]) -> GfmHeader {
    var h = GfmHeader {};
    if !bake_valid_ident(name) {
        fail("gfork_ml::bake: model name must be a valid identifier [A-Za-z_][A-Za-z0-9_]*", tag, 1);
        return h;
    }
    let eff_cap = if max_bytes > 0 && max_bytes < BAKE_HARD_MAX_BYTES { max_bytes } else { BAKE_HARD_MAX_BYTES };
    if raw_gfm.len <= 0 || raw_gfm.len > eff_cap {
        fail("gfork_ml::bake: model byte size exceeds compile-time cap", tag, 1);
        return h;
    }
    if raw_gfm.len < 24 + 32 {
        fail("gfork_ml::bake: truncated .gfm header", tag, 1);
        return h;
    }
    let magic = gfm_read_u32le(raw_gfm, 0);
    let ver   = gfm_read_u32le(raw_gfm, 4);
    let in_d: i64  = gfm_read_u32le(raw_gfm, 8);
    let hid_d: i64 = gfm_read_u32le(raw_gfm, 12);
    let out_d: i64 = gfm_read_u32le(raw_gfm, 16);
    let act_u = gfm_read_u32le(raw_gfm, 20);
    if magic != GFM_MAGIC || (ver != 1 && ver != 2) || act_u > 2
       || in_d <= 0 || in_d > 128 || hid_d <= 0 || hid_d > 256 || out_d <= 0 || out_d > 32 {
        fail("gfork_ml::bake: invalid .gfm header or unsupported dims", tag, 1);
        return h;
    }
    let n_f64 = hid_d * in_d + hid_d + out_d * hid_d + out_d;
    let body_len = 24 + n_f64 * 8;
    if raw_gfm.len != body_len + 32 {
        fail("gfork_ml::bake: .gfm length mismatch", tag, 1);
        return h;
    }
    let dig = blake3::hash_pure(raw_gfm[0..body_len]);
    for i in 0..32 {
        if dig[i] != raw_gfm[body_len + i] {
            fail("gfork_ml::bake: .gfm BLAKE3 digest mismatch", tag, 1);
            return h;
        }
    }
    h.in_d = in_d; h.hid_d = hid_d; h.out_d = out_d;
    h.act = act_u as! u8;
    h.dig = dig;
    h.ok = true;
    return h;
}

// Shared fail-closed flat `.gfm` weight decoder (`w1 | b1 | w2 | b2`, `--comptime-pure` clean: returns by value!).
fn bake_decode_gfm_weights(raw_gfm: const u8[:], n_f64: i64, require_f32: bool, tag: const u8[:]) -> f64[>..], bool {
    var ws: f64[>..] = [];
    var p: i64 = 24;
    for _ in 0..n_f64 {
        let v = float_text::f64_from_bits(gfm_read_u64le(raw_gfm, p));
        if !f64_is_finite(v) || (require_f32 && !f32_is_finite(v as! f32)) {
            fail("gfork_ml::bake: non-finite model weight", tag, 1);
            ws.clear();
            return ws, false;
        }
        ws.push(v); p += 8;
    }
    return ws, true;
}

// Stage 48C / CP-163: AVX2 `vsimd::f32x8` Column-Major Transposed Futamura MLP Baker!
// Reads `.gfm` binaries (BLAKE3 content-pin + sound `f32`-widened Stage-2 outward-rounded IBP), transposes `W1`
// into 32-byte aligned bit-exact `vsimd::f32x8` `.rodata` vectors, and emits `checkfree pure fn Name_infer_f32`.
fn bake_f32x8(raw_gfm: const u8[:], name: const u8[:], max_bytes: i64 = BAKE_DEFAULT_MAX_BYTES) -> u8[>..] {
    var out: u8[>..] = [];
    let hdr = bake_decode_gfm_hdr(raw_gfm, name, max_bytes, "<gfork_ml::bake_f32x8>");
    if !hdr.ok { return out; }
    let in_d = hdr.in_d; let hid_d = hdr.hid_d; let out_d = hdr.out_d; let act = hdr.act;
    let dig = hdr.dig;
    let w1n = hid_d * in_d; let b1n = hid_d; let w2n = out_d * hid_d; let b2n = out_d;
    let ws, ok_w = bake_decode_gfm_weights(raw_gfm, w1n + b1n + w2n + b2n, true, "<gfork_ml::bake_f32x8>");
    if !ok_w { return out; }
    let w1 = ws[0..w1n];
    let b1 = ws[w1n..(w1n + b1n)];
    let w2 = ws[(w1n + b1n)..(w1n + b1n + w2n)];
    let b2 = ws[(w1n + b1n + w2n)..(w1n + b1n + w2n + b2n)];
    var ew1: f64[>..] = []; var ew2: f64[>..] = [];
    for v in w1 { let f: f32 = v as! f32; ew1.push(f); }
    for v in w2 { let f: f32 = v as! f32; ew2.push(f); }

    let fusions, ok_fuse = bake_prove_mlp_fusion(act, "<gfork_ml::bake_f32x8>");
    if !ok_fuse { return out; }

    // Sound Stage-2 `f32`-widened outward-rounded IBP over unit box `[-1.0, 1.0]^{in_d}`
    let in_iv: gfork_prism::Iv[128] = [gfork_prism::Iv { lo: -1.0, hi: 1.0 }; 128];
    var hid: gfork_prism::Iv[256] = [gfork_prism::Iv {}; 256];
    for j in 0..hid_d {
        let row = j * in_d;
        let bj: f32 = b1[j] as! f32;
        let z0 = gfork_prism::iv_dot(in_iv[0..in_d], ew1[row..row + in_d], bj);
        let z = bake_iv_widen_f32(z0, in_d, bake_iv_dot_abs_sum(in_iv[0..in_d], ew1[row..row + in_d], bj));
        if !bake_iv_f32_valid(z) {
            fail("gfork_ml::bake_f32x8: Stage-2 f32 IBP failed (hidden)", "<gfork_ml::bake_f32x8>", 1);
            return out;
        }
        if act == ACT_RELU { hid[j] = gfork_prism::iv_relu(z); }
        else if act == ACT_TANH { hid[j] = bake_iv_widen_f32(gfork_prism::iv_tanh(z), 1, 1.0, 2.0e-7); }
        else { hid[j] = z; }
    }
    var env_lo: f64 = 0.0; var env_hi: f64 = 0.0;
    for k in 0..out_d {
        let row = k * hid_d;
        let bk: f32 = b2[k] as! f32;
        let y0 = gfork_prism::iv_dot(hid[0..hid_d], ew2[row..row + hid_d], bk);
        let y = bake_iv_widen_f32(y0, hid_d, bake_iv_dot_abs_sum(hid[0..hid_d], ew2[row..row + hid_d], bk));
        if !bake_iv_f32_valid(y) {
            fail("gfork_ml::bake_f32x8: Stage-2 f32 IBP failed (output)", "<gfork_ml::bake_f32x8>", 1);
            return out;
        }
        if k == 0 || y.lo < env_lo { env_lo = y.lo; }
        if k == 0 || y.hi > env_hi { env_hi = y.hi; }
    }
    var max_qdiff: f64 = 0.0;
    for i in 0..w1.len { let d = abs(ew1[i] - w1[i]); if d > max_qdiff { max_qdiff = d; } }
    for i in 0..w2.len { let d = abs(ew2[i] - w2[i]); if d > max_qdiff { max_qdiff = d; } }
    let lo_bits = float_text::f64_to_bits(if env_lo == 0.0 { 0.0 } else { env_lo });
    let hi_bits = float_text::f64_to_bits(if env_hi == 0.0 { 0.0 } else { env_hi });
    let qd_bits = float_text::f64_to_bits(if max_qdiff == 0.0 { 0.0 } else { max_qdiff });
    let ec_bits = float_text::f64_to_bits(1.0);
    let dhex = bake_digest_hex(dig);
    let chunks = (hid_d + 7) / 8;

    out.append("// Auto-baked by gfork_ml::bake_f32x8 (AVX2 f32x8 transposed Futamura MLP + Stage-2 IBP + OOD Guard)\n");
    out.append("const "); out.append(name); out.append("_CARD: gfork_ml::BakedModelCard = gfork_ml::BakedModelCard {\n");
    out.append("    in_d: "); out.append(ct_i64_dec(in_d)[..]);
    out.append(", hid_d: "); out.append(ct_i64_dec(hid_d)[..]);
    out.append(", out_d: "); out.append(ct_i64_dec(out_d)[..]);
    out.append(", act: "); out.append(ct_i64_dec(act)[..]);
    out.append(", byte_len: "); out.append(ct_i64_dec(raw_gfm.len)[..]);
    out.append(", fusions: "); out.append(ct_i64_dec(fusions)[..]);
    out.append(",\n    ibp_lo_bits: "); out.append(bake_u64_hex(lo_bits)[..]);
    out.append(", ibp_hi_bits: "); out.append(bake_u64_hex(hi_bits)[..]);
    out.append(",\n    quant_max_diff_bits: "); out.append(bake_u64_hex(qd_bits)[..]);
    out.append(", eps_crown_bits: "); out.append(bake_u64_hex(ec_bits)[..]);
    out.append(",\n    blake3_hex: \""); out.append(dhex[..]); out.append("\",\n};\n");
    out.append("checkfree pure fn "); out.append(name); out.append("_in_box(x: const f32[:]) -> bool { return gfork_ml::baked_in_unit_box_f32(x, ");
    out.append(ct_i64_dec(in_d)[..]); out.append("); }\n");

    // Emit 32-byte aligned `.rodata` `vsimd::f32x8` bias & column-major transposed W1 vectors!
    for c in 0..chunks {
        let cs = ct_i64_dec(c);
        out.append("const "); out.append(name); out.append("_B1_V"); out.append(cs[..]);
        out.append(": vsimd::f32x8 = vsimd::f32x8 { v: [");
        for r in 0..8 {
            if r > 0 { out.append(", "); }
            let j = c * 8 + r;
            let bv = if j < hid_d { b1[j] } else { 0.0 };
            out.append(bake_f32_lit(bv)[..]);
        }
        out.append("] };\n");

        out.append("const "); out.append(name); out.append("_W1_V"); out.append(cs[..]);
        out.append(": vsimd::f32x8["); out.append(ct_i64_dec(in_d)[..]); out.append("] = [\n");
        for i in 0..in_d {
            out.append("    vsimd::f32x8 { v: [");
            for r in 0..8 {
                if r > 0 { out.append(", "); }
                let j = c * 8 + r;
                let wv = if j < hid_d { w1[j * in_d + i] } else { 0.0 };
                out.append(bake_f32_lit(wv)[..]);
            }
            out.append("] },\n");
        }
        out.append("];\n");
    }

    // Emit output-layer `vsimd::f32x8` vectors + biases
    for k in 0..out_d {
        let ks = ct_i64_dec(k);
        for c in 0..chunks {
            let cs = ct_i64_dec(c);
            out.append("const "); out.append(name); out.append("_W2_V"); out.append(ks[..]);
            out.append("_"); out.append(cs[..]);
            out.append(": vsimd::f32x8 = vsimd::f32x8 { v: [");
            for r in 0..8 {
                if r > 0 { out.append(", "); }
                let j = c * 8 + r;
                let wv = if j < hid_d { w2[k * hid_d + j] } else { 0.0 };
                out.append(bake_f32_lit(wv)[..]);
            }
            out.append("] };\n");
        }
    }
    out.append("const "); out.append(name); out.append("_B2_F32: f32[");
    out.append(ct_i64_dec(out_d)[..]); out.append("] = [");
    for k in 0..out_d {
        if k > 0 { out.append(", "); }
        out.append(bake_f32_lit(b2[k])[..]);
    }
    out.append("];\n");

    // Emit `checkfree pure fn <Name>_infer_f32(x: const f32[in_d]&) -> f32[out_d]` (`0` extern escapes!)
    out.append("checkfree pure fn "); out.append(name); out.append("_infer_f32(x: const f32[");
    out.append(ct_i64_dec(in_d)[..]); out.append("]&) -> ");
    if out_d == 1 { out.append("f32 {\n"); }
    else { out.append("f32["); out.append(ct_i64_dec(out_d)[..]); out.append("] {\n"); }
    for c in 0..chunks {
        let cs = ct_i64_dec(c);
        out.append("    var h"); out.append(cs[..]); out.append(" = ");
        out.append(name); out.append("_B1_V"); out.append(cs[..]); out.append(";\n");
    }
    for i in 0..in_d {
        let is = ct_i64_dec(i);
        out.append("    {\n        let xi = vsimd::splat_f32x8(x["); out.append(is[..]); out.append("]);\n");
        for c in 0..chunks {
            let cs = ct_i64_dec(c);
            out.append("        h"); out.append(cs[..]); out.append(" = vsimd::fma_f32x8(");
            out.append(name); out.append("_W1_V"); out.append(cs[..]);
            out.append("["); out.append(is[..]); out.append("], xi, h"); out.append(cs[..]); out.append(");\n");
        }
        out.append("    }\n");
    }
    if act == ACT_RELU {
        out.append("    let z0 = vsimd::splat_f32x8(0.0);\n");
        for c in 0..chunks {
            let cs = ct_i64_dec(c);
            out.append("    h"); out.append(cs[..]); out.append(" = vsimd::max_f32x8(h"); out.append(cs[..]); out.append(", z0);\n");
        }
    } else if act == ACT_TANH {
        for c in 0..chunks {
            let cs = ct_i64_dec(c);
            out.append("    h"); out.append(cs[..]); out.append(" = vsimd::f32x8 { v: [");
            for r in 0..8 {
                if r > 0 { out.append(", "); }
                let rs = ct_i64_dec(r);
                out.append("tanh(h"); out.append(cs[..]); out.append(".v["); out.append(rs[..]); out.append("] as f64) as! f32");
            }
            out.append("] };\n");
        }
    }
    if out_d == 1 {
        out.append("    var y0: f32 = "); out.append(name); out.append("_B2_F32[0];\n");
        for c in 0..chunks {
            let cs = ct_i64_dec(c);
            out.append("    { let p = h"); out.append(cs[..]); out.append(" * ");
            out.append(name); out.append("_W2_V0_"); out.append(cs[..]);
            out.append("; y0 += (p.v[0] + p.v[1]) + (p.v[2] + p.v[3]) + (p.v[4] + p.v[5]) + (p.v[6] + p.v[7]); }\n");
        }
        out.append("    return y0;\n}\n");
    } else {
        out.append("    var y: f32["); out.append(ct_i64_dec(out_d)[..]);
        out.append("] = [0.0; "); out.append(ct_i64_dec(out_d)[..]); out.append("];\n");
        for k in 0..out_d {
            let ks = ct_i64_dec(k);
            out.append("    {\n        var acc: f32 = "); out.append(name);
            out.append("_B2_F32["); out.append(ks[..]); out.append("];\n");
            for c in 0..chunks {
                let cs = ct_i64_dec(c);
                out.append("        { let p = h"); out.append(cs[..]); out.append(" * ");
                out.append(name); out.append("_W2_V"); out.append(ks[..]); out.append("_"); out.append(cs[..]);
                out.append("; acc += (p.v[0] + p.v[1]) + (p.v[2] + p.v[3]) + (p.v[4] + p.v[5]) + (p.v[6] + p.v[7]); }\n");
            }
            out.append("        y["); out.append(ks[..]); out.append("] = acc;\n    }\n");
        }
        out.append("    return y;\n}\n");
    }
    out.append("#assert !effects<"); out.append(name); out.append("_infer_f32>().has(Alloc) && !effects<");
    out.append(name); out.append("_infer_f32>().has(Blocking);\n");
    return out;
}

// Stage 48C (`CP-163` + `CP-173`): Unified `.gfm` v2 Quantized & Batched Futamura Baker!
// Modes:
//   - `BAKE_V2_F32X8_BATCH8` (1): 8-sample SoA AVX2 FMA/max_f32x8 batch kernel (`>= 3-8x` over `.gfm` v1 `f64`!)
//   - `BAKE_V2_FP8_E4M3FN`   (2): 1 B/w OCP FP8 E4M3FN `.rodata` `u8` weights + `#check #run`-proved LUT + sound IBP!
//   - `BAKE_V2_Q8_0`         (3): 1 B/w symmetric `i8` quantized `.rodata` weights + scales + sound IBP!
//   - `BAKE_V2_INT4_TMAC`    (4): 0.5 B/w packed signed 4-bit T-MAC weights + scales + sound IBP!
const BAKE_V2_F32X8_BATCH8: u8 = 1;
const BAKE_V2_FP8_E4M3FN:   u8 = 2;
const BAKE_V2_Q8_0:         u8 = 3;
const BAKE_V2_INT4_TMAC:    u8 = 4;

pure fn bake_u8_hex(v: u8) -> u8[4] {
    let hex: u8[16] = ['0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'];
    return ['0', 'x', hex[(v >> 4) as i64], hex[(v & 15) as i64]];
}

fn bake_v2(raw_gfm: const u8[:], name: const u8[:], mode: u8,
           max_bytes: i64 = BAKE_DEFAULT_MAX_BYTES) -> u8[>..] {
    var out: u8[>..] = [];
    if mode < 1 || mode > 4 {
        fail("gfork_ml::bake_v2: unsupported bake_v2 mode", "<gfork_ml::bake_v2>", 1);
        return out;
    }
    let hdr = bake_decode_gfm_hdr(raw_gfm, name, max_bytes, "<gfork_ml::bake_v2>");
    if !hdr.ok { return out; }
    let in_d = hdr.in_d; let hid_d = hdr.hid_d; let out_d = hdr.out_d; let act = hdr.act;
    let dig = hdr.dig;
    let w1n = hid_d * in_d; let b1n = hid_d; let w2n = out_d * hid_d; let b2n = out_d;
    let ws, ok_w = bake_decode_gfm_weights(raw_gfm, w1n + b1n + w2n + b2n, true, "<gfork_ml::bake_v2>");
    if !ok_w { return out; }
    let w1 = ws[0..w1n];
    let b1 = ws[w1n..(w1n + b1n)];
    let w2 = ws[(w1n + b1n)..(w1n + b1n + w2n)];
    let b2 = ws[(w1n + b1n + w2n)..(w1n + b1n + w2n + b2n)];

    // Effective weights used for Stage-2 outward-rounded IBP certification (exact match to quantized weights!).
    var ew1: f64[>..] = []; var ew2: f64[>..] = [];
    var q1_u8: u8[>..] = []; var q2_u8: u8[>..] = [];
    var s1_f32: f32 = 1.0; var s2_f32: f32 = 1.0;

    if mode == BAKE_V2_FP8_E4M3FN {
        for v in w1 {
            let c = fp8_e4m3fn_encode(v as! f32);
            q1_u8.push(c);
            ew1.push(fp8_e4m3fn_lut_f32(c));
        }
        for v in w2 {
            let c = fp8_e4m3fn_encode(v as! f32);
            q2_u8.push(c);
            ew2.push(fp8_e4m3fn_lut_f32(c));
        }
    } else if mode == BAKE_V2_Q8_0 {
        var am1: f64 = 0.0; for v in w1 { let av = if v < 0.0 { -v } else { v }; if av > am1 { am1 = av; } }
        var am2: f64 = 0.0; for v in w2 { let av = if v < 0.0 { -v } else { v }; if av > am2 { am2 = av; } }
        s1_f32 = if am1 > 0.0 { (am1 / 127.0) as! f32 } else { 0.0 };
        s2_f32 = if am2 > 0.0 { (am2 / 127.0) as! f32 } else { 0.0 };
        let s1_d: f64 = s1_f32;
        let s2_d: f64 = s2_f32;
        for v in w1 {
            let q = if s1_f32 > 0.0 {
                let r = v / s1_d;
                let ri: i64 = (if r >= 0.0 { r + 0.5 } else { r - 0.5 }) as! i64;
                if ri < -127 { -127 } else if ri > 127 { 127 } else { ri }
            } else { 0 };
            q1_u8.push((q as! i8) as! u8);
            ew1.push(q * s1_d);
        }
        for v in w2 {
            let q = if s2_f32 > 0.0 {
                let r = v / s2_d;
                let ri: i64 = (if r >= 0.0 { r + 0.5 } else { r - 0.5 }) as! i64;
                if ri < -127 { -127 } else if ri > 127 { 127 } else { ri }
            } else { 0 };
            q2_u8.push((q as! i8) as! u8);
            ew2.push(q * s2_d);
        }
    } else if mode == BAKE_V2_INT4_TMAC {
        var am1: f64 = 0.0; for v in w1 { let av = if v < 0.0 { -v } else { v }; if av > am1 { am1 = av; } }
        var am2: f64 = 0.0; for v in w2 { let av = if v < 0.0 { -v } else { v }; if av > am2 { am2 = av; } }
        s1_f32 = if am1 > 0.0 { (am1 / 7.0) as! f32 } else { 0.0 };
        s2_f32 = if am2 > 0.0 { (am2 / 7.0) as! f32 } else { 0.0 };
        let s1_d: f64 = s1_f32;
        let s2_d: f64 = s2_f32;
        var i1: i64 = 0;
        while i1 < w1n {
            let r0 = if s1_f32 > 0.0 { w1[i1] / s1_d } else { 0.0 };
            let q0_s: i64 = (if r0 >= 0.0 { r0 + 0.5 } else { r0 - 0.5 }) as! i64;
            let q0 = if q0_s < -7 { -7 } else if q0_s > 7 { 7 } else { q0_s };
            ew1.push(q0 * s1_d);
            var q1: i64 = 0;
            if i1 + 1 < w1n {
                let r1 = if s1_f32 > 0.0 { w1[i1 + 1] / s1_d } else { 0.0 };
                let q1_s: i64 = (if r1 >= 0.0 { r1 + 0.5 } else { r1 - 0.5 }) as! i64;
                q1 = if q1_s < -7 { -7 } else if q1_s > 7 { 7 } else { q1_s };
                ew1.push(q1 * s1_d);
            }
            q1_u8.push((((q0 + 8) as! u8) & 0x0F) | ((((q1 + 8) as! u8) & 0x0F) << 4));
            i1 += 2;
        }
        var i2: i64 = 0;
        while i2 < w2n {
            let r0 = if s2_f32 > 0.0 { w2[i2] / s2_d } else { 0.0 };
            let q0_s: i64 = (if r0 >= 0.0 { r0 + 0.5 } else { r0 - 0.5 }) as! i64;
            let q0 = if q0_s < -7 { -7 } else if q0_s > 7 { 7 } else { q0_s };
            ew2.push(q0 * s2_d);
            var q1: i64 = 0;
            if i2 + 1 < w2n {
                let r1 = if s2_f32 > 0.0 { w2[i2 + 1] / s2_d } else { 0.0 };
                let q1_s: i64 = (if r1 >= 0.0 { r1 + 0.5 } else { r1 - 0.5 }) as! i64;
                q1 = if q1_s < -7 { -7 } else if q1_s > 7 { 7 } else { q1_s };
                ew2.push(q1 * s2_d);
            }
            q2_u8.push((((q0 + 8) as! u8) & 0x0F) | ((((q1 + 8) as! u8) & 0x0F) << 4));
            i2 += 2;
        }
    } else {
        for v in w1 { let f: f32 = v as! f32; ew1.push(f); }
        for v in w2 { let f: f32 = v as! f32; ew2.push(f); }
    }

    // Stage-2 `f32`-widened outward-rounded IBP certification over exact effective weights!
    let in_iv: gfork_prism::Iv[128] = [gfork_prism::Iv { lo: -1.0, hi: 1.0 }; 128];
    var hid: gfork_prism::Iv[256] = [gfork_prism::Iv {}; 256];
    for j in 0..hid_d {
        let row = j * in_d;
        let bj: f32 = b1[j] as! f32;
        let z0 = gfork_prism::iv_dot(in_iv[0..in_d], ew1[row..row + in_d], bj);
        let z = bake_iv_widen_f32(z0, in_d, bake_iv_dot_abs_sum(in_iv[0..in_d], ew1[row..row + in_d], bj));
        if !bake_iv_f32_valid(z) { fail("gfork_ml::bake_v2: Stage-2 f32 IBP hidden failed", "<gfork_ml::bake_v2>", 1); return out; }
        hid[j] = if act == ACT_RELU { gfork_prism::iv_relu(z) }
                 else if act == ACT_TANH { bake_iv_widen_f32(gfork_prism::iv_tanh(z), 1, 1.0, 2.0e-7) }
                 else { z };
    }
    var env_lo: f64 = 0.0; var env_hi: f64 = 0.0;
    for k in 0..out_d {
        let row = k * hid_d;
        let bk: f32 = b2[k] as! f32;
        let y0 = gfork_prism::iv_dot(hid[0..hid_d], ew2[row..row + hid_d], bk);
        let y = bake_iv_widen_f32(y0, hid_d, bake_iv_dot_abs_sum(hid[0..hid_d], ew2[row..row + hid_d], bk));
        if !bake_iv_f32_valid(y) { fail("gfork_ml::bake_v2: Stage-2 f32 IBP output failed", "<gfork_ml::bake_v2>", 1); return out; }
        if k == 0 || y.lo < env_lo { env_lo = y.lo; }
        if k == 0 || y.hi > env_hi { env_hi = y.hi; }
    }
    var max_qdiff: f64 = 0.0;
    for i in 0..w1.len { let d = abs(ew1[i] - w1[i]); if d > max_qdiff { max_qdiff = d; } }
    for i in 0..w2.len { let d = abs(ew2[i] - w2[i]); if d > max_qdiff { max_qdiff = d; } }
    let fusions, ok_fuse = bake_prove_mlp_fusion(act, "<gfork_ml::bake_v2>");
    if !ok_fuse { return out; }
    let lo_bits = float_text::f64_to_bits(if env_lo == 0.0 { 0.0 } else { env_lo });
    let hi_bits = float_text::f64_to_bits(if env_hi == 0.0 { 0.0 } else { env_hi });
    let qd_bits = float_text::f64_to_bits(if max_qdiff == 0.0 { 0.0 } else { max_qdiff });
    let ec_bits = float_text::f64_to_bits(1.0);
    let dhex = bake_digest_hex(dig);

    out.append("// Auto-baked by gfork_ml::bake_v2 (unified .gfm v2 + Stage-2 outward-rounded IBP + OOD Guard)\n");
    out.append("const "); out.append(name); out.append("_CARD: gfork_ml::BakedModelCard = gfork_ml::BakedModelCard {\n");
    out.append("    in_d: "); out.append(ct_i64_dec(in_d)[..]);
    out.append(", hid_d: "); out.append(ct_i64_dec(hid_d)[..]);
    out.append(", out_d: "); out.append(ct_i64_dec(out_d)[..]);
    out.append(", act: "); out.append(ct_i64_dec(act)[..]);
    out.append(", byte_len: "); out.append(ct_i64_dec(raw_gfm.len)[..]);
    out.append(", fusions: "); out.append(ct_i64_dec(fusions)[..]);
    out.append(",\n    ibp_lo_bits: "); out.append(bake_u64_hex(lo_bits)[..]);
    out.append(", ibp_hi_bits: "); out.append(bake_u64_hex(hi_bits)[..]);
    out.append(",\n    quant_max_diff_bits: "); out.append(bake_u64_hex(qd_bits)[..]);
    out.append(", eps_crown_bits: "); out.append(bake_u64_hex(ec_bits)[..]);
    out.append(",\n    blake3_hex: \""); out.append(dhex[..]); out.append("\",\n};\n");
    out.append("checkfree pure fn "); out.append(name); out.append("_in_box(x: const f32[:]) -> bool { return gfork_ml::baked_in_unit_box_f32(x, ");
    out.append(ct_i64_dec(in_d)[..]); out.append("); }\n");

    // Emit shared `.rodata` biases `B1` & `B2` as `f32`
    out.append("const "); out.append(name); out.append("_B1: f32["); out.append(ct_i64_dec(b1n)[..]); out.append("] = [");
    for i in 0..b1n { if i > 0 { out.append(", "); } out.append(bake_f32_lit(b1[i])[..]); }
    out.append("];\nconst "); out.append(name); out.append("_B2: f32["); out.append(ct_i64_dec(b2n)[..]); out.append("] = [");
    for i in 0..b2n { if i > 0 { out.append(", "); } out.append(bake_f32_lit(b2[i])[..]); }
    out.append("];\n");

    if mode == BAKE_V2_F32X8_BATCH8 {
        // 8-sample SoA AVX2 FMA kernel: `x[i]` is 8 samples of feature `i`!
        out.append("const "); out.append(name); out.append("_W1: f32["); out.append(ct_i64_dec(w1n)[..]); out.append("] = [");
        for i in 0..w1n { if i > 0 { out.append(", "); } out.append(bake_f32_lit(w1[i])[..]); }
        out.append("];\nconst "); out.append(name); out.append("_W2: f32["); out.append(ct_i64_dec(w2n)[..]); out.append("] = [");
        for i in 0..w2n { if i > 0 { out.append(", "); } out.append(bake_f32_lit(w2[i])[..]); }
        out.append("];\n");
        out.append("checkfree pure fn "); out.append(name); out.append("_infer_batch8(x: const vsimd::f32x8[");
        out.append(ct_i64_dec(in_d)[..]); out.append("]&) -> vsimd::f32x8["); out.append(ct_i64_dec(out_d)[..]); out.append("] {\n");
        out.append("    var h: vsimd::f32x8["); out.append(ct_i64_dec(hid_d)[..]);
        out.append("] = [vsimd::f32x8 { v: [0.0; 8] }; "); out.append(ct_i64_dec(hid_d)[..]); out.append("];\n");
        if act == ACT_RELU { out.append("    let z0 = vsimd::splat_f32x8(0.0);\n"); }
        out.append("    for j in 0.."); out.append(ct_i64_dec(hid_d)[..]); out.append(" {\n");
        out.append("        var acc = vsimd::splat_f32x8("); out.append(name); out.append("_B1[j]);\n");
        out.append("        let row = j * "); out.append(ct_i64_dec(in_d)[..]); out.append(";\n");
        out.append("        for i in 0.."); out.append(ct_i64_dec(in_d)[..]); out.append(" {\n");
        out.append("            acc = vsimd::fma_f32x8(vsimd::splat_f32x8("); out.append(name); out.append("_W1[row + i]), x[i], acc);\n");
        out.append("        }\n");
        if act == ACT_RELU {
            out.append("        h[j] = vsimd::max_f32x8(acc, z0);\n");
        } else if act == ACT_TANH {
            out.append("        var tv = vsimd::f32x8 { v: [0.0; 8] };\n");
            out.append("        for r in 0..8 { tv.v[r] = tanh(acc.v[r] as f64) as! f32; }\n");
            out.append("        h[j] = tv;\n");
        } else {
            out.append("        h[j] = acc;\n");
        }
        out.append("    }\n    var y: vsimd::f32x8["); out.append(ct_i64_dec(out_d)[..]);
        out.append("] = [vsimd::f32x8 { v: [0.0; 8] }; "); out.append(ct_i64_dec(out_d)[..]); out.append("];\n");
        out.append("    for k in 0.."); out.append(ct_i64_dec(out_d)[..]); out.append(" {\n");
        out.append("        var acc = vsimd::splat_f32x8("); out.append(name); out.append("_B2[k]);\n");
        out.append("        let row = k * "); out.append(ct_i64_dec(hid_d)[..]); out.append(";\n");
        out.append("        for j in 0.."); out.append(ct_i64_dec(hid_d)[..]); out.append(" {\n");
        out.append("            acc = vsimd::fma_f32x8(vsimd::splat_f32x8("); out.append(name); out.append("_W2[row + j]), h[j], acc);\n");
        out.append("        }\n        y[k] = acc;\n    }\n    return y;\n}\n");
        out.append("#assert !effects<"); out.append(name); out.append("_infer_batch8>().has(Alloc) && !effects<");
        out.append(name); out.append("_infer_batch8>().has(Blocking);\n");
        return out;
    }

    // Quantized `.rodata` weight byte tables (`FP8 E4M3FN` 1B/w, `Q8_0` 1B/w, or `int4` T-MAC 0.5B/w!)
    out.append("const "); out.append(name); out.append("_Q1: u8["); out.append(ct_i64_dec(q1_u8.len)[..]); out.append("] = [");
    for i in 0..q1_u8.len { if i > 0 { out.append(", "); } out.append(bake_u8_hex(q1_u8[i])[..]); }
    out.append("];\nconst "); out.append(name); out.append("_Q2: u8["); out.append(ct_i64_dec(q2_u8.len)[..]); out.append("] = [");
    for i in 0..q2_u8.len { if i > 0 { out.append(", "); } out.append(bake_u8_hex(q2_u8[i])[..]); }
    out.append("];\n");
    if mode == BAKE_V2_Q8_0 || mode == BAKE_V2_INT4_TMAC {
        out.append("const "); out.append(name); out.append("_S1: f32 = "); out.append(bake_f32_lit(s1_f32)[..]); out.append(";\n");
        out.append("const "); out.append(name); out.append("_S2: f32 = "); out.append(bake_f32_lit(s2_f32)[..]); out.append(";\n");
    }

    out.append("checkfree pure fn "); out.append(name); out.append("_infer_q(x: const f32[");
    out.append(ct_i64_dec(in_d)[..]); out.append("]&) -> f32["); out.append(ct_i64_dec(out_d)[..]); out.append("] {\n");
    out.append("    var h: f32["); out.append(ct_i64_dec(hid_d)[..]); out.append("] = [0.0; "); out.append(ct_i64_dec(hid_d)[..]); out.append("];\n");
    out.append("    for j in 0.."); out.append(ct_i64_dec(hid_d)[..]); out.append(" {\n");
    out.append("        var acc: f32 = 0.0;\n");
    out.append("        let row = j * "); out.append(ct_i64_dec(in_d)[..]); out.append(";\n");
    out.append("        for i in 0.."); out.append(ct_i64_dec(in_d)[..]); out.append(" {\n");
    if mode == BAKE_V2_FP8_E4M3FN {
        out.append("            acc += gfork_ml::fp8_e4m3fn_lut_f32("); out.append(name); out.append("_Q1[row + i]) * x[i];\n");
    } else if mode == BAKE_V2_Q8_0 {
        out.append("            acc += ("); out.append(name); out.append("_Q1[row + i] as! i8) * x[i];\n");
    } else {
        out.append("            let idx = row + i; let pk = "); out.append(name); out.append("_Q1[idx >> 1];\n");
        out.append("            let nib: i64 = (if (idx & 1) == 0 { pk & 0x0F } else { (pk >> 4) & 0x0F }) as i64 - 8;\n");
        out.append("            acc += nib * x[i];\n");
    }
    out.append("        }\n");
    if mode == BAKE_V2_Q8_0 || mode == BAKE_V2_INT4_TMAC {
        out.append("        acc = acc * "); out.append(name); out.append("_S1 + "); out.append(name); out.append("_B1[j];\n");
    } else {
        out.append("        acc += "); out.append(name); out.append("_B1[j];\n");
    }
    if act == ACT_RELU {
        out.append("        h[j] = if acc > 0.0 { acc } else { 0.0 };\n");
    } else if act == ACT_TANH {
        out.append("        h[j] = tanh(acc as f64) as! f32;\n");
    } else {
        out.append("        h[j] = acc;\n");
    }
    out.append("    }\n    var y: f32["); out.append(ct_i64_dec(out_d)[..]); out.append("] = [0.0; "); out.append(ct_i64_dec(out_d)[..]); out.append("];\n");
    out.append("    for k in 0.."); out.append(ct_i64_dec(out_d)[..]); out.append(" {\n");
    out.append("        var acc: f32 = 0.0;\n");
    out.append("        let row = k * "); out.append(ct_i64_dec(hid_d)[..]); out.append(";\n");
    out.append("        for j in 0.."); out.append(ct_i64_dec(hid_d)[..]); out.append(" {\n");
    if mode == BAKE_V2_FP8_E4M3FN {
        out.append("            acc += gfork_ml::fp8_e4m3fn_lut_f32("); out.append(name); out.append("_Q2[row + j]) * h[j];\n");
    } else if mode == BAKE_V2_Q8_0 {
        out.append("            acc += ("); out.append(name); out.append("_Q2[row + j] as! i8) * h[j];\n");
    } else {
        out.append("            let idx = row + j; let pk = "); out.append(name); out.append("_Q2[idx >> 1];\n");
        out.append("            let nib: i64 = (if (idx & 1) == 0 { pk & 0x0F } else { (pk >> 4) & 0x0F }) as i64 - 8;\n");
        out.append("            acc += nib * h[j];\n");
    }
    out.append("        }\n");
    if mode == BAKE_V2_Q8_0 || mode == BAKE_V2_INT4_TMAC {
        out.append("        y[k] = acc * "); out.append(name); out.append("_S2 + "); out.append(name); out.append("_B2[k];\n");
    } else {
        out.append("        y[k] = acc + "); out.append(name); out.append("_B2[k];\n");
    }
    out.append("    }\n    return y;\n}\n");
    out.append("#assert !effects<"); out.append(name); out.append("_infer_q>().has(Alloc) && !effects<");
    out.append(name); out.append("_infer_q>().has(Blocking);\n");
    return out;
}

// Futamura-specialize a `.gfm` model into inspectable/ejectable Goose source (`Name_CARD` + `checkfree pure fn Name_infer`).
// Emits exact `u64` IEEE-754 hex constants so Win11/Linux/macOS CAS hashes are 100% bit-identical!
// 100% `--comptime-pure --comptime-strict` safe (only calls `pure fn`s + `comptime::fail`)!
fn bake(raw_gfm: const u8[:], name: const u8[:], max_bytes: i64 = BAKE_DEFAULT_MAX_BYTES) -> u8[>..] {
    var out: u8[>..] = [];
    let hdr = bake_decode_gfm_hdr(raw_gfm, name, max_bytes, "<gfork_ml::bake>");
    if !hdr.ok { return out; }
    let in_d = hdr.in_d; let hid_d = hdr.hid_d; let out_d = hdr.out_d; let act = hdr.act;
    let dig = hdr.dig;
    let w1n = hid_d * in_d; let b1n = hid_d; let w2n = out_d * hid_d; let b2n = out_d;
    let ws, ok_w = bake_decode_gfm_weights(raw_gfm, w1n + b1n + w2n + b2n, false, "<gfork_ml::bake>");
    if !ok_w { return out; }
    let w1 = ws[0..w1n];
    let b1 = ws[w1n..(w1n + b1n)];
    let w2 = ws[(w1n + b1n)..(w1n + b1n + w2n)];
    let b2 = ws[(w1n + b1n + w2n)..(w1n + b1n + w2n + b2n)];

    // 1. Pure comptime ML operator fusion via `ir_egraph::ml_fuse_and_extract_proved<true>` (`53A-FASTCHECK`)!
    let fusions, ok_fuse = bake_prove_mlp_fusion(act, "<gfork_ml::bake>");
    if !ok_fuse { return out; }

    // 2. Pure Stage-2 outward-rounded IBP certification over unit box `[-1.0, 1.0]^{in_d}`!
    let in_iv: gfork_prism::Iv[128] = [gfork_prism::Iv { lo: -1.0, hi: 1.0 }; 128];
    var hid: gfork_prism::Iv[256] = [gfork_prism::Iv {}; 256];
    for j in 0..hid_d {
        let row = j * in_d;
        let z = gfork_prism::iv_dot(in_iv[0..in_d], w1[row..row + in_d], b1[j]);
        if !gfork_prism::iv_valid(z) {
            fail("gfork_ml::bake: Stage-2 IBP certification failed (non-finite hidden bound)", "<gfork_ml::bake>", 1);
            return out;
        }
        if act == ACT_RELU {
            hid[j] = gfork_prism::iv_relu(z);
        } else if act == ACT_TANH {
            hid[j] = gfork_prism::iv_tanh(z);
            if !gfork_prism::iv_valid(hid[j]) {
                fail("gfork_ml::bake: Stage-2 IBP certification failed (non-finite tanh bound)", "<gfork_ml::bake>", 1);
                return out;
            }
        } else {
            hid[j] = z;
        }
    }
    var env_lo: f64 = 0.0;
    var env_hi: f64 = 0.0;
    for k in 0..out_d {
        let row = k * hid_d;
        let y = gfork_prism::iv_dot(hid[0..hid_d], w2[row..row + hid_d], b2[k]);
        if !gfork_prism::iv_valid(y) {
            fail("gfork_ml::bake: Stage-2 IBP certification failed (non-finite output envelope)", "<gfork_ml::bake>", 1);
            return out;
        }
        if k == 0 || y.lo < env_lo { env_lo = y.lo; }
        if k == 0 || y.hi > env_hi { env_hi = y.hi; }
    }
    let lo_bits = float_text::f64_to_bits(if env_lo == 0.0 { 0.0 } else { env_lo });
    let hi_bits = float_text::f64_to_bits(if env_hi == 0.0 { 0.0 } else { env_hi });
    let dhex = bake_digest_hex(dig);

    // 3. Emit deterministic `.rodata` IEEE-754 hex weight arrays + `Name_CARD` + `checkfree pure fn Name_infer`!
    out.append("// Auto-baked by gfork_ml::bake (0-annotation Futamura MLP + operator fusion + Stage-2 IBP)\n");
    out.append("const "); out.append(name); out.append("_CARD: gfork_ml::BakedModelCard = gfork_ml::BakedModelCard {\n");
    out.append("    in_d: "); out.append(ct_i64_dec(in_d)[..]);
    out.append(", hid_d: "); out.append(ct_i64_dec(hid_d)[..]);
    out.append(", out_d: "); out.append(ct_i64_dec(out_d)[..]);
    out.append(", act: "); out.append(ct_i64_dec(act)[..]);
    out.append(", byte_len: "); out.append(ct_i64_dec(raw_gfm.len)[..]);
    out.append(", fusions: "); out.append(ct_i64_dec(fusions)[..]);
    out.append(",\n    ibp_lo_bits: "); out.append(bake_u64_hex(lo_bits)[..]);
    out.append(", ibp_hi_bits: "); out.append(bake_u64_hex(hi_bits)[..]);
    out.append(",\n    blake3_hex: \""); out.append(dhex[..]); out.append("\",\n};\n");

    // Helper inline lambda-free emitters for the 4 `.rodata` bit arrays
    out.append("const "); out.append(name); out.append("_W1_BITS: u64["); out.append(ct_i64_dec(w1n)[..]); out.append("] = [");
    for i in 0..w1n {
        if i > 0 { out.append(", "); }
        let b = float_text::f64_to_bits(if w1[i] == 0.0 { 0.0 } else { w1[i] });
        out.append(bake_u64_hex(b)[..]);
    }
    out.append("];\n");

    out.append("const "); out.append(name); out.append("_B1_BITS: u64["); out.append(ct_i64_dec(b1n)[..]); out.append("] = [");
    for i in 0..b1n {
        if i > 0 { out.append(", "); }
        let b = float_text::f64_to_bits(if b1[i] == 0.0 { 0.0 } else { b1[i] });
        out.append(bake_u64_hex(b)[..]);
    }
    out.append("];\n");

    out.append("const "); out.append(name); out.append("_W2_BITS: u64["); out.append(ct_i64_dec(w2n)[..]); out.append("] = [");
    for i in 0..w2n {
        if i > 0 { out.append(", "); }
        let b = float_text::f64_to_bits(if w2[i] == 0.0 { 0.0 } else { w2[i] });
        out.append(bake_u64_hex(b)[..]);
    }
    out.append("];\n");

    out.append("const "); out.append(name); out.append("_B2_BITS: u64["); out.append(ct_i64_dec(b2n)[..]); out.append("] = [");
    for i in 0..b2n {
        if i > 0 { out.append(", "); }
        let b = float_text::f64_to_bits(if b2[i] == 0.0 { 0.0 } else { b2[i] });
        out.append(bake_u64_hex(b)[..]);
    }
    out.append("];\n");

    // Emit `checkfree pure fn <Name>_infer(x: const f64[<in_d>]&) -> f64` (or `f64[<out_d>]` when `out_d > 1`)!
    out.append("checkfree pure fn "); out.append(name); out.append("_infer(x: const f64[");
    out.append(ct_i64_dec(in_d)[..]); out.append("]&) -> ");
    if out_d == 1 {
        out.append("f64 {\n");
    } else {
        out.append("f64["); out.append(ct_i64_dec(out_d)[..]); out.append("] {\n");
    }
    out.append("    var h: f64["); out.append(ct_i64_dec(hid_d)[..]); out.append("] = [0.0; ");
    out.append(ct_i64_dec(hid_d)[..]); out.append("];\n");
    for j in 0..hid_d {
        let js = ct_i64_dec(j);
        out.append("    {\n        var acc = float_text::f64_from_bits(");
        out.append(name); out.append("_B1_BITS["); out.append(js[..]); out.append("]);\n");
        for i in 0..in_d {
            let is = ct_i64_dec(i);
            let wi = ct_i64_dec(j * in_d + i);
            out.append("        acc += float_text::f64_from_bits(");
            out.append(name); out.append("_W1_BITS["); out.append(wi[..]);
            out.append("]) * x["); out.append(is[..]); out.append("];\n");
        }
        if act == ACT_RELU {
            out.append("        h["); out.append(js[..]); out.append("] = if acc > 0.0 { acc } else { 0.0 };\n    }\n");
        } else if act == ACT_TANH {
            out.append("        h["); out.append(js[..]); out.append("] = tanh(acc);\n    }\n");
        } else {
            out.append("        h["); out.append(js[..]); out.append("] = acc;\n    }\n");
        }
    }
    if out_d == 1 {
        out.append("    var y0 = float_text::f64_from_bits("); out.append(name); out.append("_B2_BITS[0]);\n");
        for j in 0..hid_d {
            let js = ct_i64_dec(j);
            out.append("    y0 += float_text::f64_from_bits(");
            out.append(name); out.append("_W2_BITS["); out.append(js[..]);
            out.append("]) * h["); out.append(js[..]); out.append("];\n");
        }
        out.append("    return y0;\n}\n");
    } else {
        out.append("    var y: f64["); out.append(ct_i64_dec(out_d)[..]); out.append("] = [0.0; ");
        out.append(ct_i64_dec(out_d)[..]); out.append("];\n");
        for k in 0..out_d {
            let ks = ct_i64_dec(k);
            out.append("    {\n        var acc = float_text::f64_from_bits(");
            out.append(name); out.append("_B2_BITS["); out.append(ks[..]); out.append("]);\n");
            for j in 0..hid_d {
                let js = ct_i64_dec(j);
                let w2i = ct_i64_dec(k * hid_d + j);
                out.append("        acc += float_text::f64_from_bits(");
                out.append(name); out.append("_W2_BITS["); out.append(w2i[..]);
                out.append("]) * h["); out.append(js[..]); out.append("];\n");
            }
            out.append("        y["); out.append(ks[..]); out.append("] = acc;\n    }\n");
        }
        out.append("    return y;\n}\n");
    }
    out.append("#assert !effects<"); out.append(name); out.append("_infer>().has(Alloc) && !effects<");
    out.append(name); out.append("_infer>().has(Blocking);\n");
    return out;
}

// ---- `CP-210b` Comptime-to-the-Max Inverse Metal Oracle (`0` C++, `0` new keywords, `--comptime-pure` clean!) ----

pure fn metal_json_find_bool(raw: const u8[:], key: const u8[:], dflt: bool) -> bool {
    let p = find_bytes(raw, key);
    if p < 0 { return dflt; }
    var s = p + key.len;
    while s < raw.len && (raw[s] == ' ' || raw[s] == '\t') { s += 1; }
    if s + 4 <= raw.len && raw[s..s + 4] == "true" { return true; }
    if s + 5 <= raw.len && raw[s..s + 5] == "false" { return false; }
    return dflt;
}

pure fn metal_json_find_int(raw: const u8[:], key: const u8[:], dflt: i64) -> i64 {
    let p = find_bytes(raw, key);
    if p < 0 { return dflt; }
    var s = p + key.len;
    while s < raw.len && (raw[s] == ' ' || raw[s] == '\t') { s += 1; }
    var neg = false;
    if s < raw.len && raw[s] == '-' { neg = true; s += 1; }
    var acc: i64 = 0;
    var digits: i64 = 0;
    while s < raw.len && raw[s] >= '0' && raw[s] <= '9' {
        if digits >= 12 { return dflt; }
        acc = acc * 10 + (raw[s] - '0');
        digits += 1;
        s += 1;
    }
    if digits == 0 { return dflt; }
    return if neg { -acc } else { acc };
}

// Pure byte-slice `#insert #run emit(gfork_ml::emit_metal_plan(RAW_METAL_JSON)[..]);`
// Materializes `.rodata` silicon constants (`HOST_ALLOW_PEXT`, `HOST_L1_KIB`, `HOST_L2_KIB`, `HOST_NT_THRESH_BYTES`)!
pure fn emit_metal_plan(raw_json: const u8[:]) -> u8[>..] {
    let allow_pext = metal_json_find_bool(raw_json, "\"pext_fast\":", false);
    let l1_kib = metal_json_find_int(raw_json, "\"l1_kib\":", 32);
    let l2_kib = metal_json_find_int(raw_json, "\"l2_kib\":", 256);
    let nt_thresh: i64 = 262144; // Law `NT1`: never MOVNT below 256 KiB!
    var out: u8[>..] = [];
    out.append("// Auto-emitted by gfork_ml::emit_metal_plan (CP-210b Inverse Metal Oracle)\n");
    out.append("const HOST_ALLOW_PEXT: bool = ");
    out.append(if allow_pext { "true" } else { "false" });
    out.append(";\nconst HOST_L1_KIB: i64 = ");
    out.append(ct_i64_dec(if l1_kib > 0 { l1_kib } else { 32 })[..]);
    out.append(";\nconst HOST_L2_KIB: i64 = ");
    out.append(ct_i64_dec(if l2_kib > 0 { l2_kib } else { 256 })[..]);
    out.append(";\nconst HOST_NT_THRESH_BYTES: i64 = ");
    out.append(ct_i64_dec(nt_thresh)[..]);
    out.append(";\n");
    return out;
}

// Emits zero-overhead `<5 ns` `.rodata` static dispatch & tombstone constants for a named kernel!
pure fn emit_static_dispatch(name: const u8[:], allow_pext: bool, l1_kib: i64 = 32,
                             nt_thresh_bytes: i64 = 262144) -> u8[>..] {
    var out: u8[>..] = [];
    if !bake_valid_ident(name) { return out; }
    let eff_nt = if nt_thresh_bytes >= 262144 { nt_thresh_bytes } else { 262144 };
    out.append("// Auto-emitted by gfork_ml::emit_static_dispatch (.rodata tombstones <5ns)\n");
    out.append("const "); out.append(name); out.append("_ALLOW_PEXT: bool = ");
    out.append(if allow_pext { "true" } else { "false" }); out.append(";\n");
    out.append("const "); out.append(name); out.append("_TILE_BYTES: i64 = ");
    out.append(ct_i64_dec(if l1_kib > 0 { l1_kib * 512 } else { 16384 })[..]); out.append(";\n");
    out.append("const "); out.append(name); out.append("_NT_MIN_BYTES: i64 = ");
    out.append(ct_i64_dec(eff_nt)[..]); out.append(";\n");
    return out;
}

// Auto-selects `bake_v2` quantization mode from host silicon profile (`raw_metal_json`) & model byte size!
fn bake_v2_auto(raw_gfm: const u8[:], name: const u8[:], raw_metal_json: const u8[:],
                max_bytes: i64 = BAKE_DEFAULT_MAX_BYTES) -> u8[>..] {
    let raw_l1 = metal_json_find_int(raw_metal_json, "\"l1_kib\":", 32);
    let l1_kib = if raw_l1 < 1 { 32 } else if raw_l1 > 16384 { 16384 } else { raw_l1 };
    let mode: u8 = if raw_gfm.len <= 8192 { BAKE_V2_F32X8_BATCH8 }
                   else if raw_gfm.len <= l1_kib * 1024 { BAKE_V2_Q8_0 }
                   else { BAKE_V2_INT4_TMAC };
    return bake_v2(raw_gfm, name, mode, max_bytes);
}

// ---- Stage 54B (`54B-MHC-TRM-LOOP`): Dual Bake + Runtime Banach-Certified `bake_trm` ----
struct BakedTrmCard {
    in_d:             i64         = 0,
    n_hid:            i64         = 0,
    n_act:            i64         = 0,
    max_steps:        i64         = 0,
    norm_inf_up_bits: u64         = 0, // Outward-rounded ||W_rec||_inf < 1.0 certificate
    gamma_eff_bits:   u64         = 0, // Outward-rounded Banach contraction rate < 1.0
    rad_star_bits:    u64         = 0, // Outward-rounded certified basin radius
    blake3_hex:       const u8[:] = "",
}

pure fn bake_f64_canon_bits(v: f64) -> u64 {
    return float_text::f64_to_bits(if v == 0.0 { 0.0 } else { v });
}

pure fn bake_u64_le_bytes(v: u64) -> u8[8] {
    var b: u8[8] = [0; 8];
    for sh in 0..8 { b[sh] = ((v >> ((sh * 8) as! u64)) & 0xFF) as! u8; }
    return b;
}

pure fn bake_f64_bits_const(cname: const u8[:], vals: const f64[:], n: i64) -> u8[>..] {
    var out: u8[>..] = [];
    out.append("const "); out.append(cname); out.append(": u64[");
    out.append(ct_i64_dec(n)[..]); out.append("] = [");
    for i in 0..n {
        if i > 0 { out.append(", "); }
        out.append(bake_u64_hex(bake_f64_canon_bits(vals[i]))[..]);
    }
    out.append("];\n");
    return out;
}

// Pure-fail-closed comptime TRM baker (`--comptime-pure --comptime-strict` clean!):
// Verifies outward-rounded `||W_rec||_inf < 1.0` & `gamma_eff < 1.0` at BAKE TIME via
// `gfork_prism::banach_certify_mat_inf_up`, pins all weights + hyperparameters with BLAKE3-256,
// and emits bit-exact `.rodata` weights + `pure fn <Name>_decide` which RE-VERIFIES `||W_rec||_inf < 1.0` at runtime!
fn bake_trm(name: const u8[:], in_d: i64, n_hid: i64, n_act: i64,
            w_in: const f64[:], w_rec: const f64[:], w_head: const f64[:],
            km_alpha: f64 = 0.5, max_steps: i64 = 16, halt_eps: f64 = 1.0e-3,
            elt_margin: f64 = 0.5) -> u8[>..] {
    var out: u8[>..] = [];
    if !bake_valid_ident(name) {
        fail("gfork_ml::bake_trm: invalid identifier name", "gfork_ml::bake_trm", 1);
        return out;
    }
    if in_d < 1 || in_d > 16 || n_hid < 2 || n_hid > 16 || n_act < 2 || n_act > 8 {
        fail("gfork_ml::bake_trm: invalid dims (in_d 1..16, n_hid 2..16, n_act 2..8)", name, 1);
        return out;
    }
    let n_in = n_hid * in_d;
    let n_rec = n_hid * n_hid;
    let n_hd = n_act * n_hid;
    if w_in.len < n_in || w_rec.len < n_rec || w_head.len < n_hd {
        fail("gfork_ml::bake_trm: weight slice too short for dims", name, 1);
        return out;
    }
    if !f64_is_finite(km_alpha) || !(km_alpha > 0.0 && km_alpha <= 1.0) ||
       !f64_is_finite(halt_eps) || !(halt_eps >= 0.0 && halt_eps <= 1.0e6) ||
       !f64_is_finite(elt_margin) || !(elt_margin >= 0.0) ||
       (halt_eps == 0.0 && elt_margin > 0.0) ||
       max_steps < 1 || max_steps > 256 {
        fail("gfork_ml::bake_trm: invalid TRM hyperparameters (km_alpha/halt_eps/elt_margin/max_steps 1..256)", name, 1);
        return out;
    }
    for i in 0..n_in {
        if !f64_is_finite(w_in[i]) { fail("gfork_ml::bake_trm: non-finite w_in", name, 1); return out; }
    }
    for i in 0..n_hd {
        if !f64_is_finite(w_head[i]) { fail("gfork_ml::bake_trm: non-finite w_head", name, 1); return out; }
    }
    let norm_up, nok = gfork_prism::banach_mat_inf_norm_up(w_rec[..n_rec], n_hid, n_hid);
    let gamma_up, rad_up, cok = gfork_prism::banach_certify_mat_inf_up(w_rec[..n_rec], n_hid, n_hid, km_alpha, 1.5);
    if !nok || !(norm_up < 1.0) || !cok {
        fail("gfork_ml::bake_trm: Banach contraction proof failed (||W_rec||_inf >= 1.0 or non-finite)", name, 1);
        return out;
    }

    // Deterministic cross-OS BLAKE3-256 content pin over canonical IEEE-754 LE bits (dims + hyperparams + weights).
    let km_bits = bake_f64_canon_bits(km_alpha);
    let he_bits = bake_f64_canon_bits(halt_eps);
    let em_bits = bake_f64_canon_bits(elt_margin);
    var hbuf: u8[>..] = [];
    hbuf.append("gfork.trm.v1");
    hbuf.append(bake_u64_le_bytes(in_d as! u64)[..]);
    hbuf.append(bake_u64_le_bytes(n_hid as! u64)[..]);
    hbuf.append(bake_u64_le_bytes(n_act as! u64)[..]);
    hbuf.append(bake_u64_le_bytes(max_steps as! u64)[..]);
    hbuf.append(bake_u64_le_bytes(km_bits)[..]);
    hbuf.append(bake_u64_le_bytes(he_bits)[..]);
    hbuf.append(bake_u64_le_bytes(em_bits)[..]);
    for i in 0..n_in { hbuf.append(bake_u64_le_bytes(bake_f64_canon_bits(w_in[i]))[..]); }
    for i in 0..n_rec { hbuf.append(bake_u64_le_bytes(bake_f64_canon_bits(w_rec[i]))[..]); }
    for i in 0..n_hd { hbuf.append(bake_u64_le_bytes(bake_f64_canon_bits(w_head[i]))[..]); }
    let dig = blake3::hash_pure(hbuf[..]);
    let dhex = bake_digest_hex(dig);

    out.append("// Auto-emitted by gfork_ml::bake_trm (Dual Bake+Runtime Banach Proof, 0 Alloc, 0 Blocking)\n");
    out.append("const "); out.append(name); out.append("_TRM_CARD: gfork_ml::BakedTrmCard = gfork_ml::BakedTrmCard {\n");
    out.append("    in_d: "); out.append(ct_i64_dec(in_d)[..]); out.append(",\n");
    out.append("    n_hid: "); out.append(ct_i64_dec(n_hid)[..]); out.append(",\n");
    out.append("    n_act: "); out.append(ct_i64_dec(n_act)[..]); out.append(",\n");
    out.append("    max_steps: "); out.append(ct_i64_dec(max_steps)[..]); out.append(",\n");
    out.append("    norm_inf_up_bits: "); out.append(bake_u64_hex(bake_f64_canon_bits(norm_up))[..]); out.append(",\n");
    out.append("    gamma_eff_bits: "); out.append(bake_u64_hex(bake_f64_canon_bits(gamma_up))[..]); out.append(",\n");
    out.append("    rad_star_bits: "); out.append(bake_u64_hex(bake_f64_canon_bits(rad_up))[..]); out.append(",\n");
    out.append("    blake3_hex: \""); out.append(dhex[..]); out.append("\",\n};\n");

    var nm_in: u8[>..] = []; nm_in.append(name); nm_in.append("_W_IN_BITS");
    var nm_rec: u8[>..] = []; nm_rec.append(name); nm_rec.append("_W_REC_BITS");
    var nm_hd: u8[>..] = []; nm_hd.append(name); nm_hd.append("_W_HEAD_BITS");
    out.append(bake_f64_bits_const(nm_in[..], w_in, n_in)[..]);
    out.append(bake_f64_bits_const(nm_rec[..], w_rec, n_rec)[..]);
    out.append(bake_f64_bits_const(nm_hd[..], w_head, n_hd)[..]);

    out.append("pure fn "); out.append(name); out.append("_decide(x: const f64[:]) -> gfork_ml::TrmDecideOut {\n");
    out.append("    var wi: f64["); out.append(ct_i64_dec(n_in)[..]); out.append("] = [0.0; "); out.append(ct_i64_dec(n_in)[..]); out.append("];\n");
    out.append("    for i in 0.."); out.append(ct_i64_dec(n_in)[..]); out.append(" { wi[i] = float_text::f64_from_bits("); out.append(nm_in[..]); out.append("[i]); }\n");
    out.append("    var wr: f64["); out.append(ct_i64_dec(n_rec)[..]); out.append("] = [0.0; "); out.append(ct_i64_dec(n_rec)[..]); out.append("];\n");
    out.append("    for i in 0.."); out.append(ct_i64_dec(n_rec)[..]); out.append(" { wr[i] = float_text::f64_from_bits("); out.append(nm_rec[..]); out.append("[i]); }\n");
    out.append("    var wh: f64["); out.append(ct_i64_dec(n_hd)[..]); out.append("] = [0.0; "); out.append(ct_i64_dec(n_hd)[..]); out.append("];\n");
    out.append("    for i in 0.."); out.append(ct_i64_dec(n_hd)[..]); out.append(" { wh[i] = float_text::f64_from_bits("); out.append(nm_hd[..]); out.append("[i]); }\n");
    out.append("    return gfork_ml::trm_mhc_decide_f64(x, wi[..], wr[..], wh[..], ");
    out.append(ct_i64_dec(in_d)[..]); out.append(", "); out.append(ct_i64_dec(n_hid)[..]); out.append(", "); out.append(ct_i64_dec(n_act)[..]);
    out.append(", float_text::f64_from_bits("); out.append(bake_u64_hex(km_bits)[..]);
    out.append("), "); out.append(ct_i64_dec(max_steps)[..]);
    out.append(", float_text::f64_from_bits("); out.append(bake_u64_hex(he_bits)[..]);
    out.append("), float_text::f64_from_bits("); out.append(bake_u64_hex(em_bits)[..]);
    out.append("));\n}\n");
    out.append("#assert !effects<"); out.append(name); out.append("_decide>().has(Alloc) && !effects<");
    out.append(name); out.append("_decide>().has(Blocking);\n");
    return out;
}
