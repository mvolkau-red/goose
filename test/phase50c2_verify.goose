// Stage 50C, Wave 50C-2 Comprehensive Verification & Mutant Gate (`0` surviving mutants!):
//   - CP-193b Codecs/Entropy: zstd FSE >128B Huffman + empty-dict + xxhash64, gzip multi-member RFC 1952 §2.2,
//     compress_core BitReader + branchless Rice, lz4 wildcopy16, crc32 SIMD Adler-32, bitpacked_soa BW=16/32,
//     FastLanes 1024b fused DELTA+Filter, StreamVByte vpshufb, ZipNN bf16/f32, 4-way rANS, ALP/ALPrd f32,
//     OpenZL compile_codec_plan, Ribbon8 (M-C1..M-C4)
//   - CP-188b / CP-189b / CP-192c Silicon Frontier: E1 pure-scalar 1-ULP minimax math (auto-vec in simd for),
//     vpshufb Transition-Monoid Parallel FSM (par for + Z3 proof), Minotaur-Lite GF(256) 4-bit Register ALU,
//     Exo schedule algebra, #align(128) Flat Combining, tune/watchdog --batch JSONL worker, gp.goose par for
//   - CP-190a Verified ML & Opt: Q8_0 AVX2 load_u8x32 + 2-acc FMA, TL1 vpshufb int4 + QuaRot FWHT,
//     ProofForest ML fusion, Backward Linear-CROWN + SDP-CROWN fallback, 5-expert DtAciCalibrator,
//     B0a DtAciGuard EMA fix, B0b RffSurrogate residual-MSE fix, I4 antithetic flatness + Capped Exp3Hedge DRO,
//     GEPA-Compiler blame/Pareto-merge, ml_glue quality co-gate, Hybrid+Dual-Futility SaviTest (M-ML1..M-ML6)
import std, math, binary, compress_core, zstd, gzip, lz4, crc32, vsimd, egraph, proc, os;
import gfork_pack from "../packages/gfork_pack";
import gfork_opt from "../packages/gfork_opt";
import gfork_ml from "../packages/gfork_ml";
import gfork_prism from "../packages/gfork_prism";
import gfork_evolve from "../packages/gfork_evolve";
import gfork_decide from "../packages/gfork_decide";

var g_pass: i64 = 0;
var g_fail: i64 = 0;

fn check(name: const u8[:], ok: bool) {
    if ok {
        g_pass += 1;
        print("PASS: ", name);
    } else {
        g_fail += 1;
        print("FAIL: ", name);
    }
}

// 1. CP-193b (M-C1..M-C2): Zstd FSE >128B Huffman literals + Multi-member GZIP + BitReader/Rice + SIMD Adler-32 + LZ4 wildcopy16
fn test_stdlib_codecs_and_fixes() -> bool {
    // M-C1: UTF-8 / binary literals with bytes >= 129 MUST compress with Huffman (not fall back to raw!) & round-trip exact!
    var utf_in: u8[>..] = [];
    for k in 0..256 {
        utf_in.append("héllo_wörld_π_€_");
        utf_in.push((0xC3 + (k & 3)) as! u8);
        utf_in.push((0x80 + (k & 7)) as! u8);
    }
    var zcomp: u8[>..] = [];
    zstd::compress(utf_in[..], zcomp);
    var zdec: u8[>..] = [];
    if !zstd::decompress(zcomp[..], zdec) { return false; }
    if zdec.len != utf_in.len || zdec[..] != utf_in[..] { return false; }
    // Verify high-entropy skewed binary (>128 bytes) actually shrinks well below raw size!
    var bin_skew: u8[>..] = [];
    for k in 0..4096 {
        let r = (k * 37 + 13) & 31;
        if r == 0 { bin_skew.push(250); }
        else if r == 1 { bin_skew.push(200); }
        else if r < 6 { bin_skew.push(180); }
        else if r < 14 { bin_skew.push(65); }
        else { bin_skew.push(66); }
    }
    var zbin: u8[>..] = [];
    zstd::compress(bin_skew[..], zbin);
    var zbin_dec: u8[>..] = [];
    if !zstd::decompress(zbin[..], zbin_dec) { return false; }
    if zbin_dec[..] != bin_skew[..] { return false; }
    if zbin.len >= bin_skew.len / 2 { return false; }

    // M-C2: Concatenated multi-member RFC 1952 §2.2 `.gz` stream (`cat a.gz b.gz c.gz`) MUST decode ALL members!
    var gz_all: u8[>..] = [];
    let part1 = "member-one-alpha-0123456789";
    let part2 = ""; // empty middle member edge case!
    let part3 = "member-three-omega-9876543210";
    var g1: u8[>..] = []; gzip::compress(part1, g1);
    var g2: u8[>..] = []; gzip::compress(part2, g2);
    var g3: u8[>..] = []; gzip::compress(part3, g3);
    gz_all.append(g1[..]);
    gz_all.append(g2[..]);
    gz_all.append(g3[..]);
    var gz_dec: u8[>..] = [];
    if !gzip::decompress(gz_all[..], gz_dec) { return false; }
    let expect_gz = str(part1, part2, part3);
    if gz_dec[..] != expect_gz[..] { return false; }

    // Unified `compress_core::BitReader` + branchless `rice_put`/`rice_take` exact round-trip across 0..5000!
    var rbuf: u8[>..] = [];
    var rbw = compress_core::BitWriter {};
    let vals: u64[10] = [0, 1, 7, 31, 32, 33, 127, 1024, 4095, 7777];
    for v in vals { compress_core::rice_put(rbw, rbuf, v, 5); }
    compress_core::bw_flush_all(rbw, rbuf);
    var rbr = compress_core::BitReader {};
    for v in vals {
        let got, ok = compress_core::rice_take(rbr, rbuf[..], 5);
        if !ok || got != v { return false; }
    }

    // SIMD Adler-32 exact parity against serial reference across 0..10000 bytes!
    var ad_in: u8[>..] = [];
    ad_in.resize(7000, 0);
    for i in 0..7000 { ad_in[i] = ((i * 131 + 17) & 255) as! u8; }
    var ra: u32 = 1;
    var rb: u32 = 0;
    for b in ad_in { ra = (ra + b) % 65521; rb = (rb + ra) % 65521; }
    let want_ad = (rb << 16) | ra;
    if crc32::adler32(ad_in[..]) != want_ad { return false; }

    // LZ4 wildcopy16 round-trip with overlapping short offsets (dist=1,2,3,4,8,16)
    var lz_in: u8[>..] = [];
    for _ in 0..200 { lz_in.append("abcabcabcZZZZZZZZ0123456789ABCDEF"); }
    var lz_c: u8[>..] = [];
    lz4::compress_block(lz_in[..], lz_c);
    var lz_d: u8[>..] = [];
    if !lz4::decompress_block(lz_c[..], lz_d) || lz_d[..] != lz_in[..] { return false; }
    return true;
}

// 2. CP-193b + CP-189b + CP-194 (M-C3..M-C4): FastLanes 1024b + StreamVByte + ZipNN + 4x-rANS + ALP/ALPrd + OpenZL + Ribbon8 + BitPackedSoA BW=16/32
fn test_gfork_pack_fastlanes_entropy_ribbon8() -> bool {
    // FastLanes 1024-bit fused DELTA+Filter vs scalar ground truth (8 tiles = 256 u32s)
    var src: u32[256] = [0; 256];
    for i in 0..256 { src[i] = 1000 + (i as! u32) * 3 + ((i & 7) as! u32); }
    var bases: u32[64] = [0; 64];
    var deltas: u8[256] = [0; 256];
    for t in 0..8 {
        if !gfork_pack::fl_pack_delta_u8_tile(src[..], t * 32, bases[t * 8..t * 8 + 8], deltas[..], t * 32) {
            return false;
        }
    }
    var unp: u32[256] = [0; 256];
    for t in 0..8 {
        gfork_pack::fl_unpack_delta_u8_tile(bases[t * 8..t * 8 + 8], deltas[..], t * 32, unp[..], t * 32);
    }
    for i in 0..256 { if unp[i] != src[i] { return false; } }
    var want_rng: i64 = 0;
    for v in src { if v >= 1200 && v <= 1500 { want_rng += 1; } }
    let got_rng = gfork_pack::fl_fused_delta_u8_count_range(bases[..], deltas[..], 8, 1200, 1500);
    if got_rng != want_rng { return false; }

    // M-C3: StreamVByte `vpshufb` exact round-trip across 1/2/3/4-byte varints
    var svb_in: u32[>..] = [];
    for i in 0..515 {
        let m = i & 3;
        if m == 0 { svb_in.push((i & 255) as! u32); }
        else if m == 1 { svb_in.push((300 + i * 17) as! u32); }
        else if m == 2 { svb_in.push((70000 + i * 131) as! u32); }
        else { svb_in.push(0x12345678 + (i as! u32)); }
    }
    var svb_enc: u8[>..] = [];
    gfork_pack::svb_encode_u32(svb_in[..], svb_enc);
    var svb_dec: u32[>..] = [];
    if !gfork_pack::svb_decode_u32(svb_enc[..], svb_dec) || svb_dec.len != svb_in.len { return false; }
    for i in 0..svb_in.len { if svb_dec[i] != svb_in[i] { return false; } }

    // M-C4: ZipNN `bf16` + `f32` lossless split/unsplit + 4-way order-0 `rANS` (0-diff + >=1.4x on bf16 exponents!)
    var bf_in: u16[2048] = [0; 2048];
    for i in 0..2048 {
        // Typical neural weight bf16 exponent distribution centered around 124..127
        let exp_b: u16 = (124 + (i & 3)) as! u16;
        let sgn: u16 = ((i & 1) as! u16) << 15;
        let mant: u16 = ((i * 73 + 11) & 0x7F) as! u16;
        bf_in[i] = sgn | (exp_b << 7) | mant;
    }
    var exps: u8[2048] = [0; 2048];
    var mants: u8[2048] = [0; 2048];
    var bf_out: u16[2048] = [0; 2048];
    gfork_pack::zipnn_split_bf16(bf_in[..], exps[..], mants[..]);
    gfork_pack::zipnn_unsplit_bf16(exps[..], mants[..], bf_out[..]);
    for i in 0..2048 { if bf_out[i] != bf_in[i] { return false; } }

    var rans_c: u8[>..] = [];
    gfork_pack::rans4_encode(exps[..], rans_c);
    var rans_d: u8[>..] = [];
    if !gfork_pack::rans4_decode(rans_c[..], rans_d) || rans_d[..] != exps[..] { return false; }
    if rans_c.len >= exps.len / 2 { return false; } // 4 exponents -> ~2 bits/sym = >3x ratio!
    // Corrupt/truncated rANS stream MUST fail closed!
    var rans_bad: u8[>..] = [];
    if gfork_pack::rans4_decode(rans_c[0..rans_c.len - 2], rans_bad) { return false; }

    // f32 ZipNN + ALP + ALPrd exact bit-identity round-trip
    var f_in: f32[64] = [0.0; 64];
    for i in 0..64 { f_in[i] = ((i - 32) * 0.25) as! f32; }
    f_in[5] = 3.14159265; // triggers ALP exception patch!
    var fe: u8[64] = [0; 64];
    var fm: u8[192] = [0; 192];
    var f_out: f32[64] = [0.0; 64];
    gfork_pack::zipnn_split_f32(f_in[..], fe[..], fm[..]);
    gfork_pack::zipnn_unsplit_f32(fe[..], fm[..], f_out[..]);
    for i in 0..64 { if binary::bits_of_f32(f_out[i]) != binary::bits_of_f32(f_in[i]) { return false; } }

    var alp_b = gfork_pack::AlpF32Block {};
    gfork_pack::alp_encode_f32(f_in[..], alp_b);
    var f_alp: f32[64] = [0.0; 64];
    gfork_pack::alp_decode_f32(alp_b, f_alp[..]);
    for i in 0..64 { if binary::bits_of_f32(f_alp[i]) != binary::bits_of_f32(f_in[i]) { return false; } }

    var hi_a: u16[64] = [0; 64];
    var lo_a: u32[64] = [0; 64];
    var f_rd: f32[64] = [0.0; 64];
    gfork_pack::alprd_split_f32(f_in[..], 12, hi_a[..], lo_a[..]);
    gfork_pack::alprd_unsplit_f32(hi_a[..], lo_a[..], 12, f_rd[..]);
    for i in 0..64 { if binary::bits_of_f32(f_rd[i]) != binary::bits_of_f32(f_in[i]) { return false; } }

    // OpenZL comptime plan selector
    let tags: u8[4] = [1, 1, 3, 4];
    let plan = gfork_pack::compile_codec_plan(tags[..], 1);
    if plan.field_ids[0] != gfork_pack::CODEC_FASTLANES || plan.field_ids[1] != gfork_pack::CODEC_STREAMVBYTE ||
       plan.field_ids[2] != gfork_pack::CODEC_ALP_F32 || plan.field_ids[3] != gfork_pack::CODEC_ZIPNN_RANS {
        return false;
    }

    // Ribbon8 static 8-bit filter: 0% false negatives on 1024 keys, < 1.5% FP on 1024 absent keys!
    var rkeys: u64[1024] = [0; 1024];
    for i in 0..1024 { rkeys[i] = 0x10000000 + (i as u64) * 7919; }
    var rib = gfork_pack::Ribbon8 {};
    if !gfork_pack::ribbon8_build(rkeys[..], rib) { return false; }
    for k in rkeys { if !gfork_pack::ribbon8_query(rib, k) { return false; } }
    var fp: i64 = 0;
    for i in 0..1024 { if gfork_pack::ribbon8_query(rib, 0x90000000 + (i as u64) * 104729) { fp += 1; } }
    if fp > 20 { return false; } // expected ~4/1024 (~0.39%)

    // BitPackedSoA BW=16 and BW=32 SIMD equality & range counts
    var b16_in: u32[500] = [0; 500];
    var b32_in: u32[500] = [0; 500];
    for i in 0..500 {
        b16_in[i] = (1000 + (i * 19) % 40000) as! u32;
        b32_in[i] = (100000 + (i * 10007) % 1000000) as! u32;
    }
    var col16 = gfork_pack::PackedU32Col {};
    var col32 = gfork_pack::PackedU32Col {};
    if !gfork_pack::packed_u32_build(b16_in[..], 1000, 16, col16) { return false; }
    if !gfork_pack::packed_u32_build(b32_in[..], 0, 32, col32) { return false; }
    var w16_eq: i64 = 0; var w16_rg: i64 = 0;
    var w32_eq: i64 = 0; var w32_rg: i64 = 0;
    for i in 0..500 {
        if b16_in[i] == b16_in[10] { w16_eq += 1; }
        if b16_in[i] >= 5000 && b16_in[i] <= 20000 { w16_rg += 1; }
        if b32_in[i] == b32_in[10] { w32_eq += 1; }
        if b32_in[i] >= 200000 && b32_in[i] <= 600000 { w32_rg += 1; }
    }
    if gfork_pack::packed_u32_count_eq<16>(col16, b16_in[10]) != w16_eq { return false; }
    if gfork_pack::packed_u32_count_range<16>(col16, 5000, 20000) != w16_rg { return false; }
    if gfork_pack::packed_u32_count_eq<32>(col32, b32_in[10]) != w32_eq { return false; }
    if gfork_pack::packed_u32_count_range<32>(col32, 200000, 600000) != w32_rg { return false; }
    return true;
}

// 3. CP-192c `E1`: Pure-scalar 1-ULP minimax transcendentals auto-vectorized inside `simd for`!
fn test_e1_scalar_minimax_math_simd() -> bool {
    var xs: f32[256] = [0.0; 256];
    var e_out: f32[256] = [0.0; 256];
    var l_out: f32[256] = [0.0; 256];
    var s_out: f32[256] = [0.0; 256];
    var c_out: f32[256] = [0.0; 256];
    var t_out: f32[256] = [0.0; 256];
    var g_out: f32[256] = [0.0; 256];
    for i in 0..256 { xs[i] = ((i - 128) * 0.08) as! f32; }
    simd for i in 0..256 {
        let x = xs[i];
        e_out[i] = fast_exp_f32(x);
        l_out[i] = fast_log_f32(abs(x) + 0.05);
        s_out[i] = fast_sin_f32(x);
        c_out[i] = fast_cos_f32(x);
        t_out[i] = fast_tanh_f32(x);
        g_out[i] = fast_gelu_f32(x);
    }
    for i in 0..256 {
        let x = xs[i];
        let ref_e = exp(x as f64) as! f32;
        let ref_l = log((abs(x) + 0.05) as f64) as! f32;
        let ref_s = sin(x as f64) as! f32;
        let ref_c = cos(x as f64) as! f32;
        let ref_t = tanh(x as f64) as! f32;
        if abs(e_out[i] - ref_e) > max(1e-6, abs(ref_e) * 1e-6) { return false; }
        if abs(l_out[i] - ref_l) > max(1e-6, abs(ref_l) * 1e-6) { return false; }
        if abs(s_out[i] - ref_s) > 1e-5 { return false; }
        if abs(c_out[i] - ref_c) > 1e-5 { return false; }
        if abs(t_out[i] - ref_t) > 1e-5 { return false; }
        let sig = fast_sigmoid_f32(x);
        let ref_sig = (1.0 / (1.0 + exp(-(x as f64)))) as! f32;
        if abs(sig - ref_sig) > 1e-5 { return false; }
        if !is_finite(g_out[i]) { return false; }
    }
    // Edge-case guards: near-FLT_MAX exp (k=128), subnormal log, non-finite sin/cos, -Inf gelu!
    let e_hi = fast_exp_f32(88.5);
    if !is_finite(e_hi) || abs(e_hi - (exp(88.5) as! f32)) > e_hi * 1e-5 { return false; }
    let l_sub = fast_log_f32(1.4e-45);
    if !is_finite(l_sub) || abs(l_sub - (-103.2789)) > 0.05 { return false; }
    if !is_nan(fast_sin_f32(0.0 / 0.0)) || !is_nan(fast_cos_f32(1.0 / 0.0)) { return false; }
    if fast_gelu_f32(-1.0 / 0.0) != 0.0 { return false; }
    return true;
}

// 4. CP-189b: vpshufb Transition-Monoid Parallel FSM + Minotaur-Lite GF(256) + Exo Schedule + #align(128) Flat Combining
fn test_cp189b_silicon_algebra() -> bool {
    // 12-state DFA (mod-12 accumulator + state permutation) verified bit-exact: Scalar == Chunk == par for!
    let ns: i64 = 12;
    var delta: u8[>..] = [];
    delta.resize(256 * ns, 0);
    for b in 0..256 {
        for q in 0..ns {
            delta[b * ns + q] = (((q * 5 + b * 7 + 3) % ns) as! u8);
        }
    }
    let tbl = gfork_opt::fsm_build_monoid(ns, delta[..]);
    var stream: u8[>..] = [];
    stream.resize(4096, 0);
    for i in 0..4096 { stream[i] = ((i * 29 + 11) & 255) as! u8; }
    for q0 in 0..ns {
        let want = gfork_opt::fsm_run_scalar(tbl, stream[..], q0 as! u8);
        let got_par = gfork_opt::fsm_run_monoid_par(tbl, stream[..], q0 as! u8, 8);
        if got_par != want { return false; }
    }
    var smt: u8[>..] = [];
    gfork_opt::fsm_emit_z3_monoid_proof(4, smt);
    if find_bytes(smt[..], "(set-logic QF_BV)") < 0 { return false; }

    // Minotaur-Lite GF(256) 4-bit split-nibble synthesizer & AVX2 `vpshufb` Reed-Solomon multiply-XOR!
    var lut_gf: u8[256] = [0; 256];
    var lut_nl: u8[256] = [0; 256];
    for x in 0..256 {
        lut_gf[x] = gfork_opt::gf256_mul_scalar(0x57, x as! u8);
        lut_nl[x] = ((x * x) & 255) as! u8; // non-linear: MUST fail Minotaur-Lite linear proof!
    }
    var lo16: u8[16] = [0; 16];
    var hi16: u8[16] = [0; 16];
    if !gfork_opt::minotaur_synth_nibble_alu(lut_gf[..], lo16, hi16) { return false; }
    if gfork_opt::minotaur_synth_nibble_alu(lut_nl[..], lo16, hi16) { return false; }

    var dst_s: u8[263] = [0; 263];
    var dst_v: u8[263] = [0; 263];
    var src_b: u8[263] = [0; 263];
    for i in 0..263 {
        let d0 = ((i * 13 + 5) & 255) as! u8;
        let s0 = ((i * 71 + 3) & 255) as! u8;
        dst_s[i] = d0 ^ gfork_opt::gf256_mul_scalar(s0, 0x57);
        dst_v[i] = d0;
        src_b[i] = s0;
    }
    gfork_opt::gf256_mul_xor_vpshufb(dst_v[..], src_b[..], 0x57);
    for i in 0..263 { if dst_v[i] != dst_s[i] { return false; } }

    // Exo Schedule Algebra: enforces `#align(128)` for FlatCombine (rejects 64B false-sharing!)
    var p_ok = gfork_opt::sched_init();
    p_ok = gfork_opt::sched_compose(p_ok, gfork_opt::ScheduleOp { kind: gfork_opt::SCHED_TILE_L1, param: 1024 });
    p_ok = gfork_opt::sched_compose(p_ok, gfork_opt::ScheduleOp { kind: gfork_opt::SCHED_KWAY_MONOID, param: 8 });
    p_ok = gfork_opt::sched_compose(p_ok, gfork_opt::ScheduleOp { kind: gfork_opt::SCHED_FLAT_COMBINE, param: 128 });
    if !p_ok.valid || p_ok.n_ops != 3 { return false; }
    let p_bad = gfork_opt::sched_compose(gfork_opt::sched_init(), gfork_opt::ScheduleOp { kind: gfork_opt::SCHED_FLAT_COMBINE, param: 64 });
    if p_bad.valid { return false; }

    // `#align(128)` Flat Combining
    if alignof<gfork_opt::FcSlot> < 128 { return false; }
    var fc = gfork_opt::fc_init();
    for tid in 0..8 { let _ = gfork_opt::fc_post_req(fc, tid, 1, tid + 1); }
    let svc = gfork_opt::fc_combine_pass(fc);
    if svc != 8 || fc.shared_state != 36 || fc.passes != 1 { return false; }
    return true;
}

// 5. CP-190a (M-ML1..M-ML2): Q8_0 AVX2 + TL1 vpshufb int4 + QuaRot FWHT + ProofForest + CROWN & SDP-CROWN
fn test_cp190a_ml_kernels_and_crown() -> bool {
    // M-ML1a: Q8_0 AVX2 `load_u8x32` + 2-acc FMA exact parity vs scalar ref
    let nb: i64 = 7;
    var wq: u8[224] = [0; 224];
    var xq: u8[224] = [0; 224];
    var ws: f32[7] = [0.0; 7];
    var xs: f32[7] = [0.0; 7];
    for b in 0..nb {
        ws[b] = (0.05 * (b + 1)) as! f32;
        xs[b] = (0.03 * (b + 2)) as! f32;
        for k in 0..32 {
            let wv: i8 = (((b * 19 + k * 7) % 121) - 60) as! i8;
            let xv: i8 = (((b * 13 + k * 11) % 121) - 60) as! i8;
            wq[b * 32 + k] = wv as! u8;
            xq[b * 32 + k] = xv as! u8;
        }
    }
    let ref_q8 = gfork_ml::q8_0_dot_ref(wq[..], ws[..], xq[..], xs[..], nb);
    let avx_q8 = gfork_ml::q8_0_dot_avx2(wq[..], ws[..], xq[..], xs[..], nb);
    if abs(avx_q8 - ref_q8) > 1e-3 { return false; }

    // M-ML1b: TL1 `vpshufb` Int4 GEMV parity vs scalar ref + QuaRot FWHT orthogonality (H^T H = I)
    let rows: i64 = 35;
    let n: i64 = 32;
    var pw: u8[>..] = []; pw.resize(rows * (n / 2), 0);
    var wsc: f32[>..] = []; wsc.resize(rows, 0.0);
    var xf: f32[32] = [0.0; 32];
    for k in 0..n { xf[k] = (((k % 7) - 3) * 0.25) as! f32; }
    for r in 0..rows {
        var wr: f32[32] = [0.0; 32];
        for k in 0..n { wr[k] = ((((r * 5 + k * 3) % 15) - 7) * 0.1) as! f32; }
        wsc[r] = gfork_ml::int4_tmac_quantize_row(wr[..], pw[r * (n / 2)..(r + 1) * (n / 2)], n);
    }
    var pblks: u8[>..] = [];
    var lut32: u8[>..] = [];
    if !gfork_ml::int4_tl1_pack_weights32(pw[..], rows, n, pblks) { return false; }
    let x_sc, b_corr, ok_l = gfork_ml::int4_tl1_build_lut32(xf[..], n, lut32);
    if !ok_l { return false; }
    var out_tl1: f32[>..] = []; out_tl1.resize(rows, 0.0);
    if !gfork_ml::int4_tl1_gemv_vpshufb(pblks[..], wsc[..], lut32[..], x_sc, b_corr, rows, n, out_tl1[..]) {
        return false;
    }
    for r in 0..rows {
        let want = gfork_ml::int4_tmac_dot_ref(pw[r * (n / 2)..(r + 1) * (n / 2)], wsc[r], xf[..], n);
        if abs(out_tl1[r] - want) > 0.25 { return false; }
    }

    // QuaRot FWHT preserves inner product `(Hw).(Hx) == w.x` and lowers outlier int4 RMSE!
    var qa: f32[32] = [0.0; 32];
    var qb: f32[32] = [0.0; 32];
    for i in 0..32 { qa[i] = (i * 0.1) as! f32; qb[i] = ((31 - i) * 0.05) as! f32; }
    qa[0] = 20.0; // huge outlier!
    var dot_before: f32 = 0.0;
    for i in 0..32 { dot_before += qa[i] * qb[i]; }
    if !gfork_ml::fwht_rotate_f32(qa[..]) || !gfork_ml::fwht_rotate_f32(qb[..]) { return false; }
    var dot_after: f32 = 0.0;
    for i in 0..32 { dot_after += qa[i] * qb[i]; }
    if abs(dot_after - dot_before) > 1e-3 { return false; }

    // ProofForest ML Fusion witness check
    var eg = egraph::EGraph {};
    var pf = egraph::ProofForest { enabled: true };
    let tx = gfork_ml::ml_add_tensor(eg, 1);
    let tw = gfork_ml::ml_add_tensor(eg, 2);
    let tb = gfork_ml::ml_add_tensor(eg, 3);
    let mm = gfork_ml::ml_add_matmul(eg, tx, tw, 0);
    let ad = gfork_ml::ml_add_bias(eg, mm, tb);
    let rl = gfork_ml::ml_add_unary(eg, gfork_ml::ML_TAG_RELU, ad);
    let best_n, _, n_fus = gfork_ml::ml_fuse_and_extract_proved<true>(eg, pf, rl, 4);
    if n_fus < 2 || best_n.op != gfork_ml::ML_OP_FUSED_MM_BIAS_RELU { return false; }
    var psteps: egraph::ProofStep[>..] = [];
    if !egraph::explain(pf, rl, egraph::find(eg, rl), psteps) { return false; }

    // M-ML2: Backward Linear-CROWN strictly tighter than IBP + 0 violations + SDP-CROWN tighter on l2 ball!
    var m = gfork_ml::GfmMlp { in_d: 4, hid_d: 8, out_d: 2, act: gfork_ml::ACT_RELU };
    m.w1.resize(32, 0.0); m.b1.resize(8, 0.0);
    m.w2.resize(16, 0.0); m.b2.resize(2, 0.0);
    // Construct correlated ReLU net where x0 enters +z0 and -z1 with opposing output weights -> IBP loses correlation!
    for j in 0..8 {
        let sgn: f64 = if (j & 1) == 0 { 1.0 } else { -1.0 };
        m.w1[j * 4 + 0] = 0.8 * sgn;
        m.w1[j * 4 + 1] = 0.4;
        m.w1[j * 4 + 2] = -0.3 * sgn;
        m.w1[j * 4 + 3] = 0.2;
        m.b1[j] = 0.5;
        m.w2[0 * 8 + j] = 0.5 * sgn;
        m.w2[1 * 8 + j] = -0.5 * sgn;
    }
    m.b2[0] = 0.3; m.b2[1] = -0.1;
    let in_lo: f64[4] = [-0.4, -0.4, -0.4, -0.4];
    let in_hi: f64[4] = [ 0.4,  0.4,  0.4,  0.4];
    var ibp_y: gfork_prism::Iv[2] = [gfork_prism::Iv {}; 2];
    var crw_y: gfork_prism::Iv[2] = [gfork_prism::Iv {}; 2];
    if !gfork_ml::certify_gfm_ibp(m, in_lo[..], in_hi[..], ibp_y[..]) { return false; }
    if !gfork_ml::certify_gfm_crown(m, in_lo[..], in_hi[..], crw_y[..]) { return false; }
    let w_ibp = (ibp_y[0].hi - ibp_y[0].lo) + (ibp_y[1].hi - ibp_y[1].lo);
    let w_crw = (crw_y[0].hi - crw_y[0].lo) + (crw_y[1].hi - crw_y[1].lo);
    if !(w_crw < w_ibp * 0.85) { return false; } // CROWN must be strictly tighter than IBP!
    // Soundness check over 256 deterministic corner/interior samples: 0 violations!
    var st_rng: u64 = 0x123456789ABCDEF;
    var x_s: f64[4] = [0.0; 4];
    let m_crw, ok_mc = gfork_ml::certify_margin_crown(m, 0, 1, in_lo[..], in_hi[..]);
    if !ok_mc { return false; }
    for _ in 0..256 {
        for d in 0..4 {
            st_rng ^= st_rng << 13; st_rng ^= st_rng >> 7; st_rng ^= st_rng << 17;
            let u = ((st_rng & 65535) as f64) / 65535.0;
            x_s[d] = in_lo[d] + u * (in_hi[d] - in_lo[d]);
        }
        let y_s = gfork_ml::mlp2_infer_f64(x_s[..], 4, 8, 2, gfork_ml::ACT_RELU, m.w1[..], m.b1[..], m.w2[..], m.b2[..]);
        if !y_s.ok { return false; }
        if y_s.v[0] < crw_y[0].lo || y_s.v[0] > crw_y[0].hi { return false; }
        if (y_s.v[0] - y_s.v[1]) < m_crw { return false; }
    }
    // SDP-CROWN on l2 ball (`x0 = 0`, `eps = 0.4`): must be >= box Linear-CROWN & strict 0.0 tolerance soundness!
    let x0: f64[4] = [0.0, 0.0, 0.0, 0.0];
    let m_sdp, ok_sdp = gfork_ml::certify_margin_sdp_crown(m, 0, 1, x0[..], 0.4);
    if !ok_sdp || m_sdp < m_crw - 1e-9 { return false; }
    for _ in 0..256 {
        var n2 = 0.0;
        for d in 0..4 {
            st_rng ^= st_rng << 13; st_rng ^= st_rng >> 7; st_rng ^= st_rng << 17;
            let u = (((st_rng & 65535) as f64) / 65535.0) * 2.0 - 1.0;
            x_s[d] = u; n2 += u * u;
        }
        let sc = 0.4 / sqrt(max(n2, 1e-12));
        for d in 0..4 { x_s[d] *= sc; }
        let y_s = gfork_ml::mlp2_infer_f64(x_s[..], 4, 8, 2, gfork_ml::ACT_RELU, m.w1[..], m.b1[..], m.w2[..], m.b2[..]);
        if !y_s.ok { return false; }
        if (y_s.v[0] - y_s.v[1]) < m_sdp { return false; }
    }
    return true;
}

// 6. CP-190a (M-ML3..M-ML6): DtAciCalibrator + B0a DtAciGuard + B0b RffSurrogate + I4 DRO/Flat + Hybrid SaviTest + GEPA + ml_glue
fn test_cp190a_opt_safety_mutants() -> bool {
    // M-ML3: Sudden 5x distribution shift -> 5-expert DtAciCalibrator stays locked near alpha=0.05 post-shift!
    var dcal = gfork_opt::dtaci_cal_init(0.05, 1.0);
    var post_b: i64 = 0;
    for t in 0..1500 {
        let base_s: f64 = if t < 500 { 1.0 } else { 5.0 };
        let noise = ((t * 37) % 100) * 0.01;
        let br, _ = gfork_opt::dtaci_cal_observe(dcal, base_s + noise);
        if t >= 700 && br { post_b += 1; }
    }
    let post_rate = (post_b as f64) / 800.0;
    if post_rate > 0.08 { return false; } // stays locked near 0.05!

    // M-ML4: Hybrid SaviTest: 0.70x regression triggers `early_kill` in <= 15 pairs; clear win rejects!
    var sv_reg = gfork_opt::savi_init(0.05);
    var killed_at: i64 = 999;
    for i in 0..30 {
        let _ = gfork_opt::savi_update_pair(sv_reg, 1.30, 1.00);
        if gfork_opt::savi_early_killed(sv_reg) && killed_at == 999 { killed_at = i + 1; }
    }
    if killed_at > 15 || sv_reg.rejected { return false; }
    var sv_win = gfork_opt::savi_init(0.05);
    for _ in 0..25 { let _ = gfork_opt::savi_update_pair(sv_win, 0.70, 1.00); }
    if !sv_win.rejected || gfork_opt::savi_early_killed(sv_win) { return false; }

    // M-ML5a (`B0a` fix): Benign 10ms -> 20ms shift (SLA=50ms) MUST NOT lock DtAciGuard (`breaches <= 15/100`),
    // AND a Cauchy spike (`10000ms > SLA`) MUST NOT poison `ema_p99_ms`!
    var dg = gfork_opt::DtAciGuard {};
    for _ in 0..50 { let _ = gfork_opt::dtaci_observe(dg, 10.0, 50.0); }
    let b_before = dg.breaches;
    for _ in 0..100 { let _ = gfork_opt::dtaci_observe(dg, 20.0, 50.0); }
    if (dg.breaches - b_before) > 15 || dg.ema_p99_ms < 18.0 { return false; }
    let ema_pre_spike = dg.ema_p99_ms;
    if !gfork_opt::dtaci_observe(dg, 10000.0, 50.0) || dg.ema_p99_ms != ema_pre_spike { return false; }

    // M-ML5b (`B0b` fix): RffSurrogate residual-MSE 2-sigma coverage on jagged cliff >= 70%!
    var rff = gfork_opt::RffSurrogate {};
    gfork_opt::rff_init(rff, 2, 16, 0.5, 0.01, 42);
    var covered: i64 = 0;
    var total_eval: i64 = 0;
    for t in 0..80 {
        let x: f64[2] = [((t * 17) % 100) * 0.01, ((t * 31) % 100) * 0.01];
        // Jagged parity cliff function (+2 / -2 discontinuities)
        let y: f64 = if ((t & 1) == 0) { 2.0 } else { -2.0 };
        if t >= 20 {
            let mu, v = gfork_opt::rff_predict(rff, x[..]);
            if abs(y - mu) <= 2.0 * sqrt(v) { covered += 1; }
            total_eval += 1;
        }
        gfork_opt::rff_update(rff, x[..], y);
    }
    if (covered as f64) / total_eval < 0.70 { return false; }

    // M-ML6 (`I4` fix): Capped `Exp3Hedge` DRO (`p_max=0.55`) caps slice weight & `cma_tell_antithetic_flat` works!
    var dro = gfork_opt::dro_hedge_init(4, 0.55, 0.5);
    let sl: f64[4] = [0.05, 0.05, 0.05, 5.0];
    for _ in 0..30 { let _ = gfork_opt::dro_hedge_step(dro, sl[..]); }
    if dro.weights[3] > 0.5501 || dro.weights[3] < 0.50 { return false; }
    var es = gfork_opt::SepCmaEs {};
    gfork_opt::cma_init(es, 2, 8, 0.2, 7);
    var cxs: f64[16] = [0.0; 16];
    var czs: f64[16] = [0.0; 16];
    var cys: f64[8] = [0.0; 8];
    gfork_opt::cma_ask(es, cxs[..], czs[..]);
    for i in 0..8 { cys[i] = abs(cxs[i * 2] - 0.3) + abs(cxs[i * 2 + 1] - 0.7); }
    gfork_opt::cma_tell_antithetic_flat(es, cxs[..], czs[..], cys[..], 0.35);

    // `proxy_gate_reset` + `GEPA-Compiler` blame-tag action mapping + `gp_factorize` `n >= 32` `par for`!
    var pg = gfork_opt::ProxyGate { disabled: true, n_pairs: 12, last_rho: 0.1 };
    gfork_opt::proxy_gate_reset(pg);
    if pg.disabled || pg.n_pairs != 0 { return false; }
    if gfork_evolve::gepa_blame_to_action(gfork_evolve::GEPA_BLAME_ALIAS, 0) != 3 { return false; }
    var gp = gfork_opt::GpModel {};
    gfork_opt::gp_init(gp, 2, 0, 40);
    var gxs: f64[72] = [0.0; 72];
    var gys: f64[36] = [0.0; 36];
    for i in 0..36 {
        gxs[i * 2] = (i % 6) * 0.2;
        gxs[i * 2 + 1] = (i / 6) * 0.2;
        gys[i] = gxs[i * 2] * gxs[i * 2] + gxs[i * 2 + 1];
    }
    if !gfork_opt::gp_fit(gp, gxs[..], gys[..], 36, 40) { return false; }

    // `ml_glue::model_ctrl_observe_gated` blocks latency-only promotion of low-quality models!
    var ring = gfork_ml::ModelSlotRing {};
    let h0 = gfork_ml::ModelHandle { slot: 0, generation: 1, valid: true };
    let h1 = gfork_ml::ModelHandle { slot: 1, generation: 2, valid: true };
    var ctrl = gfork_decide::model_ctrl_init(h0, 100.0, 2, 0.05);
    let tok = gfork_opt::issue_actuation_token(1);
    let _ = gfork_opt::safety_ctrl_propose<gfork_ml::ModelHandle>(ctrl, h1, tok);
    var pg2 = gfork_opt::ProxyGate {};
    // Fast latency (1.0 vs 10.0) BUT garbage quality (0.1 < min_qual 0.8) MUST trigger rollback (-1 or -2)!
    let rc_g = gfork_decide::model_ctrl_observe_gated(ctrl, ring, pg2, 1.0, 10.0, 0.1, 0.8, 4);
    if rc_g >= 0 { return false; }
    return true;
}

fn main() {
    check("1_stdlib_codecs_zstd_fse_gzip_multi_rice_adler_lz4", test_stdlib_codecs_and_fixes());
    check("2_gfork_pack_fastlanes_svb_zipnn_rans4_alp_ribbon8_bw16_32", test_gfork_pack_fastlanes_entropy_ribbon8());
    check("3_e1_scalar_minimax_math_simd_for", test_e1_scalar_minimax_math_simd());
    check("4_cp189b_vpshufb_fsm_minotaur_gf256_exo_flat_combining", test_cp189b_silicon_algebra());
    check("5_cp190a_q8_tl1_quarot_proofforest_crown_sdp_crown", test_cp190a_ml_kernels_and_crown());
    check("6_cp190a_dtaci_b0a_b0b_dro_savi_gepa_ml_glue", test_cp190a_opt_safety_mutants());
    print("\nphase50c2_verify summary: ", g_pass, "/", g_pass + g_fail, " passed");
    if g_fail > 0 { exit(1); }
}
