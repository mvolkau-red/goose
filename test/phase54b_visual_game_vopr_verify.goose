// Stage 54B (`54B-OPT-VISUAL-GAME-VOPR`): Visual VOPR I8..I13 (VM1..VM20) + Game VOPR CBF (G1..G7 / GM1..GM6)
// + Compile-Time `std,math` Import-Cone Pin + Fail-Closed Edge Guards + `goose_wright` / `tune` Blast Verification!
import std, binary, os, proc, gfork_opt;

#import checks;
#check #run checks::import_cone("packages/gfork_opt/visual_vopr.goose", "stdlib/std.goose,stdlib/math.goose");

var g_pass: i64 = 0;
var g_fail: i64 = 0;

fn check(cond: bool, name: const u8[:]) {
    if cond {
        g_pass += 1;
    } else {
        g_fail += 1;
        print("FAIL: ", name);
    }
}

fn test_t1_visual_vopr_vm1_to_vm20() {
    check(gfork_opt::visual_vopr_self_test(), "t1: visual_vopr_self_test passes clean + kills VM1..VM20 (0 survivors)");
}

fn test_t2_visual_vopr_fail_closed() {
    let nan_v = binary::f64_of_bits(0x7FF8000000000000);
    let inf_v = binary::f64_of_bits(0x7FF0000000000000);
    let w: i64 = 32; let h: i64 = 32;
    var rgba: u32[>..] = []; rgba.resize(w * h, 0xFF404850);
    var gt: u16[>..] = []; gt.resize(w * h, 0);
    var fg: u8[>..] = []; fg.resize(w * h, 0);
    var u8b: u8[>..] = []; u8b.resize(w * h, 0);

    // 1. `vis_octave_spectrum`: reject 0-stride, negative stride, and ALL 4 OOB ROI boundaries!
    let s_ok  = gfork_opt::vis_octave_spectrum(rgba[..], w, h, 0, 0, w, h, 1);
    let s_st0 = gfork_opt::vis_octave_spectrum(rgba[..], w, h, 0, 0, w, h, 0);
    let s_stn = gfork_opt::vis_octave_spectrum(rgba[..], w, h, 0, 0, w, h, -2);
    let s_ox0 = gfork_opt::vis_octave_spectrum(rgba[..], w, h, -1, 0, w, h, 1);
    let s_oy0 = gfork_opt::vis_octave_spectrum(rgba[..], w, h, 0, -1, w, h, 1);
    let s_ox1 = gfork_opt::vis_octave_spectrum(rgba[..], w, h, 0, 0, w + 1, h, 1);
    let s_oy1 = gfork_opt::vis_octave_spectrum(rgba[..], w, h, 0, 0, w, h + 1, 1);
    let s_inv = gfork_opt::vis_octave_spectrum(rgba[..], w, h, 20, 0, 4, h, 1);
    check(s_ok.tiles == 4 && s_st0.tiles == 0 && s_stn.tiles == 0 &&
          s_ox0.tiles == 0 && s_oy0.tiles == 0 && s_ox1.tiles == 0 && s_oy1.tiles == 0 && s_inv.tiles == 0,
          "t2: vis_octave_spectrum rejects stride<=0 and OOB/inverted ROI fail-closed");

    // 2. `audit_spectral_aliasing`: fail closed on undersized buffer (`tiles == 0`) & NaN threshold!
    let th = gfork_opt::VisualThresholds {};
    var rep = gfork_opt::VisualReport {};
    let tiny: u32[64] = [0xFF505050; 64];
    let m_tiny = gfork_opt::audit_spectral_aliasing(tiny[..], 8, 8, 1, 1, th, rep);
    check(m_tiny < 0.0 && rep.rho < 0.0 && rep.n_findings == 1 &&
          rep.findings[0].code == gfork_opt::VDEF_ALIAS_BAND,
          "t2: audit_spectral_aliasing fails closed on undersized 8x8 frame");

    var th_nan = gfork_opt::VisualThresholds {}; th_nan.max_alias_db = nan_v;
    rep = gfork_opt::VisualReport {};
    let m_nan_a = gfork_opt::audit_spectral_aliasing(rgba[..], w, h, 1, 2, th_nan, rep);
    check(m_nan_a < 0.0 && rep.rho < 0.0,
          "t2: audit_spectral_aliasing fails closed on NaN max_alias_db");

    // 3. `audit_quad_geometry_th` & `audit_quad_reprojection`: NaN coords, NaN H, & NaN thresholds fail closed!
    let qx: f64[4] = [8.0, 24.0, 24.0, 8.0];
    let qy: f64[4] = [8.0, 8.0, 24.0, 24.0];
    let qx_nan: f64[4] = [nan_v, 24.0, 24.0, 8.0];
    let ch: f64[8] = [0.0625, 0.0, -0.5, 0.0, 0.0625, -0.5, 0.0, 0.0];
    let ch_inf: f64[8] = [inf_v, 0.0, -0.5, 0.0, 0.0625, -0.5, 0.0, 0.0];
    rep = gfork_opt::VisualReport {};
    let r_qn = gfork_opt::audit_quad_geometry_th(1, 1, 3, qx_nan, qy, ch, th, rep);
    let r_hi = gfork_opt::audit_quad_geometry_th(1, 1, 4, qx, qy, ch_inf, th, rep);
    var th_qn = gfork_opt::VisualThresholds {}; th_qn.min_corner_sin = nan_v;
    let r_thn = gfork_opt::audit_quad_geometry_th(1, 1, 5, qx, qy, ch, th_qn, rep);
    var th_rn = gfork_opt::VisualThresholds {}; th_rn.max_corner_err_px = nan_v;
    let r_repn = gfork_opt::audit_quad_reprojection(1, 1, 1, 6, qx, qy, qx, qy, false, th_rn, rep);
    check(r_qn < 0.0 && r_hi < 0.0 && r_thn < 0.0 && r_repn < 0.0 && rep.rho < 0.0,
          "t2: audit_quad_geometry_th & audit_quad_reprojection reject NaN/Inf fail-closed");

    // 4. `audit_temporal_quad`, `audit_uv_field_reprojection`, `audit_carrier_spill`: OOB/NaN/overflow/truncated fail closed!
    var ts = gfork_opt::VisualTemporalState {};
    rep = gfork_opt::VisualReport {};
    let r_oob_s = gfork_opt::audit_temporal_quad(ts, -1, 1, 0, qx, qy, th, rep);
    let r_oob_s2 = gfork_opt::audit_temporal_quad(ts, gfork_opt::VIS_MAX_SLOT, 1, 0, qx, qy, th, rep);
    let r_tnan = gfork_opt::audit_temporal_quad(ts, 0, 1, 0, qx_nan, qy, th, rep);
    var th_tn = gfork_opt::VisualThresholds {}; th_tn.max_temp_jitter_px = nan_v;
    let r_tthn = gfork_opt::audit_temporal_quad(ts, 0, 1, 1, qx, qy, th_tn, rep);
    var th_tneg = gfork_opt::VisualThresholds {}; th_tneg.max_span_undul = -0.1;
    let r_tneg = gfork_opt::audit_temporal_quad(ts, 0, 1, 1, qx, qy, th_tneg, rep);
    // Overflow finite coords (`1e200`) MUST fail closed WITHOUT mutating `ts`!
    let _ = gfork_opt::audit_temporal_quad(ts, 2, 1, 0, qx, qy, th, rep);
    let saved_streak = ts.streak[2];
    let saved_span = ts.prev_span[2];
    let qx_huge: f64[4] = [1.0e200, 1.0e200, 1.0e200, 1.0e200];
    let r_thuge = gfork_opt::audit_temporal_quad(ts, 2, 1, 1, qx_huge, qy, th, rep);
    let sh: f64[128] = [0.0; 128];
    let sv: u8[16] = [0; 16];
    let r_uv_small = gfork_opt::audit_uv_field_reprojection(gt[..], u8b[..], u8b[..], gt[..], fg[..], sh[..], sv[..], 4, 4, 1, 0, th, rep);
    var th_uvn = gfork_opt::VisualThresholds {}; th_uvn.max_uv_rms = nan_v;
    let r_uv_nan = gfork_opt::audit_uv_field_reprojection(gt[..], u8b[..], u8b[..], gt[..], fg[..], sh[..], sv[..], w, h, 1, 0, th_uvn, rep);
    var th_csn = gfork_opt::VisualThresholds {}; th_csn.max_perim_spill_pct = nan_v;
    let r_cs_nan = gfork_opt::audit_carrier_spill(rgba[..], rgba[..], gt[..], fg[..], w, h, 1, 0, th_csn, rep);
    let r_cs_small = gfork_opt::audit_carrier_spill(rgba[..], rgba[..], gt[..], fg[..], 4, 4, 1, 0, th, rep);
    check(r_oob_s < 0.0 && r_oob_s2 < 0.0 && r_tnan < 0.0 && r_tthn < 0.0 && r_tneg < 0.0 &&
          r_thuge < 0.0 && ts.streak[2] == saved_streak && ts.prev_span[2] == saved_span &&
          r_uv_small < 0.0 && r_uv_nan < 0.0 && r_cs_nan < 0.0 && r_cs_small < 0.0,
          "t2: temporal/UV/carrier_spill reject OOB, 1e200 overflow (atomic ts), & NaN/neg thresholds");

    // 5. `audit_visual_frame` & `audit_dom_nodes`: NaN thresholds (incl. span-merge `min_purity=NaN`!) & truncated buffers!
    var th_ic = gfork_opt::VisualThresholds {}; th_ic.min_inst_cov = nan_v;
    var th_fg = gfork_opt::VisualThresholds {}; th_fg.max_fg_bleed = nan_v;
    var th_pu = gfork_opt::VisualThresholds {}; th_pu.min_purity = nan_v;
    var r_v1 = gfork_opt::VisualReport {};
    var r_v2 = gfork_opt::VisualReport {};
    var r_v3 = gfork_opt::VisualReport {};
    let m_v1 = gfork_opt::audit_visual_frame(rgba[..], gt[..], gt[..], fg[..], w, h, 1, 0, th_ic, r_v1);
    let m_v2 = gfork_opt::audit_visual_frame(rgba[..], gt[..], gt[..], fg[..], w, h, 1, 0, th_fg, r_v2);
    let m_v3 = gfork_opt::audit_visual_frame(rgba[..], gt[..], gt[..], fg[..], w, h, 1, 0, th_pu, r_v3);
    // Non-empty truncated optional slices MUST fail closed; empty slices (`len == 0`) still allowed!
    let trunc_fg: u8[8] = [0; 8];
    let trunc_gt: u16[8] = [0; 8];
    let empty_fg: u8[0] = [];
    var r_tr1 = gfork_opt::VisualReport {};
    var r_tr2 = gfork_opt::VisualReport {};
    var r_tr3 = gfork_opt::VisualReport {};
    var r_emp = gfork_opt::VisualReport {};
    let m_tr1 = gfork_opt::audit_visual_frame(rgba[..], gt[..], gt[..], trunc_fg[..], w, h, 1, 0, th, r_tr1);
    let m_tr2 = gfork_opt::audit_visual_frame(rgba[..], trunc_gt[..], gt[..], fg[..], w, h, 1, 0, th, r_tr2);
    let m_tr3 = gfork_opt::audit_carrier_spill(rgba[..], rgba[..], gt[..], trunc_fg[..], w, h, 1, 0, th, r_tr3);
    let m_emp = gfork_opt::audit_visual_frame(rgba[..], gt[..], gt[..], empty_fg[..], w, h, 1, 0, th, r_emp);
    let empty_dom: gfork_opt::DomColorBox[0] = [];
    var r_dom = gfork_opt::VisualReport {};
    let m_dom_nan = gfork_opt::audit_dom_nodes(empty_dom[..], 1, 0, r_dom, nan_v, 45.0, 0.085);
    check(m_v1 < 0.0 && m_v2 < 0.0 && m_v3 < 0.0 &&
          m_tr1 < 0.0 && m_tr2 < 0.0 && m_tr3 < 0.0 && m_emp > 0.0 &&
          m_dom_nan < 0.0 && r_dom.rho < 0.0,
          "t2: audit_visual_frame & audit_dom_nodes fail closed on NaN thresholds & truncated slices (len==0 allowed)");
}

fn test_t3_game_vopr_cbf_and_gm1_to_gm6() {
    let nan_v = binary::f64_of_bits(0x7FF8000000000000);
    let inf_v = binary::f64_of_bits(0x7FF0000000000000);

    // 1. Self-test `GM1..GM6`
    check(gfork_opt::game_vopr_self_test(), "t3: game_vopr_self_test passes baseline + kills GM1..GM6");

    // 2. `game_vopr_cert_escape_cbf`: positive certification + strict fail-closed boundaries!
    let ok_pos, m_pos = gfork_opt::game_vopr_cert_escape_cbf(12.0, 7.2, 2.5);
    let ok_eq, m_eq = gfork_opt::game_vopr_cert_escape_cbf(8.0, 4.0, 4.0);     // exact power-of-2 v_p == v_h!
    let ok_lt, m_lt = gfork_opt::game_vopr_cert_escape_cbf(12.0, 3.0, 5.0);    // v_p < v_h
    let ok_r05, m_r05 = gfork_opt::game_vopr_cert_escape_cbf(0.5, 7.0, 1.0);   // exact r == 0.5
    let ok_rlo, m_rlo = gfork_opt::game_vopr_cert_escape_cbf(0.25, 7.0, 1.0);  // r < 0.5
    let ok_ovf, m_ovf = gfork_opt::game_vopr_cert_escape_cbf(1.0e200, 7.0, 1.0); // r^2 overflow
    let ok_neg, _ = gfork_opt::game_vopr_cert_escape_cbf(12.0, 7.0, -0.1);
    let ok_nan, _ = gfork_opt::game_vopr_cert_escape_cbf(nan_v, 7.0, 1.0);
    let ok_inf, _ = gfork_opt::game_vopr_cert_escape_cbf(12.0, inf_v, 1.0);
    check(ok_pos && m_pos > 0.0 &&
          !ok_eq && m_eq < 0.0 && !ok_lt && m_lt < 0.0 &&
          !ok_r05 && m_r05 < 0.0 && !ok_rlo && m_rlo < 0.0 &&
          !ok_ovf && m_ovf < 0.0 && !ok_neg && !ok_nan && !ok_inf,
          "t3: game_vopr_cert_escape_cbf certifies v_p>v_h & fails closed on v_p<=v_h, r<=0.5, NaN/Inf/ovf");

    // 3. `game_vopr_eval` edge-case fail-closed checks across G1..G7
    let base = gfork_opt::GameVoprMetrics {
        spam_max_combo:  1,
        hero_scores:     [0.24, 0.26, 0.23, 0.27],
        hero_n:          4,
        min_telegraph_s: 0.25,
        arena_radius:    12.0,
        player_speed:    7.2,
        hazard_speed:    2.5,
        reset_ms:        0.18,
        reset_bit_exact: true,
        spike_duty:      0.14,
        crest_factor:    1.62,
    };
    var e1 = base; e1.spam_max_combo = -1;
    var e2 = base; e2.hero_n = 0;
    var e3 = base; e3.hero_scores[2] = -0.1;
    var e4 = base; e4.hero_scores[1] = nan_v;
    var e5 = base; e5.min_telegraph_s = nan_v;
    var e6 = base; e6.reset_ms = -0.01;
    var e7 = base; e7.spike_duty = 0.0;
    var e8 = base; e8.crest_factor = 6.5;
    check(!gfork_opt::game_vopr_eval(e1).g1_no_spam &&
          !gfork_opt::game_vopr_eval(e2).g2_balanced &&
          !gfork_opt::game_vopr_eval(e3).g2_balanced &&
          !gfork_opt::game_vopr_eval(e4).g2_balanced &&
          !gfork_opt::game_vopr_eval(e5).g3_telegraph &&
          !gfork_opt::game_vopr_eval(e6).g5_fast_reset &&
          !gfork_opt::game_vopr_eval(e7).g6_spike_bound &&
          !gfork_opt::game_vopr_eval(e8).g7_pacing,
          "t3: game_vopr_eval rejects negative/NaN/OOB metrics across G1..G7");
}

fn test_t4_goose_wright_and_tune_blast() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    let gb: const u8[:] = gbin[..];
    let r_gw = proc::run([gb, "check", "--no-z3", "--no-bce", "examples/goose_wright/goose_wright.goose"], "", "", 45000);
    check(r_gw.code == 0, "t4: examples/goose_wright/goose_wright.goose passes goose check with upgraded visual_vopr");
    let r_tn = proc::run([gb, "check", "--no-z3", "--no-bce", "tools/tune.goose"], "", "", 45000);
    check(r_tn.code == 0, "t4: tools/tune.goose passes goose check with upgraded visual_vopr");
}

fn main() {
    test_t1_visual_vopr_vm1_to_vm20();
    test_t2_visual_vopr_fail_closed();
    test_t3_game_vopr_cbf_and_gm1_to_gm6();
    test_t4_goose_wright_and_tune_blast();
    print("phase54b_visual_game_vopr_verify: PASS=", g_pass, " FAIL=", g_fail);
    if g_fail != 0 { exit(1); }
}
