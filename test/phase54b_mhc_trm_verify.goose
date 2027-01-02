// Stage 54B (`54B-MHC-TRM-LOOP`):
//   T1: `sinkhorn_mhc_project_f64` (N=4/8/16 signed Birkhoff projection, `||W||_inf < 1.0`,
//       atomic fail-closed abort on 0-row, 0-col, <1e-12 row, NaN/Inf, bad banach_cap/dims)
//   T2: `trm_mhc_decide_f64` (N=4/8/16 contractive TRM, ELT early-exit, 4x/100x OOD spike stability,
//       fail-closed on `||W_rec||_inf == 1.0`, non-converged, NaN/Inf weights even at x=0, 1..256 step cap)
//   T3: `muon_ns3_orth_f64` (square 8x8, wide 4x12, tall 12x4 polar orthogonality & aspect scaling,
//       zero matrix no-op, atomic fail-closed on NaN/Inf/1e200 overflow/bad dims)
//   T4: `gfork_ml::bake_trm` dual bake+runtime Banach proof via `#insert #run`, bit-exact parity vs runtime
//       `trm_mhc_decide_f64`, `#assert !Alloc && !Blocking`, & compile-time fail-closed on `||W_rec||_inf == 1.0`!

import std, os, fs, proc, math, binary, comptime, gfork_prism, gfork_ml;

var g_pass: i64 = 0;
var g_fail: i64 = 0;

fn check(cond: bool, msg: const u8[:]) {
    if cond {
        g_pass += 1;
    } else {
        g_fail += 1;
        eprint("FAIL: ", msg);
    }
}

fn make_trm_weights(in_d: i64, n_hid: i64, n_act: i64,
                    w_in: f64[>..]&, w_rec: f64[>..]&, w_head: f64[>..]&) {
    w_in.clear(); w_rec.clear(); w_head.clear();
    for r in 0..n_hid {
        for d in 0..in_d {
            let v = if (r % in_d) == d { 0.85 } else { ((r + d) % 3 - 1) * 0.15 };
            w_in.push(v);
        }
    }
    for r in 0..n_hid {
        for c in 0..n_hid {
            let v = if r == c { 0.9 } else if ((r + c) & 1) == 0 { 0.25 } else { -0.20 };
            w_rec.push(v);
        }
    }
    let ok = gfork_ml::sinkhorn_mhc_project_f64(w_rec[..], n_hid, 4, 0.85);
    assert(ok);
    for a in 0..n_act {
        for c in 0..n_hid {
            let v = if (c % n_act) == a { 1.4 } else { -0.25 };
            w_head.push(v);
        }
    }
}

#insert #run {
    var wi: f64[>..] = [];
    var wr: f64[>..] = [];
    var wh: f64[>..] = [];
    for r in 0..8 {
        for d in 0..4 {
            wi.push(if (r % 4) == d { 0.85 } else { ((r + d) % 3 - 1) * 0.15 });
        }
    }
    for r in 0..8 {
        for c in 0..8 {
            wr.push(if r == c { 0.9 } else if ((r + c) & 1) == 0 { 0.25 } else { -0.20 });
        }
    }
    assert(gfork_ml::sinkhorn_mhc_project_f64(wr[..], 8, 4, 0.85));
    for a in 0..4 {
        for c in 0..8 {
            wh.push(if (c % 4) == a { 1.4 } else { -0.25 });
        }
    }
    let src = gfork_ml::bake_trm("BakedTrm8", 4, 8, 4, wi[..], wr[..], wh[..], 0.5, 24, 1.0e-3, 0.5);
    emit(src[..]);
};

fn test_t1_sinkhorn_mhc_project() {
    // 1. N = 4, 8, 16 signed Birkhoff projection & strict outward-rounded Banach certification
    //    Use asymmetric column-skewed inputs and assert BOTH row AND column L1 sums ~= 0.88 (kills deleting Sinkhorn loop!).
    let dims: i64[3] = [4, 8, 16];
    var all_ok = true;
    for n in dims {
        var w: f64[>..] = [];
        var orig_neg: u8[>..] = [];
        for r in 0..n {
            for c in 0..n {
                let col_bias: f64 = if c == 0 { 2.5 } else { 0.25 };
                let v = if ((r * 3 + c) & 1) == 0 { col_bias + 0.05 * r } else { -(col_bias + 0.03 * r) };
                w.push(v);
                orig_neg.push(if v < 0.0 { 1 } else { 0 });
            }
        }
        let ok = gfork_ml::sinkhorn_mhc_project_f64(w[..], n, 8, 0.88);
        let norm_up, nok = gfork_prism::banach_mat_inf_norm_up(w[..], n, n);
        if !ok || !nok || !(norm_up < 1.0) || norm_up > 0.89 { all_ok = false; }
        // Verify sign preservation & row L1 sum ~ 0.88 AND col L1 sum ~ 0.88 (doubly stochastic!)
        for r in 0..n {
            var rs: f64 = 0.0;
            for c in 0..n {
                let v = w[r * n + c];
                if orig_neg[r * n + c] == 1 && !(v <= 0.0) { all_ok = false; }
                if orig_neg[r * n + c] == 0 && !(v >= 0.0) { all_ok = false; }
                rs += abs(v);
            }
            if abs(rs - 0.88) > 1.0e-6 { all_ok = false; }
        }
        for c in 0..n {
            var cs: f64 = 0.0;
            for r in 0..n { cs += abs(w[r * n + c]); }
            if abs(cs - 0.88) > 0.05 { all_ok = false; }
        }
    }
    check(all_ok, "t1: Sinkhorn-mHC projects N=4,8,16 onto doubly-stochastic signed Birkhoff polytope (row & col sums ~= 0.88)");

    // 2. Fail-closed Hazard fixtures (0-row, 0-col, <1e-12 row, NaN, Inf, bad cap, bad dims — zero mutation on fail!)
    var w_zrow: f64[16] = [1.0; 16];
    for c in 0..4 { w_zrow[4 + c] = 0.0; } // row 1 all zero!
    check(!gfork_ml::sinkhorn_mhc_project_f64(w_zrow[..], 4) && w_zrow[0] == 1.0 && w_zrow[4] == 0.0,
          "t1: 0-row Sinkhorn fails closed without mutating w");

    var w_zcol: f64[16] = [1.0; 16];
    for r in 0..4 { w_zcol[r * 4 + 2] = 0.0; } // col 2 all zero!
    check(!gfork_ml::sinkhorn_mhc_project_f64(w_zcol[..], 4) && w_zcol[0] == 1.0,
          "t1: 0-col Sinkhorn fails closed without mutating w");

    var w_tiny: f64[16] = [1.0; 16];
    for c in 0..4 { w_tiny[c] = 1.0e-15; } // row 0 sum < 1e-12!
    check(!gfork_ml::sinkhorn_mhc_project_f64(w_tiny[..], 4) && w_tiny[0] == 1.0e-15,
          "t1: <1e-12 degenerate row fails closed without mutating w");

    var w_nan: f64[16] = [1.0; 16];
    w_nan[7] = binary::f64_of_bits(0x7FF8000000000001);
    check(!gfork_ml::sinkhorn_mhc_project_f64(w_nan[..], 4) && w_nan[0] == 1.0,
          "t1: NaN entry fails closed without mutating w");

    var w_inf: f64[16] = [1.0; 16];
    w_inf[3] = binary::f64_of_bits(0x7FF0000000000000);
    check(!gfork_ml::sinkhorn_mhc_project_f64(w_inf[..], 4) && w_inf[0] == 1.0,
          "t1: +Inf entry fails closed without mutating w");

    var w_ok: f64[16] = [0.5; 16];
    check(!gfork_ml::sinkhorn_mhc_project_f64(w_ok[..], 1) &&
          !gfork_ml::sinkhorn_mhc_project_f64(w_ok[..], 17) &&
          !gfork_ml::sinkhorn_mhc_project_f64(w_ok[..], 4, 0, 0.88) &&
          !gfork_ml::sinkhorn_mhc_project_f64(w_ok[..], 4, 3, 1.0) &&
          !gfork_ml::sinkhorn_mhc_project_f64(w_ok[..], 4, 3, 0.0) &&
          !gfork_ml::sinkhorn_mhc_project_f64(w_ok[..], 4, 3, 0.9995),
          "t1: invalid dims, iters<1, and banach_cap >= 0.999 / <= 0 fail closed");

    // Extreme magnitude ratio (`1e100` vs `1e-100`) succeeds cleanly; `1e308` row-sum overflow fails closed!
    var w_ext: f64[16] = [1.0e-100; 16];
    for i in 0..4 { w_ext[i * 4 + i] = 1.0e100; }
    var w_ovf: f64[16] = [1.0e308; 16];
    check(gfork_ml::sinkhorn_mhc_project_f64(w_ext[..], 4, 3, 0.88) &&
          !gfork_ml::sinkhorn_mhc_project_f64(w_ovf[..], 4, 3, 0.88) && w_ovf[0] == 1.0e308,
          "t1: extreme 1e100/1e-100 ratio projects cleanly & 1e308 row-sum overflow fails closed");
}

fn test_t2_trm_mhc_decide_elt_and_ood() {
    // 1. N = 4, 8, 16 convergence + SAME-`halt_eps` ELT early-exit proof (non-confounded!)
    let dims: i64[3] = [4, 8, 16];
    var dim_ok = true;
    var elt_saved = false;
    for nh in dims {
        var wi: f64[>..] = []; var wr: f64[>..] = []; var wh: f64[>..] = [];
        make_trm_weights(4, nh, 4, wi, wr, wh);
        let x: f64[4] = [1.2, -0.4, 0.1, -0.8];
        let o_full = gfork_ml::trm_mhc_decide_f64(x[..], wi[..], wr[..], wh[..], 4, nh, 4, 0.5, 64, 1.0e-4, 0.0);
        let o_elt  = gfork_ml::trm_mhc_decide_f64(x[..], wi[..], wr[..], wh[..], 4, nh, 4, 0.5, 64, 1.0e-4, 0.2);
        if !o_full.ok || !o_elt.ok || o_full.act != o_elt.act || !(o_full.conf > 0.5 && o_full.conf <= 1.0) {
            dim_ok = false;
        }
        if o_elt.steps < o_full.steps { elt_saved = true; }
    }
    check(dim_ok, "t2: trm_mhc_decide_f64 converges cleanly for N=4, 8, 16 with exact action agreement");
    check(elt_saved, "t2: ELT anytime early-exit terminates in fewer steps at IDENTICAL halt_eps=1e-4");

    // 2. 4x & 100x OOD spike stability (0/200 divergence!)
    var wi16: f64[>..] = []; var wr16: f64[>..] = []; var wh16: f64[>..] = [];
    make_trm_weights(4, 16, 4, wi16, wr16, wh16);
    var div_cnt: i64 = 0;
    for t in 0..200 {
        let scale: f64 = if (t & 1) == 0 { 4.0 } else { 100.0 };
        let x_ood: f64[4] = [
            scale * ((t % 7) - 3),
            scale * (((t * 3) % 9) - 4),
            scale * (((t * 5) % 11) - 5),
            scale * (((t * 7) % 5) - 2),
        ];
        let o = gfork_ml::trm_mhc_decide_f64(x_ood[..], wi16[..], wr16[..], wh16[..], 4, 16, 4, 0.5, 64, 1.0e-3, 0.5);
        if !o.ok || !is_finite(o.conf) || o.act < 0 || o.act >= 4 { div_cnt += 1; }
    }
    check(div_cnt == 0, "t2: 0/200 divergence under 4x and 100x OOD input spikes");

    // 3. Fail-closed Hazards: `||W_rec||_inf == 1.0` (identity!), `> 1.0`, non-converged, NaN weights at x=0, step cap 1..256!
    var wi4: f64[>..] = []; var wr4: f64[>..] = []; var wh4: f64[>..] = [];
    make_trm_weights(4, 4, 4, wi4, wr4, wh4);
    let x0: f64[4] = [0.0, 0.0, 0.0, 0.0];
    let x1: f64[4] = [1.0, -0.5, 0.25, -0.75];

    // Exact `||W_rec||_inf == 1.0` identity matrix MUST fail closed!
    let wr_id: f64[16] = [
        1.0, 0.0, 0.0, 0.0,
        0.0, 1.0, 0.0, 0.0,
        0.0, 0.0, 1.0, 0.0,
        0.0, 0.0, 0.0, 1.0,
    ];
    let o_id = gfork_ml::trm_mhc_decide_f64(x1[..], wi4[..], wr_id[..], wh4[..], 4, 4, 4, 0.5, 32, 1.0e-3, 0.5);
    check(!o_id.ok, "t2: ||W_rec||_inf == 1.0 identity matrix fails closed (Banach strict < 1.0)");

    // Non-converged (max_steps=1, tiny halt_eps=1e-12, elt_margin=0.0) MUST fail closed!
    let o_nc = gfork_ml::trm_mhc_decide_f64(x1[..], wi4[..], wr4[..], wh4[..], 4, 4, 4, 0.5, 1, 1.0e-12, 0.0);
    check(!o_nc.ok && o_nc.steps == 1, "t2: non-converged TRM fails closed (ok=false)");

    // NaN weight in `w_head` MUST fail closed EVEN when `x == [0, 0, 0, 0]` (`z == 0`)!
    var wh_nan: f64[>..] = []; wh_nan.append(wh4[..]);
    wh_nan[15] = binary::f64_of_bits(0x7FF8000000000001);
    let o_whn = gfork_ml::trm_mhc_decide_f64(x0[..], wi4[..], wr4[..], wh_nan[..], 4, 4, 4, 0.5, 16, 1.0e-3, 0.0);
    check(!o_whn.ok, "t2: NaN weight in w_head rejected fail-closed even at x=0");

    // NaN in `x`, `w_in` (even at x=0), `halt_eps == 0.0 && elt_margin > 0.0` fail-closed,
    // strict fixed-step `halt_eps == 0.0 && elt_margin == 0.0`, & `max_steps=500` capped == 256!
    let x_nan: f64[4] = [binary::f64_of_bits(0x7FF8000000000001), 0.0, 0.0, 0.0];
    var wi_nan: f64[>..] = []; wi_nan.append(wi4[..]);
    wi_nan[0] = binary::f64_of_bits(0x7FF8000000000001);
    let o_xn = gfork_ml::trm_mhc_decide_f64(x_nan[..], wi4[..], wr4[..], wh4[..], 4, 4, 4, 0.5, 16, 1.0e-3, 0.0);
    let o_win = gfork_ml::trm_mhc_decide_f64(x0[..], wi_nan[..], wr4[..], wh4[..], 4, 4, 4, 0.5, 16, 1.0e-3, 0.0);
    let o_bad_elt = gfork_ml::trm_mhc_decide_f64(x1[..], wi4[..], wr4[..], wh4[..], 4, 4, 4, 0.5, 16, 0.0, 0.25);
    let o_fixed = gfork_ml::trm_mhc_decide_f64(x1[..], wi4[..], wr4[..], wh4[..], 4, 4, 4, 0.5, 5, 0.0, 0.0);
    let o_cap = gfork_ml::trm_mhc_decide_f64(x1[..], wi4[..], wr4[..], wh4[..], 4, 4, 4, 0.01, 500, 1.0e-15, 0.0);
    check(!o_xn.ok && !o_win.ok && !o_bad_elt.ok && o_fixed.ok && o_fixed.steps == 5 &&
          !o_cap.ok && o_cap.steps == 256,
          "t2: NaN x/w_in, halt_eps=0+elt>0 fail-closed, fixed-step exact, & max_steps=500 capped == 256");
}

fn test_t3_muon_ns3_orth() {
    // 1. Square 8x8, Wide 4x12, Tall 12x4 polar orthogonality & aspect-ratio scaling!
    //    Keller-Jordan quintic (`3.4445x - 4.775x^3 + 2.0315x^5`) converges to fixed-point singular value `x* ~= 0.868`
    //    (`x*^2 ~= 0.753`), driving off-diagonals near 0 and diagonals into `[0.55, 1.15] * aspect^2`!
    // (a) Square 8x8: U * U^T ~= x*^2 * I_8
    var sq: f64[64] = [0.0; 64];
    for r in 0..8 {
        for c in 0..8 {
            sq[r * 8 + c] = if r == c { 2.0 + 0.1 * r } else { ((r * 5 + c * 3) % 7 - 3) * 0.2 };
        }
    }
    let ok_sq = gfork_ml::muon_ns3_orth_f64(sq[..], 8, 8, 5);
    var off_sq: f64 = 0.0;
    var dmin_sq: f64 = 1e9; var dmax_sq: f64 = 0.0;
    for i in 0..8 {
        for j in 0..8 {
            var dot: f64 = 0.0;
            for k in 0..8 { dot += sq[i * 8 + k] * sq[j * 8 + k]; }
            if i == j {
                if dot < dmin_sq { dmin_sq = dot; }
                if dot > dmax_sq { dmax_sq = dot; }
            } else if abs(dot) > off_sq {
                off_sq = abs(dot);
            }
        }
    }
    check(ok_sq && off_sq < 0.35 && dmin_sq >= 0.49 && dmax_sq <= 1.35 && (dmax_sq / dmin_sq) < 2.0,
          "t3: Muon NS3 orthogonalizes 8x8 square matrix into Keller-Jordan polar basin");

    // (b) Wide 4x12: U * U^T ~= x*^2 * I_4 (aspect = sqrt(max(1, 4/12)) = 1.0)
    var wd: f64[48] = [0.0; 48];
    for r in 0..4 {
        for c in 0..12 {
            wd[r * 12 + c] = if (c % 4) == r { 1.5 } else { ((r + c) % 5 - 2) * 0.15 };
        }
    }
    let ok_wd = gfork_ml::muon_ns3_orth_f64(wd[..], 4, 12, 5);
    var off_wd: f64 = 0.0;
    var dmin_wd: f64 = 1e9; var dmax_wd: f64 = 0.0;
    for i in 0..4 {
        for j in 0..4 {
            var dot: f64 = 0.0;
            for k in 0..12 { dot += wd[i * 12 + k] * wd[j * 12 + k]; }
            if i == j {
                if dot < dmin_wd { dmin_wd = dot; }
                if dot > dmax_wd { dmax_wd = dot; }
            } else if abs(dot) > off_wd {
                off_wd = abs(dot);
            }
        }
    }
    check(ok_wd && off_wd < 0.45 && dmin_wd >= 0.49 && dmax_wd <= 1.35 && (dmax_wd / dmin_wd) < 1.5,
          "t3: Muon NS3 orthogonalizes 4x12 wide matrix cleanly");

    // (c) Tall 12x4: U^T * U ~= (12/4) * x*^2 * I_4 ~= 2.26 * I_4 (Muon aspect scaling sqrt(rows/cols)!)
    var tl: f64[48] = [0.0; 48];
    for r in 0..12 {
        for c in 0..4 {
            tl[r * 4 + c] = if (r % 4) == c { 1.5 } else { ((r * 3 + c) % 5 - 2) * 0.15 };
        }
    }
    let ok_tl = gfork_ml::muon_ns3_orth_f64(tl[..], 12, 4, 5);
    var off_tl: f64 = 0.0;
    var dmin_tl: f64 = 1e9; var dmax_tl: f64 = 0.0;
    for i in 0..4 {
        for j in 0..4 {
            var dot: f64 = 0.0;
            for r in 0..12 { dot += tl[r * 4 + i] * tl[r * 4 + j]; }
            if i == j {
                if dot < dmin_tl { dmin_tl = dot; }
                if dot > dmax_tl { dmax_tl = dot; }
            } else if abs(dot) > off_tl {
                off_tl = abs(dot);
            }
        }
    }
    check(ok_tl && off_tl < 0.90 && dmin_tl >= 1.50 && dmax_tl <= 4.05 && (dmax_tl / dmin_tl) < 2.0,
          "t3: Muon NS3 orthogonalizes 12x4 tall matrix with sqrt(rows/cols) aspect scale");

    // 2. Zero/subnormal matrix no-op, 1x1 edge, & NaN / +Inf / 1e200 overflow / bad-dims atomic fail-closed
    var z_mat: f64[16] = [0.0; 16];
    var tiny_mat: f64[16] = [1.0e-10; 16]; // f2 = 16e-20 <= 1e-18 -> no-op
    var one_mat: f64[1] = [5.0];
    check(gfork_ml::muon_ns3_orth_f64(z_mat[..], 4, 4) && z_mat[0] == 0.0 &&
          gfork_ml::muon_ns3_orth_f64(tiny_mat[..], 4, 4) && tiny_mat[0] == 1.0e-10 &&
          gfork_ml::muon_ns3_orth_f64(one_mat[..], 1, 1, 3) && one_mat[0] > 0.5 && one_mat[0] < 1.3,
          "t3: zero/subnormal no-op & 1x1 Muon work cleanly");

    var bad_nan: f64[16] = [1.0; 16];
    bad_nan[5] = binary::f64_of_bits(0x7FF8000000000001);
    var bad_inf: f64[16] = [1.0; 16];
    bad_inf[2] = binary::f64_of_bits(0x7FF0000000000000);
    check(!gfork_ml::muon_ns3_orth_f64(bad_nan[..], 4, 4) && bad_nan[0] == 1.0 &&
          !gfork_ml::muon_ns3_orth_f64(bad_inf[..], 4, 4) && bad_inf[0] == 1.0,
          "t3: NaN/+Inf Muon fails closed without mutating g");

    var bad_ovf: f64[16] = [1.0e200; 16];
    check(!gfork_ml::muon_ns3_orth_f64(bad_ovf[..], 4, 4) && bad_ovf[0] == 1.0e200,
          "t3: 1e200 f2-overflow Muon fails closed without mutating g");

    var bad_dim: f64[16] = [1.0; 16];
    check(!gfork_ml::muon_ns3_orth_f64(bad_dim[..], 0, 4) &&
          !gfork_ml::muon_ns3_orth_f64(bad_dim[..], 33, 4) &&
          !gfork_ml::muon_ns3_orth_f64(bad_dim[..], 5, 4) &&
          !gfork_ml::muon_ns3_orth_f64(bad_dim[..], 4, 4, 0),
          "t3: invalid dims / short slice / iters<1 Muon fails closed");
}

fn test_t4_bake_trm_dual_proof() {
    // 1. Verify `#insert #run gfork_ml::bake_trm("BakedTrm8", ...)` metadata card & bit-exact runtime parity!
    let norm_up = float_text::f64_from_bits(BakedTrm8_TRM_CARD.norm_inf_up_bits);
    let gamma_up = float_text::f64_from_bits(BakedTrm8_TRM_CARD.gamma_eff_bits);
    let rad_up = float_text::f64_from_bits(BakedTrm8_TRM_CARD.rad_star_bits);
    check(BakedTrm8_TRM_CARD.in_d == 4 && BakedTrm8_TRM_CARD.n_hid == 8 &&
          BakedTrm8_TRM_CARD.n_act == 4 && BakedTrm8_TRM_CARD.max_steps == 24 &&
          BakedTrm8_TRM_CARD.blake3_hex.len == 64 &&
          norm_up > 0.0 && norm_up < 1.0 && gamma_up > 0.0 && gamma_up < 1.0 && rad_up > 0.0,
          "t4: BakedTrm8_TRM_CARD carries certified outward-rounded Banach proof & 64-hex BLAKE3 pin");

    var wi: f64[>..] = []; var wr: f64[>..] = []; var wh: f64[>..] = [];
    make_trm_weights(4, 8, 4, wi, wr, wh);
    let xs: f64[4] = [1.5, -0.75, 0.25, -1.25];
    let o_baked = BakedTrm8_decide(xs[..]);
    let o_rt = gfork_ml::trm_mhc_decide_f64(xs[..], wi[..], wr[..], wh[..], 4, 8, 4, 0.5, 24, 1.0e-3, 0.5);
    var bit_eq = o_baked.ok && o_rt.ok && o_baked.act == o_rt.act && o_baked.steps == o_rt.steps &&
                 binary::bits_of_f64(o_baked.conf) == binary::bits_of_f64(o_rt.conf);
    for a in 0..4 {
        if binary::bits_of_f64(o_baked.logits[a]) != binary::bits_of_f64(o_rt.logits[a]) { bit_eq = false; }
    }
    check(bit_eq, "t4: baked BakedTrm8_decide matches runtime trm_mhc_decide_f64 bit-for-bit");

    // 2. Hyperparameter BLAKE3 pinning & `-0.0` == `+0.0` canonical bit-identity in `bake_trm`!
    let s_p0 = gfork_ml::bake_trm("PinA", 4, 8, 4, wi[..], wr[..], wh[..], 0.5, 24, 0.0, 0.0);
    let s_n0 = gfork_ml::bake_trm("PinA", 4, 8, 4, wi[..], wr[..], wh[..], 0.5, 24, binary::f64_of_bits(0x8000000000000000), binary::f64_of_bits(0x8000000000000000));
    let s_km = gfork_ml::bake_trm("PinA", 4, 8, 4, wi[..], wr[..], wh[..], 0.6, 24, 0.0, 0.0);
    let s_he = gfork_ml::bake_trm("PinA", 4, 8, 4, wi[..], wr[..], wh[..], 0.5, 24, 1.0e-3, 0.0);
    let s_em = gfork_ml::bake_trm("PinA", 4, 8, 4, wi[..], wr[..], wh[..], 0.5, 24, 1.0e-3, 0.25);
    let key = "blake3_hex: \"";
    let k_p0 = find_bytes(s_p0[..], key);
    let k_n0 = find_bytes(s_n0[..], key);
    let k_km = find_bytes(s_km[..], key);
    let k_he = find_bytes(s_he[..], key);
    let k_em = find_bytes(s_em[..], key);
    let klen = key.len;
    let hex_ok = k_p0 >= 0 && k_n0 >= 0 && k_km >= 0 && k_he >= 0 && k_em >= 0 &&
                 k_p0 + klen + 64 <= s_p0.len && k_n0 + klen + 64 <= s_n0.len &&
                 k_km + klen + 64 <= s_km.len && k_he + klen + 64 <= s_he.len &&
                 k_em + klen + 64 <= s_em.len;
    let pin_ok = hex_ok &&
                 s_p0[..] == s_n0[..] &&
                 s_p0[(k_p0 + klen)..(k_p0 + klen + 64)] == s_n0[(k_n0 + klen)..(k_n0 + klen + 64)] &&
                 s_p0[(k_p0 + klen)..(k_p0 + klen + 64)] != s_km[(k_km + klen)..(k_km + klen + 64)] &&
                 s_p0[(k_p0 + klen)..(k_p0 + klen + 64)] != s_he[(k_he + klen)..(k_he + klen + 64)] &&
                 s_he[(k_he + klen)..(k_he + klen + 64)] != s_em[(k_em + klen)..(k_em + klen + 64)];
    check(pin_ok, "t4: bake_trm canonicalizes -0.0==+0.0 & BLAKE3-pins km_alpha/halt_eps/elt_margin");

    // 3. Compile-time bake `--comptime-pure --comptime-strict` + reject `||W_rec||_inf == 1.0`!
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var td: u8[>..] = [];
    assert(temp_dir(td));
    var work: u8[>..] = [];
    fs::join(work, td[..], str("gfork_p54b_trm_", pid(), "_", clock_ns()));
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    var p_pure: u8[>..] = []; fs::join(p_pure, work[..], "pure_trm_bake.goose");
    let pure_src =
        "import std, comptime, gfork_ml;\n#insert #run {\n    let wi: f64[8] = [0.5; 8];\n    let wr: f64[16] = [0.2,0.1,0.1,0.1, 0.1,0.2,0.1,0.1, 0.1,0.1,0.2,0.1, 0.1,0.1,0.1,0.2];\n    let wh: f64[8] = [0.5; 8];\n    emit(gfork_ml::bake_trm(\"PureTrm\", 2, 4, 2, wi[..], wr[..], wh[..])[..]);\n};\nfn main() { let x: f64[2] = [0.5, -0.5]; let o = PureTrm_decide(x[..]); assert(o.ok); }\n";
    assert(write_file(p_pure[..], pure_src));
    let gb: const u8[:] = gbin[..];
    let pp: const u8[:] = p_pure[..];
    let r_pure = proc::run([gb, "check", "--comptime-pure", "--comptime-strict", pp], "", "", 45000);
    check(r_pure.code == 0, "t4: bake_trm passes --comptime-pure --comptime-strict cleanly");

    var p_bad: u8[>..] = []; fs::join(p_bad, work[..], "bad_trm_bake.goose");
    let bad_src =
        "import std, comptime, gfork_ml;\n#insert #run {\n    let wi: f64[8] = [0.5; 8];\n    let wr: f64[16] = [1.0,0.0,0.0,0.0, 0.0,1.0,0.0,0.0, 0.0,0.0,1.0,0.0, 0.0,0.0,0.0,1.0];\n    let wh: f64[8] = [0.5; 8];\n    emit(gfork_ml::bake_trm(\"BadTrm\", 2, 4, 2, wi[..], wr[..], wh[..])[..]);\n};\nfn main() {}\n";
    assert(write_file(p_bad[..], bad_src));
    let pb: const u8[:] = p_bad[..];
    let r_bad = proc::run([gb, "check", pb], "", "", 45000);
    check(r_bad.code != 0 &&
          (find_bytes(r_bad.err[..], "Banach contraction proof failed") >= 0 ||
           find_bytes(r_bad.out[..], "Banach contraction proof failed") >= 0),
          "t4: bake_trm rejects ||W_rec||_inf == 1.0 at compile time (fail-closed)");
}

fn main() {
    test_t1_sinkhorn_mhc_project();
    test_t2_trm_mhc_decide_elt_and_ood();
    test_t3_muon_ns3_orth();
    test_t4_bake_trm_dual_proof();
    print("phase54b_mhc_trm_verify: PASS=", g_pass, " FAIL=", g_fail);
    if g_fail != 0 { exit(1); }
}
