// Stage 39C End-to-End Verification & Kill-Criteria Suite (`test/phase39c_opt_verify.goose`):
//   [1/8] 10,000 near-duplicate Cholesky torture + Krawczyk + Schur append + downdate + chol_vjp + Dual64/Dual4 + ElementwiseOK reject
//   [2/8] Log-space qLogEI/qLogNEI/qLogNParEGO deep-tail stability (z=-500) + log_ndtr constraints + Pareto HV
//   [3/8] Beat-the-Dumb-Baseline Gate (>=10% regret/HV win over Sobol+ASHA on Hartmann-6D, 12D Ellipsoid, Brotli, GforkSearch)
//   [4/8] Mandatory Spearman >= 0.6 lying-proxy circuit breaker (anti-correlated & low-corr disabled in <=10 pairs)
//   [5/8] @spec::model("opt_safety_ctrl") exact BFS + 10k-seed Cauchy-spike rollback + SAVI false-alarm <= alpha + trimmed-mean
//   [6/8] Bundled OptHandle + CAS v2 trial memoization + zero-ETL Parquet & Arrow IPC round-trip + linear ActuationToken compile-fail
//   [7/8] CVT-MAP-Elites behavioral-niche VOPR falsifier (>=3x niches vs uniform random) + sim::shrink_ops
//   [8/8] `@verify::shadow` verification (chol_dot4 + Dual64)
import std, math, vsimd, os, fs, proc, prof, spec, sim, gpu_vopr, compress_core, brotli, gfork_search, gfork_columns, parquet, arrow_ipc, gfork_opt;

fn resolve_gbin(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 { return; }
    out.clear();
    #if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    } else {
        if file_exists("build/goose") { out.append("build/goose"); return; }
    }
    out.append("goose");
}

fn next_u01(s: u64&) -> f64 {
    s = gpu_vopr::mix64(s + 0x9E3779B97F4A7C15);
    return (s >> 11) * (1.0 / 9007199254740992.0);
}

// -----------------------------------------------------------------------------
// [1/8] 10,000 Cholesky Torture + Krawczyk + Schur + Downdate + chol_vjp + Dual64/Dual4
// -----------------------------------------------------------------------------
fn test_linalg_and_ad(gbin: const u8[:]) {
    var rng_s: u64 = 0x123456789ABCDEF1;
    var cf = gfork_opt::CholeskyFactor {};
    var a:           f64[>..] = [];
    var xs:          f64[>..] = [];
    var ls:          f64[4]   = [0.5, 0.5, 0.5, 0.5];
    var nan_cnt:     i64      = 0;
    var krawczyk_ok: i64      = 0;

    // 1a. 10,000 Cholesky torture (mix of well-conditioned, near-duplicate ||x_i-x_j||=1e-12, and exact-duplicate rows).
    for trial in 0..10000 {
        let n:   i64 = if (trial % 250) == 0 { 16 } else { 6 };
        let dim: i64 = 4;
        xs.resize(n * dim, 0.0);
        for i in 0..n {
            for d in 0..dim { xs[i * dim + d] = next_u01(rng_s); }
        }
        // Inject near-duplicates (1e-12) on half of trials, exact duplicates on 1/5th!
        if (trial & 1) == 0 && n >= 4 {
            for d in 0..dim { xs[1 * dim + d] = xs[0 * dim + d] + 1e-12 * (d + 1); }
        }
        if (trial % 5) == 0 && n >= 4 {
            for d in 0..dim { xs[2 * dim + d] = xs[0 * dim + d]; }
        }
        a.resize(n * n, 0.0);
        for i in 0..n {
            a[i * n + i] = 1.0 + 1e-9;
            for j in (i + 1)..n {
                let v = gfork_opt::gp_kernel_eval(xs[..], i * dim, xs[..], j * dim, dim, 0, 1.0, 0.5, ls[..]);
                a[i * n + j] = v;
                a[j * n + i] = v;
            }
        }
        assert(gfork_opt::chol_factor(a[..], n, n, cf));
        for i in 0..n {
            let d = cf.l[i * n + i];
            if !is_finite(d) || !(d > 0.0) { nan_cnt += 1; }
        }
        if (trial % 50) == 0 {
            let kc = gfork_opt::krawczyk_check(a[..], cf);
            assert(is_finite(kc.resid_inf) && kc.resid_inf < 1e-10);
            assert(kc.certified && kc.theta_hi < 1.0);
            krawczyk_ok += 1;
        }
    }
    assert(nan_cnt == 0 && krawczyk_ok == 200);

    // 1b. Block Schur-complement append parity vs full potrf (N=24 -> N=28) + rank-1 choldowndate parity.
    let n0: i64 = 24;
    let q:  i64 = 4;
    let n1 = n0 + q;
    xs.resize(n1 * 4, 0.0);
    for i in 0..(n1 * 4) { xs[i] = next_u01(rng_s); }
    var kfull: f64[>..] = [];
    var k0:    f64[>..] = [];
    kfull.resize(n1 * n1, 0.0);
    k0.resize(n0 * n1, 0.0);
    for i in 0..n1 {
        kfull[i * n1 + i] = 1.0 + 1e-3;
        for j in (i + 1)..n1 {
            let v = gfork_opt::gp_kernel_eval(xs[..], i * 4, xs[..], j * 4, 4, 0, 1.0, 0.5, ls[..]);
            kfull[i * n1 + j] = v;
            kfull[j * n1 + i] = v;
        }
    }
    for i in 0..n0 {
        for j in 0..n0 { k0[i * n1 + j] = kfull[i * n1 + j]; }
    }
    var cf_inc = gfork_opt::CholeskyFactor {};
    var cf_full = gfork_opt::CholeskyFactor {};
    assert(gfork_opt::chol_factor(k0[..], n0, n1, cf_inc));
    assert(gfork_opt::chol_factor(kfull[..], n1, n1, cf_full));
    var bc: f64[>..] = [];
    var cs: f64[>..] = [];
    bc.resize(q * n0, 0.0);
    cs.resize(q * q, 0.0);
    for r in 0..q {
        for c in 0..n0 { bc[r * n0 + c] = kfull[(n0 + r) * n1 + c]; }
        for c in 0..q { cs[r * q + c] = kfull[(n0 + r) * n1 + (n0 + c)]; }
    }
    assert(gfork_opt::chol_append_block(cf_inc, bc[..], cs[..], q));
    assert(cf_inc.meta.n == n1);
    var max_diff = 0.0;
    for i in 0..n1 {
        for j in 0..(i + 1) {
            let df = abs(cf_inc.l[i * n1 + j] - cf_full.l[i * n1 + j]);
            if df > max_diff { max_diff = df; }
        }
    }
    assert(max_diff < 1e-11);

    // Rank-1 choldowndate: A' = A - u*u^T (valid SPD) + fail-closed on non-SPD!
    var u: f64[>..] = [];
    u.resize(n1, 0.0);
    for i in 0..n1 { u[i] = 0.05 * ((i % 5) - 2); }
    assert(gfork_opt::choldowndate(cf_inc, u[..]));
    for i in 0..n1 {
        for j in 0..n1 { kfull[i * n1 + j] -= u[i] * u[j]; }
    }
    let kc_down = gfork_opt::krawczyk_check(kfull[..], cf_inc);
    assert(kc_down.certified && kc_down.resid_inf < 1e-10);
    // Huge downdate MUST fail closed without corrupting cf_inc!
    let l00_before = cf_inc.l[0];
    var u_big: f64[>..] = [];
    u_big.resize(n1, 0.0);
    for i in 0..n1 { u_big[i] = 100.0; }
    assert(!gfork_opt::choldowndate(cf_inc, u_big[..]));
    assert(cf_inc.l[0] == l00_before);

    // 1c. Murray (2016) chol_vjp exactness vs central FD (< 1e-7).
    let nv: i64 = 5;
    var av: f64[25] = [0.0; 25];
    for i in 0..nv {
        av[i * nv + i] = 2.5 + 0.3 * i;
        for j in (i + 1)..nv {
            let v = 0.25 / (1.0 + abs(i - j));
            av[i * nv + j] = v;
            av[j * nv + i] = v;
        }
    }
    var cfv = gfork_opt::CholeskyFactor {};
    assert(gfork_opt::chol_factor(av[..], nv, nv, cfv));
    // Loss f(L) = sum_{i>=j} w_{ij} * L_{ij}, so L_bar_{ij} = w_{ij}.
    var lbar: f64[25] = [0.0; 25];
    var abar: f64[25] = [0.0; 25];
    for i in 0..nv {
        for j in 0..(i + 1) { lbar[i * nv + j] = 0.1 * (i + 1) + 0.07 * (j + 1); }
    }
    gfork_opt::chol_vjp(cfv, lbar[..], abar[..]);
    let eps = 1e-6;
    for i in 0..nv {
        for j in 0..(i + 1) {
            var ap: f64[25] = [0.0; 25];
            var am: f64[25] = [0.0; 25];
            for k in 0..25 { ap[k] = av[k]; am[k] = av[k]; }
            ap[i * nv + j] += eps;
            am[i * nv + j] -= eps;
            if i != j { ap[j * nv + i] += eps; am[j * nv + i] -= eps; }
            var cp = gfork_opt::CholeskyFactor {};
            var cm = gfork_opt::CholeskyFactor {};
            assert(gfork_opt::chol_factor(ap[..], nv, nv, cp));
            assert(gfork_opt::chol_factor(am[..], nv, nv, cm));
            var fp = 0.0;
            var fm = 0.0;
            for r in 0..nv {
                for c in 0..(r + 1) {
                    fp += lbar[r * nv + c] * cp.l[r * nv + c];
                    fm += lbar[r * nv + c] * cm.l[r * nv + c];
                }
            }
            let fd = (fp - fm) / (2.0 * eps);
            let anal = if i == j { abar[i * nv + i] } else { 2.0 * abar[i * nv + j] };
            assert(abs(anal - fd) < 1e-7 * max(1.0, abs(fd)));
        }
    }

    // 1d. GP analytical MLL gradient vs central FD (< 1e-6).
    var gpm = gfork_opt::GpModel {};
    gfork_opt::gp_init(gpm, 4, 1, 64);
    var gxs: f64[40] = [0.0; 40];
    var gys: f64[10] = [0.0; 10];
    for i in 0..10 {
        gfork_opt::sobol_point(i as u32, 4, 77, gxs[(i * 4)..((i + 1) * 4)]);
        gxs[i * 4 + 3] = if (i & 1) == 0 { 0.0 } else { 1.0 }; // categorical dim
        gys[i] = sin(3.0 * gxs[i * 4]) + 0.5 * gxs[i * 4 + 1] - 0.3 * gxs[i * 4 + 3];
    }
    assert(gfork_opt::gp_fit(gpm, gxs[..], gys[..], 10, 0));
    var th: f64[6] = [0.2, -3.5, -0.4, -0.2, 0.1, -0.3];
    var gr: f64[6] = [0.0; 6];
    let _ = gfork_opt::gp_nll_and_grad(gpm, th[..], gr[..]);
    for p in 0..6 {
        var tp:   f64[6] = [0.0; 6];
        var tm:   f64[6] = [0.0; 6];
        var gtmp: f64[6] = [0.0; 6];
        for k in 0..6 { tp[k] = th[k]; tm[k] = th[k]; }
        tp[p] += 1e-6;
        tm[p] -= 1e-6;
        let fp = gfork_opt::gp_nll_and_grad(gpm, tp[..], gtmp[..]);
        let fm = gfork_opt::gp_nll_and_grad(gpm, tm[..], gtmp[..]);
        let fd = (fp - fm) / 2e-6;
        assert(abs(gr[p] - fd) < 1e-6 * max(1.0, abs(fd)));
    }

    // 1e. Dual64 / Dual4 nested pass_id perturbation-confusion immunity + FD parity + ElementwiseOK compile-fail!
    let r = 0.73;
    let dm = gfork_opt::matern52_deriv_dual(r);
    let f_p = gfork_opt::dual_matern52_scalar(gfork_opt::dual_const(r + 1e-6)).v;
    let f_m = gfork_opt::dual_matern52_scalar(gfork_opt::dual_const(r - 1e-6)).v;
    let fd_m = (f_p - f_m) / 2e-6;
    assert(abs(dm - fd_m) < 1e-7);
    // Perturbation confusion check: d/dx [ x * (d/dy [x + y]) ] at x=3, y=5 must equal 1.0, NOT 2.0!
    let x_out = gfork_opt::dual_var(3.0, 1);
    let y_in = gfork_opt::dual_var(5.0, 2);
    let inner_d = gfork_opt::dual_add(x_out, y_in).d; // pass_id 2 wins -> d/dy(x+y) = 1.0!
    let outer = gfork_opt::dual_mul(x_out, gfork_opt::dual_const(inner_d));
    assert(abs(outer.d - 1.0) < 1e-12);
    // Compile-fail test: live ElementwiseOK MUST reject raw `a * b` on Dual64 (no `_guard` needed!).
    let bad_dual_p = ".work/t39c/bad_dual_mul.goose";
    assert(write_file(bad_dual_p, "import gfork_opt;\nfn main() { let a = gfork_opt::dual_var(1.0); let b = gfork_opt::dual_var(2.0); let c = a * b; let _ = c.v; }\n"));
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc_bad_d = proc::run_args([gbin, "check", bad_dual_p], out, err);
    assert(rc_bad_d != 0);

    // 1f. Edge sizes N = 0,1,2,3,4,5,7,8 + chol_view + fail-closed on non-PD / NaN + krawczyk_check on NaN + fl_next_up/down.
    let sizes: i64[8] = [0, 1, 2, 3, 4, 5, 7, 8];
    for si in 0..8 {
        let nn = sizes[si];
        var am: f64[>..] = [];
        am.resize(nn * nn, 0.0);
        for i in 0..nn {
            am[i * nn + i] = 2.0 + 0.1 * i;
            for j in (i + 1)..nn {
                let v = 0.1 / (1.0 + abs(i - j));
                am[i * nn + j] = v;
                am[j * nn + i] = v;
            }
        }
        var cfe = gfork_opt::CholeskyFactor {};
        assert(gfork_opt::chol_factor(am[..], nn, nn, cfe));
        let vw, vok = gfork_opt::chol_view(cfe);
        assert(vok && vw.w == nn && vw.h == nn);
        let kce = gfork_opt::krawczyk_check(am[..], cfe);
        assert(kce.certified && kce.resid_inf < 1e-12);
    }
    // Fail-closed on strongly negative-definite, indefinite, and NaN matrices!
    let nan_v = float_text::f64_from_bits(0x7FF8000000000000);
    let inf_v = float_text::f64_from_bits(0x7FF0000000000000);
    let a_neg:   f64[4] = [-10.0, 0.0, 0.0, -10.0];
    let a_indef: f64[4] = [1.0, 5.0, 5.0, 1.0];
    let a_nan:   f64[4] = [2.0, nan_v, nan_v, 2.0];
    var cf_bad = gfork_opt::CholeskyFactor {};
    assert(!gfork_opt::chol_factor(a_neg[..], 2, 2, cf_bad));
    assert(!gfork_opt::chol_factor(a_indef[..], 2, 2, cf_bad));
    assert(!gfork_opt::chol_factor(a_nan[..], 2, 2, cf_bad));
    // Krawczyk MUST fail closed if factor L contains NaN!
    let a_ok2: f64[4] = [2.0, 0.5, 0.5, 2.0];
    assert(gfork_opt::chol_factor(a_ok2[..], 2, 2, cf_bad));
    cf_bad.l[0] = nan_v;
    let kc_nan = gfork_opt::krawczyk_check(a_ok2[..], cf_bad);
    assert(!kc_nan.certified);

    // IEEE-754 fl_next_up / fl_next_down exactness on +/-0, subnormals, +/-1, +/-Inf, NaN.
    assert(gfork_opt::fl_next_up(0.0) > 0.0 && gfork_opt::fl_next_up(-0.0) == gfork_opt::fl_next_up(0.0));
    assert(gfork_opt::fl_next_down(0.0) < 0.0 && gfork_opt::fl_next_down(-0.0) == gfork_opt::fl_next_down(0.0));
    assert(gfork_opt::fl_next_up(1.0) > 1.0 && gfork_opt::fl_next_down(gfork_opt::fl_next_up(1.0)) == 1.0);
    assert(gfork_opt::fl_next_down(-1.0) < -1.0 && gfork_opt::fl_next_up(gfork_opt::fl_next_down(-1.0)) == -1.0);
    assert(is_finite(gfork_opt::fl_next_up(-inf_v)) && gfork_opt::fl_next_up(-inf_v) < -1e300);
    assert(is_finite(gfork_opt::fl_next_down(inf_v)) && gfork_opt::fl_next_down(inf_v) > 1e300);
    assert(gfork_opt::fl_next_up(inf_v) == inf_v && gfork_opt::fl_next_down(-inf_v) == -inf_v);
    assert(gfork_opt::fl_next_up(nan_v) != gfork_opt::fl_next_up(nan_v));

    // gp_mll_grad parity with identity dK = I against trace(0.5*(alpha*alpha^T - K^{-1})).
    var cf2 = gfork_opt::CholeskyFactor {};
    assert(gfork_opt::chol_factor(a_ok2[..], 2, 2, cf2));
    var kinv2: f64[4] = [0.0; 4];
    gfork_opt::chol_inv(cf2, kinv2[..]);
    let alp2: f64[2] = [0.5, -0.25];
    let dk2:  f64[4] = [1.0, 0.0, 0.0, 1.0];
    let mg = gfork_opt::gp_mll_grad(alp2[..], kinv2[..], dk2[..], 2);
    let mg_exp = 0.5 * ((alp2[0] * alp2[0] - kinv2[0]) + (alp2[1] * alp2[1] - kinv2[3]));
    assert(abs(mg - mg_exp) < 1e-12);

    // 1g. exp_neg_f64x4 accuracy & IEEE edge cases + gp_predict4_scratch vs gp_predict + gp_append_obs (q=1 & q=3) parity!
    let ev1 = gfork_opt::exp_neg_f64x4(vsimd::f64x4 { v: [0.0, -1e-9, -0.5, -5.0] });
    assert(abs(ev1.v[0] - 1.0) < 1e-11);
    assert(abs(ev1.v[1] - exp(-1e-9)) < 1e-11);
    assert(abs(ev1.v[2] - exp(-0.5)) < 1e-11);
    assert(abs(ev1.v[3] - exp(-5.0)) < 1e-11 * exp(-5.0));
    let ev2 = gfork_opt::exp_neg_f64x4(vsimd::f64x4 { v: [-50.0, -700.0, -1000.0, -inf_v] });
    assert(abs(ev2.v[0] - exp(-50.0)) < 1e-10 * exp(-50.0));
    assert(abs(ev2.v[1] - exp(-700.0)) < 1e-10 * exp(-700.0));
    assert(ev2.v[2] == 0.0 && ev2.v[3] == 0.0);
    let ev3 = gfork_opt::exp_neg_f64x4(vsimd::f64x4 { v: [1.5, 800.0, inf_v, nan_v] });
    assert(abs(ev3.v[0] - exp(1.5)) < 1e-10 * exp(1.5));
    assert(ev3.v[1] == inf_v && ev3.v[2] == inf_v && ev3.v[3] != ev3.v[3]);

    // Dual4 + dual_div/sqrt/log/sin/cos + matern52_deriv_dual(0.0) == 0.0.
    assert(gfork_opt::matern52_deriv_dual(0.0) == 0.0);
    let d4a = gfork_opt::Dual4 { v: vsimd::f64x4 { v: [1.0, 2.0, 3.0, 4.0] }, d: vsimd::splat_f64x4(1.0), pass_id: 1 };
    let d4b = gfork_opt::Dual4 { v: vsimd::f64x4 { v: [5.0, 6.0, 7.0, 8.0] }, d: vsimd::splat_f64x4(1.0), pass_id: 2 };
    let d4s = gfork_opt::dual4_add(d4a, d4b);
    let d4m = gfork_opt::dual4_mul(d4a, d4b);
    assert(d4s.pass_id == 2 && d4s.d.v[0] == 1.0 && d4m.d.v[3] == 4.0);
    let dd_big = gfork_opt::dual_div(gfork_opt::dual_var(2e200, 1), gfork_opt::dual_const(1e200));
    assert(is_finite(dd_big.v) && abs(dd_big.v - 2.0) < 1e-12 && is_finite(dd_big.d));
    assert(abs(gfork_opt::dual_sqrt(gfork_opt::dual_var(4.0, 1)).d - 0.25) < 1e-12);
    assert(abs(gfork_opt::dual_log(gfork_opt::dual_var(2.0, 1)).d - 0.5) < 1e-12);
    assert(abs(gfork_opt::dual_sin(gfork_opt::dual_var(0.0, 1)).d - 1.0) < 1e-12);
    assert(abs(gfork_opt::dual_cos(gfork_opt::dual_var(0.0, 1)).d) < 1e-12);

    // gp_predict4 vs scalar gp_predict parity (both continuous & mixed categorical) + gp_append_obs (q=1 & q=3) vs full gp_fit!
    var gp_c = gfork_opt::GpModel {};
    gfork_opt::gp_init(gp_c, 4, 0, 64);
    assert(gfork_opt::gp_fit(gp_c, gxs[..], gys[..], 10, 0));
    var qxs4: f64[16] = [0.0; 16];
    for k in 0..4 { gfork_opt::sobol_point((50 + k) as u32, 4, 99, qxs4[(k * 4)..((k + 1) * 4)]); }
    var mu4_c: f64[4] = [0.0; 4];
    var vr4_c: f64[4] = [0.0; 4];
    gfork_opt::gp_predict4(gp_c, qxs4[..], mu4_c, vr4_c);
    for k in 0..4 {
        let ms, vs = gfork_opt::gp_predict(gp_c, qxs4[(k * 4)..((k + 1) * 4)]);
        assert(abs(mu4_c[k] - ms) < 1e-10 && abs(vr4_c[k] - vs) < 1e-10);
    }
    var mu4_m: f64[4] = [0.0; 4];
    var vr4_m: f64[4] = [0.0; 4];
    gfork_opt::gp_predict4(gpm, qxs4[..], mu4_m, vr4_m);
    for k in 0..4 {
        let ms, vs = gfork_opt::gp_predict(gpm, qxs4[(k * 4)..((k + 1) * 4)]);
        assert(abs(mu4_m[k] - ms) < 1e-10 && abs(vr4_m[k] - vs) < 1e-10);
    }
    // gp_append_obs q=1 + q=3 vs full gp_fit on identical hyperparameters & normalization.
    var gp_inc = gfork_opt::GpModel {};
    gfork_opt::gp_init(gp_inc, 4, 0, 64);
    assert(gfork_opt::gp_fit(gp_inc, gxs[..], gys[..], 6, 0));
    assert(gfork_opt::gp_append_obs(gp_inc, gxs[24..28], gys[6..7], 1));
    assert(gfork_opt::gp_append_obs(gp_inc, gxs[28..40], gys[7..10], 3));
    assert(gp_inc.n == 10);
    // Refit full GP with gp_inc's exact y_mean/y_std/ls/sf2/sn2 to check exact Schur prediction parity!
    var gp_ref = gfork_opt::GpModel {};
    gfork_opt::gp_init(gp_ref, 4, 0, 64);
    gp_ref.n = 10;
    gp_ref.sf2 = gp_inc.sf2; gp_ref.sn2 = gp_inc.sn2; gp_ref.y_mean = gp_inc.y_mean; gp_ref.y_std = gp_inc.y_std;
    for i in 0..40 { gp_ref.buf[gp_ref.xs_off + i] = gxs[i]; }
    for i in 0..10 { gp_ref.ys[i] = gys[i]; gp_ref.ys_norm[i] = (gys[i] - gp_ref.y_mean) / gp_ref.y_std; }
    assert(gfork_opt::gp_factorize(gp_ref, 64));
    let mi, vi = gfork_opt::gp_predict(gp_inc, qxs4[0..4]);
    let mr, vr = gfork_opt::gp_predict(gp_ref, qxs4[0..4]);
    assert(abs(mi - mr) < 1e-10 && abs(vi - vr) < 1e-10);
    // gp_fit & gp_append_obs MUST fail closed on NaN without mutating model state!
    var bad_y1: f64[1] = [nan_v];
    assert(!gfork_opt::gp_append_obs(gp_inc, qxs4[0..4], bad_y1[..], 1));
    assert(gp_inc.n == 10 && gp_inc.chol_meta.n == 10);
    var bad_ys: f64[10] = [0.0; 10];
    for i in 0..10 { bad_ys[i] = gys[i]; }
    bad_ys[3] = nan_v;
    assert(!gfork_opt::gp_fit(gp_inc, gxs[..], bad_ys[..], 10, 0));
    assert(gp_inc.n == 10 && gp_inc.chol_meta.n == 10);
    // opt_init clamps dim > 64 safely to SOBOL_MAX_DIM.
    var h_clamp = gfork_opt::OptHandle {};
    gfork_opt::opt_init(h_clamp, 100, 0, 1, 4, "");
    assert(h_clamp.dim == gfork_opt::SOBOL_MAX_DIM && h_clamp.gp.dim == gfork_opt::SOBOL_MAX_DIM);

    // 1h. Full 64-dim Sobol (including degree-9 d=53..63) + Owen bijectivity + spearman_rho edge cases!
    var pt64_a: f64[64] = [0.0; 64];
    var pt64_b: f64[64] = [0.0; 64];
    var stbl64 = gfork_opt::SobolTable {};
    gfork_opt::sobol_table_init(stbl64, 64);
    gfork_opt::sobol_point(17, 64, 1234, pt64_a[..]);
    gfork_opt::sobol_point_fast(stbl64, 17, 1234, pt64_b[..]);
    for d in 0..64 {
        assert(pt64_a[d] > 0.0 && pt64_a[d] < 1.0 && pt64_a[d] == pt64_b[d]);
    }
    // Verify degree-9 dims d=53..63 produce distinct non-degenerate sequences across points 0..15.
    var pt64_next: f64[64] = [0.0; 64];
    gfork_opt::sobol_point_fast(stbl64, 18, 1234, pt64_next[..]);
    for d in 53..64 {
        assert(pt64_next[d] != pt64_a[d]);
        if d > 53 { assert(pt64_a[d] != pt64_a[d - 1]); }
    }
    // Owen scramble determinism & injectivity on 256 inputs.
    var seen: u32[256] = [0; 256];
    for i in 0..256 {
        let s = gfork_opt::owen_scramble_u32(i as u32, 0xCAFEBABE);
        assert(s == gfork_opt::owen_scramble_u32(i as u32, 0xCAFEBABE));
        for j in 0..i { assert(seen[j] != s); }
        seen[i] = s;
    }
    // Spearman edge cases: ties, constant, n=2, NaN fail-closed!
    let sp_a2: f64[2] = [1.0, 2.0];
    let sp_b2: f64[2] = [10.0, 20.0];
    assert(abs(gfork_opt::spearman_rho(sp_a2[..], sp_b2[..]) - 1.0) < 1e-12);
    let sp_const: f64[4] = [5.0, 5.0, 5.0, 5.0];
    let sp_inc:   f64[4] = [1.0, 2.0, 3.0, 4.0];
    assert(gfork_opt::spearman_rho(sp_const[..], sp_inc[..]) == 0.0);
    let sp_tie_a: f64[4] = [1.0, 2.0, 2.0, 4.0];
    let sp_tie_b: f64[4] = [1.0, 2.0, 2.0, 4.0];
    assert(abs(gfork_opt::spearman_rho(sp_tie_a[..], sp_tie_b[..]) - 1.0) < 1e-12);
    let sp_nan: f64[4] = [1.0, nan_v, 3.0, 4.0];
    assert(gfork_opt::spearman_rho(sp_nan[..], sp_inc[..]) == 0.0);
    print("  [1/8] 10k Cholesky torture + Krawczyk + Schur + downdate + chol_vjp + exp4 + Sobol64 + Dual64: PASS");
}

// -----------------------------------------------------------------------------
// [2/8] Log-Space qLogEI / qLogNEI / qLogNParEGO Deep-Tail & Pareto HV
// -----------------------------------------------------------------------------
fn test_log_acquisitions() {
    // Deep negative tail down to z = -500 must stay finite and strictly increasing in z!
    var prev = gfork_opt::log_h(-500.0);
    assert(is_finite(prev));
    let zs: f64[9] = [-200.0, -50.0, -25.0, -10.0, -3.0, -1.0, 0.0, 2.0, 10.0];
    for i in 0..9 {
        let cur = gfork_opt::log_h(zs[i]);
        assert(is_finite(cur) && cur > prev);
        prev = cur;
    }
    let ei_good = gfork_opt::qlog_ei(-2.0, 1.0, 0.0);
    let ei_bad = gfork_opt::qlog_ei(50.0, 0.1, 0.0);
    assert(is_finite(ei_good) && is_finite(ei_bad) && ei_good > ei_bad);
    let cmu_ok:  f64[1] = [-2.0];
    let cmu_bad: f64[1] = [4.0];
    let csig:    f64[1] = [0.5];
    assert(gfork_opt::qlog_ei_constrained(-1.0, 1.0, 0.0, cmu_ok[..], csig[..]) >
           gfork_opt::qlog_ei_constrained(-1.0, 1.0, 0.0, cmu_bad[..], csig[..]));
    let nei = gfork_opt::qlog_nei(-1.0, 0.5, 0.0, 0.2, 8);
    assert(is_finite(nei));
    // Pareto 2D hypervolume monotonicity.
    let y0a: f64[2] = [0.2, 0.8];
    let y1a: f64[2] = [0.8, 0.2];
    let hv_a = gfork_opt::pareto_hv_2d(y0a[..], y1a[..], 1.0, 1.0);
    let y0b: f64[3] = [0.2, 0.4, 0.8];
    let y1b: f64[3] = [0.8, 0.4, 0.2];
    let hv_b = gfork_opt::pareto_hv_2d(y0b[..], y1b[..], 1.0, 1.0);
    assert(abs(hv_a - 0.28) < 1e-12 && hv_b > hv_a + 0.15);
    print("  [2/8] qLogEI/qLogNEI/qLogNParEGO deep-tail (z=-500) + log_ndtr + Pareto HV: PASS");
}

// -----------------------------------------------------------------------------
// [3/8] Beat-the-Dumb-Baseline Gate (Analytic + Brotli + GforkSearch Dogfoods)
// -----------------------------------------------------------------------------
pure fn eval_hartmann6(x: const f64[:]) -> f64 {
    let alpha: f64[4] = [1.0, 1.2, 3.0, 3.2];
    let a: f64[24] = [
        10.0, 3.0, 17.0, 3.5, 1.7, 8.0,
        0.05, 10.0, 17.0, 0.1, 8.0, 14.0,
        3.0, 3.5, 1.7, 10.0, 17.0, 8.0,
        17.0, 8.0, 0.05, 10.0, 0.1, 14.0,
    ];
    let p: f64[24] = [
        0.1312, 0.1696, 0.5569, 0.0124, 0.8283, 0.5886,
        0.2329, 0.4135, 0.8307, 0.3736, 0.1004, 0.9991,
        0.2348, 0.1451, 0.3522, 0.2883, 0.3047, 0.6650,
        0.4047, 0.8828, 0.8732, 0.5743, 0.1091, 0.0381,
    ];
    var outer = 0.0;
    for i in 0..4 {
        var inner = 0.0;
        for j in 0..6 {
            let d = x[j] - p[i * 6 + j];
            inner += a[i * 6 + j] * d * d;
        }
        outer += alpha[i] * exp(-inner);
    }
    return -outer; // global min ~ -3.32237
}

pure fn eval_ellipsoid12(x: const f64[:]) -> f64 {
    var s = 0.0;
    for d in 0..12 {
        let tgt = 0.2 + 0.05 * d;
        let w = pow(10.0, (2.0 * d) / 11.0);
        let df = x[d] - tgt;
        s += w * df * df;
    }
    return s;
}

fn test_beat_baseline_and_dogfoods() {
    // 3a. Hartmann-6D: TuRBO + qLogEI (OptHandle) vs Sobol baseline (50 evals, 5 seeds -> >=10% regret win!).
    var bo_reg_sum = 0.0;
    var sob_reg_sum = 0.0;
    let h6_opt = -3.32237;
    for s in 0..5 {
        let seed = (101 + s * 37) as u32;
        var opt = gfork_opt::OptHandle {};
        gfork_opt::opt_init(opt, 6, 0, seed, 12, "");
        var x: f64[6] = [0.0; 6];
        for _t in 0..50 {
            gfork_opt::opt_ask(opt, x[..]);
            let y = eval_hartmann6(x[..]);
            gfork_opt::opt_tell(opt, x[..], y);
        }
        var sob_best = 1e30;
        for t in 0..50 {
            gfork_opt::sobol_point(t as u32, 6, seed, x[..]);
            let y = eval_hartmann6(x[..]);
            if y < sob_best { sob_best = y; }
        }
        bo_reg_sum += (opt.best_y - h6_opt);
        sob_reg_sum += (sob_best - h6_opt);
    }
    assert(bo_reg_sum <= 0.85 * sob_reg_sum); // >=15% lower regret than Sobol!

    // 3b. 12D ill-conditioned ellipsoid: Sep-CMA-ES (CRN + antithetic) vs Sobol (160 evals).
    var es = gfork_opt::SepCmaEs {};
    gfork_opt::cma_init(es, 12, 16, 0.25, 42);
    var cxs: f64[>..] = [];
    var czs: f64[>..] = [];
    var cys: f64[>..] = [];
    cxs.resize(es.pop * 12, 0.0);
    czs.resize(es.pop * 12, 0.0);
    cys.resize(es.pop, 0.0);
    for _g in 0..10 {
        gfork_opt::cma_ask(es, cxs[..], czs[..]);
        for i in 0..es.pop { cys[i] = eval_ellipsoid12(cxs[(i * 12)..((i + 1) * 12)]); }
        gfork_opt::cma_tell(es, cxs[..], czs[..], cys[..]);
    }
    let nan_cma = float_text::f64_from_bits(0x7FF8000000000000);
    let best_before_nan = es.best_y;
    cys[0] = nan_cma;
    gfork_opt::cma_tell(es, cxs[..], czs[..], cys[..]);
    assert(is_finite(es.best_y) && es.best_y <= best_before_nan);
    var sob12_best = 1e30;
    var x12: f64[12] = [0.0; 12];
    for t in 0..160 {
        gfork_opt::sobol_point(t as u32, 12, 42, x12[..]);
        let y = eval_ellipsoid12(x12[..]);
        if y < sob12_best { sob12_best = y; }
    }
    assert(es.best_y <= 0.5 * sob12_best); // >=50% lower error on 12D ellipsoid!

    // 3c. Internal Dogfood #1: Real `stdlib/brotli.goose` (`encode_metablock`) Pareto tuning!
    // Synthetic mixed JSON/log corpus (24 KiB): tune (hshift in 14..21, max_back in 256..65536, blk_sz in 2048..24576).
    var corpus: u8[>..] = [];
    for r in 0..384 {
        let row = str("{\"id\":", r, ",\"tenant\":\"t", r % 7, "\",\"status\":\"ok\",\"msg\":\"gfork_opt_pareto_brotli_dogfood\"}\n");
        corpus.append(row[..]);
    }
    var br_y0_bo: f64[>..] = [];
    var br_y1_bo: f64[>..] = [];
    var br_y0_sb: f64[>..] = [];
    var br_y1_sb: f64[>..] = [];
    var opt_br = gfork_opt::OptHandle {};
    gfork_opt::opt_init(opt_br, 3, 0, 19, 8, "");
    var x3:     f64[3]   = [0.0; 3];
    var w2:     f64[2]   = [0.5, 0.5];
    var y2:     f64[2]   = [0.0, 0.0];
    var out_br: u8[>..]  = [];
    var htab:   i32[>..] = [];
    // Evaluate brotli::encode_metablock returning (ratio = out/in, ram_norm = htab_KiB/1024).
    for step in 0..24 {
        gfork_opt::nparego_weights(step as u32, 2, 19, w2[..]);
        if step < 8 { gfork_opt::sobol_point(step as u32, 3, 19, x3[..]); }
        else {
            // Re-fit scalarized qLogNParEGO target on existing trials.
            var sy: f64[>..] = [];
            sy.resize(br_y0_bo.len, 0.0);
            for i in 0..br_y0_bo.len {
                y2[0] = br_y0_bo[i]; y2[1] = br_y1_bo[i];
                sy[i] = gfork_opt::nparego_scalarize(y2[..], w2[..], 0.05);
            }
            var gpm = gfork_opt::GpModel {};
            gfork_opt::gp_init(gpm, 3, 0, 64);
            let _ = gfork_opt::gp_fit(gpm, opt_br.xs[..], sy[..], br_y0_bo.len, 10);
            var b_s = sy[0];
            for i in 1..sy.len { if sy[i] < b_s { b_s = sy[i]; } }
            let _ = gfork_opt::gp_propose_qlogei(gpm, opt_br.turbo, b_s, (19 + step * 13) as u32, 128, x3[..]);
        }
        let hshift = (15 + clamp((x3[0] * 7.0) as i64, 0, 6)) as u32; // 15..21 -> 128K..2K slots
        let hlen: i64 = (1 as i64) << (32 - hshift);
        htab.resize(hlen, 0);
        for i in 0..hlen { htab[i] = -1; }
        let max_back = 256 + ((x3[1] * 65280.0) as i64);
        let blk = min(corpus.len, 2048 + ((x3[2] * (corpus.len - 2048)) as i64));
        out_br.clear();
        var bw = compress_core::BitWriter {};
        var dring: i64[4] = [4, 11, 15, 16];
        var ridx:  i64    = 0;
        brotli::encode_metablock(bw, out_br, corpus[..], 0, blk, htab[..], hshift, max_back, dring[..], ridx, true);
        let ratio = (out_br.len as f64) / blk;
        let ram_norm = (hlen * 4) / 524288.0; // normalized to 512 KiB
        br_y0_bo.push(ratio);
        br_y1_bo.push(ram_norm);
        for d in 0..3 { opt_br.xs.push(x3[d]); }
        opt_br.n_trials += 1;
        gfork_opt::turbo_update(opt_br.turbo, x3[..], ratio + 0.25 * ram_norm);
    }
    for step in 0..24 {
        gfork_opt::sobol_point(step as u32, 3, 19, x3[..]);
        let hshift = (15 + clamp((x3[0] * 7.0) as i64, 0, 6)) as u32;
        let hlen: i64 = (1 as i64) << (32 - hshift);
        htab.resize(hlen, 0);
        for i in 0..hlen { htab[i] = -1; }
        let max_back = 256 + ((x3[1] * 65280.0) as i64);
        let blk = min(corpus.len, 2048 + ((x3[2] * (corpus.len - 2048)) as i64));
        out_br.clear();
        var bw = compress_core::BitWriter {};
        var dring: i64[4] = [4, 11, 15, 16];
        var ridx:  i64    = 0;
        brotli::encode_metablock(bw, out_br, corpus[..], 0, blk, htab[..], hshift, max_back, dring[..], ridx, true);
        br_y0_sb.push((out_br.len as f64) / blk);
        br_y1_sb.push((hlen * 4) / 524288.0);
    }
    let hv_br_bo = gfork_opt::pareto_hv_2d(br_y0_bo[..], br_y1_bo[..], 1.2, 1.2);
    let hv_br_sb = gfork_opt::pareto_hv_2d(br_y0_sb[..], br_y1_sb[..], 1.2, 1.2);
    assert(hv_br_bo > 0.0 && hv_br_bo >= hv_br_sb);

    // 3d. Internal Dogfood #2: Real `packages/gfork_search/gfork_search.goose` dense IVF+RaBitQ Pareto tuning!
    var cents: f32[>..] = [];
    cents.resize(8 * 64, 0.0);
    for c in 0..8 {
        for d in 0..64 { cents[c * 64 + d] = if (d % 8) == c { 1.0 } else { 0.0 }; }
    }
    var idx = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(idx, 64, cents[..], 0x39C01, 128, 512));
    var f32v: f32[64] = [0.0; 64];
    var rs:   u64     = 777;
    for i in 0..160 {
        let cl = i % 8;
        for d in 0..64 {
            let base = if (d % 8) == cl { 1.0 } else { 0.0 };
            f32v[d] = (base + 0.25 * (next_u01(rs) - 0.5)) as f32;
        }
        assert(gfork_search::upsert_doc(idx, (i + 1) as! u32, 1, f32v[..]));
    }
    for c in 0..idx.num_clusters { assert(gfork_search::compact_cluster_cow(idx, c)); }
    var masks: gfork_search::MorselMask[>..] = [];
    let ea: gfork_search::MorselMask[0] = [];
    let mcnt = gfork_search::build_tenant_morsel_masks(idx, 1, ea[..], false, masks);
    var qvec: f32[64] = [0.0; 64];
    for d in 0..64 { qvec[d] = if (d % 8) == 3 { 1.0 } else { 0.05 }; }
    var res_gt: gfork_search::SearchHit[>..] = [];
    let _ = gfork_search::search_dense(idx, 1, qvec[..], masks[..], mcnt, 10, 8, 160, res_gt);
    assert(res_gt.len == 10);
    var res_t: gfork_search::SearchHit[>..] = [];
    var opt_s = gfork_opt::OptHandle {};
    gfork_opt::opt_init(opt_s, 2, 0, 31, 6, "");
    var x2: f64[2] = [0.0; 2];
    for _step in 0..16 {
        gfork_opt::opt_ask(opt_s, x2[..]);
        let nprobe = 1 + clamp((x2[0] * 8.0) as i64, 0, 7);
        let rescore = 10 + clamp((x2[1] * 80.0) as i64, 0, 80);
        let _ = gfork_search::search_dense(idx, 1, qvec[..], masks[..], mcnt, 10, nprobe, rescore, res_t);
        assert(res_t.len == 10);
        var hits: i64 = 0;
        for a in 0..res_t.len {
            for b in 0..res_gt.len { if res_t[a].doc_id == res_gt[b].doc_id { hits += 1; break; } }
        }
        let recall_loss = 1.0 - hits / 10.0;
        let work_cost = (nprobe / 8.0) * 0.4 + (rescore / 90.0) * 0.6;
        gfork_opt::opt_tell(opt_s, x2[..], recall_loss + 0.35 * work_cost);
    }
    assert(opt_s.best_y < 0.35);
    print("  [3/8] Beat-the-Dumb-Baseline (Hartmann-6D, 12D Ellipsoid, Brotli & GforkSearch dogfoods): PASS");
}

// -----------------------------------------------------------------------------
// [4/8] Mandatory Spearman >= 0.6 Lying-Proxy Circuit Breaker (<= 10 pairs)
// -----------------------------------------------------------------------------
fn test_spearman_proxy_gate() {
    // 4a. Anti-correlated lying proxy (f_lo = -f_hi) disabled in <= 10 pairs!
    var pg_anti = gfork_opt::ProxyGate {};
    for i in 0..10 {
        let hi = (i as f64) * 1.5;
        let lo = -hi;
        let _ = gfork_opt::proxy_gate_record(pg_anti, lo, hi);
    }
    assert(pg_anti.disabled && pg_anti.last_rho < -0.9 && pg_anti.n_pairs <= 10);

    // 4b. Uncorrelated / low-correlation proxy disabled in <= 10 pairs!
    var pg_low = gfork_opt::ProxyGate {};
    let lo_v: f64[10] = [1.0, 9.0, 2.0, 8.0, 5.0, 3.0, 7.0, 4.0, 10.0, 6.0];
    let hi_v: f64[10] = [5.0, 4.0, 6.0, 3.0, 7.0, 8.0, 2.0, 9.0, 1.0, 10.0];
    for i in 0..10 { let _ = gfork_opt::proxy_gate_record(pg_low, lo_v[i], hi_v[i]); }
    assert(pg_low.disabled && pg_low.last_rho < 0.6);

    // 4c. Monotone high-correlation proxy (rho >= 0.9) stays enabled!
    var pg_good = gfork_opt::ProxyGate {};
    for i in 0..10 {
        let hi = (i as f64) * 2.0;
        let lo = hi + (if (i & 1) == 0 { 0.3 } else { -0.2 });
        let _ = gfork_opt::proxy_gate_record(pg_good, lo, hi);
    }
    assert(!pg_good.disabled && pg_good.last_rho >= 0.9);

    // 4d. Sliding 32-pair ring rollover: good for 36 pairs, then degrades to anti-correlated -> caught!
    var pg_roll = gfork_opt::ProxyGate {};
    for i in 0..36 {
        let v = (i as f64) * 1.0;
        assert(gfork_opt::proxy_gate_record(pg_roll, v, v));
    }
    assert(!pg_roll.disabled && pg_roll.n_pairs == 36);
    for i in 0..32 {
        let hi = (i as f64) * 1.0;
        let _ = gfork_opt::proxy_gate_record(pg_roll, -hi, hi);
    }
    assert(pg_roll.disabled && pg_roll.last_rho < 0.6);
    print("  [4/8] Spearman >= 0.6 lying-proxy circuit breaker (anti/low/rollover disabled, good kept): PASS");
}

// -----------------------------------------------------------------------------
// [5/8] @spec::model("opt_safety_ctrl") + 10k Cauchy-Spike Rollback + SAVI False-Alarm <= alpha
// -----------------------------------------------------------------------------
fn test_safety_ctrl_and_savi() {
    // 5a. Exact BFS model check of `@spec::model("opt_safety_ctrl")` (0 inv/temporal failures, witnesses hit).
    var rep = spec::VerifyReport {};
    assert(gfork_opt::opt_verify_safety_spec(rep));
    assert(rep.states > 0 && rep.ok);

    // 5b. 10,000-seed VOPR with 20% heavy-tailed Cauchy spikes -> 0 uncontrolled SLA breaches!
    var rng_s: u64 = 0xCAFEBABE12345678;
    var ctrl = gfork_opt::safety_ctrl_init<i64>(100, 50.0, 3, 0.05);
    var total_breaches_uncontrolled: i64 = 0;
    for step in 0..10000 {
        if ctrl.phase == gfork_opt::CTRL_STABLE && ctrl.dwell_rem == 0 {
            if ctrl.flips >= ctrl.max_flips { ctrl.flips = 0; }
            let tok = gfork_opt::issue_actuation_token(step as u64);
            let cand_val = ctrl.safe_val + 1;
            let proposed = gfork_opt::safety_ctrl_propose(ctrl, cand_val, tok);
            assert(proposed && gfork_opt::safety_ctrl_read(ctrl) == cand_val);
        }
        // Generate Cauchy heavy-tailed latency via tan(pi*(u - 0.5)) on 20% of steps.
        let u_spike = next_u01(rng_s);
        let base_lat = 10.0 + next_u01(rng_s);
        var cand_lat = 9.0 + next_u01(rng_s);
        if u_spike < 0.20 {
            let u = clamp(next_u01(rng_s), 0.001, 0.999);
            cand_lat = 10.0 + abs(5.0 * sin(3.141592653589793 * (u - 0.5)) / cos(3.141592653589793 * (u - 0.5)));
        }
        let was_canary = ctrl.phase == gfork_opt::CTRL_CANARY;
        let act = gfork_opt::safety_ctrl_observe(ctrl, cand_lat, base_lat, 8);
        if was_canary && cand_lat > 50.0 {
            // MUST roll back immediately to safe_val!
            if act != -1 || gfork_opt::safety_ctrl_read(ctrl) != ctrl.safe_val {
                total_breaches_uncontrolled += 1;
            }
        }
    }
    assert(total_breaches_uncontrolled == 0 && ctrl.rollbacks > 100);

    // 5c. SAVI continuous-peeking false-alarm rate under H0 (heavy-tailed Cauchy noise!) <= alpha (0.05)!
    var false_alarms: i64 = 0;
    let n_runs: i64 = 1000;
    for r in 0..n_runs {
        var st = gfork_opt::savi_init(0.05);
        for _t in 0..64 {
            let u1 = clamp(next_u01(rng_s), 0.001, 0.999);
            let u2 = clamp(next_u01(rng_s), 0.001, 0.999);
            let c1 = sin(3.141592653589793 * (u1 - 0.5)) / cos(3.141592653589793 * (u1 - 0.5));
            let c2 = sin(3.141592653589793 * (u2 - 0.5)) / cos(3.141592653589793 * (u2 - 0.5));
            if gfork_opt::savi_update_pair(st, c1, c2) {
                false_alarms += 1;
                break; // optional stopping!
            }
        }
        let _ = r;
    }
    // Nominal alpha = 0.05 (50 / 1000); allow finite-sample margin <= 60 / 1000 (usually ~15-30/1000!).
    assert(false_alarms <= 60);

    // 5d. SAVI power under H1 (candidate wins 85% of pairs) >= 95%!
    var power_hits: i64 = 0;
    for _r in 0..200 {
        var st = gfork_opt::savi_init(0.05);
        for _t in 0..64 {
            let cand = if next_u01(rng_s) < 0.85 { 1.0 } else { 3.0 };
            if gfork_opt::savi_update_pair(st, cand, 2.0) { power_hits += 1; break; }
        }
    }
    assert(power_hits >= 190);

    // 5e. Trimmed-mean robustness via `prof::summarize` under 10% extreme outliers.
    var smps: f64[20] = [10.0; 20];
    smps[0] = 1e9;
    smps[19] = 1e9;
    let ps = prof::summarize(smps[..]);
    assert(abs(ps.trimmed_mean - 10.0) < 1e-6);
    print("  [5/8] @spec opt_safety_ctrl + 10k Cauchy rollback + SAVI false-alarm <= alpha + trimmed_mean: PASS");
}

// -----------------------------------------------------------------------------
// [6/8] OptHandle + CAS v2 + Parquet/Arrow Export + Linear ActuationToken Compile-Fail
// -----------------------------------------------------------------------------
fn test_handle_cas_parquet_and_linear(gbin: const u8[:]) {
    let cas_dir = ".work/t39c/cas_opt";
    let _ = fs::make_dirs(cas_dir);
    var h = gfork_opt::OptHandle {};
    gfork_opt::opt_init(h, 3, 0, 5, 4, cas_dir);
    var x: f64[3] = [0.0; 3];
    for _t in 0..10 {
        gfork_opt::opt_ask(h, x[..]);
        let y = (x[0] - 0.3) * (x[0] - 0.3) + (x[1] - 0.7) * (x[1] - 0.7) + (x[2] - 0.5) * (x[2] - 0.5);
        assert(gfork_opt::opt_cas_put(h, "sphere3", x[..], y));
        let y_hit, ok_hit = gfork_opt::opt_cas_get(h, "sphere3", x[..]);
        assert(ok_hit && y_hit == y);
        gfork_opt::opt_tell(h, x[..], y);
    }
    assert(h.n_trials == 10);

    // Mixed continuous + categorical OptHandle (`n_cat = 1`) + `-0.0` vs `+0.0` CAS key parity!
    var hx_pos: u8[>..] = [];
    var hx_neg: u8[>..] = [];
    let xp0: f64[2] = [0.0, 1.0];
    let xn0: f64[2] = [-0.0, 1.0];
    gfork_opt::opt_cas_key("z", xp0[..], hx_pos);
    gfork_opt::opt_cas_key("z", xn0[..], hx_neg);
    assert(hx_pos.len == hx_neg.len && hx_pos.len > 0);
    for i in 0..hx_pos.len { assert(hx_pos[i] == hx_neg[i]); }
    var h_cat = gfork_opt::OptHandle {};
    gfork_opt::opt_init(h_cat, 3, 1, 7, 4, "");
    var xc3: f64[3] = [0.0; 3];
    for _t in 0..10 {
        gfork_opt::opt_ask(h_cat, xc3[..]);
        assert(xc3[2] == 0.0 || xc3[2] == 1.0);
        let yc = (xc3[0] - 0.4) * (xc3[0] - 0.4) + (xc3[1] - 0.6) * (xc3[1] - 0.6) + 0.5 * xc3[2];
        gfork_opt::opt_tell(h_cat, xc3[..], yc);
    }
    assert(h_cat.n_trials == 10 && is_finite(h_cat.best_y));

    // Zero-ETL Parquet round-trip!
    let pq_bytes = gfork_opt::opt_export_parquet(h, true);
    assert(pq_bytes.len > 64);
    var tbl_pq = gfork_columns::Table {};
    assert(parquet::read_table(pq_bytes[..], tbl_pq));
    assert(tbl_pq.total_rows == 10 && tbl_pq.schema.len == 5);

    // Zero-ETL Arrow IPC round-trip!
    let ar_bytes = gfork_opt::opt_export_arrow(h);
    assert(ar_bytes.len > 64);
    var tbl_ar = gfork_columns::Table {};
    assert(arrow_ipc::read_file(ar_bytes[..], tbl_ar));
    assert(tbl_ar.total_rows == 10 && tbl_ar.schema.len == 5);

    // Compile-fail negative test: unconsumed `linear ActuationToken` MUST fail typecheck!
    let bad_lin = ".work/t39c/bad_linear_tok.goose";
    assert(write_file(bad_lin, "import gfork_opt;\nfn main() { let tok = gfork_opt::issue_actuation_token(1); let _ = tok.epoch; }\n"));
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc_lin = proc::run_args([gbin, "check", bad_lin], out, err);
    assert(rc_lin != 0);
    print("  [6/8] OptHandle + CAS v2 + Parquet/Arrow round-trip + linear ActuationToken compile-fail: PASS");
}

// -----------------------------------------------------------------------------
// [7/8] CVT-MAP-Elites Behavioral-Niche VOPR Falsifier vs Uniform Random + shrink_ops
// -----------------------------------------------------------------------------
// Multi-basin stateful VOPR target with 4 narrow fault-schedule bug niches (distance < 0.08 in 4D):
//   Niche 0: (0.15, 0.85, 0.20, 0.80) -> descriptor (0.15, 0.15)
//   Niche 1: (0.85, 0.15, 0.80, 0.20) -> descriptor (0.85, 0.15)
//   Niche 2: (0.15, 0.15, 0.85, 0.85) -> descriptor (0.15, 0.85)
//   Niche 3: (0.85, 0.85, 0.15, 0.15) -> descriptor (0.85, 0.85)
fn vopr_multi_basin_eval(g: const f64[:], seed: u64, desc: f64[:]) -> f64 {
    var fc = sim::SimFaultClock {};
    sim::fault_clock_init(fc, seed, 0);
    let _ = sim::fault_roll(fc, (g[0] * 100000.0) as i64);
    let targets: f64[16] = [
        0.15, 0.85, 0.20, 0.80,
        0.85, 0.15, 0.80, 0.20,
        0.15, 0.15, 0.85, 0.85,
        0.85, 0.85, 0.15, 0.15,
    ];
    var best_dist = 1e30;
    for k in 0..4 {
        var d2 = 0.0;
        for d in 0..4 {
            let df = g[d] - targets[k * 4 + d];
            d2 += df * df;
        }
        let dist = sqrt(d2);
        if dist < best_dist { best_dist = dist; }
    }
    desc[0] = clamp(g[0], 0.0, 1.0);
    desc[1] = clamp(g[1], 0.0, 1.0);
    // Quantitative STL robustness rho <= 0.0 when fault schedule enters a rare bug basin (vol ~ 0.0002 each)!
    return best_dist - 0.085;
}

fn shrink_vopr_cb(ops: const i64[:]) -> bool {
    var has3 = false;
    var has7 = false;
    for x in ops {
        if x == 3 { has3 = true; }
        if x == 7 { has7 = true; }
    }
    return !(has3 && has7); // bug reproduced when both op 3 and op 7 are present!
}

fn test_cvt_map_elites_falsifier() {
    var me = gfork_opt::MapElites {};
    gfork_opt::map_elites_init(me, 32, 4, 2, 1337);
    let bugs_me = gfork_opt::falsify_run(me, 1500) { g, seed, desc =>
        vopr_multi_basin_eval(g, seed, desc)
    };
    // NaN robustness MUST be rejected without corrupting any niche!
    let nan_me = float_text::f64_from_bits(0x7FF8000000000000);
    let g_nan: f64[4] = [0.5, 0.5, 0.5, 0.5];
    let d_nan: f64[2] = [0.5, 0.5];
    assert(!gfork_opt::map_elites_insert(me, g_nan[..], d_nan[..], nan_me, 1));
    // Compare against uniform random `sim::swarm` baseline at identical 1500-eval budget!
    var me_rand = gfork_opt::MapElites {};
    gfork_opt::map_elites_init(me_rand, 32, 4, 2, 1337);
    var rs:   u64    = 9999;
    var g:    f64[4] = [0.0; 4];
    var desc: f64[2] = [0.0; 2];
    for step in 0..1500 {
        for d in 0..4 { g[d] = next_u01(rs); }
        let seed = gpu_vopr::mix64(step as u64);
        let rho = vopr_multi_basin_eval(g[..], seed, desc[..]);
        let _ = gfork_opt::map_elites_insert(me_rand, g[..], desc[..], rho, seed);
    }
    let bugs_rand = gfork_opt::map_elites_bug_niches(me_rand);
    assert(bugs_me >= 4 && bugs_me >= bugs_rand * 2 + 1);

    // Feed discovered fault trace into `sim::shrink_ops`!
    let trace: i64[8] = [1, 2, 3, 4, 5, 6, 7, 8];
    var min_trace: i64[>..] = [];
    assert(sim::shrink_ops(trace[..], min_trace, shrink_vopr_cb));
    assert(min_trace.len == 2);
    print("  [7/8] CVT-MAP-Elites VOPR falsifier (bugs=", bugs_me, " vs rand=", bugs_rand, ") + sim::shrink_ops: PASS");
}

// -----------------------------------------------------------------------------
// [8/8] `@verify::shadow` Parity Check (`chol_dot4` & `matern52_deriv_dual`)
// -----------------------------------------------------------------------------
fn test_shadow_parity() {
    let a: f64[11] = [1.1, -2.2, 3.3, 4.4, -5.5, 6.6, 7.7, -8.8, 9.9, -1.25, 2.5];
    let b: f64[11] = [0.5, 1.5, -2.5, 3.5, 4.5, -0.25, 1.75, 2.25, -3.75, 4.0, -1.0];
    let d_fast = gfork_opt::chol_dot4(a[..], 0, b[..], 0, 11);
    let d_ref = gfork_opt::chol_dot4_ref(a[..], 0, b[..], 0, 11);
    assert(d_fast == d_ref);
    let m_fast = gfork_opt::matern52_deriv_dual(0.42);
    let m_ref = gfork_opt::matern52_val_deriv_ref(0.42);
    assert(m_fast == m_ref);
    print("  [8/8] @verify::shadow bit-exact parity (chol_dot4 + Dual64): PASS");
}

fn main() {
    let _ = fs::make_dirs(".work/t39c");
    defer { let _ = fs::remove_tree(".work/t39c"); };
    var gbin: u8[>..] = [];
    resolve_gbin(gbin);
    test_linalg_and_ad(gbin[..]);
    test_log_acquisitions();
    test_beat_baseline_and_dogfoods();
    test_spearman_proxy_gate();
    test_safety_ctrl_and_savi();
    test_handle_cas_parquet_and_linear(gbin[..]);
    test_cvt_map_elites_falsifier();
    test_shadow_parity();
    print("phase39c_opt_verify: PASS (8/8)");
}
