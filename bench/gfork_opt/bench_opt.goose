// Stage 39C Head-to-Head Latency & Throughput Benchmark (`bench/gfork_opt/bench_opt.goose`):
// Run with: `goose build --release --cpu=native --lto=thin -o .work/bench_opt bench/gfork_opt/bench_opt.goose`
// Measures:
//   1. Single-obj `qLogEI` proposal (`N=100, D=8`, 256 Sobol + local polish) — Target: < 0.5 ms
//   2. Rank-1 Schur `gp_append_obs` (`N=256 -> 257`) — Target: < 50 us
//   3. Full blocked 4x4 AVX2 `chol_factor` (`N=256`)
//   4. Wait-free `AtomicSnap` rollback latency (`safety_ctrl_observe` on breach) — Target: < 1 us
import std, os, gpu_vopr, gfork_opt;

fn next_u(s: u64&) -> f64 {
    s = gpu_vopr::mix64(s + 0x9E3779B97F4A7C15);
    return (s >> 11) * (1.0 / 9007199254740992.0);
}

fn main() {
    var rs: u64 = 0x9E3779B97F4A7C15;

    // 1. Single-obj qLogEI proposal (N=100, D=8, 256 candidates + local polish).
    let n100: i64 = 100;
    let d8:   i64 = 8;
    var xs100: f64[>..] = [];
    var ys100: f64[>..] = [];
    xs100.resize(n100 * d8, 0.0);
    ys100.resize(n100, 0.0);
    for i in 0..n100 {
        gfork_opt::sobol_point(i as u32, d8, 17, xs100[(i * d8)..((i + 1) * d8)]);
        var s = 0.0;
        for d in 0..d8 { let df = xs100[i * d8 + d] - 0.4; s += df * df; }
        ys100[i] = s;
    }
    var gp100 = gfork_opt::GpModel {};
    gfork_opt::gp_init(gp100, d8, 0, 256);
    assert(gfork_opt::gp_fit(gp100, xs100[..], ys100[..], n100, 15));
    var tr = gfork_opt::TurboRegion {};
    gfork_opt::turbo_init(tr, d8);
    var x_prop: f64[8] = [0.0; 8];
    // Warmup
    for w in 0..5 { let _ = gfork_opt::gp_propose_qlogei(gp100, tr, 0.1, (w + 1) as u32, 256, x_prop[..]); }
    let reps_ei: i64 = 50;
    let t0 = clock_ns();
    var sink = 0.0;
    for r in 0..reps_ei {
        sink += gfork_opt::gp_propose_qlogei(gp100, tr, 0.1, (100 + r) as u32, 256, x_prop[..]);
    }
    let dt_ei_ms = ((clock_ns() - t0) as f64) / (reps_ei * 1000000.0);

    // 2. Rank-1 Schur `gp_append_obs` (N=256 -> 257, D=8) & Full blocked 4x4 AVX2 `chol_factor` (N=256).
    let n256: i64 = 256;
    var xs256: f64[>..] = [];
    var ys256: f64[>..] = [];
    xs256.resize(n256 * d8, 0.0);
    ys256.resize(n256, 0.0);
    for i in 0..n256 {
        gfork_opt::sobol_point(i as u32, d8, 29, xs256[(i * d8)..((i + 1) * d8)]);
        ys256[i] = next_u(rs);
    }
    var gp256 = gfork_opt::GpModel {};
    gfork_opt::gp_init(gp256, d8, 0, 320);
    assert(gfork_opt::gp_fit(gp256, xs256[..], ys256[..], n256, 0));

    // Measure 32 consecutive Schur rank-1 appends (N=256..288) for steady average!
    var x_one: f64[8] = [0.0; 8];
    var y_one: f64[1] = [0.42];
    let t1 = clock_ns();
    for k in 0..32 {
        gfork_opt::sobol_point((300 + k) as u32, d8, 29, x_one[..]);
        assert(gfork_opt::gp_append_obs(gp256, x_one[..], y_one[..], 1));
    }
    let dt_schur_us = ((clock_ns() - t1) as f64) / (32.0 * 1000.0);

    // Full N=256 blocked 4x4 AVX2 Cholesky factorization latency.
    var k256: f64[>..] = [];
    k256.resize(n256 * n256, 0.0);
    for i in 0..n256 {
        k256[i * n256 + i] = 1.0 + 1e-3;
        for j in (i + 1)..n256 {
            let v = gfork_opt::gp_kernel_eval(xs256[..], i * d8, xs256[..], j * d8, d8, 0, 1.0, 0.5, gp256.ls[..]);
            k256[i * n256 + j] = v;
            k256[j * n256 + i] = v;
        }
    }
    var cf256 = gfork_opt::CholeskyFactor {};
    assert(gfork_opt::chol_factor(k256[..], n256, n256, cf256));
    let t2 = clock_ns();
    for _r in 0..20 { assert(gfork_opt::chol_factor(k256[..], n256, n256, cf256)); }
    let dt_chol_ms = ((clock_ns() - t2) as f64) / (20.0 * 1000000.0);

    // 3. Wait-free AtomicSnap rollback latency (< 1 us).
    var ctrl = gfork_opt::safety_ctrl_init<i64>(100, 50.0, 1, 0.05);
    let rb_iters: i64 = 10000;
    let t3 = clock_ns();
    for i in 0..rb_iters {
        ctrl.dwell_rem = 0;
        ctrl.flips = 0;
        let tok = gfork_opt::issue_actuation_token(i as u64);
        let _ = gfork_opt::safety_ctrl_propose(ctrl, 200, tok);
        let _ = gfork_opt::safety_ctrl_observe(ctrl, 999.0, 10.0, 8);
    }
    let dt_rb_ns = ((clock_ns() - t3) as f64) / rb_iters;
    assert(ctrl.rollbacks == rb_iters);

    print("GforkOpt Lean Benchmark (--release --cpu=native):");
    print("  qLogEI (N=100, D=8, 256 cand + polish): ", dt_ei_ms, " ms/ask (target < 0.50 ms)");
    print("  Schur rank-1 append (N=256->288):       ", dt_schur_us, " us/tell (target < 50.0 us)");
    print("  Blocked AVX2 potrf (N=256):             ", dt_chol_ms, " ms/factor");
    print("  AtomicSnap propose+rollback:            ", dt_rb_ns, " ns/op (target < 1000 ns)");
    if sink == 123456789.0 { print("sink"); }
}
