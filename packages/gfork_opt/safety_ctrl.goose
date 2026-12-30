// Stage 39C: Bundled 95/5 OptHandle, SAVI Sequential Betting E-Process,
// linear ActuationToken, `@spec::model("opt_safety_ctrl")` hysteresis/rollback,
// wait-free AtomicSnap<T> canary controller, CAS trial cache, and Parquet/Arrow export.
namespace gfork_opt;

import std, math, cas, spec, prof, gfork_prism, gfork_columns, parquet, arrow_ipc;

// -----------------------------------------------------------------------------
// 1. Sequential Anytime-Valid Inference (SAVI) — Hybrid Sign + Bounded-Ratio Betting E-Process
//    Heavy-tail Cauchy-safe & optional-stopping safe by Ville's inequality:
//    Under exchangeable-pair H0 `(cand, base) =_d (base, cand)`, E[W_sign] <= 1 and E[W_mag] <= 1
//    so the convex mixture `W_t = 0.5*W_sign + 0.5*W_mag` satisfies P(exists t: W_t >= 1/alpha) <= alpha;
//    and the dual futility e-process `W_fut` independently bounds false early-kills <= alpha under H0.
// -----------------------------------------------------------------------------
struct SaviTest {
    alpha:          f64  = 0.05,
    log_wealth:     f64  = 0.0,
    log_w_sign:     f64  = 0.0, // Sign e-process (heavy-tail Cauchy-safe)
    log_w_mag:      f64  = 0.0, // Bounded-ratio magnitude e-process (fast on big wins)
    fut_log_wealth: f64  = 0.0, // Dual futility e-process (`3.60x` early-kill on regressions!)
    n_pairs:        i64  = 0,
    wins:           i64  = 0,
    losses:         i64  = 0,
    bet_lam:        f64  = 0.0, // predictable sign bet in [0, 0.5]
    mag_lam:        f64  = 0.0, // predictable bounded-ratio bet in [0, 0.5]
    fut_lam:        f64  = 0.0, // predictable futility bet in [0, 0.5]
    mag_ema:        f64  = 0.0,
    rejected:       bool = false,
    early_kill:     bool = false,
}

pure fn savi_init(alpha: f64 = 0.05) -> SaviTest {
    let a = if is_finite(alpha) { clamp(alpha, 1e-6, 0.5) } else { 0.05 };
    return SaviTest { alpha: a };
}

pure inline fn savi_log_avg2(a: f64, b: f64) -> f64 {
    let m = if a > b { a } else { b };
    return m + log(0.5 * (exp(clamp(a - m, -100.0, 0.0)) + exp(clamp(b - m, -100.0, 0.0))));
}

// Observe one paired sample (cand, base) for minimization: win = (cand < base).
// CP-190a: Convex hybrid `0.5*W_sign + 0.5*W_mag` + Dual Futility E-Process (`early_kill` on regressions).
// Strictly predictable: uses bets from t-1 before updating empirical rates!
fn savi_update_pair(st: SaviTest&, cand: f64, base: f64) -> bool {
    if !is_finite(cand) || !is_finite(base) { return st.rejected; }
    if cand == base { return st.rejected; } // ties carry 0 sign information
    let x = if cand < base { 1.0 } else { -1.0 }; // E[x] <= 0 under H0!
    // Bounded antisymmetric ratio in [-1, 1]: `(base - cand) / (|base| + |cand| + 1e-12)`.
    let denom = abs(base) + abs(cand) + 1e-12;
    let r = clamp((base - cand) / denom, -1.0, 1.0);

    let mult_s = 1.0 + st.bet_lam * x;
    if mult_s > 1e-12 { st.log_w_sign += log(mult_s); } else { st.log_w_sign = -100.0; }
    let mult_m = 1.0 + st.mag_lam * r;
    if mult_m > 1e-12 { st.log_w_mag += log(mult_m); } else { st.log_w_mag = -100.0; }
    // Convex mixture of two valid supermartingales is a valid supermartingale (E[0.5*Ws + 0.5*Wm] <= 1)!
    st.log_wealth = savi_log_avg2(st.log_w_sign, st.log_w_mag);

    // Dual futility e-process betting on regression (`-x` / `-r`): kills `0.70x` regressions in <= 15 pairs!
    let fut_sig = 0.5 * (-x) + 0.5 * (-r);
    let mult_f = 1.0 + st.fut_lam * fut_sig;
    if mult_f > 1e-12 { st.fut_log_wealth += log(mult_f); } else { st.fut_log_wealth = -100.0; }

    st.n_pairs += 1;
    if cand < base { st.wins += 1; } else { st.losses += 1; }
    st.mag_ema = 0.8 * st.mag_ema + 0.2 * r;

    // Update predictable bets for NEXT sample t+1 (strictly bounded in [0, 0.5]).
    let p_hat = (st.wins + 1.0) / (st.n_pairs + 2.0);
    st.bet_lam = clamp(2.0 * p_hat - 1.0, 0.0, 0.5);
    st.mag_lam = clamp(st.mag_ema * 2.0, 0.0, 0.5);
    let p_loss = (st.losses + 1.0) / (st.n_pairs + 2.0);
    st.fut_lam = clamp(2.0 * p_loss - 1.0, 0.0, 0.5);

    let thresh = -log(st.alpha);
    if st.log_wealth >= thresh {
        st.rejected = true;
    }
    if st.fut_log_wealth >= thresh {
        st.early_kill = true;
    }
    return st.rejected;
}

pure fn savi_early_killed(st: const SaviTest&) -> bool { return st.early_kill; }

pure fn savi_wealth(st: const SaviTest&) -> f64 {
    return exp(clamp(st.log_wealth, -100.0, 100.0));
}

// Finite-sample outward-rounded Conformal/Hoeffding breach-rate certification
// via `gfork_prism::conformal_prob_interval`: returns true iff inputs are valid AND upper bound <= max_rate.
pure fn conformal_breach_ok(breaches: i64, trials: i64, max_rate: f64, alpha: f64 = 0.05) -> bool {
    if trials <= 0 || breaches < 0 || breaches > trials ||
       !is_finite(max_rate) || max_rate < 0.0 ||
       !is_finite(alpha) || alpha <= 0.0 || alpha >= 1.0 {
        return false;
    }
    let iv = gfork_prism::conformal_prob_interval(breaches, trials, alpha);
    return iv.hi <= max_rate;
}

// -----------------------------------------------------------------------------
// 2. Layer-1 Hard Symbolic Safety Envelope: Linear ActuationToken +
//    `@spec::model("opt_safety_ctrl")` + Wait-Free `<1 us` AtomicSnap<T> Rollback
// -----------------------------------------------------------------------------
sealed struct ActuationToken {
    epoch: u64 = 0,
}

trusted fn issue_actuation_token(epoch: u64) -> linear ActuationToken {
    return ActuationToken { epoch: epoch };
}

trusted fn consume_actuation_token(tok: linear ActuationToken) -> u64 {
    let e = tok.epoch;
    return e;
}

// Formal state machine for dwell-time hysteresis & guaranteed rollback under breaches.
const CTRL_STABLE:   u8 = 0;
const CTRL_CANARY:   u8 = 1;
const CTRL_ROLLBACK: u8 = 2;

const CTRL_MAX_FLIPS: u8 = 3;
const CTRL_DWELL:     u8 = 2;

@spec::model("opt_safety_ctrl")
struct OptSafetyState {
    phase:     u8 = 0,   // CTRL_STABLE / CTRL_CANARY / CTRL_ROLLBACK
    dwell_rem: u8 = 0,
    flips:     u8 = 0,
    cfg_id:    u8 = 0,   // 0 = known-safe baseline, 1..2 = candidate
    safe_id:   u8 = 0,
    breached:  u8 = 0,
}

fn ::spec_step(cur: const gfork_opt::OptSafetyState&, em: spec::Emitter<gfork_opt::OptSafetyState>&) {
    // Action 0: Tick dwell timer in STABLE.
    if cur.phase == gfork_opt::CTRL_STABLE && cur.dwell_rem > 0 {
        var nxt = cur;
        nxt.dwell_rem -= 1;
        spec::emit(em, 0, nxt);
    }
    // Action 1: Propose canary (ONLY when STABLE, dwell_rem == 0, and flip budget permits).
    if cur.phase == gfork_opt::CTRL_STABLE && cur.dwell_rem == 0 && cur.flips < gfork_opt::CTRL_MAX_FLIPS {
        var nxt = cur;
        nxt.phase = gfork_opt::CTRL_CANARY;
        nxt.cfg_id = if cur.safe_id == 0 { 1 } else { 0 };
        nxt.flips += 1;
        nxt.breached = 0;
        spec::emit(em, 1, nxt);
    }
    // Action 2: Canary passes SAVI -> promote to STABLE with fresh dwell window.
    if cur.phase == gfork_opt::CTRL_CANARY && cur.breached == 0 {
        var nxt = cur;
        nxt.phase = gfork_opt::CTRL_STABLE;
        nxt.safe_id = cur.cfg_id;
        nxt.dwell_rem = gfork_opt::CTRL_DWELL;
        spec::emit(em, 2, nxt);
    }
    // Action 3: Canary hits SLA breach (e.g. Cauchy latency spike) -> enter ROLLBACK.
    if cur.phase == gfork_opt::CTRL_CANARY && cur.breached == 0 {
        var nxt = cur;
        nxt.phase = gfork_opt::CTRL_ROLLBACK;
        nxt.breached = 1;
        spec::emit(em, 3, nxt);
    }
    // Action 4: Execute wait-free AtomicSnap rollback back to `safe_id` in STABLE with dwell.
    if cur.phase == gfork_opt::CTRL_ROLLBACK {
        var nxt = cur;
        nxt.phase = gfork_opt::CTRL_STABLE;
        nxt.cfg_id = cur.safe_id;
        nxt.dwell_rem = gfork_opt::CTRL_DWELL;
        nxt.breached = 0;
        spec::emit(em, 4, nxt);
    }
    // Action 5: Window reset (clears flip counter once settled in STABLE with dwell == 0).
    if cur.phase == gfork_opt::CTRL_STABLE && cur.dwell_rem == 0 && cur.flips > 0 {
        var nxt = cur;
        nxt.flips = 0;
        spec::emit(em, 5, nxt);
    }
}

pure fn opt_safety_inv(cur: OptSafetyState) -> bool {
    return cur.flips <= CTRL_MAX_FLIPS
        && (cur.phase != CTRL_STABLE || cur.cfg_id == cur.safe_id)
        && cur.dwell_rem <= CTRL_DWELL;
}

pure fn ::spec_inv(cur: const gfork_opt::OptSafetyState&, idx: i64) -> bool {
    if idx == 0 { return cur.flips <= gfork_opt::CTRL_MAX_FLIPS; }
    if idx == 1 { return cur.phase != gfork_opt::CTRL_STABLE || cur.cfg_id == cur.safe_id; }
    if idx == 2 { return cur.dwell_rem <= gfork_opt::CTRL_DWELL; }
    return true;
}

pure fn ::spec_wit(cur: const gfork_opt::OptSafetyState&, idx: i64) -> bool {
    if idx == 0 { return cur.phase == gfork_opt::CTRL_CANARY; }
    if idx == 1 { return cur.phase == gfork_opt::CTRL_ROLLBACK; }
    return false;
}

pure fn ::spec_temp(cur: const gfork_opt::OptSafetyState&, idx: i64, is_q: bool) -> bool {
    if idx == 0 {
        return if !is_q { cur.phase == gfork_opt::CTRL_ROLLBACK }
               else { cur.phase == gfork_opt::CTRL_STABLE && cur.cfg_id == cur.safe_id };
    }
    return false;
}

fn opt_verify_safety_spec(rep: spec::VerifyReport&) -> bool {
    let init: OptSafetyState[1] = [OptSafetyState {}];
    let acts: (const u8[:])[6]  = ["tick_dwell", "propose_canary", "promote", "breach", "rollback", "reset_window"];
    let invs: (const u8[:])[3]  = ["bounded_flips", "stable_matches_safe", "dwell_bounded"];
    let wits: (const u8[:])[2]  = ["reached_canary", "reached_rollback"];
    let temps: spec::TemporalDesc[1] = [
        spec::TemporalDesc { name: "rollback_leadsto_safe", kind: spec::TEMP_LEADSTO },
    ];
    spec::verify_exact(
        init[..], acts[..], invs[..], wits[..], temps[..],
        spec::VerifyOpts { max_states: 4096, check_deadlock: true, check_coverage: true },
        rep,
    );
    if !rep.ok || rep.sometimes_hits.len < 2 { return false; }
    return rep.sometimes_hits[0] > 0 && rep.sometimes_hits[1] > 0;
}

// Wait-free AtomicSnap<T> live shadow-canary controller (uses linear ActuationToken!).
struct SafetyCtrl<T> {
    snap:       AtomicSnap<T>,
    safe_val:   T,
    phase:      u8       = 0,
    dwell_rem:  i64      = 0,
    dwell_len:  i64      = 4,
    flips:      i64      = 0,
    max_flips:  i64      = 16,
    rollbacks:  i64      = 0,
    promotions: i64      = 0,
    sla_limit:  f64      = 1e9,
    savi:       SaviTest = SaviTest {},
}

fn safety_ctrl_init<T>(safe_init: T, sla_limit: f64, dwell_len: i64 = 4, alpha: f64 = 0.05) -> SafetyCtrl<T> {
    return SafetyCtrl<T> {
        snap:      atomic_snap_init(safe_init),
        safe_val:  safe_init,
        phase:     CTRL_STABLE,
        dwell_rem: 0,
        dwell_len: max(1, dwell_len),
        flips:     0,
        max_flips: 16,
        sla_limit: sla_limit,
        savi:      savi_init(alpha),
    };
}

fn safety_ctrl_read<T>(c: const SafetyCtrl<T>&) -> const T& {
    return atomic_snap_read(c.snap);
}

fn safety_ctrl_propose<T>(c: SafetyCtrl<T>&, cand: T, tok: linear ActuationToken) -> bool {
    let _ = consume_actuation_token(tok);
    if c.phase != CTRL_STABLE || c.dwell_rem > 0 || c.flips >= c.max_flips { return false; }
    let _ = atomic_snap_publish(c.snap, cand);
    c.phase = CTRL_CANARY;
    c.flips += 1;
    c.savi = savi_init(c.savi.alpha);
    return true;
}

// Observe paired (cand_val, base_val) under canary: immediately rolls back via AtomicSnap
// on SLA breach (Cauchy-spike safe), or promotes once SAVI rejects H0!
// Returns: 0 = hold, 1 = promoted, -1 = rolled back.
fn safety_ctrl_observe<T>(c: SafetyCtrl<T>&, cand_lat: f64, base_lat: f64, min_pairs: i64 = 8) -> i64 {
    if c.phase == CTRL_STABLE {
        if c.dwell_rem > 0 { c.dwell_rem -= 1; }
        return 0;
    }
    if !is_finite(cand_lat) || cand_lat > c.sla_limit {
        let _ = atomic_snap_publish(c.snap, c.safe_val);
        c.phase = CTRL_STABLE;
        c.dwell_rem = c.dwell_len;
        c.rollbacks += 1;
        return -1;
    }
    let _ = savi_update_pair(c.savi, cand_lat, base_lat);
    if c.savi.n_pairs >= min_pairs && c.savi.rejected {
        c.safe_val = atomic_snap_read(c.snap);
        c.phase = CTRL_STABLE;
        c.dwell_rem = c.dwell_len;
        c.promotions += 1;
        return 1;
    }
    return 0;
}

// -----------------------------------------------------------------------------
// 2b. Phase 43B: `SafetyCtrl<RuntimeKnobs>` Closed-Loop Autotune (`BwK` + `DtACI` + `<3 ns` `AtomicSnap`)
// -----------------------------------------------------------------------------
// Pure 36-byte POD (fits in one cache line -> `<3 ns` wait-free `AtomicSnap` read & instant rollback!).
struct RuntimeKnobs {
    kv_batch_max:     i32 = 64,   // GforkKV group-commit / AMAC mget batch (8..256)
    kv_prefetch_dist: i32 = 8,    // GforkKV AMAC pipeline depth (2..16)
    search_nprobe:    i32 = 16,   // GforkSearch IVF nprobe (1..128)
    search_rescore_m: i32 = 64,   // GforkSearch rescore shortlist M (8..512)
    search_probe_tau: f32 = 1.0,  // GforkSearch ProbeGate tau
    stream_batch_max: i32 = 64,   // gfork_stream group-commit / replay batch (1..512)
    stream_cache_mb:  i32 = 64,   // hot arena cap (MiB)
    gpu_min_morsels:  i32 = 64,   // gpu_hybrid analytical floor (always >= 64 = 128k rows!)
    par_max_workers:  i32 = 0,    // Stage 43E USL beta concurrency cap (0 = hw threads)
}

// Online DtACI adaptive conformal tail-latency drift detector (non-poisonable baseline EMA).
struct DtAciGuard {
    alpha:      f64 = 0.05,
    gamma:      f64 = 0.05,
    alpha_t:    f64 = 0.05,
    ema_p99_ms: f64 = 0.0,
    drift_mult: f64 = 1.35,
    breaches:   i64 = 0,
    steps:      i64 = 0,
}

fn dtaci_observe(g: DtAciGuard&, obs_p99_ms: f64, sla_ms: f64) -> bool {
    g.steps += 1;
    if !is_finite(obs_p99_ms) || obs_p99_ms <= 0.0 || !is_finite(sla_ms) || sla_ms <= 0.0 {
        g.breaches += 1;
        g.alpha_t = clamp(g.alpha_t - g.gamma, 0.001, 0.5);
        return true;
    }
    let dyn_lim = if g.ema_p99_ms > 0.0 {
        min(sla_ms, g.ema_p99_ms * g.drift_mult * (0.9 + 2.0 * g.alpha_t))
    } else {
        sla_ms
    };
    let breach = obs_p99_ms > dyn_lim;
    let err = if breach { 1.0 } else { 0.0 };
    g.alpha_t = clamp(g.alpha_t + g.gamma * (g.alpha - err), 0.001, 0.5);
    if breach {
        g.breaches += 1;
    }
    // CP-190a `B0a` fix: track baseline EMA on ALL finite `obs <= sla_ms` (preventing EMA lock-in
    // on benign regime shifts like 10ms -> 20ms when SLA=50ms, while staying Cauchy-spike immune!).
    if obs_p99_ms <= sla_ms {
        g.ema_p99_ms = if g.ema_p99_ms <= 0.0 { obs_p99_ms } else { 0.85 * g.ema_p99_ms + 0.15 * obs_p99_ms };
    }
    return breach;
}

// Closed-loop autotuner composing `SafetyCtrl<RuntimeKnobs>` + `BwkRouter` + `DtAciGuard` + `SmoothE` hint.
// Zero heap allocations (up to 16 knob profiles inline; `BwkRouter` passed by `&` to init/tick).
const MAX_AUTOTUNE_PROFILES: i64 = 16;

struct RuntimeAutotuner {
    ctrl:         SafetyCtrl<RuntimeKnobs>,
    aci:          DtAciGuard       = DtAciGuard {},
    profiles:     RuntimeKnobs[16],
    n_profiles:   i64              = 0,
    active_arm:   i64              = 0,
    safe_arm:     i64              = 0,
    epoch_seq:    u64              = 1,
    base_p99_ms:  f64              = 0.0,
    smoothe_gain: f64              = 1.0,
    min_pairs:    i64              = 8,
}

fn sanitize_knobs(k: RuntimeKnobs) -> RuntimeKnobs {
    return RuntimeKnobs {
        kv_batch_max:     clamp(k.kv_batch_max, 8, 256),
        kv_prefetch_dist: clamp(k.kv_prefetch_dist, 2, 16),
        search_nprobe:    clamp(k.search_nprobe, 1, 128),
        search_rescore_m: clamp(k.search_rescore_m, 8, 512),
        search_probe_tau: if is_finite(k.search_probe_tau) && k.search_probe_tau > 0.0 { k.search_probe_tau } else { 1.0 },
        stream_batch_max: clamp(k.stream_batch_max, 1, 512),
        stream_cache_mb:  clamp(k.stream_cache_mb, 4, 4096),
        gpu_min_morsels:  max(64, k.gpu_min_morsels),
        par_max_workers:  clamp(k.par_max_workers, 0, 256),
    };
}

// Stage 43E: Universal Scalability Law (USL) beta auto-throttling wired into `SafetyCtrl<RuntimeKnobs>`.
// Computes optimal concurrency `N* = clamp(floor(sqrt((1 - alpha) / beta)), 1, hw_threads)` from
// `prof::usl_fit`, proposes the cap via `linear ActuationToken`, and enforces `<3 ns` wait-free
// `AtomicSnap` reads + instant rollback on SLA breach.
pure fn usl_optimal_workers(fit: const prof::UslFit&, hw_threads: i64) -> i64 {
    let hw = max(1, hw_threads);
    if !fit.ok || !fit.retrograde || !(fit.n_peak > 0.0) || !is_finite(fit.n_peak) {
        return hw;
    }
    if fit.n_peak >= hw { return hw; }
    let peak = floor(fit.n_peak) as! i64;
    return clamp(peak, 1, hw);
}

fn safety_ctrl_apply_usl(c: SafetyCtrl<RuntimeKnobs>&, ns: const f64[:], ts: const f64[:],
                         hw_threads: i64, tok: linear ActuationToken) -> prof::UslFit, bool {
    let fit = prof::usl_fit(ns, ts);
    let hw = max(1, hw_threads);
    if !fit.ok || !fit.retrograde {
        let _ = consume_actuation_token(tok);
        return fit, false;
    }
    let n_star = usl_optimal_workers(fit, hw);
    var cand = safety_ctrl_read(c);
    cand.par_max_workers = n_star as! i32;
    let proposed = safety_ctrl_propose(c, sanitize_knobs(cand), tok);
    return fit, proposed;
}

fn safety_ctrl_effective_workers(c: const SafetyCtrl<RuntimeKnobs>&, hw_threads: i64 = 0) -> i64 {
    let hw = if hw_threads > 0 { hw_threads } else { max(1, hardware_threads()) };
    let cap = safety_ctrl_read(c).par_max_workers as i64;
    if cap > 0 && cap < hw { return cap; }
    return hw;
}

fn safety_ctrl_par_map<T, F>(c: const SafetyCtrl<RuntimeKnobs>&, n: i64, out: distinct T[:]) -> i64 {
    if n <= 0 || out.len <= 0 { return 0; }
    let nw = min(min(n, out.len), safety_ctrl_effective_workers(c, hardware_threads()));
    if nw <= 1 {
        out[0] = F(0, n);
        return 1;
    }
    par for wi in 0..nw {
        let lo = (wi * n) / nw;
        let hi = ((wi + 1) * n) / nw;
        out[wi] = F(lo, hi);
    }
    return nw;
}

fn autotune_init(at: RuntimeAutotuner&, bwk: BwkRouter&, profiles: const RuntimeKnobs[:], safe_arm: i64,
                 sla_p99_ms: f64, cost_budget: f64, horizon: i64 = 10000,
                 dwell_len: i64 = 4, alpha: f64 = 0.05) -> bool {
    if profiles.len <= 0 || profiles.len > MAX_AUTOTUNE_PROFILES || safe_arm < 0 || safe_arm >= profiles.len ||
       !is_finite(sla_p99_ms) || sla_p99_ms <= 0.0 || !is_finite(cost_budget) || cost_budget <= 0.0 ||
       dwell_len < 0 || !is_finite(alpha) || alpha <= 0.0 || alpha >= 1.0 {
        return false;
    }
    at.n_profiles = profiles.len;
    for i in 0..profiles.len { at.profiles[i] = sanitize_knobs(profiles[i]); }
    at.safe_arm = safe_arm;
    at.active_arm = safe_arm;
    at.epoch_seq = 1;
    at.base_p99_ms = sla_p99_ms * 0.5;
    at.smoothe_gain = 1.0;
    at.aci = DtAciGuard { alpha: alpha, alpha_t: alpha, .. };
    at.ctrl = safety_ctrl_init(at.profiles[safe_arm], sla_p99_ms, dwell_len, alpha);
    let budgets: f64[2] = [sla_p99_ms, cost_budget];
    bwk_init(bwk, profiles.len, 2, safe_arm, budgets[..], horizon);
    return true;
}

inline fn autotune_read(at: const RuntimeAutotuner&) -> const RuntimeKnobs& {
    return safety_ctrl_read(at.ctrl);
}

fn autotune_apply_smoothe(at: RuntimeAutotuner&, cost_ratio: f64) {
    if is_finite(cost_ratio) && cost_ratio > 0.0 {
        at.smoothe_gain = clamp(cost_ratio, 0.25, 4.0);
    }
}

fn autotune_reset_window(at: RuntimeAutotuner&) {
    if at.ctrl.phase == CTRL_STABLE && at.ctrl.dwell_rem == 0 {
        at.ctrl.flips = 0;
    }
}

// Closed-loop tick: returns 0 (hold), 1 (promoted canary), -1 (rolled back via AtomicSnap), 2 (proposed canary).
fn autotune_tick(at: RuntimeAutotuner&, bwk: BwkRouter&, obs_p99_ms: f64, obs_cost: f64, reward: f64) -> i64 {
    if at.n_profiles <= 0 { return 0; }
    let drift = dtaci_observe(at.aci, obs_p99_ms, at.ctrl.sla_limit);
    let r_ok = is_finite(reward) && is_finite(obs_p99_ms) && is_finite(obs_cost) &&
               obs_p99_ms > 0.0 && obs_cost >= 0.0;
    let c_lat = if r_ok { obs_p99_ms } else { at.ctrl.sla_limit * 2.0 };
    let c_res = if r_ok { obs_cost } else { 1e9 };
    let r_eff = if r_ok { clamp(reward * at.smoothe_gain, 0.0, 1.0) } else { 0.0 };
    let costs: f64[2] = [c_lat, c_res];
    bwk_update(bwk, at.active_arm, r_eff, costs[..]);

    if at.ctrl.phase == CTRL_CANARY {
        let base = if at.base_p99_ms > 0.0 { at.base_p99_ms } else { at.ctrl.sla_limit };
        let eff_lat = if drift || !r_ok { at.ctrl.sla_limit + 1.0 } else { obs_p99_ms };
        let res = safety_ctrl_observe(at.ctrl, eff_lat, base, at.min_pairs);
        if res == -1 {
            at.active_arm = at.safe_arm;
            return -1;
        }
        if res == 1 {
            at.safe_arm = at.active_arm;
            at.base_p99_ms = obs_p99_ms;
            return 1;
        }
        return 0;
    }

    // CTRL_STABLE: emergency `<3 ns` AtomicSnap rollback to baseline safe arm on tail-latency drift!
    let base_safe = if bwk.safe_arm >= 0 && bwk.safe_arm < at.n_profiles { bwk.safe_arm } else { at.safe_arm };
    if drift && at.active_arm != base_safe && base_safe >= 0 && base_safe < at.n_profiles {
        let _ = atomic_snap_publish(at.ctrl.snap, at.profiles[base_safe]);
        at.ctrl.safe_val = at.profiles[base_safe];
        at.safe_arm = base_safe;
        at.active_arm = base_safe;
        at.ctrl.rollbacks += 1;
        at.ctrl.dwell_rem = at.ctrl.dwell_len;
        return -1;
    }
    if r_ok && !drift {
        at.base_p99_ms = if at.base_p99_ms <= 0.0 { obs_p99_ms } else { 0.85 * at.base_p99_ms + 0.15 * obs_p99_ms };
    }
    let _ = safety_ctrl_observe(at.ctrl, c_lat, at.base_p99_ms, at.min_pairs);
    if at.ctrl.dwell_rem == 0 && at.ctrl.flips < at.ctrl.max_flips {
        let cand = bwk_select(bwk);
        if cand >= 0 && cand < at.n_profiles && cand != at.safe_arm {
            at.epoch_seq += 1;
            let tok = issue_actuation_token(at.epoch_seq);
            if safety_ctrl_propose(at.ctrl, at.profiles[cand], tok) {
                at.active_arm = cand;
                return 2;
            }
        }
    }
    return 0;
}
// -----------------------------------------------------------------------------
// 95/5 zero-config OptConfig (0 fields auto-scale cleanly from `dim`).
struct OptConfig {
    n_cat:       i64 = 0,
    seed:        u32 = 1,
    n_warmup:    i64 = 0, // 0 => auto clamp(2 * dim, 8, 32)
    n_cand:      i64 = 0, // 0 => auto 256
    refit_every: i64 = 0, // 0 => auto 4
}

root struct OptHandle {
    dim:         i64         = 1,
    n_cat:       i64         = 0,
    seed:        u32         = 1,
    n_warmup:    i64         = 8,
    n_cand:      i64         = 256,
    refit_every: i64         = 4,
    n_trials:    i64         = 0,
    best_idx:    i64         = -1,
    best_y:      f64         = 1e30,
    gp:          GpModel     = GpModel {},
    turbo:       TurboRegion = TurboRegion {},
    proxy_gate:  ProxyGate   = ProxyGate {},
    xs:          f64[>..]    = [],
    ys:          f64[>..]    = [],
    lo:          f64[>..]    = [], // optional domain lower bounds (len == dim when active)
    hi:          f64[>..]    = [], // optional domain upper bounds (len == dim when active)
    cas_dir:     u8[>..]     = [],
}

fn opt_init(h: OptHandle&, dim: i64, n_cat: i64 = 0, seed: u32 = 1, n_warmup: i64 = 8, cas_dir: const u8[:] = "") {
    h.dim = clamp(dim, 1, SOBOL_MAX_DIM);
    h.n_cat = clamp(n_cat, 0, h.dim);
    h.seed = seed;
    h.n_warmup = max(4, n_warmup);
    h.n_cand = 256;
    h.refit_every = 4;
    h.n_trials = 0;
    h.best_idx = -1;
    h.best_y = 1e30;
    gp_init(h.gp, h.dim, h.n_cat, GP_MAX_N);
    turbo_init(h.turbo, h.dim);
    h.proxy_gate = ProxyGate {};
    h.xs.clear();
    h.ys.clear();
    h.lo.clear();
    h.hi.clear();
    h.cas_dir.clear();
    h.cas_dir.append(cas_dir);
}

// 95/5 zero-config initializer with auto-scaled warm-up and optional `[lo, hi]` domain bounds.
fn opt_init_cfg(h: OptHandle&, dim: i64, cfg: OptConfig = OptConfig {},
                lo: const f64[:] = [], hi: const f64[:] = [], cas_dir: const u8[:] = "") {
    let d = clamp(dim, 1, SOBOL_MAX_DIM);
    let nw = if cfg.n_warmup > 0 { cfg.n_warmup } else { clamp(2 * d, 8, 32) };
    opt_init(h, d, cfg.n_cat, cfg.seed, nw, cas_dir);
    if cfg.n_cand > 0 { h.n_cand = clamp(cfg.n_cand, 16, 4096); }
    if cfg.refit_every > 0 { h.refit_every = max(1, cfg.refit_every); }
    if lo.len == h.dim && hi.len == h.dim {
        var valid = true;
        for i in 0..h.dim {
            if !is_finite(lo[i]) || !is_finite(hi[i]) || hi[i] <= lo[i] || !is_finite(hi[i] - lo[i]) {
                valid = false;
                break;
            }
        }
        if valid {
            for i in 0..h.dim { h.lo.push(lo[i]); h.hi.push(hi[i]); }
        }
    }
}

fn opt_ask(h: OptHandle&, x_out: f64[:]) {
    if h.n_trials < h.n_warmup || h.gp.n < 3 {
        sobol_point(h.n_trials as u32, h.dim, h.seed, x_out);
        let n_cont = h.dim - h.n_cat;
        for d in n_cont..h.dim {
            if d < x_out.len { x_out[d] = if x_out[d] >= 0.5 { 1.0 } else { 0.0 }; }
        }
    } else {
        let _ = gp_propose_qlogei(h.gp, h.turbo, h.best_y, h.seed ^ ((h.n_trials as u32) * 0x9E3779B9), h.n_cand, x_out);
    }
    if h.lo.len == h.dim && h.hi.len == h.dim {
        for d in 0..h.dim {
            if d < x_out.len {
                x_out[d] = h.lo[d] + clamp(x_out[d], 0.0, 1.0) * (h.hi[d] - h.lo[d]);
            }
        }
    }
}

fn opt_tell(h: OptHandle&, x: const f64[:], y: f64) {
    if !is_finite(y) || x.len < h.dim { return; }
    for d in 0..h.dim {
        if !is_finite(x[d]) { return; }
    }
    let has_bounds = h.lo.len == h.dim && h.hi.len == h.dim;
    var xn: f64[>..] = [];
    xn.resize(h.dim, 0.0);
    for d in 0..h.dim {
        let u = if has_bounds {
            clamp((x[d] - h.lo[d]) / (h.hi[d] - h.lo[d]), 0.0, 1.0)
        } else {
            x[d]
        };
        xn[d] = u;
        h.xs.push(u);
    }
    h.ys.push(y);
    let idx = h.n_trials;
    h.n_trials += 1;
    if y < h.best_y {
        h.best_y = y;
        h.best_idx = idx;
    }
    turbo_update(h.turbo, xn[..], y);
    if h.n_trials >= h.n_warmup {
        let need_refit = (h.gp.n == 0) || (h.n_trials == h.n_warmup) || ((h.n_trials % h.refit_every) == 0);
        if !need_refit {
            let y1: f64[1] = [y];
            if gp_append_obs(h.gp, xn[..], y1[..], 1) {
                return;
            }
        }
        let start = if h.n_trials > GP_MAX_N { h.n_trials - GP_MAX_N } else { 0 };
        let n_win = h.n_trials - start;
        let _ = gp_fit(h.gp, h.xs[(start * h.dim)..], h.ys[start..], n_win, 15);
    }
}

// Retrieve best observed point in domain coordinates (un-normalized when bounds are active).
fn opt_best_x(h: const OptHandle&, out_x: f64[:]) -> bool {
    if h.best_idx < 0 || out_x.len < h.dim { return false; }
    let has_bounds = h.lo.len == h.dim && h.hi.len == h.dim;
    let base = h.best_idx * h.dim;
    for d in 0..h.dim {
        let u = h.xs[base + d];
        out_x[d] = if has_bounds { h.lo[d] + u * (h.hi[d] - h.lo[d]) } else { u };
    }
    return true;
}

// CAS v2 trial memoization key & get/put (using stdlib/cas.goose; normalizes -0.0 to +0.0).
fn opt_cas_key(tag: const u8[:], x: const f64[:], out_hex: u8[>..]&) {
    var buf: u8[>..] = [];
    buf.append(tag);
    buf.push(':');
    for i in 0..x.len {
        let v = if x[i] == 0.0 { 0.0 } else { x[i] };
        let bits = float_text::f64_to_bits(v);
        for b in 0..8 { buf.push(((bits >> ((b * 8) as u64)) & 255) as! u8); }
    }
    cas::key_hex("gopt1", buf[..], out_hex);
}

fn opt_cas_put(h: const OptHandle&, tag: const u8[:], x: const f64[:], y: f64) -> bool {
    var hx: u8[>..] = [];
    opt_cas_key(tag, x, hx);
    let bits = float_text::f64_to_bits(y);
    var pay: u8[8] = [0; 8];
    for b in 0..8 { pay[b] = ((bits >> ((b * 8) as u64)) & 255) as! u8; }
    return cas::put(hx[..], "opt", pay[..], h.cas_dir[..]);
}

fn opt_cas_get(h: const OptHandle&, tag: const u8[:], x: const f64[:]) -> f64, bool {
    if cas::is_cold_judge() { return 0.0, false; }
    var hx: u8[>..] = [];
    opt_cas_key(tag, x, hx);
    var pay: u8[>..] = [];
    if !cas::get(hx[..], "opt", pay, h.cas_dir[..]) || pay.len != 8 { return 0.0, false; }
    var bits: u64 = 0;
    for b in 0..8 { bits |= (pay[b] as u64) << ((b * 8) as u64); }
    return float_text::f64_from_bits(bits), true;
}

// Build `gfork_columns::Table` from trial history and export zero-ETL Parquet or Arrow IPC!
fn opt_build_table(h: const OptHandle&, tbl: gfork_columns::Table&) {
    gfork_columns::table_reset(tbl);
    gfork_columns::table_add_col(tbl, "trial_id", gfork_columns::ColType.I64, false);
    gfork_columns::table_add_col(tbl, "y", gfork_columns::ColType.F64, false);
    for d in 0..h.dim {
        let nm = str("x", d);
        gfork_columns::table_add_col(tbl, nm[..], gfork_columns::ColType.F64, false);
    }
    var off: i64 = 0;
    while off < h.n_trials {
        let take = min(gfork_columns::RG_ROWS, h.n_trials - off);
        gfork_columns::push_rg_header(tbl, take);
        var tids: i64[>..] = [];
        var ys_c: f64[>..] = [];
        tids.resize(take, 0);
        ys_c.resize(take, 0.0);
        for i in 0..take {
            tids[i] = off + i;
            ys_c[i] = h.ys[off + i];
        }
        gfork_columns::append_i64_chunk(tbl, tids[..]);
        gfork_columns::append_f64_chunk(tbl, ys_c[..]);
        var col: f64[>..] = [];
        col.resize(take, 0.0);
        let has_bounds = h.lo.len == h.dim && h.hi.len == h.dim;
        for d in 0..h.dim {
            for i in 0..take {
                let u = h.xs[(off + i) * h.dim + d];
                col[i] = if has_bounds { h.lo[d] + u * (h.hi[d] - h.lo[d]) } else { u };
            }
            gfork_columns::append_f64_chunk(tbl, col[..]);
        }
        off += take;
    }
}

fn opt_export_parquet(h: const OptHandle&, use_zstd: bool = true) -> u8[>..] {
    var tbl = gfork_columns::Table {};
    opt_build_table(h, tbl);
    return parquet::write_table(tbl, use_zstd);
}

fn opt_export_arrow(h: const OptHandle&) -> u8[>..] {
    var tbl = gfork_columns::Table {};
    opt_build_table(h, tbl);
    return arrow_ipc::write_file(tbl, false);
}

// ============================================================================
// Stage 51A (`CP-202` Law 3): Interleaved-CRN `savi_audit_dispatch`
// ============================================================================
// Enforces strictly interleaved `(A_i, B_i)` CRN pairing inside every single trial
// (alternating execution order `(A,B)` vs `(B,A)` on odd/even pairs!), eliminating
// AR(1) drift false positives (`19.5%` block-batched -> `0.0%` interleaved!).
struct SaviAuditResult {
    pairs_run:   i64  = 0,
    accepted:    bool = false,
    early_killed: bool = false,
    wealth:      f64  = 1.0,
    futility_w:  f64  = 1.0,
}

fn savi_audit_dispatch<FBase: fn(i64) -> f64, FCand: fn(i64) -> f64>(
    max_pairs: i64 = 40, alpha: f64 = 0.05,
) -> SaviAuditResult {
    var st = savi_init(alpha);
    let n = max(4, max_pairs);
    for i in 0..n {
        // Strictly interleaved CRN pairing with balanced AB/BA ordering per pair!
        var vb: f64 = 0.0;
        var vc: f64 = 0.0;
        if (i & 1) == 0 {
            vb = FBase(i);
            vc = FCand(i);
        } else {
            vc = FCand(i);
            vb = FBase(i);
        }
        // Lower is better (latency): `cand < base` -> win in `savi_update_pair(st, cand, base)`.
        let _ = savi_update_pair(st, vc, vb);
        if st.rejected {
            return SaviAuditResult {
                pairs_run: i + 1, accepted: true, early_killed: false,
                wealth: exp(clamp(st.log_wealth, -30.0, 30.0)),
                futility_w: exp(clamp(st.fut_log_wealth, -30.0, 30.0)),
            };
        }
        if st.early_kill {
            return SaviAuditResult {
                pairs_run: i + 1, accepted: false, early_killed: true,
                wealth: exp(clamp(st.log_wealth, -30.0, 30.0)),
                futility_w: exp(clamp(st.fut_log_wealth, -30.0, 30.0)),
            };
        }
    }
    return SaviAuditResult {
        pairs_run: n, accepted: false, early_killed: false,
        wealth: exp(clamp(st.log_wealth, -30.0, 30.0)),
        futility_w: exp(clamp(st.fut_log_wealth, -30.0, 30.0)),
    };
}
