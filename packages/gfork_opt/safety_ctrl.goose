// Stage 39C: Bundled 95/5 OptHandle, SAVI Sequential Betting E-Process,
// linear ActuationToken, `@spec::model("opt_safety_ctrl")` hysteresis/rollback,
// wait-free AtomicSnap<T> canary controller, CAS trial cache, and Parquet/Arrow export.
namespace gfork_opt;

import std, math, cas, spec, gfork_prism, gfork_columns, parquet, arrow_ipc;

// -----------------------------------------------------------------------------
// 1. Sequential Anytime-Valid Inference (SAVI) — Paired-Sign Betting E-Process
//    Heavy-tail Cauchy-safe & optional-stopping safe by Ville's inequality:
//    Under H0: P(cand < base) <= 0.5, E[W_t] <= 1 => P(exists t: W_t >= 1/alpha) <= alpha.
// -----------------------------------------------------------------------------
struct SaviTest {
    alpha:      f64  = 0.05,
    log_wealth: f64  = 0.0,
    n_pairs:    i64  = 0,
    wins:       i64  = 0,
    bet_lam:    f64  = 0.0, // predictable bet in [0, 0.5] updated AFTER observing Z_t
    rejected:   bool = false,
}

pure fn savi_init(alpha: f64 = 0.05) -> SaviTest {
    return SaviTest { alpha: clamp(alpha, 1e-6, 0.5) };
}

// Observe one paired sample (cand, base) for minimization: win = (cand < base).
// Strictly predictable: uses bet_lam from t-1 before updating empirical rate!
fn savi_update_pair(st: SaviTest&, cand: f64, base: f64) -> bool {
    if !is_finite(cand) || !is_finite(base) { return st.rejected; }
    if cand == base { return st.rejected; } // ties carry 0 sign information
    let x = if cand < base { 1.0 } else { -1.0 }; // E[x] <= 0 under H0!
    let mult = 1.0 + st.bet_lam * x;
    if mult > 1e-12 {
        st.log_wealth += log(mult);
    } else {
        st.log_wealth = -100.0;
    }
    st.n_pairs += 1;
    if cand < base { st.wins += 1; }
    // Update predictable bet for NEXT sample t+1 (shrunk empirical Kelly bet in [0, 0.5]).
    let p_hat = (st.wins + 1.0) / (st.n_pairs + 2.0);
    st.bet_lam = clamp(2.0 * p_hat - 1.0, 0.0, 0.5);
    if st.log_wealth >= -log(st.alpha) {
        st.rejected = true;
    }
    return st.rejected;
}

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
// 3. Bundled 95/5 OptHandle (GP + TuRBO + ProxyGate + CAS v2 + Parquet/Arrow export)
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
