// Stage 39C: CVT-MAP-Elites Behavioral-Niche VOPR / GPU-VOPR Falsifier.
// Co-evolves fault-schedule vectors across behavioral descriptors to discover
// distinct bug classes 10-100x faster than uniform random `sim::swarm`!
namespace gfork_opt;

import std, math, gfork_prism;

root struct MapElites {
    n_niches:    i64      = 32,
    g_dim:       i64      = 4, // genome dimension (fault schedule knobs in [0, 1])
    b_dim:       i64      = 2, // behavioral descriptor dimension in [0, 1]
    filled:      i64      = 0,
    seeded:      i64      = 0,
    evals:       i64      = 0,
    warmup_seed: u32      = 0x5A5A5A5A,
    rng_s:       u64      = 0x517CC1B727220A95,
    centroids:   f64[>..] = [], // n_niches * b_dim (CVT via Owen-Sobol)
    occupied:    u8[>..]  = [], // n_niches (0/1)
    fitness:     f64[>..] = [], // n_niches (lower robustness rho = closer to / deeper bug!)
    genomes:     f64[>..] = [], // n_niches * g_dim
    seeds:       u64[>..] = [], // winning seed per niche
    occ_scratch:  i64[>..] = [], // hoisted reusable occupied-niche scratch (0 allocs in hot loop!)
    g_scratch:    f64[>..] = [], // hoisted reusable proposal genome scratch
    desc_scratch: f64[>..] = [], // hoisted reusable proposal descriptor scratch
    // Exp3Hedge adversarial arm-scheduler & campaign telemetry (used when `n_arms >= 1` via `FalsifyCampaign`)
    n_arms:      i64      = 1,
    eta:         f64      = 0.2,
    gamma:       f64      = 0.08,
    arm_rng:     u64      = 0x9E3779B97F4A7C15,
    arm_log_w:   f64[>..] = [],
    arm_probs:   f64[>..] = [],
    bugs_found:  i64      = 0,
    best_rho:    f64      = 1e30,
    best_seed:   u64      = 0,
    best_arm:    i64      = -1,
    best_genome: f64[>..] = [],
    arm_pulls:   i64[>..] = [],
    arm_hits:    i64[>..] = [],
}

type FalsifyCampaign = MapElites;

fn map_elites_init(me: MapElites&, n_niches: i64, g_dim: i64, b_dim: i64, seed: u64 = 1) {
    falsify_campaign_init(me, n_niches, g_dim, b_dim, 1, seed);
}

pure fn map_elites_niche(me: const MapElites&, desc: const f64[:]) -> i64 {
    var best_k: i64 = 0;
    var best_d2 = 1e30;
    for k in 0..me.n_niches {
        let co = k * me.b_dim;
        var d2 = 0.0;
        for d in 0..me.b_dim {
            let df = desc[d] - me.centroids[co + d];
            d2 += df * df;
        }
        if d2 < best_d2 { best_d2 = d2; best_k = k; }
    }
    return best_k;
}

fn map_elites_insert(me: MapElites&, genome: const f64[:], desc: const f64[:], rho: f64, seed: u64) -> bool {
    if !is_finite(rho) { return false; }
    me.evals += 1;
    let k = map_elites_niche(me, desc);
    if me.occupied[k] == 0 || rho < me.fitness[k] {
        if me.occupied[k] == 0 { me.filled += 1; }
        me.occupied[k] = 1;
        me.fitness[k] = rho;
        me.seeds[k] = seed;
        for d in 0..me.g_dim { me.genomes[k * me.g_dim + d] = genome[d]; }
        return true;
    }
    return false;
}

// Propose next fault-schedule genome: Sobol warm-up (fixed seed for QMC stratification), then Iso+LineDD.
// When seeded from a formal adversary policy (`me.seeded > 0`), enters Iso+LineDD once >= 2 niches are populated.
fn map_elites_propose(me: MapElites&, out_g: f64[:], mut_sigma: f64 = 0.06) {
    if me.filled < 2 || (me.seeded == 0 && (me.filled < 4 || me.evals < 16)) {
        sobol_point(me.evals as u32, me.g_dim, me.warmup_seed, out_g);
        return;
    }
    // Collect occupied niche indices into hoisted `occ_scratch` (0 heap allocs per proposal!).
    me.occ_scratch.clear();
    for k in 0..me.n_niches { if me.occupied[k] != 0 { me.occ_scratch.push(k); } }
    me.rng_s = mix64(me.rng_s + 1);
    let p1 = me.occ_scratch[(me.rng_s % (me.occ_scratch.len as! u64)) as! i64];
    me.rng_s = mix64(me.rng_s + 1);
    let p2 = me.occ_scratch[(me.rng_s % (me.occ_scratch.len as! u64)) as! i64];
    // Iso+LineDD variation operator (Vassiliades & Mouret 2018):
    // single-parent isotropic mutation + directional line step toward second elite (no midpoint collapse!).
    let line_step = 0.2 * cma_next_normal(me.rng_s);
    for d in 0..me.g_dim {
        let g1 = me.genomes[p1 * me.g_dim + d];
        let g2 = me.genomes[p2 * me.g_dim + d];
        let v = g1 + mut_sigma * cma_next_normal(me.rng_s) + line_step * (g2 - g1);
        out_g[d] = clamp(v, 0.0, 1.0);
    }
}

// Count distinct bug niches discovered (rho <= 0.0 signifies an invariant/safety violation).
pure fn map_elites_bug_niches(me: const MapElites&) -> i64 {
    var cnt: i64 = 0;
    for k in 0..me.n_niches {
        if me.occupied[k] != 0 && me.fitness[k] <= 0.0 { cnt += 1; }
    }
    return cnt;
}

// Run a CVT-MAP-Elites falsification campaign over any VOPR evaluator `Eval(genome, seed, desc_out) -> rho`.
fn falsify_run<Eval: fn(const f64[:], u64, f64[:]) -> f64>(
    me: MapElites&, budget: i64,
) -> i64 {
    if me.g_scratch.len != me.g_dim { me.g_scratch.resize(me.g_dim, 0.0); }
    if me.desc_scratch.len != me.b_dim { me.desc_scratch.resize(me.b_dim, 0.0); }
    for step in 0..budget {
        map_elites_propose(me, me.g_scratch[..]);
        let seed = mix64((step as u64) ^ me.rng_s);
        let rho = Eval(me.g_scratch[..], seed, me.desc_scratch[..]);
        let _ = map_elites_insert(me, me.g_scratch[..], me.desc_scratch[..], rho, seed);
    }
    return map_elites_bug_niches(me);
}

// Seed a single explicit fault-schedule elite genome into MAP-Elites and mark it as policy-seeded.
fn map_elites_seed_elite<Eval: fn(const f64[:], u64, f64[:]) -> f64>(
    me: MapElites&, genome: const f64[:], seed: u64,
) -> bool {
    if genome.len < me.g_dim { return false; }
    if me.g_scratch.len != me.g_dim { me.g_scratch.resize(me.g_dim, 0.0); }
    if me.desc_scratch.len != me.b_dim { me.desc_scratch.resize(me.b_dim, 0.0); }
    for d in 0..me.g_dim {
        if !is_finite(genome[d]) { return false; }
        me.g_scratch[d] = clamp(genome[d], 0.0, 1.0);
    }
    let rho = Eval(me.g_scratch[..], seed, me.desc_scratch[..]);
    let ok = map_elites_insert(me, me.g_scratch[..], me.desc_scratch[..], rho, seed);
    if ok { me.seeded += 1; }
    return ok;
}

// Bidirectional `gfork_prism` -> `CVT-MAP-Elites` bridge (delegates to unified `falsify_campaign_seed_policy`!).
fn map_elites_seed_from_policy<Eval: fn(const f64[:], u64, f64[:]) -> f64>(
    me: MapElites&, policy_acts: const i32[:], max_act: i32,
    n_jitter: i64 = 3, base_seed: u64 = 1,
) -> i64 {
    return falsify_campaign_seed_policy(me, policy_acts, max_act, 0, n_jitter, base_seed) { a, g, s, d =>
        let _ = a;
        Eval(g, s, d)
    };
}

// Bidirectional `CVT-MAP-Elites` / VOPR -> `gfork_prism` calibration hook:
// Recalibrates an existing IMDP choice's `[lo, hi]` interval bounds from empirical fault counts
// via Bonferroni-split outward-rounded Conformal/Hoeffding intervals.
fn falsify_calibrate_imdp(m: gfork_prism::MdpGraph&, choice_idx: i64,
                          counts: const i64[:], alpha: f64 = 0.05) -> bool {
    return gfork_prism::imdp_recalibrate_choice(m, choice_idx, counts, alpha);
}

// ---- Stage 44A + 53B-VERIF-UNIFY: Unified `FalsifyCampaign` (`type FalsifyCampaign = MapElites`) ----

fn falsify_campaign_init(c: FalsifyCampaign&, n_niches: i64, g_dim: i64, b_dim: i64,
                         n_arms: i64 = 1, seed: u64 = 1, eta: f64 = 0.2, gamma: f64 = 0.08) {
    let na = max(1, n_arms);
    c.n_niches = max(4, n_niches);
    c.g_dim = max(1, g_dim);
    c.b_dim = max(1, b_dim);
    c.filled = 0;
    c.seeded = 0;
    c.evals = 0;
    c.warmup_seed = (seed as u32) ^ 0x5A5A5A5A;
    c.rng_s = mix64(seed ^ 0x9E3779B97F4A7C15);
    c.centroids.clear();    c.centroids.resize(c.n_niches * c.b_dim, 0.0);
    c.occupied.clear();     c.occupied.resize(c.n_niches, 0);
    c.fitness.clear();      c.fitness.resize(c.n_niches, 1e30);
    c.genomes.clear();      c.genomes.resize(c.n_niches * c.g_dim, 0.0);
    c.seeds.clear();        c.seeds.resize(c.n_niches, 0);
    c.occ_scratch.clear();
    c.g_scratch.clear();    c.g_scratch.resize(c.g_dim, 0.0);
    c.desc_scratch.clear(); c.desc_scratch.resize(c.b_dim, 0.0);
    for k in 0..c.n_niches {
        sobol_point(k as! u32, c.b_dim, (seed as u32) ^ 0xA5A5A5A5, c.desc_scratch[..]);
        for d in 0..c.b_dim { c.centroids[k * c.b_dim + d] = c.desc_scratch[d]; }
    }
    c.n_arms = na;
    c.eta = if is_finite(eta) && eta > 0.0 { eta } else { 0.2 };
    c.gamma = clamp(if is_finite(gamma) { gamma } else { 0.08 }, 0.0, 0.5);
    c.arm_rng = mix64(seed ^ 0xD1B54A32D192ED03);
    c.arm_log_w.clear(); c.arm_log_w.resize(na, 0.0);
    c.arm_probs.clear(); c.arm_probs.resize(na, 1.0 / na);
    c.bugs_found = 0;
    c.best_rho = 1e30;
    c.best_seed = 0;
    c.best_arm = -1;
    c.best_genome.clear(); c.best_genome.resize(c.g_dim, 0.0);
    c.arm_pulls.clear();   c.arm_pulls.resize(na, 0);
    c.arm_hits.clear();    c.arm_hits.resize(na, 0);
}

pure fn falsify_campaign_niche(c: const FalsifyCampaign&, desc: const f64[:]) -> i64 {
    return map_elites_niche(c, desc);
}

pure fn falsify_campaign_bug_niches(c: const FalsifyCampaign&) -> i64 {
    return map_elites_bug_niches(c);
}

fn falsify_campaign_arm_refresh(c: FalsifyCampaign&) {
    var max_lw = c.arm_log_w[0];
    for i in 1..c.n_arms { if c.arm_log_w[i] > max_lw { max_lw = c.arm_log_w[i]; } }
    if !is_finite(max_lw) {
        for i in 0..c.n_arms { c.arm_log_w[i] = 0.0; c.arm_probs[i] = 1.0 / c.n_arms; }
        return;
    }
    var sum_w = 0.0;
    for i in 0..c.n_arms {
        // Re-center `arm_log_w` in-place (mirrors `exp3_sync_probs`) so long campaigns never overflow to +Inf/NaN.
        let lw = clamp(c.arm_log_w[i] - max_lw, -700.0, 0.0);
        c.arm_log_w[i] = lw;
        let wi = exp(max(lw, -60.0));
        c.arm_probs[i] = wi;
        sum_w += wi;
    }
    let inv_s = if sum_w > 0.0 { 1.0 / sum_w } else { 1.0 / c.n_arms };
    let u = c.gamma / c.n_arms;
    for i in 0..c.n_arms {
        c.arm_probs[i] = (1.0 - c.gamma) * (c.arm_probs[i] * inv_s) + u;
    }
}

fn falsify_campaign_select_arm(c: FalsifyCampaign&) -> i64 {
    if c.n_arms <= 1 { return 0; }
    c.arm_rng = mix64(c.arm_rng + 1);
    let r = ((c.arm_rng >> 11) as f64) * (1.0 / 9007199254740992.0);
    var acc = 0.0;
    for i in 0..c.n_arms {
        acc += c.arm_probs[i];
        if r <= acc { return i; }
    }
    return c.n_arms - 1;
}

fn falsify_campaign_propose(c: FalsifyCampaign&, out_g: f64[:], mut_sigma: f64 = 0.06) {
    map_elites_propose(c, out_g, mut_sigma);
}

// Shared TLA+ coverage-guided VOPR robustness/descriptor adapter:
// `rho <= 0` when any dead action or unreached `@sometimes` exists; normalized 2D descriptors in `[0, 1]^2`.
fn falsify_campaign_tla_score(dead_actions: i64, unreached_sometimes: i64,
                                   post_fault_states: i64, post_fault_unreached: i64,
                                   desc_out: f64[:]) -> f64 {
    let cov_gap = max(0, dead_actions) + max(0, unreached_sometimes);
    let pf_tot = max(1, max(0, post_fault_states) + max(0, post_fault_unreached));
    if desc_out.len >= 1 {
        desc_out[0] = clamp((post_fault_states as f64) / pf_tot, 0.0, 1.0);
    }
    if desc_out.len >= 2 {
        desc_out[1] = clamp(1.0 / (1.0 + cov_gap), 0.0, 1.0);
    }
    if cov_gap > 0 { return -(cov_gap as f64); }
    return (post_fault_states as f64) / pf_tot;
}

fn falsify_campaign_rank_arm(c: FalsifyCampaign&, arm: i64, reward01: f64,
                             desc: const f64[:], genome: const f64[:], rho: f64, seed: u64) -> bool {
    if !is_finite(rho) { return false; }
    let a = clamp(arm, 0, c.n_arms - 1);
    c.arm_pulls[a] += 1;
    let improved = map_elites_insert(c, genome, desc, rho, seed);
    if rho <= 0.0 {
        c.bugs_found += 1;
        c.arm_hits[a] += 1;
    }
    if rho < c.best_rho {
        c.best_rho = rho;
        c.best_seed = seed;
        c.best_arm = a;
        let lim = min(c.best_genome.len, genome.len);
        for d in 0..lim { c.best_genome[d] = genome[d]; }
    }
    if c.n_arms > 1 {
        let p = max(c.arm_probs[a], 1e-6);
        let r = clamp(if is_finite(reward01) { reward01 } else { 0.0 }, 0.0, 1.0);
        c.arm_log_w[a] += c.eta * (r / p);
        falsify_campaign_arm_refresh(c);
    }
    return improved;
}

fn falsify_campaign_seed_policy<Eval: fn(i64, const f64[:], u64, f64[:]) -> f64>(
    c: FalsifyCampaign&, policy_acts: const i32[:], max_act: i32,
    arm: i64 = 0, n_jitter: i64 = 3, base_seed: u64 = 1,
) -> i64 {
    if policy_acts.len <= 0 || max_act <= 0 { return 0; }
    let a = clamp(arm, 0, c.n_arms - 1);
    let denom = max_act as f64;
    var base_g: f64[>..] = [];
    base_g.resize(c.g_dim, 0.0);
    for d in 0..c.g_dim {
        let si = d % policy_acts.len;
        base_g[d] = clamp((max(0, policy_acts[si]) as f64) / denom, 0.0, 1.0);
    }
    var desc: f64[>..] = [];
    desc.resize(c.b_dim, 0.0);
    var accepted: i64 = 0;
    let s0 = mix64(base_seed);
    let rho0 = Eval(a, base_g[..], s0, desc[..]);
    if falsify_campaign_rank_arm(c, a, if rho0 <= 0.0 { 1.0 } else { 0.3 }, desc[..], base_g[..], rho0, s0) {
        c.seeded += 1;
        accepted += 1;
    }
    var jg: f64[>..] = [];
    jg.resize(c.g_dim, 0.0);
    let nj = clamp(n_jitter, 0, 16);
    for j in 0..nj {
        for d in 0..c.g_dim {
            jg[d] = clamp(base_g[d] + 0.04 * cma_next_normal(c.rng_s), 0.0, 1.0);
        }
        let s = mix64(base_seed ^ ((j + 1) as! u64 * 0x9E3779B97F4A7C15));
        let rho = Eval(a, jg[..], s, desc[..]);
        if falsify_campaign_rank_arm(c, a, if rho <= 0.0 { 1.0 } else { 0.3 }, desc[..], jg[..], rho, s) {
            c.seeded += 1;
            accepted += 1;
        }
    }
    return accepted;
}

fn falsify_campaign_step<Eval: fn(i64, const f64[:], u64, f64[:]) -> f64>(
    c: FalsifyCampaign&, step_idx: i64,
) -> i64, f64, bool {
    let arm = falsify_campaign_select_arm(c);
    if c.g_scratch.len != c.g_dim { c.g_scratch.resize(c.g_dim, 0.0); }
    if c.desc_scratch.len != c.b_dim { c.desc_scratch.resize(c.b_dim, 0.0); }
    falsify_campaign_propose(c, c.g_scratch[..]);
    let seed = mix64((step_idx as! u64) ^ c.rng_s ^ ((arm as! u64) * 0x9E3779B97F4A7C15));
    let rho = Eval(arm, c.g_scratch[..], seed, c.desc_scratch[..]);
    let r01 = if is_finite(rho) && rho <= 0.0 { 1.0 } else { 0.0 };
    let improved = falsify_campaign_rank_arm(c, arm, r01, c.desc_scratch[..], c.g_scratch[..], rho, seed);
    return arm, rho, improved;
}

fn falsify_campaign_run<Eval: fn(i64, const f64[:], u64, f64[:]) -> f64>(
    c: FalsifyCampaign&, budget: i64,
) -> i64 {
    for step in 0..budget {
        let _, _, _ = falsify_campaign_step(c, step) { a, g, sd, d => Eval(a, g, sd, d) };
    }
    return falsify_campaign_bug_niches(c);
}
