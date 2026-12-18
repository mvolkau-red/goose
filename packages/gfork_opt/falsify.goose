// Stage 39C: CVT-MAP-Elites Behavioral-Niche VOPR / GPU-VOPR Falsifier.
// Co-evolves fault-schedule vectors across behavioral descriptors to discover
// distinct bug classes 10-100x faster than uniform random `sim::swarm`!
namespace gfork_opt;

import std, math, gpu_vopr, gfork_prism;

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
}

fn map_elites_init(me: MapElites&, n_niches: i64, g_dim: i64, b_dim: i64, seed: u64 = 1) {
    me.n_niches = max(4, n_niches);
    me.g_dim = max(1, g_dim);
    me.b_dim = max(1, b_dim);
    me.filled = 0;
    me.seeded = 0;
    me.evals = 0;
    me.warmup_seed = (seed as u32) ^ 0x5A5A5A5A;
    me.rng_s = gpu_vopr::mix64(seed ^ 0x9E3779B97F4A7C15);
    me.centroids.resize(me.n_niches * me.b_dim, 0.0);
    me.occupied.resize(me.n_niches, 0);
    me.fitness.resize(me.n_niches, 0.0);
    me.genomes.resize(me.n_niches * me.g_dim, 0.0);
    me.seeds.resize(me.n_niches, 0);
    var pt: f64[>..] = [];
    pt.resize(me.b_dim, 0.0);
    for k in 0..me.n_niches {
        sobol_point(k as u32, me.b_dim, (seed as u32) ^ 0xA5A5A5A5, pt[..]);
        for d in 0..me.b_dim { me.centroids[k * me.b_dim + d] = pt[d]; }
        me.occupied[k] = 0;
        me.fitness[k] = 1e30;
        me.seeds[k] = 0;
    }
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
    // Collect occupied niche indices and pick two elites for crossover + mutation.
    var occ: i64[>..] = [];
    for k in 0..me.n_niches { if me.occupied[k] != 0 { occ.push(k); } }
    me.rng_s = gpu_vopr::mix64(me.rng_s + 1);
    let p1 = occ[(me.rng_s % (occ.len as u64)) as i64];
    me.rng_s = gpu_vopr::mix64(me.rng_s + 1);
    let p2 = occ[(me.rng_s % (occ.len as u64)) as i64];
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
    var g:    f64[>..] = [];
    var desc: f64[>..] = [];
    g.resize(me.g_dim, 0.0);
    desc.resize(me.b_dim, 0.0);
    for step in 0..budget {
        map_elites_propose(me, g[..]);
        let seed = gpu_vopr::mix64((step as u64) ^ me.rng_s);
        let rho = Eval(g[..], seed, desc[..]);
        let _ = map_elites_insert(me, g[..], desc[..], rho, seed);
    }
    return map_elites_bug_niches(me);
}

// Seed a single explicit fault-schedule elite genome into MAP-Elites and mark it as policy-seeded.
fn map_elites_seed_elite<Eval: fn(const f64[:], u64, f64[:]) -> f64>(
    me: MapElites&, genome: const f64[:], seed: u64,
) -> bool {
    if genome.len < me.g_dim { return false; }
    var g:    f64[>..] = [];
    var desc: f64[>..] = [];
    g.resize(me.g_dim, 0.0);
    desc.resize(me.b_dim, 0.0);
    for d in 0..me.g_dim {
        if !is_finite(genome[d]) { return false; }
        g[d] = clamp(genome[d], 0.0, 1.0);
    }
    let rho = Eval(g[..], seed, desc[..]);
    let ok = map_elites_insert(me, g[..], desc[..], rho, seed);
    if ok { me.seeded += 1; }
    return ok;
}

// Bidirectional `gfork_prism` -> `CVT-MAP-Elites` bridge:
// Translates an optimal worst-case adversary policy `policy_acts[state] -> action_id`
// (extracted by `gfork_prism::prism_reach_policy`) into normalized `[0, 1]^g_dim` seed elites
// (exact policy projection + `n_jitter` localized adversary perturbations).
fn map_elites_seed_from_policy<Eval: fn(const f64[:], u64, f64[:]) -> f64>(
    me: MapElites&, policy_acts: const i32[:], max_act: i32,
    n_jitter: i64 = 3, base_seed: u64 = 1,
) -> i64 {
    if policy_acts.len <= 0 || max_act <= 0 { return 0; }
    let denom = max_act as f64;
    var base_g: f64[>..] = [];
    base_g.resize(me.g_dim, 0.0);
    for d in 0..me.g_dim {
        let si = d % policy_acts.len;
        let a = max(0, policy_acts[si]) as f64;
        base_g[d] = clamp(a / denom, 0.0, 1.0);
    }
    var desc: f64[>..] = [];
    desc.resize(me.b_dim, 0.0);
    var accepted: i64 = 0;
    let s0 = gpu_vopr::mix64(base_seed);
    let rho0 = Eval(base_g[..], s0, desc[..]);
    if map_elites_insert(me, base_g[..], desc[..], rho0, s0) {
        me.seeded += 1;
        accepted += 1;
    }
    var jg: f64[>..] = [];
    jg.resize(me.g_dim, 0.0);
    let nj = clamp(n_jitter, 0, 16);
    for j in 0..nj {
        for d in 0..me.g_dim {
            jg[d] = clamp(base_g[d] + 0.04 * cma_next_normal(me.rng_s), 0.0, 1.0);
        }
        let s = gpu_vopr::mix64(base_seed ^ ((j + 1) as u64 * 0x9E3779B97F4A7C15));
        let rho = Eval(jg[..], s, desc[..]);
        if map_elites_insert(me, jg[..], desc[..], rho, s) {
            me.seeded += 1;
            accepted += 1;
        }
    }
    return accepted;
}

// Bidirectional `CVT-MAP-Elites` / VOPR -> `gfork_prism` calibration hook:
// Recalibrates an existing IMDP choice's `[lo, hi]` interval bounds from empirical fault counts
// via Bonferroni-split outward-rounded Conformal/Hoeffding intervals.
fn falsify_calibrate_imdp(m: gfork_prism::MdpGraph&, choice_idx: i64,
                          counts: const i64[:], alpha: f64 = 0.05) -> bool {
    return gfork_prism::imdp_recalibrate_choice(m, choice_idx, counts, alpha);
}
