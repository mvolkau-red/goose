// Stage 39C: CVT-MAP-Elites Behavioral-Niche VOPR / GPU-VOPR Falsifier.
// Co-evolves fault-schedule vectors across behavioral descriptors to discover
// distinct bug classes 10-100x faster than uniform random `sim::swarm`!
namespace gfork_opt;

import std, math, json, binary, gfork_prism;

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
    if !is_finite(rho) || genome.len < me.g_dim || desc.len < me.b_dim { return false; }
    for d in 0..me.b_dim { if !is_finite(desc[d]) { return false; } }
    for d in 0..me.g_dim { if !is_finite(genome[d]) { return false; } }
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
    if !is_finite(rho) || genome.len < c.g_dim || desc.len < c.b_dim { return false; }
    for d in 0..c.b_dim { if !is_finite(desc[d]) { return false; } }
    for d in 0..c.g_dim { if !is_finite(genome[d]) { return false; } }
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

// ---- `53C-RELATIONAL-TVAL`: Z3-UNKNOWN Concolic Boundary Hunt & IssueMut gmem-Mined Priors ----
// Zero circular imports (`gfork_mem` imports `gfork_opt`, so `falsify.goose` parses JSONL directly!).

// Robustness > 0 when `lhs <= rhs` holds, <= 0 when violated; finite even for extreme `f64` inputs!
pure fn branch_distance_le(lhs: f64, rhs: f64) -> f64 {
    if !is_finite(lhs) || !is_finite(rhs) { return -1.0; }
    let d = rhs - lhs;
    if !is_finite(d) { return if rhs < lhs { -1e300 } else { 1e300 }; }
    return d;
}

// Robustness > 0 (`1.0`) when `lhs == rhs` holds, < 0 (`-min(|lhs-rhs|, 1e300)`) when violated!
pure fn branch_distance_eq(lhs: f64, rhs: f64) -> f64 {
    if !is_finite(lhs) || !is_finite(rhs) { return -1.0; }
    if lhs == rhs { return 1.0; }
    let d = abs(lhs - rhs);
    return -min(if is_finite(d) { d } else { 1e300 }, 1e300);
}

struct Z3UnknownSite {
    fn_off:      i64  = 0,
    fn_len:      i64  = 0,
    reason_off:  i64  = 0,
    reason_len:  i64  = 0,
    clause_off:  i64  = 0,
    clause_len:  i64  = 0,
    is_float_nl: bool = false,
    is_rlimit:   bool = false,
}

root struct Z3UnknownCatalog {
    pool:  u8[>..]            = [],
    sites: Z3UnknownSite[>..] = [],
}

pure fn z3_unknown_str(cat: const Z3UnknownCatalog&, off: i64, ln: i64) -> const u8[:] {
    if off < 0 || ln <= 0 || off > cat.pool.len || ln > cat.pool.len - off { return ""; }
    return cat.pool[off..off + ln];
}

fn z3_unknown_push_str(cat: Z3UnknownCatalog&, s: const u8[:]) -> i64, i64 {
    let off = cat.pool.len;
    cat.pool.append(s);
    return off, s.len;
}

fn parse_z3_unknown_obj(jr: json::Reader&, cat: Z3UnknownCatalog&) -> bool {
    var fnm: u8[>..] = [];
    var rsn: u8[>..] = [];
    var cls: u8[>..] = [];
    var status: u8[>..] = [];
    var sc: u8[>..] = [];
    json::each_member(jr) { k =>
        if k == "fn" && json::peek(jr) == '"' { sc.clear(); fnm.clear(); fnm.append(json::read_string(jr, sc)); }
        else if k == "reason_code" && json::peek(jr) == '"' { sc.clear(); rsn.clear(); rsn.append(json::read_string(jr, sc)); }
        else if k == "clause" && json::peek(jr) == '"' { sc.clear(); cls.clear(); cls.append(json::read_string(jr, sc)); }
        else if (k == "status" || k == "kind") && json::peek(jr) == '"' { sc.clear(); status.clear(); status.append(json::read_string(jr, sc)); }
        else { json::skip(jr); }
    };
    let is_unk = find_bytes(rsn[..], "UNMODELED") >= 0 || find_bytes(rsn[..], "RLIMIT") >= 0 ||
                 find_bytes(rsn[..], "UNKNOWN") >= 0 || find_bytes(rsn[..], "OPAQUE") >= 0 ||
                 status[..] == "unknown" || status[..] == "UNKNOWN";
    if !is_unk || fnm.len == 0 { return false; }
    let fo, fl = z3_unknown_push_str(cat, fnm[..]);
    let ro, rl = z3_unknown_push_str(cat, rsn[..]);
    let co, cl = z3_unknown_push_str(cat, cls[..]);
    cat.sites.push(Z3UnknownSite {
        fn_off: fo, fn_len: fl, reason_off: ro, reason_len: rl, clause_off: co, clause_len: cl,
        is_float_nl: find_bytes(rsn[..], "FLOAT") >= 0 || find_bytes(rsn[..], "NONLINEAR") >= 0,
        is_rlimit: find_bytes(rsn[..], "RLIMIT") >= 0,
    });
    return true;
}

// Parses `goose check --verdict --format=json` output for Z3 `UNKNOWN`/`UNMODELED`/`RLIMIT` sites.
// Returns `-1` (fail-closed, clearing `cat`) when no valid verdict JSON object is found or JSON is malformed!
fn parse_z3_unknown_verdict(verdict_json: const u8[:], cat: Z3UnknownCatalog&) -> i64 {
    cat.pool.clear();
    cat.sites.clear();
    var js_slice: const u8[:] = verdict_json[0..0];
    let vp = find_bytes(verdict_json, "{\"verdict\":");
    if vp >= 0 {
        let nl = find_byte(verdict_json[vp..], '\n');
        js_slice = trim(if nl >= 0 { verdict_json[vp..vp + nl] } else { verdict_json[vp..] });
    } else {
        each_split(verdict_json, '\n') { ln_raw =>
            if js_slice.len == 0 {
                let ln = trim(ln_raw);
                if ln.len > 0 && ln[0] == '{' { js_slice = ln; }
            }
        };
    }
    if js_slice.len < 2 { return -1; }
    var jr = json::reader(js_slice);
    json::each_member(jr) { k =>
        if (k == "failures" || k == "unknowns" || k == "obligations") && json::peek(jr) == '[' {
            json::each_element(jr) {
                if json::peek(jr) == '{' { let _ = parse_z3_unknown_obj(jr, cat); }
                else { json::skip(jr); }
            };
        } else {
            json::skip(jr);
        }
    };
    if !json::finish(jr) {
        cat.pool.clear();
        cat.sites.clear();
        return -1;
    }
    return cat.sites.len;
}

// Seeds MapElites with algebraic/boundary corners (0, 1, 0.5, eps, 1-eps) + Iso+LineDD exploration
// over Z3 `UNKNOWN`/`UNMODELED` targets and emits `gfork.trace.v1` JSONL CEX events for `tools/replay.goose`!
fn falsify_hunt_z3_unknown<Eval: fn(const f64[:], u64, f64[:]) -> f64>(
    me: MapElites&, cat: const Z3UnknownCatalog&, budget: i64, replay_trace_jsonl_out: u8[>..]&,
) -> i64 {
    replay_trace_jsonl_out.clear();
    if me.g_dim <= 0 || me.b_dim <= 0 || budget <= 0 { return 0; }
    let corners: f64[5] = [0.0, 1.0, 0.5, 1e-6, 0.999999];
    if me.g_scratch.len != me.g_dim { me.g_scratch.resize(me.g_dim, 0.5); }
    if me.desc_scratch.len != me.b_dim { me.desc_scratch.resize(me.b_dim, 0.0); }

    var spent: i64 = 0;
    let n_corners = min(corners.len, budget);
    for ci in 0..n_corners {
        for d in 0..me.g_dim { me.g_scratch[d] = corners[(ci + d) % corners.len]; }
        let sd = mix64(me.rng_s ^ ((ci + 1) as! u64 * 0x9E3779B97F4A7C15));
        let rho = Eval(me.g_scratch[..], sd, me.desc_scratch[..]);
        let _ = map_elites_insert(me, me.g_scratch[..], me.desc_scratch[..], rho, sd);
        spent += 1;
    }
    if budget > spent {
        let _ = falsify_run(me, budget - spent) { g, sd, d => Eval(g, sd, d) };
    }

    let actor_nm: const u8[:] = if cat.sites.len > 0 {
        z3_unknown_str(cat, cat.sites[0].fn_off, cat.sites[0].fn_len)
    } else { "z3_unknown_target" };
    let rsn_nm: const u8[:] = if cat.sites.len > 0 && cat.sites[0].reason_len > 0 {
        z3_unknown_str(cat, cat.sites[0].reason_off, cat.sites[0].reason_len)
    } else { "Z3_UNKNOWN_CONCOLIC_CEX" };

    var cex_cnt: i64 = 0;
    var lbl: u8[>..] = [];
    for ni in 0..me.n_niches {
        if me.occupied[ni] != 0 && me.fitness[ni] <= 0.0 {
            cex_cnt += 1;
            lbl.clear();
            format(lbl, rsn_nm, " niche=", ni, " seed=", me.seeds[ni], " rho=");
            json::format_number(lbl, me.fitness[ni]);
            lbl.append(" g=[");
            for d in 0..min(me.g_dim, 4) {
                if d > 0 { lbl.push(','); }
                json::format_number(lbl, me.genomes[ni * me.g_dim + d]);
            }
            lbl.push(']');
            format(replay_trace_jsonl_out, "{\"schema\":\"gfork.trace.v1\",\"ts\":", cex_cnt * 1000,
                   ",\"lsn\":", cex_cnt, ",\"trace_id\":1,\"span_id\":", cex_cnt,
                   ",\"parent_span_id\":0,\"cause_lsn\":0,\"kind\":\"fault\",\"actor\":");
            json::format_string(replay_trace_jsonl_out, actor_nm);
            replay_trace_jsonl_out.append(",\"peer\":\"z3_concolic_hunt\",\"label\":");
            json::format_string(replay_trace_jsonl_out, lbl[..]);
            replay_trace_jsonl_out.append(",\"dur_ns\":0}\n");
        }
    }
    return cex_cnt;
}

// `IssueMut` (MSR '26): Mines historical `.gfork/sdlc.jsonl` (`KILL`/`LESSON`/`FRICTION`) + `spmd_fuzz_issues`
// into 8 bug-motif weights for `Exp3Hedge` prior seeding!
const ISSUE_MOTIF_COUNT: i64 = 8;

struct IssueMutBank {
    motif_counts:    i64[8] = [0; 8],
    motif_weights:   f64[8] = [0.125; 8],
    total_records:   i64    = 0,
    mined_kills:     i64    = 0,
    mined_lessons:   i64    = 0,
    mined_frictions: i64    = 0,
    mined_spmd_docs: i64    = 0,
}

fn issue_mut_recompute_weights(bank: IssueMutBank&) {
    var tot: f64 = 0.0;
    for i in 0..ISSUE_MOTIF_COUNT { tot += max(0, bank.motif_counts[i]) + 1.0; }
    for i in 0..ISSUE_MOTIF_COUNT { bank.motif_weights[i] = (max(0, bank.motif_counts[i]) + 1.0) / tot; }
}

fn issue_mut_classify_text(txt: const u8[:], low_buf: u8[>..]&, bank: IssueMutBank&) {
    low_buf.clear();
    for ch in txt { low_buf.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch }); }
    let s = low_buf[..];
    if find_bytes(s, "narrow") >= 0 || find_bytes(s, "shift") >= 0 || find_bytes(s, "u8") >= 0 || find_bytes(s, "u16") >= 0 { bank.motif_counts[0] += 1; }
    if find_bytes(s, "urem") >= 0 || find_bytes(s, "div") >= 0 || find_bytes(s, "mod") >= 0 || find_bytes(s, "continue") >= 0 { bank.motif_counts[1] += 1; }
    if find_bytes(s, "alias") >= 0 || find_bytes(s, "borrow") >= 0 || find_bytes(s, "slice") >= 0 || find_bytes(s, "escape") >= 0 { bank.motif_counts[2] += 1; }
    if find_bytes(s, "linear") >= 0 || find_bytes(s, "defer") >= 0 || find_bytes(s, "move") >= 0 || find_bytes(s, "replace") >= 0 { bank.motif_counts[3] += 1; }
    if find_bytes(s, "nan") >= 0 || find_bytes(s, "float") >= 0 || find_bytes(s, "-0.0") >= 0 || find_bytes(s, "f64") >= 0 { bank.motif_counts[4] += 1; }
    if find_bytes(s, "simd") >= 0 || find_bytes(s, "avx") >= 0 || find_bytes(s, "lane") >= 0 || find_bytes(s, "spmd") >= 0 { bank.motif_counts[5] += 1; }
    if find_bytes(s, "bce") >= 0 || find_bytes(s, "z3") >= 0 || find_bytes(s, "monoid") >= 0 || find_bytes(s, "overflow") >= 0 { bank.motif_counts[6] += 1; }
    if find_bytes(s, "coro") >= 0 || find_bytes(s, "atomic") >= 0 || find_bytes(s, "tla") >= 0 || find_bytes(s, "race") >= 0 { bank.motif_counts[7] += 1; }
}

fn issue_mut_mine_jsonl(jsonl_bytes: const u8[:], bank: IssueMutBank&) -> i64 {
    var added: i64 = 0;
    var low_buf: u8[>..] = [];
    each_split(jsonl_bytes, '\n') { ln =>
        let t = trim(ln);
        if t.len >= 4 && t[0] == '{' && t[t.len - 1] == '}' {
            let is_k = find_bytes(t, "\"kind\":\"KILL\"") >= 0;
            let is_l = find_bytes(t, "\"kind\":\"LESSON\"") >= 0;
            let is_f = find_bytes(t, "\"kind\":\"FRICTION\"") >= 0;
            if is_k || is_l || is_f {
                if is_k { bank.mined_kills += 1; }
                else if is_l { bank.mined_lessons += 1; }
                else { bank.mined_frictions += 1; }
                bank.total_records += 1;
                added += 1;
                issue_mut_classify_text(t, low_buf, bank);
            }
        }
    };
    issue_mut_recompute_weights(bank);
    return added;
}

fn issue_mut_mine_spmd_text(text: const u8[:], bank: IssueMutBank&) {
    if text.len == 0 { return; }
    var low_buf: u8[>..] = [];
    bank.mined_spmd_docs += 1;
    bank.total_records += 1;
    issue_mut_classify_text(text, low_buf, bank);
    issue_mut_recompute_weights(bank);
}

// Seeds `Exp3Hedge` arm log-weights from mined `IssueMutBank` priors while preserving `gamma` exploration floor!
fn falsify_campaign_seed_priors(c: FalsifyCampaign&, weights: const f64[:], strength: f64 = 0.5) {
    if c.n_arms <= 1 || weights.len == 0 || c.arm_log_w.len < c.n_arms { return; }
    let s = clamp(if is_finite(strength) { strength } else { 0.5 }, 0.0, 4.0);
    let n = min(c.n_arms, weights.len);
    for i in 0..n {
        let w = if is_finite(weights[i]) && weights[i] > 1e-6 { weights[i] } else { 1e-6 };
        c.arm_log_w[i] = s * log(w);
    }
    let unif_lw = s * log(1.0 / c.n_arms);
    for i in n..c.n_arms { c.arm_log_w[i] = unif_lw; }
    falsify_campaign_arm_refresh(c);
}

// ============================================================================
// Stage 54B (`54B-OPT-CBF-CALM`): AI Director (`DirectorPacer`) & Stall-Triggered CLP Seeding
// ============================================================================

const DIRECTOR_BUILDUP: i64 = 0;
const DIRECTOR_PEAK:    i64 = 1;
const DIRECTOR_RELAX:   i64 = 2;

// Dynamic sawtooth Build-Up -> Peak -> Relax EWMA fault/preemption intensity controller (Booth 2009 / EXP-VF6).
// Holds quantitative safety margin `rho(s)` near the recovery/failure cliff instead of static under-/over-stress!
struct DirectorPacer {
    phase:       i64 = DIRECTOR_BUILDUP,
    intensity:   f64 = 0.25,
    min_int:     f64 = 0.10,
    max_int:     f64 = 0.95,
    stress_ewma: f64 = 0.0,
    ewma_alpha:  f64 = 0.25,
    phase_ticks: i64 = 0,
    peak_ticks:  i64 = 12,
    relax_ticks: i64 = 8,
    stall_ticks: i64 = 0,
    best_margin: f64 = 1e30,
    transitions: i64 = 0,
}

pure fn director_init(min_int: f64 = 0.10, max_int: f64 = 0.95,
                      peak_ticks: i64 = 12, relax_ticks: i64 = 8,
                      ewma_alpha: f64 = 0.25) -> DirectorPacer {
    let lo = clamp(if is_finite(min_int) { min_int } else { 0.10 }, 0.01, 0.95);
    let hi_raw = clamp(if is_finite(max_int) { max_int } else { 0.95 }, 0.05, 1.0);
    let hi = if hi_raw > lo + 0.02 { hi_raw } else { min(1.0, lo + 0.05) };
    let al = clamp(if is_finite(ewma_alpha) { ewma_alpha } else { 0.25 }, 0.05, 0.9);
    return DirectorPacer {
        phase:       DIRECTOR_BUILDUP,
        intensity:   lo,
        min_int:     lo,
        max_int:     hi,
        ewma_alpha:  al,
        peak_ticks:  clamp(peak_ticks, 2, 256),
        relax_ticks: clamp(relax_ticks, 2, 256),
    };
}

// Advances `DirectorPacer` by 1 observation of quantitative margin `rho(s)` and returns intensity in `[min_int, max_int]`.
fn director_step(d: DirectorPacer&, margin: f64) -> f64 {
    if !is_finite(margin) { return clamp(d.intensity, d.min_int, d.max_int); }
    let stress = 1.0 / (1.0 + max(0.0, margin));
    d.stress_ewma = (1.0 - d.ewma_alpha) * d.stress_ewma + d.ewma_alpha * stress;
    if margin + 1e-9 < d.best_margin {
        d.best_margin = margin;
        d.stall_ticks = 0;
    } else {
        d.stall_ticks += 1;
    }
    d.phase_ticks += 1;
    let span = max(0.01, d.max_int - d.min_int);
    if d.phase == DIRECTOR_BUILDUP {
        d.intensity = min(d.max_int, d.intensity + 0.12 * span);
        if d.stress_ewma >= 0.65 || d.intensity >= d.max_int - 1e-6 {
            d.phase = DIRECTOR_PEAK;
            d.phase_ticks = 0;
            d.transitions += 1;
        }
    } else if d.phase == DIRECTOR_PEAK {
        d.intensity = d.max_int;
        if d.phase_ticks >= d.peak_ticks {
            d.phase = DIRECTOR_RELAX;
            d.phase_ticks = 0;
            d.transitions += 1;
        }
    } else {
        d.intensity = max(d.min_int, d.intensity - 0.25 * span);
        if d.phase_ticks >= d.relax_ticks {
            d.phase = DIRECTOR_BUILDUP;
            d.phase_ticks = 0;
            d.transitions += 1;
        }
    }
    return clamp(d.intensity, d.min_int, d.max_int);
}

// Sound outward-rounded CLP interval box contractor for linear guard inequalities `sum_j a[j] * x[j] <= rhs`
// (and `>= rhs` via negated coefficients) over `[0, 1]^d` fault-schedule genomes!
// Preserves full feasible enclosure (fail-closed on NaN/Inf; returns `false` ONLY when provably inconsistent).
fn clp_contract_linear_le(lo: f64[:], hi: f64[:], coeffs: const f64[:], rhs: f64) -> bool {
    let dim = min(lo.len, hi.len);
    if dim <= 0 || coeffs.len < dim || !gfork_prism::is_finite_f64(rhs) { return false; }
    var any_nz = false;
    for j in 0..dim {
        if !gfork_prism::is_finite_f64(lo[j]) || !gfork_prism::is_finite_f64(hi[j]) ||
           !gfork_prism::is_finite_f64(coeffs[j]) || lo[j] > hi[j] {
            return false;
        }
        if coeffs[j] != 0.0 { any_nz = true; }
    }
    if !any_nz { return rhs >= 0.0; }
    // Single pass is exact for 1 linear inequality: tightening hi[k] (a_k > 0) or lo[k] (a_k < 0)
    // never affects `other_lo` (which reads the opposite endpoint) for any j != k.
    for k in 0..dim {
        let ak = coeffs[k];
        if ak == 0.0 { continue; }
        var other_lo: f64 = 0.0;
        for j in 0..dim {
            if j == k { continue; }
            let aj = coeffs[j];
            let term_lo = if aj >= 0.0 {
                gfork_prism::mul_dn(aj, lo[j])
            } else {
                gfork_prism::mul_dn(aj, hi[j])
            };
            other_lo = gfork_prism::add_dn(other_lo, term_lo);
        }
        if !gfork_prism::is_finite_f64(other_lo) { continue; }
        let rem_hi = gfork_prism::sub_up(rhs, other_lo);
        if !gfork_prism::is_finite_f64(rem_hi) { continue; }
        if ak > 0.0 {
            let b_hi = if rem_hi >= 0.0 {
                gfork_prism::div_up(rem_hi, ak)
            } else {
                -gfork_prism::div_dn(-rem_hi, ak)
            };
            if !gfork_prism::is_finite_f64(b_hi) { continue; }
            if b_hi < lo[k] { return false; }
            if b_hi < hi[k] { hi[k] = b_hi; }
        } else {
            let pos_a = -ak;
            let b_lo = if rem_hi >= 0.0 {
                -gfork_prism::div_up(rem_hi, pos_a)
            } else {
                gfork_prism::div_dn(-rem_hi, pos_a)
            };
            if !gfork_prism::is_finite_f64(b_lo) { continue; }
            if b_lo > hi[k] { return false; }
            if b_lo > lo[k] { lo[k] = b_lo; }
        }
    }
    return true;
}

// Stall-triggered CLP boundary seeding into `FalsifyCampaign`:
// Contracts `[0, 1]^d` via `n_cons` linear guard constraints `A * g <= rhs` (`a_mat` row-major `n_cons * g_dim`),
// then evaluates the contracted box midpoint + boundary corners directly into the archive!
// Returns `(feasible, n_seeded)` — fails closed (`false, 0`) on inconsistent constraints without mutating archive.
fn falsify_stall_clp_seed<Eval: fn(i64, const f64[:], u64, f64[:]) -> f64>(
    c: FalsifyCampaign&, a_mat: const f64[:], rhs: const f64[:], n_cons: i64,
    arm: i64 = 0, base_seed: u64 = 1,
) -> bool, i64 {
    let dim = c.g_dim;
    if dim <= 0 || n_cons <= 0 || rhs.len < n_cons || a_mat.len < n_cons * dim {
        return false, 0;
    }
    var lo: f64[>..] = [];
    var hi: f64[>..] = [];
    lo.resize(dim, 0.0);
    hi.resize(dim, 1.0);
    for _ in 0..3 {
        for ci in 0..n_cons {
            if !clp_contract_linear_le(lo[..], hi[..], a_mat[ci * dim..(ci + 1) * dim], rhs[ci]) {
                return false, 0;
            }
        }
    }
    if c.g_scratch.len != dim { c.g_scratch.resize(dim, 0.0); }
    if c.desc_scratch.len != c.b_dim { c.desc_scratch.resize(c.b_dim, 0.0); }
    let a = clamp(arm, 0, c.n_arms - 1);
    var seeded: i64 = 0;
    // Probe 0: midpoint; Probe 1: lo corner; Probe 2: hi corner; Probes 3..2+min(dim,4): axis-flipped corners!
    let n_probes = 3 + min(dim, 4);
    for p in 0..n_probes {
        for d in 0..dim {
            if p == 0 {
                c.g_scratch[d] = clamp(0.5 * (lo[d] + hi[d]), 0.0, 1.0);
            } else if p == 1 {
                c.g_scratch[d] = clamp(lo[d], 0.0, 1.0);
            } else if p == 2 {
                c.g_scratch[d] = clamp(hi[d], 0.0, 1.0);
            } else {
                let flip_d = p - 3;
                c.g_scratch[d] = clamp(if d == flip_d { hi[d] } else { lo[d] }, 0.0, 1.0);
            }
        }
        let sd = mix64(base_seed ^ ((p + 1) as! u64 * 0x9E3779B97F4A7C15));
        let rho = Eval(a, c.g_scratch[..], sd, c.desc_scratch[..]);
        let r01 = if is_finite(rho) && rho <= 0.0 { 1.0 } else { 0.25 };
        if falsify_campaign_rank_arm(c, a, r01, c.desc_scratch[..], c.g_scratch[..], rho, sd) {
            c.seeded += 1;
            seeded += 1;
        }
    }
    return true, seeded;
}

// ============================================================================
// Stage 55A (`55A-FRONTIER-4TO1-FUSION`): LibAFL `CMPCOV` / Redqueen I2S Mutator
// ============================================================================
// Records observed comparison operands `(lhs, rhs)` into a fixed 64-entry ring buffer and performs
// exact Input-to-State (I2S) byte replacement (LE + BE + raw byte tokens) to break magic-number &
// checksum/tag branches in 1 mutation step instead of 2^64 random probes!

const CMPCOV_CAP: i64 = 64;

struct CmpCovEntry {
    lhs_u64: u64   = 0,
    rhs_u64: u64   = 0,
    width:   u8    = 0, // 2, 4, or 8 bytes for integer CMPs; 1..32 for byte-token CMPs
    is_tok:  bool  = false,
    lhs_tok: u8[32] = [0; 32],
    rhs_tok: u8[32] = [0; 32],
}

struct CmpCovLog {
    entries: CmpCovEntry[64] = [CmpCovEntry {}; 64],
    len:     i64             = 0,
    cursor:  i64             = 0,
}

fn cmpcov_clear(log: CmpCovLog&) {
    log.len = 0;
    log.cursor = 0;
}

// Records an integer comparison `lhs == rhs` / `lhs < rhs` of width `2`, `4`, or `8` bytes.
// Masks operands to `width` bytes so identical low-byte pairs or invalid widths are ignored fail-closed.
fn cmpcov_record_u64(log: CmpCovLog&, lhs: u64, rhs: u64, width: i64 = 8) {
    if width != 2 && width != 4 && width != 8 { return; }
    let mask: u64 = if width == 2 { 0xFFFF } else if width == 4 { 0xFFFFFFFF } else { 0xFFFFFFFFFFFFFFFF };
    let lv = lhs & mask;
    let rv = rhs & mask;
    if lv == rv { return; }
    let idx = log.cursor & (CMPCOV_CAP - 1);
    log.entries[idx] = CmpCovEntry { lhs_u64: lv, rhs_u64: rv, width: width as! u8, is_tok: false, .. };
    log.cursor += 1;
    if log.len < CMPCOV_CAP { log.len += 1; }
}

// Records a byte-slice token comparison `lhs == rhs` (`1..=32` bytes, equal length, non-identical).
fn cmpcov_record_bytes(log: CmpCovLog&, lhs: const u8[:], rhs: const u8[:]) {
    if lhs.len == 0 || lhs.len != rhs.len || lhs.len > 32 || lhs == rhs { return; }
    var ent = CmpCovEntry { width: lhs.len as! u8, is_tok: true, .. };
    for i in 0..lhs.len {
        ent.lhs_tok[i] = lhs[i];
        ent.rhs_tok[i] = rhs[i];
    }
    let idx = log.cursor & (CMPCOV_CAP - 1);
    log.entries[idx] = ent;
    log.cursor += 1;
    if log.len < CMPCOV_CAP { log.len += 1; }
}

fn cmpcov_encode_int(val: u64, width: i64, big_endian: bool, out: u8[:]) {
    if width <= 0 || out.len < width { return; }
    if !big_endian {
        if width == 2 { binary::put_u16le(out, 0, val as! u16); }
        else if width == 4 { binary::put_u32le(out, 0, val as! u32); }
        else { binary::put_u64le(out, 0, val); }
    } else {
        for i in 0..width {
            let sh = ((width - 1 - i) * 8) as! u64;
            out[i] = ((val >> sh) & 0xFF) as! u8;
        }
    }
}

fn cmpcov_try_splice(input: const u8[:], needle: const u8[:], repl: const u8[:],
                     out_buf: u8[>..]&) -> bool {
    if needle.len == 0 || needle.len != repl.len || needle == repl || input.len < needle.len { return false; }
    let pos = find_bytes(input, needle);
    if pos < 0 { return false; }
    out_buf.clear();
    out_buf.append(input);
    for i in 0..repl.len { out_buf[pos + i] = repl[i]; }
    return true;
}

// Applies LibAFL Redqueen Input-to-State (I2S) splice over `input` using recorded `CmpCovLog` entries.
// Scans from a randomized start index so repeated calls diversify across all matching CMP sites.
// Returns `true` iff a matching operand was found and spliced into `out_buf` (fail-closed `false` otherwise).
fn cmpcov_mutate_i2s(input: const u8[:], log: const CmpCovLog&,
                     out_buf: u8[>..]&, rng: u64&) -> bool {
    out_buf.clear();
    let n = min(log.len, CMPCOV_CAP);
    if input.len == 0 || n <= 0 { return false; }
    rng = mix64(rng + 1);
    let start = (rng % (n as! u64)) as i64;
    var a_buf: u8[8] = [0; 8];
    var b_buf: u8[8] = [0; 8];
    for step in 0..n {
        let e = log.entries[(start + step) % n];
        let w = e.width as i64;
        if w <= 0 || w > input.len { continue; }
        if e.is_tok {
            if w > 32 { continue; }
            if cmpcov_try_splice(input, e.lhs_tok[..w], e.rhs_tok[..w], out_buf) { return true; }
            if cmpcov_try_splice(input, e.rhs_tok[..w], e.lhs_tok[..w], out_buf) { return true; }
        } else if w == 2 || w == 4 || w == 8 {
            // Try Little-Endian first, then Big-Endian, in both directions (`lhs -> rhs`, `rhs -> lhs`).
            for be in 0..2 {
                let is_be = be == 1;
                cmpcov_encode_int(e.lhs_u64, w, is_be, a_buf[..w]);
                cmpcov_encode_int(e.rhs_u64, w, is_be, b_buf[..w]);
                if cmpcov_try_splice(input, a_buf[..w], b_buf[..w], out_buf) { return true; }
                if cmpcov_try_splice(input, b_buf[..w], a_buf[..w], out_buf) { return true; }
            }
        }
    }
    return false;
}
