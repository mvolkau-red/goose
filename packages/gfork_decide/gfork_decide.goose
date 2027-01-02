// Stage 40.5G / Stage 40D: `packages/gfork_decide/` — Lean Core + Non-Hallucinating System 1+
// Zero C++ compiler edits, zero local weight bloat, 100% pure Goose.
//   - Share-Nothing `DecideHandle` (`init_from_env()` / `init_from_config()` / `close()`)
//   - Tier-0: Deterministic rules + Futamura `.rodata` 16-feature classifier (`B1` ~1 ns/eval, §8.2 hard shield)
//   - Tier-1: Worker-local bounded BLAKE3 hot cache (`~180 ns` hit, 0 heap alloc on hit!) + `SingleFlight` + HTTP `llama-server`
//   - Tier-1+: Mode-A Contractive TRM (`ADR-0058` Banach IBP) + `T-Search` pointer-only retriever (`GforkSearch`)
//   - All 5 Hardened Safety Contracts (`!holds_note secret`/`pii`, Axiom A3 effect quarantine, fail-closed parse,
//     `CancelCtx` + `@spec CircuitBreaker` + SSRF guard + Stage 40B `CRC`+`ACI` + mandatory `fallback`)!
namespace gfork_decide;

import time, blake3, binary, http_client, math, gfork_prism;
#import spec, gpu;
import gfork_opt from "../gfork_opt";
import gfork_ml from "../gfork_ml";
import schema, client, tsearch, sim_model, ml_glue;

const HOT_CACHE_MAX_ENTRIES: i64 = 4096;
const HOT_CACHE_MAX_ARENA:   i64 = 4194304; // 4 MiB hard worker-local RAM cap (prevents OOM DoS!)

enum DecisionSource {
    Tier0Rule,
    Tier0Rodata,
    Tier1Cache,
    Tier1Slm,
    Fallback,
}

struct Decision<T> {
    value:          T,
    source:         DecisionSource = DecisionSource.Fallback,
    confidence:     f64            = 0.0,
    abstained:      bool           = false,
    cache_hit:      bool           = false,
    shadow_audited: bool           = false,
    latency_ns:     i64            = 0,
}

struct DecideConfig {
    allow_loopback_local: bool    = true,
    timeout_ms:           i64     = 2000,
    crc_alpha:            f64     = 0.05,
    cb_fail_threshold:    i64     = 5,
    cb_cooldown_ms:       i64     = 10000,
    enable_cache:         bool    = true,
    max_prompt_bytes:     i64     = 4096,
    endpoint_url:         u8[>..] = [],
}

root struct DecideHandle {
    cfg:          DecideConfig                = DecideConfig {},
    sf:           SingleFlight                = SingleFlight {},
    cb:           http_client::CircuitBreaker = http_client::CircuitBreaker {},
    dns:          http_client::DnsCache       = http_client::DnsCache {},
    crc:           gfork_opt::CrcCalibrator    = gfork_opt::CrcCalibrator {},
    dtaci:         gfork_opt::DtAciCalibrator  = gfork_opt::DtAciCalibrator {},
    aci_tau:       f64                         = 0.50,
    aci_gamma:     f64                         = 0.02,
    shadow_rate:   f64                         = 0.02, // 2% BLAKE3 PRF shadow audit breaks 1.01 abstention deadlock!
    shadow_seed:   u64                         = 0x54A0DEC1DE000001,
    decide_seq:    i64                         = 0,
    shadow_audits: i64                         = 0,
    // Bounded worker-local power-of-two BLAKE3 hot cache (exact 256-bit digest + 32B POD ParsedFlat, CP-117!)
    c_cap:        i64                         = 0,
    c_mask:       i64                         = 0,
    c_used:       i64                         = 0,
    c_slot_ent:   i64[>..]                    = [],
    c_digs:       u8[32][>..]                 = [],
    c_vals:       ParsedFlat[>..]             = [],
    req_buf:      u8[>..]                     = [],
    key_buf:      u8[>..]                     = [],
    resp_buf:     u8[>..]                     = [],
    flat_buf:     u8[>..]                     = [],
    clean_buf:    u8[>..]                     = [],
    cache_hits:   i64                         = 0,
    cache_misses: i64                         = 0,
    closed:       bool                        = false,
}

// ---- Stage 40.5C `B1` Futamura-Compiled Tier-0 `.rodata` Slop-Triage Classifier (144 B `.rodata`, ~1 ns!) ----
const TIER0_B1_W: f64[16] = [
    0.211685, -0.447166, 1.049177, 2.210263, -1.675493, 1.669044, 1.049177, 0.000000,
    -2.725062, -3.165805, -2.303177, -2.240765, -0.436432, -10.560494, 1.752840, 2.836261,
];
const TIER0_B1_BIAS: f64 = 5.241557;
const TIER0_B1_THRESH: f64 = 1.815; // Calibrated 5%-FPR threshold (`CP-013`, replacing 26.25%-FPR `0.0`!)

pure fn tier0_b1_score(feats: const f64[:]) -> f64
    requires feats.len >= 16
{
    return gfork_ml::linear_score_f64(TIER0_B1_W[..], TIER0_B1_BIAS, feats[0..16]);
}

// Generic Stage 44B non-blocking Tier-0 decision wrapper (`CP-202`): evaluates a pure caller/baked
// model closure `{ tier0_ok(val, conf) }` and enforces fail-closed finite confidence & `min_conf` floor!
struct Tier0Out<T> {
    value:      T,
    confidence: f64  = 0.0,
    ok:         bool = false,
}

pure fn tier0_ok<T>(value: T, confidence: f64) -> Tier0Out<T> {
    return Tier0Out<T> { value: value, confidence: confidence, ok: true };
}

pure fn decide_tier0<T, F>(fallback: T, min_conf: f64) -> Decision<T> {
    let r: Tier0Out<T> = F();
    if !r.ok || !is_finite_f64(r.confidence) || !is_finite_f64(min_conf)
       || r.confidence < 0.0 || r.confidence > 1.0 || r.confidence < min_conf {
        return Decision<T> {
            value: fallback, source: DecisionSource.Fallback,
            confidence: 0.0, abstained: true, cache_hit: false, latency_ns: 0,
        };
    }
    return Decision<T> {
        value: r.value, source: DecisionSource.Tier0Rodata,
        confidence: r.confidence, abstained: false, cache_hit: false, latency_ns: 0,
    };
}

// Pure, non-blocking Tier-0 `.rodata` decision with fail-closed NaN/Inf guard & hard §8.2 shield override!
pure fn tier0_triage_slop(feats: const f64[:], threshold: f64 = TIER0_B1_THRESH) -> Decision<bool>
    requires feats.len >= 16
{
    let sc = tier0_b1_score(feats);
    // Exact IEEE-754 finiteness check across threshold + all 16 lanes (`0.0*Inf=NaN`, `+Inf+-Inf=NaN`, `w*NaN=NaN`!).
    if !((threshold - threshold) == 0.0) || !((sc - sc) == 0.0) {
        return Decision<bool> { value: false, source: DecisionSource.Fallback, abstained: true };
    }
    // Hard §8.2 shield override: CT/ABI/Boundary targets NEVER auto-flag!
    if feats[8] > 0.5 || feats[9] > 0.5 || feats[11] > 0.5 {
        return Decision<bool> {
            value: false, source: DecisionSource.Tier0Rule, confidence: 1.0,
            abstained: false, cache_hit: false, latency_ns: 0,
        };
    }
    let p = 1.0 / (1.0 + exp(-sc));
    let flag = sc >= threshold;
    return Decision<bool> {
        value: flag, source: DecisionSource.Tier0Rodata,
        confidence: if flag { p } else { 1.0 - p },
        abstained: false, cache_hit: false, latency_ns: 0,
    };
}

// Contract #2 compile-time Axiom A3 effect proofs: Tier-0 is strictly non-blocking!
#assert !effects<tier0_b1_score>().has(Blocking), "Tier-0 B1 scorer must never block";
#assert !effects<tier0_triage_slop>().has(Blocking), "Tier-0 B1 triage must never block";

// ---- Bounded Worker-Local Power-of-Two BLAKE3 Hot Cache (Exact 32-Byte Digest Match) ----

pure fn dig_eq32(a: const u8[32]&, b: const u8[32]&) -> bool {
    return load_le64(a[..], 0) == load_le64(b[..], 0) &&
           load_le64(a[..], 8) == load_le64(b[..], 8) &&
           load_le64(a[..], 16) == load_le64(b[..], 16) &&
           load_le64(a[..], 24) == load_le64(b[..], 24);
}

pure fn dig_slot_hash(d: const u8[32]&) -> u64 {
    return load_le64(d[..], 0);
}

fn hot_cache_reset(dec: DecideHandle&, cap_in: i64 = 256) {
    let clamped = clamp(cap_in, 64, HOT_CACHE_MAX_ENTRIES * 2);
    var cap: i64 = 64;
    while cap < clamped { cap <<= 1; }
    dec.c_cap = cap;
    dec.c_mask = cap - 1;
    dec.c_used = 0;
    dec.c_slot_ent.clear();
    dec.c_slot_ent.resize(cap, -1);
    dec.c_digs.clear();
    dec.c_vals.clear();
}

fn hot_cache_rehash(dec: DecideHandle&, new_cap: i64) {
    let mask = new_cap - 1;
    var slots: i64[>..] = [];
    slots.resize(new_cap, -1);
    for ei in 0..dec.c_digs.len {
        var sl = (dig_slot_hash(dec.c_digs[ei]) as! i64) & mask;
        while slots[sl] >= 0 { sl = (sl + 1) & mask; }
        slots[sl] = ei;
    }
    dec.c_cap = new_cap;
    dec.c_mask = mask;
    dec.c_slot_ent.clear();
    dec.c_slot_ent.append(slots[..]);
}

fn hot_cache_get(dec: const DecideHandle&, dig: const u8[32]&) -> ParsedFlat, bool {
    if dec.c_cap <= 0 { return ParsedFlat {}, false; }
    var sl = (dig_slot_hash(dig) as! i64) & dec.c_mask;
    for _ in 0..dec.c_cap {
        let ei = dec.c_slot_ent[sl];
        if ei < 0 { return ParsedFlat {}, false; }
        if dig_eq32(dec.c_digs[ei], dig) {
            return dec.c_vals[ei], true;
        }
        sl = (sl + 1) & dec.c_mask;
    }
    return ParsedFlat {}, false;
}

fn hot_cache_put(dec: DecideHandle&, dig: const u8[32]&, val: ParsedFlat) {
    if !val.ok { return; }
    // Hard entry cap: reset generation cleanly before crossing 4,096 entries (128 KiB POD)!
    if dec.c_cap <= 0 || dec.c_used >= HOT_CACHE_MAX_ENTRIES {
        hot_cache_reset(dec, 256);
    }
    if (dec.c_used + 1) * 10 >= dec.c_cap * 7 {
        hot_cache_rehash(dec, dec.c_cap * 2);
    }
    var sl = (dig_slot_hash(dig) as! i64) & dec.c_mask;
    while dec.c_slot_ent[sl] >= 0 {
        let ei = dec.c_slot_ent[sl];
        if dig_eq32(dec.c_digs[ei], dig) {
            dec.c_vals[ei] = val;
            return;
        }
        sl = (sl + 1) & dec.c_mask;
    }
    let ei = dec.c_digs.len;
    dec.c_digs.push(dig);
    dec.c_vals.push(val);
    dec.c_slot_ent[sl] = ei;
    dec.c_used += 1;
}

// ---- Share-Nothing Lifecycle (`init_from_env()` / `init_from_config()` / `close()`) ----

fn init_from_config(dec: DecideHandle&, cfg_in: const DecideConfig&) {
    dec.closed = false;
    dec.cache_hits = 0;
    dec.cache_misses = 0;
    dec.aci_tau = 0.50;
    dec.aci_gamma = 0.02;
    dec.decide_seq = 0;
    dec.shadow_audits = 0;
    if !is_finite_f64(dec.shadow_rate) || dec.shadow_rate < 0.0 || dec.shadow_rate > 1.0 {
        dec.shadow_rate = 0.02;
    }
    dec.sf = SingleFlight {};
    dec.dns = http_client::DnsCache {};
    dec.cfg.allow_loopback_local = cfg_in.allow_loopback_local;
    dec.cfg.timeout_ms = cfg_in.timeout_ms;
    dec.cfg.crc_alpha = if is_finite_f64(cfg_in.crc_alpha) && cfg_in.crc_alpha > 0.0 && cfg_in.crc_alpha < 1.0 {
        cfg_in.crc_alpha
    } else { 0.05 };
    dec.cfg.cb_fail_threshold = if cfg_in.cb_fail_threshold > 0 { cfg_in.cb_fail_threshold } else { 5 };
    dec.cfg.cb_cooldown_ms = if cfg_in.cb_cooldown_ms > 0 { cfg_in.cb_cooldown_ms } else { 10000 };
    dec.cfg.enable_cache = cfg_in.enable_cache;
    dec.cfg.max_prompt_bytes = if cfg_in.max_prompt_bytes > 0 { cfg_in.max_prompt_bytes } else { 4096 };
    dec.cfg.endpoint_url.clear();
    dec.cfg.endpoint_url.append(cfg_in.endpoint_url[..]);

    hot_cache_reset(dec, 256);
    dec.cb = http_client::cb_init(dec.cfg.cb_fail_threshold, dec.cfg.cb_cooldown_ms, 2, 1);
    let grid: f64[8] = [0.50, 0.60, 0.70, 0.75, 0.80, 0.85, 0.92, 1.01];
    assert(gfork_opt::crc_init(dec.crc, dec.cfg.crc_alpha, 1.0, grid[..]));
    dec.dtaci = gfork_opt::dtaci_cal_init(dec.cfg.crc_alpha, 0.50);
    dec.req_buf.resize(512, 0); dec.req_buf.clear();
    dec.key_buf.resize(256, 0); dec.key_buf.clear();
}

fn init_from_env(dec: DecideHandle&) {
    var cfg = DecideConfig {};
    var ep: u8[>..] = [];
    if env("GFORK_DECIDE_URL", ep) && ep.len > 0 {
        cfg.endpoint_url.append(ep[..]);
    } else {
        cfg.endpoint_url.append("http://127.0.0.1:18080/v1/chat/completions");
    }
    init_from_config(dec, cfg);
}

fn close(dec: DecideHandle&) {
    dec.closed = true;
    dec.c_cap = 0;
    dec.c_mask = 0;
    dec.c_used = 0;
    dec.c_slot_ent.clear();
    dec.c_digs.clear();
    dec.c_vals.clear();
    dec.req_buf.clear();
    dec.key_buf.clear();
    dec.resp_buf.clear();
    dec.flat_buf.clear();
    dec.clean_buf.clear();
    dec.sf = SingleFlight {};
    dec.dns = http_client::DnsCache {};
}

// Fail-CLOSED abstention threshold: returns `1.01` whenever CRC is uninitialized or DtACI is non-finite.
// Warmup (`dtaci.n < min_warm`, scaled by `1/crc_alpha`, `20` at default `0.05`): guarded by finite-sample `CRC`;
// post-warmup: governed by 5-expert `DtAciCalibrator` so abrupt bursts tighten fast AND 2% shadow audits break deadlocks!
pure fn effective_threshold(dec: const DecideHandle&) -> f64 {
    if dec.crc.entries.len == 0 { return 1.01; }
    if !is_finite_f64(dec.aci_tau) { return 1.01; }
    let alpha = if is_finite_f64(dec.cfg.crc_alpha) && dec.cfg.crc_alpha > 0.0 && dec.cfg.crc_alpha < 1.0 {
        dec.cfg.crc_alpha
    } else { 0.05 };
    let min_warm = clamp(((1.0 / max(1e-4, alpha)) + 0.999999) as i64, 20, 200);
    if dec.dtaci.n < min_warm {
        let ct = gfork_opt::crc_threshold(dec.crc);
        return if dec.aci_tau > ct { dec.aci_tau } else { ct };
    }
    return clamp(dec.aci_tau, 0.0, 1.01);
}

// `54A-META-PERFORMATIVE-MULTICAL-DTACI`: 2% zero-alloc BLAKE3 PRF shadow audit trigger on abstained queries.
// Unpredictable to callers, 100% deterministic under `shadow_seed`, and breaks `1.01` abstention deadlocks!
fn decide_should_shadow_audit(dec: DecideHandle&, prompt: const u8[:]) -> bool {
    dec.decide_seq += 1;
    let rate = if is_finite_f64(dec.shadow_rate) && dec.shadow_rate >= 0.0 && dec.shadow_rate <= 1.0 {
        dec.shadow_rate
    } else { 0.02 };
    if rate <= 0.0 { return false; }
    var buf: u8[152] = [0; 152];
    buf[0] = 'g'; buf[1] = 'd'; buf[2] = 's'; buf[3] = 'h';
    buf[4] = 'a'; buf[5] = 'd'; buf[6] = 'v'; buf[7] = '1';
    binary::put_u64le(buf[..], 8, dec.shadow_seed);
    binary::put_u64le(buf[..], 16, dec.decide_seq as! u64);
    let take = min(prompt.len, 128);
    for i in 0..take { buf[24 + i] = prompt[i]; }
    let dig = blake3::hash(buf[..(24 + take)]);
    let u53 = load_le64(dig[..], 0) >> 11;
    let u = (u53 as f64) / 9007199254740992.0;
    if u < rate {
        dec.shadow_audits += 1;
        return true;
    }
    return false;
}

// Feeds a verified ground-truth calibration outcome into Stage 40B `CRC` + 5-expert Gibbs-Candes `DtAciCalibrator`!
// Ignores non-finite inputs so `dec.aci_tau` & `dec.dtaci` can NEVER be poisoned by `NaN`/`Inf`!
fn calibrate_observe(dec: DecideHandle&, req_tau: f64, loss: f64) -> f64 {
    if !is_finite_f64(req_tau) || !is_finite_f64(loss) { return effective_threshold(dec); }
    let _ = gfork_opt::crc_observe_step(dec.crc, req_tau, loss);
    let err = clamp(loss, 0.0, 1.0);
    // Map outcome to nonconformity score strictly exceeding the `1.01` clamp ceiling on errors (`1.02`) so
    // `s > exp_q[k]` stays true during active 100% error storms (zero boundary-collision relaxation!), while
    // `err == 0` -> `0.0` relaxes experts cleanly!
    let nc_score = if err > 0.0 {
        clamp(max(clamp(req_tau, 0.0, 1.01) + 0.01, 1.02 * err), 0.0, 1.02)
    } else { 0.0 };
    if dec.dtaci.n == 0 && dec.dtaci.cur_q == 0.0 {
        dec.dtaci = gfork_opt::dtaci_cal_init(dec.cfg.crc_alpha, clamp(dec.aci_tau, 0.0, 1.01));
    }
    let _, _ = gfork_opt::dtaci_cal_observe(dec.dtaci, nc_score);
    // Keep all 5 experts and ensemble quantile bounded in `[0.0, 1.01]` for instant post-burst recovery!
    var bounded_q: f64 = 0.0;
    for k in 0..gfork_opt::DTACI_K {
        dec.dtaci.exp_q[k] = clamp(dec.dtaci.exp_q[k], 0.0, 1.01);
        bounded_q += dec.dtaci.exp_w[k] * dec.dtaci.exp_q[k];
    }
    if is_finite_f64(bounded_q) {
        dec.dtaci.cur_q = clamp(bounded_q, 0.0, 1.01);
        dec.aci_tau = dec.dtaci.cur_q;
    }
    return effective_threshold(dec);
}

// Domain-separated BLAKE3 cache key encoding `(tag, param1, param2, prompt)` so distinct `n_choices`
// or `(lo, hi)` score bounds NEVER collide in the hot cache!
fn build_cache_key_full(dec: DecideHandle&, tag: u8, p1: u64, p2: u64, prompt: const u8[:]) -> u8[32], u64 {
    dec.key_buf.clear();
    dec.key_buf.resize(17, 0);
    dec.key_buf[0] = tag;
    binary::put_u64le(dec.key_buf[..], 1, p1);
    binary::put_u64le(dec.key_buf[..], 9, p2);
    dec.key_buf.append(prompt);
    let dig = blake3::hash(dec.key_buf[..]);
    return dig, dig_slot_hash(dig);
}

fn build_cache_key(dec: DecideHandle&, tag: u8, prompt: const u8[:]) -> u8[32], u64 {
    return build_cache_key_full(dec, tag, 0, 0, prompt);
}

// Sanitized, strictly schema-validated cache seeding (stores canonical flat JSON -> 0 heap allocs on hit!).
fn cache_seed_full(dec: DecideHandle&, tag: u8, p1: u64, p2: u64, prompt: const u8[:], json_val: const u8[:]) -> bool {
    if dec.closed || (tag != TAG_NOUL && tag != TAG_CHOICE && tag != TAG_SCORE) { return false; }
    if !sanitize_prompt_bounded(prompt, dec.cfg.max_prompt_bytes, dec.clean_buf) { return false; }
    if !extract_schema_json(json_val, dec.flat_buf) { return false; }
    if dec.flat_buf.len <= 0 || dec.flat_buf.len > 65536 { return false; }
    let n_ch: i64 = if tag == TAG_CHOICE { p1 as! i64 } else { 0 };
    let lo: f64 = if tag == TAG_SCORE { float_text::f64_from_bits(p1) } else { 0.0 };
    let hi: f64 = if tag == TAG_SCORE { float_text::f64_from_bits(p2) } else { 0.0 };
    let parsed = parse_flat_tagged(dec.flat_buf[..], tag, n_ch, lo, hi);
    if !parsed.ok { return false; }
    let dig, _ = build_cache_key_full(dec, tag, p1, p2, dec.clean_buf[..]);
    hot_cache_put(dec, dig, parsed);
    return true;
}

fn cache_seed(dec: DecideHandle&, tag: u8, prompt: const u8[:], json_val: const u8[:]) -> bool {
    return cache_seed_full(dec, tag, 0, 0, prompt, json_val);
}

// ---- Single Shared Fetch+Decode Engine (Zero Duplication Across noul / choice / score!) ----
// Returns `(ParsedFlat, from_cache, transport_or_parse_ok)`.
fn decide_eval_core(dec: DecideHandle&, tag: u8, prompt: const u8[:],
                    n_choices: i64, lo: f64, hi: f64) -> ParsedFlat, bool, bool {
    if dec.closed || !sanitize_prompt_bounded(prompt, dec.cfg.max_prompt_bytes, dec.clean_buf) {
        return ParsedFlat {}, false, false;
    }
    let p1: u64 = if tag == TAG_CHOICE { n_choices as! u64 }
                  else if tag == TAG_SCORE { float_text::f64_to_bits(lo) }
                  else { 0 };
    let p2: u64 = if tag == TAG_SCORE { float_text::f64_to_bits(hi) } else { 0 };
    let dig, sfh = build_cache_key_full(dec, tag, p1, p2, dec.clean_buf[..]);

    // 1. Worker-local BLAKE3 hot cache fast path (stores 32B POD ParsedFlat directly -> 0 JSON parse, 0 alloc on hit!)
    if dec.cfg.enable_cache {
        let cached, hit = hot_cache_get(dec, dig);
        if hit {
            dec.cache_hits += 1;
            return cached, true, cached.ok;
        }
    }
    dec.cache_misses += 1;

    // 2. Collision-free SingleFlight + pre-baked `.rodata` request + isolated HTTP POST
    if !sf_try_acquire(dec.sf, sfh) { return ParsedFlat {}, false, false; }
    defer sf_release(dec.sf, sfh);

    if !build_schema_req(tag, dec.clean_buf[..], dec.req_buf) { return ParsedFlat {}, false, false; }
    if !http_post_decide(dec.cfg.endpoint_url[..], dec.cfg.allow_loopback_local, dec.cfg.timeout_ms,
                         dec.req_buf[..], dec.cb, dec.dns, dec.resp_buf) {
        return ParsedFlat {}, false, false;
    }

    // 3. Strict fail-closed unwrap & parse -> record CircuitBreaker success ONLY on valid schema JSON!
    if !extract_schema_json(dec.resp_buf[..], dec.flat_buf) {
        http_client::cb_record_failure(dec.cb, http_client::now_mono());
        return ParsedFlat {}, false, false;
    }
    let parsed = parse_flat_tagged(dec.flat_buf[..], tag, n_choices, lo, hi);
    if !parsed.ok {
        http_client::cb_record_failure(dec.cb, http_client::now_mono());
        return ParsedFlat {}, false, false;
    }
    http_client::cb_record_success(dec.cb);
    if dec.cfg.enable_cache {
        hot_cache_put(dec, dig, parsed);
    }
    return parsed, false, true;
}

// ---- Public Typed Decision APIs (`noul` / `choice` / `score`) with Mandatory `fallback` & CRC+ACI Gate ----

fn decide_noul(dec: DecideHandle&, prompt: const u8[:], fallback: bool) -> Decision<bool> {
    let t0 = clock_ns();
    let parsed, hit, ok = decide_eval_core(dec, TAG_NOUL, prompt, 0, 0.0, 0.0);
    if !ok || parsed.confidence < effective_threshold(dec) {
        let sa = ok && decide_should_shadow_audit(dec, prompt);
        return Decision<bool> {
            value: fallback, source: DecisionSource.Fallback, confidence: parsed.confidence,
            abstained: true, cache_hit: hit, shadow_audited: sa, latency_ns: clock_ns() - t0,
        };
    }
    return Decision<bool> {
        value: parsed.bool_val,
        source: if hit { DecisionSource.Tier1Cache } else { DecisionSource.Tier1Slm },
        confidence: parsed.confidence, abstained: false, cache_hit: hit, shadow_audited: false, latency_ns: clock_ns() - t0,
    };
}

fn decide_choice(dec: DecideHandle&, prompt: const u8[:], n_choices: i64, fallback: i64) -> Decision<i64> {
    let t0 = clock_ns();
    if n_choices <= 0 {
        return Decision<i64> { value: fallback, source: DecisionSource.Fallback, abstained: true, latency_ns: clock_ns() - t0 };
    }
    let parsed, hit, ok = decide_eval_core(dec, TAG_CHOICE, prompt, n_choices, 0.0, 0.0);
    if !ok || parsed.confidence < effective_threshold(dec) {
        let sa = ok && decide_should_shadow_audit(dec, prompt);
        return Decision<i64> {
            value: fallback, source: DecisionSource.Fallback, confidence: parsed.confidence,
            abstained: true, cache_hit: hit, shadow_audited: sa, latency_ns: clock_ns() - t0,
        };
    }
    return Decision<i64> {
        value: parsed.int_val,
        source: if hit { DecisionSource.Tier1Cache } else { DecisionSource.Tier1Slm },
        confidence: parsed.confidence, abstained: false, cache_hit: hit, shadow_audited: false, latency_ns: clock_ns() - t0,
    };
}

fn decide_score(dec: DecideHandle&, prompt: const u8[:], lo: f64, hi: f64, fallback: f64) -> Decision<f64> {
    let t0 = clock_ns();
    if !is_finite_f64(lo) || !is_finite_f64(hi) || lo > hi {
        return Decision<f64> { value: fallback, source: DecisionSource.Fallback, abstained: true, latency_ns: clock_ns() - t0 };
    }
    let parsed, hit, ok = decide_eval_core(dec, TAG_SCORE, prompt, 0, lo, hi);
    if !ok || parsed.confidence < effective_threshold(dec) {
        let sa = ok && decide_should_shadow_audit(dec, prompt);
        return Decision<f64> {
            value: fallback, source: DecisionSource.Fallback, confidence: parsed.confidence,
            abstained: true, cache_hit: hit, shadow_audited: sa, latency_ns: clock_ns() - t0,
        };
    }
    return Decision<f64> {
        value: parsed.score_val,
        source: if hit { DecisionSource.Tier1Cache } else { DecisionSource.Tier1Slm },
        confidence: parsed.confidence, abstained: false, cache_hit: hit, shadow_audited: false, latency_ns: clock_ns() - t0,
    };
}

// ---- Contract #1: Compile-Time Secret & PII Taint Barrier (`!holds_note<Ctx, "secret"> && !holds_note<Ctx, "pii">`) ----
fn decide_noul_ctx<Ctx>(dec: DecideHandle&, prompt: const u8[:], ctx: const Ctx&, fallback: bool) -> Decision<bool>
    #requires !holds_note<Ctx, "secret">, "gfork_decide refuses context holding #secret"
    #requires !holds_note<Ctx, "pii">, "gfork_decide refuses context holding #pii"
{
    let _ = ctx;
    return decide_noul(dec, prompt, fallback);
}

fn decide_choice_ctx<Ctx>(dec: DecideHandle&, prompt: const u8[:], ctx: const Ctx&,
                          n_choices: i64, fallback: i64) -> Decision<i64>
    #requires !holds_note<Ctx, "secret">, "gfork_decide refuses context holding #secret"
    #requires !holds_note<Ctx, "pii">, "gfork_decide refuses context holding #pii"
{
    let _ = ctx;
    return decide_choice(dec, prompt, n_choices, fallback);
}

fn decide_score_ctx<Ctx>(dec: DecideHandle&, prompt: const u8[:], ctx: const Ctx&,
                         lo: f64, hi: f64, fallback: f64) -> Decision<f64>
    #requires !holds_note<Ctx, "secret">, "gfork_decide refuses context holding #secret"
    #requires !holds_note<Ctx, "pii">, "gfork_decide refuses context holding #pii"
{
    let _ = ctx;
    return decide_score(dec, prompt, lo, hi, fallback);
}

// ---- Stage 42C Pre-Phase-43 IMDP Choice Exporter (`#sm::machine` -> `gfork_prism` IMDP) ----
// Exports empirical 3-outcome decision confusion counts `[accepted_ok, accepted_err, fallbacks]`
// from `SimDecisionModel` (or live telemetry) directly into a `gfork_prism::MdpGraph` choice
// with Clopper-Pearson / Hoeffding conformal probability intervals (`alpha` failure probability).
fn decide_export_imdp_choice(m: gfork_prism::MdpGraph&, act_id: i32,
                             dst_ok: u32, dst_err: u32, dst_fallback: u32,
                             accepted_total: i64, accepted_errors: i64, fallbacks: i64,
                             alpha: f64 = 0.05) -> bool {
    if accepted_total < 0 || accepted_errors < 0 || fallbacks < 0 { return false; }
    if accepted_errors > accepted_total { return false; }
    if accepted_total == 0 && fallbacks == 0 { return false; }
    let ok_cnt = accepted_total - accepted_errors;
    if !(alpha > 0.0 && alpha < 1.0) { return false; }
    let dsts: u32[3] = [dst_ok, dst_err, dst_fallback];
    let counts: i64[3] = [ok_cnt, accepted_errors, fallbacks];
    return gfork_prism::mdp_add_choice_empirical(m, act_id, dsts[..], counts[..], alpha);
}

fn decide_export_sim_imdp_choice(m: gfork_prism::MdpGraph&, act_id: i32,
                                 dst_ok: u32, dst_err: u32, dst_fallback: u32,
                                 sim_m: const SimDecisionModel&, alpha: f64 = 0.05) -> bool {
    return decide_export_imdp_choice(m, act_id, dst_ok, dst_err, dst_fallback,
                                     sim_m.accepted_total, sim_m.accepted_errors, sim_m.fallbacks, alpha);
}
