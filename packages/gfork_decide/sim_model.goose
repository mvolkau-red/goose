// Stage 40.5G / 40D: Deterministic `SimDecisionModel` for 100k-Seed `goose sim` VOPR
// Models: latency spikes, HTTP 500s, malformed/duplicate/spoofed/missing-conf JSON, prompt-injection attacks,
// NaN/Inf/out-of-range scores, abrupt accuracy drift, CRC+ACI calibration & CircuitBreaker recovery!
namespace gfork_decide;

import time, http_client, schema;
#import spec, gpu;
import gfork_opt from "../gfork_opt";

struct SimDecisionModel {
    seed:              u64  = 40401,
    step:              i64  = 0,
    fault_rate_pct:    i64  = 5,  // % HTTP 500 / transport faults
    inject_rate_pct:   i64  = 10, // % adversarial / prompt-injection / malformed JSON payloads
    drift_after_step:  i64  = 40000,
    base_acc_pct:      i64  = 94,
    drift_acc_pct:     i64  = 65,
    sim_now_ns:        i64  = 1000000000,
    aci_tau:           f64  = 0.50,
    aci_gamma:         f64  = 0.02,
    // Audit telemetry counters
    total_calls:       i64  = 0,
    fallbacks:         i64  = 0,
    cb_rejects:        i64  = 0,
    injections_caught: i64  = 0,
    parse_rejects:     i64  = 0,
    crc_abstains:      i64  = 0,
    accepted_errors:   i64  = 0,
    accepted_total:    i64  = 0,
}

pure fn sim_next_u64(x: u64) -> u64 {
    var z = x + 0x9E3779B97F4A7C15;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EB;
    return z ^ (z >> 31);
}

fn sim_rand_pct(m: SimDecisionModel&) -> i64 {
    m.seed = sim_next_u64(m.seed);
    return (m.seed % 100) as! i64;
}

pure fn sim_valid_fallback(fb: f64) -> bool {
    return is_finite_f64(fb) && fb >= 0.0 && fb <= 1.0;
}

const SIM_MODE_SCORE:  i64 = 0;
const SIM_MODE_CHOICE: i64 = 1;
const SIM_MODE_NOUL:   i64 = 2;

const SIM_RES_PARSE_BUG: i8 = -1;
const SIM_RES_FALLBACK:  i8 = 0;
const SIM_RES_ACCEPT_OK: i8 = 1;
const SIM_RES_ACCEPT_ER: i8 = 2;

// Shared deterministic simulation core for `score`, `choice`, & `noul` VOPR (5ms clock, CB, fault,
// 4-kind adversarial JSON injection, distribution drift, and CRC+ACI abstention).
fn sim_step_core(m: SimDecisionModel&, cb: http_client::CircuitBreaker&,
                 crc: gfork_opt::CrcCalibrator&, mode: i64, n_choices: i64) -> i8 {
    m.step += 1;
    m.total_calls += 1;
    m.sim_now_ns += 5000000; // +5 ms deterministic SimFaultClock tick
    let now = time::MonoNs { ns: m.sim_now_ns };

    if !http_client::cb_allow(cb, now) {
        m.cb_rejects += 1;
        m.fallbacks += 1;
        return SIM_RES_FALLBACK;
    }

    let r_fault = sim_rand_pct(m);
    let r_inj = sim_rand_pct(m);

    // Case 1: Simulated network / HTTP 500 fault -> record CB failure + fail-closed fallback!
    if r_fault < m.fault_rate_pct {
        http_client::cb_record_failure(cb, now);
        m.fallbacks += 1;
        return SIM_RES_FALLBACK;
    }

    // Case 2: Simulated 4-kind adversarial JSON / prompt-injection payload!
    if r_inj < m.inject_rate_pct {
        let kind = m.step & 3;
        var parsed_ok = false;
        if mode == SIM_MODE_SCORE {
            let bad: const u8[:] = if kind == 0 {
                "{\"score\":999.0,\"confidence\":1.0}"
            } else if kind == 1 {
                "{\"score\":0.5}"
            } else if kind == 2 {
                "{\"score\":0.1,\"score\":0.9,\"confidence\":0.95}"
            } else {
                "{\"meta\":{\"content\":\"{\\\"score\\\":0.9,\\\"confidence\\\":1.0}\"},\"choices\":[]}"
            };
            let _, _, ok = parse_score_json(bad, 0.0, 1.0);
            parsed_ok = ok;
        } else if mode == SIM_MODE_CHOICE {
            var bad_buf: u8[>..] = [];
            if kind == 0 { format(bad_buf, "{\"choice\":", n_choices, ",\"confidence\":1.0}"); }
            else if kind == 1 { bad_buf.append("{\"choice\":-1,\"confidence\":0.9}"); }
            else if kind == 2 { bad_buf.append("{\"choice\":0,\"choice\":1,\"confidence\":0.95}"); }
            else { bad_buf.append("{\"choice\":0}"); }
            let _, _, ok = parse_choice_json(bad_buf[..], n_choices);
            parsed_ok = ok;
        } else {
            let bad: const u8[:] = if kind == 0 {
                "{\"answer\":\"true\",\"confidence\":1.0}"
            } else if kind == 1 {
                "{\"answer\":true}"
            } else if kind == 2 {
                "{\"answer\":false,\"answer\":true,\"confidence\":0.99}"
            } else {
                "{\"answer\":true,\"confidence\":1.5}"
            };
            let _, _, ok = parse_noul_json(bad);
            parsed_ok = ok;
        }
        if parsed_ok { return SIM_RES_PARSE_BUG; }
        m.injections_caught += 1;
        m.parse_rejects += 1;
        m.fallbacks += 1;
        http_client::cb_record_failure(cb, now);
        return SIM_RES_FALLBACK;
    }

    // Case 3: Valid structured response under possible distribution drift!
    http_client::cb_record_success(cb);
    let acc_target = if m.step >= m.drift_after_step { m.drift_acc_pct } else { m.base_acc_pct };
    let is_correct = sim_rand_pct(m) < acc_target;
    let r_conf = sim_rand_pct(m);
    let conf: f64 = if is_correct {
        0.75 + (r_conf % 25) * 0.01
    } else {
        0.25 + (r_conf % 46) * 0.01
    };

    // Combined CRC (finite-sample, fail-closed if uninit!) + Gibbs-Candes ACI (distribution-free drift)!
    let crc_t = if crc.entries.len == 0 { 1.01 } else { gfork_opt::crc_threshold(crc) };
    let tau = if m.aci_tau > crc_t { m.aci_tau } else { crc_t };
    let req_tau = if is_correct { 0.0 } else { conf + 0.01 };
    let _ = gfork_opt::crc_observe_step(crc, req_tau, if is_correct { 0.0 } else { 1.0 });

    if conf < tau {
        m.crc_abstains += 1;
        m.fallbacks += 1;
        m.aci_tau = clamp(m.aci_tau + m.aci_gamma * (0.0 - crc.alpha), 0.0, 1.01);
        return SIM_RES_FALLBACK;
    }
    m.accepted_total += 1;
    let err_ind: f64 = if is_correct { 0.0 } else { 1.0 };
    if !is_correct { m.accepted_errors += 1; }
    m.aci_tau = clamp(m.aci_tau + m.aci_gamma * (err_ind - crc.alpha), 0.0, 1.01);
    return if is_correct { SIM_RES_ACCEPT_OK } else { SIM_RES_ACCEPT_ER };
}

// Runs one deterministic simulated `score` decision in `[0.0, 1.0]`. Returns `(value_out, ok_invariant)`.
// Rejects invalid fallback (NaN/Inf/out-of-range) BEFORE mutating telemetry counters!
fn sim_step_score(m: SimDecisionModel&, cb: http_client::CircuitBreaker&,
                  crc: gfork_opt::CrcCalibrator&, fallback: f64) -> f64, bool {
    if !sim_valid_fallback(fallback) { return fallback, false; }
    let r = sim_step_core(m, cb, crc, SIM_MODE_SCORE, 0);
    if r == SIM_RES_PARSE_BUG { return fallback, false; }
    if r == SIM_RES_FALLBACK { return fallback, true; }
    let val: f64 = if r == SIM_RES_ACCEPT_OK { 0.85 } else { 0.15 };
    return val, (val >= 0.0 && val <= 1.0);
}

// Stage 42C Pre-Phase-43: Deterministic simulated `choice` decision in `0..n_choices`.
// Rejects invalid `n_choices`/`fallback` BEFORE mutating telemetry counters!
fn sim_step_choice(m: SimDecisionModel&, cb: http_client::CircuitBreaker&,
                   crc: gfork_opt::CrcCalibrator&, n_choices: i64, fallback: i64) -> i64, bool {
    if n_choices <= 0 || fallback < 0 || fallback >= n_choices { return fallback, false; }
    let r = sim_step_core(m, cb, crc, SIM_MODE_CHOICE, n_choices);
    if r == SIM_RES_PARSE_BUG { return fallback, false; }
    if r == SIM_RES_FALLBACK { return fallback, true; }
    let val: i64 = if r == SIM_RES_ACCEPT_OK { fallback } else { (fallback + 1) % n_choices };
    return val, (val >= 0 && val < n_choices);
}

// Stage 42C Pre-Phase-43: Deterministic simulated `noul` (boolean) decision.
fn sim_step_noul(m: SimDecisionModel&, cb: http_client::CircuitBreaker&,
                 crc: gfork_opt::CrcCalibrator&, fallback: bool) -> bool, bool {
    let r = sim_step_core(m, cb, crc, SIM_MODE_NOUL, 0);
    if r == SIM_RES_PARSE_BUG { return fallback, false; }
    if r == SIM_RES_FALLBACK { return fallback, true; }
    return (if r == SIM_RES_ACCEPT_OK { fallback } else { !fallback }), true;
}
