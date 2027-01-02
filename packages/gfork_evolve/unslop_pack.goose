// Stage 44A: Folded Verifiable Signed / BLAKE3-Pinned Unslop Rule & Weight Pack + 5-Gate Fail-Closed Ratchet
// (`packages/gfork_evolve/unslop_pack.goose` — 0 new packages, 0 C++, 0 soundness trust in weights!).
namespace gfork_evolve;

import std, blake3, binary, gfork_opt, smoothe, pattern_rag, driver;

const UNSLOP_PACK_MAGIC: u32 = 0x55504B31; // "UPK1"

// Compact Tier-A graduated LGG rule stored inside a BLAKE3-pinned `UnslopPack`.
struct PackLggRule {
    rule_id:       u32     = 0,
    verified_uses: i64     = 0,
    pattern_len:   i64     = 0,
    pattern:       u8[128] = [0; 128],
}

// Verifiable BLAKE3-pinned rule/weight pack manifest (weights & graduated rules hashed deterministically).
root struct UnslopPack {
    version:     u32              = 1,
    b1_thresh:   f64              = 1.815, // CP-013 calibrated 5%-FPR threshold!
    rules:       PackLggRule[>..] = [],
    pack_blake3: u8[32]           = [0; 32],
    has_digest:  bool             = false,
}

// 5-Gate Fail-Closed Ratchet verdict (ALL 5 gates MUST pass; any failure or NaN rejects!).
struct RatchetVerdict {
    gate1_spec_verdict: bool = false, // --verdict=full + hardened spec_lock match
    gate2_anti_golf:    bool = false, // Law-2 anti-golfing & §8.2 shield preservation
    gate3_savi_pmu:     bool = false, // SAVI anytime-valid H0 reject (`n_samp >= 10`, finite, speedup >= 1.0)
    gate4_pack_digest:  bool = false, // BLAKE3 pack integrity verified
    gate5_monotonic:    bool = false, // strictly improves best recorded cost/speedup
    accepted:           bool = false,
    speedup:            f64  = 0.0,
}

fn pack_push_u32_le(buf: u8[>..]&, v: u32) {
    buf.push((v & 255) as! u8);
    buf.push(((v >> 8) & 255) as! u8);
    buf.push(((v >> 16) & 255) as! u8);
    buf.push(((v >> 24) & 255) as! u8);
}

// Canonical deterministic BLAKE3 digest over `(UNSLOP_PACK_MAGIC, version, canonical IEEE-754 b1_thresh, rules[])`.
fn unslop_pack_compute_digest(p: const UnslopPack&, out: u8[32]&) {
    var buf: u8[>..] = [];
    pack_push_u32_le(buf, UNSLOP_PACK_MAGIC);
    pack_push_u32_le(buf, p.version);
    let canon_t = if p.b1_thresh == 0.0 { 0.0 } else { p.b1_thresh };
    let t_bits: u64 = if canon_t * 0.0 == 0.0 { float_text::f64_to_bits(canon_t) } else { 0 };
    binary::write_uleb128(buf, t_bits);
    binary::write_uleb128(buf, p.rules.len as! u64);
    for r in p.rules {
        binary::write_uleb128(buf, r.rule_id);
        binary::write_sleb128(buf, r.verified_uses);
        let lim = if r.pattern_len >= 0 && r.pattern_len <= 128 { r.pattern_len } else { 0 };
        binary::write_uleb128(buf, lim as! u64);
        for i in 0..lim { buf.push(r.pattern[i]); }
    }
    blake3::hash_into(buf[..], out);
}

fn unslop_pack_seal(p: UnslopPack&) {
    if p.version == 0 || !(p.b1_thresh * 0.0 == 0.0) || p.b1_thresh < 0.0 || p.b1_thresh > 100.0 {
        p.has_digest = false;
        return;
    }
    for r in p.rules {
        if r.pattern_len <= 0 || r.pattern_len > 128 { p.has_digest = false; return; }
    }
    unslop_pack_compute_digest(p, p.pack_blake3);
    p.has_digest = true;
}

fn unslop_pack_verify(p: const UnslopPack&) -> bool {
    if !p.has_digest || p.version == 0 { return false; }
    if !(p.b1_thresh * 0.0 == 0.0) || p.b1_thresh < 0.0 || p.b1_thresh > 100.0 { return false; }
    for r in p.rules {
        if r.pattern_len <= 0 || r.pattern_len > 128 { return false; }
    }
    var got: u8[32] = [0; 32];
    unslop_pack_compute_digest(p, got);
    return blake3::digest_eq(got, p.pack_blake3);
}

// Graduate a Tier-C E-Stitch LGG rule into Tier-A `UnslopPack` (and re-seal BLAKE3 digest).
fn unslop_pack_graduate_lgg(p: UnslopPack&, pattern_bytes: const u8[:], verified_uses: i64) -> bool {
    if pattern_bytes.len <= 0 || pattern_bytes.len > 128 || verified_uses < 3 { return false; }
    var gr = PackLggRule {
        rule_id:       (p.rules.len + 1) as! u32,
        verified_uses: verified_uses,
        pattern_len:   pattern_bytes.len,
    };
    for i in 0..pattern_bytes.len { gr.pattern[i] = pattern_bytes[i]; }
    p.rules.push(gr);
    unslop_pack_seal(p);
    return true;
}

// Canonical fail-closed paired SAVI speedup evaluator (single source of truth for `driver` & `unslop_pack`!).
// Rejects `n_samp < 10`, mismatched lengths, non-finite/non-positive samples, `speedup < 1.0`, or unrejected H0.
fn savi_eval_speedup(base_samples: const f64[:], cand_samples: const f64[:],
                     alpha: f64 = 0.05) -> bool, f64 {
    let safe_alpha = if alpha * 0.0 == 0.0 && alpha > 0.0 && alpha <= 0.5 { alpha } else { 0.05 };
    var savi = gfork_opt::savi_init(safe_alpha);
    var bad_samp = base_samples.len < 10 || base_samples.len != cand_samples.len;
    let n_samp = if bad_samp { 0 } else { base_samples.len };
    var sum_base: f64 = 0.0;
    var sum_cand: f64 = 0.0;
    var savi_ok = false;
    for i in 0..n_samp {
        let b_ns = base_samples[i];
        let c_ns = cand_samples[i];
        if !(b_ns * 0.0 == 0.0) || !(c_ns * 0.0 == 0.0) || b_ns <= 0.0 || c_ns <= 0.0 {
            bad_samp = true;
            break;
        }
        sum_base += b_ns;
        sum_cand += c_ns;
        if gfork_opt::savi_update_pair(savi, c_ns, b_ns) { savi_ok = true; }
    }
    let speedup = if !bad_samp && sum_cand > 0.0 && sum_base > 0.0 { sum_base / sum_cand } else { 0.0 };
    let sp_finite = speedup * 0.0 == 0.0;
    let ok = !bad_samp && sp_finite && speedup >= 1.0 && savi_ok;
    return ok, if sp_finite { speedup } else { 0.0 };
}

// ============================================================================
// `55A-ORACLE-V2-GENERIC-CAND`: Unified 4-Stage `CertifiedOracle (Pi)` Airlock
// Single source of truth absorbing `driver::optimize` + `unslop_pack` ratchets!
//   Stage 1: Frozen `judge_manifest_blake3` pin + inverted-canary rejection
//   Stage 2: Fast refuter (`refute` verb / SAND / 16pt) — zero wasted Z3/SAVI on counterexamples
//   Stage 3: Formal `--verdict=full --spec-lock` + Law-2 Anti-Golfing + optional BLAKE3 pack digest
//   Stage 4: Drift-bracketed `B0-C-B1` anytime-valid SAVI + monotonic speedup gate
// ============================================================================

struct CertifiedOracleCfg {
    policy:                   AntiGolfPolicy = AntiGolfPolicy.StrictGoose,
    alpha:                    f64            = 0.05,
    check_manifest:           bool           = true,
    check_canary:             bool           = true,
    check_pack:               bool           = true,
    check_savi:               bool           = true,
    require_strict_monotonic: bool           = true,
    require_source_check:     bool           = true,
}

struct CertifiedOracleVerdict {
    gate_manifest:     bool = false,
    gate_canary:       bool = false,
    gate_refute:       bool = false,
    gate_spec_verdict: bool = false,
    gate_anti_golf:    bool = false,
    gate_pack_digest:  bool = false,
    gate_savi:         bool = false,
    gate_monotonic:    bool = false,
    accepted:          bool = false,
    speedup:           f64  = 0.0,
    blame_mask:        u32  = 0,
}

pure fn is_valid_hex64(s: const u8[:]) -> bool {
    if s.len != 64 { return false; }
    for b in s {
        if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) { return false; }
    }
    return true;
}

// Single fail-closed 4-stage `CertifiedOracle (Pi)` airlock (`0%` ML/search soundness trust!).
fn certify_candidate_airlock(pack: const UnslopPack&, cfg: const CertifiedOracleCfg&,
                             manifest_pre_hex: const u8[:], manifest_post_hex: const u8[:],
                             canary_rejected:  bool, refuted: bool, drift_aborted: bool,
                             verdict_full_ok:  bool,
                             base_src:         const u8[:], cand_src: const u8[:],
                             base_samples:     const f64[:], cand_samples: const f64[:],
                             prev_best_speedup: f64 = 1.0) -> CertifiedOracleVerdict {
    var v = CertifiedOracleVerdict {};
    // Stage 1: Frozen `judge_manifest_blake3` pin + inverted-canary fail-closed guard!
    v.gate_manifest = !cfg.check_manifest ||
                      (is_valid_hex64(manifest_pre_hex) && is_valid_hex64(manifest_post_hex) &&
                       manifest_pre_hex == manifest_post_hex);
    if !v.gate_manifest { v.blame_mask |= GEPA_BLAME_MANIFEST; }
    v.gate_canary = !cfg.check_canary || canary_rejected;
    if !v.gate_canary { v.blame_mask |= GEPA_BLAME_CANARY; }

    // Stage 2: Fast refuter gate (reject counterexamples immediately before expensive Z3/SAVI!)
    v.gate_refute = !refuted;
    if !v.gate_refute { v.blame_mask |= GEPA_BLAME_REFUTE; }

    // Stage 3: Formal spec verdict + BLAKE3 pack digest + Law-2 Anti-Golfing!
    v.gate_spec_verdict = verdict_full_ok;
    if !v.gate_spec_verdict { v.blame_mask |= GEPA_BLAME_SPEC; }
    v.gate_pack_digest = !cfg.check_pack || unslop_pack_verify(pack);
    if !v.gate_pack_digest { v.blame_mask |= GEPA_BLAME_MANIFEST; }

    // Stage 4: B0-C-B1 drift-bracketed SAVI + monotonic speedup!
    var speedup: f64 = 1.0;
    if cfg.check_savi {
        let savi_ok, sp = savi_eval_speedup(base_samples, cand_samples, cfg.alpha);
        speedup = sp;
        v.gate_savi = !drift_aborted && savi_ok;
    } else {
        v.gate_savi = !drift_aborted;
    }
    let sp_finite = speedup * 0.0 == 0.0;
    v.speedup = if sp_finite { speedup } else { 0.0 };

    if cfg.require_source_check || base_src.len > 0 || cand_src.len > 0 {
        var ag = AntiGolfReport {};
        v.gate_anti_golf = sp_finite && check_anti_golfing_with(base_src, cand_src, v.speedup, cfg.policy, ag);
        if !v.gate_anti_golf { v.blame_mask |= GEPA_BLAME_SPEC; }
    } else {
        v.gate_anti_golf = true;
    }

    let prev_ok = (prev_best_speedup * 0.0 == 0.0) && prev_best_speedup >= 1.0;
    v.gate_monotonic = if cfg.require_strict_monotonic {
        prev_ok && sp_finite && v.speedup > prev_best_speedup
    } else {
        prev_ok && sp_finite && v.speedup >= 1.0
    };

    v.accepted = v.gate_manifest && v.gate_canary && v.gate_refute &&
                 v.gate_spec_verdict && v.gate_anti_golf &&
                 v.gate_pack_digest && v.gate_savi && v.gate_monotonic;
    return v;
}

// Thin backwards-compatible delegate onto canonical `certify_candidate_airlock` (0 duplicate ratchet logic!).
fn eval_unslop_ratchet_with(pack: const UnslopPack&,
                            verdict_full_ok:   bool,
                            base_src:          const u8[:], cand_src: const u8[:],
                            base_samples:      const f64[:], cand_samples: const f64[:],
                            policy:            AntiGolfPolicy,
                            prev_best_speedup: f64 = 1.0,
                            alpha: f64 = 0.05) -> RatchetVerdict {
    let cfg = CertifiedOracleCfg {
        policy:                   policy,
        alpha:                    alpha,
        check_manifest:           false,
        check_canary:             false,
        check_pack:               true,
        check_savi:               true,
        require_strict_monotonic: true,
        require_source_check:     true,
    };
    let cv = certify_candidate_airlock(pack, cfg, "", "", true, false, false,
                                       verdict_full_ok, base_src, cand_src,
                                       base_samples, cand_samples, prev_best_speedup);
    return RatchetVerdict {
        gate1_spec_verdict: cv.gate_spec_verdict,
        gate2_anti_golf:    cv.gate_anti_golf,
        gate3_savi_pmu:     cv.gate_savi,
        gate4_pack_digest:  cv.gate_pack_digest,
        gate5_monotonic:    cv.gate_monotonic,
        accepted:           cv.accepted,
        speedup:            cv.speedup,
    };
}

fn eval_unslop_ratchet(pack: const UnslopPack&,
                       verdict_full_ok:   bool,
                       base_src:          const u8[:], cand_src: const u8[:],
                       base_samples:      const f64[:], cand_samples: const f64[:],
                       prev_best_speedup: f64 = 1.0,
                       alpha: f64 = 0.05) -> RatchetVerdict {
    return eval_unslop_ratchet_with(pack, verdict_full_ok, base_src, cand_src, base_samples, cand_samples,
                                    AntiGolfPolicy.StrictGoose, prev_best_speedup, alpha);
}

// `<50 ms` 10-mutation planted-fault self-test (`CP-218` + `55A-ORACLE-V2-GENERIC-CAND` TCB parity):
// proves fail-closed rejection on all 5 ratchet gates + manifest tamper + always-pass canary + fast-refute + drift abort!
fn ratchet_self_test() -> bool {
    var pack = UnslopPack {};
    unslop_pack_seal(pack);
    let base_s = "fn foo(x: i64) -> i64\n    requires x >= 0\n{\n    return x + 1;\n}\n";
    let good_c = "fn foo(x: i64) -> i64\n    requires x >= 0\n{\n    return x + 1;\n}\n";
    let drop_c = "fn foo(x: i64) -> i64\n{\n    return x + 1;\n}\n";
    let base_v:  f64[16] = [100.0; 16];
    let fast_v:  f64[16] = [70.0; 16];
    let short_v: f64[4]  = [70.0; 4];
    var nan_v: f64[16] = [70.0; 16];
    nan_v[3] = 0.0 / 0.0;

    // 0. Valid candidate passes all 5 gates
    if !eval_unslop_ratchet(pack, true, base_s, good_c, base_v[..], fast_v[..], 1.0, 0.05).accepted { return false; }
    // 1. Failed verdict_full_ok -> rejected
    if eval_unslop_ratchet(pack, false, base_s, good_c, base_v[..], fast_v[..], 1.0, 0.05).accepted { return false; }
    // 2. Dropped `requires` contract -> AntiGolf rejected
    if eval_unslop_ratchet(pack, true, base_s, drop_c, base_v[..], fast_v[..], 1.0, 0.05).accepted { return false; }
    // 3. Too few samples (n < 10) -> SAVI rejected
    if eval_unslop_ratchet(pack, true, base_s, good_c, base_v[..4], short_v[..], 1.0, 0.05).accepted { return false; }
    // 4. NaN sample -> SAVI rejected
    if eval_unslop_ratchet(pack, true, base_s, good_c, base_v[..], nan_v[..], 1.0, 0.05).accepted { return false; }
    // 5. Non-monotonic speedup (prev_best = 2.0 > 1.43) -> rejected
    if eval_unslop_ratchet(pack, true, base_s, good_c, base_v[..], fast_v[..], 2.0, 0.05).accepted { return false; }
    // 6. CertifiedOracle (Pi) full 4-stage airlock: valid passes; manifest tamper, always-pass canary, fast-refute, & drift abort ALL fail-closed!
    let full_cfg = CertifiedOracleCfg {};
    let m_ok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let m_tm = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    let c_pass = certify_candidate_airlock(pack, full_cfg, m_ok, m_ok, true, false, false, true, base_s, good_c, base_v[..], fast_v[..], 1.0);
    if !c_pass.accepted || c_pass.blame_mask != 0 { return false; }
    let c_tamper = certify_candidate_airlock(pack, full_cfg, m_ok, m_tm, true, false, false, true, base_s, good_c, base_v[..], fast_v[..], 1.0);
    if c_tamper.accepted || (c_tamper.blame_mask & GEPA_BLAME_MANIFEST) == 0 { return false; }
    let c_canary = certify_candidate_airlock(pack, full_cfg, m_ok, m_ok, false, false, false, true, base_s, good_c, base_v[..], fast_v[..], 1.0);
    if c_canary.accepted || (c_canary.blame_mask & GEPA_BLAME_CANARY) == 0 { return false; }
    let c_refute = certify_candidate_airlock(pack, full_cfg, m_ok, m_ok, true, true, false, true, base_s, good_c, base_v[..], fast_v[..], 1.0);
    if c_refute.accepted || (c_refute.blame_mask & GEPA_BLAME_REFUTE) == 0 { return false; }
    let c_drift = certify_candidate_airlock(pack, full_cfg, m_ok, m_ok, true, false, true, true, base_s, good_c, base_v[..], fast_v[..], 1.0);
    if c_drift.accepted { return false; }
    // 7. Tampered pack digest -> rejected
    pack.b1_thresh = 9.99;
    if eval_unslop_ratchet(pack, true, base_s, good_c, base_v[..], fast_v[..], 1.0, 0.05).accepted { return false; }
    return true;
}
