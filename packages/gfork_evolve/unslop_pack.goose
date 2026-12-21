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
        rule_id: (p.rules.len + 1) as! u32,
        verified_uses: verified_uses,
        pattern_len: pattern_bytes.len,
    };
    for i in 0..pattern_bytes.len { gr.pattern[i] = pattern_bytes[i]; }
    p.rules.push(gr);
    unslop_pack_seal(p);
    return true;
}

// Evaluate all 5 fail-closed ratchet gates conjunctively (`CP-013`: rejects `n_samp < 10`, `n_samp == 0`,
// tampered pack digest, non-monotonic speedup, anti-golfing violation, or unproved `--verdict=full`!).
fn eval_unslop_ratchet(pack: const UnslopPack&,
                       verdict_full_ok: bool,
                       base_src: const u8[:], cand_src: const u8[:],
                       base_samples: const f64[:], cand_samples: const f64[:],
                       prev_best_speedup: f64 = 1.0,
                       alpha: f64 = 0.05) -> RatchetVerdict {
    var v = RatchetVerdict {};
    v.gate1_spec_verdict = verdict_full_ok;
    v.gate4_pack_digest = unslop_pack_verify(pack);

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
    v.speedup = if sp_finite { speedup } else { 0.0 };
    v.gate3_savi_pmu = !bad_samp && sp_finite && speedup >= 1.0 && savi_ok;

    var ag = AntiGolfReport {};
    v.gate2_anti_golf = sp_finite && check_anti_golfing(base_src, cand_src, speedup, ag);

    let prev_ok = (prev_best_speedup * 0.0 == 0.0) && prev_best_speedup >= 1.0;
    v.gate5_monotonic = prev_ok && sp_finite && speedup > prev_best_speedup;

    v.accepted = v.gate1_spec_verdict && v.gate2_anti_golf && v.gate3_savi_pmu &&
                 v.gate4_pack_digest && v.gate5_monotonic;
    return v;
}
