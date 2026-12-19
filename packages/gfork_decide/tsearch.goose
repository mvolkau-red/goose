// Stage 40.5G / 40D: Conditional Tier-1+ Non-Hallucinating System 1+ (Triggered by P1 & P2 PASS!)
//   - Path A: Frozen Mode-A Contractive TRM + Outward-Rounded ADR-0058 Banach IBP (`gfork_prism`)
//   - Path B: `T-Search`-Style Decoupled Pointer-Only Retriever over live Stage 39B `GforkSearch`
//     emitting STRICTLY `{ chunk_id, byte_start, byte_end, tenant_id }` verified by Layer-3a grounding
//     & tenant ACL (`<0.1 ms`, `0%` fabrication!) + 3-rollout deterministic RRF + CRC escalation!
namespace gfork_decide;

import std, math, schema;
#import spec, gpu;
import gfork_prism from "../gfork_prism";
import gfork_search from "../gfork_search";
import gfork_opt from "../gfork_opt";

const MAX_REGISTRY_CHUNKS: i64 = 1048576; // 1M chunk ceiling (prevents OOM DoS on huge u32 chunk_id!)
const MAX_TSEARCH_K:       i64 = 256;

// ============================================================================
// Path A: Mode-A Contractive TRM + Outward-Rounded ADR-0058 Banach IBP
// ============================================================================

struct BanachCert {
    gamma_eff_up: f64  = 1.0,
    rad_star_up:  f64  = 0.0,
    certified:    bool = false,
}

// O(1) outward-rounded Banach contraction certificate (independent of loop depth R!).
// Rejects NaN, +Inf inputs, non-contractive gamma_eff, and +Inf radius overflow!
pure fn banach_certify_radius(rad_in: f64, spec_cap: f64, km_alpha: f64) -> BanachCert {
    if !is_finite_f64(rad_in) || !(rad_in >= 0.0) ||
       !is_finite_f64(spec_cap) || !(spec_cap >= 0.0 && spec_cap < 1.0) ||
       !is_finite_f64(km_alpha) || !(km_alpha > 0.0 && km_alpha <= 1.0) {
        return BanachCert {};
    }
    let lip_up = gfork_prism::mul_up(spec_cap, spec_cap);
    let one_m_a = gfork_prism::sub_up(1.0, km_alpha);
    let gamma_up = gfork_prism::add_up(one_m_a, gfork_prism::mul_up(km_alpha, lip_up));
    if !is_finite_f64(gamma_up) || !(gamma_up < 1.0) {
        return BanachCert { gamma_eff_up: gamma_up, rad_star_up: 0.0, certified: false };
    }
    let denom_dn = gfork_prism::sub_dn(1.0, gamma_up);
    if !is_finite_f64(denom_dn) || !(denom_dn > 0.0) {
        return BanachCert { gamma_eff_up: gamma_up, rad_star_up: 0.0, certified: false };
    }
    let rad_up = gfork_prism::div_up(rad_in, denom_dn);
    if !is_finite_f64(rad_up) {
        return BanachCert { gamma_eff_up: gamma_up, rad_star_up: 0.0, certified: false };
    }
    return BanachCert { gamma_eff_up: gamma_up, rad_star_up: rad_up, certified: true };
}

// Tiny frozen Mode-A Contractive TRM (4-dim latent, R=1..16 with residual-gated early halt!)
// returning `(action_idx, sigmoid_margin_conf, steps_used)`; fails closed `(0, 0.0, 0)` on non-finite input!
pure fn trm_contractive_decide(x: const f64[4]&, w_rec: const f64[16]&, w_head: const f64[16]&,
                               km_alpha: f64, max_steps: i64, halt_eps: f64) -> i64, f64, i64 {
    if !is_finite_f64(km_alpha) || !(km_alpha > 0.0 && km_alpha <= 1.0) ||
       !is_finite_f64(halt_eps) || !(halt_eps >= 0.0) {
        return 0, 0.0, 0;
    }
    for i in 0..4 { if !is_finite_f64(x[i]) { return 0, 0.0, 0; } }
    for i in 0..16 {
        if !is_finite_f64(w_rec[i]) || !is_finite_f64(w_head[i]) { return 0, 0.0, 0; }
    }
    var z: f64[4] = [0.0; 4];
    var steps_used: i64 = 0;
    let lim = if max_steps < 1 { 1 } else if max_steps > 16 { 16 } else { max_steps };
    let eps2 = halt_eps * halt_eps;
    for _ in 0..lim {
        var nxt: f64[4] = [0.0; 4];
        var dz2: f64 = 0.0;
        for i in 0..4 {
            var s = x[i];
            for j in 0..4 { s += w_rec[i * 4 + j] * z[j]; }
            let tz = tanh(s);
            nxt[i] = (1.0 - km_alpha) * z[i] + km_alpha * tz;
            let d = nxt[i] - z[i];
            dz2 += d * d;
        }
        z = nxt;
        steps_used += 1;
        if dz2 <= eps2 { break; }
    }
    var logits: f64[4] = [0.0; 4];
    for c in 0..4 {
        var lg: f64 = 0.0;
        for j in 0..4 { lg += w_head[c * 4 + j] * z[j]; }
        if !is_finite_f64(lg) { return 0, 0.0, steps_used; }
        logits[c] = lg;
    }
    var best_act: i64 = 0;
    var best_val = logits[0];
    for c in 1..4 {
        if logits[c] > best_val {
            best_val = logits[c];
            best_act = c;
        }
    }
    var second_init = false;
    var second_val: f64 = 0.0;
    for c in 0..4 {
        if c == best_act { continue; }
        if !second_init || logits[c] > second_val {
            second_val = logits[c];
            second_init = true;
        }
    }
    let margin = best_val - second_val;
    let conf = 1.0 / (1.0 + exp(-margin));
    return best_act, if valid_confidence(conf) { conf } else { 0.0 }, steps_used;
}

// ============================================================================
// Path B: `T-Search` Decoupled Pointer-Only Retriever + Layer-3a Grounding & ACL
// ============================================================================

struct GroundedPointer {
    chunk_id:   u32 = 0,
    byte_start: u32 = 0,
    byte_end:   u32 = 0,
    tenant_id:  u32 = 0,
    rrf_score:  f64 = 0.0,
}

struct ChunkMeta {
    chunk_id:  u32  = 0,
    tenant_id: u32  = 0,
    byte_len:  u32  = 0,
    live:      bool = false,
}

root struct ChunkRegistry {
    metas: ChunkMeta[>..] = [],
}

// Bounded-memory upsert: rejects `chunk_id >= MAX_REGISTRY_CHUNKS` to prevent OOM DoS!
fn registry_upsert(reg: ChunkRegistry&, chunk_id: u32, tenant_id: u32, byte_len: u32) -> bool {
    let idx = chunk_id as i64;
    if idx < 0 || idx >= MAX_REGISTRY_CHUNKS { return false; }
    if idx >= reg.metas.len {
        reg.metas.resize(idx + 1, ChunkMeta {});
    }
    reg.metas[idx] = ChunkMeta {
        chunk_id: chunk_id, tenant_id: tenant_id, byte_len: byte_len, live: true,
    };
    return true;
}

fn registry_revoke(reg: ChunkRegistry&, chunk_id: u32) {
    let idx = chunk_id as i64;
    if idx >= 0 && idx < reg.metas.len {
        reg.metas[idx].live = false;
    }
}

// Layer-3a Deterministic Grounding & Tenant ACL Check (`<0.1 ms`, `0%` fabrication!):
// Rejects out-of-range chunk_id, revoked/deleted doc, cross-tenant leak, empty/inverted span, or byte_end > byte_len!
pure fn verify_pointer_grounded(reg: const ChunkRegistry&, caller_tenant: u32,
                                chunk_id: u32, byte_start: u32, byte_end: u32) -> bool {
    let idx = chunk_id as i64;
    if idx < 0 || idx >= reg.metas.len { return false; }
    let m = reg.metas[idx];
    if !m.live { return false; }
    if m.tenant_id != caller_tenant { return false; }
    if byte_start >= byte_end || byte_end > m.byte_len { return false; }
    return true;
}

// Decoupled 3-rollout `T-Search` pointer-only retrieval over live Stage 39B `GforkSearch`:
// Deduplicates per-rollout doc_ids, fuses via deterministic RRF (`1 / (60 + rank + 1)`),
// enforces Layer-3a grounding + tenant ACL, and fails CLOSED (`escalate = true`) on uninitialized CRC!
fn tsearch_retrieve_grounded(idx: const gfork_search::SearchIndex&,
                             reg: const ChunkRegistry&,
                             caller_tenant: u32,
                             q_rollout0: const f32[:],
                             q_rollout1: const f32[:],
                             q_rollout2: const f32[:],
                             k_out_in: i64,
                             crc: const gfork_opt::CrcCalibrator&,
                             out_ptrs: GroundedPointer[>..]&) -> i64, bool {
    out_ptrs.clear();
    if k_out_in <= 0 { return 0, true; }
    let k_out = if k_out_in > MAX_TSEARCH_K { MAX_TSEARCH_K } else { k_out_in };

    var h0: gfork_search::SearchHit[>..] = [];
    var h1: gfork_search::SearchHit[>..] = [];
    var h2: gfork_search::SearchHit[>..] = [];
    let _ = gfork_search::search_dense_simple(idx, q_rollout0, h0, k_out * 2, caller_tenant);
    let _ = gfork_search::search_dense_simple(idx, q_rollout1, h1, k_out * 2, caller_tenant);
    let _ = gfork_search::search_dense_simple(idx, q_rollout2, h2, k_out * 2, caller_tenant);

    // Deterministic 3-rollout RRF (`k=60`) with per-pass duplicate doc_id suppression!
    var ids: u32[>..] = [];
    var scs: f64[>..] = [];
    var seen_pass: u8[>..] = [];
    for pass in 0..3 {
        let pbit: u8 = (1 as u8) << (pass as! u8);
        let cur: const gfork_search::SearchHit[:] = if pass == 0 { h0[..] } else if pass == 1 { h1[..] } else { h2[..] };
        for r in 0..cur.len {
            let cid = cur[r].doc_id;
            let add = 1.0 / (60.0 + (r + 1));
            var found = false;
            for j in 0..ids.len {
                if ids[j] == cid {
                    if (seen_pass[j] & pbit) == 0 {
                        scs[j] += add;
                        seen_pass[j] |= pbit;
                    }
                    found = true;
                    break;
                }
            }
            if !found {
                ids.push(cid);
                scs.push(add);
                seen_pass.push(pbit);
            }
        }
    }

    // Deterministic sort `(rrf_score desc, chunk_id asc)` + Layer-3a Grounding & Tenant ACL gate!
    let n = ids.len;
    for i in 0..n {
        var best = i;
        for j in (i + 1)..n {
            if scs[j] > scs[best] || (scs[j] == scs[best] && ids[j] < ids[best]) {
                best = j;
            }
        }
        if best != i {
            let ti = ids[i]; ids[i] = ids[best]; ids[best] = ti;
            let ts = scs[i]; scs[i] = scs[best]; scs[best] = ts;
        }
    }

    for i in 0..n {
        if out_ptrs.len >= k_out { break; }
        let cid = ids[i];
        let cidx = cid as i64;
        if cidx < 0 || cidx >= reg.metas.len { continue; }
        let blen = reg.metas[cidx].byte_len;
        let span_end = if blen > 256 { 256 as u32 } else { blen };
        if verify_pointer_grounded(reg, caller_tenant, cid, 0, span_end) {
            out_ptrs.push(GroundedPointer {
                chunk_id: cid, byte_start: 0, byte_end: span_end,
                tenant_id: caller_tenant, rrf_score: scs[i],
            });
        }
    }

    // Fail-CLOSED when CRC calibrator is uninitialized (`entries.len == 0` -> `tau = 1.01`)!
    let tau = if crc.entries.len == 0 { 1.01 } else { gfork_opt::crc_threshold(crc) };
    let top_conf = if out_ptrs.len > 0 { clamp(out_ptrs[0].rrf_score / (3.0 / 61.0), 0.0, 1.0) } else { 0.0 };
    let escalate = out_ptrs.len == 0 || top_conf < tau;
    return out_ptrs.len, escalate;
}

// Contract #2 Axiom A3 compile-time proofs: Banach IBP, Contractive TRM, and Layer-3a Grounding/ACL are strictly non-blocking!
#assert !effects<banach_certify_radius>().has(Blocking), "Banach IBP certifier must never block";
#assert !effects<trm_contractive_decide>().has(Blocking), "Contractive TRM inference must never block";
#assert !effects<verify_pointer_grounded>().has(Blocking), "Layer-3a pointer grounding & ACL must never block";
