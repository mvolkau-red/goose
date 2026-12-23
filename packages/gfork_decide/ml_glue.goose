// Stage 44B: Caller Glue Wiring `gfork_ml` (`ModelSlotRing` + `ModelHandle`) with
// `gfork_opt::SafetyCtrl<ModelHandle>`, `s3_dr::WitnessPin` + `merkle_log::CompactMmr` DICE* attestation,
// and `<20 ns` `B1` columnar codec selection (`gfork_columns::select_codec_with`) — keeping
// `packages/gfork_ml/` strictly 1-cone (`0` `gfork_opt`/`gfork_cluster`/`gfork_columns` imports in `gfork_ml`!).
namespace gfork_decide;

import std, blake3, gfork_columns, s3_dr, merkle_log;
import gfork_opt from "../gfork_opt";
import gfork_ml from "../gfork_ml";

// ---- `SafetyCtrl<ModelHandle>` + `ModelSlotRing` (`~2.7 ns` Wait-Free Swap & Rollback!) ----

fn model_ctrl_init(safe_init: gfork_ml::ModelHandle, sla_limit: f64,
                   dwell_len: i64 = 4, alpha: f64 = 0.05) -> gfork_opt::SafetyCtrl<gfork_ml::ModelHandle> {
    return gfork_opt::safety_ctrl_init<gfork_ml::ModelHandle>(safe_init, sla_limit, dwell_len, alpha);
}

fn model_ctrl_read(c: const gfork_opt::SafetyCtrl<gfork_ml::ModelHandle>&) -> const gfork_ml::ModelHandle& {
    return gfork_opt::safety_ctrl_read<gfork_ml::ModelHandle>(c);
}

trusted fn model_ctrl_propose(c: gfork_opt::SafetyCtrl<gfork_ml::ModelHandle>&,
                              ring: gfork_ml::ModelSlotRing&,
                              cand: gfork_ml::ModelHandle,
                              tok: linear gfork_opt::ActuationToken) -> bool {
    if !cand.valid {
        let _ = gfork_opt::consume_actuation_token(tok);
        let _ = gfork_ml::ring_rollback_to(ring, gfork_opt::safety_ctrl_read<gfork_ml::ModelHandle>(c));
        return false;
    }
    let ok = gfork_opt::safety_ctrl_propose<gfork_ml::ModelHandle>(c, cand, tok);
    if !ok {
        let _ = gfork_ml::ring_rollback_to(ring, gfork_opt::safety_ctrl_read<gfork_ml::ModelHandle>(c));
    }
    return ok;
}

// Observes canary latency vs baseline; on SLA violation (`rc == -1`), rolls back BOTH `SafetyCtrl`
// AND `ModelSlotRing` to `c.safe_val` in O(1) wait-free nanoseconds! Returns `-2` if the ring
// rollback target was already evicted so callers can never miss a failed rollback.
trusted fn model_ctrl_observe(c: gfork_opt::SafetyCtrl<gfork_ml::ModelHandle>&,
                              ring: gfork_ml::ModelSlotRing&,
                              cand_lat: f64, base_lat: f64, min_pairs: i64 = 8) -> i64 {
    let rc = gfork_opt::safety_ctrl_observe<gfork_ml::ModelHandle>(c, cand_lat, base_lat, min_pairs);
    if rc == -1 {
        if !gfork_ml::ring_rollback_to(ring, c.safe_val) { return -2; }
    }
    return rc;
}

// CP-190a: Quality + `ProxyGate` co-gated canary observer (blocks latency-only promotion of jagged garbage models!).
// Requires finite `cand_qual >= min_qual` (higher is better) AND calibrated `!pg.disabled`;
// on quality breach or disabled `ProxyGate`, rolls back BOTH `SafetyCtrl` and `ModelSlotRing` via NaN SLA sentinel!
trusted fn model_ctrl_observe_gated(c: gfork_opt::SafetyCtrl<gfork_ml::ModelHandle>&,
                                    ring: gfork_ml::ModelSlotRing&,
                                    pg: const gfork_opt::ProxyGate&,
                                    cand_lat: f64, base_lat: f64,
                                    cand_qual: f64, min_qual: f64,
                                    min_pairs: i64 = 8) -> i64 {
    if !is_finite(cand_qual) || !is_finite(min_qual) || cand_qual < min_qual || pg.disabled {
        // Trigger guaranteed SLA rollback on `!is_finite(NaN)` when in `CTRL_CANARY` (returns `0` if `CTRL_STABLE`).
        let rc_rb = gfork_opt::safety_ctrl_observe<gfork_ml::ModelHandle>(c, 0.0 / 0.0, base_lat, min_pairs);
        if rc_rb == -1 {
            if !gfork_ml::ring_rollback_to(ring, c.safe_val) { return -2; }
        }
        return rc_rb;
    }
    return model_ctrl_observe(c, ring, cand_lat, base_lat, min_pairs);
}

// ---- `s3_dr::WitnessPin` + `merkle_log::CompactMmr` DICE* Model Attestation ----

fn model_append_mmr(mmr: merkle_log::CompactMmr&, model_digest: const u8[32]&) -> u8[32] {
    let _ = merkle_log::compact_append_leaf_digest(mmr, model_digest);
    return merkle_log::compact_root(mmr);
}

fn model_verify_witness_pin(pin: const s3_dr::WitnessPin&, model_version: u64,
                            signer_kid: u32, mmr: const merkle_log::CompactMmr&) -> bool {
    if !pin.enabled { return true; }
    if model_version < pin.min_version { return false; }
    if pin.expected_signer_kid != 0 && signer_kid != pin.expected_signer_kid { return false; }
    if pin.check_mmr {
        if mmr.leaf_count < pin.min_merkle_n { return false; }
        let root = merkle_log::compact_root(mmr);
        if !blake3::digest_eq(root, pin.expected_mmr_root) { return false; }
    }
    return true;
}

// ---- Optional `<20 ns` Tier-0 `B1` Columnar Codec Selector (for `gfork_columns::select_codec_with`) ----
// Pure, non-blocking linear scorer over 4 normalized column stats -> selects Rle / Dict / Fsst / Alp / ForBitpack / Zstd!
const CODEC_B1_W_STR: f64[4] = [-1.8, 2.4, 0.9, -0.5]; // [low_card_ratio, avg_len_norm, n_rows_log, inv_dict]
const CODEC_B1_W_INT: f64[4] = [-2.2, 1.5, 0.6, 0.4];

pure fn b1_select_codec(col_type: gfork_columns::ColType, n_rows: i64,
                        distinct_est: i64, avg_len: i64) -> gfork_columns::Codec {
    if n_rows <= 0 || distinct_est <= 0 { return gfork_columns::Codec.Plain; }
    let card_ratio = clamp((distinct_est as f64) / n_rows, 0.0, 1.0);
    let len_norm   = clamp(avg_len / 64.0, 0.0, 4.0);
    let rows_norm  = clamp(n_rows / 65536.0, 0.0, 4.0);
    let feats: f64[4] = [card_ratio, len_norm, rows_norm, 1.0 - card_ratio];
    if col_type == gfork_columns::ColType.F64 || col_type == gfork_columns::ColType.F32 {
        return if card_ratio < 0.05 { gfork_columns::Codec.Dict } else { gfork_columns::Codec.Alp };
    }
    if col_type == gfork_columns::ColType.Str {
        let sc = gfork_ml::linear_score_f64(CODEC_B1_W_STR[..], 0.0, feats[..]);
        if card_ratio < 0.02 { return gfork_columns::Codec.Rle; }
        if card_ratio < 0.15 { return gfork_columns::Codec.Dict; }
        return if sc > 0.4 { gfork_columns::Codec.Fsst } else { gfork_columns::Codec.Zstd };
    }
    if col_type == gfork_columns::ColType.Bool {
        return gfork_columns::Codec.Rle;
    }
    let sc = gfork_ml::linear_score_f64(CODEC_B1_W_INT[..], 0.0, feats[..]);
    if card_ratio < 0.01 { return gfork_columns::Codec.Rle; }
    if sc > 0.25 { return gfork_columns::Codec.ForBitpack; }
    return gfork_columns::Codec.Dict;
}

#assert !effects<b1_select_codec>().has(Alloc) && !effects<b1_select_codec>().has(Blocking);
