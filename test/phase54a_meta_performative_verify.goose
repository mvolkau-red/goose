// Phase 54A (`54A-META-PERFORMATIVE-MULTICAL-DTACI`): Comprehensive 98/2 Verification Suite
// Covers:
//   T1: Performative pre-intervention FAIL labeling (sticky across live append-before-settle, `verify_round`/`mutate_round`
//       PASS dedup, explicit `pre_interv_fail=true`, `mutate_round FAIL`, `friction`) + Horvitz-Thompson IPS (`<= 10.0x`)
//   T2: 5-Domain subgroup calibration `compute_max_group_ece` (`cpp`/`sec`/`tla`/`gpu`/`other`, `eval_start`, `min_group_n`,
//       `<= 0.18` gate in `eval_tactic` + `replay_episodes` + fail-closed `load_weights`)
//   T3: Leaderboard proper causal `p_base` baseline + deleted `wi_scale=1.15` + immutable `frozen_w` +
//       non-vacuous Holdout Brier gate (`REJECTED` & `ACCEPTED`, JSON & plain-text `eff_hp` parity)
//   T4: Strategic Opacity `CAUSAL_ATTR_MASK = 0xFC` hiding `bpl`/`cnb`/`gden` from printed `attr=` while keeping
//       `CROWN` `risk=` active and preserving `churn`/`cpp`/`sec`/`tla`/`gpu`/`prior_fail`
//   T5: `DecideHandle` reused 5-expert `DtAciCalibrator` (no `1.01` storm relaxation, `crc_alpha` warmup scaling,
//       single-NaN safety) + 2% zero-alloc BLAKE3 PRF shadow audit across `noul`/`choice`/`score` + `!ok` fail-closed
//   T6: `SearchCascade` stratified BLAKE3 PRF (strict 1/block, same-seed determinism, `audit_every=0` clamp,
//       mid-block shrink safety, and 1-cluster `exact_bypass` preservation)
import std, os, fs, math;
import gfork_mem.sdlc, gfork_mem.sdlc_meta;
import gfork_opt, gfork_search;
import gfork_decide from "../packages/gfork_decide";

fn pass(name: const u8[:]) { print("PASS: ", name, "\n"); }

fn t1_performative_pre_interv_and_ips(tmp: const u8[:]) {
    var repo: u8[>..] = []; fs::join(repo, tmp, "t1_perf");
    let _ = fs::remove_tree(repo[..]);
    var epd: u8[>..] = []; fs::join(epd, repo[..], ".gfork/episodes");
    assert(fs::make_dirs(epd[..]));

    // 1a. Live episodes: 30 security tickets hit pre-intervention `verify_round FAIL` (spot_propensity=0.02 -> IPS clamped 10.0),
    //     THEN post-intervention ticket-level `verify=VERIFIED` + `merge=MERGED`;
    //     30 plain doc tickets pass clean; plus 5 IPS propensity edge rows (`spot_checked:false`, `0.0`, `-0.5`, `1.5`, `0.25`).
    var ep_buf: u8[>..] = [];
    for k in 0..30 {
        format(ep_buf,
            "{\"v\":1,\"ts_ms\":", 100 + k * 4, ",\"op\":\"verify_round\",\"req_id\":\"SEC-", k,
            "\",\"verdict\":\"FAIL\",\"cone\":\"stdlib/tls_crypto.goose\",\"spot_checked\":true,\"spot_propensity\":0.02}\n",
            "{\"v\":1,\"ts_ms\":", 101 + k * 4, ",\"op\":\"verify\",\"req_id\":\"SEC-", k,
            "\",\"verdict\":\"VERIFIED\",\"cone\":\"stdlib/tls_crypto.goose\"}\n",
            "{\"v\":1,\"ts_ms\":", 102 + k * 4, ",\"op\":\"merge\",\"req_id\":\"SEC-", k,
            "\",\"verdict\":\"MERGED\",\"cone\":\"stdlib/tls_crypto.goose\"}\n",
            "{\"v\":1,\"ts_ms\":", 103 + k * 4, ",\"op\":\"verify\",\"req_id\":\"DOC-", k,
            "\",\"verdict\":\"VERIFIED\",\"cone\":\"docs/notes.md\"}\n");
    }
    // 5 propensity edge cases:
    ep_buf.append("{\"v\":1,\"ts_ms\":900,\"op\":\"verify\",\"req_id\":\"IPS-FALSE\",\"verdict\":\"VERIFIED\",\"cone\":\"docs/a.md\",\"spot_checked\":false,\"spot_propensity\":0.02}\n");
    ep_buf.append("{\"v\":1,\"ts_ms\":901,\"op\":\"verify\",\"req_id\":\"IPS-ZERO\",\"verdict\":\"VERIFIED\",\"cone\":\"docs/a.md\",\"spot_checked\":true,\"spot_propensity\":0.0}\n");
    ep_buf.append("{\"v\":1,\"ts_ms\":902,\"op\":\"verify\",\"req_id\":\"IPS-NEG\",\"verdict\":\"VERIFIED\",\"cone\":\"docs/a.md\",\"spot_checked\":true,\"spot_propensity\":-0.5}\n");
    ep_buf.append("{\"v\":1,\"ts_ms\":903,\"op\":\"verify\",\"req_id\":\"IPS-GT1\",\"verdict\":\"VERIFIED\",\"cone\":\"docs/a.md\",\"spot_checked\":true,\"spot_propensity\":1.5}\n");
    ep_buf.append("{\"v\":1,\"ts_ms\":904,\"op\":\"verify\",\"req_id\":\"IPS-QTR\",\"verdict\":\"VERIFIED\",\"cone\":\"docs/a.md\",\"spot_checked\":true,\"spot_propensity\":0.25}\n");
    var epf: u8[>..] = []; fs::join(epf, epd[..], "ep_202701.jsonl");
    assert(write_file(epf[..], ep_buf[..]));

    var rows: gfork_mem::EpisodeRow[>..] = [];
    var n_dedup: i64 = 0; var n_ct: i64 = 0; var n_tt: i64 = 0;
    let n_loaded = gfork_mem::sdlc_meta_load_live_episodes(repo[..], rows, n_dedup, n_ct, n_tt);
    // 30 SEC FAIL + 30 DOC VERIFIED + 5 IPS edge = 65 rows; ALL 60 post-interv ticket-level SEC verify+merge deduped!
    assert(n_loaded == 65 && n_dedup == 60);
    var n_pos: i64 = 0;
    var saw_ips10 = false;
    var saw_ips4 = false;
    for i in 0..rows.len {
        let r = rows[i];
        if r.label != 0 { n_pos += 1; }
        if abs(r.ips_w - 10.0) < 1e-6 { saw_ips10 = true; }
        if abs(r.ips_w - 4.0) < 1e-6 { saw_ips4 = true; }
        assert(r.ips_w >= 1.0 && r.ips_w <= 10.0);
    }
    assert(n_pos == 30 && saw_ips10 && saw_ips4);
    // First 4 IPS edge rows MUST clamp fail-closed to 1.0; 5th (`0.25`) MUST be exact `4.0`!
    assert(abs(rows[60].ips_w - 1.0) < 1e-9 && abs(rows[61].ips_w - 1.0) < 1e-9);
    assert(abs(rows[62].ips_w - 1.0) < 1e-9 && abs(rows[63].ips_w - 1.0) < 1e-9);
    assert(abs(rows[64].ips_w - 4.0) < 1e-6);

    // 1b. Exact 1-step IPS weighting & clamp `[1.0, 10.0]` check in `ensemble_update3`:
    let hp_ips = gfork_mem::MetaHyperParams { lr: 0.05, l2: 0.005, w_bound: 6.0, tau_f: 2.0, feat_mask: 0xFF, hp_rev: 1 };
    let f_sec: f64[8] = [0.2, 0.2, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0];
    var cw_1 = gfork_mem::ConsultantWeights {};
    var cw_10 = gfork_mem::ConsultantWeights {};
    var cw_50 = gfork_mem::ConsultantWeights {};
    var cw_neg = gfork_mem::ConsultantWeights {};
    let w0: f64 = cw_1.crown.w[4];
    gfork_mem::ensemble_update3(cw_1, 0.2, 0.2, 0.0, f_sec, 0.2, 0.2, 1.0, hp_ips, false, 1.0);
    gfork_mem::ensemble_update3(cw_10, 0.2, 0.2, 0.0, f_sec, 0.2, 0.2, 1.0, hp_ips, false, 10.0);
    gfork_mem::ensemble_update3(cw_50, 0.2, 0.2, 0.0, f_sec, 0.2, 0.2, 1.0, hp_ips, false, 50.0);
    gfork_mem::ensemble_update3(cw_neg, 0.2, 0.2, 0.0, f_sec, 0.2, 0.2, 1.0, hp_ips, false, -5.0);
    assert(abs(cw_50.crown.w[4] - cw_10.crown.w[4]) < 1e-6);
    assert(abs(cw_neg.crown.w[4] - cw_1.crown.w[4]) < 1e-6);
    assert((cw_10.crown.w[4] - w0) > (cw_1.crown.w[4] - w0) * 5.0);

    // Train T1:Linear-LOO over loaded rows -> `crown.w[4]` (`has_sec`) MUST stay strictly positive!
    let hp = gfork_mem::MetaHyperParams { lr: 0.25, l2: 0.005, w_bound: 6.0, tau_f: 2.0, feat_mask: 0xFF, hp_rev: 1 };
    var tm = gfork_mem::TacticMetrics {};
    var cw = gfork_mem::ConsultantWeights {};
    gfork_mem::sdlc_meta_eval_tactic(rows[..], gfork_opt::META_TACTIC_LINEAR_LOO, hp, tm, cw, true, 30);
    assert(cw.crown.w[4] > 0.30);

    // 1c. Live `sdlc_meta_settle_post` sticky pre-fail (even AFTER `verify VERIFIED` / `merge MERGED` is appended
    //     ahead of `settle_post`, matching `tools/cli/gmem.goose`!), plus `mutate_round FAIL`, `friction`, and
    //     explicit `pre_interv_fail=true` with 0 episode files!
    var repo2: u8[>..] = []; fs::join(repo2, tmp, "t1_settle");
    var epd2: u8[>..] = []; fs::join(epd2, repo2[..], ".gfork/episodes");
    let _ = fs::remove_tree(repo2[..]);
    assert(fs::make_dirs(epd2[..]));
    var epf2: u8[>..] = []; fs::join(epf2, epd2[..], "ep_202701.jsonl");
    assert(write_file(epf2[..], str(
        "{\"v\":1,\"ts_ms\":500,\"op\":\"verify_round\",\"req_id\":\"SEC-LIVE-1\",\"verdict\":\"FAIL\",\"cone\":\"stdlib/tls_crypto.goose\"}\n",
        "{\"v\":1,\"ts_ms\":501,\"op\":\"verify\",\"req_id\":\"SEC-LIVE-1\",\"verdict\":\"VERIFIED\",\"cone\":\"stdlib/tls_crypto.goose\"}\n",
        "{\"v\":1,\"ts_ms\":502,\"op\":\"mutate_round\",\"req_id\":\"MUT-LIVE-2\",\"verdict\":\"FAIL\",\"cone\":\"src/a.cpp\"}\n",
        "{\"v\":1,\"ts_ms\":503,\"op\":\"merge\",\"req_id\":\"MUT-LIVE-2\",\"verdict\":\"MERGED\",\"cone\":\"src/a.cpp\"}\n",
        "{\"v\":1,\"ts_ms\":504,\"op\":\"friction\",\"req_id\":\"FRIC-LIVE-3\",\"verdict\":\"PROPOSED\",\"cone\":\"src/a.cpp\"}\n")[..]));
    assert(gfork_mem::sdlc_meta_ticket_had_pre_fail(repo2[..], "SEC-LIVE-1"));
    assert(gfork_mem::sdlc_meta_ticket_had_pre_fail(repo2[..], "MUT-LIVE-2"));
    assert(gfork_mem::sdlc_meta_ticket_had_pre_fail(repo2[..], "FRIC-LIVE-3"));
    assert(!gfork_mem::sdlc_meta_ticket_had_pre_fail(repo2[..], "CLEAN-LIVE-4"));

    var sh1: u8[>..] = [];
    assert(gfork_mem::sdlc_meta_settle_post(repo2[..], "SEC-LIVE-1", "stdlib/tls_crypto.goose", 0, 0, 0, 0, false, sh1, 50.0));
    // Explicit `pre_interv_fail=true` on a ticket with ZERO episode rows MUST also seal `outcome:1`!
    var sh_flag: u8[>..] = [];
    assert(gfork_mem::sdlc_meta_settle_post(repo2[..], "FLAG-ONLY-5", "docs/a.md", 0, 0, 0, 0, false, sh_flag, 1.0, true));
    var roots_raw: u8[>..] = [];
    var roots_p: u8[>..] = []; fs::join(roots_p, repo2[..], ".gfork/episodes.roots.jsonl");
    assert(read_file(roots_p[..], roots_raw));
    let p_sec = find_bytes(roots_raw[..], "\"ticket\":\"SEC-LIVE-1\"");
    let p_flg = find_bytes(roots_raw[..], "\"ticket\":\"FLAG-ONLY-5\"");
    assert(p_sec >= 0 && p_flg > p_sec && find_bytes(roots_raw[p_sec..p_flg], "\"outcome\":1,") >= 0);
    assert(find_bytes(roots_raw[p_flg..], "\"outcome\":1,") >= 0);

    // NaN `ips_w` must never poison weights!
    var sh2: u8[>..] = [];
    let nan_v = 0.0 / 0.0;
    assert(gfork_mem::sdlc_meta_settle_post(repo2[..], "CLEAN-LIVE-4", "docs/a.md", 0, 0, 0, 0, false, sh2, nan_v));
    var cw2 = gfork_mem::ConsultantWeights {};
    assert(gfork_mem::sdlc_meta_load_weights(repo2[..], cw2) && is_finite(cw2.crown.w[4]) && is_finite(cw2.crown.bias));

    pass("t1_performative_pre_interv_and_ips");
}

fn t2_max_group_ece_and_cal_gate(tmp: const u8[:]) {
    // 2a. EXP-GT3.1 opposite-sign domain bias + `tla`/`gpu`/`other`, `min_group_n`, and `eval_start > 0` offset!
    var rows: gfork_mem::EpisodeRow[>..] = [];
    var preds: f64[>..] = [];
    var labels: i32[>..] = [];
    for i in 0..200 {
        var r = gfork_mem::EpisodeRow {};
        let is_sec = (i % 2) == 0;
        let idx_g = i / 2;
        if is_sec {
            r.feats[4] = 1.0; // `sec`: true rate 0.75, pred 0.50 -> |0.50 - 0.75| = 0.25
            preds.push(0.50);
            labels.push(if idx_g < 75 { 1 } else { 0 });
        } else {
            r.feats[3] = 1.0; // `cpp`: true rate 0.25, pred 0.50 -> |0.50 - 0.25| = 0.25
            preds.push(0.50);
            labels.push(if idx_g < 25 { 1 } else { 0 });
        }
        rows.push(r);
    }
    let glob_ece = gfork_mem::compute_ece(preds[..], labels[..]);
    let grp_ece = gfork_mem::compute_max_group_ece(preds[..], labels[..], rows[..], 0, 8);
    assert(glob_ece < 0.01 && grp_ece >= 0.24 && grp_ece <= 0.26);

    // Check `tla` (g=2), `gpu` (g=3), `other` (g=4), `min_group_n` exclusion, and `eval_start > 0` indexing!
    var rows_g: gfork_mem::EpisodeRow[>..] = [];
    for _ in 0..10 { rows_g.push(gfork_mem::EpisodeRow {}); } // 10 prefix padding rows (`eval_start = 10`)
    var pg: f64[>..] = [];
    var lg: i32[>..] = [];
    for i in 0..10 { // 10 `tla` rows biased by +0.30
        var r = gfork_mem::EpisodeRow {}; r.feats[5] = 1.0; rows_g.push(r);
        pg.push(0.80); lg.push(if i < 5 { 1 } else { 0 });
    }
    for i in 0..4 { // only 4 `gpu` rows (< min_group_n=8) with huge 0.90 bias -> MUST be ignored!
        var r = gfork_mem::EpisodeRow {}; r.feats[6] = 1.0; rows_g.push(r);
        pg.push(0.95); lg.push(0);
    }
    for i in 0..10 { // 10 `other` rows calibrated (0.50 vs 5/10)
        rows_g.push(gfork_mem::EpisodeRow {});
        pg.push(0.50); lg.push(if i < 5 { 1 } else { 0 });
    }
    let ge_off = gfork_mem::compute_max_group_ece(pg[..], lg[..], rows_g[..], 10, 8);
    assert(ge_off >= 0.29 && ge_off <= 0.31); // detects `tla` 0.30, ignores 4-row `gpu` 0.95!
    // Now lower `min_group_n = 4` -> MUST detect `gpu` 0.95!
    let ge_gpu = gfork_mem::compute_max_group_ece(pg[..], lg[..], rows_g[..], 10, 4);
    assert(ge_gpu >= 0.90);

    // 2b. End-to-end `ood_cal_ok` gate in `sdlc_meta_eval_tactic`:
    //     Mask out domain bits `3,4` (`feat_mask = 0x04`, only `churn` visible) while `sec` has opposite-sign
    //     rate bias vs `cpp` -> marginal `ece <= 0.12 && auroc >= 0.55`, YET `max_group_ece > 0.18` -> `ood_cal_ok == false`!
    var rows_cal: gfork_mem::EpisodeRow[>..] = [];
    for i in 0..120 {
        let is_sec = (i % 2) == 0;
        let hi_ch = ((i / 2) % 4) >= 2;
        var r = gfork_mem::EpisodeRow { bpl: 0.2, cnb: 0.2, churn: if hi_ch { 1.0 } else { 0.0 }, mi: 0.2, gden: 0.2 };
        r.feats[2] = r.churn;
        if is_sec {
            r.feats[4] = 1.0;
            // `sec` fails 90% when hi_ch, 70% when lo_ch -> mean 80%
            r.label = if hi_ch { if ((i / 8) % 10) < 9 { 1 } else { 0 } } else { if ((i / 8) % 10) < 7 { 1 } else { 0 } };
        } else {
            r.feats[3] = 1.0;
            // `cpp` fails 30% when hi_ch, 10% when lo_ch -> mean 20%
            r.label = if hi_ch { if ((i / 8) % 10) < 3 { 1 } else { 0 } } else { if ((i / 8) % 10) < 1 { 1 } else { 0 } };
        }
        rows_cal.push(r);
    }
    let hp_blind = gfork_mem::MetaHyperParams { lr: 0.30, l2: 0.005, w_bound: 6.0, tau_f: 2.0, feat_mask: 0x04, hp_rev: 1 };
    var tm_bad = gfork_mem::TacticMetrics {};
    var cw_eval_bad = gfork_mem::ConsultantWeights {};
    gfork_mem::sdlc_meta_eval_tactic(rows_cal[..], gfork_opt::META_TACTIC_LINEAR_LOO, hp_blind, tm_bad, cw_eval_bad, true, 40);
    assert(tm_bad.ece <= 0.12 && tm_bad.auroc >= 0.55 && tm_bad.max_group_ece > 0.18 && !cw_eval_bad.layer_m.ood_cal_ok);

    // Calibrated control (aligned across `cpp`/`sec` subgroups): `max_group_ece <= 0.18 && ood_cal_ok == true`!
    var rows_ok: gfork_mem::EpisodeRow[>..] = [];
    for i in 0..120 {
        let is_sec = (i % 2) == 0;
        let hi_ch = ((i / 2) % 4) >= 2;
        var r = gfork_mem::EpisodeRow {
            bpl: if hi_ch { 0.8 } else { 0.1 }, cnb: if hi_ch { 0.8 } else { 0.1 },
            churn: if hi_ch { 1.0 } else { 0.0 },
            mi: if hi_ch { 0.8 } else { 0.1 }, gden: if hi_ch { 0.8 } else { 0.1 },
            label: if hi_ch { if ((i / 4) % 5) != 0 { 1 } else { 0 } } else { if ((i / 4) % 5) == 0 { 1 } else { 0 } },
        };
        r.feats[0] = r.bpl; r.feats[1] = r.cnb; r.feats[2] = r.churn;
        if is_sec { r.feats[4] = 1.0; } else { r.feats[3] = 1.0; }
        rows_ok.push(r);
    }
    let hp_full = gfork_mem::MetaHyperParams { lr: 0.45, l2: 0.002, w_bound: 6.0, tau_f: 2.5, feat_mask: 0xFF, hp_rev: 1 };
    var tm_ok = gfork_mem::TacticMetrics {};
    var cw_eval_ok = gfork_mem::ConsultantWeights {};
    gfork_mem::sdlc_meta_eval_tactic(rows_ok[..], gfork_opt::META_TACTIC_LINEAR_LOO, hp_full, tm_ok, cw_eval_ok, true, 40);
    assert(tm_ok.max_group_ece <= 0.18 && cw_eval_ok.layer_m.ood_cal_ok);

    // 2c. Persistence round-trip + fail-closed validation on out-of-range (`1.5`, `-0.01`) AND tampered `ood_cal_ok:true`!
    var repo: u8[>..] = []; fs::join(repo, tmp, "t2_ece");
    let _ = fs::remove_tree(repo[..]);
    assert(fs::make_dirs(repo[..]));
    var cw = gfork_mem::ConsultantWeights {};
    cw.layer_m.ood_n = 100; cw.layer_m.ood_pos = 30;
    cw.layer_m.ood_ece = 0.04; cw.layer_m.ood_max_group_ece = 0.14;
    cw.layer_m.ood_auroc = 0.72; cw.layer_m.ood_cal_ok = true;
    assert(gfork_mem::sdlc_meta_save_weights(repo[..], cw));
    var cw2 = gfork_mem::ConsultantWeights {};
    assert(gfork_mem::sdlc_meta_load_weights(repo[..], cw2) && abs(cw2.layer_m.ood_max_group_ece - 0.14) < 1e-5 && cw2.layer_m.ood_cal_ok);

    var wp: u8[>..] = []; fs::join(wp, repo[..], ".gfork/local/consultants_state.json");
    assert(write_file(wp[..], "{\"updates\":1,\"ood_max_group_ece\":1.5}\n"));
    var cw_bad = gfork_mem::ConsultantWeights {};
    assert(!gfork_mem::sdlc_meta_load_weights(repo[..], cw_bad));

    assert(write_file(wp[..], "{\"updates\":1,\"ood_max_group_ece\":-0.01}\n"));
    assert(!gfork_mem::sdlc_meta_load_weights(repo[..], cw_bad));

    // Tampered `"ood_cal_ok":true` with `ood_max_group_ece:0.30` OR `ood_ece:0.20` OR `ood_n:5` MUST load fail-closed!
    assert(write_file(wp[..], "{\"updates\":1,\"ood_n\":50,\"ood_pos\":20,\"ood_ece\":0.05,\"ood_max_group_ece\":0.30,\"ood_auroc\":0.75,\"ood_cal_ok\":true}\n"));
    var cw_tamp = gfork_mem::ConsultantWeights {};
    assert(gfork_mem::sdlc_meta_load_weights(repo[..], cw_tamp) && !cw_tamp.layer_m.ood_cal_ok);
    assert(write_file(wp[..], "{\"updates\":1,\"ood_n\":50,\"ood_pos\":20,\"ood_ece\":0.20,\"ood_max_group_ece\":0.05,\"ood_auroc\":0.75,\"ood_cal_ok\":true}\n"));
    assert(gfork_mem::sdlc_meta_load_weights(repo[..], cw_tamp) && !cw_tamp.layer_m.ood_cal_ok);
    assert(write_file(wp[..], "{\"updates\":1,\"ood_n\":5,\"ood_pos\":2,\"ood_ece\":0.05,\"ood_max_group_ece\":0.05,\"ood_auroc\":0.75,\"ood_cal_ok\":true}\n"));
    assert(gfork_mem::sdlc_meta_load_weights(repo[..], cw_tamp) && !cw_tamp.layer_m.ood_cal_ok);

    // 2d. `sdlc_meta_replay_episodes` MUST also compute `ood_max_group_ece` & enforce `<= 0.18` on `ood_cal_ok`!
    var epd_r: u8[>..] = []; fs::join(epd_r, repo[..], ".gfork/episodes");
    assert(fs::make_dirs(epd_r[..]));
    var cw_rep_cfg = gfork_mem::ConsultantWeights {};
    cw_rep_cfg.layer_m.hp = gfork_mem::MetaHyperParams { lr: 0.05, l2: 0.05, w_bound: 1.0, tau_f: 0.4, feat_mask: 0x04, hp_rev: 1 };
    assert(gfork_mem::sdlc_meta_save_weights(repo[..], cw_rep_cfg));
    var ep_rep: u8[>..] = [];
    for i in 0..40 {
        let is_sec = (i % 2) == 0;
        format(ep_rep, "{\"v\":1,\"ts_ms\":", 2000 + i, ",\"op\":\"verify\",\"req_id\":\"REP-", i,
               "\",\"verdict\":\"", if is_sec { "REJECTED" } else { "VERIFIED" },
               "\",\"cone\":\"", if is_sec { "stdlib/tls_crypto.goose" } else { "src/a.cpp" }, "\"}\n");
    }
    assert(write_file(str(epd_r[..], "/ep_202701.jsonl")[..], ep_rep[..]));
    var rep_out: u8[>..] = [];
    assert(gfork_mem::sdlc_meta_replay_episodes(repo[..], true, rep_out) == 0);
    var cw_rep_after = gfork_mem::ConsultantWeights {};
    assert(gfork_mem::sdlc_meta_load_weights(repo[..], cw_rep_after));
    assert(cw_rep_after.layer_m.ood_max_group_ece > 0.18 && !cw_rep_after.layer_m.ood_cal_ok);

    pass("t2_max_group_ece_and_cal_gate");
}

fn t3_leaderboard_pbase_frozen_w_and_holdout_gate(tmp: const u8[:]) {
    // 3a. EXP-GT3.3: Constant-0.26 dummy on 26%-positive stream MUST NOT earn fake `+46..+54` gain / `Ratchet`/`Graduate`,
    //     and `what_if != ""` MUST give bit-exact identical `brier_k`, `gain_k`, AND `savi_k` (dead `wi_scale=1.15` deleted!).
    var r_lb: u8[>..] = []; fs::join(r_lb, tmp, "t3_lb");
    let _ = fs::remove_tree(r_lb[..]);
    assert(fs::make_dirs(str(r_lb[..], "/.gfork")[..]));
    var hp_hex: u8[>..] = [];
    var hs_hex: u8[>..] = [];
    for i in 0..200 {
        let tk = str("D-", i);
        let y: i64 = if ((fnv1a_64(tk[..]) % 100) as i64) < 26 { 1 } else { 0 };
        assert(gfork_mem::append_episode_root_seal(r_lb[..], "PRE", tk[..], 0.26, 0.26, 0.26, -1, 0, "", hp_hex));
        assert(gfork_mem::append_episode_root_seal(r_lb[..], "POST", tk[..], 0.26, 0.26, 0.26, y, 0, hp_hex[..], hs_hex));
    }
    var ls0 = gfork_mem::LeaderboardSummary {};
    var ls1 = gfork_mem::LeaderboardSummary {};
    gfork_mem::sdlc_leaderboard_compute(r_lb[..], "", ls0);
    gfork_mem::sdlc_leaderboard_compute(r_lb[..], "custom_what_if", ls1);
    assert(ls0.n_post == 200 && ls0.gain_k < 5.0 && ls0.savi_k < 5.0);
    let act_dummy = gfork_mem::sdlc_eval_harness_action(ls0.n_post, ls0.gain_k, ls0.savi_k, ls0.loo_k, ls0.streak_k);
    assert(act_dummy != gfork_mem::HarnessAction.Ratchet && act_dummy != gfork_mem::HarnessAction.Graduate);
    assert(abs(ls0.brier_k - ls1.brier_k) < 1e-12 && abs(ls0.gain_k - ls1.gain_k) < 1e-12 && abs(ls0.savi_k - ls1.savi_k) < 1e-12);

    // 3b. `frozen_w` immutability across holdout `is_teach = true` updates!
    var rows: gfork_mem::EpisodeRow[>..] = [];
    for i in 0..100 {
        var r = gfork_mem::EpisodeRow {
            bpl: 0.5, cnb: 0.4, churn: if i < 40 { 0.9 } else { 0.1 },
            mi: 0.5, gden: 0.4,
            label: if i < 40 { if (i % 2) == 0 { 1 } else { 0 } } else { 1 },
            is_teach: i >= 40,
        };
        r.feats[0] = 0.5; r.feats[2] = r.churn; r.feats[3] = if (i % 2) == 0 { 1.0 } else { 0.0 };
        r.feats[4] = if i >= 40 { 1.0 } else { 0.0 };
        rows.push(r);
    }
    let hp = gfork_mem::MetaHyperParams { lr: 0.35, l2: 0.005, w_bound: 6.0, tau_f: 2.0, feat_mask: 0xFF, hp_rev: 1 };
    var tm_pre = gfork_mem::TacticMetrics {};
    var cw_pre = gfork_mem::ConsultantWeights {};
    gfork_mem::sdlc_meta_eval_tactic(rows[0..40], gfork_opt::META_TACTIC_LINEAR_LOO, hp, tm_pre, cw_pre, true, 0);
    var tm_full = gfork_mem::TacticMetrics {};
    var cw_full = gfork_mem::ConsultantWeights {};
    gfork_mem::sdlc_meta_eval_tactic(rows[..], gfork_opt::META_TACTIC_LINEAR_LOO, hp, tm_full, cw_full, true, 40);
    for d in 0..8 {
        assert(abs(cw_full.crown.anchor_w[d] - cw_pre.crown.w[d]) < 1e-5);
    }
    assert(abs(cw_full.crown.anchor_bias - cw_pre.crown.bias) < 1e-5);
    assert(abs(cw_full.crown.w[4] - cw_full.crown.anchor_w[4]) > 0.10);

    // 3c. Non-vacuous Holdout Brier gate REJECTED path (JSON + plain-text parity + persisted `hp_rev == 3` & `lr == 0.02`):
    //     Regime inversion: tune prefix (0..47) has `cpp => FAIL`, holdout (48..79) flips to `cpp => PASS`;
    //     conservative `prev_cw` (`lr=0.02, hp_rev=3`) beats aggressive tuned `best_hp` on flipped holdout -> REJECTED!
    var r_hg: u8[>..] = []; fs::join(r_hg, tmp, "t3_hgate_rej");
    let _ = fs::remove_tree(r_hg[..]);
    var epd_hg: u8[>..] = []; fs::join(epd_hg, r_hg[..], ".gfork/episodes");
    assert(fs::make_dirs(epd_hg[..]));
    var prev_cw = gfork_mem::ConsultantWeights {};
    prev_cw.updates = 50;
    prev_cw.layer_m.hp = gfork_mem::MetaHyperParams { lr: 0.02, l2: 0.05, w_bound: 1.0, tau_f: 0.4, feat_mask: 0xFF, hp_rev: 3 };
    assert(gfork_mem::sdlc_meta_save_weights(r_hg[..], prev_cw));
    var ep_hg: u8[>..] = [];
    for i in 0..80 {
        let is_cpp = (i % 2) == 0;
        let in_tune = i < 48;
        let fail = if in_tune { is_cpp } else { !is_cpp };
        format(ep_hg, "{\"v\":1,\"ts_ms\":", 1000 + i, ",\"op\":\"verify\",\"req_id\":\"HG-", i,
               "\",\"verdict\":\"", if fail { "REJECTED" } else { "VERIFIED" },
               "\",\"cone\":\"", if is_cpp { "src/a.cpp" } else { "docs/b.md" }, "\"}\n");
    }
    assert(write_file(str(epd_hg[..], "/ep_202701.jsonl")[..], ep_hg[..]));
    var tout_j: u8[>..] = [];
    assert(gfork_mem::sdlc_meta_tune_report(r_hg[..], "", true, tout_j) == 0);
    assert(find_bytes(tout_j[..], "\"holdout_gate\":\"REJECTED\"") >= 0);
    assert(find_bytes(tout_j[..], "\"hp_rev\":3,") >= 0 && find_bytes(tout_j[..], "\"max_group_ece\":") >= 0);
    var cw_after_rej = gfork_mem::ConsultantWeights {};
    assert(gfork_mem::sdlc_meta_load_weights(r_hg[..], cw_after_rej));
    assert(cw_after_rej.layer_m.hp.hp_rev == 3 && abs(cw_after_rej.layer_m.hp.lr - 0.02) < 1e-6);
    // Plain-text branch MUST also print `eff_hp(r3)` and `holdout_gate=REJECTED` (not rejected `best_hp`!)
    var tout_t: u8[>..] = [];
    assert(gfork_mem::sdlc_meta_tune_report(r_hg[..], "", false, tout_t) == 0);
    assert(find_bytes(tout_t[..], "holdout_gate=REJECTED") >= 0 && find_bytes(tout_t[..], "eff_hp(r3):") >= 0);

    // 3d. Non-vacuous Holdout Brier gate ACCEPTED path: stationary `cpp => FAIL` across tune + holdout,
    //     weak `prev_cw` (`lr=0.02, feat_mask=0x03`, `hp_rev=3`) beaten cleanly by tuned `best_hp` -> ACCEPTED (`hp_rev=4`)!
    var r_acc: u8[>..] = []; fs::join(r_acc, tmp, "t3_hgate_acc");
    let _ = fs::remove_tree(r_acc[..]);
    var epd_acc: u8[>..] = []; fs::join(epd_acc, r_acc[..], ".gfork/episodes");
    assert(fs::make_dirs(epd_acc[..]));
    var weak_cw = gfork_mem::ConsultantWeights {};
    weak_cw.updates = 50;
    weak_cw.layer_m.hp = gfork_mem::MetaHyperParams { lr: 0.02, l2: 0.05, w_bound: 1.0, tau_f: 0.4, feat_mask: 0x03, hp_rev: 3 };
    assert(gfork_mem::sdlc_meta_save_weights(r_acc[..], weak_cw));
    var ep_acc: u8[>..] = [];
    for i in 0..80 {
        let is_cpp = (i % 2) == 0;
        format(ep_acc, "{\"v\":1,\"ts_ms\":", 1500 + i, ",\"op\":\"verify\",\"req_id\":\"ACC-", i,
               "\",\"verdict\":\"", if is_cpp { "REJECTED" } else { "VERIFIED" },
               "\",\"cone\":\"", if is_cpp { "src/a.cpp" } else { "docs/b.md" }, "\"}\n");
    }
    assert(write_file(str(epd_acc[..], "/ep_202701.jsonl")[..], ep_acc[..]));
    var tout_acc: u8[>..] = [];
    assert(gfork_mem::sdlc_meta_tune_report(r_acc[..], "", true, tout_acc) == 0);
    assert(find_bytes(tout_acc[..], "\"holdout_gate\":\"ACCEPTED\"") >= 0 && find_bytes(tout_acc[..], "\"hp_rev\":4,") >= 0);

    // 3e. Direct fail-closed boundary tests for `sdlc_meta_holdout_accept` (kills M5 `!grp_regressed` mutant!)
    //     and `sdlc_meta_cal_ok` (kills B1 `max_group_ece <= 0.18` mutant!) + end-to-end `tune_report` `cal_ok=false`!
    let nan_h = 0.0 / 0.0;
    assert(!gfork_mem::sdlc_meta_holdout_accept(0.20, 0.10, 0.18, 0.22)); // Brier improves, but max_group_ece breaches 0.18!
    assert(!gfork_mem::sdlc_meta_holdout_accept(0.20, 0.22, 0.18, 0.26)); // ref > 0.18 and candidate worsens further!
    assert(gfork_mem::sdlc_meta_holdout_accept(0.20, 0.25, 0.18, 0.20));  // ref > 0.18, candidate improves both Brier & grp_ece!
    assert(gfork_mem::sdlc_meta_holdout_accept(0.20, 0.10, 0.18, 0.15));  // clean accept!
    assert(!gfork_mem::sdlc_meta_holdout_accept(0.20, 0.10, 0.22, 0.10)); // Brier regressed!
    assert(!gfork_mem::sdlc_meta_holdout_accept(0.20, 0.10, 0.18, nan_h));
    assert(!gfork_mem::sdlc_meta_holdout_accept(0.20, 0.10, nan_h, 0.10));
    assert(gfork_mem::sdlc_meta_cal_ok(20, 0.12, 0.18, 0.55));
    assert(!gfork_mem::sdlc_meta_cal_ok(20, 0.12, 0.19, 0.80)); // max_group_ece breach!
    assert(!gfork_mem::sdlc_meta_cal_ok(20, 0.13, 0.05, 0.80)); // ece breach!
    assert(!gfork_mem::sdlc_meta_cal_ok(19, 0.05, 0.05, 0.80)); // n < 20!
    assert(!gfork_mem::sdlc_meta_cal_ok(50, 0.05, 0.05, 0.54)); // auroc < 0.55!
    // End-to-end `tune_report` persisted `ood_cal_ok`: on flipped-regime `r_hg`, `max_group_ece > 0.18` -> `cal_ok=false`!
    assert(cw_after_rej.layer_m.ood_max_group_ece > 0.18 && !cw_after_rej.layer_m.ood_cal_ok);

    pass("t3_leaderboard_pbase_frozen_w_and_holdout_gate");
}

fn t4_strategic_opacity_causal_attr_mask() {
    var cw = gfork_mem::ConsultantWeights {};
    // Give gameable non-causal proxies `bpl` (0) & `cnb` (1) HUGE weights (3.0), while causal bits 2..7 are positive!
    cw.crown.w = [3.0, 3.0, 0.55, 0.45, 0.65, 0.70, 0.75, 0.80];
    cw.kolmo.w_bpl = 3.0;
    cw.kolmo.w_cnb = 3.0;
    cw.metait.w_gden = 3.0;
    cw.layer_m.hp.feat_mask = 0xFF;

    var adv1: u8[>..] = [];
    gfork_mem::sdlc_meta_format_advisory(cw, "T-OPQ-1", "src/a.cpp,stdlib/tls_crypto.goose", 0, 0, adv1);
    assert(find_bytes(adv1[..], "attr=+sec(") >= 0 && find_bytes(adv1[..], "+cpp(") >= 0);
    assert(find_bytes(adv1[..], "bpl(") < 0 && find_bytes(adv1[..], "cnb(") < 0 && find_bytes(adv1[..], "gden(") < 0);

    // Pure docs cone with 0 causal features MUST emit `attr=base` (NEVER leak `bpl`/`cnb`/`gden`!)
    // while CROWN `C=` AND `risk=` BOTH stay boosted above 50% (kills applying `CAUSAL_ATTR_MASK` to `fmask`!)
    var adv2: u8[>..] = [];
    gfork_mem::sdlc_meta_format_advisory(cw, "T-OPQ-2", "docs/plain.md", 0, 0, adv2);
    assert(find_bytes(adv2[..], "attr=base ") >= 0);
    assert(find_bytes(adv2[..], "bpl(") < 0 && find_bytes(adv2[..], "cnb(") < 0 && find_bytes(adv2[..], "gden(") < 0);
    assert(find_bytes(adv2[..], "risk=50%") < 0 && find_bytes(adv2[..], "C=50%") < 0);

    // Verify all other causal bits (`churn`, `tla`, `gpu`, `prior_fail`) ARE NOT masked out (kills narrowing `0xFC`!)
    var adv3: u8[>..] = [];
    gfork_mem::sdlc_meta_format_advisory(cw, "T-OPQ-3", "docs/design/a.tla,src/gpu_vk.cpp", 2, 2, adv3);
    assert(find_bytes(adv3[..], "bpl(") < 0 && find_bytes(adv3[..], "cnb(") < 0);
    assert(find_bytes(adv3[..], "prior_fail(") >= 0 || find_bytes(adv3[..], "churn(") >= 0);
    var adv4: u8[>..] = [];
    cw.crown.w = [3.0, 3.0, 0.0, 0.0, 0.0, 0.90, 0.85, 0.0];
    gfork_mem::sdlc_meta_format_advisory(cw, "T-OPQ-4", "docs/design/a.tla,stdlib/gpu.goose", 0, 0, adv4);
    assert(find_bytes(adv4[..], "+tla(") >= 0 && find_bytes(adv4[..], "+gpu(") >= 0);

    pass("t4_strategic_opacity_causal_attr_mask");
}

fn t5_decide_dtaci_and_shadow_audit_deadlock_break() {
    // 1. Fail-closed uninitialized handle + NaN `aci_tau` guard + `crc_alpha`-scaled warmup!
    var uninit = gfork_decide::DecideHandle {};
    assert(gfork_decide::effective_threshold(uninit) > 1.0);

    let cfg0 = gfork_decide::DecideConfig {};
    var dec = gfork_decide::DecideHandle {};
    dec.shadow_rate = -0.5; // invalid negative rate MUST reset to default `0.02` on init!
    gfork_decide::init_from_config(dec, cfg0);
    defer gfork_decide::close(dec);
    assert(abs(dec.shadow_rate - 0.02) < 1e-9);
    // `aci_tau = NaN` MUST fail closed to `1.01`!
    let saved_tau = dec.aci_tau;
    dec.aci_tau = 0.0 / 0.0;
    assert(gfork_decide::effective_threshold(dec) > 1.0);
    dec.aci_tau = saved_tau;

    // Warmup (`dtaci.n == 5 < 20`) MUST remain >= `crc_threshold(dec.crc)`!
    for _ in 0..5 { let _ = gfork_decide::calibrate_observe(dec, 0.50, 0.0); }
    assert(dec.dtaci.n == 5 && gfork_decide::effective_threshold(dec) >= gfork_opt::crc_threshold(dec.crc));

    // Tighter `crc_alpha = 0.01` scales warmup to `100` (so at `n = 25`, CRC floor still holds!)
    var dec_a01 = gfork_decide::DecideHandle {};
    var cfg_a01 = gfork_decide::DecideConfig { crc_alpha: 0.01 };
    gfork_decide::init_from_config(dec_a01, cfg_a01);
    defer gfork_decide::close(dec_a01);
    for _ in 0..25 { let _ = gfork_decide::calibrate_observe(dec_a01, 0.50, 0.0); }
    assert(gfork_decide::effective_threshold(dec_a01) >= gfork_opt::crc_threshold(dec_a01.crc));

    let prompt: const u8[:] = "classify_tx_risk_v1";
    let lo_b = float_text::f64_to_bits(0.0);
    let hi_b = float_text::f64_to_bits(1.0);
    assert(gfork_decide::cache_seed(dec, gfork_decide::TAG_NOUL, prompt, "{\"answer\":true,\"confidence\":0.92}"));
    assert(gfork_decide::cache_seed_full(dec, gfork_decide::TAG_CHOICE, 4, 0, prompt, "{\"choice\":2,\"confidence\":0.92}"));
    assert(gfork_decide::cache_seed_full(dec, gfork_decide::TAG_SCORE, lo_b, hi_b, prompt, "{\"score\":0.75,\"confidence\":0.92}"));

    // 2. Finish warmup to 25 clean observations -> `effective_threshold <= 0.55` and decisions accept!
    for _ in 0..20 { let _ = gfork_decide::calibrate_observe(dec, 0.50, 0.0); }
    assert(gfork_decide::effective_threshold(dec) <= 0.55);
    let d_warm = gfork_decide::decide_noul(dec, prompt, false);
    assert(!d_warm.abstained && d_warm.value);

    // 3. Abrupt 40-step burst (`loss = 1.0`) -> 5-expert DtACI rapidly spikes `effective_threshold` above 0.95
    //    within <= 12 steps AND stays pinned near 1.01 without boundary-collision downward relaxation!
    var burst_breaches: i64 = 0;
    for step in 0..40 {
        let d = gfork_decide::decide_noul(dec, prompt, false);
        if !d.abstained { burst_breaches += 1; }
        let tau_now = gfork_decide::calibrate_observe(dec, 0.92, 1.0);
        if step >= 20 { assert(tau_now >= 0.99); } // no downward relaxation during active 100% error storm!
    }
    assert(burst_breaches <= 12);
    assert(gfork_decide::effective_threshold(dec) > 0.99);

    // 4. Verify `decide_choice` & `decide_score` ALSO emit `abstained && shadow_audited` when locked!
    var ch_sa: i64 = 0;
    var sc_sa: i64 = 0;
    for _ in 0..300 {
        let dc = gfork_decide::decide_choice(dec, prompt, 4, 0);
        assert(dc.abstained);
        if dc.shadow_audited { ch_sa += 1; }
        let ds = gfork_decide::decide_score(dec, prompt, 0.0, 1.0, 0.0);
        assert(ds.abstained);
        if ds.shadow_audited { sc_sa += 1; }
    }
    assert(ch_sa > 0 && sc_sa > 0);

    // 5. 500-step clean recovery under selective-label abstention + 2% BLAKE3 PRF shadow audit breaks deadlock!
    var recovered_accepts: i64 = 0;
    for _ in 0..500 {
        let d = gfork_decide::decide_noul(dec, prompt, false);
        if !d.abstained {
            recovered_accepts += 1;
            let _ = gfork_decide::calibrate_observe(dec, d.confidence, 0.0);
        } else if d.shadow_audited {
            let _ = gfork_decide::calibrate_observe(dec, d.confidence, 0.0);
        }
    }
    assert(dec.shadow_audits > 0 && recovered_accepts > 50);
    assert(gfork_decide::effective_threshold(dec) < 0.90);

    // 6. Single-NaN resilience (kills `|| -> &&`!): neither `(0.5, NaN)` nor `(NaN, 0.0)` mutates `dtaci.n` or `aci_tau`!
    let nan_v = 0.0 / 0.0;
    let n_before = dec.dtaci.n;
    let tau_before = dec.aci_tau;
    let _ = gfork_decide::calibrate_observe(dec, 0.5, nan_v);
    let _ = gfork_decide::calibrate_observe(dec, nan_v, 0.0);
    assert(dec.dtaci.n == n_before && abs(dec.aci_tau - tau_before) < 1e-12);
    assert(is_finite(dec.aci_tau) && is_finite(dec.dtaci.cur_q));

    // 7. `shadow_rate = 0.0` disables shadow audits; `!ok` closed handle with `shadow_rate = 1.0` NEVER audits!
    dec.shadow_rate = 0.0;
    let sa_before_zero = dec.shadow_audits;
    for _ in 0..100 { let _ = gfork_decide::calibrate_observe(dec, 0.99, 1.0); }
    for _ in 0..50 {
        let dz = gfork_decide::decide_noul(dec, prompt, false);
        assert(dz.abstained && !dz.shadow_audited);
    }
    assert(dec.shadow_audits == sa_before_zero);

    var dec_closed = gfork_decide::DecideHandle {};
    gfork_decide::init_from_config(dec_closed, cfg0);
    dec_closed.shadow_rate = 1.0;
    gfork_decide::close(dec_closed);
    let dn_c = gfork_decide::decide_noul(dec_closed, prompt, false);
    let dc_c = gfork_decide::decide_choice(dec_closed, prompt, 4, 0);
    let ds_c = gfork_decide::decide_score(dec_closed, prompt, 0.0, 1.0, 0.0);
    assert(dn_c.abstained && !dn_c.shadow_audited && !dc_c.shadow_audited && !ds_c.shadow_audited && dec_closed.shadow_audits == 0);

    pass("t5_decide_dtaci_and_shadow_audit_deadlock_break");
}

fn t6_cascade_stratified_prf_shadow_audit() {
    let dim: i64 = 64;
    let nc: i64 = 16;
    var cents: f32[>..] = [];
    cents.resize(nc * dim, 0.0);
    for c in 0..nc {
        cents[c * dim + (c * 4)] = 8.0;
        cents[c * dim + (c * 4 + 1)] = 4.0;
    }
    var idx = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(idx, dim, cents[..], 1));
    var v: f32[64] = [0.0; 64];
    var doc_id: u32 = 1;
    for c in 0..nc {
        for j in 0..16 {
            for d in 0..dim { v[d] = cents[c * dim + d]; }
            v[(j % dim)] += 0.05 * (j % 7);
            assert(gfork_search::upsert_doc(idx, doc_id, 1, v[..]));
            doc_id += 1;
        }
    }
    var masks: gfork_search::MorselMask[>..] = [];
    let empty_a: gfork_search::MorselMask[0] = [];
    let mcnt = gfork_search::build_tenant_morsel_masks(idx, 1, empty_a[..], false, masks);

    // 1. Run 100 queries across 10 blocks of 10 with seed A, seed A clone (determinism!), and seed B (independence!):
    var sc_a = gfork_opt::SearchCascade {};
    var sc_a2 = gfork_opt::SearchCascade {};
    var sc_b = gfork_opt::SearchCascade {};
    assert(gfork_opt::search_cascade_init(sc_a, 0.10, 1, 10, 0x1111222233334444));
    assert(gfork_opt::search_cascade_init(sc_a2, 0.10, 1, 10, 0x1111222233334444));
    assert(gfork_opt::search_cascade_init(sc_b, 0.10, 1, 10, 0x9999888877776666));
    var hits: gfork_search::SearchHit[>..] = [];
    var offs_a: i64[>..] = [];
    var offs_a2: i64[>..] = [];
    var offs_b: i64[>..] = [];
    var blk_cnt_a: i64[10] = [0; 10];
    for q in 0..100 {
        let c = q % nc;
        for d in 0..dim { v[d] = cents[c * dim + d]; }
        v[(q % dim)] += 0.02;
        let prev_a = sc_a.audits;
        let _ = gfork_opt::search_cascade_query(sc_a, idx, 1, v[..], masks[..], mcnt, 5, 8, 16, hits);
        if sc_a.audits > prev_a { offs_a.push(q % 10); blk_cnt_a[q / 10] += 1; }
        let prev_a2 = sc_a2.audits;
        let _ = gfork_opt::search_cascade_query(sc_a2, idx, 1, v[..], masks[..], mcnt, 5, 8, 16, hits);
        if sc_a2.audits > prev_a2 { offs_a2.push(q % 10); }
        let prev_b = sc_b.audits;
        let _ = gfork_opt::search_cascade_query(sc_b, idx, 1, v[..], masks[..], mcnt, 5, 8, 16, hits);
        if sc_b.audits > prev_b { offs_b.push(q % 10); }
    }
    // Strict per-block stratification (1 audit in EVERY block `0..10`) + exact same-seed determinism!
    assert(sc_a.audits == 10 && offs_a.len == 10 && offs_a2.len == 10 && sc_b.audits == 10 && offs_b.len == 10);
    for b in 0..10 { assert(blk_cnt_a[b] == 1 && offs_a[b] == offs_a2[b]); }
    var seen_mask: u32 = 0;
    var diff_cnt: i64 = 0;
    for k in 0..10 {
        seen_mask |= (1 as u32) << (offs_a[k] as! u32);
        if offs_a[k] != offs_b[k] { diff_cnt += 1; }
    }
    var distinct: i64 = 0;
    for b in 0..10 { if (seen_mask & ((1 as u32) << (b as! u32))) != 0 { distinct += 1; } }
    assert(distinct >= 3 && diff_cnt >= 3);

    // 2. `audit_every = 0` clamped safely to `1` (5/5 audits, no div-by-zero!) + runtime `audit_every = 0` + mid-block shrink!
    var sc_0 = gfork_opt::SearchCascade {};
    assert(gfork_opt::search_cascade_init(sc_0, 0.10, 1, 0, 42));
    for _ in 0..5 {
        let _ = gfork_opt::search_cascade_query(sc_0, idx, 1, v[..], masks[..], mcnt, 5, 8, 16, hits);
    }
    assert(sc_0.audits == 5);
    sc_0.audit_every = 0; // runtime zero clamp guard (no div-by-zero!)
    let _ = gfork_opt::search_cascade_query(sc_0, idx, 1, v[..], masks[..], mcnt, 5, 8, 16, hits);
    assert(sc_0.audits == 6);
    var sc_sh = gfork_opt::SearchCascade {};
    assert(gfork_opt::search_cascade_init(sc_sh, 0.10, 1, 10, 77));
    let _ = gfork_opt::search_cascade_query(sc_sh, idx, 1, v[..], masks[..], mcnt, 5, 8, 16, hits);
    sc_sh.block_pick = 9; // force out-of-range pick relative to shrunk block size 2
    sc_sh.audit_every = 2;
    let au_sh0 = sc_sh.audits;
    let _ = gfork_opt::search_cascade_query(sc_sh, idx, 1, v[..], masks[..], mcnt, 5, 8, 16, hits);
    assert(sc_sh.block_pick >= 0 && sc_sh.block_pick < 2); // re-picked immediately in same block 0!
    let _ = gfork_opt::search_cascade_query(sc_sh, idx, 1, v[..], masks[..], mcnt, 5, 8, 16, hits);
    let _ = gfork_opt::search_cascade_query(sc_sh, idx, 1, v[..], masks[..], mcnt, 5, 8, 16, hits);
    assert(sc_sh.audits > au_sh0);

    // 3. 1-cluster `exact_bypass == true` with `audit_every = 1` MUST perform 0 shadow audits!
    var idx_ex = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(idx_ex, dim, cents[0..dim], 1));
    for j in 0..12 {
        for d in 0..dim { v[d] = cents[d]; }
        v[j] += 0.05;
        assert(gfork_search::upsert_doc(idx_ex, (j + 1) as! u32, 1, v[..]));
    }
    var masks_ex: gfork_search::MorselMask[>..] = [];
    let mcnt_ex = gfork_search::build_tenant_morsel_masks(idx_ex, 1, empty_a[..], false, masks_ex);
    var sc_ex = gfork_opt::SearchCascade {};
    assert(gfork_opt::search_cascade_init(sc_ex, 0.10, 1, 1, 99));
    for _ in 0..10 {
        let bypass = gfork_opt::search_cascade_query(sc_ex, idx_ex, 1, v[..], masks_ex[..], mcnt_ex, 5, 1, 16, hits);
        assert(bypass);
    }
    assert(sc_ex.audits == 0);

    pass("t6_cascade_stratified_prf_shadow_audit");
}

fn main() {
    var tmp: u8[>..] = [];
    format(tmp, temp_dir(), "/gfork_p54a_perf_dtaci_", pid(), "_", clock_ns());
    assert(fs::make_dirs(tmp[..]));
    defer { let _ = fs::remove_tree(tmp[..]); }

    t1_performative_pre_interv_and_ips(tmp[..]);
    t2_max_group_ece_and_cal_gate(tmp[..]);
    t3_leaderboard_pbase_frozen_w_and_holdout_gate(tmp[..]);
    t4_strategic_opacity_causal_attr_mask();
    t5_decide_dtaci_and_shadow_audit_deadlock_break();
    t6_cascade_stratified_prf_shadow_audit();
    print("ALL 6/6 54A-META-PERFORMATIVE-MULTICAL-DTACI CHECKS PASSED!\n");
}
