// Track 54B (`54B-META-TUNER`) End-to-End Verification Suite:
//   T1: Live Learning Bug #1 — `PRE`/`POST` seal deduplication (`verify` + `merge` -> 1 update; rework re-claim -> 2nd update)
//   T2: Live Learning Bug #2 — Real negative/hard labels (`REJECTED`, `FRICTION`, `DROP`/`KILL`, chronological git `Y_fix3`)
//   T3: Live Learning Bug #3 — Tier-3 `c_teach` + `anchor_w` persistence, unfrozen `m_mi`/`m_gden`/`m_bias` & `c_bias`
//   T4: `MagSaviTest` anytime-valid magnitude-only e-process (immune to imbalanced sign-gaming)
//   T5: 5-Tactic `MetaVilleSwitch` (`VilleFrustrationStop` + `TabuSet`) + Architecture Ratchet + regime-shift revival
//   T6: `MetaMoboTuner` (MF-MOBO + SepCmaEs + DroHedge) + all 5 executable tactics + concise non-blocking advisory
import std, os, fs;
import gfork_opt, gfork_mem.sdlc, gfork_mem.sdlc_meta;

fn pass(name: const u8[:]) { print("  PASS: ", name); }

fn count_lines(s: const u8[:]) -> i64 {
    var n: i64 = 0;
    for b in s { if b == '\n' { n += 1; } }
    return n;
}

fn t1_dedup_pre_post_seals(tmp_dir: const u8[:]) {
    var r: u8[>..] = [];
    fs::join(r, tmp_dir, "t1_dedup");
    let _ = fs::remove_tree(r[..]);
    let _ = fs::make_dirs(r[..]);
    var rpath: u8[>..] = [];
    fs::join(rpath, r[..], ".gfork/episodes.roots.jsonl");
    var raw_seals: u8[>..] = [];

    // 1. Two PRE calls (`claim` + `submit`) must collapse to 1 PRE seal line on disk with identical hash!
    var p1: u8[>..] = [];
    var p2: u8[>..] = [];
    assert(gfork_mem::sdlc_meta_seal_pre(r[..], "TK-1", "src/foo.cpp", 0, 0, p1));
    assert(gfork_mem::sdlc_meta_seal_pre(r[..], "TK-1", "src/foo.cpp", 0, 0, p2));
    assert(p1.len == 64 && p1[..] == p2[..]);
    assert(read_file(rpath[..], raw_seals) && count_lines(raw_seals[..]) == 1);

    // 2. Two POST calls (`verify --pass` + `merge`) for same ticket & outcome=0 must deduplicate to 1 update & 2 total lines!
    var s1: u8[>..] = [];
    var s2: u8[>..] = [];
    assert(gfork_mem::sdlc_meta_settle_post(r[..], "TK-1", "src/foo.cpp", 0, 0, 0, 0, false, s1));
    assert(gfork_mem::sdlc_meta_settle_post(r[..], "TK-1", "src/foo.cpp", 0, 0, 0, 0, false, s2));
    assert(s1.len == 64 && s1[..] == s2[..]);
    raw_seals.clear();
    assert(read_file(rpath[..], raw_seals) && count_lines(raw_seals[..]) == 2);

    var cw = gfork_mem::ConsultantWeights {};
    assert(gfork_mem::sdlc_meta_load_weights(r[..], cw));
    assert(cw.updates == 1);
    var ls = gfork_mem::LeaderboardSummary {};
    gfork_mem::sdlc_leaderboard_compute(r[..], "", ls);
    assert(ls.n_pre == 1 && ls.n_post == 1);

    // 3. Rework cycle: TK-2 fails (`outcome=1`), re-claims (new PRE!), then passes (`outcome=0`) -> 2 distinct settled seals!
    var p3: u8[>..] = []; var s3: u8[>..] = [];
    var p4: u8[>..] = []; var s4: u8[>..] = [];
    assert(gfork_mem::sdlc_meta_seal_pre(r[..], "TK-2", "stdlib/http.goose", 0, 0, p3));
    assert(gfork_mem::sdlc_meta_settle_post(r[..], "TK-2", "stdlib/http.goose", 0, 0, 1, gfork_mem::BLAME_MUTANT, false, s3));
    assert(gfork_mem::sdlc_meta_seal_pre(r[..], "TK-2", "stdlib/http.goose", 1, 0, p4));
    assert(p4[..] != p3[..]);
    assert(gfork_mem::sdlc_meta_settle_post(r[..], "TK-2", "stdlib/http.goose", 1, 0, 0, 0, false, s4));
    assert(s4[..] != s3[..]);
    assert(gfork_mem::sdlc_meta_load_weights(r[..], cw) && cw.updates == 3);
    gfork_mem::sdlc_leaderboard_compute(r[..], "", ls);
    assert(ls.n_pre == 3 && ls.n_post == 3);

    pass("t1_dedup_pre_post_seals");
}

fn t2_negative_labels_and_git_yfix3(tmp_dir: const u8[:]) {
    var r: u8[>..] = [];
    fs::join(r, tmp_dir, "t2_neg");
    let _ = fs::remove_tree(r[..]);
    var epd: u8[>..] = []; fs::join(epd, r[..], ".gfork/episodes");
    assert(fs::make_dirs(epd[..]));

    // Synthetic chronological episodes mixing clean passes, verify+merge dupes, drop, friction, apply:FAIL, charter teach
    var epf: u8[>..] = []; fs::join(epf, epd[..], "ep_202612.jsonl");
    assert(write_file(epf[..],
        "{\"v\":1,\"ts_ms\":1,\"op\":\"charter\",\"req_id\":\"charter:main\",\"stage\":\"charter\",\"verdict\":\"set\",\"steer_tier\":3}\n{\"v\":1,\"ts_ms\":2,\"op\":\"verify\",\"req_id\":\"A-1\",\"stage\":\"53C\",\"verdict\":\"VERIFIED\",\"steer_tier\":0}\n{\"v\":1,\"ts_ms\":3,\"op\":\"merge\",\"req_id\":\"A-1\",\"stage\":\"53C\",\"verdict\":\"MERGED\",\"steer_tier\":0}\n{\"v\":1,\"ts_ms\":4,\"op\":\"drop\",\"req_id\":\"B-1\",\"stage\":\"drop\",\"verdict\":\"DROPPED\",\"steer_tier\":3,\"teach_tag\":\"perf\"}\n{\"v\":1,\"ts_ms\":5,\"op\":\"apply\",\"req_id\":\"C-1\",\"stage\":\"fold\",\"verdict\":\"FAIL\",\"steer_tier\":3}\n{\"v\":1,\"ts_ms\":6,\"op\":\"friction\",\"req_id\":\"A-2\",\"stage\":\"53C\",\"verdict\":\"PROPOSED\",\"steer_tier\":0}\n"));

    var rows: gfork_mem::EpisodeRow[>..] = [];
    var n_dedup: i64 = 0; var n_ct: i64 = 0; var n_tt: i64 = 0;
    let n_live = gfork_mem::sdlc_meta_load_live_episodes(r[..], rows, n_dedup, n_ct, n_tt);
    assert(n_live == 4 && n_dedup == 1 && n_ct == 1 && n_tt == 3);
    var n_pos: i64 = 0;
    for row in rows { if row.label != 0 { n_pos += 1; } }
    assert(n_pos == 3); // drop + apply:FAIL + friction!

    // Chronological git history with fixup + Y_fix3 follow-up edit within <=3 commits (`54A-0-META-SIGNAL`: 3-step delayed fix_ema, no prior_touches!)
    var gtsv: u8[>..] = []; fs::join(gtsv, r[..], "git.tsv");
    assert(write_file(gtsv[..],
        "COMMIT\taaa1\t100\tfeat: add parser\n50\t2\tsrc/parser.cpp\nCOMMIT\taaa2\t101\tfeat: clean docs\n10\t1\tdocs/readme.md\nCOMMIT\taaa3\t102\tfix: parser crash on empty\n5\t3\tsrc/parser.cpp\nCOMMIT\taaa4\t103\tfeat: new stdlib helper\n20\t0\tstdlib/math.goose\nCOMMIT\taaa5\t104\tfeat: touch parser again\n12\t4\tsrc/parser.cpp\n"));
    var git_rows: gfork_mem::EpisodeRow[>..] = [];
    let ng = gfork_mem::sdlc_meta_load_git_episodes(gtsv[..], 0, git_rows);
    assert(ng == 5);
    // Commit 0 touched src/parser.cpp which got fixed in commit 2 (<=3 commits) -> Y_fix3=1!
    // Commit 1 touched docs/readme.md only -> 0; Commit 2 is fixup -> 1; Commit 3 & 4 clean -> 0.
    assert(git_rows[0].label == 1 && git_rows[1].label == 0 && git_rows[2].label == 1 && git_rows[3].label == 0 && git_rows[4].label == 0);
    // Strict 0-lookahead 3-step delayed fix_ema (no prior_touches!): commit 0 & 2 have churn==0.0 (window not yet closed!),
    // commit 4 (i>=4) sees commit 0's revealed Y_fix3=1 on src/parser.cpp -> churn > 0.0!
    assert(git_rows[0].churn == 0.0 && git_rows[2].churn == 0.0 && git_rows[4].churn > 0.0);

    pass("t2_negative_labels_and_git_yfix3");
}

fn t3_unfrozen_weights_and_teach_anchors(tmp_dir: const u8[:]) {
    var r: u8[>..] = [];
    fs::join(r, tmp_dir, "t3_unfreeze");
    let _ = fs::remove_tree(r[..]);
    let _ = fs::make_dirs(r[..]);

    // 1. MetaIt8B is unfrozen: negative updates can cross below 0.05 AND bias absorbs base-rate drift!
    var mi = gfork_mem::MetaIt8B {};
    let b0 = mi.bias;
    for _ in 0..30 { gfork_mem::meta_it_apply_update(mi, 0.9, 0.8, 0.0, 0.25, 0.001, 6.0); }
    assert(mi.bias < b0 - 0.5);
    assert(mi.w_mi < 0.05 || mi.w_gden < 0.05); // proves premature 0.05 floor is gone!

    // 2. SiliconCrown68B updates BOTH bias (previously frozen at -0.25!) and anchor_w on Tier-3 teach!
    var sc = gfork_mem::SiliconCrown68B {};
    let cb0 = sc.bias;
    let a0 = sc.anchor_w[0];
    let f: f64[8] = [1.0, 0.5, 0.8, 1.0, 0.0, 0.0, 0.0, 0.6];
    for _ in 0..10 { gfork_mem::silicon_crown_apply_teach(sc, f, 1.0, 0.25, true, 0.001, 6.0, 0xFF); }
    assert(sc.teach_count == 10);
    assert(sc.bias > cb0 + 0.1);
    assert(abs(sc.anchor_w[0] - a0) > 0.01); // human teach gently advances CROWN anchor!

    // 3. Round-trip persistence of extended `consultants_state.json` (c_anchor_w, m_bias, hp_*, ood_*)
    var cw = gfork_mem::ConsultantWeights {};
    cw.crown = sc;
    cw.metait = mi;
    cw.updates = 40;
    cw.layer_m.hp.lr = 0.22;
    cw.layer_m.hp.l2 = 0.008;
    cw.layer_m.hp.w_bound = 7.5;
    cw.layer_m.hp.tau_f = 1.65;
    cw.layer_m.hp.ville_alpha = 0.08;
    cw.layer_m.hp.ville_min_stalls = 14;
    cw.layer_m.hp.feat_mask = 0xF5;
    cw.layer_m.hp.hp_rev = 4;
    cw.layer_m.active_tactic = gfork_opt::META_TACTIC_RFF_GP_MDL;
    cw.layer_m.ood_n = 250;
    cw.layer_m.ood_pos = 55;
    cw.layer_m.ood_auroc = 0.74;
    cw.layer_m.ood_brier = 0.15;
    cw.layer_m.ood_ece = 0.04;
    cw.layer_m.ood_cal_ok = true;
    assert(gfork_mem::sdlc_meta_save_weights(r[..], cw));

    var cw2 = gfork_mem::ConsultantWeights {};
    assert(gfork_mem::sdlc_meta_load_weights(r[..], cw2));
    assert(cw2.updates == 40 && cw2.crown.teach_count == 10);
    assert(abs(cw2.crown.anchor_w[0] - sc.anchor_w[0]) < 1e-5);
    assert(abs(cw2.metait.bias - mi.bias) < 1e-5);
    assert(abs(cw2.layer_m.hp.tau_f - 1.65) < 1e-5);
    assert(abs(cw2.layer_m.hp.ville_alpha - 0.08) < 1e-5 && cw2.layer_m.hp.ville_min_stalls == 14);
    assert(cw2.layer_m.hp.hp_rev == 4 && cw2.layer_m.hp.feat_mask == 0xF5);
    assert(cw2.layer_m.active_tactic == gfork_opt::META_TACTIC_RFF_GP_MDL && cw2.layer_m.ood_cal_ok);

    // 4. Fail-closed load on out-of-range `hp_*` / `active_tactic` / `ood_pos > ood_n`!
    var bad_r: u8[>..] = []; fs::join(bad_r, r[..], "bad_hp");
    var bad_ld: u8[>..] = []; fs::join(bad_ld, bad_r[..], ".gfork/local");
    assert(fs::make_dirs(bad_ld[..]));
    var bad_p: u8[>..] = []; fs::join(bad_p, bad_ld[..], "consultants_state.json");
    assert(write_file(bad_p[..], "{\"updates\":1,\"active_tactic\":9,\"ood_n\":5,\"ood_pos\":9}\n"));
    var cw_bad = gfork_mem::ConsultantWeights {};
    assert(!gfork_mem::sdlc_meta_load_weights(bad_r[..], cw_bad) && cw_bad.updates == 0);

    pass("t3_unfrozen_weights_and_teach_anchors");
}

fn t4_mag_savi_soundness() {
    // Imbalanced rare-bug stream where cand is slightly better on 90% negatives (-0.01) but catastrophic on 10% positives (+0.50):
    // True expected loss diff is negative (-0.041/step) -> MagSaviW MUST NOT falsely reject (stays <= 1.5)!
    var ms_bad = gfork_opt::mag_savi_init(0.05);
    for i in 0..200 {
        if (i % 10) == 0 { let _ = gfork_opt::mag_savi_update(ms_bad, 0.70, 0.20, 1.0); }
        else { let _ = gfork_opt::mag_savi_update(ms_bad, 0.09, 0.10, 1.0); }
    }
    assert(!ms_bad.rejected && gfork_opt::mag_savi_wealth(ms_bad) < 2.0);

    // Rare catastrophic BCE failure (`3%` bug rate, `p=1e-4` on `y=1` -> 13.29 bits vs 3.32 base):
    // True expected bit gain is negative (-0.166 bits/step) -> MUST NOT falsely reject H0 under `BCE_MAX_DIFF_BITS=13.3`!
    var ms_bce = gfork_opt::mag_savi_init(0.05);
    let lc_cat = gfork_mem::bce_bits(1e-4, 1.0);
    let lb_cat = gfork_mem::bce_bits(0.10, 1.0);
    let lc_ok = gfork_mem::bce_bits(0.01, 0.0);
    let lb_ok = gfork_mem::bce_bits(0.10, 0.0);
    for i in 0..600 {
        if (i % 33) == 0 { let _ = gfork_opt::mag_savi_update(ms_bce, lc_cat, lb_cat, gfork_mem::BCE_MAX_DIFF_BITS); }
        else { let _ = gfork_opt::mag_savi_update(ms_bce, lc_ok, lb_ok, gfork_mem::BCE_MAX_DIFF_BITS); }
    }
    assert(!ms_bce.rejected && gfork_opt::mag_savi_wealth(ms_bce) < 2.0);

    // Genuinely superior predictor (0.15 lower bit loss per step) -> crosses 1/alpha = 20 quickly!
    var ms_good = gfork_opt::mag_savi_init(0.05);
    for _ in 0..80 { let _ = gfork_opt::mag_savi_update(ms_good, 0.35, 0.55, 1.0); }
    assert(ms_good.rejected && gfork_opt::mag_savi_wealth(ms_good) >= 20.0);

    pass("t4_mag_savi_soundness");
}

fn t5_ville_switch_ladder_and_revival() {
    var sw = gfork_opt::MetaVilleSwitch {};
    var tabu = gfork_opt::TabuSet {};
    gfork_opt::meta_switch_init(sw, tabu, 0.05, 4, 0x1111);
    assert(sw.active == gfork_opt::META_TACTIC_LINEAR_LOO);

    // Stall T1 with negative MDL -> trips ratchet/Ville after 4 evals, drops T1 into TabuSet, switches to T2!
    var switched = false;
    for _ in 0..6 {
        let _, s = gfork_opt::meta_switch_observe(sw, tabu, gfork_opt::META_TACTIC_LINEAR_LOO, 0.25, -2.0, 0.8, 96, 0.1);
        if s { switched = true; }
    }
    assert(switched && sw.active == gfork_opt::META_TACTIC_RFF_GP_MDL && sw.switches == 1);
    assert((gfork_opt::meta_switch_pruned_mask(sw) & 1) != 0);

    // Stall T2 too -> switches to T3!
    switched = false;
    for _ in 0..6 {
        let _, s = gfork_opt::meta_switch_observe(sw, tabu, gfork_opt::META_TACTIC_RFF_GP_MDL, 0.26, -5.0, 0.7, 192, 2.0);
        if s { switched = true; }
    }
    assert(switched && sw.active == gfork_opt::META_TACTIC_MLP_CROWN && sw.switches == 2);

    // T3 succeeds with positive net MDL -> stays active!
    let a3, s3 = gfork_opt::meta_switch_observe(sw, tabu, gfork_opt::META_TACTIC_MLP_CROWN, 0.12, 42.0, 500.0, 324, 0.5);
    assert(!s3 && a3 == gfork_opt::META_TACTIC_MLP_CROWN);

    // Regime shift -> revives dropped T1 & T2 cleanly (including resetting stale evals/mdl_gain!)
    assert(gfork_opt::meta_switch_sync_regime(sw, 0x2222));
    assert(sw.revivals == 1 && gfork_opt::meta_switch_pruned_mask(sw) == 0);
    assert(sw.slots[0].evals == 0 && sw.slots[0].mdl_gain == 0.0);

    pass("t5_ville_switch_ladder_and_revival");
}

fn t6_all_5_tactics_mobo_and_advisory(tmp_dir: const u8[:]) {
    // Build a deterministic 240-episode synthetic stream with a real learnable signal
    var rows: gfork_mem::EpisodeRow[>..] = [];
    var s: u64 = 0x54B12345;
    for i in 0..240 {
        s = (s + 0x9E3779B97F4A7C15) * 0xBF58476D1CE4E5B9;
        let f0 = ((s >> 48) & 255) / 255.0;
        let f2 = ((s >> 40) & 255) / 255.0;
        let f3 = if ((s >> 32) & 1) != 0 { 1.0 } else { 0.0 };
        let f4 = if ((s >> 31) & 1) != 0 { 1.0 } else { 0.0 };
        let f7 = ((s >> 24) & 255) / 255.0;
        let score = 2.2 * f2 + 1.8 * f7 + 0.9 * f3 - 1.5;
        let y: i32 = if score > 0.0 { 1 } else { 0 };
        var r = gfork_mem::EpisodeRow {
            bpl: 0.2 + f0, cnb: 0.3 + 0.5 * f4, churn: f2 * 1.5,
            mi: 0.3 + 0.5 * f3, gden: 0.2 + 0.6 * f4,
            label: y, is_teach: (i % 5) == 0,
        };
        r.feats[0] = r.bpl; r.feats[1] = r.cnb; r.feats[2] = r.churn;
        r.feats[3] = f3; r.feats[4] = f4; r.feats[7] = f7;
        rows.push(r);
    }

    let hp = gfork_mem::MetaHyperParams { lr: 0.50, l2: 0.005, w_bound: 6.0, tau_f: 1.8, feat_mask: 0xFF, hp_rev: 2 };
    var cw_lin = gfork_mem::ConsultantWeights {};
    var dummy = gfork_mem::ConsultantWeights {};
    for tid in 1..6 {
        var tm = gfork_mem::TacticMetrics {};
        gfork_mem::sdlc_meta_eval_tactic(rows[..], tid as! i32, hp, tm, if tid == 1 { cw_lin } else { dummy }, tid == 1, 120);
        assert(tm.n_eval == 120 && tm.n_pos > 15 && tm.n_pos < 105);
        assert(tm.avg_lat_us > 0.0 && tm.auroc > 0.62 && tm.brier < 0.25);
    }
    assert(cw_lin.layer_m.ood_cal_ok);

    // Monotone Risk Governor check (`result >= req_tier` ALWAYS)
    let f_z: f64[8] = [0.05; 8];
    assert(gfork_mem::sdlc_meta_risk_tier(1, cw_lin, 0, 0.05, 0.05, 0.0, f_z, 0.1, 0.1) >= 1);
    assert(gfork_mem::sdlc_meta_risk_tier(2, cw_lin, 0, 0.05, 0.05, 0.0, f_z, 0.1, 0.1) == 2);

    // Non-blocking advisory format check (risk, attr, layerM, hp_rev, teach, cal health)
    var adv: u8[>..] = [];
    gfork_mem::sdlc_meta_format_advisory(cw_lin, "54B-TEST", "src/foo.cpp,stdlib/http.goose", 2, 1, adv);
    assert(find_bytes(adv[..], "risk=") >= 0);
    assert(find_bytes(adv[..], "attr=") >= 0);
    assert(find_bytes(adv[..], "layerM=T1:Linear-LOO") >= 0);
    assert(find_bytes(adv[..], "hp=r2") >= 0);
    assert(find_bytes(adv[..], "cal=OK(") >= 0);

    // Test MetaMoboTuner outer-loop optimization on a simple 2D bowl
    var mt = gfork_opt::MetaMoboTuner {};
    var es = gfork_opt::SepCmaEs {};
    gfork_opt::meta_mobo_init(mt, es, 2, 2, 6, 0.80, 54);
    var xs: f64[>..] = []; xs.resize(12, 0.0);
    var zs: f64[>..] = []; zs.resize(12, 0.0);
    var sl: f64[>..] = []; sl.resize(12, 0.0);
    var cn: f64[>..] = []; cn.resize(6, 0.0);
    for _ in 0..8 {
        gfork_opt::meta_mobo_ask(es, xs[..], zs[..]);
        for c in 0..6 {
            let dx = xs[c * 2] - 0.3;
            let dy = xs[c * 2 + 1] - 0.7;
            let f = dx * dx + dy * dy;
            sl[c * 2] = f;
            sl[c * 2 + 1] = f * 1.1;
            cn[c] = 0.1;
        }
        let _ = gfork_opt::meta_mobo_tell(mt, es, xs[..], zs[..], sl[..], cn[..]);
    }
    assert(mt.best_y < 0.05);

    // End-to-end `sdlc_meta_tune_report` in isolated tmp dir
    var td: u8[>..] = []; fs::join(td, tmp_dir, "t6_tune");
    let _ = fs::remove_tree(td[..]);
    var epd: u8[>..] = []; fs::join(epd, td[..], ".gfork/episodes");
    assert(fs::make_dirs(epd[..]));
    var epf: u8[>..] = []; fs::join(epf, epd[..], "ep_202612.jsonl");
    var ep_buf: u8[>..] = [];
    for i in 0..24 {
        let is_d = (i % 3) == 0;
        format(ep_buf, "{\"v\":1,\"ts_ms\":", 100 + i, ",\"op\":\"", if is_d { "drop" } else { "verify" },
               "\",\"req_id\":\"T-", i, "\",\"stage\":\"53C\",\"verdict\":\"",
               if is_d { "DROPPED" } else { "VERIFIED" }, "\",\"steer_tier\":", if is_d { 3 } else { 0 }, "}\n");
    }
    assert(write_file(epf[..], ep_buf[..]));
    var gtsv: u8[>..] = []; fs::join(gtsv, td[..], "g.tsv");
    var gbuf: u8[>..] = [];
    for i in 0..16 {
        let is_f = (i % 4) == 3;
        format(gbuf, "COMMIT\tsha", i, "\t", 200 + i, "\t", if is_f { "fix: bug" } else { "feat: work" },
               "\n", 10 + i, "\t2\t", if is_f { "src/a.cpp" } else { "stdlib/b.goose" }, "\n");
    }
    assert(write_file(gtsv[..], gbuf[..]));
    var tout: u8[>..] = [];
    assert(gfork_mem::sdlc_meta_tune_report(td[..], gtsv[..], true, tout) == 0);
    assert(find_bytes(tout[..], "\"ok\":true") >= 0 && find_bytes(tout[..], "\"n_git\":16") >= 0 && find_bytes(tout[..], "\"c_teach\":8") >= 0);

    pass("t6_all_5_tactics_mobo_and_advisory");
}

fn main() {
    print("=== Track 54B (54B-META-TUNER) Verification ===");
    let work = ".work/test_54b_meta_tuner";
    let _ = fs::remove_tree(work);
    assert(fs::make_dirs(work));
    t1_dedup_pre_post_seals(work);
    t2_negative_labels_and_git_yfix3(work);
    t3_unfrozen_weights_and_teach_anchors(work);
    t4_mag_savi_soundness();
    t5_ville_switch_ladder_and_revival();
    t6_all_5_tactics_mobo_and_advisory(work);
    let _ = fs::remove_tree(work);
    print("ALL 54B-META-TUNER TESTS PASSED");
}
