// Phase 54A (`54A-0-META-SIGNAL`) Verification Suite:
//   T1: RealSignalBridge (zstd_bpl, deduped verify_round/mutate_round episodes, 0 ticket-seal pollution)
//   T2: Causal features (real zstd_bpl + del_ratio + 3-step delayed fix_ema, 4 domain flags, dropped noise)
//   T3: Early-unlocked AnchoredMixView (Fixed-Share Hedge alpha=0.05/eta=0.25 + fail-closed anchor gate + sdlc_ask_cards)
//   T4: Censored-safe Smith t0_p[6] EWMA ([0.02, 0.80], 0 unexecuted decay) + >=25-merge tune_stale nudge
//   T5: P0 Mutant Gate timeout/bad_spec fail-closed + sdlc_verify --self-test
//   T6: Lock-safe CAS GC (.gfork/store.gc.lock + >=60m .tmp grace)
//   T7: Inbox-safe <2KiB locks.cache + cone-ranked wake + sdlc explain + read-only close-digest + --check-readme
import std, os, fs, proc, json, blake3, cas;
import gfork_mem.sdlc, gfork_mem.sdlc_meta;

fn pass(name: const u8[:]) { print("PASS: ", name); }

fn init_ev(ev: gfork_mem::SdlcEvent&, kind: const u8[:], id: const u8[:], status: const u8[:],
           stage: const u8[:], actor: const u8[:]) {
    ev.rev = 1;
    ev.kind.append(kind);
    ev.id.append(id);
    ev.status.append(status);
    ev.stage.append(stage);
    ev.actor.append(actor);
    ev.tier.append("draft");
    ev.hlc = 100;
}

fn resolve_goose_exe(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    if file_exists("build/goose") { out.append("build/goose"); return; }
    if file_exists("/home/dadhi/goose_wsl_mod/goose") { out.append("/home/dadhi/goose_wsl_mod/goose"); return; }
    out.append("goose");
}

fn t1_real_signal_bridge_and_dedup(tmp: const u8[:]) {
    var r: u8[>..] = [];
    fs::join(r, tmp, "t1_sig");
    let _ = fs::remove_tree(r[..]);
    let _ = fs::make_dirs(r[..]);

    // First emission succeeds; exact duplicate (op, req, diff_h16, tier, verdict) deduplicates!
    let ok1 = gfork_mem::sdlc_append_signal_episode(r[..], "verify_round", "T-SIG-1", "FAIL",
        gfork_mem::BLAME_UNSLOP | gfork_mem::BLAME_TLA, 1, "deadbeef01234567", 0.72, 0.35, 12, 2, "tools/tla/front.goose");
    let ok2 = gfork_mem::sdlc_append_signal_episode(r[..], "verify_round", "T-SIG-1", "FAIL",
        gfork_mem::BLAME_UNSLOP | gfork_mem::BLAME_TLA, 1, "deadbeef01234567", 0.72, 0.35, 12, 2, "tools/tla/front.goose");
    let ok3 = gfork_mem::sdlc_append_signal_episode(r[..], "verify_round", "T-SIG-1", "PASS",
        0, 1, "feedface89abcdef", 0.41, 0.10, 12, 0, "tools/tla/front.goose");
    assert(ok1 && !ok2 && ok3);

    // Must NOT pollute `.gfork/episodes.roots.jsonl` (canonical 1-PRE/1-POST ticket seals)!
    var roots_p: u8[>..] = [];
    fs::join(roots_p, r[..], ".gfork/episodes.roots.jsonl");
    assert(!file_exists(roots_p[..]));

    // Live episode loader parses `verify_round` real `zstd_bpl`, `del_ratio`, `blame_mask`, & `cone`!
    var rows: gfork_mem::EpisodeRow[>..] = [];
    var nd: i64 = 0; var nct: i64 = 0; var ntt: i64 = 0;
    let nl = gfork_mem::sdlc_meta_load_live_episodes(r[..], rows, nd, nct, ntt);
    assert(nl == 2);
    assert(rows[0].label == 1 && rows[1].label == 0);
    assert(rows[0].blame_mask == (gfork_mem::BLAME_UNSLOP | gfork_mem::BLAME_TLA));
    assert(abs(rows[0].bpl - 0.72) < 1e-4 && abs(rows[1].bpl - 0.41) < 1e-4);
    assert(rows[0].feats[5] == 1.0); // `.tla` domain flag preserved from `cone`!

    pass("t1_real_signal_bridge_and_dedup");
}

fn t2_causal_features_and_domain_flags(tmp: const u8[:]) {
    var r: u8[>..] = [];
    fs::join(r, tmp, "t2_feats");
    let _ = fs::remove_tree(r[..]);
    let _ = fs::make_dirs(r[..]);

    // `ticket_id.len` proxy is GONE: short vs long ticket ID yields identical features!
    var b1: f64 = 0.0; var c1: f64 = 0.0; var ch1: f64 = 0.0;
    var f1: f64[8] = [0.0; 8]; var m1: f64 = 0.0; var g1: f64 = 0.0;
    var b2: f64 = 0.0; var c2: f64 = 0.0; var ch2: f64 = 0.0;
    var f2: f64[8] = [0.0; 8]; var m2: f64 = 0.0; var g2: f64 = 0.0;
    gfork_mem::sdlc_meta_extract_feats("A", "src/main.cpp,stdlib/gpu.goose,spec.tla,tls.goose", 0, 0,
                                       b1, c1, ch1, f1, m1, g1, 0.88, 0.25, 0.40);
    gfork_mem::sdlc_meta_extract_feats("VERY-LONG-TICKET-IDENTIFIER-THAT-USED-TO-LEAK-CNB",
                                       "src/main.cpp,stdlib/gpu.goose,spec.tla,tls.goose", 0, 0,
                                       b2, c2, ch2, f2, m2, g2, 0.88, 0.25, 0.40);
    assert(abs(b1 - 0.88) < 1e-6 && abs(b1 - b2) < 1e-9 && abs(c1 - c2) < 1e-9);
    assert(f1[3] == 1.0 && f1[4] == 1.0 && f1[5] == 1.0 && f1[6] == 1.0); // all 4 subsystem flags!
    assert(abs(f1[7] - 0.25) < 1e-6);

    // Git TSV with optional 5th col `zstd_bpl` + zero `prior_touches` leak on clean touches!
    var gtsv: u8[>..] = [];
    fs::join(gtsv, r[..], "git.tsv");
    assert(write_file(gtsv[..],
        "COMMIT\tc1\t100\tfeat: clean 1\t0.66\n10\t2\tsrc/a.cpp\nCOMMIT\tc2\t101\tfeat: clean 2\t0.33\n10\t5\tsrc/a.cpp\nCOMMIT\tc3\t102\tfeat: clean 3\t0.44\n10\t1\tsrc/a.cpp\nCOMMIT\tc4\t103\tfeat: clean 4\t0.55\n10\t0\tsrc/a.cpp\n"));
    var rows: gfork_mem::EpisodeRow[>..] = [];
    assert(gfork_mem::sdlc_meta_load_git_episodes(gtsv[..], 0, rows) == 4);
    assert(abs(rows[0].bpl - 0.66) < 1e-6 && abs(rows[1].bpl - 0.33) < 1e-6);
    // All 4 commits are clean -> even though `src/a.cpp` was touched 4 times, `churn` MUST stay 0.0 (no prior_touches noise!)
    for row in rows { assert(row.churn == 0.0); }

    // Strict 0-lookahead delayed fix_ema (`i >= 4` releases `i-4` after `{i-3,i-2,i-1}` closed):
    // commit 3 is a fixup on `src/z.cpp` (causes commit 0's `Y_fix3=1`), yet commit 3 MUST see `churn == 0.0`!
    var gtsv2: u8[>..] = [];
    fs::join(gtsv2, r[..], "git_nolook.tsv");
    assert(write_file(gtsv2[..],
        "COMMIT\ta0\t100\tfeat: init\n10\t0\tsrc/z.cpp\nCOMMIT\ta1\t101\tfeat: b\n5\t0\tdocs/a.md\nCOMMIT\ta2\t102\tfeat: c\n5\t0\tdocs/b.md\nCOMMIT\ta3\t103\tfix: z\n2\t1\tsrc/z.cpp\nCOMMIT\ta4\t104\tfeat: z2\n4\t0\tsrc/z.cpp\n"));
    var rows2: gfork_mem::EpisodeRow[>..] = [];
    assert(gfork_mem::sdlc_meta_load_git_episodes(gtsv2[..], 0, rows2) == 5);
    assert(rows2[0].label == 1 && rows2[3].label == 1 && rows2[3].churn == 0.0 && rows2[4].churn > 0.0);

    // NaN resilience: NaN inputs must NEVER propagate NaN into features!
    var bn: f64 = 0.0; var cn: f64 = 0.0; var chn: f64 = 0.0;
    var fn8: f64[8] = [0.0; 8]; var mn: f64 = 0.0; var gn: f64 = 0.0;
    let nan_v = 0.0 / 0.0;
    gfork_mem::sdlc_meta_extract_feats("T", "src/a.cpp", 0, 0, bn, cn, chn, fn8, mn, gn, nan_v, nan_v, nan_v);
    assert(is_finite(bn) && is_finite(cn) && is_finite(chn) && is_finite(mn) && is_finite(gn));

    pass("t2_causal_features_and_domain_flags");
}

fn t3_anchored_mixview_hedge_and_gate(tmp: const u8[:]) {
    var r: u8[>..] = [];
    fs::join(r, tmp, "t3_mixview");
    let _ = fs::remove_tree(r[..]);
    let _ = fs::make_dirs(r[..]);

    // 1. Fixed-Share Hedge moves weight toward the better-performing expert while staying strictly bounded in [0.025, 0.975]!
    var cw = gfork_mem::ConsultantWeights {};
    for _ in 0..12 { gfork_mem::mixview_hedge_update(cw.layer_m, 0.90, 0.20, 1.0); }
    assert(cw.layer_m.mix_w_adapt > 0.70 && cw.layer_m.mix_w_frozen >= 0.024);
    assert(abs((cw.layer_m.mix_w_adapt + cw.layer_m.mix_w_frozen) - 1.0) < 1e-4);
    let p_m1 = gfork_mem::mixview_predict(cw, 0.90, 0.20);
    assert(p_m1 > 0.70);

    // Regime shift: now frozen beats drifted adapted -> Fixed-Share recovers weight smoothly!
    for _ in 0..20 { gfork_mem::mixview_hedge_update(cw.layer_m, 0.10, 0.88, 1.0); }
    assert(cw.layer_m.mix_w_frozen > cw.layer_m.mix_w_adapt);

    // 2. Fail-closed anchor validity gate (`EXP-MT3` Law #2):
    cw.layer_m.frozen_schema_ver = 1; // wrong schema -> MUST be OFF even with high ood_n!
    cw.layer_m.ood_n = 100;
    cw.layer_m.frozen_auroc = 0.75;
    cw.crown.teach_count = 50;
    assert(!gfork_mem::mixview_anchor_valid(cw));
    assert(gfork_mem::mixview_disagreement(cw, 0.9, 0.1) == 0.0);

    // Schema matches, but unwarmed (`ood_n < 20` and `teach_count < 5`) -> OFF!
    cw.layer_m.frozen_schema_ver = gfork_mem::META_FEAT_SCHEMA_VER;
    cw.layer_m.ood_n = 10;
    cw.crown.teach_count = 2;
    assert(!gfork_mem::mixview_anchor_valid(cw));

    // Schema matches, `ood_n >= 20`, but bad frozen_auroc (`< 0.52`) and `teach < 5` -> OFF!
    cw.layer_m.ood_n = 50;
    cw.layer_m.frozen_auroc = 0.48;
    assert(!gfork_mem::mixview_anchor_valid(cw));

    // Schema matches AND `frozen_auroc >= 0.52` -> ON!
    cw.layer_m.frozen_auroc = 0.62;
    assert(gfork_mem::mixview_anchor_valid(cw));
    assert(abs(gfork_mem::mixview_disagreement(cw, 0.85, 0.25) - 0.60) < 1e-6);

    // 3. Persistence round-trip + fail-closed validation on corrupt `t0_p`!
    cw.crown.anchor_bias = -0.42;
    cw.layer_m.merges_since_tune = 17;
    cw.layer_m.t0_p[2] = 0.44;
    assert(gfork_mem::sdlc_meta_save_weights(r[..], cw));
    var cw2 = gfork_mem::ConsultantWeights {};
    assert(gfork_mem::sdlc_meta_load_weights(r[..], cw2));
    assert(abs(cw2.crown.anchor_bias - (-0.42)) < 1e-4);
    assert(cw2.layer_m.frozen_schema_ver == gfork_mem::META_FEAT_SCHEMA_VER);
    assert(cw2.layer_m.merges_since_tune == 17);
    assert(abs(cw2.layer_m.t0_p[2] - 0.44) < 1e-4);

    // Corrupt `t0_p` outside [0.02, 0.80] MUST fail closed!
    var wp: u8[>..] = []; fs::join(wp, r[..], ".gfork/local/consultants_state.json");
    assert(write_file(wp[..], "{\"updates\":1,\"t0_p\":[0.001,0.1,0.1,0.1,0.1,0.1]}\n"));
    var cw_bad = gfork_mem::ConsultantWeights {};
    assert(!gfork_mem::sdlc_meta_load_weights(r[..], cw_bad));

    // 4. `sdlc_ask_cards` disagreement ranking + JSON `disagree_active` gate!
    assert(gfork_mem::sdlc_meta_save_weights(r[..], cw));
    var e1 = gfork_mem::SdlcEvent {};
    init_ev(e1, "REQ", "P-LOW", "PROPOSED", "54A", "agent");
    e1.cone.append("docs/a.md"); e1.title.append("Low disagree");
    var eh: u8[>..] = [];
    assert(gfork_mem::sdlc_emit_inbox(r[..], e1, eh));
    var e2 = gfork_mem::SdlcEvent {};
    init_ev(e2, "REQ", "P-HIGH", "PROPOSED", "54A", "agent");
    e2.cone.append("src/main.cpp,stdlib/gpu.goose"); e2.title.append("High disagree");
    assert(gfork_mem::sdlc_emit_inbox(r[..], e2, eh));
    var ask_out: u8[>..] = [];
    assert(gfork_mem::sdlc_ask_cards(r[..], 2, true, ask_out) == 0);
    assert(find_bytes(ask_out[..], "\"disagree_active\":true") >= 0);
    assert(find_bytes(ask_out[..], "\"disagree\":") >= 0);

    pass("t3_anchored_mixview_hedge_and_gate");
}

fn t4_censored_smith_and_tune_stale(tmp: const u8[:]) {
    var r: u8[>..] = [];
    fs::join(r, tmp, "t4_smith");
    let _ = fs::remove_tree(r[..]);
    let _ = fs::make_dirs(r[..]);

    var cw = gfork_mem::ConsultantWeights {};
    let p0_orig = cw.layer_m.t0_p[0];
    let p1_orig = cw.layer_m.t0_p[1];
    let p2_orig = cw.layer_m.t0_p[2];
    let p3_orig = cw.layer_m.t0_p[3];
    let p4_orig = cw.layer_m.t0_p[4];
    let p5_orig = cw.layer_m.t0_p[5];

    // Execute ONLY steps 0 (PASS) and 1 (FAIL); steps 2..5 were censored by fail-fast!
    gfork_mem::sdlc_meta_update_t0_p(cw, 3, 2);
    assert(cw.layer_m.t0_p[0] < p0_orig && cw.layer_m.t0_p[0] >= 0.02);
    assert(cw.layer_m.t0_p[1] > p1_orig && cw.layer_m.t0_p[1] <= 0.80);
    // Censored steps MUST remain bit-for-bit identical!
    assert(cw.layer_m.t0_p[2] == p2_orig && cw.layer_m.t0_p[3] == p3_orig &&
           cw.layer_m.t0_p[4] == p4_orig && cw.layer_m.t0_p[5] == p5_orig);

    // Clamp bounds under repeated failures / passes:
    for _ in 0..80 { gfork_mem::sdlc_meta_update_t0_p(cw, 2, 2); }
    assert(cw.layer_m.t0_p[1] <= 0.8001 && cw.layer_m.t0_p[1] >= 0.78);
    for _ in 0..80 { gfork_mem::sdlc_meta_update_t0_p(cw, 1, 0); }
    assert(cw.layer_m.t0_p[0] >= 0.0199 && cw.layer_m.t0_p[0] <= 0.03);

    // `tune_stale` nudge fires ONLY when `merges_since_tune >= 25`!
    var adv: u8[>..] = [];
    cw.layer_m.merges_since_tune = 24;
    gfork_mem::sdlc_meta_format_advisory(cw, "T-1", "src/a.cpp", 0, 0, adv);
    assert(find_bytes(adv[..], "tune_stale") < 0);
    cw.layer_m.merges_since_tune = 25;
    gfork_mem::sdlc_meta_format_advisory(cw, "T-1", "src/a.cpp", 0, 0, adv);
    assert(find_bytes(adv[..], "tune_stale") >= 0);

    // `sdlc_meta_note_merge` persists increment cleanly!
    cw.layer_m.merges_since_tune = 24;
    assert(gfork_mem::sdlc_meta_save_weights(r[..], cw));
    assert(gfork_mem::sdlc_meta_note_merge(r[..]));
    var cw3 = gfork_mem::ConsultantWeights {};
    assert(gfork_mem::sdlc_meta_load_weights(r[..], cw3) && cw3.layer_m.merges_since_tune == 25);

    pass("t4_censored_smith_and_tune_stale");
}

fn t5_p0_mutant_gate_and_selftest(gbin: const u8[:], tmp: const u8[:]) {
    // 1. `sdlc_verify --self-test` passes!
    let r_st = proc::run([gbin, "run", "--cache", "--no-z3", "tools/sdlc_verify.goose", "--", "verify", "--self-test", "--format=json"], "", "", 90000);
    assert(r_st.code == 0 && find_bytes(r_st.out[..], "\"ok\":true") >= 0);

    // 2. Real mutant kill + bad_spec fail-closed check via `sdlc_verify.goose mutate`:
    var mdir: u8[>..] = []; fs::join(mdir, tmp, "t5_mut");
    let _ = fs::remove_tree(mdir[..]);
    let _ = fs::make_dirs(mdir[..]);
    var prog: u8[>..] = []; fs::join(prog, mdir[..], "m_prog.goose");
    assert(write_file(prog[..], "import std;\nfn main() { let x = 2 + 2; assert(x == 4); }\n"));
    var spec: u8[>..] = []; fs::join(spec, mdir[..], "m_spec.json");
    var sj: u8[>..] = [];
    sj.append("{\"mutants\":[{\"id\":\"M1\",\"file\":");
    json::format_string(sj, prog[..]);
    sj.append(",\"find\":\"2 + 2\",\"replace\":\"2 + 3\"}]}");
    assert(write_file(spec[..], sj[..]));
    let r_m = proc::run([gbin, "run", "--cache", "--no-z3", "tools/sdlc_verify.goose", "--", "mutate",
                         str("--spec=", spec[..])[..], str("--friction-root=", mdir[..])[..], "--jobs=1", "--format=json"], "", "", 90000);
    assert(r_m.code == 0 && find_bytes(r_m.out[..], "\"killed\":1") >= 0 && find_bytes(r_m.out[..], "\"bad_spec\":0") >= 0);

    // Verify P0 `rr.code < 0` fail-closed guard exists in `tools/sdlc_verify.goose` (not old `rr.code == -1`!).
    var sv_src: u8[>..] = [];
    assert(read_file("tools/sdlc_verify.goose", sv_src));
    assert(find_bytes(sv_src[..], "if rr.code < 0") >= 0);
    assert(find_bytes(sv_src[..], "TIMEOUT(BAD_SPEC)") >= 0);

    pass("t5_p0_mutant_gate_and_selftest");
}

fn t6_lock_safe_cas_gc_and_tmp_grace(gbin: const u8[:], tmp: const u8[:]) {
    var r: u8[>..] = []; fs::join(r, tmp, "t6_gc");
    let _ = fs::remove_tree(r[..]);
    let _ = fs::make_dirs(r[..]);
    var gd: u8[>..] = []; fs::join(gd, r[..], ".gfork");
    var cd: u8[>..] = []; fs::join(cd, gd[..], "cas/aa");
    let _ = fs::make_dirs(cd[..]);
    var sv: u8[>..] = []; fs::join(sv, gd[..], "store.v1");
    assert(write_file(sv[..], "{\"schema\":\"gfork.store.v1\",\"store_id\":\"test\"}\n"));
    var obj_p: u8[>..] = []; fs::join(obj_p, cd[..], "aa00000000000000000000000000000000000000000000000000000000000001.bin");
    assert(write_file(obj_p[..], "regular-cas-object-payload"));
    var fresh_tmp: u8[>..] = []; fs::join(fresh_tmp, cd[..], ".live_publish.12345.tmp");
    assert(write_file(fresh_tmp[..], "in-flight-publish-bytes"));

    // 1. Active `.gfork/store.gc.lock` -> GC skips cleanly (rc=0, skipped_locked=true, 0 files removed)!
    var lk_p: u8[>..] = []; fs::join(lk_p, gd[..], "store.gc.lock");
    assert(write_file(lk_p[..], "99999:1:1\n"));
    let r_lk = proc::run([gbin, "run", "--cache", "--no-z3", "tools/store.goose", "--", "gc", r[..], "--max-bytes", "0", "--json"], "", "", 30000);
    assert(r_lk.code == 0 && find_bytes(r_lk.out[..], "\"skipped_locked\":true") >= 0);
    assert(file_exists(obj_p[..]) && file_exists(fresh_tmp[..]));
    let _ = delete_file(lk_p[..]);

    // 2. Unlocked GC with `--max-bytes 0`: evicts regular object, PRESERVES fresh `.tmp` (`>=60m` grace!), and removes lock on exit!
    let r_gc = proc::run([gbin, "run", "--cache", "--no-z3", "tools/store.goose", "--", "gc", r[..], "--max-bytes", "0", "--json"], "", "", 30000);
    assert(r_gc.code == 0 && find_bytes(r_gc.out[..], "\"skipped_locked\":false") >= 0);
    assert(find_bytes(r_gc.out[..], "\"skipped_fresh_tmp\":1") >= 0);
    assert(!file_exists(obj_p[..]));
    assert(file_exists(fresh_tmp[..])); // MUST survive!
    assert(!file_exists(lk_p[..]));     // Lock released cleanly!

    pass("t6_lock_safe_cas_gc_and_tmp_grace");
}

fn t7_locks_cache_explain_digest_and_readme(gbin: const u8[:], tmp: const u8[:]) {
    var r: u8[>..] = []; fs::join(r, tmp, "t7_cache");
    let _ = fs::remove_tree(r[..]);
    let _ = fs::make_dirs(r[..]);

    // Fresh repo with NO `.gfork/sdlc.jsonl` yet, ONLY a pending `.gfork/mem/inbox/` lock -> MUST flush & return lock!
    var rf: u8[>..] = []; fs::join(rf, tmp, "t7_fresh_inbox");
    let _ = fs::remove_tree(rf[..]);
    let _ = fs::make_dirs(rf[..]);
    var evf = gfork_mem::SdlcEvent {};
    init_ev(evf, "REQ", "T-FRESH-1", "CLAIMED", "54A", "worker_f");
    evf.cone.append("stdlib/fresh.goose"); evf.title.append("Fresh inbox lock");
    var ehf: u8[>..] = [];
    assert(gfork_mem::sdlc_emit_inbox(rf[..], evf, ehf));
    var snap_f = gfork_mem::SdlcLocksSnapshot {};
    var hit_f = false;
    assert(gfork_mem::sdlc_load_locked_cones_cached(rf[..], snap_f, hit_f));
    assert(!hit_f && snap_f.id.len == 1 && gfork_mem::sdlc_locks_str(snap_f, snap_f.id[0]) == "T-FRESH-1");

    // Seed a CLAIMED ticket into `.gfork/sdlc.jsonl`
    var ev = gfork_mem::SdlcEvent {};
    init_ev(ev, "REQ", "T-LOCK-1", "CONTRACTED", "54A", "agent");
    ev.cone.append("stdlib/foo.goose"); ev.title.append("Lock cache test");
    var eh: u8[>..] = [];
    assert(gfork_mem::sdlc_emit_inbox(r[..], ev, eh));
    var ev2 = gfork_mem::SdlcEvent {};
    init_ev(ev2, "REQ", "T-LOCK-1", "CLAIMED", "54A", "worker_a");
    ev2.prev.append(eh[..]);
    ev2.hlc = 101;
    assert(gfork_mem::sdlc_emit_inbox(r[..], ev2, eh));
    var st0 = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(r[..], st0));

    // 1. `sdlc_load_locked_cones_cached`: Miss -> writes `<2048 B` cache -> Hit -> Inbox arrival invalidates fail-closed!
    var snap = gfork_mem::SdlcLocksSnapshot {};
    var hit = false;
    assert(gfork_mem::sdlc_load_locked_cones_cached(r[..], snap, hit));
    assert(!hit && snap.id.len == 1 && gfork_mem::sdlc_locks_str(snap, snap.id[0]) == "T-LOCK-1");
    var cp: u8[>..] = []; fs::join(cp, r[..], ".gfork/local/locks.cache");
    var craw: u8[>..] = [];
    assert(read_file(cp[..], craw) && craw.len > 0 && craw.len < 2048);

    // Second call MUST hit cache!
    assert(gfork_mem::sdlc_load_locked_cones_cached(r[..], snap, hit));
    assert(hit && snap.id.len == 1);

    // Drop a new `.ev.jsonl` in inbox (without calling `sdlc_load_state`) -> MUST miss cache and flush!
    var ev3 = gfork_mem::SdlcEvent {};
    init_ev(ev3, "REQ", "T-LOCK-2", "CLAIMED", "54A", "worker_b");
    ev3.hlc = 102;
    ev3.cone.append("stdlib/bar.goose"); ev3.title.append("Inbox invalidation");
    assert(gfork_mem::sdlc_emit_inbox(r[..], ev3, eh));
    assert(gfork_mem::sdlc_load_locked_cones_cached(r[..], snap, hit));
    assert(!hit && snap.id.len == 2);

    // 2. Wire `gmem sdlc explain` & read-only `gmem sdlc close-digest`!
    let r_ex = proc::run([gbin, "run", "--cache", "--no-z3", "tools/cli/gmem.goose", "--",
                          "sdlc", "explain", "T-LOCK-1", "--dir", r[..], "--json"], "", "", 90000);
    assert(r_ex.code == 0 && find_bytes(r_ex.out[..], "\"sub\":\"explain\"") >= 0 && find_bytes(r_ex.out[..], "T-LOCK-1") >= 0);

    let r_cd = proc::run([gbin, "run", "--cache", "--no-z3", "tools/cli/gmem.goose", "--",
                          "sdlc", "close-digest", "T-LOCK-1", "--dir", r[..], "--json"], "", "", 90000);
    assert(r_cd.code == 0 && find_bytes(r_cd.out[..], "\"sub\":\"close-digest\"") >= 0 &&
           find_bytes(r_cd.out[..], "\"ticket\":\"T-LOCK-1\"") >= 0);

    // 3. Read-only `sdlc_verify --check-readme` passes on matching fixture & catches drift!
    var dd: u8[>..] = []; fs::join(dd, r[..], "docs/design");
    let _ = fs::make_dirs(dd[..]);
    var tla_f: u8[>..] = []; fs::join(tla_f, dd[..], "s1.tla");
    assert(write_file(tla_f[..], "---- MODULE s1 ----\n====\n"));
    var ag_f: u8[>..] = []; fs::join(ag_f, r[..], "docs/agents.md");
    assert(write_file(ag_f[..], "line1\nline2\nline3\n"));
    var rm_f: u8[>..] = []; fs::join(rm_f, r[..], "README.md");
    assert(write_file(rm_f[..], "Live (`0 DONE`), `1` `docs/design/*.tla` specs, `docs/agents.md` `3/110` lines.\n"));
    let r_rm_ok = proc::run([gbin, "run", "--cache", "--no-z3", "tools/sdlc_verify.goose", "--",
                             "verify", "--check-readme", r[..], "--format=json"], "", "", 90000);
    assert(r_rm_ok.code == 0 && find_bytes(r_rm_ok.out[..], "\"drifts\":0") >= 0);

    assert(write_file(rm_f[..], "Live (`99 DONE`), `7` `docs/design/*.tla` specs, `docs/agents.md` `99/110` lines.\n"));
    let r_rm_bad = proc::run([gbin, "run", "--cache", "--no-z3", "tools/sdlc_verify.goose", "--",
                              "verify", "--check-readme", r[..], "--format=json"], "", "", 90000);
    assert(r_rm_bad.code != 0 && find_bytes(r_rm_bad.out[..], "\"drifts\":3") >= 0);

    pass("t7_locks_cache_explain_digest_and_readme");
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_goose_exe(gbin);
    var tmp: u8[>..] = [];
    format(tmp, temp_dir(), "/gfork_p54a_meta_sig_", pid(), "_", clock_ns());
    let _ = fs::make_dirs(tmp[..]);
    defer { let _ = fs::remove_tree(tmp[..]); }

    t1_real_signal_bridge_and_dedup(tmp[..]);
    t2_causal_features_and_domain_flags(tmp[..]);
    t3_anchored_mixview_hedge_and_gate(tmp[..]);
    t4_censored_smith_and_tune_stale(tmp[..]);
    t5_p0_mutant_gate_and_selftest(gbin[..], tmp[..]);
    t6_lock_safe_cas_gc_and_tmp_grace(gbin[..], tmp[..]);
    t7_locks_cache_explain_digest_and_readme(gbin[..], tmp[..]);
    print("ALL 7/7 54A-0-META-SIGNAL CHECKS PASSED!");
}
