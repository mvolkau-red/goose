// Stage 53C (`53C-REGIMES-EPOCH-IMMUNE`): Comprehensive 98/2 Verification Suite
// Covers:
//   T1: `cas::VERIFIER_EPOCH` + backward-compatible v1/epoch `gfork.receipt.v1` signing & tamper detection
//   T2: 6 Composable Zero-Keyword Compiler Regimes (`checks::regime`) + auditable `@allow::waiver` expiry
//   T3: Stage-3 `ct_wrap_fn` instrumentation (`checks::instrument_metrics` + `checks::instrument_flight`)
//   T4: `checks::policy_enforced` Read-IDOR + discarded-bool gate + `checks::suite()` DeclIndex auto-activation
//   T5: `gfork_evolve::check_anti_golfing_with` exact token counts (`EXP-VF2c`: 3/4 dropped requires fails!)
//   T6: `sdlc_meta` NLMS `SiliconCrown68B`, `ConsultantWeights` JSON persistence, Monotone Risk Governor, `replay-episodes`
//   T7: `sdlc` `VERIFIER_EPOCH`, `sdlc_reeval_candidates` CSR blast-radius ranking, & `Z3_UNKNOWN` top-5 status
//   T8: `gmem` CLI cone-filtered `wake`, `sdlc reeval`, & `sdlc replay-episodes`
//   T9: `sdlc_verify` (`--self-test`, `--audit-matrix` Floor #8, `--audit-surface`, `--regime=`)
//   T10: `tune` (`--self-test` incl. Stage-A Inverted-Oracle / Pessimized Canary)
import std, os, fs, proc, cas, blake3;
import gfork_mem.sdlc, gfork_mem.sdlc_meta;
import gfork_evolve.unslop_pack, gfork_evolve.driver;

fn t1_cas_verifier_epoch_receipts() {
    assert(cas::verifier_epoch() == cas::VERIFIER_EPOCH && cas::VERIFIER_EPOCH >= 2);
    var khex: u8[>..] = [];
    cas::key_hex("regimes_t1", "payload_a", khex);

    // 1. Legacy v1 receipt (verifier_epoch=0, compiler_ver="") remains 100% valid with epoch=0
    var leg_j: u8[>..] = [];
    assert(cas::format_receipt(khex[..], "t1_tool", true, "{\"x\":1}", leg_j));
    assert(cas::verify_receipt(leg_j[..], true, khex[..]));
    assert(cas::receipt_verifier_epoch(leg_j[..]) == 0);
    assert(find_bytes(leg_j[..], "verifier_epoch") < 0);

    // 2. Epoch-stamped receipt with compiler_version verifies and reports exact epoch
    var ep_j: u8[>..] = [];
    assert(cas::format_receipt(khex[..], "t1_tool", true, "{\"x\":2}", ep_j, "", 0, cas::VERIFIER_EPOCH, "gfork-53c"));
    assert(cas::verify_receipt(ep_j[..], true, khex[..]));
    assert(cas::receipt_verifier_epoch(ep_j[..]) == cas::VERIFIER_EPOCH);

    // 3. Fail-closed on tampered verifier_epoch or unknown injected key
    var bad_j: u8[>..] = [];
    bad_j.append(ep_j[..]);
    let pos = find_bytes(bad_j[..], "\"verifier_epoch\":2");
    assert(pos >= 0);
    bad_j[pos + 17] = '9';
    assert(!cas::verify_receipt(bad_j[..], false, khex[..]));
    assert(cas::receipt_verifier_epoch(bad_j[..]) == -1);
}

fn t2_checks_regimes_and_waivers(gbin: const u8[:], tmp_dir: const u8[:]) {
    var p_ok: u8[>..] = []; fs::join(p_ok, tmp_dir, "reg_ok.goose");
    assert(write_file(p_ok[..],
        "import std, checks;\npure checkfree fn add_safe(a: u8, b: u8) -> i64 { return a + b; }\n#check #run checks::regime(\"total|deterministic|zero-trust|kernel\", \"reg_ok.goose\", 2);\nfn main() { let _ = add_safe(1, 2); }\n"));
    let r_ok = proc::run([gbin, "check", p_ok[..]], "", "", 45000);
    assert(r_ok.code == 0);

    // Recursive fn under `total` MUST fail without waiver!
    var p_rec: u8[>..] = []; fs::join(p_rec, tmp_dir, "reg_rec.goose");
    assert(write_file(p_rec[..],
        "import std, checks;\nrecursive fn f_rec(n: i64) -> i64 { if n <= 0 { return 0; } return f_rec(n - 1); }\n#check #run checks::regime(\"total\", \"reg_rec.goose\", 2);\nfn main() { let _ = f_rec(1); }\n"));
    let r_rec = proc::run([gbin, "check", p_rec[..]], "", "", 45000);
    assert(r_rec.code != 0 && (find_bytes(r_rec.err[..], "checks::regime(total)") >= 0 || find_bytes(r_rec.out[..], "checks::regime(total)") >= 0));

    // Unexpired `@checks::waiver` suppresses recursion violation (note: also waive total:abort)!
    var p_wv: u8[>..] = []; fs::join(p_wv, tmp_dir, "reg_waive_ok.goose");
    assert(write_file(p_wv[..],
        "import std, checks;\n@checks::waiver(\"total:recursion\", \"bounded\", 99)\n@checks::waiver(\"total:abort\", \"bounded\", 99)\nrecursive fn f_rec(n: i64) -> i64 { if n <= 0 { return 0; } return f_rec(n - 1); }\n#check #run checks::regime(\"total\", \"reg_waive_ok.goose\", 2);\nfn main() { let _ = f_rec(1); }\n"));
    let r_wv = proc::run([gbin, "check", p_wv[..]], "", "", 45000);
    assert(r_wv.code == 0);

    // Expired `@waiver` (`expiry_epoch = 1 < cur_epoch = 2`) MUST fail closed!
    var p_exp: u8[>..] = []; fs::join(p_exp, tmp_dir, "reg_waive_exp.goose");
    assert(write_file(p_exp[..],
        "import std, checks;\n@waiver(rule = \"total:recursion\", reason = \"stale\", expiry_epoch = 1)\nrecursive fn f_rec(n: i64) -> i64 { if n <= 0 { return 0; } return f_rec(n - 1); }\n#check #run checks::regime(\"total\", \"reg_waive_exp.goose\", 2);\nfn main() { let _ = f_rec(1); }\n"));
    let r_exp = proc::run([gbin, "check", p_exp[..]], "", "", 45000);
    assert(r_exp.code != 0 && (find_bytes(r_exp.err[..], "EXPIRED_OR_INVALID_WAIVER") >= 0 || find_bytes(r_exp.out[..], "EXPIRED_OR_INVALID_WAIVER") >= 0));

    // Whitespace-only waiver reason MUST fail closed!
    var p_ws: u8[>..] = []; fs::join(p_ws, tmp_dir, "reg_waive_ws.goose");
    assert(write_file(p_ws[..],
        "import std, checks;\n@checks::waiver(\"total:recursion\", \"   \", 99)\nrecursive fn f_rec(n: i64) -> i64 { if n <= 0 { return 0; } return f_rec(n - 1); }\n#check #run checks::regime(\"total\", \"reg_waive_ws.goose\", 2);\nfn main() { let _ = f_rec(1); }\n"));
    let r_ws = proc::run([gbin, "check", p_ws[..]], "", "", 45000);
    assert(r_ws.code != 0 && (find_bytes(r_ws.err[..], "EXPIRED_OR_INVALID_WAIVER") >= 0 || find_bytes(r_ws.out[..], "EXPIRED_OR_INVALID_WAIVER") >= 0));

    // Non-deterministic `clock_ns()` under `deterministic` MUST fail!
    var p_nd: u8[>..] = []; fs::join(p_nd, tmp_dir, "reg_nondet.goose");
    assert(write_file(p_nd[..],
        "import std, os, checks;\nfn bad_time() -> i64 { return clock_ns(); }\n#check #run checks::regime(\"deterministic\", \"reg_nondet.goose\", 2);\nfn main() { let _ = bad_time(); }\n"));
    let r_nd = proc::run([gbin, "check", p_nd[..]], "", "", 45000);
    assert(r_nd.code != 0 && (find_bytes(r_nd.err[..], "checks::regime(deterministic)") >= 0 || find_bytes(r_nd.out[..], "checks::regime(deterministic)") >= 0));
}

fn t3_stage3_ct_wrap_instrumentation(gbin: const u8[:], tmp_dir: const u8[:]) {
    var p_inst: u8[>..] = []; fs::join(p_inst, tmp_dir, "inst_wrap.goose");
    assert(write_file(p_inst[..],
        "import std, os, checks, trace_ir;\nvar g_calls: i64 = 0;\nvar g_ring = trace_ir::TraceLog {};\n@metered\nfn work_a(x: i64) -> i64 { return x + 1; }\n@traced\nfn work_b(x: i64) -> i64 { return x * 2; }\n#check #run checks::instrument_metrics(\"metered\", \"g_calls\");\n#check #run checks::instrument_flight(\"traced\", \"g_ring\");\nfn main() {\n    trace_ir::init_flight_ring(g_ring, 64);\n    let _ = work_a(1); let _ = work_a(2); let _ = work_a(3);\n    let _ = work_b(4); let _ = work_b(5);\n    assert(g_calls == 3);\n    assert(trace_ir::event_count(g_ring) == 4);\n}\n"));
    let r = proc::run([gbin, "run", "--no-z3", "--no-bce", p_inst[..]], "", "", 45000);
    assert(r.code == 0);
}

fn t4_policy_read_idor_and_discarded_bool(gbin: const u8[:], tmp_dir: const u8[:]) {
    // 1. Read-IDOR: `#route` calls `Item_get()` without `Item_can_read()` -> MUST FAIL with Read-IDOR msg!
    var p_idor: u8[>..] = []; fs::join(p_idor, tmp_dir, "pol_idor.goose");
    assert(write_file(p_idor[..],
        "import std, checks;\n#policy(read = \"owner\", write = \"owner\")\nstruct Item { id: i64 = 0 }\nfn Item_can_read() -> bool { return true; }\nfn Item_get() -> i64 { return 42; }\n#route\nfn h_bad() -> i64 { return Item_get(); }\n#check #run checks::policy_enforced();\nfn main() { let _ = h_bad(); }\n"));
    let r_idor = proc::run([gbin, "check", p_idor[..]], "", "", 45000);
    assert(r_idor.code != 0 && (find_bytes(r_idor.err[..], "reads #policy record") >= 0 || find_bytes(r_idor.out[..], "reads #policy record") >= 0));

    // 2. Discarded-bool crack: calling `Item_can_read();` without checking return value -> MUST FAIL!
    var p_disc: u8[>..] = []; fs::join(p_disc, tmp_dir, "pol_disc.goose");
    assert(write_file(p_disc[..],
        "import std, checks;\n#policy(read = \"owner\", write = \"owner\")\nstruct Item { id: i64 = 0 }\nfn Item_can_read() -> bool { return true; }\nfn Item_get() -> i64 { return 42; }\n#route\nfn h_disc() -> i64 { Item_can_read(); return Item_get(); }\n#check #run checks::policy_enforced();\nfn main() { let _ = h_disc(); }\n"));
    let r_disc = proc::run([gbin, "check", p_disc[..]], "", "", 45000);
    assert(r_disc.code != 0 && (find_bytes(r_disc.err[..], "discarded return value of policy gate") >= 0 || find_bytes(r_disc.out[..], "discarded return value of policy gate") >= 0));

    // 3. Properly guarded `#route` + `checks::suite("default")` auto-activation -> PASS!
    var p_good: u8[>..] = []; fs::join(p_good, tmp_dir, "pol_good.goose");
    assert(write_file(p_good[..],
        "import std, checks;\n#policy(read = \"owner\", write = \"owner\")\nstruct Item { id: i64 = 0 }\nfn Item_can_read() -> bool { return true; }\nfn Item_get() -> i64 { return 42; }\n#route\nfn h_ok() -> i64 { if Item_can_read() { return Item_get(); } return 0; }\n#check #run checks::suite(\"default\");\nfn main() { let _ = h_ok(); }\n"));
    let r_good = proc::run([gbin, "check", p_good[..]], "", "", 45000);
    assert(r_good.code == 0);
}

fn t5_antigolf_exact_token_counts() {
    let base_s = "fn f(a: i64, b: i64) -> i64\n    requires a > 0\n    requires b > 0\n    requires a < 100\n    ensures result > 0\n{\n    return a + b;\n}\n";
    let drop_3_of_4 = "fn f(a: i64, b: i64) -> i64\n    requires a > 0\n    ensures result > 0\n{\n    return a + b;\n}\n";
    var rep = gfork_evolve::AntiGolfReport {};
    assert(gfork_evolve::check_anti_golfing_with(base_s, base_s, 1.0, gfork_evolve::AntiGolfPolicy.StrictGoose, rep));
    assert(!gfork_evolve::check_anti_golfing_with(base_s, drop_3_of_4, 1.0, gfork_evolve::AntiGolfPolicy.StrictGoose, rep));
    assert(find_bytes(rep.reason[..], "dropped `requires`") >= 0);

    // Also verify `@law` count preservation
    let base_law = "@law fn l1() -> bool { return true; }\n@law fn l2() -> bool { return true; }\n";
    let drop_law = "@law fn l1() -> bool { return true; }\nfn l2() -> bool { return true; }\n";
    assert(!gfork_evolve::check_anti_golfing_with(base_law, drop_law, 1.0, gfork_evolve::AntiGolfPolicy.StrictGoose, rep));
    assert(find_bytes(rep.reason[..], "dropped `@law`") >= 0);
}

fn t6_sdlc_meta_nlms_monotone_and_replay(tmp_dir: const u8[:]) {
    // 1. NLMS idle-silence guard + 100x scale Frobenius stability
    var sc = gfork_mem::SiliconCrown68B {};
    let zeros: f64[8] = [0.0; 8];
    let w0 = sc.w[0];
    gfork_mem::silicon_crown_apply_teach(sc, zeros, 1.0, 0.2, true);
    assert(sc.w[0] == w0 && sc.teach_count == 0); // idle guard prevents mutation

    let huge: f64[8] = [100.0, 100.0, 100.0, 100.0, 100.0, 100.0, 100.0, 100.0];
    gfork_mem::silicon_crown_apply_teach(sc, huge, 1.0, 0.2, true);
    assert(sc.teach_count == 1);
    var dsq: f64 = 0.0;
    for i in 0..8 {
        let d: f64 = sc.w[i] - sc.anchor_w[i];
        dsq += d * d;
    }
    let tf: f64 = sc.tau_f;
    assert(dsq <= tf * tf + 1e-4);

    // 2. Monotone Risk Governor (`eff_tier >= req_tier` ALWAYS)
    var cw = gfork_mem::ConsultantWeights {};
    let f_lo: f64[8] = [0.05; 8];
    let f_hi: f64[8] = [1.0; 8];
    assert(gfork_mem::sdlc_meta_risk_tier(0, cw, 0, 0.05, 0.05, 0.0, f_lo, 0.1, 0.1) >= 0);
    assert(gfork_mem::sdlc_meta_risk_tier(1, cw, 0, 0.05, 0.05, 0.0, f_lo, 0.1, 0.1) >= 1);
    assert(gfork_mem::sdlc_meta_risk_tier(2, cw, 0, 0.05, 0.05, 0.0, f_lo, 0.1, 0.1) == 2);
    assert(gfork_mem::sdlc_meta_risk_tier(0, cw, 2, 1.0, 1.0, 1.0, f_hi, 1.0, 1.0) == 2);

    // 3. Live PRE -> POST seal + persisted weights roundtrip + replay-episodes!
    var mroot: u8[>..] = []; fs::join(mroot, tmp_dir, "meta_repo");
    let _ = fs::make_dirs(mroot[..]);
    var pre_h: u8[>..] = [];
    var post_h: u8[>..] = [];
    assert(gfork_mem::sdlc_meta_seal_pre(mroot[..], "T-1", "stdlib/cas.goose", 0, 0, pre_h));
    assert(pre_h.len == 64);
    assert(gfork_mem::sdlc_meta_settle_post(mroot[..], "T-1", "stdlib/cas.goose", 0, 0, 0, 0, true, post_h));
    assert(post_h.len == 64);
    var ls = gfork_mem::LeaderboardSummary {};
    gfork_mem::sdlc_leaderboard_compute(mroot[..], "", ls);
    assert(ls.n_pre == 1 && ls.n_post == 1);
    var cw2 = gfork_mem::ConsultantWeights {};
    assert(gfork_mem::sdlc_meta_load_weights(mroot[..], cw2) && cw2.updates == 1 && cw2.crown.teach_count == 1);

    // Fail-closed on corrupt `consultants_state.json` (bad c_w length -> leaves clean defaults!)
    var bad_root: u8[>..] = []; fs::join(bad_root, tmp_dir, "meta_bad");
    var bad_ld: u8[>..] = []; fs::join(bad_ld, bad_root[..], ".gfork/local");
    let _ = fs::make_dirs(bad_ld[..]);
    var bad_wp: u8[>..] = []; fs::join(bad_wp, bad_ld[..], "consultants_state.json");
    assert(write_file(bad_wp[..], "{\"updates\":7,\"c_w\":[1.0,2.0],\"c_tau_f\":-1.0}\n"));
    var cw_bad = gfork_mem::ConsultantWeights {};
    assert(!gfork_mem::sdlc_meta_load_weights(bad_root[..], cw_bad) && cw_bad.updates == 0);

    // Synthetic `.gfork/episodes/ep_202612.jsonl` prequential replay (incl. REJECTED verdict + `54B-META-TUNER` verify+merge POST dedup!)
    var epd: u8[>..] = []; fs::join(epd, mroot[..], ".gfork/episodes");
    let _ = fs::make_dirs(epd[..]);
    var epf: u8[>..] = []; fs::join(epf, epd[..], "ep_202612.jsonl");
    assert(write_file(epf[..],
        "{\"v\":1,\"ts_ms\":1,\"op\":\"verify\",\"req_id\":\"R-1\",\"stage\":\"53C\",\"verdict\":\"VERIFIED\",\"steer_tier\":0}\n{\"v\":1,\"ts_ms\":2,\"op\":\"verify\",\"req_id\":\"R-2\",\"stage\":\"53C\",\"verdict\":\"REJECTED\",\"steer_tier\":3}\n{\"v\":1,\"ts_ms\":3,\"op\":\"merge\",\"req_id\":\"R-1\",\"stage\":\"53C\",\"verdict\":\"MERGED\",\"steer_tier\":0}\n"));
    var rep_out: u8[>..] = [];
    assert(gfork_mem::sdlc_meta_replay_episodes(mroot[..], true, rep_out) == 0);
    assert(find_bytes(rep_out[..], "\"episodes\":2") >= 0 && find_bytes(rep_out[..], "\"deduped\":1") >= 0 && find_bytes(rep_out[..], "\"teach_episodes\":1") >= 0);
    var rroots: u8[>..] = [];
    var rpath: u8[>..] = []; fs::join(rpath, mroot[..], ".gfork/episodes.roots.jsonl");
    assert(read_file(rpath[..], rroots) && find_bytes(rroots[..], "\"ticket\":\"R-2\"") >= 0 && find_bytes(rroots[..], "\"outcome\":1") >= 0);
    gfork_mem::sdlc_leaderboard_compute(mroot[..], "", ls);
    assert(ls.n_pre == 2 && ls.n_post == 2);
}

fn t7_sdlc_epoch_reeval_and_z3_top5(tmp_dir: const u8[:]) {
    var sroot: u8[>..] = []; fs::join(sroot, tmp_dir, "sdlc_repo");
    let _ = fs::make_dirs(sroot[..]);
    var eh: u8[>..] = [];

    // Create REQ-OLD (verified at epoch=1), REQ-DEP (depends on REQ-OLD), REQ-FRESH (verified at epoch=2)
    var e1 = gfork_mem::SdlcEvent { rev: 1 };
    e1.kind.append("REQ"); e1.id.append("REQ-OLD"); e1.status.append("CONTRACTED");
    e1.cone.append("stdlib/cas.goose"); e1.actor.append("human"); e1.tier.append("user");
    e1.title.append("Old req"); e1.hlc = 100;
    assert(gfork_mem::sdlc_emit_inbox(sroot[..], e1, eh));

    var e1v = gfork_mem::SdlcEvent { rev: 2, verifier_epoch: 1 };
    e1v.kind.append("VERIFY"); e1v.id.append("REQ-OLD"); e1v.status.append("VERIFIED");
    e1v.actor.append("verifier"); e1v.tier.append("verifier"); e1v.prev.append(eh[..]);
    e1v.compiler_ver.append("v1"); e1v.hlc = 101;
    assert(gfork_mem::sdlc_emit_inbox(sroot[..], e1v, eh));

    var e2 = gfork_mem::SdlcEvent { rev: 1 };
    e2.kind.append("REQ"); e2.id.append("REQ-FRESH"); e2.status.append("CONTRACTED");
    e2.cone.append("stdlib/checks.goose"); e2.deps.append("REQ-OLD"); e2.actor.append("human");
    e2.tier.append("user"); e2.title.append("Fresh req"); e2.hlc = 102;
    assert(gfork_mem::sdlc_emit_inbox(sroot[..], e2, eh));

    var e2v = gfork_mem::SdlcEvent { rev: 2, verifier_epoch: cas::VERIFIER_EPOCH };
    e2v.kind.append("VERIFY"); e2v.id.append("REQ-FRESH"); e2v.status.append("VERIFIED");
    e2v.actor.append("verifier"); e2v.tier.append("verifier"); e2v.prev.append(eh[..]);
    e2v.compiler_ver.append("v2"); e2v.hlc = 103;
    assert(gfork_mem::sdlc_emit_inbox(sroot[..], e2v, eh));

    var fid: u8[>..] = [];
    assert(gfork_mem::sdlc_emit_friction_dedup(sroot[..], "z3", "Z3_UNKNOWN", "stdlib/cas.goose", "hotspot fn_foo", fid));

    var st = gfork_mem::SdlcState {};
    assert(gfork_mem::sdlc_load_state(sroot[..], st));
    var ridxs: i64[>..] = [];
    var rscores: i64[>..] = [];
    gfork_mem::sdlc_reeval_candidates(st, cas::VERIFIER_EPOCH, ridxs, rscores);
    assert(ridxs.len == 1 && gfork_mem::sdlc_str(st, st.entities[ridxs[0]].id) == "REQ-OLD");
    assert(rscores[0] >= 2); // blast radius includes dependent REQ-FRESH!

    var status_txt: u8[>..] = [];
    gfork_mem::sdlc_format_status(st, false, status_txt);
    assert(find_bytes(status_txt[..], "vepoch=2 stale=1") >= 0);
    assert(find_bytes(status_txt[..], "Z3_UNKNOWN top-5:") >= 0);
    var status_js: u8[>..] = [];
    gfork_mem::sdlc_format_status(st, true, status_js);
    assert(find_bytes(status_js[..], "\"stale_epoch\":1") >= 0 && find_bytes(status_js[..], "\"z3_unknown_top5\":[") >= 0);
}

fn t8_gmem_cli_cone_wake_reeval_replay(gbin: const u8[:], tmp_dir: const u8[:]) {
    var wroot: u8[>..] = []; fs::join(wroot, tmp_dir, "wake_repo");
    let _ = fs::make_dirs(wroot[..]);
    var eh: u8[>..] = [];
    // Seed 9 unrelated kills BEFORE 1 cone-matching kill so linear truncation would miss it!
    for ki in 0..9 {
        var ke = gfork_mem::SdlcEvent { rev: 1 };
        ke.kind.append("KILL");
        format(ke.id, "kill_noise_", ki);
        ke.status.append("KILLED"); ke.actor.append("human"); ke.tier.append("user");
        ke.title.append("Unrelated noise kill"); ke.summary.append("nothing to do with target");
        ke.hlc = (10 + ki) as! u64;
        assert(gfork_mem::sdlc_emit_inbox(wroot[..], ke, eh));
    }
    var kmatch = gfork_mem::SdlcEvent { rev: 1 };
    kmatch.kind.append("KILL"); kmatch.id.append("kill_quantum_cone");
    kmatch.status.append("KILLED"); kmatch.cone.append("stdlib/quantum_flux.goose");
    kmatch.actor.append("human"); kmatch.tier.append("user");
    kmatch.title.append("Never skip quantum_flux fence"); kmatch.hlc = 50;
    assert(gfork_mem::sdlc_emit_inbox(wroot[..], kmatch, eh));

    var req = gfork_mem::SdlcEvent { rev: 1 };
    req.kind.append("REQ"); req.id.append("REQ-QF"); req.status.append("CONTRACTED");
    req.cone.append("stdlib/quantum_flux.goose"); req.actor.append("human"); req.tier.append("user");
    req.title.append("Harden quantum_flux"); req.hlc = 60;
    assert(gfork_mem::sdlc_emit_inbox(wroot[..], req, eh));

    let r_init = proc::run([gbin, "run", "--no-z3", "--no-bce", "tools/cli/gmem.goose", "--", "init", "--dir", wroot[..]], "", "", 45000);
    assert(r_init.code == 0);
    let r_wake = proc::run([gbin, "run", "--no-z3", "--no-bce", "tools/cli/gmem.goose", "--", "wake", "--dir", wroot[..], "--role=implementor", "--next"], "", "", 45000);
    assert(r_wake.code == 0 && find_bytes(r_wake.out[..], "kill_quantum_cone") >= 0);

    let r_reev = proc::run([gbin, "run", "--no-z3", "--no-bce", "tools/cli/gmem.goose", "--", "sdlc", "reeval", "--dir", wroot[..], "--json"], "", "", 45000);
    assert(r_reev.code == 0 && find_bytes(r_reev.out[..], "\"sub\":\"reeval\"") >= 0);
    let r_rep = proc::run([gbin, "run", "--no-z3", "--no-bce", "tools/cli/gmem.goose", "--", "sdlc", "replay-episodes", "--dir", wroot[..], "--json"], "", "", 45000);
    assert(r_rep.code == 0 && find_bytes(r_rep.out[..], "\"sub\":\"replay-episodes\"") >= 0);
}

fn t9_sdlc_verify_cli_and_audit_surface(gbin: const u8[:], tmp_dir: const u8[:]) {
    let r_st = proc::run([gbin, "run", "--no-z3", "--no-bce", "tools/sdlc_verify.goose", "--", "verify", "--self-test"], "", "", 90000);
    assert(r_st.code == 0);
    let r_mat = proc::run([gbin, "run", "--no-z3", "--no-bce", "tools/sdlc_verify.goose", "--", "verify", "--audit-matrix", "--format=json"], "", "", 45000);
    assert(r_mat.code == 0 && find_bytes(r_mat.out[..], "\"surface_constrained_files\":") >= 0);

    var clean_f: u8[>..] = []; fs::join(clean_f, tmp_dir, "surf_clean.goose");
    assert(write_file(clean_f[..],
        "import std;\npure checkfree fn safe_id(x: i64) -> i64 requires x >= 0 ensures result == x { return x; }\nfn main() { let _ = safe_id(1); }\n"));
    let r_surf = proc::run([gbin, "run", "--no-z3", "--no-bce", "tools/sdlc_verify.goose", "--", "verify", "--audit-surface", "--format=json", clean_f[..]], "", "", 45000);
    assert(r_surf.code == 0 && find_bytes(r_surf.out[..], "\"constrained_fns\":1") >= 0 && find_bytes(r_surf.out[..], "\"kept_checks\":2") >= 0);

    var tot_f: u8[>..] = []; fs::join(tot_f, tmp_dir, "reg_total_ok.goose");
    assert(write_file(tot_f[..],
        "import std;\npure checkfree fn add_u8(a: u8, b: u8) -> i64 { return a + b; }\nfn main() { let _ = add_u8(1, 2); }\n"));
    let r_reg_ok = proc::run([gbin, "run", "--no-z3", "--no-bce", "tools/sdlc_verify.goose", "--", "verify", "--tier=1", "--regime=total,deterministic,zero-trust,kernel", "--no-auto-friction", tot_f[..]], "", "", 45000);
    assert(r_reg_ok.code == 0);

    var bad_f: u8[>..] = []; fs::join(bad_f, tmp_dir, "reg_cli_bad.goose");
    assert(write_file(bad_f[..],
        "import std, os;\nfn impure_ts() -> i64 { return clock_ns(); }\nfn main() { let _ = impure_ts(); }\n"));
    let r_reg_bad = proc::run([gbin, "run", "--no-z3", "--no-bce", "tools/sdlc_verify.goose", "--", "verify", "--tier=0", "--regime=deterministic", "--no-auto-friction", bad_f[..]], "", "", 45000);
    assert(r_reg_bad.code != 0 && (find_bytes(r_reg_bad.out[..], "REGIME_VIOL(deterministic)") >= 0 || find_bytes(r_reg_bad.err[..], "REGIME_VIOL(deterministic)") >= 0));
}

fn t10_tune_inverted_oracle_canary(gbin: const u8[:]) {
    let r_t = proc::run([gbin, "run", "--no-z3", "--no-bce", "tools/tune.goose", "--", "--self-test"], "", "", 90000);
    assert(r_t.code == 0);
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var td: u8[>..] = [];
    assert(temp_dir(td));
    var work: u8[>..] = [];
    fs::join(work, td[..], str("gfork_p53c_regimes_", pid(), "_", clock_ns()));
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    t1_cas_verifier_epoch_receipts();
    t2_checks_regimes_and_waivers(gbin[..], work[..]);
    t3_stage3_ct_wrap_instrumentation(gbin[..], work[..]);
    t4_policy_read_idor_and_discarded_bool(gbin[..], work[..]);
    t5_antigolf_exact_token_counts();
    t6_sdlc_meta_nlms_monotone_and_replay(work[..]);
    t7_sdlc_epoch_reeval_and_z3_top5(work[..]);
    t8_gmem_cli_cone_wake_reeval_replay(gbin[..], work[..]);
    t9_sdlc_verify_cli_and_audit_surface(gbin[..], work[..]);
    t10_tune_inverted_oracle_canary(gbin[..]);
    print("PHASE53C_REGIMES_EPOCH_VERIFY: 10/10 PASS\n");
}
