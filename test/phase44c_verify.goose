// Stage 44C Comprehensive Verification Gate (`test/phase44c_verify.goose`):
// Verifies BOTH Stage 44C Flagships end-to-end:
//   t1: Flagship 1 (`examples/verified_claim_sm.goose`) debug run + `FraudTrm` bake + `#sm::machine` FlowHarness BFS & TLA+ skeleton
//   t2: Flagship 1 `goose check --verdict=full --format=json` (`verdict: PASS`, 0 traps, 0 kept) + `--spec-lock` pass & tamper reject
//   t3: Flagship 1 `--release` build/run (`0 B` verify strip) + negative compile-fail proving `tla_skeleton_src` is stripped
//   t4: Flagship 1 100k-seed `SimDecisionModel` drift+injection VOPR + `gfork_prism` IMDP SLA (`decide_export_sim_imdp_choice` + Tarski OVI cert)
//   t5: Flagship 1 DICE* `CompactMmr` + `WitnessPin` + Ed25519 `tools/evidence_bundle --model-mmr --require-pass` + `--verify --pub` & tamper reject
//   t6: Flagship 2 (`bench/ml_pilots/p3_wall_ads/p3_real_pipeline.goose`) 720p60 (<8.5 ms) & 1080p60 (<13.0 ms), <2% bleed, 0 malloc, 0 MiB dGPU, `--record-demo` + `<600 KiB` WebP asset check
import std, os, fs, proc, http_client, gfork_prism, merkle_log, s3_dr;
import gfork_ml from "../packages/gfork_ml";
import gfork_opt from "../packages/gfork_opt";
import gfork_decide from "../packages/gfork_decide";

fn find_goose_bin() -> u8[>..] {
    var b: u8[>..] = [];
    if env("GOOSE_BIN", b) && b.len > 0 && file_exists(b[..]) { return b; }
    if TARGET_OS == "windows" && file_exists("build_win/goose.exe") { b.append("build_win/goose.exe"); return b; }
    if file_exists("build/goose") { b.append("build/goose"); return b; }
    b.append("goose");
    return b;
}

fn run_cmd(av: const (const u8[:])[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    out.clear(); err.clear();
    return proc::run_args(av, out, err);
}

pure fn hex_nib(c: u8) -> u8 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return 10 + (c - 'a'); }
    if c >= 'A' && c <= 'F' { return 10 + (c - 'A'); }
    return 0;
}

pure fn decode_hex32(h: const u8[:]) -> u8[32] {
    var out: u8[32] = [0; 32];
    if h.len < 64 { return out; }
    for i in 0..32 {
        out[i] = (hex_nib(h[i * 2]) << 4) | hex_nib(h[i * 2 + 1]);
    }
    return out;
}

pure fn encode_hex32(d: const u8[32]&) -> u8[64] {
    let hx: u8[16] = ['0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'];
    var out: u8[64] = [0; 64];
    for i in 0..32 {
        out[i * 2]     = hx[(d[i] >> 4) as i64];
        out[i * 2 + 1] = hx[(d[i] & 15) as i64];
    }
    return out;
}

pure fn extract_field_f64(s: const u8[:], key: const u8[:]) -> f64, bool {
    let p = find_bytes(s, key);
    if p < 0 { return 0.0, false; }
    var i = p + key.len;
    var neg = false;
    if i < s.len && s[i] == '-' { neg = true; i += 1; }
    var iv: f64 = 0.0;
    var any = false;
    while i < s.len && s[i] >= '0' && s[i] <= '9' {
        iv = iv * 10.0 + (s[i] - '0');
        i += 1; any = true;
    }
    if i < s.len && s[i] == '.' {
        i += 1;
        var scale: f64 = 0.1;
        while i < s.len && s[i] >= '0' && s[i] <= '9' {
            iv += (s[i] - '0') * scale;
            scale *= 0.1;
            i += 1; any = true;
        }
    }
    return if neg { -iv } else { iv }, any;
}

fn extract_hex64_after(s: const u8[:], key: const u8[:], out: u8[64]&) -> bool {
    let p = find_bytes(s, key);
    if p < 0 || p + key.len + 64 > s.len { return false; }
    let base = p + key.len;
    for i in 0..64 {
        let c = s[base + i];
        let ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if !ok { return false; }
        out[i] = c;
    }
    return true;
}

// Helper: replaces all occurrences of `needle` in `src` with `repl`.
fn replace_all_bytes(src: const u8[:], needle: const u8[:], repl: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    var i: i64 = 0;
    while i < src.len {
        let p = find_bytes(src[i..], needle);
        if p < 0 { out.append(src[i..]); break; }
        out.append(src[i..i + p]);
        out.append(repl);
        i += p + needle.len;
    }
    return out;
}

// ---- Test 1: Debug Run of `examples/verified_claim_sm.goose` + REAL `ClaimMachine` `FlowHarness` BFS ----
fn t1_claim_sm_debug_and_bfs(gbin: const u8[:], tmp_dir: const u8[:], model_hex_out: u8[64]&) -> bool {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = run_cmd([gbin, "run", "examples/verified_claim_sm.goose"], out, err);
    if rc != 0 { print("t1 err: ", out[..], err[..]); }
    assert(rc == 0 && find_bytes(out[..], "VERIFIED_CLAIM_SM: PASS") >= 0);
    assert(find_bytes(out[..], "release=false") >= 0);
    assert(extract_hex64_after(out[..], "model_blake3=", model_hex_out));

    // Exercise universal-adversary `FlowHarness` BFS directly on the REAL `examples/verified_claim_sm.goose`!
    var cwd_buf: u8[>..] = [];
    assert(cwd(cwd_buf));
    var cwd_fwd: u8[>..] = [];
    for b in cwd_buf { cwd_fwd.push(if b == '\\' { '/' } else { b }); }

    var orig_src: u8[>..] = [];
    assert(read_file("examples/verified_claim_sm.goose", orig_src));
    let s1 = replace_all_bytes(orig_src[..], "\"../packages/gfork_ml\"", str("\"", cwd_fwd[..], "/packages/gfork_ml\"")[..]);
    let s2 = replace_all_bytes(s1[..], "\"../packages/gfork_sm\"", str("\"", cwd_fwd[..], "/packages/gfork_sm\"")[..]);
    let s3 = replace_all_bytes(s2[..], "\"fraud_trm.gfm\"", str("\"", cwd_fwd[..], "/examples/fraud_trm.gfm\"")[..]);
    var s4 = replace_all_bytes(s3[..], "fn main() {", "fn orig_main() {");
    s4.append(
        "\nfn main() {\n"
    );
    s4.append("    orig_main();\n");
    s4.append("    assert(ClaimMachine_HAS_NEURO_DECISION && ClaimMachine_NEURO_CMD_MASK == 2);\n");
    s4.append("    let rep = sm::flow_harness_bfs(ClaimMachine {}, 6, (1 << 2) | (1 << 3) | (1 << 4), 4096) { s, ci, a => claim_step_adapter(s, ci, a) };\n");
    s4.append("    assert(rep.ok && rep.violations == 0 && rep.states >= 5 && rep.neuro_branches >= 20);\n");
    s4.append("    let tla = ClaimMachine_tla_skeleton_src();\n");
    s4.append("    assert(find_bytes(tla[..], \"MODULE ClaimMachine\") >= 0);\n");
    s4.append("    print(\"BFS_HARNESS_OK states=\", rep.states, \" neuro=\", rep.neuro_branches);\n}\n");

    let bfs_path = str(tmp_dir, "/claim_bfs_harness.goose");
    assert(write_file(bfs_path[..], s4[..]));
    defer { let _ = delete_file(bfs_path[..]); }
    let rc_b = run_cmd([gbin, "run", bfs_path[..]], out, err);
    if rc_b != 0 { print("t1 bfs err: ", out[..], err[..]); }
    assert(rc_b == 0 && find_bytes(out[..], "BFS_HARNESS_OK") >= 0);

    print("PASS: t1_claim_sm_debug_and_bfs");
    return true;
}

// ---- Test 2: `--verdict=full` (`verdict: PASS`, 0 traps, 0 kept) + `--spec-lock` Pin & Tamper Reject ----
fn t2_claim_sm_verdict_full_and_spec_lock(gbin: const u8[:]) -> bool {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = run_cmd([gbin, "check", "--verdict=full", "--format=json", "examples/verified_claim_sm.goose"], out, err);
    if rc != 0 { print("t2 err: ", out[..], err[..]); }
    let raw_j: const u8[:] = if out.len > 0 { out[..] } else { err[..] };
    assert(rc == 0 && find_bytes(raw_j, "\"verdict\":\"PASS\"") >= 0);
    assert(find_bytes(raw_j, "\"contracts\":{\"proved\":16,\"total\":16,\"vacuous\":0,\"kept\":0,") >= 0);
    assert(find_bytes(raw_j, "\"mutants\":{\"killed\":1,\"total\":1,\"survived\":0,") >= 0);
    assert(find_bytes(raw_j, "\"surviving_traps\":{\"total\":0,") >= 0);
    assert(find_bytes(raw_j, "\"program\":{\"traps\":0,\"bounds\":0,\"div\":0,\"overflow\":0,\"assert\":0,\"abort\":0,\"extern\":0,\"trusted\":0,\"narrowing\":0}") >= 0);
    var sl: u8[64] = [0; 64];
    assert(extract_hex64_after(raw_j, "\"hardened_spec_lock_blake3\":\"", sl));

    let sl_arg = str("--spec-lock=", sl[..]);
    let rc_pin = run_cmd([gbin, "check", "--verdict=full", sl_arg[..], "examples/verified_claim_sm.goose"], out, err);
    assert(rc_pin == 0);

    // Tampered spec-lock MUST fail closed!
    let rc_bad = run_cmd([gbin, "check", "--verdict=full", "--spec-lock=0000000000000000000000000000000000000000000000000000000000000000", "examples/verified_claim_sm.goose"], out, err);
    assert(rc_bad != 0);

    print("PASS: t2_claim_sm_verdict_full_and_spec_lock");
    return true;
}

// ---- Test 3: `--release` 0 B Strip (Positive Run + Negative Compile-Fail) ----
fn t3_claim_sm_release_strip(gbin: const u8[:], tmp_dir: const u8[:]) -> bool {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rel_bin = str(tmp_dir, "/verified_claim_rel", if TARGET_OS == "windows" { ".exe" } else { "" });
    let rc_b = run_cmd([gbin, "build", "--release", "-o", rel_bin[..], "examples/verified_claim_sm.goose"], out, err);
    if rc_b != 0 { print("t3 rel build err: ", out[..], err[..]); }
    assert(rc_b == 0);
    defer { let _ = delete_file(rel_bin[..]); }

    let av_r: (const u8[:])[1] = [rel_bin[..]];
    let rc_r = run_cmd(av_r[..], out, err);
    assert(rc_r == 0 && find_bytes(out[..], "VERIFIED_CLAIM_SM: PASS") >= 0 && find_bytes(out[..], "release=true") >= 0);

    // Negative compile-fail: calling `ClaimMachine_tla_skeleton_src()` under `--release` MUST fail!
    var cwd_buf: u8[>..] = [];
    assert(cwd(cwd_buf));
    var cwd_fwd: u8[>..] = [];
    for b in cwd_buf { cwd_fwd.push(if b == '\\' { '/' } else { b }); }
    let neg_path = str(tmp_dir, "/claim_rel_neg.goose");
    let neg_src = str(
        "import std, app;\n",
        "import gfork_sm from \"", cwd_fwd[..], "/packages/gfork_sm\";\n",
        "#insert #run app::wire([sm::p(\"", cwd_fwd[..], "/packages/gfork_sm\")], \"run\", \"fused\");\n",
        "enum C { Go }\n#sm::machine struct ClaimNeg { x: i64 = 0 }\n",
        "pure fn decide(s: const ClaimNeg&, c: C) -> i64 { let _ = c; return s.x; }\n",
        "fn main() { let _ = ClaimNeg_tla_skeleton_src(); }\n"
    );
    assert(write_file(neg_path[..], neg_src[..]));
    defer { let _ = delete_file(neg_path[..]); }
    let neg_bin = str(tmp_dir, "/claim_rel_neg", if TARGET_OS == "windows" { ".exe" } else { "" });
    let rc_neg = run_cmd([gbin, "build", "--release", "-o", neg_bin[..], neg_path[..]], out, err);
    assert(rc_neg != 0 && (find_bytes(err[..], "ClaimNeg_tla_skeleton_src") >= 0 || find_bytes(out[..], "ClaimNeg_tla_skeleton_src") >= 0));
    let _ = delete_file(neg_bin[..]);

    print("PASS: t3_claim_sm_release_strip");
    return true;
}

// ---- Test 4: 100k-Seed `SimDecisionModel` VOPR + `gfork_prism` IMDP SLA + Tarski OVI Cert ----
fn t4_claim_sm_vopr_100k_and_imdp_tarski() -> bool {
    var sim_m = gfork_decide::SimDecisionModel {
        seed: 44044,
        fault_rate_pct: 5,
        inject_rate_pct: 10,
        drift_after_step: 40000,
        base_acc_pct: 95,
        drift_acc_pct: 65,
        ..
    };
    var cb = http_client::CircuitBreaker {};
    var crc = gfork_opt::CrcCalibrator {};
    let grid: f64[8] = [0.55, 0.65, 0.72, 0.78, 0.84, 0.88, 0.92, 0.96];
    gfork_opt::crc_init(crc, 0.06, 1.0, grid[..]);
    for _ in 0..100000 {
        let _, _ = gfork_decide::sim_step_noul(sim_m, cb, crc, false);
    }
    let cond_err = if sim_m.accepted_total > 0 { (sim_m.accepted_errors as f64) / sim_m.accepted_total } else { 1.0 };
    assert(sim_m.accepted_total > 10000 && cond_err < 0.08 && sim_m.injections_caught > 1000);

    // Export 100k-seed empirical Tier-2 outcomes to Conformal IMDP & verify bad-payout SLA via Tarski OVI cert!
    var mdp = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(mdp, 4, 1);
    gfork_prism::mdp_begin_state(mdp);
    assert(gfork_decide::decide_export_sim_imdp_choice(mdp, 0, 1, 2, 3, sim_m, 0.05));
    let d1: u32[1] = [1]; let p1: f64[1] = [1.0];
    let d2: u32[1] = [2]; let d3: u32[1] = [3];
    gfork_prism::mdp_begin_state(mdp); gfork_prism::mdp_add_choice_exact(mdp, 0, d1[..], p1[..]);
    gfork_prism::mdp_begin_state(mdp); gfork_prism::mdp_add_choice_exact(mdp, 0, d2[..], p1[..]);
    gfork_prism::mdp_begin_state(mdp); gfork_prism::mdp_add_choice_exact(mdp, 0, d3[..], p1[..]);
    gfork_prism::mdp_finalize(mdp);
    let bad_tgts: u8[4] = [0, 0, 1, 0];
    var lo_c: f64[>..] = [];
    var hi_c: f64[>..] = [];
    let pcfg = gfork_prism::PrismConfig { eps: 1.0e-6, max_iters: 2000, use_ovi: true };
    let pres, pok = gfork_prism::prism_reach_with_cert(mdp, bad_tgts[..], gfork_prism::PrismMode.PmaxOpt, pcfg, lo_c, hi_c);
    assert(pok && pres.p_hi < 0.08);
    assert(gfork_prism::prism_verify_ovi_cert(mdp, bad_tgts[..], lo_c[..], hi_c[..], gfork_prism::PrismMode.PmaxOpt, 1.0e-5));

    print("PASS: t4_claim_sm_vopr_100k_and_imdp_tarski");
    return true;
}

// ---- Test 5: DICE* `CompactMmr` + `WitnessPin` + Ed25519 `evidence_bundle --model-mmr --require-pass` ----
fn t5_evidence_bundle_model_mmr(gbin: const u8[:], tmp_dir: const u8[:], model_hex: const u8[64]&) -> bool {
    var mmr = merkle_log::CompactMmr {};
    merkle_log::compact_init(mmr);
    let model_dig = decode_hex32(model_hex[..]);
    let root = gfork_decide::model_append_mmr(mmr, model_dig);
    let root_hex = encode_hex32(root);
    let pin = s3_dr::WitnessPin {
        enabled: true, min_version: 1, expected_signer_kid: 1,
        check_mmr: true, min_merkle_n: 1, expected_mmr_root: root,
    };
    assert(gfork_decide::model_verify_witness_pin(pin, 1, 1, mmr));
    assert(!gfork_decide::model_verify_witness_pin(pin, 0, 1, mmr));

    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let ev_bin = str(tmp_dir, "/ev_bundle_44c", if TARGET_OS == "windows" { ".exe" } else { "" });
    assert(run_cmd([gbin, "build", "--fast", "--no-z3", "-o", ev_bin[..], "tools/evidence_bundle.goose"], out, err) == 0);
    defer { let _ = delete_file(ev_bin[..]); }

    let b_path = str(tmp_dir, "/claim_bundle.json");
    let pub_path = str(tmp_dir, "/claim_pub.pem");
    defer { let _ = delete_file(b_path[..]); let _ = delete_file(pub_path[..]); }

    let ev_s: const u8[:] = ev_bin[..];
    let rc_e = run_cmd([ev_s, "--emit", "examples/verified_claim_sm.goose",
                        "--out", b_path[..], "--pub-out", pub_path[..],
                        "--model-mmr", root_hex[..], "--goose", gbin, "--require-pass"], out, err);
    if rc_e != 0 { print("t5 emit err: ", out[..], err[..]); }
    assert(rc_e == 0 && find_bytes(out[..], "verdict_full=true") >= 0);

    let rc_v = run_cmd([ev_s, "--verify", b_path[..], "--pub", pub_path[..]], out, err);
    if rc_v != 0 { print("t5 verify err: ", out[..], err[..]); }
    assert(rc_v == 0 && find_bytes(out[..], "evidence_bundle: PASS") >= 0);

    // Tampered bundle MUST fail Ed25519 signature verification!
    var raw_b: u8[>..] = [];
    assert(read_file(b_path[..], raw_b));
    let p_mmr = find_bytes(raw_b[..], root_hex[..]);
    assert(p_mmr >= 0);
    raw_b[p_mmr] = if raw_b[p_mmr] == 'a' { 'b' } else { 'a' };
    let bad_b = str(tmp_dir, "/claim_bundle_tampered.json");
    assert(write_file(bad_b[..], raw_b[..]));
    defer { let _ = delete_file(bad_b[..]); }
    let rc_tv = run_cmd([ev_s, "--verify", bad_b[..], "--pub", pub_path[..]], out, err);
    assert(rc_tv != 0);

    print("PASS: t5_evidence_bundle_model_mmr");
    return true;
}

// ---- Test 6: Flagship 2 Real-Game `P3` 720p60 & 1080p60 + `--record-demo` + `<600 KiB` WebP Gate ----
fn t6_p3_real_pipeline_and_webp(gbin: const u8[:], tmp_dir: const u8[:]) -> bool {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let p3_bin = str(tmp_dir, "/p3_real_44c", if TARGET_OS == "windows" { ".exe" } else { "" });
    let rc_b = run_cmd([gbin, "build", "--release", "--cpu=native", "-o", p3_bin[..],
                        "bench/ml_pilots/p3_wall_ads/p3_real_pipeline.goose"], out, err);
    if rc_b != 0 { print("t6 p3 build err: ", out[..], err[..]); }
    assert(rc_b == 0);
    defer { let _ = delete_file(p3_bin[..]); }

    let p3_s: const u8[:] = p3_bin[..];
    // 6a. 720p60 gate (`< 8.5 ms/frame`, `< 2.0%` bleed, `0` dGPU VRAM, `0` malloc)
    let rc_720 = run_cmd([p3_s, "--720p", "--frames", "24"], out, err);
    assert(rc_720 == 0 && find_bytes(out[..], "dgpu_vram_mib=0 heap_mallocs_in_loop=0") >= 0);
    let ms720, ok_m7 = extract_field_f64(out[..], "avg_ms=");
    let bl720, ok_b7 = extract_field_f64(out[..], "bleed_pct=");
    let ad720, ok_a7 = extract_field_f64(out[..], "ad_px=");
    assert(ok_m7 && ms720 > 0.0 && ms720 < 8.5 && ok_b7 && bl720 < 2.0 && ok_a7 && ad720 > 500000.0);

    // 6b. 1080p60 gate (`< 13.0 ms/frame`, `< 2.0%` bleed)
    let rc_1080 = run_cmd([p3_s, "--1080p", "--frames", "18"], out, err);
    assert(rc_1080 == 0);
    let ms1080, ok_m10 = extract_field_f64(out[..], "avg_ms=");
    let bl1080, ok_b10 = extract_field_f64(out[..], "bleed_pct=");
    assert(ok_m10 && ms1080 > 0.0 && ms1080 < 13.0 && ok_b10 && bl1080 < 2.0);

    // 6c. `--record-demo` emits side-by-side frames + 4-frame contact sheet (`P6\n` header verified!)
    let demo_dir = str(tmp_dir, "/p3_rec");
    let rc_rec = run_cmd([p3_s, "--record-demo", demo_dir[..]], out, err);
    assert(rc_rec == 0 && find_bytes(out[..], "RECORDED_DEMO") >= 0);
    assert(file_exists(str(demo_dir[..], "/frame_00.ppm")[..]));
    assert(file_exists(str(demo_dir[..], "/frame_47.ppm")[..]));
    var cs_bytes: u8[>..] = [];
    assert(read_file(str(demo_dir[..], "/contact_sheet.ppm")[..], cs_bytes));
    assert(cs_bytes.len > 100000 && cs_bytes[0] == 'P' && cs_bytes[1] == '6' && cs_bytes[2] == '\n');
    for fi in 0..48 {
        let fnum = if fi < 10 { str("0", fi) } else { str(fi) };
        let _ = delete_file(str(demo_dir[..], "/frame_", fnum[..], ".ppm")[..]);
    }
    let _ = delete_file(str(demo_dir[..], "/contact_sheet.ppm")[..]);

    // 6d. Committed animated WebP asset `< 600 KiB` with valid `RIFF....WEBP` header!
    var webp: u8[>..] = [];
    assert(read_file("docs/assets/p3_wall_ads_demo.webp", webp));
    assert(webp.len > 1024 && webp.len < 614400);
    assert(webp[0] == 'R' && webp[1] == 'I' && webp[2] == 'F' && webp[3] == 'F');
    assert(webp[8] == 'W' && webp[9] == 'E' && webp[10] == 'B' && webp[11] == 'P');

    print("PASS: t6_p3_real_pipeline_and_webp");
    return true;
}

fn main() {
    let gbin = find_goose_bin();
    let tmp_dir = str(temp_dir()[..], "/goose_p44c_", pid(), "_", time_ns());
    let _ = make_dir(tmp_dir[..]);

    var model_hex: u8[64] = [0; 64];
    assert(t1_claim_sm_debug_and_bfs(gbin[..], tmp_dir[..], model_hex));
    assert(t2_claim_sm_verdict_full_and_spec_lock(gbin[..]));
    assert(t3_claim_sm_release_strip(gbin[..], tmp_dir[..]));
    assert(t4_claim_sm_vopr_100k_and_imdp_tarski());
    assert(t5_evidence_bundle_model_mmr(gbin[..], tmp_dir[..], model_hex));
    assert(t6_p3_real_pipeline_and_webp(gbin[..], tmp_dir[..]));

    print("PHASE44C_VERIFY: 6/6 PASS");
}
