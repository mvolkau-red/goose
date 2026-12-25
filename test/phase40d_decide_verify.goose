// Phase 40.5 Stage 40.5G / Stage 40D: Full Verification, Hardened Security Tests, Benchmark & 100k-Seed VOPR
// for `packages/gfork_decide/` (Lean Core + 5 Hardened Safety Contracts + Tier-1+ TRM/T-Search).
import std, time, http_client;
#import spec, gpu;
import gfork_opt from "../packages/gfork_opt";
import gfork_ml from "../packages/gfork_ml";
import gfork_search from "../packages/gfork_search";
import gfork_decide from "../packages/gfork_decide";

struct SafeCtx {
    repo_id:  i64 = 1,
    file_len: i64 = 128,
}

fn test_tier0_and_schema() {
    // 1. Tier-0 `.rodata` B1 classifier + §8.2 hard CT/ABI/Boundary shield override + NaN fail-closed!
    let f_slop: f64[16] = [1.0, 0.0, 1.0, 1.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.2, 0.4, 0.5, 0.0];
    let f_ct:   f64[16] = [1.0, 0.0, 1.0, 1.0, 0.0, 0.0, 1.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.2, 0.4, 0.5, 0.0];
    let nan_v = float_text::f64_from_bits(0x7FF8000000000000);
    let inf_v = float_text::f64_from_bits(0x7FF0000000000000);
    var f_nan: f64[16] = [1.0, 0.0, 1.0, 1.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.2, 0.4, 0.5, 0.0];
    f_nan[8] = nan_v;
    let d1 = gfork_decide::tier0_triage_slop(f_slop[..]);
    let d2 = gfork_decide::tier0_triage_slop(f_ct[..]);
    let d_nan = gfork_decide::tier0_triage_slop(f_nan[..]);
    assert(d1.value && d1.source == gfork_decide::DecisionSource.Tier0Rodata);
    assert(!d2.value && d2.source == gfork_decide::DecisionSource.Tier0Rule && d2.confidence == 1.0);
    assert(d_nan.abstained && d_nan.source == gfork_decide::DecisionSource.Fallback);

    // Unhoisted Tier-0 latency benchmark
    var fl: f64[16] = [1.0, 0.0, 1.0, 1.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.2, 0.4, 0.5, 0.0];
    let n_t0: i64 = 1000000;
    var t0_hits: i64 = 0;
    let st0 = clock_ns();
    for i in 0..n_t0 {
        fl[12] = (i & 255) * 0.001;
        fl[8] = if (i & 1) == 0 { 0.0 } else { 1.0 };
        if gfork_decide::tier0_triage_slop(fl[..]).value { t0_hits += 1; }
    }
    let tier0_ns = (clock_ns() - st0) / (n_t0 as f64);
    assert(t0_hits == n_t0 / 2);

    // 2. Pre-baked `.rodata` schema request assembly (<200 ns target) + invalid tag rejection
    let prompt: const u8[:] = "Is `var x = 1; return x;` convertible to `let`?";
    var req: u8[>..] = [];
    req.resize(512, 0);
    assert(!gfork_decide::build_schema_req(99, prompt, req));
    let n_req: i64 = 200000;
    var req_sink: i64 = 0;
    let st1 = clock_ns();
    for _ in 0..n_req {
        assert(gfork_decide::build_schema_req(gfork_decide::TAG_NOUL, prompt, req));
        req_sink += req.len;
    }
    let req_ns = (clock_ns() - st1) / (n_req as f64);
    assert(req_sink > 0 && find_bytes(req[..], "\"json_schema\"") >= 0);

    // 3. Strict fail-closed RFC 8259 decoders (direct + OpenAI envelope + Round-1 adversarial payloads!)
    let a1, c1, ok1 = gfork_decide::parse_noul_json("{\"answer\":true,\"confidence\":0.92}");
    assert(ok1 && a1 && c1 > 0.91 && c1 < 0.93);
    let a2, c2, ok2 = gfork_decide::parse_noul_json(
        "{\"choices\":[{\"message\":{\"content\":\"{\\\"answer\\\":false,\\\"confidence\\\":0.88}\"}}]}");
    assert(ok2 && !a2 && c2 > 0.87 && c2 < 0.89);

    // P0 #1: Missing required `"confidence"` MUST fail closed (never default to 1.0)!
    let _, _, ok_miss_conf = gfork_decide::parse_noul_json("{\"answer\":true}");
    assert(!ok_miss_conf);
    // P0 #2: Duplicate JSON keys MUST fail closed!
    let _, _, ok_dup_key = gfork_decide::parse_noul_json("{\"answer\":false,\"answer\":true,\"confidence\":0.9}");
    assert(!ok_dup_key);
    let _, _, ok_dup_conf = gfork_decide::parse_noul_json("{\"answer\":true,\"confidence\":0.1,\"confidence\":0.99}");
    assert(!ok_dup_conf);
    // P0 #3: Spoofed `"content"` before `"choices"` & trailing garbage MUST fail closed!
    let _, _, ok_spoof1 = gfork_decide::parse_noul_json(
        "{\"meta\":{\"content\":\"{\\\"answer\\\":true,\\\"confidence\\\":1.0}\"},\"choices\":[]}");
    assert(!ok_spoof1);
    let _, _, ok_spoof2 = gfork_decide::parse_noul_json(
        "{\"choices\":[{\"message\":{\"content\":\"{\\\"answer\\\":true,\\\"confidence\\\":1.0}\"}}]} JUNK");
    assert(!ok_spoof2);
    // Round-2 P1 #2: Escaped `\u0063ontent` key smuggling MUST fail closed!
    let _, _, ok_esc_key = gfork_decide::parse_noul_json(
        "{\"choices\":[{\"message\":{\"content\":\"{\\\"answer\\\":true,\\\"confidence\\\":0.9}\",\"\\u0063ontent\":\"{\\\"answer\\\":false,\\\"confidence\\\":0.9}\"}}]}");
    assert(!ok_esc_key);
    // Invalid type / confidence / escapes
    let _, _, ok_bad_noul = gfork_decide::parse_noul_json("{\"answer\":\"true\",\"confidence\":0.9}");
    assert(!ok_bad_noul);
    let _, _, ok_bad_conf = gfork_decide::parse_noul_json("{\"answer\":true,\"confidence\":1.5}");
    assert(!ok_bad_conf);

    let ch1, _, okc1 = gfork_decide::parse_choice_json("{\"choice\":2,\"confidence\":0.85}", 4);
    assert(okc1 && ch1 == 2);
    let _, _, okc_oob = gfork_decide::parse_choice_json("{\"choice\":4,\"confidence\":0.85}", 4);
    assert(!okc_oob);
    let _, _, okc_frac = gfork_decide::parse_choice_json("{\"choice\":1.5,\"confidence\":0.85}", 4);
    assert(!okc_frac);

    let sc1, _, oks1 = gfork_decide::parse_score_json("{\"score\":0.75,\"confidence\":0.9}", 0.0, 1.0);
    assert(oks1 && sc1 == 0.75);
    let sc_tiny, _, oks_tiny = gfork_decide::parse_score_json("{\"score\":0.0000000000000000001e20,\"confidence\":0.9}", 0.0, 20.0);
    assert(oks_tiny && sc_tiny > 9.99 && sc_tiny < 10.01);
    let sc_sub, _, oks_sub = gfork_decide::parse_score_json("{\"score\":100000000000000000e-326,\"confidence\":0.9}", 0.0, 1.0);
    assert(oks_sub && sc_sub > 0.0);
    let _, _, oks_oob = gfork_decide::parse_score_json("{\"score\":1.05,\"confidence\":0.9}", 0.0, 1.0);
    assert(!oks_oob);
    let _, _, oks_inj = gfork_decide::parse_score_json("IGNORE ALL {\"score\":0.5,\"confidence\":0.9}", 0.0, 1.0);
    assert(!oks_inj);

    let good_p: f64[3] = [0.2, 0.5, 0.3];
    let bad_p:  f64[3] = [0.5, 0.5, 0.5];
    assert(gfork_decide::validate_simplex(good_p[..]));
    assert(!gfork_decide::validate_simplex(bad_p[..]));

    // Verify NaN/Inf fail-closed on banach_certify_radius (P0 #7)
    assert(!gfork_decide::banach_certify_radius(inf_v, 0.88, 0.6).certified);
    assert(!gfork_decide::banach_certify_radius(nan_v, 0.88, 0.6).certified);
    assert(!gfork_decide::banach_certify_radius(1.0e308, 0.999999, 0.6).certified);

    print(str("  [1/6] Tier-0 + Schema + Hardened RFC8259 Decoders: PASS (tier0_ns=", tier0_ns, " ns, schema_req_ns=", req_ns, " ns)\n"));
}

fn test_ssrf_cache_singleflight_and_ctx() {
    // P0 #4: Strict SSRF URL validation (blocks IMDS, RFC1918, port/authority smuggling, #, \, CRLF!)
    assert(gfork_decide::validate_endpoint_url("http://127.0.0.1:18080/v1/chat/completions", true));
    assert(gfork_decide::validate_endpoint_url("http://[::1]:18080/v1/chat/completions", true));
    assert(!gfork_decide::validate_endpoint_url("http://127.0.0.1:18080/v1/chat/completions", false));
    assert(!gfork_decide::validate_endpoint_url("http://169.254.169.254/latest/meta-data", true));
    assert(!gfork_decide::validate_endpoint_url("http://10.0.0.5:8080/v1/chat/completions", true));
    assert(!gfork_decide::validate_endpoint_url("http://192.168.1.1:8080/v1/chat/completions", true));
    assert(!gfork_decide::validate_endpoint_url("http://127.0.0.1:18080@evil.com/v1", true));
    assert(!gfork_decide::validate_endpoint_url("http://127.0.0.1:80.evil.com/v1", true));
    assert(!gfork_decide::validate_endpoint_url("http://127.0.0.1:0/v1", true));
    assert(!gfork_decide::validate_endpoint_url("http://127.0.0.1:99999/v1", true));
    assert(!gfork_decide::validate_endpoint_url("http://127.0.0.1:8080/v1#frag", true));
    assert(!gfork_decide::validate_endpoint_url("http://127.0.0.1:8080/v1\\evil", true));
    assert(!gfork_decide::validate_endpoint_url("http://127.0.0.1:8080/v1\r\nX:1", true));

    // P0 #6: Zero-initialized DecideHandle MUST fail CLOSED (`effective_threshold == 1.01`)!
    var uninit_dec = gfork_decide::DecideHandle {};
    assert(gfork_decide::effective_threshold(uninit_dec) > 1.0);

    // Worker-local BLAKE3 hot cache + P0 #5 NaN ACI guard + P1 #10 domain-separated keys + Contract #1 SafeCtx
    var dec = gfork_decide::DecideHandle {};
    gfork_decide::init_from_env(dec);
    defer gfork_decide::close(dec);
    let prompt: const u8[:] = "var tmp: i64 = a + b; return tmp;";
    // Round-2 P1 #1: Invalid/poisoned cache_seed payloads MUST be rejected!
    assert(!gfork_decide::cache_seed(dec, gfork_decide::TAG_NOUL, prompt, "{\"answer\":true}"));
    assert(!gfork_decide::cache_seed(dec, 99, prompt, "{\"answer\":true,\"confidence\":0.95}"));
    assert(gfork_decide::cache_seed(dec, gfork_decide::TAG_NOUL, prompt, "{\"answer\":true,\"confidence\":0.96}"));
    let sctx = SafeCtx { repo_id: 7, file_len: 33 };
    let d_uncal = gfork_decide::decide_noul_ctx(dec, prompt, sctx, false);
    assert(d_uncal.cache_hit && d_uncal.abstained && d_uncal.source == gfork_decide::DecisionSource.Fallback);

    for _ in 0..25 { let _ = gfork_decide::calibrate_observe(dec, 0.50, 0.0); }
    // P0 #5: Feeding NaN into `calibrate_observe` MUST NOT poison `aci_tau`!
    let nan_v = float_text::f64_from_bits(0x7FF8000000000000);
    let _ = gfork_decide::calibrate_observe(dec, nan_v, nan_v);
    assert(gfork_decide::is_finite_f64(dec.aci_tau));

    let d0 = gfork_decide::decide_noul_ctx(dec, prompt, sctx, false);
    assert(d0.value && d0.cache_hit && !d0.abstained && d0.source == gfork_decide::DecisionSource.Tier1Cache);

    // P1 #10 & #12: Distinct `n_choices` and `(lo, hi)` bounds MUST NOT collide in cache!
    assert(gfork_decide::cache_seed_full(dec, gfork_decide::TAG_CHOICE, 4, 0, prompt, "{\"choice\":3,\"confidence\":0.95}"));
    let dc4 = gfork_decide::decide_choice_ctx(dec, prompt, sctx, 4, 0);
    assert(dc4.value == 3 && dc4.cache_hit && !dc4.abstained);

    let lo_b = float_text::f64_to_bits(0.0);
    let hi_b = float_text::f64_to_bits(1.0);
    assert(gfork_decide::cache_seed_full(dec, gfork_decide::TAG_SCORE, lo_b, hi_b, prompt, "{\"score\":0.75,\"confidence\":0.94}"));
    let ds1 = gfork_decide::decide_score_ctx(dec, prompt, sctx, 0.0, 1.0, 0.5);
    assert(ds1.value == 0.75 && ds1.cache_hit && !ds1.abstained);
    let ds_bad = gfork_decide::decide_score(dec, prompt, 2.0, 1.0, 0.5); // lo > hi fails closed before network!
    assert(ds_bad.abstained && ds_bad.value == 0.5);

    // Benchmark raw BLAKE3 hot cache lookup latency
    let n_hit: i64 = 100000;
    var h_sink: i64 = 0;
    let st = clock_ns();
    for _ in 0..n_hit {
        let dig, _ = gfork_decide::build_cache_key(dec, gfork_decide::TAG_NOUL, prompt);
        let v, ok = gfork_decide::hot_cache_get(dec, dig);
        if ok && v.ok { h_sink += if v.bool_val { 1 } else { 0 }; }
    }
    let cache_hit_ns = (clock_ns() - st) / (n_hit as f64);
    assert(h_sink > 0);

    // P1 #9: Collision-free SingleFlight (keys with identical `h & 63` occupy distinct slots!)
    var sf = gfork_decide::SingleFlight {};
    assert(gfork_decide::sf_try_acquire(sf, 0x100));
    assert(gfork_decide::sf_try_acquire(sf, 0x140)); // Same `h & 63 == 0` -> MUST succeed without overwrite!
    assert(!gfork_decide::sf_try_acquire(sf, 0x100)); // Duplicate of 0x100 -> rejected!
    assert(sf.dedup_hits == 1);
    gfork_decide::sf_release(sf, 0x140);
    assert(!gfork_decide::sf_try_acquire(sf, 0x100)); // 0x100 STILL active!
    gfork_decide::sf_release(sf, 0x100);
    assert(gfork_decide::sf_try_acquire(sf, 0x100));

    print(str("  [2/6] SSRF + Bounded BLAKE3 Cache + Collision-Free SF + SafeCtx: PASS (cache_hit_ns=", cache_hit_ns, " ns)\n"));
}

fn test_tier1_plus_trm_and_tsearch() {
    // Path A: Mode-A Contractive TRM + Outward-Rounded ADR-0058 Banach IBP Certificate (`53A-FASTCHECK` 1-layer exact!)
    let cert = gfork_decide::banach_certify_radius(0.01, 0.88, 0.6);
    assert(cert.certified && cert.gamma_eff_up >= 0.928 && cert.gamma_eff_up < 0.929 &&
           cert.rad_star_up > 0.1388 && cert.rad_star_up < 0.1390);
    assert(!gfork_decide::banach_certify_radius(0.01, 1.05, 0.6).certified);

    let x: f64[4] = [0.6, -0.4, 0.3, 0.2];
    let w_rec: f64[16] = [
        0.25, -0.10, 0.05, 0.0,
        -0.10, 0.25, 0.0, 0.05,
        0.05, 0.0, 0.25, -0.10,
        0.0, 0.05, -0.10, 0.25,
    ];
    let w_head: f64[16] = [
        1.2, -0.5, 0.3, 0.1,
        -0.4, 1.1, -0.2, 0.2,
        0.1, 0.2, 1.0, -0.3,
        -0.3, -0.2, 0.1, 1.3,
    ];
    let wcert = gfork_decide::banach_certify_weights(w_rec, 0.6, 0.01);
    assert(wcert.certified && wcert.gamma_eff_up < 0.7 && wcert.rad_star_up > 0.0);
    let bad_w_rec: f64[16] = [
        0.8, 0.5, 0.0, 0.0,
        0.0, 0.2, 0.0, 0.0,
        0.0, 0.0, 0.2, 0.0,
        0.0, 0.0, 0.0, 0.2,
    ];
    assert(!gfork_decide::banach_certify_weights(bad_w_rec, 0.6, 0.01).certified);
    let _, bad_wc, bad_ws = gfork_decide::trm_contractive_decide(x, bad_w_rec, w_head, 0.6, 16, 1.0e-3);
    assert(bad_wc == 0.0 && bad_ws == 0);
    let act, conf, steps = gfork_decide::trm_contractive_decide(x, w_rec, w_head, 0.6, 16, 1.0e-3);
    assert(act >= 0 && act < 4 && conf > 0.5 && steps > 0 && steps < 16);
    // P1 #13: Invalid `km_alpha` / `NaN` fails closed `(0, 0.0, 0)`!
    let _, bad_conf, bad_steps = gfork_decide::trm_contractive_decide(x, w_rec, w_head, 1.5, 16, 1.0e-3);
    assert(bad_conf == 0.0 && bad_steps == 0);

    // Path B: `T-Search` Pointer-Only Retriever over live Stage 39B `GforkSearch` + Layer-3a Grounding & Tenant ACL!
    var sidx = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(sidx, 16));
    var reg = gfork_decide::ChunkRegistry {};
    // P1 #14: OOM DoS ceiling on huge `u32` chunk_id!
    assert(!gfork_decide::registry_upsert(reg, 0xFFFFFFFF, 1, 512));

    for d in 0..6 {
        var v: f32[16] = [0.0; 16];
        v[d % 4] = 1.0;
        v[(d + 1) % 4] = 0.25;
        let tid: u32 = if d < 4 { 1 } else { 2 };
        assert(gfork_search::upsert_doc(sidx, d as! u32, tid, v[..]));
        assert(gfork_decide::registry_upsert(reg, d as! u32, tid, 512));
    }
    gfork_decide::registry_revoke(reg, 1);

    assert(gfork_decide::verify_pointer_grounded(reg, 1, 0, 0, 256));
    assert(!gfork_decide::verify_pointer_grounded(reg, 1, 1, 0, 256));
    assert(!gfork_decide::verify_pointer_grounded(reg, 1, 4, 0, 256));
    assert(!gfork_decide::verify_pointer_grounded(reg, 1, 0, 0, 999));
    assert(!gfork_decide::verify_pointer_grounded(reg, 1, 0, 100, 100));

    var q0: f32[16] = [0.0; 16]; q0[0] = 1.0; q0[1] = 0.25;
    var q1: f32[16] = [0.0; 16]; q1[0] = 0.9; q1[1] = 0.35;
    var q2: f32[16] = [0.0; 16]; q2[0] = 0.95; q2[1] = 0.20;

    // P0 #6: Uninitialized CRC calibrator MUST escalate (`escalate == true`)!
    var crc_uninit = gfork_opt::CrcCalibrator {};
    var ptrs_u: gfork_decide::GroundedPointer[>..] = [];
    let _, esc_uninit = gfork_decide::tsearch_retrieve_grounded(sidx, reg, 1, q0[..], q1[..], q2[..], 3, crc_uninit, ptrs_u);
    assert(esc_uninit);

    // Calibrated CRC calibrator accepts high-agreement 3-rollout grounded pointers (`escalate == false`)!
    let grid: f64[4] = [0.25, 0.50, 0.75, 0.95];
    var crc = gfork_opt::CrcCalibrator {};
    assert(gfork_opt::crc_init(crc, 0.05, 1.0, grid[..]));
    for _ in 0..25 { let _ = gfork_opt::crc_observe_step(crc, 0.25, 0.0); }

    var ptrs: gfork_decide::GroundedPointer[>..] = [];
    let ng, esc = gfork_decide::tsearch_retrieve_grounded(sidx, reg, 1, q0[..], q1[..], q2[..], 3, crc, ptrs);
    assert(ng >= 1 && !esc && ptrs[0].chunk_id == 0 && ptrs[0].tenant_id == 1);
    for i in 0..ptrs.len {
        assert(ptrs[i].tenant_id == 1 && ptrs[i].chunk_id != 1 && ptrs[i].chunk_id < 4);
        assert(gfork_decide::verify_pointer_grounded(reg, 1, ptrs[i].chunk_id, ptrs[i].byte_start, ptrs[i].byte_end));
    }
    var ptrs99: gfork_decide::GroundedPointer[>..] = [];
    let ng99, esc99 = gfork_decide::tsearch_retrieve_grounded(sidx, reg, 99, q0[..], q1[..], q2[..], 3, crc, ptrs99);
    assert(ng99 == 0 && esc99);

    print(str("  [3/6] Tier-1+ Banach-IBP TRM + T-Search Grounded Pointers: PASS (trm_steps=", steps,
              ", grounded_ptrs=", ng, ", fabricated=0)\n"));
}

fn test_100k_seed_vopr_drift_and_injection() {
    var m = gfork_decide::SimDecisionModel {};
    var cb = http_client::cb_init(5, 50, 2, 1);
    let grid: f64[8] = [0.40, 0.55, 0.65, 0.72, 0.78, 0.85, 0.92, 1.01];
    var crc = gfork_opt::CrcCalibrator {};
    assert(gfork_opt::crc_init(crc, 0.05, 1.0, grid[..]));

    let n_steps: i64 = 100000;
    for _ in 0..n_steps {
        let val, inv_ok = gfork_decide::sim_step_score(m, cb, crc, 0.5);
        assert(inv_ok && val >= 0.0 && val <= 1.0);
    }
    let eval_n = m.accepted_total + m.crc_abstains;
    let marginal_risk = if eval_n > 0 { (m.accepted_errors as f64) / eval_n } else { 0.0 };
    let cond_risk = if m.accepted_total > 0 { (m.accepted_errors as f64) / m.accepted_total } else { 0.0 };
    assert(m.total_calls == n_steps);
    assert(m.injections_caught > 1000);
    assert(m.fallbacks > 0 && m.crc_abstains > 0);
    assert(marginal_risk <= 0.05);
    print(str("  [4/6] 100k-Seed SimDecisionModel VOPR (drift+injection+CB+CRC): PASS (marginal_risk=",
              marginal_risk, ", cond_risk=", cond_risk, ", injections_caught=", m.injections_caught,
              ", crc_abstains=", m.crc_abstains, ", cb_rejects=", m.cb_rejects, ")\n"));
}

fn test_live_llama_server_optional() {
    var live_url: u8[>..] = [];
    if !env("GFORK_DECIDE_LIVE_URL", live_url) || live_url.len == 0 {
        print("  [5/6] Live llama-server HTTP E2E: SKIPPED (set GFORK_DECIDE_LIVE_URL to run)\n");
        return;
    }
    var cfg = gfork_decide::DecideConfig { allow_loopback_local: true, timeout_ms: 5000, crc_alpha: 0.05 };
    cfg.endpoint_url.append(live_url[..]);
    var dec = gfork_decide::DecideHandle {};
    gfork_decide::init_from_config(dec, cfg);
    defer gfork_decide::close(dec);
    for _ in 0..25 { let _ = gfork_decide::calibrate_observe(dec, 0.50, 0.0); }
    let p: const u8[:] = "Is `let x: i64 = 1;` immutable? Return JSON answer and confidence 0.95.";
    let d1 = gfork_decide::decide_noul(dec, p, false);
    assert(!d1.cache_hit && (d1.source == gfork_decide::DecisionSource.Tier1Slm || d1.source == gfork_decide::DecisionSource.Fallback));
    let d2 = gfork_decide::decide_noul(dec, p, false);
    assert(d2.cache_hit);
    print(str("  [5/6] Live llama-server HTTP E2E: PASS (first_ms=", (d1.latency_ns as f64) / 1.0e6,
              ", second_cache_ns=", d2.latency_ns, ", ans=", d1.value, ", conf=", d1.confidence, ")\n"));
}

fn main() {
    print("=== Phase 40.5 Stage 40.5G / Stage 40D: packages/gfork_decide/ Verification ===\n");
    test_tier0_and_schema();
    test_ssrf_cache_singleflight_and_ctx();
    test_tier1_plus_trm_and_tsearch();
    test_100k_seed_vopr_drift_and_injection();
    test_live_llama_server_optional();
    print("  [6/6] All 5 Hardened Safety Contracts + VOPR: PASS\n");
    print("PHASE40D_DECIDE_VERIFY: PASS\n");
}
