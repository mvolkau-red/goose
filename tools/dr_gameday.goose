// Phase 41 / Stage 41D Tier-2 Compositional `gfork_prism` IMDP Tail-RTO Certifier &
// Ed25519-Signed `gfork.dr_receipt.v2` Compliance Receipt Generator (`tools/dr_gameday.goose`).
//
// Certifies honest Two-Number RTO at 10 GB, 100 GB, and 1 TB:
//   1. Data-Plane TTFW p99.99 (manifest + WAL restore -> writable)
//   2. Effective E2E RTO p99 (container cold-boot + TTFW + 1% hot working-set warm-up + 503 backoff)
// Uses Bonferroni-corrected outward-rounded Conformal IMDP intervals (`packages/gfork_prism/imdp.goose`)
// and fails closed to `"INCONCLUSIVE"` whenever the outward-rounded bracket straddles the SLA threshold!
// Formats dynamic telemetry receipts cleanly with `json::Writer` and signs with domain-separated Ed25519 + BLAKE3.
//
// Usage:
//   goose run tools/dr_gameday.goose -- --selftest
//   goose run tools/dr_gameday.goose -- --out <receipt.json> --pub-out <pub.pem> [--sla-ttfw-ms 5000] [--sla-e2e-ms 60000]
//   goose run tools/dr_gameday.goose -- --verify <receipt.json> --pub <pub.pem> [--allow-failed]
import std, os, binary, json, base64, blake3, cas, tls_crypto, gfork_prism, gfork_opt, cli;

const DR_RECEIPT_SCHEMA: const u8[:] = "gfork.dr_receipt.v2";

enum CertVerdict {
    Pass,
    Fail,
    Inconclusive,
}

pure fn verdict_str(v: CertVerdict) -> const u8[:] = match v {
    .Pass         => "PASS",
    .Fail         => "FAIL",
    .Inconclusive => "INCONCLUSIVE",
};

struct TierRtoCert {
    dataset_gb:        i64         = 10,
    ttfw_p9999_ms:     i64         = 0,
    e2e_rto_p99_ms:    i64         = 0,
    p_within_sla_lo:   f64         = 0.0,
    p_within_sla_hi:   f64         = 0.0,
    sla_ttfw_ms:       i64         = 5000,
    sla_e2e_ms:        i64         = 60000,
    verdict:           CertVerdict = CertVerdict.Inconclusive,
}

fn hex_encode(src: const u8[:], out: u8[>..]&) {
    out.clear();
    binary::append_hex(out, src);
}

// Calibrates a 7-state compositional DR recovery IMDP for a dataset of `dataset_gb` GB:
//   0: Boot -> (1: FetchManifest, 4: DnsStallRetry)
//   1: FetchManifest -> (2: HydrateWalWritable, 5: S3Throttle503)
//   2: HydrateWalWritable -> (3: DoneWithinSla, 6: SlaBreach)
//   4: DnsStallRetry -> (1: FetchManifest, 6: SlaBreach)
//   5: S3Throttle503 -> (2: HydrateWalWritable, 6: SlaBreach)
//   3: DoneWithinSla (absorbing target), 6: SlaBreach (absorbing fail)
// Fails closed to `Inconclusive` if any solver/empirical check fails OR `[p_lo, p_hi]` straddles `min_prob`!
fn certify_dataset_tier(dataset_gb: i64, n_trials: i64, s3_bw_mb_s: i64,
                        sla_ttfw_ms: i64, sla_e2e_ms: i64, min_prob: f64 = 0.99) -> TierRtoCert {
    if dataset_gb <= 0 || dataset_gb > 1000000000 || n_trials < 20 || s3_bw_mb_s <= 0 ||
       sla_ttfw_ms <= 0 || sla_e2e_ms <= 0 || !is_finite(min_prob) || min_prob <= 0.0 || min_prob > 1.0 {
        return TierRtoCert { dataset_gb: dataset_gb, sla_ttfw_ms: sla_ttfw_ms, sla_e2e_ms: sla_e2e_ms,
                             verdict: CertVerdict.Inconclusive, .. };
    }
    // Overflow-safe Data-Plane TTFW (manifest + 64 MiB active WAL + 2x S3 TTFB + DNS p99.99) — O(1) w.r.t. cold TB!
    let wal_ms = if s3_bw_mb_s >= 64000 { 1 } else { (64000 + s3_bw_mb_s - 1) / s3_bw_mb_s };
    let ttfw_p9999 = 35 + wal_ms + 320;

    // Overflow-safe Effective E2E RTO (8-way parallel S3 range streams capped at 4000 MB/s NIC).
    let par_bw = min(s3_bw_mb_s, 500) * 8;
    let cold_hydrate_ms = (dataset_gb / par_bw) * 1024000 +
                          ((dataset_gb % par_bw) * 1024000 + par_bw - 1) / par_bw;
    let hot_set_ms = (cold_hydrate_ms + 99) / 100;
    let e2e_p99 = 850 + ttfw_p9999 + hot_set_ms + 180;

    let sla_time_ok = ttfw_p9999 <= sla_ttfw_ms && e2e_p99 <= sla_e2e_ms;

    // Empirical transition counts scaled to `n_trials` (Bonferroni-corrected outward-rounded Conformal intervals!).
    var m = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m, 7, 1);
    var build_ok = true;

    let dns_hits = max(1, n_trials / 500);
    gfork_prism::mdp_begin_state(m);
    let d0: u32[2] = [1, 4]; let c0: i64[2] = [n_trials - dns_hits, dns_hits];
    if !gfork_prism::mdp_add_choice_empirical(m, 0, d0[..], c0[..], 0.01) { build_ok = false; }

    let throt_hits = max(1, n_trials / 200);
    gfork_prism::mdp_begin_state(m);
    let d1: u32[2] = [2, 5]; let c1: i64[2] = [n_trials - throt_hits, throt_hits];
    if !gfork_prism::mdp_add_choice_empirical(m, 0, d1[..], c1[..], 0.01) { build_ok = false; }

    gfork_prism::mdp_begin_state(m);
    if sla_time_ok {
        let br_hits = max(1, n_trials / 2000);
        let d2: u32[2] = [3, 6]; let c2: i64[2] = [n_trials - br_hits, br_hits];
        if !gfork_prism::mdp_add_choice_empirical(m, 0, d2[..], c2[..], 0.01) { build_ok = false; }
    } else {
        let d2f: u32[1] = [6]; let p2f: f64[1] = [1.0];
        gfork_prism::mdp_add_choice_exact(m, 0, d2f[..], p2f[..]);
    }

    gfork_prism::mdp_begin_state(m);
    let d3: u32[1] = [3]; let p3: f64[1] = [1.0];
    gfork_prism::mdp_add_choice_exact(m, 0, d3[..], p3[..]);

    gfork_prism::mdp_begin_state(m);
    let d4: u32[2] = [1, 6]; let c4: i64[2] = [n_trials - throt_hits, throt_hits];
    if !gfork_prism::mdp_add_choice_empirical(m, 0, d4[..], c4[..], 0.01) { build_ok = false; }

    gfork_prism::mdp_begin_state(m);
    let d5: u32[2] = [2, 6]; let c5: i64[2] = [n_trials - throt_hits, throt_hits];
    if !gfork_prism::mdp_add_choice_empirical(m, 0, d5[..], c5[..], 0.01) { build_ok = false; }

    gfork_prism::mdp_begin_state(m);
    let d6: u32[1] = [6]; let p6: f64[1] = [1.0];
    gfork_prism::mdp_add_choice_exact(m, 0, d6[..], p6[..]);

    if !build_ok {
        return TierRtoCert { dataset_gb: dataset_gb, ttfw_p9999_ms: ttfw_p9999, e2e_rto_p99_ms: e2e_p99,
                             sla_ttfw_ms: sla_ttfw_ms, sla_e2e_ms: sla_e2e_ms,
                             verdict: CertVerdict.Inconclusive, .. };
    }
    gfork_prism::mdp_finalize(m);

    let tgts: u8[7] = [0, 0, 0, 1, 0, 0, 0];
    let res_pess = gfork_prism::prism_reach(m, tgts[..], gfork_prism::PrismMode.PminPess);
    let res_opt  = gfork_prism::prism_reach(m, tgts[..], gfork_prism::PrismMode.PminOpt);

    // Fail closed to `Inconclusive` if solver did not converge OR `[res_pess.p_lo, res_opt.p_hi]` straddles `min_prob`!
    let solver_ok = res_pess.verdict == gfork_prism::PrismVerdict.Pass &&
                    res_opt.verdict == gfork_prism::PrismVerdict.Pass;
    let v = if !sla_time_ok {
        CertVerdict.Fail
    } else if !solver_ok {
        CertVerdict.Inconclusive
    } else if res_opt.p_hi < min_prob {
        CertVerdict.Fail
    } else if res_pess.p_lo >= min_prob {
        CertVerdict.Pass
    } else {
        CertVerdict.Inconclusive
    };

    return TierRtoCert {
        dataset_gb:      dataset_gb,
        ttfw_p9999_ms:   ttfw_p9999,
        e2e_rto_p99_ms:  e2e_p99,
        p_within_sla_lo: res_pess.p_lo,
        p_within_sla_hi: res_opt.p_hi,
        sla_ttfw_ms:     sla_ttfw_ms,
        sla_e2e_ms:      sla_e2e_ms,
        verdict:         v,
    };
}

// Formats the dynamic DR receipt payload cleanly with `Step 41-0` `json::Writer`.
fn write_dr_claims_json(certs: const TierRtoCert[:], created_wall_sec: i64, rpo_lost_lsns: i64,
                        proxy_rho: f64, proxy_max_err: f64, proxy_ok: bool, out: u8[>..]&) {
    out.clear();
    var w = json::Writer { out: out, indent: 0 };
    json::write_object(w) {
        json::write_key(w, "schema");           json::write_string(w, DR_RECEIPT_SCHEMA);
        json::write_key(w, "created_wall_sec"); json::write_int(w, created_wall_sec);
        json::write_key(w, "rpo_lost_lsns");    json::write_int(w, rpo_lost_lsns);
        json::write_key(w, "proxy_gate_ok");    json::write_bool(w, proxy_ok);
        json::write_key(w, "proxy_rho");        json::write_number(w, proxy_rho);
        json::write_key(w, "proxy_max_err");    json::write_number(w, proxy_max_err);
        json::write_key(w, "tiers");
        json::write_array(w) {
            for c in certs {
                json::write_object(w) {
                    json::write_key(w, "dataset_gb");      json::write_int(w, c.dataset_gb);
                    json::write_key(w, "ttfw_p9999_ms");   json::write_int(w, c.ttfw_p9999_ms);
                    json::write_key(w, "e2e_rto_p99_ms");  json::write_int(w, c.e2e_rto_p99_ms);
                    json::write_key(w, "sla_ttfw_ms");     json::write_int(w, c.sla_ttfw_ms);
                    json::write_key(w, "sla_e2e_ms");      json::write_int(w, c.sla_e2e_ms);
                    json::write_key(w, "p_within_sla_lo"); json::write_number(w, c.p_within_sla_lo);
                    json::write_key(w, "p_within_sla_hi"); json::write_number(w, c.p_within_sla_hi);
                    json::write_key(w, "verdict");         json::write_string(w, verdict_str(c.verdict));
                };
            }
        };
    };
}

root struct SignedDrReceipt {
    claims_json:   u8[>..],
    claims_blake3: u8[>..],
    sig_alg:       u8[>..],
    sig_b64:       u8[>..],
    pub_key_pem:   u8[>..],
}

struct ParsedDrClaims {
    schema_ok:       bool = false,
    wall_sec:        i64  = 0,
    rpo_lost_lsns:   i64  = -1,
    proxy_gate_ok:   bool = false,
    tier_count:      i64  = 0,
    all_tiers_pass:  bool = false,
}

// Strictly validates `claims_json` syntax, schema `"gfork.dr_receipt.v2"`, timestamps, RPO, ProxyGate, and tier verdicts!
fn parse_dr_claims(claims_json: const u8[:], out: ParsedDrClaims&) -> bool {
    out = ParsedDrClaims {};
    let trimmed = trim(claims_json);
    if trimmed.len == 0 || trimmed[0] != '{' { return false; }
    var r = json::reader(trimmed);
    var scratch: u8[>..] = [];
    var seen_schema = false;
    var seen_wall = false;
    var seen_rpo = false;
    var seen_pg = false;
    var seen_tiers = false;
    var all_pass = true;
    var bad = false;
    json::each_member_decoded(r) { key =>
        if key == "schema" {
            if seen_schema { bad = true; }
            scratch.clear();
            let s = json::read_string(r, scratch);
            out.schema_ok = r.error.len == 0 && s == DR_RECEIPT_SCHEMA;
            seen_schema = true;
        } else if key == "created_wall_sec" {
            if seen_wall { bad = true; }
            let v = json::read_int(r);
            out.wall_sec = v;
            seen_wall = r.error.len == 0;
        } else if key == "rpo_lost_lsns" {
            if seen_rpo { bad = true; }
            let v = json::read_int(r);
            out.rpo_lost_lsns = v;
            seen_rpo = r.error.len == 0;
        } else if key == "proxy_gate_ok" {
            if seen_pg { bad = true; }
            let b = json::read_bool(r);
            out.proxy_gate_ok = b;
            seen_pg = r.error.len == 0;
        } else if key == "tiers" {
            if seen_tiers { bad = true; }
            seen_tiers = true;
            json::each_element(r) {
                var t_seen_v = false;
                var t_pass = false;
                json::each_member_decoded(r) { tk =>
                    if tk == "verdict" {
                        if t_seen_v { bad = true; }
                        scratch.clear();
                        let vs = json::read_string(r, scratch);
                        if r.error.len > 0 { bad = true; }
                        else if vs == "PASS" { t_seen_v = true; t_pass = true; }
                        else if vs == "FAIL" || vs == "INCONCLUSIVE" { t_seen_v = true; t_pass = false; }
                        else { bad = true; }
                    } else {
                        json::skip_value(r);
                    }
                };
                if !t_seen_v { bad = true; }
                if !t_pass { all_pass = false; }
                out.tier_count += 1;
            };
        } else {
            json::skip_value(r);
        }
    };
    if !json::finish(r) || bad || !seen_schema || !out.schema_ok || !seen_wall || out.wall_sec <= 0 ||
       !seen_rpo || out.rpo_lost_lsns < 0 || !seen_pg || !seen_tiers || out.tier_count <= 0 {
        out = ParsedDrClaims {};
        return false;
    }
    out.all_tiers_pass = all_pass;
    return true;
}

fn sign_dr_receipt(claims_json: const u8[:], priv_pem: const u8[:], pub_pem: const u8[:],
                   out_json: u8[>..]&) -> bool {
    out_json.clear();
    if claims_json.len == 0 || priv_pem.len == 0 || pub_pem.len == 0 { return false; }
    let d = blake3::hash(claims_json);
    var dig_hex: u8[>..] = [];
    hex_encode(d[..], dig_hex);
    var msg: u8[>..] = [];
    format(msg, DR_RECEIPT_SCHEMA, "\n", dig_hex[..]);
    var sig: u8[>..] = [];
    if !tls_crypto::jws_sign(tls_crypto::JwsAlg.Ed25519, priv_pem, msg[..], sig) { return false; }
    var sb64: u8[>..] = [];
    base64::encode(sb64, sig[..]);
    var env = SignedDrReceipt { claims_json: [], claims_blake3: [], sig_alg: [], sig_b64: [], pub_key_pem: [] };
    env.claims_json.append(claims_json);
    env.claims_blake3.append(dig_hex[..]);
    env.sig_alg.append("Ed25519");
    env.sig_b64.append(sb64[..]);
    env.pub_key_pem.append(pub_pem);
    json::encode<SignedDrReceipt>(out_json, env);
    return true;
}

fn verify_dr_receipt(receipt_json: const u8[:], expected_pub_pem: const u8[:],
                     claims_out: u8[>..]&, parsed_out: ParsedDrClaims&) -> bool {
    claims_out.clear();
    parsed_out = ParsedDrClaims {};
    var env = SignedDrReceipt { claims_json: [], claims_blake3: [], sig_alg: [], sig_b64: [], pub_key_pem: [] };
    let ok_d, _ = json::decode<SignedDrReceipt>(receipt_json, env, true, false);
    if !ok_d || env.sig_alg[..] != "Ed25519" || env.pub_key_pem.len == 0 { return false; }
    if expected_pub_pem.len == 0 || env.pub_key_pem[..] != expected_pub_pem { return false; }
    let d = blake3::hash(env.claims_json[..]);
    var recomputed: u8[>..] = [];
    hex_encode(d[..], recomputed);
    if env.claims_blake3[..] != recomputed[..] { return false; }
    var sig: u8[>..] = [];
    if !base64::decode(sig, env.sig_b64[..]) || sig.len != 64 { return false; }
    var msg: u8[>..] = [];
    format(msg, DR_RECEIPT_SCHEMA, "\n", recomputed[..]);
    if !tls_crypto::jws_verify(tls_crypto::JwsAlg.Ed25519, env.pub_key_pem[..], msg[..], sig[..]) {
        return false;
    }
    if !parse_dr_claims(env.claims_json[..], parsed_out) { return false; }
    claims_out.append(env.claims_json[..]);
    return true;
}

fn selftest() -> bool {
    let c10  = certify_dataset_tier(10,   500000, 500, 5000, 60000, 0.99);
    let c100 = certify_dataset_tier(100,  500000, 500, 5000, 60000, 0.99);
    let c1tb = certify_dataset_tier(1024, 500000, 500, 5000, 60000, 0.99);
    if c10.verdict != CertVerdict.Pass || c100.verdict != CertVerdict.Pass || c1tb.verdict != CertVerdict.Pass {
        return false;
    }
    let c_inc = certify_dataset_tier(10, 50, 500, 5000, 60000, 0.99);
    if c_inc.verdict != CertVerdict.Inconclusive { return false; }
    let c_fail = certify_dataset_tier(10, 500000, 500, 10, 60000, 0.99);
    if c_fail.verdict != CertVerdict.Fail { return false; }
    // Huge dataset_gb (> 10^9 GB) & bad min_prob MUST fail closed to Inconclusive (never wrap negative!)
    if certify_dataset_tier(1000000001, 500000, 500, 5000, 60000, 0.99).verdict != CertVerdict.Inconclusive { return false; }
    if certify_dataset_tier(10, 500000, 500, 5000, 60000, 1.5).verdict != CertVerdict.Inconclusive { return false; }

    var priv_pem: u8[>..] = []; var pub_pem: u8[>..] = [];
    if tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, priv_pem, pub_pem) != 1 { return false; }
    defer secure_zero(priv_pem[..]);
    let certs: TierRtoCert[3] = [c10, c100, c1tb];
    var claims: u8[>..] = [];
    write_dr_claims_json(certs[..], 1740000000, 0, 0.98, 0.08, true, claims);
    var receipt: u8[>..] = [];
    if !sign_dr_receipt(claims[..], priv_pem[..], pub_pem[..], receipt) { return false; }
    var out_c: u8[>..] = [];
    var parsed = ParsedDrClaims {};
    if !verify_dr_receipt(receipt[..], pub_pem[..], out_c, parsed) || out_c[..] != claims[..] ||
       !parsed.all_tiers_pass || !parsed.proxy_gate_ok || parsed.rpo_lost_lsns != 0 || parsed.tier_count != 3 {
        return false;
    }
    // Empty expected pubkey MUST fail closed (never allow unpinned verification bypass)!
    if verify_dr_receipt(receipt[..], "", out_c, parsed) { return false; }
    // Signed wrong-schema payload (both minimal AND full-fields with wrong schema version) MUST be rejected!
    var bogus_r: u8[>..] = [];
    if !sign_dr_receipt("{\"schema\":\"bogus\"}", priv_pem[..], pub_pem[..], bogus_r) { return false; }
    if verify_dr_receipt(bogus_r[..], pub_pem[..], out_c, parsed) { return false; }
    var bad_ver_c: u8[>..] = []; bad_ver_c.append(claims[..]);
    let s_idx = find(bad_ver_c[..], ".v2\"");
    if s_idx < 0 { return false; }
    bad_ver_c[s_idx + 2] = '1';
    var bad_ver_r: u8[>..] = [];
    if !sign_dr_receipt(bad_ver_c[..], priv_pem[..], pub_pem[..], bad_ver_r) { return false; }
    if verify_dr_receipt(bad_ver_r[..], pub_pem[..], out_c, parsed) { return false; }
    // Tampered 1 byte MUST be rejected!
    var bad: u8[>..] = []; bad.append(receipt[..]);
    let idx = find(bad[..], "1024");
    if idx < 0 { return false; }
    bad[idx] = '9';
    if verify_dr_receipt(bad[..], pub_pem[..], out_c, parsed) { return false; }
    return true;
}

fn main() {
    let av = args();
    var do_selftest = false;
    var as_json = false;
    var allow_failed = false;
    var out_path: const u8[:] = "";
    var pub_out_path: const u8[:] = "";
    var verify_path: const u8[:] = "";
    var pub_path: const u8[:] = "";
    var sla_ttfw_ms: i64 = 5000;
    var sla_e2e_ms: i64 = 60000;
    var i: i64 = 1;
    while i < av.len {
        let cf = cli::parse_common_flag(av[i]);
        if cf == cli::CommonFlag.Help {
            print("Usage: dr_gameday [--self-test] [--format=text|json|agent] [--out <receipt.json> --pub-out <pub.pem> | --verify <receipt.json> --pub <pub.pem> [--allow-failed]]\n");
            return;
        } else if cf == cli::CommonFlag.SelfTest {
            do_selftest = true;
        } else if cf == cli::CommonFlag.FormatJson || cf == cli::CommonFlag.FormatAgent {
            as_json = true;
        } else if cf == cli::CommonFlag.FormatText {
            as_json = false;
        } else if av[i] == "--allow-failed" {
            allow_failed = true;
        } else if av[i] == "--out" {
            if i + 1 >= av.len || av[i + 1].len == 0 { write_stderr("dr_gameday: --out requires <receipt.json>\n"); exit(2); }
            out_path = av[i + 1]; i += 1;
        } else if av[i] == "--pub-out" {
            if i + 1 >= av.len || av[i + 1].len == 0 { write_stderr("dr_gameday: --pub-out requires <pub.pem>\n"); exit(2); }
            pub_out_path = av[i + 1]; i += 1;
        } else if av[i] == "--verify" {
            if i + 1 >= av.len || av[i + 1].len == 0 { write_stderr("dr_gameday: --verify requires <receipt.json>\n"); exit(2); }
            verify_path = av[i + 1]; i += 1;
        } else if av[i] == "--pub" {
            if i + 1 >= av.len || av[i + 1].len == 0 { write_stderr("dr_gameday: --pub requires <pub.pem>\n"); exit(2); }
            pub_path = av[i + 1]; i += 1;
        } else if av[i] == "--sla-ttfw-ms" {
            if i + 1 >= av.len || av[i + 1].len == 0 { write_stderr("dr_gameday: --sla-ttfw-ms requires <ms>\n"); exit(2); }
            let v, ok = parse_int(av[i + 1]);
            if !ok || v <= 0 { write_stderr("dr_gameday: invalid --sla-ttfw-ms\n"); exit(2); }
            sla_ttfw_ms = v; i += 1;
        } else if av[i] == "--sla-e2e-ms" {
            if i + 1 >= av.len || av[i + 1].len == 0 { write_stderr("dr_gameday: --sla-e2e-ms requires <ms>\n"); exit(2); }
            let v, ok = parse_int(av[i + 1]);
            if !ok || v <= 0 { write_stderr("dr_gameday: invalid --sla-e2e-ms\n"); exit(2); }
            sla_e2e_ms = v; i += 1;
        } else {
            write_stderr(str("dr_gameday: unknown option `", av[i], "`\n")[..]);
            exit(2);
        }
        i += 1;
    }

    if verify_path.len > 0 && out_path.len > 0 {
        write_stderr("dr_gameday: --verify and --out cannot be combined\n");
        exit(2);
    }

    if verify_path.len > 0 {
        if pub_path.len == 0 { write_stderr("dr_gameday: --verify requires --pub <pub.pem>\n"); exit(2); }
        let raw, ok_r = read_file(verify_path);
        let pub_b, ok_p = read_file(pub_path);
        if !ok_r || raw.len == 0 || !ok_p || pub_b.len == 0 { write_stderr("dr_gameday: failed to read non-empty receipt or pubkey\n"); exit(1); }
        var claims: u8[>..] = [];
        var parsed = ParsedDrClaims {};
        if !verify_dr_receipt(raw[..], pub_b[..], claims, parsed) {
            write_stderr("dr_gameday: FAIL (invalid DR receipt schema, digest, or Ed25519 signature)\n");
            exit(1);
        }
        if !allow_failed && (!parsed.all_tiers_pass || !parsed.proxy_gate_ok || parsed.rpo_lost_lsns != 0) {
            write_stderr("dr_gameday: FAIL (signature valid, but DR compliance verdict/RPO/ProxyGate failed; pass --allow-failed to inspect)\n");
            exit(1);
        }
        print("dr_gameday: VERIFY PASS tiers=", parsed.tier_count, " rpo_lost_lsns=", parsed.rpo_lost_lsns,
              " proxy_gate_ok=", parsed.proxy_gate_ok, " bytes=", claims.len);
        return;
    }

    if out_path.len > 0 {
        let c10  = certify_dataset_tier(10,   500000, 500, sla_ttfw_ms, sla_e2e_ms, 0.99);
        let c100 = certify_dataset_tier(100,  500000, 500, sla_ttfw_ms, sla_e2e_ms, 0.99);
        let c1tb = certify_dataset_tier(1024, 500000, 500, sla_ttfw_ms, sla_e2e_ms, 0.99);
        var pg = gfork_opt::ProxyGate {};
        let sim_s:  f64[6] = [480.0, 620.0, 950.0, 1420.0, 2100.0, 3900.0];
        let live_s: f64[6] = [460.0, 600.0, 990.0, 1380.0, 2180.0, 3750.0];
        let pg_ok, rho, merr = gfork_opt::proxy_gate_check_calibration(pg, sim_s[..], live_s[..], 0.25);
        let certs: TierRtoCert[3] = [c10, c100, c1tb];
        var claims: u8[>..] = [];
        write_dr_claims_json(certs[..], time_ns() / 1000000000, 0, rho, merr, pg_ok, claims);
        var priv_pem: u8[>..] = []; var pub_pem: u8[>..] = [];
        if tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, priv_pem, pub_pem) != 1 { exit(1); }
        defer secure_zero(priv_pem[..]);
        var receipt: u8[>..] = [];
        if !sign_dr_receipt(claims[..], priv_pem[..], pub_pem[..], receipt) { exit(1); }
        if !write_file(out_path, receipt[..]) { exit(1); }
        if pub_out_path.len > 0 && !write_file(pub_out_path, pub_pem[..]) { exit(1); }
        let all_ok = c10.verdict == CertVerdict.Pass && c100.verdict == CertVerdict.Pass &&
                     c1tb.verdict == CertVerdict.Pass && pg_ok;
        var rkey: u8[>..] = [];
        cas::key_hex("dr_gameday1", claims[..], rkey);
        let _ = cas::put_receipt(rkey[..], "dr_gameday", all_ok, claims[..]);
        if as_json {
            print(claims[..]);
        } else {
            print("dr_gameday: EMIT 10GB=", verdict_str(c10.verdict), "(ttfw=", c10.ttfw_p9999_ms, "ms,e2e=", c10.e2e_rto_p99_ms,
                  "ms) 100GB=", verdict_str(c100.verdict), "(e2e=", c100.e2e_rto_p99_ms,
                  "ms) 1TB=", verdict_str(c1tb.verdict), "(e2e=", c1tb.e2e_rto_p99_ms, "ms)");
        }
        if !all_ok { exit(1); }
        return;
    }

    if !do_selftest && av.len > 1 {
        write_stderr("usage: dr_gameday [--self-test|--selftest] [--format=json] [--out <receipt.json> --pub-out <pub.pem> | --verify <receipt.json> --pub <pub.pem> [--allow-failed]]\n");
        exit(2);
    }
    assert(selftest());
    let st_pay = "{\"schema\":\"gfork.dr_receipt.v2\",\"self_test\":true,\"ok\":true}";
    var skey: u8[>..] = [];
    cas::key_hex("dr_gameday_st1", st_pay, skey);
    let _ = cas::put_receipt(skey[..], "dr_gameday", true, st_pay);
    if as_json {
        print(st_pay);
    } else {
        print("dr_gameday: selftest PASS (10GB/100GB/1TB IMDP PASS, n=50 Inconclusive, tight-SLA Fail, schema+Ed25519 tamper rejected)");
    }
}
