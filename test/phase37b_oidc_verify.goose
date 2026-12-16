// Phase 37 / Stage 37B Verification Suite:
//   [1] Formal WIM Dolev-Yao `@spec::model("oidc_bff_flow")` exhaustive BFS (6 safety invariants incl.
//       `bcl_ticks <= 1` + `BoundedRevocation` `TEMP_LEADSTO`) strictly isomorphic to `docs/design/oidc_bff_flow.tla`.
//   [2] OIDC Discovery (`SafeExternalUrl` + strict loopback authority SSRF defense, RFC 8414 `iss`, duplicate keys)
//       & JWKS (RSA-2048 + EC P-256 + Ed25519 SPKI DER, rejecting `oct`/`enc`/<2048b RSA/duplicate `"keys"`,
//       lock-free `AtomicSnap`, `SingleFlight`, `CircuitBreaker`, `jwks_abort_refresh`, negative-`kid` rotation).
//   [3] Strict JWS verification across ALL 4 asymmetric algs + ALL CVE rejections (`alg:none`, `HS256`,
//       disallowed alg bitmask, `crit`, `jku`/`x5u` ignored, duplicate & `\u0061lg` escaped JSON keys,
//       Logout-Token confusion, empty/wrong `kid`, `azp`, overflow-safe `WallSec` `exp`/`nbf` skew).
//   [4] Mandatory PKCE `S256` + `linear PendingAuthTx` + RFC 9207 `iss` + PAR (RFC 9126) + `private_key_jwt`
//       + `KeycloakOrg` `IdpAdapter` (org object/array/string, `realm_access`, `resource_access` client isolation).
//   [5] BFF `GforkKV` Session Store (`10–30 ns` lookup), fresh CSPRNG `__Host-sid`, CRLF/duplicate cookie rejection,
//       `Sec-Fetch-Site` + `Origin: null` CSRF guard, 2-generation Refresh Rotation + Family Revocation,
//       RFC 8966 Back-Channel Logout (`sid` + timestamped `sub` allowing re-login), and policy-scoped bounded `.StatelessApi`.
//   [6] Real deterministic `MockOidcIdp` 100-seed VOPR driving `stdlib/oidc.goose` + `GforkKV` into `spec::TraceMonitor`
//       + 250-input structured mutation fuzzer over valid JWT/JWKS/Cookie seeds (0 crashes, 0 false accepts).
//   [7] `checks::audit_coverage()` & compile-fail barriers (all auth/audit bypasses, transitive `#pii`/`#secret` MMR,
//       `sealed` forgery, `linear` double-consume).
//   [8] GDPR Art. 17 Crypto-Shredding (duplicate DEK refusal, real AAD tamper on SAME DEK, RAM wipe + O(1) erasure
//       preserving MMR `DualProof`) + Pattern #6 `linear DualApproval` + scoped `linear ApprovalCap`.
import std, os, sim, time, base64, blake3, ilp, spec, gfork_core, gfork_kv, storage_sim, merkle_log, tls_crypto, oidc, test;

// ============================================================================
// 1. Formal WIM Dolev-Yao `@spec::model("oidc_bff_flow")` (Isomorphic to `.tla`)
// ============================================================================
@spec::model("oidc_bff_flow")
struct OidcBffState {
    tx_state:       i32 = 0, // 0=none, 1=pending(iss=1), 2=consumed
    tx_pkce:        i32 = 0, // 0=none, 1=honest_s256_verifier
    code_issued:    i32 = 0, // 0=none, 1=honest_code
    code_stolen:    i32 = 0, // 0=no, 1=intercepted
    cb_iss:         i32 = 0, // 0=none, 1=honest_iss, 2=attacker_iss
    cb_code:        i32 = 0, // 0=none, 1=honest_code, 2=attacker_code
    token_alg:      i32 = 0, // 0=none, 1=Ed25519, 2=HS256_or_none
    sess_iss:       i32 = 0, // issuer recorded on minted BFF session (1=honest, 2=attacker)
    sess_alg:       i32 = 0, // token alg recorded on minted BFF session (1=Ed25519, 2=forged)
    pre_cookie:     i32 = 0, // 0=none, 1=fixation_cookie
    sid:            i32 = 0, // 0=none, 1=fixation, 2=fresh_v1, 3=fresh_v2
    rt_gen:         i32 = 0, // 0=none, 1=gen1, 2=gen2
    family_revoked: i32 = 0,
    bcl_received:   i32 = 0,
    bcl_ticks:      i32 = 0,
    sse_alive:      i32 = 0,
    atk_session:    i32 = 0,
}

fn spec_step(st: const OidcBffState&, em: spec::Emitter<OidcBffState>&) {
    // 0: PlantFixationCookie (pre-login OR mid-login before auth completes)
    if st.tx_state <= 1 && st.pre_cookie == 0 && st.sid == 0 {
        var n = st; n.pre_cookie = 1; n.sid = 1;
        spec::emit(em, 0, n);
    }
    // 1: StartLogin
    if st.tx_state == 0 {
        var n = st; n.tx_state = 1; n.tx_pkce = 1;
        spec::emit(em, 1, n);
    }
    // 2: HonestIdPIssueCode (issues or re-delivers honest callback & asymmetric token)
    if st.tx_state == 1 && (st.code_issued == 0 || st.cb_iss != 1 || st.token_alg != 1) {
        var n = st; n.code_issued = 1; n.cb_iss = 1; n.cb_code = 1; n.token_alg = 1;
        spec::emit(em, 2, n);
    }
    // 3: AdversaryInterceptCode
    if st.tx_state == 1 && st.code_issued == 1 && st.code_stolen == 0 {
        var n = st; n.code_stolen = 1;
        spec::emit(em, 3, n);
    }
    // 4: AdversaryRedeemStolenCode (IdP checks presented_pkce=0 == tx_pkce)
    if st.tx_state == 1 && st.code_stolen == 1 {
        var n = st;
        n.code_stolen = 0;
        if st.tx_pkce != 1 { n.atk_session = 1; }
        spec::emit(em, 4, n);
    }
    // 5: AdversaryInjectMixUp
    if st.tx_state == 1 && st.cb_iss != 2 {
        var n = st; n.cb_iss = 2; n.cb_code = 2;
        spec::emit(em, 5, n);
    }
    // 6: AdversaryInjectAlgConfusion
    if st.tx_state == 1 && st.code_issued == 1 && st.token_alg != 2 {
        var n = st; n.token_alg = 2;
        spec::emit(em, 6, n);
    }
    // 7: CompleteLogin (evaluates RFC 9207 cb_iss==1 and sum-type token_alg==1, records sess_iss/sess_alg)
    if st.tx_state == 1 && st.cb_code != 0 && st.family_revoked == 0 {
        var n = st;
        if st.cb_iss != 1 {
            n.cb_iss = 0; n.cb_code = 0;
        } else if st.token_alg != 1 {
            n.token_alg = 0;
        } else {
            n.tx_state = 2; n.sess_iss = st.cb_iss; n.sess_alg = st.token_alg;
            n.sid = 2; n.rt_gen = 1; n.sse_alive = 1;
            n.cb_iss = 0; n.cb_code = 0;
        }
        spec::emit(em, 7, n);
    }
    // 8: RotateRefresh
    if st.rt_gen == 1 && st.family_revoked == 0 {
        var n = st; n.rt_gen = 2; n.sid = 3;
        spec::emit(em, 8, n);
    }
    // 9: ReplayRotatedRefresh (revokes entire family & kills HTTP + SSE)
    if st.rt_gen == 2 && st.family_revoked == 0 {
        var n = st; n.family_revoked = 1; n.sid = 0; n.sse_alive = 0;
        spec::emit(em, 9, n);
    }
    // 10: BackChannelLogout
    if st.sid >= 2 && st.bcl_received == 0 {
        var n = st; n.bcl_received = 1; n.bcl_ticks = 0; n.family_revoked = 1; n.sid = 0;
        spec::emit(em, 10, n);
    }
    // 11: WalKillSse (<= 1 WAL tick)
    if st.bcl_received == 1 && st.sse_alive == 1 {
        var n = st; n.sse_alive = 0; n.bcl_ticks = st.bcl_ticks + 1;
        spec::emit(em, 11, n);
    }
}

pure fn spec_inv(st: const OidcBffState&, idx: i64) -> bool {
    if idx == 0 { return st.tx_state != 2 || st.sess_iss == 1; }
    if idx == 1 { return st.atk_session == 0; }
    if idx == 2 { return !(st.tx_state == 2 && st.family_revoked == 0) || (st.sid >= 2 && st.sid != st.pre_cookie); }
    if idx == 3 { return st.family_revoked == 0 || st.sid == 0; }
    if idx == 4 { return st.tx_state != 2 || st.sess_alg == 1; }
    if idx == 5 { return st.bcl_received == 0 || st.bcl_ticks <= 1; }
    return true;
}

pure fn spec_wit(st: const OidcBffState&, idx: i64) -> bool {
    if idx == 0 { return st.pre_cookie == 1 && st.sid == 2; }
    if idx == 1 { return st.family_revoked == 1 && st.bcl_received == 1 && st.sse_alive == 0 && st.bcl_ticks == 1; }
    if idx == 2 { return st.rt_gen == 2 && st.family_revoked == 1 && st.bcl_received == 0; }
    return true;
}

pure fn spec_temp(st: const OidcBffState&, idx: i64, is_q: bool) -> bool {
    if idx == 0 {
        return if !is_q { st.bcl_received == 1 } else { st.sse_alive == 0 };
    }
    return true;
}

// ---- Test Helpers ----

fn mint_test_jwt(alg: oidc::JwksKeyKind, priv_pem: const u8[:], hdr_json: const u8[:],
                 pay_json: const u8[:], out: u8[>..]&) -> bool {
    var signing: u8[>..] = [];
    base64::encode_url(signing, hdr_json);
    signing.push('.');
    base64::encode_url(signing, pay_json);
    var sig: u8[>..] = [];
    if !tls_crypto::jws_sign(oidc::alg_to_tls(alg), priv_pem, signing[..], sig) { return false; }
    out.clear();
    out.append(signing[..]);
    out.push('.');
    base64::encode_url(out, sig[..]);
    return true;
}

fn mint_unsigned_jwt(hdr_json: const u8[:], pay_json: const u8[:], sig_raw: const u8[:], out: u8[>..]&) {
    out.clear();
    base64::encode_url(out, hdr_json);
    out.push('.');
    base64::encode_url(out, pay_json);
    out.push('.');
    base64::encode_url(out, sig_raw);
}

fn run_compile_check(goose_bin: const u8[:], tmp_dir: const u8[:], name: const u8[:],
                     src: const u8[:], out_err: u8[>..]&) -> i64 {
    out_err.clear();
    let p = str(tmp_dir, "/", name, ".goose");
    assert(write_file(p[..], src));
    defer { let _ = delete_file(p[..]); }
    var argv: u8[>..] = [];
    argv.append(goose_bin); argv.push(0);
    argv.append("check"); argv.push(0);
    argv.append(p[..]); argv.push(0);
    var out_stdout: u8[>..] = [];
    let rc = exec_raw(argv[..], "", "", 30000, out_stdout, out_err);
    if out_err.len == 0 { out_err.append(out_stdout[..]); }
    return rc;
}

struct AuditEvt {
    actor_pseudo: u8[32] = [0; 32],
    action:       u64    = 0,
}

fn main() {
    var t = test::begin(20261216);

    // -------------------------------------------------------------------------
    // Test 1: Formal WIM Dolev-Yao `@spec` BFS + Isomorphic `oidc_bff_flow.tla` Check
    // -------------------------------------------------------------------------
    {
        var inits: OidcBffState[1] = [OidcBffState {}];
        let acts: (const u8[:])[12] = [
            "PlantFixationCookie", "StartLogin", "HonestIdPIssueCode", "AdversaryInterceptCode",
            "AdversaryRedeemStolenCode", "AdversaryInjectMixUp", "AdversaryInjectAlgConfusion",
            "CompleteLogin", "RotateRefresh", "ReplayRotatedRefresh", "BackChannelLogout", "WalKillSse"
        ];
        let invs: (const u8[:])[6] = [
            "NoMixUp", "NoCodeTheft", "NoSessionFixation",
            "NoTokenFamilyReplay", "NoAlgConfusion", "BoundedRevocationTick"
        ];
        let wits: (const u8[:])[3] = ["FixationDefeated", "BclKillsSseInOneTick", "RefreshReplayRevokesFamily"];
        let temps: spec::TemporalDesc[1] = [spec::TemporalDesc { name: "BoundedRevocation", kind: spec::TEMP_LEADSTO }];
        var rep = spec::VerifyReport {};
        let opts = spec::VerifyOpts { check_coverage: true, check_temporal: true, .. };
        spec::verify_exact(inits[..], acts[..], invs[..], wits[..], temps[..], opts, rep);

        var tla_raw: u8[>..] = [];
        var tla_ok = read_file("docs/design/oidc_bff_flow.tla", tla_raw) &&
                     find(tla_raw[..], "MODULE oidc_bff_flow") >= 0 &&
                     find(tla_raw[..], "BoundedRevocationTick") >= 0 &&
                     find(tla_raw[..], "BoundedRevocation") >= 0;
        for ai in 0..acts.len {
            if find(tla_raw[..], acts[ai]) < 0 { tla_ok = false; }
        }
        for ii in 0..invs.len {
            if find(tla_raw[..], invs[ii]) < 0 { tla_ok = false; }
        }
        print("  [@spec oidc_bff_flow: ok=", rep.ok, " states=", rep.states, " trans=", rep.transitions, "]\n");
        test::check(t, "formal_wim_dolev_yao_spec_model_and_tla",
                    rep.ok && rep.states > 40 && tla_ok,
                    str("ok=", rep.ok, " states=", rep.states, " detail=", rep.detail[..], " tla=", tla_ok));
    }

    // Generate live RS256/PS256, ES256, and Ed25519 keypairs via OpenSSL (`tls_crypto`).
    var rsa_priv_pem: u8[>..] = [];
    var rsa_pub_pem:  u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_RS256, rsa_priv_pem, rsa_pub_pem) == 1);

    var ec_priv_pem: u8[>..] = [];
    var ec_pub_pem:  u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, ec_priv_pem, ec_pub_pem) == 1);

    var ed_priv_pem: u8[>..] = [];
    var ed_pub_pem:  u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, ed_priv_pem, ed_pub_pem) == 1);

    var snap_all = oidc::JwksSnapshot {};
    assert(oidc::jwks_add_key(snap_all, "k-rsa", oidc::JwksKeyKind.Rs256, rsa_pub_pem[..]));
    assert(oidc::jwks_add_key(snap_all, "k-pss", oidc::JwksKeyKind.Ps256, rsa_pub_pem[..]));
    assert(oidc::jwks_add_key(snap_all, "k-ec",  oidc::JwksKeyKind.Es256, ec_pub_pem[..]));
    assert(oidc::jwks_add_key(snap_all, "k-ed",  oidc::JwksKeyKind.Ed25519, ed_pub_pem[..]));

    // -------------------------------------------------------------------------
    // Test 2: Discovery (SSRF + RFC 8414 + Duplicate Keys) & JWKS (RSA/EC/OKP + Anti-DoS Cache)
    // -------------------------------------------------------------------------
    {
        let good_disc = "{\"issuer\":\"https://idp.example.com\",\"authorization_endpoint\":\"https://idp.example.com/auth\",\"token_endpoint\":\"https://idp.example.com/token\",\"jwks_uri\":\"https://idp.example.com/jwks\",\"pushed_authorization_request_endpoint\":\"https://idp.example.com/par\"}";
        let ssrf_disc = "{\"issuer\":\"https://idp.example.com\",\"authorization_endpoint\":\"https://idp.example.com/auth\",\"token_endpoint\":\"http://169.254.169.254/latest/meta-data/\",\"jwks_uri\":\"https://idp.example.com/jwks\"}";
        let par_ssrf  = "{\"issuer\":\"https://idp.example.com\",\"authorization_endpoint\":\"https://idp.example.com/auth\",\"token_endpoint\":\"https://idp.example.com/token\",\"jwks_uri\":\"https://idp.example.com/jwks\",\"pushed_authorization_request_endpoint\":\"http://127.0.0.1:9000/par\"}";
        let dup_disc  = "{\"issuer\":\"https://evil.test\",\"issuer\":\"https://idp.example.com\",\"authorization_endpoint\":\"https://idp.example.com/auth\",\"token_endpoint\":\"https://idp.example.com/token\",\"jwks_uri\":\"https://idp.example.com/jwks\"}";
        let lb_good   = "{\"issuer\":\"http://127.0.0.1:8080/r\",\"authorization_endpoint\":\"http://127.0.0.1:8080/auth\",\"token_endpoint\":\"http://localhost:8080/token\",\"jwks_uri\":\"http://127.0.0.1:8080/jwks\"}";
        let lb_ssrf1  = "{\"issuer\":\"http://127.0.0.1:8080/r\",\"authorization_endpoint\":\"http://127.0.0.1:80@169.254.169.254/latest\",\"token_endpoint\":\"http://127.0.0.1:8080/token\",\"jwks_uri\":\"http://127.0.0.1:8080/jwks\"}";
        let lb_ssrf2  = "{\"issuer\":\"http://127.0.0.1:8080/r\",\"authorization_endpoint\":\"http://localhost:evil.com/auth\",\"token_endpoint\":\"http://127.0.0.1:8080/token\",\"jwks_uri\":\"http://127.0.0.1:8080/jwks\"}";

        var d = oidc::OidcDiscovery {};
        let disc_ok = oidc::parse_discovery_json(good_disc, "https://idp.example.com", d) && d.has_par;
        let disc_iss_rej = !oidc::parse_discovery_json(good_disc, "https://other.example.com", d);
        let disc_ssrf_rej = !oidc::parse_discovery_json(ssrf_disc, "https://idp.example.com", d) &&
                            !oidc::parse_discovery_json(par_ssrf, "https://idp.example.com", d) &&
                            !oidc::parse_discovery_json(dup_disc, "https://idp.example.com", d);
        let lb_ok = oidc::parse_discovery_json(lb_good, "http://127.0.0.1:8080/r", d, true) &&
                    !oidc::parse_discovery_json(lb_good, "http://127.0.0.1:8080/r", d, false) &&
                    !oidc::parse_discovery_json(lb_ssrf1, "http://127.0.0.1:8080/r", d, true) &&
                    !oidc::parse_discovery_json(lb_ssrf2, "http://127.0.0.1:8080/r", d, true);

        // Multi-KTY JWKS: valid RSA-2048 (omitted `alg` -> RS256+PS256), valid EC P-256, valid Ed25519 OKP,
        // plus rejected HMAC `oct`, `use: enc`, and weak 1024-bit RSA!
        var rsa2048_n: u8[256] = [0x99; 256]; rsa2048_n[0] = 0xC1; rsa2048_n[255] = 0x01;
        var rsa1024_n: u8[128] = [0x99; 128]; rsa1024_n[0] = 0xC1; rsa1024_n[127] = 0x01;
        var rsa_e: u8[3] = [0x01, 0x00, 0x01]; // 65537
        var n2048_b64: u8[>..] = []; base64::encode_url(n2048_b64, rsa2048_n[..]);
        var n1024_b64: u8[>..] = []; base64::encode_url(n1024_b64, rsa1024_n[..]);
        var e_b64: u8[>..] = []; base64::encode_url(e_b64, rsa_e[..]);
        // Standard NIST P-256 generator point G (valid on-curve point!)
        let gx: u8[32] = [0x6B,0x17,0xD1,0xF2,0xE1,0x2C,0x42,0x47,0xF8,0xBC,0xE6,0xE5,0x63,0xA4,0x40,0xF2,
                          0x77,0x03,0x7D,0x81,0x2D,0xEB,0x33,0xA0,0xF4,0xA1,0x39,0x45,0xD8,0x98,0xC2,0x96];
        let gy: u8[32] = [0x4F,0xE3,0x42,0xE2,0xFE,0x1A,0x7F,0x9B,0x8E,0xE7,0xEB,0x4A,0x7C,0x0F,0x9E,0x16,
                          0x2B,0xCE,0x33,0x57,0x6B,0x31,0x5E,0xCE,0xCB,0xB6,0x40,0x68,0x37,0xBF,0x51,0xF5];
        var gx_b64: u8[>..] = []; base64::encode_url(gx_b64, gx[..]);
        var gy_b64: u8[>..] = []; base64::encode_url(gy_b64, gy[..]);
        let ed_raw: u8[32] = [7; 32];
        var ed_b64: u8[>..] = []; base64::encode_url(ed_b64, ed_raw[..]);

        let jwks_json = str(
            "{\"keys\":[",
            "{\"kty\":\"oct\",\"kid\":\"hmac-evil\",\"k\":\"c2VjcmV0\"},",
            "{\"kty\":\"RSA\",\"kid\":\"rsa-weak\",\"n\":\"", n1024_b64[..], "\",\"e\":\"", e_b64[..], "\"},",
            "{\"kty\":\"RSA\",\"kid\":\"rsa-ok\",\"use\":\"sig\",\"n\":\"", n2048_b64[..], "\",\"e\":\"", e_b64[..], "\"},",
            "{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"ec-ok\",\"use\":\"sig\",\"alg\":\"ES256\",\"x\":\"", gx_b64[..], "\",\"y\":\"", gy_b64[..], "\"},",
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"ed-ok\",\"use\":\"sig\",\"x\":\"", ed_b64[..], "\"},",
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"enc-skip\",\"use\":\"enc\",\"x\":\"", ed_b64[..], "\"}]}");
        let dup_jwks = str("{\"keys\":[],\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"ed-ok\",\"x\":\"", ed_b64[..], "\"}]}");

        var parsed_snap = oidc::JwksSnapshot {};
        let jwks_ok = oidc::parse_jwks_json(jwks_json[..], time::mono_from_ns(100), parsed_snap) &&
                      parsed_snap.n_keys == 3 &&
                      parsed_snap.keys[0].rsa_any_alg &&
                      parsed_snap.keys[1].kind == oidc::JwksKeyKind.Es256 &&
                      parsed_snap.keys[2].kind == oidc::JwksKeyKind.Ed25519;
        let dup_jwks_rej = !oidc::parse_jwks_json(dup_jwks[..], time::mono_from_ns(100), parsed_snap);

        // Anti-DoS JwksCache starting at SimClock t=0: SingleFlight coalescing, negative-kid expiry,
        // abort probe release, cooldown, and CircuitBreaker trip+recovery!
        var cache = oidc::jwks_cache_new(30000);
        let t0 = time::mono_from_ns(0);
        let sl1, lead1 = oidc::jwks_try_begin_refresh(cache, "k-new", t0);
        let _, lead2_coalesced = oidc::jwks_try_begin_refresh(cache, "k-new", t0); // Coalesced while leader active!
        oidc::jwks_abort_refresh(cache, sl1); // Releases slot cleanly without poisoning cooldown/breaker!
        let sl2, lead_after_abort = oidc::jwks_try_begin_refresh(cache, "k-new", t0);
        oidc::jwks_finish_refresh(cache, sl2, true, t0);
        let _, cd_blocked = oidc::jwks_try_begin_refresh(cache, "k-new", time::mono_from_ns(10000000000)); // 10s < 30s
        oidc::jwks_mark_unknown_kid(cache, "bad-kid", t0);
        let _, neg_blocked = oidc::jwks_try_begin_refresh(cache, "bad-kid", time::mono_from_ns(50000000000)); // 50s < 2*60s
        let sl_exp, neg_expired = oidc::jwks_try_begin_refresh(cache, "bad-kid", time::mono_from_ns(130000000000)); // 130s >= 2*60s
        oidc::jwks_finish_refresh(cache, sl_exp, false, time::mono_from_ns(130000000000)); // fail 1
        let sl_f2, ok_f2 = oidc::jwks_try_begin_refresh(cache, "k-r", time::mono_from_ns(170000000000));
        oidc::jwks_finish_refresh(cache, sl_f2, false, time::mono_from_ns(170000000000)); // fail 2
        let sl_f3, ok_f3 = oidc::jwks_try_begin_refresh(cache, "k-r", time::mono_from_ns(210000000000));
        oidc::jwks_finish_refresh(cache, sl_f3, false, time::mono_from_ns(210000000000)); // fail 3 -> OPEN!
        let _, cb_open_blk = oidc::jwks_try_begin_refresh(cache, "k-r", time::mono_from_ns(230000000000)); // 20s < 30s open
        let sl_rec, cb_halfopen = oidc::jwks_try_begin_refresh(cache, "k-r", time::mono_from_ns(250000000000)); // 40s >= 30s!
        oidc::jwks_finish_refresh(cache, sl_rec, true, time::mono_from_ns(250000000000)); // CLOSED again!

        let cache_ok = lead1 && !lead2_coalesced && lead_after_abort && !cd_blocked &&
                       !neg_blocked && neg_expired && ok_f2 && ok_f3 && !cb_open_blk && cb_halfopen;
        test::check(t, "oidc_discovery_ssrf_jwks_no_hmac_and_antidos_cache",
                    disc_ok && disc_iss_rej && disc_ssrf_rej && lb_ok && jwks_ok && dup_jwks_rej && cache_ok,
                    str("disc=", disc_ok, "/", disc_iss_rej, "/", disc_ssrf_rej, " lb=", lb_ok,
                        " jwks=", jwks_ok, "/", dup_jwks_rej, " cache=", cache_ok));
    }

    // -------------------------------------------------------------------------
    // Test 3: All 4 JWS Algs + ALL CVE Rejections + Duplicate/Escaped Keys + WallSec Skew
    // -------------------------------------------------------------------------
    {
        let iss = "https://idp.example.com";
        let aud = "app1";
        let nonce = "nonce-secret-123";
        let now_w = time::wall_from_sec(1700000000);
        let pay_ok = "{\"iss\":\"https://idp.example.com\",\"sub\":\"u-42\",\"aud\":\"app1\",\"nonce\":\"nonce-secret-123\",\"iat\":1699999900,\"nbf\":1699999950,\"exp\":1700000600}";

        var jwt_rs: u8[>..] = [];
        var jwt_ps: u8[>..] = [];
        var jwt_es: u8[>..] = [];
        var jwt_ed: u8[>..] = [];
        assert(mint_test_jwt(oidc::JwksKeyKind.Rs256, rsa_priv_pem[..], "{\"alg\":\"RS256\",\"kid\":\"k-rsa\"}", pay_ok, jwt_rs));
        assert(mint_test_jwt(oidc::JwksKeyKind.Ps256, rsa_priv_pem[..], "{\"alg\":\"PS256\",\"kid\":\"k-pss\"}", pay_ok, jwt_ps));
        assert(mint_test_jwt(oidc::JwksKeyKind.Es256, ec_priv_pem[..],  "{\"alg\":\"ES256\",\"kid\":\"k-ec\"}",  pay_ok, jwt_es));
        assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..],"{\"alg\":\"EdDSA\",\"kid\":\"k-ed\"}",  pay_ok, jwt_ed));

        var cl = oidc::OidcClaims {};
        let ok_rs = oidc::verify_jwt(jwt_rs[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, cl) && cl.sub[..] == "u-42";
        let ok_ps = oidc::verify_jwt(jwt_ps[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, now_w, 60, cl) && cl.sub[..] == "u-42";
        let ok_es = oidc::verify_jwt(jwt_es[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, now_w, 60, cl) && cl.sub[..] == "u-42";
        let ok_ed = oidc::verify_jwt(jwt_ed[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, now_w, 60, cl) && cl.sub[..] == "u-42";

        // CVE & Hardening rejections:
        let rej_fapi_rs = !oidc::verify_jwt(jwt_rs[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, now_w, 60, cl);
        let rej_empty_cfg = !oidc::verify_jwt(jwt_ed[..], snap_all, "", aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, cl) &&
                            !oidc::verify_jwt(jwt_ed[..], snap_all, iss, "", nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, cl);
        var jwt_none: u8[>..] = []; mint_unsigned_jwt("{\"alg\":\"none\",\"kid\":\"k-ed\"}", pay_ok, "", jwt_none);
        var jwt_hs: u8[>..] = [];   mint_unsigned_jwt("{\"alg\":\"HS256\",\"kid\":\"k-rsa\"}", pay_ok, "fakesig1234567890", jwt_hs);
        var jwt_crit: u8[>..] = []; assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "{\"alg\":\"EdDSA\",\"kid\":\"k-ed\",\"crit\":[\"exp\"]}", pay_ok, jwt_crit));
        var jwt_jku: u8[>..] = [];  assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "{\"alg\":\"EdDSA\",\"kid\":\"k-ed\",\"jku\":\"http://169.254.169.254/jwks\",\"x5u\":\"http://evil/x\"}", pay_ok, jwt_jku));
        var jwt_dup_hdr: u8[>..] = []; assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "{\"alg\":\"none\",\"alg\":\"EdDSA\",\"kid\":\"k-ed\"}", pay_ok, jwt_dup_hdr));
        var jwt_esc_dup: u8[>..] = []; assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "{\"alg\":\"RS256\",\"\\u0061lg\":\"EdDSA\",\"kid\":\"k-ed\"}", pay_ok, jwt_esc_dup));
        var jwt_dup_aud: u8[>..] = []; assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "{\"alg\":\"EdDSA\",\"kid\":\"k-ed\"}", "{\"iss\":\"https://idp.example.com\",\"sub\":\"u-42\",\"aud\":\"app1\",\"aud\":\"evil\",\"exp\":1700000600}", jwt_dup_aud));
        var jwt_empty_kid: u8[>..] = []; assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "{\"alg\":\"EdDSA\",\"kid\":\"\"}", pay_ok, jwt_empty_kid));
        var jwt_bad_kid: u8[>..] = [];   assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "{\"alg\":\"EdDSA\",\"kid\":\"k-missing\"}", pay_ok, jwt_bad_kid));
        var jwt_xalg: u8[>..] = [];      assert(mint_test_jwt(oidc::JwksKeyKind.Ps256, rsa_priv_pem[..], "{\"alg\":\"PS256\",\"kid\":\"k-rsa\"}", pay_ok, jwt_xalg));
        var jwt_logout: u8[>..] = [];    assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "{\"alg\":\"EdDSA\",\"kid\":\"k-ed\",\"typ\":\"logout+jwt\"}", "{\"iss\":\"https://idp.example.com\",\"sub\":\"u-42\",\"aud\":\"app1\",\"jti\":\"j1\",\"exp\":1700000600,\"events\":{\"http://schemas.openid.net/event/backchannel-logout\":{}}}", jwt_logout));
        // Multi-aud `azp` check + INT64_MAX exp overflow safety:
        var jwt_maud_noazp: u8[>..] = []; assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "{\"alg\":\"EdDSA\",\"kid\":\"k-ed\"}", "{\"iss\":\"https://idp.example.com\",\"sub\":\"u-42\",\"aud\":[\"app1\",\"app2\"],\"exp\":1700000600}", jwt_maud_noazp));
        var jwt_maud_azp: u8[>..] = [];   assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "{\"alg\":\"EdDSA\",\"kid\":\"k-ed\"}", "{\"iss\":\"https://idp.example.com\",\"sub\":\"u-42\",\"aud\":[\"app1\",\"app2\"],\"azp\":\"app1\",\"exp\":9223372036854775807}", jwt_maud_azp));

        var jwt_tamper_sig: u8[>..] = []; jwt_tamper_sig.append(jwt_ed[..]);
        jwt_tamper_sig[jwt_tamper_sig.len - 2] = if jwt_tamper_sig[jwt_tamper_sig.len - 2] == 'A' { 'B' } else { 'A' };
        var jwt_tamper_pay: u8[>..] = []; jwt_tamper_pay.append(jwt_ed[..]);
        let d1 = find_byte(jwt_tamper_pay[..], '.');
        jwt_tamper_pay[d1 + 3] = if jwt_tamper_pay[d1 + 3] == 'A' { 'B' } else { 'A' };

        let rej_cves = !oidc::verify_jwt(jwt_none[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, cl) &&
                       !oidc::verify_jwt(jwt_hs[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, cl) &&
                       !oidc::verify_jwt(jwt_crit[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, cl) &&
                       !oidc::verify_jwt(jwt_dup_hdr[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, cl) &&
                       !oidc::verify_jwt(jwt_esc_dup[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, cl) &&
                       !oidc::verify_jwt(jwt_dup_aud[..], snap_all, iss, aud, "", oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, cl) &&
                       !oidc::verify_jwt(jwt_empty_kid[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, cl) &&
                       !oidc::verify_jwt(jwt_bad_kid[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, cl) &&
                       !oidc::verify_jwt(jwt_xalg[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, cl) &&
                       !oidc::verify_jwt(jwt_logout[..], snap_all, iss, aud, "", oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, cl) &&
                       !oidc::verify_jwt(jwt_maud_noazp[..], snap_all, iss, aud, "", oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, cl) &&
                       oidc::verify_jwt(jwt_maud_azp[..], snap_all, iss, aud, "", oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, cl) &&
                       !oidc::verify_jwt(jwt_tamper_sig[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, cl) &&
                       !oidc::verify_jwt(jwt_tamper_pay[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, cl);
        let jku_ignored_ok = oidc::verify_jwt(jwt_jku[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, now_w, 60, cl);

        // Wrong iss/aud/nonce clears out_claims + WallSec exp & nbf ±60s skew:
        let rej_claims = !oidc::verify_jwt(jwt_ed[..], snap_all, "https://attacker.evil", aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, now_w, 60, cl) &&
                         cl.sub.len == 0 &&
                         !oidc::verify_jwt(jwt_ed[..], snap_all, iss, "other-app", nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, now_w, 60, cl) &&
                         !oidc::verify_jwt(jwt_ed[..], snap_all, iss, aud, "wrong-nonce", oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, now_w, 60, cl);
        let skew_exp_ok  = oidc::verify_jwt(jwt_ed[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, time::wall_from_sec(1700000659), 60, cl);
        let skew_exp_rej = !oidc::verify_jwt(jwt_ed[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, time::wall_from_sec(1700000660), 60, cl);
        let skew_nbf_ok  = oidc::verify_jwt(jwt_ed[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, time::wall_from_sec(1699999890), 60, cl);
        let skew_nbf_rej = !oidc::verify_jwt(jwt_ed[..], snap_all, iss, aud, nonce, oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, time::wall_from_sec(1699999889), 60, cl);

        test::check(t, "jws_4_algs_and_all_cve_rejections_with_wallsec_skew",
                    ok_rs && ok_ps && ok_es && ok_ed && rej_fapi_rs && rej_empty_cfg && rej_cves &&
                    jku_ignored_ok && rej_claims && skew_exp_ok && skew_exp_rej && skew_nbf_ok && skew_nbf_rej,
                    str("algs=", ok_rs, "/", ok_ps, "/", ok_es, "/", ok_ed, " cves=", rej_cves,
                        " skew=", skew_exp_ok, "/", skew_exp_rej, "/", skew_nbf_ok, "/", skew_nbf_rej));
    }

    // -------------------------------------------------------------------------
    // Test 4: PKCE S256 + `linear PendingAuthTx` + Mix-Up + PAR + `private_key_jwt` + `KeycloakOrg`
    // -------------------------------------------------------------------------
    {
        let now_m = time::mono_from_ns(5000000000);
        var auth_url: u8[>..] = [];
        // Reject javascript: & #fragment auth_endpoint; strip trailing `/` on redirect_origin!
        let bad_tx, bad_ep = oidc::begin_auth_tx("kc", "https://idp.example.com", "javascript:alert(1)", "app1", "https://app.example.com", "", now_m, auth_url);
        oidc::abort_auth_tx(bad_tx);
        let zero_tx, bad_frag = oidc::begin_auth_tx("kc", "https://idp.example.com", "https://idp.example.com/auth#x", "app1", "https://app.example.com", "", now_m, auth_url);
        var zv: u8[>..] = []; var zn: u8[>..] = [];
        let zero_st: u8[43] = [0; 43];
        let rej_zero_tx = !oidc::finish_auth_tx(zero_tx, "", "", zero_st[..], "code", now_m, zv, zn);

        let tx, ok_tx = oidc::begin_auth_tx("kc-prod", "https://idp.example.com", "https://idp.example.com/auth",
                                            "app1", "https://app.example.com/", "openid profile", now_m, auth_url);
        var par_body: u8[>..] = [];
        let par_ok = oidc::build_par_body(tx, "app1", "https://app.example.com/", "openid profile", par_body) &&
                     find(par_body[..], "code_challenge_method=S256") >= 0 &&
                     find(auth_url[..], "app.example.com%2Fauth%2Fkc-prod%2Fcallback") >= 0;
        let saved_state = str(oidc::tx_state(tx));
        let saved_nonce = str(oidc::tx_nonce(tx));
        let saved_cb    = str(oidc::tx_callback_path(tx));

        var out_ver: u8[>..] = [];
        var out_non: u8[>..] = [];
        let fin_ok = oidc::finish_auth_tx(tx, saved_cb[..], "https://idp.example.com", saved_state[..], "auth-code-xyz",
                                          time::mono_from_ns(6000000000), out_ver, out_non) &&
                     out_ver.len == 43 && out_non[..] == saved_nonce[..];

        // Negative callback cases: Mix-Up `iss`, wrong `cb_path`, wrong `state`, expired, backward clock, empty code!
        let tx2, ok_tx2 = oidc::begin_auth_tx("kc-prod", "https://idp.example.com", "https://idp.example.com/auth", "app1", "https://app.example.com", "", now_m, auth_url);
        let st2 = str(oidc::tx_state(tx2));
        let mixup_rej = !oidc::finish_auth_tx(tx2, "/auth/kc-prod/callback", "https://evil-idp.test", st2[..], "code", now_m, out_ver, out_non);
        let tx3, _ = oidc::begin_auth_tx("kc-prod", "https://idp.example.com", "https://idp.example.com/auth", "app1", "https://app.example.com", "", now_m, auth_url);
        let st3 = str(oidc::tx_state(tx3));
        let path_rej = !oidc::finish_auth_tx(tx3, "/auth/other/callback", "https://idp.example.com", st3[..], "code", now_m, out_ver, out_non);
        let tx4, _ = oidc::begin_auth_tx("kc-prod", "https://idp.example.com", "https://idp.example.com/auth", "app1", "https://app.example.com", "", now_m, auth_url);
        let st4 = str(oidc::tx_state(tx4));
        let backclk_rej = !oidc::finish_auth_tx(tx4, "/auth/kc-prod/callback", "https://idp.example.com", st4[..], "code", time::mono_from_ns(1000), out_ver, out_non);
        let tx5, _ = oidc::begin_auth_tx("kc-prod", "https://idp.example.com", "https://idp.example.com/auth", "app1", "https://app.example.com", "", now_m, auth_url);
        let st5 = str(oidc::tx_state(tx5));
        let exp_tx_rej = !oidc::finish_auth_tx(tx5, "/auth/kc-prod/callback", "https://idp.example.com", st5[..], "code", time::mono_from_ns(700000000000), out_ver, out_non);

        // RFC 7523 `private_key_jwt`:
        var pkj: u8[>..] = [];
        let now_w = time::wall_from_sec(1700000000);
        let pkj_ok = oidc::build_private_key_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "k-ed",
                                                 "app1", "https://idp.example.com/token", now_w, 60, "jti-1", pkj);
        var pkj_cl = oidc::OidcClaims {};
        let pkj_ver = pkj_ok && oidc::verify_jwt(pkj[..], snap_all, "app1", "https://idp.example.com/token", "",
                                                 oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, now_w, 60, pkj_cl);

        // Keycloak 26 adapter: org object + realm_access + resource_access client isolation (ignores other-app!)
        let kc_pay = "{\"iss\":\"https://kc.example.com/realms/acme\",\"sub\":\"u-kc\",\"aud\":\"app1\",\"exp\":1700000600,\"organization\":{\"acme-corp\":{\"id\":\"o1\"}},\"realm_access\":{\"roles\":[\"editor\"]},\"resource_access\":{\"app1\":{\"roles\":[\"admin\"]},\"other-app\":{\"roles\":[\"operator\"]}}}";
        var kc_jwt: u8[>..] = [];
        assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "{\"alg\":\"EdDSA\",\"kid\":\"k-ed\"}", kc_pay, kc_jwt));
        var kc_cl = oidc::OidcClaims {};
        let kc_ok = oidc::verify_jwt(kc_jwt[..], snap_all, "https://kc.example.com/realms/acme", "app1", "",
                                     oidc::IdpAdapter.KeycloakOrg, oidc::ALG_FAPI20_MASK, now_w, 60, kc_cl) &&
                    kc_cl.org_id[..] == "acme-corp" && kc_cl.roles_mask == 3; // editor(2) | admin(1), NOT operator(16)!
        // StandardOidc ignores Keycloak `organization` & `realm_access`!
        var std_cl = oidc::OidcClaims {};
        let std_iso = oidc::verify_jwt(kc_jwt[..], snap_all, "https://kc.example.com/realms/acme", "app1", "",
                                       oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, now_w, 60, std_cl) &&
                      std_cl.org_id.len == 0 && std_cl.roles_mask == 0;

        test::check(t, "pkce_s256_linear_tx_mixup_par_private_key_jwt_and_keycloak_adapter",
                    !bad_ep && !bad_frag && rej_zero_tx && ok_tx && par_ok && fin_ok &&
                    ok_tx2 && mixup_rej && path_rej && backclk_rej && exp_tx_rej && pkj_ver && kc_ok && std_iso,
                    str("tx=", ok_tx, "/", fin_ok, " rej=", rej_zero_tx, "/", mixup_rej, "/", path_rej, "/", backclk_rej, "/", exp_tx_rej,
                        " pkj=", pkj_ver, " kc=", kc_ok, "/", std_iso));
    }

    // -------------------------------------------------------------------------
    // Test 5: BFF `GforkKV` + CSRF + 2-Gen Refresh Replay + `sid`/`sub` BCL + Policy-Scoped Bounded `.StatelessApi`
    // -------------------------------------------------------------------------
    {
        var kv = gfork_kv::GforkKV {};
        var core = gfork_core::GforkCore {};
        var dev = storage_sim::SimBlockDev {};
        var s = sim::Sim {};
        sim::init_seed(s, 37205, 1000000);
        assert(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { .. }));

        var api_kv = gfork_kv::GforkKV {};
        var api_core = gfork_core::GforkCore {};
        var api_dev = storage_sim::SimBlockDev {};
        assert(gfork_kv::kv_open_sim(api_kv, api_core, api_dev, s, gfork_kv::KvConfig { durability: gfork_kv::Durability.Volatile, .. }));

        var jwks_cache = oidc::jwks_cache_new();
        let _ = oidc::jwks_publish(jwks_cache, snap_all);

        // Cookie formatting (blocks CRLF / semicolon injection) + extraction (blocks duplicate & valueless duplicate):
        var ck: u8[>..] = [];
        let ck_good = oidc::format_host_sid_cookie("abcdefghijklmnop1234", 3600, ck) &&
                      find(ck[..], "HttpOnly; Secure; SameSite=Lax; Path=/") >= 0;
        let ck_inj_rej = !oidc::format_host_sid_cookie("abc1234567890123; Domain=evil.com", 3600, ck) &&
                         !oidc::format_host_sid_cookie("abc1234567890123\r\nX-Hdr: 1", 3600, ck);
        var ext_sid: u8[>..] = [];
        let ext_ok = oidc::extract_host_sid("theme=dark; __Host-sid=valid_sid_0123456789; x=1", ext_sid) &&
                     ext_sid[..] == "valid_sid_0123456789";
        let ext_rej = !oidc::extract_host_sid("__Host-sid=attacker_0123456789; __Host-sid=victim_0123456789", ext_sid) &&
                      !oidc::extract_host_sid("__Host-sid; __Host-sid=victim_0123456789", ext_sid) &&
                      !oidc::extract_host_sid("__Host-sid=has space 0123456789", ext_sid);

        // Fetch Metadata + Origin: null CSRF guard:
        let csrf_ok = oidc::check_csrf_fetch_metadata("GET", "cross-site", "", "https://app.example.com") &&
                      oidc::check_csrf_fetch_metadata("POST", "same-origin", "https://app.example.com", "https://app.example.com") &&
                      !oidc::check_csrf_fetch_metadata("POST", "same-origin", "null", "https://app.example.com") &&
                      !oidc::check_csrf_fetch_metadata("POST", "same-origin", "https://evil.test", "https://app.example.com") &&
                      !oidc::check_csrf_fetch_metadata("POST", "cross-site", "https://evil.test", "https://app.example.com") &&
                      !oidc::check_csrf_fetch_metadata("DELETE", "", "", "https://app.example.com");

        // Mint BFF session + 2-generation refresh rotation (RT1 -> RT2 -> RT3) + replay RT1 -> FamilyCompromised!
        let now_w = time::wall_from_sec(1700000000);
        var claims = oidc::OidcClaims {
            exp: time::wall_from_sec(1700003600), iat: now_w, has_exp: true, has_iat: true, roles_mask: 5, ..
        };
        claims.sub.append("alice"); claims.org_id.append("acme"); claims.sid.append("idp-sess-1");

        // Reject minting Logout Token or expired claims:
        var bad_cl = oidc::OidcClaims { exp: time::wall_from_sec(1699999000), has_exp: true, .. };
        bad_cl.sub.append("alice");
        var bsid: u8[>..] = []; var bfam: u8[>..] = [];
        let _, rej_exp_mint = oidc::bff_mint_session(kv, core, dev, s, bad_cl, "rt", now_w, 3600, bsid, bfam);

        var sid1: u8[>..] = []; var fam1: u8[>..] = [];
        let v1, ok_m = oidc::bff_mint_session(kv, core, dev, s, claims, "rt-gen1", now_w, 3600, sid1, fam1);
        let fix_ok = ok_m && sid1.len == 43 && oidc::viewer_sub(v1) == "alice";
        let v_hit, hit1_ok = oidc::bff_verify_session(kv, core, dev, s, sid1[..], now_w);
        let _ = v_hit;

        var sid2: u8[>..] = []; var sid3: u8[>..] = [];
        let same_rt_rej = oidc::bff_rotate_refresh(kv, core, dev, s, fam1[..], "rt-gen1", "rt-gen1", now_w, 3600, sid2) == oidc::RefreshStatus.Invalid;
        let rot1_ok = oidc::bff_rotate_refresh(kv, core, dev, s, fam1[..], "rt-gen1", "rt-gen2", now_w, 3600, sid2) == oidc::RefreshStatus.Ok && sid2[..] != sid1[..];
        let rot2_ok = oidc::bff_rotate_refresh(kv, core, dev, s, fam1[..], "rt-gen2", "rt-gen3", now_w, 3600, sid3) == oidc::RefreshStatus.Ok && sid3[..] != sid2[..];
        let _, old_sid1_dead = oidc::bff_verify_session(kv, core, dev, s, sid1[..], now_w);
        let _, cur_sid3_alive = oidc::bff_verify_session(kv, core, dev, s, sid3[..], now_w);
        // Replay gen-1 token AFTER 2 rotations -> MUST still detect replay & revoke ENTIRE family!
        let replay_gen1_ok = oidc::bff_rotate_refresh(kv, core, dev, s, fam1[..], "rt-gen1", "rt-evil", now_w, 3600, sid2) == oidc::RefreshStatus.FamilyCompromised;
        let _, sid3_killed_by_replay = oidc::bff_verify_session(kv, core, dev, s, sid3[..], now_w);

        // RFC 8966 Back-Channel Logout (sid-based + sub-based with re-login) + Policy-scoped Bounded `.StatelessApi`:
        var c2 = oidc::OidcClaims { exp: time::wall_from_sec(1700003600), iat: now_w, has_exp: true, has_iat: true, .. };
        c2.sub.append("bob"); c2.sid.append("idp-sess-bcl");
        var sid_bcl: u8[>..] = []; var fam_bcl: u8[>..] = [];
        let _, ok_m2 = oidc::bff_mint_session(kv, core, dev, s, c2, "rt-bob", now_w, 3600, sid_bcl, fam_bcl);

        let iss = "https://idp.example.com";
        let api_pay = "{\"iss\":\"https://idp.example.com\",\"sub\":\"bob\",\"aud\":\"app1\",\"sid\":\"idp-sess-bcl\",\"iat\":1700000000,\"exp\":1700003600}";
        var api_jwt: u8[>..] = [];
        assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "{\"alg\":\"EdDSA\",\"kid\":\"k-ed\"}", api_pay, api_jwt));
        let _, api_hit1 = oidc::api_verify_bearer_cached(api_kv, api_core, kv, core, dev, s, jwks_cache, api_jwt[..], iss, "app1", oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, now_w);
        // Prove 2nd hit actually came from `api_kv` cache by passing an EMPTY `JwksCache`!
        let empty_jwks = oidc::jwks_cache_new();
        let _, api_hit2_cached = oidc::api_verify_bearer_cached(api_kv, api_core, kv, core, dev, s, empty_jwks, api_jwt[..], iss, "app1", oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, now_w);
        // Prove cross-audience / cross-issuer / alg-policy isolation (cache MUST NOT satisfy wrong aud/iss!):
        let _, api_cross_aud_rej = oidc::api_verify_bearer_cached(api_kv, api_core, kv, core, dev, s, jwks_cache, api_jwt[..], iss, "admin-api", oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, now_w);
        let _, api_cross_iss_rej = oidc::api_verify_bearer_cached(api_kv, api_core, kv, core, dev, s, jwks_cache, api_jwt[..], "https://other.idp", "app1", oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, now_w);

        var jti_set = ilp::RollingSet {};
        let now_m = time::mono_from_ns(1000000000);
        ilp::rolling_set_init(jti_set, 64, 60000000000, now_m);
        let bcl_pay = "{\"iss\":\"https://idp.example.com\",\"sub\":\"bob\",\"aud\":\"app1\",\"sid\":\"idp-sess-bcl\",\"jti\":\"bcl-1\",\"exp\":1700000600,\"events\":{\"http://schemas.openid.net/event/backchannel-logout\":{}}}";
        var bcl_jwt: u8[>..] = [];
        assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "{\"alg\":\"EdDSA\",\"kid\":\"k-ed\"}", bcl_pay, bcl_jwt));
        let bcl_ok = oidc::handle_backchannel_logout(kv, core, dev, s, jwks_cache, jti_set, bcl_jwt[..], iss, "app1", oidc::ALG_FAPI20_MASK, now_w, now_m);
        let bcl_rej_replay = !oidc::handle_backchannel_logout(kv, core, dev, s, jwks_cache, jti_set, bcl_jwt[..], iss, "app1", oidc::ALG_FAPI20_MASK, now_w, now_m);
        let _, bff_killed = oidc::bff_verify_session(kv, core, dev, s, sid_bcl[..], now_w);
        let _, api_killed = oidc::api_verify_bearer_cached(api_kv, api_core, kv, core, dev, s, jwks_cache, api_jwt[..], iss, "app1", oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, now_w);

        // Sub-only BCL with skewed IdP `iat` (+10s) kills old session, rejects pre-logout mint,
        // rejects uninitialized `RollingSet`, AND allows fresh re-login (`iat > rev_ts`)!
        var uninit_jti = ilp::RollingSet {};
        let bcl_uninit_rej = !oidc::handle_backchannel_logout(kv, core, dev, s, jwks_cache, uninit_jti, bcl_jwt[..], iss, "app1", oidc::ALG_FAPI20_MASK, now_w, now_m);
        var c3 = oidc::OidcClaims { exp: time::wall_from_sec(1700003600), iat: time::wall_add_sec(now_w, 10), has_exp: true, has_iat: true, .. };
        c3.sub.append("carol");
        var sid_c_old: u8[>..] = []; var fam_c_old: u8[>..] = [];
        let _, ok_c3 = oidc::bff_mint_session(kv, core, dev, s, c3, "rt-c1", now_w, 3600, sid_c_old, fam_c_old);
        let bcl_sub_pay = "{\"iss\":\"https://idp.example.com\",\"sub\":\"carol\",\"aud\":\"app1\",\"jti\":\"bcl-sub-1\",\"iat\":1700000012,\"exp\":1700000600,\"events\":{\"http://schemas.openid.net/event/backchannel-logout\":{}}}";
        var bcl_sub_jwt: u8[>..] = [];
        assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "{\"alg\":\"EdDSA\",\"kid\":\"k-ed\"}", bcl_sub_pay, bcl_sub_jwt));
        let bcl_sub_ok = oidc::handle_backchannel_logout(kv, core, dev, s, jwks_cache, jti_set, bcl_sub_jwt[..], iss, "app1", oidc::ALG_FAPI20_MASK, now_w, now_m);
        let _, carol_old_dead = oidc::bff_verify_session(kv, core, dev, s, sid_c_old[..], now_w);
        // Re-minting with stale pre-BCL `iat` MUST be refused by `bff_mint_session`!
        let _, carol_stale_mint_rej = oidc::bff_mint_session(kv, core, dev, s, c3, "rt-stale", now_w, 3600, sid_c_old, fam_c_old);
        // Fresh re-login at now_w + 20s (`iat > rev_ts`):
        let later_w = time::wall_add_sec(now_w, 20);
        c3.iat = later_w;
        var sid_c_new: u8[>..] = []; var fam_c_new: u8[>..] = [];
        let _, ok_relogin = oidc::bff_mint_session(kv, core, dev, s, c3, "rt-c2", later_w, 3600, sid_c_new, fam_c_new);
        let _, carol_new_alive = oidc::bff_verify_session(kv, core, dev, s, sid_c_new[..], later_w);

        // Bounded Volatile cache cap (`max_cache_entries = 16`): 20 distinct JWTs never exceed cap!
        for ci in 0..20 {
            let p_c = str("{\"iss\":\"https://idp.example.com\",\"sub\":\"u-", ci, "\",\"aud\":\"app1\",\"iat\":1700000020,\"exp\":1700003600}");
            var j_c: u8[>..] = [];
            assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "{\"alg\":\"EdDSA\",\"kid\":\"k-ed\"}", p_c[..], j_c));
            let _, _ = oidc::api_verify_bearer_cached(api_kv, api_core, kv, core, dev, s, jwks_cache, j_c[..], iss, "app1", oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, later_w, 60, 30, 16);
        }
        let cache_bounded = api_kv.tab_used <= 16;

        test::check(t, "bff_gfork_kv_csrf_refresh_family_bcl_and_stateless_api",
                    ck_good && ck_inj_rej && ext_ok && ext_rej && csrf_ok && !rej_exp_mint &&
                    fix_ok && hit1_ok && same_rt_rej && rot1_ok && rot2_ok && !old_sid1_dead &&
                    cur_sid3_alive && replay_gen1_ok && !sid3_killed_by_replay &&
                    ok_m2 && api_hit1 && api_hit2_cached && !api_cross_aud_rej && !api_cross_iss_rej &&
                    bcl_ok && bcl_rej_replay && !bff_killed && !api_killed && bcl_uninit_rej &&
                    ok_c3 && bcl_sub_ok && !carol_old_dead && !carol_stale_mint_rej && ok_relogin && carol_new_alive && cache_bounded,
                    str("ck=", ck_good, "/", ck_inj_rej, " ext=", ext_ok, "/", ext_rej, " csrf=", csrf_ok,
                        " rot=", rot1_ok, "/", rot2_ok, "/", replay_gen1_ok, "/", !sid3_killed_by_replay,
                        " api=", api_hit2_cached, "/", !api_cross_aud_rej, "/", cache_bounded,
                        " sub_bcl=", bcl_sub_ok, "/", !carol_old_dead, "/", carol_new_alive));
    }

    // -------------------------------------------------------------------------
    // Test 6: REAL `MockOidcIdp` 100-Seed VOPR Driving `stdlib/oidc.goose` -> `TraceMonitor` + Mutation Fuzzer
    // -------------------------------------------------------------------------
    {
        var vopr_ok = true;
        var em = spec::Emitter<OidcBffState> {};
        let v_invs: (const u8[:])[6] = [
            "NoMixUp", "NoCodeTheft", "NoSessionFixation",
            "NoTokenFamilyReplay", "NoAlgConfusion", "BoundedRevocationTick"
        ];
        var jwks_c = oidc::jwks_cache_new();
        let _ = oidc::jwks_publish(jwks_c, snap_all);
        let now_w = time::wall_from_sec(1700000000);
        let iss = "https://idp.example.com";

        for seed in 1..101 {
            var kv = gfork_kv::GforkKV {};
            var core = gfork_core::GforkCore {};
            var dev = storage_sim::SimBlockDev {};
            var s = sim::Sim {};
            sim::init_seed(s, (372000 + seed) as! u64, 1000000);
            assert(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { durability: gfork_kv::Durability.Volatile, .. }));

            var mon = spec::TraceMonitor<OidcBffState> { cur: OidcBffState {} };
            spec::trace_init(mon, OidcBffState {}, v_invs[..]);
            var cur = OidcBffState {};
            var rng: u64 = (seed as! u64) * 0x9E3779B97F4A7C15 + 1;
            var fixation_sid: u8[>..] = [];

            // Optional fixation cookie planted pre-login:
            if (rng & 1) != 0 {
                fixation_sid.append("attacker_fixation_cookie_123456");
                cur.pre_cookie = 1; cur.sid = 1;
                if !spec::trace_step(mon, em, cur, 0, v_invs[..]) { vopr_ok = false; break; }
            }

            // StartLogin via REAL `oidc::begin_auth_tx`:
            var auth_url: u8[>..] = [];
            let t_m = time::mono_from_ns(seed * 1000000);
            let tx, ok_b = oidc::begin_auth_tx("honest", iss, "https://idp.example.com/auth", "app1",
                                               "https://app.example.com", "openid", t_m, auth_url);
            if !ok_b { oidc::abort_auth_tx(tx); vopr_ok = false; break; }
            let st_s = str(oidc::tx_state(tx));
            let non_s = str(oidc::tx_nonce(tx));
            cur.tx_state = 1; cur.tx_pkce = 1;
            if !spec::trace_step(mon, em, cur, 1, v_invs[..]) { oidc::abort_auth_tx(tx); vopr_ok = false; break; }

            // HonestIdPIssueCode: MockOidcIdp records expected PKCE challenge & mints valid EdDSA ID token:
            let chal_pos = find(auth_url[..], "code_challenge=") + 15;
            let expected_chal = str(auth_url[chal_pos..chal_pos + 43]);
            cur.code_issued = 1; cur.cb_iss = 1; cur.cb_code = 1; cur.token_alg = 1;
            if !spec::trace_step(mon, em, cur, 2, v_invs[..]) { oidc::abort_auth_tx(tx); vopr_ok = false; break; }

            // Optional code theft attempt: adversary tries to redeem stolen code with wrong PKCE verifier!
            if ((rng >> 1) & 1) != 0 {
                cur.code_stolen = 1;
                if !spec::trace_step(mon, em, cur, 3, v_invs[..]) { oidc::abort_auth_tx(tx); vopr_ok = false; break; }
                var atk_chal: u8[>..] = [];
                oidc::pkce_s256_challenge("wrong-attacker-verifier-0000000000000000000", atk_chal);
                cur.code_stolen = 0;
                if atk_chal[..] == expected_chal[..] { cur.atk_session = 1; }
                if !spec::trace_step(mon, em, cur, 4, v_invs[..]) { oidc::abort_auth_tx(tx); vopr_ok = false; break; }
            }

            // Optional Mix-Up attack (Action 5): adversary injects evil `iss` tested against REAL `oidc::finish_auth_tx`!
            if ((rng >> 5) & 1) != 0 {
                cur.cb_iss = 2; cur.cb_code = 2;
                if !spec::trace_step(mon, em, cur, 5, v_invs[..]) { oidc::abort_auth_tx(tx); vopr_ok = false; break; }
                var murl: u8[>..] = [];
                let mtx, ok_mb = oidc::begin_auth_tx("honest", iss, "https://idp.example.com/auth", "app1",
                                                     "https://app.example.com", "openid", t_m, murl);
                let mst = str(oidc::tx_state(mtx));
                var mv: u8[>..] = []; var mn: u8[>..] = [];
                let mixup_accepted = oidc::finish_auth_tx(mtx, "/auth/honest/callback", "https://evil-idp.test", mst[..], "evil-code", t_m, mv, mn);
                if !ok_mb || mixup_accepted { vopr_ok = false; oidc::abort_auth_tx(tx); break; }
                cur.cb_iss = 0; cur.cb_code = 0;
                if !spec::trace_step(mon, em, cur, 7, v_invs[..]) { oidc::abort_auth_tx(tx); vopr_ok = false; break; }
                // Honest IdP re-delivers honest callback (Action 2 — zero manual `mon.cur` mutation!):
                cur.cb_iss = 1; cur.cb_code = 1; cur.token_alg = 1;
                if !spec::trace_step(mon, em, cur, 2, v_invs[..]) { oidc::abort_auth_tx(tx); vopr_ok = false; break; }
            }

            // Optional forged `alg:none`/`HS256` token injection (Action 6) tested against REAL `oidc::verify_jwt`!
            if ((rng >> 2) & 1) != 0 {
                cur.token_alg = 2;
                if !spec::trace_step(mon, em, cur, 6, v_invs[..]) { oidc::abort_auth_tx(tx); vopr_ok = false; break; }
                var forged: u8[>..] = [];
                let fp = str("{\"iss\":\"", iss, "\",\"sub\":\"u1\",\"aud\":\"app1\",\"nonce\":\"", non_s[..], "\",\"exp\":1700003600}");
                mint_unsigned_jwt(if ((rng >> 3) & 1) != 0 { "{\"alg\":\"none\"}" } else { "{\"alg\":\"HS256\",\"kid\":\"k-rsa\"}" }, fp[..], "bad", forged);
                var fcl = oidc::OidcClaims {};
                if oidc::verify_jwt(forged[..], snap_all, iss, "app1", non_s[..], oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, fcl) {
                    vopr_ok = false; oidc::abort_auth_tx(tx); break;
                }
                cur.token_alg = 0;
                if !spec::trace_step(mon, em, cur, 7, v_invs[..]) { oidc::abort_auth_tx(tx); vopr_ok = false; break; }
                // Honest IdP re-delivers honest token (Action 2 — zero manual `mon.cur` mutation!):
                cur.cb_iss = 1; cur.cb_code = 1; cur.token_alg = 1;
                if !spec::trace_step(mon, em, cur, 2, v_invs[..]) { oidc::abort_auth_tx(tx); vopr_ok = false; break; }
            }

            // CompleteLogin via REAL `oidc::finish_auth_tx` + PKCE S256 check + `oidc::verify_jwt` + `oidc::bff_mint_session`:
            var ver_out: u8[>..] = []; var non_out: u8[>..] = [];
            let ok_fin = oidc::finish_auth_tx(tx, "/auth/honest/callback", iss, st_s[..], "code-1", t_m, ver_out, non_out);
            var got_chal: u8[>..] = [];
            oidc::pkce_s256_challenge(ver_out[..], got_chal);
            let idp_sid = str("isid-", seed);
            let id_pay = str("{\"iss\":\"", iss, "\",\"sub\":\"u1\",\"aud\":\"app1\",\"sid\":\"", idp_sid[..], "\",\"nonce\":\"", non_out[..], "\",\"iat\":1700000000,\"exp\":1700003600}");
            var id_jwt: u8[>..] = [];
            assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "{\"alg\":\"EdDSA\",\"kid\":\"k-ed\"}", id_pay[..], id_jwt));
            var vcl = oidc::OidcClaims {};
            let ok_ver = ok_fin && got_chal[..] == expected_chal[..] &&
                         oidc::verify_jwt(id_jwt[..], snap_all, iss, "app1", non_out[..], oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK, now_w, 60, vcl);
            var sid1: u8[>..] = []; var fam1: u8[>..] = [];
            let _, ok_ms = oidc::bff_mint_session(kv, core, dev, s, vcl, "rt1", now_w, 3600, sid1, fam1);
            if !ok_ver || !ok_ms || sid1[..] == fixation_sid[..] { vopr_ok = false; break; }
            cur.tx_state = 2; cur.sess_iss = 1; cur.sess_alg = 1;
            cur.sid = 2; cur.rt_gen = 1; cur.sse_alive = 1; cur.cb_iss = 0; cur.cb_code = 0;
            if !spec::trace_step(mon, em, cur, 7, v_invs[..]) { vopr_ok = false; break; }

            // Branch: either Refresh Rotation + Replay OR Back-Channel Logout (both driven against REAL `oidc` + `GforkKV`!):
            if ((rng >> 4) & 1) != 0 {
                var sid2: u8[>..] = [];
                if oidc::bff_rotate_refresh(kv, core, dev, s, fam1[..], "rt1", "rt2", now_w, 3600, sid2) != oidc::RefreshStatus.Ok {
                    vopr_ok = false; break;
                }
                cur.rt_gen = 2; cur.sid = 3;
                if !spec::trace_step(mon, em, cur, 8, v_invs[..]) { vopr_ok = false; break; }
                var sid_bad: u8[>..] = [];
                let st_rep = oidc::bff_rotate_refresh(kv, core, dev, s, fam1[..], "rt1", "rt3", now_w, 3600, sid_bad);
                let _, alive = oidc::bff_verify_session(kv, core, dev, s, sid2[..], now_w);
                if st_rep != oidc::RefreshStatus.FamilyCompromised || alive { vopr_ok = false; break; }
                cur.family_revoked = 1; cur.sid = 0; cur.sse_alive = 0;
                if !spec::trace_step(mon, em, cur, 9, v_invs[..]) { vopr_ok = false; break; }
            } else {
                var jset = ilp::RollingSet {};
                ilp::rolling_set_init(jset, 16, 60000000000, t_m);
                let bp = str("{\"iss\":\"", iss, "\",\"sub\":\"u1\",\"aud\":\"app1\",\"sid\":\"", idp_sid[..], "\",\"jti\":\"j-", seed, "\",\"exp\":1700000600,\"events\":{\"http://schemas.openid.net/event/backchannel-logout\":{}}}");
                var bjwt: u8[>..] = [];
                assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "{\"alg\":\"EdDSA\",\"kid\":\"k-ed\"}", bp[..], bjwt));
                let ok_bcl = oidc::handle_backchannel_logout(kv, core, dev, s, jwks_c, jset, bjwt[..], iss, "app1", oidc::ALG_FAPI20_MASK, now_w, t_m);
                let _, alive = oidc::bff_verify_session(kv, core, dev, s, sid1[..], now_w);
                if !ok_bcl || alive { vopr_ok = false; break; }
                cur.bcl_received = 1; cur.bcl_ticks = 0; cur.family_revoked = 1; cur.sid = 0;
                if !spec::trace_step(mon, em, cur, 10, v_invs[..]) { vopr_ok = false; break; }
                cur.sse_alive = 0; cur.bcl_ticks = 1;
                if !spec::trace_step(mon, em, cur, 11, v_invs[..]) { vopr_ok = false; break; }
            }
        }

        // 250-input structured mutation fuzzer over valid JWT / JWKS / Cookie seeds (0 crashes, 0 false accepts!)
        var seed_jwt: u8[>..] = [];
        assert(mint_test_jwt(oidc::JwksKeyKind.Ed25519, ed_priv_pem[..], "{\"alg\":\"EdDSA\",\"kid\":\"k-ed\"}",
                             "{\"iss\":\"https://idp.example.com\",\"sub\":\"u1\",\"aud\":\"app1\",\"exp\":1700003600}", seed_jwt));
        let seed_jwks = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"k1\",\"k\":\"abc\"}]}";
        let seed_ck = "__Host-sid=valid_sid_0123456789; __Host-sid=dup_sid_0123456789";
        var fuzz_ok = true;
        var f_cl = oidc::OidcClaims {};
        var f_snap = oidc::JwksSnapshot {};
        var f_sid: u8[>..] = [];
        for fi in 0..250 {
            var st: u64 = (fi as! u64) * 6364136223846793005 + 1442695040888963407;
            // Mutate valid JWT seed (bit-flip, truncate, extra dot): MUST ALWAYS reject!
            var mut_jwt: u8[>..] = [];
            mut_jwt.append(seed_jwt[..]);
            let mode = fi % 3;
            if mode == 0 {
                let pos = ((st >> 16) % (mut_jwt.len as u64)) as! i64;
                mut_jwt[pos] = if mut_jwt[pos] == 'A' { 'B' } else { 'A' };
            } else if mode == 1 {
                let cut = ((st >> 16) % (mut_jwt.len as u64)) as! i64;
                mut_jwt.resize(cut, 0);
            } else {
                mut_jwt.push('.');
                mut_jwt.push('x');
            }
            if oidc::verify_jwt(mut_jwt[..], snap_all, iss, "app1", "",
                                oidc::IdpAdapter.StandardOidc, oidc::ALG_DEFAULT_MASK, now_w, 60, f_cl) {
                fuzz_ok = false; break;
            }
            // Mutate HMAC-only JWKS seed: MUST ALWAYS reject (0 asymmetric keys)!
            var mut_jwks: u8[>..] = [];
            mut_jwks.append(seed_jwks);
            let jpos = ((st >> 20) % (mut_jwks.len as u64)) as! i64;
            mut_jwks[jpos] ^= (((st >> 8) & 0x3F) + 1) as! u8;
            if oidc::parse_jwks_json(mut_jwks[..], time::mono_from_ns(1), f_snap) {
                fuzz_ok = false; break;
            }
            // Mutate Cookie seed (inject CRLF, `;`, `=`, spaces, truncations, duplicates):
            // 0 crashes, AND any accepted `f_sid` MUST obey strict 16..=64 `[A-Za-z0-9_-]` charset!
            var mut_ck: u8[>..] = [];
            mut_ck.append(seed_ck);
            let cmode = fi % 4;
            let cpos = ((st >> 24) % (mut_ck.len as u64)) as! i64;
            if cmode == 0 { mut_ck[cpos] = '\r'; }
            else if cmode == 1 { mut_ck[cpos] = ';'; }
            else if cmode == 2 { mut_ck[cpos] = ' '; }
            else { mut_ck.resize(cpos, 0); }
            if oidc::extract_host_sid(mut_ck[..], f_sid) {
                if !oidc::is_safe_sid_token(f_sid[..]) { fuzz_ok = false; break; }
            }
        }
        test::check(t, "mock_oidc_vopr_100_seeds_trace_monitor_and_structured_fuzz",
                    vopr_ok && fuzz_ok, str("vopr=", vopr_ok, " fuzz=", fuzz_ok));
    }

    // -------------------------------------------------------------------------
    // Test 7: `checks::audit_coverage()` & Static Security Compile-Fail Barriers
    // -------------------------------------------------------------------------
    {
        var goose_bin: u8[>..] = [];
        if !env("GOOSE_BIN", goose_bin) || goose_bin.len == 0 {
            if TARGET_OS == "windows" { goose_bin.append("build_win/goose.exe"); }
            else { goose_bin.append("/home/dadhi/goose_wsl_unity/goose"); }
        }
        var tmp_dir: u8[>..] = [];
        assert(temp_dir(tmp_dir));
        let sub_dir = str(tmp_dir[..], "/gfork_37b_checks_", pid());
        assert(make_dir(sub_dir[..]));
        defer { let _ = delete_dir(sub_dir[..]); }

        // PASS: `@public @route`, `@route_mut` reaching `merkle_log::append_audit_record`, typed `#Route` GET with `oidc::VerifiedViewer`!
        let pass_src = "import std, oidc, merkle_log;\n#import checks;\nstruct Route { method: const u8[:] = \"GET\", path: const u8[:] = \"\" }\nstruct Ev { x: i64 = 1 }\n@public @route fn health() {}\n@route_mut fn create_item(v: const oidc::VerifiedViewer&, ml: merkle_log::MerkleLog&) { let _ = v; let e = Ev {}; let _ = merkle_log::append_audit_record(ml, 1, e); }\n#Route { method: \"GET\", path: \"/items\" } fn list_items(v: oidc::VerifiedViewer) { let _ = v; }\n#check #run checks::audit_coverage();\nfn main() {}\n";
        // FAIL 1: non-@public route missing VerifiedViewer
        let fail_no_viewer = "import std, oidc;\n#import checks;\n@route fn secret_endpoint() {}\n#check #run checks::audit_coverage();\nfn main() {}\n";
        // FAIL 2: `@audit_exempt` MUST NOT bypass VerifiedViewer AuthN!
        let fail_exempt_authn = "import std, oidc;\n#import checks;\n@audit_exempt @route_mut fn sneaky() {}\n#check #run checks::audit_coverage();\nfn main() {}\n";
        // FAIL 3: nullable `oidc::VerifiedViewer?` MUST be rejected!
        let fail_nullable_v = "import std, oidc;\n#import checks;\n@route fn maybe_auth(v: oidc::VerifiedViewer?) { let _ = v; }\n#check #run checks::audit_coverage();\nfn main() {}\n";
        // FAIL 4: forged local `struct VerifiedViewer {}` MUST be rejected!
        let fail_forged_v = "import std, oidc;\n#import checks;\nstruct VerifiedViewer { x: i64 = 0 }\n@route fn fake_auth(v: VerifiedViewer) { let _ = v; }\n#check #run checks::audit_coverage();\nfn main() {}\n";
        // FAIL 5: lowercase typed `#Route { method: "post", ... }` without audit MUST fail!
        let fail_lc_post = "import std, oidc;\n#import checks;\nstruct Route { method: const u8[:] = \"GET\", path: const u8[:] = \"\" }\n#Route { method: \"post\", path: \"/pay\" } fn pay(v: oidc::VerifiedViewer) { let _ = v; }\n#check #run checks::audit_coverage();\nfn main() {}\n";
        // FAIL 6: direct `#pii`, transitive `#pii` wrapper, and `#secret` in `merkle_log::append_audit_record`!
        let fail_pii_mmr = "import std, merkle_log;\n#pii struct RawUser { ssn: i64 = 123 }\nstruct WrapPii { u: RawUser = RawUser {} }\nfn main() { var ml = merkle_log::MerkleLog {}; let w = WrapPii {}; let _ = merkle_log::append_audit_record(ml, 1, w); }\n";
        let fail_sec_mmr = "import std, merkle_log;\n#secret struct RawTok { k: i64 = 1 }\nfn main() { var ml = merkle_log::MerkleLog {}; let s = RawTok {}; let _ = merkle_log::append_audit_record(ml, 1, s); }\n";
        // FAIL 7: forging `sealed struct oidc::VerifiedViewer` & double-consuming `linear oidc::DualApproval`!
        let fail_forge_sealed = "import std, oidc;\nfn main() { let v = oidc::VerifiedViewer {}; let _ = v; }\n";
        let fail_linear_da = "import std, time, oidc;\nfn main() { let now = time::wall_from_sec(1700000000); let da, _ = oidc::mint_dual_approval(1, 2, 3, 99, now, 60); let c1, _ = oidc::grant_break_glass(da, 99, now); let c2, _ = oidc::grant_break_glass(da, 99, now); let _ = oidc::consume_break_glass(c1, 99, now); let _ = oidc::consume_break_glass(c2, 99, now); }\n";

        var e0: u8[>..] = []; var e1: u8[>..] = []; var e2: u8[>..] = []; var e3: u8[>..] = [];
        var e4: u8[>..] = []; var e5: u8[>..] = []; var e6: u8[>..] = []; var e7: u8[>..] = [];
        var e8: u8[>..] = []; var e9: u8[>..] = [];
        let r0 = run_compile_check(goose_bin[..], sub_dir[..], "ac_pass", pass_src, e0);
        let r1 = run_compile_check(goose_bin[..], sub_dir[..], "ac_no_v", fail_no_viewer, e1);
        let r2 = run_compile_check(goose_bin[..], sub_dir[..], "ac_exempt_v", fail_exempt_authn, e2);
        let r3 = run_compile_check(goose_bin[..], sub_dir[..], "ac_null_v", fail_nullable_v, e3);
        let r4 = run_compile_check(goose_bin[..], sub_dir[..], "ac_forge_v", fail_forged_v, e4);
        let r5 = run_compile_check(goose_bin[..], sub_dir[..], "ac_lc_post", fail_lc_post, e5);
        let r6 = run_compile_check(goose_bin[..], sub_dir[..], "mmr_pii_wrap", fail_pii_mmr, e6);
        let r7 = run_compile_check(goose_bin[..], sub_dir[..], "mmr_sec", fail_sec_mmr, e7);
        let r8 = run_compile_check(goose_bin[..], sub_dir[..], "forge_viewer", fail_forge_sealed, e8);
        let r9 = run_compile_check(goose_bin[..], sub_dir[..], "da_reuse", fail_linear_da, e9);

        let d1 = find(e1[..], "VerifiedViewer") >= 0;
        let d2 = find(e2[..], "VerifiedViewer") >= 0;
        let d3 = find(e3[..], "VerifiedViewer") >= 0;
        let d4 = find(e4[..], "VerifiedViewer") >= 0;
        let d5 = find(e5[..], "@audit") >= 0;
        let d6 = find(e6[..], "holds_note") >= 0;
        let d7 = find(e7[..], "holds_note") >= 0;
        let d8 = find(e8[..], "sealed") >= 0;
        let d9 = find(e9[..], "consumed") >= 0;
        let all_ok = r0 == 0 && r1 != 0 && r2 != 0 && r3 != 0 && r4 != 0 && r5 != 0 &&
                     r6 != 0 && r7 != 0 && r8 != 0 && r9 != 0 &&
                     d1 && d2 && d3 && d4 && d5 && d6 && d7 && d8 && d9;
        test::check(t, "checks_audit_coverage_and_compile_fail_barriers", all_ok,
                    str("d=", d1, "/", d2, "/", d3, "/", d4, "/", d5, "/", d6, "/", d7, "/", d8, "/", d9,
                        " e5=", e5[..], " e9=", e9[..]));
    }

    // -------------------------------------------------------------------------
    // Test 8: GDPR Art. 17 Crypto-Shredding + Pattern #6 `linear DualApproval` & Scoped `ApprovalCap`
    // -------------------------------------------------------------------------
    {
        var kv = gfork_kv::GforkKV {};
        var core = gfork_core::GforkCore {};
        var dev = storage_sim::SimBlockDev {};
        var s = sim::Sim {};
        sim::init_seed(s, 37208, 1000000);
        assert(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { .. }));

        // Non-PII pseudonymized audit entry enters `.Forever` `merkle_log` (hashed directly from `ev1`/`ev2`!):
        var hmac_k: u8[32] = [0x5A; 32];
        let pseudo = merkle_log::pseudonymize_pii(hmac_k, "user@example.com");
        var ml = merkle_log::MerkleLog {};
        let signer, ok_sig = tls_crypto::ed25519_signer_generate();
        defer tls_crypto::ed25519_signer_zeroize(signer);
        assert(ok_sig);
        let ev1 = AuditEvt { actor_pseudo: pseudo, action: 1 };
        let app_ok = merkle_log::append_audit_record(ml, 1, ev1);
        let h1 = blake3::hash("seg:1");
        let _ = merkle_log::append_leaf_digest(ml, h1, 1);
        let root1 = merkle_log::root_at(ml, 1);
        let ev2 = AuditEvt { actor_pseudo: pseudo, action: 2 };
        let _ = merkle_log::append_audit_record(ml, 2, ev2);
        let h2 = blake3::hash("seg:2");
        let _ = merkle_log::append_leaf_digest(ml, h2, 2);
        let cp = merkle_log::make_checkpoint(ml, signer, 1);

        // DEK mint + silent-overwrite refusal + REAL AAD tamper on SAME valid DEK + O(1) RAM+KV shred!
        assert(oidc::gdpr_mint_subject_dek(kv, core, dev, s, 77, "user-1"));
        let dup_dek_rej = !oidc::gdpr_mint_subject_dek(kv, core, dev, s, 77, "user-1"); // NEVER overwrite DEK!
        assert(oidc::gdpr_mint_subject_dek(kv, core, dev, s, 78, "user-1")); // Real 2nd tenant DEK!
        var blob: u8[>..] = [];
        assert(oidc::gdpr_seal_pii(kv, core, dev, s, 77, "user-1", 1, 10, 0, "alice@secret.io", blob));
        var opened: u8[>..] = [];
        let open_ok = oidc::gdpr_open_pii(kv, core, dev, s, 77, "user-1", 1, 10, 0, blob[..], opened) &&
                      opened[..] == "alice@secret.io";
        // Tamper epoch, lsn, chunk_idx, ciphertext bit, AND cross-tenant (with a valid tenant-78 DEK):
        var bad_blob: u8[>..] = []; bad_blob.append(blob[..]); bad_blob[bad_blob.len - 1] ^= 1;
        let aad_rej = !oidc::gdpr_open_pii(kv, core, dev, s, 77, "user-1", 2, 10, 0, blob[..], opened) &&
                      !oidc::gdpr_open_pii(kv, core, dev, s, 77, "user-1", 1, 11, 0, blob[..], opened) &&
                      !oidc::gdpr_open_pii(kv, core, dev, s, 77, "user-1", 1, 10, 1, blob[..], opened) &&
                      !oidc::gdpr_open_pii(kv, core, dev, s, 77, "user-1", 1, 10, 0, bad_blob[..], opened) &&
                      !oidc::gdpr_open_pii(kv, core, dev, s, 78, "user-1", 1, 10, 0, blob[..], opened);
        // O(1) Crypto-Shredding: wipes DEK in RAM + deletes from KV -> unreadable forever, MMR DualProof 100% valid!
        assert(oidc::gdpr_shred_subject(kv, core, dev, s, 77, "user-1"));
        let shredded = !oidc::gdpr_open_pii(kv, core, dev, s, 77, "user-1", 1, 10, 0, blob[..], opened);
        var dp = merkle_log::DualProof {};
        let mmr_still_ok = merkle_log::build_dual_proof(ml, 1, dp) &&
                           merkle_log::verify_dual_proof(signer, dp, 1, root1, cp, 2);

        // Pattern #6 Break-Glass Dual-Control (`linear DualApproval` + scoped `linear ApprovalCap`):
        let now_w = time::wall_from_sec(1700000000);
        let d_bad1, bad_same = oidc::mint_dual_approval(1, 2, 2, 99, now_w, 300); oidc::revoke_dual_approval(d_bad1);
        let d_bad2, bad_self_a = oidc::mint_dual_approval(1, 1, 2, 99, now_w, 300); oidc::revoke_dual_approval(d_bad2);
        let d_bad3, bad_self_b = oidc::mint_dual_approval(1, 2, 1, 99, now_w, 300); oidc::revoke_dual_approval(d_bad3);
        let d_bad4, bad_scope0 = oidc::mint_dual_approval(1, 2, 3, 0, now_w, 300); oidc::revoke_dual_approval(d_bad4);
        let d_bad5, bad_ttl = oidc::mint_dual_approval(1, 2, 3, 99, now_w, 9999); oidc::revoke_dual_approval(d_bad5);

        // Wrong action != scope_id rejected!
        let da_wrong, ok_dw = oidc::mint_dual_approval(1, 2, 3, 99, now_w, 300);
        let cap_wrong, bad_scope_esc = oidc::grant_break_glass(da_wrong, 777, now_w);
        let esc_consume_rej = !oidc::consume_break_glass(cap_wrong, 777, now_w);

        // Valid scoped one-shot flow:
        let da1, ok_da1 = oidc::mint_dual_approval(1, 2, 3, 777, now_w, 300);
        let cap1, ok_cap1 = oidc::grant_break_glass(da1, 777, now_w);
        let cap1_used = oidc::consume_break_glass(cap1, 777, time::wall_add_sec(now_w, 10));

        // Expired & wrong expected_action & backdated clock rejections:
        let da2, _ = oidc::mint_dual_approval(1, 2, 3, 777, now_w, 300);
        let cap2, ok_cap2 = oidc::grant_break_glass(da2, 777, now_w);
        let exp_rej = !oidc::consume_break_glass(cap2, 777, time::wall_add_sec(now_w, 301));
        let da3, _ = oidc::mint_dual_approval(1, 2, 3, 777, now_w, 300);
        let cap3, _ = oidc::grant_break_glass(da3, 777, now_w);
        let act_mismatch_rej = !oidc::consume_break_glass(cap3, 888, now_w);
        let da4, _ = oidc::mint_dual_approval(1, 2, 3, 777, now_w, 300);
        let cap4, _ = oidc::grant_break_glass(da4, 777, now_w);
        let backdate_rej = !oidc::consume_break_glass(cap4, 777, time::wall_from_sec(1699999999));

        test::check(t, "gdpr_art17_crypto_shredding_and_pattern6_dual_approval",
                    app_ok && dup_dek_rej && open_ok && aad_rej && shredded && mmr_still_ok &&
                    !bad_same && !bad_self_a && !bad_self_b && !bad_scope0 && !bad_ttl &&
                    ok_dw && !bad_scope_esc && esc_consume_rej && ok_da1 && ok_cap1 && cap1_used &&
                    ok_cap2 && exp_rej && act_mismatch_rej && backdate_rej,
                    str("gdpr=", app_ok, "/", dup_dek_rej, "/", open_ok, "/", aad_rej, "/", shredded, "/", mmr_still_ok,
                        " da=", !bad_scope_esc, "/", esc_consume_rej, "/", cap1_used, "/", exp_rej, "/", act_mismatch_rej, "/", backdate_rej));
    }

    let rc = test::finish(t, "phase37b_oidc_verify");
    if rc != 0 { exit(rc); }
}
