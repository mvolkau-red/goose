// Stage 53A Wave 5C Verification Suite (`53A-SEC-P0` + `53A-SEC-TAINT` + `53A-SEC-CRYPTO` + `53A-SEC-WEB-POL`):
// Exercises every P0/P1 runtime, crypto, taint, and `#policy` v2 fix (positive + negative adversarial tests!).
import std, os, fs, proc, time, cap, crypto, secret, html, sse, http, web_rt, config, log, oidc, gfork_core, gfork_kv, sim, storage_sim;
import tls_crypto, cert_admit;
#import checks, gfork_records;

#policy(read = "owner", write = "owner")
struct SecDoc {
    #pk id:        u64 = 0,
    tenant_id:     u64 = 0,
    owner_id:      u64 = 0,
    title:         u8[32] = [0; 32],
}

#insert #run gfork_records::emit_policies_and_migrations();

struct MiniCfg { port: i64 = 8080, api_secret: i64 = 0 }

fn pass(name: const u8[:]) { print("  PASS: ", name); }

fn test_1_sec_p0_http_html_sse_web_config_log_cert() {
    // 1a. `http::parse_request`: O(1) `Origin`/`Sec-Fetch-Site`/`Range`, dup security header reject, >128 cap!
    var r = http::Req {};
    let ok_req = "POST /api HTTP/1.1\r\nHost: app.example\r\nOrigin: https://app.example\r\nSec-Fetch-Site: same-origin\r\nRange: bytes=0-3\r\nContent-Length: 0\r\n\r\n";
    assert(http::parse_request(ok_req, r) > 0);
    assert((r.kh_mask & ((1 as u32) << (http::KH_ORIGIN as! u32))) != 0);
    assert((r.kh_mask & ((1 as u32) << (http::KH_SEC_FETCH_SITE as! u32))) != 0);
    assert((r.kh_mask & ((1 as u32) << (http::KH_RANGE as! u32))) != 0);
    let dup_auth = "GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer 1\r\nAuthorization: Bearer 2\r\n\r\n";
    assert(http::parse_request(dup_auth, r) == http::PARSE_ERR_BAD_REQ);
    let dup_host = "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n";
    assert(http::parse_request(dup_host, r) == http::PARSE_ERR_BAD_REQ);
    var flood: u8[>..] = [];
    flood.append("GET / HTTP/1.1\r\nHost: a\r\n");
    for i in 0..130 { format(flood, "X-H", i, ": v\r\n"); }
    flood.append("\r\n");
    assert(http::parse_request(flood[..], r) == http::PARSE_ERR_TOO_LARGE_HDR);

    // 1b. `html::safe_url` & `check_segments` XSS guards + `sse::dmax_redirect` scheme guard!
    assert(html::safe_url("https://example.com/a") == "https://example.com/a");
    assert(html::safe_url("/dash") == "/dash");
    assert(html::safe_url("javascript:alert(1)") == "#");
    assert(html::safe_url("data:text/html,<h1>x</h1>") == "#");
    assert(html::safe_url("//evil.com/phish") == "#");
    assert(html::safe_url("\\\\evil.com/phish") == "#");
    assert(html::safe_url("/\\evil.com") == "#");
    var s_ok: (const u8[:])[1] = ["<a href=\"ok\">hi</a>"];
    var s_txt_eq: (const u8[:])[2] = ["<p>score = ", "</p>"];
    var s_svg: (const u8[:])[1] = ["<svg onload=alert(1)>"];
    var s_ifr: (const u8[:])[1] = ["<iframe srcdoc=\"x\">"];
    var s_on: (const u8[:])[1] = ["<img onclick=x>"];
    var s_on_q: (const u8[:])[1] = ["<img src=\"x\"onerror=\"x\">"];
    var s_unq: (const u8[:])[2] = ["<a href=", ">x</a>"];
    assert(html::check_segments(s_ok[..]).len == 0);
    assert(html::check_segments(s_txt_eq[..]).len == 0); // prose `=` outside tag must not false-positive!
    assert(html::check_segments(s_svg[..]).len > 0);
    assert(html::check_segments(s_ifr[..]).len > 0);
    assert(html::check_segments(s_on[..]).len > 0);
    assert(html::check_segments(s_on_q[..]).len > 0); // `onerror=` immediately after quote!
    assert(html::check_segments(s_unq[..]).len > 0); // unquoted attr interpolation!
    var sse_ok: u8[>..] = [];
    var sse_bad: u8[>..] = [];
    sse::dmax_redirect(sse_ok, "/welcome");
    sse::dmax_redirect(sse_bad, "javascript:alert(1)");
    assert(find(sse_ok[..], "data: /welcome") >= 0);
    assert(find(sse_bad[..], "data: /\n") >= 0 && find(sse_bad[..], "javascript:") < 0);

    // 1c. `web_rt`: zero-alloc CT `webhook_verify_hmac`, CSWSH `ws_origin_matches`, tenant push fanout & OWASP headers!
    let ts_s = "1700000000";
    let body_s = "{\"ev\":\"paid\"}";
    let mac = crypto::hmac_sha256("whsec_test", "1700000000.{\"ev\":\"paid\"}");
    var mac_hex: u8[>..] = [];
    crypto::to_hex(mac[..], mac_hex);
    assert(web_rt::webhook_verify_hmac("whsec_test", ts_s, mac_hex[..], body_s, 1700000010, 300));
    mac_hex[0] = if mac_hex[0] == 'a' { 'b' } else { 'a' };
    assert(!web_rt::webhook_verify_hmac("whsec_test", ts_s, mac_hex[..], body_s, 1700000010, 300));
    assert(web_rt::ws_origin_matches("https://app.example", "", "app.example"));
    assert(!web_rt::ws_origin_matches("https://evil.example", "", "app.example"));
    assert(web_rt::cors_origin_allowed("https://a.example", "https://a.example, https://b.example"));
    assert(!web_rt::cors_origin_allowed("https://evil.example", "*")); // wildcard never matched!
    let sc1 = web_rt::PushSlotScope { tenant_id: 10, topic_hash: 77, roles_mask: 4 };
    assert(web_rt::push_fanout_allowed(sc1, 10, 77));
    assert(!web_rt::push_fanout_allowed(sc1, 20, 77)); // cross-tenant blocked!
    assert(!web_rt::push_fanout_allowed(sc1, 10, 88)); // cross-topic blocked!
    // Auto-CSRF Fetch-Metadata + Origin + non-cookie Bearer guard (H1 & buffered H2)!
    var c_csrf = web_rt::Ctx { is_h2: true, h2_from_buf: true, .. };
    c_csrf.h2_in_host.append("app.example");
    c_csrf.h2_in_sec_fetch_site.append("same-origin");
    assert(web_rt::check_mutating_csrf(c_csrf));
    // Sandboxed iframe (`Origin: null`) with empty `Host` MUST fail closed even with `Sec-Fetch-Site: same-origin`!
    c_csrf.h2_in_host.clear();
    c_csrf.h2_in_origin.append("null");
    assert(!web_rt::check_mutating_csrf(c_csrf));
    c_csrf.h2_in_origin.clear();
    c_csrf.h2_in_host.append("app.example");
    c_csrf.h2_in_sec_fetch_site.clear(); c_csrf.h2_in_sec_fetch_site.append("cross-site");
    assert(!web_rt::check_mutating_csrf(c_csrf));
    c_csrf.h2_in_sec_fetch_site.clear(); c_csrf.h2_in_origin.append("https://evil.example");
    assert(!web_rt::check_mutating_csrf(c_csrf));
    c_csrf.h2_in_origin.clear(); c_csrf.h2_in_origin.append("https://app.example");
    assert(web_rt::check_mutating_csrf(c_csrf));
    c_csrf.h2_in_origin.clear(); c_csrf.h2_in_auth.append("Bearer tok");
    assert(web_rt::check_mutating_csrf(c_csrf));
    c_csrf.h2_in_cookie.append("__Host-sid=abc");
    assert(!web_rt::check_mutating_csrf(c_csrf)); // cookie without Fetch-Metadata/Origin rejected!
    var ow: u8[>..] = [];
    web_rt::append_owasp_sec_headers(ow, true);
    assert(find(ow[..], "X-Content-Type-Options: nosniff") >= 0 && find(ow[..], "Strict-Transport-Security:") >= 0);

    // 1d. `config` dup-key reject + secret redaction; `log` CRLF/token scrubber; `cert_admit` dup-key reject!
    var mc = MiniCfg {};
    let ok_dup, _ = config::apply_json(mc, "{\"port\":1,\"port\":2}");
    assert(!ok_dup);
    let ok_bad, err_bad = config::apply_env_kv(mc, "APP", ["APP_API_SECRET=super_leak_999"]);
    assert(!ok_bad && find(err_bad[..], "super_leak_999") < 0 && find(err_bad[..], "[REDACTED]") >= 0);
    var scrubbed: u8[>..] = [];
    log::scrub_log_msg("auth Bearer eyJsecret123\r\nnext __Host-sid=abc123", scrubbed);
    assert(find(scrubbed[..], "eyJsecret123") < 0 && find(scrubbed[..], "abc123") < 0 && find(scrubbed[..], "\n") < 0);
    var ci = cert_admit::CertInfo { .. };
    assert(!cert_admit::parse_cert_json("{\"schema\":\"gfork.cert.v1\",\"verdict\":\"PASS\",\"verdict\":\"FAIL\"}", ci));

    pass("1_sec_p0_http_html_sse_web_config_log_cert");
}

fn test_2_sec_taint_cpp_and_hygiene_gates() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    let g: const u8[:] = gbin[..];
    let _ = fs::make_dirs(".work/w5c_taint");

    // 2a. `src/secret_taint.h`: direct I/O sink (`write_file`) blocks `#secret`!
    let p_io = ".work/w5c_taint/bad_io.goose";
    assert(write_file(p_io, "import std, os, secret;\nfn main() {\n    let s, ok = secret::from_bytes(\"topsecret\");\n    assert(ok);\n    let _ = write_file(\".work/leak.txt\", s.data[..]);\n    secret::zeroize(s);\n}\n"));
    let r_io = proc::run([g, "check", p_io]);
    assert(r_io.code != 0 && find(r_io.err[..], "#secret taint violation") >= 0);

    // 2b. `src/secret_taint.h`: bodyless `extern fn` conservatively propagates `#secret` taint (cannot strip!)
    let p_ex = ".work/w5c_taint/bad_ext.goose";
    assert(write_file(p_ex, "import std, secret;\nextern fn dummy_c_pass(x: u64) -> u64 = \"gs_dummy_c_pass\";\nfn main() {\n    let s = secret::u64_wrap(42);\n    let leaked = dummy_c_pass(s.val);\n    print(leaked);\n}\n"));
    let r_ex = proc::run([g, "check", p_ex]);
    assert(r_ex.code != 0 && find(r_ex.err[..], "#secret taint violation") >= 0);

    // 2c. `checks::sec_hygiene()` catches untainted `client_secret` field + `checks::policy_enforced()` catches direct mutation!
    let p_hy = ".work/w5c_taint/bad_hyg.goose";
    assert(write_file(p_hy, "import std;\n#import checks;\nstruct BadCfg { client_secret: u8[>..] = [] }\n#check #run checks::sec_hygiene();\nfn main() { let _ = BadCfg {}; }\n"));
    let r_hy = proc::run([g, "check", p_hy]);
    assert(r_hy.code != 0 && find(r_hy.err[..], "checks::sec_hygiene") >= 0);

    let p_pol = ".work/w5c_taint/bad_pol.goose";
    assert(write_file(p_pol, "import std, web_routes;\n#import checks;\n#policy(read = \"owner\", write = \"owner\")\nstruct Doc { #pk id: u64 = 0, tenant_id: u64 = 0, owner_id: u64 = 0 }\nfn Doc_insert(id: u64) { let _ = id; }\nfn helper_mut() { Doc_insert(1); }\n#web::post(\"/doc\")\nfn bad_handler() { helper_mut(); }\n#check #run checks::policy_enforced();\nfn main() { bad_handler(); }\n"));
    let r_pol = proc::run([g, "check", p_pol]);
    assert(r_pol.code != 0 && find(r_pol.err[..], "mutates #policy record") >= 0);

    // 2c2. Tiny standalone Z3 `--verdict=full` proof on `#policy` v2 (`org_admin` + immutable fields)!
    let p_z3 = ".work/w5c_taint/z3_pol.goose";
    assert(write_file(p_z3, "import std;\n#import gfork_records;\n#policy(read = \"owner\", write = \"owner\")\nstruct ZDoc { #pk id: u64 = 0, tenant_id: u64 = 0, owner_id: u64 = 0 }\n#insert #run gfork_records::emit_policies_and_migrations();\nfn main() { assert(ZDoc_can_read_scalars(1, 2, 1, 32, 1)); }\n"));
    let r_z3 = proc::run([g, "check", "--verdict=full", p_z3]);
    assert(r_z3.code == 0);

    // 2d. `secret::SecretBuf` (both inline <= 64 B and > 512 B heap!) + `ConfinementProfile`!
    var sb1 = secret::buf_from_bytes("short-secret");
    assert(secret::buf_len(sb1) == 12);
    secret::buf_zeroize(sb1);
    var big: u8[>..] = [];
    big.resize(1024, 0x5A);
    var sb2 = secret::buf_from_bytes(big[..]);
    assert(secret::buf_len(sb2) == 1024);
    secret::buf_zeroize(sb2);
    let cp = cap::confinement_profile_from_caps(cap::CAP_IO);
    assert(cp.schema_v == 1 && cp.allow_io == 1 && cp.allow_thread == 0);

    let _ = fs::remove_tree(".work/w5c_taint");
    pass("2_sec_taint_cpp_and_hygiene_gates");
}

fn test_3_sec_crypto_keyring_scrypt_pbkdf2_cached_pkey() {
    // 3a. Unified `secret::KeyRing` + `EnvelopeSeal` multi-`kid` rotation + AAD tamper rejection!
    var kr = secret::keyring_new();
    let k1: u8[32] = [0x11; 32];
    let k2: u8[32] = [0x22; 32];
    assert(secret::keyring_add(kr, 1, k1[..], true));
    var env1: u8[>..] = [];
    assert(secret::envelope_seal(kr, "tenant=7", "hello-envelope-1", env1));
    assert(secret::keyring_add(kr, 2, k2[..], true)); // rotate active_kid 1 -> 2!
    var env2: u8[>..] = [];
    assert(secret::envelope_seal(kr, "tenant=7", "hello-envelope-2", env2));
    var pt1: u8[>..] = [];
    var pt2: u8[>..] = [];
    let u1, ok1 = secret::envelope_open(kr, "tenant=7", env1[..], pt1);
    let u2, ok2 = secret::envelope_open(kr, "tenant=7", env2[..], pt2);
    assert(ok1 && u1 == 1 && pt1[..] == "hello-envelope-1");
    assert(ok2 && u2 == 2 && pt2[..] == "hello-envelope-2");
    var pt_bad: u8[>..] = [];
    let _, ok_aad = secret::envelope_open(kr, "tenant=8", env1[..], pt_bad);
    assert(!ok_aad);
    // 7-rotation oldest-retired eviction (`kid=1` evicted when 5th key added; `kid=2..5` remain!)
    for rk in 3..7 {
        var kx: u8[32] = [rk as! u8; 32];
        assert(secret::keyring_add(kr, rk as! u32, kx[..], true));
    }
    assert(secret::keyring_active_kid(kr) == 6);
    var pt_ev: u8[>..] = [];
    let _, ok_ev1 = secret::envelope_open(kr, "tenant=7", env1[..], pt_ev);
    assert(!ok_ev1); // oldest retired kid=1 was evicted!

    // 3b. Wrapped GDPR DEK in `GforkKV` (0 plaintext DEK at rest + `gdpr_shred_subject` shreds `wdek:`!)
    var s = sim::Sim { .. };
    sim::init_seed(s, 1, 1000000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev { .. };
    storage_sim::sim_dev_init(dev, 4194304);
    var core = gfork_core::GforkCore { .. };
    var kv = gfork_kv::GforkKV { .. };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { wal_zone_bytes: 524288, disk_cap_bytes: 4194304, .. }));
    assert(oidc::gdpr_mint_subject_dek_wrapped(kr, kv, core, dev, s, 42, "usr_alice"));
    assert(!oidc::gdpr_mint_subject_dek_wrapped(kr, kv, core, dev, s, 42, "usr_alice")); // no silent overwrite!
    var dek: u8[32] = [0; 32];
    assert(oidc::gdpr_unwrap_subject_dek(kr, kv, core, dev, s, 42, "usr_alice", dek));
    assert(oidc::gdpr_shred_subject(kv, core, dev, s, 42, "usr_alice"));
    assert(!oidc::gdpr_unwrap_subject_dek(kr, kv, core, dev, s, 42, "usr_alice", dek)); // shredded!
    secret::keyring_zeroize(kr);

    // 3c. RFC 2898 PBKDF2 PHC + OpenSSL 3 `tls_crypto::kdf_scrypt` + linear `CachedPkey` JWS verify!
    var phc: u8[>..] = [];
    assert(!crypto::password_hash_pbkdf2("pw", "salt1234", 50, phc)); // enforces rounds >= 100000!
    assert(crypto::password_hash_pbkdf2("pw-strong", "salt12345678", 100000, phc));
    assert(crypto::password_verify_pbkdf2("pw-strong", phc[..]));
    assert(!crypto::password_verify_pbkdf2("pw-wrong", phc[..]));
    if tls_crypto::available() != 0 {
        var dk_sc: u8[>..] = [];
        assert(tls_crypto::kdf_scrypt("pw-scrypt", "salt12345678", 16384, 8, 1, 32, dk_sc) && dk_sc.len == 32);
        var priv: u8[>..] = []; var pub: u8[>..] = [];
        assert(tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, priv, pub) == 1);
        var sig: u8[>..] = [];
        assert(tls_crypto::jws_sign(tls_crypto::JwsAlg.Ed25519, priv[..], "cached-jwt-msg", sig));
        let pk, ok_pk = tls_crypto::pkey_parse(tls_crypto::JwsAlg.Ed25519, pub[..]);
        assert(ok_pk);
        assert(tls_crypto::jws_verify_cached(tls_crypto::JwsAlg.Ed25519, pk, "cached-jwt-msg", sig[..]));
        assert(!tls_crypto::jws_verify_cached(tls_crypto::JwsAlg.Ed25519, pk, "tampered-msg", sig[..]));
        tls_crypto::pkey_free(pk);
    }

    pass("3_sec_crypto_keyring_scrypt_pbkdf2_cached_pkey");
}

fn test_4_sec_policy_v2_org_admin_and_oidc_p0() {
    // 4a. `POL-02`: `org_admin` (`32`) != `super_admin` (`1`) — Z3-proved cross-tenant denial!
    assert(oidc::role_bit_from_name("super_admin") == oidc::ROLE_SUPER_ADMIN);
    assert(oidc::role_bit_from_name("org_admin") == oidc::ROLE_ORG_ADMIN);
    assert(oidc::ROLE_ORG_ADMIN != oidc::ROLE_SUPER_ADMIN);
    assert(SecDoc_can_read_scalars(100, 5, 100, oidc::ROLE_ORG_ADMIN, oidc::ROLE_SUPER_ADMIN));
    assert(!SecDoc_can_read_scalars(200, 5, 100, oidc::ROLE_ORG_ADMIN, oidc::ROLE_SUPER_ADMIN));
    assert(SecDoc_can_read_scalars(200, 5, 100, oidc::ROLE_SUPER_ADMIN, oidc::ROLE_SUPER_ADMIN));

    // 4b. `POL-04`: Z3-proved immutable `pk`/`tenant_id`/`owner_id` mass-assignment denial!
    assert(SecDoc_can_update_immutable(1, 1, 100, 100, 7, 7, oidc::ROLE_ORG_ADMIN));
    assert(!SecDoc_can_update_immutable(1, 1, 100, 200, 7, 7, oidc::ROLE_ORG_ADMIN));
    assert(!SecDoc_can_update_immutable(1, 2, 100, 100, 7, 7, oidc::ROLE_EDITOR));

    // 4c. `AUTH-04`/`AUTH-06`: `__Host-oidc-tx` cookie binding + JWKS duplicate `kid` rejection!
    var tx_ck: u8[>..] = [];
    assert(oidc::format_host_tx_cookie("tx_state_token_12345678", 300, tx_ck));
    assert(oidc::verify_host_tx_cookie("__Host-oidc-tx=tx_state_token_12345678", "tx_state_token_12345678"));
    assert(!oidc::verify_host_tx_cookie("__Host-oidc-tx=wrong_token_00000000", "tx_state_token_12345678"));
    var jsnap = oidc::JwksSnapshot {};
    let dup_jwks = "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"k1\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"},{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"k1\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}]}";
    assert(!oidc::parse_jwks_json(dup_jwks, time::mono_from_ns(1), jsnap));

    pass("4_sec_policy_v2_org_admin_and_oidc_p0");
}

fn main() {
    print("=== Stage 53A Wave 5C InfoSec Verification (P0 + Taint + Crypto + Policy v2) ===");
    test_1_sec_p0_http_html_sse_web_config_log_cert();
    test_2_sec_taint_cpp_and_hygiene_gates();
    test_3_sec_crypto_keyring_scrypt_pbkdf2_cached_pkey();
    test_4_sec_policy_v2_org_admin_and_oidc_p0();
    print("=== Stage 53A Wave 5C Verify: 4/4 PASS ===");
}
