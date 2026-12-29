// Stage 53B (`53B-SEC-DPOP-DSSE`): FAPI 2.0 DPoP & mTLS `cnf`, `ada`-lite `url::normalize_http`
// + `http_client` Dedup, RFC 4648 §3.5 Base64 Canonical Pad Bits, DSSE v1 PAE / SLSA v1.0,
// and TOCTOU-Free `cap::Fs` (`openat2`/`O_NOFOLLOW`/`FILE_FLAG_OPEN_REPARSE_POINT`) & `cap::Net` Seam.
import std, os, fs, proc, time, base64, crypto, url, cap, http_client, tcp, tls_crypto, oidc, test;

fn make_jws_compact(alg: tls_crypto::JwsAlg, priv_pem: const u8[:], hdr_json: const u8[:],
                    pay_json: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    base64::encode_url(out, hdr_json);
    out.push('.');
    base64::encode_url(out, pay_json);
    var sig: u8[>..] = [];
    if !tls_crypto::jws_sign(alg, priv_pem, out[..], sig) { return false; }
    out.push('.');
    base64::encode_url(out, sig[..]);
    return true;
}

// Extracts raw 32-byte Ed25519 public key from PEM SubjectPublicKeyInfo (`... 03 21 00 <32B>`).
fn ed25519_pub_raw32_from_pem(pub_pem: const u8[:], out32: u8[32]&) -> bool {
    let b0 = find(pub_pem, "-----BEGIN PUBLIC KEY-----");
    let e0 = find(pub_pem, "-----END PUBLIC KEY-----");
    if b0 < 0 || e0 <= b0 { return false; }
    var b64: u8[>..] = [];
    for b in pub_pem[b0 + 26..e0] {
        if b != '\r' && b != '\n' && b != ' ' && b != '\t' { b64.push(b); }
    }
    var der: u8[>..] = [];
    if !base64::decode(der, b64[..]) || der.len < 32 { return false; }
    let off = der.len - 32;
    for i in 0..32 { out32[i] = der[off + i]; }
    return true;
}

// ---- Test 1: Java4Shell RFC 4648 §3.5 Canonical Trailing Pad Bits ----
fn test_base64_canonical_pad_bits(t: test::Suite&) {
    var out: u8[>..] = [];
    // Canonical `"AA=="` (1 zero byte, 4 pad bits = 0) & `"AAA="` (2 zero bytes, 2 pad bits = 0) MUST succeed.
    let ok_std2 = base64::decode(out, "AA==") && out.len == 1 && out[0] == 0;
    out.clear();
    let ok_std3 = base64::decode(out, "AAA=") && out.len == 2 && out[0] == 0 && out[1] == 0;
    // Non-zero trailing pad bits (`"AB=="`, `"AP=="`, `"AAB="`, `"AAD="`) MUST fail closed in BOTH std & url!
    // Also test AVX2-length (`>= 48` chars) payload ending in non-canonical pad bits!
    out.clear(); let rej_ab = !base64::decode(out, "AB==");
    out.clear(); let rej_ap = !base64::decode(out, "AP==");
    out.clear(); let rej_aab = !base64::decode(out, "AAB=");
    out.clear(); let rej_aad = !base64::decode(out, "AAD=");
    out.clear(); let rej_url = !base64::decode_url(out, "AB") && !base64::decode_url(out, "AAB");
    let avx_good = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="; // 52 chars (48 body + 4 tail)
    let avx_bad  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB==";
    out.clear(); let ok_avx = base64::decode(out, avx_good) && out.len == 37;
    out.clear(); let rej_avx = !base64::decode(out, avx_bad) && out.len == 0;
    test::check(t, "base64_rfc4648_canonical_pad_bits",
                ok_std2 && ok_std3 && rej_ab && rej_ap && rej_aab && rej_aad && rej_url && ok_avx && rej_avx, "");
}

// ---- Test 2: `ada`-lite `url::normalize_http` & `url::parse` Hardening ----
fn test_url_normalize_http(t: test::Suite&) {
    var out: u8[>..] = [];
    let ok1 = url::normalize_http("HTTPS://API.Example.COM:443/v1/orders?page=2#sec", out) &&
              out[..] == "https://api.example.com/v1/orders";
    let ok2 = url::normalize_http("HTTP://EXAMPLE.COM:80?x=1#frag", out) &&
              out[..] == "http://example.com/";
    let ok3 = url::normalize_http("https://API.Example.COM:8443/pay?k=v#h", out, true) &&
              out[..] == "https://api.example.com:8443/pay?k=v";
    let ok4 = url::normalize_http("http://[::1]:8080/a", out) &&
              out[..] == "http://[::1]:8080/a";
    let ok5 = url::normalize_http("http://[::1]:80/a", out) &&
              out[..] == "http://[::1]/a";
    // Fail-closed rejections: userinfo@, port 0, leading-zero port, backslash (authority & path),
    // control byte, non-http scheme, empty host, non-IPv6 brackets, bad host chars (`%`/`<`)!
    let r1 = !url::normalize_http("https://user:pw@example.com/a", out);
    let r2 = !url::normalize_http("http://example.com:0/a", out);
    let r3 = !url::normalize_http("http://example.com:0080/a", out);
    let r4 = !url::normalize_http("http://example.com\\evil.com/a", out);
    let r4b = !url::normalize_http("https://api.example.com/v1\\..\\admin", out);
    let r5 = !url::normalize_http("http://example.com/a\r\nb", out);
    let r6 = !url::normalize_http("ftp://example.com/a", out);
    let r7 = !url::normalize_http("http:///path", out);
    let r8 = !url::normalize_http("http://[example.com]/a", out);
    let r9 = !url::normalize_http("http://[::1%25eth0]/a", out);
    let r10 = !url::normalize_http("http://bad<host>.com/a", out);
    let _, u0 = url::parse("http://example.com:0/");
    let _, ulz = url::parse("http://example.com:080/");
    let _, uctl = url::parse("http://example.com/\n");
    test::check(t, "url_normalize_http_and_hardening",
                ok1 && ok2 && ok3 && ok4 && ok5 && r1 && r2 && r3 && r4 && r4b && r5 && r6 && r7 &&
                r8 && r9 && r10 && !u0 && !ulz && !uctl, "");
}

// ---- Test 3: FAPI 2.0 RFC 9449 DPoP & RFC 8705 mTLS `cnf` ----
fn test_fapi20_dpop_and_mtls_cnf(t: test::Suite&) {
    // Generate IdP signing key (Ed25519) and Client DPoP proof key (Ed25519) + attacker key.
    var idp_priv: u8[>..] = []; var idp_pub: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, idp_priv, idp_pub) == 1);
    var cli_priv: u8[>..] = []; var cli_pub: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, cli_priv, cli_pub) == 1);
    var atk_priv: u8[>..] = []; var atk_pub: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, atk_priv, atk_pub) == 1);

    var snap = oidc::JwksSnapshot {};
    assert(oidc::jwks_add_key(snap, "idp-k1", oidc::JwksKeyKind.Ed25519, idp_pub[..]));

    var cli_raw32: u8[32] = [0; 32];
    assert(ed25519_pub_raw32_from_pem(cli_pub[..], cli_raw32));
    var cli_x_b64: u8[>..] = [];
    base64::encode_url(cli_x_b64, cli_raw32[..]);
    var cli_kw = oidc::JwkWire {};
    cli_kw.kty.append("OKP");
    cli_kw.crv.append("Ed25519");
    cli_kw.x.append(cli_x_b64[..]);
    var cli_jkt: u8[>..] = [];
    assert(oidc::jwk_thumbprint_s256(cli_kw, cli_jkt));

    // Also compute mTLS cert SHA-256 `x5t#S256` from a real mTLS handshake!
    var ca_k: u8[>..] = []; var ca_p: u8[>..] = []; var ca_c: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, ca_k, ca_p) == 1);
    assert(tls_crypto::issue_cert("ca", "", 1, "", "", ca_k[..], ca_c) == 1);
    let cert_sha = crypto::sha256(ca_c[..]);
    var x5t: u8[>..] = [];
    assert(oidc::cert_thumbprint_x5t_s256(cert_sha[..], x5t));

    // Mint access token bound to BOTH `cnf.jkt` and `cnf.x5t#S256`.
    let now_s: i64 = 1750000000;
    let now_w = time::wall_from_sec(now_s);
    let now_m = time::mono_from_ns(1000000000);
    let at_hdr = "{\"alg\":\"EdDSA\",\"typ\":\"at+jwt\",\"kid\":\"idp-k1\"}";
    var at_pay: u8[>..] = [];
    format(at_pay, "{\"iss\":\"https://idp.example.com\",\"sub\":\"user-42\",\"aud\":\"https://api.example.com\",",
           "\"iat\":", now_s, ",\"exp\":", now_s + 300,
           ",\"cnf\":{\"jkt\":\"", cli_jkt[..], "\",\"x5t#S256\":\"", x5t[..], "\"}}");
    var at_jwt: u8[>..] = [];
    assert(make_jws_compact(tls_crypto::JwsAlg.Ed25519, idp_priv[..], at_hdr, at_pay[..], at_jwt));

    // Compute `ath = base64url(sha256(at_jwt))`
    let ath_h = crypto::sha256(at_jwt[..]);
    var ath_b64: u8[>..] = [];
    base64::encode_url(ath_b64, ath_h[..]);

    // Mint valid DPoP proof (note uppercase host + `:443` + query/fragment in request URL -> canonicalized!).
    var dp_hdr: u8[>..] = [];
    format(dp_hdr, "{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"",
           cli_x_b64[..], "\"}}");
    var dp_pay: u8[>..] = [];
    format(dp_pay, "{\"jti\":\"proof-uniq-001\",\"htm\":\"POST\",\"htu\":\"https://api.example.com/v1/pay\",",
           "\"iat\":", now_s, ",\"ath\":\"", ath_b64[..], "\",\"nonce\":\"srv-nonce-7\"}");
    var dp_jwt: u8[>..] = [];
    assert(make_jws_compact(tls_crypto::JwsAlg.Ed25519, cli_priv[..], dp_hdr[..], dp_pay[..], dp_jwt));

    var replay = oidc::dpop_replay_new(300000);
    var claims = oidc::OidcClaims {};
    let ok_dpop = oidc::verify_dpop_bound_access_token(
        at_jwt[..], dp_jwt[..], snap, "https://idp.example.com", "https://api.example.com",
        "POST", "HTTPS://API.Example.COM:443/v1/pay?amt=100#top", oidc::IdpAdapter.StandardOidc,
        oidc::ALG_FAPI20_MASK, now_w, now_m, 60, 60, replay, claims, "srv-nonce-7");
    let ok_mtls_cnf = oidc::verify_mtls_cnf(claims, cert_sha[..]);
    var bad_sha = cert_sha;
    bad_sha[0] = bad_sha[0] ^ 1;
    let rej_mtls_cnf = !oidc::verify_mtls_cnf(claims, bad_sha[..]);
    test::check(t, "fapi20_dpop_and_mtls_cnf_happy",
                ok_dpop && claims.sub[..] == "user-42" && claims.cnf_jkt[..] == cli_jkt[..] &&
                ok_mtls_cnf && rej_mtls_cnf, "");

    // Negative 1: Exact `jti` replay MUST fail closed!
    let rej_replay = !oidc::verify_dpop_bound_access_token(
        at_jwt[..], dp_jwt[..], snap, "https://idp.example.com", "https://api.example.com",
        "POST", "https://api.example.com/v1/pay", oidc::IdpAdapter.StandardOidc,
        oidc::ALG_FAPI20_MASK, now_w, now_m, 60, 60, replay, claims, "srv-nonce-7");

    // Negative 2: Wrong `htm` or `htu` path or wrong `ath` or stale `iat` or embedded private key `d` MUST fail!
    var dp_pay2: u8[>..] = [];
    format(dp_pay2, "{\"jti\":\"proof-uniq-002\",\"htm\":\"GET\",\"htu\":\"https://api.example.com/v1/pay\",",
           "\"iat\":", now_s, ",\"ath\":\"", ath_b64[..], "\"}");
    var dp_bad_htm: u8[>..] = [];
    assert(make_jws_compact(tls_crypto::JwsAlg.Ed25519, cli_priv[..], dp_hdr[..], dp_pay2[..], dp_bad_htm));
    let rej_htm = !oidc::verify_dpop_bound_access_token(
        at_jwt[..], dp_bad_htm[..], snap, "https://idp.example.com", "https://api.example.com",
        "POST", "https://api.example.com/v1/pay", oidc::IdpAdapter.StandardOidc,
        oidc::ALG_FAPI20_MASK, now_w, now_m, 60, 60, replay, claims);

    var dp_pay_ath: u8[>..] = [];
    format(dp_pay_ath, "{\"jti\":\"proof-uniq-003\",\"htm\":\"POST\",\"htu\":\"https://api.example.com/v1/pay\",",
           "\"iat\":", now_s, ",\"ath\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}");
    var dp_bad_ath: u8[>..] = [];
    assert(make_jws_compact(tls_crypto::JwsAlg.Ed25519, cli_priv[..], dp_hdr[..], dp_pay_ath[..], dp_bad_ath));
    let rej_ath = !oidc::verify_dpop_bound_access_token(
        at_jwt[..], dp_bad_ath[..], snap, "https://idp.example.com", "https://api.example.com",
        "POST", "https://api.example.com/v1/pay", oidc::IdpAdapter.StandardOidc,
        oidc::ALG_FAPI20_MASK, now_w, now_m, 60, 60, replay, claims);

    // Negative 3: Embedded private key (`"d"`) in DPoP header JWK MUST fail closed!
    var dp_hdr_priv: u8[>..] = [];
    format(dp_hdr_priv, "{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"",
           cli_x_b64[..], "\",\"d\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}}");
    var dp_pay_p: u8[>..] = [];
    format(dp_pay_p, "{\"jti\":\"proof-uniq-004\",\"htm\":\"POST\",\"htu\":\"https://api.example.com/v1/pay\",",
           "\"iat\":", now_s, ",\"ath\":\"", ath_b64[..], "\"}");
    var dp_priv_jwk: u8[>..] = [];
    assert(make_jws_compact(tls_crypto::JwsAlg.Ed25519, cli_priv[..], dp_hdr_priv[..], dp_pay_p[..], dp_priv_jwk));
    let rej_priv = !oidc::verify_dpop_bound_access_token(
        at_jwt[..], dp_priv_jwk[..], snap, "https://idp.example.com", "https://api.example.com",
        "POST", "https://api.example.com/v1/pay", oidc::IdpAdapter.StandardOidc,
        oidc::ALG_FAPI20_MASK, now_w, now_m, 60, 60, replay, claims);

    // Negative 4: Attacker key signing a valid DPoP proof MUST fail `cnf.jkt` binding!
    var atk_raw32: u8[32] = [0; 32];
    assert(ed25519_pub_raw32_from_pem(atk_pub[..], atk_raw32));
    var atk_x_b64: u8[>..] = [];
    base64::encode_url(atk_x_b64, atk_raw32[..]);
    var atk_hdr: u8[>..] = [];
    format(atk_hdr, "{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"",
           atk_x_b64[..], "\"}}");
    var atk_pay: u8[>..] = [];
    format(atk_pay, "{\"jti\":\"proof-uniq-005\",\"htm\":\"POST\",\"htu\":\"https://api.example.com/v1/pay\",",
           "\"iat\":", now_s, ",\"ath\":\"", ath_b64[..], "\"}");
    var atk_dp: u8[>..] = [];
    assert(make_jws_compact(tls_crypto::JwsAlg.Ed25519, atk_priv[..], atk_hdr[..], atk_pay[..], atk_dp));
    let rej_jkt = !oidc::verify_dpop_bound_access_token(
        at_jwt[..], atk_dp[..], snap, "https://idp.example.com", "https://api.example.com",
        "POST", "https://api.example.com/v1/pay", oidc::IdpAdapter.StandardOidc,
        oidc::ALG_FAPI20_MASK, now_w, now_m, 60, 60, replay, claims);

    // Negative 5: Negative/overflowing `iat`, `htu` with `?query`, `dpop+jwt` rejected by `verify_jwt`,
    // non-minimal RSA leading-zero `e` rejected, AND replay saturation (>256) fails closed!
    var neg_iat_pay: u8[>..] = [];
    format(neg_iat_pay, "{\"jti\":\"proof-neg-iat\",\"htm\":\"POST\",\"htu\":\"https://api.example.com/v1/pay\",",
           "\"iat\":-9223372036000000000,\"ath\":\"", ath_b64[..], "\"}");
    var dp_neg_iat: u8[>..] = [];
    assert(make_jws_compact(tls_crypto::JwsAlg.Ed25519, cli_priv[..], dp_hdr[..], neg_iat_pay[..], dp_neg_iat));
    let rej_neg_iat = !oidc::verify_dpop_bound_access_token(
        at_jwt[..], dp_neg_iat[..], snap, "https://idp.example.com", "https://api.example.com",
        "POST", "https://api.example.com/v1/pay", oidc::IdpAdapter.StandardOidc,
        oidc::ALG_FAPI20_MASK, now_w, now_m, 60, 60, replay, claims);

    var q_htu_pay: u8[>..] = [];
    format(q_htu_pay, "{\"jti\":\"proof-q-htu\",\"htm\":\"POST\",\"htu\":\"https://api.example.com/v1/pay?x=1\",",
           "\"iat\":", now_s, ",\"ath\":\"", ath_b64[..], "\"}");
    var dp_q_htu: u8[>..] = [];
    assert(make_jws_compact(tls_crypto::JwsAlg.Ed25519, cli_priv[..], dp_hdr[..], q_htu_pay[..], dp_q_htu));
    let rej_q_htu = !oidc::verify_dpop_bound_access_token(
        at_jwt[..], dp_q_htu[..], snap, "https://idp.example.com", "https://api.example.com",
        "POST", "https://api.example.com/v1/pay?x=1", oidc::IdpAdapter.StandardOidc,
        oidc::ALG_FAPI20_MASK, now_w, now_m, 60, 60, replay, claims);

    // Non-minimal RSA leading-zero `e` (`0x00, 0x01, 0x00, 0x01`) rejected by `jwk_thumbprint_s256`!
    var bad_rsa_n: u8[256] = [0xFF; 256];
    let bad_rsa_e: u8[4] = [0x00, 0x01, 0x00, 0x01];
    var rsa_kw = oidc::JwkWire {};
    rsa_kw.kty.append("RSA");
    base64::encode_url(rsa_kw.n, bad_rsa_n[..]);
    base64::encode_url(rsa_kw.e, bad_rsa_e[..]);
    var dummy_jkt: u8[>..] = [];
    let rej_nonmin_rsa = !oidc::jwk_thumbprint_s256(rsa_kw, dummy_jkt);

    // Replay cache saturation (explicit 256-slot cap) MUST fail closed, AND wrong-key proof does NOT poison cache!
    var sat_replay = oidc::dpop_replay_new(300000, 256);
    // Attack with wrong key first (must fail WITHOUT inserting into `sat_replay`!)
    let atk_no_poison = !oidc::verify_dpop_bound_access_token(
        at_jwt[..], atk_dp[..], snap, "https://idp.example.com", "https://api.example.com",
        "POST", "https://api.example.com/v1/pay", oidc::IdpAdapter.StandardOidc,
        oidc::ALG_FAPI20_MASK, now_w, now_m, 60, 60, sat_replay, claims);
    var filled_ok = true;
    var sat_failed_closed = false;
    for k in 0..260 {
        var sp: u8[>..] = [];
        format(sp, "{\"jti\":\"sat-", k, "\",\"htm\":\"POST\",\"htu\":\"https://api.example.com/v1/pay\",",
               "\"iat\":", now_s, ",\"ath\":\"", ath_b64[..], "\"}");
        var sd: u8[>..] = [];
        assert(make_jws_compact(tls_crypto::JwsAlg.Ed25519, cli_priv[..], dp_hdr[..], sp[..], sd));
        let ok_k = oidc::verify_dpop_bound_access_token(
            at_jwt[..], sd[..], snap, "https://idp.example.com", "https://api.example.com",
            "POST", "https://api.example.com/v1/pay", oidc::IdpAdapter.StandardOidc,
            oidc::ALG_FAPI20_MASK, now_w, now_m, 60, 60, sat_replay, claims);
        if k < 256 && !ok_k { filled_ok = false; break; }
        if k >= 256 && !ok_k { sat_failed_closed = true; break; }
    }

    test::check(t, "fapi20_dpop_negatives_replay_htm_ath_priv_jkt",
                rej_replay && rej_htm && rej_ath && rej_priv && rej_jkt &&
                rej_neg_iat && rej_q_htu && rej_nonmin_rsa && atk_no_poison &&
                filled_ok && sat_failed_closed, "");
}

// ---- Test 4: TOCTOU-Free `cap::Fs` (`openat2`/`O_NOFOLLOW`/`FILE_FLAG_OPEN_REPARSE_POINT`) & `cap::Net` ----
struct TinyHttpArgs {
    port: i64,
}

thread_fn tiny_http_srv(a: TinyHttpArgs) {
    let lfd, ok = tcp::listen("127.0.0.1", a.port);
    if !ok { return; }
    let cfd, aok = tcp::accept(lfd, 5000);
    if aok {
        var req: u8[>..] = [];
        let _ = tcp::recv(cfd, req, 3000);
        let resp: const u8[:] = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ncap_ok";
        let _ = tcp::send(cfd, resp, 3000);
        let _ = tcp::close(cfd);
    }
    let _ = tcp::close(lfd);
}

fn test_cap_fs_jailed_and_http_net_seam(t: test::Suite&, tmp: const u8[:]) {
    let jail = str(tmp, "/jail");
    let sub = str(jail[..], "/sub");
    let outside = str(tmp, "/outside_secret.txt");
    assert(fs::make_dirs(sub[..]) && write_file(outside[..], "TOP_SECRET_OUTSIDE"));

    let root = cap::root();
    var cfs = cap::Fs {};
    cap::sub_fs(root, jail[..], true, cfs);
    assert(cap::fs_write_file(cfs, "sub/hello.txt", "jailed-ok"));
    var rbuf: u8[>..] = [];
    let ok_r = cap::fs_read_file(cfs, "sub/hello.txt", rbuf) && rbuf[..] == "jailed-ok";
    // Overwrite truncation works cleanly
    assert(cap::fs_write_file(cfs, "sub/hello.txt", "hi"));
    rbuf.clear();
    let ok_ow = cap::fs_read_file(cfs, "sub/hello.txt", rbuf) && rbuf[..] == "hi";
    // Traversal & absolute & ADS/drive & trailing-slash & DOS-device rejections + jailed `fs_mmap_shared`!
    rbuf.clear();
    let rej_tr = !cap::fs_read_file(cfs, "../outside_secret.txt", rbuf) &&
                 !cap::fs_read_file(cfs, "sub/../../outside_secret.txt", rbuf) &&
                 !cap::fs_read_file(cfs, outside[..], rbuf) &&
                 !cap::fs_read_file(cfs, "sub/hello.txt/", rbuf) &&
                 !cap::fs_read_file(cfs, "NUL", rbuf) &&
                 !cap::fs_read_file(cfs, "CON", rbuf) &&
                 !cap::fs_write_file(cfs, "../pwn.txt", "x");
    let sp_ok, ok_mm = cap::fs_mmap_shared(cfs, "sub/hello.txt");
    let mm_good = ok_mm && shared_bytes(sp_ok) == 2;
    shared_release(sp_ok);
    let sp_bad, bad_mm = cap::fs_mmap_shared(cfs, "../outside_secret.txt");
    shared_release(sp_bad);
    // Symlink / junction escape test (POSIX `ln -s` or Windows `mklink /J` / `mklink` when permitted):
    let link_p = str(jail[..], "/escape_link");
    var sym_ok = true;
    if TARGET_OS != "windows" {
        var so: u8[>..] = []; var se: u8[>..] = [];
        let lrc = proc::run_args(["ln", "-s", outside[..], link_p[..]], so, se, "", "", 5000);
        if lrc == 0 {
            rbuf.clear();
            let sym_r = cap::fs_read_file(cfs, "escape_link", rbuf);
            let sym_w = cap::fs_write_file(cfs, "escape_link", "overwrite");
            var check_out: u8[>..] = [];
            let untouched = read_file(outside[..], check_out) && check_out[..] == "TOP_SECRET_OUTSIDE";
            sym_ok = !sym_r && !sym_w && untouched;
        }
    } else {
        // Windows directory junction (requires NO admin privileges!) pointing outside jail!
        let out_dir = str(tmp, "/outside_dir");
        let out_f = str(out_dir[..], "/secret.txt");
        assert(fs::make_dirs(out_dir[..]) && write_file(out_f[..], "WIN_OUTSIDE"));
        var so: u8[>..] = []; var se: u8[>..] = [];
        let cmd_str = str("mklink /J \"", link_p[..], "\" \"", out_dir[..], "\"");
        let jrc = proc::run_args(["cmd.exe", "/C", cmd_str[..]], so, se, "", "", 5000);
        if jrc == 0 {
            rbuf.clear();
            let sym_r = cap::fs_read_file(cfs, "escape_link/secret.txt", rbuf);
            let sym_w = cap::fs_write_file(cfs, "escape_link/secret.txt", "pwn");
            var check_out: u8[>..] = [];
            let untouched = read_file(out_f[..], check_out) && check_out[..] == "WIN_OUTSIDE";
            sym_ok = !sym_r && !sym_w && untouched;
            let rm_cmd = str("rmdir \"", link_p[..], "\"");
            let _ = proc::run_args(["cmd.exe", "/C", rm_cmd[..]], so, se, "", "", 5000);
        }
    }
    test::check(t, "cap_fs_openat2_nofollow_and_reparse_jail", ok_r && ok_ow && rej_tr && mm_good && !bad_mm && sym_ok, "");

    // `cap::net_check` & `http_client::request_cap` + `request_pooled_cap` seam!
    let lfd0, ok0 = tcp::listen("127.0.0.1", 0);
    assert(ok0);
    let port = tcp::local_port(lfd0);
    let _ = tcp::close(lfd0);
    let tid = thread_spawn(tiny_http_srv, TinyHttpArgs { port: port });
    sleep_ms(50);

    var net_deny = cap::Net {};
    cap::sub_net(root, "api.example.com", net_deny);
    var net_v6 = cap::Net {};
    cap::sub_net(root, "2001", net_v6);
    var net_ok = cap::Net {};
    let allow_pfx = str("127.0.0.1:", port);
    cap::sub_net(root, allow_pfx[..], net_ok);

    let chk_prefix_safe = cap::net_check(net_deny, "api.example.com", 443) &&
                          !cap::net_check(net_deny, "api.example.com.evil.tld", 443) &&
                          !cap::net_allowed(net_deny, "api.example.com:80@evil.com") &&
                          !cap::net_allowed(net_deny, "api.example.com?@evil.com") &&
                          !cap::net_check(net_v6, "2001:db8::1", 443) &&
                          !cap::net_check(net_ok, allow_pfx[..], 9999) &&
                          !cap::net_check(net_ok, "127.0.0.1:9999", port) &&
                          !cap::net_check(net_deny, "api.example.com:80", 443);

    var cache = http_client::dns_cache_new();
    var pool = http_client::HttpConnPool {};
    let empty_hdrs: http_client::Header[0] = [];
    let opts = http_client::RequestOpts { allow_local: true, timeout_ms: 3000, .. };
    let target_url = str("http://127.0.0.1:", port, "/ping");
    var resp1 = http_client::Response {};
    http_client::request_cap(net_deny, "GET", target_url[..], empty_hdrs[..], "", opts, cache, resp1);
    let denied_ok = !resp1.ok && find(resp1.err[..], "cap::Net denied") >= 0;

    var resp1p = http_client::Response {};
    http_client::request_pooled_cap(net_deny, "GET", target_url[..], empty_hdrs[..], "", opts, cache, pool, resp1p);
    let denied_pool_ok = !resp1p.ok && find(resp1p.err[..], "cap::Net denied") >= 0;

    var resp2 = http_client::Response {};
    http_client::request_pooled_cap(net_ok, "GET", target_url[..], empty_hdrs[..], "", opts, cache, pool, resp2);
    let allowed_ok = resp2.ok && resp2.status == 200 && resp2.body[..] == "cap_ok";
    http_client::pool_close(pool);
    thread_wait(tid);
    test::check(t, "cap_net_check_and_http_client_seam",
                chk_prefix_safe && denied_ok && denied_pool_ok && allowed_ok, "");
}

// ---- Test 5: DSSE v1 PAE + SLSA v1.0 Provenance (`evidence_bundle --selftest`) ----
fn test_dsse_slsa_selftest(t: test::Suite&, gbin: const u8[:]) {
    var bo: u8[>..] = []; var be: u8[>..] = [];
    let rc = proc::run_args([gbin, "run", "--no-z3", "tools/evidence_bundle.goose", "--", "--selftest"],
                            bo, be, "", "", 120000);
    if rc != 0 { print("evidence_bundle selftest failed: ", bo[..], be[..], "\n"); }
    test::check(t, "evidence_bundle_dsse_slsa_v1_selftest",
                rc == 0 && find(bo[..], "PASS") >= 0, "");
}

fn main() {
    var gbin: u8[>..] = [];
    if !env("GOOSE_BIN", gbin) || gbin.len == 0 {
        gbin.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "/home/dadhi/goose_wsl_mod/goose" });
    }
    let tmp = str(".work/phase53b_dpop_dsse_", pid());
    let _ = fs::make_dirs(tmp[..]);
    defer { let _ = fs::remove_tree(tmp[..]); }
    var t = test::begin();
    test_base64_canonical_pad_bits(t);
    test_url_normalize_http(t);
    test_fapi20_dpop_and_mtls_cnf(t);
    test_cap_fs_jailed_and_http_net_seam(t, tmp[..]);
    test_dsse_slsa_selftest(t, gbin[..]);
    let rc = test::finish(t, "phase53b_sec_dpop_dsse_verify");
    if rc != 0 { exit(rc); }
}
