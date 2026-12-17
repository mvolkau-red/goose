// Phase 37 / Stage 37A Track 1 Verification Suite:
//   1. Core ergonomics: 1-line branded `sealed struct UserId(i64) invariant _0 > 0;` + `defer` + `linear` + `?`
//   2. `packages/tls_crypto/`: zero-SDK OpenSSL 3/BoringSSL/AWS-LC loader, non-blocking TLS 1.3 memory-BIO
//      loopback handshake + ping/pong + bad-CA failure, RS256/PS256/ES256(64B)/Ed25519 JWS sign/verify/tamper/
//      cross-alg rejection, RFC 8032 Ed25519 TV1/TV2, pure-Goose DER SPKI JWK encoders, `Ed25519Signer` drop-in
//      with `merkle_log`, AES-256-GCM AEAD seal/open/tamper, `--audit` perimeter check
//   3. `stdlib/secret.goose`: `#secret sealed struct SecretBytes` (compile-fail on print/str/format/json/unconsumed
//      linear) + `SafeExternalUrl` SSRF/DNS-rebinding matrix (IPv4/IPv6/IMDS/CGNAT/ULA/IPv4-mapped/octal/hex/dot)
//   4. 3-Tier Constant-Time Pipeline:
//      - Tier 1: `ct_mask`/`ct_select`/`ct_cswap` (incl. Z3 proof), `secure_zero`, `crypto::ct_eq`,
//        `blake3::digest_eq`, `merkle_log::sig64_eq`
//      - Tier 2: `stdlib/ct_sort.goose` (`verify_sort16_zero_one` 65,536-vector bit-parallel proof,
//        `ct_sort16_u64`/`ct_sort_u64`/`i64`/`u32`/`ct_compact_u64`/`ct_topk_u64` parity vs `std::sort`,
//        `@verify::shadow` parity) + `checks::constant_time()` pass & compile-fail tests
//      - Tier 3: live `goose asm --ct=strict` & `--ct=loop` (PASS on CT fns, FAIL on leaky early-exit) +
//        silicon `prof::dudect_t_stat` (PASS on `crypto::ct_eq`, FAIL on negative control!)
//   5. `stdlib/math.goose`: `erf`/`erfc`/`erfcx`/`lgamma`/`erfinv`/`norm_pdf`/`norm_cdf`/`norm_ppf`/`log_ndtr`
//      (incl. deep tail `log_ndtr(-50.0)` with zero underflow)

import std, os, fs, proc, test, math, crypto, blake3, json, secret, ct_sort, prof, checks, tls_crypto, merkle_log;

#check #run checks::constant_time();
#check #run checks::verify_shadow_externs();

// ---- 1. 1-line branded `sealed` newtype with trailing invariant ----
sealed struct UserId(i64) invariant self._0 > 0;
sealed struct BasisPoints(i64) invariant self._0 >= 0 && self._0 <= 10000;

pure fn make_user_id(v: i64) -> UserId, bool {
    if v <= 0 { return UserId(1), false; }
    return UserId(v), true;
}

pure fn double_positive(u: UserId) -> i64
    ensures result >= 2
{
    return u._0 * 2;
}

// ---- `defer` + `linear` + `?` seamless discharge ----
fn try_secret_bytes_sum(n: i64) -> i64, bool {
    let s = secret::random(n)?;
    defer secret::zeroize(s);
    if n == 7 { return 0, false; }
    let raw = secret::expose(s);
    var acc: i64 = 0;
    for b in raw { acc += b; }
    return acc + raw.len, true;
}

// ---- Z3-verified `ct_cswap` ordering contract ----
@constant_time
pure fn ct_min_via_cswap(a: u64, b: u64) -> u64
    ensures result <= a && result <= b
{
    var x = a;
    var y = b;
    ct_cswap(x > y, x, y);
    return x;
}

// ---- `@verify::shadow` reference + optimized CT wrapper ----
pure fn ref_min_u64(a: u64, b: u64) -> u64 {
    return if a < b { a } else { b };
}

@verify::shadow("ref_min_u64")
pure fn ct_min_u64(a: u64, b: u64) -> u64 {
    return ct_select(a < b, a, b);
}

@constant_time("strict")
pure fn ct_min_u64_strict(a: u64, b: u64) -> u64 {
    return ct_select(a < b, a, b);
}

pure fn hex_to_bytes(hex: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    var i: i64 = 0;
    while i + 1 < hex.len {
        let hi = secret::hex_val(hex[i]);
        let lo = secret::hex_val(hex[i + 1]);
        out.push(((hi << 4) | lo) as! u8);
        i += 2;
    }
    return out;
}

fn goose_bin_path() -> u8[>..] {
    var p: u8[>..] = [];
    if env("GOOSE_BIN", p) && p.len > 0 { return p; }
    if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { p.append("build_win/goose.exe"); return p; }
        p.append("build/goose.exe");
    } else {
        if file_exists("build/goose") { p.append("build/goose"); return p; }
        p.append("goose");
    }
    return p;
}

fn abs_f64(x: f64) -> f64 { if x < 0.0 { -x } else { x } }

fn check_ergonomics(t: test::Suite&, gbin: const u8[:], wdir: const u8[:]) {
    let uid, ok1 = make_user_id(42);
    test::check(t, "branded_newtype_valid", ok1 && uid._0 == 42 && double_positive(uid) == 84, "");
    let _, ok0 = make_user_id(0);
    test::check(t, "branded_newtype_rejects_zero", !ok0, "");
    let bp = BasisPoints(250);
    test::check(t, "branded_newtype_bps", bp._0 == 250, "");

    // Runtime + Z3 invariant violation on 1-line branded sealed newtype
    var bad_inv: u8[>..] = [];
    fs::join(bad_inv, wdir, "bad_newtype_inv.goose");
    assert(write_file(bad_inv[..], str(
        "sealed struct PosId(i64) invariant self._0 > 0;\n",
        "fn main() { let x = PosId(0); print(x._0); }\n")));
    var o1: u8[>..] = []; var e1: u8[>..] = [];
    let av1: (const u8[:])[] = [gbin, "check", "--contracts=prove", bad_inv[..]];
    let rc1 = proc::run_args(av1, o1, e1);
    test::check(t, "branded_newtype_rejects_zero_invariant",
                rc1 != 0 && find_bytes(e1[..], "could not be proved") >= 0, str("rc=", rc1, " err=", e1));

    // `defer` + `linear` + `?` on all 3 paths (error from `?`, early error after `defer`, success)
    let sum_ok, r_ok = try_secret_bytes_sum(32);
    test::check(t, "defer_linear_try_success", r_ok && sum_ok >= 32, "");
    let _, r_early = try_secret_bytes_sum(7);
    test::check(t, "defer_linear_try_early_return", !r_early, "");
    let _, r_fail = try_secret_bytes_sum(-5);
    test::check(t, "defer_linear_try_qmark_fail", !r_fail, "");
}

fn pump_tls(a: const tls_crypto::TlsConn&, b: const tls_crypto::TlsConn&) {
    var wire: u8[>..] = [];
    let n = tls_crypto::conn_drain_net(a, wire);
    if n > 0 { let _ = tls_crypto::conn_feed_net(b, wire[..]); }
}

fn check_tls_crypto(t: test::Suite&, gbin: const u8[:], wdir: const u8[:]) {
    test::check(t, "tls_crypto_available", tls_crypto::available() == 1, "");
    var ver: u8[>..] = [];
    tls_crypto::version(ver);
    test::check(t, "tls_crypto_version_nonempty", ver.len > 0, str("ver=", ver));

    // Generate server ECDSA keypair + self-signed cert
    var srv_priv: u8[>..] = []; var srv_pub: u8[>..] = [];
    test::check(t, "tls_keygen_es256", tls_crypto::keygen_pem(tls_crypto::ALG_ES256, srv_priv, srv_pub) == 1, "");
    var srv_cert: u8[>..] = [];
    test::check(t, "tls_self_signed_cert", tls_crypto::self_signed_cert("localhost", srv_priv[..], srv_cert) == 1, "");

    // Live TLS 1.3 memory-BIO loopback handshake (verifying peer against self-signed CA cert!)
    let sctx, ok_sc = tls_crypto::ctx_server(srv_cert[..], srv_priv[..], "", false, true);
    defer tls_crypto::ctx_close(sctx);
    let cctx, ok_cc = tls_crypto::ctx_client(true, true, srv_cert[..], "", "");
    defer tls_crypto::ctx_close(cctx);
    test::check(t, "tls_ctx_new_ok", ok_sc && ok_cc, "");

    let sconn, ok_s = tls_crypto::conn_server(sctx);
    defer tls_crypto::conn_close(sconn);
    let cconn, ok_c = tls_crypto::conn_client(cctx, "localhost", "\x08http/1.1");
    defer tls_crypto::conn_close(cconn);
    test::check(t, "tls_conn_new_ok", ok_s && ok_c, "");

    var c_done = false;
    var s_done = false;
    for _ in 0..16 {
        if !c_done {
            let rc = tls_crypto::conn_handshake(cconn);
            if rc == 1 { c_done = true; }
            pump_tls(cconn, sconn);
        }
        if !s_done {
            let rs = tls_crypto::conn_handshake(sconn);
            if rs == 1 { s_done = true; }
            pump_tls(sconn, cconn);
        }
        if c_done && s_done { break; }
    }
    test::check(t, "tls13_mem_bio_handshake_done", c_done && s_done, "");

    var proto: u8[>..] = [];
    tls_crypto::conn_version(cconn, proto);
    test::check(t, "tls13_negotiated_version", proto[..] == "TLSv1.3", str("proto=", proto));

    // Encrypted client -> server -> client ping/pong
    let w1 = tls_crypto::conn_write_app(cconn, "hello-tls13-gfork");
    pump_tls(cconn, sconn);
    var srv_got: u8[>..] = [];
    let r1 = tls_crypto::conn_read_app(sconn, srv_got, 4096);
    test::check(t, "tls13_client_to_server_app", w1 == 17 && r1 == 17 && srv_got[..] == "hello-tls13-gfork", "");

    let w2 = tls_crypto::conn_write_app(sconn, "pong-from-server");
    pump_tls(sconn, cconn);
    var cli_got: u8[>..] = [];
    let r2 = tls_crypto::conn_read_app(cconn, cli_got, 4096);
    test::check(t, "tls13_server_to_client_app", w2 == 16 && r2 == 16 && cli_got[..] == "pong-from-server", "");
    let _ = tls_crypto::conn_shutdown(cconn);

    // Negative TLS verification: wrong CA must fail handshake!
    var bad_priv: u8[>..] = []; var bad_pub: u8[>..] = []; var bad_cert: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, bad_priv, bad_pub) == 1);
    assert(tls_crypto::self_signed_cert("wrong-ca", bad_priv[..], bad_cert) == 1);
    let bad_cctx, ok_bc = tls_crypto::ctx_client(true, true, bad_cert[..], "", "");
    defer tls_crypto::ctx_close(bad_cctx);
    let bad_cconn, ok_bcn = tls_crypto::conn_client(bad_cctx, "localhost", "");
    defer tls_crypto::conn_close(bad_cconn);
    let sconn2, ok_s2 = tls_crypto::conn_server(sctx);
    defer tls_crypto::conn_close(sconn2);
    var bad_failed = false;
    if ok_bc && ok_bcn && ok_s2 {
        for _ in 0..10 {
            let rc = tls_crypto::conn_handshake(bad_cconn);
            pump_tls(bad_cconn, sconn2);
            if rc < 0 { bad_failed = true; break; }
            let _ = tls_crypto::conn_handshake(sconn2);
            pump_tls(sconn2, bad_cconn);
        }
    }
    test::check(t, "tls13_rejects_untrusted_ca", bad_failed, "");

    // mTLS server (`verify_client: true`) MUST reject a client presenting no certificate!
    let mtls_sctx, ok_ms = tls_crypto::ctx_server(srv_cert[..], srv_priv[..], srv_cert[..], true, true);
    defer tls_crypto::ctx_close(mtls_sctx);
    let mtls_sc, ok_msc = tls_crypto::conn_server(mtls_sctx);
    defer tls_crypto::conn_close(mtls_sc);
    let mtls_cc, ok_mcc = tls_crypto::conn_client(cctx, "localhost", "");
    defer tls_crypto::conn_close(mtls_cc);
    var mtls_rejected = false;
    if ok_ms && ok_msc && ok_mcc {
        for _ in 0..12 {
            let _ = tls_crypto::conn_handshake(mtls_cc);
            pump_tls(mtls_cc, mtls_sc);
            let rs = tls_crypto::conn_handshake(mtls_sc);
            pump_tls(mtls_sc, mtls_cc);
            if rs < 0 { mtls_rejected = true; break; }
        }
    }
    test::check(t, "tls13_mtls_rejects_missing_client_cert", mtls_rejected, "");

    // Asymmetric JWS round-trip + tamper + cross-alg confusion (RS256, PS256, ES256, Ed25519)
    var rsa_priv: u8[>..] = []; var rsa_pub: u8[>..] = [];
    var ed_priv_pem: u8[>..] = []; var ed_pub_pem: u8[>..] = [];
    test::check(t, "jws_keygen_rsa", tls_crypto::keygen_pem(tls_crypto::ALG_RS256, rsa_priv, rsa_pub) == 1, "");
    test::check(t, "jws_keygen_ed25519_pem", tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, ed_priv_pem, ed_pub_pem) == 1, "");

    let msg = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0";
    var sig_rs: u8[>..] = [];
    var sig_ps: u8[>..] = [];
    var sig_es: u8[>..] = [];
    var sig_ed: u8[>..] = [];
    test::check(t, "jws_sign_rs256", tls_crypto::jws_sign(.Rs256, rsa_priv[..], msg, sig_rs), "");
    test::check(t, "jws_verify_rs256", tls_crypto::jws_verify(.Rs256, rsa_pub[..], msg, sig_rs[..]), "");
    test::check(t, "jws_sign_ps256", tls_crypto::jws_sign(.Ps256, rsa_priv[..], msg, sig_ps), "");
    test::check(t, "jws_verify_ps256", tls_crypto::jws_verify(.Ps256, rsa_pub[..], msg, sig_ps[..]), "");
    test::check(t, "jws_sign_es256_64b", tls_crypto::jws_sign(.Es256, srv_priv[..], msg, sig_es) && sig_es.len == 64, str("len=", sig_es.len));
    test::check(t, "jws_verify_es256", tls_crypto::jws_verify(.Es256, srv_pub[..], msg, sig_es[..]), "");
    test::check(t, "jws_sign_ed25519_64b", tls_crypto::jws_sign(.Ed25519, ed_priv_pem[..], msg, sig_ed) && sig_ed.len == 64, "");
    test::check(t, "jws_verify_ed25519", tls_crypto::jws_verify(.Ed25519, ed_pub_pem[..], msg, sig_ed[..]), "");

    // Tamper + cross-algorithm confusion rejections
    sig_rs[0] ^= 0x01;
    sig_ps[0] ^= 0x01;
    sig_es[0] ^= 0x01;
    sig_ed[0] ^= 0x01;
    test::check(t, "jws_tamper_rejected_all4",
                !tls_crypto::jws_verify(.Rs256, rsa_pub[..], msg, sig_rs[..]) &&
                !tls_crypto::jws_verify(.Ps256, rsa_pub[..], msg, sig_ps[..]) &&
                !tls_crypto::jws_verify(.Es256, srv_pub[..], msg, sig_es[..]) &&
                !tls_crypto::jws_verify(.Ed25519, ed_pub_pem[..], msg, sig_ed[..]), "");
    sig_rs[0] ^= 0x01; sig_es[0] ^= 0x01; sig_ed[0] ^= 0x01;
    test::check(t, "jws_cross_alg_confusion_rejected",
                !tls_crypto::jws_verify(.Ps256, rsa_pub[..], msg, sig_rs[..]) &&
                !tls_crypto::jws_verify(.Rs256, srv_pub[..], msg, sig_es[..]) &&
                !tls_crypto::jws_verify(.Ed25519, rsa_pub[..], msg, sig_ed[..]) &&
                !tls_crypto::jws_verify(.Rs256, ed_pub_pem[..], msg, sig_rs[..]) &&
                !tls_crypto::jws_verify(.Es256, ed_pub_pem[..], msg, sig_es[..]), "");

    // RFC 8032 Section 7.1 Ed25519 Known-Answer Test Vectors (TV1 empty + TV2 0x72)
    let tv1_sk = hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let tv1_pk = hex_to_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let tv1_sig = hex_to_bytes("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    var got_tv1: u8[>..] = [];
    test::check(t, "rfc8032_ed25519_tv1_sign",
                tls_crypto::ed25519_sign_raw(tv1_sk[..], "", got_tv1) == 1 && got_tv1[..] == tv1_sig[..], "");
    test::check(t, "rfc8032_ed25519_tv1_verify",
                tls_crypto::ed25519_verify_raw(tv1_pk[..], "", tv1_sig[..]) == 1, "");

    let tv2_sk = hex_to_bytes("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    let tv2_pk = hex_to_bytes("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    let tv2_msg: u8[1] = [0x72];
    let tv2_sig = hex_to_bytes("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
    var got_tv2: u8[>..] = [];
    test::check(t, "rfc8032_ed25519_tv2_sign",
                tls_crypto::ed25519_sign_raw(tv2_sk[..], tv2_msg[..], got_tv2) == 1 && got_tv2[..] == tv2_sig[..], "");

    // Pure-Goose DER SPKI JWK encoder verified directly via `jws_verify` (+ trailing-garbage rejection!)
    var spki_ed: u8[>..] = [];
    test::check(t, "jwk_ed25519_spki_der_verify",
                tls_crypto::jwk_ed25519_spki_der(tv1_pk[..], spki_ed) &&
                tls_crypto::jws_verify(.Ed25519, spki_ed[..], "", tv1_sig[..]), "");
    spki_ed.push(0x00);
    test::check(t, "jwk_der_spki_rejects_trailing_bytes",
                !tls_crypto::jws_verify(.Ed25519, spki_ed[..], "", tv1_sig[..]), "");

    // Pure-Goose DER SPKI structural sanity for EC P-256 & RSA (+ zero-modulus rejection)
    var spki_ec: u8[>..] = [];
    let dummy_xy: u8[32] = [1; 32];
    test::check(t, "jwk_ec_p256_spki_der_len",
                tls_crypto::jwk_ec_p256_spki_der(dummy_xy[..], dummy_xy[..], spki_ec) && spki_ec.len == 91, "");
    var spki_rsa: u8[>..] = [];
    let dummy_n: u8[256] = [0x85; 256];
    let dummy_e: u8[3] = [0x01, 0x00, 0x01];
    let zero_n: u8[64] = [0; 64];
    test::check(t, "jwk_rsa_spki_der_header",
                tls_crypto::jwk_rsa_spki_der(dummy_n[..], dummy_e[..], spki_rsa) &&
                spki_rsa.len > 270 && spki_rsa[0] == 0x30 &&
                !tls_crypto::jwk_rsa_spki_der(zero_n[..], dummy_e[..], spki_rsa), "");

    // Drop-in linear `Ed25519Signer` with `merkle_log::sign_checkpoint` / `verify_checkpoint`!
    let signer, ok_sig = tls_crypto::ed25519_signer_generate();
    defer tls_crypto::ed25519_signer_zeroize(signer);
    test::check(t, "ed25519_signer_generate", ok_sig, "");
    var cp = merkle_log::SignedCheckpoint {
        epoch_id:   7,
        tree_size:  128,
        sealed_lsn: 100,
        lsn:        128,
        mmr_root:   blake3::hash("mmr-root-test"),
        chain_head: blake3::hash("chain-head-test"),
        witness_id: 99,
    };
    merkle_log::sign_checkpoint(signer, cp);
    test::check(t, "merkle_log_ed25519_checkpoint_verify", merkle_log::verify_checkpoint(signer, cp), "");
    cp.lsn = 129;
    test::check(t, "merkle_log_ed25519_checkpoint_tamper_rejected", !merkle_log::verify_checkpoint(signer, cp), "");

    // AES-256-GCM AEAD seal/open + empty + AAD/tag tamper rejection
    let key: u8[32] = [0x42; 32];
    let nonce: u8[12] = [0x11; 12];
    var ct: u8[>..] = [];
    test::check(t, "aead_seal_ok", tls_crypto::aead_seal(key[..], nonce[..], "hdr-aad", "secret payload!", ct) && ct.len == 31, "");
    var pt: u8[>..] = [];
    test::check(t, "aead_open_ok", tls_crypto::aead_open(key[..], nonce[..], "hdr-aad", ct[..], pt) && pt[..] == "secret payload!", "");
    var pt_bad: u8[>..] = [];
    test::check(t, "aead_rejects_bad_aad", !tls_crypto::aead_open(key[..], nonce[..], "wrong-aad", ct[..], pt_bad) && pt_bad.len == 0, "");
    ct[0] ^= 0x80;
    test::check(t, "aead_rejects_tampered_ct", !tls_crypto::aead_open(key[..], nonce[..], "hdr-aad", ct[..], pt_bad) && pt_bad.len == 0, "");

    // `--audit` perimeter check reports `packages/tls_crypto`
    var aud_src: u8[>..] = [];
    fs::join(aud_src, wdir, "audit_tls.goose");
    assert(write_file(aud_src[..], "import std, tls_crypto;\nfn main() { let _ = tls_crypto::available(); }\n"));
    var ao: u8[>..] = []; var ae: u8[>..] = [];
    let aav: (const u8[:])[] = [gbin, "--audit", aud_src[..]];
    let arc = proc::run_args(aav, ao, ae);
    let combined = str(ao, ae);
    test::check(t, "audit_reports_tls_crypto", arc == 0 && find_bytes(combined[..], "goose_tls_available") >= 0,
                str("rc=", arc, " out=", combined));
}

fn check_secret_and_ssrf(t: test::Suite&, gbin: const u8[:], wdir: const u8[:]) {
    let s1, ok_s1 = secret::from_bytes("top-secret-token-123");
    let s2, ok_s2 = secret::from_bytes("top-secret-token-123");
    let s3, ok_s3 = secret::from_bytes("top-secret-token-124");
    let big_arr: u8[513] = [0x41; 513];
    let s_big, ok_big = secret::from_bytes(big_arr[..]);
    test::check(t, "secret_from_bytes_fail_closed_over_512", ok_s1 && ok_s2 && ok_s3 && !ok_big, "");
    test::check(t, "secret_eq_match", secret::eq(s1, s2), "");
    test::check(t, "secret_eq_mismatch", !secret::eq(s1, s3), "");
    test::check(t, "secret_len", secret::len(s1) == 20, "");
    secret::zeroize(s1);
    secret::zeroize(s2);
    secret::zeroize(s3);
    secret::zeroize(s_big);

    // Compile-fail: printing/formatting/JSON-serializing nested `#secret` struct or `#secret` enum variant MUST fail!
    var bad_sec: u8[>..] = [];
    fs::join(bad_sec, wdir, "bad_secret_print.goose");
    assert(write_file(bad_sec[..], str(
        "import std, secret;\n",
        "#secret struct ApiKey { val: u8[] = \"abc\" }\n",
        "struct Cfg { key: ApiKey = ApiKey {} }\n",
        "fn main() { let c = Cfg {}; print(c); }\n")));
    var o1: u8[>..] = []; var e1: u8[>..] = [];
    let av1: (const u8[:])[] = [gbin, "check", bad_sec[..]];
    let rc1 = proc::run_args(av1, o1, e1);
    test::check(t, "secret_nested_print_compile_fail",
                rc1 != 0 && find_bytes(e1[..], "secret") >= 0, str("rc=", rc1, " err=", e1));

    var bad_ev: u8[>..] = [];
    fs::join(bad_ev, wdir, "bad_secret_enum_variant.goose");
    assert(write_file(bad_ev[..], str(
        "import std;\n",
        "#secret enum SecTok { Raw(i64), Empty }\n",
        "fn main() { let x = SecTok.Raw(99); print(x); }\n")));
    var o1v: u8[>..] = []; var e1v: u8[>..] = [];
    let av1v: (const u8[:])[] = [gbin, "check", bad_ev[..]];
    let rc1v = proc::run_args(av1v, o1v, e1v);
    test::check(t, "secret_enum_variant_print_compile_fail",
                rc1v != 0 && find_bytes(e1v[..], "secret") >= 0, str("rc=", rc1v, " err=", e1v));

    var bad_js: u8[>..] = [];
    fs::join(bad_js, wdir, "bad_secret_json.goose");
    assert(write_file(bad_js[..], str(
        "import std, json;\n",
        "#secret struct Tok { val: u8[] = \"abc\" }\n",
        "struct Wrap { tok: Tok = Tok {} }\n",
        "fn main() { var w = Wrap {}; var out: u8[>..] = []; json::write(out, w); }\n")));
    var o2: u8[>..] = []; var e2: u8[>..] = [];
    let av2: (const u8[:])[] = [gbin, "check", bad_js[..]];
    let rc2 = proc::run_args(av2, o2, e2);
    test::check(t, "secret_nested_json_compile_fail",
                rc2 != 0 && find_bytes(e2[..], "secret") >= 0, str("rc=", rc2, " err=", e2));

    var bad_lin: u8[>..] = [];
    fs::join(bad_lin, wdir, "bad_secret_leak.goose");
    assert(write_file(bad_lin[..], str(
        "import std, secret;\n",
        "fn main() { let s, _ = secret::from_bytes(\"oops\"); let _ = secret::len(s); }\n")));
    var o3: u8[>..] = []; var e3: u8[>..] = [];
    let av3: (const u8[:])[] = [gbin, "check", bad_lin[..]];
    let rc3 = proc::run_args(av3, o3, e3);
    test::check(t, "secret_linear_unconsumed_compile_fail",
                rc3 != 0 && find_bytes(e3[..], "linear") >= 0, str("rc=", rc3, " err=", e3));

    // SafeExternalUrl positive & negative SSRF matrix (incl. IPv6 GUA allowlist & strict DNS/port)
    let u_ok1, ok_u1 = secret::parse_safe_external_url("https://api.example.com/v1/jwks");
    let u_ok2, ok_u2 = secret::parse_safe_external_url("https://1.1.1.1:8443/dns-query");
    let u_ok3, ok_u3 = secret::parse_safe_external_url("https://[2606:4700:4700::1111]/");
    let _, ok_u4 = secret::parse_safe_external_url("HTTPS://API.EXAMPLE.COM/v1");
    test::check(t, "ssrf_accepts_public_https",
                ok_u1 && secret::url_host(u_ok1) == "api.example.com" && secret::url_port(u_ok1) == 443 &&
                ok_u2 && secret::url_port(u_ok2) == 8443 &&
                ok_u3 && secret::url_path(u_ok3) == "/" && ok_u4, "");

    let bad_urls: (const u8[:])[29] = [
        "http://api.example.com/",
        "https://user:pass@api.example.com/",
        "https://localhost/admin",
        "https://localhost./admin",
        "https://foo.local/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://127.0.0.1/",
        "https://0.0.0.0/",
        "https://10.0.0.1/",
        "https://172.16.5.1/",
        "https://192.168.1.1/",
        "https://192.0.2.1/",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/",
        "https://[::1]/",
        "https://[::127.0.0.1]/",
        "https://[64:ff9b::169.254.169.254]/",
        "https://[2002:7f00:0001::]/",
        "https://[fc00::1]/",
        "https://[fe80::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://[::ffff:169.254.169.254]/",
        "https://0177.0.0.1/",
        "https://2130706433/",
        "https://api.example.com:+443/",
        "https://127.0.0.1%40.evil.com/",
        "https://.com/",
        "https://a..com/",
        "https://1.1.1.1./",
    ];
    var all_bad_rejected = true;
    var first_bad: const u8[:] = "";
    for bu in bad_urls {
        let _, ok = secret::parse_safe_external_url(bu);
        if ok { all_bad_rejected = false; first_bad = bu; break; }
    }
    test::check(t, "ssrf_rejects_all_29_private_and_trick_urls", all_bad_rejected, str("accepted=", first_bad));

    test::check(t, "ssrf_validate_resolved_ip_public",
                secret::validate_resolved_ip("93.184.216.34") &&
                secret::validate_resolved_ip("2606:4700:4700::1111"), "");
    test::check(t, "ssrf_validate_resolved_ip_private_blocked",
                !secret::validate_resolved_ip("127.0.0.1") &&
                !secret::validate_resolved_ip("169.254.169.254") &&
                !secret::validate_resolved_ip("10.0.0.1") &&
                !secret::validate_resolved_ip("172.16.0.1") &&
                !secret::validate_resolved_ip("192.168.0.1") &&
                !secret::validate_resolved_ip("::1") &&
                !secret::validate_resolved_ip("fc00::1") &&
                !secret::validate_resolved_ip("fe80::1") &&
                !secret::validate_resolved_ip("::ffff:169.254.169.254"), "");
}

// Intentionally leaky early-exit compare used as Tier-3 negative control!
fn leaky_eq_neg_ctrl(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in 0..a.len {
        if a[i] != b[i] { return false; }
    }
    return true;
}

#align(64)
struct AlignedKey64 {
    b: u8[64] = [0x5a; 64],
}

var g_dudect_sink: u64 = 0;
var g_key_ref = AlignedKey64 {};
var g_key_c0  = AlignedKey64 {};
var g_key_c1  = AlignedKey64 {};
var g_big_ref: u8[4096] = [0x33; 4096];
var g_big_c0:  u8[4096] = [0x33; 4096];
var g_big_c1:  u8[4096] = [0x33; 4096];

fn dudect_ct_c0() { if crypto::ct_eq(g_key_ref.b[..], g_key_c0.b[..]) { g_dudect_sink += 1; } }
fn dudect_ct_c1() { if crypto::ct_eq(g_key_ref.b[..], g_key_c1.b[..]) { g_dudect_sink += 1; } }
fn dudect_lk_c0() { if leaky_eq_neg_ctrl(g_big_ref[..], g_big_c0[..]) { g_dudect_sink += 1; } }
fn dudect_lk_c1() { if leaky_eq_neg_ctrl(g_big_ref[..], g_big_c1[..]) { g_dudect_sink += 1; } }

fn check_three_tier_ct(t: test::Suite&, gbin: const u8[:], wdir: const u8[:]) {
    // Tier 1: compiler barriers + Z3 + secure_zero + hardened eqs
    test::check(t, "ct_mask_select_basic",
                ct_mask(true) == 0xffffffffffffffff &&
                ct_mask(false) == 0 &&
                ct_select(true, 111 as u64, 222 as u64) == 111 &&
                ct_select(false, 111 as u64, 222 as u64) == 222 &&
                ct_min_u64(99, 42) == 42, "");
    let lo = ct_min_via_cswap(500, 12);
    test::check(t, "ct_cswap_z3_ordered", lo == 12, "");

    var wipe_buf: u8[32] = [0xaa; 32];
    secure_zero(wipe_buf[..]);
    var wiped = true;
    for b in wipe_buf { if b != 0 { wiped = false; } }
    test::check(t, "secure_zero_wipes_bytes", wiped, "");

    let h1 = blake3::hash("abc");
    let h2 = blake3::hash("abc");
    let h3 = blake3::hash("abd");
    test::check(t, "hardened_ct_eq_digest_eq",
                crypto::ct_eq("hello", "hello") && !crypto::ct_eq("hello", "hellx") &&
                blake3::digest_eq(h1, h2) && !blake3::digest_eq(h1, h3), "");

    // Tier 2: Exhaustive bit-parallel Zero-One Principle proof across all 65,536 boolean 16-vectors!
    test::check(t, "ct_sort16_zero_one_all_65536_proof", ct_sort::verify_sort16_zero_one(), "");

    var a16: u64[16] = [15, 3, 12, 0, 9, 14, 1, 7, 11, 2, 13, 6, 8, 4, 10, 5];
    ct_sort::ct_sort16_u64(a16);
    var s16_ok = true;
    for i in 0..16 { if a16[i] != (i as u64) { s16_ok = false; } }
    test::check(t, "ct_sort16_permutation", s16_ok, "");

    // Differential parity of `ct_sort_u64`/`i64`/`u32` across awkward lengths vs `std::sort`
    let sizes: i64[11] = [0, 1, 2, 3, 5, 7, 8, 15, 17, 33, 65];
    var rng: u64 = 0x123456789abcdef1;
    var sort_parity = true;
    for sz in sizes {
        var u_ct: u64[>..] = [];
        var u_ref: u64[>..] = [];
        var i_ct: i64[>..] = [];
        var i_ref: i64[>..] = [];
        var d_ct: u32[>..] = [];
        var d_ref: u32[>..] = [];
        for _ in 0..sz {
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            u_ct.push(rng); u_ref.push(rng);
            let sv = rng as i64;
            i_ct.push(sv); i_ref.push(sv);
            let dv = (rng & 0xffffffff) as! u32;
            d_ct.push(dv); d_ref.push(dv);
        }
        ct_sort::ct_sort_u64(u_ct[..]); sort(u_ref[..]);
        ct_sort::ct_sort_i64(i_ct[..]); sort(i_ref[..]);
        ct_sort::ct_sort_u32(d_ct[..]); sort(d_ref[..]);
        for k in 0..sz {
            if u_ct[k] != u_ref[k] || i_ct[k] != i_ref[k] || d_ct[k] != d_ref[k] { sort_parity = false; }
        }
    }
    test::check(t, "ct_sort_differential_parity_vs_std_sort", sort_parity, "");

    // Exhaustive `ct_compact_u64` across all 2^8 = 256 keep masks + topk
    var compact_ok = true;
    for mask in 0..256 {
        var vals: u64[8] = [10, 20, 30, 40, 50, 60, 70, 80];
        var keep: u8[8] = [0; 8];
        var exp: u64[>..] = [];
        for b in 0..8 {
            if ((mask >> b) & 1) != 0 {
                keep[b] = 1;
                exp.push(vals[b]);
            }
        }
        let got_n = ct_sort::ct_compact_u64(vals[..], keep[..]);
        if got_n != exp.len { compact_ok = false; break; }
        for k in 0..got_n { if vals[k] != exp[k] { compact_ok = false; break; } }
        if !compact_ok { break; }
    }
    test::check(t, "ct_compact_u64_exhaustive_256", compact_ok, "");

    var tk: u64[8] = [5, 90, 12, 44, 99, 3, 77, 18];
    ct_sort::ct_topk_u64(tk[..], 3);
    test::check(t, "ct_topk_u64_top3", tk[0] == 99 && tk[1] == 90 && tk[2] == 77, "");

    // Tier 2 AST check: `checks::constant_time()` rejects `std::sort` on `#secret` AND `if` in `@constant_time("strict")`
    var bad_ct1: u8[>..] = [];
    fs::join(bad_ct1, wdir, "bad_ct_sort.goose");
    assert(write_file(bad_ct1[..], str(
        "import std, checks;\n",
        "#check #run checks::constant_time();\n",
        "#secret struct Witness { v: u64 = 0 }\n",
        "fn leak(w: Witness, xs: u64[:]) { let _ = w.v; sort(xs); }\n",
        "fn main() { var a: u64[2] = [2, 1]; leak(Witness {}, a[..]); }\n")));
    var o1: u8[>..] = []; var e1: u8[>..] = [];
    let av1: (const u8[:])[] = [gbin, "check", bad_ct1[..]];
    let rc1 = proc::run_args(av1, o1, e1);
    test::check(t, "checks_ct_rejects_sort_on_secret",
                rc1 != 0 && find_bytes(e1[..], "non-constant-time") >= 0, str("rc=", rc1, " err=", e1));

    var bad_ct2: u8[>..] = [];
    fs::join(bad_ct2, wdir, "bad_ct_strict_if.goose");
    assert(write_file(bad_ct2[..], str(
        "import std, checks;\n",
        "#check #run checks::constant_time();\n",
        "@constant_time(\"strict\")\n",
        "pure fn bad_fn(a: u64, b: u64) -> u64 { if a > b { return a; } return b; }\n",
        "fn main() { print(bad_fn(1, 2)); }\n")));
    var o2: u8[>..] = []; var e2: u8[>..] = [];
    let av2: (const u8[:])[] = [gbin, "check", bad_ct2[..]];
    let rc2 = proc::run_args(av2, o2, e2);
    test::check(t, "checks_ct_rejects_strict_if",
                rc2 != 0 && find_bytes(e2[..], "contains an `if` branch") >= 0, str("rc=", rc2, " err=", e2));

    var bad_ct3: u8[>..] = [];
    fs::join(bad_ct3, wdir, "bad_ct_imported_secret_bsearch.goose");
    assert(write_file(bad_ct3[..], str(
        "import std, secret, checks;\n",
        "#check #run checks::constant_time();\n",
        "type SecAlias = secret::SecretBytes;\n",
        "fn leak_imp(s: const SecAlias&, xs: u64[:]) { let _ = secret::len(s); sort(xs); }\n",
        "fn main() { let s, _ = secret::from_bytes(\"k\"); defer secret::zeroize(s); var a: u64[2] = [2, 1]; leak_imp(s, a[..]); }\n")));
    var o3: u8[>..] = []; var e3: u8[>..] = [];
    let av3: (const u8[:])[] = [gbin, "check", bad_ct3[..]];
    let rc3 = proc::run_args(av3, o3, e3);
    test::check(t, "checks_ct_rejects_sort_on_imported_secret_alias",
                rc3 != 0 && find_bytes(e3[..], "non-constant-time") >= 0, str("rc=", rc3, " err=", e3));

    // Tier 3a: Live `goose asm --ct=strict` & `--ct=loop` (PASS on CT, FAIL on leaky early-exit & pre-loop diamond!)
    var asm_src: u8[>..] = [];
    fs::join(asm_src, wdir, "asm_ct_probe.goose");
    assert(write_file(asm_src[..], str(
        "import std, crypto, blake3, ct_sort;\n",
        "@constant_time(\"strict\")\n",
        "export fn probe_sort16(a: u64[16]&) { ct_sort::ct_sort16_u64(a); }\n",
        "@constant_time\n",
        "export fn probe_ct_eq(a: const u8[256]&, b: const u8[256]&, n: i64) -> bool {\n",
        "    let m = if n < 8 { 8 } else if n > 256 { 256 } else { n };\n",
        "    return crypto::ct_eq(a[..m], b[..m]);\n",
        "}\n",
        "export fn probe_leaky_eq(a: const u8[256]&, b: const u8[256]&, n: i64) -> bool {\n",
        "    let m = if n < 0 { 0 } else if n > 256 { 256 } else { n };\n",
        "    for i in 0..m { if a[i] != b[i] { return false; } }\n",
        "    return true;\n",
        "}\n",
        "fn main() {\n",
        "    var a: u64[16] = [15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0];\n",
        "    probe_sort16(a);\n",
        "    let x0: u8[256] = [1; 256];\n",
        "    let x1: u8[256] = [2; 256];\n",
        "    let x = probe_ct_eq(x0, x1, 64);\n",
        "    let y = probe_leaky_eq(x0, x1, 64);\n",
        "    print(a[0], x, y);\n",
        "}\n")));
    var ao1: u8[>..] = []; var ae1: u8[>..] = [];
    let av_s: (const u8[:])[] = [gbin, "asm", "--ct=strict", asm_src[..], "probe_sort16"];
    let rc_s = proc::run_args(av_s, ao1, ae1);
    test::check(t, "goose_asm_ct_strict_pass_sort16",
                rc_s == 0 && find_bytes(ao1[..], "PASS") >= 0, str("rc=", rc_s, " out=", ao1, " err=", ae1));

    var ao2: u8[>..] = []; var ae2: u8[>..] = [];
    let av_l: (const u8[:])[] = [gbin, "asm", "--ct=loop", asm_src[..], "probe_ct_eq"];
    let rc_l = proc::run_args(av_l, ao2, ae2);
    test::check(t, "goose_asm_ct_loop_pass_ct_eq",
                rc_l == 0 && find_bytes(ao2[..], "PASS") >= 0, str("rc=", rc_l, " out=", ao2, " err=", ae2));

    var ao3: u8[>..] = []; var ae3: u8[>..] = [];
    let av_bad: (const u8[:])[] = [gbin, "asm", "--ct=strict", asm_src[..], "probe_leaky_eq"];
    let rc_bad = proc::run_args(av_bad, ao3, ae3);
    test::check(t, "goose_asm_ct_strict_rejects_leaky_eq",
                rc_bad != 0 && find_bytes(ae3[..], "FAIL") >= 0, str("rc=", rc_bad, " err=", ae3));

    var ao4: u8[>..] = []; var ae4: u8[>..] = [];
    let av_badl: (const u8[:])[] = [gbin, "asm", "--ct=loop", asm_src[..], "probe_leaky_eq"];
    let rc_badl = proc::run_args(av_badl, ao4, ae4);
    test::check(t, "goose_asm_ct_loop_rejects_leaky_eq",
                rc_badl != 0 && find_bytes(ae4[..], "FAIL") >= 0, str("rc=", rc_badl, " err=", ae4));

    // Tier 3b: Silicon `prof::dudect_t_stat` — PASS on `crypto::ct_eq`, FAIL on negative control!
    // Plus zero-variance distinct-means unit check on `dudect_welch_t`.
    let z0: f64[12] = [100.0; 12];
    let z1: f64[12] = [500.0; 12];
    test::check(t, "dudect_welch_zero_var_distinct_means",
                abs_f64(prof::dudect_welch_t(z0[..], z1[..], 0.0)) > 1e8, "");

    g_key_c0.b[0] = 0x00;
    g_key_c1.b[63] = 0x00;
    let res_ct = prof::dudect_t_stat(3000, 300, dudect_ct_c0, dudect_ct_c1);
    test::check(t, "dudect_ct_eq_passes", !res_ct.leaked_ci,
                str("max_t=", res_ct.max_abs_t, " p=", res_ct.p_value));

    g_big_c0[0] = 0x77;    // exits at byte 0
    g_big_c1[4095] = 0x77; // scans 4096 bytes
    let res_leak = prof::dudect_t_stat(2000, 200, dudect_lk_c0, dudect_lk_c1);
    test::check(t, "dudect_neg_control_catches_leak", res_leak.leaked_ci && res_leak.max_abs_t > 10.0,
                str("max_t=", res_leak.max_abs_t, " p=", res_leak.p_value, " sink=", g_dudect_sink));
}

fn check_math_prob(t: test::Suite&) {
    test::check(t, "math_erf_0", abs_f64(erf(0.0)) < 1e-15, "");
    test::check(t, "math_erf_0_25", abs_f64(erf(0.25) - 0.2763263901682369) < 1e-13, str(erf(0.25)));
    test::check(t, "math_erf_1_0", abs_f64(erf(1.0) - 0.8427007929497149) < 1e-13, str(erf(1.0)));
    test::check(t, "math_erf_neg_1_5", abs_f64(erf(-1.5) + 0.9661051464753107) < 1e-13, str(erf(-1.5)));
    test::check(t, "math_erfc_3_0", abs_f64(erfc(3.0) - 2.209049699858544e-5) < 1e-16, str(erfc(3.0)));
    test::check(t, "math_erfcx_5_0", abs_f64(erfcx(5.0) - 0.11070463773306864) < 1e-14, str(erfcx(5.0)));
    test::check(t, "math_erfcx_20_0", abs_f64(erfcx(20.0) - 0.02817434874108998) < 1e-13, str(erfcx(20.0)));
    test::check(t, "math_lgamma_5", abs_f64(lgamma(5.0) - log(24.0)) < 1e-12, str(lgamma(5.0)));
    test::check(t, "math_lgamma_half", abs_f64(lgamma(0.5) - 0.5 * log(PI)) < 1e-12, str(lgamma(0.5)));
    test::check(t, "math_lgamma_neg_half", abs_f64(lgamma(-0.5) - log(2.0 * sqrt(PI))) < 1e-12, str(lgamma(-0.5)));
    test::check(t, "math_erfinv_roundtrip",
                abs_f64(erf(erfinv(0.75)) - 0.75) < 1e-13 &&
                abs_f64(erf(erfinv(-0.99)) + 0.99) < 1e-13, str(erfinv(0.75)));
    test::check(t, "math_norm_pdf_0", abs_f64(norm_pdf(0.0) - 0.3989422804014327) < 1e-14, "");
    test::check(t, "math_norm_cdf_1_96", abs_f64(norm_cdf(1.959963984540054) - 0.975) < 1e-12, "");
    test::check(t, "math_norm_ppf_0_975", abs_f64(norm_ppf(0.975) - 1.959963984540054) < 1e-11, str(norm_ppf(0.975)));
    // Deep-tail `log_ndtr(-50.0)` = -1254.8313611394199 (zero underflow, bit-exact!)
    let ln50 = log_ndtr(-50.0);
    test::check(t, "math_log_ndtr_deep_tail_neg50",
                ln50 == ln50 && abs_f64(ln50 - (-1254.8313611394199)) < 1e-12, str("got=", ln50));
    test::check(t, "math_lgamma_inf", lgamma(INF) == INF, str(lgamma(INF)));
    test::check(t, "math_norm_ppf_deep_tail_1e_20",
                abs_f64(norm_ppf(1e-20) - (-9.262340089798408)) < 1e-11, str(norm_ppf(1e-20)));
    test::check(t, "math_log_ndtr_0", abs_f64(log_ndtr(0.0) - log(0.5)) < 1e-14, "");
    test::check(t, "math_log_ndtr_pos8", abs_f64(log_ndtr(8.0) - (-6.220960574271785e-16)) < 1e-15, str(log_ndtr(8.0)));
}

fn main() {
    var t = test::Suite {};
    let gbin = goose_bin_path();
    let wdir = ".work/p37a1_verify";
    let _ = fs::make_dirs(wdir);

    check_ergonomics(t, gbin[..], wdir);
    check_tls_crypto(t, gbin[..], wdir);
    check_secret_and_ssrf(t, gbin[..], wdir);
    check_three_tier_ct(t, gbin[..], wdir);
    check_math_prob(t);

    if test::finish(t, "phase37a_track1_verify") != 0 { exit(1); }
}
