// Stage 53C (`53C-HYDRO-SECRET-HARDEN`): Libhydrogen2 Secret Hygiene, BLAKE3 XOF,
// GFE2 BLAKE3-SIV-ChaCha20 (CMT-4 + NMR + O(1) Probe), Purpose-Tagged Sealed KeyRing,
// Master-Key Rotatable pwhash, Barrier-First CT & FIPS 203 ML-KEM-768 Verification.
import std, os, blake3, crypto, secret, web_rt, prof, test;
import gfork_cluster.ml_kem768;

extern fn runtime_clmul64_sw(a: u64, b: u64) -> u64 = "gs_clmul64_sw";

pure fn ref_clmul64(a: u64, b: u64) -> u64 {
    var r: u64 = 0;
    for i in 0..64 {
        if ((b >> (i as u64)) & 1) != 0 {
            r ^= a << (i as u64);
        }
    }
    return r;
}

fn hex_to_bytes(hex: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if (hex.len & 1) != 0 { return false; }
    for i in 0..(hex.len / 2) {
        let hi = ascii::hex_value(hex[i * 2]);
        let lo = ascii::hex_value(hex[i * 2 + 1]);
        if hi < 0 || lo < 0 { return false; }
        out.push(((hi << 4) | lo) as! u8);
    }
    return true;
}

fn build_legacy_gfe1(kid: u32, key32: const u8[:], aad: const u8[:], plain: const u8[:], out: u8[>..]&) -> bool {
    let salt16: u8[16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let nonce12: u8[12] = [21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32];
    var info: u8[24] = [0; 24];
    info[0] = 'g'; info[1] = 'f'; info[2] = 'e'; info[3] = '1';
    store_le32(info[..], 4, kid);
    info[8..24].copy_from(salt16[..]);
    var subkey: u8[>..] = [];
    if !crypto::hkdf_sha256(salt16[..], key32, info[..], 32, subkey) || subkey.len != 32 { return false; }
    var hdr: u8[36] = [0; 36];
    hdr[0] = 'G'; hdr[1] = 'F'; hdr[2] = 'E'; hdr[3] = '1';
    store_le32(hdr[..], 4, kid);
    hdr[8..24].copy_from(salt16[..]);
    hdr[24..36].copy_from(nonce12[..]);
    var full_aad: u8[>..] = [];
    full_aad.append(hdr[..]);
    full_aad.append(aad);
    out.clear();
    out.append(hdr[..]);
    return crypto::chacha20_poly1305_seal(subkey[..], nonce12[..], full_aad[..], plain, out);
}

fn test_1_blake3_xof_and_digest_eq(t: test::Suite&) {
    // Official BLAKE3 v1.0 XOF vector for empty input "" (first 131 bytes):
    let empty_xof_hex: const u8[:] = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262e00f03e7b69af26b7faaf09fcd333050338ddfe085b8cc869ca98b206c08243a26f5487789e8f660afe6c99ef9e0c52b92e7393024a80459cf91f476f9ffdbda7001c22e159b402631f277ca96f2defdf1078282314e763699a31c5363165421cce14d";
    var exp_empty: u8[>..] = [];
    assert(hex_to_bytes(empty_xof_hex, exp_empty) && exp_empty.len == 131);
    var got_empty: u8[131] = [0; 131];
    blake3::xof("", got_empty[..]);
    test::check(t, "1a_blake3_xof_empty_official_131b", got_empty[..] == exp_empty[..], "empty XOF vector mismatch");

    // Prefix parity against `blake3::hash` across single-block, single-chunk, and multi-chunk boundaries.
    let sizes: i64[10] = [0, 1, 63, 64, 65, 1024, 1025, 2048, 2049, 8192];
    var all_match = true;
    for si in 0..10 {
        let n = sizes[si];
        var buf: u8[>..] = [];
        buf.resize(n, 0);
        for i in 0..n { buf[i] = (i % 251) as! u8; }
        let h32 = blake3::hash(buf[..]);
        var x192: u8[192] = [0; 192];
        blake3::xof(buf[..], x192[..]);
        if x192[0..32] != h32[..] { all_match = false; }
        if x192[0..64] == x192[64..128] || x192[64..128] == x192[128..192] { all_match = false; }
        // Streaming chunked Hasher XOF must equal one-shot XOF byte-for-byte.
        var hs = blake3::Hasher {};
        blake3::init(hs);
        var pos: i64 = 0;
        while pos < n {
            let step = min(137, n - pos);
            blake3::update(hs, buf[pos..pos + step]);
            pos += step;
        }
        var xs192: u8[192] = [0; 192];
        blake3::finalize_xof(hs, xs192[..]);
        if xs192[..] != x192[..] { all_match = false; }
    }
    test::check(t, "1b_blake3_xof_multichunk_and_streaming_parity", all_match, "XOF prefix/streaming mismatch");

    // Keyed XOF & Derive-Key XOF 32B prefix parity + non-repeating blocks.
    let key32: u8[32] = [0x5A; 32];
    let kh = blake3::keyed_hash(key32, "keyed-xof-payload");
    var kx: u8[96] = [0; 96];
    blake3::keyed_xof(key32, "keyed-xof-payload", kx[..]);
    let dk = blake3::derive_key("gfork.test.ctx", "material");
    var dx: u8[96] = [0; 96];
    blake3::derive_key_xof("gfork.test.ctx", "material", dx[..]);
    var kh_flip = kh;
    kh_flip[31] ^= 0x01;
    test::check(t, "1c_blake3_keyed_derive_xof_and_digest_eq",
        kx[0..32] == kh[..] && dx[0..32] == dk[..] &&
        kx[0..32] != kx[32..64] && kx[32..64] != kx[64..96] &&
        blake3::digest_eq(kh, kh) && !blake3::digest_eq(kh, kh_flip),
        "keyed/derive XOF or digest_eq failed");
}

fn test_2_keyring_gfe2_cmt4_nmr_probe(t: test::Suite&) {
    var kr_env = secret::keyring_new(secret::KEY_ENVELOPE, "envctx01");
    var kr_env_other_ctx = secret::keyring_new(secret::KEY_ENVELOPE, "envctx02");
    var kr_pw = secret::keyring_new(secret::KEY_PWHASH, "envctx01");
    var kr_sess = secret::keyring_new(secret::KEY_SESSION, "envctx01");
    defer {
        secret::keyring_zeroize(kr_env);
        secret::keyring_zeroize(kr_env_other_ctx);
        secret::keyring_zeroize(kr_pw);
        secret::keyring_zeroize(kr_sess);
    }

    let k1: u8[32] = [0x11; 32];
    let k2: u8[32] = [0x22; 32];
    assert(secret::keyring_add(kr_env, 1, k1[..], true));
    assert(secret::keyring_add(kr_env_other_ctx, 1, k1[..], true));
    assert(secret::keyring_add(kr_pw, 1, k1[..], true));
    assert(secret::keyring_add(kr_sess, 1, k1[..], true));

    // 2a. GFE2 seal + O(1) probe + open + header magic verification.
    var env1: u8[>..] = [];
    assert(secret::envelope_seal(kr_env, "aad:tenant=1", "top-secret-gfe2-payload", env1));
    let pkid, pok = secret::envelope_probe(kr_env, env1[..]);
    var pt1: u8[>..] = [];
    let okid, ook = secret::envelope_open(kr_env, "aad:tenant=1", env1[..], pt1);
    test::check(t, "2a_gfe2_seal_probe_open",
        env1.len == secret::GFE2_OVERHEAD + 23 && env1[0..4] == "GFE2" &&
        pok && pkid == 1 && ook && okid == 1 && pt1[..] == "top-secret-gfe2-payload",
        "GFE2 seal/probe/open failed");

    // 2b. Purpose isolation + 8B context domain separation (CMT-4).
    var bad_out: u8[>..] = [];
    let ok_pw_seal = secret::envelope_seal(kr_pw, "aad", "x", bad_out);
    let ok_sess_seal = secret::envelope_seal(kr_sess, "aad", "x", bad_out);
    let _, ok_pw_probe = secret::envelope_probe(kr_pw, env1[..]);
    let _, ok_ctx_probe = secret::envelope_probe(kr_env_other_ctx, env1[..]);
    let _, ok_pw_open = secret::envelope_open(kr_pw, "aad:tenant=1", env1[..], bad_out);
    let _, ok_ctx_open = secret::envelope_open(kr_env_other_ctx, "aad:tenant=1", env1[..], bad_out);
    // Fail-closed on invalid purpose (0, 4) or overlong context (>8 bytes — prevents silent truncation collisions).
    var kr_bad_purp = secret::keyring_new(0, "envctx01");
    var kr_bad_purp2 = secret::keyring_new(4, "envctx01");
    var kr_long_ctx = secret::keyring_new(secret::KEY_ENVELOPE, "tenant-prod-a");
    let bad_new_ok = secret::keyring_purpose(kr_bad_purp) == 0 &&
                     secret::keyring_purpose(kr_bad_purp2) == 0 &&
                     secret::keyring_purpose(kr_long_ctx) == 0 &&
                     !secret::keyring_add(kr_long_ctx, 1, k1[..], true) &&
                     !secret::envelope_seal(kr_long_ctx, "aad", "x", bad_out);
    test::check(t, "2b_purpose_and_context_isolation",
        !ok_pw_seal && !ok_sess_seal && !ok_pw_probe && !ok_ctx_probe && !ok_pw_open && !ok_ctx_open && bad_new_ok,
        "purpose or context isolation bypassed");

    // 2c. Tamper matrix: flip 1 bit in magic, kid, purpose, flags, nonce16, siv_tag, probe16, ct, & wrong AAD.
    let flip_pos: i64[8] = [0, 4, 8, 9, 10, 26, 58, 74];
    var all_rejected = true;
    for fi in 0..8 {
        var tam: u8[>..] = [];
        tam.append(env1[..]);
        tam[flip_pos[fi]] ^= 0x01;
        var out_t: u8[>..] = [];
        out_t.append("keep");
        let _, ok_t = secret::envelope_open(kr_env, "aad:tenant=1", tam[..], out_t);
        if ok_t || out_t[..] != "keep" { all_rejected = false; }
        // First 7 positions (header + siv_tag + probe16) MUST also be rejected in O(1) by envelope_probe!
        if fi < 7 {
            let _, ok_pt = secret::envelope_probe(kr_env, tam[..]);
            if ok_pt { all_rejected = false; }
        }
    }
    var out_aad: u8[>..] = [];
    let _, ok_aad = secret::envelope_open(kr_env, "aad:tenant=2", env1[..], out_aad);
    if ok_aad || out_aad.len != 0 { all_rejected = false; }
    test::check(t, "2c_gfe2_tamper_and_o1_probe_reject", all_rejected, "GFE2 tamper check missed a mutation");

    // 2d. Nonce-Misuse Resistance (NMR): same nonce16 + different plaintexts => distinct keystreams!
    let fixed_nonce: u8[16] = [0xAA; 16];
    var nmr_a: u8[>..] = [];
    var nmr_b: u8[>..] = [];
    var nmr_a2: u8[>..] = [];
    assert(secret::envelope_seal_nonce16(kr_env, fixed_nonce[..], "aad", "SAME_PREFIX_1111", nmr_a));
    assert(secret::envelope_seal_nonce16(kr_env, fixed_nonce[..], "aad", "SAME_PREFIX_2222", nmr_b));
    assert(secret::envelope_seal_nonce16(kr_env, fixed_nonce[..], "aad", "SAME_PREFIX_1111", nmr_a2));
    let ct_a = nmr_a[secret::GFE2_OVERHEAD..];
    let ct_b = nmr_b[secret::GFE2_OVERHEAD..];
    test::check(t, "2d_gfe2_siv_nonce_misuse_resistance",
        nmr_a[..] == nmr_a2[..] &&
        nmr_a[26..58] != nmr_b[26..58] &&
        ct_a[0..12] != ct_b[0..12],
        "GFE2 SIV leaked common prefix under repeated nonce");

    // 2e. Rotation + oldest-retired eviction + legacy GFE1 backward compatibility.
    var gfe1_blob: u8[>..] = [];
    assert(build_legacy_gfe1(1, k1[..], "leg:aad", "legacy-gfe1-data", gfe1_blob));
    var gfe1_pt: u8[>..] = [];
    let g1_kid, g1_ok = secret::envelope_open(kr_env, "leg:aad", gfe1_blob[..], gfe1_pt);
    let _, g1_pw_ok = secret::envelope_open(kr_pw, "leg:aad", gfe1_blob[..], gfe1_pt);
    assert(secret::keyring_add(kr_env, 2, k2[..], true));
    var env2: u8[>..] = [];
    assert(secret::envelope_seal(kr_env, "aad:2", "after-rot", env2));
    var pt2: u8[>..] = [];
    let r2_kid, r2_ok = secret::envelope_open(kr_env, "aad:2", env2[..], pt2);
    test::check(t, "2e_gfe1_compat_and_rotation",
        g1_ok && g1_kid == 1 && gfe1_pt[..] == "legacy-gfe1-data" && !g1_pw_ok &&
        r2_ok && r2_kid == 2 && pt2[..] == "after-rot" && secret::keyring_active_kid(kr_env) == 2,
        "GFE1 compat or key rotation failed");
}

fn test_3_pwhash_master_key_rotation_and_web_rt(t: test::Suite&) {
    var kr_pw = secret::keyring_new(secret::KEY_PWHASH, "pwstore1");
    var kr_env = secret::keyring_new(secret::KEY_ENVELOPE, "pwstore1");
    defer { secret::keyring_zeroize(kr_pw); secret::keyring_zeroize(kr_env); }
    let mk1: u8[32] = [0x31; 32];
    let mk2: u8[32] = [0x32; 32];
    assert(secret::keyring_add(kr_pw, 1, mk1[..], true));
    assert(secret::keyring_add(kr_env, 1, mk1[..], true));

    // Reject wrong purpose, empty keyring (fast fail), & low rounds.
    var kr_empty_pw = secret::keyring_new(secret::KEY_PWHASH, "pwempty1");
    var bad: u8[>..] = [];
    let ok_wrong_purp = secret::pwhash_create(kr_env, "hunter2", bad, 100000);
    let ok_empty_kr = secret::pwhash_create(kr_empty_pw, "hunter2", bad, 100000);
    let ok_low_rounds = secret::pwhash_create(kr_pw, "hunter2", bad, 5000);
    let ok_high_rounds = secret::pwhash_create(kr_pw, "hunter2", bad, 5000001);

    var rec1: u8[>..] = [];
    assert(secret::pwhash_create(kr_pw, "correct-horse-battery-staple", rec1, 100000));
    let k_ok, v_ok = secret::pwhash_verify(kr_pw, "correct-horse-battery-staple", rec1[..]);
    let _, v_wrong = secret::pwhash_verify(kr_pw, "wrong-password", rec1[..]);
    let _, v_wrong_purp = secret::pwhash_verify(kr_env, "correct-horse-battery-staple", rec1[..]);
    // Stored blob MUST be GFE2-encrypted (no plaintext "$pbkdf2-sha256$" leaked in DB!).
    let no_plain_phc = find(rec1[..], "$pbkdf2-sha256$") < 0 && rec1[0..4] == "GFE2";

    // Offline master-key rotation WITHOUT user password!
    assert(secret::keyring_add(kr_pw, 2, mk2[..], true));
    var rec2: u8[>..] = [];
    assert(secret::pwhash_reencrypt(kr_pw, rec1[..], rec2));
    // Evict kid=1 by filling 4 more keys (3, 4, 5, 6), keeping kid=2!
    for rk in 3..7 {
        let mkx: u8[32] = [(0x30 + rk) as! u8; 32];
        assert(secret::keyring_add(kr_pw, rk as! u32, mkx[..], false));
    }
    let k2_ok, v2_ok = secret::pwhash_verify(kr_pw, "correct-horse-battery-staple", rec2[..]);
    let _, v1_evicted = secret::pwhash_verify(kr_pw, "correct-horse-battery-staple", rec1[..]);

    // Verify `web_rt::pwhash_create` / `web_rt::pwhash_verify` wrapper.
    var ctx = web_rt::Ctx {};
    let wrec, wok = web_rt::pwhash_create(ctx, kr_pw, "web-user-pw-42", 100000);
    let wkid, wver = web_rt::pwhash_verify(kr_pw, "web-user-pw-42", wrec);
    let _, wbad = web_rt::pwhash_verify(kr_pw, "web-user-pw-99", wrec);

    test::check(t, "3a_pwhash_encrypted_offline_rotation_and_web_rt",
        !ok_wrong_purp && !ok_empty_kr && !ok_low_rounds && !ok_high_rounds &&
        v_ok && k_ok == 1 && !v_wrong && !v_wrong_purp && no_plain_phc &&
        v2_ok && k2_ok == 2 && !v1_evicted &&
        wok && wver && wkid == 2 && !wbad,
        "pwhash create/verify/reencrypt or web_rt wrapper failed");
}

fn test_4_barrier_ct_crypto_and_clmul64_sw(t: test::Suite&) {
    // 4a. `crypto::ct_eq` across short (<8) and SWAR (>=8) lengths with single-bit diffs.
    var ct_ok = crypto::ct_eq("", "") && !crypto::ct_eq("", "a");
    for n in 1..20 {
        var a: u8[>..] = []; var b: u8[>..] = [];
        a.resize(n, 0x55); b.resize(n, 0x55);
        if !crypto::ct_eq(a[..], b[..]) { ct_ok = false; }
        b[0] ^= 0x01;
        if crypto::ct_eq(a[..], b[..]) { ct_ok = false; }
        b[0] ^= 0x01;
        b[n - 1] ^= 0x80;
        if crypto::ct_eq(a[..], b[..]) { ct_ok = false; }
    }
    // 4b. `secret::eq` over content and length.
    let s1, ok1 = secret::from_bytes("secret-val-123");
    let s2, ok2 = secret::from_bytes("secret-val-123");
    let s3, ok3 = secret::from_bytes("secret-val-124");
    let s4, ok4 = secret::from_bytes("secret-val-123\0");
    let seq_ok = ok1 && ok2 && ok3 && ok4 &&
                 secret::eq(s1, s2) && !secret::eq(s1, s3) && !secret::eq(s1, s4);
    secret::zeroize(s1); secret::zeroize(s2); secret::zeroize(s3); secret::zeroize(s4);

    // 4c. RFC 8439 §2.5.2 Poly1305 test vector + HMAC-SHA256 RFC 4231 long-key vector.
    var pkey: u8[>..] = [];
    assert(hex_to_bytes("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", pkey));
    let ptag = crypto::poly1305_mac(pkey[..], "Cryptographic Forum Research Group");
    var pexp: u8[>..] = [];
    assert(hex_to_bytes("a8061dc1305136c6c22b8baf0c0127a9", pexp));
    // Long-key (>64B) HMAC-SHA256 RFC 4231 Test Case 6:
    let long_k: u8[131] = [0xAA; 131];
    let hk_long = crypto::hmac_sha256_key(long_k[..]);
    let hm_long = crypto::hmac_sha256_with_key(hk_long, "Test Using Larger Than Block-Size Key - Hash Key First");
    var hexp6: u8[>..] = [];
    assert(hex_to_bytes("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", hexp6));

    // 4d. Branchless `gs_clmul64_sw` parity across edge values + ~0ULL runtime & constant.
    let pairs_a: u64[6] = [0, 1, 0xFFFFFFFFFFFFFFFF, 0xDEADBEEFCAFEBABE, 0x8000000000000001, 0x0123456789ABCDEF];
    let pairs_b: u64[6] = [0, 1, 0xFFFFFFFFFFFFFFFF, 0x0123456789ABCDEF, 0xAAAAAAAAAAAAAAAA, 0xF0F0F0F00F0F0F0F];
    var clmul_ok = true;
    for i in 0..6 {
        for j in 0..6 {
            let a = pairs_a[i];
            let b = pairs_b[j];
            if runtime_clmul64_sw(a, b) != ref_clmul64(a, b) { clmul_ok = false; }
        }
    }
    if runtime_clmul64_sw(0x0123456789ABCDEF, 0xFFFFFFFFFFFFFFFF) != ref_clmul64(0x0123456789ABCDEF, 0xFFFFFFFFFFFFFFFF) {
        clmul_ok = false;
    }

    test::check(t, "4a_barrier_ct_eq_poly1305_hmac_clmul64",
        ct_ok && seq_ok && ptag[..] == pexp[..] && hm_long[..] == hexp6[..] && clmul_ok,
        "barrier CT or clmul64_sw verification failed");
}

fn test_5_mlkem768_fips203_ct_and_wycheproof(t: test::Suite&) {
    // 5a. Exhaustive 4096/4096 verification of branchless `byte_decode12_ct`.
    var dec_ok = true;
    var p = ml_kem768::Poly {};
    var buf384: u8[384] = [0; 384];
    for v in 0..4096 {
        // Test v in even slot (t0) and odd slot (t1) independently!
        for j in 0..384 { buf384[j] = 0; }
        buf384[0] = (v & 0xFF) as! u8;
        buf384[1] = ((v >> 8) & 0x0F) as! u8;
        let m0 = ml_kem768::byte_decode12_ct(buf384[..], p);
        let exp0: u64 = if v < 3329 { 0 } else { 0xFFFFFFFFFFFFFFFF };
        if m0 != exp0 || p.c[0] != v { dec_ok = false; }

        buf384[0] = 0;
        buf384[1] = ((v & 0x0F) << 4) as! u8;
        buf384[2] = ((v >> 4) & 0xFF) as! u8;
        let m1 = ml_kem768::byte_decode12_ct(buf384[..], p);
        if m1 != exp0 || p.c[1] != v { dec_ok = false; }
    }
    test::check(t, "5a_mlkem_byte_decode12_ct_exhaustive_4096", dec_ok, "byte_decode12_ct failed exhaustive 4096 check");

    // 5b. FIPS 203 §7.2 strict `ek` modulus validation (`>= 3329` MUST reject at any coefficient 0..767).
    var ek: u8[>..] = []; var dk: u8[>..] = [];
    let seed_zero: u8[64] = [0; 64];
    assert(ml_kem768::keygen_from_seed(seed_zero[..], ek, dk));
    var ek_mod_ok = ml_kem768::validate_ek(ek[..]) && !ml_kem768::validate_ek(ek[..1183]);
    let bad_vals: i64[3] = [3329, 3330, 4095];
    let bad_pos: i64[3] = [0, 192, 383]; // poly 0 start, poly 1 mid, poly 2 end (coeff 767)
    var ct_tmp: u8[>..] = []; var ss_tmp: u8[>..] = [];
    let m0: u8[32] = [0; 32];
    for bi in 0..3 {
        var ek_bad: u8[>..] = [];
        ek_bad.append(ek[..]);
        let v = bad_vals[bi];
        let p_idx = bad_pos[bi];
        let byte_off = p_idx * 3;
        if bi < 2 {
            ek_bad[byte_off] = (v & 0xFF) as! u8;
            ek_bad[byte_off + 1] = ((ek_bad[byte_off + 1] & 0xF0) | (((v >> 8) & 0x0F) as! u8));
        } else {
            ek_bad[byte_off + 1] = ((ek_bad[byte_off + 1] & 0x0F) | (((v & 0x0F) << 4) as! u8));
            ek_bad[byte_off + 2] = ((v >> 4) & 0xFF) as! u8;
        }
        if ml_kem768::validate_ek(ek_bad[..]) { ek_mod_ok = false; }
        if ml_kem768::encaps(ek_bad[..], m0[..], ct_tmp, ss_tmp) { ek_mod_ok = false; }
        // Also embed invalid ek into dk -> decaps must reject!
        var dk_bad: u8[>..] = [];
        dk_bad.append(dk[..]);
        dk_bad[1152..2336].copy_from(ek_bad[..]);
        ml_kem768::sha3_256(ek_bad[..], dk_bad[2336..2368]);
        assert(ml_kem768::encaps(ek[..], m0[..], ct_tmp, ss_tmp));
        var ss_bad_dk: u8[>..] = [];
        if ml_kem768::decaps(dk_bad[..], ct_tmp[..], ss_bad_dk) { ek_mod_ok = false; }
    }
    test::check(t, "5b_mlkem_fips203_ek_modulus_validation", ek_mod_ok, "FIPS 203 ek modulus validation failed");

    // 5c. Independent FIPS 203 ML-KEM-768 KATs (0x00 and 0xFF) + seed-form parity + CT implicit reject + Z3 range proofs.
    let kat_ek_hex: const u8[:][2] = [
        "07f81a8b0e266a3ee92d3a63cdae5cff921905544c9dd797a849e1d054180eca",
        "60e00b9acb3bfb391eb3493e6547715bfee49debcb272ec3629254d1f574fb8d",
    ];
    let kat_dk_hex: const u8[:][2] = [
        "b476cca5af51be72dd16e096491931b4c7c2236772d3a091d6cff0287e83c70b",
        "f9dec5faab2bf62212e6f3b4431576e562a8478f17717f735e3843a482b6b67a",
    ];
    let kat_ct_hex: const u8[:][2] = [
        "458a9896b26a4cba613b45288e09d89f688d69f181d4f11e3c486057fb3066ac",
        "98b93f375ed28821f0a510571f4b54365b0e00e7ebba58f574f2132599e78a8a",
    ];
    let kat_ss_hex: const u8[:][2] = [
        "b4d29cd55bab43e16554b74b9098cdfce583996c968bcd2cfd1ad9455e351fbf",
        "e8ee7d2cca02b283880f34d21c11224fc0460a04bfef571fa99df87ff4b104c8",
    ];
    var edge_ok = true;
    for mode in 0..2 {
        let fill: u8 = if mode == 0 { 0x00 } else { 0xFF };
        let seed64: u8[64] = [fill; 64];
        let m32: u8[32] = [fill; 32];
        var ek_s: u8[>..] = []; var dk_s: u8[>..] = [];
        var ct_s: u8[>..] = []; var ss_enc: u8[>..] = [];
        var ss_dec: u8[>..] = []; var ss_seed: u8[>..] = [];
        if !ml_kem768::keygen_from_seed(seed64[..], ek_s, dk_s) { edge_ok = false; }
        if !ml_kem768::encaps(ek_s[..], m32[..], ct_s, ss_enc) { edge_ok = false; }
        if !ml_kem768::decaps(dk_s[..], ct_s[..], ss_dec) { edge_ok = false; }
        if !ml_kem768::decaps_from_seed(seed64[..], ct_s[..], ss_seed) { edge_ok = false; }
        if ss_enc[..] != ss_dec[..] || ss_dec[..] != ss_seed[..] { edge_ok = false; }
        // Verify exact SHA3-256(ek), SHA3-256(dk), SHA3-256(ct), and shared secret against independent FIPS 203 reference!
        var h_ek: u8[32] = [0; 32]; var h_dk: u8[32] = [0; 32]; var h_ct: u8[32] = [0; 32];
        var exp_b: u8[>..] = [];
        ml_kem768::sha3_256(ek_s[..], h_ek[..]);
        ml_kem768::sha3_256(dk_s[..], h_dk[..]);
        ml_kem768::sha3_256(ct_s[..], h_ct[..]);
        if !hex_to_bytes(kat_ek_hex[mode], exp_b) || h_ek[..] != exp_b[..] { edge_ok = false; }
        if !hex_to_bytes(kat_dk_hex[mode], exp_b) || h_dk[..] != exp_b[..] { edge_ok = false; }
        if !hex_to_bytes(kat_ct_hex[mode], exp_b) || h_ct[..] != exp_b[..] { edge_ok = false; }
        if !hex_to_bytes(kat_ss_hex[mode], exp_b) || ss_enc[..] != exp_b[..] { edge_ok = false; }

        // Implicit rejection must match SHAKE256(z || ct_tampered) across bit flips at 0, 500, 1087!
        let flips: i64[3] = [0, 500, 1087];
        for fi in 0..3 {
            var ct_t: u8[>..] = [];
            ct_t.append(ct_s[..]);
            ct_t[flips[fi]] ^= 0x01;
            var ss_rej1: u8[>..] = []; var ss_rej2: u8[>..] = [];
            if !ml_kem768::decaps(dk_s[..], ct_t[..], ss_rej1) { edge_ok = false; }
            if !ml_kem768::decaps_from_seed(seed64[..], ct_t[..], ss_rej2) { edge_ok = false; }
            var rej_in: u8[1120] = [0; 1120];
            rej_in[0..32].copy_from(seed64[32..64]);
            rej_in[32..1120].copy_from(ct_t[..]);
            var exp_kbar: u8[32] = [0; 32];
            ml_kem768::shake256(rej_in[..], exp_kbar[..]);
            if ss_rej1[..] != exp_kbar[..] || ss_rej2[..] != exp_kbar[..] || ss_rej1[..] == ss_enc[..] {
                edge_ok = false;
            }
        }
        // Invalid lengths must fail closed.
        var ss_inv: u8[>..] = [];
        if ml_kem768::decaps(dk_s[..2399], ct_s[..], ss_inv) { edge_ok = false; }
        if ml_kem768::decaps(dk_s[..], ct_s[..1087], ss_inv) { edge_ok = false; }
        if ml_kem768::decaps_from_seed(seed64[..63], ct_s[..], ss_inv) { edge_ok = false; }
    }
    test::check(t, "5c_mlkem_seed_form_and_wycheproof_edge_vectors", edge_ok, "ML-KEM seed-form or Wycheproof edge failed");

    // 5d. Random API (`keygen_random` / `encaps_random`) + `#secret` typed wrappers (`SecretSeed64`/`DecapsKey`/`SharedSecret`).
    var ek_r1: u8[>..] = []; var dk_r1: u8[>..] = [];
    var ek_r2: u8[>..] = []; var dk_r2: u8[>..] = [];
    assert(ml_kem768::keygen_random(ek_r1, dk_r1));
    assert(ml_kem768::keygen_random(ek_r2, dk_r2));
    var ct_r1: u8[>..] = []; var ss_r1: u8[>..] = [];
    var ct_r2: u8[>..] = []; var ss_r2: u8[>..] = [];
    var ss_rd: u8[>..] = [];
    assert(ml_kem768::encaps_random(ek_r1[..], ct_r1, ss_r1));
    assert(ml_kem768::encaps_random(ek_r1[..], ct_r2, ss_r2));
    assert(ml_kem768::decaps(dk_r1[..], ct_r1[..], ss_rd));

    var sseed, ok_sr = ml_kem768::seed64_random();
    var ek_sec: u8[>..] = [];
    var dk_sec = ml_kem768::dk_new();
    var ss_sec1 = ml_kem768::ss_new();
    var ss_sec2 = ml_kem768::ss_new();
    var ct_sec: u8[>..] = []; var ss_sec_raw: u8[>..] = [];
    assert(ok_sr && ml_kem768::keygen_secret(sseed, ek_sec, dk_sec));
    assert(ml_kem768::encaps_random(ek_sec[..], ct_sec, ss_sec_raw));
    assert(ml_kem768::decaps_secret(dk_sec, ct_sec[..], ss_sec1));
    assert(ml_kem768::decaps_secret(dk_sec, ct_sec[..], ss_sec2));
    let sec_match = secret::declassify(ml_kem768::ss_eq(ss_sec1, ss_sec2)) &&
                    crypto::ct_eq(secret::declassify(ml_kem768::ss_expose(ss_sec1)), ss_sec_raw[..]);
    ml_kem768::seed64_zeroize(sseed);
    ml_kem768::dk_zeroize(dk_sec);
    ml_kem768::ss_zeroize(ss_sec1);
    ml_kem768::ss_zeroize(ss_sec2);

    test::check(t, "5d_mlkem_random_and_secret_typed_api",
        ek_r1[..] != ek_r2[..] && ct_r1[..] != ct_r2[..] && ss_r1[..] != ss_r2[..] &&
        ss_rd[..] == ss_r1[..] && sec_match,
        "ML-KEM random or #secret typed API failed");

    // 5e. Z3 range-proof helpers + Welch t-test (`dudect`) constant-time gate on `ml_kem768::decaps` (valid vs implicit-reject ct).
    let z3_ok = ml_kem768::prove_mont_range(0) == 0 &&
                ml_kem768::prove_barrett_range(3329) == 0 &&
                ml_kem768::prove_csubq_range(-1) == 3328 &&
                ml_kem768::prove_compress_d10_range(1664) < 1024 &&
                ml_kem768::prove_decompress_d10_range(512) <= 3329;
    var ct_bad: u8[>..] = [];
    ct_bad.append(ct_r1[..]);
    ct_bad[0] ^= 0xFF;
    var ss_dt: u8[>..] = [];
    var dt_sink: u64 = 0;
    let r_dt = prof::dudect_t_stat_cls(160, 20) { cls =>
        let _ = ml_kem768::decaps(dk_r1[..], if cls == 0 { ct_r1[..] } else { ct_bad[..] }, ss_dt);
        if ss_dt.len > 0 { dt_sink ^= ss_dt[0]; }
    };
    test::check(t, "5e_mlkem_z3_proofs_and_dudect_ct_decaps",
        z3_ok && dt_sink != 0xFFFFFFFFFFFFFFFF && !r_dt.leaked_ci,
        str("ML-KEM Z3 range proof or dudect decaps CT gate failed max_t=", r_dt.max_abs_t));
}

fn main() {
    var t = test::Suite {};
    test_1_blake3_xof_and_digest_eq(t);
    test_2_keyring_gfe2_cmt4_nmr_probe(t);
    test_3_pwhash_master_key_rotation_and_web_rt(t);
    test_4_barrier_ct_crypto_and_clmul64_sw(t);
    test_5_mlkem768_fips203_ct_and_wycheproof(t);
    let rc = test::finish(t, "phase53c_hydro_secret_verify");
    if rc != 0 { exit(rc); }
}
