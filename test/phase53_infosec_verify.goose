// Stage 53C (`53C-SEC-VERIFY`): InfoSec 98/2 Verification Fortress
// Covers:
//   (A) Silicon `prof::dudect_t_stat_cls` across 8 CT primitives + 1 leaky negative control
//   (B) Radix-2^64 Poly1305 RFC 8439 vectors + `abortfree` / `--claims-since` CT lock + aborting mutant
//   (C) Base64 RFC 4648 §3.5 Java4Shell + HashDoS seeded collision red-team
//   (D) WireLab `law::check_chunk_split_equiv` (HTTP/1.1, H2, WS, gfork_wire + mutant),
//       24-CVE conformance matrix, & PRESSURE/RECOVERY/READINESS triad
//   (E) Mach-O `LC_CODE_SIGNATURE` `CS_ADHOC` 4 KiB SHA-256 repair (single-page, cross-page, rejects)
//   (F) Zero-alloc `secret::scan_leak` + `is_forbidden_secret_filename` + live `gfork_tla::run_hygiene_checks`
//   (G) Formal `@spec` / TLA+ closure (`oidc_bff_flow`, `cert_admission_quorum`, `web_tenant_isolation`)
//       + 20 planted security mutants (0 survivors)
//
// Usage: goose run test/phase53_infosec_verify.goose -- [goose_exe]
import std;
import os;
import fs;
import proc;
import test;
import prof;
import binary;
import blake3;
import base64;
import crypto;
import secret;
import law;
import http;
import http_client;
import ws;
import web_rt;
import gfork_core;
import tls_crypto;
import csr;
import gfork_cluster.cert_admit;
import gfork_cluster.gfork_wire;
import gfork_tla.review;

fn hex_decode_into(hex: const u8[:], out: u8[>..]&) {
    out.clear();
    var i: i64 = 0;
    while i + 1 < hex.len {
        let hi = ascii::hex_value(hex[i]);
        let lo = ascii::hex_value(hex[i + 1]);
        if hi >= 0 && lo >= 0 {
            out.push(((hi << 4) | lo) as! u8);
            i += 2;
        } else {
            i += 1;
        }
    }
}

fn push_u32le(b: u8[>..]&, v: u32) {
    b.push((v & 0xFF) as! u8);
    b.push(((v >> 8) & 0xFF) as! u8);
    b.push(((v >> 16) & 0xFF) as! u8);
    b.push(((v >> 24) & 0xFF) as! u8);
}

fn push_u64le(b: u8[>..]&, v: u64) {
    push_u32le(b, (v & 0xFFFFFFFF) as! u32);
    push_u32le(b, ((v >> 32) & 0xFFFFFFFF) as! u32);
}

fn push_u32be(b: u8[>..]&, v: u32) {
    b.push(((v >> 24) & 0xFF) as! u8);
    b.push(((v >> 16) & 0xFF) as! u8);
    b.push(((v >> 8) & 0xFF) as! u8);
    b.push((v & 0xFF) as! u8);
}

fn push_fixed16(b: u8[>..]&, s: const u8[:]) {
    let n = min(s.len, 16);
    for i in 0..n { b.push(s[i]); }
    for _ in n..16 { b.push(0); }
}

// Synthetic Mach-O 64 LE (`0xFEEDFACF`) with `__TEXT,__text`, `__GFORK,__cert` at `cert_off`,
// and `LC_CODE_SIGNATURE` (`0x1D`) with big-endian `CS_SuperBlob` + `CodeDirectory` (+ optional CMS slot).
fn build_synthetic_macho64_cert_bin(
    text_bytes: const u8[:], cert_json: const u8[:], cert_off_req: i64, cert_cap: i64,
    cd_flags: u32, cd_hash_type: u8, add_cms_bytes: i64, out: u8[>..]&,
    cs_off_out: i64&, hash_off_out: i64&, n_pages_out: i64&
) {
    out.clear();
    let text_off: i64 = 512;
    let cert_off: i64 = cert_off_req;
    let cert_sz: i64 = cert_admit::CERT_HDR_BYTES + cert_cap;
    let code_limit: i64 = cert_off + cert_sz;
    let page_shift: i64 = 12; // 4096 B
    let page_sz: i64 = 4096;
    let n_pages = (code_limit + page_sz - 1) / page_sz;

    // Build CodeDirectory (44B fixed header + n_pages * 32B SHA-256 slots)
    let cd_hash_off: i64 = 44;
    let cd_len: i64 = cd_hash_off + n_pages * 32;
    let has_cms = add_cms_bytes >= 0;
    let blob_count: i64 = if has_cms { 2 } else { 1 };
    let idx_end: i64 = 12 + blob_count * 8;
    let cd_rel: i64 = idx_end;
    let cms_rel: i64 = cd_rel + cd_len;
    let cms_len: i64 = if has_cms { 8 + add_cms_bytes } else { 0 };
    let sb_len: i64 = cd_rel + cd_len + cms_len;
    let cs_off: i64 = code_limit;

    // Mach-O 64 Header (32 B): 3 load commands (`LC_SEGMENT_64` __TEXT, `LC_SEGMENT_64` __GFORK, `LC_CODE_SIGNATURE`)
    let seg_cmd_sz: u32 = 72 + 80; // 152 B each
    let cs_cmd_sz: u32 = 16;
    push_u32le(out, 0xFEEDFACF); // MH_MAGIC_64
    push_u32le(out, 0x0100000C); // CPU_TYPE_ARM64
    push_u32le(out, 0);          // cpusubtype
    push_u32le(out, 2);          // MH_EXECUTE
    push_u32le(out, 3);          // ncmds
    push_u32le(out, seg_cmd_sz * 2 + cs_cmd_sz); // sizeofcmds
    push_u32le(out, 0);          // flags
    push_u32le(out, 0);          // reserved

    // Cmd 1: LC_SEGMENT_64 (__TEXT / __text)
    push_u32le(out, 0x19); push_u32le(out, seg_cmd_sz);
    push_fixed16(out, "__TEXT");
    push_u64le(out, 0x100000000); push_u64le(out, 0x4000);
    push_u64le(out, 0); push_u64le(out, (text_off + text_bytes.len) as! u64);
    push_u32le(out, 5); push_u32le(out, 5);
    push_u32le(out, 1); push_u32le(out, 0);
    // Section __text (80 B)
    push_fixed16(out, "__text");
    push_fixed16(out, "__TEXT");
    push_u64le(out, 0x100000000 + (text_off as! u64));
    push_u64le(out, text_bytes.len as! u64);
    push_u32le(out, text_off as! u32);
    push_u32le(out, 2); push_u32le(out, 0); push_u32le(out, 0);
    push_u32le(out, 0); push_u32le(out, 0); push_u32le(out, 0); push_u32le(out, 0);

    // Cmd 2: LC_SEGMENT_64 (__GFORK / __cert)
    push_u32le(out, 0x19); push_u32le(out, seg_cmd_sz);
    push_fixed16(out, "__GFORK");
    push_u64le(out, 0x100004000); push_u64le(out, 0x4000);
    push_u64le(out, cert_off as! u64); push_u64le(out, cert_sz as! u64);
    push_u32le(out, 1); push_u32le(out, 1);
    push_u32le(out, 1); push_u32le(out, 0);
    // Section __cert (80 B)
    push_fixed16(out, "__cert");
    push_fixed16(out, "__GFORK");
    push_u64le(out, 0x100004000);
    push_u64le(out, cert_sz as! u64);
    push_u32le(out, cert_off as! u32);
    push_u32le(out, 0); push_u32le(out, 0); push_u32le(out, 0);
    push_u32le(out, 0); push_u32le(out, 0); push_u32le(out, 0); push_u32le(out, 0);

    // Cmd 3: LC_CODE_SIGNATURE (0x1D, 16 B)
    push_u32le(out, 0x1D); push_u32le(out, cs_cmd_sz);
    push_u32le(out, cs_off as! u32); push_u32le(out, sb_len as! u32);

    // Pad to `text_off` and write `__text`
    assert(out.len <= text_off);
    out.resize(text_off, 0);
    out.append(text_bytes);

    // Pad to `cert_off` and write `GFORKCERTv1\0` + len + JSON + zero padding
    assert(out.len <= cert_off);
    out.resize(cert_off, 0);
    out.append(cert_admit::CERT_MAGIC);
    push_u32le(out, cert_json.len as! u32);
    out.append(cert_json);
    out.resize(code_limit, 0);

    // Append `CS_SuperBlob` (big-endian!)
    assert(out.len == cs_off);
    push_u32be(out, 0xFADE0CC0);
    push_u32be(out, sb_len as! u32);
    push_u32be(out, blob_count as! u32);
    push_u32be(out, 0x00000000); // CSSLOT_CODEDIRECTORY
    push_u32be(out, cd_rel as! u32);
    if has_cms {
        push_u32be(out, 0x00010000); // CSSLOT_CMS_SIGNATURE
        push_u32be(out, cms_rel as! u32);
    }
    // CodeDirectory blob
    let cd_abs = out.len;
    push_u32be(out, 0xFADE0C02);          // magic
    push_u32be(out, cd_len as! u32);      // length
    push_u32be(out, 0x00020400);          // version
    push_u32be(out, cd_flags);            // flags (0x2 = CS_ADHOC)
    push_u32be(out, cd_hash_off as! u32); // hashOffset
    push_u32be(out, 0);                   // identOffset
    push_u32be(out, 0);                   // nSpecialSlots
    push_u32be(out, n_pages as! u32);     // nCodeSlots
    push_u32be(out, code_limit as! u32);  // codeLimit
    out.push(32);                         // hashSize
    out.push(cd_hash_type);               // hashType (2 = SHA-256)
    out.push(0);                          // platform
    out.push(page_shift as! u8);          // pageSize (log2 = 12 -> 4096)
    push_u32be(out, 0);                   // spare2
    // Initial valid SHA-256 page hashes over pre-seal bytes
    for pg in 0..n_pages {
        let po = pg * page_sz;
        let pe = min(po + page_sz, code_limit);
        let d = crypto::sha256(out[po..pe]);
        out.append(d[..]);
    }
    if has_cms {
        push_u32be(out, 0xFADE0B01); // CSMAGIC_BLOBWRAPPER
        push_u32be(out, cms_len as! u32);
        for _ in 0..add_cms_bytes { out.push(0xAA); }
    }
    cs_off_out = cs_off;
    hash_off_out = cd_abs + cd_hash_off;
    n_pages_out = n_pages;
}

fn verify_all_macho_page_hashes(bin: const u8[:], code_limit: i64, hash_off: i64, n_pages: i64) -> bool {
    let page_sz: i64 = 4096;
    for pg in 0..n_pages {
        let po = pg * page_sz;
        let pe = min(po + page_sz, code_limit);
        let d = crypto::sha256(bin[po..pe]);
        let dst = hash_off + pg * 32;
        if dst + 32 > bin.len { return false; }
        if bin[dst..dst + 32] != d[..] { return false; }
    }
    return true;
}

// Deliberately leaky early-exit byte comparator for negative-control `dudect` proof!
fn leaky_byte_eq_control(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    var acc: u64 = 0;
    for i in 0..a.len {
        if a[i] != b[i] { return false; }
        // Amplify per-byte work so short-circuit mismatch at byte 0 vs byte 511 has unambiguous cycle gap
        acc = (acc + a[i] + 1) * 11400714819323198485;
    }
    return acc != 0;
}

fn main() {
    var goose_exe: u8[>..] = [];
    if arg_count() >= 2 { arg(1, goose_exe); }
    else if TARGET_OS == "windows" { goose_exe.append("build_win/goose.exe"); }
    else { goose_exe.append("/home/dadhi/goose_wsl_mod/goose"); }
    let exe_s: const u8[:] = goose_exe[..];

    var t = test::begin(20261230);
    var mutants_killed: i64 = 0;

    // ========================================================================
    // Section A: Silicon `prof::dudect_t_stat_cls` (8 CT Primitives + 1 Leaky Control)
    // ========================================================================
    {
        var sink: u64 = 0;
        let n_tr: i64 = 2000;
        let n_wu: i64 = 250;

        // 1. `crypto::ct_eq` (32B tag: all-equal vs differ-at-byte-0; 64B cache-line stride eliminates stack-split noise!)
        var tag_a: u8[32] = [0x5A; 32];
        var tag_pair: u8[128] = [0x5A; 128];
        tag_pair[64] = 0xA5; // cls=0: [0..32] matches; cls=1: [64..96] differs at byte 0 (identical mod-64 alignment)
        let r1 = prof::dudect_t_stat_cls(n_tr, n_wu) { cls =>
            let off = cls * 64;
            var acc: u64 = 0;
            for _ in 0..8 {
                let eq = crypto::ct_eq(tag_a[..], tag_pair[off..off + 32]);
                acc ^= select(eq, 1 as u64, 2 as u64);
            }
            sink ^= acc;
        };
        test::check(t, "A1_dudect_ct_eq", !r1.leaked_ci, str("max_t=", r1.max_abs_t));

        // 2. `crypto::chacha20_poly1305_open` (radix-2^64 Poly1305 + ChaCha20)
        var ck: u8[32] = [0x33; 32];
        var cn: u8[12] = [0x11; 12];
        let pt64: const u8[:] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        var ct_good: u8[>..] = [];
        assert(crypto::chacha20_poly1305_seal(ck[..], cn[..], "aad-ct", pt64, ct_good));
        var ct_bad: u8[>..] = [];
        ct_bad.append(ct_good[..]);
        ct_bad[ct_bad.len - 16] ^= 0x01; // flip first tag byte
        var ct_bad2: u8[>..] = [];
        ct_bad2.append(ct_good[..]);
        ct_bad2[ct_bad2.len - 1] ^= 0x01; // flip last tag byte (both fail auth, test CT tag verify!)
        var out_open: u8[>..] = [];
        let r2 = prof::dudect_t_stat_cls(n_tr, n_wu) { cls =>
            out_open.clear();
            let ok = crypto::chacha20_poly1305_open(ck[..], cn[..], "aad-ct",
                                                    if cls == 0 { ct_bad[..] } else { ct_bad2[..] }, out_open);
            sink ^= if ok { 1 } else { 2 };
        };
        test::check(t, "A2_dudect_chacha20_poly1305_radix64", !r2.leaked_ci, str("max_t=", r2.max_abs_t));

        // 3. `crypto::hmac_sha256`
        var hk0: u8[32] = [0x00; 32];
        var hk1: u8[32] = [0xFF; 32];
        let r3 = prof::dudect_t_stat_cls(n_tr, n_wu) { cls =>
            let m = crypto::hmac_sha256(if cls == 0 { hk0[..] } else { hk1[..] }, pt64);
            sink ^= m[0];
        };
        test::check(t, "A3_dudect_hmac_sha256", !r3.leaked_ci, str("max_t=", r3.max_abs_t));

        // 4. `secret::eq` (SecretBytes 512B + length)
        let sb_ref, ok_s0 = secret::from_bytes("alpha-secret-token-value-0001");
        let sb_c0,  ok_s1 = secret::from_bytes("alpha-secret-token-value-0001");
        let sb_c1,  ok_s2 = secret::from_bytes("Z");
        assert(ok_s0 && ok_s1 && ok_s2);
        let r4 = prof::dudect_t_stat_cls(n_tr, n_wu) { cls =>
            let eq = if cls == 0 { secret::eq(sb_ref, sb_c0) } else { secret::eq(sb_ref, sb_c1) };
            sink ^= if eq { 1 } else { 2 };
        };
        secret::zeroize(sb_ref); secret::zeroize(sb_c0); secret::zeroize(sb_c1);
        test::check(t, "A4_dudect_secret_bytes_eq", !r4.leaked_ci, str("max_t=", r4.max_abs_t));

        // 5. `secret::u64_*` (opaque SecretU64 masks + select, branchless array index + 16-round chain)
        let su_a = secret::u64_wrap(0x0000000000000001);
        let su_b = secret::u64_wrap(0xFFFFFFFFFFFFFFFF);
        let su_pair: secret::SecretU64[2] = [su_a, su_b];
        let r5 = prof::dudect_t_stat_cls(n_tr, n_wu) { cls =>
            var x = su_pair[cls];
            for _ in 0..16 {
                let m = secret::u64_lt_mask(x, su_b);
                x = secret::u64_select(m, secret::u64_add(x, su_a), secret::u64_xor(x, su_a));
            }
            sink ^= secret::u64_expose(x);
        };
        test::check(t, "A5_dudect_secret_u64_ops", !r5.leaked_ci, str("max_t=", r5.max_abs_t));

        // 6. `web_rt::webhook_verify_hmac`
        let wh_sec: const u8[:] = "whsec_53c_verify_secret_key_99";
        let wh_ts: const u8[:] = "1700000000";
        let wh_body: const u8[:] = "{\"event\":\"invoice.paid\",\"id\":42}";
        let wh_mac = crypto::hmac_sha256(wh_sec, str(wh_ts, ".", wh_body));
        var wh_sig0: u8[>..] = [];
        crypto::to_hex(wh_mac[..], wh_sig0);
        var wh_sig1: u8[>..] = [];
        wh_sig1.append(wh_sig0[..]);
        wh_sig1[0] = if wh_sig1[0] == '0' { '1' } else { '0' };
        let r6 = prof::dudect_t_stat_cls(n_tr, n_wu) { cls =>
            let ok = web_rt::webhook_verify_hmac(wh_sec, wh_ts,
                                                 if cls == 0 { wh_sig0[..] } else { wh_sig1[..] },
                                                 wh_body, 1700000010, 300);
            sink ^= if ok { 1 } else { 2 };
        };
        test::check(t, "A6_dudect_webhook_verify_hmac", !r6.leaked_ci, str("max_t=", r6.max_abs_t));

        // 7. `crypto::poly1305_mac` (distinct radix-2^64 standalone Poly1305 CT MAC over 64B msg, 64B cache-line stride)
        var pm_keys: u8[128] = [0x00; 128];
        for ki in 0..32 { pm_keys[ki] = 0x11; pm_keys[64 + ki] = 0xEE; }
        let r7 = prof::dudect_t_stat_cls(n_tr, n_wu) { cls =>
            let off = cls * 64;
            let tag = crypto::poly1305_mac(pm_keys[off..off + 32], pt64);
            sink ^= tag[0];
        };
        test::check(t, "A7_dudect_poly1305_mac_radix64", !r7.leaked_ci, str("max_t=", r7.max_abs_t));

        // 8. `crypto::password_verify` (salted iterated HMAC-SHA256)
        var pw_stored: u8[>..] = [];
        crypto::password_hash("correct-horse-battery", "salt53c9", 8, pw_stored);
        let r8 = prof::dudect_t_stat_cls(1200, 150) { cls =>
            let ok = crypto::password_verify(
                if cls == 0 { "correct-horse-battery" } else { "Wrong-horse-battery!!" },
                pw_stored[..], 8);
            sink ^= if ok { 1 } else { 2 };
        };
        test::check(t, "A8_dudect_password_verify", !r8.leaked_ci, str("max_t=", r8.max_abs_t));

        // 9. Negative control (M20): deliberately leaky early-exit comparator MUST trip `leaked_ci`!
        var lbuf_a: u8[512] = [0x42; 512];
        var lbuf_b0: u8[512] = [0x42; 512];
        var lbuf_b1: u8[512] = [0x42; 512];
        lbuf_b1[0] = 0x99;
        let r_neg = prof::dudect_t_stat_cls(1500, 200) { cls =>
            let eq = leaky_byte_eq_control(lbuf_a[..], if cls == 0 { lbuf_b0[..] } else { lbuf_b1[..] });
            sink ^= if eq { 1 } else { 2 };
        };
        if r_neg.leaked_ci { mutants_killed += 1; }
        test::check(t, "A9_dudect_negative_control_kills_leaky_cmp", r_neg.leaked_ci && sink != 123456789,
                    str("max_t=", r_neg.max_abs_t));
    }

    // ========================================================================
    // Section B: Radix-2^64 Poly1305 RFC 8439 + `abortfree` / `--claims-since` CT Lock
    // ========================================================================
    {
        // B1. RFC 8439 §2.5.2 Poly1305 exact vector + empty message + exact (2^130 - 5) reduction boundary
        var pkey: u8[>..] = [];
        hex_decode_into("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", pkey);
        var exp_tag: u8[>..] = [];
        hex_decode_into("a8061dc1305136c6c22b8baf0c0127a9", exp_tag);
        let ptag = crypto::poly1305_mac(pkey[..], "Cryptographic Forum Research Group");
        let empty_tag = crypto::poly1305_mac(pkey[..], "");
        let ok_empty = empty_tag[..] == pkey[16..32];
        // Exact (2^130 - 5) conditional subtraction boundary with r=1, pad=0:
        //   blk1=[0xFF;16] -> 2^129-1; blk2=[0xFC,0xFF..0xFF] -> 2^129-4 => sum = 2^130-5 == 0 mod (2^130-5)!
        //   blk2_m1=[0xFB,0xFF..0xFF] => sum = 2^130-6 (stays unsubtracted: 0xFA, 0xFF..0xFF)!
        //   blk2_p3=[0xFF;16] => sum = 2^130-2 == 3 mod (2^130-5)!
        var r1_key: u8[32] = [0; 32]; r1_key[0] = 1;
        var b_exact0: u8[32] = [0xFF; 32]; b_exact0[16] = 0xFC;
        var b_minus1: u8[32] = [0xFF; 32]; b_minus1[16] = 0xFB;
        var b_wrap3:  u8[32] = [0xFF; 32];
        let t_zero = crypto::poly1305_mac(r1_key[..], b_exact0[..]);
        let t_m1   = crypto::poly1305_mac(r1_key[..], b_minus1[..]);
        let t_w3   = crypto::poly1305_mac(r1_key[..], b_wrap3[..]);
        var exp_zero: u8[16] = [0; 16];
        var exp_m1:   u8[16] = [0xFF; 16]; exp_m1[0] = 0xFA;
        var exp_w3:   u8[16] = [0; 16]; exp_w3[0] = 3;
        let ok_p130_edge = t_zero[..] == exp_zero[..] && t_m1[..] == exp_m1[..] && t_w3[..] == exp_w3[..];
        test::check(t, "B1_poly1305_radix64_rfc8439_252_and_p130_edge",
                    ptag[..] == exp_tag[..] && ok_empty && ok_p130_edge,
                    str("rfc=", ptag[..] == exp_tag[..], " empty=", ok_empty, " p130=", ok_p130_edge));

        // B2. Edge-limb carry / mod-(2^130 - 5) wrap stress + AEAD tamper mutants M1/M2/M3
        var k_ff: u8[32] = [0xFF; 32];
        var n_ff: u8[12] = [0xEE; 12];
        var pt_ff: u8[64] = [0xFF; 64];
        var sealed: u8[>..] = [];
        let ok_seal = crypto::chacha20_poly1305_seal(k_ff[..], n_ff[..], "aad-ff", pt_ff[..], sealed);
        var opened: u8[>..] = [];
        let ok_open = crypto::chacha20_poly1305_open(k_ff[..], n_ff[..], "aad-ff", sealed[..], opened);
        // M1: 1-bit ciphertext tamper
        var m1_ct: u8[>..] = []; m1_ct.append(sealed[..]); m1_ct[0] ^= 1;
        var tmp_o: u8[>..] = [];
        let m1_kill = !crypto::chacha20_poly1305_open(k_ff[..], n_ff[..], "aad-ff", m1_ct[..], tmp_o);
        // M2: 1-bit AAD tamper
        let m2_kill = !crypto::chacha20_poly1305_open(k_ff[..], n_ff[..], "aad-fF", sealed[..], tmp_o);
        // M3: 1-bit tag tamper
        var m3_ct: u8[>..] = []; m3_ct.append(sealed[..]); m3_ct[m3_ct.len - 1] ^= 1;
        let m3_kill = !crypto::chacha20_poly1305_open(k_ff[..], n_ff[..], "aad-ff", m3_ct[..], tmp_o);
        if m1_kill { mutants_killed += 1; }
        if m2_kill { mutants_killed += 1; }
        if m3_kill { mutants_killed += 1; }
        test::check(t, "B2_poly1305_carry_edge_and_aead_mutants",
                    ok_seal && ok_open && opened[..] == pt_ff[..] && m1_kill && m2_kill && m3_kill,
                    str("seal=", ok_seal, " open=", ok_open, " m1=", m1_kill, " m2=", m2_kill, " m3=", m3_kill));

        // B3. `abortfree` + `--claims-json` / `--claims-since` CT lock & aborting mutant M17
        var td: u8[>..] = [];
        let _ = temp_dir(td);
        var wdir: u8[>..] = [];
        fs::join(wdir, td, str("gfork_sec53c_", pid(), "_", clock_ns()));
        let _ = make_dir(wdir);
        defer { let _ = fs::remove_tree(wdir); }

        var ct_good_f: u8[>..] = [];
        fs::join(ct_good_f, wdir, "ct_abortfree_ok.goose");
        let _ = write_file(ct_good_f, str(
            "import std, crypto, secret;\n",
            "@constant_time abortfree fn ct_kernel(k: const u8[:], b: const u8[:]) -> bool {\n",
            "    var p = crypto::poly1305_init(k);\n",
            "    crypto::poly1305_block(p, b);\n",
            "    let tag = crypto::poly1305_finish(p);\n",
            "    let a = secret::u64_wrap(1); let c = secret::u64_wrap(2);\n",
            "    let sel = secret::u64_select(secret::u64_lt_mask(a, c), a, c);\n",
            "    return crypto::ct_eq(tag[..], tag[..]) && secret::u64_expose(sel) == 1;\n",
            "}\n",
            "fn main() { var k: u8[32] = [1; 32]; var b: u8[16] = [2; 16]; assert(ct_kernel(k[..], b[..])); }\n"));
        var cl_json: u8[>..] = [];
        fs::join(cl_json, wdir, "claims_base.json");
        var o_cl: u8[>..] = []; var e_cl: u8[>..] = [];
        let rc_cl = proc::run_args([exe_s, "check", "--claims-json", ct_good_f[..]], o_cl, e_cl);
        let _ = write_file(cl_json, o_cl[..]);
        var o_sn: u8[>..] = []; var e_sn: u8[>..] = [];
        let rc_sn = proc::run_args([exe_s, "check", "--claims-since", cl_json[..], ct_good_f[..]], o_sn, e_sn);

        // M17: Aborting mutant inside `abortfree fn` MUST fail compile under BCE judge (`--claims`)!
        var ct_bad_f: u8[>..] = [];
        fs::join(ct_bad_f, wdir, "ct_abortfree_mut.goose");
        let _ = write_file(ct_bad_f, str(
            "import std, os;\n",
            "abortfree fn bad_ct(s: const u8[:], idx: i64) -> u8 { return s[idx]; }\n",
            "fn main() { let x = bad_ct(\"abc\", arg_count()); let _ = x; }\n"));
        var o_bm: u8[>..] = []; var e_bm: u8[>..] = [];
        let rc_bm = proc::run_args([exe_s, "check", "--claims", ct_bad_f[..]], o_bm, e_bm);
        let m17_kill = rc_bm != 0 && (test::contains(e_bm[..], "abortfree") || test::contains(o_bm[..], "abortfree"));
        if m17_kill { mutants_killed += 1; }
        test::check(t, "B3_abortfree_claims_since_and_mutant_m17",
                    rc_cl == 0 && rc_sn == 0 && test::contains(o_cl[..], "\"abortfree\"") && m17_kill,
                    str("rc_cl=", rc_cl, " rc_sn=", rc_sn, " rc_bm=", rc_bm, " err=", e_cl[..]));
    }

    // ========================================================================
    // Section C: Base64 RFC 4648 §3.5 Java4Shell + HashDoS Seeded Red-Team
    // ========================================================================
    {
        // C1. RFC 4648 §3.5 canonical non-zero padding rejection (scalar + >=32B AVX2 path)
        var dec: u8[>..] = [];
        let ok_valid_std = base64::decode(dec, "SGk=") && dec[..] == "Hi";
        dec.clear();
        let m7_kill_1 = !base64::decode(dec, "SGl="); // non-zero 2-bit tail!
        let m7_kill_2 = !base64::decode(dec, "QR=="); // non-zero 4-bit tail!
        // >= 32B AVX2 prefix + non-zero padding tail
        var big_in: u8[>..] = [];
        for _ in 0..32 { big_in.push('A'); }
        big_in.append("SGl=");
        let m7_kill_avx = !base64::decode(dec, big_in[..]);
        let m7_kill = m7_kill_1 && m7_kill_2 && m7_kill_avx;
        if m7_kill { mutants_killed += 1; }

        dec.clear();
        let ok_valid_url = base64::decode_url(dec, "SGk") && dec[..] == "Hi";
        let m8_kill = !base64::decode_url(dec, "SGl") && !base64::decode_url(dec, "QR");
        if m8_kill { mutants_killed += 1; }
        test::check(t, "C1_base64_rfc4648_java4shell_mutants_m7_m8",
                    ok_valid_std && ok_valid_url && m7_kill && m8_kill,
                    str("std=", ok_valid_std, " m7=", m7_kill, " url=", ok_valid_url, " m8=", m8_kill));

        // C2. HashDoS per-instance seeded collision defense (M9)
        var same_buckets: i64 = 0;
        var zero_hashes: i64 = 0;
        var bcnt_a: i64[64] = [0; 64];
        var bcnt_b: i64[64] = [0; 64];
        let seed_a: u64 = 0x9E3779B97F4A7C15;
        let seed_b: u64 = 0xD1B54A32D192ED03;
        for i in 0..512 {
            let k = str("hashdos_probe_key_", i);
            let ha = gfork_core::key_hash64(1, k, seed_a);
            let hb = gfork_core::key_hash64(1, k, seed_b);
            if ha == 0 || hb == 0 { zero_hashes += 1; }
            let ba = (ha & 63) as i64;
            let bb = (hb & 63) as i64;
            bcnt_a[ba] += 1;
            bcnt_b[bb] += 1;
            if ba == bb { same_buckets += 1; }
        }
        var max_a: i64 = 0;
        var max_b: i64 = 0;
        for bi in 0..64 {
            if bcnt_a[bi] > max_a { max_a = bcnt_a[bi]; }
            if bcnt_b[bi] > max_b { max_b = bcnt_b[bi]; }
        }
        // Expected uniform bucket count = 512/64 = 8; two independent seeds share ~8/512 collisions.
        let m9_kill = zero_hashes == 0 && same_buckets < 64 && max_a <= 28 && max_b <= 28;
        if m9_kill { mutants_killed += 1; }
        test::check(t, "C2_hashdos_seeded_distribution_m9", m9_kill,
                    str("zeros=", zero_hashes, " same=", same_buckets, " maxA=", max_a, " maxB=", max_b));
    }

    // ========================================================================
    // Section D: WireLab `law::check_chunk_split_equiv` + 24-CVE Gate + Triad
    // ========================================================================
    {
        // D1. Streaming chunk-split equivalence across HTTP/1.1 Req, HTTP/1.1 Resp, H2 Frame, WS, gfork_wire
        let h1_good: const u8[:] = "POST /items?a=1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello";
        let ok_eq_h1 = law::check_chunk_split_equiv(h1_good, false, true) { inp, cuts, out =>
            var acc: u8[>..] = [];
            var r = http::Req { .. };
            var pos: i64 = 0;
            var got: i64 = 0;
            var bad = false;
            for c in cuts {
                if c > 0 { acc.append(inp[pos..pos + c]); pos += c; }
                if got == 0 && !bad {
                    let n = http::parse_request(acc[..], r);
                    if n < 0 { bad = true; break; }
                    if n > 0 {
                        got = n;
                        format(out, http::req_method(acc[..], r), "|", http::req_path(acc[..], r), "|",
                               http::req_body(acc[..], r));
                    }
                }
            }
            !bad && got == inp.len
        };
        let h1_smug: const u8[:] = "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n";
        let ok_eq_h1_bad = law::check_chunk_split_equiv(h1_smug, true, false) { inp, cuts, out =>
            let _ = out;
            var acc: u8[>..] = [];
            var r = http::Req { .. };
            var pos: i64 = 0;
            var accepted = false;
            for c in cuts {
                if c > 0 { acc.append(inp[pos..pos + c]); pos += c; }
                let n = http::parse_request(acc[..], r);
                if n < 0 { break; }
                if n > 0 { accepted = true; break; }
            }
            accepted
        };

        var ws_wire: u8[>..] = [];
        let msk: u8[4] = [0x12, 0x34, 0x56, 0x78];
        ws::write_frame(ws_wire, ws::OP_TEXT, "wirelab-ws-ok", true, true, msk);
        let ok_eq_ws = law::check_chunk_split_equiv(ws_wire[..], false, true) { inp, cuts, out =>
            var acc: u8[>..] = [];
            var pos: i64 = 0;
            var done = false;
            var bad = false;
            for c in cuts {
                if c > 0 { acc.append(inp[pos..pos + c]); pos += c; }
                if !done && !bad {
                    let fr, n = ws::parse_frame(acc[..]);
                    if n < 0 { bad = true; break; }
                    if n > 0 {
                        done = true;
                        var pay: u8[>..] = [];
                        pay.append(acc[fr.pay_off..fr.pay_off + fr.pay_len]);
                        if fr.masked { ws::mask_payload(pay[..], fr.mask); }
                        out.append(pay[..]);
                    }
                }
            }
            !bad && done
        };

        var gw_wire: u8[>..] = [];
        gfork_wire::encode_req(gfork_wire::OP_SET, 77, "k53c", "val53c", gw_wire);
        let ok_eq_gw = law::check_chunk_split_equiv(gw_wire[..], false, true) { inp, cuts, out =>
            var acc: u8[>..] = [];
            var pos: i64 = 0;
            var done = false;
            var bad = false;
            for c in cuts {
                if c > 0 { acc.append(inp[pos..pos + c]); pos += c; }
                if !done && !bad {
                    var op: u8 = 0; var rid: u32 = 0;
                    var kk: u8[>..] = []; var vv: u8[>..] = [];
                    var rpos: i64 = 0;
                    if gfork_wire::decode_req_stream_chunks(acc[..], rpos, op, rid, kk, vv) {
                        done = true;
                        format(out, op, "|", rid, "|", kk[..], "|", vv[..]);
                    }
                }
            }
            !bad && done
        };

        // HTTP/1.1 Response chunk-split equivalence
        let h1_resp_good: const u8[:] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let ok_eq_h1_resp = law::check_chunk_split_equiv(h1_resp_good, false, true) { inp, cuts, out =>
            var acc: u8[>..] = [];
            var rp = http::Response {};
            var pos: i64 = 0;
            var got: i64 = 0;
            var bad = false;
            for c in cuts {
                if c > 0 { acc.append(inp[pos..pos + c]); pos += c; }
                if got == 0 && !bad {
                    let n = http::parse_response(acc[..], rp);
                    if n < 0 { bad = true; break; }
                    if n > 0 {
                        got = n;
                        format(out, rp.status, "|", acc[rp.body_off..rp.body_off + rp.body_len]);
                    }
                }
            }
            !bad && got == inp.len
        };

        // HTTP/2 Frame + HPACK HEADERS chunk-split equivalence
        var h2_hdr_blk: u8[>..] = [];
        h2_hdr_blk.push(0x82); h2_hdr_blk.push(0x84); h2_hdr_blk.push(0x86); // :method GET, :path /, :scheme http
        var h2_wire: u8[>..] = [];
        http::h2_write_frame(h2_wire, http::H2_HEADERS, http::H2_FLAG_END_HEADERS | http::H2_FLAG_END_STREAM, 1, h2_hdr_blk[..]);
        let ok_eq_h2 = law::check_chunk_split_equiv(h2_wire[..], false, true) { inp, cuts, out =>
            var acc: u8[>..] = [];
            var pos: i64 = 0;
            var done = false;
            var bad = false;
            for c in cuts {
                if c > 0 { acc.append(inp[pos..pos + c]); pos += c; }
                if !done && !bad {
                    var fh = http::H2FrameHeader {};
                    let n = http::h2_read_frame(acc[..], 0, fh);
                    if n < 0 { bad = true; break; }
                    if n > 0 {
                        var ht0 = http::HpackTable {};
                        var h2q = http::H2Req {};
                        if !http::hpack_decode_req(ht0, acc[9..n], h2q) { bad = true; break; }
                        done = true;
                        format(out, fh.stream_id, "|", http::h2_req_method(h2q), "|", http::h2_req_path(h2q));
                    }
                }
            }
            !bad && done
        };

        // M16: Proof-boundary chunk-sensitive buggy parser mutant MUST fail `check_chunk_split_equiv`!
        let m16_kill = !law::check_chunk_split_equiv("ABCD", false, false) { inp, cuts, out =>
            let _ = inp;
            var ok_m = false;
            if cuts.len == 1 { out.append("OK"); ok_m = true; }
            ok_m // Buggy parser fails when split across chunks!
        };
        if m16_kill { mutants_killed += 1; }
        test::check(t, "D1_wirelab_chunk_split_equiv_and_m16",
                    ok_eq_h1 && ok_eq_h1_bad && ok_eq_h1_resp && ok_eq_h2 && ok_eq_ws && ok_eq_gw && m16_kill,
                    str("h1=", ok_eq_h1, " h1_bad=", ok_eq_h1_bad, " h1_resp=", ok_eq_h1_resp,
                        " h2=", ok_eq_h2, " ws=", ok_eq_ws, " gw=", ok_eq_gw, " m16=", m16_kill));

        // D2. 24-CVE HTTP/1.1 + HTTP/2 + Client + WS Conformance Matrix
        var cve_pass: i64 = 0;
        var cve_fail_bits: u64 = 0;
        var req = http::Req { .. };
        // [1..6] HTTP/1.1 Server
        if http::parse_request("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n", req) < 0 { cve_pass += 1; } else { cve_fail_bits |= 1 << 1; }
        if http::parse_request("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello", req) < 0 { cve_pass += 1; } else { cve_fail_bits |= 1 << 2; }
        if http::parse_request("GET / HTTP/2.0\r\nHost: a\r\n\r\n", req) == http::PARSE_ERR_BAD_VER { cve_pass += 1; } else { cve_fail_bits |= 1 << 3; }
        if http::parse_request("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -5\r\n\r\n", req) < 0 { cve_pass += 1; } else { cve_fail_bits |= 1 << 4; }
        if http::parse_request("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999999999999999\r\n\r\n", req) < 0 { cve_pass += 1; } else { cve_fail_bits |= 1 << 5; }
        var big_hdr: u8[>..] = [];
        big_hdr.append("GET / HTTP/1.1\r\nX-Big: ");
        for _ in 0..(http::MAX_HEADER_BYTES + 64) { big_hdr.push('A'); }
        big_hdr.append("\r\n\r\n");
        if http::parse_request(big_hdr[..], req) == http::PARSE_ERR_TOO_LARGE_HDR { cve_pass += 1; } else { cve_fail_bits |= 1 << 6; }

        // [7..12] HTTP/2 & HPACK
        var ht = http::HpackTable {};
        var h2r = http::H2Req {};
        // [7] Uppercase header name in HPACK literal
        var blk_up: u8[>..] = [];
        blk_up.push(0x82); blk_up.push(0x84); // :method GET, :path /
        blk_up.push(0x00); http::hpack_encode_str(blk_up, "X-Bad"); http::hpack_encode_str(blk_up, "1");
        if !http::hpack_decode_req(ht, blk_up[..], h2r) { cve_pass += 1; } else { cve_fail_bits |= 1 << 7; }
        // [8] Pseudo-header after regular header
        var blk_ps: u8[>..] = [];
        blk_ps.push(0x82);
        blk_ps.push(0x00); http::hpack_encode_str(blk_ps, "x-ok"); http::hpack_encode_str(blk_ps, "1");
        blk_ps.push(0x84); // :path AFTER regular header
        if !http::hpack_decode_req(ht, blk_ps[..], h2r) { cve_pass += 1; } else { cve_fail_bits |= 1 << 8; }
        // [9] Duplicate `:path`
        var blk_dp: u8[>..] = [];
        blk_dp.push(0x82); blk_dp.push(0x84); blk_dp.push(0x84);
        if !http::hpack_decode_req(ht, blk_dp[..], h2r) { cve_pass += 1; } else { cve_fail_bits |= 1 << 9; }
        // [10] Mid-block HPACK dynamic table size update (RFC 7541 §4.2)
        var blk_mb: u8[>..] = [];
        blk_mb.push(0x82); blk_mb.push(0x84); blk_mb.push(0x20); // dyn-table resize=0 mid-block!
        if !http::hpack_decode_req(ht, blk_mb[..], h2r) { cve_pass += 1; } else { cve_fail_bits |= 1 << 10; }
        // [11] `:authority` vs `host` mismatch (RFC 9113 §8.3.1)
        var blk_ah: u8[>..] = [];
        blk_ah.push(0x82); blk_ah.push(0x84);
        blk_ah.push(0x01); http::hpack_encode_str(blk_ah, "good.example"); // :authority
        blk_ah.push(0x00); http::hpack_encode_str(blk_ah, "host"); http::hpack_encode_str(blk_ah, "evil.example");
        if !http::hpack_decode_req(ht, blk_ah[..], h2r) { cve_pass += 1; } else { cve_fail_bits |= 1 << 11; }
        // [12] H2 SETTINGS_INITIAL_WINDOW_SIZE > 2^31-1 overflow (`FLOW_CONTROL_ERROR`)
        var h2fs = web_rt::H2FlowState {};
        var bad_set: u8[6] = [0x00, 0x04, 0x80, 0x00, 0x00, 0x00]; // id=4, val=0x80000000
        if !web_rt::h2_apply_settings(h2fs, bad_set[..]) { cve_pass += 1; } else { cve_fail_bits |= 1 << 12; }

        // [13..19] HTTP/1.1 Client M5
        var fi = http_client::FramingInfo {};
        var ferr: u8[>..] = [];
        if http_client::inspect_response_headers("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello", "GET", 1024, fi, ferr) && !fi.valid { cve_pass += 1; } else { cve_fail_bits |= 1 << 13; }
        if http_client::inspect_response_headers("HTTP/1.1 101 Switching Protocols\r\nUpgrade: ws\r\n\r\n", "GET", 1024, fi, ferr) && !fi.valid { cve_pass += 1; } else { cve_fail_bits |= 1 << 14; }
        if http_client::inspect_response_headers("HTTP/1.1 200 OK\r\nX-A: 1\r\n fold\r\nContent-Length: 0\r\n\r\n", "GET", 1024, fi, ferr) && !fi.valid { cve_pass += 1; } else { cve_fail_bits |= 1 << 15; }
        if http_client::inspect_response_headers("HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n", "GET", 1024, fi, ferr) && !fi.valid { cve_pass += 1; } else { cve_fail_bits |= 1 << 16; }
        if http_client::inspect_response_headers("HTTP/1.1 200 OK\r\nX-A: b\rc\r\nContent-Length: 0\r\n\r\n", "GET", 1024, fi, ferr) && !fi.valid { cve_pass += 1; } else { cve_fail_bits |= 1 << 17; }
        if http_client::inspect_response_headers("HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n", "GET", 1024, fi, ferr) && !fi.valid { cve_pass += 1; } else { cve_fail_bits |= 1 << 18; }
        var ch_out: u8[>..] = [];
        let _, _, ok_ch_bad = http_client::decode_chunked_consumed(" 5\r\nhello\r\n0\r\n\r\n", 1024, ch_out);
        if !ok_ch_bad { cve_pass += 1; } else { cve_fail_bits |= 1 << 19; }

        // [20..24] WebSocket RFC 6455
        let ws_rsv: u8[2] = [0xC1, 0x00]; // RSV1 set
        let _, n20 = ws::parse_frame(ws_rsv[..]);
        if n20 < 0 { cve_pass += 1; } else { cve_fail_bits |= 1 << 20; }
        let ws_res_op: u8[2] = [0x85, 0x00]; // reserved opcode 5
        let _, n21 = ws::parse_frame(ws_res_op[..]);
        if n21 < 0 { cve_pass += 1; } else { cve_fail_bits |= 1 << 21; }
        let ws_frag_ping: u8[2] = [0x09, 0x00]; // FIN=0 on PING
        let _, n22 = ws::parse_frame(ws_frag_ping[..]);
        if n22 < 0 { cve_pass += 1; } else { cve_fail_bits |= 1 << 22; }
        let ws_big_ping: u8[4] = [0x89, 126, 0x00, 0x80]; // PING len > 125
        let _, n23 = ws::parse_frame(ws_big_ping[..]);
        if n23 < 0 { cve_pass += 1; } else { cve_fail_bits |= 1 << 23; }
        let ws_nonmin: u8[4] = [0x81, 126, 0x00, 0x20]; // 16-bit length for 32 (< 126)
        let _, n24 = ws::parse_frame(ws_nonmin[..]);
        if n24 < 0 { cve_pass += 1; } else { cve_fail_bits |= 1 << 24; }

        test::check(t, "D2_wirelab_24_cve_conformance_matrix", cve_pass == 24,
                    str("cve_pass=", cve_pass, "/24 fail_bits=", cve_fail_bits));

        // D3. PRESSURE / RECOVERY / READINESS Triad
        var ctx = web_rt::Ctx {};
        var resp_r: u8[>..] = [];
        // READINESS: healthy 200 OK
        let _ = web_rt::inject_h1_ctx(ctx, "GET /healthz HTTP/1.1\r\nHost: local\r\n\r\n", resp_r, false, 64) { c =>
            let port = http::open_response(c.conn_fd);
            web_rt::send_bytes(c, port, c.wbuf, 200, "text/plain", "ready");
        };
        let ok_ready = test::contains(resp_r[..], "200 OK") && test::contains(resp_r[..], "ready");
        // PRESSURE: oversized body -> 413 Payload Too Large & draining closes keep-alive
        ctx.draining = true;
        let rc_press = web_rt::inject_h1_ctx(ctx,
            "POST /upload HTTP/1.1\r\nHost: local\r\nContent-Length: 512\r\n\r\n", resp_r, false, 64) { c =>
            let port = http::open_response(c.conn_fd);
            web_rt::send_bytes(c, port, c.wbuf, 200, "text/plain", "should-not-run");
        };
        let ok_press = rc_press == http::PARSE_ERR_TOO_LARGE_BODY && test::contains(resp_r[..], "413");
        // RECOVERY: pressure cleared -> 200 OK restored + RetryPolicy budget recovers
        ctx.draining = false;
        let _ = web_rt::inject_h1_ctx(ctx, "GET /healthz HTTP/1.1\r\nHost: local\r\n\r\n", resp_r, false, 64) { c =>
            let port = http::open_response(c.conn_fd);
            web_rt::send_bytes(c, port, c.wbuf, 200, "text/plain", "recovered");
        };
        var rp = http_client::RetryPolicy { budget_tokens: 1, max_budget: 5 };
        let b_take1 = http_client::retry_consume_budget(rp);
        let b_empty = !http_client::retry_consume_budget(rp);
        http_client::retry_record_success(rp);
        let b_recov = http_client::retry_consume_budget(rp);
        test::check(t, "D3_pressure_recovery_readiness_triad",
                    ok_ready && ok_press && test::contains(resp_r[..], "recovered") &&
                    b_take1 && b_empty && b_recov,
                    str("ready=", ok_ready, " press=", ok_press, " recov=", b_recov));
    }

    // ========================================================================
    // Section E: Mach-O `LC_CODE_SIGNATURE` `CS_ADHOC` Repair (`cert_admit`)
    // ========================================================================
    {
        var priv: u8[>..] = []; var pubk: u8[>..] = [];
        assert(tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, priv, pubk) == 1);
        let text_b: const u8[:] = "\xD6\x5F\x03\xC0\xD6\x5F\x03\xC0\x1F\x20\x03\xD5\x1F\x20\x03\xD5";
        let td_b3 = blake3::hash(text_b);
        var text_hex: u8[>..] = [];
        cert_admit::cert_hex_encode(td_b3[..], text_hex);
        let sl_hex: const u8[:] = "1111111111111111111111111111111111111111111111111111111111111111";
        var base_json: u8[>..] = [];
        format(base_json, "{\"schema\":\"gfork.cert.v1\",\"verdict\":\"PASS\",\"mode\":\"full\",",
               "\"text_blake3\":\"", text_hex[..], "\",\"spec_lock_blake3\":\"", sl_hex,
               "\",\"hardened_spec_lock_blake3\":\"", sl_hex,
               "\",\"contracts_proved\":4,\"contracts_total\":4,\"laws_proved\":2,",
               "\"bce_elided\":8,\"surviving_traps\":0,\"assumed_extern_fns\":[],",
               "\"trusted_fns\":[],\"comptime_tcb_fns\":[],\"partial_recursive_fns\":[]}");

        var tdir: u8[>..] = []; let _ = temp_dir(tdir);
        var mdir: u8[>..] = []; fs::join(mdir, tdir, str("gfork_macho53c_", pid(), "_", clock_ns()));
        let _ = make_dir(mdir);
        defer { let _ = fs::remove_tree(mdir); }

        var pol = cert_admit::CertAdmitPolicy { require_signature: true, .. };
        pol.trusted_pub_pem.append(pubk[..]);

        // E1. Single-page Mach-O CS_ADHOC seal + verify all 4 KiB page hashes
        var m1: u8[>..] = [];
        var cs1: i64 = 0; var ho1: i64 = 0; var np1: i64 = 0;
        build_synthetic_macho64_cert_bin(text_b, base_json[..], 1024, 2048, 0x0002, 2, -1, m1, cs1, ho1, np1);
        var p1: u8[>..] = []; fs::join(p1, mdir, "macho_single.bin");
        assert(write_file(p1[..], m1[..]));
        var serr: u8[>..] = [];
        let ok_s1 = cert_admit::seal_binary_cert(p1[..], priv[..], pubk[..], "", "", "", "", serr);
        var m1_after: u8[>..] = [];
        assert(read_file(p1[..], m1_after));
        var ci1 = cert_admit::CertInfo { .. }; var verr: u8[>..] = [];
        let ok_v1 = cert_admit::verify_binary_cert(m1_after[..], pol, ci1, verr);
        let ok_h1 = verify_all_macho_page_hashes(m1_after[..], cs1, ho1, np1);
        test::check(t, "E1_macho_codesig_single_page_seal_and_rehash",
                    ok_s1 && ok_v1 && ok_h1, str("seal=", ok_s1, " ver=", ok_v1, " hash=", ok_h1, " err=", serr[..], verr[..]));

        // E2. Cross-4KiB-page-boundary Mach-O cert (cert starts at 3840 -> crosses 4096 boundary!)
        var m2: u8[>..] = [];
        var cs2: i64 = 0; var ho2: i64 = 0; var np2: i64 = 0;
        build_synthetic_macho64_cert_bin(text_b, base_json[..], 3840, 2048, 0x0002, 2, -1, m2, cs2, ho2, np2);
        var p2: u8[>..] = []; fs::join(p2, mdir, "macho_xpage.bin");
        assert(write_file(p2[..], m2[..]));
        let ok_s2 = cert_admit::seal_binary_cert(p2[..], priv[..], pubk[..], "", "", "", "", serr);
        var m2_after: u8[>..] = [];
        assert(read_file(p2[..], m2_after));
        let ok_v2 = cert_admit::verify_binary_cert(m2_after[..], pol, ci1, verr);
        let ok_h2 = verify_all_macho_page_hashes(m2_after[..], cs2, ho2, np2);
        test::check(t, "E2_macho_codesig_cross_4kib_page_rehash",
                    ok_s2 && ok_v2 && ok_h2 && np2 >= 2, str("seal=", ok_s2, " ver=", ok_v2, " hash=", ok_h2, " np=", np2));

        // E3. M14: Reject non-empty CMS signature (`CSSLOT_CMS_SIGNATURE`, len > 8)
        var m3: u8[>..] = [];
        var cs3: i64 = 0; var ho3: i64 = 0; var np3: i64 = 0;
        build_synthetic_macho64_cert_bin(text_b, base_json[..], 1024, 2048, 0x0002, 2, 16, m3, cs3, ho3, np3);
        var p3: u8[>..] = []; fs::join(p3, mdir, "macho_cms.bin");
        assert(write_file(p3[..], m3[..]));
        let m14_kill = !cert_admit::seal_binary_cert(p3[..], priv[..], pubk[..], "", "", "", "", serr);
        if m14_kill { mutants_killed += 1; }

        // E4. M15: Reject non-CS_ADHOC (`flags = 0`) + unsupported hashType (`hashType = 1` SHA-1)
        var m4: u8[>..] = [];
        build_synthetic_macho64_cert_bin(text_b, base_json[..], 1024, 2048, 0x0000, 2, -1, m4, cs3, ho3, np3);
        var p4: u8[>..] = []; fs::join(p4, mdir, "macho_nonadhoc.bin");
        assert(write_file(p4[..], m4[..]));
        let ok_rej_adhoc = !cert_admit::seal_binary_cert(p4[..], priv[..], pubk[..], "", "", "", "", serr);
        var m5: u8[>..] = [];
        build_synthetic_macho64_cert_bin(text_b, base_json[..], 1024, 2048, 0x0002, 1, -1, m5, cs3, ho3, np3);
        var p5: u8[>..] = []; fs::join(p5, mdir, "macho_sha1.bin");
        assert(write_file(p5[..], m5[..]));
        let ok_rej_sha1 = !cert_admit::seal_binary_cert(p5[..], priv[..], pubk[..], "", "", "", "", serr);
        let m15_kill = ok_rej_adhoc && ok_rej_sha1;
        if m15_kill { mutants_killed += 1; }
        test::check(t, "E3_macho_codesig_fail_closed_mutants_m14_m15",
                    m14_kill && m15_kill, str("cms_rej=", m14_kill, " adhoc_rej=", ok_rej_adhoc, " sha1_rej=", ok_rej_sha1));

        // E5. M13: 1-bit `.text` tamper on sealed Mach-O binary MUST fail `verify_binary_cert`
        m1_after[512] ^= 0x01;
        let m13_kill = !cert_admit::verify_binary_cert(m1_after[..], pol, ci1, verr);
        if m13_kill { mutants_killed += 1; }
        test::check(t, "E4_macho_text_tamper_mutant_m13", m13_kill, verr[..]);
    }

    // ========================================================================
    // Section F: `secret::scan_leak` + `is_forbidden_secret_filename` + `gfork_tla` Guard
    // ========================================================================
    {
        // Construct ALL synthetic secret payloads via runtime `str(...)` concat so this test file stays 100% clean!
        let s_aws = str("aws_key = \"", "AKIA", "Z9X8W7V6U5T4S3R2", "\"");
        let s_gh  = str("token = \"", "ghp_", "9a8b7c6d5e4f3g2h1i0j9k8l7m", "\"");
        let s_gl  = str("gl = \"", "glpat-", "q1W2e3R4t5Y6u7I8o9P0", "\"");
        let s_sk  = str("key = \"", "sk_live_", "4eC39HqLyjWDarjtT1zdp7dc", "\"");
        let s_slk = str("bot = \"", "xoxb-", "123456789012-123456789012-AbCdEf", "\"");
        let s_goo = str("g = \"", "AIza", "SyDaGmWKa4JsXZ-HjGw7ISr_3ti8Q876543", "\"");
        let s_pem = str("-----BEGIN ", "EC PRIVATE KEY-----");
        let s_url = str("db = \"postgres://", "svcadmin:", "Tr0ub4dor99Xy!", "@prod.db.corp/main\"");
        let s_ent = str("client_secret = \"", "v9K2mP7qX4zR8nL1wJ5bF3cH6tY0dG", "\"");
        let s_ent_typed = str("let api_secret: const u8[:] = \"", "v9K2mP7qX4zR8nL1wJ5bF3cH6tY0dG", "\";");
        let s_ent_walrus = str("api_secret := \"", "v9K2mP7qX4zR8nL1wJ5bF3cH6tY0dG", "\"");
        let s_ent_json = str("{\"user\": \"alice\", \"api_secret\": \"", "v9K2mP7qX4zR8nL1wJ5bF3cH6tY0dG", "\"}");

        let m_aws = secret::scan_leak(s_aws);
        let m_gh  = secret::scan_leak(s_gh);
        let m_gl  = secret::scan_leak(s_gl);
        let m_sk  = secret::scan_leak(s_sk);
        let m_slk = secret::scan_leak(s_slk);
        let m_goo = secret::scan_leak(s_goo);
        let m_pem = secret::scan_leak(s_pem);
        let m_url = secret::scan_leak(s_url);
        let m_ent = secret::scan_leak(s_ent);
        let m_ent_t = secret::scan_leak(s_ent_typed);
        let m_ent_w = secret::scan_leak(s_ent_walrus);
        let m_ent_j = secret::scan_leak(s_ent_json);

        let all_9 = m_aws.found && m_aws.rule_id == secret::LEAK_AWS_KEY &&
                    m_gh.found  && m_gh.rule_id  == secret::LEAK_GITHUB_TOK &&
                    m_gl.found  && m_gl.rule_id  == secret::LEAK_GITLAB_TOK &&
                    m_sk.found  && m_sk.rule_id  == secret::LEAK_API_SECRET &&
                    m_slk.found && m_slk.rule_id == secret::LEAK_SLACK_TOK &&
                    m_goo.found && m_goo.rule_id == secret::LEAK_GOOGLE_KEY &&
                    m_pem.found && m_pem.rule_id == secret::LEAK_PRIVATE_PEM &&
                    m_url.found && m_url.rule_id == secret::LEAK_URL_CREDS &&
                    m_ent.found && m_ent.rule_id == secret::LEAK_HIGH_ENTROPY &&
                    m_ent_t.found && m_ent_t.rule_id == secret::LEAK_HIGH_ENTROPY &&
                    m_ent_w.found && m_ent_w.rule_id == secret::LEAK_HIGH_ENTROPY &&
                    m_ent_j.found && m_ent_j.rule_id == secret::LEAK_HIGH_ENTROPY;

        // Clean negatives + allowlist + suppression (`gfork:allow-secret`)
        let clean_pub  = !secret::scan_leak(str("-----BEGIN ", "PUBLIC KEY-----")).found;
        let clean_cert = !secret::scan_leak(str("-----BEGIN ", "CERTIFICATE-----")).found;
        let clean_ex   = !secret::scan_leak(str("k = \"", "AKIA", "IOSFODNN7EXAMPLE\"")).found;
        let clean_loc  = !secret::scan_leak("postgres://dev:supersecret99@localhost/db").found;
        let clean_sup  = !secret::scan_leak(str(s_aws, " // gfork:allow-secret")).found;
        let clean_low  = !secret::scan_leak("client_secret = \"aaaaaaaaaaaaaaaaaaaaaaaa\"").found;

        // Forbidden secret filenames
        let fn_bad = secret::is_forbidden_secret_filename(".env") &&
                     secret::is_forbidden_secret_filename("deploy/.env.production") &&
                     secret::is_forbidden_secret_filename("certs/server.pem") &&
                     secret::is_forbidden_secret_filename("tls\\private.key") &&
                     secret::is_forbidden_secret_filename("/home/u/.ssh/id_ed25519") &&
                     secret::is_forbidden_secret_filename("k8s/secrets.yaml");
        let fn_ok  = !secret::is_forbidden_secret_filename(".env.example") &&
                     !secret::is_forbidden_secret_filename(".env.template") &&
                     !secret::is_forbidden_secret_filename("id_ed25519.pub") &&
                     !secret::is_forbidden_secret_filename("src/main.goose");

        test::check(t, "F1_secret_scan_leak_9_rules_and_allowlists",
                    all_9 && clean_pub && clean_cert && clean_ex && clean_loc && clean_sup && clean_low &&
                    fn_bad && fn_ok,
                    str("all9=", all_9, " pub=", clean_pub, " ex=", clean_ex, " sup=", clean_sup, " fn=", fn_bad && fn_ok));

        // F2. Live `gfork_tla::run_hygiene_checks` pre-push gate (Mutants M18 & M19) + ZERO secret echoing!
        let syn_tok = str("ghp_", "9a8b7c6d5e4f3g2h1i0j9k8l7m");
        let syn_ent = str("v9K2mP7qX4zR8nL1wJ5bF3cH6tY0dG");
        var diff_m18: u8[>..] = [];
        format(diff_m18, "+++ b/app/config.goose\n@@ -1,0 +1,2 @@\n+let tok = \"", syn_tok, "\";\n");
        var rep18 = gfork_tla::ReviewReport {};
        var ch18 = csr::CsrBytes {};
        let _ = csr::csr_push(ch18, "app/config.goose");
        var forb = csr::CsrBytes {};
        var empty_tgts: gfork_tla::Target[>..] = [];
        gfork_tla::run_hygiene_checks(rep18, ch18, empty_tgts[..], forb, "deadbee", false, "", diff_m18[..]);
        var got_m18 = false;
        var echoed_raw = false;
        for f in rep18.findings {
            if f.tag_buf[..f.tag_len] == "SECRET" && f.sev_buf[..f.sev_len] == "BLOCKER" { got_m18 = true; }
            if test::contains(f.title_buf[..f.title_len], syn_tok) || test::contains(f.detail_buf[..f.detail_len], syn_tok) { echoed_raw = true; }
        }
        let m18_kill = got_m18 && !echoed_raw;
        if m18_kill { mutants_killed += 1; }

        var diff_m19: u8[>..] = [];
        format(diff_m19, "+++ b/app/auth.goose\n@@ -10,0 +10,1 @@\n+api_secret = \"", syn_ent, "\"\n");
        var rep19 = gfork_tla::ReviewReport {};
        var ch19 = csr::CsrBytes {};
        let _ = csr::csr_push(ch19, "deploy/.env");
        let _ = csr::csr_push(ch19, "app/auth.goose");
        gfork_tla::run_hygiene_checks(rep19, ch19, empty_tgts[..], forb, "deadbee", false, "", diff_m19[..]);
        var sec_cnt: i64 = 0;
        var echoed19 = false;
        for f in rep19.findings {
            if f.tag_buf[..f.tag_len] == "SECRET" && f.sev_buf[..f.sev_len] == "BLOCKER" { sec_cnt += 1; }
            if test::contains(f.title_buf[..f.title_len], syn_ent) || test::contains(f.detail_buf[..f.detail_len], syn_ent) { echoed19 = true; }
        }
        let m19_kill = sec_cnt >= 2 && !echoed19;
        if m19_kill { mutants_killed += 1; }
        test::check(t, "F2_gfork_tla_pre_push_secret_gate_m18_m19_no_echo",
                    m18_kill && m19_kill,
                    str("m18=", got_m18, " echo18=", echoed_raw, " sec19=", sec_cnt, " echo19=", echoed19));
    }

    // ========================================================================
    // Section G: Remaining Security Mutants (M4..M6, M10..M12) + TLA+ / `@spec` Closure
    // ========================================================================
    {
        // M4: `secret::KeyRing` tampered `GFE2` envelope
        var kr = secret::keyring_new();
        var k32: u8[32] = [0x77; 32];
        assert(secret::keyring_add(kr, 1, k32[..], true));
        var env: u8[>..] = [];
        assert(secret::envelope_seal(kr, "tenant:1", "payload-secret", env));
        env[4] ^= 0x01; // flip kid inside AAD-bound header
        var dec_env: u8[>..] = [];
        let _, ok_m4 = secret::envelope_open(kr, "tenant:1", env[..], dec_env);
        secret::keyring_zeroize(kr);
        if !ok_m4 { mutants_killed += 1; }

        // M5: SSRF IMDS + IPv4-mapped loopback URL reject
        let _, ok_imds = secret::parse_safe_external_url("https://169.254.169.254/latest/meta-data/");
        let _, ok_v6lo = secret::parse_safe_external_url("https://[::ffff:127.0.0.1]/admin");
        let m5_kill = !ok_imds && !ok_v6lo;
        if m5_kill { mutants_killed += 1; }

        // M6: DNS-rebinding resolved IP reject
        let m6_kill = !secret::validate_resolved_ip("10.0.0.1") && !secret::validate_resolved_ip("fc00::1") &&
                      secret::validate_resolved_ip("1.1.1.1");
        if m6_kill { mutants_killed += 1; }

        // M10 & M11: Webhook skew & 1-bit signature flip
        let wsec: const u8[:] = "whsec_m10_key";
        let wts: const u8[:] = "1700000000";
        let wbody: const u8[:] = "{}";
        let wmac = crypto::hmac_sha256(wsec, str(wts, ".", wbody));
        var wsig: u8[>..] = [];
        crypto::to_hex(wmac[..], wsig);
        let m10_kill = !web_rt::webhook_verify_hmac(wsec, wts, wsig[..], wbody, 1700000999, 300);
        wsig[63] = if wsig[63] == '0' { '1' } else { '0' };
        let m11_kill = !web_rt::webhook_verify_hmac(wsec, wts, wsig[..], wbody, 1700000010, 300);
        if m10_kill { mutants_killed += 1; }
        if m11_kill { mutants_killed += 1; }

        // M12: Wrong password reject
        var pwh: u8[>..] = [];
        crypto::password_hash("hunter2-strong", "salt9999", 4, pwh);
        let m12_kill = !crypto::password_verify("hunter2-wrong!", pwh[..], 4);
        if m12_kill { mutants_killed += 1; }

        test::check(t, "G1_remaining_security_mutants_m4_m6_m10_m12",
                    !ok_m4 && m5_kill && m6_kill && m10_kill && m11_kill && m12_kill,
                    str("m4=", !ok_m4, " m5=", m5_kill, " m6=", m6_kill,
                        " m10=", m10_kill, " m11=", m11_kill, " m12=", m12_kill));

        // G2. Native `@spec::model("web_tenant_isolation")` exhaustive BFS + upgraded TLA+ spec markers
        var o_wti: u8[>..] = []; var e_wti: u8[>..] = [];
        let rc_wti = proc::run_args([exe_s, "run", "docs/design/web_tenant_isolation.goose"], o_wti, e_wti);

        var t1: u8[>..] = []; var t2: u8[>..] = []; var t3: u8[>..] = [];
        let ok_tla = read_file("docs/design/oidc_bff_flow.tla", t1) &&
                     test::contains(t1[..], "NoLoginCsrf") &&
                     test::contains(t1[..], "NoRefreshToctou") &&
                     test::contains(t1[..], "NoClockSkewBclBypass") &&
                     read_file("docs/design/cert_admission_quorum.tla", t2) &&
                     test::contains(t2[..], "NoUncertifiedVsrCommit") &&
                     test::contains(t2[..], "NoClientVsrSpoof") &&
                     read_file("docs/design/web_tenant_isolation.tla", t3) &&
                     test::contains(t3[..], "NoCrossTenantFanout") &&
                     file_exists("docs/design/web_tenant_isolation.cfg");
        test::check(t, "G2_formal_tla_and_web_tenant_isolation_spec",
                    rc_wti == 0 && test::contains(o_wti[..], "PASS: web_tenant_isolation") && ok_tla,
                    str("rc_wti=", rc_wti, " out=", o_wti[..], " err=", e_wti[..], " tla=", ok_tla));

        // G3. Total planted security mutants killed gate (>= 19 required, 20 implemented, 0 survivors!)
        test::check(t, "G3_all_20_planted_security_mutants_killed",
                    mutants_killed == 20, str("killed=", mutants_killed, "/20"));
    }

    let failed = t.failed;
    test::finish(t, "phase53_infosec_verify");
    if failed != 0 { exit(1); }
}
