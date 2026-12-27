// Zero-SDK TLS 1.3 (memory-BIO), Asymmetric JWS (RS256/PS256/ES256/Ed25519),
// and AES-256-GCM AEAD bindings (`packages/tls_crypto`).
// Quarantined native perimeter; dynamically loads system OpenSSL/BoringSSL/AWS-LC.
namespace tls_crypto;

const ALG_RS256:   i32 = 1;
const ALG_PS256:   i32 = 2;
const ALG_ES256:   i32 = 3;
const ALG_ED25519: i32 = 4;

enum JwsAlg { Rs256, Ps256, Es256, Ed25519 }

pure fn alg_id(a: JwsAlg) -> i32 {
    return match a {
        .Rs256 => ALG_RS256,
        .Ps256 => ALG_PS256,
        .Es256 => ALG_ES256,
        .Ed25519 => ALG_ED25519,
    };
}

extern fn available() -> i64 = "goose_tls_available";
extern fn last_error(out: u8[>..]&) = "goose_tls_last_error";
extern fn version(out: u8[>..]&) = "goose_tls_version";

extern fn raw_ctx_new(is_server: i32, verify_peer: i32, min_tls13: i32,
                      ca_pem: const u8[:], cert_pem: const u8[:],
                      key_pem: const u8[:]) -> u64 = "goose_tls_ctx_new";
extern fn raw_ctx_set_alpn(ctx_h: u64, protos: const u8[:]) -> i32 = "goose_tls_ctx_set_alpn";
extern fn raw_ctx_enable_ktls_keylog(ctx_h: u64) -> i32 = "goose_tls_ctx_enable_ktls_keylog";
extern fn raw_ctx_free(h: u64) = "goose_tls_ctx_free";

extern fn raw_conn_new(ctx_h: u64, is_server: i32, sni: const u8[:],
                       alpn: const u8[:]) -> u64 = "goose_tls_conn_new";
extern fn raw_conn_free(h: u64) = "goose_tls_conn_free";
extern fn raw_feed_net(h: u64, cipher_in: const u8[:]) -> i64 = "goose_tls_feed_net";
extern fn raw_rbio_pending(h: u64) -> i64 = "goose_tls_rbio_pending";
extern fn raw_conn_ktls_secrets(h: u64, cli_out: u8[>..]&, srv_out: u8[>..]&) -> i32 = "goose_tls_conn_ktls_secrets";
extern fn raw_conn_key_update(h: u64, req_update: i32) -> i32 = "goose_tls_conn_key_update";
extern fn raw_drain_net(h: u64, out: u8[>..]&) -> i64 = "goose_tls_drain_net";
extern fn raw_handshake(h: u64) -> i32 = "goose_tls_handshake";
extern fn raw_write_app(h: u64, plain: const u8[:]) -> i64 = "goose_tls_write_app";
extern fn raw_read_app(h: u64, out: u8[>..]&, max_bytes: i64) -> i64 = "goose_tls_read_app";
extern fn raw_shutdown(h: u64) -> i32 = "goose_tls_shutdown";
extern fn raw_conn_version(h: u64, out: u8[>..]&) = "goose_tls_conn_version";
extern fn raw_conn_alpn(h: u64, out: u8[>..]&) = "goose_tls_conn_alpn";

extern fn self_signed_cert(cn: const u8[:], key_pem: const u8[:],
                           cert_pem_out: u8[>..]&) -> i32 = "goose_tls_self_signed_cert";

extern fn keygen_ed25519(priv32_out: u8[>..]&, pub32_out: u8[>..]&) -> i32 = "goose_tls_keygen_ed25519";
extern fn keygen_pem(alg: i32, priv_pem_out: u8[>..]&, pub_pem_out: u8[>..]&) -> i32 = "goose_tls_keygen_pem";

extern fn ed25519_sign_raw(priv32: const u8[:], msg: const u8[:],
                           sig64_out: u8[>..]&) -> i32 = "goose_tls_ed25519_sign";
extern fn ed25519_verify_raw(pub32: const u8[:], msg: const u8[:],
                             sig64: const u8[:]) -> i32 = "goose_tls_ed25519_verify";

extern fn jws_sign_raw(alg: i32, priv_pem: const u8[:], msg: const u8[:],
                       sig_out: u8[>..]&) -> i32 = "goose_tls_jws_sign";
extern fn jws_verify_raw(alg: i32, pub_key: const u8[:], msg: const u8[:],
                         sig: const u8[:]) -> i32 = "goose_tls_jws_verify";
extern fn pkey_parse_raw(alg: i32, pub_key: const u8[:]) -> u64 = "goose_tls_pkey_parse";
extern fn pkey_free_raw(pkey_h: u64) = "goose_tls_pkey_free";
extern fn jws_verify_cached_raw(alg: i32, pkey_h: u64, msg: const u8[:],
                                sig: const u8[:]) -> i32 = "goose_tls_jws_verify_cached";
extern fn kdf_scrypt_raw(pass: const u8[:], salt: const u8[:], n_cost: u64, r_blk: u64,
                         p_par: u64, out_len: i64, out: u8[>..]&) -> i32 = "goose_tls_kdf_scrypt";

extern fn aead_seal_raw(key32: const u8[:], nonce12: const u8[:], aad: const u8[:],
                        plain: const u8[:], out: u8[>..]&) -> i32 = "goose_tls_aead_seal";
extern fn aead_open_raw(key32: const u8[:], nonce12: const u8[:], aad: const u8[:],
                        ct_tag: const u8[:], out: u8[>..]&) -> i32 = "goose_tls_aead_open";

// ---- Linear RAII Wrappers for Memory-BIO TLS 1.3 ----

sealed struct TlsCtx {
    handle: u64 = 0,
}

sealed struct TlsConn {
    handle: u64 = 0,
}

trusted fn ctx_client(verify_peer: bool = true, min_tls13: bool = true,
                      ca_pem: const u8[:] = "", cert_pem: const u8[:] = "",
                      key_pem: const u8[:] = "") -> linear TlsCtx, bool {
    let h = raw_ctx_new(0, if verify_peer { 1 } else { 0 }, if min_tls13 { 1 } else { 0 },
                        ca_pem, cert_pem, key_pem);
    return TlsCtx { handle: h }, h != 0;
}

trusted fn ctx_server(cert_pem: const u8[:], key_pem: const u8[:],
                      ca_pem: const u8[:] = "", verify_client: bool = false,
                      min_tls13: bool = true) -> linear TlsCtx, bool {
    let h = raw_ctx_new(1, if verify_client { 1 } else { 0 }, if min_tls13 { 1 } else { 0 },
                        ca_pem, cert_pem, key_pem);
    return TlsCtx { handle: h }, h != 0;
}

trusted fn ctx_set_alpn(ctx: const TlsCtx&, protos: const u8[:]) -> bool {
    return ctx.handle != 0 && raw_ctx_set_alpn(ctx.handle, protos) == 1;
}

trusted fn ctx_close(ctx: linear TlsCtx) {
    if ctx.handle != 0 { raw_ctx_free(ctx.handle); }
}

trusted fn conn_client(ctx: const TlsCtx&, sni: const u8[:],
                       alpn: const u8[:] = "") -> linear TlsConn, bool {
    let h = raw_conn_new(ctx.handle, 0, sni, alpn);
    return TlsConn { handle: h }, h != 0;
}

trusted fn conn_server(ctx: const TlsCtx&) -> linear TlsConn, bool {
    let h = raw_conn_new(ctx.handle, 1, "", "");
    return TlsConn { handle: h }, h != 0;
}

trusted fn conn_close(conn: linear TlsConn) {
    if conn.handle != 0 { raw_conn_free(conn.handle); }
}

fn conn_feed_net(conn: const TlsConn&, cipher_in: const u8[:]) -> i64 {
    return raw_feed_net(conn.handle, cipher_in);
}

fn conn_drain_net(conn: const TlsConn&, out: u8[>..]&) -> i64 {
    return raw_drain_net(conn.handle, out);
}

fn conn_handshake(conn: const TlsConn&) -> i32 {
    return raw_handshake(conn.handle);
}

fn conn_write_app(conn: const TlsConn&, plain: const u8[:]) -> i64 {
    return raw_write_app(conn.handle, plain);
}

fn conn_read_app(conn: const TlsConn&, out: u8[>..]&, max_bytes: i64 = 16384) -> i64 {
    return raw_read_app(conn.handle, out, max_bytes);
}

fn conn_shutdown(conn: const TlsConn&) -> i32 {
    return raw_shutdown(conn.handle);
}

fn conn_version(conn: const TlsConn&, out: u8[>..]&) {
    raw_conn_version(conn.handle, out);
}

fn conn_alpn(conn: const TlsConn&, out: u8[>..]&) {
    raw_conn_alpn(conn.handle, out);
}

// ---- Typed JWS & AEAD Helpers ----

fn jws_sign(alg: JwsAlg, priv_pem: const u8[:], msg: const u8[:], sig_out: u8[>..]&) -> bool {
    return jws_sign_raw(alg_id(alg), priv_pem, msg, sig_out) == 1;
}

fn jws_verify(alg: JwsAlg, pub_key: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool {
    return jws_verify_raw(alg_id(alg), pub_key, msg, sig) == 1;
}

// `53A-SEC-CRYPTO`: Linear RAII wrapper for cached `EVP_PKEY*` (0 raw-handle UAF / double-free!).
sealed struct CachedPkey {
    handle: u64 = 0,
}

trusted fn pkey_parse(alg: JwsAlg, pub_key: const u8[:]) -> linear CachedPkey, bool {
    let h = pkey_parse_raw(alg_id(alg), pub_key);
    return CachedPkey { handle: h }, h != 0;
}

trusted fn pkey_free(k: linear CachedPkey) {
    if k.handle != 0 { pkey_free_raw(k.handle); }
}

fn jws_verify_cached(alg: JwsAlg, k: const CachedPkey&, msg: const u8[:], sig: const u8[:]) -> bool {
    return k.handle != 0 && jws_verify_cached_raw(alg_id(alg), k.handle, msg, sig) == 1;
}

fn kdf_scrypt(pass: const u8[:], salt: const u8[:], n_cost: u64, r_blk: u64,
              p_par: u64, out_len: i64, out: u8[>..]&) -> bool {
    return kdf_scrypt_raw(pass, salt, n_cost, r_blk, p_par, out_len, out) == 1;
}

fn aead_seal(key32: const u8[:], nonce12: const u8[:], aad: const u8[:],
             plain: const u8[:], out: u8[>..]&) -> bool {
    return aead_seal_raw(key32, nonce12, aad, plain, out) == 1;
}

fn aead_open(key32: const u8[:], nonce12: const u8[:], aad: const u8[:],
             ct_tag: const u8[:], out: u8[>..]&) -> bool {
    return aead_open_raw(key32, nonce12, aad, ct_tag, out) == 1;
}

// ---- Drop-In `merkle_log` `Signer` Seam (Ed25519, 64B Signature) ----

sealed struct Ed25519Signer {
    #secret priv: u8[32] = [0; 32],
    pub:  u8[32] = [0; 32],
}

trusted fn ed25519_signer_generate() -> linear Ed25519Signer, bool {
    var pr: u8[>..] = [];
    var pu: u8[>..] = [];
    if keygen_ed25519(pr, pu) != 1 || pr.len != 32 || pu.len != 32 {
        secure_zero(pr[..]);
        return Ed25519Signer {}, false;
    }
    var s = Ed25519Signer {};
    for i in 0..32 { s.priv[i] = pr[i]; s.pub[i] = pu[i]; }
    secure_zero(pr[..]);
    return s, true;
}

trusted fn ed25519_signer_from_raw(priv32: const u8[32]&, pub32: const u8[32]&) -> linear Ed25519Signer {
    return Ed25519Signer { priv: priv32, pub: pub32 };
}

trusted fn ed25519_signer_zeroize(var s: linear Ed25519Signer) {
    secure_zero(s.priv[..]);
}

// Plugs directly into `merkle_log::sign_checkpoint<S>` / `verify_checkpoint<S>`!
fn sign_bytes(s: const Ed25519Signer&, payload: const u8[:]) -> u8[64] {
    var sig_buf: u8[>..] = [];
    let ok = ed25519_sign_raw(s.priv[..], payload, sig_buf) == 1 && sig_buf.len == 64;
    if !ok { abort("tls_crypto: Ed25519 sign failed"); }
    var out: u8[64] = [0; 64];
    for i in 0..64 { out[i] = sig_buf[i]; }
    return out;
}

fn verify_bytes(s: const Ed25519Signer&, payload: const u8[:], sig: const u8[64]&) -> bool {
    return ed25519_verify_raw(s.pub[..], payload, sig[..]) == 1;
}

// Stage 52B (`CP-205`, `C1`): Non-linear public-key-only `Ed25519Verifier` so zero-trust auditors
// (`ImmuAuditor`) and clients can verify signed checkpoints without ever possessing private key material!
struct Ed25519Verifier {
    pub: u8[32] = [0; 32],
}

pure fn ed25519_verifier_from_pub(pub32: const u8[32]&) -> Ed25519Verifier {
    return Ed25519Verifier { pub: pub32 };
}

pure fn ed25519_verifier_of(s: const Ed25519Signer&) -> Ed25519Verifier {
    return Ed25519Verifier { pub: s.pub };
}

fn verify_bytes(v: const Ed25519Verifier&, payload: const u8[:], sig: const u8[64]&) -> bool {
    return ed25519_verify_raw(v.pub[..], payload, sig[..]) == 1;
}

// ---- Pure-Goose ASN.1 DER SubjectPublicKeyInfo (SPKI) Encoders for JWKs ----
// 100% ABI-stable across OpenSSL 1.1 / 3.x / BoringSSL / AWS-LC without struct layout FFI.

fn der_push_len(out: u8[>..]&, n: i64) {
    assert(n >= 0 && n <= 65535);
    if n < 128 {
        out.push(n as! u8);
    } else if n < 256 {
        out.push(0x81);
        out.push(n as! u8);
    } else {
        out.push(0x82);
        out.push(((n >> 8) & 0xff) as! u8);
        out.push((n & 0xff) as! u8);
    }
}

fn der_push_uint(out: u8[>..]&, bytes: const u8[:]) {
    var s: i64 = 0;
    while s + 1 < bytes.len && bytes[s] == 0 { s += 1; }
    let body = bytes[s..];
    let need_zero = body.len == 0 || (body[0] & 0x80) != 0;
    out.push(0x02);
    der_push_len(out, body.len + (if need_zero { 1 } else { 0 }));
    if need_zero { out.push(0); }
    out.append(body);
}

// Encodes RSA JWK `(n, e)` raw big-endian bytes into DER SubjectPublicKeyInfo for `jws_verify`.
fn jwk_rsa_spki_der(n_bytes: const u8[:], e_bytes: const u8[:], out: u8[>..]&) -> bool {
    var ns: i64 = 0;
    while ns < n_bytes.len && n_bytes[ns] == 0 { ns += 1; }
    var es: i64 = 0;
    while es < e_bytes.len && e_bytes[es] == 0 { es += 1; }
    let nb = n_bytes[ns..];
    let eb = e_bytes[es..];
    if nb.len < 64 || nb.len > 2048 || eb.len == 0 || eb.len > 64 { return false; }
    var inner: u8[>..] = [];
    der_push_uint(inner, nb);
    der_push_uint(inner, eb);
    var rsa_seq: u8[>..] = [];
    rsa_seq.push(0x30);
    der_push_len(rsa_seq, inner.len);
    rsa_seq.append(inner[..]);
    // AlgorithmIdentifier: SEQUENCE { OID rsaEncryption (1.2.840.113549.1.1.1), NULL }
    let alg_id: u8[15] = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
    var bs: u8[>..] = [];
    bs.push(0x03);
    der_push_len(bs, rsa_seq.len + 1);
    bs.push(0x00);
    bs.append(rsa_seq[..]);
    out.push(0x30);
    der_push_len(out, 15 + bs.len);
    out.append(alg_id[..]);
    out.append(bs[..]);
    return true;
}

// Encodes EC P-256 JWK `(x, y)` 32-byte coordinates into DER SubjectPublicKeyInfo for `jws_verify`.
fn jwk_ec_p256_spki_der(x32: const u8[:], y32: const u8[:], out: u8[>..]&) -> bool {
    if x32.len != 32 || y32.len != 32 { return false; }
    // Fixed 27-byte SPKI prefix for id-ecPublicKey + prime256v1 + BIT STRING(66 bytes, 0 unused, 0x04)
    let hdr: u8[27] = [
        0x30, 0x59,
        0x30, 0x13,
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        0x03, 0x42, 0x00, 0x04,
    ];
    out.append(hdr[..]);
    out.append(x32);
    out.append(y32);
    return true;
}

// Encodes Ed25519 JWK 32-byte public key `x` into DER SubjectPublicKeyInfo for `jws_verify`.
fn jwk_ed25519_spki_der(pub32: const u8[:], out: u8[>..]&) -> bool {
    if pub32.len != 32 { return false; }
    let hdr: u8[12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    out.append(hdr[..]);
    out.append(pub32);
    return true;
}

// ---- Stage 43B: `pgwire` Generic Memory-BIO TLS Transport Adapter (`0` stdlib -> packages imports!) ----
// Implements the 7-method `pgwire` TLS BIO protocol (`tls_is_real`, `tls_start`, `tls_handshake`,
// `tls_feed_net`, `tls_drain_net`, `tls_write_app`, `tls_read_app`, `tls_close`) with `min_tls13 = false`
// (supports Postgres TLS 1.2 + TLS 1.3) and SNI = `host`.
struct TlsBio {
    ctx_h:  u64 = 0,
    conn_h: u64 = 0,
}

pure fn ::tls_is_real(t: const tls_crypto::TlsBio&) -> bool {
    let _ = t.ctx_h;
    return true;
}

fn ::tls_close(t: tls_crypto::TlsBio&) {
    if t.conn_h != 0 {
        let _ = tls_crypto::raw_shutdown(t.conn_h);
        tls_crypto::raw_conn_free(t.conn_h);
        t.conn_h = 0;
    }
    if t.ctx_h != 0 {
        tls_crypto::raw_ctx_free(t.ctx_h);
        t.ctx_h = 0;
    }
}

fn ::tls_start(t: tls_crypto::TlsBio&, host: const u8[:], verify_peer: bool, ca_pem: const u8[:]) -> bool {
    ::tls_close(t);
    if tls_crypto::available() == 0 { return false; }
    let ctx_h = tls_crypto::raw_ctx_new(0, if verify_peer { 1 } else { 0 }, 0, ca_pem, "", "");
    if ctx_h == 0 { return false; }
    let conn_h = tls_crypto::raw_conn_new(ctx_h, 0, host, "");
    if conn_h == 0 {
        tls_crypto::raw_ctx_free(ctx_h);
        return false;
    }
    t.ctx_h = ctx_h;
    t.conn_h = conn_h;
    return true;
}

fn ::tls_handshake(t: tls_crypto::TlsBio&) -> i32 {
    if t.conn_h == 0 { return -1; }
    return tls_crypto::raw_handshake(t.conn_h);
}

fn ::tls_feed_net(t: tls_crypto::TlsBio&, data: const u8[:]) -> i64 {
    if t.conn_h == 0 { return -1; }
    return tls_crypto::raw_feed_net(t.conn_h, data);
}

fn ::tls_drain_net(t: tls_crypto::TlsBio&, out: u8[>..]&) -> i64 {
    if t.conn_h == 0 { return -1; }
    return tls_crypto::raw_drain_net(t.conn_h, out);
}

fn ::tls_write_app(t: tls_crypto::TlsBio&, plain: const u8[:]) -> i64 {
    if t.conn_h == 0 { return -1; }
    return tls_crypto::raw_write_app(t.conn_h, plain);
}

fn ::tls_read_app(t: tls_crypto::TlsBio&, out: u8[>..]&, max_bytes: i64) -> i64 {
    if t.conn_h == 0 { return -1; }
    return tls_crypto::raw_read_app(t.conn_h, out, max_bytes);
}
