/* Zero-SDK TLS 1.3 (memory-BIO) + Asymmetric JWS (RS256/PS256/ES256/Ed25519) + AES-256-GCM
 * for Gfork (`packages/tls_crypto`).
 *
 * Dynamically loads system OpenSSL 3 / BoringSSL / AWS-LC via LoadLibraryExA / dlopen.
 * Zero OpenSSL headers or link-time SDK dependencies required.
 * Quarantined under `--audit-policy` allowlist; differential-checked via `@verify::shadow`.
 */
#include "goose.h"
#include <limits.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#ifndef LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
#define LOAD_LIBRARY_SEARCH_DEFAULT_DIRS 0x00001000
#endif
typedef HMODULE tc_dl_t;
static tc_dl_t tc_dl_open(const char *p) { return LoadLibraryExA(p, NULL, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS); }
static tc_dl_t tc_dl_open_path(const char *p) {
    return LoadLibraryExA(p, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
}
static void tc_dl_close(tc_dl_t h) { if (h) FreeLibrary(h); }
static void *tc_dl_sym(tc_dl_t h, const char *s) { return (void *)GetProcAddress(h, s); }
#define TC_TLS __declspec(thread)
#else
#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
typedef void *tc_dl_t;
static tc_dl_t tc_dl_open(const char *p) { return dlopen(p, RTLD_LAZY | RTLD_LOCAL); }
static tc_dl_t tc_dl_open_path(const char *p) { return dlopen(p, RTLD_LAZY | RTLD_LOCAL); }
static void tc_dl_close(tc_dl_t h) { if (h) dlclose(h); }
static void *tc_dl_sym(tc_dl_t h, const char *s) { return dlsym(h, s); }
#define TC_TLS __thread
#endif

#pragma pack(push, 1)
typedef struct { const uint8_t *data; int64_t len; } gtc_sl_cu8;
#pragma pack(pop)

/* ---- Stable OpenSSL ABI constants (OpenSSL 1.1 / 3.x / BoringSSL / AWS-LC) ---- */
#define TC_SSL_CTRL_EXTRA_CHAIN_CERT        14
#define TC_SSL_CTRL_SET_TLSEXT_HOSTNAME     55
#define TC_TLSEXT_NAMETYPE_HOST_NAME        0
#define TC_SSL_CTRL_SET_MIN_PROTO_VERSION   123
#define TC_TLS1_2_VERSION                   0x0303
#define TC_TLS1_3_VERSION                   0x0304
#define TC_SSL_VERIFY_NONE                  0x00
#define TC_SSL_VERIFY_PEER                  0x01
#define TC_SSL_VERIFY_FAIL_IF_NO_PEER_CERT  0x02
#define TC_SSL_ERROR_NONE                   0
#define TC_SSL_ERROR_WANT_READ              2
#define TC_SSL_ERROR_WANT_WRITE             3
#define TC_SSL_ERROR_ZERO_RETURN            6
#define TC_SSL_TLSEXT_ERR_OK                0
#define TC_SSL_TLSEXT_ERR_NOACK             3

#define TC_BIO_CTRL_PENDING                 10
#define TC_BIO_CTRL_INFO                    3

#define TC_EVP_PKEY_RSA                     6
#define TC_EVP_PKEY_EC                      408
#define TC_EVP_PKEY_ED25519                 1087
#define TC_NID_X9_62_PRIME256V1             415
#define TC_RSA_PKCS1_PSS_PADDING            6
#define TC_RSA_PSS_SALTLEN_DIGEST           (-1)

#define TC_EVP_CTRL_GCM_SET_IVLEN           0x9
#define TC_EVP_CTRL_GCM_GET_TAG             0x10
#define TC_EVP_CTRL_GCM_SET_TAG             0x11

#define TC_ALG_RS256                        1
#define TC_ALG_PS256                        2
#define TC_ALG_ES256                        3
#define TC_ALG_ED25519                      4

typedef struct {
    int ok;
    tc_dl_t libcrypto;
    tc_dl_t libssl;
    char init_err[512];

    /* libcrypto: ERR & BIO */
    unsigned long (*ERR_get_error)(void);
    void (*ERR_clear_error)(void);
    void (*ERR_error_string_n)(unsigned long e, char *buf, size_t len);
    const char *(*OpenSSL_version)(int t);
    const void *(*BIO_s_mem)(void);
    void *(*BIO_new)(const void *type);
    void *(*BIO_new_mem_buf)(const void *buf, int len);
    int (*BIO_free)(void *a);
    int (*BIO_read)(void *b, void *data, int dlen);
    int (*BIO_write)(void *b, const void *data, int dlen);
    long (*BIO_ctrl)(void *bp, int cmd, long larg, void *parg);

    /* libcrypto: X509 / PEM / ASN1 */
    void *(*PEM_read_bio_X509)(void *bp, void **x, void *cb, void *u);
    void *(*PEM_read_bio_PrivateKey)(void *bp, void **x, void *cb, void *u);
    void *(*PEM_read_bio_PUBKEY)(void *bp, void **x, void *cb, void *u);
    int (*PEM_write_bio_PrivateKey)(void *bp, void *x, const void *enc,
                                    unsigned char *kstr, int klen, void *cb, void *u);
    int (*PEM_write_bio_PUBKEY)(void *bp, void *x);
    int (*PEM_write_bio_X509)(void *bp, void *x);
    void *(*d2i_PUBKEY)(void **a, const unsigned char **pp, long length);
    void *(*d2i_X509)(void **a, const unsigned char **pp, long length);
    void (*X509_free)(void *x);
    void *(*X509_new)(void);
    int (*X509_set_version)(void *x, long version);
    int (*ASN1_INTEGER_set)(void *a, long v);
    void *(*X509_get_serialNumber)(void *x);
    void *(*X509_gmtime_adj)(void *s, long adj);
    void *(*X509_getm_notBefore)(const void *x);
    void *(*X509_getm_notAfter)(const void *x);
    int (*X509_set_pubkey)(void *x, void *pkey);
    void *(*X509_get_subject_name)(const void *x);
    int (*X509_set_issuer_name)(void *x, void *name);
    int (*X509_NAME_add_entry_by_txt)(void *name, const char *field, int type,
                                      const unsigned char *bytes, int len, int loc, int set);
    int (*X509_sign)(void *x, void *pkey, const void *md);
    int (*X509_STORE_add_cert)(void *ctx, void *x);
    /* `53B-SEC-CLUSTER`: Peer cert DER / SHA-256 + SAN/CA X.509 extension issuance */
    int (*i2d_X509)(void *x, unsigned char **out);
    int (*X509_digest)(const void *data, const void *type, unsigned char *md, unsigned int *len);
    void *(*X509V3_EXT_conf_nid)(void *conf, void *ctx, int ext_nid, const char *value);
    int (*X509_add_ext)(void *x, void *ex, int loc);
    void (*X509_EXTENSION_free)(void *a);

    /* libcrypto: EVP_PKEY / DigestSign / DigestVerify / Keygen */
    void (*EVP_PKEY_free)(void *pkey);
    int (*EVP_PKEY_get_base_id)(const void *pkey);
    int (*EVP_PKEY_base_id)(const void *pkey);
    int (*EVP_PKEY_get_bits)(const void *pkey);
    int (*EVP_PKEY_bits)(const void *pkey);
    int (*EVP_PKEY_get_utf8_string_param)(const void *pkey, const char *key_name,
                                          char *str, size_t max_buf_sz, size_t *out_sz);
    const void *(*EVP_PKEY_get0_EC_KEY)(const void *pkey);
    const void *(*EC_KEY_get0_group)(const void *key);
    int (*EC_GROUP_get_curve_name)(const void *group);
    void *(*EVP_PKEY_new_raw_private_key)(int type, void *e, const unsigned char *priv, size_t len);
    void *(*EVP_PKEY_new_raw_public_key)(int type, void *e, const unsigned char *pub, size_t len);
    int (*EVP_PKEY_get_raw_private_key)(const void *pkey, unsigned char *priv, size_t *len);
    int (*EVP_PKEY_get_raw_public_key)(const void *pkey, unsigned char *pub, size_t *len);
    void *(*EVP_PKEY_CTX_new_id)(int id, void *e);
    void (*EVP_PKEY_CTX_free)(void *ctx);
    int (*EVP_PKEY_keygen_init)(void *ctx);
    int (*EVP_PKEY_keygen)(void *ctx, void **ppkey);
    int (*EVP_PKEY_CTX_set_rsa_keygen_bits)(void *ctx, int bits);
    int (*EVP_PKEY_CTX_set_ec_paramgen_curve_nid)(void *ctx, int nid);
    int (*EVP_PKEY_CTX_set_rsa_padding)(void *ctx, int pad);
    int (*EVP_PKEY_CTX_set_rsa_pss_saltlen)(void *ctx, int len);
    int (*EVP_PKEY_CTX_set_rsa_mgf1_md)(void *ctx, const void *md);
    int (*EVP_PKEY_CTX_ctrl)(void *ctx, int keytype, int optype, int cmd, int p1, void *p2);

    const void *(*EVP_sha256)(void);
    void *(*EVP_MD_CTX_new)(void);
    void (*EVP_MD_CTX_free)(void *ctx);
    int (*EVP_DigestSignInit)(void *ctx, void **pctx, const void *type, void *e, void *pkey);
    int (*EVP_DigestSign)(void *ctx, unsigned char *sigret, size_t *siglen,
                          const unsigned char *tbs, size_t tbslen);
    int (*EVP_DigestVerifyInit)(void *ctx, void **pctx, const void *type, void *e, void *pkey);
    int (*EVP_DigestVerify)(void *ctx, const unsigned char *sigret, size_t siglen,
                            const unsigned char *tbs, size_t tbslen);

    /* libcrypto: AES-256-GCM AEAD */
    const void *(*EVP_aes_256_gcm)(void);
    void *(*EVP_CIPHER_CTX_new)(void);
    void (*EVP_CIPHER_CTX_free)(void *ctx);
    int (*EVP_EncryptInit_ex)(void *ctx, const void *cipher, void *impl,
                              const unsigned char *key, const unsigned char *iv);
    int (*EVP_EncryptUpdate)(void *ctx, unsigned char *out, int *outl,
                             const unsigned char *in, int inl);
    int (*EVP_EncryptFinal_ex)(void *ctx, unsigned char *out, int *outl);
    int (*EVP_DecryptInit_ex)(void *ctx, const void *cipher, void *impl,
                              const unsigned char *key, const unsigned char *iv);
    int (*EVP_DecryptUpdate)(void *ctx, unsigned char *out, int *outl,
                             const unsigned char *in, int inl);
    int (*EVP_DecryptFinal_ex)(void *ctx, unsigned char *out, int *outl);
    int (*EVP_CIPHER_CTX_ctrl)(void *ctx, int type, int arg, void *ptr);

    /* libssl: TLS 1.3 memory-BIO */
    const void *(*TLS_client_method)(void);
    const void *(*TLS_server_method)(void);
    void *(*SSL_CTX_new)(const void *meth);
    void (*SSL_CTX_free)(void *ctx);
    int (*SSL_CTX_up_ref)(void *ctx);
    long (*SSL_CTX_ctrl)(void *ctx, int cmd, long larg, void *parg);
    int (*SSL_CTX_set_min_proto_version)(void *ctx, uint16_t version);
    void (*SSL_CTX_set_verify)(void *ctx, int mode, void *cb);
    int (*SSL_get_verify_mode)(const void *ssl);
    int (*SSL_CTX_set1_groups_list)(void *ctx, const char *list);
    int (*SSL_CTX_set_default_verify_paths)(void *ctx);
    void *(*SSL_CTX_get_cert_store)(const void *ctx);
    int (*SSL_CTX_use_certificate)(void *ctx, void *x);
    int (*SSL_CTX_use_PrivateKey)(void *ctx, void *pkey);
    int (*SSL_CTX_check_private_key)(const void *ctx);
    void (*SSL_CTX_set_alpn_select_cb)(void *ctx,
                                       int (*cb)(void *ssl, const unsigned char **out,
                                                 unsigned char *outlen,
                                                 const unsigned char *in, unsigned int inlen,
                                                 void *arg),
                                       void *arg);

    void *(*SSL_new)(void *ctx);
    void (*SSL_free)(void *ssl);
    void *(*SSL_get_SSL_CTX)(const void *ssl);
    void (*SSL_set_bio)(void *ssl, void *rbio, void *wbio);
    void (*SSL_set_connect_state)(void *ssl);
    void (*SSL_set_accept_state)(void *ssl);
    long (*SSL_ctrl)(void *ssl, int cmd, long larg, void *parg);
    int (*SSL_set1_host)(void *ssl, const char *hostname);
    void *(*SSL_get0_param)(void *ssl);
    int (*X509_VERIFY_PARAM_set1_ip_asc)(void *param, const char *ipasc);
    int (*SSL_set_alpn_protos)(void *ssl, const unsigned char *protos, unsigned int protos_len);
    void (*SSL_get0_alpn_selected)(const void *ssl, const unsigned char **data, unsigned int *len);
    int (*SSL_do_handshake)(void *ssl);
    int (*SSL_read)(void *ssl, void *buf, int num);
    int (*SSL_write)(void *ssl, const void *buf, int num);
    int (*SSL_shutdown)(void *ssl);
    int (*SSL_get_error)(const void *ssl, int ret);
    const char *(*SSL_get_version)(const void *ssl);
    /* `53B-TLS1`: Handshake-dropped kTLS keylog + 0-ticket + cipher-id + key_update */
    void (*SSL_CTX_set_keylog_callback)(void *ctx, void (*cb)(const void *ssl, const char *line));
    int (*SSL_CTX_set_num_tickets)(void *ctx, size_t num_tickets);
    int (*SSL_CTX_set_ciphersuites)(void *ctx, const char *str);
    int (*SSL_set_ex_data)(void *ssl, int idx, void *data);
    void *(*SSL_get_ex_data)(const void *ssl, int idx);
    const void *(*SSL_get_current_cipher)(const void *ssl);
    uint32_t (*SSL_CIPHER_get_id)(const void *c);
    int (*SSL_key_update)(void *ssl, int updatetype);
    /* `53B-SEC-CLUSTER`: Verified mTLS peer certificate extraction (OpenSSL 3 / 1.1 / BoringSSL) */
    void *(*SSL_get1_peer_certificate)(const void *ssl);
    void *(*SSL_get_peer_certificate)(const void *ssl);
    long (*SSL_get_verify_result)(const void *ssl);

    /* `53A-SEC-CRYPTO`: OWASP scrypt KDF & CSPRNG serial */
    int (*EVP_PBE_scrypt)(const char *pass, size_t passlen, const unsigned char *salt,
                          size_t saltlen, uint64_t N, uint64_t r, uint64_t p, uint64_t maxmem,
                          unsigned char *key, size_t keylen);
    int (*RAND_bytes)(unsigned char *buf, int num);
} tc_api_t;

static tc_api_t g_tc;
static TC_TLS char g_tc_err[512];

static void tc_secure_zero(void *ptr, size_t n) {
    if (!ptr || n == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < n; i++) p[i] = 0;
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#elif defined(_MSC_VER)
    _ReadWriteBarrier();
#endif
}

static int tc_valid_sl(gtc_sl_cu8 s, int64_t max_len) {
    return s.len >= 0 && s.len <= max_len && (s.len == 0 || s.data != NULL);
}

static void tc_set_err(const char *msg) {
    if (!msg) { g_tc_err[0] = 0; return; }
    snprintf(g_tc_err, sizeof(g_tc_err), "%s", msg);
}

static void tc_clear_ossl_err(void) {
    if (g_tc.ERR_clear_error) g_tc.ERR_clear_error();
}

static void tc_capture_ossl_err(const char *prefix) {
    if (g_tc.ERR_get_error && g_tc.ERR_error_string_n) {
        unsigned long e = g_tc.ERR_get_error();
        if (e != 0) {
            char buf[256];
            buf[0] = 0;
            g_tc.ERR_error_string_n(e, buf, sizeof(buf));
            snprintf(g_tc_err, sizeof(g_tc_err), "%s: %s", prefix, buf);
            tc_clear_ossl_err();
            return;
        }
    }
    tc_set_err(prefix);
}

static void tc_append_bytes(gs_rref out, const uint8_t *src, int64_t len) {
    if (!src || len <= 0) return;
    gs_bld_append(out, src, len);
}

static void *tc_bio_from_slice(gtc_sl_cu8 s) {
    if (!tc_valid_sl(s, INT_MAX) || s.len <= 0) return NULL;
    return g_tc.BIO_new_mem_buf(s.data, (int)s.len);
}

static int tc_pkey_base_id(const void *pkey) {
    if (g_tc.EVP_PKEY_get_base_id) return g_tc.EVP_PKEY_get_base_id(pkey);
    if (g_tc.EVP_PKEY_base_id) return g_tc.EVP_PKEY_base_id(pkey);
    return 0;
}

static int tc_pkey_bits(const void *pkey) {
    if (g_tc.EVP_PKEY_get_bits) return g_tc.EVP_PKEY_get_bits(pkey);
    if (g_tc.EVP_PKEY_bits) return g_tc.EVP_PKEY_bits(pkey);
    return 0;
}

static int tc_key_is_p256(const void *pkey) {
    if (g_tc.EVP_PKEY_get_utf8_string_param) {
        char grp[64];
        size_t glen = 0;
        memset(grp, 0, sizeof(grp));
        if (g_tc.EVP_PKEY_get_utf8_string_param(pkey, "group", grp, sizeof(grp), &glen) == 1) {
            return strcmp(grp, "prime256v1") == 0 || strcmp(grp, "P-256") == 0 ||
                   strcmp(grp, "secp256r1") == 0;
        }
        return 0;
    }
    if (g_tc.EVP_PKEY_get0_EC_KEY && g_tc.EC_KEY_get0_group && g_tc.EC_GROUP_get_curve_name) {
        const void *ec = g_tc.EVP_PKEY_get0_EC_KEY(pkey);
        const void *gr = ec ? g_tc.EC_KEY_get0_group(ec) : NULL;
        return gr != NULL && g_tc.EC_GROUP_get_curve_name(gr) == TC_NID_X9_62_PRIME256V1;
    }
    return 0;
}

static int tc_key_matches_alg(int32_t alg, const void *pkey) {
    int id = tc_pkey_base_id(pkey);
    if (alg == TC_ALG_RS256 || alg == TC_ALG_PS256) return id == TC_EVP_PKEY_RSA && tc_pkey_bits(pkey) >= 2048;
    if (alg == TC_ALG_ES256) return id == TC_EVP_PKEY_EC && tc_pkey_bits(pkey) == 256 && tc_key_is_p256(pkey);
    if (alg == TC_ALG_ED25519) return id == TC_EVP_PKEY_ED25519;
    return 0;
}

static tc_dl_t tc_open_pair(const char *dir, const char *name) {
    if (!dir || !*dir) return tc_dl_open(name);
    char buf[512];
#ifdef _WIN32
    snprintf(buf, sizeof(buf), "%s\\%s", dir, name);
#else
    snprintf(buf, sizeof(buf), "%s/%s", dir, name);
#endif
    return tc_dl_open_path(buf);
}

static void tc_load_once_impl(void) {
    g_tc.ok = 0;
    const char *env_dir = getenv("GOOSE_OPENSSL_DIR");
#ifdef _WIN32
    const char *dirs[] = {
        env_dir,
        "",
        "C:\\Program Files\\Git\\mingw64\\bin",
        "C:\\Program Files\\OpenSSL-Win64\\bin",
    };
    const char *cn[] = { "libcrypto-3-x64.dll", "libcrypto-1_1-x64.dll", "libcrypto.dll" };
    const char *sn[] = { "libssl-3-x64.dll", "libssl-1_1-x64.dll", "libssl.dll" };
#elif defined(__APPLE__)
    const char *dirs[] = { env_dir, "", "/opt/homebrew/opt/openssl@3/lib", "/usr/local/opt/openssl@3/lib" };
    const char *cn[] = { "libcrypto.3.dylib", "libcrypto.dylib" };
    const char *sn[] = { "libssl.3.dylib", "libssl.dylib" };
#else
    const char *dirs[] = { env_dir, "" };
    const char *cn[] = { "libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so" };
    const char *sn[] = { "libssl.so.3", "libssl.so.1.1", "libssl.so" };
#endif
    for (size_t di = 0; di < sizeof(dirs) / sizeof(dirs[0]) && !g_tc.libcrypto; di++) {
        if (!dirs[di]) continue;
        for (size_t ci = 0; ci < sizeof(cn) / sizeof(cn[0]); ci++) {
            /* Load libssl FIRST with altered search path so it pulls its own sibling libcrypto,
               never mixing two CRT heaps when another dir in PATH only has libcrypto. */
            tc_dl_t hs = tc_open_pair(dirs[di], sn[ci]);
            if (!hs) continue;
            tc_dl_t hc = tc_open_pair(dirs[di], cn[ci]);
            if (hc) {
                g_tc.libcrypto = hc;
                g_tc.libssl = hs;
                break;
            }
            tc_dl_close(hs);
        }
    }
    if (!g_tc.libcrypto || !g_tc.libssl) {
        snprintf(g_tc.init_err, sizeof(g_tc.init_err),
                 "tls_crypto: unable to load system OpenSSL (libcrypto/libssl); set GOOSE_OPENSSL_DIR if needed");
        return;
    }

#define FAIL_INIT(msg) do { \
    snprintf(g_tc.init_err, sizeof(g_tc.init_err), "%s", (msg)); \
    tc_dl_close(g_tc.libssl); tc_dl_close(g_tc.libcrypto); \
    g_tc.libssl = NULL; g_tc.libcrypto = NULL; \
    return; \
} while (0)
#define LOAD_C(sym) do { *(void **)(&g_tc.sym) = tc_dl_sym(g_tc.libcrypto, #sym); \
    if (!g_tc.sym) FAIL_INIT("tls_crypto: missing libcrypto symbol " #sym); } while (0)
#define LOAD_C_OPT(sym) do { *(void **)(&g_tc.sym) = tc_dl_sym(g_tc.libcrypto, #sym); } while (0)
#define LOAD_S(sym) do { *(void **)(&g_tc.sym) = tc_dl_sym(g_tc.libssl, #sym); \
    if (!g_tc.sym) FAIL_INIT("tls_crypto: missing libssl symbol " #sym); } while (0)
#define LOAD_S_OPT(sym) do { *(void **)(&g_tc.sym) = tc_dl_sym(g_tc.libssl, #sym); } while (0)

    LOAD_C(ERR_get_error);
    LOAD_C_OPT(ERR_clear_error);
    LOAD_C(ERR_error_string_n);
    LOAD_C_OPT(OpenSSL_version);
    LOAD_C(BIO_s_mem);
    LOAD_C(BIO_new);
    LOAD_C(BIO_new_mem_buf);
    LOAD_C(BIO_free);
    LOAD_C(BIO_read);
    LOAD_C(BIO_write);
    LOAD_C(BIO_ctrl);

    LOAD_C(PEM_read_bio_X509);
    LOAD_C(PEM_read_bio_PrivateKey);
    LOAD_C(PEM_read_bio_PUBKEY);
    LOAD_C(PEM_write_bio_PrivateKey);
    LOAD_C(PEM_write_bio_PUBKEY);
    LOAD_C(PEM_write_bio_X509);
    LOAD_C(d2i_PUBKEY);
    LOAD_C_OPT(d2i_X509);
    LOAD_C(X509_free);
    LOAD_C(X509_new);
    LOAD_C(X509_set_version);
    LOAD_C(ASN1_INTEGER_set);
    LOAD_C(X509_get_serialNumber);
    LOAD_C(X509_gmtime_adj);
    LOAD_C(X509_getm_notBefore);
    LOAD_C(X509_getm_notAfter);
    LOAD_C(X509_set_pubkey);
    LOAD_C(X509_get_subject_name);
    LOAD_C(X509_set_issuer_name);
    LOAD_C(X509_NAME_add_entry_by_txt);
    LOAD_C(X509_sign);
    LOAD_C(X509_STORE_add_cert);
    LOAD_C_OPT(i2d_X509);
    LOAD_C_OPT(X509_digest);
    LOAD_C_OPT(X509V3_EXT_conf_nid);
    LOAD_C_OPT(X509_add_ext);
    LOAD_C_OPT(X509_EXTENSION_free);

    LOAD_C(EVP_PKEY_free);
    LOAD_C_OPT(EVP_PKEY_get_base_id);
    LOAD_C_OPT(EVP_PKEY_base_id);
    LOAD_C_OPT(EVP_PKEY_get_bits);
    LOAD_C_OPT(EVP_PKEY_bits);
    LOAD_C_OPT(EVP_PKEY_get_utf8_string_param);
    LOAD_C_OPT(EVP_PKEY_get0_EC_KEY);
    LOAD_C_OPT(EC_KEY_get0_group);
    LOAD_C_OPT(EC_GROUP_get_curve_name);
    if (!g_tc.EVP_PKEY_get_base_id && !g_tc.EVP_PKEY_base_id)
        FAIL_INIT("tls_crypto: missing EVP_PKEY_get_base_id/EVP_PKEY_base_id");
    if (!g_tc.EVP_PKEY_get_bits && !g_tc.EVP_PKEY_bits)
        FAIL_INIT("tls_crypto: missing EVP_PKEY_get_bits/EVP_PKEY_bits");
    LOAD_C(EVP_PKEY_new_raw_private_key);
    LOAD_C(EVP_PKEY_new_raw_public_key);
    LOAD_C(EVP_PKEY_get_raw_private_key);
    LOAD_C(EVP_PKEY_get_raw_public_key);
    LOAD_C(EVP_PKEY_CTX_new_id);
    LOAD_C(EVP_PKEY_CTX_free);
    LOAD_C(EVP_PKEY_keygen_init);
    LOAD_C(EVP_PKEY_keygen);
    LOAD_C_OPT(EVP_PKEY_CTX_set_rsa_keygen_bits);
    LOAD_C_OPT(EVP_PKEY_CTX_set_ec_paramgen_curve_nid);
    LOAD_C_OPT(EVP_PKEY_CTX_set_rsa_padding);
    LOAD_C_OPT(EVP_PKEY_CTX_set_rsa_pss_saltlen);
    LOAD_C_OPT(EVP_PKEY_CTX_set_rsa_mgf1_md);
    LOAD_C(EVP_PKEY_CTX_ctrl);

    LOAD_C(EVP_sha256);
    LOAD_C(EVP_MD_CTX_new);
    LOAD_C(EVP_MD_CTX_free);
    LOAD_C(EVP_DigestSignInit);
    LOAD_C(EVP_DigestSign);
    LOAD_C(EVP_DigestVerifyInit);
    LOAD_C(EVP_DigestVerify);

    LOAD_C(EVP_aes_256_gcm);
    LOAD_C(EVP_CIPHER_CTX_new);
    LOAD_C(EVP_CIPHER_CTX_free);
    LOAD_C(EVP_EncryptInit_ex);
    LOAD_C(EVP_EncryptUpdate);
    LOAD_C(EVP_EncryptFinal_ex);
    LOAD_C(EVP_DecryptInit_ex);
    LOAD_C(EVP_DecryptUpdate);
    LOAD_C(EVP_DecryptFinal_ex);
    LOAD_C(EVP_CIPHER_CTX_ctrl);

    LOAD_S(TLS_client_method);
    LOAD_S(TLS_server_method);
    LOAD_S(SSL_CTX_new);
    LOAD_S(SSL_CTX_free);
    LOAD_S_OPT(SSL_CTX_up_ref);
    LOAD_S(SSL_CTX_ctrl);
    LOAD_S_OPT(SSL_CTX_set_min_proto_version);
    LOAD_S(SSL_CTX_set_verify);
    LOAD_S_OPT(SSL_get_verify_mode);
    LOAD_S_OPT(SSL_CTX_set1_groups_list);
    LOAD_S(SSL_CTX_set_default_verify_paths);
    LOAD_S(SSL_CTX_get_cert_store);
    LOAD_S(SSL_CTX_use_certificate);
    LOAD_S(SSL_CTX_use_PrivateKey);
    LOAD_S(SSL_CTX_check_private_key);
    LOAD_S_OPT(SSL_CTX_set_alpn_select_cb);

    LOAD_S(SSL_new);
    LOAD_S(SSL_free);
    LOAD_S_OPT(SSL_get_SSL_CTX);
    LOAD_S(SSL_set_bio);
    LOAD_S(SSL_set_connect_state);
    LOAD_S(SSL_set_accept_state);
    LOAD_S(SSL_ctrl);
    LOAD_S(SSL_set1_host);
    LOAD_S_OPT(SSL_get0_param);
    LOAD_C_OPT(X509_VERIFY_PARAM_set1_ip_asc);
    LOAD_S_OPT(SSL_set_alpn_protos);
    LOAD_S_OPT(SSL_get0_alpn_selected);
    LOAD_S(SSL_do_handshake);
    LOAD_S(SSL_read);
    LOAD_S(SSL_write);
    LOAD_S(SSL_shutdown);
    LOAD_S(SSL_get_error);
    LOAD_S_OPT(SSL_get_version);
    LOAD_S_OPT(SSL_CTX_set_keylog_callback);
    LOAD_S_OPT(SSL_CTX_set_num_tickets);
    LOAD_S_OPT(SSL_CTX_set_ciphersuites);
    LOAD_S_OPT(SSL_set_ex_data);
    LOAD_S_OPT(SSL_get_ex_data);
    LOAD_S_OPT(SSL_get_current_cipher);
    LOAD_S_OPT(SSL_CIPHER_get_id);
    LOAD_S_OPT(SSL_key_update);
    LOAD_S_OPT(SSL_get1_peer_certificate);
    LOAD_S_OPT(SSL_get_peer_certificate);
    LOAD_S_OPT(SSL_get_verify_result);
    LOAD_C_OPT(EVP_PBE_scrypt);
    LOAD_C_OPT(RAND_bytes);

#undef FAIL_INIT
#undef LOAD_C
#undef LOAD_C_OPT
#undef LOAD_S
#undef LOAD_S_OPT

    g_tc.ok = 1;
}

#ifdef _WIN32
static INIT_ONCE g_tc_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK tc_init_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once; (void)param; (void)ctx;
    tc_load_once_impl();
    return TRUE;
}
static int tc_ensure_loaded(void) {
    InitOnceExecuteOnce(&g_tc_once, tc_init_cb, NULL, NULL);
    if (!g_tc.ok && g_tc_err[0] == 0) tc_set_err(g_tc.init_err);
    return g_tc.ok;
}
#else
static pthread_once_t g_tc_once = PTHREAD_ONCE_INIT;
static int tc_ensure_loaded(void) {
    pthread_once(&g_tc_once, tc_load_once_impl);
    if (!g_tc.ok && g_tc_err[0] == 0) tc_set_err(g_tc.init_err);
    return g_tc.ok;
}
#endif

/* ---- Public FFI: Capability / Diagnostics ---- */

int64_t goose_tls_available(void) {
    return tc_ensure_loaded() ? 1 : 0;
}

void goose_tls_last_error(gs_rref out) {
    const char *e = g_tc_err[0] ? g_tc_err : g_tc.init_err;
    tc_append_bytes(out, (const uint8_t *)e, (int64_t)strlen(e));
}

void goose_tls_version(gs_rref out) {
    if (!tc_ensure_loaded() || !g_tc.OpenSSL_version) return;
    const char *v = g_tc.OpenSSL_version(0);
    if (v) tc_append_bytes(out, (const uint8_t *)v, (int64_t)strlen(v));
}

/* ---- Public FFI: Non-Blocking TLS 1.3 Memory-BIO ---- */

#ifdef _WIN32
static SRWLOCK g_tc_pool_lock = SRWLOCK_INIT;
static void tc_pool_lock(void) { AcquireSRWLockExclusive(&g_tc_pool_lock); }
static void tc_pool_unlock(void) { ReleaseSRWLockExclusive(&g_tc_pool_lock); }
#else
static pthread_mutex_t g_tc_pool_lock = PTHREAD_MUTEX_INITIALIZER;
static void tc_pool_lock(void) { pthread_mutex_lock(&g_tc_pool_lock); }
static void tc_pool_unlock(void) { pthread_mutex_unlock(&g_tc_pool_lock); }
#endif

/* 4-slot default client SSL_CTX pool indexed by `(verify_peer ? 2 : 0) | (min_tls13 ? 1 : 0)`.
   Amortizes OS root CA store parsing (100+ certs) across all outbound HTTPS/S3/OIDC connections. */
static void *g_tc_client_ctx_pool[4] = { NULL, NULL, NULL, NULL };

/* Bounded server ALPN wire-list registry keyed by `SSL_CTX*`. */
#define TC_MAX_ALPN_CTXS 64
typedef struct {
    void *ctx;
    uint8_t protos[256];
    unsigned int len;
    int active_conns;
    int ctx_freed;
} tc_alpn_slot_t;
static tc_alpn_slot_t g_tc_alpn_slots[TC_MAX_ALPN_CTXS];

static int tc_alpn_select_cb(void *ssl, const unsigned char **out, unsigned char *outlen,
                             const unsigned char *in, unsigned int inlen, void *arg) {
    if (!in || inlen == 0 || !arg) return TC_SSL_TLSEXT_ERR_NOACK;
    uintptr_t idx = (uintptr_t)arg - 1;
    if (idx >= TC_MAX_ALPN_CTXS) return TC_SSL_TLSEXT_ERR_NOACK;
    void *owner_ctx = (ssl && g_tc.SSL_get_SSL_CTX) ? g_tc.SSL_get_SSL_CTX(ssl) : NULL;
    uint8_t srv[256];
    unsigned int slen = 0;
    tc_pool_lock();
    if (g_tc_alpn_slots[idx].ctx != NULL &&
        (!owner_ctx || g_tc_alpn_slots[idx].ctx == owner_ctx) &&
        g_tc_alpn_slots[idx].len <= sizeof(srv)) {
        slen = g_tc_alpn_slots[idx].len;
        memcpy(srv, g_tc_alpn_slots[idx].protos, slen);
    }
    tc_pool_unlock();
    if (slen == 0) return TC_SSL_TLSEXT_ERR_NOACK;
    /* RFC 7301 server-preference match; `*out` points directly into OpenSSL's `in` buffer. */
    unsigned int sp = 0;
    while (sp < slen) {
        unsigned int l = srv[sp++];
        if (l == 0 || sp + l > slen) break;
        unsigned int cp = 0;
        while (cp < inlen) {
            unsigned int cl = in[cp++];
            if (cl == 0 || cp + cl > inlen) break;
            if (cl == l && memcmp(srv + sp, in + cp, l) == 0) {
                *out = in + cp;
                *outlen = (unsigned char)cl;
                return TC_SSL_TLSEXT_ERR_OK;
            }
            cp += cl;
        }
        sp += l;
    }
    return TC_SSL_TLSEXT_ERR_NOACK;
}

#ifdef _WIN32
/* Dynamic Windows CryptoAPI ROOT store import (zero link-time crypt32 dependency). */
typedef struct {
    DWORD dwCertEncodingType;
    const BYTE *pbCertEncoded;
    DWORD cbCertEncoded;
    void *pCertInfo;
    void *hCertStore;
} tc_win_cert_ctx_t;

static int tc_load_win_root_certs(void *store) {
    if (!store || !g_tc.d2i_X509 || !g_tc.X509_STORE_add_cert) return 0;
    HMODULE hcrypt = LoadLibraryExA("crypt32.dll", NULL, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    if (!hcrypt) return 0;
    typedef void *(WINAPI *fn_open_t)(ULONG_PTR, LPCSTR);
    typedef const tc_win_cert_ctx_t *(WINAPI *fn_enum_t)(void *, const tc_win_cert_ctx_t *);
    typedef BOOL (WINAPI *fn_close_t)(void *, DWORD);
    fn_open_t pOpen = (fn_open_t)GetProcAddress(hcrypt, "CertOpenSystemStoreA");
    fn_enum_t pEnum = (fn_enum_t)GetProcAddress(hcrypt, "CertEnumCertificatesInStore");
    fn_close_t pClose = (fn_close_t)GetProcAddress(hcrypt, "CertCloseStore");
    int added = 0;
    if (pOpen && pEnum && pClose) {
        /* `53A-SEC-CRYPTO`: Load Windows "Disallowed" store to skip untrusted/revoked root certs! */
        void *hdis = pOpen(0, "Disallowed");
        void *hstore = pOpen(0, "ROOT");
        if (hstore) {
            const tc_win_cert_ctx_t *cert = NULL;
            while ((cert = pEnum(hstore, cert)) != NULL) {
                if (cert->pbCertEncoded && cert->cbCertEncoded > 0) {
                    int blocked = 0;
                    if (hdis) {
                        const tc_win_cert_ctx_t *dc = NULL;
                        while ((dc = pEnum(hdis, dc)) != NULL) {
                            if (!blocked && dc->cbCertEncoded == cert->cbCertEncoded &&
                                dc->pbCertEncoded &&
                                memcmp(dc->pbCertEncoded, cert->pbCertEncoded, cert->cbCertEncoded) == 0) {
                                blocked = 1;
                            }
                        }
                    }
                    if (blocked) continue;
                    const unsigned char *p = (const unsigned char *)cert->pbCertEncoded;
                    void *x = g_tc.d2i_X509(NULL, &p, (long)cert->cbCertEncoded);
                    if (x) {
                        if (g_tc.X509_STORE_add_cert(store, x) == 1) added++;
                        g_tc.X509_free(x);
                    }
                }
            }
            tc_clear_ossl_err();
            pClose(hstore, 0);
        }
        if (hdis) pClose(hdis, 0);
    }
    FreeLibrary(hcrypt);
    return added;
}
#endif

typedef struct {
    void *ssl;
    void *rbio; /* encrypted bytes from network -> SSL */
    void *wbio; /* encrypted bytes from SSL -> network */
    int alpn_slot; /* -1 if none, else refcounted slot in g_tc_alpn_slots */
    uint8_t ktls_cli_sec[48];
    uint8_t ktls_srv_sec[48];
    uint8_t ktls_cli_len;
    uint8_t ktls_srv_len;
} tc_conn_t;

static int tc_hex_val(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

static uint8_t tc_decode_hex_secret(const char *s, uint8_t out[48]) {
    size_t len = 0;
    while (s[len] && s[len] != ' ' && s[len] != '\r' && s[len] != '\n') len++;
    if (len != 64 && len != 96) return 0;
    size_t nb = len / 2;
    for (size_t i = 0; i < nb; i++) {
        int hi = tc_hex_val(s[i * 2]);
        int lo = tc_hex_val(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (uint8_t)nb;
}

static void tc_keylog_cb(const void *ssl, const char *line) {
    if (!ssl || !line || !g_tc.SSL_get_ex_data) return;
    tc_conn_t *c = (tc_conn_t *)g_tc.SSL_get_ex_data(ssl, 0);
    if (!c) return;
    int is_cli = 0;
    const char *p = NULL;
    if (strncmp(line, "CLIENT_TRAFFIC_SECRET_0 ", 24) == 0) { is_cli = 1; p = line + 24; }
    else if (strncmp(line, "SERVER_TRAFFIC_SECRET_0 ", 24) == 0) { is_cli = 0; p = line + 24; }
    else if (strncmp(line, "CLIENT_TRAFFIC_SECRET_", 22) == 0 ||
             strncmp(line, "SERVER_TRAFFIC_SECRET_", 22) == 0) {
        /* Pipelined KeyUpdate rotated traffic secrets past _0: invalidate so caller stays on memory-BIO! */
        tc_secure_zero(c->ktls_cli_sec, sizeof(c->ktls_cli_sec));
        tc_secure_zero(c->ktls_srv_sec, sizeof(c->ktls_srv_sec));
        c->ktls_cli_len = 0;
        c->ktls_srv_len = 0;
        return;
    } else return;
    while (*p && *p != ' ') p++;
    if (*p != ' ') return;
    p++;
    uint8_t tmp[48];
    uint8_t n = tc_decode_hex_secret(p, tmp);
    if (n == 32 || n == 48) {
        if (is_cli) { memcpy(c->ktls_cli_sec, tmp, n); c->ktls_cli_len = n; }
        else { memcpy(c->ktls_srv_sec, tmp, n); c->ktls_srv_len = n; }
    }
    tc_secure_zero(tmp, sizeof(tmp));
}

uint64_t goose_tls_ctx_new(int32_t is_server, int32_t verify_peer, int32_t min_tls13,
                           gtc_sl_cu8 ca_pem, gtc_sl_cu8 cert_pem, gtc_sl_cu8 key_pem) {
    if (!tc_ensure_loaded()) return 0;
    if (!tc_valid_sl(ca_pem, INT_MAX) || !tc_valid_sl(cert_pem, INT_MAX) || !tc_valid_sl(key_pem, INT_MAX)) {
        tc_set_err("tls_ctx_new: invalid PEM slice");
        return 0;
    }
    /* Fast path: default outbound client context (no custom CA/client cert) uses 4-slot pool. */
    int use_pool = (!is_server && ca_pem.len == 0 && cert_pem.len == 0 && key_pem.len == 0 &&
                    g_tc.SSL_CTX_up_ref != NULL);
    int pool_idx = (verify_peer ? 2 : 0) | (min_tls13 ? 1 : 0);
    if (use_pool) {
        tc_pool_lock();
        void *cached = g_tc_client_ctx_pool[pool_idx];
        if (cached && g_tc.SSL_CTX_up_ref(cached) == 1) {
            tc_pool_unlock();
            return (uint64_t)(uintptr_t)cached;
        }
        tc_pool_unlock();
    }
    tc_clear_ossl_err();
    const void *meth = is_server ? g_tc.TLS_server_method() : g_tc.TLS_client_method();
    void *ctx = g_tc.SSL_CTX_new(meth);
    if (!ctx) { tc_capture_ossl_err("SSL_CTX_new"); return 0; }
    uint16_t minv = min_tls13 ? TC_TLS1_3_VERSION : TC_TLS1_2_VERSION;
    int min_ok = g_tc.SSL_CTX_set_min_proto_version
                     ? (g_tc.SSL_CTX_set_min_proto_version(ctx, minv) == 1)
                     : (g_tc.SSL_CTX_ctrl(ctx, TC_SSL_CTRL_SET_MIN_PROTO_VERSION, (long)minv, NULL) == 1);
    if (!min_ok) {
        tc_capture_ossl_err("set_min_proto_version");
        g_tc.SSL_CTX_free(ctx);
        return 0;
    }
    int vmode = verify_peer
                    ? (TC_SSL_VERIFY_PEER | (is_server ? TC_SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0))
                    : TC_SSL_VERIFY_NONE;
    g_tc.SSL_CTX_set_verify(ctx, vmode, NULL);
    /* CP-195a: RFC 10024 hybrid post-quantum key exchange (`X25519MLKEM768`) with classical fallback. */
    {
        const char *pq_groups = "X25519MLKEM768:X25519:P-256";
        int pq_ok = g_tc.SSL_CTX_set1_groups_list
                        ? (g_tc.SSL_CTX_set1_groups_list(ctx, pq_groups) == 1)
                        : (g_tc.SSL_CTX_ctrl(ctx, 92 /* SSL_CTRL_SET_GROUPS_LIST */, 0, (void *)pq_groups) == 1);
        if (!pq_ok) {
            tc_clear_ossl_err();
            const char *cl_groups = "X25519:P-256";
            if (g_tc.SSL_CTX_set1_groups_list) (void)g_tc.SSL_CTX_set1_groups_list(ctx, cl_groups);
            else (void)g_tc.SSL_CTX_ctrl(ctx, 92, 0, (void *)cl_groups);
            tc_clear_ossl_err();
        }
    }

    if (ca_pem.len > 0) {
        void *bio = tc_bio_from_slice(ca_pem);
        void *store = g_tc.SSL_CTX_get_cert_store(ctx);
        int added = 0;
        if (bio && store) {
            void *x;
            while ((x = g_tc.PEM_read_bio_X509(bio, NULL, NULL, NULL)) != NULL) {
                if (g_tc.X509_STORE_add_cert(store, x) == 1) added++;
                g_tc.X509_free(x);
            }
            tc_clear_ossl_err();
        }
        if (bio) g_tc.BIO_free(bio);
        if (added == 0) {
            tc_capture_ossl_err("load ca_pem");
            g_tc.SSL_CTX_free(ctx);
            return 0;
        }
    } else if (verify_peer) {
        int def_ok = (g_tc.SSL_CTX_set_default_verify_paths(ctx) == 1);
#ifdef _WIN32
        void *store = g_tc.SSL_CTX_get_cert_store(ctx);
        int win_added = tc_load_win_root_certs(store);
        if (!def_ok && win_added == 0) {
            tc_capture_ossl_err("SSL_CTX_set_default_verify_paths");
            g_tc.SSL_CTX_free(ctx);
            return 0;
        }
        tc_clear_ossl_err();
#else
        if (!def_ok) {
            tc_capture_ossl_err("SSL_CTX_set_default_verify_paths");
            g_tc.SSL_CTX_free(ctx);
            return 0;
        }
#endif
    }

    if (cert_pem.len > 0) {
        void *cbio = tc_bio_from_slice(cert_pem);
        void *cert = cbio ? g_tc.PEM_read_bio_X509(cbio, NULL, NULL, NULL) : NULL;
        if (!cert || g_tc.SSL_CTX_use_certificate(ctx, cert) != 1) {
            if (cert) g_tc.X509_free(cert);
            if (cbio) g_tc.BIO_free(cbio);
            tc_capture_ossl_err("SSL_CTX_use_certificate");
            g_tc.SSL_CTX_free(ctx);
            return 0;
        }
        g_tc.X509_free(cert);
        /* Attach any intermediate CA chain certificates present in cert_pem. */
        void *extra;
        while ((extra = g_tc.PEM_read_bio_X509(cbio, NULL, NULL, NULL)) != NULL) {
            if (g_tc.SSL_CTX_ctrl(ctx, TC_SSL_CTRL_EXTRA_CHAIN_CERT, 0, extra) != 1) {
                g_tc.X509_free(extra);
                g_tc.BIO_free(cbio);
                tc_capture_ossl_err("SSL_CTX_add_extra_chain_cert");
                g_tc.SSL_CTX_free(ctx);
                return 0;
            }
        }
        tc_clear_ossl_err();
        g_tc.BIO_free(cbio);
    }
    if (key_pem.len > 0) {
        void *kbio = tc_bio_from_slice(key_pem);
        void *pkey = kbio ? g_tc.PEM_read_bio_PrivateKey(kbio, NULL, NULL, NULL) : NULL;
        if (kbio) g_tc.BIO_free(kbio);
        if (!pkey || g_tc.SSL_CTX_use_PrivateKey(ctx, pkey) != 1) {
            if (pkey) g_tc.EVP_PKEY_free(pkey);
            tc_capture_ossl_err("SSL_CTX_use_PrivateKey");
            g_tc.SSL_CTX_free(ctx);
            return 0;
        }
        g_tc.EVP_PKEY_free(pkey);
        if (cert_pem.len > 0 && g_tc.SSL_CTX_check_private_key(ctx) != 1) {
            tc_capture_ossl_err("SSL_CTX_check_private_key");
            g_tc.SSL_CTX_free(ctx);
            return 0;
        }
    }
    if (use_pool) {
        tc_pool_lock();
        if (g_tc_client_ctx_pool[pool_idx] == NULL) {
            if (g_tc.SSL_CTX_up_ref(ctx) == 1) {
                g_tc_client_ctx_pool[pool_idx] = ctx;
            }
        }
        tc_pool_unlock();
    }
    return (uint64_t)(uintptr_t)ctx;
}

void goose_tls_ctx_free(uint64_t h) {
    if (!h || !g_tc.ok) return;
    void *ctx = (void *)(uintptr_t)h;
    tc_pool_lock();
    for (int i = 0; i < TC_MAX_ALPN_CTXS; i++) {
        if (g_tc_alpn_slots[i].ctx == ctx) {
            g_tc_alpn_slots[i].ctx_freed = 1;
            if (g_tc_alpn_slots[i].active_conns <= 0) {
                g_tc_alpn_slots[i].ctx = NULL;
                g_tc_alpn_slots[i].len = 0;
                g_tc_alpn_slots[i].ctx_freed = 0;
            }
        }
    }
    tc_pool_unlock();
    g_tc.SSL_CTX_free(ctx);
}

int32_t goose_tls_ctx_set_alpn(uint64_t ctx_h, gtc_sl_cu8 protos) {
    if (!ctx_h || !tc_ensure_loaded() || !g_tc.SSL_CTX_set_alpn_select_cb) return 0;
    if (!tc_valid_sl(protos, 255) || protos.len <= 0) {
        tc_set_err("tls_ctx_set_alpn: invalid wire-format ALPN list");
        return 0;
    }
    /* Validate RFC 7301 length-prefixed protocol list before storing. */
    int64_t p = 0;
    while (p < protos.len) {
        uint8_t l = protos.data[p++];
        if (l == 0 || p + l > protos.len) {
            tc_set_err("tls_ctx_set_alpn: malformed length-prefixed ALPN list");
            return 0;
        }
        p += l;
    }
    void *ctx = (void *)(uintptr_t)ctx_h;
    tc_pool_lock();
    /* Never mutate shared pooled client contexts. */
    for (int k = 0; k < 4; k++) {
        if (g_tc_client_ctx_pool[k] == ctx) {
            tc_pool_unlock();
            tc_set_err("tls_ctx_set_alpn: cannot set server ALPN on pooled client context");
            return 0;
        }
    }
    int slot = -1;
    for (int i = 0; i < TC_MAX_ALPN_CTXS; i++) {
        if (g_tc_alpn_slots[i].ctx == ctx) { slot = i; break; }
        if (slot < 0 && g_tc_alpn_slots[i].ctx == NULL) slot = i;
    }
    if (slot < 0) {
        tc_pool_unlock();
        tc_set_err("tls_ctx_set_alpn: ALPN context table full");
        return 0;
    }
    g_tc_alpn_slots[slot].ctx = ctx;
    g_tc_alpn_slots[slot].len = (unsigned int)protos.len;
    g_tc_alpn_slots[slot].ctx_freed = 0;
    memcpy(g_tc_alpn_slots[slot].protos, protos.data, (size_t)protos.len);
    tc_pool_unlock();
    g_tc.SSL_CTX_set_alpn_select_cb(ctx, tc_alpn_select_cb, (void *)(uintptr_t)(slot + 1));
    return 1;
}

int32_t goose_tls_ctx_enable_ktls_keylog(uint64_t ctx_h) {
    if (!ctx_h || !tc_ensure_loaded()) return 0;
    void *ctx = (void *)(uintptr_t)ctx_h;
    tc_pool_lock();
    for (int k = 0; k < 4; k++) {
        if (g_tc_client_ctx_pool[k] == ctx) {
            tc_pool_unlock();
            tc_set_err("tls_ctx_enable_ktls_keylog: cannot mutate pooled client context");
            return 0;
        }
    }
    tc_pool_unlock();
    /* SSL_CTRL_MODE=33: PARTIAL_WRITE(1) | ACCEPT_MOVING_WRITE_BUFFER(2) | RELEASE_BUFFERS(0x10) */
    (void)g_tc.SSL_CTX_ctrl(ctx, 33, 0x13L, NULL);
    /* Suppress post-handshake NewSessionTicket so server TX rec_seq == 0 cleanly after handshake. */
    if (!g_tc.SSL_CTX_set_num_tickets || g_tc.SSL_CTX_set_num_tickets(ctx, 0) != 1) return 0;
    /* Prefer AES-GCM for Linux kTLS while keeping ChaCha20 fallback for memory-BIO peers. */
    if (g_tc.SSL_CTX_set_ciphersuites) {
        (void)g_tc.SSL_CTX_set_ciphersuites(
            ctx, "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256");
    }
    /* SSL_CTRL_OPTIONS=32, SSL_OP_CIPHER_SERVER_PREFERENCE=0x00400000L: preserve AES-128-GCM kTLS fast path. */
    (void)g_tc.SSL_CTX_ctrl(ctx, 32, 0x00400000L, NULL);
    if (!g_tc.SSL_CTX_set_keylog_callback || !g_tc.SSL_set_ex_data || !g_tc.SSL_get_ex_data) return 0;
    g_tc.SSL_CTX_set_keylog_callback(ctx, tc_keylog_cb);
    return 1;
}

uint64_t goose_tls_conn_new(uint64_t ctx_h, int32_t is_server, gtc_sl_cu8 sni, gtc_sl_cu8 alpn) {
    if (!ctx_h || !tc_ensure_loaded()) return 0;
    if (!tc_valid_sl(sni, 254) || !tc_valid_sl(alpn, 65535)) {
        tc_set_err("tls_conn_new: invalid SNI or ALPN slice");
        return 0;
    }
    if (sni.len > 0 && memchr(sni.data, 0, (size_t)sni.len) != NULL) {
        tc_set_err("tls_conn_new: embedded NUL in SNI");
        return 0;
    }
    tc_clear_ossl_err();
    void *ssl = g_tc.SSL_new((void *)(uintptr_t)ctx_h);
    if (!ssl) { tc_capture_ossl_err("SSL_new"); return 0; }
    void *rbio = g_tc.BIO_new(g_tc.BIO_s_mem());
    void *wbio = g_tc.BIO_new(g_tc.BIO_s_mem());
    if (!rbio || !wbio) {
        if (rbio) g_tc.BIO_free(rbio);
        if (wbio) g_tc.BIO_free(wbio);
        g_tc.SSL_free(ssl);
        tc_set_err("BIO_new failed");
        return 0;
    }
    /* SSL_set_bio takes ownership of rbio and wbio. */
    g_tc.SSL_set_bio(ssl, rbio, wbio);
    if (is_server) {
        g_tc.SSL_set_accept_state(ssl);
    } else {
        g_tc.SSL_set_connect_state(ssl);
        if (sni.len > 0) {
            char host[256];
            /* `53A-SEC-CRYPTO`: Strip surrounding `[...]` brackets ONLY on valid IPv6 literals (must contain ':')! */
            const uint8_t *hsrc = sni.data;
            int64_t hlen = sni.len;
            if (hlen >= 2 && hsrc[0] == '[' && hsrc[hlen - 1] == ']') {
                int has_c = 0;
                for (int64_t k = 1; k < hlen - 1; k++) if (hsrc[k] == ':') { has_c = 1; break; }
                if (!has_c) {
                    tc_set_err("tls_conn_new: bracketed non-IPv6 SNI rejected");
                    g_tc.SSL_free(ssl);
                    return 0;
                }
                hsrc++;
                hlen -= 2;
            } else {
                for (int64_t k = 0; k < hlen; k++) {
                    if (hsrc[k] == '[' || hsrc[k] == ']') {
                        tc_set_err("tls_conn_new: malformed bracket in SNI");
                        g_tc.SSL_free(ssl);
                        return 0;
                    }
                }
            }
            if (hlen <= 0 || hlen >= (int64_t)sizeof(host)) {
                tc_set_err("tls_conn_new: invalid SNI/host length");
                g_tc.SSL_free(ssl);
                return 0;
            }
            memcpy(host, hsrc, (size_t)hlen);
            host[hlen] = 0;
            /* Detect IPv6 (contains ':') or dotted-quad IPv4 literal: fail closed if IP-SAN API unavailable! */
            int looks_ip = 0;
            {
                int has_colon = 0, all_v4 = 1, dots = 0;
                for (int64_t k = 0; k < hlen; k++) {
                    char ch = host[k];
                    if (ch == ':') has_colon = 1;
                    if (ch == '.') dots++;
                    else if (ch < '0' || ch > '9') all_v4 = 0;
                }
                looks_ip = has_colon || (all_v4 && dots == 3);
            }
            /* RFC 6066 §3: IP literals must NOT be sent in SNI; verify them via IP-SAN instead. */
            int is_ip = 0;
            if (g_tc.SSL_get0_param && g_tc.X509_VERIFY_PARAM_set1_ip_asc) {
                void *vp = g_tc.SSL_get0_param(ssl);
                if (vp && g_tc.X509_VERIFY_PARAM_set1_ip_asc(vp, host) == 1) {
                    is_ip = 1;
                } else if (g_tc.ERR_clear_error) {
                    g_tc.ERR_clear_error();
                }
            }
            if (looks_ip && !is_ip) {
                tc_set_err("tls_conn_new: IP-SAN verification unavailable or invalid IP literal (fail-closed)");
                g_tc.SSL_free(ssl);
                return 0;
            }
            if (!is_ip) {
                if (g_tc.SSL_ctrl(ssl, TC_SSL_CTRL_SET_TLSEXT_HOSTNAME,
                                  TC_TLSEXT_NAMETYPE_HOST_NAME, host) != 1 ||
                    g_tc.SSL_set1_host(ssl, host) != 1) {
                    tc_capture_ossl_err("SSL_set1_host/SNI");
                    g_tc.SSL_free(ssl);
                    return 0;
                }
            }
        } else if (!g_tc.SSL_get_verify_mode ||
                   (g_tc.SSL_get_verify_mode(ssl) & TC_SSL_VERIFY_PEER) != 0) {
            /* CP-194a-C: Fail closed on empty SNI/hostname when peer verification is enabled (or unknown). */
            tc_set_err("tls_conn_new: empty SNI/hostname with verify_peer=1");
            g_tc.SSL_free(ssl);
            return 0;
        }
        if (alpn.len > 0) {
            if (!g_tc.SSL_set_alpn_protos ||
                g_tc.SSL_set_alpn_protos(ssl, alpn.data, (unsigned int)alpn.len) != 0) {
                tc_capture_ossl_err("SSL_set_alpn_protos");
                g_tc.SSL_free(ssl);
                return 0;
            }
        }
    }
    tc_conn_t *c = (tc_conn_t *)calloc(1, sizeof(tc_conn_t));
    if (!c) { g_tc.SSL_free(ssl); return 0; }
    c->ssl = ssl;
    c->rbio = rbio;
    c->wbio = wbio;
    c->alpn_slot = -1;
    if (g_tc.SSL_set_ex_data) (void)g_tc.SSL_set_ex_data(ssl, 0, c);
    if (is_server) {
        void *ctx = (void *)(uintptr_t)ctx_h;
        tc_pool_lock();
        for (int i = 0; i < TC_MAX_ALPN_CTXS; i++) {
            if (g_tc_alpn_slots[i].ctx == ctx && !g_tc_alpn_slots[i].ctx_freed) {
                g_tc_alpn_slots[i].active_conns++;
                c->alpn_slot = i;
                break;
            }
        }
        tc_pool_unlock();
    }
    return (uint64_t)(uintptr_t)c;
}

void goose_tls_conn_free(uint64_t h) {
    if (!h || !g_tc.ok) return;
    tc_conn_t *c = (tc_conn_t *)(uintptr_t)h;
    int slot = c->alpn_slot;
    if (c->ssl) g_tc.SSL_free(c->ssl);
    tc_secure_zero(c->ktls_cli_sec, sizeof(c->ktls_cli_sec));
    tc_secure_zero(c->ktls_srv_sec, sizeof(c->ktls_srv_sec));
    if (slot >= 0 && slot < TC_MAX_ALPN_CTXS) {
        tc_pool_lock();
        if (g_tc_alpn_slots[slot].active_conns > 0) g_tc_alpn_slots[slot].active_conns--;
        if (g_tc_alpn_slots[slot].ctx_freed && g_tc_alpn_slots[slot].active_conns == 0) {
            g_tc_alpn_slots[slot].ctx = NULL;
            g_tc_alpn_slots[slot].len = 0;
            g_tc_alpn_slots[slot].ctx_freed = 0;
        }
        tc_pool_unlock();
    }
    free(c);
}

int64_t goose_tls_feed_net(uint64_t h, gtc_sl_cu8 in) {
    if (!h || !g_tc.ok || !tc_valid_sl(in, INT64_MAX)) return -1;
    if (in.len == 0) return 0;
    int chunk = in.len > (16 * 1024 * 1024) ? (16 * 1024 * 1024) : (int)in.len;
    tc_conn_t *c = (tc_conn_t *)(uintptr_t)h;
    return (int64_t)g_tc.BIO_write(c->rbio, in.data, chunk);
}

int64_t goose_tls_rbio_pending(uint64_t h) {
    if (!h || !g_tc.ok) return 0;
    tc_conn_t *c = (tc_conn_t *)(uintptr_t)h;
    long p = g_tc.BIO_ctrl(c->rbio, TC_BIO_CTRL_PENDING, 0, NULL);
    return p > 0 ? (int64_t)p : 0;
}

/* Extracts captured TLS 1.3 CLIENT/SERVER_TRAFFIC_SECRET_0 for kTLS offload (one-shot move + zeroize!).
   Returns 16 (AES-128-GCM-SHA256), 32 (AES-256-GCM-SHA384), or 0 (unsupported cipher / not ready). */
int32_t goose_tls_conn_ktls_secrets(uint64_t h, gs_rref cli_out, gs_rref srv_out) {
    if (!h || !g_tc.ok || !g_tc.SSL_get_current_cipher || !g_tc.SSL_CIPHER_get_id) return 0;
    tc_conn_t *c = (tc_conn_t *)(uintptr_t)h;
    const void *cip = g_tc.SSL_get_current_cipher(c->ssl);
    int32_t klen = 0;
    if (cip) {
        uint32_t cid = g_tc.SSL_CIPHER_get_id(cip) & 0xFFFFu;
        if (cid == 0x1301u && c->ktls_cli_len == 32 && c->ktls_srv_len == 32) {
            gs_bld_append(cli_out, c->ktls_cli_sec, 32);
            gs_bld_append(srv_out, c->ktls_srv_sec, 32);
            klen = 16;
        } else if (cid == 0x1302u && c->ktls_cli_len == 48 && c->ktls_srv_len == 48) {
            gs_bld_append(cli_out, c->ktls_cli_sec, 48);
            gs_bld_append(srv_out, c->ktls_srv_sec, 48);
            klen = 32;
        }
    }
    /* One-shot zeroize so memory-BIO connections never retain raw traffic secrets in heap! */
    tc_secure_zero(c->ktls_cli_sec, sizeof(c->ktls_cli_sec));
    tc_secure_zero(c->ktls_srv_sec, sizeof(c->ktls_srv_sec));
    c->ktls_cli_len = 0;
    c->ktls_srv_len = 0;
    return klen;
}

int32_t goose_tls_conn_key_update(uint64_t h, int32_t req_update) {
    if (!h || !g_tc.ok || !g_tc.SSL_key_update) return 0;
    tc_conn_t *c = (tc_conn_t *)(uintptr_t)h;
    return g_tc.SSL_key_update(c->ssl, req_update ? 1 : 0) == 1 ? 1 : 0;
}

int64_t goose_tls_drain_net(uint64_t h, gs_rref out) {
    if (!h || !g_tc.ok) return 0;
    tc_conn_t *c = (tc_conn_t *)(uintptr_t)h;
    long pend = g_tc.BIO_ctrl(c->wbio, TC_BIO_CTRL_PENDING, 0, NULL);
    if (pend <= 0) return 0;
    if (pend > (16 * 1024 * 1024)) pend = 16 * 1024 * 1024;
    uint8_t stack_buf[16384];
    uint8_t *tmp = (pend <= (long)sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc((size_t)pend);
    if (!tmp) return -1;
    int got = g_tc.BIO_read(c->wbio, tmp, (int)pend);
    if (got > 0) gs_bld_append(out, tmp, (int64_t)got);
    if (tmp != stack_buf) free(tmp);
    return got > 0 ? (int64_t)got : 0;
}

int32_t goose_tls_handshake(uint64_t h) {
    if (!h || !g_tc.ok) return -1;
    tc_conn_t *c = (tc_conn_t *)(uintptr_t)h;
    tc_clear_ossl_err();
    int r = g_tc.SSL_do_handshake(c->ssl);
    if (r == 1) return 1;
    int e = g_tc.SSL_get_error(c->ssl, r);
    if (e == TC_SSL_ERROR_WANT_READ || e == TC_SSL_ERROR_WANT_WRITE) return 0;
    tc_capture_ossl_err("SSL_do_handshake");
    return -1;
}

int64_t goose_tls_write_app(uint64_t h, gtc_sl_cu8 plain) {
    if (!h || !g_tc.ok || !tc_valid_sl(plain, INT64_MAX)) return -1;
    if (plain.len == 0) return 0;
    int chunk = plain.len > (16 * 1024 * 1024) ? (16 * 1024 * 1024) : (int)plain.len;
    tc_conn_t *c = (tc_conn_t *)(uintptr_t)h;
    tc_clear_ossl_err();
    int r = g_tc.SSL_write(c->ssl, plain.data, chunk);
    if (r > 0) return (int64_t)r;
    int e = g_tc.SSL_get_error(c->ssl, r);
    if (e == TC_SSL_ERROR_WANT_READ || e == TC_SSL_ERROR_WANT_WRITE) return -2;
    tc_capture_ossl_err("SSL_write");
    return -1;
}

int64_t goose_tls_read_app(uint64_t h, gs_rref out, int64_t max_bytes) {
    if (!h || !g_tc.ok || max_bytes <= 0) return -1;
    if (max_bytes > 16 * 1024 * 1024) max_bytes = 16 * 1024 * 1024;
    tc_conn_t *c = (tc_conn_t *)(uintptr_t)h;
    uint8_t stack_buf[16384];
    uint8_t *tmp = (max_bytes <= (int64_t)sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc((size_t)max_bytes);
    if (!tmp) return -1;
    tc_clear_ossl_err();
    int r = g_tc.SSL_read(c->ssl, tmp, (int)max_bytes);
    if (r > 0) {
        gs_bld_append(out, tmp, (int64_t)r);
        tc_secure_zero(tmp, (size_t)r);
        if (tmp != stack_buf) free(tmp);
        return (int64_t)r;
    }
    if (tmp != stack_buf) free(tmp);
    int e = g_tc.SSL_get_error(c->ssl, r);
    if (e == TC_SSL_ERROR_ZERO_RETURN) return 0;
    if (e == TC_SSL_ERROR_WANT_READ || e == TC_SSL_ERROR_WANT_WRITE) return -2;
    tc_capture_ossl_err("SSL_read");
    return -1;
}

int32_t goose_tls_shutdown(uint64_t h) {
    if (!h || !g_tc.ok) return -1;
    tc_conn_t *c = (tc_conn_t *)(uintptr_t)h;
    return g_tc.SSL_shutdown(c->ssl);
}

void goose_tls_conn_version(uint64_t h, gs_rref out) {
    if (!h || !g_tc.ok || !g_tc.SSL_get_version) return;
    tc_conn_t *c = (tc_conn_t *)(uintptr_t)h;
    const char *v = g_tc.SSL_get_version(c->ssl);
    if (v) tc_append_bytes(out, (const uint8_t *)v, (int64_t)strlen(v));
}

void goose_tls_conn_alpn(uint64_t h, gs_rref out) {
    if (!h || !g_tc.ok || !g_tc.SSL_get0_alpn_selected) return;
    tc_conn_t *c = (tc_conn_t *)(uintptr_t)h;
    const unsigned char *data = NULL;
    unsigned int len = 0;
    g_tc.SSL_get0_alpn_selected(c->ssl, &data, &len);
    if (data && len > 0) tc_append_bytes(out, data, (int64_t)len);
}

/* `53B-SEC-CLUSTER`: Verified mTLS peer cert helpers (must be called BEFORE kTLS drops `SSL*`). */
static void *tc_get_verified_peer_cert(tc_conn_t *c) {
    if (!c || !c->ssl || !g_tc.SSL_get_verify_result || !g_tc.SSL_get_verify_mode) return NULL;
    if ((g_tc.SSL_get_verify_mode(c->ssl) & TC_SSL_VERIFY_PEER) == 0) return NULL;
    if (g_tc.SSL_get_verify_result(c->ssl) != 0) return NULL; /* X509_V_OK == 0 */
    if (g_tc.SSL_get1_peer_certificate) return g_tc.SSL_get1_peer_certificate(c->ssl);
    if (g_tc.SSL_get_peer_certificate) return g_tc.SSL_get_peer_certificate(c->ssl);
    return NULL;
}

int32_t goose_tls_conn_peer_cert_der(uint64_t h, gs_rref out) {
    if (!h || !g_tc.ok || !g_tc.i2d_X509) return 0;
    tc_conn_t *c = (tc_conn_t *)(uintptr_t)h;
    void *cert = tc_get_verified_peer_cert(c);
    if (!cert) return 0;
    int dlen = g_tc.i2d_X509(cert, NULL);
    int32_t ok = 0;
    if (dlen > 0 && dlen <= 65536) {
        uint8_t stack_buf[4096];
        uint8_t *buf = (dlen <= (int)sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc((size_t)dlen);
        if (buf) {
            unsigned char *p = buf;
            if (g_tc.i2d_X509(cert, &p) == dlen) {
                tc_append_bytes(out, buf, (int64_t)dlen);
                ok = 1;
            }
            if (buf != stack_buf) free(buf);
        }
    }
    g_tc.X509_free(cert);
    return ok;
}

int32_t goose_tls_conn_peer_cert_sha256(uint64_t h, gs_rref out32) {
    if (!h || !g_tc.ok || !g_tc.X509_digest) return 0;
    tc_conn_t *c = (tc_conn_t *)(uintptr_t)h;
    void *cert = tc_get_verified_peer_cert(c);
    if (!cert) return 0;
    unsigned char md[32];
    unsigned int md_len = 0;
    int32_t ok = (g_tc.X509_digest(cert, g_tc.EVP_sha256(), md, &md_len) == 1 && md_len == 32) ? 1 : 0;
    g_tc.X509_free(cert);
    if (ok) tc_append_bytes(out32, md, 32);
    return ok;
}

/* POSIX SIGHUP monotonic generation counter (non-destructive so multi-worker reloaders all observe SIGHUP). */
#ifndef _WIN32
static volatile sig_atomic_t g_tc_sighup_gen = 0;
static void tc_sighup_handler(int sig) { (void)sig; g_tc_sighup_gen++; }
#endif

void goose_tls_sighup_init(void) {
#ifndef _WIN32
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = tc_sighup_handler;
    sa.sa_flags = SA_RESTART;
    (void)sigaction(SIGHUP, &sa, NULL);
#endif
}

int64_t goose_tls_sighup_gen(void) {
#ifndef _WIN32
    return (int64_t)g_tc_sighup_gen;
#else
    return 0;
#endif
}

/* Issues a v3 X.509 certificate with optional SANs (`URI:spiffe://...,IP:127.0.0.1,DNS:...`),
   BasicConstraints (`CA:TRUE`/`CA:FALSE`), and optional CA issuer signing (empty `ca_cert_pem` = self-signed). */
int32_t goose_tls_issue_cert(gtc_sl_cu8 cn, gtc_sl_cu8 san_csv, int32_t is_ca,
                             gtc_sl_cu8 ca_cert_pem, gtc_sl_cu8 ca_key_pem,
                             gtc_sl_cu8 leaf_key_pem, gs_rref cert_pem_out) {
    if (!tc_ensure_loaded() || !tc_valid_sl(cn, 255) || !tc_valid_sl(san_csv, 1024) ||
        !tc_valid_sl(ca_cert_pem, INT_MAX) || !tc_valid_sl(ca_key_pem, INT_MAX) ||
        !tc_valid_sl(leaf_key_pem, INT_MAX) || leaf_key_pem.len <= 0)
        return 0;
    tc_clear_ossl_err();
    void *lkbio = tc_bio_from_slice(leaf_key_pem);
    void *leaf_key = lkbio ? g_tc.PEM_read_bio_PrivateKey(lkbio, NULL, NULL, NULL) : NULL;
    if (lkbio) g_tc.BIO_free(lkbio);
    if (!leaf_key) { tc_capture_ossl_err("issue_cert leaf key"); return 0; }
    void *ca_cert = NULL, *ca_key = NULL;
    if (ca_cert_pem.len > 0 || ca_key_pem.len > 0) {
        if (ca_cert_pem.len <= 0 || ca_key_pem.len <= 0) { g_tc.EVP_PKEY_free(leaf_key); return 0; }
        void *cbio = tc_bio_from_slice(ca_cert_pem);
        ca_cert = cbio ? g_tc.PEM_read_bio_X509(cbio, NULL, NULL, NULL) : NULL;
        if (cbio) g_tc.BIO_free(cbio);
        void *kbio = tc_bio_from_slice(ca_key_pem);
        ca_key = kbio ? g_tc.PEM_read_bio_PrivateKey(kbio, NULL, NULL, NULL) : NULL;
        if (kbio) g_tc.BIO_free(kbio);
        if (!ca_cert || !ca_key) {
            if (ca_cert) g_tc.X509_free(ca_cert);
            if (ca_key) g_tc.EVP_PKEY_free(ca_key);
            g_tc.EVP_PKEY_free(leaf_key);
            tc_capture_ossl_err("issue_cert ca");
            return 0;
        }
    }
    void *x = g_tc.X509_new();
    long serial = 1;
    if (g_tc.RAND_bytes) {
        uint32_t rnd = 0;
        if (g_tc.RAND_bytes((unsigned char *)&rnd, (int)sizeof(rnd)) == 1) serial = (long)((rnd & 0x7FFFFFFFu) | 1u);
    }
    int ok = x != NULL &&
             g_tc.X509_set_version(x, 2) == 1 &&
             g_tc.ASN1_INTEGER_set(g_tc.X509_get_serialNumber(x), serial) == 1 &&
             g_tc.X509_gmtime_adj(g_tc.X509_getm_notBefore(x), -60) != NULL &&
             g_tc.X509_gmtime_adj(g_tc.X509_getm_notAfter(x), 86400 * 365) != NULL &&
             g_tc.X509_set_pubkey(x, leaf_key) == 1;
    void *subj = ok ? g_tc.X509_get_subject_name(x) : NULL;
    if (ok && subj && cn.len > 0) {
        ok = g_tc.X509_NAME_add_entry_by_txt(subj, "CN", 0x1001, cn.data, (int)cn.len, -1, 0) == 1;
    }
    if (ok) {
        void *iss = ca_cert ? g_tc.X509_get_subject_name(ca_cert) : subj;
        ok = iss != NULL && g_tc.X509_set_issuer_name(x, iss) == 1;
    }
    if (ok && g_tc.X509V3_EXT_conf_nid && g_tc.X509_add_ext && g_tc.X509_EXTENSION_free) {
        if (is_ca >= 0) {
            void *bc = g_tc.X509V3_EXT_conf_nid(NULL, NULL, 87, is_ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
            if (!bc || g_tc.X509_add_ext(x, bc, -1) != 1) ok = 0;
            if (bc) g_tc.X509_EXTENSION_free(bc);
        }
        if (ok && san_csv.len > 0) {
            if (memchr(san_csv.data, 0, (size_t)san_csv.len) != NULL) { ok = 0; }
            else {
                char sbuf[1025];
                memcpy(sbuf, san_csv.data, (size_t)san_csv.len);
                sbuf[san_csv.len] = 0;
                void *sext = g_tc.X509V3_EXT_conf_nid(NULL, NULL, 85, sbuf);
                if (!sext || g_tc.X509_add_ext(x, sext, -1) != 1) ok = 0;
                if (sext) g_tc.X509_EXTENSION_free(sext);
            }
        }
    } else if (san_csv.len > 0 || is_ca >= 0) {
        ok = 0;
    }
    void *sign_key = ca_key ? ca_key : leaf_key;
    if (ok) {
        const void *md = (tc_pkey_base_id(sign_key) == TC_EVP_PKEY_ED25519) ? NULL : g_tc.EVP_sha256();
        ok = g_tc.X509_sign(x, sign_key, md) > 0;
    }
    if (ok) {
        void *mbio = g_tc.BIO_new(g_tc.BIO_s_mem());
        if (mbio && g_tc.PEM_write_bio_X509(mbio, x) == 1) {
            char *ptr = NULL;
            long len = g_tc.BIO_ctrl(mbio, TC_BIO_CTRL_INFO, 0, &ptr);
            if (ptr && len > 0) tc_append_bytes(cert_pem_out, (const uint8_t *)ptr, (int64_t)len);
            else ok = 0;
        } else ok = 0;
        if (mbio) g_tc.BIO_free(mbio);
    }
    if (!ok) tc_capture_ossl_err("issue_cert");
    if (x) g_tc.X509_free(x);
    if (ca_cert) g_tc.X509_free(ca_cert);
    if (ca_key) g_tc.EVP_PKEY_free(ca_key);
    g_tc.EVP_PKEY_free(leaf_key);
    return ok ? 1 : 0;
}

/* ---- Self-signed X.509 certificate generator (for in-process TLS 1.3 tests & local dev) ---- */

int32_t goose_tls_self_signed_cert(gtc_sl_cu8 cn, gtc_sl_cu8 key_pem, gs_rref cert_pem_out) {
    gtc_sl_cu8 empty = { NULL, 0 };
    return goose_tls_issue_cert(cn, empty, -1, empty, empty, key_pem, cert_pem_out);
}

/* ---- Asymmetric Keygen & JWS Sign / Verify (RS256, PS256, ES256, Ed25519) ---- */

static int tc_der_ecdsa_to_raw64(const uint8_t *der, size_t dlen, uint8_t out64[64]) {
    /* Strict DER: 0x30 <seqlen> 0x02 <rlen> <r> 0x02 <slen> <s> */
    if (dlen < 8 || der[0] != 0x30) return 0;
    size_t p = 2;
    size_t seq_len = der[1];
    if (seq_len & 0x80) {
        size_t nb = seq_len & 0x7f;
        if (nb != 1 || p + 1 >= dlen) return 0;
        seq_len = der[p++];
        if (seq_len < 128) return 0;
    }
    if (p + seq_len != dlen) return 0;
    memset(out64, 0, 64);
    for (int part = 0; part < 2; part++) {
        if (p + 2 > dlen || der[p] != 0x02) return 0;
        size_t l = der[p + 1];
        if (l == 0 || (l & 0x80) != 0) return 0;
        p += 2;
        if (p + l > dlen) return 0;
        const uint8_t *v = der + p;
        p += l;
        if (v[0] & 0x80) return 0; /* negative ASN.1 integer */
        if (l > 1 && v[0] == 0x00) {
            if ((v[1] & 0x80) == 0) return 0; /* non-minimal leading zero */
            v++;
            l--;
        }
        if (l > 32) return 0;
        memcpy(out64 + part * 32 + (32 - l), v, l);
    }
    return p == dlen;
}

static size_t tc_raw64_to_der_ecdsa(const uint8_t raw64[64], uint8_t der[80]) {
    uint8_t parts[2][33];
    size_t lens[2];
    for (int k = 0; k < 2; k++) {
        const uint8_t *src = raw64 + k * 32;
        size_t s = 0;
        while (s < 31 && src[s] == 0) s++;
        size_t n = 32 - s;
        if (src[s] & 0x80) {
            parts[k][0] = 0;
            memcpy(parts[k] + 1, src + s, n);
            lens[k] = n + 1;
        } else {
            memcpy(parts[k], src + s, n);
            lens[k] = n;
        }
    }
    size_t seq_len = 2 + lens[0] + 2 + lens[1];
    size_t p = 0;
    der[p++] = 0x30;
    der[p++] = (uint8_t)seq_len;
    der[p++] = 0x02; der[p++] = (uint8_t)lens[0]; memcpy(der + p, parts[0], lens[0]); p += lens[0];
    der[p++] = 0x02; der[p++] = (uint8_t)lens[1]; memcpy(der + p, parts[1], lens[1]); p += lens[1];
    return p;
}

static int tc_set_pss_params(void *pctx) {
    /* EVP_PKEY_CTRL_RSA_PADDING = 0x1001, EVP_PKEY_CTRL_RSA_PSS_SALTLEN = 0x1002,
       EVP_PKEY_CTRL_RSA_MGF1_MD = 0x1005 (stable since OpenSSL 1.0/1.1/3.x). */
    const void *md = g_tc.EVP_sha256();
    int r1 = g_tc.EVP_PKEY_CTX_set_rsa_padding
                 ? g_tc.EVP_PKEY_CTX_set_rsa_padding(pctx, TC_RSA_PKCS1_PSS_PADDING)
                 : g_tc.EVP_PKEY_CTX_ctrl(pctx, TC_EVP_PKEY_RSA, -1, 0x1001, TC_RSA_PKCS1_PSS_PADDING, NULL);
    int r2 = g_tc.EVP_PKEY_CTX_set_rsa_pss_saltlen
                 ? g_tc.EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, TC_RSA_PSS_SALTLEN_DIGEST)
                 : g_tc.EVP_PKEY_CTX_ctrl(pctx, TC_EVP_PKEY_RSA, -1, 0x1002, TC_RSA_PSS_SALTLEN_DIGEST, NULL);
    int r3 = g_tc.EVP_PKEY_CTX_set_rsa_mgf1_md
                 ? g_tc.EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, md)
                 : g_tc.EVP_PKEY_CTX_ctrl(pctx, TC_EVP_PKEY_RSA, -1, 0x1005, 0, (void *)md);
    return r1 > 0 && r2 > 0 && r3 > 0;
}

int32_t goose_tls_keygen_ed25519(gs_rref priv32_out, gs_rref pub32_out) {
    if (!tc_ensure_loaded()) return 0;
    tc_clear_ossl_err();
    void *pctx = g_tc.EVP_PKEY_CTX_new_id(TC_EVP_PKEY_ED25519, NULL);
    void *pkey = NULL;
    if (!pctx || g_tc.EVP_PKEY_keygen_init(pctx) <= 0 || g_tc.EVP_PKEY_keygen(pctx, &pkey) <= 0) {
        if (pctx) g_tc.EVP_PKEY_CTX_free(pctx);
        tc_capture_ossl_err("keygen_ed25519");
        return 0;
    }
    g_tc.EVP_PKEY_CTX_free(pctx);
    uint8_t priv[32], pub[32];
    memset(priv, 0, sizeof(priv));
    memset(pub, 0, sizeof(pub));
    size_t prl = 32, pul = 32;
    int ok = g_tc.EVP_PKEY_get_raw_private_key(pkey, priv, &prl) == 1 && prl == 32 &&
             g_tc.EVP_PKEY_get_raw_public_key(pkey, pub, &pul) == 1 && pul == 32;
    g_tc.EVP_PKEY_free(pkey);
    if (ok) {
        tc_append_bytes(priv32_out, priv, 32);
        tc_append_bytes(pub32_out, pub, 32);
    } else {
        tc_capture_ossl_err("get_raw_ed25519");
    }
    tc_secure_zero(priv, sizeof(priv));
    return ok ? 1 : 0;
}

int32_t goose_tls_keygen_pem(int32_t alg, gs_rref priv_pem_out, gs_rref pub_pem_out) {
    if (!tc_ensure_loaded()) return 0;
    if (alg < TC_ALG_RS256 || alg > TC_ALG_ED25519) return 0;
    tc_clear_ossl_err();
    int key_id = (alg == TC_ALG_ED25519) ? TC_EVP_PKEY_ED25519
               : (alg == TC_ALG_ES256)   ? TC_EVP_PKEY_EC
                                         : TC_EVP_PKEY_RSA;
    void *pctx = g_tc.EVP_PKEY_CTX_new_id(key_id, NULL);
    if (!pctx || g_tc.EVP_PKEY_keygen_init(pctx) <= 0) {
        if (pctx) g_tc.EVP_PKEY_CTX_free(pctx);
        tc_capture_ossl_err("keygen_init");
        return 0;
    }
    if (key_id == TC_EVP_PKEY_RSA) {
        int r = g_tc.EVP_PKEY_CTX_set_rsa_keygen_bits
                    ? g_tc.EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 2048)
                    : g_tc.EVP_PKEY_CTX_ctrl(pctx, TC_EVP_PKEY_RSA, -1, 0x1003, 2048, NULL);
        if (r <= 0) { g_tc.EVP_PKEY_CTX_free(pctx); tc_capture_ossl_err("rsa_keygen_bits"); return 0; }
    } else if (key_id == TC_EVP_PKEY_EC) {
        int r = g_tc.EVP_PKEY_CTX_set_ec_paramgen_curve_nid
                    ? g_tc.EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, TC_NID_X9_62_PRIME256V1)
                    : g_tc.EVP_PKEY_CTX_ctrl(pctx, TC_EVP_PKEY_EC, -1, 0x1001, TC_NID_X9_62_PRIME256V1, NULL);
        if (r <= 0) { g_tc.EVP_PKEY_CTX_free(pctx); tc_capture_ossl_err("ec_curve_nid"); return 0; }
    }
    void *pkey = NULL;
    int ok = g_tc.EVP_PKEY_keygen(pctx, &pkey) > 0 && pkey != NULL;
    g_tc.EVP_PKEY_CTX_free(pctx);
    if (!ok) { tc_capture_ossl_err("EVP_PKEY_keygen"); return 0; }

    void *b1 = g_tc.BIO_new(g_tc.BIO_s_mem());
    void *b2 = g_tc.BIO_new(g_tc.BIO_s_mem());
    ok = b1 && b2 &&
         g_tc.PEM_write_bio_PrivateKey(b1, pkey, NULL, NULL, 0, NULL, NULL) == 1 &&
         g_tc.PEM_write_bio_PUBKEY(b2, pkey) == 1;
    if (ok) {
        char *p1 = NULL, *p2 = NULL;
        long l1 = g_tc.BIO_ctrl(b1, TC_BIO_CTRL_INFO, 0, &p1);
        long l2 = g_tc.BIO_ctrl(b2, TC_BIO_CTRL_INFO, 0, &p2);
        if (p1 && l1 > 0 && p2 && l2 > 0) {
            tc_append_bytes(priv_pem_out, (const uint8_t *)p1, (int64_t)l1);
            tc_append_bytes(pub_pem_out, (const uint8_t *)p2, (int64_t)l2);
        } else ok = 0;
    }
    if (b1) {
        char *p1 = NULL;
        long l1 = g_tc.BIO_ctrl(b1, TC_BIO_CTRL_INFO, 0, &p1);
        if (p1 && l1 > 0) tc_secure_zero(p1, (size_t)l1);
        g_tc.BIO_free(b1);
    }
    if (b2) g_tc.BIO_free(b2);
    g_tc.EVP_PKEY_free(pkey);
    if (!ok) tc_capture_ossl_err("PEM_write_bio");
    return ok ? 1 : 0;
}

int32_t goose_tls_ed25519_sign(gtc_sl_cu8 priv32, gtc_sl_cu8 msg, gs_rref sig64_out) {
    if (!tc_ensure_loaded() || !tc_valid_sl(priv32, 32) || priv32.len != 32 || !tc_valid_sl(msg, INT_MAX))
        return 0;
    tc_clear_ossl_err();
    void *pkey = g_tc.EVP_PKEY_new_raw_private_key(TC_EVP_PKEY_ED25519, NULL, priv32.data, 32);
    if (!pkey) { tc_capture_ossl_err("ed25519_priv"); return 0; }
    void *mctx = g_tc.EVP_MD_CTX_new();
    uint8_t sig[64];
    size_t slen = 64;
    int ok = mctx && g_tc.EVP_DigestSignInit(mctx, NULL, NULL, NULL, pkey) == 1 &&
             g_tc.EVP_DigestSign(mctx, sig, &slen,
                                 msg.data ? msg.data : (const uint8_t *)"", (size_t)msg.len) == 1 &&
             slen == 64;
    if (mctx) g_tc.EVP_MD_CTX_free(mctx);
    g_tc.EVP_PKEY_free(pkey);
    if (!ok) { tc_capture_ossl_err("ed25519_sign"); return 0; }
    tc_append_bytes(sig64_out, sig, 64);
    return 1;
}

int32_t goose_tls_ed25519_verify(gtc_sl_cu8 pub32, gtc_sl_cu8 msg, gtc_sl_cu8 sig64) {
    if (!tc_ensure_loaded() || !tc_valid_sl(pub32, 32) || pub32.len != 32 ||
        !tc_valid_sl(sig64, 64) || sig64.len != 64 || !tc_valid_sl(msg, INT_MAX))
        return 0;
    tc_clear_ossl_err();
    void *pkey = g_tc.EVP_PKEY_new_raw_public_key(TC_EVP_PKEY_ED25519, NULL, pub32.data, 32);
    if (!pkey) { tc_clear_ossl_err(); return 0; }
    void *mctx = g_tc.EVP_MD_CTX_new();
    int ok = mctx && g_tc.EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pkey) == 1 &&
             g_tc.EVP_DigestVerify(mctx, sig64.data, 64,
                                   msg.data ? msg.data : (const uint8_t *)"", (size_t)msg.len) == 1;
    if (mctx) g_tc.EVP_MD_CTX_free(mctx);
    g_tc.EVP_PKEY_free(pkey);
    if (!ok) tc_clear_ossl_err();
    return ok ? 1 : 0;
}

int32_t goose_tls_jws_sign(int32_t alg, gtc_sl_cu8 priv_pem, gtc_sl_cu8 msg, gs_rref sig_out) {
    if (!tc_ensure_loaded() || !tc_valid_sl(priv_pem, INT_MAX) || priv_pem.len <= 0 ||
        !tc_valid_sl(msg, INT_MAX))
        return 0;
    if (alg < TC_ALG_RS256 || alg > TC_ALG_ED25519) return 0;
    tc_clear_ossl_err();
    void *bio = tc_bio_from_slice(priv_pem);
    void *pkey = bio ? g_tc.PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL) : NULL;
    if (bio) g_tc.BIO_free(bio);
    if (!pkey) { tc_capture_ossl_err("jws_sign read key"); return 0; }
    if (!tc_key_matches_alg(alg, pkey)) {
        g_tc.EVP_PKEY_free(pkey);
        tc_set_err("jws_sign: key type does not match JWS algorithm");
        return 0;
    }

    void *mctx = g_tc.EVP_MD_CTX_new();
    void *pctx = NULL;
    const void *md = (alg == TC_ALG_ED25519) ? NULL : g_tc.EVP_sha256();
    int ok = mctx && g_tc.EVP_DigestSignInit(mctx, &pctx, md, NULL, pkey) == 1;
    if (ok && alg == TC_ALG_PS256) ok = tc_set_pss_params(pctx);
    uint8_t buf[1024];
    size_t slen = sizeof(buf);
    if (ok) {
        ok = g_tc.EVP_DigestSign(mctx, buf, &slen,
                                 msg.data ? msg.data : (const uint8_t *)"", (size_t)msg.len) == 1;
    }
    if (mctx) g_tc.EVP_MD_CTX_free(mctx);
    g_tc.EVP_PKEY_free(pkey);
    if (!ok) { tc_capture_ossl_err("jws_sign"); return 0; }

    if (alg == TC_ALG_ES256) {
        uint8_t raw64[64];
        if (!tc_der_ecdsa_to_raw64(buf, slen, raw64)) {
            tc_set_err("jws_sign: invalid DER ECDSA signature");
            return 0;
        }
        tc_append_bytes(sig_out, raw64, 64);
    } else {
        tc_append_bytes(sig_out, buf, (int64_t)slen);
    }
    return 1;
}

uint64_t goose_tls_pkey_parse(int32_t alg, gtc_sl_cu8 pub_key);
void goose_tls_pkey_free(uint64_t pkey_h);
int32_t goose_tls_jws_verify_cached(int32_t alg, uint64_t pkey_h, gtc_sl_cu8 msg, gtc_sl_cu8 sig);

int32_t goose_tls_jws_verify(int32_t alg, gtc_sl_cu8 pub_key, gtc_sl_cu8 msg, gtc_sl_cu8 sig) {
    uint64_t pkh = goose_tls_pkey_parse(alg, pub_key);
    if (!pkh) return 0;
    int32_t ok = goose_tls_jws_verify_cached(alg, pkh, msg, sig);
    goose_tls_pkey_free(pkh);
    return ok;
}

/* ---- AES-256-GCM AEAD (for S3 DR envelope encryption & GDPR DEK crypto-shredding) ---- */

int32_t goose_tls_aead_seal(gtc_sl_cu8 key32, gtc_sl_cu8 nonce12, gtc_sl_cu8 aad,
                            gtc_sl_cu8 plain, gs_rref out) {
    if (!tc_ensure_loaded() || !tc_valid_sl(key32, 32) || key32.len != 32 ||
        !tc_valid_sl(nonce12, 12) || nonce12.len != 12 ||
        !tc_valid_sl(aad, INT_MAX) || !tc_valid_sl(plain, INT_MAX - 32))
        return 0;
    tc_clear_ossl_err();
    void *cctx = g_tc.EVP_CIPHER_CTX_new();
    if (!cctx) return 0;
    size_t cap = (size_t)plain.len + 32;
    uint8_t stack_buf[16384];
    uint8_t *dst = (cap <= sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc(cap);
    if (!dst) { g_tc.EVP_CIPHER_CTX_free(cctx); return 0; }
    int ok = g_tc.EVP_EncryptInit_ex(cctx, g_tc.EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
             g_tc.EVP_CIPHER_CTX_ctrl(cctx, TC_EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
             g_tc.EVP_EncryptInit_ex(cctx, NULL, NULL, key32.data, nonce12.data) == 1;
    int outl = 0;
    if (ok && aad.len > 0) {
        ok = g_tc.EVP_EncryptUpdate(cctx, NULL, &outl, aad.data, (int)aad.len) == 1;
    }
    int ct_len = 0;
    if (ok && plain.len > 0) {
        ok = g_tc.EVP_EncryptUpdate(cctx, dst, &outl, plain.data, (int)plain.len) == 1;
        ct_len = outl;
    }
    int finl = 0;
    if (ok) ok = g_tc.EVP_EncryptFinal_ex(cctx, dst + ct_len, &finl) == 1;
    uint8_t tag[16];
    if (ok) ok = g_tc.EVP_CIPHER_CTX_ctrl(cctx, TC_EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
    g_tc.EVP_CIPHER_CTX_free(cctx);
    if (ok) {
        memcpy(dst + ct_len + finl, tag, 16);
        gs_bld_append(out, dst, (int64_t)ct_len + (int64_t)finl + 16);
    } else {
        tc_capture_ossl_err("aead_seal");
    }
    if (dst != stack_buf) free(dst);
    return ok ? 1 : 0;
}

int32_t goose_tls_aead_open(gtc_sl_cu8 key32, gtc_sl_cu8 nonce12, gtc_sl_cu8 aad,
                            gtc_sl_cu8 ct_tag, gs_rref out) {
    if (!tc_ensure_loaded() || !tc_valid_sl(key32, 32) || key32.len != 32 ||
        !tc_valid_sl(nonce12, 12) || nonce12.len != 12 ||
        !tc_valid_sl(aad, INT_MAX) || !tc_valid_sl(ct_tag, INT_MAX - 16) || ct_tag.len < 16)
        return 0;
    tc_clear_ossl_err();
    int64_t ct_len = ct_tag.len - 16;
    void *cctx = g_tc.EVP_CIPHER_CTX_new();
    if (!cctx) return 0;
    size_t cap = (size_t)ct_len + 16;
    uint8_t stack_buf[16384];
    uint8_t *dst = (cap <= sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc(cap);
    if (!dst) { g_tc.EVP_CIPHER_CTX_free(cctx); return 0; }
    int ok = g_tc.EVP_DecryptInit_ex(cctx, g_tc.EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
             g_tc.EVP_CIPHER_CTX_ctrl(cctx, TC_EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
             g_tc.EVP_DecryptInit_ex(cctx, NULL, NULL, key32.data, nonce12.data) == 1;
    int outl = 0;
    if (ok && aad.len > 0) {
        ok = g_tc.EVP_DecryptUpdate(cctx, NULL, &outl, aad.data, (int)aad.len) == 1;
    }
    int pt_len = 0;
    if (ok && ct_len > 0) {
        ok = g_tc.EVP_DecryptUpdate(cctx, dst, &outl, ct_tag.data, (int)ct_len) == 1;
        pt_len = outl;
    }
    uint8_t tag[16];
    memcpy(tag, ct_tag.data + ct_len, 16);
    if (ok) ok = g_tc.EVP_CIPHER_CTX_ctrl(cctx, TC_EVP_CTRL_GCM_SET_TAG, 16, tag) == 1;
    int finl = 0;
    if (ok) ok = g_tc.EVP_DecryptFinal_ex(cctx, dst + pt_len, &finl) == 1;
    g_tc.EVP_CIPHER_CTX_free(cctx);
    if (ok) {
        gs_bld_append(out, dst, (int64_t)pt_len + (int64_t)finl);
    } else {
        tc_clear_ossl_err();
    }
    tc_secure_zero(dst, cap);
    tc_secure_zero(tag, sizeof(tag));
    if (dst != stack_buf) free(dst);
    return ok ? 1 : 0;
}

/* ---- `53A-SEC-CRYPTO`: Cached `EVP_PKEY*` Handle API (`5-10x` faster cold JWT verify) ---- */

uint64_t goose_tls_pkey_parse(int32_t alg, gtc_sl_cu8 pub_key) {
    if (!tc_ensure_loaded() || !tc_valid_sl(pub_key, INT_MAX) || pub_key.len <= 0) return 0;
    if (alg < TC_ALG_RS256 || alg > TC_ALG_ED25519) return 0;
    tc_clear_ossl_err();
    void *pkey = NULL;
    if (pub_key.data[0] == 0x30) {
        const unsigned char *p = pub_key.data;
        pkey = g_tc.d2i_PUBKEY(NULL, &p, (long)pub_key.len);
        if (pkey && p != pub_key.data + pub_key.len) {
            g_tc.EVP_PKEY_free(pkey);
            pkey = NULL;
        }
    } else {
        void *bio = tc_bio_from_slice(pub_key);
        pkey = bio ? g_tc.PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL) : NULL;
        if (bio) g_tc.BIO_free(bio);
    }
    if (!pkey) { tc_clear_ossl_err(); return 0; }
    if (!tc_key_matches_alg(alg, pkey)) {
        g_tc.EVP_PKEY_free(pkey);
        return 0;
    }
    return (uint64_t)(uintptr_t)pkey;
}

void goose_tls_pkey_free(uint64_t pkey_h) {
    if (!pkey_h || !g_tc.ok) return;
    g_tc.EVP_PKEY_free((void *)(uintptr_t)pkey_h);
}

int32_t goose_tls_jws_verify_cached(int32_t alg, uint64_t pkey_h, gtc_sl_cu8 msg, gtc_sl_cu8 sig) {
    if (!pkey_h || !tc_ensure_loaded() || !tc_valid_sl(msg, INT_MAX) ||
        !tc_valid_sl(sig, INT_MAX) || sig.len <= 0)
        return 0;
    if (alg < TC_ALG_RS256 || alg > TC_ALG_ED25519) return 0;
    void *pkey = (void *)(uintptr_t)pkey_h;
    if (!tc_key_matches_alg(alg, pkey)) return 0;
    tc_clear_ossl_err();
    uint8_t der_sig[80];
    const uint8_t *v_sig = sig.data;
    size_t v_len = (size_t)sig.len;
    if (alg == TC_ALG_ES256) {
        if (sig.len != 64) return 0;
        v_len = tc_raw64_to_der_ecdsa(sig.data, der_sig);
        v_sig = der_sig;
    }
    void *mctx = g_tc.EVP_MD_CTX_new();
    void *pctx = NULL;
    const void *md = (alg == TC_ALG_ED25519) ? NULL : g_tc.EVP_sha256();
    int ok = mctx && g_tc.EVP_DigestVerifyInit(mctx, &pctx, md, NULL, pkey) == 1;
    if (ok && alg == TC_ALG_PS256) ok = tc_set_pss_params(pctx);
    if (ok) {
        ok = g_tc.EVP_DigestVerify(mctx, v_sig, v_len,
                                   msg.data ? msg.data : (const uint8_t *)"", (size_t)msg.len) == 1;
    }
    if (mctx) g_tc.EVP_MD_CTX_free(mctx);
    if (!ok) tc_clear_ossl_err();
    return ok ? 1 : 0;
}

/* ---- `53A-SEC-CRYPTO`: OWASP Memory-Hard `scrypt` Password KDF via OpenSSL 3 `EVP_PBE_scrypt` ---- */

int32_t goose_tls_kdf_scrypt(gtc_sl_cu8 pass, gtc_sl_cu8 salt, uint64_t n_cost, uint64_t r_blk,
                             uint64_t p_par, int64_t out_len, gs_rref out) {
    if (!tc_ensure_loaded() || !g_tc.EVP_PBE_scrypt) return 0;
    if (!tc_valid_sl(pass, 1024) || !tc_valid_sl(salt, 256) || salt.len < 8 ||
        out_len < 16 || out_len > 64)
        return 0;
    if (n_cost < 1024 || (n_cost & (n_cost - 1)) != 0 || r_blk < 1 || r_blk > 64 || p_par < 1 || p_par > 16)
        return 0;
    uint8_t dk[64];
    memset(dk, 0, sizeof(dk));
    tc_clear_ossl_err();
    uint64_t maxmem = 128ULL * 1024ULL * 1024ULL;
    int ok = g_tc.EVP_PBE_scrypt((const char *)(pass.data ? pass.data : (const uint8_t *)""),
                                 (size_t)pass.len, salt.data, (size_t)salt.len,
                                 n_cost, r_blk, p_par, maxmem, dk, (size_t)out_len) == 1;
    if (ok) tc_append_bytes(out, dk, out_len);
    else tc_capture_ossl_err("EVP_PBE_scrypt");
    tc_secure_zero(dk, sizeof(dk));
    return ok ? 1 : 0;
}
