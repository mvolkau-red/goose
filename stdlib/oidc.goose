// Stage 37B: Principled 90% Zero-Trust OAuth 2.1 + OIDC + BFF + Unified AuthN/Z (`stdlib/oidc.goose`).
//
// Pit-of-success security invariants enforced by construction:
//   - C1 (`alg:none` / `RS256->HS256` confusion): sum-type `JwksKeyKind` has NO HMAC variant;
//     caller-configured `allowed_algs` bitmask + `tls_crypto::jws_verify` key-type lock + duplicate-key rejection.
//   - C2 (`jku`/`x5u` SSRF & `kid` injection): `jku`/`x5u`/`jwk` headers unconditionally ignored;
//     discovery endpoints validated via `secret::SafeExternalUrl` (strict port/authority check for loopback).
//   - C3 (JWKS cache-busting DoS): `AtomicSnap<JwksSnapshot>` + `ilp::SingleFlight` +
//     `http_client::CircuitBreaker` + `MonoNs` cooldown + 2-gen linear-probed negative `kid` cache.
//   - C4 (Mix-Up RFC 9207 & code theft): mandatory PKCE `S256` (no `plain` API), per-issuer
//     callback path + RFC 9207 `iss` check bound to one-shot `linear PendingAuthTx` (field-granular `#secret code_verifier`).
//   - C5 (Front-channel tampering): RFC 9126 PAR request builder + RFC 7523 `private_key_jwt`.
//   - C6/C7 (XSS / Session Fixation / CSRF): BFF stores tokens in `GforkKV (QuorumSync)`, mints
//     fresh 256-bit CSPRNG `__Host-sid` (`HttpOnly; Secure; SameSite=Lax; Path=/`), rejects
//     duplicate/malformed `__Host-sid` cookies, and enforces `Sec-Fetch-Site` + `Origin` CSRF guard.
//   - C8/C9 (Revocation & Refresh Replay): Multi-gen Refresh Token Rotation + Family Revocation &
//     RFC 8966 Back-Channel Logout write atomic tombstones to `GforkKV` WAL -> `<1 ms` HTTP/SSE/Stream kill.
//   - C10 (AuthZ): unforgeable `sealed struct VerifiedViewer` + Pattern #6 `linear DualApproval` + `linear ApprovalCap`.
import std, os, sim, time, secret, base64, binary, blake3, crypto, json, ilp, url, http_client, gfork_kv, tls_crypto, app, comptime;

namespace oidc;

// ============================================================================
// 1. Algorithm Allowlist, Sum-Type JWKS Keys & Lock-Free `AtomicSnap` Cache
// ============================================================================

const ALG_BIT_RS256:       u8  = 1;
const ALG_BIT_PS256:       u8  = 2;
const ALG_BIT_ES256:       u8  = 4;
const ALG_BIT_ED25519:     u8  = 8;
const ALG_DEFAULT_MASK:    u8  = ALG_BIT_RS256 | ALG_BIT_PS256 | ALG_BIT_ES256 | ALG_BIT_ED25519;
const ALG_FAPI20_MASK:     u8  = ALG_BIT_PS256 | ALG_BIT_ES256 | ALG_BIT_ED25519;

const JWKS_MAX_KEYS:       i64 = 16;
const JWKS_MAX_SPKI_BYTES: i64 = 832;       // Fits 4096-bit RSA PEM (~790 B) & DER (~550 B)
const MAX_JWT_BYTES:       i64 = 16384;
const DEFAULT_SKEW_SEC:    i64 = 60;
const MAX_SKEW_SEC:        i64 = 300;
const MAX_SESSION_TTL_SEC: i64 = 31536000;  // 365 days max (prevents i64 overflow)
const BCL_EVENT_URI:       const u8[:] = "http://schemas.openid.net/event/backchannel-logout";

// Sum-type key separation: NO HMAC variant exists -> RS256->HS256 confusion is unrepresentable!
enum JwksKeyKind {
    Rs256,
    Ps256,
    Es256,
    Ed25519,
}

enum IdpAdapter {
    StandardOidc,
    KeycloakOrg,
}

enum RefreshStatus {
    Ok,
    Invalid,
    FamilyCompromised,
    Expired,
}

pure fn alg_bit(k: JwksKeyKind) -> u8 {
    return match k {
        .Rs256   => ALG_BIT_RS256,
        .Ps256   => ALG_BIT_PS256,
        .Es256   => ALG_BIT_ES256,
        .Ed25519 => ALG_BIT_ED25519,
    };
}

pure fn alg_to_tls(k: JwksKeyKind) -> tls_crypto::JwsAlg {
    return match k {
        .Rs256   => tls_crypto::JwsAlg.Rs256,
        .Ps256   => tls_crypto::JwsAlg.Ps256,
        .Es256   => tls_crypto::JwsAlg.Es256,
        .Ed25519 => tls_crypto::JwsAlg.Ed25519,
    };
}

pure fn parse_jws_alg(s: const u8[:]) -> JwksKeyKind, bool {
    if s == "RS256" { return JwksKeyKind.Rs256, true; }
    if s == "PS256" { return JwksKeyKind.Ps256, true; }
    if s == "ES256" { return JwksKeyKind.Es256, true; }
    if s == "EdDSA" || s == "Ed25519" { return JwksKeyKind.Ed25519, true; }
    return JwksKeyKind.Rs256, false;
}

pure fn alg_name(k: JwksKeyKind) -> const u8[:] {
    return match k {
        .Rs256   => "RS256",
        .Ps256   => "PS256",
        .Es256   => "ES256",
        .Ed25519 => "EdDSA",
    };
}

pure fn adapter_tag(a: IdpAdapter) -> u8 {
    return match a {
        .StandardOidc => 1,
        .KeycloakOrg  => 2,
    };
}

pure fn is_safe_sid_token(s: const u8[:]) -> bool {
    if s.len < 16 || s.len > 64 { return false; }
    for c in s {
        let ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                 c == '-' || c == '_';
        if !ok { return false; }
    }
    return true;
}

pure fn safe_wall_add(now_sec: i64, ttl_sec: i64) -> i64, bool {
    if now_sec < 0 || ttl_sec <= 0 || ttl_sec > MAX_SESSION_TTL_SEC { return 0, false; }
    if now_sec > 9223372036854775807 - ttl_sec { return 0, false; }
    return now_sec + ttl_sec, true;
}

struct JwksKeyEntry {
    kid:         u8[64]      = [0; 64],
    kid_len:     i32         = 0,
    kind:        JwksKeyKind = JwksKeyKind.Rs256,
    rsa_any_alg: bool        = false, // RFC 7517 §4.4: RSA JWK with omitted `alg` permits RS256 or PS256
    spki_der:    u8[832]     = [0; 832],
    spki_len:    i32         = 0,
    active:      bool        = false,
}

struct JwksSnapshot {
    keys:       JwksKeyEntry[16] = [JwksKeyEntry {}; 16],
    n_keys:     i32              = 0,
    fetched_at: time::MonoNs     = time::MonoNs { ns: 0 },
}

// Lock-free JWKS cache: 0 locks on hot reads (`AtomicSnap`), `SingleFlight` miss coalescing,
// `CircuitBreaker` IdP storm guard, `MonoNs` refresh cooldown, and 2-gen linear-probed negative `kid` cache.
struct JwksCache {
    snap:                 AtomicSnap<JwksSnapshot>    = atomic_snap_init(JwksSnapshot {}),
    flight:               ilp::SingleFlight           = ilp::single_flight_new(),
    breaker:              http_client::CircuitBreaker = http_client::cb_init(3, 30000, 1, 1),
    neg_window_ms:        i64                         = 60000,
    min_refresh_ms:       i64                         = 30000,
    last_refresh_attempt: time::MonoNs                = time::MonoNs { ns: 0 },
    has_refreshed:        bool                        = false,
    neg:                  ilp::RollingSetFixed<64>    = ilp::RollingSetFixed<64> { .. },
}

const JWKS_FLIGHT_KEY: u64 = 0x4A574B53464C4754;

fn jwks_cache_new(min_refresh_ms: i64 = 30000) -> JwksCache {
    let mr = if min_refresh_ms < 1000 { 1000 } else { min_refresh_ms };
    return JwksCache {
        snap:           atomic_snap_init(JwksSnapshot {}),
        flight:         ilp::single_flight_new(),
        breaker:        http_client::cb_init(3, mr, 1, 1),
        min_refresh_ms: mr,
        ..
    };
}

fn jwks_neg_ensure(c: JwksCache&, now: time::MonoNs) {
    if c.neg.st.cap <= 0 {
        ilp::rolling_fixed_init(c.neg, c.neg_window_ms * time::NS_PER_MS, now);
    }
}

fn jwks_neg_has(c: JwksCache&, h64: u64, now: time::MonoNs) -> bool {
    if c.neg.st.cap <= 0 { return false; }
    let tag = if h64 == 0 { 1 as u64 } else { h64 };
    return ilp::rolling_fixed_contains(c.neg, tag, now);
}

fn jwks_publish(c: JwksCache&, next: JwksSnapshot) -> u64 {
    http_client::cb_record_success(c.breaker);
    return atomic_snap_publish(c.snap, next);
}

// Acquires a `SingleFlight` leader slot + `CircuitBreaker` slot if `kid` is not negatively cached
// and cooldown has elapsed. Returns `(flight_slot, is_leader)`:
//   - `is_leader == true`: caller MUST call either `jwks_finish_refresh` or `jwks_abort_refresh`!
//   - `is_leader == false`: suppressed (negatively cached, cooldown, breaker open, or coalesced).
fn jwks_try_begin_refresh(c: JwksCache&, kid: const u8[:], now: time::MonoNs) -> i64, bool {
    let kh = blake3::hash(kid);
    let h64 = binary::u64le(kh[..], 0);
    if jwks_neg_has(c, h64, now) { return -1, false; }
    if c.has_refreshed {
        if now.ns < c.last_refresh_attempt.ns { return -1, false; }
        let overflow = c.last_refresh_attempt.ns < 0 && now.ns > 9223372036854775807 + c.last_refresh_attempt.ns;
        if !overflow && time::mono_elapsed_ms(now, c.last_refresh_attempt) < c.min_refresh_ms {
            return -1, false;
        }
    }
    let slot, is_leader = ilp::sf_begin(c.flight, JWKS_FLIGHT_KEY);
    if !is_leader { return slot, false; }
    if !http_client::cb_allow(c.breaker, now) {
        if slot >= 0 { ilp::sf_reset(c.flight, slot); }
        return -1, false;
    }
    return slot, true;
}

fn jwks_finish_refresh(c: JwksCache&, slot: i64, ok: bool, now: time::MonoNs) {
    c.has_refreshed = true;
    c.last_refresh_attempt = now;
    if ok { http_client::cb_record_success(c.breaker); }
    else { http_client::cb_record_failure(c.breaker, now); }
    if slot >= 0 {
        ilp::sf_finish(c.flight, slot, if ok { 1 } else { 0 });
        ilp::sf_reset(c.flight, slot);
    }
}

fn jwks_abort_refresh(c: JwksCache&, slot: i64) {
    http_client::cb_release_probe(c.breaker);
    if slot >= 0 { ilp::sf_reset(c.flight, slot); }
}

fn jwks_mark_unknown_kid(c: JwksCache&, kid: const u8[:], now: time::MonoNs) {
    jwks_neg_ensure(c, now);
    let kh = blake3::hash(kid);
    let h64 = binary::u64le(kh[..], 0);
    let tag = if h64 == 0 { 1 as u64 } else { h64 };
    let _ = ilp::rolling_fixed_insert(c.neg, tag, now);
}

// ============================================================================
// 2. Unforgeable `VerifiedViewer`, `linear PendingAuthTx` & Pattern #6 `DualApproval`
// ============================================================================

// Unforgeable authenticated identity token: constructible ONLY inside `stdlib/oidc.goose`!
sealed struct VerifiedViewer {
    sub:        u8[128]       = [0; 128],
    sub_len:    i32           = 0,
    org_id:     u8[64]        = [0; 64],
    org_len:    i32           = 0,
    tenant_id:  u64           = 0,
    session_id: u8[64]        = [0; 64],
    sid_len:    i32           = 0,
    roles_mask: u64           = 0,
    acr_level:  u8            = 0,
    exp:        time::WallSec = time::WallSec { sec: 0 },
}

pure fn viewer_sub(v: const VerifiedViewer&) -> const u8[:] { v.sub[..v.sub_len] }
pure fn viewer_org_id(v: const VerifiedViewer&) -> const u8[:] { v.org_id[..v.org_len] }
pure fn viewer_tenant_id(v: const VerifiedViewer&) -> u64 { v.tenant_id }
pure fn viewer_session_id(v: const VerifiedViewer&) -> const u8[:] { v.session_id[..v.sid_len] }
pure fn viewer_roles_mask(v: const VerifiedViewer&) -> u64 { v.roles_mask }
pure fn viewer_acr(v: const VerifiedViewer&) -> u8 { v.acr_level }
pure fn viewer_exp(v: const VerifiedViewer&) -> time::WallSec { v.exp }
// Fail-closed empty viewer (`sub_len == 0`, `tenant_id == 0`, `roles_mask == 0`) for non-trusted
// `oidc_extract_viewer` error paths (`return oidc::empty_viewer(), false;`).
pure fn empty_viewer() -> VerifiedViewer = VerifiedViewer {}

fn tenant_id_from_org(org: const u8[:]) -> u64 {
    if org.len == 0 { return 0; }
    let d = blake3::hash(org);
    let h = binary::u64le(d[..], 0);
    return if h == 0 { 1 } else { h };
}

// `53B-SEC-CLUSTER` (AUTH-08): Unforgeable mTLS SPIFFE SVID -> `VerifiedViewer` (`acr = 3`)
// so ONE `#policy` engine governs both OIDC humans and mTLS machine workloads!
trusted fn viewer_from_mtls_spiffe(spiffe_uri: const u8[:], expected_trust_domain: const u8[:],
                                   roles_mask: u64, exp: time::WallSec) -> VerifiedViewer, bool {
    if spiffe_uri.len < 12 || spiffe_uri.len > 128 || expected_trust_domain.len == 0 || expected_trust_domain.len > 64 {
        return VerifiedViewer {}, false;
    }
    if !starts_with(spiffe_uri, "spiffe://") { return VerifiedViewer {}, false; }
    let rest = spiffe_uri[9..];
    let sl = find_byte(rest, '/');
    if sl <= 0 || sl + 1 >= rest.len { return VerifiedViewer {}, false; }
    let td = rest[0..sl];
    if td != expected_trust_domain { return VerifiedViewer {}, false; }
    let wpath = rest[sl + 1..];
    // Strict SPIFFE workload path hygiene: `[a-zA-Z0-9._-/]` only (blocks `%`, `?`, `#`, `\`, ctrl, `//`, `.`, `..`).
    var seg_start: i64 = 0;
    for i in 0..wpath.len {
        let c = wpath[i];
        let ok_ch = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                    c == '.' || c == '_' || c == '-' || c == '/';
        if !ok_ch { return VerifiedViewer {}, false; }
        if c == '/' {
            let seg = wpath[seg_start..i];
            if seg.len == 0 || seg == "." || seg == ".." { return VerifiedViewer {}, false; }
            seg_start = i + 1;
        }
    }
    let last_seg = wpath[seg_start..];
    if last_seg.len == 0 || last_seg == "." || last_seg == ".." { return VerifiedViewer {}, false; }
    var v = VerifiedViewer {
        sub_len:    spiffe_uri.len as! i32,
        org_len:    td.len as! i32,
        tenant_id:  tenant_id_from_org(td),
        roles_mask: roles_mask,
        acr_level:  3,
        exp:        exp,
        ..
    };
    copy_from(v.sub[0..spiffe_uri.len], spiffe_uri);
    copy_from(v.org_id[0..td.len], td);
    return v, true;
}

// `53C-WEB-PE-HYGIENE-V2`: Z3-proved RFC 8693 / OWASP ASI02+ASI03 Confused-Deputy defense.
// Monotonic attenuation invariant proved statically by Z3 on every construction:
//   - `(eff_roles & ~root_roles) == 0` (agent/delegate can NEVER amplify root viewer roles)
//   - `eff_acr <= root_acr` and `eff_exp_sec <= root_exp_sec`
//   - `1 <= hop_depth <= 4` (bounded delegation chain)
//   - `tenant_id == root_tenant_id` (cross-tenant hopping unrepresentable)
const DELEGATED_MAX_HOPS: u8 = 4;

sealed struct DelegatedViewer
    invariant (self.eff_roles & ~self.root_roles) == 0 &&
              self.eff_acr <= self.root_acr &&
              self.eff_exp_sec <= self.root_exp_sec &&
              self.hop_depth >= 1 && self.hop_depth <= 4 &&
              self.tenant_id == self.root_tenant_id &&
              self.root_sub_len >= 0 && self.root_sub_len <= 128 &&
              self.act_sub_len >= 0 && self.act_sub_len <= 128
{
    root_sub:       u8[128] = [0; 128],
    root_sub_len:   i32     = 0,
    act_sub:        u8[128] = [0; 128],
    act_sub_len:    i32     = 0,
    root_tenant_id: u64     = 0,
    tenant_id:      u64     = 0,
    root_roles:     u64     = 0,
    eff_roles:      u64     = 0,
    root_acr:       u8      = 0,
    eff_acr:        u8      = 0,
    root_exp_sec:   i64     = 0,
    eff_exp_sec:    i64     = 0,
    hop_depth:      u8      = 1,
}

pure fn empty_delegated_viewer() -> DelegatedViewer = DelegatedViewer {}
pure fn delegated_sub(dv: const DelegatedViewer&) -> const u8[:] { dv.root_sub[..dv.root_sub_len] }
pure fn delegated_actor(dv: const DelegatedViewer&) -> const u8[:] { dv.act_sub[..dv.act_sub_len] }
pure fn delegated_tenant_id(dv: const DelegatedViewer&) -> u64 { dv.tenant_id }
pure fn delegated_root_roles(dv: const DelegatedViewer&) -> u64 { dv.root_roles }
pure fn delegated_root_acr(dv: const DelegatedViewer&) -> u8 { dv.root_acr }
pure fn delegated_roles_mask(dv: const DelegatedViewer&) -> u64 { dv.eff_roles }
pure fn delegated_acr(dv: const DelegatedViewer&) -> u8 { dv.eff_acr }
pure fn delegated_exp(dv: const DelegatedViewer&) -> time::WallSec { time::wall_from_sec(dv.eff_exp_sec) }
pure fn delegated_hop_depth(dv: const DelegatedViewer&) -> u8 { dv.hop_depth }

trusted fn delegate_viewer(root: const VerifiedViewer&, act_sub: const u8[:],
                           cap_roles: u64, max_acr: u8,
                           now: time::WallSec, ttl_sec: i64) -> DelegatedViewer, bool {
    let rsub = viewer_sub(root);
    if rsub.len <= 0 || rsub.len > 128 || act_sub.len <= 0 || act_sub.len > 128 ||
       ttl_sec <= 0 || cap_roles == 0 || time::wall_expired(root.exp, now) {
        return DelegatedViewer {}, false;
    }
    let req_exp, ok_add = safe_wall_add(now.sec, ttl_sec);
    if !ok_add { return DelegatedViewer {}, false; }
    let eff_exp = if req_exp < root.exp.sec { req_exp } else { root.exp.sec };
    if eff_exp <= now.sec { return DelegatedViewer {}, false; }
    let eff_roles = root.roles_mask & cap_roles;
    if eff_roles == 0 { return DelegatedViewer {}, false; }
    let eff_acr = if max_acr < root.acr_level { max_acr } else { root.acr_level };
    var dv = DelegatedViewer {
        root_sub_len:   rsub.len as! i32,
        act_sub_len:    act_sub.len as! i32,
        root_tenant_id: root.tenant_id,
        tenant_id:      root.tenant_id,
        root_roles:     root.roles_mask,
        eff_roles:      eff_roles,
        root_acr:       root.acr_level,
        eff_acr:        eff_acr,
        root_exp_sec:   root.exp.sec,
        eff_exp_sec:    eff_exp,
        hop_depth:      1,
        ..
    };
    copy_from(dv.root_sub[0..rsub.len], rsub);
    copy_from(dv.act_sub[0..act_sub.len], act_sub);
    return dv, true;
}

trusted fn delegate_further(parent: const DelegatedViewer&, next_act_sub: const u8[:],
                            cap_roles: u64, max_acr: u8,
                            now: time::WallSec, ttl_sec: i64) -> DelegatedViewer, bool {
    if parent.root_sub_len <= 0 || parent.root_sub_len > 128 ||
       parent.hop_depth < 1 || parent.hop_depth >= DELEGATED_MAX_HOPS ||
       next_act_sub.len <= 0 || next_act_sub.len > 128 ||
       ttl_sec <= 0 || cap_roles == 0 || now.sec >= parent.eff_exp_sec {
        return DelegatedViewer {}, false;
    }
    let req_exp, ok_add = safe_wall_add(now.sec, ttl_sec);
    if !ok_add { return DelegatedViewer {}, false; }
    let eff_exp = if req_exp < parent.eff_exp_sec { req_exp } else { parent.eff_exp_sec };
    if eff_exp <= now.sec { return DelegatedViewer {}, false; }
    let eff_roles = parent.eff_roles & cap_roles;
    if eff_roles == 0 { return DelegatedViewer {}, false; }
    let eff_acr = if max_acr < parent.eff_acr { max_acr } else { parent.eff_acr };
    var dv = DelegatedViewer {
        root_sub_len:   parent.root_sub_len,
        act_sub_len:    next_act_sub.len as! i32,
        root_tenant_id: parent.root_tenant_id,
        tenant_id:      parent.root_tenant_id,
        root_roles:     parent.root_roles,
        eff_roles:      eff_roles,
        root_acr:       parent.root_acr,
        eff_acr:        eff_acr,
        root_exp_sec:   parent.root_exp_sec,
        eff_exp_sec:    eff_exp,
        hop_depth:      parent.hop_depth + 1,
        ..
    };
    let rl = parent.root_sub_len as i64;
    copy_from(dv.root_sub[0..rl], parent.root_sub[0..rl]);
    copy_from(dv.act_sub[0..next_act_sub.len], next_act_sub);
    return dv, true;
}

// One-shot OAuth 2.1 authorization transaction (field-granular `#secret code_verifier` + `linear` at API boundary).
// Statically prevents PKCE verifier reuse, Mix-Up cross-wiring, or secret logging!
sealed struct PendingAuthTx {
    issuer_id:       u8[32]       = [0; 32],
    issuer_id_len:   i32          = 0,
    expected_issuer: u8[256]      = [0; 256],
    issuer_len:      i32          = 0,
    callback_path:   u8[64]       = [0; 64],
    cb_len:          i32          = 0,
    state:           u8[43]       = [0; 43],
    nonce:           u8[43]       = [0; 43],
    #secret code_verifier: u8[43] = [0; 43],
    created_at:      time::MonoNs = time::MonoNs { ns: 0 },
    max_age_ms:      i64          = 600000,
}

// Pattern #6 — Break-Glass Dual-Control (`linear DualApproval` + `linear ApprovalCap`):
// Z3 invariant proves two distinct approvers, neither of whom is the requester; linear
// ownership guarantees each approval grants AT MOST ONE scoped one-shot `ApprovalCap`!
sealed struct DualApproval
    invariant self.actor_a != self.actor_b && self.actor_a != self.requester && self.actor_b != self.requester
{
    requester: u64           = 1,
    actor_a:   u64           = 2,
    actor_b:   u64           = 3,
    scope_id:  u64           = 0,
    issued_at: time::WallSec = time::WallSec { sec: 0 },
    expires:   time::WallSec = time::WallSec { sec: 0 },
}

sealed struct ApprovalCap {
    approval: DualApproval = DualApproval { requester: 1, actor_a: 2, actor_b: 3 },
    action:   u64          = 0,
}

trusted fn mint_dual_approval(requester: u64, actor_a: u64, actor_b: u64, scope_id: u64,
                              now: time::WallSec, ttl_sec: i64) -> linear DualApproval, bool {
    if requester == 0 || actor_a == 0 || actor_b == 0 || scope_id == 0 || ttl_sec <= 0 || ttl_sec > 3600 {
        return DualApproval { requester: 1, actor_a: 2, actor_b: 3 }, false;
    }
    if actor_a == actor_b || actor_a == requester || actor_b == requester {
        return DualApproval { requester: 1, actor_a: 2, actor_b: 3 }, false;
    }
    let exp_s, ok_add = safe_wall_add(now.sec, ttl_sec);
    if !ok_add {
        return DualApproval { requester: 1, actor_a: 2, actor_b: 3 }, false;
    }
    return DualApproval {
        requester: requester,
        actor_a:   actor_a,
        actor_b:   actor_b,
        scope_id:  scope_id,
        issued_at: now,
        expires:   time::wall_from_sec(exp_s),
    }, true;
}

trusted fn revoke_dual_approval(app: linear DualApproval) {
    let _ = app.scope_id;
}

trusted fn grant_break_glass(app: linear DualApproval, action: u64, now: time::WallSec) -> linear ApprovalCap, bool {
    if action == 0 || app.scope_id == 0 || action != app.scope_id ||
       now.sec < app.issued_at.sec || time::wall_expired(app.expires, now) {
        return ApprovalCap { approval: app, action: 0 }, false;
    }
    return ApprovalCap { approval: app, action: action }, true;
}

trusted fn consume_break_glass(cap: linear ApprovalCap, expected_action: u64, now: time::WallSec) -> bool {
    if cap.action == 0 || cap.approval.scope_id == 0 ||
       cap.action != expected_action || cap.action != cap.approval.scope_id {
        return false;
    }
    if now.sec < cap.approval.issued_at.sec { return false; }
    return !time::wall_expired(cap.approval.expires, now);
}

// `53A-SEC-WEB-POL` (POL-06): Break-Glass Dual-Control bound directly to unforgeable `VerifiedViewer`s!
trusted fn mint_dual_approval_viewers(req_v: const VerifiedViewer&, a_v: const VerifiedViewer&,
                                      b_v: const VerifiedViewer&, scope_id: u64,
                                      now: time::WallSec, ttl_sec: i64) -> linear DualApproval, bool {
    let rs = viewer_sub(req_v);
    let as_ = viewer_sub(a_v);
    let bs = viewer_sub(b_v);
    if rs.len == 0 || as_.len == 0 || bs.len == 0 {
        return DualApproval { requester: 1, actor_a: 2, actor_b: 3 }, false;
    }
    if time::wall_expired(req_v.exp, now) || time::wall_expired(a_v.exp, now) || time::wall_expired(b_v.exp, now) {
        return DualApproval { requester: 1, actor_a: 2, actor_b: 3 }, false;
    }
    if rs == as_ || rs == bs || as_ == bs {
        return DualApproval { requester: 1, actor_a: 2, actor_b: 3 }, false;
    }
    let hr = blake3::hash(rs); let ha = blake3::hash(as_); let hb = blake3::hash(bs);
    let rid = binary::u64le(hr[..], 0);
    let aid = binary::u64le(ha[..], 0);
    let bid = binary::u64le(hb[..], 0);
    return mint_dual_approval(if rid == 0 { 1 } else { rid },
                              if aid == 0 { 2 } else { aid },
                              if bid == 0 { 3 } else { bid },
                              scope_id, now, ttl_sec);
}

// ============================================================================
// 3. Discovery & JWKS JSON Parsers (Strict RFC 8414 + RFC 7517, Zero HMAC)
// ============================================================================

root struct OidcDiscovery {
    issuer:                 u8[>..] = [],
    authorization_endpoint: u8[>..] = [],
    token_endpoint:         u8[>..] = [],
    jwks_uri:               u8[>..] = [],
    par_endpoint:           u8[>..] = [],
    has_par:                bool    = false,
}

root struct DiscoveryWire {
    issuer:                                u8[>..] = [],
    authorization_endpoint:                u8[>..] = [],
    token_endpoint:                        u8[>..] = [],
    jwks_uri:                              u8[>..] = [],
    pushed_authorization_request_endpoint: u8[>..] = [],
}

// Delegates to canonical `url::is_loopback_http` (`53C-WEB-PE-HYGIENE-V2`).
pure fn is_loopback_http(u: const u8[:]) -> bool = url::is_loopback_http(u);

fn endpoint_url_ok(u: const u8[:], allow_http_loopback: bool) -> bool {
    if u.len == 0 || u.len > 2048 || find_byte(u, '#') >= 0 { return false; }
    if allow_http_loopback && is_loopback_http(u) { return true; }
    let _, ok = secret::parse_safe_external_url(u);
    return ok;
}

// Parses OIDC Discovery metadata (`/.well-known/openid-configuration`).
// Enforces RFC 8414 §3.3 exact `issuer` match, strict duplicate-key rejection, and `SafeExternalUrl`!
fn parse_discovery_json(raw: const u8[:], expected_issuer: const u8[:],
                        out: OidcDiscovery&, allow_http_loopback: bool = false) -> bool {
    if raw.len == 0 || raw.len > 65536 || expected_issuer.len == 0 { return false; }
    var w = DiscoveryWire {};
    if !json::decode(raw, w, true, true) { return false; }
    if w.issuer[..] != expected_issuer { return false; }
    if !endpoint_url_ok(w.authorization_endpoint[..], allow_http_loopback) { return false; }
    if !endpoint_url_ok(w.token_endpoint[..], allow_http_loopback) { return false; }
    if !endpoint_url_ok(w.jwks_uri[..], allow_http_loopback) { return false; }
    let has_par = w.pushed_authorization_request_endpoint.len > 0;
    if has_par && !endpoint_url_ok(w.pushed_authorization_request_endpoint[..], allow_http_loopback) {
        return false;
    }
    out.issuer.clear(); out.issuer.append(w.issuer[..]);
    out.authorization_endpoint.clear(); out.authorization_endpoint.append(w.authorization_endpoint[..]);
    out.token_endpoint.clear(); out.token_endpoint.append(w.token_endpoint[..]);
    out.jwks_uri.clear(); out.jwks_uri.append(w.jwks_uri[..]);
    out.par_endpoint.clear();
    if has_par { out.par_endpoint.append(w.pushed_authorization_request_endpoint[..]); }
    out.has_par = has_par;
    return true;
}

root struct JwkWire {
    kty: u8[>..] = [],
    kid: u8[>..] = [],
    use: u8[>..] = [],
    alg: u8[>..] = [],
    crv: u8[>..] = [],
    n:   u8[>..] = [],
    e:   u8[>..] = [],
    x:   u8[>..] = [],
    y:   u8[>..] = [],
}

pure fn rsa_params_safe(nb: const u8[:], eb: const u8[:]) -> bool {
    // RFC 7518 §§6.3.1.1-6.3.1.2: minimal Base64urlUInt encoding (NO leading 0x00 bytes -> canonical RFC 7638 jkt!),
    // >= 2048-bit odd RSA modulus (MSB set at 256 B) and odd exponent e >= 3!
    if nb.len < 256 || nb.len > 512 || nb[0] == 0 { return false; }
    if nb.len == 256 && (nb[0] & 0x80) == 0 { return false; }
    if (nb[nb.len - 1] & 1) == 0 { return false; }
    if eb.len <= 0 || eb.len > 8 || eb[0] == 0 { return false; }
    if (eb[eb.len - 1] & 1) == 0 { return false; }
    if eb.len == 1 && eb[0] < 3 { return false; }
    return true;
}

fn jwk_entry_from_wire(k: const JwkWire&, out: JwksKeyEntry&) -> bool {
    // Reject symmetric (`oct` / HMAC) and encryption-only (`enc`) keys!
    if k.kty[..] == "oct" || (k.use.len > 0 && k.use[..] != "sig") { return false; }
    if k.kid.len == 0 || k.kid.len > 64 { return false; }
    var spki: u8[>..] = [];
    var kind = JwksKeyKind.Rs256;
    var rsa_any = false;

    if k.kty[..] == "RSA" {
        if k.alg.len > 0 {
            if k.alg[..] == "RS256" { kind = JwksKeyKind.Rs256; }
            else if k.alg[..] == "PS256" { kind = JwksKeyKind.Ps256; }
            else { return false; }
        } else {
            kind = JwksKeyKind.Rs256;
            rsa_any = true;
        }
        var nb: u8[>..] = [];
        var eb: u8[>..] = [];
        if !base64::decode_url(nb, k.n[..]) || !base64::decode_url(eb, k.e[..]) { return false; }
        if !rsa_params_safe(nb[..], eb[..]) { return false; }
        if !tls_crypto::jwk_rsa_spki_der(nb[..], eb[..], spki) { return false; }
    } else if k.kty[..] == "EC" {
        if k.crv[..] != "P-256" { return false; }
        if k.alg.len > 0 && k.alg[..] != "ES256" { return false; }
        kind = JwksKeyKind.Es256;
        var xb: u8[>..] = [];
        var yb: u8[>..] = [];
        if !base64::decode_url(xb, k.x[..]) || !base64::decode_url(yb, k.y[..]) { return false; }
        if !tls_crypto::jwk_ec_p256_spki_der(xb[..], yb[..], spki) { return false; }
    } else if k.kty[..] == "OKP" {
        if k.crv[..] != "Ed25519" { return false; }
        if k.alg.len > 0 && k.alg[..] != "EdDSA" && k.alg[..] != "Ed25519" { return false; }
        kind = JwksKeyKind.Ed25519;
        var xb: u8[>..] = [];
        if !base64::decode_url(xb, k.x[..]) { return false; }
        if !tls_crypto::jwk_ed25519_spki_der(xb[..], spki) { return false; }
    } else {
        return false;
    }

    if spki.len <= 0 || spki.len > JWKS_MAX_SPKI_BYTES { return false; }
    out = JwksKeyEntry {};
    for i in 0..k.kid.len { out.kid[i] = k.kid[i]; }
    out.kid_len = k.kid.len as! i32;
    out.kind = kind;
    out.rsa_any_alg = rsa_any;
    for i in 0..spki.len { out.spki_der[i] = spki[i]; }
    out.spki_len = spki.len as! i32;
    out.active = true;
    return true;
}

// Parses a JWKS document (`{"keys":[...]}`) into an immutable `JwksSnapshot` (skipping HMAC/unsupported keys,
// rejecting duplicate `"keys"` arrays and duplicate JWK fields).
fn parse_jwks_json(raw: const u8[:], fetched_at: time::MonoNs, out: JwksSnapshot&) -> bool {
    if raw.len == 0 || raw.len > 65536 { return false; }
    var r = json::reader(raw);
    out = JwksSnapshot { fetched_at: fetched_at, .. };
    var count: i64 = 0;
    var seen_keys = false;
    json::each_member_decoded(r) { key =>
        if key == "keys" {
            if seen_keys { json::fail(r, "duplicate keys field"); }
            seen_keys = true;
            json::each_element(r) {
                let _ = json::peek(r);
                let elem_start = r.pos;
                json::skip(r);
                if r.error.len == 0 && count < JWKS_MAX_KEYS {
                    var kw = JwkWire {};
                    if json::decode(raw[elem_start..r.pos], kw, true, true) {
                        var entry = JwksKeyEntry {};
                        if jwk_entry_from_wire(kw, entry) {
                            // `53A-SEC-P0` (AUTH-06): Reject duplicate `kid` in JWKS (fail-closed)!
                            for j in 0..count {
                                if out.keys[j].kid_len == entry.kid_len &&
                                   out.keys[j].kid[..entry.kid_len] == entry.kid[..entry.kid_len] {
                                    json::fail(r, "duplicate kid in JWKS");
                                }
                            }
                            if r.error.len == 0 {
                                out.keys[count] = entry;
                                count += 1;
                            }
                        }
                    }
                }
            };
        } else {
            json::skip(r);
        }
    };
    if !json::finish(r) || !seen_keys { return false; }
    out.n_keys = count as! i32;
    return count > 0;
}

// Direct helper for installing an explicit SPKI/PEM key into a `JwksSnapshot` (e.g. tests / pinned keys).
fn jwks_add_key(snap: JwksSnapshot&, kid: const u8[:], kind: JwksKeyKind, spki_or_pem: const u8[:]) -> bool {
    if snap.n_keys < 0 || snap.n_keys >= JWKS_MAX_KEYS || kid.len == 0 || kid.len > 64 ||
       spki_or_pem.len == 0 || spki_or_pem.len > JWKS_MAX_SPKI_BYTES {
        return false;
    }
    let idx = snap.n_keys as i64;
    for j in 0..idx {
        if snap.keys[j].kid_len == kid.len && snap.keys[j].kid[..kid.len] == kid { return false; }
    }
    var e = JwksKeyEntry { kind: kind, active: true, .. };
    for i in 0..kid.len { e.kid[i] = kid[i]; }
    e.kid_len = kid.len as! i32;
    for i in 0..spki_or_pem.len { e.spki_der[i] = spki_or_pem[i]; }
    e.spki_len = spki_or_pem.len as! i32;
    snap.keys[idx] = e;
    snap.n_keys = (idx + 1) as! i32;
    return true;
}

// ============================================================================
// 4. Strict JWS / ID-Token / Back-Channel Logout Token Verifier
// ============================================================================

root struct OidcClaims {
    iss:                   u8[>..]       = [],
    sub:                   u8[>..]       = [],
    aud:                   u8[>..]       = [],
    azp:                   u8[>..]       = [],
    nonce:                 u8[>..]       = [],
    sid:                   u8[>..]       = [],
    jti:                   u8[>..]       = [],
    acr:                   u8[>..]       = [],
    org_id:                u8[>..]       = [],
    cnf_jkt:               u8[>..]       = [],
    cnf_x5t_s256:          u8[>..]       = [],
    exp:                   time::WallSec = time::WallSec { sec: 0 },
    nbf:                   time::WallSec = time::WallSec { sec: 0 },
    iat:                   time::WallSec = time::WallSec { sec: 0 },
    has_exp:               bool          = false,
    has_nbf:               bool          = false,
    has_iat:               bool          = false,
    has_nonce:             bool          = false,
    is_backchannel_logout: bool          = false,
    roles_mask:            u64           = 0,
    aud_matched:           bool          = false,
    aud_count:             i32           = 0,
}

// `53A-SEC-P0` (POL-02): Split `ROLE_SUPER_ADMIN` (bit 0) vs tenant-scoped `ROLE_ORG_ADMIN` (bit 5)!
const ROLE_SUPER_ADMIN: u64 = 1;
const ROLE_EDITOR:      u64 = 2;
const ROLE_VIEWER:      u64 = 4;
const ROLE_AUDITOR:     u64 = 8;
const ROLE_OPERATOR:    u64 = 16;
const ROLE_ORG_ADMIN:   u64 = 32;

pure fn role_bit_from_name(role: const u8[:]) -> u64 = match role {
    "admin" | "super_admin" => ROLE_SUPER_ADMIN,
    "org_admin" => ROLE_ORG_ADMIN,
    "editor" | "writer" => ROLE_EDITOR,
    "viewer" | "reader" | "user" => ROLE_VIEWER,
    "auditor" => ROLE_AUDITOR,
    "operator" => ROLE_OPERATOR,
    _ => 0,
};

fn json_set_str(r: json::Reader&, scratch: u8[>..]&, dst: u8[>..]&) {
    dst.clear();
    scratch.clear();
    dst.append(json::read_string(r, scratch));
}

fn claims_clear(out: OidcClaims&) {
    out.iss.clear();
    out.sub.clear();
    out.aud.clear();
    out.azp.clear();
    out.nonce.clear();
    out.sid.clear();
    out.jti.clear();
    out.acr.clear();
    out.org_id.clear();
    out.cnf_jkt.clear();
    out.cnf_x5t_s256.clear();
    out.exp = time::WallSec { sec: 0 };
    out.nbf = time::WallSec { sec: 0 };
    out.iat = time::WallSec { sec: 0 };
    out.has_exp = false;
    out.has_nbf = false;
    out.has_iat = false;
    out.has_nonce = false;
    out.is_backchannel_logout = false;
    out.roles_mask = 0;
    out.aud_matched = false;
    out.aud_count = 0;
}

fn mark_seen_bit(seen: u32&, bit: u32, r: json::Reader&) -> bool {
    if (seen & bit) != 0 {
        json::fail(r, "duplicate JSON key");
        return false;
    }
    seen |= bit;
    return true;
}

// Strict JSON claims parser extracting standard OIDC + Keycloak 26 `organization` + `realm_access.roles`
// + `events["http://schemas.openid.net/event/backchannel-logout"]`.
// Rejects malformed JSON, escaped-key smuggling (`\u0061lg`), AND duplicate security keys!
fn parse_claims_json(raw: const u8[:], expected_aud: const u8[:], adapter: IdpAdapter,
                     client_id: const u8[:], out: OidcClaims&) -> bool {
    claims_clear(out);
    if !json::validate_unique_keys(raw) { return false; }
    var r = json::reader(raw);
    var scratch: u8[>..] = [];
    var seen: u32 = 0;
    json::each_member_decoded(r) { key =>
        match key {
            "iss" => { if mark_seen_bit(seen, 1 << 0, r) { json_set_str(r, scratch, out.iss); } },
            "sub" => { if mark_seen_bit(seen, 1 << 1, r) { json_set_str(r, scratch, out.sub); } },
            "nonce" => {
                if mark_seen_bit(seen, 1 << 2, r) {
                    json_set_str(r, scratch, out.nonce);
                    out.has_nonce = true;
                }
            },
            "sid" => { if mark_seen_bit(seen, 1 << 3, r) { json_set_str(r, scratch, out.sid); } },
            "jti" => { if mark_seen_bit(seen, 1 << 4, r) { json_set_str(r, scratch, out.jti); } },
            "acr" => { if mark_seen_bit(seen, 1 << 5, r) { json_set_str(r, scratch, out.acr); } },
            "azp" => { if mark_seen_bit(seen, 1 << 6, r) { json_set_str(r, scratch, out.azp); } },
            "org_id" => { if mark_seen_bit(seen, 1 << 7, r) { json_set_str(r, scratch, out.org_id); } },
            "exp" => {
                if mark_seen_bit(seen, 1 << 8, r) {
                    out.exp = time::wall_from_sec(json::read_int(r));
                    out.has_exp = true;
                }
            },
            "nbf" => {
                if mark_seen_bit(seen, 1 << 9, r) {
                    out.nbf = time::wall_from_sec(json::read_int(r));
                    out.has_nbf = true;
                }
            },
            "iat" => {
                if mark_seen_bit(seen, 1 << 10, r) {
                    out.iat = time::wall_from_sec(json::read_int(r));
                    out.has_iat = true;
                }
            },
            "aud" => {
                if mark_seen_bit(seen, 1 << 11, r) {
                    let c = json::peek(r);
                    if c == '"' {
                        json_set_str(r, scratch, out.aud);
                        out.aud_count = 1;
                        if expected_aud.len > 0 && out.aud[..] == expected_aud { out.aud_matched = true; }
                    } else if c == '[' {
                        json::each_element(r) {
                            scratch.clear();
                            let v = json::read_string(r, scratch);
                            out.aud_count += 1;
                            if out.aud.len == 0 { out.aud.append(v); }
                            if expected_aud.len > 0 && v == expected_aud { out.aud_matched = true; }
                        };
                    } else {
                        json::fail(r, "expected aud string or array");
                    }
                }
            },
            "events" => {
                if mark_seen_bit(seen, 1 << 12, r) {
                    var seen_bcl = false;
                    json::each_member_decoded(r) { ek =>
                        if ek == BCL_EVENT_URI {
                            if seen_bcl { json::fail(r, "duplicate backchannel-logout event"); }
                            seen_bcl = true;
                            var non_empty = false;
                            json::each_member_decoded(r) { _ =>
                                non_empty = true;
                                json::skip(r);
                            };
                            if !non_empty && r.error.len == 0 { out.is_backchannel_logout = true; }
                        } else {
                            json::skip(r);
                        }
                    };
                }
            },
            "organization" => {
                if adapter == IdpAdapter.KeycloakOrg {
                    if mark_seen_bit(seen, 1 << 13, r) {
                        let c = json::peek(r);
                        if c == '"' {
                            if out.org_id.len == 0 { json_set_str(r, scratch, out.org_id); }
                            else { json::skip(r); }
                        } else if c == '{' {
                            json::each_member_decoded(r) { ok =>
                                if out.org_id.len == 0 { out.org_id.append(ok); }
                                json::skip(r);
                            };
                        } else if c == '[' {
                            json::each_element(r) {
                                if json::peek(r) == '"' {
                                    scratch.clear();
                                    let v = json::read_string(r, scratch);
                                    if out.org_id.len == 0 { out.org_id.append(v); }
                                } else {
                                    json::skip(r);
                                }
                            };
                        } else {
                            json::skip(r);
                        }
                    }
                } else {
                    json::skip(r);
                }
            },
            "realm_access" => {
                if adapter == IdpAdapter.KeycloakOrg {
                    if mark_seen_bit(seen, 1 << 14, r) {
                        json::each_member_decoded(r) { rk =>
                            if rk == "roles" && json::peek(r) == '[' {
                                json::each_element(r) {
                                    if json::peek(r) == '"' {
                                        scratch.clear();
                                        out.roles_mask |= role_bit_from_name(json::read_string(r, scratch));
                                    } else {
                                        json::skip(r);
                                    }
                                };
                            } else {
                                json::skip(r);
                            }
                        };
                    }
                } else {
                    json::skip(r);
                }
            },
            "resource_access" => {
                if adapter == IdpAdapter.KeycloakOrg && client_id.len > 0 {
                    if mark_seen_bit(seen, 1 << 15, r) {
                        json::each_member_decoded(r) { ck =>
                            if ck == client_id && json::peek(r) == '{' {
                                json::each_member_decoded(r) { rk =>
                                    if rk == "roles" && json::peek(r) == '[' {
                                        json::each_element(r) {
                                            if json::peek(r) == '"' {
                                                scratch.clear();
                                                out.roles_mask |= role_bit_from_name(json::read_string(r, scratch));
                                            } else {
                                                json::skip(r);
                                            }
                                        };
                                    } else {
                                        json::skip(r);
                                    }
                                };
                            } else {
                                json::skip(r);
                            }
                        };
                    }
                } else {
                    json::skip(r);
                }
            },
            "roles" | "groups" => {
                let bit: u32 = if key == "roles" { 1 << 16 } else { 1 << 17 };
                if mark_seen_bit(seen, bit, r) {
                    if json::peek(r) == '[' {
                        json::each_element(r) {
                            if json::peek(r) == '"' {
                                scratch.clear();
                                out.roles_mask |= role_bit_from_name(json::read_string(r, scratch));
                            } else {
                                json::skip(r);
                            }
                        };
                    } else {
                        json::skip(r);
                    }
                }
            },
            "cnf" => {
                if mark_seen_bit(seen, 1 << 18, r) {
                    if json::peek(r) == '{' {
                        var cseen: u32 = 0;
                        json::each_member_decoded(r) { ck =>
                            if ck == "jkt" {
                                if mark_seen_bit(cseen, 1 << 0, r) { json_set_str(r, scratch, out.cnf_jkt); }
                            } else if ck == "x5t#S256" {
                                if mark_seen_bit(cseen, 1 << 1, r) { json_set_str(r, scratch, out.cnf_x5t_s256); }
                            } else {
                                json::skip(r);
                            }
                        };
                    } else {
                        json::fail(r, "cnf must be JSON object");
                    }
                }
            },
            _ => { json::skip(r); },
        };
    };
    if !json::finish(r) {
        claims_clear(out);
        return false;
    }
    return true;
}

pure fn key_matches_alg(e: const JwksKeyEntry&, alg_kind: JwksKeyKind) -> bool {
    if e.kind == alg_kind { return true; }
    if e.rsa_any_alg && (alg_kind == JwksKeyKind.Rs256 || alg_kind == JwksKeyKind.Ps256) {
        return true;
    }
    return false;
}

// Verifies a compact JWS (`<hdr>.<payload>.<sig>`) strictly against `JwksSnapshot`:
//   - Fails closed on empty `expected_issuer` or `expected_aud`, duplicate JSON keys, `alg:none`,
//     `HS*`, `crit`, unknown/empty/mismatched `kid`, disallowed `alg` bitmask.
//   - Unconditionally ignores `jku`, `x5u`, and embedded `jwk` headers.
//   - Separates RFC 8966 Back-Channel Logout Tokens (`is_logout_token == true`) from ID/Access tokens
//     (`is_logout_token == false`), preventing Logout-Token-as-Session confusion!
//   - Overflow-free `WallSec` `exp`/`nbf` validation with `clock_skew_sec` + optional `ct_eq(nonce)` + OIDC `azp`.
fn verify_jwt(jwt: const u8[:], snap: const JwksSnapshot&, expected_issuer: const u8[:],
              expected_aud: const u8[:], expected_nonce: const u8[:],
              adapter: IdpAdapter, allowed_algs: u8, now_wall: time::WallSec,
              clock_skew_sec: i64, out_claims: OidcClaims&,
              is_logout_token: bool = false) -> bool {
    claims_clear(out_claims);
    if jwt.len < 16 || jwt.len > MAX_JWT_BYTES || expected_issuer.len == 0 ||
       expected_aud.len == 0 || now_wall.sec < 0 {
        return false;
    }
    let d1 = find_byte(jwt, '.');
    if d1 <= 0 || d1 + 2 >= jwt.len { return false; }
    let rest = jwt[d1 + 1..];
    let d2_rel = find_byte(rest, '.');
    if d2_rel <= 0 || d2_rel + 1 >= rest.len { return false; }
    let d2 = d1 + 1 + d2_rel;
    if find_byte(jwt[d2 + 1..], '.') >= 0 { return false; }

    let hdr_b64 = jwt[..d1];
    let pay_b64 = jwt[d1 + 1..d2];
    let sig_b64 = jwt[d2 + 1..];
    if sig_b64.len == 0 { return false; }

    var hdr_raw: u8[>..] = [];
    if !base64::decode_url(hdr_raw, hdr_b64) || hdr_raw.len == 0 || hdr_raw.len > 2048 { return false; }
    if !json::validate_unique_keys(hdr_raw[..]) { return false; }

    // Parse header strictly (decoding escaped keys, rejecting ANY duplicate header key & `crit`).
    var hp = json::reader(hdr_raw[..]);
    var alg_s: u8[>..] = [];
    var kid_s: u8[>..] = [];
    var typ_s: u8[>..] = [];
    var has_kid = false;
    var has_crit = false;
    var hscratch: u8[>..] = [];
    var hseen: u32 = 0;
    json::each_member_decoded(hp) { hkey =>
        if hkey == "alg" {
            if mark_seen_bit(hseen, 1 << 0, hp) { json_set_str(hp, hscratch, alg_s); }
        } else if hkey == "kid" {
            if mark_seen_bit(hseen, 1 << 1, hp) {
                has_kid = true;
                json_set_str(hp, hscratch, kid_s);
            }
        } else if hkey == "typ" {
            if mark_seen_bit(hseen, 1 << 2, hp) { json_set_str(hp, hscratch, typ_s); }
        } else if hkey == "crit" {
            has_crit = true;
            json::skip(hp);
        } else if hkey == "jku" {
            if mark_seen_bit(hseen, 1 << 3, hp) { json::skip(hp); }
        } else if hkey == "x5u" {
            if mark_seen_bit(hseen, 1 << 4, hp) { json::skip(hp); }
        } else if hkey == "jwk" {
            if mark_seen_bit(hseen, 1 << 5, hp) { json::skip(hp); }
        } else {
            json::skip(hp);
        }
    };
    if !json::finish(hp) || has_crit { return false; }
    if has_kid && kid_s.len == 0 { return false; } // Reject explicit empty `"kid": ""`!

    let alg_kind, alg_ok = parse_jws_alg(alg_s[..]);
    if !alg_ok || (alg_bit(alg_kind) & allowed_algs) == 0 { return false; }

    // Look up matching active key in `JwksSnapshot` with strict bounds checks.
    var key_idx: i64 = -1;
    let nk = snap.n_keys as i64;
    if nk <= 0 || nk > JWKS_MAX_KEYS { return false; }
    for i in 0..nk {
        if !snap.keys[i].active || !key_matches_alg(snap.keys[i], alg_kind) { continue; }
        let kl = snap.keys[i].kid_len as i64;
        if kl <= 0 || kl > 64 { continue; }
        if has_kid {
            if kl == kid_s.len && snap.keys[i].kid[..kl] == kid_s[..] {
                key_idx = i;
                break;
            }
        } else if nk == 1 {
            key_idx = i;
            break;
        }
    }
    if key_idx < 0 { return false; }

    var sig_raw: u8[>..] = [];
    if !base64::decode_url(sig_raw, sig_b64) || sig_raw.len == 0 { return false; }
    let spki_len = snap.keys[key_idx].spki_len as i64;
    if spki_len <= 0 || spki_len > JWKS_MAX_SPKI_BYTES { return false; }
    if !tls_crypto::jws_verify(alg_to_tls(alg_kind), snap.keys[key_idx].spki_der[..spki_len],
                               jwt[..d2], sig_raw[..]) {
        return false;
    }

    // Signature verified! Now parse & validate payload claims (clear `out_claims` on ANY failure!).
    var pay_raw: u8[>..] = [];
    if !base64::decode_url(pay_raw, pay_b64) || pay_raw.len == 0 || pay_raw.len > MAX_JWT_BYTES { return false; }
    if !parse_claims_json(pay_raw[..], expected_aud, adapter, expected_aud, out_claims) { return false; }

    let skew = if clock_skew_sec < 0 { 0 } else if clock_skew_sec > MAX_SKEW_SEC { MAX_SKEW_SEC } else { clock_skew_sec };
    var ok = true;
    if out_claims.iss[..] != expected_issuer || !out_claims.aud_matched { ok = false; }
    // OIDC Core 1.0 §3.1.3.7: multi-audience token MUST have `azp == expected_aud`.
    if ok && out_claims.aud_count > 1 && out_claims.azp[..] != expected_aud { ok = false; }
    // Overflow-free `WallSec` `exp`, `nbf`, and `iat` checks.
    if ok && (!out_claims.has_exp || out_claims.exp.sec <= 0) { ok = false; }
    if ok && now_wall.sec >= out_claims.exp.sec && (now_wall.sec - out_claims.exp.sec) >= skew { ok = false; }
    if ok && out_claims.has_nbf && out_claims.nbf.sec > now_wall.sec &&
       (out_claims.nbf.sec - now_wall.sec) > skew { ok = false; }
    if ok && out_claims.has_iat && out_claims.iat.sec > now_wall.sec &&
       (out_claims.iat.sec - now_wall.sec) > skew { ok = false; }

    // RFC 8966 §2.8 + RFC 7515 §4.1.9 + RFC 9068 + RFC 9449 Logout / Access / ID / DPoP `typ` separation!
    let is_logout_typ = eq_ignore_ascii_case(typ_s[..], "logout+jwt") ||
                        eq_ignore_ascii_case(typ_s[..], "application/logout+jwt");
    let is_at_typ = eq_ignore_ascii_case(typ_s[..], "at+jwt") ||
                    eq_ignore_ascii_case(typ_s[..], "application/at+jwt");
    let is_dpop_typ = eq_ignore_ascii_case(typ_s[..], "dpop+jwt") ||
                      eq_ignore_ascii_case(typ_s[..], "application/dpop+jwt");
    if ok && is_dpop_typ { ok = false; }
    if ok && is_logout_token {
        if !out_claims.is_backchannel_logout || out_claims.has_nonce ||
           out_claims.jti.len == 0 || (out_claims.sid.len == 0 && out_claims.sub.len == 0) {
            ok = false;
        }
    } else if ok {
        if out_claims.is_backchannel_logout || is_logout_typ || out_claims.sub.len == 0 {
            ok = false;
        }
        // Reject RFC 9068 access tokens (`typ: at+jwt`) when verifying an OIDC ID token (`expected_nonce` present)!
        if expected_nonce.len > 0 && is_at_typ {
            ok = false;
        }
    }
    if ok && expected_nonce.len > 0 {
        if !out_claims.has_nonce || out_claims.nonce.len != expected_nonce.len ||
           !crypto::ct_eq(out_claims.nonce[..], expected_nonce) {
            ok = false;
        }
    }
    if !ok {
        claims_clear(out_claims);
        return false;
    }
    return true;
}

// ============================================================================
// 4B. FAPI 2.0 Sender-Constrained Tokens: RFC 9449 DPoP & RFC 8705 mTLS `cnf`
// ============================================================================

// Internal helper assuming `k` already passed `jwk_entry_from_wire` (avoids double decode/SPKI build).
fn jwk_thumbprint_validated(k: const JwkWire&, out_b64url: u8[>..]&) -> bool {
    out_b64url.clear();
    var canon: u8[>..] = [];
    if k.kty[..] == "EC" {
        format(canon, "{\"crv\":\"", k.crv[..], "\",\"kty\":\"EC\",\"x\":\"", k.x[..], "\",\"y\":\"", k.y[..], "\"}");
    } else if k.kty[..] == "OKP" {
        format(canon, "{\"crv\":\"", k.crv[..], "\",\"kty\":\"OKP\",\"x\":\"", k.x[..], "\"}");
    } else if k.kty[..] == "RSA" {
        format(canon, "{\"e\":\"", k.e[..], "\",\"kty\":\"RSA\",\"n\":\"", k.n[..], "\"}");
    } else {
        return false;
    }
    let d = crypto::sha256(canon[..]);
    base64::encode_url(out_b64url, d[..]);
    return out_b64url.len == 43;
}

// RFC 7638 canonical JWK SHA-256 thumbprint (`jkt`, 43-char base64url).
// Rejects symmetric (`oct`), weak/non-minimal RSA (<2048-bit or leading 0x00), unsupported curves, or bad base64url!
fn jwk_thumbprint_s256(k: const JwkWire&, out_b64url: u8[>..]&) -> bool {
    out_b64url.clear();
    var kw = JwkWire {};
    kw.kty.append(k.kty[..]);
    kw.kid.append("dpop");
    kw.use.append(k.use[..]);
    kw.alg.append(k.alg[..]);
    kw.crv.append(k.crv[..]);
    kw.n.append(k.n[..]);
    kw.e.append(k.e[..]);
    kw.x.append(k.x[..]);
    kw.y.append(k.y[..]);
    var ent = JwksKeyEntry {};
    if !jwk_entry_from_wire(kw, ent) { return false; }
    return jwk_thumbprint_validated(k, out_b64url);
}

// RFC 8705 §3.1: Computes base64url(SHA-256(peer DER cert)) (`x5t#S256`) from `tls_crypto::conn_peer_cert_sha256`.
fn cert_thumbprint_x5t_s256(peer_cert_sha256: const u8[:], out_b64url: u8[>..]&) -> bool {
    out_b64url.clear();
    if peer_cert_sha256.len != 32 { return false; }
    base64::encode_url(out_b64url, peer_cert_sha256);
    return out_b64url.len == 43;
}

// RFC 8705 §3: Verifies mTLS certificate-bound access token (`claims.cnf["x5t#S256"] == base64url(peer_sha256)`).
fn verify_mtls_cnf(claims: const OidcClaims&, peer_cert_sha256: const u8[:]) -> bool {
    if claims.cnf_x5t_s256.len != 43 || peer_cert_sha256.len != 32 { return false; }
    var expected: u8[>..] = [];
    if !cert_thumbprint_x5t_s256(peer_cert_sha256, expected) { return false; }
    return crypto::ct_eq(claims.cnf_x5t_s256[..], expected[..]);
}

// 2-generation dynamic `RollingSet` preventing RFC 9449 DPoP `jti` proof replay
// (`53B-SEC-SUPPLY-HARDEN`: default 16,384 slots eliminates 256-slot self-DoS at >0.85 req/s; still fails closed on saturation!).
struct DpopReplayCache {
    window_ms:      i64             = 300000,
    capacity:       i64             = 16384,
    init_window_ms: i64             = 0,
    seen:           ilp::RollingSet = ilp::RollingSet {},
}

fn dpop_replay_new(window_ms: i64 = 300000, capacity: i64 = 16384) -> DpopReplayCache {
    let w = if window_ms < 1000 { 1000 } else { window_ms };
    let cap = if capacity < 256 { 256 } else { capacity };
    return DpopReplayCache { window_ms: w, capacity: cap, init_window_ms: 0, seen: ilp::RollingSet {} };
}

fn parse_dpop_public_jwk(raw_obj: const u8[:], out_kw: JwkWire&) -> bool {
    var r = json::reader(raw_obj);
    var scratch: u8[>..] = [];
    var seen: u32 = 0;
    var has_priv = false;
    json::each_member_decoded(r) { key =>
        match key {
            "kty" => { if mark_seen_bit(seen, 1 << 0, r) { json_set_str(r, scratch, out_kw.kty); } },
            "crv" => { if mark_seen_bit(seen, 1 << 1, r) { json_set_str(r, scratch, out_kw.crv); } },
            "alg" => { if mark_seen_bit(seen, 1 << 2, r) { json_set_str(r, scratch, out_kw.alg); } },
            "use" => { if mark_seen_bit(seen, 1 << 3, r) { json_set_str(r, scratch, out_kw.use); } },
            "n"   => { if mark_seen_bit(seen, 1 << 4, r) { json_set_str(r, scratch, out_kw.n); } },
            "e"   => { if mark_seen_bit(seen, 1 << 5, r) { json_set_str(r, scratch, out_kw.e); } },
            "x"   => { if mark_seen_bit(seen, 1 << 6, r) { json_set_str(r, scratch, out_kw.x); } },
            "y"   => { if mark_seen_bit(seen, 1 << 7, r) { json_set_str(r, scratch, out_kw.y); } },
            // RFC 9449 §4.2: embedded `jwk` MUST NOT contain private key material!
            "d" | "p" | "q" | "dp" | "dq" | "qi" | "oth" | "k" => {
                has_priv = true;
                json::skip(r);
            },
            _ => { json::skip(r); },
        };
    };
    return json::finish(r) && !has_priv && out_kw.kty.len > 0;
}

// RFC 9449 §4.3: Verifies a DPoP proof JWT (`typ: dpop+jwt`, asymmetric `alg` in `allowed_algs`,
// embedded public `jwk`, JWS sig, `htm`, canonicalized `htu` via `url::normalize_http` rejecting
// query/fragment in the proof claim, overflow-free `iat` freshness, optional `ath`, optional `nonce`,
// pre-replay `expected_jkt` check, and fail-closed `jti` replay protection!).
fn verify_dpop_proof(proof_jwt: const u8[:], expected_htm: const u8[:], expected_htu: const u8[:],
                     access_token: const u8[:], allowed_algs: u8,
                     now_wall: time::WallSec, now_mono: time::MonoNs, max_age_sec: i64,
                     replay: DpopReplayCache&, out_jkt: u8[>..]&,
                     expected_nonce: const u8[:] = "",
                     expected_jkt: const u8[:] = "",
                     clock_skew_sec: i64 = DEFAULT_SKEW_SEC) -> bool {
    out_jkt.clear();
    if proof_jwt.len < 16 || proof_jwt.len > MAX_JWT_BYTES ||
       expected_htm.len == 0 || expected_htu.len == 0 || now_wall.sec < 0 {
        return false;
    }
    var norm_exp_htu: u8[>..] = [];
    if !url::normalize_http(expected_htu, norm_exp_htu, false) { return false; }

    let d1 = find_byte(proof_jwt, '.');
    if d1 <= 0 || d1 + 2 >= proof_jwt.len { return false; }
    let rest = proof_jwt[d1 + 1..];
    let d2_rel = find_byte(rest, '.');
    if d2_rel <= 0 || d2_rel + 1 >= rest.len { return false; }
    let d2 = d1 + 1 + d2_rel;
    if find_byte(proof_jwt[d2 + 1..], '.') >= 0 { return false; }

    var hdr_raw: u8[>..] = [];
    if !base64::decode_url(hdr_raw, proof_jwt[..d1]) || hdr_raw.len == 0 || hdr_raw.len > 4096 { return false; }
    if !json::validate_unique_keys(hdr_raw[..]) { return false; }

    var hp = json::reader(hdr_raw[..]);
    var alg_s: u8[>..] = [];
    var typ_s: u8[>..] = [];
    var jwk_obj: u8[>..] = [];
    var has_crit = false;
    var hscratch: u8[>..] = [];
    var hseen: u32 = 0;
    json::each_member_decoded(hp) { hkey =>
        if hkey == "alg" {
            if mark_seen_bit(hseen, 1 << 0, hp) { json_set_str(hp, hscratch, alg_s); }
        } else if hkey == "typ" {
            if mark_seen_bit(hseen, 1 << 1, hp) { json_set_str(hp, hscratch, typ_s); }
        } else if hkey == "jwk" {
            if mark_seen_bit(hseen, 1 << 2, hp) {
                if json::peek(hp) != '{' {
                    json::fail(hp, "jwk must be object");
                } else {
                    let s0 = hp.pos;
                    json::skip(hp);
                    if hp.error.len == 0 { jwk_obj.append(hdr_raw[s0..hp.pos]); }
                }
            }
        } else if hkey == "crit" {
            has_crit = true;
            json::skip(hp);
        } else {
            json::skip(hp);
        }
    };
    if !json::finish(hp) || has_crit || jwk_obj.len == 0 { return false; }
    if !eq_ignore_ascii_case(typ_s[..], "dpop+jwt") && !eq_ignore_ascii_case(typ_s[..], "application/dpop+jwt") {
        return false;
    }
    let alg_kind, alg_ok = parse_jws_alg(alg_s[..]);
    if !alg_ok || (alg_bit(alg_kind) & allowed_algs) == 0 { return false; }

    var kw = JwkWire {};
    if !parse_dpop_public_jwk(jwk_obj[..], kw) { return false; }
    kw.kid.clear(); kw.kid.append("dpop");
    var kent = JwksKeyEntry {};
    if !jwk_entry_from_wire(kw, kent) || !key_matches_alg(kent, alg_kind) { return false; }
    var jkt: u8[>..] = [];
    if !jwk_thumbprint_validated(kw, jkt) { return false; }
    // Verify expected `cnf.jkt` BEFORE signature/replay cache mutation (blocks unauthenticated replay-cache DoS!).
    if expected_jkt.len > 0 && (jkt.len != expected_jkt.len || !crypto::ct_eq(expected_jkt, jkt[..])) {
        return false;
    }

    var sig_raw: u8[>..] = [];
    if !base64::decode_url(sig_raw, proof_jwt[d2 + 1..]) || sig_raw.len == 0 { return false; }
    if !tls_crypto::jws_verify(alg_to_tls(alg_kind), kent.spki_der[..kent.spki_len],
                               proof_jwt[..d2], sig_raw[..]) {
        return false;
    }

    var pay_raw: u8[>..] = [];
    if !base64::decode_url(pay_raw, proof_jwt[d1 + 1..d2]) || pay_raw.len == 0 || pay_raw.len > MAX_JWT_BYTES {
        return false;
    }
    if !json::validate_unique_keys(pay_raw[..]) { return false; }
    var pr = json::reader(pay_raw[..]);
    var jti: u8[>..] = [];
    var htm: u8[>..] = [];
    var htu: u8[>..] = [];
    var ath: u8[>..] = [];
    var nonce: u8[>..] = [];
    var iat: i64 = 0;
    var has_iat = false;
    var pseen: u32 = 0;
    var pscratch: u8[>..] = [];
    json::each_member_decoded(pr) { pk =>
        match pk {
            "jti"   => { if mark_seen_bit(pseen, 1 << 0, pr) { json_set_str(pr, pscratch, jti); } },
            "htm"   => { if mark_seen_bit(pseen, 1 << 1, pr) { json_set_str(pr, pscratch, htm); } },
            "htu"   => { if mark_seen_bit(pseen, 1 << 2, pr) { json_set_str(pr, pscratch, htu); } },
            "ath"   => { if mark_seen_bit(pseen, 1 << 3, pr) { json_set_str(pr, pscratch, ath); } },
            "nonce" => { if mark_seen_bit(pseen, 1 << 4, pr) { json_set_str(pr, pscratch, nonce); } },
            "iat"   => { if mark_seen_bit(pseen, 1 << 5, pr) { iat = json::read_int(pr); has_iat = true; } },
            _       => { json::skip(pr); },
        };
    };
    if !json::finish(pr) || !has_iat || iat <= 0 || jti.len == 0 || jti.len > 256 || htm[..] != expected_htm {
        return false;
    }
    // RFC 9449 §4.2: the proof's `htu` claim MUST NOT contain query or fragment parts!
    if find_byte(htu[..], '?') >= 0 || find_byte(htu[..], '#') >= 0 { return false; }
    var norm_htu: u8[>..] = [];
    if !url::normalize_http(htu[..], norm_htu, false) || norm_htu[..] != norm_exp_htu[..] {
        return false;
    }
    let skew = if clock_skew_sec < 0 { 0 } else if clock_skew_sec > MAX_SKEW_SEC { MAX_SKEW_SEC } else { clock_skew_sec };
    let max_a = if max_age_sec <= 0 { 60 } else if max_age_sec > 600 { 600 } else { max_age_sec };
    if iat > now_wall.sec && (iat - now_wall.sec) > skew { return false; }
    if iat < now_wall.sec && (now_wall.sec - iat) > max_a { return false; }
    if access_token.len > 0 {
        let at_h = crypto::sha256(access_token);
        var exp_ath: u8[>..] = [];
        base64::encode_url(exp_ath, at_h[..]);
        if ath.len != exp_ath.len || !crypto::ct_eq(ath[..], exp_ath[..]) { return false; }
    }
    if expected_nonce.len > 0 {
        if nonce.len != expected_nonce.len || !crypto::ct_eq(nonce[..], expected_nonce) { return false; }
    }

    // Enforce replay retention window >= (max_a + skew) * 1000 ms and FAIL CLOSED on replay or saturation!
    let min_win_ms = (max_a + skew) * 1000;
    if replay.seen.st.cap <= 0 {
        let eff_w = if replay.window_ms < min_win_ms { min_win_ms } else { replay.window_ms };
        let eff_cap = if replay.capacity < 256 { 256 } else { replay.capacity };
        replay.init_window_ms = eff_w;
        // `rolling_set_init` doubles `capacity` to next power-of-2; `(eff_cap + 1) / 2` gives exact pow2 and rounds odd up!
        ilp::rolling_set_init(replay.seen, (eff_cap + 1) / 2, eff_w * time::NS_PER_MS, now_mono);
    } else if replay.init_window_ms < min_win_ms {
        return false;
    }
    var rkey: u8[>..] = [];
    format(rkey, "dpop-jti\0", jkt[..], "\0", jti[..]);
    let rh = blake3::hash(rkey[..]);
    let rtag0 = binary::u64le(rh[..], 0);
    let rtag = if rtag0 == 0 { 1 as u64 } else { rtag0 };
    if ilp::rolling_contains(replay.seen, rtag, now_mono) { return false; }
    if !ilp::rolling_insert(replay.seen, rtag, now_mono) { return false; }

    out_jkt.append(jkt[..]);
    return true;
}

// End-to-end FAPI 2.0 DPoP-bound access token verification: verifies the JWT access token
// against `JwksSnapshot`, verifies the DPoP proof (checking `cnf.jkt` BEFORE mutating replay cache!),
// and fails closed on any mismatch, replay, or cache saturation.
fn verify_dpop_bound_access_token(access_token: const u8[:], dpop_proof: const u8[:],
                                  snap: const JwksSnapshot&, expected_issuer: const u8[:],
                                  expected_aud: const u8[:], expected_htm: const u8[:],
                                  expected_htu: const u8[:], adapter: IdpAdapter,
                                  allowed_algs: u8, now_wall: time::WallSec, now_mono: time::MonoNs,
                                  clock_skew_sec: i64, dpop_max_age_sec: i64,
                                  replay: DpopReplayCache&, out_claims: OidcClaims&,
                                  expected_nonce: const u8[:] = "") -> bool {
    if !verify_jwt(access_token, snap, expected_issuer, expected_aud, "", adapter,
                   allowed_algs, now_wall, clock_skew_sec, out_claims, false) {
        return false;
    }
    if out_claims.cnf_jkt.len != 43 {
        claims_clear(out_claims);
        return false;
    }
    var jkt: u8[>..] = [];
    if !verify_dpop_proof(dpop_proof, expected_htm, expected_htu, access_token,
                          allowed_algs, now_wall, now_mono, dpop_max_age_sec, replay, jkt,
                          expected_nonce, out_claims.cnf_jkt[..], clock_skew_sec) {
        claims_clear(out_claims);
        return false;
    }
    return true;
}

// ============================================================================
// 5. Mandatory PKCE `S256`, RFC 9207 `iss`, PAR (RFC 9126) & `private_key_jwt`
// ============================================================================

fn pkce_s256_challenge(verifier: const u8[:], out: u8[>..]&) {
    let h = secret::declassify(crypto::sha256(verifier));
    base64::encode_url(out, h[..]);
}

fn rand_b64url_32(out43: u8[43]&) -> bool {
    var raw: u8[32] = [0; 32];
    defer secure_zero(raw[..]);
    if !random_bytes(raw[..]) { return false; }
    var b64: u8[>..] = [];
    defer secure_zero(b64[..]);
    base64::encode_url(b64, raw[..]);
    if b64.len != 43 { return false; }
    for i in 0..43 { out43[i] = b64[i]; }
    return true;
}

fn append_url_encoded(out: u8[>..]&, s: const u8[:]) {
    url::encode_component(out, s);
}

pure fn strip_trailing_slash(u: const u8[:]) -> const u8[:] {
    if u.len > 0 && u[u.len - 1] == '/' { return u[..u.len - 1]; }
    return u;
}

fn append_auth_params(tx: const PendingAuthTx&, client_id: const u8[:],
                      redirect_origin: const u8[:], scope: const u8[:], out: u8[>..]&) {
    var chal: u8[>..] = [];
    pkce_s256_challenge(tx.code_verifier[..], chal);
    var redir: u8[>..] = [];
    format(redir, strip_trailing_slash(redirect_origin), tx.callback_path[..tx.cb_len]);
    out.append("response_type=code&client_id=");
    append_url_encoded(out, client_id);
    out.append("&redirect_uri=");
    append_url_encoded(out, redir[..]);
    out.append("&scope=");
    append_url_encoded(out, if scope.len > 0 { scope } else { "openid profile email" });
    out.append("&code_challenge_method=S256&code_challenge=");
    out.append(chal[..]);
    out.append("&state=");
    out.append(tx.state[..]);
    out.append("&nonce=");
    out.append(tx.nonce[..]);
}

// Starts an OAuth 2.1 + OIDC authorization transaction:
//   - Validates `auth_endpoint` (`SafeExternalUrl` or loopback when allowed) & `issuer_id` charset.
//   - Generates 32-byte CSPRNG `code_verifier`, `state`, and `nonce`, computes PKCE `S256` challenge.
//   - Binds per-issuer callback path `/auth/<issuer_id>/callback` & expected `iss` into `linear PendingAuthTx`.
trusted fn begin_auth_tx(issuer_id: const u8[:], expected_issuer: const u8[:],
                         auth_endpoint: const u8[:], client_id: const u8[:],
                         redirect_origin: const u8[:], scope: const u8[:],
                         now_mono: time::MonoNs, out_auth_url: u8[>..]&,
                         allow_http_loopback: bool = false) -> linear PendingAuthTx, bool {
    var tx = PendingAuthTx { created_at: now_mono, .. };
    out_auth_url.clear();
    if issuer_id.len == 0 || issuer_id.len > 32 || expected_issuer.len == 0 || expected_issuer.len > 256 ||
       client_id.len == 0 || redirect_origin.len == 0 ||
       !endpoint_url_ok(auth_endpoint, allow_http_loopback) {
        return tx, false;
    }
    for c in issuer_id {
        let ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
        if !ok { return tx, false; }
    }
    if !rand_b64url_32(tx.state) || !rand_b64url_32(tx.nonce) || !rand_b64url_32(tx.code_verifier) {
        secure_zero(tx.state[..]);
        secure_zero(tx.nonce[..]);
        secure_zero(tx.code_verifier[..]);
        return tx, false;
    }
    for i in 0..issuer_id.len { tx.issuer_id[i] = issuer_id[i]; }
    tx.issuer_id_len = issuer_id.len as! i32;
    for i in 0..expected_issuer.len { tx.expected_issuer[i] = expected_issuer[i]; }
    tx.issuer_len = expected_issuer.len as! i32;

    var cb: u8[>..] = [];
    format(cb, "/auth/", issuer_id, "/callback");
    for i in 0..cb.len { tx.callback_path[i] = cb[i]; }
    tx.cb_len = cb.len as! i32;

    out_auth_url.append(auth_endpoint);
    out_auth_url.push(if find_byte(auth_endpoint, '?') >= 0 { '&' } else { '?' });
    append_auth_params(tx, client_id, redirect_origin, scope, out_auth_url);
    return tx, true;
}

// Builds an RFC 9126 PAR (`application/x-www-form-urlencoded`) POST body for `tx`.
fn build_par_body(tx: const PendingAuthTx&, client_id: const u8[:],
                  redirect_origin: const u8[:], scope: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if tx.cb_len <= 0 || tx.issuer_len <= 0 || client_id.len == 0 || redirect_origin.len == 0 {
        return false;
    }
    append_auth_params(tx, client_id, redirect_origin, scope, out);
    return true;
}

pure fn tx_callback_path(tx: const PendingAuthTx&) -> const u8[:] { tx.callback_path[..tx.cb_len] }
pure fn tx_state(tx: const PendingAuthTx&) -> const u8[:] { tx.state[..] }
pure fn tx_nonce(tx: const PendingAuthTx&) -> const u8[:] { tx.nonce[..] }

// Explicitly aborts an unconsumed `linear PendingAuthTx`, zeroizing all secret bytes.
trusted fn abort_auth_tx(var tx: linear PendingAuthTx) {
    secure_zero(tx.state[..]);
    secure_zero(tx.nonce[..]);
    secure_zero(tx.code_verifier[..]);
}

// Consumes `linear PendingAuthTx` exactly once on callback:
//   - Rejects uninitialized/failed `tx`, backward clock / overflow, and expiry (`MonoNs`).
//   - Enforces exact per-issuer `cb_path`, RFC 9207 `cb_iss == expected_issuer`, `ct_eq(state)`, non-empty `code`.
//   - Outputs `code_verifier` & `nonce` and zeroizes `tx` on every return path!
trusted fn finish_auth_tx(var tx: linear PendingAuthTx, cb_path: const u8[:],
                          cb_iss: const u8[:], cb_state: const u8[:], cb_code: const u8[:],
                          now_mono: time::MonoNs, out_verifier: u8[>..]&, out_nonce: u8[>..]&) -> bool {
    secure_zero(out_verifier[..]);
    out_verifier.clear();
    secure_zero(out_nonce[..]);
    out_nonce.clear();
    defer {
        secure_zero(tx.state[..]);
        secure_zero(tx.nonce[..]);
        secure_zero(tx.code_verifier[..]);
    }
    if tx.issuer_len <= 0 || tx.cb_len <= 0 || tx.max_age_ms <= 0 { return false; }
    if cb_code.len == 0 || cb_code.len > 2048 { return false; }
    if now_mono.ns < tx.created_at.ns { return false; }
    if tx.created_at.ns < 0 && now_mono.ns > 9223372036854775807 + tx.created_at.ns { return false; }
    if time::mono_elapsed_ms(now_mono, tx.created_at) > tx.max_age_ms { return false; }
    if cb_path != tx.callback_path[..tx.cb_len] { return false; }
    // Mandatory RFC 9207 `iss` check prevents OAuth Mix-Up across multiple issuers!
    if cb_iss != tx.expected_issuer[..tx.issuer_len] { return false; }
    if cb_state.len != 43 || !crypto::ct_eq(cb_state, tx.state[..]) { return false; }
    out_verifier.clear();
    out_verifier.append(tx.code_verifier[..]);
    out_nonce.clear();
    out_nonce.append(tx.nonce[..]);
    return true;
}

// Signs an RFC 7523 `private_key_jwt` client assertion (`RS256`/`PS256`/`ES256`/`EdDSA`).
fn build_private_key_jwt(alg: JwksKeyKind, priv_pem: const u8[:], kid: const u8[:],
                         client_id: const u8[:], token_endpoint: const u8[:],
                         now_wall: time::WallSec, ttl_sec: i64, jti: const u8[:],
                         out_jwt: u8[>..]&) -> bool {
    out_jwt.clear();
    if client_id.len == 0 || token_endpoint.len == 0 || jti.len == 0 || ttl_sec <= 0 || ttl_sec > 300 {
        return false;
    }
    let exp_s, ok_add = safe_wall_add(now_wall.sec, ttl_sec);
    if !ok_add { return false; }
    var hdr: u8[>..] = [];
    hdr.append("{\"alg\":");
    json::format_string(hdr, alg_name(alg));
    hdr.append(",\"typ\":\"JWT\"");
    if kid.len > 0 {
        hdr.append(",\"kid\":");
        json::format_string(hdr, kid);
    }
    hdr.push('}');

    var pay: u8[>..] = [];
    pay.append("{\"iss\":"); json::format_string(pay, client_id);
    pay.append(",\"sub\":"); json::format_string(pay, client_id);
    pay.append(",\"aud\":"); json::format_string(pay, token_endpoint);
    format(pay, ",\"iat\":", now_wall.sec, ",\"exp\":", exp_s, ",\"jti\":");
    json::format_string(pay, jti);
    pay.push('}');

    var signing: u8[>..] = [];
    base64::encode_url(signing, hdr[..]);
    signing.push('.');
    base64::encode_url(signing, pay[..]);

    var sig: u8[>..] = [];
    if !tls_crypto::jws_sign(alg_to_tls(alg), priv_pem, signing[..], sig) { return false; }

    out_jwt.append(signing[..]);
    out_jwt.push('.');
    base64::encode_url(out_jwt, sig[..]);
    return true;
}

// ============================================================================
// 6. BFF Cookies, Always-On CSRF Guard, `GforkKV` Sessions & Back-Channel Logout
// ============================================================================

// Formats a hardened `__Host-sid` Set-Cookie value; rejects invalid/CRLF/attribute-injecting `sid`!
fn format_host_sid_cookie(sid: const u8[:], max_age_sec: i64, out: u8[>..]&) -> bool {
    out.clear();
    if !is_safe_sid_token(sid) { return false; }
    let ma = if max_age_sec < 0 { 0 } else if max_age_sec > MAX_SESSION_TTL_SEC { MAX_SESSION_TTL_SEC } else { max_age_sec };
    format(out, "__Host-sid=", sid, "; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=", ma);
    return true;
}

fn format_clear_host_sid_cookie(out: u8[>..]&) {
    out.clear();
    out.append("__Host-sid=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0");
}

// Strict RFC 6265 `__Host-sid` cookie extractor: rejects duplicate `__Host-sid` cookies (including
// valueless duplicates) and rejects any non-`[A-Za-z0-9_-]` / out-of-range value!
fn extract_named_host_cookie(cookie_hdr: const u8[:], cname: const u8[:], out_val: u8[>..]&) -> bool {
    out_val.clear();
    var found = false;
    var i: i64 = 0;
    while i < cookie_hdr.len {
        while i < cookie_hdr.len && (cookie_hdr[i] == ' ' || cookie_hdr[i] == '\t' || cookie_hdr[i] == ';') { i += 1; }
        let start = i;
        while i < cookie_hdr.len && cookie_hdr[i] != ';' { i += 1; }
        let pair = cookie_hdr[start..i];
        let eq = find_byte(pair, '=');
        if eq < 0 {
            var te = pair.len;
            while te > 0 && (pair[te - 1] == ' ' || pair[te - 1] == '\t') { te -= 1; }
            if pair[..te] == cname { out_val.clear(); return false; }
            continue;
        }
        if eq > 0 {
            var ne = eq;
            while ne > 0 && (pair[ne - 1] == ' ' || pair[ne - 1] == '\t') { ne -= 1; }
            if pair[..ne] == cname {
                if found { out_val.clear(); return false; } // Reject duplicate cookie tossing!
                var vs = eq + 1;
                var ve = pair.len;
                while vs < ve && (pair[vs] == ' ' || pair[vs] == '\t') { vs += 1; }
                while ve > vs && (pair[ve - 1] == ' ' || pair[ve - 1] == '\t') { ve -= 1; }
                let val = pair[vs..ve];
                if !is_safe_sid_token(val) { out_val.clear(); return false; }
                out_val.append(val);
                found = true;
            }
        }
    }
    return found;
}

fn extract_host_sid(cookie_hdr: const u8[:], out_sid: u8[>..]&) -> bool {
    return extract_named_host_cookie(cookie_hdr, "__Host-sid", out_sid);
}

// Always-on Fetch Metadata + Origin CSRF Guard:
//   - Allows safe methods (`GET`, `HEAD`, `OPTIONS`).
//   - Rejects `Origin: null` (sandboxed same-origin `<iframe>`) and mismatched `Origin != expected_origin`
//     EVEN when `Sec-Fetch-Site: same-origin` is present!
pure fn check_csrf_fetch_metadata(method: const u8[:], sec_fetch_site: const u8[:],
                                  origin: const u8[:], expected_origin: const u8[:]) -> bool {
    if method == "GET" || method == "HEAD" || method == "OPTIONS" { return true; }
    if origin.len > 0 {
        if eq_ignore_ascii_case(origin, "null") { return false; }
        if expected_origin.len > 0 && origin != expected_origin { return false; }
    }
    if sec_fetch_site.len > 0 {
        return eq_ignore_ascii_case(sec_fetch_site, "same-origin");
    }
    if origin.len > 0 && expected_origin.len > 0 {
        return origin == expected_origin;
    }
    return false;
}

// ---- Packed Binary `GforkKV` Session & Family Encoding (Zero JSON Parsing on Hot Path!) ----
// `sid:<sid>` record (fixed header 118 B + sub + org + family_id + idp_sid):
//   [0..4]    magic "GFSD" (0x44534647)
//   [4..12]   exp_sec (i64le)
//   [12..20]  iat_sec (i64le)  -- minted/issued timestamp for sub-level BCL cutoff!
//   [20..28]  tenant_id (u64le)
//   [28..36]  roles_mask (u64le)
//   [36..44]  generation (u64le)
//   [44]      acr_level (u8)
//   [45]      revoked (u8)
//   [46..48]  sub_len (u16le)
//   [48..50]  org_len (u16le)
//   [50..52]  fam_len (u16le)
//   [52..54]  idpsid_len (u16le)
//   [54..86]  rt_hash (u8[32])
//   [86..118] prev_rt_hash (u8[32])
//   [118..]   sub || org || fam || idpsid
const SID_REC_MAGIC: u32 = 0x44534647;
const SID_REC_HDR:   i64 = 118;
const FAM_REC_MAGIC: u32 = 0x4D464647;

struct DecodedSession {
    viewer:       VerifiedViewer = VerifiedViewer {},
    iat_sec:      i64            = 0,
    generation:   u64            = 0,
    revoked:      bool           = false,
    fam_id:       u8[64]         = [0; 64],
    fam_len:      i32            = 0,
    idp_sid:      u8[64]         = [0; 64],
    idp_sid_len:  i32            = 0,
    rt_hash:      u8[32]         = [0; 32],
    prev_rt_hash: u8[32]         = [0; 32],
}

fn hex_encode_32(src: const u8[32]&, out: u8[>..]&) {
    binary::append_hex(out, src[..]);
}

fn encode_session_rec(sub: const u8[:], org: const u8[:], fam: const u8[:], idp_sid: const u8[:],
                      tenant_id: u64, roles_mask: u64, gen: u64, acr: u8, revoked: bool,
                      exp_sec: i64, iat_sec: i64, rt_hash: const u8[32]&, prev_rt_hash: const u8[32]&,
                      out: u8[>..]&) -> bool {
    if sub.len == 0 || sub.len > 128 || org.len > 64 || fam.len == 0 || fam.len > 64 || idp_sid.len > 64 {
        return false;
    }
    out.clear();
    out.resize(SID_REC_HDR, 0);
    binary::put_u32le(out[..], 0, SID_REC_MAGIC);
    binary::put_u64le(out[..], 4, exp_sec as! u64);
    binary::put_u64le(out[..], 12, iat_sec as! u64);
    binary::put_u64le(out[..], 20, tenant_id);
    binary::put_u64le(out[..], 28, roles_mask);
    binary::put_u64le(out[..], 36, gen);
    out[44] = acr;
    out[45] = if revoked { 1 } else { 0 };
    binary::put_u16le(out[..], 46, sub.len as! u16);
    binary::put_u16le(out[..], 48, org.len as! u16);
    binary::put_u16le(out[..], 50, fam.len as! u16);
    binary::put_u16le(out[..], 52, idp_sid.len as! u16);
    for i in 0..32 { out[54 + i] = rt_hash[i]; out[86 + i] = prev_rt_hash[i]; }
    out.append(sub);
    out.append(org);
    out.append(fam);
    out.append(idp_sid);
    return true;
}

fn decode_session_rec(raw: const u8[:], sid: const u8[:], out: DecodedSession&) -> bool {
    if raw.len < SID_REC_HDR || binary::u32le(raw, 0) != SID_REC_MAGIC { return false; }
    let exp_sec = binary::u64le(raw, 4) as! i64;
    let iat_sec = binary::u64le(raw, 12) as! i64;
    let tenant_id = binary::u64le(raw, 20);
    let roles_mask = binary::u64le(raw, 28);
    let gen = binary::u64le(raw, 36);
    let acr = raw[44];
    let rev = raw[45] != 0;
    let sub_l = binary::u16le(raw, 46) as i64;
    let org_l = binary::u16le(raw, 48) as i64;
    let fam_l = binary::u16le(raw, 50) as i64;
    let isid_l = binary::u16le(raw, 52) as i64;
    if sub_l <= 0 || sub_l > 128 || org_l > 64 || fam_l <= 0 || fam_l > 64 || isid_l > 64 ||
       SID_REC_HDR + sub_l + org_l + fam_l + isid_l != raw.len || sid.len > 64 {
        return false;
    }
    var v = VerifiedViewer {
        sub_len:    sub_l as! i32,
        org_len:    org_l as! i32,
        tenant_id:  tenant_id,
        sid_len:    sid.len as! i32,
        roles_mask: roles_mask,
        acr_level:  acr,
        exp:        time::wall_from_sec(exp_sec),
        ..
    };
    var p = SID_REC_HDR;
    for i in 0..sub_l { v.sub[i] = raw[p + i]; }
    p += sub_l;
    for i in 0..org_l { v.org_id[i] = raw[p + i]; }
    p += org_l;
    for i in 0..sid.len { v.session_id[i] = sid[i]; }
    out = DecodedSession {
        viewer:      v,
        iat_sec:     iat_sec,
        generation:  gen,
        revoked:     rev,
        fam_len:     fam_l as! i32,
        idp_sid_len: isid_l as! i32,
        ..
    };
    for i in 0..fam_l { out.fam_id[i] = raw[p + i]; }
    p += fam_l;
    for i in 0..isid_l { out.idp_sid[i] = raw[p + i]; }
    for i in 0..32 { out.rt_hash[i] = raw[54 + i]; out.prev_rt_hash[i] = raw[86 + i]; }
    return true;
}

fn encode_family_rec(gen: u64, revoked: bool, active_sid: const u8[:], out: u8[>..]&) {
    out.clear();
    out.resize(15, 0);
    binary::put_u32le(out[..], 0, FAM_REC_MAGIC);
    binary::put_u64le(out[..], 4, gen);
    out[12] = if revoked { 1 } else { 0 };
    binary::put_u16le(out[..], 13, active_sid.len as! u16);
    out.append(active_sid);
}

fn decode_family_rec(raw: const u8[:], gen_out: u64&, rev_out: bool&, sid_out: u8[>..]&) -> bool {
    if raw.len < 15 || binary::u32le(raw, 0) != FAM_REC_MAGIC { return false; }
    gen_out = binary::u64le(raw, 4);
    rev_out = raw[12] != 0;
    let sl = binary::u16le(raw, 13) as i64;
    if 15 + sl != raw.len { return false; }
    sid_out.clear();
    sid_out.append(raw[15..]);
    return true;
}

pure fn acr_level_from_str(acr: const u8[:]) -> u8 {
    if acr == "aal3" || acr == "urn:mace:incommon:iap:silver" || acr == "phrh" { return 3; }
    if acr == "aal2" || acr == "mfa" || acr == "2" { return 2; }
    if acr.len > 0 { return 1; }
    return 0;
}

// Stack key builder (`u8[80]`/`u8[144]`) eliminating per-request heap allocations on BFF/revocation hot paths.
inline fn fmt_stack_key(dst: u8[:], prefix: const u8[:], suffix: const u8[:]) -> i64 {
    let n = prefix.len + suffix.len;
    if n > dst.len { return -1; }
    dst[0..prefix.len].copy_from(prefix);
    dst[prefix.len..n].copy_from(suffix);
    return n;
}

// Shared fail-closed revocation check (`rev_idpsid:<idp_sid>` and timestamped `rev_sub:<sub>`).
// Uses zero-copy `kv_get_view` on warm-RAM hits (falls back to `kv_get` when cold segments exist).
// Optional crash-safe `rev_count`: pass `0` ONLY when caller tracks durable revocation count == 0;
// default `-1` unconditionally checks both KV keys.
fn is_revoked<D>(rev_kv: gfork_kv::GforkKV&, rev_core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                 idp_sid: const u8[:], sub: const u8[:], iat_sec: i64, rev_count: i64 = -1) -> bool {
    if rev_count == 0 { return false; }
    let has_cold = rev_core.cold_segs.len > 0;
    if idp_sid.len > 0 {
        var kbuf: u8[80] = [0; 80];
        let klen = fmt_stack_key(kbuf[..], "rev_idpsid:", idp_sid);
        if klen >= 0 {
            let _, vf = gfork_kv::kv_get_view(rev_kv, kbuf[..klen]);
            if vf { return true; }
            if has_cold {
                var tmp: u8[>..] = [];
                let rf, rok = gfork_kv::kv_get(rev_kv, rev_core, dev, s, kbuf[..klen], tmp);
                if !rok || rf { return true; }
            }
        } else {
            let kr = str("rev_idpsid:", idp_sid);
            var tmp: u8[>..] = [];
            let rf, rok = gfork_kv::kv_get(rev_kv, rev_core, dev, s, kr[..], tmp);
            if !rok || rf { return true; }
        }
    }
    if sub.len > 0 {
        var kbuf2: u8[144] = [0; 144];
        let klen2 = fmt_stack_key(kbuf2[..], "rev_sub:", sub);
        if klen2 >= 0 {
            let vw, vf = gfork_kv::kv_get_view(rev_kv, kbuf2[..klen2]);
            if vf {
                if vw.len < 8 { return true; }
                let rev_ts = binary::u64le(vw, 0) as! i64;
                if iat_sec <= rev_ts { return true; }
            } else if has_cold {
                var tmp2: u8[>..] = [];
                let rf2, rok2 = gfork_kv::kv_get(rev_kv, rev_core, dev, s, kbuf2[..klen2], tmp2);
                if !rok2 { return true; }
                if rf2 {
                    if tmp2.len < 8 { return true; }
                    let rev_ts = binary::u64le(tmp2[..], 0) as! i64;
                    if iat_sec <= rev_ts { return true; }
                }
            }
        } else {
            let krs = str("rev_sub:", sub);
            var tmp2: u8[>..] = [];
            let rf2, rok2 = gfork_kv::kv_get(rev_kv, rev_core, dev, s, krs[..], tmp2);
            if !rok2 { return true; }
            if rf2 {
                if tmp2.len < 8 { return true; }
                let rev_ts = binary::u64le(tmp2[..], 0) as! i64;
                if iat_sec <= rev_ts { return true; }
            }
        }
    }
    return false;
}

// Mints a fresh BFF session in `GforkKV (QuorumSync)`:
//   - ALWAYS generates a new 256-bit CSPRNG `__Host-sid` (immune to session fixation!).
//   - Rejects Logout Tokens, missing/expired `exp`, and overflow TTLs.
//   - Stores `sid:<sid>`, `fam:<fam_id>`, and `idpsid:<idp_sid>` in ONE crash-atomic WAL batch!
fn bff_mint_session<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                       claims: const OidcClaims&, refresh_token: const u8[:],
                       now_wall: time::WallSec, session_ttl_sec: i64,
                       out_sid: u8[>..]&, out_family: u8[>..]&) -> VerifiedViewer, bool {
    if claims.sub.len == 0 || claims.is_backchannel_logout ||
       !claims.has_exp || claims.exp.sec <= now_wall.sec {
        return VerifiedViewer {}, false;
    }
    let max_exp, ok_ttl = safe_wall_add(now_wall.sec, session_ttl_sec);
    if !ok_ttl { return VerifiedViewer {}, false; }
    // Clamp `iat_sec` to `now_wall.sec` (defeats IdP/BFF clock-skew BCL bypass!) and refuse revoked sessions!
    let iat_sec = if claims.has_iat && claims.iat.sec > 0 { min(claims.iat.sec, now_wall.sec) } else { now_wall.sec };
    if is_revoked(kv, core, dev, s, claims.sid[..], claims.sub[..], iat_sec) {
        return VerifiedViewer {}, false;
    }
    var sid43: u8[43] = [0; 43];
    var fam43: u8[43] = [0; 43];
    if !rand_b64url_32(sid43) || !rand_b64url_32(fam43) { return VerifiedViewer {}, false; }

    let tid = tenant_id_from_org(claims.org_id[..]);
    let acr = acr_level_from_str(claims.acr[..]);
    let exp_sec = min(claims.exp.sec, max_exp);
    let rt_h = if refresh_token.len > 0 { blake3::hash(refresh_token) } else { [0 as u8; 32] };
    let zero32: u8[32] = [0; 32];

    var srec: u8[>..] = [];
    if !encode_session_rec(claims.sub[..], claims.org_id[..], fam43[..], claims.sid[..],
                           tid, claims.roles_mask, 1, acr, false, exp_sec, iat_sec, rt_h, zero32, srec) {
        return VerifiedViewer {}, false;
    }
    var frec: u8[>..] = [];
    encode_family_rec(1, false, sid43[..], frec);

    var batch = gfork_kv::KvBatch {};
    let k_sid = str("sid:", sid43[..]);
    let k_fam = str("fam:", fam43[..]);
    gfork_kv::batch_put(batch, k_sid[..], srec[..]);
    gfork_kv::batch_put(batch, k_fam[..], frec[..]);
    if claims.sid.len > 0 {
        let k_isid = str("idpsid:", claims.sid[..]);
        gfork_kv::batch_put(batch, k_isid[..], fam43[..]);
    }
    let _, ok_c = gfork_kv::kv_batch_commit(kv, core, dev, s, batch);
    if !ok_c { return VerifiedViewer {}, false; }

    var dec = DecodedSession {};
    if !decode_session_rec(srec[..], sid43[..], dec) { return VerifiedViewer {}, false; }
    out_sid.clear(); out_sid.append(sid43[..]);
    out_family.clear(); out_family.append(fam43[..]);
    return dec.viewer, true;
}

// Inline zero-alloc family record check matching `(expected_gen, expected_sid)` with `!revoked`.
pure inline fn family_rec_matches(raw: const u8[:], expected_gen: u64, expected_sid: const u8[:]) -> bool {
    if raw.len < 15 || binary::u32le(raw, 0) != FAM_REC_MAGIC { return false; }
    if raw[12] != 0 { return false; } // revoked!
    if binary::u64le(raw, 4) != expected_gen { return false; }
    let sl = binary::u16le(raw, 13) as i64;
    if 15 + sl != raw.len { return false; }
    return raw[15..] == expected_sid;
}

// Hot-path BFF session lookup (0 heap allocs on warm-RAM `GforkKV` hit, 0 asymmetric crypto!):
// Verifies session existence, expiry (`WallSec`), active-sid family match, `rev_idpsid`, and `rev_sub`!
fn bff_verify_session<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                         sid: const u8[:], now_wall: time::WallSec, rev_count: i64 = -1) -> VerifiedViewer, bool {
    if !is_safe_sid_token(sid) { return VerifiedViewer {}, false; }
    var ks_buf: u8[80] = [0; 80];
    let ks_len = fmt_stack_key(ks_buf[..], "sid:", sid);
    if ks_len < 0 { return VerifiedViewer {}, false; }

    var dec = DecodedSession {};
    let sview, sv_found = gfork_kv::kv_get_view(kv, ks_buf[..ks_len]);
    if sv_found {
        if !decode_session_rec(sview, sid, dec) { return VerifiedViewer {}, false; }
    } else {
        if core.cold_segs.len == 0 { return VerifiedViewer {}, false; }
        var raw: u8[>..] = [];
        let found, gok = gfork_kv::kv_get(kv, core, dev, s, ks_buf[..ks_len], raw);
        if !gok || !found || !decode_session_rec(raw[..], sid, dec) { return VerifiedViewer {}, false; }
    }
    if dec.revoked || time::wall_expired(dec.viewer.exp, now_wall) { return VerifiedViewer {}, false; }

    var kf_buf: u8[80] = [0; 80];
    let kf_len = fmt_stack_key(kf_buf[..], "fam:", dec.fam_id[..dec.fam_len]);
    if kf_len < 0 { return VerifiedViewer {}, false; }
    let fview, fv_found = gfork_kv::kv_get_view(kv, kf_buf[..kf_len]);
    if fv_found {
        if !family_rec_matches(fview, dec.generation, sid) { return VerifiedViewer {}, false; }
    } else {
        if core.cold_segs.len == 0 { return VerifiedViewer {}, false; }
        var fraw: u8[>..] = [];
        let ffound, fgok = gfork_kv::kv_get(kv, core, dev, s, kf_buf[..kf_len], fraw);
        if !fgok || !ffound || !family_rec_matches(fraw[..], dec.generation, sid) {
            return VerifiedViewer {}, false;
        }
    }
    if is_revoked(kv, core, dev, s, dec.idp_sid[..dec.idp_sid_len], viewer_sub(dec.viewer), dec.iat_sec, rev_count) {
        return VerifiedViewer {}, false;
    }
    return dec.viewer, true;
}

// Refresh Token Rotation + Multi-Generation Family Revocation (RFC 9700 §4.14.2):
//   - Valid current refresh token -> atomically rotates `generation += 1`, mints fresh `__Host-sid`,
//     records `rt_used:<fam>:<hex(old_rt)> = "1"`, deletes old `__Host-sid`.
//   - Replaying ANY previously rotated refresh token (gen 1, gen 2, ...) -> atomically revokes the
//     ENTIRE session family (`fam:<id>.revoked = true`), writes `rev_idpsid`, & deletes active `sid`!
fn bff_rotate_refresh<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                         family_id: const u8[:], presented_rt: const u8[:], new_rt: const u8[:],
                         now_wall: time::WallSec, new_ttl_sec: i64, out_new_sid: u8[>..]&) -> RefreshStatus {
    if family_id.len == 0 || presented_rt.len == 0 || new_rt.len == 0 {
        return RefreshStatus.Invalid;
    }
    let next_exp, ok_ttl = safe_wall_add(now_wall.sec, new_ttl_sec);
    if !ok_ttl { return RefreshStatus.Invalid; }

    let k_fam = str("fam:", family_id);
    // `53B-SEC-SUPPLY-HARDEN`: strict-serializable OCC `KvTx` closes read-check-commit TOCTOU on RT rotation!
    var tx = gfork_kv::KvTx {};
    gfork_kv::kv_tx_begin(kv, tx);
    var fraw: u8[>..] = [];
    let ffound, fgok = gfork_kv::kv_tx_get(kv, core, dev, s, tx, k_fam[..], fraw);
    if !fgok || !ffound { gfork_kv::kv_tx_abort(tx); return RefreshStatus.Invalid; }
    var fgen: u64 = 0;
    var frev = false;
    var active_sid: u8[>..] = [];
    if !decode_family_rec(fraw[..], fgen, frev, active_sid) { gfork_kv::kv_tx_abort(tx); return RefreshStatus.Invalid; }
    if frev { gfork_kv::kv_tx_abort(tx); return RefreshStatus.FamilyCompromised; }

    let k_old_sid = str("sid:", active_sid[..]);
    var sraw: u8[>..] = [];
    let sfound, sgok = gfork_kv::kv_tx_get(kv, core, dev, s, tx, k_old_sid[..], sraw);
    if !sgok || !sfound { gfork_kv::kv_tx_abort(tx); return RefreshStatus.Invalid; }
    var dec = DecodedSession {};
    if !decode_session_rec(sraw[..], active_sid[..], dec) { gfork_kv::kv_tx_abort(tx); return RefreshStatus.Invalid; }

    // Read revocation tombstones INSIDE the OCC transaction read-set (`53B-SEC-SUPPLY-HARDEN`:
    // closes concurrent backchannel-logout revocation-vs-rotation TOCTOU!).
    if dec.idp_sid_len > 0 {
        let k_ri = str("rev_idpsid:", dec.idp_sid[..dec.idp_sid_len]);
        var ri_v: u8[>..] = [];
        let ri_f, ri_ok = gfork_kv::kv_tx_get(kv, core, dev, s, tx, k_ri[..], ri_v);
        if !ri_ok { gfork_kv::kv_tx_abort(tx); return RefreshStatus.Invalid; }
        if ri_f { gfork_kv::kv_tx_abort(tx); return RefreshStatus.FamilyCompromised; }
    }
    let vsub = viewer_sub(dec.viewer);
    if vsub.len > 0 {
        let k_rs = str("rev_sub:", vsub);
        var rs_v: u8[>..] = [];
        let rs_f, rs_ok = gfork_kv::kv_tx_get(kv, core, dev, s, tx, k_rs[..], rs_v);
        if !rs_ok { gfork_kv::kv_tx_abort(tx); return RefreshStatus.Invalid; }
        if rs_f && (rs_v.len < 8 || dec.iat_sec <= (binary::u64le(rs_v[..], 0) as! i64)) {
            gfork_kv::kv_tx_abort(tx);
            return RefreshStatus.FamilyCompromised;
        }
    }

    let pres_h = blake3::hash(presented_rt);
    if !crypto::ct_eq(pres_h[..], dec.rt_hash[..]) {
        gfork_kv::kv_tx_abort(tx);
        // Check BOTH `prev_rt_hash` AND multi-generation `rt_used:<fam>:<hex(pres_h)>`!
        var k_used: u8[>..] = [];
        k_used.append("rt_used:");
        k_used.append(family_id);
        k_used.push(':');
        hex_encode_32(pres_h, k_used);
        var utmp: u8[>..] = [];
        let ufound, ugok = gfork_kv::kv_get(kv, core, dev, s, k_used[..], utmp);
        let is_replay = crypto::ct_eq(pres_h[..], dec.prev_rt_hash[..]) || (ugok && ufound);
        if is_replay {
            var rev_f: u8[>..] = [];
            encode_family_rec(fgen, true, "", rev_f);
            var rb = gfork_kv::KvBatch {};
            gfork_kv::batch_put(rb, k_fam[..], rev_f[..]);
            gfork_kv::batch_del(rb, k_old_sid[..]);
            if dec.idp_sid_len > 0 {
                let kr = str("rev_idpsid:", dec.idp_sid[..dec.idp_sid_len]);
                gfork_kv::batch_put(rb, kr[..], "1");
            }
            let _, ok_rev = gfork_kv::kv_batch_commit(kv, core, dev, s, rb);
            if !ok_rev { return RefreshStatus.Invalid; }
            return RefreshStatus.FamilyCompromised;
        }
        return RefreshStatus.Invalid;
    }
    if time::wall_expired(dec.viewer.exp, now_wall) { gfork_kv::kv_tx_abort(tx); return RefreshStatus.Expired; }

    let new_h = blake3::hash(new_rt);
    if crypto::ct_eq(pres_h[..], new_h[..]) { gfork_kv::kv_tx_abort(tx); return RefreshStatus.Invalid; } // Forbid same-RT reuse!

    var new_sid43: u8[43] = [0; 43];
    if !rand_b64url_32(new_sid43) { gfork_kv::kv_tx_abort(tx); return RefreshStatus.Invalid; }

    let new_gen = fgen + 1;
    var nsrec: u8[>..] = [];
    if !encode_session_rec(viewer_sub(dec.viewer), viewer_org_id(dec.viewer),
                           dec.fam_id[..dec.fam_len], dec.idp_sid[..dec.idp_sid_len],
                           dec.viewer.tenant_id, dec.viewer.roles_mask, new_gen,
                           dec.viewer.acr_level, false, next_exp, dec.iat_sec,
                           new_h, dec.rt_hash, nsrec) {
        gfork_kv::kv_tx_abort(tx);
        return RefreshStatus.Invalid;
    }
    var nfrec: u8[>..] = [];
    encode_family_rec(new_gen, false, new_sid43[..], nfrec);

    var k_old_rt: u8[>..] = [];
    k_old_rt.append("rt_used:");
    k_old_rt.append(family_id);
    k_old_rt.push(':');
    hex_encode_32(dec.rt_hash, k_old_rt);

    let k_new_sid = str("sid:", new_sid43[..]);
    let _ = gfork_kv::kv_tx_put(tx, k_new_sid[..], nsrec[..]);
    let _ = gfork_kv::kv_tx_put(tx, k_fam[..], nfrec[..]);
    let _ = gfork_kv::kv_tx_put(tx, k_old_rt[..], "1");
    let _ = gfork_kv::kv_tx_del(tx, k_old_sid[..]);
    let _, ok_c = gfork_kv::kv_tx_commit(kv, core, dev, s, tx);
    if !ok_c {
        // Distinguish real OCC conflict (concurrent rotation or revocation) from transient storage I/O error!
        var cur_fraw: u8[>..] = [];
        let cf_found, cf_ok = gfork_kv::kv_get(kv, core, dev, s, k_fam[..], cur_fraw);
        if !cf_ok { return RefreshStatus.Invalid; }
        var cur_sraw: u8[>..] = [];
        let cs_found, cs_ok = gfork_kv::kv_get(kv, core, dev, s, k_old_sid[..], cur_sraw);
        if !cs_ok { return RefreshStatus.Invalid; }
        let rev_now = is_revoked(kv, core, dev, s, dec.idp_sid[..dec.idp_sid_len], viewer_sub(dec.viewer), dec.iat_sec);
        if !rev_now && cf_found && cur_fraw[..] == fraw[..] && cs_found && cur_sraw[..] == sraw[..] {
            // Neither family, session, nor revocation changed -> transient WAL/IO commit failure; do NOT revoke!
            return RefreshStatus.Invalid;
        }
        if rev_now { return RefreshStatus.FamilyCompromised; }
        var cur_gen = new_gen;
        var cur_rev = false;
        var cur_sid: u8[>..] = [];
        if cf_found && decode_family_rec(cur_fraw[..], cur_gen, cur_rev, cur_sid) {
            if cur_gen < new_gen { cur_gen = new_gen; }
        }
        var rev_race: u8[>..] = [];
        encode_family_rec(cur_gen, true, "", rev_race);
        var rb2 = gfork_kv::KvBatch {};
        gfork_kv::batch_put(rb2, k_fam[..], rev_race[..]);
        gfork_kv::batch_del(rb2, k_old_sid[..]);
        if cur_sid.len > 0 {
            let k_cur_sid = str("sid:", cur_sid[..]);
            gfork_kv::batch_del(rb2, k_cur_sid[..]);
        }
        if dec.idp_sid_len > 0 {
            let kr2 = str("rev_idpsid:", dec.idp_sid[..dec.idp_sid_len]);
            gfork_kv::batch_put(rb2, kr2[..], "1");
        }
        let _, _ = gfork_kv::kv_batch_commit(kv, core, dev, s, rb2);
        return RefreshStatus.FamilyCompromised;
    }
    out_new_sid.clear();
    out_new_sid.append(new_sid43[..]);
    return RefreshStatus.Ok;
}

// Revokes a session family by IdP `sid` (writes atomic WAL tombstone for `<1 ms` HTTP/SSE/Stream kill!).
fn revoke_by_idp_sid<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                        idp_sid: const u8[:]) -> bool {
    if idp_sid.len == 0 { return false; }
    let k_isid = str("idpsid:", idp_sid);
    var fam_id: u8[>..] = [];
    var batch = gfork_kv::KvBatch {};
    let k_rev = str("rev_idpsid:", idp_sid);
    gfork_kv::batch_put(batch, k_rev[..], "1");
    let ifound, igok = gfork_kv::kv_get(kv, core, dev, s, k_isid[..], fam_id);
    if igok && ifound && fam_id.len > 0 {
        let k_fam = str("fam:", fam_id[..]);
        var fraw: u8[>..] = [];
        var fgen: u64 = 0;
        var frev = false;
        var asid: u8[>..] = [];
        let ffound, fgok = gfork_kv::kv_get(kv, core, dev, s, k_fam[..], fraw);
        if fgok && ffound && decode_family_rec(fraw[..], fgen, frev, asid) {
            var rev_f: u8[>..] = [];
            encode_family_rec(fgen, true, "", rev_f);
            gfork_kv::batch_put(batch, k_fam[..], rev_f[..]);
            if asid.len > 0 {
                let k_sid = str("sid:", asid[..]);
                gfork_kv::batch_del(batch, k_sid[..]);
            }
        }
    }
    let _, ok = gfork_kv::kv_batch_commit(kv, core, dev, s, batch);
    return ok;
}

// RFC 8966 Back-Channel Logout handler:
//   - Verifies Logout Token JWS (`is_logout_token = true`), forbids `nonce`, requires non-replayed `jti`,
//     commits WAL tombstone BEFORE recording `jti` (so transient KV errors allow IdP retry!).
//   - Sub-only logout stores monotonic 8-byte `i64le` cutoff timestamp so re-login (`iat > rev_ts`) works!
fn handle_backchannel_logout<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                                cache: const JwksCache&, jti_seen: ilp::RollingSet&,
                                logout_jwt: const u8[:], expected_issuer: const u8[:],
                                client_id: const u8[:], allowed_algs: u8,
                                now_wall: time::WallSec, now_mono: time::MonoNs,
                                clock_skew_sec: i64 = DEFAULT_SKEW_SEC) -> bool {
    var claims = OidcClaims {};
    let snap = atomic_snap_read(cache.snap);
    if !verify_jwt(logout_jwt, snap, expected_issuer, client_id, "",
                   IdpAdapter.StandardOidc, allowed_algs, now_wall, clock_skew_sec, claims, true) {
        return false;
    }
    let jh = blake3::hash(claims.jti[..]);
    let j64 = binary::u64le(jh[..], 0);
    if ilp::rolling_contains(jti_seen, j64, now_mono) { return false; }
    // Fail closed if `jti_seen` is uninitialized or saturated (prevents silent replay bypass!).
    if jti_seen.st.cap <= 0 || jti_seen.st.active_count >= jti_seen.st.cap { return false; }

    var committed = false;
    if claims.sid.len > 0 {
        committed = revoke_by_idp_sid(kv, core, dev, s, claims.sid[..]);
    } else {
        let k_sub = str("rev_sub:", claims.sub[..]);
        var rev_ts = now_wall.sec;
        if claims.has_iat && claims.iat.sec > rev_ts { rev_ts = claims.iat.sec; }
        var prev_raw: u8[>..] = [];
        let pf, pok = gfork_kv::kv_get(kv, core, dev, s, k_sub[..], prev_raw);
        if pok && pf && prev_raw.len >= 8 {
            let old_ts = binary::u64le(prev_raw[..], 0) as! i64;
            if old_ts > rev_ts { rev_ts = old_ts; }
        }
        var ts_buf: u8[8] = [0; 8];
        binary::put_u64le(ts_buf[..], 0, rev_ts as! u64);
        let _, ok = gfork_kv::kv_put(kv, core, dev, s, k_sub[..], ts_buf[..]);
        committed = ok;
    }
    if !committed { return false; }
    return ilp::rolling_insert(jti_seen, j64, now_mono);
}

// ============================================================================
// 7. `.StatelessApi` Mode — Bounded `Volatile` `GforkKV` Cache (`15–40 ns` Hit!)
// ============================================================================

fn api_cache_key(expected_issuer: const u8[:], expected_aud: const u8[:],
                 adapter: IdpAdapter, allowed_algs: u8, bearer_jwt: const u8[:], out: u8[>..]&) {
    var pre: u8[>..] = [];
    var hdr4: u8[4] = [0; 4];
    binary::put_u32le(hdr4[..], 0, expected_issuer.len as! u32);
    pre.append(hdr4[..]); pre.append(expected_issuer);
    binary::put_u32le(hdr4[..], 0, expected_aud.len as! u32);
    pre.append(hdr4[..]); pre.append(expected_aud);
    pre.push(adapter_tag(adapter));
    pre.push(allowed_algs);
    pre.append(bearer_jwt);
    let th = blake3::hash(pre[..]);
    out.clear();
    out.append("api:");
    hex_encode_32(th, out);
}

fn api_verify_bearer_cached<D>(api_cache_kv: gfork_kv::GforkKV&, api_core: gfork_core::GforkCore&,
                               rev_kv: gfork_kv::GforkKV&, rev_core: gfork_core::GforkCore&,
                               dev: D&, s: sim::Sim&,
                               jwks_cache: const JwksCache&, bearer_jwt: const u8[:],
                               expected_issuer: const u8[:], expected_aud: const u8[:],
                               adapter: IdpAdapter, allowed_algs: u8,
                               now_wall: time::WallSec, clock_skew_sec: i64 = DEFAULT_SKEW_SEC,
                               cache_ttl_sec: i64 = 30, max_cache_entries: i64 = 4096) -> VerifiedViewer, bool {
    if bearer_jwt.len < 16 || bearer_jwt.len > MAX_JWT_BYTES ||
       expected_issuer.len == 0 || expected_aud.len == 0 || now_wall.sec < 0 {
        return VerifiedViewer {}, false;
    }
    var k_tok: u8[>..] = [];
    api_cache_key(expected_issuer, expected_aud, adapter, allowed_algs, bearer_jwt, k_tok);

    // Hot path (~15–40 ns): policy-scoped Warm-RAM `Volatile` cache hit + instant revocation check!
    var cached: u8[>..] = [];
    let cfound, cgok = gfork_kv::kv_get(api_cache_kv, api_core, dev, s, k_tok[..], cached);
    if cgok && cfound {
        var dec = DecodedSession {};
        if decode_session_rec(cached[..], "", dec) && !time::wall_expired(dec.viewer.exp, now_wall) {
            if is_revoked(rev_kv, rev_core, dev, s, dec.idp_sid[..dec.idp_sid_len],
                          viewer_sub(dec.viewer), dec.iat_sec) {
                return VerifiedViewer {}, false;
            }
            return dec.viewer, true;
        }
    }

    // Cold path: full asymmetric JWS verification against lock-free `AtomicSnap<JwksSnapshot>`.
    var claims = OidcClaims {};
    let snap = atomic_snap_read(jwks_cache.snap);
    if !verify_jwt(bearer_jwt, snap, expected_issuer, expected_aud, "",
                   adapter, allowed_algs, now_wall, clock_skew_sec, claims, false) {
        return VerifiedViewer {}, false;
    }
    // `53A-SEC-P0` (AUTH-02): Clamp `iat_sec` to `now_wall.sec` so positive IdP clock skew cannot bypass BCL!
    let iat_sec = if claims.has_iat && claims.iat.sec > 0 { min(claims.iat.sec, now_wall.sec) } else { 0 };
    if is_revoked(rev_kv, rev_core, dev, s, claims.sid[..], claims.sub[..], iat_sec) {
        return VerifiedViewer {}, false;
    }

    let ttl = if cache_ttl_sec <= 0 { 1 } else if cache_ttl_sec > 300 { 300 } else { cache_ttl_sec };
    let cap_exp, ok_add = safe_wall_add(now_wall.sec, ttl);
    if !ok_add { return VerifiedViewer {}, false; }
    let exp_c = min(claims.exp.sec, cap_exp);
    let tid = tenant_id_from_org(claims.org_id[..]);
    let acr = acr_level_from_str(claims.acr[..]);
    let z32: u8[32] = [0; 32];
    var crec: u8[>..] = [];
    if !encode_session_rec(claims.sub[..], claims.org_id[..], "api", claims.sid[..],
                           tid, claims.roles_mask, 1, acr, false, exp_c, iat_sec, z32, z32, crec) {
        return VerifiedViewer {}, false;
    }
    var dec = DecodedSession {};
    if !decode_session_rec(crec[..], "", dec) { return VerifiedViewer {}, false; }

    // Enforce bounded RAM cap (both entry count & arena bytes) on Volatile cache; skip already-expired skew tokens!
    if exp_c > now_wall.sec {
        let cap_lim = if max_cache_entries < 16 { 16 } else { max_cache_entries };
        let at_cap = api_cache_kv.tab_used >= cap_lim || api_cache_kv.arena.len >= cap_lim * 512;
        if at_cap {
            if api_cache_kv.cfg.durability == gfork_kv::Durability.Volatile {
                gfork_kv::kv_reset_mem(api_cache_kv, api_cache_kv.cfg);
                let _, _ = gfork_kv::kv_put(api_cache_kv, api_core, dev, s, k_tok[..], crec[..]);
            }
        } else {
            let _, _ = gfork_kv::kv_put(api_cache_kv, api_core, dev, s, k_tok[..], crec[..]);
        }
    }
    return dec.viewer, true;
}

// ============================================================================
// 8. GDPR Art. 17 Per-Subject Crypto-Shredding over `.Compactable` `GforkKV`
// ============================================================================
// Stores a random 256-bit AES-256-GCM DEK per subject (`dek:<tenant_id>:<subject_id>`) in
// `.Compactable` `GforkKV`, refusing silent DEK overwrites and binding
// `(tenant_id, epoch, lsn, chunk_idx, subject_id)` as AEAD AAD.
// `gdpr_shred_subject` wipes the DEK from RAM immediately and tombstones it in KV (full physical
// erasure on disk completes upon `.Compactable` compaction + WAL rotation), leaving `.Forever`
// `merkle_log` RFC 6962 MMR consistency 100% intact forever!

fn gdpr_build_aad(tenant_id: u64, subject_id: const u8[:], epoch: u64, lsn: u64,
                  chunk_idx: u32, out: u8[>..]&) -> bool {
    if subject_id.len == 0 || subject_id.len > 128 { return false; }
    out.clear();
    out.resize(30, 0);
    binary::put_u64le(out[..], 0, tenant_id);
    binary::put_u64le(out[..], 8, epoch);
    binary::put_u64le(out[..], 16, lsn);
    binary::put_u32le(out[..], 24, chunk_idx);
    binary::put_u16le(out[..], 28, subject_id.len as! u16);
    out.append(subject_id);
    return true;
}

fn gdpr_mint_subject_dek<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                            tenant_id: u64, subject_id: const u8[:]) -> bool {
    if subject_id.len == 0 || subject_id.len > 128 { return false; }
    let k = str("dek:", tenant_id, ":", subject_id);
    // Fail closed: NEVER overwrite an existing subject DEK (would irreversibly shred live PII)!
    if gfork_kv::kv_exists(kv, k[..]) { return false; }
    var dek: u8[32] = [0; 32];
    defer secure_zero(dek[..]);
    if !random_bytes(dek[..]) { return false; }
    let _, ok = gfork_kv::kv_put(kv, core, dev, s, k[..], dek[..]);
    return ok;
}

// `53A-SEC-CRYPTO` (CLU-04): KeyRing-wrapped per-subject GDPR DEK (zero plaintext DEK at rest in KV!).
fn gdpr_mint_subject_dek_wrapped<D>(kr: const secret::KeyRing&, kv: gfork_kv::GforkKV&,
                                    core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                                    tenant_id: u64, subject_id: const u8[:]) -> bool {
    if subject_id.len == 0 || subject_id.len > 128 { return false; }
    let k = str("wdek:", tenant_id, ":", subject_id);
    if gfork_kv::kv_exists(kv, k[..]) { return false; }
    var dek: u8[32] = [0; 32];
    defer secure_zero(dek[..]);
    if !random_bytes(dek[..]) { return false; }
    var wrapped: u8[>..] = [];
    if !secret::envelope_seal(kr, k[..], dek[..], wrapped) { return false; }
    let _, ok = gfork_kv::kv_put(kv, core, dev, s, k[..], wrapped[..]);
    return ok;
}

fn gdpr_unwrap_subject_dek<D>(kr: const secret::KeyRing&, kv: gfork_kv::GforkKV&,
                              core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                              tenant_id: u64, subject_id: const u8[:], dek_out: u8[32]&) -> bool {
    let k = str("wdek:", tenant_id, ":", subject_id);
    var wrapped: u8[>..] = [];
    let found, ok = gfork_kv::kv_get(kv, core, dev, s, k[..], wrapped);
    if !ok || !found { return false; }
    var plain: u8[>..] = [];
    defer secure_zero(plain[..]);
    let _, ok_o = secret::envelope_open(kr, k[..], wrapped[..], plain);
    if !ok_o || plain.len != 32 { return false; }
    dek_out[..].copy_from(plain[..]);
    return true;
}

fn gdpr_seal_pii<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                    tenant_id: u64, subject_id: const u8[:], epoch: u64, lsn: u64, chunk_idx: u32,
                    plain: const u8[:], out_blob: u8[>..]&) -> bool {
    var aad: u8[>..] = [];
    if !gdpr_build_aad(tenant_id, subject_id, epoch, lsn, chunk_idx, aad) { return false; }
    let k = str("dek:", tenant_id, ":", subject_id);
    var dek: u8[>..] = [];
    defer secure_zero(dek[..]);
    let dfound, dgok = gfork_kv::kv_get(kv, core, dev, s, k[..], dek);
    if !dgok || !dfound || dek.len != 32 { return false; }
    var nonce: u8[12] = [0; 12];
    if !random_bytes(nonce[..]) { return false; }
    var ct: u8[>..] = [];
    if !tls_crypto::aead_seal(dek[..], nonce[..], aad[..], plain, ct) { return false; }
    out_blob.clear();
    out_blob.append(nonce[..]);
    out_blob.append(ct[..]);
    return true;
}

fn gdpr_open_pii<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                    tenant_id: u64, subject_id: const u8[:], epoch: u64, lsn: u64, chunk_idx: u32,
                    blob: const u8[:], out_plain: u8[>..]&) -> bool {
    if blob.len < 28 { return false; } // 12B nonce + >=16B GCM tag
    var aad: u8[>..] = [];
    if !gdpr_build_aad(tenant_id, subject_id, epoch, lsn, chunk_idx, aad) { return false; }
    let k = str("dek:", tenant_id, ":", subject_id);
    var dek: u8[>..] = [];
    defer secure_zero(dek[..]);
    let dfound, dgok = gfork_kv::kv_get(kv, core, dev, s, k[..], dek);
    if !dgok || !dfound || dek.len != 32 { return false; }
    out_plain.clear();
    return tls_crypto::aead_open(dek[..], blob[..12], aad[..], blob[12..], out_plain);
}

// O(1) Right-to-Erasure: atomically deletes the DEK in `.Compactable` KV and scrubs BOTH
// `kv.arena` & `core.kv_arena` ONLY AFTER `kv_del` commits (never leaves an active all-zero key)!
fn gdpr_shred_subject<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                         tenant_id: u64, subject_id: const u8[:]) -> bool {
    if subject_id.len == 0 || subject_id.len > 128 { return false; }
    let k = str("dek:", tenant_id, ":", subject_id);
    let kw = str("wdek:", tenant_id, ":", subject_id);
    let ok1 = gfork_kv::kv_shred_del(kv, core, dev, s, k[..]);
    let ok2 = gfork_kv::kv_shred_del(kv, core, dev, s, kw[..]);
    return ok1 || ok2;
}

// ============================================================================
// Stage 43C: Live Outbound IdP Discovery / JWKS / Token Exchange over `http_client`
//            + Real Turnkey BFF Route Handlers (`/auth/login`, `/auth/callback`, `/auth/logout`)
// ============================================================================

root struct TokenExchangeResp {
    id_token:      u8[>..] = [],
    access_token:  u8[>..] = [],
    refresh_token: u8[>..] = [],
    token_type:    u8[>..] = [],
    expires_in:    i64     = 0,
}

// Live OIDC Discovery fetch (`GET <issuer>/.well-known/openid-configuration`) over `http_client`.
fn fetch_discovery_http(issuer_url: const u8[:], opts: const http_client::RequestOpts&,
                        dns: http_client::DnsCache&, out_doc: OidcDiscovery&,
                        allow_http_loopback: bool = false) -> bool {
    if !endpoint_url_ok(issuer_url, allow_http_loopback) { return false; }
    var disc_url: u8[>..] = [];
    disc_url.append(strip_trailing_slash(issuer_url));
    disc_url.append("/.well-known/openid-configuration");
    let hdrs: http_client::Header[1] = [http_client::Header { name: "Accept", value: "application/json" }];
    var resp = http_client::Response {};
    http_client::request("GET", disc_url[..], hdrs[..], "", opts, dns, resp);
    if !resp.ok || resp.status != 200 { return false; }
    return parse_discovery_json(resp.body[..], issuer_url, out_doc, allow_http_loopback);
}

// Live JWKS refresh (`GET <jwks_uri>`) with `SingleFlight` + `CircuitBreaker` + atomic snapshot publish!
fn fetch_jwks_http(jwks_uri: const u8[:], opts: const http_client::RequestOpts&,
                   dns: http_client::DnsCache&, cache: JwksCache&,
                   kid_hint: const u8[:], now_mono: time::MonoNs,
                   allow_http_loopback: bool = false) -> bool {
    if !endpoint_url_ok(jwks_uri, allow_http_loopback) { return false; }
    let slot, is_leader = jwks_try_begin_refresh(cache, kid_hint, now_mono);
    if !is_leader { return false; }
    let hdrs: http_client::Header[1] = [http_client::Header { name: "Accept", value: "application/json" }];
    var resp = http_client::Response {};
    http_client::request("GET", jwks_uri, hdrs[..], "", opts, dns, resp);
    if !resp.ok || resp.status != 200 {
        jwks_finish_refresh(cache, slot, false, now_mono);
        return false;
    }
    var snap = JwksSnapshot {};
    if !parse_jwks_json(resp.body[..], now_mono, snap) {
        jwks_finish_refresh(cache, slot, false, now_mono);
        return false;
    }
    let _ = jwks_publish(cache, snap);
    jwks_finish_refresh(cache, slot, true, now_mono);
    return true;
}

// Live OAuth 2.1 Authorization Code + PKCE `S256` token exchange (`POST <token_endpoint>`).
fn exchange_code_http(token_endpoint: const u8[:], client_id: const u8[:],
                      client_secret: const u8[:], redirect_uri: const u8[:],
                      code: const u8[:], code_verifier: const u8[:],
                      opts: const http_client::RequestOpts&, dns: http_client::DnsCache&,
                      out_tok: TokenExchangeResp&,
                      allow_http_loopback: bool = false) -> bool {
    out_tok.id_token.clear();
    out_tok.access_token.clear();
    out_tok.refresh_token.clear();
    out_tok.token_type.clear();
    out_tok.expires_in = 0;
    if !endpoint_url_ok(token_endpoint, allow_http_loopback) ||
       client_id.len == 0 || redirect_uri.len == 0 || code.len == 0 ||
       code_verifier.len < 43 || code_verifier.len > 128 {
        return false;
    }
    // RFC 7636 §4.1: validate `code_verifier` bytes strictly in `[A-Za-z0-9._~-]` without LUT/secret branches!
    var cv_ok: u8 = 1;
    for b in code_verifier {
        let is_up  = ((b >= 'A') as u8) & ((b <= 'Z') as u8);
        let is_lo  = ((b >= 'a') as u8) & ((b <= 'z') as u8);
        let is_dig = ((b >= '0') as u8) & ((b <= '9') as u8);
        let is_sym = ((b == '-') as u8) | ((b == '.') as u8) | ((b == '_') as u8) | ((b == '~') as u8);
        cv_ok &= is_up | is_lo | is_dig | is_sym;
    }
    if secret::declassify(cv_ok) == 0 { return false; }
    var form: u8[>..] = [];
    defer secure_zero(form[..]);
    form.append("grant_type=authorization_code&code=");
    append_url_encoded(form, code);
    form.append("&redirect_uri=");
    append_url_encoded(form, redirect_uri);
    form.append("&client_id=");
    append_url_encoded(form, client_id);
    if client_secret.len > 0 {
        form.append("&client_secret=");
        append_url_encoded(form, client_secret);
    }
    form.append("&code_verifier=");
    // RFC 7636 §4.1: PKCE `code_verifier` uses strictly URL-unreserved bytes (`[A-Za-z0-9._~-]`);
    // append directly to avoid secret-dependent hex LUT indexing in `url::encode_component`.
    form.append(code_verifier);

    let hdrs: http_client::Header[2] = [
        http_client::Header { name: "Content-Type", value: "application/x-www-form-urlencoded" },
        http_client::Header { name: "Accept", value: "application/json" },
    ];
    var resp = http_client::Response {};
    defer secure_zero(resp.body[..]);
    // Explicit audited RFC 7636 PKCE `code_verifier` wire transmission to validated OIDC token endpoint.
    http_client::request("POST", token_endpoint, hdrs[..], secret::declassify(form[..]), opts, dns, resp);
    if !resp.ok || resp.status != 200 || resp.body.len == 0 || resp.body.len > 65536 {
        return false;
    }
    if !json::decode(resp.body[..], out_tok, true, true) || out_tok.id_token.len == 0 {
        secure_zero(out_tok.id_token[..]); out_tok.id_token.clear();
        secure_zero(out_tok.access_token[..]); out_tok.access_token.clear();
        secure_zero(out_tok.refresh_token[..]); out_tok.refresh_token.clear();
        out_tok.token_type.clear();
        out_tok.expires_in = 0;
        return false;
    }
    return true;
}

pure fn safe_bff_redirect_path(p: const u8[:]) -> const u8[:] {
    if p.len == 0 || p[0] != '/' { return "/"; }
    if p.len >= 2 && (p[1] == '/' || p[1] == '\\') { return "/"; }
    for b in p {
        if b == '\r' || b == '\n' || b == 0 || b == '\\' { return "/"; }
    }
    return p;
}

root struct BffConfig {
    issuer_id:           u8[>..] = "default",
    expected_issuer:     u8[>..] = [],
    auth_endpoint:       u8[>..] = [],
    token_endpoint:      u8[>..] = [],
    client_id:           u8[>..] = [],
    client_secret:       u8[>..] = [],
    redirect_origin:     u8[>..] = [],
    scope:               u8[>..] = "openid profile email",
    post_login_path:     u8[>..] = "/",
    post_logout_path:    u8[>..] = "/",
    session_ttl_sec:     i64     = 3600,
    clock_skew_sec:      i64     = 60,
    allow_http_loopback: bool    = false,
}

root struct BffHttpReply {
    status:     i64     = 500,
    location:   u8[>..] = [],
    set_cookie: u8[>..] = [],
    body:       u8[>..] = [],
}

// BFF Route `/auth/login`: mints one-shot PKCE `S256` `linear PendingAuthTx` and returns `302 Found`.
trusted fn bff_handle_login(cfg: const BffConfig&, now_mono: time::MonoNs,
                            out_reply: BffHttpReply&) -> linear PendingAuthTx, bool {
    out_reply.status = 400;
    out_reply.location.clear();
    out_reply.set_cookie.clear();
    out_reply.body.clear();
    var auth_url: u8[>..] = [];
    let tx, ok = begin_auth_tx(cfg.issuer_id[..], cfg.expected_issuer[..], cfg.auth_endpoint[..],
                               cfg.client_id[..], cfg.redirect_origin[..], cfg.scope[..],
                               now_mono, auth_url, cfg.allow_http_loopback);
    if !ok {
        out_reply.body.append("invalid auth configuration");
        return tx, false;
    }
    out_reply.status = 302;
    out_reply.location.append(auth_url[..]);
    return tx, true;
}

// BFF Route `/auth/<issuer_id>/callback`: consumes `linear PendingAuthTx` (enforcing RFC 9207 `iss`,
// constant-time `state`, PKCE `code_verifier`), exchanges `code` with IdP, verifies ID token & `nonce`,
// mints `__Host-sid` session in `GforkKV`, and emits `302 Found` + `Set-Cookie`!
trusted fn bff_handle_callback<D>(cfg: const BffConfig&, var tx: linear PendingAuthTx,
                                  cb_path: const u8[:], cb_iss: const u8[:],
                                  cb_state: const u8[:], cb_code: const u8[:],
                                  jwks_cache: const JwksCache&, adapter: IdpAdapter,
                                  allowed_algs: u8, opts: const http_client::RequestOpts&,
                                  dns: http_client::DnsCache&,
                                  kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                                  dev: D&, s: sim::Sim&,
                                  now_mono: time::MonoNs, now_wall: time::WallSec,
                                  out_reply: BffHttpReply&) -> VerifiedViewer, bool {
    out_reply.status = 401;
    out_reply.location.clear();
    out_reply.set_cookie.clear();
    out_reply.body.clear();
    var verifier: u8[>..] = [];
    var nonce: u8[>..] = [];
    defer {
        secure_zero(verifier[..]);
        secure_zero(nonce[..]);
    }
    if !finish_auth_tx(tx, cb_path, cb_iss, cb_state, cb_code, now_mono, verifier, nonce) {
        out_reply.body.append("invalid callback state or issuer");
        return VerifiedViewer {}, false;
    }
    var redir: u8[>..] = [];
    format(redir, strip_trailing_slash(cfg.redirect_origin[..]), cb_path);
    var tok = TokenExchangeResp {};
    defer {
        secure_zero(tok.access_token[..]);
        secure_zero(tok.refresh_token[..]);
        secure_zero(tok.id_token[..]);
    }
    if !exchange_code_http(cfg.token_endpoint[..], cfg.client_id[..], cfg.client_secret[..],
                           redir[..], cb_code, verifier[..], opts, dns, tok, cfg.allow_http_loopback) {
        out_reply.status = 502;
        out_reply.body.append("token exchange failed");
        return VerifiedViewer {}, false;
    }
    var claims = OidcClaims {};
    let snap = atomic_snap_read(jwks_cache.snap);
    if !verify_jwt(tok.id_token[..], snap, cfg.expected_issuer[..], cfg.client_id[..],
                   nonce[..], adapter, allowed_algs, now_wall, cfg.clock_skew_sec, claims, false) {
        out_reply.body.append("id_token verification failed");
        return VerifiedViewer {}, false;
    }
    var sid: u8[>..] = [];
    var fam: u8[>..] = [];
    defer {
        secure_zero(sid[..]);
        secure_zero(fam[..]);
    }
    let viewer, ok_m = bff_mint_session(kv, core, dev, s, claims, tok.refresh_token[..],
                                        now_wall, cfg.session_ttl_sec, sid, fam);
    if !ok_m {
        out_reply.status = 500;
        out_reply.body.append("session mint failed");
        return VerifiedViewer {}, false;
    }
    if !format_host_sid_cookie(sid[..], cfg.session_ttl_sec, out_reply.set_cookie) {
        out_reply.status = 500;
        out_reply.body.append("cookie format failed");
        return VerifiedViewer {}, false;
    }
    out_reply.status = 302;
    out_reply.location.append(safe_bff_redirect_path(cfg.post_login_path[..]));
    return viewer, true;
}

// BFF Route `/auth/logout`: enforces Fetch Metadata/Origin CSRF check, revokes session & family in `GforkKV`
// fail-closed (returns 500 if revocation commit fails!), and clears `__Host-sid` (`Max-Age=0`)!
fn bff_handle_logout<D>(cfg: const BffConfig&, method: const u8[:],
                        sec_fetch_site: const u8[:], origin: const u8[:],
                        cookie_hdr: const u8[:],
                        kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                        dev: D&, s: sim::Sim&, out_reply: BffHttpReply&) -> bool {
    out_reply.status = 403;
    out_reply.location.clear();
    out_reply.set_cookie.clear();
    out_reply.body.clear();
    if method != "POST" {
        out_reply.status = 405;
        out_reply.body.append("method not allowed");
        return false;
    }
    if !check_csrf_fetch_metadata(method, sec_fetch_site, origin, cfg.redirect_origin[..]) {
        out_reply.body.append("csrf check failed");
        return false;
    }
    var sid: u8[>..] = [];
    defer secure_zero(sid[..]);
    if extract_host_sid(cookie_hdr, sid) {
        let k_sid = str("sid:", sid[..]);
        var sraw: u8[>..] = [];
        let found, gok = gfork_kv::kv_get(kv, core, dev, s, k_sid[..], sraw);
        if !gok {
            out_reply.status = 500;
            out_reply.body.append("session store read failed");
            return false;
        }
        var dec = DecodedSession {};
        var batch = gfork_kv::KvBatch {};
        gfork_kv::batch_del(batch, k_sid[..]);
        if found && decode_session_rec(sraw[..], sid[..], dec) && dec.fam_len > 0 {
            let k_fam = str("fam:", dec.fam_id[..dec.fam_len]);
            var rev_f: u8[>..] = [];
            encode_family_rec(dec.generation, true, "", rev_f);
            gfork_kv::batch_put(batch, k_fam[..], rev_f[..]);
        }
        let _, ok_c = gfork_kv::kv_batch_commit(kv, core, dev, s, batch);
        if !ok_c {
            out_reply.status = 500;
            out_reply.body.append("session revocation commit failed");
            return false;
        }
    }
    format_clear_host_sid_cookie(out_reply.set_cookie);
    out_reply.status = 302;
    out_reply.location.append(safe_bff_redirect_path(cfg.post_logout_path[..]));
    return true;
}

// ============================================================================
// Stage 38B + 43C 95/5 Level-1 `app::wire` Plugin (`oidc::p()`)
// Emits `oidc_default_jwks_cache()` AND turnkey BFF route entrypoints
// (`oidc_bff_login` / `oidc_bff_logout`) + compile-time auth checks.
// ============================================================================

// Stage 53A (`CP-209`): Default single-call cookie -> VerifiedViewer extractor (fail-closed on missing/invalid session).
fn bff_extract_viewer<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                         cookie_hdr: const u8[:], now_wall: time::WallSec,
                         rev_count: i64 = -1) -> VerifiedViewer, bool {
    var sid: u8[>..] = [];
    defer secure_zero(sid[..]);
    if !extract_host_sid(cookie_hdr, sid) { return empty_viewer(), false; }
    return bff_verify_session(kv, core, dev, s, sid[..], now_wall, rev_count);
}

fn bff_extract_viewer_sec<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                             cookie_hdr: const u8[:], now_wall_sec: i64,
                             rev_count: i64 = -1) -> VerifiedViewer, bool {
    return bff_extract_viewer(kv, core, dev, s, cookie_hdr, time::wall_from_sec(now_wall_sec), rev_count);
}

trusted fn bff_handle_login_ns(cfg: const BffConfig&, now_ns: i64,
                               out_reply: BffHttpReply&) -> linear PendingAuthTx, bool {
    return bff_handle_login(cfg, time::mono_from_ns(now_ns), out_reply);
}

// `53A-SEC-P0` (AUTH-04): Login-CSRF & multi-worker BFF `__Host-oidc-tx` cookie binding helper!
fn format_host_tx_cookie(tx_token: const u8[:], ttl_sec: i64, out: u8[>..]&) -> bool {
    if !is_safe_sid_token(tx_token) || ttl_sec <= 0 || ttl_sec > 900 { return false; }
    out.clear();
    format(out, "__Host-oidc-tx=", tx_token, "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=", ttl_sec);
    return true;
}

fn verify_host_tx_cookie(cookie_hdr: const u8[:], expected_tx: const u8[:]) -> bool {
    if expected_tx.len < 16 { return false; }
    var got: u8[>..] = [];
    defer secure_zero(got[..]);
    if !extract_named_host_cookie(cookie_hdr, "__Host-oidc-tx", got) { return false; }
    return crypto::ct_eq(got[..], expected_tx);
}

// ---- `53C-TEST-STORY-WEB-AUTH`: Stateless Bearer Viewer Extraction + Real-Crypto `TestIdp` ----
// Zero auth-bypass backdoors: every token is signed with an ephemeral real Ed25519/ES256/RS256/PS256
// keypair and verified through unmodified `verify_jwt` / `verify_dpop_bound_access_token`!

// Strips `"Bearer "` (ASCII case-insensitive) and verifies the JWT against `snap` via unmodified `verify_jwt`,
// returning a real sealed `VerifiedViewer` (or `empty_viewer(), false` on any failure).
fn verify_bearer_viewer(auth_hdr: const u8[:], snap: const JwksSnapshot&,
                        expected_issuer: const u8[:], expected_aud: const u8[:],
                        now_wall: time::WallSec,
                        allowed_algs: u8 = ALG_DEFAULT_MASK,
                        clock_skew_sec: i64 = DEFAULT_SKEW_SEC,
                        adapter: IdpAdapter = IdpAdapter.StandardOidc) -> VerifiedViewer, bool {
    let trimmed = trim(auth_hdr);
    var tok: const u8[:] = trimmed;
    if trimmed.len > 7 && eq_ignore_ascii_case(trimmed[..7], "bearer ") {
        tok = trim(trimmed[7..]);
    }
    if tok.len < 16 || tok.len > MAX_JWT_BYTES { return VerifiedViewer {}, false; }
    var claims = OidcClaims {};
    if !verify_jwt(tok, snap, expected_issuer, expected_aud, "",
                   adapter, allowed_algs, now_wall, clock_skew_sec, claims, false) {
        return VerifiedViewer {}, false;
    }
    // RFC 9449 §7.1 / RFC 8705 §3: refuse sender-constrained (`cnf.jkt`/`cnf.x5t#S256`) tokens over plain Bearer!
    if claims.cnf_jkt.len > 0 || claims.cnf_x5t_s256.len > 0 {
        return VerifiedViewer {}, false;
    }
    if claims.sub.len == 0 || claims.sub.len > 128 || claims.org_id.len > 64 || claims.sid.len > 64 {
        return VerifiedViewer {}, false;
    }
    var v = VerifiedViewer {
        sub_len:    claims.sub.len as! i32,
        org_len:    claims.org_id.len as! i32,
        tenant_id:  tenant_id_from_org(claims.org_id[..]),
        sid_len:    claims.sid.len as! i32,
        roles_mask: claims.roles_mask,
        acr_level:  acr_level_from_str(claims.acr[..]),
        exp:        claims.exp,
        ..
    };
    copy_from(v.sub[0..claims.sub.len], claims.sub[..]);
    if claims.org_id.len > 0 { copy_from(v.org_id[0..claims.org_id.len], claims.org_id[..]); }
    if claims.sid.len > 0 { copy_from(v.session_id[0..claims.sid.len], claims.sid[..]); }
    return v, true;
}

// Extracts raw 32-byte Ed25519 public key strictly from an RFC 8410 PEM `PUBLIC KEY` SPKI block.
fn ed25519_pub_raw32_from_pem(pub_pem: const u8[:], out32: u8[32]&) -> bool {
    let b_hdr = "-----BEGIN PUBLIC KEY-----";
    let e_hdr = "-----END PUBLIC KEY-----";
    let p0 = find_bytes(pub_pem, b_hdr);
    if p0 < 0 { return false; }
    let body_start = p0 + b_hdr.len;
    let p1_rel = find_bytes(pub_pem[body_start..], e_hdr);
    if p1_rel <= 0 { return false; }
    let body = pub_pem[body_start..body_start + p1_rel];
    var b64: u8[>..] = [];
    for c in body {
        if c == '\r' || c == '\n' || c == ' ' || c == '\t' { continue; }
        b64.push(c);
    }
    var der: u8[>..] = [];
    if !base64::decode(der, b64[..]) || der.len != 44 { return false; }
    // Exact RFC 8410 §4 Ed25519 SubjectPublicKeyInfo 12-byte DER header.
    let spki_hdr: u8[12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    if der[..12] != spki_hdr[..] { return false; }
    copy_from(out32[..], der[12..44]);
    return true;
}

// Signs an arbitrary compact JWS (`base64url(hdr).base64url(pay).base64url(sig)`) with real crypto.
fn make_jws_compact(alg: tls_crypto::JwsAlg, priv_pem: const u8[:],
                    hdr_json: const u8[:], pay_json: const u8[:], out_jwt: u8[>..]&) -> bool {
    out_jwt.clear();
    base64::encode_url(out_jwt, hdr_json);
    out_jwt.push('.');
    base64::encode_url(out_jwt, pay_json);
    var sig: u8[>..] = [];
    if !tls_crypto::jws_sign(alg, priv_pem, out_jwt[..], sig) {
        out_jwt.clear();
        return false;
    }
    out_jwt.push('.');
    base64::encode_url(out_jwt, sig[..]);
    return true;
}

root struct TestIdp {
    issuer:         u8[>..]      = [],
    kid:            u8[>..]      = [],
    kind:           JwksKeyKind  = JwksKeyKind.Ed25519,
    priv_pem:       u8[>..]      = [],
    pub_pem:        u8[>..]      = [],
    pub_raw32:      u8[32]       = [0; 32],
    has_pub_raw32:  bool         = false,
    jwks:           JwksSnapshot = JwksSnapshot {},
    jwks_json:      u8[>..]      = [],
    dpop_priv_pem:  u8[>..]      = [],
    dpop_pub_pem:   u8[>..]      = [],
    dpop_pub_raw32: u8[32]       = [0; 32],
    dpop_jkt:       u8[>..]      = [],
    next_jti:       i64          = 1,
}

fn test_idp_zeroize(idp: TestIdp&) {
    secure_zero(idp.priv_pem[..]);
    secure_zero(idp.dpop_priv_pem[..]);
    idp.priv_pem.clear();
    idp.dpop_priv_pem.clear();
}

// Creates an ephemeral real-crypto `TestIdp` (Ed25519 default, or ES256/RS256/PS256) with valid
// `JwksSnapshot`, `jwks_json` (for Ed25519), and ephemeral Ed25519 DPoP client key + RFC 7638 `jkt`.
fn test_idp_new(idp: TestIdp&, issuer: const u8[:] = "https://idp.test",
                kid: const u8[:] = "test-k1", kind: JwksKeyKind = JwksKeyKind.Ed25519,
                fetched_at_ns: i64 = 1000) -> bool {
    test_idp_zeroize(idp);
    idp.issuer.clear(); idp.issuer.append(issuer);
    idp.kid.clear(); idp.kid.append(kid);
    idp.kind = kind;
    idp.pub_pem.clear();
    idp.jwks = JwksSnapshot { fetched_at: time::MonoNs { ns: fetched_at_ns }, .. };
    idp.jwks_json.clear();
    idp.dpop_pub_pem.clear();
    idp.dpop_jkt.clear();
    idp.has_pub_raw32 = false;
    idp.next_jti = 1;

    if tls_crypto::keygen_pem(tls_crypto::alg_id(alg_to_tls(kind)), idp.priv_pem, idp.pub_pem) != 1 {
        test_idp_zeroize(idp);
        return false;
    }
    if !jwks_add_key(idp.jwks, kid, kind, idp.pub_pem[..]) { test_idp_zeroize(idp); return false; }
    if kind == JwksKeyKind.Ed25519 {
        if !ed25519_pub_raw32_from_pem(idp.pub_pem[..], idp.pub_raw32) { test_idp_zeroize(idp); return false; }
        idp.has_pub_raw32 = true;
        var x_b64: u8[>..] = [];
        base64::encode_url(x_b64, idp.pub_raw32[..]);
        format(idp.jwks_json, "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"alg\":\"EdDSA\",\"use\":\"sig\",\"kid\":");
        json::format_string(idp.jwks_json, kid);
        format(idp.jwks_json, ",\"x\":\"", x_b64[..], "\"}]}");
    }
    // Ephemeral Ed25519 DPoP client keypair + canonical RFC 7638 JWK thumbprint (`dpop_jkt`).
    if tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, idp.dpop_priv_pem, idp.dpop_pub_pem) != 1 {
        test_idp_zeroize(idp);
        return false;
    }
    if !ed25519_pub_raw32_from_pem(idp.dpop_pub_pem[..], idp.dpop_pub_raw32) { test_idp_zeroize(idp); return false; }
    var dx: u8[>..] = [];
    base64::encode_url(dx, idp.dpop_pub_raw32[..]);
    var kw = JwkWire {};
    kw.kty.append("OKP"); kw.crv.append("Ed25519"); kw.x.append(dx[..]);
    if !jwk_thumbprint_s256(kw, idp.dpop_jkt) { test_idp_zeroize(idp); return false; }
    return true;
}

fn test_idp_mint_jws(idp: const TestIdp&, hdr_json: const u8[:], pay_json: const u8[:],
                     out_jwt: u8[>..]&) -> bool {
    return make_jws_compact(alg_to_tls(idp.kind), idp.priv_pem[..], hdr_json, pay_json, out_jwt);
}

fn test_idp_mint_jwt(idp: TestIdp&, sub: const u8[:], aud: const u8[:],
                     now_wall_sec: i64, out_jwt: u8[>..]&,
                     ttl_sec: i64 = 3600, nonce: const u8[:] = "", sid: const u8[:] = "",
                     org_id: const u8[:] = "", extra_claims_json: const u8[:] = "",
                     typ: const u8[:] = "JWT") -> bool {
    var hdr: u8[>..] = [];
    format(hdr, "{\"alg\":\"", alg_name(idp.kind), "\",\"typ\":");
    json::format_string(hdr, typ);
    hdr.append(",\"kid\":");
    json::format_string(hdr, idp.kid[..]);
    hdr.push('}');

    var pay: u8[>..] = [];
    pay.append("{\"iss\":"); json::format_string(pay, idp.issuer[..]);
    pay.append(",\"sub\":"); json::format_string(pay, sub);
    pay.append(",\"aud\":"); json::format_string(pay, aud);
    format(pay, ",\"iat\":", now_wall_sec, ",\"exp\":", now_wall_sec + ttl_sec);
    format(pay, ",\"jti\":\"test-jti-", idp.next_jti, "\"");
    idp.next_jti += 1;
    if nonce.len > 0 { pay.append(",\"nonce\":"); json::format_string(pay, nonce); }
    if sid.len > 0 { pay.append(",\"sid\":"); json::format_string(pay, sid); }
    if org_id.len > 0 { pay.append(",\"org_id\":"); json::format_string(pay, org_id); }
    if extra_claims_json.len > 0 { pay.push(','); pay.append(extra_claims_json); }
    pay.push('}');
    return test_idp_mint_jws(idp, hdr[..], pay[..], out_jwt);
}

// Mints a real RFC 9449 DPoP-bound `at+jwt` access token + matching `dpop+jwt` proof signed by `idp.dpop_priv_pem`!
fn test_idp_mint_dpop_pair(idp: TestIdp&, sub: const u8[:], aud: const u8[:],
                           htm: const u8[:], htu: const u8[:], now_wall_sec: i64,
                           out_access_jwt: u8[>..]&, out_dpop_jwt: u8[>..]&,
                           ttl_sec: i64 = 3600, nonce: const u8[:] = "") -> bool {
    var cnf: u8[>..] = [];
    format(cnf, "\"cnf\":{\"jkt\":\"", idp.dpop_jkt[..], "\"}");
    if !test_idp_mint_jwt(idp, sub, aud, now_wall_sec, out_access_jwt, ttl_sec, "", "", "", cnf[..], "at+jwt") {
        return false;
    }
    var dx: u8[>..] = [];
    base64::encode_url(dx, idp.dpop_pub_raw32[..]);
    var dhdr: u8[>..] = [];
    format(dhdr, "{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"", dx[..], "\"}}");
    var ath_b64: u8[>..] = [];
    let ath_d = crypto::sha256(out_access_jwt[..]);
    base64::encode_url(ath_b64, ath_d[..]);
    var dpay: u8[>..] = [];
    format(dpay, "{\"jti\":\"dpop-jti-", idp.next_jti, "\",\"htm\":");
    idp.next_jti += 1;
    json::format_string(dpay, htm);
    dpay.append(",\"htu\":");
    json::format_string(dpay, htu);
    format(dpay, ",\"iat\":", now_wall_sec, ",\"ath\":\"", ath_b64[..], "\"");
    if nonce.len > 0 { dpay.append(",\"nonce\":"); json::format_string(dpay, nonce); }
    dpay.push('}');
    return make_jws_compact(tls_crypto::JwsAlg.Ed25519, idp.dpop_priv_pem[..], dhdr[..], dpay[..], out_dpop_jwt);
}

// Mints a real OIDC Back-Channel Logout token (`typ: logout+jwt`, `events[BCL_EVENT_URI]`, no `nonce`)!
fn test_idp_mint_bcl_logout(idp: TestIdp&, aud: const u8[:], sub: const u8[:], sid: const u8[:],
                            now_wall_sec: i64, out_jwt: u8[>..]&, ttl_sec: i64 = 600) -> bool {
    var hdr: u8[>..] = [];
    format(hdr, "{\"alg\":\"", alg_name(idp.kind), "\",\"typ\":\"logout+jwt\",\"kid\":");
    json::format_string(hdr, idp.kid[..]);
    hdr.push('}');
    var pay: u8[>..] = [];
    pay.append("{\"iss\":"); json::format_string(pay, idp.issuer[..]);
    pay.append(",\"aud\":"); json::format_string(pay, aud);
    if sub.len > 0 { pay.append(",\"sub\":"); json::format_string(pay, sub); }
    if sid.len > 0 { pay.append(",\"sid\":"); json::format_string(pay, sid); }
    format(pay, ",\"iat\":", now_wall_sec, ",\"exp\":", now_wall_sec + ttl_sec,
           ",\"jti\":\"bcl-jti-", idp.next_jti, "\",\"events\":{\"");
    pay.append(BCL_EVENT_URI);
    pay.append("\":{}}}");
    idp.next_jti += 1;
    return test_idp_mint_jws(idp, hdr[..], pay[..], out_jwt);
}

fn emit_plugin_wiring() {
    var out: u8[>..] = [];
    out.append("fn oidc_default_jwks_cache() -> oidc::JwksCache {\n");
    out.append("    return oidc::jwks_cache_new(30000);\n");
    out.append("}\n");
    out.append("fn oidc_bff_login(cfg: const oidc::BffConfig&, now_ns: i64, reply: oidc::BffHttpReply&) -> linear oidc::PendingAuthTx, bool {\n");
    out.append("    return oidc::bff_handle_login_ns(cfg, now_ns, reply);\n");
    out.append("}\n");
    out.append("fn oidc_bff_logout<KV, C, D, S>(cfg: const oidc::BffConfig&, method: const u8[:], sfs: const u8[:], orig: const u8[:], cookie: const u8[:], kv: KV&, core: C&, dev: D&, s: S&, reply: oidc::BffHttpReply&) -> bool {\n");
    out.append("    return oidc::bff_handle_logout(cfg, method, sfs, orig, cookie, kv, core, dev, s, reply);\n");
    out.append("}\n");
    // Renamed from 7-arg `oidc_extract_viewer` -> `oidc_bff_extract_viewer` so it never collides with `web_routes` 1-arg `oidc_extract_viewer(ctx: web_rt::Ctx&)`!
    out.append("fn oidc_bff_extract_viewer<KV, C, D, S>(kv: KV&, core: C&, dev: D&, s: S&, cookie: const u8[:], now_wall_sec: i64, rev_count: i64 = -1) -> oidc::VerifiedViewer, bool {\n");
    out.append("    return oidc::bff_extract_viewer_sec(kv, core, dev, s, cookie, now_wall_sec, rev_count);\n");
    out.append("}\n");
    emit(out[..]);
}

fn check_plugin_wiring() {
    let pool = decl_pool();
    let ns = decl_notes();
    for n in ns {
        let nm = decl_str(pool, n.name);
        if nm == "oidc::allow_alg_none" || nm == "allow_alg_none" {
            check_error(decl_str(pool, n.file), n.line,
                        "oidc: `alg:none` is unconditionally forbidden by pit-of-success invariant C1");
        }
    }
}

pure fn p() -> app::Plugin {
    return app::Plugin {
        name:          "oidc",
        import_mod:    "oidc",
        assemble_call: "oidc::emit_plugin_wiring()",
        check_call:    "oidc::check_plugin_wiring()",
    };
}
