# Research Blueprint: Principled AuthN/AuthZ, Full-Spectrum OAuth 2.1 + OIDC + FAPI 2.0, Zero-Trust Hardening & Keycloak Integration

> [!NOTE]
> **Implementation Feedback (`HEAD d5ec7774`, 2026-12-20)**: Core TLS/OIDC/audit landed in Phase 37 (`907b3001`), with **6 empirical corrections vs. initial estimates** (`correction_plan.md` `CP-004`, `CP-011`, `CP-019`, `CP-113`, `CP-118`, `CP-208`): (1) `VerifiedViewer` (`stdlib/oidc.goose:272-283`) is ~296 B, not 0 B; (2) `stdlib/oidc.goose` is 1,907 LOC (no outbound IdP HTTP calls or `/auth/*` routes yet → `45A`), `packages/tls_crypto/` is 1,488 LOC; (3) `stdlib/http_client.goose` uses blocking `packages/tcp` + `Connection: close` + per-request `SSL_CTX` (pooled `TlsCtx` + 16 KiB `stack_buf` + Win CA + server ALPN folded into `42C`/`44A`); (4) `checks::audit_coverage()` bare `@audit` bypass fixed in `42C`; (5) `oidc` custom role mapping + LRU eviction fixed in `42C`, zero-alloc BFF in `44A`; (6) `packages/gfork_auth_ext/` (`dpop`/`caep`/`spiffe`/`biscuit`/`rebac`) was NOT built and is tracked demand-gated (`CP-208`).

> **Date**: 2026-12-14  
> **Status**: Deep Security & Architecture Blueprint (feeds **[Future Roadmap: Phases 37–38+](future_plan_phases37_plus.md)**)  
> **Cross-Referenced Against**: [GforkCore & Verified Storage](research_gforkdb_verified_storage_and_jepsen_at_home.md) · [Reactive CQRS & WAL Streams](research_reactive_db_cqrs_and_wal_streams.md) · [Verified Architecture-as-Code](research_verified_architecture_as_code_and_living_specs.md) · [Verification & Formal Methods](../gfork_verification_and_formal.md) · [Comptime Capabilities](../gfork_comptime.md)

---

## 1. Core Thesis: Pit-of-Success Security by Construction (Impossible Pit-of-Despair)

Authentication and authorization are notoriously brittle because mainstream frameworks ask developers to manually remember **15+ subtle security invariants** (pinning `alg`, checking `iss`/`aud`/`nonce`, enforcing PKCE `S256`, defending against Mix-Up and SSRF, rotating sessions post-login, checking `Sec-Fetch-Site` CSRF, never logging secrets, revoking live SSE streams on logout, and adding `WHERE tenant_id = ?` to every query). Missing **any one** yields a Critical CVE.

Gfork can make the **pit-of-success the shortest path (5 lines of declarative `#config`)** and make the **pit-of-despair unrepresentable at compile time** by combining five architectural pillars:

1. **Standards-First OIDC/OAuth 2.1 RP — NEVER a Keycloak-Locked SDK**: Target **RFC 9700 (OAuth 2.0 Security BCP, Jan 2025) + OAuth 2.1 + OIDC Discovery + FAPI 2.0** (`stdlib/oidc.goose`). Keycloak 26+ (including Organizations, Realm/Client Roles, PAR, DPoP, Back-Channel Logout, and SSF/CAEP) is just a ~50-line claim/profile adapter — so switching between **Keycloak, Zitadel, Ory Hydra+Kratos, Authentik, Okta, Entra ID, Google, and PocketID** is a 1-line `issuer` config swap.
2. **Strict Separation of AuthN (IdP) vs. AuthZ (App Domain)**:
   - **External IdP = AuthN only** (*"who is this identity, with what MFA/passkey `amr` and org membership?"*).
   - **Gfork App = AuthZ** via unforgeable **0-byte `sealed struct VerifiedViewer`** + **Acadia-style compile-time `#policy` (Z3-proved tenant non-interference)** + optional **Zanzibar/ReBAC** tuple table in `GforkRecords`. Zero 8 KB JWT role bloat, zero stale permissions, zero IdP lock-in.
3. **BFF (Backend-for-Frontend) as the 90% Web Default**: OAuth tokens stay **100% server-side inside `GforkKV (QuorumSync)`**; browsers receive only an opaque `__Host-sid` (`HttpOnly; Secure; SameSite=Lax`) cookie — eliminating XSS token theft, enabling **10–30 ns hot-path auth**, and giving **<1 ms instant HTTP + Datastar SSE kill** via `GforkKV` WAL Watch on Back-Channel Logout / CAEP!
4. **Pay-for-Play Full Spectrum**: Opt-in `.StatelessApi` (JWKS + DPoP), `.Fapi20` (PAR + `private_key_jwt`/mTLS + DPoP + `ES256`/`EdDSA`/`PS256`), `.DeviceFlow` (CLIs), `.WorkloadSpiffe` (zero-secret mTLS / JWT-SVID), `.TokenExchange` (RFC 8693), and `.Biscuit` (offline Ed25519 + Datalog attenuation for workers & AI agents).
5. **End-to-End Formal Verification (Daniel Fett WIM Style)**: Model the active Dolev-Yao Web Adversary in native Goose `@spec` (`oidc_bff_flow.tla`) proved via `--tla-prove` + GPU Exact BFS + VOPR (`MockOidcIdp`), backed by a real **Keycloak 26 Podman CI gate**.

---

## 2. Threat Model & Concrete CVE Prevention Matrix (Static + Structural Defenses)

Every major real-world OAuth/OIDC/JWT/Keycloak CVE class is mapped to a **compile-time or structural invariant** — not a documentation warning:

| # | CVE / Real-World Attack Class | How Unsafe / Mainstream Stacks Fail | How Gfork Prevents It Statically / By Construction |
| --- | --- | --- | --- |
| **C1** | **`alg:none` & `RS256 → HS256` Algorithm Confusion** | Validator trusts incoming JWT `alg` header or feeds RSA public key bytes into HMAC verify. | **Sum-type key separation**: `JwksKey` is an `enum { Rs256(RsaPub), Ps256(RsaPub), Es256(P256Pub), Ed25519(EdPub) }` — **no HMAC variant exists in `JwksKey`!** Allowed algorithms are a compile-time `const` bitmask; Z3 verifies `verify_jws` rejects any mismatch before parsing claims. |
| **C2** | **`jku` / `x5u` / `jwks_uri` SSRF (`CVE-2026-1180`) & `kid` Injection** | Token headers trigger outbound HTTP fetch to internal IPs (`169.254.169.254`) or interpolate `kid` into file/SQL paths. | **`jku` & `x5u` are unconditionally ignored**; discovery & `jwks_uri` require HTTPS + `sealed struct SafeExternalUrl` which **validates the resolved IP right before `connect()`** (blocking RFC 1918, loopback, link-local metadata, IPv6 ULA — immune to DNS rebinding!); `kid` is purely a fixed-length SwissTable key. |
| **C3** | **JWKS Cache-Busting DoS** | Attacker sends random `kid` values causing outbound HTTP floods to IdP `/jwks`. | **Single-flight + token-bucket JWKS refresh** (`min_refresh_interval = 30s`, negative-cache unknown `kid`s, lock-free atomic swap of immutable `JwksSnapshot`). |
| **C4** | **OAuth Mix-Up Attack (RFC 9207) & Code Interception (RFC 7636 / RFC 9700)** | Multi-IdP callback sends honest AS code to attacker token endpoint; stolen redirect code exchanged by attacker. | **Mandatory PKCE `S256`** (`plain` does not exist in the API!), **RFC 9207 `iss` verification**, and **per-issuer isolated callback path `/auth/<issuer_id>/callback`** bound to a `linear PendingAuthTx` (consumed exactly once; impossible to cross-wire or replay!). |
| **C5** | **Front-Channel Parameter Tampering** | Browser query params (`scope`, `redirect_uri`, `acr_values`) mutated in transit. | **PAR (RFC 9126) auto-enabled** whenever OIDC discovery advertises `pushed_authorization_request_endpoint` (mandatory under `.Fapi20`). |
| **C6** | **XSS Token Theft & Session Fixation** | Access/refresh tokens placed in JS `localStorage`; pre-login session cookie reused post-login. | **BFF default** keeps OAuth tokens strictly in `GforkKV`; consuming `linear PendingAuthTx` **unconditionally mints a fresh 256-bit CSPRNG `__Host-sid`** (`HttpOnly; Secure; SameSite=Lax; Path=/`) — pre-auth cookies can never be upgraded. |
| **C7** | **Cross-Site Request Forgery (CSRF)** | State-changing `POST`/`PUT`/`DELETE` endpoint forgets CSRF token check. | **Always-on Fetch Metadata Guard**: BFF middleware checks `Sec-Fetch-Site: same-origin` (plus exact `Origin` fallback for legacy clients) on all mutating methods before dispatch. |
| **C8** | **Zombie Sessions & Live SSE Streams Post-Logout / Compromise** | Compromised JWT remains valid until `exp`; open SSE tabs keep streaming private updates. | **Back-Channel Logout (RFC 8966) + OpenID SSF/CAEP** (`session-revoked`, `credential-change`) delete 1 key in `GforkKV` → WAL commit notice **terminates HTTP sessions & live Datastar SSE streams in `<1 ms`!** |
| **C9** | **Refresh Token Theft & Silent Replay (RFC 9700)** | Stolen refresh token silently mints parallel sessions. | **Refresh Token Rotation + Family Tracking in `GforkKV`** + **DPoP (RFC 9449)**: replaying an already-rotated refresh token atomically revokes the entire session family and emits an immutable audit event to `trace_ir` / optional `merkle_log`. |
| **C10** | **Forgotten Auth Middleware / Cross-Tenant IDOR** | One route skips auth check or omits `WHERE tenant_id = ?`. | Authenticated `#route`s require **0-byte `sealed struct VerifiedViewer`** (unforgeable outside `stdlib/oidc.goose`); `#record`'s `#policy` is **Z3-proved for tenant/organization non-interference** across reads, `#reducer`s, `#query`s, and SSE! |
| **C11** | **Secret Leaks in Logs/Traces/Heap & Timing Side-Channels** | Tokens/keys printed in error logs or `trace_ir`, or compared/sorted with branching `memcmp`/`std::sort` or histogram `radix_sort`. | **`sealed linear SecretBytes`**: compile error to pass into `format`/`json`/`trace_ir` (`holds_note<T, "secret">`); auto-zeroized (`explicit_bzero`/`SecureZeroMemory`) on drop/consume; 3-tier CT closure via compiler barrier-hardened `ct_cswap`/`crypto::ct_eq`, AST `checks::constant_time()` rejecting non-CT sorts in favor of opt-in `stdlib/ct_sort.goose`, binary **`goose asm --ct=strict\|loop`** on `@constant_time`, and cropped silicon **`prof::dudect_t_stat`**. |
| **C12** | **Memory Corruption / Parser Bugs in Auth Layer** | C/C++ buffer overflows or UAF in JWT/JSON/cookie/header parsing. | All JWT, JSON, Base64URL, URL, Cookie, and OIDC state machines are **pure Goose with Z3/BCE-proved bounds safety**; C FFI is quarantined strictly to `--audit`-pinned `packages/tls_crypto` (`dlopen` OpenSSL/AWS-LC). |

---

## 3. Pass 2 — Mechanical-Sympathy Performance Audit (Avoiding Every Auth Bottleneck)

Auth must **never** turn a 200k req/s `io_ring` + `GforkRecords` server into a 5k req/s bottleneck:

| # | Performance Pitfall | Naive Latency / Throughput Collapse | Gfork Zero-Tax Solution |
| --- | --- | --- | --- |
| **P1** | **Per-Request Asymmetric Signature Verification (`RS256`/`ES256`/`Ed25519`)** | `50–200 µs` CPU per request (collapses 200k req/s down to ~10k req/s/core). | **BFF Mode**: Asymmetric JWS verification runs **ONCE at login/refresh**; every subsequent HTTP/SSE request does **1 `GforkKV` Warm-RAM SwissTable lookup (`10–30 ns`)**! **Stateless API Mode**: Bounded `Volatile` `GforkKV` cache keyed by `BLAKE3(token)` (TTL ≤ `min(exp, 30s)`, evicted instantly on Back-Channel Logout / CAEP) → **`15–40 ns`** hot API auth! |
| **P2** | **Per-Request `/introspect` Calls to Keycloak** | `2–20 ms` network RTT + JVM GC spikes under load. | **Strictly banned on the hot path**: local JWKS verify + `GforkKV` cache + push invalidation (Back-Channel Logout + CAEP) = **0 IdP calls per request**. |
| **P3** | **Durable `fdatasync` on Every Read Session Touch** | Turns `GET` requests into synchronous disk writes. | Only login, refresh rotation, and revocation use **`Durability::QuorumSync`**; sliding `last_seen` updates stay **`Volatile`** (or batched every 60s) → **0% write amplification on reads**. |
| **P4** | **Mutex Contention on JWKS & DPoP `jti` Replay Caches** | Global lock stalls all `io_ring` workers. | **Lock-free atomic-pointer swap** of immutable `JwksSnapshot` + **2-generation rolling 60s SwissTable/Bloom** per shard for DPoP `jti` replay detection (**0 locks**). |
| **P5** | **Blocking TLS / DNS Inside `io_ring` Worker Threads** | Stalls 10,000+ active SSE connections during an IdP hiccup. | Outbound HTTPS calls (Discovery, JWKS, PAR, Token Exchange) execute via **non-blocking OpenSSL memory-BIO over `io_ring`** (or dedicated async auth I/O worker) with hard connect/read timeouts (`2s`) — **never blocks HTTP/SSE workers**. |
| **P6** | **ReBAC Graph Walk Overhead** | Recursive multi-hop SQL joins on every request. | 90% default uses **0-ns comptime Acadia `#policy`** (with index pushdown!). Optional 10% Zanzibar ReBAC (`GforkRecords` tuple slab) runs bounded-depth in-memory Warm-RAM BFS with per-epoch memoization (**sub-µs, 0 network hops**). |

---

## 4. Formal Verification Harness (Static + Model-Checked + Chaos-Tested End-to-End)

Following **Daniel Fett, Ralf Küsters & Pedram Hosseyni's Web Infrastructure Model (WIM)** used to formally verify **FAPI 2.0**, we verify the auth stack at all 4 layers:

1. **Before Code — Native `@spec::model OidcBffModel` (`docs/design/oidc_bff_flow.tla`)**:
   - Models `Browser`, `HonestClient (Goose BFF)`, `HonestIdP`, `AttackerIdP`, and a **Dolev-Yao Network/Browser Adversary** (redirect interception, cross-site form submission, Mix-Up substitution, pre-auth cookie injection, refresh/logout race, clock skew, DPoP replay).
   - Verified with **`--tla-prove` (Z3 Spacer CHC)** + **GPU Exact BFS (`94.9 Mstates/s`)** against 6 invariants:
     - `NoMixUp`, `NoCodeTheft`, `NoSessionFixation`, `NoTokenFamilyReplay`, `BoundedRevocation` (`@deadline` LTL: SSE + HTTP dead within bounded ticks of Back-Channel Logout / CAEP), and `NoAlgConfusion`.
2. **During Code — Type-Level & Z3 Compile-Time Guarantees**:
   - `sealed linear SecretBytes` (zero-log, auto-zeroize, `ct_eq`-only).
   - `linear PendingAuthTx` (one-shot PKCE+state+nonce+issuer consumption — cannot reuse or drop without explicit abort).
   - `sealed struct SafeExternalUrl` (SSRF-proof validated resolved IP).
   - `sealed struct VerifiedViewer` + Acadia `#policy` (Z3 proves `viewer.org_id != row.org_id ==> !visible` and `shared_view` viewer-independence).
   - `--audit-policy` locks FFI strictly to `packages/tls_crypto` (explicit OpenSSL/AWS-LC symbol allowlist).
3. **After Code — VOPR `MockOidcIdp` (`goose sim`, ~5 ms)**:
   - Deterministic in-process OIDC/FAPI 2.0 server inside `goose sim` injecting: mid-flight JWKS `kid` rotations, `alg:none`/`HS256` forged JWTs, Mix-Up wrong `iss`, expired `exp`/`nbf` under `±60s` clock skew, duplicate refresh-token races, SSRF redirect traps (`302 -> http://169.254.169.254`), and Back-Channel Logout racing active Datastar SSE streams — counterexamples rendered via `stdlib/trace_ir.goose` sequence diagrams!
4. **Real Integration Gate — Keycloak 26+ Podman Suite**:
   - Reproducible Podman fixture (`test/auth/keycloak_realm.json`) configuring Keycloak 26 with **OAuth 2.1 + FAPI 2.0 Baseline + PKCE `S256` + PAR + DPoP + Organizations + Back-Channel Logout + Service Account** — verified end-to-end against real Keycloak in CI!

---

## 5. Pay-for-Play UX/DX: Pit-of-Success API & Keycloak Integration Surface

Auth complexity is hidden behind **one unified, progressive API** (0 boilerplate for 90% apps, full RFC power when opted into):

```goose
// LEVEL 0 (90% Default — 6 lines): Full OAuth 2.1 + OIDC BFF Pit-of-Success!
// Automatically enables: Discovery, PKCE S256, PAR (if supported), __Host-sid in GforkKV,
// Sec-Fetch-Site CSRF guard, Back-Channel Logout + CAEP -> instant HTTP & SSE kill!
#config
sealed struct AppAuthCfg {
    issuer:      SafeExternalUrl = "https://idp.example.com/realms/prod",
    client_id:   const u8[:]     = "conduit-bff",
    profile:     AuthProfile     = .OAuth21Bff,  // or .Fapi20 | .StatelessApi | .DeviceFlow | .WorkloadSpiffe
    idp_adapter: IdpAdapter      = .KeycloakOrg, // or .StandardOidc | .Zitadel | .Ory
}

// One line wires /auth/login, /auth/callback/<id>, /auth/logout, /auth/backchannel-logout, /auth/caep!
#auth::mount(cfg = AppAuthCfg, sessions = AppKV, viewer = Viewer)

// Handler CANNOT compile without verified identity; #policy enforces Z3-proved org isolation!
#web::post("/api/articles")
fn create_article(c: linear WebRes, v: VerifiedViewer, db: AppDB&, req: CreateArticleReq) {
    // v.org_id mapped cleanly from Keycloak 26 `organization` claim (or standard OIDC tenant claim)
    let id = db.exec(add_article, v, req) ? { c.status(403); return; };
    ...
}
```

### What Makes a Great Keycloak & External IdP Integration Surface (Pruned & Deduplicated)
- **Standard OIDC First (95% of surface)**: `/.well-known/openid-configuration`, `/jwks`, Auth Code + PKCE `S256`, PAR, DPoP, `private_key_jwt` / mTLS, Refresh Rotation, Back-Channel Logout (RFC 8966), SSF/CAEP receiver, Token Exchange (RFC 8693), Device Flow (RFC 8628).
- **Clean Pluggable `IdpAdapter` Trait (~40 LOC per IdP)**: Maps IdP-specific claim shapes into your domain `Viewer` struct (`KeycloakAdapter`: `realm_access.roles`, `resource_access.<client>.roles`, Keycloak 26 `organization` multi-tenant claim; `StandardOidcAdapter`: `sub`, `groups`, `acr`/`amr` step-up MFA).
- **Optional Out-of-Band Admin Provisioning (Explicitly Decoupled)**: Never mix runtime auth with Keycloak Admin REST APIs; emit read-only `goose query topology --format=json` (Stage 38B) consumed by real OpenTofu/Helm/Podman!
- **Machine / Agent Delegation (`packages/gfork_auth_ext/` — 10% Specialized Opt-In, Kept Out of `stdlib/`!)**:
  - **SPIFFE / SPIRE Workload Identity (`packages/gfork_auth_ext/spiffe.goose`)**: Authenticate services to Keycloak / peers via short-lived mTLS X.509-SVID or JWT-SVID — **zero static `client_secret`s anywhere**.
  - **Biscuit Capabilities (`packages/gfork_auth_ext/biscuit.goose`, ~300 LOC over Ed25519)**: Offline, zero-round-trip attenuated tokens for internal workers & AI agents (*"read-only on `orders/42` for 30s"*).
  - **Zanzibar / ReBAC (`packages/gfork_auth_ext/rebac.goose`, ~250 LOC over `GforkRecords`)**: Only when static `#policy` isn't expressive enough (nested folders, teams-of-teams sharing).
- **Provable Security Audit, GDPR Crypto-Shredding & 6 Ready-to-Use Proved Patterns (Stages 37B–37C)**:
  - **`checks::audit_coverage()` (~50 LOC in `stdlib/checks.goose`)**: Compile error if any mutating `#route`/`#reducer`/privileged op (DR restore, `_dlq` replay, key rotation) omits `@audit`/`audit::emit` or `#audit_exempt(reason = "...")`, or if any non-`#public` `#route` omits `VerifiedViewer`.
  - **GDPR Art. 17 Crypto-Shredding**: `holds_note<T, "pii">` blocks raw PII from `.Forever` `merkle_log` audit entries (storing keyed BLAKE3 pseudonyms + optional per-subject/tenant AEAD DEK with `(tenant_id, epoch, lsn, chunk_idx)` AAD → erasing the DEK O(1)-shreds PII while preserving 100% RFC 6962 MMR consistency forever!).
  - **6 Drop-In Proved Patterns** (0 new keywords, 3–10 lines each): (1) Zero-Trust BFF + `<1 ms` cluster-wide HTTP/SSE/Stream/Learner kill over VSR WAL, (2) Z3 Multi-Tenant `#policy` everywhere, (3) Tamper-Evident + GDPR-Safe Audit Trail (`merkle_log` + Ed25519 + `audit_coverage()`), (4) Signed Rollback-Proof S3 DR + AAD AEAD, (5) 3-Tier Constant-Time Secrets, (6) **Break-Glass Dual-Control (`linear ApprovalCap` + `sealed struct DualApproval invariant a.actor != b.actor && a.actor != requester`)**.
  - **Compliance Evidence Bundles (`tools/evidence_bundle.goose`)**: Exports an Ed25519-signed BLAKE3 bundle (`audit_coverage()`, `--audit --format=json`, `--audit-policy`, `merkle_log::SignedCheckpoint`, enriched in Phase 38 with `--verdict --claims`, `--spec-audit`, & `#doc` digests) while staying explicit that KMS custody, endpoint malware, physical side channels, and SOC2 human governance remain operational.

---

## 6. Complexity, TCB & Dependency Budget (`/ponytails` Audit)

| Component | Est. LOC | C / FFI TCB | Hot-Path Overhead |
| --- | ---: | --- | --- |
| **`packages/tls_crypto/`** (`dlopen` OpenSSL/AWS-LC: TLS 1.3 mem-BIO, `RS256`/`PS256`/`ES256`/`Ed25519`, `explicit_bzero` — OS CSPRNG reuses Stage 35A fail-closed `os::random_bytes`!) | ~280–330 | Quarantined, `--audit`-pinned | 0 ns when BFF warm; ~1–2 µs TLS record |
| **`stdlib/secret.goose`** (`sealed linear SecretBytes`, `SafeExternalUrl`, barrier-hardened `ct_eq`, zeroize) | ~90 | 0 | **0 bytes / 0 ns** |
| **`stdlib/oidc.goose`** (Focused 90% core: Discovery, lock-free JWKS, strict JWS, PKCE `S256`, PAR, `private_key_jwt`, RFC 9207 `iss`, Refresh Family, Back-Channel Logout, `KeycloakAdapter`) + `checks::audit_coverage()` & Evidence Bundle | ~790–940 | 0 (pure Goose) | **10–30 ns** (BFF `GforkKV`) / **15–40 ns** (cached API) |
| **Formal & Test Harness** (`oidc_bff_flow.tla`, VOPR `MockOidcIdp`, Keycloak 26 Podman fixture) | ~450 | 0 | 0 (test/CI only) |
| **Optional 10% Extensions (`packages/gfork_auth_ext/`)** (`dpop`/`caep`/`spiffe`/`biscuit`/`rebac`) | ~200–300 each | 0 | **0% when unused** |

**Synergy Bonus Beyond Auth**: `packages/tls_crypto/` (TLS 1.3 client + asymmetric crypto) immediately pays triple duty across **Stage 37A `stdlib/s3.goose` & `packages/gfork_cluster/s3_dr.goose` DR/CoW snapshots**, **ACME HTTPS**, and **authenticated remote Stage 36A BLAKE3 CAS sync**!

---

## 7. Core Primitive Bleed-Down & Mechanical-Sympathy Alignment

Aligned cleanly with **Stage 34A1 completion** (untouched) and **[gfork_mechanical_sympathy.md](../gfork_mechanical_sympathy.md)** Tiers A–C:

| Primitive | Target Stage | Layer & Cost | Direct Payoff Before & During Phase 37 |
| --- | --- | --- | --- |
| **`MonoNs` vs. `WallSec` + `Clock` seam** | **Stage 34A2** | `stdlib/time.goose` (~50 LOC Goose) | Compile error to mix wall clock (`exp`/`nbf`) with monotonic timers (VSR timeouts, VOPR `±60s` skew, `max_lag_ms`, JWKS/DPoP cooldowns). |
| **Transitive `holds_note<T, "name">`** | **Stage 34A2** | `src/type_queries.h` (~30 LOC C++) | Sibling of `holds_linear<T>`; blocks nested `#secret`/`#pii` leaks in `#config`, `json`, `format`, and `trace_ir` language-wide. |
| **Reusable `#align(128)` `std::AtomicSnap<T>`** | **Stage 34A2** | Over Tier A-Core `CachePadded<T>` (~0 extra LOC) | Exports `GforkCore`'s MVCC snapshot swap cleanly for `GforkKV`, `GforkRecords`, and Phase 37 `JwksSnapshot`. |
| **`merkle_log.goose` 1-line `Signer` seam** | **Stage 34A2** | `stdlib/merkle_log.goose` (~10 LOC) | Uses BLAKE3-HMAC/witness in 34A2; drops in Ed25519 via `packages/tls_crypto` in 37A with zero rewrite. |
| **Lock-Free `CachePadded` `SingleFlight` + 2-Gen `RollingSet`** | **Stage 34B** | Pure Goose (~100 LOC) | Powers `GforkKV` cache-stampede coalescing & Fourneau rate-limiting (34B/34C), Phase 36A build coalescing, and Phase 37 JWKS refresh + 60s DPoP `jti` replay detection. |
| **Tier C `@verify::shadow` + 3-Tier CT (`ct_cswap`, `checks::constant_time()`, `goose asm --ct=strict\|loop`, `dudect_t_stat`, opt-in `ct_sort`) + `defer`/`linear`/`?` + 1-line `sealed` newtypes** | **Stage 34B / 37A** | Pure Goose + ~200 LOC compiler/runtime polish | Hardens `packages/tls_crypto/` C shims, closes the AST-only CT gap with binary + silicon checks on `@constant_time` (`ct_eq`, `blake3::digest_eq`, `merkle_log::sig64_eq`, `SecretBytes`, `ct_sort`), and makes `SecretBytes`/`SafeExternalUrl`/`VerifiedViewer` 1-line ergonomic. |
