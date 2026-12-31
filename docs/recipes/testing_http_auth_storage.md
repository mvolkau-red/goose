# Testing HTTP, Auth & Storage in Gfork (Zero-Container 7-Layer Playbook)

Gfork ships a complete, offline, deterministic testing stack where **95% of your inner loop runs in `<50 ms` with zero containers** (no Postgres, Redis, MinIO, Keycloak, WireMock, or Dockerized Selenium), while the final **5% verifies real metal** (loopback `127.0.0.1:0` TCP/TLS 1.3/kTLS, `O_DIRECT` + `SIGKILL`, and single-binary native CDP browser E2E).

---

## 1. The 7-Layer Testing Pyramid

| Layer | Typical Time | Primitive | Replaces |
| :--- | :---: | :--- | :--- |
| **L0 — Compile-Time Proofs** | `0 ms` | `linear` (`WebRes`, `DualApproval`), `sealed struct invariant`, Z3 `requires`/`ensures`, `#policy` non-interference, `effects<F>()`, `#secret` taint | Runtime null/auth/leak guards |
| **L1 — Unit & Algebraic Laws** | `<5 ms` | `goose test`, `#platform test` / `#platform web`, `@law::*` + `derive::arb_any<T>` | Unit runners & property test deps |
| **L2 — Socket-Free HTTP, H2 & Real-Crypto Auth** | `<10 ms` | `web_rt::TestClient` / `test_call_ctx` (`H1` + `H2`), `oidc::TestIdp` (Ed25519/ES256 through unmodified `verify_jwt`), `http_client::request_with_transport_cb` on `time::SimClock` | WireMock, Keycloak/Dex containers, auth-bypass mocks |
| **L3 — Deterministic Storage & Concurrency DST** | `<50 ms` | `gfork_kv::kv_check_all_crash_boundaries`, `SimBlockDev`, `SimS3`, `SimPosixFs`, `sqlite(":memory:")`, `dual_vopr::run_dual_vopr_with<SimEnv>`, `linearize` (Porcupine), `elle` (Adya DSG) | Postgres/Redis/MinIO testcontainers |
| **L4 — Unified Trace ↔ TLA+ & Living Specs** | `<1 s` | `@spec::scenario`, `spec::scenario_observe<S>` → `goose tla trace`, `spec::scenario_examples<Row>`, `doc_serve` OKLCH HTML reports, `goose tla review` / `studio --trace` | Gherkin `.feature` regex glue + separate spec drift |
| **L5 — Live Metal (`127.0.0.1:0` & `SIGKILL`)** | `1–5 s` | `web_rt::serve_worker_proactor(..., ready_port_tid)` + `wait_live_server_ready` + `stop_live_server`, `dual_vopr::run_dual_vopr_with<RealOsEnv>` (`SIGKILL`), `DirectIoRing` `O_DIRECT` | Flaky `pick_free_port()` & Docker Compose |
| **L6 — Native Browser E2E & A11y** | `0.5–3 s` | `examples/goose_wright/` (native CDP v1.3 over Blink/Lightpanda + Merkle-ARIA + APCA-W3 `visual_vopr`) | Node + Playwright/Selenium Grid |

---

## 2. Principle Recipes (Runnable & CI-Verified)

### 2.1 Socket-Free HTTP/1.1 & HTTP/2 + Real-Crypto OIDC (`L2`)

Never add `disable_jwt_verify` backdoors. Mint real Ed25519/ES256 tokens with `oidc::TestIdp` and verify them through unmodified `oidc::verify_bearer_viewer` (which rejects tampered signatures, expired clocks, wrong audiences, and sender-constrained `cnf.jkt`/`cnf.x5t#S256` tokens over plain Bearer):

```goose
import std, time, http, web_rt, oidc;

fn auth_api(c: web_rt::Ctx&, jwks: const oidc::JwksSnapshot&, now_s: i64) {
    let port = http::open_response(c.conn_fd);
    let auth = web_rt::req_header(c, "authorization");
    let v, ok = oidc::verify_bearer_viewer(
        auth, jwks, "https://idp.test", "orders-api", time::wall_from_sec(now_s));
    if !ok {
        web_rt::send_bytes(c, port, c.wbuf, 401, "text/plain", "unauthorized");
        return;
    }
    web_rt::send_bytes(c, port, c.wbuf, 200, "text/plain", oidc::viewer_sub(v));
}

fn main() {
    let now_s: i64 = 1735000000;
    var idp = oidc::TestIdp {};
    assert(oidc::test_idp_new(idp, "https://idp.test", "k1"));
    defer oidc::test_idp_zeroize(idp);

    var jwt: u8[>..] = [];
    assert(oidc::test_idp_mint_jwt(idp, "alice", "orders-api", now_s, jwt));

    var tc = web_rt::TestClient {};
    web_rt::test_client_init(tc, "orders.local", true); // HTTP/2 in-process (0 sockets!)
    var res = web_rt::TestRes {};

    // Unauthenticated fails closed (401)
    assert(web_rt::test_call(tc, "GET", "/me", res) { c => auth_api(c, idp.jwks, now_s); });
    assert(res.status == 401);

    // Real Ed25519 JWT succeeds (200)
    web_rt::test_client_set_bearer(tc, jwt[..]);
    assert(web_rt::test_call(tc, "GET", "/me", res) { c => auth_api(c, idp.jwks, now_s); });
    assert(res.status == 200 && res.body[..] == "alice");
    print("L2 HTTP/2 + real-crypto OIDC PASS");
}
```

### 2.2 Zero-WireMock Outbound HTTP & Deterministic `SimClock` Circuit Breaker (`L2`)

Test outbound webhooks, JWKS fetches, redirects, SSRF/downgrade blocks, and circuit-breaker recovery with `0` sockets and `0` wall sleeps:

```goose
import std, time, http_client;

fn main() {
    let opts = http_client::RequestOpts { allow_local: true, max_redirects: 2, .. };
    let no_hdrs: http_client::Header[0] = [];
    var resp = http_client::Response {};
    var sc = time::sim_clock_init(1000 * time::NS_PER_MS, 1735000000);
    var cb = http_client::CircuitBreaker { fail_threshold: 2, cooldown_ms: 5000, .. };

    // 2 upstream 503s open the circuit breaker
    for _ in 0..2 {
        let _ = http_client::request_with_transport_cb(
            cb, time::clock_mono(sc), "GET", "https://svc.test/x", no_hdrs[..], "", opts, resp)
            { _m, _u, _hs, _b, r => r.ok = true; r.status = 503; };
    }
    // Fails fast while OPEN; advance SimClock 6s (0ms real sleep) -> recovers
    assert(!http_client::request_with_transport_cb(
        cb, time::clock_mono(sc), "GET", "https://svc.test/x", no_hdrs[..], "", opts, resp)
        { _m, _u, _hs, _b, r => r.ok = true; r.status = 200; });
    time::sim_clock_advance_ms(sc, 6000);
    for _ in 0..2 {
        assert(http_client::request_with_transport_cb(
            cb, time::clock_mono(sc), "GET", "https://svc.test/x", no_hdrs[..], "", opts, resp)
            { _m, _u, _hs, _b, r => r.ok = true; r.status = 200; r.body.append("ok"); });
    }
    assert(cb.state == http_client::CbState.Closed);
    print("L2 SimClock CircuitBreaker PASS");
}
```

### 2.3 Exhaustive 4-Mode Storage Crash Boundaries (`L3`)

Record every write/fsync after `kv_open_sim` and verify recovery at **every** crash boundary (before-write, torn-prefix, torn-suffix, reorder-latest) in milliseconds:

```goose
import std, sim, storage_sim, gfork_core, gfork_kv;

fn main() {
    var s = sim::Sim {}; sim::init_seed(s, 7, 10000);
    var dev = storage_sim::SimBlockDev {};
    var kv = gfork_kv::GforkKV {}; var core = gfork_core::GforkCore {};
    let cfg = gfork_kv::KvConfig { ordered: true, .. };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, cfg));

    storage_sim::sim_dev_begin_record(dev);
    let _, ok1 = gfork_kv::kv_put(kv, core, dev, s, "acct:1", "100");
    let _, ok2 = gfork_kv::kv_put(kv, core, dev, s, "acct:2", "200");
    assert(ok1 && ok2);
    storage_sim::sim_dev_end_record(dev);

    // Every single torn-write / reorder crash boundary MUST recover cleanly with atomic values!
    let rep = gfork_kv::kv_check_all_crash_boundaries(dev, cfg) { rkv, rcore, rdev, rs =>
        var v1: u8[>..] = []; var v2: u8[>..] = [];
        let f1, g1 = gfork_kv::kv_get(rkv, rcore, rdev, rs, "acct:1", v1);
        let f2, g2 = gfork_kv::kv_get(rkv, rcore, rdev, rs, "acct:2", v2);
        let ok_v1 = !f1 || v1[..] == "100";
        let ok_v2 = !f2 || (f1 && v2[..] == "200"); // monotonic prefix: acct:2 never exists without acct:1!
        g1 && g2 && ok_v1 && ok_v2
    };
    assert(rep.ok && rep.total_checked > 0);
    print("L3 4-mode crash boundaries PASS");
}
```

### 2.4 Unified `scenario_observe<S>` ↔ `goose tla trace` & Typed BDD Outlines (`L4`)

One statically typed `@spec::scenario` run emits a single `gfork.trace.v1` JSONL stream that feeds **all three** consumers: `doc_serve` OKLCH living HTML, `goose tla studio --trace` swimlanes, and formal `goose tla trace` validation against your `.tla` model:

```goose
import std, spec;

struct CounterState { x: i64 = 0 }
struct RbacRow { role: const u8[:], can_write: bool }

fn main() {
    var ctx = spec::ScenarioCtx {};
    spec::scenario_begin(ctx, "counter_and_rbac", spec::ScenarioTier.Sim, 1);

    // Initial state (empty tla_action -> omitted "_action", matches TLA+ Init)
    spec::scenario_observe(ctx, "svc", "", "", CounterState { x: 0 }, "init");
    // Step transition (emits "_action":"Inc" + "x":1 flat alongside swimlane actor/peer)
    spec::scenario_observe(ctx, "client", "svc", "Inc", CounterState { x: 1 });

    // Typed BDD Scenario Outline — compile-time checked, 0 regex / .feature glue!
    let rows: RbacRow[2] = [
        RbacRow { role: "admin", can_write: true },
        RbacRow { role: "viewer", can_write: false },
    ];
    spec::scenario_examples(ctx, rows[..], "rbac") { c, r =>
        let allowed = (r.role == "admin");
        let _ = spec::scenario_always(c, "rbac_exact", allowed == r.can_write);
    };

    var jsonl: u8[>..] = [];
    spec::scenario_emit_jsonl(ctx, jsonl);
    assert(spec::scenario_ok(ctx) && find_bytes(jsonl[..], "\"_action\":\"Inc\"") >= 0);
    print("L4 scenario_observe + scenario_examples PASS");
}
```

### 2.5 Race-Free Live Server (`127.0.0.1:0`) & Generic Dual-Mode VOPR (`L5`)

Never use TOCTOU-racy `pick_free_port()`. Bind port `0`, pass `ready_port_tid = -1` (main thread) into `web_rt::serve_worker_proactor`, await `web_rt::wait_live_server_ready(5000)`, and shut down cleanly via `web_rt::stop_live_server(ready)`:

<!-- fragment -->
```goose
thread_fn live_srv(ready_tid: i64) {
    web_rt::serve_worker_proactor<false>(
        0, -1, "127.0.0.1", 0, -1, "", false, false, 0, 10, 0, 32,
        "", "", "", [], false, false, 1, ready_tid) { c => __web_dispatch(c); };
}

let t = thread_spawn(live_srv, -1);
let ready, ok = web_rt::wait_live_server_ready(5000);
assert(ok && ready.port > 0);
// ... drive http://127.0.0.1:<ready.port> with http_client or GooseWright CDP ...
web_rt::stop_live_server(ready);
thread_wait(t);
```

Run the **exact same** storage/consensus workload on `dual_vopr::SimEnv` (in-memory, `<5 ms`) and `dual_vopr::RealOsEnv` (kernel TCP + `SIGKILL`) via `dual_vopr::run_dual_vopr_with<Env, StepFn>`.

---

## 3. BDD / Gherkin vs. `@spec::scenario`

Gfork intentionally does **not** ship a Gherkin `.feature` parser or regex step-definition layer. Instead, `@spec::scenario` + `spec::scenario_examples<Row>` + `doc_serve` strictly subsumes BDD:

| Concern | Gherkin `.feature` + Regex | Gfork `@spec::scenario` + `doc_serve` |
| :--- | :--- | :--- |
| Refactoring safety | Fragile regex strings silently rot | 100% statically typed Goose (`Row` structs, real handlers) |
| Token & maintenance cost | `2×` duplication (`.feature` + step glue) | Single source of truth (`@spec::scenario` -> `spec.md` + OKLCH HTML) |
| Chaos, liveness & proofs | None | Multi-seed Antithesis `always`/`sometimes`, Reynard `cause_lsn`, `goose tla trace`, CAS `gfork.receipt.v1` |
| Stakeholder readability | Plain text | Zero-JS OKLCH HTML tables, `PASS`/`FAIL`/`sometimes` pills, & Mermaid diagrams (`tools/doc_serve.goose`) |

---

## 4. Containerless (95%) vs. Real-Metal (5%) vs. Containers

- **95% Inner Loop (Zero Containers, `<50 ms`, Offline, Identical Win11/WSL2/macOS/Linux)**:
  - DB / KV / Streams / Search / Ledger: `GforkKV` (`SimBlockDev`), `sqlite(":memory:")`, `GforkStream`, `GforkSearch`.
  - Object Storage: `storage_sim::SimS3` (ETag, `412` CAS, `AmbiguousPut`, stale LIST, WORM lock).
  - Auth / OIDC / DPoP / BFF: `oidc::TestIdp` + unmodified `verify_jwt` / `verify_dpop_bound_access_token` / `handle_backchannel_logout`.
  - Inbound & Outbound HTTP: `web_rt::test_call_ctx` (`H1` + `H2`) & `http_client::request_with_transport_cb` (`time::SimClock`).
- **5% Real Metal (Still Zero Docker for Gfork's Stack, `1–5 s`)**:
  - `127.0.0.1:0` `io_ring` TCP/TLS 1.3/kTLS/mTLS (`wait_live_server_ready` / `stop_live_server`), `DirectIoRing` `O_DIRECT` + `proc::kill` `SIGKILL` (`dual_vopr::RealOsEnv`), and `examples/goose_wright/` native CDP browser E2E.
- **When to Use Containers**: Only for clean-room Linux release packaging or external third-party wire-protocol parity benchmarks (external Keycloak, MinIO, Postgres, Valkey, DuckDB).

---

## 5. Reference Examples in This Repo

- [`examples/live_auction.goose`](../../examples/live_auction.goose) — `#sm::machine` + `#web::post`/`#web::sse` driven via `web_rt::test_call` + real-crypto `oidc::TestIdp` + `GforkKV` crash recovery.
- [`examples/demo5_verifiable_immu_ledger.goose`](../../examples/demo5_verifiable_immu_ledger.goose) — `OP_IMMU_SET` verified across **all** 4-mode `gfork_kv::kv_check_all_crash_boundaries` crash points.
- [`examples/cluster_recipes/03_flight_connect_webhook.goose`](../../examples/cluster_recipes/03_flight_connect_webhook.goose) — Connect-JSON + HMAC webhook ACL tested over H1 & H2 via `web_rt::test_call_ctx` + `spec::scenario_observe`.
- [`examples/demo9_polyglot_zero_trust_gateway.goose`](../../examples/demo9_polyglot_zero_trust_gateway.goose) — `oidc::TestIdp` DPoP + BFF + mTLS + DualApproval end-to-end.
