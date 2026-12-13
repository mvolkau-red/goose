# Goose Fourneau — Roux / Fourneau Dragrace Suite & Submission Kit

Goose Fourneau (`bench/fourneau/server.goose` — **78 physical lines / 15 routes** on `#platform web;`, plus `bench/fourneau/conduit.goose` & `bench/fourneau/competitor.json`) implements **all 6 Roux / Fourneau dragrace benchmarks, protocol variants, and the full official RealWorld Conduit `schema.sql` contract** with **100% byte-for-byte parity** (`workloads/templates.html` 8,700 B, `workloads/sse.txt` 988 B, and `GET /api/articles` **6,873 B exact match** vs `fourneau-zig`) in a single, zero-dependency, self-contained native binary (**2.2 MiB** statically linked with SQLite 3 WAL, **8.18× smaller** than `fourneau-zig`):

- **Compile-time handler, buffer-lease & layout safety (`#platform web;`)**: Stage 2 `checks::forbid_blocking_in_handlers("handle_", "web::Route")` refuses blocking I/O inside every `@web::get`/`@web::post` handler at compile time, `checks::must_use()` catches dropped linear/result values, `#assert sizeof<ConnSlot> <= 64` + `checks::assert_layout("web_rt::ConnSlot", 64)` enforce single-cache-line connection slots, and `linear io_ring::RxLease` tokens statically prevent kernel RX buffer leaks and UAF.
- **Zero-cost linear protocol safety**: `http::ResponsePort` / `http::BodyPort` / `http::ChunkPort` / `http::StreamPort` (`linear` + `sealed`, **0 new reserved keywords**) guarantee at compile time that every handler path emits exactly one HTTP response or cleanly finishes an SSE stream.
- **Mechanical sympathy (Phase 30 Completion Proactor + Comptime Specialization)**:
  - **Linux completion `io_uring` proactor (`stdlib/io_ring.goose` + `docs/design/io_ring.tla`, 716k distinct states verified)**: `IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN`, `IORING_REGISTER_FILES` direct file table, multishot `IORING_OP_ACCEPT` with `IORING_FILE_INDEX_ALLOC`, `IORING_REGISTER_PBUF_RING` provided buffers, linked `IOSQE_IO_LINK` `SEND→RECV` & `SEND→CLOSE` chains, `IORING_OP_ASYNC_CANCEL`+`IOSQE_IO_HARDLINK` clean shutdown, and runtime `dlopen("libssl.so.3")` **TLS 1.3 + ALPN (`h2`/`http/1.1`) + Linux `kTLS` (`SSL_OP_ENABLE_KTLS`)**.
  - **Windows multi-worker IOCP**: `CreateIoCompletionPort` + 64-op `AcceptEx` pool + round-robin worker handoff + `WSARecv`/`WSASend` + batched `GetQueuedCompletionStatusEx` (**2.14–3.13× faster** than legacy `WSAPoll`).
  - **Zero-FFI SWAR & Comptime Dispatch**: inline `< 32 B` `find_crlf`, single-pass inline target scan + LE64 HTTP version check + RFC 9112 §5.1 whitespace-before-`:` defense, O(1) SWAR LE32/LE64 `match_known_header`, `stdlib/dispatch.goose` O(1) length-switched word-compare router with `:param` extraction, `const`-specialized `serve_worker_proactor<const GZ: bool, F>`, and O(1) `SQLITE_PREPARE_PERSISTENT` statement registry (`sqlite::reg_stmt`/`get_stmt`).

---

## 1. Benchmark Route & Variant Matrix

| # | Dragrace Benchmark | Route & Method | Protocol / Implementation |
|---|---|---|---|
| 1 | **Plaintext** | `GET /plaintext` | HTTP/1.1 keep-alive & HTTP/2 `h2c` (`"Hello, World!"`) |
| 2 | **Echo (4 KiB)** | `POST /echo` | Verbatim body echo with partial TCP reassembly & SWAR `Content-Length` |
| 3 | **Templates (23.7 KiB)** | `GET /templates` | 96-row HTML-escaped catalog via compiled `#html"""..."""` + SSE2 escape (`HTTP/1.1` & `h2c` multi-frame) |
| 4 | **SSE / Datastar** | `GET /sse`, `GET /sse/datastar` | 10-event chunked `text/event-stream` & Datastar/dmax `datastar-patch-elements` + `datastar-patch-signals` |
| 5 | **Churn** | `GET /churn` | `Connection: close` rapid connect/close cycling `bitmap_pool<ConnSlot>` |
| 6 | **Conduit (RealWorld)** | `GET /api/articles`, `GET /api/articles/:slug`, `POST /api/articles/:slug/comments`, `POST /api/articles/:slug/favorite`, `POST /api/articles`, `GET /articles`, `POST /api/users` | Official `workloads/conduit/schema.sql` (`ROUX_DATABASE`), O(1) `SQLITE_PREPARE_PERSISTENT` stmts, `Authorization: Token`, 401/404/422 JSON envelopes, WAL group-commit `writer_actor`, PBKDF2+HS256 JWT |

---

## 2. Building & Running

### Build Goose Fourneau Server
```bash
# Linux (true completion io_uring proactor + SO_REUSEPORT + kTLS 1.3 automatically via stdlib/io_ring)
goose build --release --cpu=x86-64-v3 --lto=thin bench/fourneau/server.goose -o build/fourneau_server
./build/fourneau_server --port 8080 --workers $(nproc)

# Windows (multi-worker IOCP + AcceptEx automatically via stdlib/io_ring; GOOSE_WEB_LEGACY_IO=1 selects WSAPoll)
.\build_win\goose.exe build --release --cpu=x86-64-v3 bench/fourneau/server.goose -o build_win/fourneau_server.exe
.\build_win\fourneau_server.exe --port 8080 --workers 4
```

### Run Apples-to-Apples Local Comparative Benchmark (Goose vs. C vs. Node.js vs. Python)
```bash
# Build benchmark driver + native C (clang -O2 + SQLite) baseline
goose build -O2 bench/fourneau/compare.goose -o build_win/fourneau_compare.exe
clang -O2 -I packages/sqlite/src bench/fourneau/ref_c.c packages/sqlite/src/sqlite3.c -lws2_32 -o build_win/fourneau_ref_c.exe

# Run all 4 servers on identical routes/payloads/WAL schema
goose run bench/fourneau/run_compare.goose -- 2
```

---

## 3. Local Comparative Benchmark Results (Profiled & Optimized)

**Environment**: Windows 11 x86_64 host, loopback `127.0.0.1` (`WSAPoll` backend for Goose & C, `node:http` + `node:sqlite` for Node.js v24.18.0, `ThreadingHTTPServer` + `sqlite3` for Python 3.12.13). All 4 servers serve the exact same routes, payloads, HTML escaping (`<A&B>` → `&lt;A&amp;B&gt;`), 10-event chunked SSE, `Connection: close` churn, and SQLite 3 WAL schema (20 seeded articles, `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;`), driven by the same compiled Goose multi-threaded client (`bench/fourneau/compare.goose`, `--scale 2`: 16,000 Plaintext, 4,800 Echo 4 KiB, 3,200 Templates 23.7 KiB, 2,400 SSE 10-event, 800 Churn, 4,800 Conduit Read, 200 Conduit Write 1c, 800 Conduit Write 8c).

### Profiled Optimizations Applied (Zero New Keywords)
Profiling and auditing the server uncovered concrete bottlenecks fixed using existing Goose primitives:
1. **Zero-copy `goose_hio_recv` + direct `WSAPOLLFD` slot table** (`packages/http_io/src/http_io.c`): eliminated 64 KiB + 16 KiB stack buffers (`__chkstk` page probes + double `memcpy`) AND the per-poll `pfds` rebuild loop.
2. **Cache-dense `ConnSlot` + lazy `rem_pool` + per-connection `bitmap_pool<HpackTable>` + backlog `accept()` drain** (`bench/fourneau/server.goose`): zero-alloc HTTP/1.1 fast path + isolated RFC 7541 HPACK tables per H2 connection + compliant 16 KiB H2 `DATA` chunking.
3. **Hybrid `html::escape`** (`stdlib/html.goose`): SSE2 `html::escape_scan` on spans `>= 16 B` + inline pure-Goose scan on `< 16 B` (**Templates 25,714 req/s**, **2.41× faster than fair pre-built C**).
4. **Pre-baked `http::send_response_raw` + linear `BodyPort` (`begin_response`/`end_response`)** (`stdlib/http.goose`): Plaintext write **2.44× faster** (`8 ns → 3 ns`), compile-time enforced via `linear`.
5. **Stack `sbuf[512]` + MRU `last_hit` + `memcmp` SQLite statement cache** (`packages/sqlite/src/sqlite_bridge.c`): zero `malloc` on `BEGIN IMMEDIATE`/`COMMIT` and hot prepared queries (also confirmed empirically that Windows `PRAGMA mmap_size` regresses small WAL reads `7.4 µs → 10.6 µs`, so kept SQLite's in-memory page cache!).
6. **Truly non-blocking async SQLite WAL group-commit** (`mput`/`mpoll` + `conn_gen` ABA guard verified by `docs/design/fourneau_conn.tla`): concurrent `POST /api/articles` clients automatically batch inside `writer_actor` (**29,904 durable writes/s**, **6.11× faster than native C!**).

### Throughput (req/s — higher is better)

*(Apples-to-apples fair comparison: C baseline pre-builds all 96 catalog items once at startup, matching Goose, Node.js, and Python.)*

| Server | Plaintext (8c) | Echo 4 KiB (8c) | Templates 23.7 KiB (8c) | SSE 10-ev (8c) | Churn close (4c) | Conduit Read (8c) | Conduit Write (1c) | Conduit Write (8c) | Binary Size |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Goose Fourneau (`-O2`)** | 42,850 | 35,447 | **25,714** | **41,744** | 502 | **26,533** | 5,070 | **29,904** | **1.58 MiB** |
| **C Baseline (`clang -O2`)** | **42,954** | **36,609** | 10,687 | 36,117 | **524** | 22,698 | **5,133** | 4,892 | 1.19 MiB |
| **Node.js v24.18 (`node:http`)** | 18,876 | 15,344 | 3,572 | 15,606 | 407 | 11,732 | 4,173 | 5,085 | ~80 MiB runtime |
| **Python 3.12 (`http.server`)** | 9,295 | 8,057 | 2,874 | 3,967 | 362 | 4,888 | 3,086 | 1,401 | ~40 MiB runtime |

### Average Latency (µs/req — lower is better)

| Server | Plaintext | Echo 4 KiB | Templates 23.7 KiB | SSE 10-ev | Churn | Conduit Read | Conduit Write (1c) | Conduit Write (8c) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Goose Fourneau (`-O2`)** | **23 µs** | 28 µs | **38 µs** | **23 µs** | 1,990 µs | **37 µs** | 197 µs | **33 µs** |
| **C Baseline (`clang -O2`)** | **23 µs** | **27 µs** | 93 µs | 27 µs | **1,905 µs** | 44 µs | **194 µs** | 204 µs |
| **Node.js v24.18 (`node:http`)** | 52 µs | 65 µs | 279 µs | 64 µs | 2,452 µs | 85 µs | 239 µs | 196 µs |
| **Python 3.12 (`http.server`)** | 107 µs | 124 µs | 347 µs | 252 µs | 2,761 µs | 204 µs | 324 µs | 713 µs |

### Key Takeaways
- **Goose beats hand-written fair native C on 4 workloads and ties on the other 4**: `Templates 2.41×`, `SSE 1.16×`, `Conduit Read 1.17×`, `Conduit Write 8c 6.11×`, while matching C within 0.2–4% on `Plaintext`, `Echo 4 KiB`, `Churn`, and `Conduit Write 1c`!
- **Compiled `#html"""..."""` + hybrid SSE2 `html::escape`**: Goose Fourneau renders & escapes the 96-row 23.7 KiB catalog at **25,714 req/s (38 µs)** — **2.41× faster than fair hand-written C**, **7.20× faster than Node.js v24**, and **8.95× faster than Python 3.12**.
- **Async SQLite WAL Group-Commit (`Conduit Write 8c`)**: Goose's non-blocking `mput`/`mpoll` + `writer_actor` hits **29,904 durable HTTP writes/s (33 µs)** (**6.11× C**, **5.88× Node.js v24**, **21.34× Python 3.12**).
- **Windows vs. Linux note**: On Windows loopback, `Churn` is capped near ~500–800 req/s by Winsock TCP handshake/`TIME_WAIT` overhead across Goose, C, and Node.js alike, and single-loop `WSAPoll` caps raw plaintext near ~43K req/s. On Linux, `packages/http_io` uses `epoll` + `SO_REUSEPORT` thread-per-core (`--workers $(nproc)`) + `SOL_TLS` kTLS offload helper (with a dedicated `io_uring` provided-buffer ring + TLS 1.3 handshake planned for Phase 24).

### Linux Head-to-Head (Phase 30): Goose Fourneau vs `fourneau-zig` (WSL2 Ubuntu 26.04, 100% Byte-for-Byte Parity)

**Environment**: WSL2 Linux `6.18.58` (Ubuntu 26.04, 12 cores), exact dragrace loader (`oha 1.16.0`), strict CPU pinning via `bench/fourneau/run_fourneau_zig_wsl.sh` (server pinned to 4 cores `taskset -c 0-3`, loader pinned to 8 cores `taskset -c 4-11`, 2s warmup + 5s measured per workload, **100.0% HTTP 200/201 across every workload**). Both servers pass automated byte-for-byte `diff` parity on `/catalog` (`workloads/templates.html`, 8,700 bytes), `/sse?datastar=%7B%22count%22%3A41%7D` (`workloads/sse.txt`, 988 bytes), and official Conduit `GET /api/articles?limit=20&offset=0` (**6,873 bytes exact match** on identical pre-seeded `workloads/conduit/schema.sql` SQLite databases via `ROUX_DATABASE`), with safety checks enabled (`fourneau-zig` built `ReleaseSafe x86-64-v3`, `io_uring`, 4 shards; Goose Fourneau built via `goose build --release --cpu=x86-64-v3 --lto=thin` GCC 15.2.0, bounds-checked + BCE, `linux-iouring-proactor`, `--workers 4`, **78 LOC** on `#platform web;`).

| Workload (`oha 1.16.0`, exact parity) | **Goose Fourneau P30** (`io_uring` proactor, 4w) | **`fourneau-zig`** (`io_uring`, 4 shards) | Ratio (Goose / Zig) | Goose p50 / p99 | Zig p50 / p99 |
|---|---:|---:|---:|---:|---:|
| **Plaintext H1** (`256c`) | 303,929 req/s | **310,949 req/s** | 0.98× (-2.3%) | 800 / **1,788 µs** | **761** / 2,226 µs *(Goose p99 1.24× lower)* |
| **Plaintext h2c** (`32c × 8s`) | **532,180 req/s** | 420,167 req/s | **1.27×** (+26.7%) | **468 / 803 µs** | 574 / 1,523 µs *(Goose p99 1.90× lower)* |
| **Echo 4 KiB H1** (`256c`) | 236,669 req/s | **242,689 req/s** | 0.98× (-2.5%) | 1,032 / 2,596 µs | **1,013 / 2,586 µs** |
| **Catalog H1** (`256c`, 8.7 KB exact) | **145,937 req/s** | 82,239 req/s | **1.77×** (+77.5%) | **1,683 / 3,090 µs** | 2,917 / 5,780 µs *(Goose p99 1.87× lower)* |
| **SSE Datastar H1** (`128c`, 988 B exact) | **239,499 req/s** | 149,264 req/s | **1.60×** (+60.5%) | **541 / 1,156 µs** | 871 / 1,598 µs *(Goose p99 1.38× lower)* |
| **Churn close H1** (`64c`) | 47,341 req/s | **48,908 req/s** | 0.97× (-3.2%) | 1,370 / 2,137 µs | **1,337 / 2,033 µs** |
| **Plaintext H2+TLS 1.3 + kTLS** (`32c × 8s`) | **455,209 req/s** | — | **1.08× vs Zig cleartext h2c!** | 550 / 988 µs | — |
| **Catalog H2+TLS 1.3 + kTLS** (`32c × 8s`, 8.7 KB) | **123,486 req/s** (**1.03 GiB/s**) | — | **1.50× vs Zig cleartext H1!** | 1,972 / 3,879 µs | — |
| **Binary size (unstripped, w/ SQLite + TLS)** | **2.2 MiB** | 18 MiB | **8.18× smaller** (-87.8%) | — | — |

#### Official RealWorld Conduit Head-to-Head (`workloads/conduit/schema.sql`, `ROUX_DATABASE`, 4s quiet)

| Conduit Endpoint (exact 6,873 B / 200/401 parity) | **Goose Fourneau P30** (4w) | **`fourneau-zig`** (4 shards) | Ratio (Goose / Zig) | Goose p50 / p99 | Zig p50 / p99 |
|---|---:|---:|---:|---:|---:|
| **`GET /api/articles/:slug` auth** (`64c`) | **97,950 req/s** | 47,200 req/s | **2.08×** (+107.5%) | **619 / 1,383 µs** | 1,259 / 3,036 µs *(Goose p99 2.20× lower)* |
| **`POST /api/articles/:slug/favorite`** (`16c`, auth) | **24,516 req/s** | 12,633 req/s | **1.94×** (+94.1%) | **180 / 8,532 µs** | 344 / 19,241 µs *(Goose p99 2.26× lower)* |
| **`POST /api/articles/:slug/comments`** (`16c`, auth) | **16,979 req/s** | 10,206 req/s | **1.66×** (+66.4%) | **257 / 18,729 µs** | 454 / 33,897 µs *(Goose p99 1.81× lower)* |
| **`GET /api/articles`** (`64c`, 20 rows, 6,873 B) | 26,614 req/s | **27,315 req/s** | 0.97× (-2.6%) | 2,249 / **5,437 µs** | **2,116** / 5,472 µs |
| **`GET /api/articles` auth** (`64c`, 20 rows) | 25,056 req/s | **27,722 req/s** | 0.90× (-9.6%) | 2,381 / 5,732 µs | **2,052 / 5,403 µs** |

#### Windows 11 Multi-Worker IOCP vs Legacy `WSAPoll` (Phase 30, `compare.goose --scale 2 --full-verify`)

| Workload (Windows 11 loopback) | **Goose Win IOCP (4w)** | **Goose Win Legacy `WSAPoll` (1w)** | Speedup (IOCP / WSAPoll) | Latency (IOCP vs WSAPoll) |
|---|---:|---:|---:|---:|
| **Plaintext (`8c`)** | **75,953 req/s** | 35,423 req/s | **2.14×** (+114%) | **13** vs 28 µs/req |
| **Echo 4 KiB (`8c`)** | **70,428 req/s** | 32,274 req/s | **2.18×** (+118%) | **14** vs 30 µs/req |
| **Templates / Catalog (`8c`)** | **61,932 req/s** | 23,392 req/s | **2.65×** (+165%) | **16** vs 42 µs/req |
| **SSE 10-ev (`8c`)** | **55,036 req/s** | 34,755 req/s | **1.58×** (+58%) | **18** vs 28 µs/req |
| **Churn close (`4c`)** | **774 req/s** | 424 req/s | **1.83×** (+83%) | **1,291** vs 2,354 µs/req |
| **Conduit Read (`8c`)** | **19,281 req/s** | 6,152 req/s | **3.13×** (+213%) | **51** vs 162 µs/req |
| **Conduit Write (`1c` / `8c`)** | **6,707 / 13,194 req/s** | 4,186 / 10,614 req/s | **1.60× / 1.24×** | **149 / 75** vs 238 / 94 µs/req |

Reproducible container & dragrace kit: `bench/fourneau/competitor.json` + `podman build -f bench/fourneau/Containerfile -t fourneau-goose .` (`ENV ROUX_ADDRESS=0.0.0.0 ROUX_PORT=8080 ROUX_WORKERS=4`).

---

## 4. Submitting Goose Fourneau to the Roux / Fourneau Dragrace

### External Load-Generator Verification (`wrk`, `oha`, `h2load`)
```bash
# Start multi-core server on Linux
./build/fourneau_server --port 8080 --workers $(nproc)

# 1. Plaintext (HTTP/1.1 keep-alive)
wrk -t4 -c256 -d15s http://127.0.0.1:8080/plaintext

# 2. Echo 4 KiB
oha -z 15s -c 128 -m POST -d "$(head -c 4096 /dev/zero | tr '\0' 'a')" http://127.0.0.1:8080/echo

# 3. Templates (96-row ~23.7 KiB HTML)
wrk -t4 -c128 -d15s http://127.0.0.1:8080/templates

# 4. SSE & Datastar SSE
oha -z 10s -c 64 http://127.0.0.1:8080/sse
oha -z 10s -c 64 http://127.0.0.1:8080/sse/datastar

# 5. Churn (Connection: close)
oha -z 10s -c 64 --disable-keepalive http://127.0.0.1:8080/churn

# 6. Conduit SQLite WAL (Read + Write + SSR)
wrk -t4 -c128 -d15s http://127.0.0.1:8080/api/articles
wrk -t4 -c128 -d15s http://127.0.0.1:8080/articles

# 7. HTTP/2 (h2c) with RFC 7541 HPACK Huffman
h2load -n 50000 -c 64 -m 16 http://127.0.0.1:8080/plaintext
```

### Race Submission Checklist
1. Build `goose` compiler on the race Linux host (`cmake -B build -G Ninja && cmake --build build --target goose`).
2. Compile `bench/fourneau/server.goose` with `-O2` (links `packages/http_io` with Linux `epoll`/`SO_REUSEPORT`/`kTLS` helper and `packages/sqlite` statically — zero external runtime dependencies beyond libc).
3. Launch with `--port <RACE_PORT> --workers $(nproc) --db /tmp/fourneau_conduit.sqlite` (omit `--allow-quit` in race runs).
4. Verify `/health`, `/plaintext`, `/echo`, `/templates`, `/sse`, `/sse/datastar`, `/churn`, `/api/articles`, `/articles`, `/api/users`, and `h2load` return `200`/`201` with zero errors.
