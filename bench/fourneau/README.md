# Goose Fourneau — Roux / Fourneau Dragrace Suite & Submission Kit

Goose Fourneau (`bench/fourneau/server.goose`) implements **all 6 Roux / Fourneau dragrace benchmarks and protocol variants** in a single, zero-dependency, self-contained native binary (**1.58 MiB** statically linked with SQLite 3 WAL):

- **Compile-time handler safety**: `#check #run checks::forbid_blocking_in_handlers("handle_")` refuses blocking I/O inside HTTP handlers at compile time.
- **Zero-cost linear protocol safety**: `http::ResponsePort` / `http::StreamPort` (`linear` + `sealed`, **0 new reserved keywords**) guarantee at compile time that every handler path emits exactly one HTTP response or cleanly finishes an SSE stream.
- **Mechanical sympathy**:
  - SWAR `http::parse_request` (`ascii_lower8`, `parse_eight_digits`, 4-byte method dispatch, `soa struct ReqHeader` 12 B/header; **5.40M req/s** in-process parse rate).
  - Compiled streaming `#html"""..."""` templates with SSE2 `html::escape_scan` (zero runtime template VM, zero intermediate string allocations).
  - Full **RFC 7541 Appendix B Canonical HPACK Huffman** HTTP/2 (`h2c`) codec + 9-byte batched `h2_write_frame`.
  - 2-level 64-way `slot_pool::bitmap_pool<ConnSlot>` (1.016 bits/slot, lowest-slot `ctz` reuse) for zero-allocation connection churn.
  - SQLite 3 `STRICT` WAL with `ReadCap` lock-free concurrent readers and a single `writer_actor` group-commit thread.

---

## 1. Benchmark Route & Variant Matrix

| # | Dragrace Benchmark | Route & Method | Protocol / Implementation |
|---|---|---|---|
| 1 | **Plaintext** | `GET /plaintext` | HTTP/1.1 keep-alive & HTTP/2 `h2c` (`"Hello, World!"`) |
| 2 | **Echo (4 KiB)** | `POST /echo` | Verbatim body echo with partial TCP reassembly & SWAR `Content-Length` |
| 3 | **Templates (23.7 KiB)** | `GET /templates` | 96-row HTML-escaped catalog via compiled `#html"""..."""` + SSE2 escape (`HTTP/1.1` & `h2c` multi-frame) |
| 4 | **SSE / Datastar** | `GET /sse`, `GET /sse/datastar` | 10-event chunked `text/event-stream` & Datastar/dmax `datastar-patch-elements` + `datastar-patch-signals` |
| 5 | **Churn** | `GET /churn` | `Connection: close` rapid connect/close cycling `bitmap_pool<ConnSlot>` |
| 6 | **Conduit (RealWorld)** | `GET /api/articles`, `POST /api/articles`, `GET /articles`, `POST /api/users` | SQLite WAL `ReadCap` JSON/SSR, WAL group-commit `writer_actor`, salted password hash + HS256 JWT |

---

## 2. Building & Running

### Build Goose Fourneau Server
```bash
# Linux (uses epoll + SO_REUSEPORT + kTLS 1.3 helper automatically via packages/http_io)
goose build -O2 bench/fourneau/server.goose -o build/fourneau_server
./build/fourneau_server --port 8080 --workers $(nproc)

# Windows (uses WSAPoll automatically via packages/http_io)
.\build_win\goose.exe build -O2 bench/fourneau/server.goose -o build_win/fourneau_server.exe
.\build_win\fourneau_server.exe --port 8080 --workers 1
```

### Run Apples-to-Apples Local Comparative Benchmark (Goose vs. C vs. Node.js vs. Python)
```bash
# Build benchmark driver + native C (clang -O2 + SQLite) baseline
goose build -O2 bench/fourneau/compare.goose -o build_win/fourneau_compare.exe
clang -O2 -I packages/sqlite/src bench/fourneau/ref_c.c packages/sqlite/src/sqlite3.c -lws2_32 -o build_win/fourneau_ref_c.exe

# Run all 4 servers on identical routes/payloads/WAL schema
python bench/fourneau/run_compare.py 2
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

### Linux Head-to-Head Baseline: Goose Fourneau vs `fourneau-zig` (WSL2 Ubuntu 26.04)

**Environment**: WSL2 Linux `6.18.58` (Ubuntu 26.04, 12 cores), exact dragrace loader (`oha 1.16.0`), strict CPU pinning via `bench/fourneau/run_fourneau_zig_wsl.sh` (server pinned to 4 cores `taskset -c 0-3`, loader pinned to 8 cores `taskset -c 4-11`, 2s warmup + 5s measured per workload, 100.0% HTTP 200 across all runs). Both servers run with safety checks enabled: `fourneau-zig` built via its official dragrace `zig build` (`ReleaseSafe`, `x86-64-v3+aes+pclmul`, `io_uring`, 4 shards via `sched_getaffinity`), Goose Fourneau built via `goose build -O2` (GCC 15.2.0 default target, bounds-checked + BCE, `epoll` + `SO_REUSEPORT`, `--workers 4`).

| Workload (`oha 1.16.0`) | **Goose Fourneau** (`epoll`, 4w) | **`fourneau-zig`** (`io_uring`, 4 shards) | Ratio (Goose / Zig) | Goose p50 / p99 | Zig p50 / p99 |
|---|---:|---:|---:|---:|---:|
| **Plaintext H1** (`256c`) | **316,324 req/s** | 276,298 req/s | **1.14×** | **812 / 1,521 µs** | 816 / 3,269 µs |
| **Plaintext h2c** (`32c × 8s`) | **508,144 req/s** | 428,856 req/s | **1.18×** | **481 / 866 µs** | 575 / 1,346 µs |
| **Echo 4 KiB H1** (`256c`) | **257,715 req/s** | 213,576 req/s | **1.21×** | **966 / 1,990 µs** | 1,117 / 3,233 µs |
| **Templates H1** (`256c`)* | **85,624 req/s** | 73,612 req/s | **1.16×** | **2,883 / 6,152 µs** | 3,263 / 6,107 µs |
| **SSE Datastar H1** (`128c`)** | 147,939 req/s | **154,905 req/s** | 0.96× | 904 / **1,288 µs** | **857** / 1,335 µs |
| **Churn close H1** (`64c`) | **49,760 req/s** | 48,673 req/s | **1.02×** | **1,313 / 2,102 µs** | 1,331 / 2,218 µs |
| **Post-bench RSS** | **5.4 MiB** | 20.2 MiB | **3.74× less RAM** | — | — |
| **Binary size (unstripped)** | **1.6 MiB** | 18 MiB | **11× smaller** | — | — |

*\*Templates honesty note: Goose Fourneau renders its 96-row **23.7 KiB** `/templates` page, while `fourneau-zig` renders the dragrace **8.7 KiB** `/catalog` page (Phase 24 aligns Goose Fourneau byte-for-byte with `workloads/templates.html`).*
*\*\*SSE honesty note: `fourneau-zig` parses `?datastar={"count":41}` query JSON and streams 10 chunked Datastar events; Goose Fourneau streams 10 chunked Datastar events on `/sse/datastar` (Phase 24 adds exact `?datastar=` query-param parsing + `io_uring` + TLS 1.3→kTLS for full `?class=premium-4&protocol=tls` dragrace parity).*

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
