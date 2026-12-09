# Goose Fourneau — Roux / Fourneau Dragrace Suite & Submission Kit

Goose Fourneau (`bench/fourneau/server.goose` + `bench/fourneau/views.goose`) implements **all 6 Roux / Fourneau dragrace benchmarks and protocol variants** in a single, zero-dependency, self-contained native binary (**1.58 MiB** statically linked with SQLite 3 WAL):

- **Compile-time handler safety**: `#check #run checks::forbid_blocking_in_handlers("handle_")` refuses blocking I/O inside HTTP handlers at compile time.
- **Zero-cost linear protocol safety**: `http::ResponsePort` / `http::StreamPort` (`linear` + `sealed`, **0 new reserved keywords**) guarantee at compile time that every handler path emits exactly one HTTP response or cleanly finishes an SSE stream.
- **Mechanical sympathy**:
  - SWAR `http::parse_request` (`ascii_lower8`, `parse_eight_digits`, 4-byte method dispatch, `soa struct ReqHeader` 12 B/header; **5.40M req/s** in-process parse rate).
  - Compiled streaming `#html"""..."""` templates with SSE2 `swar::html_escape_scan` (zero runtime template VM, zero intermediate string allocations).
  - Full **RFC 7541 Appendix B Canonical HPACK Huffman** HTTP/2 (`h2c`) codec + 9-byte batched `h2_write_frame`.
  - 2-level 64-way `slot_pool::bitmap_pool<ConnSlot>` (1.016 bits/slot, lowest-slot `ctz` reuse) for zero-allocation connection churn.
  - SQLite 3 `STRICT` WAL with `ReadCap` lock-free concurrent readers and a single `writer_actor` group-commit thread.

---

## 1. Benchmark Route & Variant Matrix

| # | Dragrace Benchmark | Route & Method | Protocol / Implementation |
|---|---|---|---|
| 1 | **Plaintext** | `GET /plaintext` | HTTP/1.1 keep-alive & HTTP/2 `h2c` (`"Hello, World!"`) |
| 2 | **Echo (4 KiB)** | `POST /echo` | Verbatim body echo with partial TCP reassembly & SWAR `Content-Length` |
| 3 | **Templates (17 KiB)** | `GET /templates` | 96-row HTML-escaped catalog via compiled `#html"""..."""` + SSE2 escape (`HTTP/1.1` & `h2c`) |
| 4 | **SSE / Datastar** | `GET /sse`, `GET /sse/datastar` | 10-event chunked `text/event-stream` & Datastar/dmax `datastar-patch-elements` + `datastar-patch-signals` |
| 5 | **Churn** | `GET /churn` | `Connection: close` rapid connect/close cycling `bitmap_pool<ConnSlot>` |
| 6 | **Conduit (RealWorld)** | `GET /api/articles`, `POST /api/articles`, `GET /articles`, `POST /api/users` | SQLite WAL `ReadCap` JSON/SSR, WAL group-commit `writer_actor`, salted password hash + HS256 JWT |

---

## 2. Building & Running

### Build Goose Fourneau Server
```bash
# Linux (uses io_uring + SO_REUSEPORT + kTLS 1.3 automatically via packages/http_io)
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

## 3. Local Comparative Benchmark Results (Measured)

**Environment**: Windows 11 x86_64 host, loopback `127.0.0.1` (`WSAPoll` backend for Goose & C, `node:http` + `node:sqlite` for Node.js v24.18.0, `ThreadingHTTPServer` + `sqlite3` for Python 3.12.13). All 4 servers serve the exact same routes, payloads, HTML escaping (`<A&B>` → `&lt;A&amp;B&gt;`), 10-event chunked SSE, `Connection: close` churn, and SQLite 3 WAL schema (20 seeded articles, `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;`), driven by the same compiled Goose multi-threaded client (`bench/fourneau/compare.goose`, `--scale 2`: 16,000 Plaintext, 4,800 Echo 4 KiB, 3,200 Templates 17 KiB, 2,400 SSE 10-event, 800 Churn, 4,800 Conduit Read, 200 Conduit Write).

### Throughput (req/s — higher is better)

| Server | Plaintext (8c) | Echo 4 KiB (8c) | Templates 17 KiB (8c) | SSE 10-ev (8c) | Churn close (4c) | Conduit Read (8c) | Conduit Write (1c) | Binary Size |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Goose Fourneau (`-O2`)** | 37,988 | **33,815** | **22,335** | **32,822** | 567 | **21,809** | **5,561** | **1.58 MiB** |
| **C Baseline (`clang -O2`)** | **40,966** | 27,905 | 6,679 | 32,130 | **584** | 19,265 | 5,344 | 1.19 MiB |
| **Node.js v24 (`node:http`)** | 15,280 | 13,102 | 3,399 | 13,641 | 570 | 11,395 | 5,016 | ~80 MiB runtime |
| **Python 3.12 (`http.server`)** | 8,285 | 7,408 | 2,592 | 3,895 | 433 | 4,479 | 3,201 | ~40 MiB runtime |

### Average Latency (µs/req — lower is better)

| Server | Plaintext | Echo 4 KiB | Templates 17 KiB | SSE 10-ev | Churn | Conduit Read | Conduit Write |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Goose Fourneau (`-O2`)** | 26 µs | **29 µs** | **44 µs** | **30 µs** | 1,761 µs | **45 µs** | **179 µs** |
| **C Baseline (`clang -O2`)** | **24 µs** | 35 µs | 149 µs | 31 µs | **1,711 µs** | 51 µs | 187 µs |
| **Node.js v24 (`node:http`)** | 65 µs | 76 µs | 294 µs | 73 µs | 1,752 µs | 87 µs | 199 µs |
| **Python 3.12 (`http.server`)** | 120 µs | 134 µs | 385 µs | 256 µs | 2,307 µs | 223 µs | 312 µs |

### Key Takeaways
- **Compiled `#html"""..."""` + SSE2 `swar::html_escape_scan`**: Goose Fourneau renders & escapes the 96-row ~17 KiB catalog at **22,335 req/s** — **3.34× faster than hand-written C**, **6.57× faster than Node.js v24**, and **8.62× faster than Python 3.12**.
- **Echo 4 KiB & Conduit SQLite WAL Read**: Goose Fourneau beats hand-written C by **1.21×** on 4 KiB Echo (**33,815 vs 27,905 req/s**) and **1.13×** on Conduit SQLite WAL Read (**21,809 vs 19,265 req/s**), while outperforming Node.js by **1.9–2.6×** and Python by **4.6–4.9×**.
- **Windows vs. Linux note**: On Windows loopback, `Churn` is capped around ~570 req/s by Winsock TCP handshake/`TIME_WAIT` overhead across Goose, C, and Node.js alike, and single-loop `WSAPoll` caps raw plaintext near ~40K req/s. On Linux 5.10+, `packages/http_io` automatically switches to `io_uring` + `SO_REUSEPORT` thread-per-core (`--workers $(nproc)`) + `kTLS` 1.3.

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

# 3. Templates (96-row ~17 KiB HTML)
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
2. Compile `bench/fourneau/server.goose` with `-O2` (links `packages/http_io` with Linux `io_uring`/`SO_REUSEPORT` and `packages/sqlite` statically — zero runtime dependencies beyond libc/liburing).
3. Launch with `--port <RACE_PORT> --workers $(nproc) --db /tmp/fourneau_conduit.sqlite` (omit `--allow-quit` in race runs).
4. Verify `/health`, `/plaintext`, `/echo`, `/templates`, `/sse`, `/sse/datastar`, `/churn`, `/api/articles`, `/articles`, `/api/users`, and `h2load` return `200`/`201` with zero errors.
