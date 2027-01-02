# Phase 53C Reproducible PGO HttpArena Build (Clause 4: Real HTTP Training Corpus, NEVER --help!)
FROM ubuntu:24.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends clang lld llvm curl ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
# Stage 1: Build instrumented server & train against live /plaintext, /json, /static/app.js, /echo
RUN ./build/goose build --release --cpu=x86-64-v3 --pgo-gen=/tmp/http_arena.profraw \
      -o /tmp/http_arena_gen bench/http_arena/server.goose && \
    /tmp/http_arena_gen --port 18080 --workers 2 & \
    SPID=$!; sleep 0.5; \
    for i in $(seq 1 200); do \
      curl -sf http://127.0.0.1:18080/plaintext >/dev/null; \
      curl -sf http://127.0.0.1:18080/json/25 >/dev/null; \
      curl -sf http://127.0.0.1:18080/static/app.js >/dev/null; \
      curl -sf -X POST --data "payload-pgo-train-$i" http://127.0.0.1:18080/echo >/dev/null; \
    done; \
    kill $SPID || true; wait $SPID || true; \
    llvm-profdata merge -o /tmp/http_arena.profdata /tmp/http_arena.profraw && \
    mkdir -p /out && \
    ./build/goose build --release --cpu=x86-64-v3 --lto=thin --pgo-use=/tmp/http_arena.profdata \
      -o /out/http_arena_server bench/http_arena/server.goose && \
    strip /out/http_arena_server

FROM gcr.io/distroless/cc-debian12
COPY --from=build /out/http_arena_server /http_arena_server
EXPOSE 8080
ENTRYPOINT ["/http_arena_server", "--port", "8080"]
