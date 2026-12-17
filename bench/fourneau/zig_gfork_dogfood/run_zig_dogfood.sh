#!/usr/bin/env bash
# Stage 35C Track 1 Dogfood:
#   1. Builds `libconduit_gfork.a` + `conduit_gfork.h` via `goose build --static-lib --header`
#   2. Stages a clean copy of `fourneau-zig` in `/tmp/zig_gfork_dogfood_build` (never mutates upstream checkout)
#   3. Wires `conduit_gfork.zig` + `goose_init` + `libconduit_gfork.a` into Zig and builds `fourneau-zig-gfork`
#   4. Verifies 100% byte-exact JSON parity on Conduit routes vs `fourneau-zig` (SQLite)
#   5. Runs pinned head-to-head `oha` benchmarks (server cores 0-3, loader cores 4-11):
#      `fourneau-zig + SQLite` vs `fourneau-zig + libgfork` vs `goose-fourneau` (io_ring v2 + GforkRecords)
set -euo pipefail

REPO_ROOT="${REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
GOOSE_BIN="${GOOSE_BIN:-/home/dadhi/goose_wsl_unity/goose}"
ZIG_BIN="${ZIG_BIN:-/home/dadhi/tools/zig/zig}"
OHA_BIN="${OHA_BIN:-/home/dadhi/tools/oha}"
REF_DIR="${REF_DIR:-/home/dadhi/bench_ref/fourneau-dragrace}"
ZIG_ORIG="${REF_DIR}/competitors/fourneau-zig"
SCHEMA_SQL="${REF_DIR}/workloads/conduit/schema.sql"
STAGE="/tmp/zig_gfork_dogfood_build"
DB_SRC="/tmp/conduit_bench_35c.sqlite"
WARMUP="${WARMUP:-1s}"
DURATION="${DURATION:-4s}"

echo "=== [0/4] Seeding Conduit SQLite database (50 users, 200 articles, 10 tags) ==="
rm -f "${DB_SRC}" "${DB_SRC}-wal" "${DB_SRC}-shm"
python3 - "${DB_SRC}" "${SCHEMA_SQL}" <<'PY'
import sqlite3, sys
db_path, schema_path = sys.argv[1], sys.argv[2]
con = sqlite3.connect(db_path)
con.executescript(open(schema_path).read())
con.execute("PRAGMA journal_mode=WAL;")
con.execute("PRAGMA synchronous=NORMAL;")
for i in range(1, 51):
    img = f"https://img.example/u{i}.png" if i % 3 != 0 else None
    con.execute("INSERT INTO users(id,username,bio,image,token) VALUES(?,?,?,?,?)",
                (i, f"user{i}", f"Bio for user {i}", img, f"tok-user-{i:04d}"))
tags = ["goose","zig","simd","iouring","z3","tla","gpu","wal","http2","kv"]
for i, t in enumerate(tags, 1):
    con.execute("INSERT INTO tags(id,name) VALUES(?,?)", (i, t))
body_txt = "Gfork zero-SQL mechanical sympathy benchmark body paragraph. " * 8
for i in range(1, 201):
    ts = f"2026-01-{(i % 28) + 1:02d}T{(i % 24):02d}:{(i % 60):02d}:00.000Z"
    con.execute(
        "INSERT INTO articles(id,slug,title,description,body,author_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
        (i, f"article-slug-{i:04d}", f"Article Title {i}", f"Short description for article {i}",
         body_txt, ((i - 1) % 50) + 1, ts, ts))
    for k in range(3):
        tid = ((i + k) % 10) + 1
        con.execute("INSERT OR IGNORE INTO article_tags(article_id,tag_id) VALUES(?,?)", (i, tid))
    for f in range(i % 7):
        con.execute("INSERT OR IGNORE INTO favorites(user_id,article_id) VALUES(?,?)", (f + 1, i))
con.commit()
con.close()
PY

echo "=== [1/4] Building libconduit_gfork.a + conduit_gfork.h ==="
rm -rf "${STAGE}"
mkdir -p "${STAGE}/gfork_lib"
"${GOOSE_BIN}" build --release --cpu=x86-64-v3 --static-lib \
    --header "${STAGE}/gfork_lib/conduit_gfork.h" \
    -o "${STAGE}/gfork_lib/libconduit_gfork.a" \
    "${REPO_ROOT}/bench/fourneau/conduit_bridge.goose"
ls -lh "${STAGE}/gfork_lib/libconduit_gfork.a" "${STAGE}/gfork_lib/conduit_gfork.h"

echo "=== [2/4] Staging fourneau-zig + libgfork dogfood ==="
cp -r "${ZIG_ORIG}/src" "${STAGE}/src"
cp "${ZIG_ORIG}/build.zig.zon" "${STAGE}/build.zig.zon"
FOURNEAU_DEP="$(cd "${ZIG_ORIG}/../../../fourneau" && pwd)"
ln -s "${FOURNEAU_DEP}" "${STAGE}/fourneau_dep"
sed -i "s|\.\./\.\./\.\./fourneau|fourneau_dep|g" "${STAGE}/build.zig.zon"
cp "${REPO_ROOT}/bench/fourneau/zig_gfork_dogfood/conduit_gfork.zig" "${STAGE}/src/conduit.zig"

python3 - "${STAGE}/src/main.zig" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
needle = "pub fn main(init: std.process.Init.Minimal) !void {"
assert needle in s, "main signature not found"
s = s.replace(needle, needle + "\n    conduit.initProcess();\n    defer conduit.deinitProcess();", 1)
needle2 = "if (options.database.len > 0) shard_db = try conduit.Db.open(options.database);"
assert needle2 in s, "shard_db open not found"
s = s.replace(needle2, needle2 + "\n    defer if (shard_db) |*db| { db.deinit(); shard_db = null; };", 1)
p.write_text(s)
PY

cat > "${STAGE}/build.zig" <<'ZIGEOF'
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{ .default_target = .{
        .cpu_model = .{ .explicit = &std.Target.x86.cpu.x86_64_v3 },
        .cpu_features_add = std.Target.x86.featureSet(&.{ .aes, .pclmul }),
    } });
    const optimize = b.option(std.builtin.Optimize, "optimize", "The mode (default safe)") orelse .safe;
    const fourneau = b.dependency("fourneau", .{});
    const gfork_c = b.addTranslateC(.{
        .root_source_file = b.path("gfork_lib/conduit_gfork.h"),
        .target = target,
        .optimize = optimize,
    });
    const exe = b.addExecutable(.{
        .name = "fourneau-zig-gfork",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "fourneau", .module = fourneau.module("fourneau") },
                .{ .name = "zig_io_evented", .module = fourneau.module("zig_io_evented") },
                .{ .name = "conduit_gfork_c", .module = gfork_c.createModule() },
            },
            .link_libc = true,
        }),
    });
    exe.root_module.addObjectFile(b.path("gfork_lib/libconduit_gfork.a"));
    exe.root_module.linkSystemLibrary("m", .{});
    exe.root_module.linkSystemLibrary("dl", .{});
    exe.root_module.linkSystemLibrary("pthread", .{});
    b.installArtifact(exe);
}
ZIGEOF

(cd "${STAGE}" && "${ZIG_BIN}" build)
ZIG_GFORK_BIN="${STAGE}/zig-out/bin/fourneau-zig-gfork"
ZIG_SQLITE_BIN="${ZIG_ORIG}/zig-out/bin/fourneau-zig"
ls -lh "${ZIG_GFORK_BIN}" "${ZIG_SQLITE_BIN}"

echo "=== [3/4] Building goose-fourneau (io_ring v2, --release --cpu=x86-64-v3 --lto=thin) ==="
GOOSE_SRV_BIN="${STAGE}/goose-fourneau"
"${GOOSE_BIN}" build --release --cpu=x86-64-v3 --lto=thin \
    -o "${GOOSE_SRV_BIN}" "${REPO_ROOT}/bench/fourneau/server.goose"
ls -lh "${GOOSE_SRV_BIN}"

ECHO_FILE="${STAGE}/echo4k.bin"
python3 -c 'import sys; sys.stdout.buffer.write(b"a" * 4096)' > "${ECHO_FILE}"

PIDS=""
cleanup() {
    for p in ${PIDS:-}; do kill "${p}" 2>/dev/null || true; done
}
trap cleanup EXIT

wait_port() {
    local port="$1"
    for _ in $(seq 1 50); do
        if python3 -c "import socket; s=socket.create_connection(('127.0.0.1',$port),0.1); s.close()" 2>/dev/null; then
            return 0
        fi
        sleep 0.1
    done
    echo "ERROR: server did not listen on $port" >&2
    return 1
}

run_oha() {
    local label="$1"; shift
    taskset -c 4-11 "${OHA_BIN}" --no-tui -z "${WARMUP}" "$@" >/dev/null 2>&1 || true
    local out
    out="$(taskset -c 4-11 "${OHA_BIN}" --no-tui --output-format json -z "${DURATION}" "$@")"
    python3 - "${label}" "${out}" <<'PY'
import json, sys
label = sys.argv[1]
d = json.loads(sys.argv[2])
s = d["summary"]
p = d.get("latencyPercentiles", {})
rps = s.get("requestsPerSec") or 0.0
ok = (s.get("successRate") or 0.0) * 100.0
p50 = (p.get("p50") or 0.0) * 1e6
p99 = (p.get("p99") or 0.0) * 1e6
status = d.get("statusCodeDistribution", {})
print(f"  {label:<24s} | {rps:10.0f} req/s | p50 {p50:6.0f} us | p99 {p99:7.0f} us | ok {ok:5.1f}% | {status}")
PY
}

echo "=== [4/4] Byte-exact JSON Parity + Head-to-Head oha Benchmarks (srv 0-3, oha 4-11) ==="
cp "${DB_SRC}" /tmp/conduit_parity_zig.sqlite
cp "${DB_SRC}" /tmp/conduit_parity_gfork.sqlite

ROUX_ADDRESS=127.0.0.1 ROUX_PORT=19081 ROUX_DATABASE=/tmp/conduit_parity_zig.sqlite \
    taskset -c 0-3 "${ZIG_SQLITE_BIN}" >/tmp/zig_sqlite.log 2>&1 &
PID_ZS=$!; PIDS="${PID_ZS}"
ROUX_ADDRESS=127.0.0.1 ROUX_PORT=19082 ROUX_DATABASE=/tmp/conduit_parity_gfork.sqlite \
    taskset -c 0-3 "${ZIG_GFORK_BIN}" >/tmp/zig_gfork.log 2>&1 &
PID_ZG=$!; PIDS="${PIDS} ${PID_ZG}"
wait_port 19081
wait_port 19082

curl -sf "http://127.0.0.1:19081/api/articles?limit=20&offset=0" > /tmp/p_list_zs.json
curl -sf "http://127.0.0.1:19082/api/articles?limit=20&offset=0" > /tmp/p_list_zg.json
diff -u /tmp/p_list_zs.json /tmp/p_list_zg.json && echo "PARITY PASS: GET /api/articles?limit=20&offset=0 (byte-exact!)"

SLUG="$(python3 -c 'import json; d=json.load(open("/tmp/p_list_zs.json")); print(d["articles"][0]["slug"])')"
curl -sf "http://127.0.0.1:19081/api/articles/${SLUG}" > /tmp/p_get_zs.json
curl -sf "http://127.0.0.1:19082/api/articles/${SLUG}" > /tmp/p_get_zg.json
diff -u /tmp/p_get_zs.json /tmp/p_get_zg.json && echo "PARITY PASS: GET /api/articles/${SLUG} (byte-exact!)"

curl -sf -X POST -H "Authorization: Token tok-user-0001" "http://127.0.0.1:19081/api/articles/${SLUG}/favorite" > /tmp/p_fav_zs.json
curl -sf -X POST -H "Authorization: Token tok-user-0001" "http://127.0.0.1:19082/api/articles/${SLUG}/favorite" > /tmp/p_fav_zg.json
diff -u /tmp/p_fav_zs.json /tmp/p_fav_zg.json && echo "PARITY PASS: POST /api/articles/${SLUG}/favorite (byte-exact!)"

python3 - "${SLUG}" <<'PY'
import json, sys, urllib.request, urllib.error
slug = sys.argv[1]
def req(port, path, method="GET", hdrs=None, body=None):
    r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body, headers=hdrs or {}, method=method)
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

# 401 unauthorized, 404 missing slug, 422 empty comment body, 200 POST comment schema
for label, path, m, h, b in [
    ("401 unauth comment", f"/api/articles/{slug}/comments", "POST", {"Content-Type":"application/json"}, b'{"comment":{"body":""}}'),
    ("404 missing slug",   "/api/articles/no-such-slug-xyz", "GET",  {}, None),
    ("422 empty comment",  f"/api/articles/{slug}/comments", "POST", {"Authorization":"Token tok-user-0001","Content-Type":"application/json"}, b'{"comment":{"body":""}}'),
]:
    c1, b1 = req(19081, path, m, h, b)
    c2, b2 = req(19082, path, m, h, b)
    assert c1 == c2 and b1 == b2, f"parity mismatch on {label}: ({c1},{b1}) vs ({c2},{b2})"
    print(f"PARITY PASS: {label} (status={c1}, byte-exact!)")

c1, b1 = req(19081, f"/api/articles/{slug}/comments", "POST", {"Authorization":"Token tok-user-0001","Content-Type":"application/json"}, b'{"comment":{"body":"parity check"}}')
c2, b2 = req(19082, f"/api/articles/{slug}/comments", "POST", {"Authorization":"Token tok-user-0001","Content-Type":"application/json"}, b'{"comment":{"body":"parity check"}}')
j1, j2 = json.loads(b1)["comment"], json.loads(b2)["comment"]
assert c1 == 200 and c2 == 200 and j1["body"] == j2["body"] == "parity check" and j1["author"] == j2["author"]
print("PARITY PASS: POST /api/articles/:slug/comments (status=200, author & body exact!)")
PY

kill "${PID_ZS}" "${PID_ZG}" 2>/dev/null || true
wait "${PID_ZS}" "${PID_ZG}" 2>/dev/null || true
PIDS=""

run_suite() {
    local label="$1" bin="$2" port="$3" db="$4"
    shift 4
    cp "${DB_SRC}" "${db}"
    echo ""
    echo "--- ${label} ---"
    env ROUX_ADDRESS=127.0.0.1 ROUX_PORT="${port}" ROUX_DATABASE="${db}" \
        taskset -c 0-3 "${bin}" "$@" >/tmp/srv_"${port}".log 2>&1 &
    local pid=$!
    PIDS="${pid}"
    wait_port "${port}"
    local rss0
    rss0="$(awk '/^VmRSS:/ { printf "%.1f", $2/1024 }' /proc/${pid}/status 2>/dev/null || echo 0.0)"
    run_oha "Plaintext H1 (256c)"     -c 256 "http://127.0.0.1:${port}/plaintext"
    run_oha "Echo 4KiB H1 (256c)"     -c 256 -m POST -T application/octet-stream -D "${ECHO_FILE}" "http://127.0.0.1:${port}/echo"
    run_oha "Churn close H1 (64c)"    -c 64 --disable-keepalive "http://127.0.0.1:${port}/plaintext"
    run_oha "GET /api/articles (64c)" -c 64 "http://127.0.0.1:${port}/api/articles?limit=20&offset=0"
    run_oha "GET /api/:slug (64c)"    -c 64 "http://127.0.0.1:${port}/api/articles/${SLUG}"
    run_oha "POST /favorite (32c)"    -c 32 -m POST -H "Authorization: Token tok-user-0001" "http://127.0.0.1:${port}/api/articles/${SLUG}/favorite"
    run_oha "POST /comments (32c)"    -c 32 -m POST -H "Authorization: Token tok-user-0001" -T application/json -d '{"comment":{"body":"hello from dogfood"}}' "http://127.0.0.1:${port}/api/articles/${SLUG}/comments"
    local rss1
    rss1="$(awk '/^VmRSS:/ { printf "%.1f", $2/1024 }' /proc/${pid}/status 2>/dev/null || echo 0.0)"
    echo "  RSS: startup=${rss0} MiB, post-bench=${rss1} MiB"
    kill "${pid}" 2>/dev/null || true
    wait "${pid}" 2>/dev/null || true
    PIDS=""
    sleep 0.5
}

run_suite "fourneau-zig + SQLite (4 shards)"         "${ZIG_SQLITE_BIN}" 19091 /tmp/b_zs.sqlite
run_suite "fourneau-zig + libgfork C-ABI (4 shards)" "${ZIG_GFORK_BIN}"  19092 /tmp/b_zg.sqlite
run_suite "goose-fourneau (io_ring v2 + GforkRecords, 4w)" "${GOOSE_SRV_BIN}" 19093 /tmp/b_gs.sqlite --port 19093 --workers 4 --db-engine gfork
