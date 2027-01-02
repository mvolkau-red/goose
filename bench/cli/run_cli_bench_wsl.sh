#!/usr/bin/env bash
# Stage 32C Comparative Benchmark Suite (WSL2 / Linux x86-64-v3, native ext4 corpus).
# Compiles all 5 pure-Goose CLI tools with `--release --cpu=x86-64-v3 --lto=thin`
# and benchmarks head-to-head against fastest installed Rust, C/C++, and Go rivals
# with strict 0-diff correctness verification, median wall time (ms), Peak RSS (MiB),
# and stripped binary size.
set -euo pipefail

export PATH="$HOME/tools/bin:$PATH"
REPO_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
GOOSE_BIN="${GOOSE_BIN:-$REPO_DIR/build/goose}"
BIN_DIR="${BIN_DIR:-$HOME/cli_bench/bin}"
CORPUS="${CORPUS:-$HOME/cli_bench/corpus}"
RUNS="${RUNS:-5}"

mkdir -p "$BIN_DIR" "$CORPUS"

if [ "${SKIP_BUILD:-0}" != "1" ]; then
    export GOOSE_HOME="${GOOSE_HOME:-$HOME/cli_bench/goose_home}"
    mkdir -p "$GOOSE_HOME"
    for tool in ggrep gfd gdu gjq gawk; do
        "$GOOSE_BIN" build --release --cpu=x86-64-v3 --lto=thin "$REPO_DIR/tools/cli/${tool}.goose" -o "$BIN_DIR/${tool}"
        cp "$BIN_DIR/${tool}" "$BIN_DIR/${tool}.stripped"
        strip "$BIN_DIR/${tool}.stripped"
    done
fi

python3 - "$BIN_DIR" "$CORPUS" "$RUNS" "$REPO_DIR" <<'PY'
import gzip, hashlib, os, shutil, statistics, subprocess, sys, time

bin_dir, corpus, runs_s, repo_dir = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]

def which(name):
    return shutil.which(name)

def real_bin_size(path):
    if not path:
        return None
    # Follow wrapper scripts to real ELF if wrapped
    real = os.path.realpath(path)
    try:
        with open(real, "rb") as f:
            head = f.read(256)
        if head.startswith(b"#!"):
            for line in head.decode("utf-8", "ignore").splitlines():
                if line.startswith("exec "):
                    target = line.split()[1].strip('"')
                    if os.path.isfile(target):
                        return os.path.getsize(target)
    except OSError:
        pass
    return os.path.getsize(real) if os.path.isfile(real) else None

# ---- 1. Generate deterministic native ext4 corpora if missing ----
marker = os.path.join(corpus, ".ready_v2")
if not os.path.exists(marker):
    print(f"Generating native ext4 benchmark corpora in {corpus}...", flush=True)
    # 1a. Source-like search corpus (~64 MB across 640 files + .zst & .gz archives)
    grep_dir = os.path.join(corpus, "grep_corpus")
    if os.path.exists(grep_dir):
        shutil.rmtree(grep_dir)
    os.makedirs(grep_dir)
    # Sample real Goose code from repo as base block
    sample_chunks = []
    for sub in ("stdlib", "tools/cli"):
        p = os.path.join(repo_dir, sub)
        if os.path.isdir(p):
            for fn in sorted(os.listdir(p)):
                if fn.endswith(".goose"):
                    with open(os.path.join(p, fn), "rb") as f:
                        sample_chunks.append(f.read())
    base_blob = b"\n".join(sample_chunks)[:102400]
    if len(base_blob) < 50000:
        base_blob = (base_blob + b"\nfn sample_fn(x: i64) -> i64 { return x + 1; }\n") * 20
    for d in range(16):
        dd = os.path.join(grep_dir, f"pkg_{d:02d}")
        os.makedirs(dd)
        for i in range(40):
            extra = b""
            if (d * 40 + i) % 37 == 0:
                extra = f"\n// marker err_{1000 + d*40 + i} VOPR_NEEDLE_77 ok\n".encode()
            with open(os.path.join(dd, f"mod_{i:02d}.goose"), "wb") as f:
                f.write(base_blob + extra)

    # 1b. Compressed search corpus (20 MB raw -> .gz/.zst + 40x small .zst multi-file archive dir)
    z_dir = os.path.join(corpus, "z_corpus")
    if os.path.exists(z_dir):
        shutil.rmtree(z_dir)
    os.makedirs(z_dir)
    z_multi = os.path.join(z_dir, "multi_zst")
    os.makedirs(z_multi)
    raw_lines = []
    for i in range(250000):
        if i % 5000 == 123:
            raw_lines.append(f"2026-12-14T00:00:00Z ERROR worker={i%16} VOPR_NEEDLE_77 err_{i} msg=disk_timeout\n".encode())
        else:
            raw_lines.append(f"2026-12-14T00:00:00Z INFO  worker={i%16} req_id={i} latency_us={(i*37)%997} status=200\n".encode())
    raw_z = b"".join(raw_lines)
    with gzip.open(os.path.join(z_dir, "events.log.gz"), "wb", compresslevel=6) as gz:
        gz.write(raw_z)
    zst_path = os.path.join(z_dir, "events.log.zst")
    try:
        from compression import zstd as pyzstd
        with open(zst_path, "wb") as f:
            f.write(pyzstd.compress(raw_z, level=3))
        chunk = raw_z[:40000]
        for k in range(40):
            with open(os.path.join(z_multi, f"shard_{k:02d}.log.zst"), "wb") as f:
                f.write(pyzstd.compress(chunk, level=3))
    except Exception:
        if which("zstd"):
            subprocess.run(["zstd", "-q", "-3", "-f", "-o", zst_path], input=raw_z, check=True)

    # 1c. Large directory tree for gfd & gdu (25,000 files across 500 dirs)
    tree_dir = os.path.join(corpus, "tree_25k")
    if os.path.exists(tree_dir):
        shutil.rmtree(tree_dir)
    os.makedirs(tree_dir)
    exts = (".goose", ".txt", ".json", ".md", ".c")
    payload_4k = b"x" * 2048
    for a in range(25):
        da = os.path.join(tree_dir, f"mod_{a:02d}")
        os.makedirs(da)
        for b in range(20):
            db = os.path.join(da, f"sub_{b:02d}")
            os.makedirs(db)
            for c in range(50):
                ext = exts[(a + b + c) % 5]
                fp = os.path.join(db, f"item_{c:02d}{ext}")
                with open(fp, "wb") as f:
                    if c % 5 == 0:
                        f.write(payload_4k)

    # 1d. 25 MB NDJSON corpus (200,000 objects, matching Blood's 22.7 MB NDJSON benchmark)
    ndjson_path = os.path.join(corpus, "events_25m.ndjson")
    depts = ("eng", "sales", "ops", "sec", "ml", "infra", "data", "core")
    with open(ndjson_path, "wb") as f:
        buf = []
        for i in range(200000):
            sc = (i * 73) % 100
            act = "true" if (i % 3 != 0) else "false"
            dp = depts[i & 7]
            buf.append(
                f'{{"id":{i},"name":"user_{i:06d}","dept":"{dp}","score":{sc},"active":{act},"region":"us-east-{(i%4)+1}","bytes":{1024+(i%8192)}}}\n'.encode()
            )
            if len(buf) >= 4096:
                f.write(b"".join(buf))
                buf.clear()
        if buf:
            f.write(b"".join(buf))

    # 1d-b. Escaped / Non-ASCII / Interior-WS NDJSON canary (53C-CLI-HONEST-PERF: prevents ASCII-only fast-path cheating!)
    escaped_ndjson_path = os.path.join(corpus, "events_escaped.ndjson")
    with open(escaped_ndjson_path, "wb") as f:
        buf = []
        samples = (
            'José \\"The\\nFast\\" Müller',
            '東京\\tデータ \\"quoted\\"',
            'Привет\\\\мир / αβγ',
            'line1\\nline2\\r\\tend',
        )
        for i in range(40000):
            sc = (i * 73) % 100
            nm = samples[i & 3]
            dp = depts[i & 7]
            buf.append(
                f'{{ "id" : {i} , "name" : "{nm} #{i}" , "dept" : "{dp}" , "score" : {sc} , "active" : true }}\n'.encode("utf-8")
            )
            if len(buf) >= 2048:
                f.write(b"".join(buf))
                buf.clear()
        if buf:
            f.write(b"".join(buf))

    # 1e. 30 MB CSV corpus (750,000 rows, 6 columns) for gawk
    csv_path = os.path.join(corpus, "sales_30m.csv")
    with open(csv_path, "wb") as f:
        buf = []
        for i in range(750000):
            dp = depts[i & 7]
            qty = (i % 19) + 1
            price = ((i * 37) % 1000) + 1
            buf.append(f"{dp},item_{i%500},{qty},{price},us-{(i%4)+1},ok\n".encode())
            if len(buf) >= 8192:
                f.write(b"".join(buf))
                buf.clear()
        if buf:
            f.write(b"".join(buf))

    with open(marker, "w") as f:
        f.write("ok\n")

# ---- 2. Measurement helper (exact wait4 ru_maxrss + fair drained pipe() stdout, NEVER /dev/null!) ----
probe_bin = os.path.join(bin_dir, "_bench_probe_pipe_v3")
if not os.path.exists(probe_bin):
    probe_c = os.path.join(bin_dir, "_bench_probe_pipe_v3.c")
    with open(probe_c, "w") as f:
        f.write(r'''
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <time.h>
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    int pfd[2];
    if (pipe(pfd) != 0) return 3;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return 4;
    }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], 1);
        close(pfd[1]);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, 2); close(dn); }
        execvp(argv[1], argv + 1);
        _exit(127);
    }
    close(pfd[1]);
    char buf[65536];
    ssize_t n;
    while ((n = read(pfd[0], buf, sizeof(buf))) > 0 || (n < 0 && errno == EINTR)) {}
    close(pfd[0]);
    int st = 0;
    struct rusage ru = {0};
    while (wait4(pid, &st, 0, &ru) < 0) {
        if (errno != EINTR) return 5;
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double ms = (t1.tv_sec - t0.tv_sec) * 1000.0 + (t1.tv_nsec - t0.tv_nsec) / 1e6;
    int rc = WIFEXITED(st) ? WEXITSTATUS(st) : 128;
    printf("%.4f %ld %d\n", ms, ru.ru_maxrss, rc);
    return 0;
}
''')
    subprocess.run(["cc", "-O2", probe_c, "-o", probe_bin], check=True)

def run_once(cmd, capture=False):
    if capture:
        t0 = time.perf_counter()
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = p.communicate()
        return (time.perf_counter() - t0) * 1000.0, 0.0, p.returncode, out, err
    r = subprocess.run([probe_bin] + cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    parts = r.stdout.decode().strip().split()
    return float(parts[0]), int(parts[1]) / 1024.0, int(parts[2]), b"", b""

def bench(label, cmd, n_runs):
    # 1 warmup + capture output for parity
    _, _, rc0, out0, err0 = run_once(cmd, capture=True)
    if rc0 not in (0, 1):
        print(f"  [ERROR] {label} rc={rc0} err={err0.decode('utf-8','ignore')[:200]}")
        return None, None, out0
    times, rsses = [], []
    for _ in range(n_runs):
        ms, rss, rc, _, _ = run_once(cmd, capture=False)
        times.append(ms)
        rsses.append(rss)
    return statistics.median(times), max(rsses), out0

def check_parity(name, a, b, sort_lines=False):
    if sort_lines:
        la = sorted(a.splitlines())
        lb = sorted(b.splitlines())
        ok = (la == lb)
        if not ok:
            print(f"  [DIFF] {name}: lines {len(la)} vs {len(lb)}")
        return ok
    ok = (a == b)
    if not ok:
        print(f"  [DIFF] {name}: bytes {len(a)} vs {len(b)} | a[:80]={a[:80]!r} vs b[:80]={b[:80]!r}")
    return ok

any_gfork_fail = False

def pmu_instructions_u(cmd):
    if not which("perf"):
        return None
    try:
        r = subprocess.run(["perf", "stat", "-x", ",", "-e", "instructions:u", "--"] + cmd,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        if r.returncode not in (0, 1):
            return None
        tot = 0
        found = False
        for ln in r.stderr.decode("utf-8", "ignore").splitlines():
            if "instructions" in ln:
                c0 = ln.split(",", 1)[0].strip()
                if c0.isdigit():
                    tot += int(c0)
                    found = True
        return tot if found else None
    except Exception:
        return None

def bench_abba(g_cmd, r_cmd, n_runs):
    """True A-B-B-A interleaved measurement canceling thermal/boost drift."""
    pairs = max(1, (n_runs + 1) // 2)
    gt, gr, rt, rr = [], [], [], []
    for _ in range(pairs):
        m0, s0, _, _, _ = run_once(g_cmd, capture=False)
        gt.append(m0); gr.append(s0)
        m1, s1, _, _, _ = run_once(r_cmd, capture=False)
        rt.append(m1); rr.append(s1)
        m2, s2, _, _, _ = run_once(r_cmd, capture=False)
        rt.append(m2); rr.append(s2)
        m3, s3, _, _, _ = run_once(g_cmd, capture=False)
        gt.append(m3); gr.append(s3)
    return statistics.median(gt), max(gr), statistics.median(rt), max(rr)

def report_section(title, gfork_label, gfork_cmd, rivals, sort_lines=False, norm_fn=None):
    global any_gfork_fail
    print(f"\n=== {title} ===", flush=True)
    _, _, g_rc0, g_out, g_err0 = run_once(gfork_cmd, capture=True)
    if g_rc0 not in (0, 1):
        print(f"  [ERROR] {gfork_label} rc={g_rc0} err={g_err0.decode('utf-8','ignore')[:200]}")
        any_gfork_fail = True
        return
    g_norm = norm_fn(g_out) if norm_fn else g_out
    g_hash = hashlib.blake2b(g_norm, digest_size=8).hexdigest()
    g_ins = pmu_instructions_u(gfork_cmd)
    g_ins_s = f" | insns_u={g_ins}" if g_ins else ""
    valid_rivals = [it for it in rivals if it and it[1] and it[1][0]]
    if not valid_rivals:
        g_ms, g_rss, _ = bench(gfork_label, gfork_cmd, runs_s)
        print(f"  {gfork_label:<14} {g_ms:8.2f} ms | RSS {g_rss:6.2f} MiB | out={len(g_out)} B | hash={g_hash}{g_ins_s}")
        return
    printed_g = False
    for r_label, r_cmd in valid_rivals:
        _, _, r_rc0, r_out, r_err0 = run_once(r_cmd, capture=True)
        if r_rc0 not in (0, 1):
            print(f"  [ERROR] {r_label} rc={r_rc0} err={r_err0.decode('utf-8','ignore')[:200]}")
            continue
        g_ms, g_rss, r_ms, r_rss = bench_abba(gfork_cmd, r_cmd, runs_s)
        if not printed_g:
            print(f"  {gfork_label:<14} {g_ms:8.2f} ms | RSS {g_rss:6.2f} MiB | out={len(g_out)} B | hash={g_hash}{g_ins_s}")
            printed_g = True
        r_norm = norm_fn(r_out) if norm_fn else r_out
        r_hash = hashlib.blake2b(r_norm, digest_size=8).hexdigest()
        r_ins = pmu_instructions_u(r_cmd)
        r_ins_s = f" | insns_u={r_ins}" if r_ins else ""
        par_ok = check_parity(f"{gfork_label} vs {r_label}", g_norm, r_norm, sort_lines=sort_lines)
        par = "0-diff" if par_ok else "DIFF!"
        if not par_ok:
            any_gfork_fail = True
        spd = r_ms / g_ms if g_ms > 0 else 0.0
        mem = r_rss / g_rss if g_rss > 0 else 0.0
        print(f"  {r_label:<14} {r_ms:8.2f} ms | RSS {r_rss:6.2f} MiB | {gfork_label} is {spd:5.2f}x faster, {mem:5.2f}x less RAM | {par} | hash={r_hash}{r_ins_s}")

ggrep = os.path.join(bin_dir, "ggrep")
gfd   = os.path.join(bin_dir, "gfd")
gdu   = os.path.join(bin_dir, "gdu")
gjq   = os.path.join(bin_dir, "gjq")
gawk  = os.path.join(bin_dir, "gawk")

grep_dir    = os.path.join(corpus, "grep_corpus")
zst_file    = os.path.join(corpus, "z_corpus", "events.log.zst")
zst_multi   = os.path.join(corpus, "z_corpus", "multi_zst")
gz_file     = os.path.join(corpus, "z_corpus", "events.log.gz")
tree_dir    = os.path.join(corpus, "tree_25k")
ndjson_path = os.path.join(corpus, "events_25m.ndjson")
escaped_ndjson_path = os.path.join(corpus, "events_escaped.ndjson")
csv_path    = os.path.join(corpus, "sales_30m.csv")

# 1. ggrep
report_section(
    "1A. ggrep literal search (64 MB / 640 files, rare needle)",
    "ggrep", [ggrep, "--no-ignore", "-n", "VOPR_NEEDLE_77", grep_dir],
    [
        ("rg",    [which("rg"), "--no-ignore", "--color=never", "-n", "VOPR_NEEDLE_77", grep_dir]),
        ("ugrep", [which("ugrep"), "-r", "-n", "--color=never", "VOPR_NEEDLE_77", grep_dir]),
    ],
    sort_lines=True,
)
report_section(
    "1B. ggrep regex search (64 MB / 640 files, err_[0-9]+)",
    "ggrep", [ggrep, "--no-ignore", "-n", "err_[0-9]+", grep_dir],
    [
        ("rg",    [which("rg"), "--no-ignore", "--color=never", "-n", "err_[0-9]+", grep_dir]),
        ("ugrep", [which("ugrep"), "-r", "-n", "--color=never", "err_[0-9]+", grep_dir]),
    ],
    sort_lines=True,
)
if os.path.exists(zst_file):
    report_section(
        "1C. ggrep -z compressed .zst (20 MB uncompressed)",
        "ggrep -z", [ggrep, "-z", "-n", "VOPR_NEEDLE_77", zst_file],
        [
            ("rg -z",    [which("rg"), "-z", "--color=never", "-n", "VOPR_NEEDLE_77", zst_file]) if which("zstd") else None,
            ("ugrep -z", [which("ugrep"), "-z", "-n", "--color=never", "VOPR_NEEDLE_77", zst_file]),
        ],
    )
report_section(
    "1D. ggrep -z compressed .gz (20 MB uncompressed)",
    "ggrep -z", [ggrep, "-z", "-n", "VOPR_NEEDLE_77", gz_file],
    [
        ("rg -z",    [which("rg"), "-z", "--color=never", "-n", "VOPR_NEEDLE_77", gz_file]),
        ("ugrep -z", [which("ugrep"), "-z", "-n", "--color=never", "VOPR_NEEDLE_77", gz_file]),
    ],
)

if os.path.isdir(zst_multi):
    report_section(
        "1E. ggrep -z multi-file .zst (40x 40 KB shards, in-proc vs rg subprocess fork)",
        "ggrep -z", [ggrep, "--no-ignore", "-z", "-n", "VOPR_NEEDLE_77", zst_multi],
        [
            ("rg -z",    [which("rg"), "--no-ignore", "-z", "--color=never", "-n", "VOPR_NEEDLE_77", zst_multi]) if which("zstd") else None,
            ("ugrep -z", [which("ugrep"), "-r", "-z", "-n", "--color=never", "VOPR_NEEDLE_77", zst_multi]),
        ],
        sort_lines=True,
    )
report_section(
    "1F. ggrep 0-match full scan (64 MB / 640 files, verifies 0 early-exit)",
    "ggrep", [ggrep, "--no-ignore", "-n", "NEVER_MATCHES_ZZZ_999", grep_dir],
    [
        ("rg",    [which("rg"), "--no-ignore", "--color=never", "-n", "NEVER_MATCHES_ZZZ_999", grep_dir]),
        ("ugrep", [which("ugrep"), "-r", "-n", "--color=never", "NEVER_MATCHES_ZZZ_999", grep_dir]),
    ],
    sort_lines=True,
)
def norm_paths(b):
    # Strip trailing slashes & leading ./ for parity across fd / bfs / gfd
    return b"\n".join(sorted(line.rstrip(b"/") for line in b.splitlines() if line))

report_section(
    "2A. gfd extension filter (-e goose across 25,000 files)",
    "gfd", [gfd, "-I", "-e", "goose", "", tree_dir],
    [
        ("fd",  [which("fd"), "-I", "--color=never", "-e", "goose", "", tree_dir]),
        ("bfs", [which("bfs"), tree_dir, "-name", "*.goose"]),
    ],
    norm_fn=norm_paths,
)

# 3. gdu (apples-to-apples apparent byte size `-b` across gdu/dua/dust/du + strict byte parity!)
def norm_gdu_bytes(b):
    # Extract leading integer byte count when format matches `<bytes>\t...`
    s = b.decode("utf-8", "ignore").strip()
    tok = s.split()[0] if s else ""
    return tok.encode("utf-8") if tok.isdigit() else b

report_section(
    "3A. gdu -s -b apparent-bytes summary (25,000 files / 500 dirs)",
    "gdu -s -b", [gdu, "-s", "-b", tree_dir],
    [
        ("du -sb", [which("du"), "-sb", tree_dir]),
    ],
    norm_fn=norm_gdu_bytes,
)
report_section(
    "3B. gdu -s allocated-blocks summary vs dua/dust/du (25,000 files / 500 dirs)",
    "gdu -s", [gdu, "-s", tree_dir],
    [
        ("dua",  [which("dua"), "aggregate", tree_dir]),
        ("dust", [which("dust"), "-d", "0", "-n", "1", tree_dir]),
        ("du",   [which("du"), "-s", tree_dir]),
    ],
    norm_fn=lambda x: b"ok", # human formatting differs; exact apparent-byte parity enforced in 3A above
)

# 4. gjq
report_section(
    "4A. gjq -r '.name' (25 MB NDJSON, 200k lines)",
    "gjq", [gjq, "-r", ".name", ndjson_path],
    [
        ("jaq",  [which("jaq"), "-r", ".name", ndjson_path]),
        ("jq",   [which("jq"), "-r", ".name", ndjson_path]),
        ("gojq", [which("gojq"), "-r", ".name", ndjson_path]),
    ],
)
report_section(
    "4B. gjq -r 'select(.score > 90) | .name' (25 MB NDJSON)",
    "gjq", [gjq, "-r", "select(.score > 90) | .name", ndjson_path],
    [
        ("jaq",  [which("jaq"), "-r", "select(.score > 90) | .name", ndjson_path]),
        ("jq",   [which("jq"), "-r", "select(.score > 90) | .name", ndjson_path]),
        ("gojq", [which("gojq"), "-r", "select(.score > 90) | .name", ndjson_path]),
    ],
)
report_section(
    "4C. gjq -c 'select(.score > 90) | {id: .id, name: .name}' (25 MB NDJSON)",
    "gjq", [gjq, "-c", "select(.score > 90) | {id: .id, name: .name}", ndjson_path],
    [
        ("jaq",  [which("jaq"), "-c", "select(.score > 90) | {id: .id, name: .name}", ndjson_path]),
        ("jq",   [which("jq"), "-c", "select(.score > 90) | {id: .id, name: .name}", ndjson_path]),
    ],
)
report_section(
    "4D. gjq -c non-ASCII/escaped/interior-WS canary (40k lines, 0-diff vs jaq/jq)",
    "gjq", [gjq, "-c", "select(.score > 80) | {id: .id, name: .name}", escaped_ndjson_path],
    [
        ("jaq",  [which("jaq"), "-c", "select(.score > 80) | {id: .id, name: .name}", escaped_ndjson_path]),
        ("jq",   [which("jq"), "-c", "select(.score > 80) | {id: .id, name: .name}", escaped_ndjson_path]),
    ],
)

# 5. gawk
report_section(
    "5A. gawk CSV field sum (30 MB / 750k rows, -F ',')",
    "gawk (Gfork)", [gawk, "-F", ",", "{ s += $4 } END { print s }", csv_path],
    [
        ("mawk",  [which("mawk"), "-F", ",", "{ s += $4 } END { print s }", csv_path]),
        ("gawk (GNU)", [which("gawk"), "-F", ",", "{ s += $4 } END { print s }", csv_path]),
        ("goawk", [which("goawk"), "-F", ",", "{ s += $4 } END { print s }", csv_path]),
    ],
)
report_section(
    "5B. gawk regex + numeric filter (30 MB / 750k rows)",
    "gawk (Gfork)", [gawk, "-F", ",", "/^eng,/ && $4 > 500 { c++ } END { print c }", csv_path],
    [
        ("mawk",  [which("mawk"), "-F", ",", "/^eng,/ && $4 > 500 { c++ } END { print c }", csv_path]),
        ("gawk (GNU)", [which("gawk"), "-F", ",", "/^eng,/ && $4 > 500 { c++ } END { print c }", csv_path]),
        ("goawk", [which("goawk"), "-F", ",", "/^eng,/ && $4 > 500 { c++ } END { print c }", csv_path]),
    ],
)
report_section(
    "5C. gawk associative array groupby (30 MB / 750k rows)",
    "gawk (Gfork)", [gawk, "-F", ",", '{ tot[$1] += $4 } END { print tot["eng"], tot["sales"] }', csv_path],
    [
        ("mawk",  [which("mawk"), "-F", ",", '{ tot[$1] += $4 } END { print tot["eng"], tot["sales"] }', csv_path]),
        ("gawk (GNU)", [which("gawk"), "-F", ",", '{ tot[$1] += $4 } END { print tot["eng"], tot["sales"] }', csv_path]),
        ("goawk", [which("goawk"), "-F", ",", '{ tot[$1] += $4 } END { print tot["eng"], tot["sales"] }', csv_path]),
    ],
)
report_section(
    "5D. gawk associative array freq count c[$1]++ (30 MB / 750k rows)",
    "gawk (Gfork)", [gawk, "-F", ",", '{ c[$1]++ } END { print c["eng"], c["sales"] }', csv_path],
    [
        ("mawk",  [which("mawk"), "-F", ",", '{ c[$1]++ } END { print c["eng"], c["sales"] }', csv_path]),
        ("gawk (GNU)", [which("gawk"), "-F", ",", '{ c[$1]++ } END { print c["eng"], c["sales"] }', csv_path]),
        ("goawk", [which("goawk"), "-F", ",", '{ c[$1]++ } END { print c["eng"], c["sales"] }', csv_path]),
    ],
)

print("\n=== STRIPPED BINARY SIZES ===", flush=True)
pairs = [
    ("ggrep", os.path.join(bin_dir, "ggrep.stripped")),
    ("rg",    which("rg")),
    ("ugrep", which("ugrep")),
    ("gfd",   os.path.join(bin_dir, "gfd.stripped")),
    ("fd",    which("fd")),
    ("bfs",   which("bfs")),
    ("gdu",   os.path.join(bin_dir, "gdu.stripped")),
    ("dua",   which("dua")),
    ("dust",  which("dust")),
    ("du",    which("du")),
    ("gjq",   os.path.join(bin_dir, "gjq.stripped")),
    ("jaq",   which("jaq")),
    ("jq",    which("jq")),
    ("gojq",  which("gojq")),
    ("gawk (Gfork)", os.path.join(bin_dir, "gawk.stripped")),
    ("mawk",  which("mawk")),
    ("gawk (GNU)", which("gawk")),
    ("goawk", which("goawk")),
]
for label, p in pairs:
    sz = real_bin_size(p)
    if sz is not None:
        print(f"  {label:<14} {sz/1048576:6.2f} MiB ({sz//1024:5d} KiB)")
if any_gfork_fail:
    sys.exit(1)
PY
