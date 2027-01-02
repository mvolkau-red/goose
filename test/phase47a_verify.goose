// Stage 47A Comprehensive Verification Gate (`test/phase47a_verify.goose`):
//   [1/7] Lock-free Vyukov MPSC mailbox (`CP-139`) + TLA+ proof (`addressed_queues_mpsc.tla`) + 8P->1C throughput
//   [2/7] Pipelined zero-copy `io_ring::submit_send_shared` 8-slot TX queue (`0` memcpy fallback!)
//   [3/7] `CP-147b` `os::numa_node()` + `os::alloc_huge_numa()` + `gfork_node --workers` build check
//   [4/7] `CP-158` `proc::read_line_timeout`, `kill_tree`, `stdin+timeout+stderr`, & Win32/Linux `prof` RSS/CPU
//   [5/7] Hosted `--shared --flat-c-abi --symbol-prefix` 64-thread dual-dylib C host stress (`H1-H6` + `CP-164`)
//   [6/7] `packages/gfork_bridge/gfork_bridge.goose` ThreadPool-safe generation-tagged cross-thread handle table
//   [7/7] `test/gpu_math_sfu_test.goose` (`CP-161` GPU SFU + `GlslEmitter` + `par for` + 1-frame async readback)
import std, os, fs, proc, prof, io_ring, tcp, test;

fn goose_bin_path() -> u8[>..] {
    var b: u8[>..] = [];
    if env("GOOSE_BIN", b) && b.len > 0 { return b; }
    if TARGET_OS == "windows" { b.append("build_win/goose.exe"); }
    else { b.append("/home/dadhi/goose_wsl_mod/goose"); }
    return b;
}

fn cs(s: const u8[:]) -> const u8[:] = s;

fn mk_work(sub: const u8[:]) -> u8[>..] {
    var d: u8[>..] = [];
    d.append(".work/p47a_");
    d.append(sub);
    d.append("_");
    d.append(str(pid())[..]);
    let _ = fs::remove_tree(d[..]);
    assert(fs::make_dirs(d[..]));
    return d;
}

fn host_env(wdir: const u8[:]) -> u8[>..] {
    var gh: u8[>..] = [];
    if !env("GOOSE_HOME", gh) || gh.len == 0 {
        gh.append(wdir[..]);
        gh.append("/gh");
        let _ = fs::make_dirs(gh[..]);
    }
    var eb: u8[>..] = [];
    eb.append("GOOSE_HOME=");
    eb.append(gh[..]);
    eb.push(0);
    return eb;
}

// ---- [1/7] Lock-Free Vyukov MPSC Mailbox + TLA+ Proof + 8P->1C Stress ----
struct MpscTagA { prod: i64, seq: i64 }
struct MpscTagB { prod: i64, seq: i64 }
struct MpscDone { sum: i64, count: i64, fifo_ok: bool }

thread_fn mpsc_producer(cons_tid: i64, pid_idx: i64, n_msgs: i64) {
    for s in 0..n_msgs {
        if (s & 3) == 0 {
            while !mput(cons_tid, MpscTagB { prod: pid_idx, seq: s }) {}
        } else {
            while !mput(cons_tid, MpscTagA { prod: pid_idx, seq: s }) {}
        }
    }
}

thread_fn mpsc_consumer(n_prods: i64, n_per_prod: i64, main_tid: i64) {
    var last_a: i64[8] = [-1; 8];
    var last_b: i64[8] = [-1; 8];
    var total_a: i64 = 0;
    var total_b: i64 = 0;
    var sum: i64 = 0;
    var fifo_ok = true;
    let expect_b = n_prods * ((n_per_prod + 3) / 4);
    let expect_a = n_prods * n_per_prod - expect_b;
    // Alternate draining TagA and TagB to exercise consumer-private tag demux!
    while total_a < expect_a || total_b < expect_b {
        if total_a < expect_a {
            let ma = mget<MpscTagA>();
            if ma.seq <= last_a[ma.prod] { fifo_ok = false; }
            last_a[ma.prod] = ma.seq;
            sum += ma.seq;
            total_a += 1;
        }
        if total_b < expect_b {
            let mb = mget<MpscTagB>();
            if mb.seq <= last_b[mb.prod] { fifo_ok = false; }
            last_b[mb.prod] = mb.seq;
            sum += mb.seq;
            total_b += 1;
        }
    }
    let _ = mput(main_tid, MpscDone { sum: sum, count: total_a + total_b, fifo_ok: fifo_ok });
}

thread_fn short_lived_target() {
    sleep_ms(1);
    let _, _ = mpoll<MpscTagA>();
}

fn test_1_mpsc_and_tla(s: test::Suite&, gexe: const u8[:], env_s: const u8[:]) {
    // 1a. Verify both TLA+ specs (`addressed_queues_mpsc.tla` + original `addressed_queues.tla`).
    let r_mpsc = proc::run([gexe, "tla", "check", "docs/design/addressed_queues_mpsc.tla", "--check-coverage"], "", env_s);
    let r_orig = proc::run([gexe, "tla", "check", "docs/design/addressed_queues.tla"], "", env_s);
    let tla_ok = r_mpsc.code == 0 && r_orig.code == 0;
    if !tla_ok {
        print("TLA failed: mpsc=", r_mpsc.code, " ", r_mpsc.out[..], r_mpsc.err[..],
              " orig=", r_orig.code, " ", r_orig.out[..], r_orig.err[..], "\n");
    }
    test::check(s, "tla_addressed_queues_mpsc_and_orig", tla_ok);

    // 1b. 8P->1C Lock-Free Vyukov MPSC stress & throughput (200,000 messages across 2 tags).
    let n_prods: i64 = 8;
    let n_per: i64 = 25000;
    let t0 = clock_ns();
    let cons = thread_spawn(mpsc_consumer, n_prods, n_per, worker_id());
    var ptids: i64[8] = [-1; 8];
    for p in 0..n_prods {
        ptids[p] = thread_spawn(mpsc_producer, cons, p, n_per);
    }
    let done = mget<MpscDone>();
    for p in 0..n_prods { thread_wait(ptids[p]); }
    thread_wait(cons);
    let dt_ms = (clock_ns() - t0) as f64 / 1000000.0;
    let expect_sum = n_prods * (n_per * (n_per - 1) / 2);
    let mmsg_s = (done.count / 1000000.0) / max(0.0001, dt_ms / 1000.0);
    print("  [47A MPSC 8P->1C] ", done.count, " msgs in ", dt_ms, " ms (", mmsg_s, " Mmsg/s)\n");

    // 1c. Worker-exit pin_state race torture: send continuously to workers exiting concurrently (zero UAF!).
    var race_ok = true;
    for r in 0..32 {
        let wt = thread_spawn(short_lived_target);
        for k in 0..200 {
            let _ = mput(wt, MpscTagA { prod: 0, seq: k });
        }
        thread_wait(wt);
        // After join, mput must return false cleanly!
        if mput(wt, MpscTagA { prod: 0, seq: 999 }) { race_ok = false; }
    }
    // 1d. Bounded depth rejection (qlimit), mwait timeout, and Linux mail_fd wakeup!
    qlimit<MpscTagB>(4);
    var cap_ok = true;
    let self_tid = worker_id();
    for k in 0..4 {
        if !mput(self_tid, MpscTagB { prod: 0, seq: k }) { cap_ok = false; }
    }
    if mput(self_tid, MpscTagB { prod: 0, seq: 99 }) { cap_ok = false; } // 5th MUST be rejected!
    for k in 0..4 {
        let m = mget<MpscTagB>();
        if m.seq != k { cap_ok = false; }
    }
    let _, mw_ok = mget<MpscTagB>(15);
    if mw_ok { cap_ok = false; } // empty mailbox MUST time out cleanly!
    if TARGET_OS == "linux" && mail_fd() < 0 { cap_ok = false; }
    qlimit<MpscTagB>(1000000);

    test::check(s, "vyukov_mpsc_8p1c_fifo_demux_and_exit_pin_safe",
                done.count == n_prods * n_per && done.sum == expect_sum && done.fifo_ok && race_ok && cap_ok);
}

// ---- [2/7] Pipelined Zero-Copy io_ring TX SharedPage Queue ----
fn test_2_io_ring_tx_sp_queue(s: test::Suite&) {
    let ring = io_ring::ring_new(64, 64, 4096);
    assert(ring > 0);
    defer io_ring::ring_free(ring);
    let _ = io_ring::set_tx_cap(ring, 4 * 1024 * 1024);
    let lfd = io_ring::listen(ring, "127.0.0.1", 0, false);
    let port = io_ring::local_port(ring);
    assert(lfd >= 0 && port > 0);

    let cfd, ok_c = tcp::connect("127.0.0.1", port, 5000);
    assert(ok_c);
    defer { let _ = tcp::close(cfd); }

    var evk: i64[>..] = [];
    var evs: i64[>..] = [];
    var evg: i64[>..] = [];
    var eva: i64[>..] = [];
    var evl: i64[>..] = [];
    var srv_slot: i64 = -1;
    var srv_gen: i64 = 0;
    for _ in 0..20 {
        let nev = io_ring::wait(ring, evk, evs, evg, eva, evl, 100);
        for i in 0..nev {
            if evk[i] == io_ring::EV_ACCEPT {
                srv_slot = evs[i];
                srv_gen = evg[i];
            } else if evk[i] == io_ring::EV_RECV {
                let lease = io_ring::acquire_rx(ring, evs[i], eva[i], evl[i]);
                io_ring::release(lease);
            }
        }
        if srv_slot >= 0 { break; }
    }
    assert(srv_slot >= 0);

    // Allocate a 256 KiB SharedPage (large enough to make WSASend / io_uring SEND async in-flight!)
    // and submit 4 pipelined sends back-to-back without polling between them!
    let chunk_sz: i64 = 262144;
    var raw_pg, ok_pg = page_alloc<u8>(chunk_sz);
    assert(ok_pg);
    var fill: u8[>..] = [];
    fill.resize(chunk_sz, 0x5A);
    for i in 0..chunk_sz { fill[i] = ((i * 13 + 7) & 0xFF) as! u8; }
    assert(page_write_bytes(raw_pg, 0, fill[..]));
    let sp = freeze_shared(raw_pg);

    let n_chunks: i64 = 4;
    var all_sub = true;
    for _ in 0..n_chunks {
        if !io_ring::submit_send_shared(ring, srv_slot, srv_gen, sp, 0, chunk_sz) {
            all_sub = false;
        }
    }
    let queued = io_ring::tx_sp_queued(ring);
    let fallbacks = io_ring::tx_sp_fallbacks(ring);

    // Drain all `n_chunks * chunk_sz` bytes on client while driving server ring!
    var got_total: i64 = 0;
    let expect_total = n_chunks * chunk_sz;
    var rbuf: u8[>..] = [];
    var byte_ok = true;
    for _ in 0..400 {
        let nev = io_ring::wait(ring, evk, evs, evg, eva, evl, 5);
        for i in 0..nev {
            if evk[i] == io_ring::EV_RECV {
                let lease = io_ring::acquire_rx(ring, evs[i], eva[i], evl[i]);
                io_ring::release(lease);
            }
        }
        if got_total < expect_total {
            rbuf.clear();
            let nr = tcp::recv(cfd, rbuf, 20);
            if nr > 0 {
                for j in 0..nr {
                    let pos = (got_total + j) % chunk_sz;
                    if rbuf[j] != fill[pos] { byte_ok = false; break; }
                }
                got_total += nr;
            }
        }
        if got_total >= expect_total && io_ring::tx_pending(ring, srv_slot, srv_gen) == 0 { break; }
    }
    let refs_after = shared_refs(sp);
    shared_release(sp);
    print("  [47A io_ring TX SP] queued=", queued, " fallbacks=", fallbacks,
          " got=", got_total, "/", expect_total, " refs=", refs_after, "\n");
    // On Linux io_uring, 4 back-to-back submits must actively exercise the 8-slot tx_sp_q (queued >= 2).
    // On fast Win32 loopback IOCP sync-skip, WSASend may complete inline (queued >= 0), with 0 fallbacks either way.
    let q_ok = if TARGET_OS == "linux" { queued >= 2 } else { queued >= 0 };
    test::check(s, "io_ring_pipelined_send_shared_zero_fallback",
                all_sub && q_ok && fallbacks == 0 && got_total == expect_total && byte_ok && refs_after == 1);
}

// ---- [3/7] CP-147b NUMA + gfork_node --workers ----
fn test_3_numa_and_workers(s: test::Suite&, gexe: const u8[:], env_s: const u8[:]) {
    let nd = numa_node();
    var hb, ok_hb = alloc_huge_numa(131072, nd);
    var rw_ok = false;
    if ok_hb {
        let pat: u8[64] = [0xA5; 64];
        var out: u8[64] = [0; 64];
        rw_ok = huge_write(hb, 4096, pat[..]) && huge_read(hb, 4096, out[..]) && out[0] == 0xA5 && out[63] == 0xA5;
    }
    free_huge(hb);
    let r_chk = proc::run([gexe, "check", "bench/gfork_kv/gfork_node.goose"], "", env_s);
    if r_chk.code != 0 { print("gfork_node check err: ", r_chk.out[..], r_chk.err[..], "\n"); }
    test::check(s, "cp147b_numa_alloc_and_gfork_node_workers", nd >= 0 && ok_hb && rw_ok && r_chk.code == 0);
}

// ---- [4/7] CP-158 proc::Child timeout / stderr / kill_tree + Win32/Linux prof ----
fn test_4_proc_and_prof(s: test::Suite&, gexe: const u8[:], wdir: const u8[:], env_s: const u8[:]) {
    // Compile a tiny cross-platform helper child program for deterministic timeout/stderr/stdin tests!
    var h_src: u8[>..] = [];
    fs::join(h_src, wdir[..], "child_helper.goose");
    var h_exe: u8[>..] = [];
    fs::join(h_exe, wdir[..], if TARGET_OS == "windows" { "child_helper.exe" } else { "child_helper" });
    let code = """
import std, os;
fn main() {
    let av = args();
    if av.len >= 2 && av[1] == "hang" {
        write_stdout("BOOT\n");
        flush_stdout();
        write_stderr("ERR_HANG_MARKER");
        sleep_ms(30000);
        return;
    }
    if av.len >= 2 && av[1] == "echo" {
        var buf: u8[>..] = [];
        read_stdin(buf);
        write_stderr("ERR_ECHO_OK");
        write_stdout(buf[..]);
        flush_stdout();
        return;
    }
}
""";
    assert(write_file(h_src[..], code));
    let r_b = proc::run([gexe, "build", h_src[..], "-o", h_exe[..]], "", env_s);
    assert(r_b.code == 0);

    // 4a. Interactive Child: read_line_timeout returns 1 on "BOOT", then -1 on timeout, read_stderr captures stderr, kill_tree exits cleanly!
    var ch, ok_sp = proc::spawn_ex([cs(h_exe[..]), "hang"], "", "", true);
    assert(ok_sp);
    var ln: u8[>..] = [];
    let rc1 = proc::read_line_timeout(ch, ln, 3000);
    let t0 = clock_ns();
    var ln2: u8[>..] = [];
    let rc2 = proc::read_line_timeout(ch, ln2, 120);
    let to_ms = (clock_ns() - t0) / 1000000;
    var eb: u8[>..] = [];
    let _ = proc::read_stderr(ch, eb);
    let _ = proc::kill_tree(ch);
    let child_ok = rc1 == 1 && ln[..] == "BOOT" && rc2 == -1 && to_ms >= 80 && to_ms < 2000 &&
                   find_bytes(eb[..], "ERR_HANG_MARKER") >= 0;

    // 4b. proc::Cmd stdin + timeout_ms > 0 + stderr preservation!
    var argv_echo: u8[>..] = [];
    proc::sh_push_arg(argv_echo, h_exe[..]);
    proc::sh_push_arg(argv_echo, "echo");
    let cmd_ok = proc::Cmd { argv: argv_echo[..], cwd_dir: [], env_buf: [], stdin_buf: "hello-47a", has_stdin: true, timeout_ms: 3000 };
    let r_echo = proc::run(copy(cmd_ok));
    let echo_ok = r_echo.code == 0 && r_echo.out[..] == "hello-47a" &&
                  find_bytes(r_echo.err[..], "ERR_ECHO_OK") >= 0;

    var argv_hang: u8[>..] = [];
    proc::sh_push_arg(argv_hang, h_exe[..]);
    proc::sh_push_arg(argv_hang, "hang");
    let cmd_hang = proc::Cmd { argv: argv_hang[..], cwd_dir: [], env_buf: [], stdin_buf: "x", has_stdin: true, timeout_ms: 150 };
    let r_hang = proc::run(copy(cmd_hang));
    let hang_ok = r_hang.code == -2 && find_bytes(r_hang.err[..], "ERR_HANG_MARKER") >= 0;

    // 4c. Cross-OS prof::proc_peak_rss_kib & proc_cpu_ticks (non-zero on Win11 AND WSL2!).
    let rss = prof::proc_peak_rss_kib(pid());
    let ticks = prof::proc_cpu_ticks(pid());
    print("  [47A CP-158] rss_kib=", rss, " ticks_ok=", ticks.ok, " u=", ticks.utime, " s=", ticks.stime,
          " child_ok=", child_ok, " echo_ok=", echo_ok, " hang_ok=", hang_ok,
          " rc1=", rc1, " rc2=", rc2, " to_ms=", to_ms, " eb=[", eb[..], "] r_echo=", r_echo.code,
          " r_hang=", r_hang.code, " r_hang_err=[", r_hang.err[..], "]\n");
    test::check(s, "cp158_proc_timeout_stderr_kill_tree_and_prof_parity",
                child_ok && echo_ok && hang_ok && rss > 0 && ticks.ok);
}

// ---- [5/7] Hosted --shared --flat-c-abi --symbol-prefix 64-thread Dual-Dylib Stress + CP-164 ----
fn test_5_hosted_dylib_64t(s: test::Suite&, gexe: const u8[:], wdir: const u8[:], env_s: const u8[:]) {
    var liba_src: u8[>..] = []; fs::join(liba_src, wdir[..], "liba.goose");
    var libb_src: u8[>..] = []; fs::join(libb_src, wdir[..], "libb.goose");
    let ext = if TARGET_OS == "windows" { ".dll" } else { ".so" };
    var liba_bin: u8[>..] = []; fs::join(liba_bin, wdir[..], str("liba", ext)[..]);
    var libb_bin: u8[>..] = []; fs::join(libb_bin, wdir[..], str("libb", ext)[..]);
    var liba_hdr: u8[>..] = []; fs::join(liba_hdr, wdir[..], "liba.h");
    var libb_hdr: u8[>..] = []; fs::join(libb_hdr, wdir[..], "libb.h");

    let src_a = """
import std;
struct PairAbi { a: i64, b: i32, tag: u8 }
export fn add_fast(x: i64, y: i64) -> i64 { return ((x as! u64) + (y as! u64)) as! i64; }
export fn sum_bytes(xs: const u8[:]) -> i64 {
    var acc: i64 = 0;
    for i in 0..xs.len { acc += xs[i]; }
    return acc;
}
export fn make_pair(a: i64, b: i32) -> PairAbi { return PairAbi { a: a, b: b, tag: 7 }; }
export fn may_panic(idx: i64) -> i64 {
    var arr: i64[4] = [10, 20, 30, 40];
    return arr[idx];
}
export fn par_sum(n: i64) -> i64 {
    var xs: i64[>..] = [];
    xs.resize(n, 0);
    par for i in 0..n { xs[i] = i + 1; }
    var acc: i64 = 0;
    for i in 0..n { acc += xs[i]; }
    return acc;
}
""";
    let src_b = """
import std;
export fn add_fast(x: i64, y: i64) -> i64 { return (((x as! u64) + (y as! u64)) * 10) as! i64; }
export fn sum_bytes(xs: const u8[:]) -> i64 { return xs.len * 3; }
""";
    assert(write_file(liba_src[..], src_a));
    assert(write_file(libb_src[..], src_b));

    let ra = proc::run([gexe, "build", "--release", "--shared", "--flat-c-abi",
                        "--symbol-prefix=liba_", "--header", liba_hdr[..],
                        "-o", liba_bin[..], liba_src[..]], "", env_s);
    let rb = proc::run([gexe, "build", "--release", "--shared", "--flat-c-abi",
                        "--symbol-prefix=libb_", "--header", libb_hdr[..],
                        "-o", libb_bin[..], libb_src[..]], "", env_s);
    var ha: u8[>..] = [];
    let ha_ok = read_file(liba_hdr[..], ha);
    let hdr_checks = ha_ok &&
                     find_bytes(ha[..], "liba_goose_init") >= 0 &&
                     find_bytes(ha[..], "liba_goose_last_error") >= 0 &&
                     find_bytes(ha[..], "_Static_assert(sizeof(PairAbi_g)") >= 0 &&
                     find_bytes(ha[..], "_Static_assert(offsetof(struct PairAbi_g, ") >= 0 &&
                     find_bytes(ha[..], "const uint8_t *") >= 0;
    if ra.code != 0 || rb.code != 0 || !hdr_checks {
        print("dylib build failed: ra=", ra.code, " ", ra.out[..], ra.err[..],
              " rb=", rb.code, " ", rb.out[..], rb.err[..], "\n");
    }

    // Verify Axiom A3 checkfree elides setjmp on `add_fast` in emitted C!
    var liba_c: u8[>..] = []; fs::join(liba_c, wdir[..], "liba_check.c");
    let rc_emit = proc::run([gexe, "--flat-c-abi", "--symbol-prefix=liba_", "--header", liba_hdr[..],
                             "-o", liba_c[..], liba_src[..]], "", env_s);
    var ca: u8[>..] = [];
    let ca_ok = rc_emit.code == 0 && read_file(liba_c[..], ca) &&
                find_bytes(ca[..], "Axiom A3 checkfree: GS_HOSTED_LIB setjmp elided") >= 0;

    // Compile & run 64-thread C host loading BOTH liba & libb simultaneously!
    var host_c: u8[>..] = []; fs::join(host_c, wdir[..], "host64.c");
    var host_exe: u8[>..] = []; fs::join(host_exe, wdir[..], if TARGET_OS == "windows" { "host64.exe" } else { "host64" });
    let c_src = """
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "liba.h"
#include "libb.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <process.h>
typedef HANDLE th_t;
#define TH_RET unsigned __stdcall
#else
#include <pthread.h>
#include <signal.h>
#include <unistd.h>
typedef pthread_t th_t;
#define TH_RET void *
static void dummy_segv(int s) { (void)s; _exit(99); }
#endif

typedef struct { int tid; int ok; } warg;

static TH_RET worker(void *p) {
    warg *w = (warg *)p;
    int ok = 1;
    /* NOTE: NO manual goose_thread_attach/detach! Tests H3 auto-attach & FLS/pthread auto-detach! */
    if (liba_add_fast(w->tid, 5) != w->tid + 5) ok = 0;
    if (libb_add_fast(w->tid, 5) != (w->tid + 5) * 10) ok = 0;
    uint8_t msg[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    if (liba_sum_bytes(msg, 8) != 36) ok = 0;
    if (libb_sum_bytes(msg, 8) != 24) ok = 0;
    /* P1-4: NULL ptr + positive length must trap cleanly into TLS error, never SIGSEGV/AV! */
    if (liba_sum_bytes(NULL, 8) != 0) ok = 0;
    gs_i64 nlen = 0;
    if (liba_goose_last_error(&nlen) == NULL || nlen <= 0) ok = 0;
    PairAbi_g pr = liba_make_pair(w->tid * 100, w->tid);
    if (pr.a_g != w->tid * 100 || pr.b_g != w->tid || pr.tag_g != 7) ok = 0;

    /* H1: Deliberately trigger OOB panics 16 times -> MUST NOT kill host & MUST rewind stacks! */
    for (int k = 0; k < 16 && ok; k++) {
        gs_i64 v = liba_may_panic(99);
        gs_i64 elen = 0;
        const char *emsg = liba_goose_last_error(&elen);
        if (v != 0 || !emsg || elen <= 0) { ok = 0; break; }
        /* Subsequent valid call on the SAME thread must succeed cleanly and clear error! */
        if (liba_may_panic(2) != 30) { ok = 0; break; }
        if (liba_goose_last_error(&elen) != NULL || elen != 0) { ok = 0; break; }
    }
    w->ok = ok;
    return 0;
}

int main(void) {
#ifndef _WIN32
    /* H2: Install a custom SIGSEGV handler before goose_init and verify Goose NEVER overwrites it! */
    struct sigaction want, got;
    memset(&want, 0, sizeof(want));
    want.sa_handler = dummy_segv;
    sigaction(SIGSEGV, &want, NULL);
#endif
    liba_goose_init(0, NULL);
    libb_goose_init(0, NULL);
#ifndef _WIN32
    memset(&got, 0, sizeof(got));
    sigaction(SIGSEGV, NULL, &got);
    if (got.sa_handler != dummy_segv) {
        fprintf(stderr, "H2 FAILED: SIGSEGV handler was hijacked!\n");
        return 10;
    }
#endif
    warg args[64];
    th_t ths[64];
    for (int i = 0; i < 64; i++) {
        args[i].tid = i;
        args[i].ok = 0;
#ifdef _WIN32
        ths[i] = (HANDLE)_beginthreadex(NULL, 0, worker, &args[i], 0, NULL);
#else
        pthread_create(&ths[i], NULL, worker, &args[i]);
#endif
    }
    int all_ok = 1;
    for (int i = 0; i < 64; i++) {
#ifdef _WIN32
        WaitForSingleObject(ths[i], INFINITE);
        CloseHandle(ths[i]);
#else
        pthread_join(ths[i], NULL);
#endif
        if (!args[i].ok) all_ok = 0;
    }
    /* H4: Exercise par for pool -> gs_par_stop() on goose_exit() -> clean re-init cycle! */
    if (liba_par_sum(512) != 512 * 513 / 2) all_ok = 0;
    /* H3/H4: All 64 threads auto-detached via FLS/pthread destructors -> goose_exit MUST succeed! */
    liba_goose_exit();
    libb_goose_exit();
    /* Verify re-init after gs_par_stop() does NOT crash or hang (P0-1 regression test)! */
    liba_goose_init(0, NULL);
    if (liba_par_sum(256) != 256 * 257 / 2) all_ok = 0;
    liba_goose_exit();
    if (!all_ok) return 11;
    printf("HOST_64T_DUAL_DYLIB_OK\n");
    return 0;
}
""";
    assert(write_file(host_c[..], c_src));
    var cc_ok = false;
    var run_ok = false;
    if ra.code == 0 && rb.code == 0 {
        if TARGET_OS == "windows" {
            var liba_imp: u8[>..] = []; fs::join(liba_imp, wdir[..], "liba.lib");
            var libb_imp: u8[>..] = []; fs::join(libb_imp, wdir[..], "libb.lib");
            let la = if file_exists(liba_imp[..]) { liba_imp[..] } else { liba_bin[..] };
            let lb = if file_exists(libb_imp[..]) { libb_imp[..] } else { libb_bin[..] };
            let rcc = proc::run(["clang", "-std=c11", "-O2", "-I", wdir[..], host_c[..], la, lb,
                                 "-o", host_exe[..]], "", env_s);
            cc_ok = rcc.code == 0;
            if !cc_ok { print("host64 win cc err: ", rcc.out[..], rcc.err[..], "\n"); }
        } else {
            let rcc = proc::run(["cc", "-std=c11", "-O2", "-pthread", "-I", wdir[..], host_c[..],
                                 liba_bin[..], libb_bin[..],
                                 str("-Wl,-rpath,", wdir[..])[..], "-o", host_exe[..]], "", env_s);
            cc_ok = rcc.code == 0;
            if !cc_ok { print("host64 posix cc err: ", rcc.out[..], rcc.err[..], "\n"); }
        }
        if cc_ok {
            let rr = proc::run([cs(host_exe[..])], "", env_s);
            run_ok = rr.code == 0 && find_bytes(rr.out[..], "HOST_64T_DUAL_DYLIB_OK") >= 0;
            if !run_ok { print("host64 run err: rc=", rr.code, " out=", rr.out[..], " err=", rr.err[..], "\n"); }
        }
    }

    // CP-164: verify GOOSE_HOME with spaces builds cleanly (with native packages + @rsp + objs.rsp)!
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var sp_home: u8[>..] = []; fs::join(sp_home, td[..], str("goose home with space ", pid())[..]);
    let _ = fs::make_dirs(sp_home[..]);
    defer { let _ = fs::remove_tree(sp_home[..]); }
    var sp_env: u8[>..] = [];
    sp_env.append("GOOSE_HOME=");
    sp_env.append(sp_home[..]);
    sp_env.push(0);
    var sp_exe: u8[>..] = []; fs::join(sp_exe, sp_home[..], if TARGET_OS == "windows" { "sp_test.exe" } else { "sp_test" });
    let r_sp = proc::run([gexe, "build", "tools/replay.goose", "-o", sp_exe[..]], "", sp_env[..]);
    if r_sp.code != 0 { print("CP-164 space GOOSE_HOME failed: ", r_sp.out[..], r_sp.err[..], "\n"); }

    test::check(s, "hosted_dylib_h1_h6_64t_dual_prefix_and_cp164",
                ra.code == 0 && rb.code == 0 && hdr_checks && ca_ok && cc_ok && run_ok && r_sp.code == 0);
}

// ---- [6/7] packages/gfork_bridge/gfork_bridge.goose Cross-ThreadPool Generation-Tagged Handles ----
fn test_6_gfork_bridge_cross_thread(s: test::Suite&, gexe: const u8[:], wdir: const u8[:], env_s: const u8[:]) {
    let ext = if TARGET_OS == "windows" { ".dll" } else { ".so" };
    var br_bin: u8[>..] = []; fs::join(br_bin, wdir[..], str("gfork_br", ext)[..]);
    var br_hdr: u8[>..] = []; fs::join(br_hdr, wdir[..], "gfork_br.h");
    let rb = proc::run([gexe, "build", "--release", "--shared", "--flat-c-abi",
                        "--header", br_hdr[..], "-o", br_bin[..],
                        "packages/gfork_bridge/gfork_bridge.goose"], "", env_s);
    if rb.code != 0 { print("gfork_bridge build err: ", rb.out[..], rb.err[..], "\n"); }

    var hc: u8[>..] = []; fs::join(hc, wdir[..], "br_host.c");
    var hexe: u8[>..] = []; fs::join(hexe, wdir[..], if TARGET_OS == "windows" { "br_host.exe" } else { "br_host" });
    let c_src = """
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "gfork_br.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <process.h>
typedef HANDLE th_t;
#define TH_RET unsigned __stdcall
#else
#include <pthread.h>
typedef pthread_t th_t;
#define TH_RET void *
#endif

static gs_i64 g_handle = 0;

static TH_RET t_open(void *p) { (void)p; g_handle = gfork_kv_shared_open(2); return 0; }
static TH_RET t_put(void *p) {
    int *ok = (int *)p;
    *ok = (gfork_kv_put(g_handle, (const uint8_t *)"alpha", 5, (const uint8_t *)"value-47a", 9) > 0);
    return 0;
}
static TH_RET t_get(void *p) {
    int *ok = (int *)p;
    gs_i64 len = 0;
    const uint8_t *v = gfork_kv_get(g_handle, (const uint8_t *)"alpha", 5, &len);
    *ok = (gfork_kv_last_found() && len == 9 && memcmp(v, "value-47a", 9) == 0 && gfork_kv_count(g_handle) == 1);
    return 0;
}
static TH_RET t_close(void *p) { (void)p; gfork_kv_close(g_handle); return 0; }
static TH_RET t_conc_worker(void *p) {
    int *ok = (int *)p;
    int tid = *ok;
    *ok = 1;
    char kbuf[32], vbuf[32];
    for (int i = 0; i < 8; i++) {
        int kl = snprintf(kbuf, sizeof(kbuf), "k_%d_%d", tid, i);
        int vl = snprintf(vbuf, sizeof(vbuf), "v_%d_%d", tid, i);
        if (gfork_kv_put(g_handle, (const uint8_t *)kbuf, kl, (const uint8_t *)vbuf, vl) <= 0) { *ok = 0; break; }
        gs_i64 gl = 0;
        const uint8_t *gv = gfork_kv_get(g_handle, (const uint8_t *)kbuf, kl, &gl);
        if (!gfork_kv_last_found() || gl != vl || memcmp(gv, vbuf, (size_t)vl) != 0) { *ok = 0; break; }
    }
    return 0;
}

static void run_one(TH_RET (*fn)(void *), void *arg) {
#ifdef _WIN32
    th_t t = (HANDLE)_beginthreadex(NULL, 0, fn, arg, 0, NULL);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
#else
    th_t t;
    pthread_create(&t, NULL, fn, arg);
    pthread_join(t, NULL);
#endif
}

int main(void) {
    goose_init(0, NULL);
    if (gfork_hash_u64(42) == 0) return 1;
    /* Coexistence check: legacy handle (1..65535) alongside shared handle (>= 65536). */
    gs_i64 leg = gfork_kv_open(2);
    if (leg != 1) return 10;
    /* Open on Thread 1 and let Thread 1 EXIT before Thread 2/3/4 use the handle! */
    run_one(t_open, NULL);
    if (g_handle < 65536) return 2;
    /* Forged upper-bit handle MUST be rejected (P0-4 regression check)! */
    gs_i64 forged = g_handle | ((gs_i64)1 << 50);
    if (gfork_kv_put(forged, (const uint8_t *)"bad", 3, (const uint8_t *)"x", 1) != 0) return 11;
    int ok_put = 0, ok_get = 0;
    run_one(t_put, &ok_put);
    run_one(t_get, &ok_get);
    /* Concurrent 4-thread SharedKvTable RPC stress! */
    th_t cths[4];
    int cargs[4] = { 0, 1, 2, 3 };
    for (int i = 0; i < 4; i++) {
#ifdef _WIN32
        cths[i] = (HANDLE)_beginthreadex(NULL, 0, t_conc_worker, &cargs[i], 0, NULL);
#else
        pthread_create(&cths[i], NULL, t_conc_worker, &cargs[i]);
#endif
    }
    int conc_ok = 1;
    for (int i = 0; i < 4; i++) {
#ifdef _WIN32
        WaitForSingleObject(cths[i], INFINITE);
        CloseHandle(cths[i]);
#else
        pthread_join(cths[i], NULL);
#endif
        if (!cargs[i]) conc_ok = 0;
    }
    run_one(t_close, NULL);
    gfork_kv_close(leg);
    /* Stale handle MUST be rejected after close (anti-ABA)! */
    int stale_ok = !gfork_kv_exists(g_handle, (const uint8_t *)"alpha", 5);
    gs_i64 h2 = gfork_kv_shared_open(2);
    int gen_bumped = (h2 >= 65536 && h2 != g_handle);
    gfork_kv_close(h2);
    goose_exit();
    if (!ok_put || !ok_get || !conc_ok || !stale_ok || !gen_bumped) return 3;
    printf("BRIDGE_CROSS_THREAD_OK\n");
    return 0;
}
""";
    assert(write_file(hc[..], c_src));
    var cc_ok = false;
    var run_ok = false;
    if rb.code == 0 {
        if TARGET_OS == "windows" {
            var br_imp: u8[>..] = []; fs::join(br_imp, wdir[..], "gfork_br.lib");
            let lb = if file_exists(br_imp[..]) { br_imp[..] } else { br_bin[..] };
            let rcc = proc::run(["clang", "-std=c11", "-O2", "-I", wdir[..], hc[..], lb, "-o", hexe[..]], "", env_s);
            cc_ok = rcc.code == 0;
            if !cc_ok { print("br_host win cc err: ", rcc.out[..], rcc.err[..], "\n"); }
        } else {
            let rcc = proc::run(["cc", "-std=c11", "-O2", "-pthread", "-I", wdir[..], hc[..],
                                 br_bin[..], str("-Wl,-rpath,", wdir[..])[..], "-o", hexe[..]], "", env_s);
            cc_ok = rcc.code == 0;
            if !cc_ok { print("br_host posix cc err: ", rcc.out[..], rcc.err[..], "\n"); }
        }
        if cc_ok {
            let rr = proc::run([cs(hexe[..])], "", env_s);
            run_ok = rr.code == 0 && find_bytes(rr.out[..], "BRIDGE_CROSS_THREAD_OK") >= 0;
            if !run_ok { print("br_host run err: rc=", rr.code, " out=", rr.out[..], " err=", rr.err[..], "\n"); }
        }
    }
    test::check(s, "gfork_bridge_cross_threadpool_generation_handles", rb.code == 0 && cc_ok && run_ok);
}

// ---- [7/7] test/gpu_math_sfu_test.goose ----
fn test_7_gpu_sfu_and_async(s: test::Suite&, gexe: const u8[:], wdir: const u8[:], env_s: const u8[:]) {
    var g_bin: u8[>..] = []; fs::join(g_bin, wdir[..], if TARGET_OS == "windows" { "gpu_sfu.exe" } else { "gpu_sfu" });
    let rb = proc::run([gexe, "build", "test/gpu_math_sfu_test.goose", "-o", g_bin[..]], "", env_s);
    var run_ok = false;
    if rb.code == 0 {
        let rr = proc::run([cs(g_bin[..])], "", env_s);
        run_ok = rr.code == 0;
        if !run_ok { print("gpu_sfu run err: rc=", rr.code, " out=", rr.out[..], " err=", rr.err[..], "\n"); }
        else { print("  [47A GPU SFU] ", rr.out[..]); }
    } else {
        print("gpu_sfu build err: ", rb.out[..], rb.err[..], "\n");
    }
    test::check(s, "cp161_gpu_math_sfu_par_and_async_readback", rb.code == 0 && run_ok);
}

fn main() {
    var s = test::begin();
    let gexe = goose_bin_path();
    let wdir = mk_work("verify");
    let env_s = host_env(wdir[..]);

    test_1_mpsc_and_tla(s, gexe[..], env_s[..]);
    test_2_io_ring_tx_sp_queue(s);
    test_3_numa_and_workers(s, gexe[..], env_s[..]);
    test_4_proc_and_prof(s, gexe[..], wdir[..], env_s[..]);
    test_5_hosted_dylib_64t(s, gexe[..], wdir[..], env_s[..]);
    test_6_gfork_bridge_cross_thread(s, gexe[..], wdir[..], env_s[..]);
    test_7_gpu_sfu_and_async(s, gexe[..], wdir[..], env_s[..]);

    let _ = fs::remove_tree(wdir[..]);
    if test::finish(s, "phase47a_verify") != 0 { exit(1); }
}
