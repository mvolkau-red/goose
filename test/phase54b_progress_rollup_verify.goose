// Stage 54B (`54B-PROGRESS-LOCKDEP-ROLLUP`) Verification Suite:
//   1. 0%-tax BREACH runtime gate (`web_rt::Ctx.no_compress` + `web_rt::disable_compress`) across
//      HTTP/1.1 `send_bytes`/`send_streamed`, HTTP/2 `inject_h2_ctx`, keep-alive reset, static cache, and SSE.
//   2. Static comptime `checks::breach_guard()` (rejects `#secret` -> HTTP without `disable_compress` and
//      `#secret` -> direct compression; passes when mitigated via `web_rt::disable_compress`).
//   3. Decidable `lockdep` wait-cycle proof (`checks::lockdep_check_wait_graph` + static `checks::lockdep()`,
//      reusing `csr::csr_tarjan_scc`, strictly ignoring `try_lock`, catching self-loops & multi-node cycles).
//   4. `packages/gfork_tla/imdp.goose` fail-closed `build_imdp_from_dot` (`sum_lo > 1.0`, `NaN`, `S*(F+1)` overflow)
//      + decidable finite-horizon K-step progress under fault budget F (`imdp_k_progress`).
//   5. Live mixed-version rolling upgrade (`1->2->3`) over `dual_vopr::RealOsEnv` loopback TCP + real OS
//      `SIGKILL` (`real_env_kill_and_reconnect`) + rollback + `linearize::sweep_line_reg` & `elle::check`!

import std, os, fs, proc, http, web_rt, checks, csr, gfork_prism, gfork_tla, gfork_cluster.dual_vopr;

fn run_goose_check_snippet(gbin: const u8[:], dir: const u8[:], name: const u8[:], src: const u8[:],
                           out_diag: u8[>..]&) -> i64 {
    out_diag.clear();
    let fpath = str(dir, "/", name);
    assert(write_file(fpath[..], src));
    let av: (const u8[:])[4] = [gbin, "check", "--no-cache", fpath[..]];
    let r = proc::run(av[..]);
    out_diag.append(r.out[..]);
    out_diag.append(r.err[..]);
    return r.code;
}

fn test_1_web_rt_breach_gate() -> bool {
    var big_body: u8[>..] = [];
    for _ in 0..64 { big_body.append("secret_token_alpha_beta_gamma_0123456789"); }
    assert(big_body.len >= 1024);

    let req_gz = "GET /sec HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: keep-alive\r\n\r\n";

    // 1a. Baseline anti-vacuous check: with `enable_gz = true` and `no_compress = false`, response IS gzip-compressed!
    var resp_gz: u8[>..] = [];
    let n1 = web_rt::inject_h1(req_gz, resp_gz, true) { ctx =>
        let port = http::open_response(ctx.conn_fd);
        web_rt::send_bytes(ctx, port, ctx.wbuf, 200, "text/plain", big_body[..]);
    };
    if n1 <= 0 || find(resp_gz[..], "Content-Encoding: gzip") < 0 {
        print("  FAIL T1a: baseline gzip did not fire\n");
        return false;
    }

    // 1b. With `web_rt::disable_compress(ctx)`, H1 `send_bytes` MUST NOT compress & MUST deliver raw body!
    var resp_raw: u8[>..] = [];
    let n2 = web_rt::inject_h1(req_gz, resp_raw, true) { ctx =>
        web_rt::disable_compress(ctx);
        let port = http::open_response(ctx.conn_fd);
        web_rt::send_bytes(ctx, port, ctx.wbuf, 200, "text/plain", big_body[..]);
    };
    if n2 <= 0 || find(resp_raw[..], "Content-Encoding:") >= 0 || find(resp_raw[..], big_body[..]) < 0 {
        print("  FAIL T1b: H1 send_bytes leaked compression under disable_compress\n");
        return false;
    }

    // 1c. With `web_rt::disable_compress(ctx)`, H1 `send_streamed` MUST NOT compress!
    var resp_st: u8[>..] = [];
    let n3 = web_rt::inject_h1(req_gz, resp_st, true) { ctx =>
        web_rt::disable_compress(ctx);
        let port = http::open_response(ctx.conn_fd);
        web_rt::send_streamed(ctx, port, ctx.wbuf, 200, "text/plain") { out =>
            out.append(big_body[..]);
        };
    };
    if n3 <= 0 || find(resp_st[..], "Content-Encoding:") >= 0 || find(resp_st[..], big_body[..]) < 0 {
        print("  FAIL T1c: H1 send_streamed leaked compression under disable_compress\n");
        return false;
    }

    // 1d. Keep-alive pipelined reset: req #1 disables compression, req #2 on same Ctx MUST reset `no_compress = false`!
    let req_pipe = str(
        "GET /secret HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: keep-alive\r\n\r\n",
        "GET /public HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"
    );
    var resp_pipe: u8[>..] = [];
    let n4 = web_rt::inject_h1(req_pipe[..], resp_pipe, true) { ctx =>
        if web_rt::path(ctx) == "/secret" { web_rt::disable_compress(ctx); }
        let port = http::open_response(ctx.conn_fd);
        web_rt::send_bytes(ctx, port, ctx.wbuf, 200, "text/plain", big_body[..]);
    };
    let second_hdr = find(resp_pipe[16..], "HTTP/1.1 200 OK");
    if n4 <= 0 || second_hdr < 0 {
        print("  FAIL T1d: pipelined keep-alive did not emit 2 responses\n");
        return false;
    }
    let r1_slice = resp_pipe[..16 + second_hdr];
    let r2_slice = resp_pipe[16 + second_hdr..];
    if find(r1_slice, "Content-Encoding:") >= 0 || find(r2_slice, "Content-Encoding: gzip") < 0 {
        print("  FAIL T1d: keep-alive no_compress reset failed\n");
        return false;
    }

    // 1e. HTTP/2 `inject_h2_ctx` with `enable_gz = true`: compressed without `disable_compress`, raw WITH `disable_compress`!
    var h2_ctx = web_rt::Ctx { .. };
    var h2_st1: i64 = 0;
    var h2_b1:  u8[>..] = [];
    var h2_hb1: u8[>..] = [];
    var h2_no1: i64[>..] = []; var h2_nl1: i64[>..] = [];
    var h2_vo1: i64[>..] = []; var h2_vl1: i64[>..] = [];
    let ok_h2_1 = web_rt::inject_h2_ctx(h2_ctx, "GET", "/pub", "", "accept-encoding: gzip\r\n",
                                        h2_st1, h2_b1, h2_hb1, h2_no1, h2_nl1, h2_vo1, h2_vl1, 1, "localhost", true) { ctx =>
        let port = http::open_response(ctx.conn_fd);
        web_rt::send_bytes(ctx, port, ctx.wbuf, 200, "text/plain", big_body[..]);
    };
    if !ok_h2_1 || h2_st1 != 200 || h2_b1.len >= big_body.len {
        print("  FAIL T1e: H2 baseline compression did not shrink body\n");
        return false;
    }
    var h2_st2: i64 = 0;
    var h2_b2:  u8[>..] = [];
    var h2_hb2: u8[>..] = [];
    var h2_no2: i64[>..] = []; var h2_nl2: i64[>..] = [];
    var h2_vo2: i64[>..] = []; var h2_vl2: i64[>..] = [];
    let ok_h2_2 = web_rt::inject_h2_ctx(h2_ctx, "GET", "/sec", "", "accept-encoding: gzip\r\n",
                                        h2_st2, h2_b2, h2_hb2, h2_no2, h2_nl2, h2_vo2, h2_vl2, 3, "localhost", true) { ctx =>
        web_rt::disable_compress(ctx);
        let port = http::open_response(ctx.conn_fd);
        web_rt::send_bytes(ctx, port, ctx.wbuf, 200, "text/plain", big_body[..]);
    };
    if !ok_h2_2 || h2_st2 != 200 || h2_b2[..] != big_body[..] || find(h2_hb2[..], "content-encoding") >= 0 {
        print("  FAIL T1e: H2 disable_compress did not preserve uncompressed body\n");
        return false;
    }
    // 3rd H2 request on SAME `h2_ctx` MUST reset `no_compress = false` so compression resumes!
    var h2_st3: i64 = 0;
    var h2_b3:  u8[>..] = [];
    var h2_hb3: u8[>..] = [];
    var h2_no3: i64[>..] = []; var h2_nl3: i64[>..] = [];
    var h2_vo3: i64[>..] = []; var h2_vl3: i64[>..] = [];
    let ok_h2_3 = web_rt::inject_h2_ctx(h2_ctx, "GET", "/pub2", "", "accept-encoding: gzip\r\n",
                                        h2_st3, h2_b3, h2_hb3, h2_no3, h2_nl3, h2_vo3, h2_vl3, 5, "localhost", true) { ctx =>
        let port = http::open_response(ctx.conn_fd);
        web_rt::send_bytes(ctx, port, ctx.wbuf, 200, "text/plain", big_body[..]);
    };
    if !ok_h2_3 || h2_st3 != 200 || h2_b3.len >= big_body.len {
        print("  FAIL T1e-reset: H2 3rd request did not reset no_compress=false\n");
        return false;
    }

    // 1f. `open_live_sse`: baseline emits `Content-Encoding: gzip` when `no_compress = false`, suppresses when `true`!
    var sse_ctx = web_rt::Ctx { .. };
    var sse_w0: u8[>..] = [];
    let sse_p0 = http::open_response(0);
    web_rt::open_live_sse(sse_ctx, sse_p0, sse_w0, http::ENC_GZIP, "data: hi\n\n");
    if find(sse_w0[..], "Content-Encoding: gzip") < 0 {
        print("  FAIL T1f-0: open_live_sse baseline did not emit Content-Encoding: gzip\n");
        return false;
    }
    var sse_w: u8[>..] = [];
    web_rt::disable_compress(sse_ctx);
    let sse_port = http::open_response(0);
    web_rt::open_live_sse(sse_ctx, sse_port, sse_w, http::ENC_GZIP, "data: hi\n\n");
    if find(sse_w[..], "Content-Encoding:") >= 0 {
        print("  FAIL T1f: open_live_sse emitted Content-Encoding under no_compress\n");
        return false;
    }

    // 1g. Static asset cache respects `no_compress`: serves compressed when false, raw when true!
    var scache = web_rt::StaticAssetCache {};
    assert(web_rt::static_asset_add(scache, "/app.js", "text/javascript", big_body[..]));
    var sctx = web_rt::Ctx { .. };
    sctx.accept_enc = http::ENC_GZIP;
    sctx.no_compress = false;
    var sw1: u8[>..] = [];
    let sp1 = http::open_response(0);
    assert(web_rt::static_asset_serve(scache, sctx, sp1, sw1, "/app.js"));
    if find(sw1[..], "Content-Encoding: gzip") < 0 {
        print("  FAIL T1g: static asset baseline gzip failed\n");
        return false;
    }
    sctx.no_compress = true;
    var sw2: u8[>..] = [];
    let sp2 = http::open_response(0);
    assert(web_rt::static_asset_serve(scache, sctx, sp2, sw2, "/app.js"));
    if find(sw2[..], "Content-Encoding:") >= 0 || find(sw2[..], big_body[..]) < 0 {
        print("  FAIL T1g: static asset leaked compressed variant under no_compress\n");
        return false;
    }

    print("  PASS T1: web_rt 0%-tax BREACH gate (H1/H2/streamed/keep-alive/SSE/static)\n");
    return true;
}

fn test_2_static_breach_and_lockdep(gbin: const u8[:], work_dir: const u8[:]) -> bool {
    var diag: u8[>..] = [];

    // 2a. BAD BREACH: `#secret` param flows into `web_rt::send_bytes` WITHOUT `disable_compress` -> MUST FAIL!
    let breach_bad = """
import std, http, web_rt, checks;
#secret
struct ApiKey { bytes: u8[32] = [0; 32] }
fn handle_bad(ctx: web_rt::Ctx&, k: ApiKey) {
    let _ = k;
    let port = http::open_response(ctx.conn_fd);
    web_rt::send_bytes(ctx, port, ctx.wbuf, 200, "text/plain", "secret_echo");
}
#check #run checks::breach_guard();
fn main() {}
""";
    let rc_b1 = run_goose_check_snippet(gbin, work_dir, "breach_bad.goose", breach_bad, diag);
    if rc_b1 == 0 || find(diag[..], "checks::breach_guard") < 0 {
        print("  FAIL T2a: breach_guard missed unmitigated #secret -> HTTP sink (rc=", rc_b1, ")\n", diag[..], "\n");
        return false;
    }

    // 2b. GOOD BREACH: same handler calls `web_rt::disable_compress(ctx)` -> MUST PASS!
    let breach_good = """
import std, http, web_rt, checks;
#secret
struct ApiKey { bytes: u8[32] = [0; 32] }
fn handle_ok(ctx: web_rt::Ctx&, k: ApiKey) {
    let _ = k;
    web_rt::disable_compress(ctx);
    let port = http::open_response(ctx.conn_fd);
    web_rt::send_bytes(ctx, port, ctx.wbuf, 200, "text/plain", "secret_echo");
}
#check #run checks::breach_guard();
fn main() {}
""";
    let rc_b2 = run_goose_check_snippet(gbin, work_dir, "breach_good.goose", breach_good, diag);
    if rc_b2 != 0 {
        print("  FAIL T2b: breach_guard falsely rejected mitigated handler (rc=", rc_b2, ")\n", diag[..], "\n");
        return false;
    }

    // 2c. BAD DIRECT COMPRESS: `#secret` + `gzip::compress` even if `disable_compress` is called -> MUST FAIL!
    let breach_comp = """
import std, gzip, web_rt, checks;
#secret
struct ApiKey { bytes: u8[32] = [0; 32] }
fn handle_comp(ctx: web_rt::Ctx&, k: ApiKey) {
    let _ = k;
    web_rt::disable_compress(ctx);
    var out: u8[>..] = [];
    gzip::compress("reflected_body_with_secret_context", out);
}
#check #run checks::breach_guard();
fn main() {}
""";
    let rc_b3 = run_goose_check_snippet(gbin, work_dir, "breach_comp.goose", breach_comp, diag);
    if rc_b3 == 0 || find(diag[..], "compresses #secret data directly") < 0 {
        print("  FAIL T2c: breach_guard missed direct gzip::compress of #secret (rc=", rc_b3, ")\n", diag[..], "\n");
        return false;
    }

    // 2c2. BAD RETURN-SECRET + SPOOFED `disable_compress` + `gzip::deflate_compress` -> MUST FAIL!
    let breach_ret = """
import std, http, web_rt, checks;
#secret
struct ApiKey { bytes: u8[32] = [0; 32] }
fn load_key() -> ApiKey { return ApiKey {}; }
fn disable_compress() {}
fn handle_ret(ctx: web_rt::Ctx&) {
    let _ = load_key();
    disable_compress();
    let port = http::open_response(ctx.conn_fd);
    web_rt::send_bytes(ctx, port, ctx.wbuf, 200, "text/plain", "secret_ret");
}
#check #run checks::breach_guard();
fn main() {}
""";
    let rc_b4 = run_goose_check_snippet(gbin, work_dir, "breach_ret.goose", breach_ret, diag);
    if rc_b4 == 0 || find(diag[..], "checks::breach_guard") < 0 {
        print("  FAIL T2c2: breach_guard missed #secret return / spoofed disable_compress (rc=", rc_b4, ")\n", diag[..], "\n");
        return false;
    }

    // 2c3. GOOD NON-WEB helper named `bytes()` / `json()` touching `#secret` (no Ctx) -> MUST PASS (0 false positives)!
    let breach_nonweb = """
import std, checks;
#secret
struct ApiKey { bytes: u8[32] = [0; 32] }
fn bytes(x: i64) -> i64 = x + 1;
fn json(x: i64) -> i64 = x + 2;
fn use_secret_local(k: ApiKey) -> i64 {
    let _ = k;
    return bytes(1) + json(2);
}
#check #run checks::breach_guard();
fn main() { let _ = use_secret_local(ApiKey {}); }
""";
    let rc_b5 = run_goose_check_snippet(gbin, work_dir, "breach_nonweb.goose", breach_nonweb, diag);
    if rc_b5 != 0 {
        print("  FAIL T2c3: breach_guard false-positived on non-web bytes/json (rc=", rc_b5, ")\n", diag[..], "\n");
        return false;
    }

    // 2d. Runtime `lockdep_check_wait_graph`: acyclic chain, ignored `try_lock` back-edge, true cycle, self-loop, OOB!
    let ok_edges: checks::WaitEdge[5] = [
        checks::WaitEdge { holder: 0, waiter: 1, kind: checks::LOCK_KIND_EVENTFD, is_try_lock: false },
        checks::WaitEdge { holder: 1, waiter: 2, kind: checks::LOCK_KIND_PUSH_CREDIT, is_try_lock: false },
        checks::WaitEdge { holder: 2, waiter: 3, kind: checks::LOCK_KIND_RECV_MUTED, is_try_lock: false },
        checks::WaitEdge { holder: 3, waiter: 4, kind: checks::LOCK_KIND_IO_RING, is_try_lock: false },
        checks::WaitEdge { holder: 4, waiter: 0, kind: checks::LOCK_KIND_MUTEX, is_try_lock: true },
    ];
    let r_ok = checks::lockdep_check_wait_graph(5, ok_edges[..]);
    if !r_ok.ok || r_ok.has_cycle || r_ok.ignored_trylocks != 1 {
        print("  FAIL T2d-1: lockdep should ignore try_lock back-edge\n");
        return false;
    }
    let bad_edges: checks::WaitEdge[5] = [
        checks::WaitEdge { holder: 0, waiter: 1, kind: checks::LOCK_KIND_EVENTFD, is_try_lock: false },
        checks::WaitEdge { holder: 1, waiter: 2, kind: checks::LOCK_KIND_PUSH_CREDIT, is_try_lock: false },
        checks::WaitEdge { holder: 2, waiter: 3, kind: checks::LOCK_KIND_RECV_MUTED, is_try_lock: false },
        checks::WaitEdge { holder: 3, waiter: 4, kind: checks::LOCK_KIND_IO_RING, is_try_lock: false },
        checks::WaitEdge { holder: 4, waiter: 0, kind: checks::LOCK_KIND_MUTEX, is_try_lock: false },
    ];
    let r_bad = checks::lockdep_check_wait_graph(5, bad_edges[..]);
    if r_bad.ok || !r_bad.has_cycle || r_bad.cycle_nodes != 5 || r_bad.first_cycle_node != 0 {
        print("  FAIL T2d-2: lockdep missed 5-node wait cycle\n");
        return false;
    }
    let self_edges: checks::WaitEdge[1] = [
        checks::WaitEdge { holder: 1, waiter: 1, kind: checks::LOCK_KIND_MUTEX, is_try_lock: false },
    ];
    let r_self = checks::lockdep_check_wait_graph(3, self_edges[..]);
    if r_self.ok || !r_self.has_cycle || r_self.first_cycle_node != 1 {
        print("  FAIL T2d-3: lockdep missed self-deadlock\n");
        return false;
    }
    let oob_edges: checks::WaitEdge[1] = [
        checks::WaitEdge { holder: 0, waiter: 9, kind: checks::LOCK_KIND_MUTEX, is_try_lock: false },
    ];
    let oob_try: checks::WaitEdge[1] = [
        checks::WaitEdge { holder: 0, waiter: 9, kind: checks::LOCK_KIND_MUTEX, is_try_lock: true },
    ];
    if checks::lockdep_check_wait_graph(3, oob_edges[..]).ok ||
       checks::lockdep_check_wait_graph(3, oob_try[..]).ok ||
       checks::lockdep_check_wait_graph(0, ok_edges[..]).ok {
        print("  FAIL T2d-4: lockdep did not fail closed on invalid node/count\n");
        return false;
    }

    // 2e. Static comptime `checks::lockdep()` (BAD ABBA cycle -> FAIL; GOOD try_lock -> PASS; BAD #waits_on -> FAIL)!
    let ld_bad = """
import std, checks;
fn lock_alpha() {}
fn lock_beta() {}
fn f1() { lock_alpha(); lock_beta(); }
fn f2() { lock_beta(); lock_alpha(); }
#check #run checks::lockdep();
fn main() { f1(); f2(); }
""";
    let rc_l1 = run_goose_check_snippet(gbin, work_dir, "ld_bad.goose", ld_bad, diag);
    if rc_l1 == 0 || find(diag[..], "checks::lockdep: wait-cycle") < 0 {
        print("  FAIL T2e-1: static checks::lockdep missed ABBA cycle (rc=", rc_l1, ")\n", diag[..], "\n");
        return false;
    }

    let ld_trylock_ok = """
import std, checks;
fn lock_alpha() {}
fn lock_beta() {}
fn try_lock_alpha() {}
fn f1() { lock_alpha(); lock_beta(); }
fn f2() { lock_beta(); try_lock_alpha(); }
#check #run checks::lockdep();
fn main() { f1(); f2(); }
""";
    let rc_l2 = run_goose_check_snippet(gbin, work_dir, "ld_try.goose", ld_trylock_ok, diag);
    if rc_l2 != 0 {
        print("  FAIL T2e-2: static checks::lockdep falsely flagged try_lock_alpha (rc=", rc_l2, ")\n", diag[..], "\n");
        return false;
    }

    let ld_note_bad = """
import std, checks;
#waits_on("push_credit -> recv_muted, recv_muted -> eventfd")
fn worker_a() {}
#waits_on("eventfd -> push_credit")
fn worker_b() {}
#check #run checks::lockdep();
fn main() { worker_a(); worker_b(); }
""";
    let rc_l3 = run_goose_check_snippet(gbin, work_dir, "ld_note.goose", ld_note_bad, diag);
    if rc_l3 == 0 || find(diag[..], "checks::lockdep: wait-cycle") < 0 {
        print("  FAIL T2e-3: static checks::lockdep missed #waits_on cycle (rc=", rc_l3, ")\n", diag[..], "\n");
        return false;
    }

    // 2e-4: Inter-procedural ABBA cycle (`f1` holds alpha -> calls helper acquiring beta; `f2` holds beta -> calls alpha) -> FAIL!
    let ld_interproc = """
import std, checks;
fn lock_alpha() {}
fn lock_beta() {}
fn take_beta() { lock_beta(); }
fn f1() { lock_alpha(); take_beta(); }
fn f2() { lock_beta(); lock_alpha(); }
#check #run checks::lockdep();
fn main() { f1(); f2(); }
""";
    let rc_l4 = run_goose_check_snippet(gbin, work_dir, "ld_inter.goose", ld_interproc, diag);
    if rc_l4 == 0 || find(diag[..], "checks::lockdep: wait-cycle") < 0 {
        print("  FAIL T2e-4: static checks::lockdep missed inter-procedural cycle (rc=", rc_l4, ")\n", diag[..], "\n");
        return false;
    }

    // 2e-5: Sequential `lock(); unlock(); lock();` MUST NOT false-positive as self-deadlock!
    let ld_seq_ok = """
import std, checks;
fn lock() {}
fn unlock() {}
fn f_ok() { lock(); unlock(); lock(); unlock(); }
#check #run checks::lockdep();
fn main() { f_ok(); }
""";
    let rc_l5 = run_goose_check_snippet(gbin, work_dir, "ld_seq.goose", ld_seq_ok, diag);
    if rc_l5 != 0 {
        print("  FAIL T2e-5: static checks::lockdep false-positived on lock(); unlock(); lock(); (rc=", rc_l5, ")\n", diag[..], "\n");
        return false;
    }

    print("  PASS T2: static breach_guard + runtime/static lockdep (try_lock ignored, cycles caught)\n");
    return true;
}

fn test_3_imdp_failclosed_and_k_progress() -> bool {
    // 3a. Hazard: `sum_lo > 1.0` MUST fail closed (NOT silently pass)!
    var pool1 = csr::CsrBytes {};
    let a1 = csr::csr_push(pool1, "ActA");
    let a2 = csr::csr_push(pool1, "ActB");
    let bad_sum_rules: gfork_tla::ProbRangeRule[2] = [
        gfork_tla::ProbRangeRule { act_idx: a1, p_lo: 0.6, p_hi: 0.7 },
        gfork_tla::ProbRangeRule { act_idx: a2, p_lo: 0.5, p_hi: 0.6 },
    ];
    let dot_bad_sum = """
digraph G {
  s0 [label="init"];
  s1 [label="ok"];
  s2 [label="done"];
  s0 -> s1 [label="ActA"];
  s0 -> s2 [label="ActB"];
}
""";
    var m_bad = gfork_prism::MdpGraph {};
    var t_bad: u8[>..] = [];
    if gfork_tla::build_imdp_from_dot(dot_bad_sum, pool1, bad_sum_rules[..], "done", m_bad, t_bad) {
        print("  FAIL T3a: build_imdp_from_dot silently passed sum_lo=1.1 > 1.0\n");
        return false;
    }
    // Standalone `imdp_push_prob_choice` MUST reject `sum_lo > 1.0` directly (independent of `mdp_validate`)!
    gfork_prism::mdp_reset(m_bad, 3, 1);
    gfork_prism::mdp_begin_state(m_bad);
    var s_dsts: u32[>..] = [1, 2];
    var s_los:  f64[>..] = [0.6, 0.5];
    var s_his:  f64[>..] = [0.7, 0.6];
    if gfork_tla::imdp_push_prob_choice(m_bad, 0, 0, s_dsts, s_los, s_his) {
        print("  FAIL T3a-direct: imdp_push_prob_choice silently passed sum_lo=1.1 > 1.0\n");
        return false;
    }

    // 3b. Hazard: `NaN` probability rule MUST fail closed!
    let zero_f: f64 = 0.0;
    let nan_f: f64 = zero_f / zero_f;
    let nan_rules: gfork_tla::ProbRangeRule[1] = [
        gfork_tla::ProbRangeRule { act_idx: a1, p_lo: nan_f, p_hi: 0.5 },
    ];
    if gfork_tla::build_imdp_from_dot(dot_bad_sum, pool1, nan_rules[..], "done", m_bad, t_bad) {
        print("  FAIL T3b: build_imdp_from_dot silently passed NaN rule\n");
        return false;
    }

    // 3c. Decidable K-Progress under fault budget F via `build_imdp_from_dot_faults` + `imdp_k_progress`:
    //     s0 --Step--> s1 --Step--> s2 (Target), with adversarial fault s1 --Drop--> s0!
    //     Minimum steps to reach s2 under worst-case F faults = 2 + 2*F!
    var pool2 = csr::CsrBytes {};
    let empty_rules: gfork_tla::ProbRangeRule[0] = [];
    let fault_names: (const u8[:])[1] = ["Drop"];
    let dot_kprog = """
digraph G {
  s0 [label="start"];
  s1 [label="mid"];
  s2 [label="done"];
  s0 -> s1 [label="Step"];
  s1 -> s2 [label="Step"];
  s1 -> s0 [label="Drop"];
  s2 -> s2 [label="Idle"];
}
""";
    var mk = gfork_prism::MdpGraph {};
    var tk: u8[>..] = [];
    if !gfork_tla::build_imdp_from_dot_faults(dot_kprog, pool2, empty_rules[..], "done", fault_names[..], mk, tk) {
        print("  FAIL T3c-0: build_imdp_from_dot_faults failed on valid graph\n");
        return false;
    }
    let f_acts: i32[1] = [gfork_tla::FAULT_ACT_ID];
    // F = 0: K = 1 -> Fail, K = 2 -> Pass!
    let r_f0_k1 = gfork_tla::imdp_k_progress(mk, tk[..], f_acts[..], 1, 0, 1.0);
    let r_f0_k2 = gfork_tla::imdp_k_progress(mk, tk[..], f_acts[..], 2, 0, 1.0);
    if r_f0_k1.verdict != .Fail || r_f0_k2.verdict != .Pass || r_f0_k2.p_lo < 1.0 {
        print("  FAIL T3c-1: F=0 K-progress boundary mismatch\n");
        return false;
    }
    // F = 1: adversary fires 1 Drop (s1->s0), costing +2 steps -> K = 3 Fail, K = 4 Pass!
    let r_f1_k3 = gfork_tla::imdp_k_progress(mk, tk[..], f_acts[..], 3, 1, 1.0);
    let r_f1_k4 = gfork_tla::imdp_k_progress(mk, tk[..], f_acts[..], 4, 1, 1.0);
    if r_f1_k3.verdict != .Fail || r_f1_k4.verdict != .Pass || r_f1_k4.p_lo < 1.0 {
        print("  FAIL T3c-2: F=1 K-progress boundary mismatch\n");
        return false;
    }
    // F = 2: K = 5 Fail, K = 6 Pass!
    let r_f2_k5 = gfork_tla::imdp_k_progress(mk, tk[..], f_acts[..], 5, 2, 1.0);
    let r_f2_k6 = gfork_tla::imdp_k_progress(mk, tk[..], f_acts[..], 6, 2, 1.0);
    if r_f2_k5.verdict != .Fail || r_f2_k6.verdict != .Pass || r_f2_k6.p_lo < 1.0 {
        print("  FAIL T3c-3: F=2 K-progress boundary mismatch\n");
        return false;
    }

    // 3d. Hazard: `S * (F + 1)` overflow & `NaN` min_prob MUST fail closed (`Inconclusive`)!
    var prod_ov = gfork_prism::MdpGraph {};
    var pt_ov: u8[>..] = [];
    // mk.n_states = 3 -> F = 700000 gives 3 * 700001 = 2100003 > MAX_KPROGRESS_STATES (2000000)!
    if gfork_tla::build_fault_budget_imdp(mk, tk[..], f_acts[..], 700000, prod_ov, pt_ov) {
        print("  FAIL T3d-1: S*(F+1) cap overflow silently passed\n");
        return false;
    }
    // Signed i64 max overflow guard (`F = 9223372036854775807`): MUST fail closed without wrapping F+1!
    if gfork_tla::build_fault_budget_imdp(mk, tk[..], f_acts[..], 9223372036854775807, prod_ov, pt_ov) {
        print("  FAIL T3d-2: i64 max F overflow silently passed\n");
        return false;
    }
    if gfork_tla::imdp_k_progress(mk, tk[..], f_acts[..], 4, 1, nan_f).verdict != .Inconclusive {
        print("  FAIL T3d-3: NaN min_prob did not fail closed\n");
        return false;
    }
    if gfork_tla::imdp_k_progress(mk, tk[..], f_acts[..], 4, -1, 1.0).verdict != .Inconclusive {
        print("  FAIL T3d-4: negative F did not fail closed\n");
        return false;
    }

    // 3e. Probabilistic IMDP K-progress with conformal/range interval `[0.5, 0.6]` (residual self-loop `[0.4, 0.5]`):
    var pool3 = csr::CsrBytes {};
    let ap = csr::csr_push(pool3, "Send");
    let p_rules: gfork_tla::ProbRangeRule[1] = [
        gfork_tla::ProbRangeRule { act_idx: ap, p_lo: 0.5, p_hi: 0.6 },
    ];
    let dot_prob = """
digraph G {
  s0 [label="init"];
  s1 [label="done"];
  s0 -> s1 [label="Send"];
  s1 -> s1 [label="Idle"];
}
""";
    var mp = gfork_prism::MdpGraph {};
    var tp: u8[>..] = [];
    if !gfork_tla::build_imdp_from_dot(dot_prob, pool3, p_rules[..], "done", mp, tp) {
        print("  FAIL T3e-0: valid probabilistic IMDP failed to build\n");
        return false;
    }
    let no_f: i32[0] = [];
    // In K=2 steps:
    //   - PminPess (adversarial nature p=0.5): exact value = 1 - (1 - 0.5)^2 = 0.75 (enclosed outward around 0.75)!
    //   - PmaxOpt  (optimistic nature  p=0.6): exact value = 1 - (1 - 0.6)^2 = 0.84 (enclosed outward around 0.84)!
    let rp_lo = gfork_tla::imdp_k_progress(mp, tp[..], no_f[..], 2, 0, 0.74, gfork_prism::PrismMode.PminPess);
    if rp_lo.verdict != .Pass || rp_lo.p_lo < 0.749 || rp_lo.p_lo > 0.7501 || rp_lo.p_hi < 0.7499 || rp_lo.p_hi > 0.751 {
        print("  FAIL T3e-1: PminPess K-progress bounds out of expected ~0.75: lo=", rp_lo.p_lo, " hi=", rp_lo.p_hi, "\n");
        return false;
    }
    let rp_hi = gfork_tla::imdp_k_progress(mp, tp[..], no_f[..], 2, 0, 0.83, gfork_prism::PrismMode.PmaxOpt);
    if rp_hi.verdict != .Pass || rp_hi.p_lo < 0.839 || rp_hi.p_lo > 0.8401 || rp_hi.p_hi < 0.8399 || rp_hi.p_hi > 0.841 {
        print("  FAIL T3e-2: PmaxOpt K-progress bounds out of expected ~0.84: lo=", rp_hi.p_lo, " hi=", rp_hi.p_hi, "\n");
        return false;
    }

    print("  PASS T3: imdp fail-closed (sum_lo>1, NaN, S*(F+1) overflow) + decidable K-progress\n");
    return true;
}

fn test_4_live_rolling_upgrade_and_sigkill(gbin: const u8[:], work_dir: const u8[:]) -> bool {
    // 4a. Direct `dual_vopr::real_env_kill_and_reconnect`: fail-closed when child unset, then real OS SIGKILL + TCP reconnect!
    var os_env = dual_vopr::RealOsEnv {};
    if !dual_vopr::real_env_open(os_env, dual_vopr::ChaosConfig { seed: 5409, .. }) {
        print("  FAIL T4a-0: real_env_open failed\n");
        return false;
    }
    defer dual_vopr::real_env_close(os_env);
    if dual_vopr::real_env_kill_and_reconnect(os_env) {
        print("  FAIL T4a-fc: real_env_kill_and_reconnect did not fail closed without child exe\n");
        return false;
    }
    assert(dual_vopr::real_env_set_child(os_env, gbin, "--version"));
    if !dual_vopr::env_send(os_env, 0, 1, 1, "pre_kill") { return false; }
    var fn_id: i64 = -1; var tn_id: i64 = -1; var sq: u64 = 0; var pay: u8[>..] = [];
    if !dual_vopr::env_recv(os_env, fn_id, tn_id, sq, pay) || pay[..] != "pre_kill" {
        print("  FAIL T4a-1: pre-kill TCP delivery failed\n");
        return false;
    }
    if !dual_vopr::real_env_kill_and_reconnect(os_env) || os_env.real_kills != 1 || os_env.restarts_cnt != 1 {
        print("  FAIL T4a-2: real_env_kill_and_reconnect failed\n");
        return false;
    }
    if !dual_vopr::env_send(os_env, 1, 2, 2, "post_kill") { return false; }
    if !dual_vopr::env_recv(os_env, fn_id, tn_id, sq, pay) || fn_id != 1 || tn_id != 2 || sq != 2 || pay[..] != "post_kill" {
        print("  FAIL T4a-3: post-kill TCP reconnect delivery failed\n");
        return false;
    }

    // Build `tools/upgrade_check.goose` once into `work_dir` so T4b–T4e execute in milliseconds!
    let upg_bin = str(work_dir, if TARGET_OS == "windows" { "/upg_check.exe" } else { "/upg_check" });
    let av_bld: (const u8[:])[5] = [gbin, "build", "tools/upgrade_check.goose", "-o", upg_bin[..]];
    let rb = proc::run(av_bld[..]);
    if rb.code != 0 || !file_exists(upg_bin[..]) {
        print("  FAIL T4-build: failed to build tools/upgrade_check.goose (rc=", rb.code, ")\n", rb.out[..], "\n", rb.err[..], "\n");
        return false;
    }

    // 4b. Live `upgrade_check --live-rollup --seeds 2`
    //     (1->2->3 mixed-version rolling upgrade + RealOsEnv TCP + REAL OS SIGKILL + rollback + linearize + elle)!
    let av: (const u8[:])[4] = [upg_bin[..], "--live-rollup", "--seeds", "2"];
    let r = proc::run(av[..]);
    if r.code != 0 || find(r.out[..], "safe=1") < 0 || find(r.out[..], "sigkills=2") < 0 ||
       find(r.out[..], "rollbacks=2") < 0 || find(r.out[..], "fences=2") < 0 {
        print("  FAIL T4b: upgrade_check --live-rollup failed (rc=", r.code, ")\n", r.out[..], "\n", r.err[..], "\n");
        return false;
    }

    // 4c. JSON output contract check (`--live-rollup --seeds 1 --format=json`)!
    let avj: (const u8[:])[5] = [upg_bin[..], "--live-rollup", "--seeds", "1", "--format=json"];
    let rj = proc::run(avj[..]);
    if rj.code != 0 || find(rj.out[..], "\"safe\":true") < 0 || find(rj.out[..], "\"sigkills_executed\":1") < 0 ||
       find(rj.out[..], "\"linearize_atomic\":true") < 0 || find(rj.out[..], "\"elle_ok\":true") < 0 ||
       find(rj.out[..], "\"elle_anomalies\":0") < 0 {
        print("  FAIL T4c: upgrade_check --live-rollup --format=json failed (rc=", rj.code, ")\n", rj.out[..], "\n", rj.err[..], "\n");
        return false;
    }

    // 4d. Diff mode combined with `--live-rollup` (`--from-file ... --to-file ... --static-only --live-rollup --seeds 1 --format=json`)!
    let f_v1 = str(work_dir, "/upg_v1.goose");
    let f_v2 = str(work_dir, "/upg_v2.goose");
    let v_src = "const WIRE_MAGIC: u16 = 0x474B;\n#record\nstruct Rec { id: i64 }\n";
    assert(write_file(f_v1[..], v_src));
    assert(write_file(f_v2[..], v_src));
    let avd: (const u8[:])[10] = [
        upg_bin[..], "--from-file", f_v1[..], "--to-file", f_v2[..],
        "--static-only", "--live-rollup", "--seeds", "1", "--format=json",
    ];
    let rd = proc::run(avd[..]);
    if rd.code != 0 || find(rd.out[..], "\"safe\":true") < 0 ||
       find(rd.out[..], "\"live_rollup_safe\":true") < 0 || find(rd.out[..], "\"live_sigkills\":1") < 0 {
        print("  FAIL T4d: upgrade_check diff+--live-rollup failed (rc=", rd.code, ")\n", rd.out[..], "\n", rd.err[..], "\n");
        return false;
    }

    // 4e. Built-in `--selftest` (covers anti-vacuity `linearize::sweep_line_reg`, `elle::check`, and fail-closed spawn)!
    let avs: (const u8[:])[2] = [upg_bin[..], "--selftest"];
    let rs = proc::run(avs[..]);
    if rs.code != 0 || find(rs.out[..], "UPGRADE_CHECK_SELFTEST: PASS") < 0 {
        print("  FAIL T4e: upgrade_check --selftest failed (rc=", rs.code, ")\n", rs.out[..], "\n", rs.err[..], "\n");
        return false;
    }

    print("  PASS T4: RealOsEnv SIGKILL+TCP reconnect & live 1->2->3 rolling-upgrade + Elle/linearize\n");
    return true;
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let work_dir = str(td[..], "/gfork_p54b_prog_", pid(), "_", clock_ns());
    assert(fs::make_dirs(work_dir[..]));
    defer { let _ = fs::remove_tree(work_dir[..]); }

    print("Phase 54B-PROGRESS-LOCKDEP-ROLLUP Verification\n");
    assert(test_1_web_rt_breach_gate());
    assert(test_2_static_breach_and_lockdep(gbin[..], work_dir[..]));
    assert(test_3_imdp_failclosed_and_k_progress());
    assert(test_4_live_rolling_upgrade_and_sigkill(gbin[..], work_dir[..]));
    print("PHASE54B_PROGRESS_ROLLUP_VERIFY: PASS (4/4)\n");
}
