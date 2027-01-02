// Stage 54B (`54B-IORING-BENCH-DRIVER-P16-OPENLOOP`):
// Verifies zero-C `io_ring` + `SharedPage` bench driver (`bench/fourneau/compare.goose`),
// split-RxLease P16 pipelining, CON-10K concurrent hold, open-loop `StagePacer` + `DualHdr`,
// fail-closed RFC 9112 smuggling & SLA gates, `.hgrm` export, `BenchCard` JSONL, and shell hygiene.
import std;
import os;
import fs;
import tcp;
import proc;
import test;

struct SrvStop { stop: bool }

fn parse_req_path(buf: const u8[:], end: i64) -> const u8[:] {
    let sp1 = find_byte(buf[0..end], ' ');
    if sp1 < 0 || sp1 + 1 >= end { return "/"; }
    let rest = buf[sp1 + 1..end];
    let sp2 = find_byte(rest, ' ');
    return if sp2 > 0 { rest[0..sp2] } else { "/" };
}

// Handles one keep-alive / pipelined client connection cleanly in its own thread.
thread_fn conn_handler(cfd: i64) {
    defer { let _ = tcp::close(cfd); }
    var buf: u8[>..] = [];
    loop {
        let nr = tcp::recv(cfd, buf, 1500);
        if nr <= 0 { break; }
        var pos: i64 = 0;
        var close_after = false;
        while pos < buf.len {
            let eoh = find_bytes(buf[pos..], "\r\n\r\n");
            if eoh < 0 { break; }
            let path = parse_req_path(buf[pos..], eoh);
            pos += eoh + 4;
            if path == "/plaintext" {
                if !tcp::send(cfd, "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!", 2000) {
                    close_after = true; break;
                }
            } else if path == "/split-p16" {
                // Intentionally fragment one HTTP/1.1 response across tiny odd TCP writes (7B/9B/...)
                // to torture split-`RxLease` framing and `io_ring::submit_recv` rearm!
                let full = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!";
                var off: i64 = 0;
                while off < full.len {
                    let hi = min(full.len, off + 9);
                    if !tcp::send(cfd, full[off..hi], 2000) { close_after = true; break; }
                    off = hi;
                }
                if close_after { break; }
            } else if path == "/chunked" {
                let ch = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nHello\r\n6\r\n World\r\n0\r\n\r\n";
                if !tcp::send(cfd, ch, 2000) { close_after = true; break; }
            } else if path == "/nocontent" {
                if !tcp::send(cfd, "HTTP/1.1 204 No Content\r\n\r\n", 2000) { close_after = true; break; }
            } else if path == "/slow" {
                sleep_ms(12);
                if !tcp::send(cfd, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nSLOW", 2000) {
                    close_after = true; break;
                }
            } else if path == "/smuggle" {
                // Adversarial RFC 9112 TE + CL smuggling response -> driver MUST fail closed!
                let bad = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n";
                let _ = tcp::send(cfd, bad, 2000);
                close_after = true; break;
            } else {
                if !tcp::send(cfd, "HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\n404", 2000) {
                    close_after = true; break;
                }
            }
        }
        if close_after { break; }
        if pos > 0 {
            let rem = buf.len - pos;
            for bi in 0..rem { buf[bi] = buf[pos + bi]; }
            buf.resize(rem, 0);
        }
    }
}

thread_fn accept_loop(lfd: i64) {
    var handlers: i64[>..] = [];
    loop {
        let cfd, ok = tcp::accept(lfd, 50);
        if ok && cfd >= 0 {
            handlers.push(thread_spawn(conn_handler, cfd));
        }
        let _, got = mget<SrvStop>(1);
        if got { break; }
    }
    for h in handlers { thread_wait(h); }
}

fn main() {
    var st = test::Suite { start_ns: clock_ns() };
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);

    // Build `bench/fourneau/compare.goose` ONCE into a temp binary so all subtests run in milliseconds!
    var ok_t1 = false;
    var ok_t2_p1 = false;
    var ok_t2_hgrm = false;
    var ok_t3_p16 = false;
    var ok_t4_con = false;
    var ok_t5_open = false;
    var ok_t5b_co = false;
    var ok_t6a_sla_fail = false;
    var ok_t6b_sla_pass = false;
    var ok_t6c_smuggle = false;
    var ok_t6d_chunk_204 = false;
    var ok_t6e_con10k_smug = false;
    var ok_t6f_bad_cli = false;

    let lfd, lok = tcp::listen("127.0.0.1", 0);
    assert(lok);
    defer { let _ = tcp::close(lfd); }
    let port = tcp::local_port(lfd);
    assert(port > 0);
    let srv_tid = thread_spawn(accept_loop, lfd);
    defer {
        let _ = mput(srv_tid, SrvStop { stop: true });
        thread_wait(srv_tid);
    }

    var port_s: u8[>..] = [];
    format(port_s, port);

    let td_ok = fs::with_temp_dir("gfork_54b_cmp") { root =>
        let exe_nm: const u8[:] = if TARGET_OS == "windows" { "compare_drv.exe" } else { "compare_drv" };
        let drv = fs::join(root, exe_nm);
        let bld = proc::run([gbin[..], "build", "-O1", "--no-z3", "-o", drv[..], "bench/fourneau/compare.goose"], "", "", 120000);
        if bld.code != 0 {
            print("BUILD_FAIL rc=", bld.code, " err=", bld.err[..], "\n");
        }
        assert(bld.code == 0 && file_exists(drv[..]));

        // T1: Built-in `--self-test` (split-RxLease P16, chunked, 204, 100-Continue, smuggling rejections, stage/dur parsers)
        let r1 = proc::run([drv[..], "--self-test"], "", "", 15000);
        ok_t1 = r1.code == 0 && r1.out[..].contains("\"self_test\":true") && r1.out[..].contains("\"ok\":true");
        if !ok_t1 { print("T1_FAIL rc=", r1.code, " out=", r1.out[..], " err=", r1.err[..], "\n"); }

        // T2: `--mode=p1` + `--bench-card` + `--hgrm`
        let hgrm_p = fs::join(root, "p1.hgrm");
        let r2 = proc::run([drv[..], "--port", port_s[..], "--name", "p1_live", "--mode=p1",
                            "--conns", "4", "--workers", "2", "--warmup", "50ms", "--duration", "200ms",
                            "--path", "/plaintext", "--json", "--bench-card", "--hgrm", hgrm_p[..]], "", "", 30000);
        ok_t2_p1 = r2.code == 0
                && r2.out[..].contains("\"mode\":\"p1\"")
                && r2.out[..].contains("\"proto_errors\":0")
                && r2.out[..].contains("\"ok\":true")
                && r2.out[..].contains("\"schema\":\"gfork.bench_card.v1\"")
                && r2.out[..].contains("\"valid\":true")
                && !r2.out[..].contains("\"tx_shared_sends\":0,");
        var hbuf: u8[>..] = [];
        ok_t2_hgrm = read_file(hgrm_p[..], hbuf) && hbuf[..].contains("Percentile") && hbuf[..].contains("#[Max");
        if !ok_t2_p1 || !ok_t2_hgrm { print("T2_FAIL rc=", r2.code, " out=", r2.out[..], "\n"); }

        // T3: `--mode=p16` against adversarial `/split-p16` fragmented TCP server!
        let r3 = proc::run([drv[..], "--port", port_s[..], "--mode=p16",
                            "--conns", "4", "--workers", "2", "--pipeline", "16",
                            "--warmup", "50ms", "--duration", "250ms", "--path", "/split-p16", "--json"], "", "", 30000);
        ok_t3_p16 = r3.code == 0
                 && r3.out[..].contains("\"mode\":\"p16\"")
                 && r3.out[..].contains("\"pipeline\":16")
                 && r3.out[..].contains("\"proto_errors\":0")
                 && r3.out[..].contains("\"ok\":true")
                 && !r3.out[..].contains("\"ok_reqs\":0,");
        if !ok_t3_p16 { print("T3_FAIL rc=", r3.code, " out=", r3.out[..], "\n"); }

        // T4: `--mode=con10k` scaled to 48 concurrent live connections + hold barrier
        let r4 = proc::run([drv[..], "--port", port_s[..], "--mode=con10k",
                            "--conns", "48", "--workers", "1", "--hold-ms", "50", "--path", "/plaintext", "--json"], "", "", 30000);
        ok_t4_con = r4.code == 0
                 && r4.out[..].contains("\"mode\":\"con10k\"")
                 && r4.out[..].contains("\"open_conns\":48")
                 && r4.out[..].contains("\"proto_errors\":0")
                 && r4.out[..].contains("\"ok\":true");
        if !ok_t4_con { print("T4_FAIL rc=", r4.code, " out=", r4.out[..], "\n"); }

        // T5: `--mode=open` with multi-stage Citardauq `StagePacer` (`--pacing poisson`) + `DualHdr`
        let r5 = proc::run([drv[..], "--port", port_s[..], "--mode=open",
                            "--conns", "4", "--workers", "2", "--pacing", "poisson",
                            "--stage", "150ms:120:300", "--stage", "150ms:300:120",
                            "--path", "/plaintext", "--json"], "", "", 30000);
        ok_t5_open = r5.code == 0
                  && r5.out[..].contains("\"mode\":\"open\"")
                  && r5.out[..].contains("\"proto_errors\":0")
                  && r5.out[..].contains("\"ok\":true")
                  && !r5.out[..].contains("\"total_scheduled\":0,")
                  && !r5.out[..].contains("\"ok_reqs\":0,");
        if !ok_t5_open { print("T5_FAIL rc=", r5.code, " out=", r5.out[..], "\n"); }

        // T5b: Live `--mode=open` against `/slow` (12ms delay at 200 rps on 1 conn -> saturated!)
        // MUST record strict open-loop CO queueing separation `co_p99_us > raw_p99_us * 1.5` & `+10ms` (kills M6_OPEN_NO_CO)!
        let r5b = proc::run([drv[..], "--port", port_s[..], "--mode=open",
                             "--conns", "1", "--workers", "1", "--pacing", "constant",
                             "--stage", "200ms:200", "--path", "/slow", "--json"], "", "", 30000);
        var raw99: f64 = 0.0;
        var co99:  f64 = 0.0;
        let p_raw = find_bytes(r5b.out[..], "\"raw_p99_us\":");
        let p_co = find_bytes(r5b.out[..], "\"co_p99_us\":");
        if p_raw >= 0 && p_co >= 0 {
            let s_r = r5b.out[p_raw + 13..];
            let e_r = find_byte(s_r, ',');
            let s_c = r5b.out[p_co + 12..];
            let e_c = find_byte(s_c, ',');
            if e_r > 0 && e_c > 0 {
                let vr, okr = parse_flt(s_r[0..e_r]);
                let vc, okc = parse_flt(s_c[0..e_c]);
                if okr && okc { raw99 = vr; co99 = vc; }
            }
        }
        ok_t5b_co = r5b.code == 0 && r5b.out[..].contains("\"ok\":true")
                 && co99 > raw99 * 1.5 && co99 >= raw99 + 10000.0;
        if !ok_t5b_co { print("T5b_FAIL rc=", r5b.code, " raw99=", raw99, " co99=", co99, " out=", r5b.out[..], "\n"); }

        // T6a: Fail-closed SLA gate (`--sla-p99-us 1` against `/slow` 12ms delay MUST exit != 0!)
        let r6a = proc::run([drv[..], "--port", port_s[..], "--mode=p1",
                             "--conns", "1", "--workers", "1", "--duration", "120ms",
                             "--path", "/slow", "--sla-p99-us", "1", "--json"], "", "", 30000);
        ok_t6a_sla_fail = r6a.code != 0
                       && r6a.out[..].contains("\"sla_pass\":false")
                       && r6a.out[..].contains("\"ok\":false");
        if !ok_t6a_sla_fail { print("T6a_FAIL rc=", r6a.code, " out=", r6a.out[..], "\n"); }

        // T6b: Generous SLA gate (`--sla-p99-us 5000000` against `/plaintext` MUST pass!)
        let r6b = proc::run([drv[..], "--port", port_s[..], "--mode=p1",
                             "--conns", "2", "--workers", "1", "--duration", "120ms",
                             "--path", "/plaintext", "--sla-p99-us", "5000000", "--json"], "", "", 30000);
        ok_t6b_sla_pass = r6b.code == 0 && r6b.out[..].contains("\"sla_pass\":true") && r6b.out[..].contains("\"ok\":true");
        if !ok_t6b_sla_pass { print("T6b_FAIL rc=", r6b.code, " out=", r6b.out[..], "\n"); }

        // T6c: Adversarial TE + CL smuggling server MUST fail closed (`proto_errors > 0`, `rc != 0`)!
        let r6c = proc::run([drv[..], "--port", port_s[..], "--mode=p1",
                             "--conns", "1", "--workers", "1", "--duration", "120ms",
                             "--path", "/smuggle", "--json"], "", "", 30000);
        ok_t6c_smuggle = r6c.code != 0
                      && !r6c.out[..].contains("\"proto_errors\":0,")
                      && r6c.out[..].contains("\"ok\":false");
        if !ok_t6c_smuggle { print("T6c_FAIL rc=", r6c.code, " out=", r6c.out[..], "\n"); }

        // T6d: Strict chunked TE & 204 No Content live loopback PASS (`proto_errors == 0`)!
        let r6d1 = proc::run([drv[..], "--port", port_s[..], "--mode=p1",
                              "--conns", "2", "--workers", "1", "--duration", "120ms",
                              "--path", "/chunked", "--json"], "", "", 30000);
        let r6d2 = proc::run([drv[..], "--port", port_s[..], "--mode=p1",
                              "--conns", "2", "--workers", "1", "--duration", "120ms",
                              "--path", "/nocontent", "--json"], "", "", 30000);
        ok_t6d_chunk_204 = r6d1.code == 0 && r6d1.out[..].contains("\"proto_errors\":0") && r6d1.out[..].contains("\"ok\":true")
                        && r6d2.code == 0 && r6d2.out[..].contains("\"proto_errors\":0") && r6d2.out[..].contains("\"ok\":true");
        if !ok_t6d_chunk_204 { print("T6d_FAIL rc1=", r6d1.code, " rc2=", r6d2.code, "\n"); }

        // T6e: Live `--mode=con10k` against `/smuggle` MUST fail closed immediately (< 5s, no 15s hang!)
        let t_sm0 = clock_ns();
        let r6e = proc::run([drv[..], "--port", port_s[..], "--mode=con10k",
                             "--conns", "4", "--workers", "1", "--hold-ms", "10",
                             "--path", "/smuggle", "--json"], "", "", 10000);
        let dt_sm_ms = (clock_ns() - t_sm0) / 1000000;
        ok_t6e_con10k_smug = r6e.code != 0 && dt_sm_ms < 5000
                          && !r6e.out[..].contains("\"proto_errors\":0,")
                          && r6e.out[..].contains("\"ok\":false");
        if !ok_t6e_con10k_smug { print("T6e_FAIL rc=", r6e.code, " ms=", dt_sm_ms, " out=", r6e.out[..], "\n"); }

        // T6f: Unknown or incomplete CLI flags (`--sla-p99-us` missing val, `--sla-p99-ms` typo) MUST exit 2!
        let r6f1 = proc::run([drv[..], "--port", port_s[..], "--mode=p1", "--sla-p99-us"], "", "", 10000);
        let r6f2 = proc::run([drv[..], "--port", port_s[..], "--mode=p1", "--sla-p99-ms", "500"], "", "", 10000);
        ok_t6f_bad_cli = r6f1.code == 2 && r6f2.code == 2;
        if !ok_t6f_bad_cli { print("T6f_FAIL rc1=", r6f1.code, " rc2=", r6f2.code, "\n"); }
    };

    test::check(st, "T1 compare --self-test (RFC9112 split-P16/chunked/204/smuggling/parsers)", td_ok && ok_t1);
    test::check(st, "T2 live --mode=p1 SharedPage + DualHdr + BenchCard", td_ok && ok_t2_p1);
    test::check(st, "T2b live --hgrm spectrum exported cleanly", td_ok && ok_t2_hgrm);
    test::check(st, "T3 live --mode=p16 split-RxLease depth-16 pipelining", td_ok && ok_t3_p16);
    test::check(st, "T4 live --mode=con10k 48 concurrent io_ring conns + barrier", td_ok && ok_t4_con);
    test::check(st, "T5 live --mode=open multi-stage Poisson StagePacer + DualHdr", td_ok && ok_t5_open);
    test::check(st, "T5b live --mode=open /slow records honest CO sojourn >= raw & >= 12ms", td_ok && ok_t5b_co);
    test::check(st, "T6a fail-closed SLA gate rejects --sla-p99-us=1 on /slow", td_ok && ok_t6a_sla_fail);
    test::check(st, "T6b generous SLA gate passes on /plaintext", td_ok && ok_t6b_sla_pass);
    test::check(st, "T6c fail-closed smuggling rejection on TE+CL server", td_ok && ok_t6c_smuggle);
    test::check(st, "T6d live chunked TE and 204 No Content framing PASS", td_ok && ok_t6d_chunk_204);
    test::check(st, "T6e live --mode=con10k /smuggle fails closed promptly (<5s)", td_ok && ok_t6e_con10k_smug);
    test::check(st, "T6f unknown/incomplete CLI args fail closed with exit 2", td_ok && ok_t6f_bad_cli);

    // T7: Shell script hygiene — inline Python P16/CON10K deleted, `oha` oracle preserved, `http_arena` fallback wired!
    var sh_zig: u8[>..] = [];
    var sh_ha:  u8[>..] = [];
    assert(read_file("bench/fourneau/run_fourneau_zig_wsl.sh", sh_zig));
    assert(read_file("bench/http_arena/run_http_arena_wsl.sh", sh_ha));
    test::check(st, "T7a run_fourneau_zig_wsl.sh supersedes Python P16/CON10K with compare.goose",
                sh_zig[..].contains("--mode=p16")
                && sh_zig[..].contains("--mode=con10k")
                && sh_zig[..].contains("run_oha")
                && !sh_zig[..].contains("data.count(b\"HTTP/1.1 200\")")
                && !sh_zig[..].contains("resource.RLIMIT_NOFILE"));
    test::check(st, "T7b run_http_arena_wsl.sh preserves oha oracle & wires compare.goose fallback",
                sh_ha[..].contains("oha -z")
                && sh_ha[..].contains("bench/fourneau/compare.goose")
                && sh_ha[..].contains("--bench-card"));

    let rc = test::finish(st, "54B-IORING-BENCH-DRIVER-P16-OPENLOOP");
    exit(rc);
}
