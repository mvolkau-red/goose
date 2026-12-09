// Apples-to-apples multi-connection HTTP/1.1 + HTTP/2 dragrace benchmark driver & verifier.
// Drives any server speaking the 6 Fourneau dragrace routes on 127.0.0.1:<port>.
//
// Usage:
//   goose build -O2 bench/fourneau/compare.goose -o build_win/fourneau_compare.exe
//   ./build_win/fourneau_compare.exe --port <P> --name <label> [--full-verify]
import std;
import os;
import tcp;
import http;
import swar;

// Reads one complete HTTP/1.1 response (Content-Length or chunked `0\r\n\r\n`) from socket `c`.
fn recv_http_resp(c: i64, buf: u8[>..]&) -> i64 {
    buf.clear();
    var hend: i64 = -1;
    var cl: i64 = -1;
    var chunked = false;
    loop {
        let nr = tcp::recv(c, buf);
        if nr <= 0 { break; }
        if hend < 0 {
            let eoh = find_bytes(buf, "\r\n\r\n");
            if eoh >= 0 {
                hend = eoh + 4;
                var line_start: i64 = 0;
                while line_start < eoh {
                    let rel = swar::http_find_crlf(buf[line_start..hend]);
                    let line_end = if rel >= 0 { line_start + rel } else { eoh };
                    let line = buf[line_start..line_end];
                    if line.len >= 15 && eq_ignore_ascii_case(line[0..15], "Content-Length:") {
                        var p: i64 = 15;
                        while p < line.len && (line[p] == ' ' || line[p] == '\t') { p += 1; }
                        let v, ok = http::parse_dec_i64(line[p..]);
                        if ok { cl = v; }
                    } else if cl < 0 && line.len >= 18 && eq_ignore_ascii_case(line[0..18], "Transfer-Encoding:") {
                        if find_bytes(line[18..], "chunked") >= 0 { chunked = true; }
                    }
                    line_start = line_end + 2;
                }
            }
        }
        if hend >= 0 {
            if cl >= 0 && buf.len >= hend + cl { return hend + cl; }
            if chunked && buf.len >= hend + 5 {
                let n = buf.len;
                if buf[n - 5] == '0' && buf[n - 4] == '\r' && buf[n - 3] == '\n' && buf[n - 2] == '\r' && buf[n - 1] == '\n' {
                    return n;
                }
            }
        }
    }
    return buf.len;
}

struct WorkerTask { port: i64, nreqs: i64, req_bytes: u8[], churn: bool }
struct WorkerDone { ok: i64, bytes: i64 }

thread_fn client_worker(seed: i64) {
    let _ = seed;
    let task = mget<WorkerTask>();
    var resp: u8[>..] = [];
    var ok_cnt: i64 = 0;
    var tot_bytes: i64 = 0;
    if task.churn {
        for i in 0..task.nreqs {
            let c, ok = tcp::connect("127.0.0.1", task.port);
            if !ok { continue; }
            if tcp::send(c, task.req_bytes) {
                let n = recv_http_resp(c, resp);
                if n > 0 { ok_cnt += 1; tot_bytes += n; }
            }
            let _ = tcp::close(c);
        }
    } else {
        let c, ok = tcp::connect("127.0.0.1", task.port);
        if ok {
            for i in 0..task.nreqs {
                if !tcp::send(c, task.req_bytes) { break; }
                let n = recv_http_resp(c, resp);
                if n <= 0 { break; }
                ok_cnt += 1;
                tot_bytes += n;
            }
            let _ = tcp::close(c);
        }
    }
    let _ = mput(-1, WorkerDone { ok: ok_cnt, bytes: tot_bytes });
}

fn run_bench(port: i64, label: const u8[:], nthreads: i64, per_thread: i64,
             req_bytes: const u8[:], churn: bool) -> i64, i64 {
    // Warm-up 1 request
    let wc, wok = tcp::connect("127.0.0.1", port);
    assert(wok);
    let _ = tcp::send(wc, req_bytes);
    var wresp: u8[>..] = [];
    let _ = recv_http_resp(wc, wresp);
    let _ = tcp::close(wc);

    var tids: i64[>..] = [];
    for t in 0..nthreads { tids.push(thread_spawn(client_worker, t)); }
    let t0 = clock();
    var rb: u8[>..] = [];
    rb.append(req_bytes);
    for t in 0..nthreads {
        let _ = mput(tids[t], WorkerTask { port: port, nreqs: per_thread, req_bytes: copy(rb), churn: churn });
    }
    var ok_sum: i64 = 0;
    var bytes_sum: i64 = 0;
    for t in 0..nthreads {
        let d = mget<WorkerDone>();
        ok_sum += d.ok;
        bytes_sum += d.bytes;
    }
    let dt = clock() - t0;
    for tid in tids { thread_wait(tid); }
    let rps = if dt > 0.0 { (ok_sum / dt) as! i64 } else { 0 };
    let avg_us = if ok_sum > 0 { ((dt * 1000000.0) / ok_sum) as! i64 } else { 0 };
    print("  ", label, ": ", rps, " req/s | ", avg_us, " us/req | ok=", ok_sum, "/", nthreads * per_thread, " (", (dt * 1000.0) as! i64, " ms)");
    return rps, avg_us;
}

fn verify_goose_extras(port: i64) {
    var resp: u8[>..] = [];
    // 1. Datastar SSE
    let c1, ok1 = tcp::connect("127.0.0.1", port);
    assert(ok1);
    let _ = tcp::send(c1, "GET /sse/datastar HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let _ = recv_http_resp(c1, resp);
    assert(find_bytes(resp, "datastar-patch-elements") >= 0 && find_bytes(resp, "datastar-patch-signals") >= 0);
    let _ = tcp::close(c1);

    // 2. Conduit SSR (/articles) + Register (/api/users) + Templates HTML escaping
    let c2, ok2 = tcp::connect("127.0.0.1", port);
    assert(ok2);
    let _ = tcp::send(c2, "GET /templates HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let _ = recv_http_resp(c2, resp);
    assert(find_bytes(resp, "Fourneau 96-Item Catalog") >= 0 && find_bytes(resp, "&lt;A&amp;B&gt;") >= 0 && resp.len > 20000);

    let _ = tcp::send(c2, "GET /articles HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let _ = recv_http_resp(c2, resp);
    assert(find_bytes(resp, "Goose Fourneau Conduit") >= 0 && find_bytes(resp, "article-20") >= 0);

    let _ = tcp::send(c2, "POST /api/users HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}");
    let _ = recv_http_resp(c2, resp);
    assert(find_bytes(resp, "201 Created") >= 0 && find_bytes(resp, "\"token\":\"") >= 0);
    let _ = tcp::close(c2);

    // 3. HTTP/2 (h2c) preface + HPACK GET /plaintext + GET /api/articles (valid JSON) + GET /templates (>16 KiB multi-frame DATA)
    let c3, ok3 = tcp::connect("127.0.0.1", port);
    assert(ok3);
    var h2w: u8[>..] = [];
    h2w.append(http::H2_PREFACE);
    http::h2_write_frame(h2w, http::H2_SETTINGS, 0, 0, "");
    var hblk: u8[>..] = [];
    http::hpack_encode_request(hblk, "GET", "/plaintext");
    http::h2_write_frame(h2w, http::H2_HEADERS, http::H2_FLAG_END_HEADERS | http::H2_FLAG_END_STREAM, 1, hblk);
    hblk.clear();
    http::hpack_encode_request(hblk, "GET", "/api/articles");
    http::h2_write_frame(h2w, http::H2_HEADERS, http::H2_FLAG_END_HEADERS | http::H2_FLAG_END_STREAM, 3, hblk);
    hblk.clear();
    http::hpack_encode_request(hblk, "GET", "/templates");
    http::h2_write_frame(h2w, http::H2_HEADERS, http::H2_FLAG_END_HEADERS | http::H2_FLAG_END_STREAM, 5, hblk);
    let _ = tcp::send(c3, h2w);
    resp.clear();
    var s1_body: u8[>..] = [];
    var s3_body: u8[>..] = [];
    var s5_body: u8[>..] = [];
    var s5_frames: i64 = 0;
    var done_streams: i64 = 0;
    var parsed_pos: i64 = 0;
    var fh = http::H2FrameHeader { .. };
    var spins: i64 = 0;
    while done_streams < 3 && spins < 40 {
        let nr = tcp::recv(c3, resp);
        if nr <= 0 { break; }
        while parsed_pos + 9 <= resp.len {
            let tot = http::h2_read_frame(resp, parsed_pos, fh);
            if tot <= 0 { break; }
            let pl = resp[parsed_pos + 9..parsed_pos + tot];
            if fh.ftype == http::H2_DATA {
                assert(fh.length <= (http::H2_MAX_FRAME_SIZE as! u32));
                if fh.stream_id == 1 { s1_body.append(pl); }
                else if fh.stream_id == 3 { s3_body.append(pl); }
                else if fh.stream_id == 5 { s5_body.append(pl); s5_frames += 1; }
                if (fh.flags & http::H2_FLAG_END_STREAM) != 0 { done_streams += 1; }
            }
            parsed_pos += tot;
        }
        spins += 1;
    }
    assert(s1_body == "Hello, World!");
    assert(find_bytes(s3_body, "\"slug\":\"article-20\"") >= 0);
    assert(s5_frames >= 2 && s5_body.len > 20000 && find_bytes(s5_body, "Fourneau 96-Item Catalog") >= 0 && find_bytes(s5_body, "&lt;A&amp;B&gt;") >= 0);
    let _ = tcp::close(c3);

    // 4. Pipelined HTTP/1.1 async POST /api/articles + GET /plaintext in one TCP write (strict FIFO, no hang!)
    let c4, ok4 = tcp::connect("127.0.0.1", port);
    assert(ok4);
    let pipe_req = "POST /api/articles HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}GET /plaintext HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let _ = tcp::send(c4, pipe_req);
    resp.clear();
    var pspins: i64 = 0;
    while (find_bytes(resp, "201 Created") < 0 || find_bytes(resp, "Hello, World!") < 0) && pspins < 40 {
        let nr = tcp::recv(c4, resp);
        if nr <= 0 { break; }
        pspins += 1;
    }
    let pos201 = find_bytes(resp, "201 Created");
    let pos200 = find_bytes(resp, "Hello, World!");
    assert(pos201 >= 0 && pos200 > pos201);
    let _ = tcp::close(c4);
    print("  [verify] Datastar SSE, Templates HTML escaping, Conduit SSR+JWT, HTTP/2 h2c HPACK+multi-frame DATA, pipelined async write FIFO: PASS");
}

fn main() {
    let av = args();
    var port: i64 = 8080;
    var name: u8[>..] = [];
    var full_verify = false;
    var scale: i64 = 1;
    var i: i64 = 1;
    while i < av.len {
        if av[i] == "--port" && i + 1 < av.len {
            let p, ok = parse_int(av[i + 1]);
            if ok { port = p; }
            i += 2; continue;
        }
        if av[i] == "--name" && i + 1 < av.len {
            name.clear(); name.append(av[i + 1]);
            i += 2; continue;
        }
        if av[i] == "--scale" && i + 1 < av.len {
            let sc, ok = parse_int(av[i + 1]);
            if ok && sc > 0 { scale = sc; }
            i += 2; continue;
        }
        if av[i] == "--full-verify" { full_verify = true; i += 1; continue; }
        i += 1;
    }
    if name.len == 0 { name.append("server"); }
    print("=== Benchmark: ", name, " (127.0.0.1:", port, ") ===");

    if full_verify { verify_goose_extras(port); }

    let req_pt = "GET /plaintext HTTP/1.1\r\nHost: localhost\r\n\r\n";
    var req_echo: u8[>..] = [];
    req_echo.append("POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4096\r\n\r\n");
    for k in 0..4096 { req_echo.push(('a' + ((k % 26) as! u8))); }
    let req_tpl = "GET /templates HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let req_sse = "GET /sse HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let req_churn = "GET /churn HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let req_cr = "GET /api/articles HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let req_cw = "POST /api/articles HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}";

    let r1, u1 = run_bench(port, "Plaintext (8c)",      8, 1000 * scale, req_pt, false);
    let r2, u2 = run_bench(port, "Echo 4KiB (8c)",      8,  300 * scale, req_echo, false);
    let r3, u3 = run_bench(port, "Templates 23KiB (8c)",8,  200 * scale, req_tpl, false);
    let r4, u4 = run_bench(port, "SSE 10-ev (8c)",      8,  150 * scale, req_sse, false);
    let r5, u5 = run_bench(port, "Churn close (4c)",    4,  100 * scale, req_churn, true);
    let r6, u6 = run_bench(port, "Conduit Read (8c)",   8,  300 * scale, req_cr, false);
    let r7, u7 = run_bench(port, "Conduit Write (1c)",  1,  100 * scale, req_cw, false);
    let r8, us8 = run_bench(port, "Conduit Write (8c)",  8,   50 * scale, req_cw, false);
    print("SUMMARY|", name, "|", r1, "|", r2, "|", r3, "|", r4, "|", r5, "|", r6, "|", r7, "|", r8,
          "|", u1, "|", u2, "|", u3, "|", u4, "|", u5, "|", u6, "|", u7, "|", us8);
}
