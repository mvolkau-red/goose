// Zero-C `io_ring` + `SharedPage` HTTP/1.1 & HTTP/2 dragrace benchmark driver & verifier.
// Supports:
//   - Legacy multi-route dragrace (`--port <P> --name <label> [--full-verify] [--scale N]`)
//   - Modern `io_ring` + `SharedPage` modes (`--mode=p1|p16|con10k|open`):
//       --mode=p1      Closed-loop keep-alive depth-1 (reuses `io_ring`, `SharedPage`, `DualHdr`)
//       --mode=p16     True HTTP/1.1 depth-D pipelining (default `--pipeline 16`, split-RxLease safe)
//       --mode=con10k  Concurrent connection + `/proc/<server-pid>/status` VmRSS delta probe
//       --mode=open    True open-loop `prof::StagePacer` (`Constant`|`Poisson`) + `prof::DualHdr`
//   - Fail-closed RFC 9112 framing (`scan_h1_responses_fast`), `--sla-p{50,95,99,999,max,mean}-us`,
//     `.hgrm` export (`--hgrm <path>`), Clause-10 `BenchCard` (`--bench-card`), `--json`, `--self-test`.
//
// Usage:
//   goose build --release bench/fourneau/compare.goose -o build_win/fourneau_compare.exe
//   ./build_win/fourneau_compare.exe --port 18081 --mode=p16 --conns 32 --pipeline 16 --duration 5s
import std;
import os;
import tcp;
import http;
import io_ring;
import prof;

const MAX_HEADER_BYTES: i64 = 16384;
const MAX_RESP_BODY:    i64 = 67108864; // 64 MiB fail-closed cap
const MAX_RX_BUF:       i64 = 262144;   // 256 KiB bounded per-conn RX buffer
const MAX_INFLIGHT:     i64 = 64;       // Bounded per-conn FIFO timestamp ring

const MODE_LEGACY: i64 = 0;
const MODE_P1:     i64 = 1;
const MODE_P16:    i64 = 2;
const MODE_CON10K: i64 = 3;
const MODE_OPEN:   i64 = 4;

struct ScanRespRes {
    consumed: i64  = 0,
    n_ok:     i64  = 0,
    n_2xx:    i64  = 0,
    n_err:    i64  = 0,
    proto_ok: bool = true,
}

pure fn te_ends_with_chunked(val: const u8[:]) -> bool {
    // RFC 9112 §6.3: final comma-separated transfer coding MUST be `chunked`,
    // and `chunked` MUST NOT appear before the final token (e.g., `chunked, chunked` rejected!).
    var seg_start: i64 = 0;
    var n_toks:    i64 = 0;
    var last_chunked = false;
    var i: i64 = 0;
    while i <= val.len {
        if i == val.len || val[i] == ',' {
            let tok = trim(val[seg_start..i]);
            if tok.len == 0 { return false; }
            let is_ch = tok.len == 7 && eq_ignore_ascii_case(tok, "chunked");
            if i < val.len && is_ch { return false; }
            last_chunked = is_ch;
            n_toks += 1;
            seg_start = i + 1;
        }
        i += 1;
    }
    return n_toks > 0 && last_chunked;
}

// Strict fail-closed RFC 9112 HTTP/1.1 response framer for keep-alive & pipelined streams.
// Handles arbitrary split-`RxLease` TCP boundaries, Content-Length, chunked TE, 1xx/204/304,
// and rejects smuggling (TE+CL, conflicting/signed CL, duplicate TE, bare-LF, malformed chunks/trailers).
pure fn scan_h1_responses_fast(buf: const u8[:]) -> ScanRespRes {
    var pos:   i64 = 0;
    var n_ok:  i64 = 0;
    var n_2xx: i64 = 0;
    var n_err: i64 = 0;
    while pos < buf.len {
        let rem = buf[pos..];
        let rel_eoh = find_bytes(rem, "\r\n\r\n");
        if rel_eoh < 0 {
            if rem.len > MAX_HEADER_BYTES {
                return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
            }
            // Early fail-closed check on bogus non-HTTP prefix once 5+ bytes arrived.
            if rem.len >= 5 && rem[0..5] != "HTTP/" {
                return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
            }
            break;
        }
        if rel_eoh > MAX_HEADER_BYTES {
            return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
        }
        let eoh = pos + rel_eoh;
        let hend = eoh + 4;
        // 1. Parse status line: `HTTP/1.x NNN[ SP reason]` (RFC 9112 §4, no bare CR/LF or tab after code).
        let sl_rel = http::find_crlf(buf[pos..hend]);
        if sl_rel < 12 {
            return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
        }
        let sl = buf[pos..pos + sl_rel];
        if http::has_cr_or_lf(sl) {
            return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
        }
        if sl[0..7] != "HTTP/1." || (sl[7] != '1' && sl[7] != '0') || sl[8] != ' ' {
            return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
        }
        if sl[9] < '1' || sl[9] > '5' || sl[10] < '0' || sl[10] > '9' || sl[11] < '0' || sl[11] > '9' {
            return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
        }
        if sl.len > 12 && (sl[12] != ' ' || !http::valid_http_field_val(sl[13..])) {
            return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
        }
        let status: i64 = (sl[9] - '0') * 100 + (sl[10] - '0') * 10 + (sl[11] - '0');

        // 2. Parse header lines strictly (`<= http::MAX_HEADERS`, no bare CR/LF, strict CL & TE).
        var has_cl = false;
        var cl: i64 = 0;
        var has_te = false;
        var te_chunked = false;
        var hdr_cnt: i64 = 0;
        var line_start = pos + sl_rel + 2;
        while line_start < eoh {
            hdr_cnt += 1;
            if hdr_cnt > http::MAX_HEADERS {
                return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
            }
            let lrel = http::find_crlf(buf[line_start..hend]);
            let line_end = if lrel >= 0 { line_start + lrel } else { eoh };
            let line = buf[line_start..line_end];
            if http::has_cr_or_lf(line) {
                return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
            }
            let colon = find_byte(line, ':');
            if colon <= 0 {
                return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
            }
            // RFC 9112 §5.1: no whitespace/CTL allowed between header field-name and colon.
            for hi in 0..colon {
                if line[hi] <= 32 || line[hi] == 127 {
                    return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
                }
            }
            let hname = line[0..colon];
            let hval_raw = line[colon + 1..];
            if !http::valid_http_field_val(hval_raw) {
                return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
            }
            let hval = trim(hval_raw);
            if hname.len == 14 && eq_ignore_ascii_case(hname, "Content-Length") {
                let v, ok = http::parse_cl_saturated(hval);
                if !ok || v < 0 || v > MAX_RESP_BODY {
                    return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
                }
                if has_cl && v != cl {
                    return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
                }
                has_cl = true;
                cl = v;
            } else if hname.len == 17 && eq_ignore_ascii_case(hname, "Transfer-Encoding") {
                if has_te || !te_ends_with_chunked(hval) {
                    return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
                }
                has_te = true;
                te_chunked = true;
            }
            line_start = line_end + 2;
        }
        // RFC 9112 §6.3: simultaneous TE + CL is a smuggling vector -> fail closed!
        if has_cl && has_te {
            return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
        }

        // 3. Determine exact body boundary.
        var next_pos: i64 = -1;
        let is_bodyless = (status >= 100 && status < 200) || status == 204 || status == 304;
        if is_bodyless {
            if has_te || (has_cl && cl != 0) {
                return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
            }
            next_pos = hend;
        } else if te_chunked {
            var cp = hend;
            var body_tot: i64 = 0;
            var incomplete = false;
            loop {
                let crel = http::find_crlf(buf[cp..]);
                if crel < 0 {
                    if buf.len - cp > http::MAX_CHUNK_SIZE_LINE + 2 {
                        return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
                    }
                    incomplete = true;
                    break;
                }
                let csz, ok_hex = http::parse_chunk_size_line(buf[cp..cp + crel], false);
                if !ok_hex || csz < 0 || csz > MAX_RESP_BODY {
                    return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
                }
                let data_start = cp + crel + 2;
                if csz == 0 {
                    // Consume optional trailer header lines (`<= http::MAX_CHUNK_TRAILERS`) terminated by `\r\n`.
                    var tr = data_start;
                    var n_tr: i64 = 0;
                    loop {
                        if tr + 2 <= buf.len && buf[tr] == '\r' && buf[tr + 1] == '\n' {
                            next_pos = tr + 2;
                            break;
                        }
                        let trel = http::find_crlf(buf[tr..]);
                        if trel < 0 {
                            if buf.len - tr > MAX_HEADER_BYTES {
                                return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
                            }
                            incomplete = true;
                            break;
                        }
                        n_tr += 1;
                        if n_tr > http::MAX_CHUNK_TRAILERS || !http::valid_trailer_line(buf[tr..tr + trel]) {
                            return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
                        }
                        tr = tr + trel + 2;
                    }
                    break;
                }
                if body_tot > MAX_RESP_BODY - csz {
                    return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
                }
                if data_start + csz + 2 > buf.len {
                    incomplete = true;
                    break;
                }
                if buf[data_start + csz] != '\r' || buf[data_start + csz + 1] != '\n' {
                    return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
                }
                body_tot += csz;
                cp = data_start + csz + 2;
            }
            if incomplete { break; }
        } else if has_cl {
            if hend + cl > buf.len { break; }
            next_pos = hend + cl;
        } else {
            // Missing both CL and TE on a body-bearing keep-alive/pipelined response -> fail closed!
            return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: false };
        }

        if status >= 200 {
            n_ok += 1;
            if status < 300 { n_2xx += 1; } else { n_err += 1; }
        }
        pos = next_pos;
    }
    return ScanRespRes { consumed: pos, n_ok: n_ok, n_2xx: n_2xx, n_err: n_err, proto_ok: true };
}

// ---- Legacy blocking dragrace helper & verifier (100% backward compatible!) ----

fn recv_http_resp(c: i64, buf: u8[>..]&) -> i64 {
    buf.clear();
    loop {
        let nr = tcp::recv(c, buf);
        if nr <= 0 { break; }
        let sr = scan_h1_responses_fast(buf[..]);
        if !sr.proto_ok { return -1; }
        if sr.n_ok > 0 && sr.consumed > 0 { return sr.consumed; }
    }
    return buf.len;
}

struct WorkerTask { port: i64, nreqs: i64, req_bytes: u8[], churn: bool }
struct WorkerDone { ok: i64, bytes: i64 }

thread_fn client_worker(seed: i64) {
    let _ = seed;
    let task = mget<WorkerTask>();
    var resp:      u8[>..] = [];
    var ok_cnt:    i64     = 0;
    var tot_bytes: i64     = 0;
    if task.churn {
        for _ in 0..task.nreqs {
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
            for _ in 0..task.nreqs {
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
    var ok_sum:    i64 = 0;
    var bytes_sum: i64 = 0;
    for _ in 0..nthreads {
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
    let c1, ok1 = tcp::connect("127.0.0.1", port);
    assert(ok1);
    let _ = tcp::send(c1, "GET /sse/datastar HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let _ = recv_http_resp(c1, resp);
    assert(find_bytes(resp, "datastar-patch-elements") >= 0 && find_bytes(resp, "datastar-patch-signals") >= 0);
    let _ = tcp::close(c1);

    let c2, ok2 = tcp::connect("127.0.0.1", port);
    assert(ok2);
    let _ = tcp::send(c2, "GET /templates HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let _ = recv_http_resp(c2, resp);
    assert(find_bytes(resp, "Catalog &lt;&amp;&gt;") >= 0 && find_bytes(resp, "96 rows") >= 0 && resp.len >= 8700);

    let _ = tcp::send(c2, "GET /articles HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let _ = recv_http_resp(c2, resp);
    assert(find_bytes(resp, "Goose Fourneau Conduit") >= 0 && find_bytes(resp, "article-20") >= 0);

    let _ = tcp::send(c2, "POST /api/users HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}");
    let _ = recv_http_resp(c2, resp);
    assert(find_bytes(resp, "201 Created") >= 0 && find_bytes(resp, "\"token\":\"") >= 0);
    let _ = tcp::close(c2);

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
    var s1_body:      u8[>..] = [];
    var s3_body:      u8[>..] = [];
    var s5_body:      u8[>..] = [];
    var s5_frames:    i64     = 0;
    var done_streams: i64     = 0;
    var parsed_pos:   i64     = 0;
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
    assert(s5_frames >= 1 && s5_body.len == 8700 && find_bytes(s5_body, "Catalog &lt;&amp;&gt;") >= 0 && find_bytes(s5_body, "&lt;b&gt;Stew&lt;/b&gt;") >= 0);
    let _ = tcp::close(c3);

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

// ============================================================================
// `54B-IORING-BENCH-DRIVER-P16-OPENLOOP`: Zero-C `io_ring` + `SharedPage` Driver
// ============================================================================

struct IorConn {
    slot:       i64     = -1,
    gen:        i64     = 0,
    open:       bool    = false,
    recv_armed: bool    = false,
    done_one:   bool    = false,
    in_flight:  i64     = 0,
    fifo_head:  i64     = 0,
    fifo_tail:  i64     = 0,
    sched_q:    i64[64] = [0; 64],
    send_q:     i64[64] = [0; 64],
    rem_idx:    i64     = -1,
}

// Flat zero-churn slab pool for split-`RxLease` partial response remainders (0 B allocated when responses fit 1 recv!).
root struct RxRemPool {
    data: u8[>..]  = [],
    head: i64[>..] = [],
    len:  i64[>..] = [],
    free: i64[>..] = [],
}

fn rem_alloc(pool: RxRemPool&) -> i64 {
    if pool.free.len > 0 {
        let idx = pool.free[pool.free.len - 1];
        pool.free.pop();
        pool.head[idx] = 0;
        pool.len[idx] = 0;
        return idx;
    }
    let idx = pool.head.len;
    pool.head.push(0);
    pool.len.push(0);
    pool.data.resize((idx + 1) * MAX_RX_BUF, 0);
    return idx;
}

fn rem_release(pool: RxRemPool&, rem_idx: i64&) {
    if rem_idx >= 0 {
        pool.head[rem_idx] = 0;
        pool.len[rem_idx] = 0;
        pool.free.push(rem_idx);
        rem_idx = -1;
    }
}

struct IorWorkerCfg {
    worker_id:      i64                = 0,
    mode:           i64                = MODE_P1,
    port:           i64                = 8080,
    conns:          i64                = 32,
    pipeline:       i64                = 1,
    warmup_ns:      i64                = 0,
    dur_ns:         i64                = 5000000000,
    max_backlog_ns: i64                = 0,
    pacing:         prof::ArrivalMode  = prof::ArrivalMode.Constant,
    n_segs:         i64                = 0,
    segs:           prof::StageSeg[16] = [prof::StageSeg {}; 16],
    single_len:     i64                = 0,
    sp_raw:         u64                = 0,
    sp_len:         i64                = 0,
}

struct IorWorkerRes {
    worker_id:        i64           = 0,
    ok_reqs:          i64           = 0,
    ok_2xx:           i64           = 0,
    non_2xx:          i64           = 0,
    proto_errors:     i64           = 0,
    conn_errors:      i64           = 0,
    open_conns:       i64           = 0,
    rx_bytes:         i64           = 0,
    tx_bytes:         i64           = 0,
    tx_shared_sends:  i64           = 0,
    total_scheduled:  u64           = 0,
    dropped_arrivals: u64           = 0,
    elapsed_ns:       i64           = 0,
    hdr:              prof::DualHdr = prof::DualHdr {},
}

struct Con10kReady { ready: bool }
struct Con10kRelease { go: bool }

fn ior_conn_reset(c: IorConn&, rem_pool: RxRemPool&) {
    c.slot = -1;
    c.gen = 0;
    c.open = false;
    c.recv_armed = false;
    c.done_one = false;
    c.in_flight = 0;
    c.fifo_head = 0;
    c.fifo_tail = 0;
    rem_release(rem_pool, c.rem_idx);
}

fn ior_conn_close(ring: i64, c: IorConn&, rem_pool: RxRemPool&, slot_to_conn: i64[:]) {
    if c.open && c.slot >= 0 {
        if c.slot < slot_to_conn.len { slot_to_conn[c.slot] = -1; }
        io_ring::submit_close(ring, c.slot, c.gen);
    }
    ior_conn_reset(c, rem_pool);
}

fn ior_conn_open(ring: i64, port: i64, ci: i64, c: IorConn&, rem_pool: RxRemPool&, slot_to_conn: i64[:]) -> bool {
    let sl, gen, ok = io_ring::connect(ring, "127.0.0.1", port, 3000);
    if !ok { return false; }
    if sl < 0 || sl >= slot_to_conn.len {
        io_ring::submit_close(ring, sl, gen);
        return false;
    }
    ior_conn_reset(c, rem_pool);
    c.slot = sl;
    c.gen = gen;
    c.open = true;
    slot_to_conn[sl] = ci;
    return true;
}

fn ior_send_batch(ring: i64, c: IorConn&, sp: const SharedPage<u8>&, single_len: i64,
                  count: i64, sched_ns: i64, send_ns: i64,
                  tx_bytes: i64&, tx_shared_sends: i64&) -> bool {
    if !c.open || count <= 0 || c.in_flight + count > MAX_INFLIGHT { return false; }
    let nbytes = count * single_len;
    // Linked `SEND->RECV` only when idle & small (`<= 16 KiB`); on P16 refills or large POST bodies,
    // arm `submit_recv` FIRST so bidirectional TCP sndbuf/rcvbuf backpressure can never deadlock!
    var ok = false;
    if !c.recv_armed && c.in_flight == 0 && nbytes <= 16384 {
        ok = io_ring::submit_send_shared_recv(ring, c.slot, c.gen, sp, 0, nbytes);
        if ok { c.recv_armed = true; }
    } else {
        if !c.recv_armed {
            if !io_ring::submit_recv(ring, c.slot, c.gen) { return false; }
            c.recv_armed = true;
        }
        ok = io_ring::submit_send_shared(ring, c.slot, c.gen, sp, 0, nbytes);
    }
    if !ok { return false; }
    for _ in 0..count {
        c.sched_q[c.fifo_tail] = sched_ns;
        c.send_q[c.fifo_tail] = send_ns;
        c.fifo_tail = (c.fifo_tail + 1) & 63;
        c.in_flight += 1;
    }
    tx_bytes += nbytes;
    tx_shared_sends += 1;
    return true;
}

fn ior_handle_rx(ring: i64, c: IorConn&, rem_pool: RxRemPool&, slot_to_conn: i64[:], rx_slice: const u8[:],
                 now_ns: i64, measure_start: i64, is_open_mode: bool,
                 res: IorWorkerRes&) {
    res.rx_bytes += rx_slice.len;
    var sr = ScanRespRes {};
    if c.rem_idx < 0 {
        // Fast zero-copy path: frame directly from kernel `RxLease` view without copying!
        sr = scan_h1_responses_fast(rx_slice);
        if sr.proto_ok && sr.consumed < rx_slice.len {
            let rem = rx_slice.len - sr.consumed;
            if rem > MAX_RX_BUF {
                res.proto_errors += 1;
                ior_conn_close(ring, c, rem_pool, slot_to_conn);
                return;
            }
            let ri = rem_alloc(rem_pool);
            let base = ri * MAX_RX_BUF;
            for bi in 0..rem { rem_pool.data[base + bi] = rx_slice[sr.consumed + bi]; }
            rem_pool.head[ri] = 0;
            rem_pool.len[ri] = rem;
            c.rem_idx = ri;
        }
    } else {
        let ri = c.rem_idx;
        let base = ri * MAX_RX_BUF;
        var hd = rem_pool.head[ri];
        var ln = rem_pool.len[ri];
        let live = ln - hd;
        if live + rx_slice.len > MAX_RX_BUF {
            res.proto_errors += 1;
            ior_conn_close(ring, c, rem_pool, slot_to_conn);
            return;
        }
        if hd > 0 && ln + rx_slice.len > MAX_RX_BUF {
            for bi in 0..live { rem_pool.data[base + bi] = rem_pool.data[base + hd + bi]; }
            hd = 0;
            ln = live;
        }
        for bi in 0..rx_slice.len { rem_pool.data[base + ln + bi] = rx_slice[bi]; }
        ln += rx_slice.len;
        sr = scan_h1_responses_fast(rem_pool.data[base + hd..base + ln]);
        if sr.proto_ok {
            hd += sr.consumed;
            if hd >= ln {
                rem_release(rem_pool, c.rem_idx);
            } else {
                rem_pool.head[ri] = hd;
                rem_pool.len[ri] = ln;
            }
        }
    }

    if !sr.proto_ok || sr.n_ok > c.in_flight {
        res.proto_errors += 1;
        ior_conn_close(ring, c, rem_pool, slot_to_conn);
        return;
    }

    let recording = now_ns >= measure_start;
    for _ in 0..sr.n_ok {
        let sched_ns = c.sched_q[c.fifo_head];
        let send_ns = c.send_q[c.fifo_head];
        c.fifo_head = (c.fifo_head + 1) & 63;
        c.in_flight -= 1;
        if recording {
            if is_open_mode {
                prof::hdr_record_open_loop(res.hdr, sched_ns, send_ns, now_ns);
            } else {
                let svc = max(1, now_ns - send_ns);
                prof::hdr_record(res.hdr.raw, svc);
                prof::hdr_record(res.hdr.co, svc);
            }
        }
    }
    if recording {
        res.ok_reqs += sr.n_ok;
        res.ok_2xx += sr.n_2xx;
        res.non_2xx += sr.n_err;
    }
    if sr.n_ok > 0 { c.done_one = true; }
}

// Single unified zero-C `io_ring` + `SharedPage` worker covering P1, P16, CON10K, & Open-Loop!
thread_fn run_ioring_worker(seed: i64) {
    let cfg = mget<IorWorkerCfg>();
    var res = IorWorkerRes { worker_id: cfg.worker_id };
    // Claim SharedPage FIRST so `defer shared_release` ALWAYS runs even if `ring_new` fails!
    let sp_req = shared_from_raw<u8>(cfg.sp_raw, cfg.sp_len);
    defer shared_release(sp_req);

    let max_slots = max(128, cfg.conns + 128);
    let rx_bufs = clamp(cfg.conns * 2, 64, 2048);
    let ring = io_ring::ring_new(max_slots, rx_bufs, 4096);
    if ring <= 0 || cfg.sp_raw == 0 || shared_bytes(sp_req) < cfg.single_len {
        if ring > 0 { io_ring::ring_free(ring); }
        res.conn_errors += cfg.conns;
        if cfg.mode == MODE_CON10K {
            let _ = mput(-1, Con10kReady { ready: false });
            let _ = mget<Con10kRelease>();
        }
        let _ = mput(-1, res);
        return;
    }
    defer io_ring::ring_free(ring);
    if cfg.sp_len > 262144 {
        let _ = io_ring::set_tx_cap(ring, min(MAX_RESP_BODY, cfg.sp_len * 2));
    }

    var conns: IorConn[>..] = [];
    for _ in 0..cfg.conns { conns.push(IorConn {}); }
    var rem_pool = RxRemPool {};
    var slot_to_conn: i64[>..] = [];
    slot_to_conn.resize(max_slots, -1);

    var ks:  i64[>..] = []; var sls: i64[>..] = []; var gs: i64[>..] = [];
    var aux: i64[>..] = []; var ls: i64[>..] = [];

    let pipe_depth = clamp(cfg.pipeline, 1, MAX_INFLIGHT);

    // ---- MODE_CON10K: open & verify all C connections in paced batches, hold across barrier, close ----
    if cfg.mode == MODE_CON10K {
        let t0 = clock_ns();
        var opened:    i64 = 0;
        var verified:  i64 = 0;
        var next_open: i64 = 0;
        let deadline = t0 + 15000000000; // 15 s bounded setup cap
        while verified < opened || next_open < cfg.conns {
            let now = clock_ns();
            if now >= deadline { break; }
            var batch: i64 = 0;
            while next_open < cfg.conns && batch < 64 {
                if ior_conn_open(ring, cfg.port, next_open, conns[next_open], rem_pool, slot_to_conn[..]) {
                    opened += 1;
                    let ok_s = ior_send_batch(ring, conns[next_open], sp_req, cfg.single_len, 1,
                                              now, now, res.tx_bytes, res.tx_shared_sends);
                    if !ok_s {
                        ior_conn_close(ring, conns[next_open], rem_pool, slot_to_conn[..]);
                        opened -= 1;
                        res.conn_errors += 1;
                    }
                } else {
                    res.conn_errors += 1;
                }
                next_open += 1;
                batch += 1;
            }
            let nev = io_ring::wait(ring, ks, sls, gs, aux, ls, 10);
            let t_ev = clock_ns();
            for ei in 0..nev {
                let k = ks[ei];
                let sidx = sls[ei];
                let g = gs[ei];
                let ci = if sidx >= 0 && sidx < slot_to_conn.len { slot_to_conn[sidx] } else { -1 };
                if k == io_ring::EV_RECV {
                    let lease = io_ring::acquire_rx(ring, sidx, aux[ei], ls[ei]);
                    if ci < 0 || !conns[ci].open || conns[ci].gen != g {
                        io_ring::release(lease);
                        continue;
                    }
                    conns[ci].recv_armed = false;
                    let was_done = conns[ci].done_one;
                    if ls[ei] <= 0 {
                        io_ring::release(lease);
                        if was_done { verified -= 1; }
                        ior_conn_close(ring, conns[ci], rem_pool, slot_to_conn[..]);
                        opened -= 1;
                        continue;
                    }
                    io_ring::with_rx_slice(lease) { v =>
                        ior_handle_rx(ring, conns[ci], rem_pool, slot_to_conn[..], v, t_ev, t0, false, res);
                    };
                    io_ring::release(lease);
                    if !conns[ci].open {
                        if was_done { verified -= 1; }
                        opened -= 1;
                    } else if !was_done && conns[ci].done_one {
                        verified += 1;
                    }
                    if conns[ci].open && !conns[ci].done_one && !conns[ci].recv_armed {
                        if io_ring::submit_recv(ring, conns[ci].slot, conns[ci].gen) {
                            conns[ci].recv_armed = true;
                        } else {
                            ior_conn_close(ring, conns[ci], rem_pool, slot_to_conn[..]);
                            opened -= 1;
                        }
                    }
                } else if k == io_ring::EV_CLOSE {
                    if ci >= 0 && conns[ci].open && conns[ci].gen == g {
                        if conns[ci].done_one { verified -= 1; }
                        ior_conn_reset(conns[ci], rem_pool);
                        slot_to_conn[sidx] = -1;
                        opened -= 1;
                    }
                }
            }
            if next_open >= cfg.conns && verified >= opened { break; }
        }
        res.open_conns = opened;
        res.elapsed_ns = clock_ns() - t0;
        let _ = mput(-1, Con10kReady { ready: true });
        let _ = mget<Con10kRelease>();
        for ci in 0..conns.len { ior_conn_close(ring, conns[ci], rem_pool, slot_to_conn[..]); }
        let _ = mput(-1, res);
        return;
    }

    // ---- Open initial connections for P1 / P16 / OPEN ----
    for ci in 0..cfg.conns {
        if ior_conn_open(ring, cfg.port, ci, conns[ci], rem_pool, slot_to_conn[..]) {
            res.open_conns += 1;
        } else {
            res.conn_errors += 1;
        }
    }
    if res.open_conns == 0 {
        let _ = mput(-1, res);
        return;
    }

    let is_open_mode = cfg.mode == MODE_OPEN;
    let t_start = clock_ns();
    let measure_start = if is_open_mode { t_start } else { t_start + cfg.warmup_ns };
    let stop_ns = if is_open_mode { t_start + cfg.dur_ns } else { measure_start + cfg.dur_ns };

    var pacer = prof::StagePacer {};
    var next_sched_ns: i64 = 0;
    var has_next = false;
    if is_open_mode {
        pacer = prof::stage_pacer_init(cfg.segs[0..cfg.n_segs], cfg.pacing, t_start,
                                       (0x54B1091D ^ (seed as! u64) ^ ((cfg.worker_id + 1) as! u64 * 0x9E3779B9)),
                                       cfg.max_backlog_ns);
        let ns0, ok0 = prof::stage_pacer_next_ns(pacer, t_start);
        next_sched_ns = ns0;
        has_next = ok0;
    } else {
        // Seed initial P1 / P16 pipeline depth across every open connection.
        for ci in 0..conns.len {
            if conns[ci].open {
                let _ = ior_send_batch(ring, conns[ci], sp_req, cfg.single_len, pipe_depth,
                                       t_start, t_start, res.tx_bytes, res.tx_shared_sends);
            }
        }
    }

    var rr_cursor:        i64 = 0;
    var reconnect_budget: i64 = cfg.conns * 4;
    let drain_deadline = stop_ns + 250000000; // 250 ms bounded drain for in-flight replies

    loop {
        let now = clock_ns();
        if is_open_mode {
            // Dispatch all due open-loop arrivals across available connections (never double-CO!).
            var sent_any = true;
            while has_next && now >= next_sched_ns && sent_any {
                if cfg.max_backlog_ns > 0 && now - next_sched_ns > cfg.max_backlog_ns {
                    pacer.dropped_arrivals += 1;
                    let ns_d, ok_d = prof::stage_pacer_next_ns(pacer, now);
                    next_sched_ns = ns_d;
                    has_next = ok_d;
                    continue;
                }
                sent_any = false;
                for step in 0..conns.len {
                    let ci = (rr_cursor + step) % conns.len;
                    if conns[ci].open && conns[ci].in_flight < pipe_depth {
                        let ok_s = ior_send_batch(ring, conns[ci], sp_req, cfg.single_len, 1,
                                                  next_sched_ns, now, res.tx_bytes, res.tx_shared_sends);
                        if ok_s {
                            rr_cursor = (ci + 1) % conns.len;
                            let ns_n, ok_n = prof::stage_pacer_next_ns(pacer, now);
                            next_sched_ns = ns_n;
                            has_next = ok_n;
                            sent_any = true;
                            break;
                        } else {
                            ior_conn_close(ring, conns[ci], rem_pool, slot_to_conn[..]);
                            res.conn_errors += 1;
                            continue;
                        }
                    }
                }
            }
        }

        // Count active in-flight & open connections.
        var total_inflight: i64 = 0;
        var live_conns:     i64 = 0;
        for ci in 0..conns.len {
            if conns[ci].open {
                live_conns += 1;
                total_inflight += conns[ci].in_flight;
            }
        }
        if is_open_mode {
            if !has_next && (total_inflight == 0 || now >= drain_deadline) { break; }
            if live_conns == 0 && reconnect_budget <= 0 { break; }
            if now >= drain_deadline + 1000000000 { break; }
        } else {
            if now >= stop_ns && (total_inflight == 0 || now >= drain_deadline) { break; }
            if live_conns == 0 && reconnect_budget <= 0 { break; }
        }

        var wait_ms: i64 = 2;
        if is_open_mode && has_next {
            let until_ns = next_sched_ns - now;
            if until_ns <= 0 { wait_ms = 1; }
            else if until_ns < 1000000 { wait_ms = 0; }
            else { wait_ms = min(5, until_ns / 1000000); }
        }
        let nev = io_ring::wait(ring, ks, sls, gs, aux, ls, wait_ms);
        let t_ev = clock_ns();
        for ei in 0..nev {
            let k = ks[ei];
            let sidx = sls[ei];
            let g = gs[ei];
            let ci = if sidx >= 0 && sidx < slot_to_conn.len { slot_to_conn[sidx] } else { -1 };
            if k == io_ring::EV_RECV {
                let lease = io_ring::acquire_rx(ring, sidx, aux[ei], ls[ei]);
                if ci < 0 || !conns[ci].open || conns[ci].gen != g {
                    io_ring::release(lease);
                    continue;
                }
                conns[ci].recv_armed = false;
                if ls[ei] <= 0 {
                    io_ring::release(lease);
                    ior_conn_close(ring, conns[ci], rem_pool, slot_to_conn[..]);
                    continue;
                }
                io_ring::with_rx_slice(lease) { v =>
                    ior_handle_rx(ring, conns[ci], rem_pool, slot_to_conn[..], v, t_ev, measure_start, is_open_mode, res);
                };
                io_ring::release(lease);
                if conns[ci].open {
                    if !is_open_mode && t_ev < stop_ns {
                        let refill = pipe_depth - conns[ci].in_flight;
                        if refill > 0 {
                            if !ior_send_batch(ring, conns[ci], sp_req, cfg.single_len, refill,
                                               t_ev, t_ev, res.tx_bytes, res.tx_shared_sends) {
                                ior_conn_close(ring, conns[ci], rem_pool, slot_to_conn[..]);
                                res.conn_errors += 1;
                            }
                        }
                    }
                    // Fail-closed rearm on io_uring / epoll / Windows IOCP whenever still expecting responses!
                    if conns[ci].open && !conns[ci].recv_armed && conns[ci].in_flight > 0 {
                        if io_ring::submit_recv(ring, conns[ci].slot, conns[ci].gen) {
                            conns[ci].recv_armed = true;
                        } else {
                            ior_conn_close(ring, conns[ci], rem_pool, slot_to_conn[..]);
                            res.conn_errors += 1;
                        }
                    }
                }
            } else if k == io_ring::EV_CLOSE {
                if ci >= 0 && conns[ci].open && conns[ci].gen == g {
                    ior_conn_reset(conns[ci], rem_pool);
                    slot_to_conn[sidx] = -1;
                }
            }
        }

        // Reconnect dropped sockets while still in active run window (unless proto framing failed!).
        if t_ev < stop_ns && res.proto_errors == 0 && reconnect_budget > 0 {
            for ci in 0..conns.len {
                if !conns[ci].open && reconnect_budget > 0 {
                    reconnect_budget -= 1;
                    if ior_conn_open(ring, cfg.port, ci, conns[ci], rem_pool, slot_to_conn[..]) {
                        if !is_open_mode {
                            let _ = ior_send_batch(ring, conns[ci], sp_req, cfg.single_len, pipe_depth,
                                                   t_ev, t_ev, res.tx_bytes, res.tx_shared_sends);
                        }
                    }
                }
            }
        }
        // Avoid busy-spin when open-loop waits sub-ms with 0 completions.
        if is_open_mode && nev == 0 && has_next && next_sched_ns - t_ev > 150000 {
            sleep_ms(0);
        }
    }

    for ci in 0..conns.len { ior_conn_close(ring, conns[ci], rem_pool, slot_to_conn[..]); }
    let t_end = clock_ns();
    res.elapsed_ns = max(1, t_end - measure_start);
    if is_open_mode {
        res.total_scheduled = pacer.total_scheduled;
        res.dropped_arrivals = pacer.dropped_arrivals;
        res.hdr.dropped_arrivals = pacer.dropped_arrivals;
    }
    let _ = mput(-1, res);
}

// ---- CLI parsers & Linux `/proc/<pid>/status` VmRSS reader ----

fn parse_duration_ns(s: const u8[:]) -> i64, bool {
    let ts = trim(s);
    if ts.len == 0 { return 0, false; }
    var mult: f64 = 1e9;
    var num = ts;
    if ends_with(ts, "ms") {
        mult = 1e6;
        num = ts[..ts.len - 2];
    } else if ends_with(ts, "us") {
        mult = 1e3;
        num = ts[..ts.len - 2];
    } else if ends_with(ts, "s") {
        mult = 1e9;
        num = ts[..ts.len - 1];
    }
    let v, ok = parse_flt(num);
    if !ok || !is_finite(v) || v < 0.0 || v * mult > 8e15 { return 0, false; }
    return (v * mult) as! i64, true;
}

// Parses `<dur_s>:<start_rps>:<end_rps>` or `<dur_s>:<rps>` into a `prof::StageSeg`.
fn parse_stage_spec(s: const u8[:]) -> prof::StageSeg, bool {
    let c1 = find_byte(s, ':');
    if c1 <= 0 || c1 + 1 >= s.len { return prof::StageSeg {}, false; }
    let d_ns, ok_d = parse_duration_ns(s[0..c1]);
    let dur_s = if ok_d { (d_ns as f64) / 1e9 } else { 0.0 };
    if !ok_d || !(dur_s >= 1e-9) { return prof::StageSeg {}, false; }
    let rest = s[c1 + 1..];
    let c2 = find_byte(rest, ':');
    if c2 < 0 {
        let r, ok_r = parse_flt(rest);
        if !ok_r || !is_finite(r) || r < 0.0 || r > 1e9 { return prof::StageSeg {}, false; }
        return prof::StageSeg { duration_s: dur_s, start_rps: r, end_rps: r }, true;
    }
    let r0, ok0 = parse_flt(rest[0..c2]);
    let r1, ok1 = parse_flt(rest[c2 + 1..]);
    if !ok0 || !ok1 || !is_finite(r0) || !is_finite(r1) || r0 < 0.0 || r1 < 0.0 || r0 > 1e9 || r1 > 1e9 {
        return prof::StageSeg {}, false;
    }
    return prof::StageSeg { duration_s: dur_s, start_rps: r0, end_rps: r1 }, true;
}

fn read_pid_rss_kib(target_pid: i64) -> f64, bool {
    if TARGET_OS != "linux" || target_pid <= 0 { return 0.0, false; }
    var path: u8[>..] = [];
    format(path, "/proc/", target_pid, "/status");
    var buf: u8[>..] = [];
    if !read_file(path[..], buf) { return 0.0, false; }
    let kib, ok = prof::parse_proc_status_i64(buf[..], "VmRSS:");
    return if ok && kib >= 0 { kib } else { 0.0 }, ok;
}

// Built-in deterministic unit test (`--self-test`) exercising strict RFC 9112 framing & parsers.
fn run_self_test() -> i64 {
    // 1. P16 split-RxLease Content-Length stream across odd 1..17 byte cuts.
    let one_r = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!";
    var stream16: u8[>..] = [];
    for _ in 0..16 { stream16.append(one_r); }
    var acc:     u8[>..] = [];
    var tot_ok:  i64     = 0;
    var cut_pos: i64     = 0;
    var step_i:  i64     = 0;
    while cut_pos < stream16.len {
        let step = 3 + ((step_i * 7) % 19);
        let hi = min(stream16.len, cut_pos + step);
        acc.append(stream16[cut_pos..hi]);
        let sr = scan_h1_responses_fast(acc[..]);
        assert(sr.proto_ok);
        tot_ok += sr.n_ok;
        if sr.consumed > 0 {
            let rem = acc.len - sr.consumed;
            for bi in 0..rem { acc[bi] = acc[sr.consumed + bi]; }
            acc.resize(rem, 0);
        }
        cut_pos = hi;
        step_i += 1;
    }
    assert(tot_ok == 16 && acc.len == 0);

    // 2. Chunked TE + extension + trailer + split boundary + 204 + 100-Continue + 200.
    let mix = str(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nHello\r\n0\r\nX-Tr: ok\r\n\r\n",
        "HTTP/1.1 204 No Content\r\n\r\n",
        "HTTP/1.1 100 Continue\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
    );
    let sr_mix = scan_h1_responses_fast(mix[..]);
    assert(sr_mix.proto_ok && sr_mix.consumed == mix.len && sr_mix.n_ok == 3 && sr_mix.n_2xx == 3 && sr_mix.n_err == 0);
    // Split chunked mid-chunk -> incomplete, then completes cleanly!
    let sr_part = scan_h1_responses_fast(mix[0..54]);
    assert(sr_part.proto_ok && sr_part.consumed == 0 && sr_part.n_ok == 0);

    // 3. Fail-closed smuggling & malformed framing rejections!
    let bad_te_cl = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n";
    assert(!scan_h1_responses_fast(bad_te_cl).proto_ok);
    let bad_dup_cl = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nOK";
    assert(!scan_h1_responses_fast(bad_dup_cl).proto_ok);
    let bad_signed_cl = "HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nOK";
    assert(!scan_h1_responses_fast(bad_signed_cl).proto_ok);
    let bad_dup_te = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    assert(!scan_h1_responses_fast(bad_dup_te).proto_ok);
    let bad_dbl_te = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n";
    assert(!scan_h1_responses_fast(bad_dbl_te).proto_ok);
    let bad_lf_hdr = "HTTP/1.1 200 OK\r\nX-A: 1\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\nOK";
    assert(!scan_h1_responses_fast(bad_lf_hdr).proto_ok);
    let bad_lf_sl = "HTTP/1.1 200 OK\nBad\r\nContent-Length: 2\r\n\r\nOK";
    assert(!scan_h1_responses_fast(bad_lf_sl).proto_ok);
    let bad_lf_ext = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0;a=\nb\r\n\r\n";
    assert(!scan_h1_responses_fast(bad_lf_ext).proto_ok);
    let bad_lf_tr = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Tr: 1\nEvil: 2\r\n\r\n";
    assert(!scan_h1_responses_fast(bad_lf_tr).proto_ok);
    let bad_tab_sl = "HTTP/1.1 200\tOK\r\nContent-Length: 2\r\n\r\nOK";
    assert(!scan_h1_responses_fast(bad_tab_sl).proto_ok);
    let bad_no_len = "HTTP/1.1 200 OK\r\nX-Test: 1\r\n\r\nHi";
    assert(!scan_h1_responses_fast(bad_no_len).proto_ok);
    let bad_204_cl = "HTTP/1.1 204 No Content\r\nContent-Length: 2\r\n\r\nNO";
    assert(!scan_h1_responses_fast(bad_204_cl).proto_ok);
    let bad_hex = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n\r\n";
    assert(!scan_h1_responses_fast(bad_hex).proto_ok);
    let bad_hdr_sp = "HTTP/1.1 200 OK\r\nContent-Length : 2\r\n\r\nOK";
    assert(!scan_h1_responses_fast(bad_hdr_sp).proto_ok);

    // 4. Duration & stage parsers.
    let d1, ok1 = parse_duration_ns("250ms");
    let d2, ok2 = parse_duration_ns("2.5s");
    let _, bad_d = parse_duration_ns("-1s");
    assert(ok1 && d1 == 250000000 && ok2 && d2 == 2500000000 && !bad_d);
    let sg1, oks1 = parse_stage_spec("1.5s:100:500");
    let sg2, oks2 = parse_stage_spec("2s:300");
    let _, bad_s = parse_stage_spec("0s:100:200");
    assert(oks1 && sg1.duration_s == 1.5 && sg1.start_rps == 100.0 && sg1.end_rps == 500.0);
    assert(oks2 && sg2.duration_s == 2.0 && sg2.start_rps == 300.0 && sg2.end_rps == 300.0 && !bad_s);
    print("{\"schema\":\"gfork.fourneau_compare.v1\",\"self_test\":true,\"ok\":true}");
    return 0;
}

fn mode_name(m: i64) -> const u8[:] {
    return match m {
        1 => "p1",
        2 => "p16",
        3 => "con10k",
        4 => "open",
        _ => "legacy",
    };
}

fn main() {
    let av_raw = args();
    var av_buf: (const u8[:])[>..] = [];
    for a in av_raw { av_buf.push(a); }
    let av = av_buf[..];
    var port: i64     = 8080;
    var name: u8[>..] = [];
    var full_verify = false;
    var scale:          i64 = 1;
    var mode:           i64 = MODE_LEGACY;
    var conns:          i64 = 0;
    var workers:        i64 = 0;
    var pipeline:       i64 = 0;
    var dur_ns:         i64 = 5000000000;
    var warmup_ns:      i64 = 0;
    var hold_ms:        i64 = 200;
    var server_pid:     i64 = 0;
    var open_rps:       f64 = 0.0;
    var max_backlog_ns: i64 = 0;
    var pacing = prof::ArrivalMode.Constant;
    var segs:       prof::StageSeg[16] = [prof::StageSeg {}; 16];
    var n_segs:     i64                = 0;
    var path_b:     u8[>..]            = [];
    var method_b:   u8[>..]            = [];
    var body_bytes: i64                = 0;
    var hgrm_path:  u8[>..]            = [];
    var emit_json = false;
    var emit_bcard = false;
    var self_test = false;
    var sla = prof::SlaLimits {};
    var has_sla = false;

    var val: u8[>..] = [];
    var i:   i64     = 1;
    while i < av.len {
        let a = av[i];
        if a == "--self-test" { self_test = true; i += 1; continue; }
        if a == "--full-verify" { full_verify = true; i += 1; continue; }
        if a == "--json" { emit_json = true; i += 1; continue; }
        if a == "--bench-card" { emit_bcard = true; i += 1; continue; }
        if prof::match_cli_opt(av, i, "--port", val) {
            let p, ok = parse_int(val[..]);
            if ok && p > 0 { port = p; }
            continue;
        }
        if prof::match_cli_opt(av, i, "--name", val) {
            name.clear(); name.append(val[..]);
            continue;
        }
        if prof::match_cli_opt(av, i, "--scale", val) {
            let sc, ok = parse_int(val[..]);
            if ok && sc > 0 { scale = sc; }
            continue;
        }
        if prof::match_cli_opt(av, i, "--mode", val) {
            if val[..] == "p1" { mode = MODE_P1; }
            else if val[..] == "p16" { mode = MODE_P16; }
            else if val[..] == "con10k" { mode = MODE_CON10K; }
            else if val[..] == "open" { mode = MODE_OPEN; }
            else {
                print("ERROR: unknown --mode=", val[..], " (expected p1|p16|con10k|open)");
                exit(2);
            }
            continue;
        }
        if prof::match_cli_opt(av, i, "--conns", val) {
            let v, ok = parse_int(val[..]);
            if !ok || v <= 0 || v > 65000 { print("ERROR: invalid --conns=", val[..]); exit(2); }
            conns = v;
            continue;
        }
        if prof::match_cli_opt(av, i, "--workers", val) {
            let v, ok = parse_int(val[..]);
            if !ok || v <= 0 || v > 64 { print("ERROR: invalid --workers=", val[..]); exit(2); }
            workers = v;
            continue;
        }
        if prof::match_cli_opt(av, i, "--pipeline", val) {
            let v, ok = parse_int(val[..]);
            if !ok || v <= 0 || v > MAX_INFLIGHT { print("ERROR: invalid --pipeline=", val[..]); exit(2); }
            pipeline = v;
            continue;
        }
        if prof::match_cli_opt(av, i, "--duration", val) {
            let d, ok = parse_duration_ns(val[..]);
            if !ok || d <= 0 { print("ERROR: invalid --duration=", val[..]); exit(2); }
            dur_ns = d;
            continue;
        }
        if prof::match_cli_opt(av, i, "--warmup", val) {
            let d, ok = parse_duration_ns(val[..]);
            if !ok { print("ERROR: invalid --warmup=", val[..]); exit(2); }
            warmup_ns = d;
            continue;
        }
        if prof::match_cli_opt(av, i, "--hold-ms", val) {
            let v, ok = parse_int(val[..]);
            if !ok || v < 0 { print("ERROR: invalid --hold-ms=", val[..]); exit(2); }
            hold_ms = v;
            continue;
        }
        if prof::match_cli_opt(av, i, "--server-pid", val) {
            let v, ok = parse_int(val[..]);
            if ok && v > 0 { server_pid = v; }
            continue;
        }
        if prof::match_cli_opt(av, i, "--rps", val) {
            let v, ok = parse_flt(val[..]);
            if !ok || !is_finite(v) || !(v > 0.0) || v > 1e9 { print("ERROR: invalid --rps=", val[..]); exit(2); }
            open_rps = v;
            continue;
        }
        if prof::match_cli_opt(av, i, "--stage", val) {
            if n_segs >= prof::STAGE_PACER_MAX_SEGS { print("ERROR: too many --stage segments (max 16)"); exit(2); }
            let sg, ok = parse_stage_spec(val[..]);
            if !ok { print("ERROR: invalid --stage=", val[..]); exit(2); }
            segs[n_segs] = sg;
            n_segs += 1;
            continue;
        }
        if prof::match_cli_opt(av, i, "--pacing", val) {
            if val[..] == "constant" { pacing = prof::ArrivalMode.Constant; }
            else if val[..] == "poisson" { pacing = prof::ArrivalMode.Poisson; }
            else { print("ERROR: invalid --pacing=", val[..], " (expected constant|poisson)"); exit(2); }
            continue;
        }
        if prof::match_cli_opt(av, i, "--max-backlog-ms", val) {
            let v, ok = parse_int(val[..]);
            if !ok || v < 0 || v > 8000000000 { print("ERROR: invalid --max-backlog-ms=", val[..]); exit(2); }
            max_backlog_ns = v * 1000000;
            continue;
        }
        if prof::match_cli_opt(av, i, "--path", val) {
            path_b.clear(); path_b.append(val[..]);
            continue;
        }
        if prof::match_cli_opt(av, i, "--method", val) {
            method_b.clear(); method_b.append(val[..]);
            continue;
        }
        if prof::match_cli_opt(av, i, "--body-bytes", val) {
            let v, ok = parse_int(val[..]);
            if !ok || v < 0 || v > 1048576 { print("ERROR: invalid --body-bytes=", val[..]); exit(2); }
            body_bytes = v;
            continue;
        }
        if prof::match_cli_opt(av, i, "--hgrm", val) {
            hgrm_path.clear(); hgrm_path.append(val[..]);
            continue;
        }
        if prof::match_cli_opt(av, i, "--sla-p50-us", val) {
            let v, ok = parse_int(val[..]);
            if !ok || v <= 0 || v > 9000000000000 { print("ERROR: invalid --sla-p50-us=", val[..]); exit(2); }
            sla.max_p50_ns = v * 1000; has_sla = true; continue;
        }
        if prof::match_cli_opt(av, i, "--sla-p95-us", val) {
            let v, ok = parse_int(val[..]);
            if !ok || v <= 0 || v > 9000000000000 { print("ERROR: invalid --sla-p95-us=", val[..]); exit(2); }
            sla.max_p95_ns = v * 1000; has_sla = true; continue;
        }
        if prof::match_cli_opt(av, i, "--sla-p99-us", val) {
            let v, ok = parse_int(val[..]);
            if !ok || v <= 0 || v > 9000000000000 { print("ERROR: invalid --sla-p99-us=", val[..]); exit(2); }
            sla.max_p99_ns = v * 1000; has_sla = true; continue;
        }
        if prof::match_cli_opt(av, i, "--sla-p999-us", val) {
            let v, ok = parse_int(val[..]);
            if !ok || v <= 0 || v > 9000000000000 { print("ERROR: invalid --sla-p999-us=", val[..]); exit(2); }
            sla.max_p999_ns = v * 1000; has_sla = true; continue;
        }
        if prof::match_cli_opt(av, i, "--sla-max-us", val) {
            let v, ok = parse_int(val[..]);
            if !ok || v <= 0 || v > 9000000000000 { print("ERROR: invalid --sla-max-us=", val[..]); exit(2); }
            sla.max_max_ns = v * 1000; has_sla = true; continue;
        }
        if prof::match_cli_opt(av, i, "--sla-mean-us", val) {
            let v, ok = parse_flt(val[..]);
            if !ok || !is_finite(v) || !(v > 0.0) || v > 9e12 { print("ERROR: invalid --sla-mean-us=", val[..]); exit(2); }
            sla.max_mean_ns = v * 1000.0; has_sla = true; continue;
        }
        print("ERROR: unknown or incomplete arg: ", av[i]);
        exit(2);
    }

    if self_test { exit(run_self_test()); }

    if mode == MODE_LEGACY {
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

        let r1, u1 = run_bench(port, "Plaintext (8c)", 8, 1000 * scale, req_pt, false);
        let r2, u2 = run_bench(port, "Echo 4KiB (8c)", 8, 300 * scale, req_echo, false);
        let r3, u3 = run_bench(port, "Templates 23KiB (8c)", 8, 200 * scale, req_tpl, false);
        let r4, u4 = run_bench(port, "SSE 10-ev (8c)", 8, 150 * scale, req_sse, false);
        let r5, u5 = run_bench(port, "Churn close (4c)", 4, 100 * scale, req_churn, true);
        let r6, u6 = run_bench(port, "Conduit Read (8c)", 8, 300 * scale, req_cr, false);
        let r7, u7 = run_bench(port, "Conduit Write (1c)", 1, 100 * scale, req_cw, false);
        let r8, us8 = run_bench(port, "Conduit Write (8c)", 8, 50 * scale, req_cw, false);
        print("SUMMARY|", name, "|", r1, "|", r2, "|", r3, "|", r4, "|", r5, "|", r6, "|", r7, "|", r8,
              "|", u1, "|", u2, "|", u3, "|", u4, "|", u5, "|", u6, "|", u7, "|", us8);
        return;
    }

    // ---- Zero-C `io_ring` + `SharedPage` execution (`p1` | `p16` | `con10k` | `open`) ----
    if path_b.len == 0 { path_b.append("/plaintext"); }
    if method_b.len == 0 { method_b.append(if body_bytes > 0 { "POST" } else { "GET" }); }
    if conns <= 0 {
        conns = match mode {
            MODE_P16 => 32,
            MODE_CON10K => 10000,
            MODE_OPEN => 64,
            _ => 64,
        };
    }
    if pipeline <= 0 {
        pipeline = if mode == MODE_P16 { 16 } else { 1 };
    }
    if workers <= 0 {
        workers = if mode == MODE_CON10K { 1 } else { min(4, max(1, conns)) };
    }
    workers = min(workers, max(1, conns));

    if mode == MODE_OPEN {
        if n_segs == 0 {
            let eff_rps = if open_rps > 0.0 { open_rps } else { 1000.0 };
            segs[0] = prof::StageSeg { duration_s: dur_ns / 1e9, start_rps: eff_rps, end_rps: eff_rps };
            n_segs = 1;
        } else {
            var tot_s: f64 = 0.0;
            for si in 0..n_segs { tot_s += segs[si].duration_s; }
            dur_ns = max(1, (tot_s * 1e9) as! i64);
        }
    }

    // Construct single HTTP/1.1 request + concatenated pipeline payload for zero-copy `SharedPage`.
    var single_req: u8[>..] = [];
    format(single_req, method_b[..], " ", path_b[..], " HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    if body_bytes > 0 {
        format(single_req, "Content-Type: application/octet-stream\r\nContent-Length: ", body_bytes, "\r\n\r\n");
        for k in 0..body_bytes { single_req.push(('a' + ((k % 26) as! u8))); }
    } else {
        single_req.append("\r\n");
    }
    let single_len = single_req.len;
    var tx_payload: u8[>..] = [];
    let copies = if mode == MODE_CON10K { 1 } else { pipeline };
    if single_len > MAX_RESP_BODY / max(1, copies) {
        print("ERROR: pipelined TX payload exceeds 64 MiB cap");
        exit(2);
    }
    for _ in 0..copies { tx_payload.append(single_req[..]); }
    let sp_master, sp_ok = build_shared<u8>(tx_payload.len) { pb =>
        page_write_bytes(pb, 0, tx_payload[..])
    };
    defer shared_release(sp_master);
    if !sp_ok {
        print("ERROR: failed to allocate SharedPage for TX payload");
        exit(2);
    }

    let rss_pre_kib, has_rss_pre = read_pid_rss_kib(server_pid);

    var tids: i64[>..] = [];
    for w in 0..workers { tids.push(thread_spawn(run_ioring_worker, w + 1)); }
    let base_c = conns / workers;
    let extra_c = conns % workers;
    for w in 0..workers {
        let wc = base_c + (if w < extra_c { 1 } else { 0 });
        var w_segs: prof::StageSeg[16] = [prof::StageSeg {}; 16];
        let inv_w = 1.0 / (workers as f64);
        for si in 0..n_segs {
            w_segs[si] = prof::StageSeg {
                duration_s: segs[si].duration_s,
                start_rps:  segs[si].start_rps * inv_w,
                end_rps:    segs[si].end_rps * inv_w,
            };
        }
        let sp_w = shared_into_raw(shared_clone(sp_master));
        let _ = mput(tids[w], IorWorkerCfg {
            worker_id:      w,
            mode:           mode,
            port:           port,
            conns:          wc,
            pipeline:       pipeline,
            warmup_ns:      warmup_ns,
            dur_ns:         dur_ns,
            max_backlog_ns: max_backlog_ns,
            pacing:         pacing,
            n_segs:         n_segs,
            segs:           w_segs,
            single_len:     single_len,
            sp_raw:         sp_w,
            sp_len:         tx_payload.len,
        });
    }

    var rss_post_kib: f64 = rss_pre_kib;
    var has_rss_post = false;
    if mode == MODE_CON10K {
        for _ in 0..workers { let _ = mget<Con10kReady>(); }
        if hold_ms > 0 { sleep_ms(hold_ms); }
        let rp, ok_rp = read_pid_rss_kib(server_pid);
        rss_post_kib = rp;
        has_rss_post = ok_rp;
        for w in 0..workers { let _ = mput(tids[w], Con10kRelease { go: true }); }
    }

    var tot_ok:           i64 = 0;
    var tot_2xx:          i64 = 0;
    var tot_non2xx:       i64 = 0;
    var tot_proto_err:    i64 = 0;
    var tot_conn_err:     i64 = 0;
    var tot_open:         i64 = 0;
    var tot_rx_bytes:     i64 = 0;
    var tot_tx_bytes:     i64 = 0;
    var tot_shared_sends: i64 = 0;
    var tot_sched:        u64 = 0;
    var tot_drop:         u64 = 0;
    var max_elapsed_ns:   i64 = 1;
    var total_hdr = prof::DualHdr {};
    for _ in 0..workers {
        let wr = mget<IorWorkerRes>();
        tot_ok += wr.ok_reqs;
        tot_2xx += wr.ok_2xx;
        tot_non2xx += wr.non_2xx;
        tot_proto_err += wr.proto_errors;
        tot_conn_err += wr.conn_errors;
        tot_open += wr.open_conns;
        tot_rx_bytes += wr.rx_bytes;
        tot_tx_bytes += wr.tx_bytes;
        tot_shared_sends += wr.tx_shared_sends;
        tot_sched += wr.total_scheduled;
        tot_drop += wr.dropped_arrivals;
        if wr.elapsed_ns > max_elapsed_ns { max_elapsed_ns = wr.elapsed_ns; }
        prof::dual_hdr_merge(total_hdr, wr.hdr);
    }
    for tid in tids { thread_wait(tid); }

    let elapsed_s = max(1e-6, (max_elapsed_ns as f64) / 1e9);
    let rps = tot_ok / elapsed_s;
    let raw_p50_us = (prof::hdr_p50(total_hdr.raw) as f64) / 1e3;
    let raw_p99_us = (prof::hdr_p99(total_hdr.raw) as f64) / 1e3;
    let co_p50_us = (prof::hdr_p50(total_hdr.co) as f64) / 1e3;
    let co_p99_us = (prof::hdr_p99(total_hdr.co) as f64) / 1e3;
    let co_p999_us = (prof::hdr_p999(total_hdr.co) as f64) / 1e3;
    let co_p9999_us = (prof::hdr_p9999(total_hdr.co) as f64) / 1e3;
    let co_max_us = (total_hdr.co.max_ns as f64) / 1e3;

    var sla_pass = true;
    var sla_flags: u8 = prof::SLA_OK;
    if has_sla {
        let srep = prof::hdr_check_sla(total_hdr.co, sla);
        sla_pass = srep.passed;
        sla_flags = srep.flags;
    }

    var hgrm_ok = true;
    if hgrm_path.len > 0 {
        var hbuf: u8[>..] = [];
        hgrm_ok = prof::hdr_format_hgrm(hbuf, total_hdr.co, 1000.0) && write_file(hgrm_path[..], hbuf[..]);
    }

    let delta_kib = if has_rss_pre && has_rss_post && rss_post_kib >= rss_pre_kib { rss_post_kib - rss_pre_kib } else { 0.0 };
    let kib_per_conn = if tot_open > 0 { delta_kib / tot_open } else { 0.0 };
    let ok_gate = tot_proto_err == 0 && sla_pass && hgrm_ok &&
                  (if mode == MODE_CON10K { tot_open > 0 } else { tot_ok > 0 });

    if emit_json {
        var j: u8[>..] = [];
        format(j, "{\"schema\":\"gfork.fourneau_compare.v1\",\"mode\":\"", mode_name(mode),
                  "\",\"port\":", port, ",\"conns\":", conns, ",\"workers\":", workers,
                  ",\"pipeline\":", pipeline, ",\"ok_reqs\":", tot_ok, ",\"ok_2xx\":", tot_2xx,
                  ",\"non_2xx\":", tot_non2xx, ",\"proto_errors\":", tot_proto_err,
                  ",\"conn_errors\":", tot_conn_err, ",\"open_conns\":", tot_open,
                  ",\"tx_shared_sends\":", tot_shared_sends, ",\"total_scheduled\":", tot_sched,
                  ",\"dropped_arrivals\":", tot_drop, ",\"rps\":");
        prof::format_json_f64(j, rps);
        j.append(",\"raw_p50_us\":"); prof::format_json_f64(j, raw_p50_us);
        j.append(",\"raw_p99_us\":"); prof::format_json_f64(j, raw_p99_us);
        j.append(",\"co_p50_us\":"); prof::format_json_f64(j, co_p50_us);
        j.append(",\"co_p99_us\":"); prof::format_json_f64(j, co_p99_us);
        j.append(",\"co_p999_us\":"); prof::format_json_f64(j, co_p999_us);
        j.append(",\"co_p9999_us\":"); prof::format_json_f64(j, co_p9999_us);
        j.append(",\"co_max_us\":"); prof::format_json_f64(j, co_max_us);
        j.append(",\"rss_pre_kib\":"); prof::format_json_f64(j, rss_pre_kib);
        j.append(",\"rss_post_kib\":"); prof::format_json_f64(j, rss_post_kib);
        j.append(",\"delta_kib\":"); prof::format_json_f64(j, delta_kib);
        format(j, ",\"sla_pass\":", if sla_pass { "true" } else { "false" },
                  ",\"sla_flags\":", sla_flags,
                  ",\"ok\":", if ok_gate { "true" } else { "false" }, "}");
        print(j[..]);
    } else if mode == MODE_CON10K {
        let note: const u8[:] = if tot_open < conns { " [WARN: partial]" } else { "" };
        print("CON-10K RSS (io_ring): open=", tot_open, "/", conns,
              ", rss_pre=", rss_pre_kib / 1024.0, " MiB, rss_post=", rss_post_kib / 1024.0,
              " MiB, delta=", delta_kib, " KiB (", kib_per_conn, " KiB/conn) proto_err=", tot_proto_err, note);
    } else {
        let lbl: const u8[:] = if name.len > 0 { name[..] } else { mode_name(mode) };
        print(lbl, " [", mode_name(mode), " ", conns, "c x p", pipeline, " ", workers, "w] | ",
              rps as! i64, " req/s | raw p50/p99 ", raw_p50_us as! i64, "/", raw_p99_us as! i64,
              " us | co p50/p99/p99.9 ", co_p50_us as! i64, "/", co_p99_us as! i64, "/", co_p999_us as! i64,
              " us | ok=", tot_ok, " 2xx=", tot_2xx, " err=", tot_non2xx, " proto_err=", tot_proto_err,
              " sp_tx=", tot_shared_sends);
    }

    if emit_bcard {
        let mc = prof::metal_caps();
        let tot_wire = max(1, tot_rx_bytes + tot_tx_bytes);
        let rf = prof::audit_roofline(mc, tot_wire, tot_wire, tot_wire, max_elapsed_ns, false);
        var bcard: u8[>..] = [];
        let bname: const u8[:] = if name.len > 0 { name[..] } else { mode_name(mode) };
        let _ = prof::emit_bench_card_jsonl(bcard, prof::BenchCard {
            bench_name:         bname,
            mechanism_tag:      "io_ring_shared_page_dual_hdr_stage_pacer",
            scope_tag:          "[Zero-C io_ring SharedPage HTTP/1.1 loadgen; oha/k6 remains headline oracle]",
            when_rival_wins:    "External Rust oha / Go k6 win for HTTP/2/TLS headline oracle parity and JS/Lua scripting.",
            mem_tier:           rf.tier,
            phys_gbps:          rf.phys_gbps,
            logical_gbps:       rf.logical_gbps,
            roofline_pct:       rf.roofline_pct,
            prep_ns:            0.0,
            exec_ns:            max_elapsed_ns,
            perturbation_cliff: 1.0,
            rival_speedup:      1.0,
            physics_ok:         rf.passed || rf.flags == prof::ROOFLINE_UNCALIBRATED,
            perturbation_ok:    true,
            parity_ok:          ok_gate,
        });
        print(bcard[..]);
    }

    if !ok_gate { exit(1); }
}
