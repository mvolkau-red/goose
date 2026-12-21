// Stage 34B / Wave 3B: Standalone Multi-Client `io_ring` `GforkKV` Server Node (`bench/gfork_kv/gfork_node.goose`).
//
// Serves concurrent multi-client native `#bits` binary wire (`0x474B`, coalesced P1..P64 post-`fdatasync`
// batch commit) and RESP3 over completion-based `io_ring` (`io_uring` / Windows IOCP) backed by crash-safe
// `DirectIoRing` (`O_DIRECT` + linked `WRITE_FIXED -> FDATASYNC` + CRC32C WAL + BLAKE3 Cold segments).
//
// Usage:
//   gfork_node --port 19101 --data .work/node1.img --dir .work --shards 4 --durability quorum|volatile
//   gfork_node --node-id 0 --port 19101 --peer 127.0.0.1:19102 --peer 127.0.0.1:19103 --data .work/n0.img
import std, os, fs, sim, time, binary, crypto, storage_sim, gfork_core, gfork_kv, gfork_wire, gfork_vsr, merkle_log, trace_ir, learner, io_ring, tcp;

const NODE_MAX_SLOTS:      i64 = 1024;
const NODE_MAX_PEERS:      i64 = 5;
const DEFAULT_WAL_BYTES:   i64 = 16777216;  // 16 MiB production WAL zone default
const DEFAULT_DISK_BYTES:  i64 = 268435456; // 256 MiB production disk cap default

root struct NodeConfig {
    host:             u8[>..]    = [],
    port:             i64        = 19101,
    data:             u8[>..]    = [],
    dir:              u8[>..]    = [],
    shards:           i64        = 1,
    durability:       u8[>..]    = [],
    ordered:          bool       = true,
    max_memory_bytes: i64        = 0,
    wal_bytes:        i64        = DEFAULT_WAL_BYTES,
    disk_bytes:       i64        = DEFAULT_DISK_BYTES,
    max_conns:        i64        = 0,
    max_active_conns: i64        = 1000,
    idle_timeout_ms:  i64        = 60000,
    auth_token:       u8[>..]    = [],
    tls_cert:         u8[>..]    = [],
    tls_key:          u8[>..]    = [],
    tls_ca:           u8[>..]    = [],
    node_id:          i64        = 0,
    is_witness:       bool       = false,
    witness_mask:     u64        = 0,
    peer_hosts:       u8[>..]    = [],
    peer_h_offs:      i64[>..]   = [],
    peer_h_lens:      i64[>..]   = [],
    peer_ports:       i64[>..]   = [],
    peer_explicit_ids: i64[>..]  = [],
}

fn add_peer_arg(cfg: NodeConfig&, spec: const u8[:]) {
    if cfg.peer_ports.len >= NODE_MAX_PEERS { return; }
    var explicit_id: i64 = -1;
    var start: i64 = 0;
    let eq = find(spec, "=");
    if eq > 0 && eq + 1 < spec.len {
        let pid, ok_id = parse_int(spec[..eq]);
        if ok_id && pid >= 0 && pid < gfork_vsr::MAX_REPLICAS {
            explicit_id = pid;
            start = eq + 1;
        }
    }
    let hp = spec[start..];
    var colon: i64 = -1;
    for i in 0..hp.len { if hp[i] == ':' { colon = i; } }
    if colon <= 0 || colon + 1 >= hp.len { return; }
    let port, ok_p = parse_int(hp[colon + 1..]);
    if !ok_p || port <= 0 || port > 65535 { return; }
    cfg.peer_h_offs.push(cfg.peer_hosts.len);
    cfg.peer_h_lens.push(colon);
    cfg.peer_hosts.append(hp[..colon]);
    cfg.peer_ports.push(port);
    cfg.peer_explicit_ids.push(explicit_id);
}

fn parse_node_args(cfg: NodeConfig&, av: u8[:][:]) {
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        if a == "--host" && i + 1 < av.len { cfg.host.clear(); cfg.host.append(av[i + 1]); i += 2; continue; }
        if a == "--port" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok { cfg.port = v; } i += 2; continue; }
        if a == "--data" && i + 1 < av.len { cfg.data.clear(); cfg.data.append(av[i + 1]); i += 2; continue; }
        if a == "--dir" && i + 1 < av.len { cfg.dir.clear(); cfg.dir.append(av[i + 1]); i += 2; continue; }
        if a == "--shards" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok { cfg.shards = v; } i += 2; continue; }
        if a == "--durability" && i + 1 < av.len { cfg.durability.clear(); cfg.durability.append(av[i + 1]); i += 2; continue; }
        if a == "--ordered" { cfg.ordered = true; i += 1; continue; }
        if a == "--unordered" { cfg.ordered = false; i += 1; continue; }
        if a == "--max-memory-bytes" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok && v >= 0 { cfg.max_memory_bytes = v; } i += 2; continue; }
        if a == "--max-conns" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok { cfg.max_conns = v; } i += 2; continue; }
        if a == "--max-active-conns" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok && v > 0 { cfg.max_active_conns = min(v, NODE_MAX_SLOTS); } i += 2; continue; }
        if a == "--idle-timeout-ms" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok && v >= 0 { cfg.idle_timeout_ms = v; } i += 2; continue; }
        if a == "--wal-bytes" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok && v >= 65536 { cfg.wal_bytes = v; } i += 2; continue; }
        if a == "--disk-bytes" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok && v >= 262144 { cfg.disk_bytes = v; } i += 2; continue; }
        if a == "--auth-token" && i + 1 < av.len { cfg.auth_token.clear(); cfg.auth_token.append(av[i + 1]); i += 2; continue; }
        if a == "--tls-cert" && i + 1 < av.len { cfg.tls_cert.clear(); cfg.tls_cert.append(av[i + 1]); i += 2; continue; }
        if a == "--tls-key" && i + 1 < av.len { cfg.tls_key.clear(); cfg.tls_key.append(av[i + 1]); i += 2; continue; }
        if a == "--tls-ca" && i + 1 < av.len { cfg.tls_ca.clear(); cfg.tls_ca.append(av[i + 1]); i += 2; continue; }
        if a == "--node-id" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok { cfg.node_id = v; } i += 2; continue; }
        if a == "--peer" && i + 1 < av.len { add_peer_arg(cfg, av[i + 1]); i += 2; continue; }
        if a == "--witness" { cfg.is_witness = true; i += 1; continue; }
        if a == "--witness-mask" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok && v >= 0 { cfg.witness_mask = v as! u64; } i += 2; continue; }
        i += 1;
    }
}

pure fn is_cluster_op(op: u8, vsr_enabled: bool) -> bool {
    if op == gfork_wire::OP_WAL_PUSH { return true; }
    return vsr_enabled && (op == gfork_wire::OP_VSR_MSG || op == gfork_wire::OP_VSR_SYNC_REQ || op == gfork_wire::OP_VSR_REPAIR);
}

// Stage 43B: Active outbound `--peer` TCP pool for live VSR cluster message flush!
const PEER_RETRY_BACKOFF_NS: i64 = 500 * time::NS_PER_MS;

root struct PeerPool {
    peer_ids:      i64[NODE_MAX_PEERS] = [-1; NODE_MAX_PEERS],
    peer_fds:      i64[NODE_MAX_PEERS] = [-1; NODE_MAX_PEERS],
    peer_retry_ns: i64[NODE_MAX_PEERS] = [0; NODE_MAX_PEERS],
    count:         i64                 = 0,
    next_rid:      u32                 = 1,
}

fn peer_pool_init(pp: PeerPool&, cfg: const NodeConfig&) {
    pp.count = 0;
    var rid: i64 = 0;
    for pi in 0..cfg.peer_ports.len {
        var assigned: i64 = -1;
        if pi < cfg.peer_explicit_ids.len && cfg.peer_explicit_ids[pi] >= 0 {
            assigned = cfg.peer_explicit_ids[pi];
        } else {
            if rid == cfg.node_id { rid += 1; }
            assigned = rid;
            rid += 1;
        }
        if pp.count < NODE_MAX_PEERS {
            pp.peer_ids[pp.count] = assigned;
            pp.peer_fds[pp.count] = -1;
            pp.peer_retry_ns[pp.count] = 0;
            pp.count += 1;
        }
    }
}

fn peer_pool_close(pp: PeerPool&) {
    for i in 0..pp.count {
        if pp.peer_fds[i] >= 0 {
            let _ = tcp::close(pp.peer_fds[i]);
            pp.peer_fds[i] = -1;
        }
    }
}

// Framed wire response reader: loops boundedly until a complete `RESP_HDR_BYTES + vlen` arrives.
fn peer_recv_wire_resp(fd: i64, rx: u8[>..]&, timeout_ms: i64) -> bool {
    rx.clear();
    let deadline = clock_ns() + timeout_ms * time::NS_PER_MS;
    var chunk: u8[>..] = [];
    loop {
        if rx.len >= gfork_wire::RESP_HDR_BYTES {
            if binary::u16le(rx[..], 0) != gfork_wire::WIRE_MAGIC { return false; }
            let vlen = binary::u32le(rx[..], 16) as i64;
            if vlen > gfork_wire::MAX_WIRE_VAL { return false; }
            if rx.len >= gfork_wire::RESP_HDR_BYTES + vlen { return true; }
        }
        let rem_ms = (deadline - clock_ns()) / time::NS_PER_MS;
        if rem_ms <= 0 { return false; }
        chunk.clear();
        let n = tcp::recv(fd, chunk, max(1, rem_ms));
        if n <= 0 { return false; }
        rx.append(chunk[..n]);
        if rx.len > gfork_wire::MAX_RX_BUF { return false; }
    }
}

fn peer_pool_flush<D>(pp: PeerPool&, cfg: const NodeConfig&,
                      rep: gfork_vsr::VsrReplica&, core: gfork_core::GforkCore&, dev: D&,
                      mlog: merkle_log::MerkleLog&, vnet: gfork_vsr::VsrNet&,
                      s: sim::Sim&, tr: trace_ir::TraceLog&) {
    if vnet.queue.len == 0 || pp.count == 0 { return; }
    var out_q: gfork_vsr::VsrMsg[>..] = [];
    for m in vnet.queue { out_q.push(m); }
    var out_arena: u8[>..] = [];
    out_arena.append(vnet.arena[..]);
    vnet.queue.clear();
    vnet.arena.clear();
    var fbuf: u8[>..] = [];
    var tx: u8[>..] = [];
    var rx: u8[>..] = [];
    let now_ns = clock_ns();
    for m in out_q {
        var pidx: i64 = -1;
        for i in 0..pp.count {
            if pp.peer_ids[i] == m.to_id { pidx = i; break; }
        }
        if pidx < 0 { continue; }
        if pp.peer_fds[pidx] < 0 {
            if now_ns < pp.peer_retry_ns[pidx] { continue; }
            let h = cfg.peer_hosts[cfg.peer_h_offs[pidx]..cfg.peer_h_offs[pidx] + cfg.peer_h_lens[pidx]];
            let fd = tcp::connect(h, cfg.peer_ports[pidx], 50);
            if fd < 0 {
                pp.peer_retry_ns[pidx] = clock_ns() + PEER_RETRY_BACKOFF_NS;
                continue;
            }
            if cfg.auth_token.len > 0 {
                tx.clear();
                let arid = pp.next_rid;
                pp.next_rid += 1;
                gfork_wire::encode_req(gfork_wire::OP_AUTH, arid, cfg.auth_token[..], "", tx);
                var arpos: i64 = 0; var arst: u8 = 0; var arrid: u32 = 0; var arlsn: u64 = 0; var avo: i64 = 0; var avl: i64 = 0;
                if !tcp::send(fd, tx[..], 50) || !peer_recv_wire_resp(fd, rx, 50) ||
                   !gfork_wire::decode_resp(rx[..], arpos, arst, arrid, arlsn, avo, avl) ||
                   arst != gfork_wire::ST_OK {
                    let _ = tcp::close(fd);
                    pp.peer_retry_ns[pidx] = clock_ns() + PEER_RETRY_BACKOFF_NS;
                    continue;
                }
            }
            pp.peer_fds[pidx] = fd;
        }
        fbuf.clear();
        let mk = out_arena[m.k_off..m.k_off + m.k_len];
        let mv = out_arena[m.v_off..m.v_off + m.v_len];
        if !gfork_vsr::encode_vsr_msg(m, mk, mv, fbuf) { continue; }
        tx.clear();
        let rid = pp.next_rid;
        pp.next_rid += 1;
        gfork_wire::encode_req(gfork_wire::OP_VSR_MSG, rid, "", fbuf[..], tx);
        if !tcp::send(pp.peer_fds[pidx], tx[..], 50) || !peer_recv_wire_resp(pp.peer_fds[pidx], rx, 50) {
            let _ = tcp::close(pp.peer_fds[pidx]);
            pp.peer_fds[pidx] = -1;
            pp.peer_retry_ns[pidx] = clock_ns() + PEER_RETRY_BACKOFF_NS;
            continue;
        }
        var rpos: i64 = 0; var rst: u8 = 0; var rrid: u32 = 0; var rlsn: u64 = 0; var vo: i64 = 0; var vl: i64 = 0;
        if !gfork_wire::decode_resp(rx[..], rpos, rst, rrid, rlsn, vo, vl) {
            let _ = tcp::close(pp.peer_fds[pidx]);
            pp.peer_fds[pidx] = -1;
            pp.peer_retry_ns[pidx] = clock_ns() + PEER_RETRY_BACKOFF_NS;
            continue;
        }
        if rst == gfork_wire::ST_OK && vl >= 4 {
            // Decode packed reply `VsrMsg` frames from peer response body!
            let body = rx[vo..vo + vl];
            var bp: i64 = 0;
            while bp + 4 <= body.len {
                let fl = binary::u32le(body, bp) as i64;
                bp += 4;
                if fl <= 0 || fl > body.len - bp { break; }
                var rm = gfork_vsr::VsrMsg {};
                var rko: i64 = 0; var rkl: i64 = 0; var rvo: i64 = 0; var rvl: i64 = 0;
                if gfork_vsr::decode_vsr_msg_view(body[bp..bp + fl], rm, rko, rkl, rvo, rvl) {
                    let rf = body[bp..bp + fl];
                    let _ = gfork_vsr::handle_msg(rep, core, dev, mlog, vnet, s, rm,
                                                  rf[rko..rko + rkl], rf[rvo..rvo + rvl], tr, time::mono_from_ns(clock_ns()));
                }
                bp += fl;
            }
        }
    }
}

fn http_bearer_ok(hdrs: const u8[:], auth_token: const u8[:]) -> bool {
    if auth_token.len == 0 { return true; }
    let p = find(hdrs, "\r\nAuthorization: Bearer ");
    if p < 0 { return false; }
    let t0 = p + 24;
    var t1 = t0;
    while t1 < hdrs.len && hdrs[t1] != '\r' && hdrs[t1] != '\n' { t1 += 1; }
    return crypto::ct_eq(hdrs[t0..t1], auth_token);
}

// Built-in HTTP/1.1 `/healthz` & `/metrics` (Prometheus text!) endpoint responder.
fn try_dispatch_http_probe(kv: const gfork_kv::GforkKV&, core: const gfork_core::GforkCore&,
                           rep: const gfork_vsr::VsrReplica&, active_conns: i64,
                           auth_token: const u8[:],
                           buf: const u8[:], tx: u8[>..]&) -> bool, i64, bool {
    if buf.len < 14 || !starts_with(buf, "GET /") {
        return false, 0, false;
    }
    let crlf = find(buf, "\r\n");
    if crlf >= 0 && find(buf[..crlf], " HTTP/1.") < 0 {
        return false, 0, false;
    }
    let hdr_end = find(buf, "\r\n\r\n");
    if hdr_end < 0 { return true, 0, false; }
    var body: u8[>..] = [];
    if starts_with(buf, "GET /healthz") {
        let ok_str = if rep.state.halted { "HALTED\n" } else { "OK\n" };
        let code = if rep.state.halted { "503 Service Unavailable" } else { "200 OK" };
        format(tx, "HTTP/1.1 ", code, "\r\nContent-Type: text/plain\r\nContent-Length: ",
               ok_str.len, "\r\nConnection: close\r\n\r\n", ok_str);
        return true, hdr_end + 4, true;
    }
    if starts_with(buf, "GET /metrics") {
        if !http_bearer_ok(buf[..hdr_end], auth_token) {
            let un = "Unauthorized\n";
            format(tx, "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nContent-Length: ",
                   un.len, "\r\nConnection: close\r\n\r\n", un);
            return true, hdr_end + 4, true;
        }
        format(body,
               "gfork_lsn ", kv.global_lsn, "\n",
               "gfork_keys ", kv.ents.len, "\n",
               "gfork_arena_bytes ", kv.arena.len, "\n",
               "gfork_wal_tail_bytes ", core.wal_tail_off, "\n",
               "gfork_active_conns ", active_conns, "\n",
               "gfork_vsr_view ", rep.state.view, "\n",
               "gfork_vsr_commit_no ", rep.state.commit_no, "\n");
        format(tx, "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: ",
               body.len, "\r\nConnection: close\r\n\r\n");
        tx.append(body[..]);
        return true, hdr_end + 4, true;
    }
    let nf = "Not Found\n";
    format(tx, "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: ",
           nf.len, "\r\nConnection: close\r\n\r\n", nf);
    return true, hdr_end + 4, true;
}

// Handles `SUBSCRIBE`/`UNSUBSCRIBE`/`PUBLISH` directly in `gfork_node` so live `io_ring` slots receive
// real-time `*3\r\n$7\r\nmessage\r\n...` Pub/Sub fanout!
fn try_dispatch_node_pubsub(ring: i64, pubsub: gfork_wire::PubSubHub&, sl: i64, g: i64,
                            buf: const u8[:], tx: u8[>..]&) -> bool, i64 {
    if buf.len == 0 || buf[0] != '*' { return false, 0; }
    var aoff: i64[>..] = [];
    var alen: i64[>..] = [];
    var next_p: i64 = 0;
    let pst = gfork_wire::parse_resp_frame(buf, next_p, aoff, alen);
    if pst != gfork_wire::RESP_OK { return false, 0; }
    let cmd = buf[aoff[0]..aoff[0] + alen[0]];
    if gfork_wire::ascii_eq_ci(cmd, "SUBSCRIBE") {
        if aoff.len < 2 {
            tx.append("-ERR wrong number of arguments\r\n");
            return true, next_p;
        }
        for i in 1..aoff.len {
            let ch = buf[aoff[i]..aoff[i] + alen[i]];
            let cnt = gfork_wire::pubsub_subscribe(pubsub, sl, g, ch);
            tx.append("*3\r\n$9\r\nsubscribe\r\n");
            gfork_wire::resp_write_bulk(tx, ch);
            format(tx, ":", cnt, "\r\n");
        }
        return true, next_p;
    }
    if gfork_wire::ascii_eq_ci(cmd, "UNSUBSCRIBE") {
        if aoff.len == 1 {
            let rem = gfork_wire::pubsub_unsubscribe(pubsub, sl, g, "");
            tx.append("*3\r\n$11\r\nunsubscribe\r\n$0\r\n\r\n");
            format(tx, ":", rem, "\r\n");
        } else {
            for i in 1..aoff.len {
                let ch = buf[aoff[i]..aoff[i] + alen[i]];
                let rem = gfork_wire::pubsub_unsubscribe(pubsub, sl, g, ch);
                tx.append("*3\r\n$11\r\nunsubscribe\r\n");
                gfork_wire::resp_write_bulk(tx, ch);
                format(tx, ":", rem, "\r\n");
            }
        }
        return true, next_p;
    }
    if gfork_wire::ascii_eq_ci(cmd, "PUBLISH") {
        if aoff.len < 3 {
            tx.append("-ERR wrong number of arguments\r\n");
            return true, next_p;
        }
        let ch = buf[aoff[1]..aoff[1] + alen[1]];
        let msg = buf[aoff[2]..aoff[2] + alen[2]];
        var t_slots: i64[>..] = [];
        var t_gens: i64[>..] = [];
        let _ = gfork_wire::pubsub_collect_targets(pubsub, ch, t_slots, t_gens);
        var pmsg: u8[>..] = [];
        gfork_wire::resp_format_pubsub_msg(ch, msg, pmsg);
        var sent_n: i64 = 0;
        var self_matched = false;
        for ti in 0..t_slots.len {
            if t_slots[ti] == sl && t_gens[ti] == g {
                // Avoid colliding `io_ring::submit_send` on the caller's own slot (`submit_send_recv` sends `tx`!).
                self_matched = true;
                sent_n += 1;
            } else if io_ring::submit_send(ring, t_slots[ti], t_gens[ti], pmsg[..]) {
                sent_n += 1;
            }
        }
        format(tx, ":", sent_n, "\r\n");
        if self_matched { tx.append(pmsg[..]); }
        return true, next_p;
    }
    return false, 0;
}

// Dispatches arbitrarily pipelined mixed KV/RESP2/RESP3/HTTP-probe + cluster frames (`OP_VSR_MSG`, `OP_VSR_SYNC_REQ`,
// `OP_VSR_REPAIR`, `OP_WAL_PUSH`, `OP_AUTH`) in a single `EV_RECV` pass with optional `--auth-token` gate!
fn dispatch_node_frame<D>(ring: i64, pubsub: gfork_wire::PubSubHub&, sl: i64, g: i64,
                          kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          rep: gfork_vsr::VsrReplica&, mlog: merkle_log::MerkleLog&,
                          vnet: gfork_vsr::VsrNet&, tr: trace_ir::TraceLog&,
                          lr: learner::WalLearner&, vsr_enabled: bool,
                          auth_token: const u8[:], slot_authed: bool&, slot_resp_ver: i64&,
                          now_ms: i64, active_conns: i64,
                          buf: const u8[:], tx: u8[>..]&) -> i64, bool {
    let is_http, h_cons, h_quit = try_dispatch_http_probe(kv, core, rep, active_conns, auth_token, buf, tx);
    if is_http { return h_cons, h_quit; }
    // Non-binary RESP2/RESP3 stream goes straight to auto-pipeline (with constant-time AUTH gate when configured).
    if buf.len == 0 || buf[0] != 0x4B {
        if auth_token.len > 0 && !slot_authed && buf.len > 0 {
            if buf[0] != '*' {
                tx.append("-NOAUTH authentication required\r\n");
                return buf.len, true;
            }
            var aoff: i64[>..] = [];
            var alen: i64[>..] = [];
            var next_p: i64 = 0;
            let pst = gfork_wire::parse_resp_frame(buf, next_p, aoff, alen);
            if pst == gfork_wire::RESP_INCOMPLETE { return 0, false; }
            if pst == gfork_wire::RESP_INVALID {
                tx.append("-ERR protocol\r\n");
                return 0, true;
            }
            let cmd = buf[aoff[0]..aoff[0] + alen[0]];
            var start_after: i64 = 0;
            if gfork_wire::ascii_eq_ci(cmd, "AUTH") && aoff.len >= 2 {
                // Support both `AUTH <pass>` and `AUTH <user> <pass>`.
                let tok_idx = if aoff.len >= 3 { 2 } else { 1 };
                let tok = buf[aoff[tok_idx]..aoff[tok_idx] + alen[tok_idx]];
                if !crypto::ct_eq(tok, auth_token) {
                    tx.append("-ERR invalid auth token\r\n");
                    return next_p, true;
                }
                slot_authed = true;
                tx.append("+OK\r\n");
                start_after = next_p;
            } else if gfork_wire::ascii_eq_ci(cmd, "HELLO") && aoff.len >= 5 &&
                      gfork_wire::ascii_eq_ci(buf[aoff[2]..aoff[2] + alen[2]], "AUTH") {
                let tok = buf[aoff[4]..aoff[4] + alen[4]];
                if !crypto::ct_eq(tok, auth_token) {
                    tx.append("-WRONGPASS invalid auth token\r\n");
                    return next_p, true;
                }
                slot_authed = true;
                start_after = 0; // Fall through into main loop so `HELLO` + any pipelined Pub/Sub frames run!
            } else {
                tx.append("-NOAUTH authentication required\r\n");
                return next_p, true;
            }
            if start_after >= buf.len { return start_after, false; }
            // Continue into the unified Pub/Sub-aware RESP pipeline below for `buf[start_after..]`!
            var rpos = start_after;
            while rpos < buf.len && buf[rpos] == '*' {
                let did_ps, ps_c = try_dispatch_node_pubsub(ring, pubsub, sl, g, buf[rpos..], tx);
                if did_ps { rpos += ps_c; continue; }
                let c2, q2 = gfork_wire::dispatch_resp_pipeline_ver(kv, core, dev, s, buf[rpos..], slot_resp_ver, now_ms, tx, true);
                rpos += c2;
                if q2 || c2 == 0 { return rpos, q2; }
            }
            return rpos, false;
        }
        if buf.len > 0 && buf[0] == '*' {
            var rpos: i64 = 0;
            while rpos < buf.len && buf[rpos] == '*' {
                let did_ps, ps_c = try_dispatch_node_pubsub(ring, pubsub, sl, g, buf[rpos..], tx);
                if did_ps {
                    rpos += ps_c;
                    continue;
                }
                let c2, q2 = gfork_wire::dispatch_resp_pipeline_ver(kv, core, dev, s, buf[rpos..], slot_resp_ver, now_ms, tx, true);
                rpos += c2;
                if q2 || c2 == 0 { return rpos, q2; }
            }
            return rpos, false;
        }
        return gfork_wire::dispatch_auto_pipeline(kv, core, dev, s, buf, tx);
    }
    var pos: i64 = 0;
    while pos < buf.len {
        if buf.len - pos < gfork_wire::REQ_HDR_BYTES { break; }
        if buf[pos] != 0x4B || buf[pos + 1] != 0x47 {
            if auth_token.len > 0 && !slot_authed {
                gfork_wire::encode_resp(gfork_wire::ST_ERR, 0, kv.global_lsn, "NOAUTH", tx);
                return pos, true;
            }
            let c, q = gfork_wire::dispatch_auto_pipeline(kv, core, dev, s, buf[pos..], tx);
            return pos + c, q;
        }
        let op = buf[pos + 2];
        let fl = buf[pos + 3];
        let req_id = binary::u32le(buf, pos + 4);
        let klen = binary::u32le(buf, pos + 8) as i64;
        let vlen = binary::u32le(buf, pos + 12) as i64;
        if fl != 0 || klen > gfork_wire::MAX_WIRE_KEY || vlen > gfork_wire::MAX_WIRE_VAL {
            gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, kv.global_lsn, "BAD_HDR", tx);
            return pos + gfork_wire::REQ_HDR_BYTES, true;
        }
        let total = gfork_wire::REQ_HDR_BYTES + klen + vlen;
        if buf.len - pos < total { break; }
        let key = buf[pos + gfork_wire::REQ_HDR_BYTES..pos + gfork_wire::REQ_HDR_BYTES + klen];
        let val = buf[pos + gfork_wire::REQ_HDR_BYTES + klen..pos + total];
        if op == gfork_wire::OP_AUTH {
            if auth_token.len == 0 || crypto::ct_eq(key, auth_token) {
                slot_authed = true;
                gfork_wire::encode_resp(gfork_wire::ST_OK, req_id, kv.global_lsn, "OK", tx);
                pos += total;
                continue;
            }
            gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, kv.global_lsn, "AUTH_FAILED", tx);
            return pos + total, true;
        }
        if auth_token.len > 0 && !slot_authed {
            gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, kv.global_lsn, "NOAUTH", tx);
            return pos + total, true;
        }
        if is_cluster_op(op, vsr_enabled) {
            if op == gfork_wire::OP_WAL_PUSH {
                let _ = learner::learner_handle_wal_push(lr, kv, core, dev, s, req_id, val, tx);
            } else {
                let _, _ = gfork_wire::dispatch_vsr_cluster_req(rep, core, dev, mlog, vnet, s, tr, time::mono_from_ns(clock_ns()),
                                                                op, req_id, key, val, tx);
            }
            pos += total;
            continue;
        }
        // Coalesce contiguous standard KV binary frames up to the next cluster/auth op (preserving P64 batching!).
        var kv_end = pos + total;
        while kv_end + gfork_wire::REQ_HDR_BYTES <= buf.len && buf[kv_end] == 0x4B && buf[kv_end + 1] == 0x47 {
            let nop = buf[kv_end + 2];
            if nop == gfork_wire::OP_AUTH || is_cluster_op(nop, vsr_enabled) { break; }
            let nkl = binary::u32le(buf, kv_end + 8) as i64;
            let nvl = binary::u32le(buf, kv_end + 12) as i64;
            if nkl > gfork_wire::MAX_WIRE_KEY || nvl > gfork_wire::MAX_WIRE_VAL { break; }
            let ntot = gfork_wire::REQ_HDR_BYTES + nkl + nvl;
            if buf.len - kv_end < ntot { break; }
            kv_end += ntot;
        }
        let c, q = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, buf[pos..kv_end], tx);
        pos += c;
        if q || c == 0 { return pos, q; }
    }
    return pos, false;
}

fn req(cond: bool, msg: const u8[:]) {
    if !cond { abort(msg); }
}

fn clear_slot_rem(sl: i64, rem_off: i64[:], rem_len: i64[:], rem_live: i64&) {
    if rem_len[sl] > 0 {
        rem_live -= rem_len[sl];
        rem_len[sl] = 0;
        rem_off[sl] = 0;
    }
}

fn save_slot_rem(sl: i64, tail: const u8[:], rem_slab: u8[>..]&,
                 rem_off: i64[:], rem_len: i64[:], rem_live: i64&) {
    rem_off[sl] = rem_slab.len;
    rem_len[sl] = tail.len;
    rem_slab.append(tail);
    rem_live += tail.len;
}

fn compact_rem_slab(rem_slab: u8[>..]&, scratch: u8[>..]&,
                    rem_off: i64[:], rem_len: i64[:], rem_live: i64) {
    if rem_live == 0 {
        if rem_slab.len > 0 { rem_slab.clear(); }
        return;
    }
    if rem_slab.len < 65536 || rem_live * 2 > rem_slab.len { return; }
    scratch.clear();
    for s_i in 0..rem_len.len {
        let rl = rem_len[s_i];
        if rl > 0 {
            let ro = rem_off[s_i];
            rem_off[s_i] = scratch.len;
            scratch.append(rem_slab[ro..ro + rl]);
        }
    }
    rem_slab.clear();
    rem_slab.append(scratch[..]);
}

fn serve_loop<D>(ring: i64, kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                 dev: D&, s: sim::Sim&, cfg: const NodeConfig&,
                 rep: gfork_vsr::VsrReplica&, mlog: merkle_log::MerkleLog&,
                 vnet: gfork_vsr::VsrNet&, tr: trace_ir::TraceLog&,
                 lr: learner::WalLearner&, vsr_enabled: bool) {
    let max_conns = cfg.max_conns;
    var kinds: i64[>..] = [];
    var slots: i64[>..] = [];
    var gens:  i64[>..] = [];
    var aux:   i64[>..] = [];
    var lens:  i64[>..] = [];
    var tx:    u8[>..]  = [];
    var scratch: u8[>..] = [];
    // Flat partial-frame remainder slab indexed per slot (0 copy on full-frame fast path,
    // watermark-compacted so 1 slow client cannot grow `rem_slab` unboundedly).
    var rem_slab: u8[>..] = [];
    var rem_off:  i64[NODE_MAX_SLOTS] = [0; NODE_MAX_SLOTS];
    var rem_len:  i64[NODE_MAX_SLOTS] = [0; NODE_MAX_SLOTS];
    var slot_gen:      i64[NODE_MAX_SLOTS]  = [-1; NODE_MAX_SLOTS];
    var slot_closing:  bool[NODE_MAX_SLOTS] = [false; NODE_MAX_SLOTS];
    var slot_authed:   bool[NODE_MAX_SLOTS] = [false; NODE_MAX_SLOTS];
    var slot_resp_ver: i64[NODE_MAX_SLOTS]  = [2; NODE_MAX_SLOTS];
    var slot_last_ns:  i64[NODE_MAX_SLOTS]  = [0; NODE_MAX_SLOTS];
    var pubsub = gfork_wire::PubSubHub {};
    var rem_live: i64 = 0;
    var handled:  i64 = 0;
    var active_conns: i64 = 0;
    var pp = PeerPool {};
    peer_pool_init(pp, cfg);
    defer peer_pool_close(pp);
    let max_active = if cfg.max_active_conns > 0 && cfg.max_active_conns <= NODE_MAX_SLOTS { cfg.max_active_conns } else { NODE_MAX_SLOTS };
    let idle_ns = if cfg.idle_timeout_ms > 0 { cfg.idle_timeout_ms * time::NS_PER_MS } else { 0 };
    var last_sweep_ns = clock_ns();

    while (max_conns == 0 || handled < max_conns) && signal_fired() == 0 {
        let n = io_ring::wait(ring, kinds, slots, gens, aux, lens, 50);
        if n < 0 { break; }
        let now_ns = clock_ns();
        for i in 0..n {
            let k = kinds[i];
            let sl = slots[i];
            let g = gens[i];
            if sl < 0 || sl >= NODE_MAX_SLOTS { continue; }
            if k == io_ring::EV_ACCEPT {
                if active_conns >= max_active {
                    io_ring::submit_close(ring, sl, g);
                    continue;
                }
                clear_slot_rem(sl, rem_off[..], rem_len[..], rem_live);
                slot_gen[sl] = g;
                slot_closing[sl] = false;
                slot_authed[sl] = cfg.auth_token.len == 0;
                slot_resp_ver[sl] = 2;
                slot_last_ns[sl] = now_ns;
                active_conns += 1;
                if !io_ring::submit_recv(ring, sl, g) {
                    slot_gen[sl] = -1;
                    active_conns = max(0, active_conns - 1);
                    handled += 1;
                    io_ring::submit_close(ring, sl, g);
                }
            } else if k == io_ring::EV_RECV {
                let lease = io_ring::acquire_rx(ring, sl, aux[i], lens[i]);
                // Drop trailing multishot RX events for a slot already closing/closed/reused in this batch.
                if slot_gen[sl] != g || slot_closing[sl] {
                    io_ring::release(lease);
                    continue;
                }
                slot_last_ns[sl] = now_ns;
                tx.clear();
                var quit = false;
                var over_limit = false;
                var sa = slot_authed[sl];
                var srv = slot_resp_ver[sl];
                // Wall-clock milliseconds (`time_ns() / NS_PER_MS`) so durable `SET EX`/`EXPIRE` survive restarts!
                let now_ms = time_ns() / time::NS_PER_MS;
                if rem_len[sl] == 0 {
                    // Zero-copy fast path: dispatch directly over the kernel RX buffer slice!
                    io_ring::with_rx_slice(lease) { v =>
                        if v.len > gfork_wire::MAX_RX_BUF {
                            over_limit = true;
                        } else {
                            let c, q = dispatch_node_frame(ring, pubsub, sl, g, kv, core, dev, s, rep, mlog, vnet, tr, lr, vsr_enabled,
                                                           cfg.auth_token[..], sa, srv, now_ms, active_conns, v, tx);
                            quit = q;
                            if !quit && c < v.len {
                                save_slot_rem(sl, v[c..], rem_slab, rem_off[..], rem_len[..], rem_live);
                            }
                        }
                    };
                    io_ring::release(lease);
                } else {
                    scratch.clear();
                    let ro = rem_off[sl];
                    let rl = rem_len[sl];
                    scratch.append(rem_slab[ro..ro + rl]);
                    clear_slot_rem(sl, rem_off[..], rem_len[..], rem_live);
                    let _ = io_ring::consume_into(lease, scratch);
                    if scratch.len > gfork_wire::MAX_RX_BUF {
                        over_limit = true;
                    } else {
                        let c, q = dispatch_node_frame(ring, pubsub, sl, g, kv, core, dev, s, rep, mlog, vnet, tr, lr, vsr_enabled,
                                                       cfg.auth_token[..], sa, srv, now_ms, active_conns, scratch[..], tx);
                        quit = q;
                        if !quit && c < scratch.len {
                            save_slot_rem(sl, scratch[c..], rem_slab, rem_off[..], rem_len[..], rem_live);
                        }
                    }
                }
                slot_authed[sl] = sa;
                slot_resp_ver[sl] = srv;
                compact_rem_slab(rem_slab, scratch, rem_off[..], rem_len[..], rem_live);
                if over_limit {
                    gfork_wire::pubsub_remove_slot(pubsub, sl, g);
                    clear_slot_rem(sl, rem_off[..], rem_len[..], rem_live);
                    slot_gen[sl] = -1;
                    slot_closing[sl] = false;
                    active_conns = max(0, active_conns - 1);
                    handled += 1;
                    io_ring::submit_close(ring, sl, g);
                } else if quit {
                    gfork_wire::pubsub_remove_slot(pubsub, sl, g);
                    clear_slot_rem(sl, rem_off[..], rem_len[..], rem_live);
                    if tx.len > 0 && tx.len <= gfork_wire::MAX_RX_BUF {
                        slot_closing[sl] = true;
                        if !io_ring::submit_send_close(ring, sl, g, tx[..]) {
                            slot_gen[sl] = -1;
                            slot_closing[sl] = false;
                            active_conns = max(0, active_conns - 1);
                            handled += 1;
                            io_ring::submit_close(ring, sl, g);
                        }
                    } else {
                        slot_gen[sl] = -1;
                        slot_closing[sl] = false;
                        active_conns = max(0, active_conns - 1);
                        handled += 1;
                        io_ring::submit_close(ring, sl, g);
                    }
                } else if tx.len > 0 {
                    // Fail-closed: close slot cleanly if `submit_send_recv` fails (0 connection slot leak!).
                    if !io_ring::submit_send_recv(ring, sl, g, tx[..]) {
                        gfork_wire::pubsub_remove_slot(pubsub, sl, g);
                        clear_slot_rem(sl, rem_off[..], rem_len[..], rem_live);
                        slot_gen[sl] = -1;
                        slot_closing[sl] = false;
                        active_conns = max(0, active_conns - 1);
                        handled += 1;
                        io_ring::submit_close(ring, sl, g);
                    }
                } else {
                    if !io_ring::submit_recv(ring, sl, g) {
                        gfork_wire::pubsub_remove_slot(pubsub, sl, g);
                        clear_slot_rem(sl, rem_off[..], rem_len[..], rem_live);
                        slot_gen[sl] = -1;
                        slot_closing[sl] = false;
                        active_conns = max(0, active_conns - 1);
                        handled += 1;
                        io_ring::submit_close(ring, sl, g);
                    }
                }
            } else if k == io_ring::EV_CLOSE {
                if slot_gen[sl] == g {
                    gfork_wire::pubsub_remove_slot(pubsub, sl, g);
                    clear_slot_rem(sl, rem_off[..], rem_len[..], rem_live);
                    slot_gen[sl] = -1;
                    slot_closing[sl] = false;
                    active_conns = max(0, active_conns - 1);
                    handled += 1;
                    compact_rem_slab(rem_slab, scratch, rem_off[..], rem_len[..], rem_live);
                }
            }
        }
        // Periodic VSR heartbeat/view-change tick + outbound peer flush!
        if vsr_enabled {
            gfork_vsr::tick_monotonic_mono_durable(rep, core, dev, time::mono_from_ns(now_ns), vnet, s, tr);
            if vnet.queue.len > 0 {
                peer_pool_flush(pp, cfg, rep, core, dev, mlog, vnet, s, tr);
            }
        }
        // Periodic idle-connection sweep (`--idle-timeout-ms`, also reclaims stalled half-open closing slots).
        if idle_ns > 0 && now_ns - last_sweep_ns >= 1000 * time::NS_PER_MS {
            last_sweep_ns = now_ns;
            for sl in 0..NODE_MAX_SLOTS {
                if slot_gen[sl] >= 0 && (now_ns - slot_last_ns[sl]) >= idle_ns {
                    let g = slot_gen[sl];
                    gfork_wire::pubsub_remove_slot(pubsub, sl, g);
                    clear_slot_rem(sl, rem_off[..], rem_len[..], rem_live);
                    slot_gen[sl] = -1;
                    slot_closing[sl] = false;
                    active_conns = max(0, active_conns - 1);
                    handled += 1;
                    io_ring::submit_close(ring, sl, g);
                }
            }
        }
    }
}

fn main() {
    var cfg = NodeConfig {};
    cfg.host.append("127.0.0.1");
    cfg.dir.append(".");
    cfg.durability.append("quorum");
    let av = args();
    parse_node_args(cfg, av[..]);
    req(cfg.tls_cert.len == 0 && cfg.tls_key.len == 0 && cfg.tls_ca.len == 0,
        "gfork_node: --tls-* listener termination is not supported yet (fail-closed; terminate TLS upstream)");

    let dur = if cfg.durability[..] == "volatile" {
        gfork_kv::Durability.Volatile
    } else if cfg.durability[..] == "async" {
        gfork_kv::Durability.AsyncWal
    } else {
        gfork_kv::Durability.QuorumSync
    };
    let kcfg = gfork_kv::KvConfig {
        n_shards:         cfg.shards,
        durability:       dur,
        ordered:          cfg.ordered,
        tamper_evident:   false,
        wal_zone_bytes:   cfg.wal_bytes,
        disk_cap_bytes:   cfg.disk_bytes,
        max_memory_bytes: cfg.max_memory_bytes,
    };
    on_signal();

    var s = sim::Sim {};
    sim::init_seed(s, 1, 10000);
    var kv = gfork_kv::GforkKV {};
    var core = gfork_core::GforkCore {};
    var dev = storage_sim::DirectIoRing {};
    var sdev = storage_sim::SimBlockDev {};
    let use_disk = cfg.data.len > 0 && dur != gfork_kv::Durability.Volatile;
    if use_disk {
        let _ = fs::make_dirs(cfg.dir[..]);
        let existed = file_exists(cfg.data[..]);
        let ok_open = if existed {
            // Fail closed on corrupt existing image: never silently wipe durable user data!
            gfork_kv::kv_open_direct(kv, core, dev, s, kcfg, cfg.dir[..], cfg.data[..], false)
        } else {
            gfork_kv::kv_open_direct(kv, core, dev, s, kcfg, cfg.dir[..], cfg.data[..], true)
        };
        req(ok_open, "gfork_node: kv_open_direct failed (fail-closed on corrupt image)");
    } else {
        storage_sim::sim_dev_init(sdev, 65536);
        req(gfork_kv::kv_open_sim(kv, core, sdev, s, kcfg), "gfork_node: mem init failed");
    }

    let vsr_enabled = cfg.peer_ports.len >= 2;
    let n_replicas = if vsr_enabled { cfg.peer_ports.len + 1 } else { 3 };
    req(!vsr_enabled || (cfg.node_id >= 0 && cfg.node_id < n_replicas && n_replicas <= gfork_vsr::MAX_REPLICAS),
        "gfork_node: invalid --node-id / --peer count for VSR cluster");
    var rep = gfork_vsr::VsrReplica {};
    var mlog = merkle_log::MerkleLog {};
    var vnet = gfork_vsr::VsrNet {};
    gfork_vsr::net_init(vnet, n_replicas);
    var tr = trace_ir::TraceLog { enabled: false };
    var lr = learner::WalLearner {};
    learner::learner_init(lr, cfg.node_id);
    if vsr_enabled {
        let ok_vr = if use_disk {
            gfork_vsr::vsr_recover(rep, core, dev, s, cfg.node_id, n_replicas, 2, false, cfg.is_witness, cfg.witness_mask, time::mono_from_ns(clock_ns()))
        } else {
            gfork_vsr::replica_init_durable(rep, cfg.node_id, n_replicas, 2, false, cfg.is_witness, cfg.witness_mask, time::mono_from_ns(clock_ns()));
            true
        };
        req(ok_vr, "gfork_node: vsr_recover failed");
    }

    let rx_bufs = if TARGET_OS == "windows" { 1024 } else { 512 };
    let ring = io_ring::ring_new(NODE_MAX_SLOTS, rx_bufs, 8192);
    req(ring > 0, "gfork_node: io_ring::ring_new failed");
    defer io_ring::ring_free(ring);
    let _ = io_ring::set_tx_cap(ring, gfork_wire::MAX_RX_BUF);
    let lfd = io_ring::listen(ring, cfg.host[..], cfg.port, false);
    let bound_port = io_ring::local_port(ring);
    req(lfd >= 0 && bound_port > 0, "gfork_node: io_ring::listen failed");
    print("READY port=", bound_port, " lsn=", kv.global_lsn, " node=", cfg.node_id, " peers=", cfg.peer_ports.len, "\n");
    flush_stdout();

    if use_disk {
        serve_loop(ring, kv, core, dev, s, cfg, rep, mlog, vnet, tr, lr, vsr_enabled);
        storage_sim::direct_close(dev);
    } else {
        serve_loop(ring, kv, core, sdev, s, cfg, rep, mlog, vnet, tr, lr, vsr_enabled);
    }
}
