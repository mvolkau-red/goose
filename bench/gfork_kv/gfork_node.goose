// Stage 34B / Wave 3B: Standalone Multi-Client `io_ring` `GforkKV` Server Node (`bench/gfork_kv/gfork_node.goose`).
//
// Serves concurrent multi-client native `#bits` binary wire (`0x474B`, coalesced P1..P64 post-`fdatasync`
// batch commit) and RESP3 over completion-based `io_ring` (`io_uring` / Windows IOCP) backed by crash-safe
// `DirectIoRing` (`O_DIRECT` + linked `WRITE_FIXED -> FDATASYNC` + CRC32C WAL + BLAKE3 Cold segments).
//
// Usage:
//   gfork_node --port 19101 --data .work/node1.img --dir .work --shards 4 --durability quorum|volatile
//   gfork_node --node-id 0 --port 19101 --peer 127.0.0.1:19102 --peer 127.0.0.1:19103 --data .work/n0.img
import std, os, fs, sim, time, binary, blake3, crypto, csr, ilp, storage_sim, gfork_core, gfork_kv, gfork_wire, gfork_vsr, merkle_log, cert_admit, trace_ir, learner, io_ring, tcp, tls_crypto, web_rt, metrics;

const NODE_MAX_SLOTS:      i64 = 1024;
const NODE_MAX_PEERS:      i64 = 5;
const DEFAULT_WAL_BYTES:   i64 = 16777216;  // 16 MiB production WAL zone default
const DEFAULT_DISK_BYTES:  i64 = 268435456; // 256 MiB production disk cap default

root struct NodeConfig {
    host:             u8[>..]    = [],
    port:             i64        = 19101,
    unix_path:        u8[>..]    = [],
    data:             u8[>..]    = [],
    dir:              u8[>..]    = [],
    shards:           i64        = 1,
    workers:          i64        = 1,
    durability:       u8[>..]    = [],
    ordered:          bool       = true,
    max_memory_bytes: i64        = 0,
    wal_bytes:        i64        = DEFAULT_WAL_BYTES,
    disk_bytes:       i64        = DEFAULT_DISK_BYTES,
    max_conns:        i64        = 0,
    max_active_conns: i64        = 1000,
    idle_timeout_ms:  i64        = 60000,
    auth_token:         u8[>..]    = [],
    peer_token:         u8[>..]    = [],
    tls_cert:           u8[>..]    = [],
    tls_key:            u8[>..]    = [],
    tls_ca:             u8[>..]    = [],
    peer_spiffe_prefix: u8[>..]    = [],
    admit_pub_key:      u8[>..]    = [],
    admit_spec_lock:    u8[>..]    = [],
    self_bin:           u8[>..]    = [],
    multi_tenant:       bool       = false,
    allow_insecure_bind: bool      = false,
    tamper_evident:     bool       = false, // Stage 53B: Pack 1 `--tamper-evident` CompactMmr + `/v1/immu/*`
    linearizable_reads: bool       = false, // Stage 53B: Strict `vsr_read_index_ready` gate on all VSR reads
    ed25519_key:        u8[>..]    = [],    // Stage 53B: `--ed25519-key <path>` 32B/64-hex signing seed
    peer_pin_set:       bool[6]    = [false; 6],
    peer_pins:          u8[32][6]  = [[0; 32]; 6],
    node_id:            i64        = 0,
    is_witness:       bool       = false,
    witness_mask:     u64        = 0,
    peer_ports:        i64[>..]      = [],
    peer_explicit_ids: i64[>..]      = [],
}

fn add_peer_arg(cfg: NodeConfig&, peer_hosts: csr::CsrBytes&, spec: const u8[:]) {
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
    let _ = csr::csr_push(peer_hosts, hp[..colon]);
    cfg.peer_ports.push(port);
    cfg.peer_explicit_ids.push(explicit_id);
}

pure fn is_loopback_host(h: const u8[:]) -> bool {
    return h == "127.0.0.1" || h == "::1" || eq_ignore_ascii_case(h, "localhost");
}

pure fn hex_nibble_val(b: u8) -> i64 {
    if b >= '0' && b <= '9' { return b - '0'; }
    if b >= 'a' && b <= 'f' { return b - 'a' + 10; }
    if b >= 'A' && b <= 'F' { return b - 'A' + 10; }
    return -1;
}

fn parse_peer_pin_arg(cfg: NodeConfig&, spec: const u8[:]) -> bool {
    let eq = find(spec, "=");
    if eq <= 0 || spec.len - (eq + 1) != 64 { return false; }
    let pid, ok_id = parse_int(spec[..eq]);
    if !ok_id || pid < 0 || pid >= gfork_vsr::MAX_REPLICAS { return false; }
    let hx = spec[eq + 1..];
    var dig: u8[32] = [0; 32];
    for i in 0..32 {
        let hi = hex_nibble_val(hx[i * 2]);
        let lo = hex_nibble_val(hx[i * 2 + 1]);
        if hi < 0 || lo < 0 { return false; }
        dig[i] = ((hi << 4) | lo) as! u8;
    }
    cfg.peer_pins[pid] = dig;
    cfg.peer_pin_set[pid] = true;
    return true;
}

// Bounded tamper-evident security audit append (separate from VSR's replicated `mlog`!).
// Seals `sec_mlog.tail` into an MMR leaf every 256 events so unauthenticated auth-fail floods
// never grow RAM unboundedly and NEVER interfere with VSR `apply_committed_with` LSN monotonicity!
fn record_sec_audit(sec_mlog: merkle_log::MerkleLog&, kind: merkle_log::SecAuditKind,
                    actor_hash: u64, tenant_id: u64, detail_code: u32, wall_sec: i64) {
    let _ = merkle_log::append_sec_audit_event(sec_mlog, kind, actor_hash, tenant_id, detail_code, wall_sec);
    if sec_mlog.tail.len >= 256 {
        let _ = merkle_log::append_leaf_digest(sec_mlog, sec_mlog.chain_head, sec_mlog.last_lsn);
    }
}

// Extracts non-zero 64-bit tenant ID from a verified SPIFFE URI's trust domain (`spiffe://<td >/...`),
// matching `oidc::tenant_id_from_org(td)`. Returns `0` on invalid URI.
fn spiffe_trust_domain_tenant(uri: const u8[:]) -> u64 {
    if uri.len < 12 || !starts_with(uri, "spiffe://") { return 0; }
    let rest = uri[9..];
    let sl = find_byte(rest, '/');
    if sl <= 0 || sl + 1 >= rest.len { return 0; }
    let d = blake3::hash(rest[0..sl]);
    let h = binary::u64le(d[..], 0);
    return if h == 0 { 1 } else { h };
}

fn load_secret_token_file(path: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var tmp: u8[>..] = [];
    defer secure_zero(tmp[..]);
    if !read_file(path, tmp) { return false; }
    var n = tmp.len;
    while n > 0 && (tmp[n - 1] == '\n' || tmp[n - 1] == '\r') { n -= 1; }
    if n <= 0 { return false; }
    out.append(tmp[0..n]);
    return true;
}

// Parses `<prefix><node_id>` (strict non-negative integer in `[0, MAX_REPLICAS)`), returning `-1` on mismatch.
pure fn parse_spiffe_peer_id(uri: const u8[:], prefix: const u8[:]) -> i64 {
    if prefix.len == 0 || uri.len <= prefix.len || !starts_with(uri, prefix) { return -1; }
    let tail = uri[prefix.len..];
    for c in tail { if c < '0' || c > '9' { return -1; } }
    let pid, ok = parse_int(tail);
    if !ok || pid < 0 || pid >= gfork_vsr::MAX_REPLICAS { return -1; }
    return pid;
}

fn parse_node_args(cfg: NodeConfig&, peer_hosts: csr::CsrBytes&, av: u8[:][:]) {
    // `53B-SEC-CLUSTER` (SEC-06): Env-first secret loading (avoids CLI argv exposure in process table!).
    var ev: u8[>..] = [];
    if env("GFORK_AUTH_TOKEN", ev) && ev.len > 0 { cfg.auth_token.clear(); cfg.auth_token.append(ev[..]); }
    secure_zero(ev[..]);
    ev.clear();
    if env("GFORK_PEER_TOKEN", ev) && ev.len > 0 { cfg.peer_token.clear(); cfg.peer_token.append(ev[..]); }
    secure_zero(ev[..]);
    ev.clear();
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        if a == "--host" && i + 1 < av.len { cfg.host.clear(); cfg.host.append(av[i + 1]); i += 2; continue; }
        if a == "--port" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok { cfg.port = v; } i += 2; continue; }
        if a == "--unix" && i + 1 < av.len { cfg.unix_path.clear(); cfg.unix_path.append(av[i + 1]); i += 2; continue; }
        if a == "--data" && i + 1 < av.len { cfg.data.clear(); cfg.data.append(av[i + 1]); i += 2; continue; }
        if a == "--dir" && i + 1 < av.len { cfg.dir.clear(); cfg.dir.append(av[i + 1]); i += 2; continue; }
        if a == "--shards" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok { cfg.shards = v; } i += 2; continue; }
        if a == "--workers" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok && v >= 1 && v <= 64 { cfg.workers = v; } i += 2; continue; }
        if a == "--durability" && i + 1 < av.len { cfg.durability.clear(); cfg.durability.append(av[i + 1]); i += 2; continue; }
        if a == "--ordered" { cfg.ordered = true; i += 1; continue; }
        if a == "--unordered" { cfg.ordered = false; i += 1; continue; }
        if a == "--max-memory-bytes" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok && v >= 0 { cfg.max_memory_bytes = v; } i += 2; continue; }
        if a == "--max-conns" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok { cfg.max_conns = v; } i += 2; continue; }
        if a == "--max-active-conns" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok && v > 0 { cfg.max_active_conns = min(v, NODE_MAX_SLOTS); } i += 2; continue; }
        if a == "--idle-timeout-ms" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok && v >= 0 { cfg.idle_timeout_ms = v; } i += 2; continue; }
        if a == "--wal-bytes" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok && v >= 65536 { cfg.wal_bytes = v; } i += 2; continue; }
        if a == "--disk-bytes" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok && v >= 262144 { cfg.disk_bytes = v; } i += 2; continue; }
        if a == "--auth-token-file" && i + 1 < av.len { req(load_secret_token_file(av[i + 1], cfg.auth_token), "gfork_node: failed to read --auth-token-file"); i += 2; continue; }
        if a == "--auth-token" && i + 1 < av.len { cfg.auth_token.clear(); cfg.auth_token.append(av[i + 1]); i += 2; continue; }
        if a == "--peer-token-file" && i + 1 < av.len { req(load_secret_token_file(av[i + 1], cfg.peer_token), "gfork_node: failed to read --peer-token-file"); i += 2; continue; }
        if a == "--peer-token" && i + 1 < av.len { cfg.peer_token.clear(); cfg.peer_token.append(av[i + 1]); i += 2; continue; }
        if a == "--tls-cert" && i + 1 < av.len { cfg.tls_cert.clear(); cfg.tls_cert.append(av[i + 1]); i += 2; continue; }
        if a == "--tls-key" && i + 1 < av.len { cfg.tls_key.clear(); cfg.tls_key.append(av[i + 1]); i += 2; continue; }
        if a == "--tls-ca" && i + 1 < av.len { cfg.tls_ca.clear(); cfg.tls_ca.append(av[i + 1]); i += 2; continue; }
        if a == "--peer-spiffe-prefix" && i + 1 < av.len { cfg.peer_spiffe_prefix.clear(); cfg.peer_spiffe_prefix.append(av[i + 1]); i += 2; continue; }
        if a == "--peer-pin" && i + 1 < av.len { req(parse_peer_pin_arg(cfg, av[i + 1]), "gfork_node: invalid --peer-pin (expected <id>=<64-hex-sha256>)"); i += 2; continue; }
        if a == "--admit-pub-key" && i + 1 < av.len { cfg.admit_pub_key.clear(); cfg.admit_pub_key.append(av[i + 1]); i += 2; continue; }
        if a == "--admit-spec-lock" && i + 1 < av.len { cfg.admit_spec_lock.clear(); cfg.admit_spec_lock.append(av[i + 1]); i += 2; continue; }
        if a == "--self-bin" && i + 1 < av.len { cfg.self_bin.clear(); cfg.self_bin.append(av[i + 1]); i += 2; continue; }
        if a == "--multi-tenant" { cfg.multi_tenant = true; i += 1; continue; }
        if a == "--allow-insecure-bind" { cfg.allow_insecure_bind = true; i += 1; continue; }
        if a == "--tamper-evident" { cfg.tamper_evident = true; i += 1; continue; }
        if a == "--linearizable-reads" { cfg.linearizable_reads = true; i += 1; continue; }
        if a == "--ed25519-key" && i + 1 < av.len { cfg.ed25519_key.clear(); cfg.ed25519_key.append(av[i + 1]); i += 2; continue; }
        if a == "--node-id" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok { cfg.node_id = v; } i += 2; continue; }
        if a == "--peer" && i + 1 < av.len { add_peer_arg(cfg, peer_hosts, av[i + 1]); i += 2; continue; }
        if a == "--witness" { cfg.is_witness = true; i += 1; continue; }
        if a == "--witness-mask" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok && v >= 0 { cfg.witness_mask = v as! u64; } i += 2; continue; }
        i += 1;
    }
}

pure fn is_cluster_op(op: u8, vsr_enabled: bool) -> bool {
    if op == gfork_wire::OP_WAL_PUSH || op == gfork_wire::OP_PEER_ADMIT { return true; }
    return vsr_enabled && (op == gfork_wire::OP_VSR_MSG || op == gfork_wire::OP_VSR_SYNC_REQ || op == gfork_wire::OP_VSR_REPAIR);
}

// Stage 43B / `53B-SEC-CLUSTER`: Active outbound `--peer` TCP/mTLS pool for live VSR cluster message flush!
const PEER_RETRY_BACKOFF_NS: i64 = 500 * time::NS_PER_MS;

root struct PeerPool {
    peer_ids:      i64[NODE_MAX_PEERS] = [-1; NODE_MAX_PEERS],
    peer_fds:      i64[NODE_MAX_PEERS] = [-1; NODE_MAX_PEERS],
    peer_tls:      u64[NODE_MAX_PEERS] = [0; NODE_MAX_PEERS],
    peer_retry_ns: i64[NODE_MAX_PEERS] = [0; NODE_MAX_PEERS],
    tls_ctx:       u64                 = 0,
    self_bin_raw:  u8[>..]             = [],
    count:         i64                 = 0,
    next_rid:      u32                 = 1,
}

fn peer_pool_reload_tls(pp: PeerPool&, cfg: const NodeConfig&) {
    if cfg.tls_ca.len == 0 || cfg.tls_cert.len == 0 || cfg.tls_key.len == 0 { return; }
    var ca_pem: u8[>..] = [];
    var cert_pem: u8[>..] = [];
    var key_pem: u8[>..] = [];
    defer secure_zero(key_pem[..]);
    if !read_file(cfg.tls_ca[..], ca_pem) || !read_file(cfg.tls_cert[..], cert_pem) || !read_file(cfg.tls_key[..], key_pem) {
        return;
    }
    let nctx = tls_crypto::raw_ctx_new(0, 1, 1, ca_pem[..], cert_pem[..], key_pem[..]);
    if nctx == 0 { return; }
    for i in 0..pp.count { peer_close_one(pp, i); }
    if pp.tls_ctx != 0 { tls_crypto::raw_ctx_free(pp.tls_ctx); }
    pp.tls_ctx = nctx;
}

fn peer_pool_init(pp: PeerPool&, cfg: const NodeConfig&) {
    pp.count = 0;
    pp.tls_ctx = 0;
    pp.self_bin_raw.clear();
    if cfg.self_bin.len > 0 {
        req(read_file(cfg.self_bin[..], pp.self_bin_raw) && pp.self_bin_raw.len > 0, "gfork_node: failed to read --self-bin");
    }
    peer_pool_reload_tls(pp, cfg);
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
            pp.peer_tls[pp.count] = 0;
            pp.peer_retry_ns[pp.count] = 0;
            pp.count += 1;
        }
    }
}

fn peer_close_one(pp: PeerPool&, pidx: i64) {
    if pidx < 0 || pidx >= pp.count { return; }
    if pp.peer_tls[pidx] != 0 {
        tls_crypto::raw_conn_free(pp.peer_tls[pidx]);
        pp.peer_tls[pidx] = 0;
    }
    if pp.peer_fds[pidx] >= 0 {
        let _ = tcp::close(pp.peer_fds[pidx]);
        pp.peer_fds[pidx] = -1;
    }
}

fn peer_pool_close(pp: PeerPool&) {
    for i in 0..pp.count { peer_close_one(pp, i); }
    if pp.tls_ctx != 0 {
        tls_crypto::raw_ctx_free(pp.tls_ctx);
        pp.tls_ctx = 0;
    }
}

fn peer_send_bytes(fd: i64, th: u64, data: const u8[:], timeout_ms: i64) -> bool {
    if th == 0 { return tcp::send(fd, data, timeout_ms); }
    var enc: u8[>..] = [];
    if !tls_write_all_and_drain(th, data, enc) { return false; }
    return enc.len == 0 || tcp::send(fd, enc[..], timeout_ms);
}

// Framed wire response reader (plaintext OR mTLS): loops boundedly until a complete `RESP_HDR_BYTES + vlen` arrives.
fn peer_recv_wire_resp(fd: i64, th: u64, rx: u8[>..]&, timeout_ms: i64) -> bool {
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
        if th == 0 {
            rx.append(chunk[..n]);
        } else {
            if tls_crypto::raw_feed_net(th, chunk[..n]) < 0 { return false; }
            loop {
                let rn = tls_crypto::raw_read_app(th, rx, 65536);
                if rn > 0 {
                    if rx.len > gfork_wire::MAX_RX_BUF { return false; }
                    continue;
                }
                if rn == -2 { break; }
                return false;
            }
        }
        if rx.len > gfork_wire::MAX_RX_BUF { return false; }
    }
}

fn peer_connect_authed(pp: PeerPool&, cfg: const NodeConfig&, peer_hosts: const csr::CsrBytes&, pidx: i64, timeout_ms: i64) -> bool {
    if pp.peer_fds[pidx] >= 0 { return true; }
    let h = csr::csr_get(peer_hosts, pidx);
    let expected_pid = pp.peer_ids[pidx];
    let fd, ok_conn = tcp::connect(h, cfg.peer_ports[pidx], timeout_ms);
    if !ok_conn {
        pp.peer_retry_ns[pidx] = clock_ns() + PEER_RETRY_BACKOFF_NS;
        return false;
    }
    var th: u64 = 0;
    if cfg.tls_ca.len > 0 || cfg.tls_cert.len > 0 {
        // Fail closed if TLS is configured on the node but mTLS client context failed to initialize!
        if pp.tls_ctx == 0 {
            let _ = tcp::close(fd);
            pp.peer_retry_ns[pidx] = clock_ns() + PEER_RETRY_BACKOFF_NS;
            return false;
        }
        th = tls_crypto::raw_conn_new(pp.tls_ctx, 0, h, "");
        if th == 0 {
            let _ = tcp::close(fd);
            pp.peer_retry_ns[pidx] = clock_ns() + PEER_RETRY_BACKOFF_NS;
            return false;
        }
        var hs_done = false;
        var net_out: u8[>..] = [];
        var net_in: u8[>..] = [];
        let deadline = clock_ns() + max(500, timeout_ms) * time::NS_PER_MS;
        for _ in 0..32 {
            let hs = tls_crypto::raw_handshake(th);
            net_out.clear();
            let _ = tls_crypto::raw_drain_net(th, net_out);
            if net_out.len > 0 && !tcp::send(fd, net_out[..], max(100, timeout_ms)) { break; }
            if hs == 1 { hs_done = true; break; }
            if hs < 0 { break; }
            let rem_ms = (deadline - clock_ns()) / time::NS_PER_MS;
            if rem_ms <= 0 { break; }
            net_in.clear();
            let rn = tcp::recv(fd, net_in, max(1, rem_ms));
            if rn <= 0 || tls_crypto::raw_feed_net(th, net_in[..rn]) < 0 { break; }
        }
        var peer_id_ok = hs_done;
        if peer_id_ok && cfg.peer_spiffe_prefix.len > 0 {
            var sp_uri: u8[>..] = [];
            if !tls_crypto::raw_conn_peer_spiffe_uri(th, sp_uri) ||
               parse_spiffe_peer_id(sp_uri[..], cfg.peer_spiffe_prefix[..]) != expected_pid {
                peer_id_ok = false;
            }
        }
        if peer_id_ok && expected_pid >= 0 && expected_pid < gfork_vsr::MAX_REPLICAS && cfg.peer_pin_set[expected_pid] {
            var psha: u8[>..] = [];
            if tls_crypto::raw_conn_peer_cert_sha256(th, psha) != 1 || psha.len != 32 ||
               !crypto::ct_eq(psha[..], cfg.peer_pins[expected_pid][..]) {
                peer_id_ok = false;
            }
        }
        if !peer_id_ok {
            tls_crypto::raw_conn_free(th);
            let _ = tcp::close(fd);
            pp.peer_retry_ns[pidx] = clock_ns() + PEER_RETRY_BACKOFF_NS;
            return false;
        }
    }
    if cfg.peer_token.len > 0 {
        var tx: u8[>..] = [];
        var rx: u8[>..] = [];
        let arid = pp.next_rid;
        pp.next_rid += 1;
        gfork_wire::encode_req(gfork_wire::OP_AUTH, arid, cfg.peer_token[..], "", tx);
        var arpos: i64 = 0; var arst: u8 = 0; var arrid: u32 = 0; var arlsn: u64 = 0; var avo: i64 = 0; var avl: i64 = 0;
        if !peer_send_bytes(fd, th, tx[..], timeout_ms) || !peer_recv_wire_resp(fd, th, rx, timeout_ms) ||
           !gfork_wire::decode_resp(rx[..], arpos, arst, arrid, arlsn, avo, avl) ||
           arst != gfork_wire::ST_OK || arrid != arid {
            if th != 0 { tls_crypto::raw_conn_free(th); }
            let _ = tcp::close(fd);
            pp.peer_retry_ns[pidx] = clock_ns() + PEER_RETRY_BACKOFF_NS;
            return false;
        }
    }
    if cfg.admit_pub_key.len > 0 && pp.self_bin_raw.len > 0 {
        var tx: u8[>..] = [];
        var rx: u8[>..] = [];
        var k4: u8[4] = [0; 4];
        binary::put_u32le(k4[..], 0, cfg.node_id as! u32);
        let prid = pp.next_rid;
        pp.next_rid += 1;
        gfork_wire::encode_req(gfork_wire::OP_PEER_ADMIT, prid, k4[..], pp.self_bin_raw[..], tx);
        var arpos: i64 = 0; var arst: u8 = 0; var arrid: u32 = 0; var arlsn: u64 = 0; var avo: i64 = 0; var avl: i64 = 0;
        if !peer_send_bytes(fd, th, tx[..], max(200, timeout_ms)) || !peer_recv_wire_resp(fd, th, rx, max(200, timeout_ms)) ||
           !gfork_wire::decode_resp(rx[..], arpos, arst, arrid, arlsn, avo, avl) ||
           arst != gfork_wire::ST_OK || arrid != prid {
            if th != 0 { tls_crypto::raw_conn_free(th); }
            let _ = tcp::close(fd);
            pp.peer_retry_ns[pidx] = clock_ns() + PEER_RETRY_BACKOFF_NS;
            return false;
        }
    }
    pp.peer_fds[pidx] = fd;
    pp.peer_tls[pidx] = th;
    return true;
}

// Single-watermark VSR -> `GforkKV` state-machine applier (`rep.defer_apply = true`):
// drives `gfork_vsr::apply_committed_with` via `rep.applied_no` directly (zero duplicate watermark!).
// Stage 53B (VSR 3->1 fsync fix, P0-10 & P2-4): factored `__vsr_kv_batch__` decoder shared by both
// durable-fast RAM apply (materializing into BOTH `kv` AND `core` Hot RAM via `apply_entry_mem`) and
// non-durable fallback.
fn decode_vsr_kv_batch(op_val: const u8[:], sub_ops: u8[>..]&, sub_keys: csr::CsrBytes&, sub_vals: csr::CsrBytes&) -> bool {
    sub_ops.clear();
    csr::csr_clear(sub_keys);
    csr::csr_clear(sub_vals);
    var p: i64 = 0;
    while p < op_val.len {
        if p + 5 > op_val.len { return false; }
        let bop = op_val[p];
        let kl = binary::u32le(op_val, p + 1) as i64;
        p += 5;
        if kl < 0 || kl > op_val.len - p { return false; }
        let bk = op_val[p..p + kl];
        p += kl;
        if p + 4 > op_val.len { return false; }
        let vl = binary::u32le(op_val, p) as i64;
        p += 4;
        if vl < 0 || vl > op_val.len - p { return false; }
        let bv = op_val[p..p + vl];
        p += vl;
        sub_ops.push(bop);
        let _ = csr::csr_push(sub_keys, bk);
        let _ = csr::csr_push(sub_vals, bv);
    }
    return true;
}

fn apply_vsr_batch_payload_mem(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                               op_val: const u8[:], op_no: u64, commit_ts: u64) -> bool {
    var sub_ops: u8[>..] = [];
    var sub_keys = csr::CsrBytes {};
    var sub_vals = csr::CsrBytes {};
    if !decode_vsr_kv_batch(op_val, sub_ops, sub_keys, sub_vals) { return false; }
    for si in 0..sub_ops.len {
        let bop = sub_ops[si];
        if bop == gfork_wire::OP_SET || bop == gfork_wire::OP_DEL {
            let bk = csr::csr_get(sub_keys, si);
            let bv = csr::csr_get(sub_vals, si);
            let sid = gfork_kv::kv_shard_of(bk, kv.cfg.n_shards);
            let is_del = bop == gfork_wire::OP_DEL;
            let lsn = max(kv.global_lsn + 1, op_no);
            let cts = max(kv.lamport_ts + 1, commit_ts);
            let _ = gfork_kv::kv_upsert_mem(kv, sid, bk, bv, lsn, cts, is_del);
            // P0-10: Keep `core` Hot RAM strictly in sync so Cold eviction/compaction never loses keys!
            gfork_core::apply_entry_mem(core, if is_del { gfork_core::OP_DEL } else { gfork_core::OP_PUT },
                                        gfork_kv::kv_table_id(sid), bk, bv, lsn, cts);
            kv.global_lsn = lsn;
            kv.lamport_ts = cts;
            kv.hdrs[sid].shard_lsn = lsn;
            kv.hdrs[sid].commit_ts = cts;
            if !is_del { kv.hdrs[sid].puts += 1; }
        }
    }
    return true;
}

fn replay_vsr_applied_to_kv_mem(rep: const gfork_vsr::VsrReplica&, kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&) {
    if rep.is_witness { return; }
    for op in rep.ops {
        if op.op_no > rep.applied_no { break; }
        if op.is_fence { continue; }
        let ak = rep.op_arena[op.k_off..op.k_off + op.k_len];
        if ak == "__vsr_kv_batch__" && op.v_len > 0 {
            let av = rep.op_arena[op.v_off..op.v_off + op.v_len];
            let ats = if op.commit_ts > 0 { op.commit_ts } else { op.op_no };
            let _ = apply_vsr_batch_payload_mem(kv, core, av, op.op_no, ats);
        }
    }
}

fn apply_vsr_committed_to_kv<D>(rep: gfork_vsr::VsrReplica&, kv: gfork_kv::GforkKV&,
                                core: gfork_core::GforkCore&, dev: D&,
                                mlog: merkle_log::MerkleLog&, s: sim::Sim&) -> bool {
    if rep.state.halted { return false; }
    if rep.applied_no >= rep.state.commit_no { return true; }
    var kvb = gfork_kv::KvBatch {};
    var has_kv_ops = false;
    var decode_err = false;
    let durable_fast = rep.durable_prepare;
    let ok_a = gfork_vsr::apply_committed_with(rep, core, dev, mlog, s) { _k, _t, op_no, op_ts, op_key, op_val =>
        if !rep.is_witness && op_key == "__vsr_kv_batch__" && op_val.len > 0 {
            if durable_fast {
                if !apply_vsr_batch_payload_mem(kv, core, op_val, op_no, op_ts) { decode_err = true; }
            } else {
                var sub_ops: u8[>..] = [];
                var sub_keys = csr::CsrBytes {};
                var sub_vals = csr::CsrBytes {};
                if decode_vsr_kv_batch(op_val, sub_ops, sub_keys, sub_vals) {
                    for si in 0..sub_ops.len {
                        if sub_ops[si] == gfork_wire::OP_SET {
                            gfork_kv::batch_put(kvb, csr::csr_get(sub_keys, si), csr::csr_get(sub_vals, si));
                            has_kv_ops = true;
                        } else if sub_ops[si] == gfork_wire::OP_DEL {
                            gfork_kv::batch_del(kvb, csr::csr_get(sub_keys, si));
                            has_kv_ops = true;
                        }
                        if kvb.ops.len >= gfork_core::WORKER_RING_CAP {
                            let _, cok_chunk = gfork_kv::kv_batch_commit(kv, core, dev, s, kvb);
                            kvb.ops.clear();
                            kvb.buf.clear();
                            has_kv_ops = false;
                            if !cok_chunk { decode_err = true; break; }
                        }
                    }
                } else {
                    decode_err = true;
                }
            }
        }
    };
    if !ok_a || decode_err {
        gfork_vsr::safe_halt(rep);
        return false;
    }
    if has_kv_ops {
        let _, cok = gfork_kv::kv_batch_commit(kv, core, dev, s, kvb);
        if !cok {
            gfork_vsr::safe_halt(rep);
            return false;
        }
    }
    return true;
}

// Stage 45B (`CP-030`): Live `OP_VSR_SYNC_REQ` catch-up from peer `target_peer_id` whenever `handle_msg` signals `need_sync >= 0`!
// Requests from `commit_no` (matching `apply_vsr_sync_suffix`'s rollback floor) and runs `gfork_vsr::finalize_sync_from_peer`
// so both new primaries (`complete_primary_start_view` -> `StartView`) and backups (`.Normal` + `PrepareOk`) complete cleanly.
fn peer_sync_from_peer<D>(pp: PeerPool&, cfg: const NodeConfig&, peer_hosts: const csr::CsrBytes&, target_peer_id: i64,
                          kv: gfork_kv::GforkKV&, rep: gfork_vsr::VsrReplica&,
                          core: gfork_core::GforkCore&, dev: D&,
                          mlog: merkle_log::MerkleLog&, vnet: gfork_vsr::VsrNet&,
                          s: sim::Sim&, tr: trace_ir::TraceLog&) -> bool {
    if target_peer_id < 0 || pp.count == 0 || rep.state.halted { return false; }
    var pidx: i64 = -1;
    for i in 0..pp.count {
        if pp.peer_ids[i] == target_peer_id { pidx = i; break; }
    }
    if pidx < 0 { return false; }
    if !peer_connect_authed(pp, cfg, peer_hosts, pidx, 100) { return false; }
    let req_from_op = rep.state.commit_no;
    var k8: u8[8] = [0; 8];
    binary::put_u64le(k8[..], 0, req_from_op);
    var tx: u8[>..] = [];
    var rx: u8[>..] = [];
    let rid = pp.next_rid;
    pp.next_rid += 1;
    gfork_wire::encode_req(gfork_wire::OP_VSR_SYNC_REQ, rid, k8[..], "", tx);
    if !peer_send_bytes(pp.peer_fds[pidx], pp.peer_tls[pidx], tx[..], 200) ||
       !peer_recv_wire_resp(pp.peer_fds[pidx], pp.peer_tls[pidx], rx, 200) {
        peer_close_one(pp, pidx);
        return false;
    }
    var rpos: i64 = 0; var rst: u8 = 0; var rrid: u32 = 0; var rlsn: u64 = 0; var vo: i64 = 0; var vl: i64 = 0;
    if !gfork_wire::decode_resp(rx[..], rpos, rst, rrid, rlsn, vo, vl) || rrid != rid || rst != gfork_wire::ST_OK {
        peer_close_one(pp, pidx);
        rep.dvc_pending_start_view = false;
        return false;
    }
    // Validate full wire suffix & compute longest matching prefix BEFORE any RAM or disk rollback
    // so non-diverged `PrepareOk`'d ops are never erased and new primaries never promote on a short log!
    let match_op, end_op, ok_suf = gfork_wire::match_vsr_sync_suffix(rep, rx[vo..vo + vl]);
    if !ok_suf || (rep.dvc_pending_start_view && end_op < rep.dvc_best_op_no) {
        rep.dvc_pending_start_view = false;
        return false;
    }
    // Durable pre-rollback barrier: ONLY when a genuinely diverged uncommitted suffix exists (`op_no > match_op`),
    // lower `_vsr/meta.op_no` to `match_op` BEFORE overwriting any `_vsr/op/<n>` slot!
    if rep.durable_prepare && rep.state.op_no > match_op {
        if !gfork_vsr::vsr_rollback_to(rep, match_op) {
            rep.dvc_pending_start_view = false;
            return false;
        }
        if !gfork_vsr::vsr_persist_meta(rep, core, dev, s) { gfork_vsr::safe_halt(rep); return false; }
    }
    if !gfork_wire::apply_vsr_sync_suffix(rep, rx[vo..vo + vl]) {
        rep.dvc_pending_start_view = false;
        return false;
    }
    gfork_vsr::finalize_sync_from_peer(rep, match_op, rlsn, core, dev, mlog, vnet, s, tr, time::mono_from_ns(clock_ns()));
    let _ = apply_vsr_committed_to_kv(rep, kv, core, dev, mlog, s);
    return !rep.state.halted;
}

fn peer_pool_flush<D>(pp: PeerPool&, cfg: const NodeConfig&, peer_hosts: const csr::CsrBytes&, kv: gfork_kv::GforkKV&,
                      rep: gfork_vsr::VsrReplica&, core: gfork_core::GforkCore&, dev: D&,
                      mlog: merkle_log::MerkleLog&, sec_mlog: merkle_log::MerkleLog&,
                      vnet: gfork_vsr::VsrNet&, s: sim::Sim&, tr: trace_ir::TraceLog&) {
    if pp.count == 0 { return; }
    var out_q: gfork_vsr::VsrMsg[>..] = [];
    var out_arena: u8[>..] = [];
    var fbuf: u8[>..] = [];
    var tx: u8[>..] = [];
    var rx: u8[>..] = [];
    for _round in 0..4 {
        if vnet.queue.len == 0 || rep.state.halted { break; }
        out_q.clear();
        for m in vnet.queue { out_q.push(m); }
        out_arena.clear();
        out_arena.append(vnet.arena[..]);
        vnet.queue.clear();
        vnet.arena.clear();
        var pending_sync: i64 = -1;
        let now_ns = clock_ns();
        for m in out_q {
            var pidx: i64 = -1;
            for i in 0..pp.count {
                if pp.peer_ids[i] == m.to_id { pidx = i; break; }
            }
            if pidx < 0 { continue; }
            if pp.peer_fds[pidx] < 0 {
                if now_ns < pp.peer_retry_ns[pidx] { continue; }
                if !peer_connect_authed(pp, cfg, peer_hosts, pidx, 250) { continue; }
            }
            fbuf.clear();
            let mk = out_arena[m.k_off..m.k_off + m.k_len];
            let mv = out_arena[m.v_off..m.v_off + m.v_len];
            if !gfork_vsr::encode_vsr_msg(m, mk, mv, fbuf) { continue; }
            tx.clear();
            let rid = pp.next_rid;
            pp.next_rid += 1;
            gfork_wire::encode_req(gfork_wire::OP_VSR_MSG, rid, "", fbuf[..], tx);
            if !peer_send_bytes(pp.peer_fds[pidx], pp.peer_tls[pidx], tx[..], 150) ||
               !peer_recv_wire_resp(pp.peer_fds[pidx], pp.peer_tls[pidx], rx, 150) {
                peer_close_one(pp, pidx);
                pp.peer_retry_ns[pidx] = clock_ns() + PEER_RETRY_BACKOFF_NS;
                continue;
            }
            var rpos: i64 = 0; var rst: u8 = 0; var rrid: u32 = 0; var rlsn: u64 = 0; var vo: i64 = 0; var vl: i64 = 0;
            if !gfork_wire::decode_resp(rx[..], rpos, rst, rrid, rlsn, vo, vl) || rrid != rid {
                peer_close_one(pp, pidx);
                pp.peer_retry_ns[pidx] = clock_ns() + PEER_RETRY_BACKOFF_NS;
                continue;
            }
            if rst == gfork_wire::ST_OK && vl >= 4 {
                // Decode packed reply `VsrMsg` frames from peer response body, binding `rm.from_id == pp.peer_ids[pidx]`!
                let body = rx[vo..vo + vl];
                var bp: i64 = 0;
                while bp + 4 <= body.len {
                    let fl = binary::u32le(body, bp) as i64;
                    bp += 4;
                    if fl <= 0 || fl > body.len - bp { break; }
                    var rm = gfork_vsr::VsrMsg {};
                    var rko: i64 = 0; var rkl: i64 = 0; var rvo: i64 = 0; var rvl: i64 = 0;
                    if gfork_vsr::decode_vsr_msg_view(body[bp..bp + fl], rm, rko, rkl, rvo, rvl) {
                        if rm.from_id != pp.peer_ids[pidx] {
                            let aid: u64 = if rm.from_id >= 0 { rm.from_id as! u64 } else { 0 };
                            record_sec_audit(sec_mlog, merkle_log::SecAuditKind.AuthFail,
                                             aid, 0, 102, time_ns() / time::NS_PER_SEC);
                            bp += fl;
                            continue;
                        }
                        let rf = body[bp..bp + fl];
                        let ns = gfork_vsr::handle_msg(rep, core, dev, mlog, vnet, s, rm,
                                                       rf[rko..rko + rkl], rf[rvo..rvo + rvl], tr,
                                                       time::mono_from_ns(clock_ns()), pp.peer_ids[pidx]);
                        let _ = apply_vsr_committed_to_kv(rep, kv, core, dev, mlog, s);
                        if ns >= 0 { pending_sync = ns; }
                    }
                    bp += fl;
                }
            }
        }
        if pending_sync >= 0 {
            let _ = peer_sync_from_peer(pp, cfg, peer_hosts, pending_sync, kv, rep, core, dev, mlog, vnet, s, tr);
        }
    }
}

// `53B-SEC-CLUSTER` (CLU-03): RFC 9110/9112 strict case-insensitive `Authorization: Bearer <tok>` parser.
// Rejects bare `\r`/`\n` smuggling, whitespace in/before field names, and duplicate `Authorization` headers.
fn http_bearer_ok(hdrs: const u8[:], auth_token: const u8[:]) -> bool {
    if auth_token.len == 0 { return true; }
    let first_nl = find(hdrs, "\r\n");
    if first_nl < 0 { return false; }
    if find_byte(hdrs[0..first_nl], '\r') >= 0 || find_byte(hdrs[0..first_nl], '\n') >= 0 { return false; }
    var p = first_nl + 2;
    var found_auth = false;
    var matched = false;
    while p < hdrs.len {
        let rel = find(hdrs[p..], "\r\n");
        let e = if rel < 0 { hdrs.len } else { p + rel };
        let line = hdrs[p..e];
        if find_byte(line, '\r') >= 0 || find_byte(line, '\n') >= 0 { return false; }
        let col = find_byte(line, ':');
        if col > 0 {
            let name = line[0..col];
            if eq_ignore_ascii_case(name, "authorization") {
                if found_auth { return false; } // Reject duplicate Authorization header smuggling!
                found_auth = true;
                var v = trim(line[col + 1..]);
                if v.len >= 7 && eq_ignore_ascii_case(v[0..6], "bearer") && (v[6] == ' ' || v[6] == '\t') {
                    let tok = trim(v[7..]);
                    matched = crypto::ct_eq(tok, auth_token);
                }
            }
        }
        p = if rel < 0 { hdrs.len } else { e + 2 };
    }
    return found_auth && matched;
}

pure fn match_http_probe_path(buf: const u8[:], exact_path: const u8[:]) -> bool {
    // Expects `"GET " + exact_path` followed strictly by `' '` or `'?'`.
    let need = 4 + exact_path.len + 1;
    if buf.len < need || !starts_with(buf, "GET ") { return false; }
    if buf[4..4 + exact_path.len] != exact_path { return false; }
    let nxt = buf[4 + exact_path.len];
    return nxt == ' ' || nxt == '?';
}

// Persistent per-worker cumulative Prometheus latency histogram for `/metrics` scrapes (monotonic `_count`/`_bucket`).
var g_scrape_hist: metrics::Histogram = default<metrics::Histogram>();
var g_scrape_hist_ready: bool = false;

// Built-in HTTP/1.1 `/healthz`, `/metrics` (Prometheus text!), & `/v1/immu/*` (Pack 1 Verifiable Ledger) responder.
fn try_dispatch_http_probe<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                              dev: D&, s: sim::Sim&, wsc: const gfork_wire::WireScratch&,
                              rep: const gfork_vsr::VsrReplica&, sec_mlog: merkle_log::MerkleLog&,
                              active_conns: i64, auth_token: const u8[:], multi_tenant: bool,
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
    if match_http_probe_path(buf, "/healthz") {
        let ok_str = if rep.state.halted { "HALTED\n" } else { "OK\n" };
        let code = if rep.state.halted { "503 Service Unavailable" } else { "200 OK" };
        format(tx, "HTTP/1.1 ", code, "\r\nContent-Type: text/plain\r\nContent-Length: ",
               ok_str.len, "\r\nConnection: close\r\n\r\n", ok_str);
        return true, hdr_end + 4, true;
    }
    if match_http_probe_path(buf, "/metrics") {
        let scrape_t0 = time_ns();
        if !http_bearer_ok(buf[..hdr_end], auth_token) {
            record_sec_audit(sec_mlog, merkle_log::SecAuditKind.AuthFail,
                             0, 0, 101, time_ns() / time::NS_PER_SEC);
            let un = "Unauthorized\n";
            format(tx, "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nContent-Length: ",
                   un.len, "\r\nConnection: close\r\n\r\n", un);
            return true, hdr_end + 4, true;
        }
        metrics::append_prom_header(body, "gfork_lsn", "Current committed GforkKV log sequence number", "counter");
        metrics::format_prometheus_counter_value(body, "gfork_lsn", kv.global_lsn);
        metrics::append_prom_header(body, "gfork_keys", "Current number of live keys in GforkKV", "gauge");
        metrics::format_prometheus_gauge_value(body, "gfork_keys", kv.ents.len);
        metrics::append_prom_header(body, "gfork_arena_bytes", "Live value arena bytes in GforkKV", "gauge");
        metrics::format_prometheus_gauge_value(body, "gfork_arena_bytes", kv.arena.len);
        metrics::append_prom_header(body, "gfork_wal_tail_bytes", "Current WAL tail byte offset", "gauge");
        metrics::format_prometheus_gauge_value(body, "gfork_wal_tail_bytes", core.wal_tail_off as! i64);
        metrics::append_prom_header(body, "gfork_active_conns", "Current active client connections", "gauge");
        metrics::format_prometheus_gauge_value(body, "gfork_active_conns", active_conns);
        metrics::append_prom_header(body, "gfork_vsr_view", "Current VSR consensus view number", "counter");
        metrics::format_prometheus_counter_value(body, "gfork_vsr_view", rep.state.view);
        metrics::append_prom_header(body, "gfork_vsr_commit_no", "Current VSR committed op number", "counter");
        metrics::format_prometheus_counter_value(body, "gfork_vsr_commit_no", rep.state.commit_no);
        metrics::append_prom_header(body, "gfork_sec_audit_lsn", "Latest security audit Merkle log LSN", "counter");
        metrics::format_prometheus_counter_value(body, "gfork_sec_audit_lsn", sec_mlog.last_lsn);
        metrics::append_prom_header(body, "gfork_sec_audit_events", "Buffered security audit events", "gauge");
        metrics::format_prometheus_gauge_value(body, "gfork_sec_audit_events", sec_mlog.tail.len);
        if !g_scrape_hist_ready {
            g_scrape_hist = metrics::histogram_latency_ms();
            g_scrape_hist_ready = true;
        }
        let scrape_ms = ((time_ns() - scrape_t0) as f64) / 1000000.0;
        metrics::histogram_observe(g_scrape_hist, if scrape_ms >= 0.0 { scrape_ms } else { 0.0 });
        metrics::format_prometheus_histogram(body, "gfork_metrics_scrape_duration_ms",
                                             "Duration of /metrics Prometheus scrape in milliseconds", g_scrape_hist);
        format(tx, "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: ",
               body.len, "\r\nConnection: close\r\n\r\n");
        tx.append(body[..]);
        return true, hdr_end + 4, true;
    }
    if match_http_probe_path(buf, "/v1/immu/checkpoint") {
        if multi_tenant {
            let fb = "Forbidden\n";
            format(tx, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: ",
                   fb.len, "\r\nConnection: close\r\n\r\n", fb);
            return true, hdr_end + 4, true;
        }
        if !http_bearer_ok(buf[..hdr_end], auth_token) {
            let un = "Unauthorized\n";
            format(tx, "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nContent-Length: ",
                   un.len, "\r\nConnection: close\r\n\r\n", un);
            return true, hdr_end + 4, true;
        }
        var mlog_h = merkle_log::MerkleLog {};
        let cnt, bok = gfork_wire::wire_immu_build_log(kv, core, dev, s, mlog_h);
        var akmt_h = merkle_log::AkmtTree {};
        let sroot, aok = gfork_wire::wire_immu_build_akmt(kv, core, dev, s, akmt_h);
        if !bok || !aok {
            let eb = "{\"error\":\"io\"}";
            format(tx, "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: ",
                   eb.len, "\r\nConnection: close\r\n\r\n", eb);
            return true, hdr_end + 4, true;
        }
        let mroot = merkle_log::root(mlog_h);
        var msg: u8[>..] = [];
        gfork_wire::wire_immu_checkpoint_msg(cnt, kv.global_lsn, mroot, sroot, msg);
        var sig: u8[>..] = [];
        if wsc.has_immu_key { let _ = tls_crypto::ed25519_sign_raw(wsc.immu_ed_sk[..], msg[..], sig); }
        var mh: u8[>..] = []; blake3::to_hex(mroot, mh);
        var sh: u8[>..] = []; blake3::to_hex(sroot, sh);
        var ph: u8[>..] = []; blake3::to_hex(wsc.immu_ed_pk, ph);
        format(body, "{\"tree_size\":", cnt, ",\"lsn\":", kv.global_lsn,
               ",\"mmr_root\":\"", mh[..], "\",\"state_root\":\"", sh[..],
               "\",\"signed\":", if sig.len == 64 { "true" } else { "false" },
               ",\"pk\":\"", ph[..], "\"}");
        format(tx, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ",
               body.len, "\r\nConnection: close\r\n\r\n");
        tx.append(body[..]);
        return true, hdr_end + 4, true;
    }
    if match_http_probe_path(buf, "/v1/immu/get") {
        if multi_tenant {
            let fb = "Forbidden\n";
            format(tx, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: ",
                   fb.len, "\r\nConnection: close\r\n\r\n", fb);
            return true, hdr_end + 4, true;
        }
        if !http_bearer_ok(buf[..hdr_end], auth_token) {
            let un = "Unauthorized\n";
            format(tx, "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nContent-Length: ",
                   un.len, "\r\nConnection: close\r\n\r\n", un);
            return true, hdr_end + 4, true;
        }
        let line0 = buf[..if crlf >= 0 { crlf } else { hdr_end }];
        let qp = find(line0, "?k=");
        var kstr: u8[>..] = [];
        if qp >= 0 {
            var ke = qp + 3;
            while ke < line0.len && line0[ke] != ' ' && line0[ke] != '&' { ke += 1; }
            kstr.append(line0[qp + 3..ke]);
        }
        var vout: u8[>..] = [];
        let found = kstr.len > 0 && !gfork_wire::wire_is_reserved_key(kstr[..]);
        var got_k = false;
        if found {
            let f2, iok2 = gfork_kv::kv_get(kv, core, dev, s, kstr[..], vout);
            got_k = f2 && iok2;
        }
        let st_h = if got_k { "200 OK" } else { "404 Not Found" };
        format(body, "{\"found\":", if got_k { "true" } else { "false" },
               ",\"lsn\":", kv.global_lsn, ",\"len\":", vout.len, "}");
        format(tx, "HTTP/1.1 ", st_h, "\r\nContent-Type: application/json\r\nContent-Length: ",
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
fn tls_write_all_and_drain(th: u64, plain: const u8[:], out_tls: u8[>..]&) -> bool {
    var off: i64 = 0;
    while off < plain.len {
        let w = tls_crypto::raw_write_app(th, plain[off..]);
        let dn = tls_crypto::raw_drain_net(th, out_tls);
        if dn < 0 { return false; }
        if w > 0 { off += w; continue; }
        if w == -2 && dn > 0 { continue; }
        return false;
    }
    return tls_crypto::raw_drain_net(th, out_tls) >= 0;
}

fn try_dispatch_node_pubsub(ring: i64, pubsub: gfork_wire::PubSubHub&, sl: i64, g: i64,
                            slot_tls: const u64[:], slot_tls_hs: const bool[:],
                            buf: const u8[:], tx: u8[>..]&) -> bool, i64 {
    if buf.len == 0 || buf[0] != '*' { return false, 0; }
    var aoff: i64[>..] = [];
    var alen: i64[>..] = [];
    var next_p: i64 = 0;
    let pst = gfork_wire::parse_resp_frame(buf, next_p, aoff, alen);
    if pst != gfork_wire::RESP_OK { return false, 0; }
    let cmd = buf[aoff[0]..aoff[0] + alen[0]];
    if eq_ignore_ascii_case(cmd, "SUBSCRIBE") {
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
    if eq_ignore_ascii_case(cmd, "UNSUBSCRIBE") {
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
    if eq_ignore_ascii_case(cmd, "PUBLISH") {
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
        var pmsg_tls: u8[>..] = [];
        for ti in 0..t_slots.len {
            let tsl = t_slots[ti];
            if tsl == sl && t_gens[ti] == g {
                // Avoid colliding `io_ring::submit_send` on the caller's own slot (`submit_send_recv` sends `tx`!).
                self_matched = true;
                sent_n += 1;
            } else if tsl >= 0 && tsl < slot_tls.len && slot_tls[tsl] != 0 {
                if slot_tls_hs[tsl] {
                    pmsg_tls.clear();
                    if tls_write_all_and_drain(slot_tls[tsl], pmsg[..], pmsg_tls) && pmsg_tls.len > 0 &&
                       io_ring::submit_send(ring, tsl, t_gens[ti], pmsg_tls[..]) {
                        sent_n += 1;
                    }
                }
            } else if io_ring::submit_send(ring, tsl, t_gens[ti], pmsg[..]) {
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
// `OP_VSR_REPAIR`, `OP_WAL_PUSH`, `OP_PEER_ADMIT`, `OP_AUTH`) in a single `EV_RECV` pass!
fn dispatch_node_frame<D>(ring: i64, pubsub: gfork_wire::PubSubHub&, sl: i64, g: i64,
                          slot_tls: const u64[:], slot_tls_hs: const bool[:],
                          pp: PeerPool&, cfg: const NodeConfig&, peer_hosts: const csr::CsrBytes&,
                          admit_pol: const cert_admit::CertAdmitPolicy&, admit_on: bool,
                          kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          rep: gfork_vsr::VsrReplica&, mlog: merkle_log::MerkleLog&,
                          sec_mlog: merkle_log::MerkleLog&,
                          vnet: gfork_vsr::VsrNet&, tr: trace_ir::TraceLog&,
                          lr: learner::WalLearner&, vsr_enabled: bool,
                          auth_token: const u8[:], slot_authed: bool&, slot_is_peer: bool&,
                          slot_peer_id: i64&, slot_peer_admitted: bool&, slot_bound_tenant: u64&,
                          slot_resp_ver: i64&,
                          now_ms: i64, active_conns: i64, need_sync_out: i64&,
                          wsc: gfork_wire::WireScratch&, rsc: gfork_wire::RespScratch&,
                          rope: const ilp::DbrRope&,
                          buf: const u8[:], tx: u8[>..]&) -> i64, bool {
    let is_http, h_cons, h_quit = try_dispatch_http_probe(kv, core, dev, s, wsc, rep, sec_mlog, active_conns, auth_token, cfg.multi_tenant, buf, tx);
    if is_http { return h_cons, h_quit; }
    // Non-binary RESP2/RESP3 stream goes straight to auto-pipeline (with constant-time AUTH gate when configured).
    if buf.len == 0 || buf[0] != 0x4B {
        if cfg.multi_tenant && buf.len > 0 {
            tx.append("-ERR multi-tenant requires binary WIRE_FLAG_EXT\r\n");
            return buf.len, true;
        }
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
            if eq_ignore_ascii_case(cmd, "AUTH") && aoff.len >= 2 {
                // Support both `AUTH <pass>` and `AUTH <user> <pass>`.
                let tok_idx = if aoff.len >= 3 { 2 } else { 1 };
                let tok = buf[aoff[tok_idx]..aoff[tok_idx] + alen[tok_idx]];
                if !crypto::ct_eq(tok, auth_token) {
                    record_sec_audit(sec_mlog, merkle_log::SecAuditKind.AuthFail,
                                     0, slot_bound_tenant, 103, now_ms / 1000);
                    tx.append("-ERR invalid auth token\r\n");
                    return next_p, true;
                }
                slot_authed = true;
                tx.append("+OK\r\n");
                start_after = next_p;
            } else if eq_ignore_ascii_case(cmd, "HELLO") && aoff.len >= 5 &&
                      eq_ignore_ascii_case(buf[aoff[2]..aoff[2] + alen[2]], "AUTH") {
                let tok = buf[aoff[4]..aoff[4] + alen[4]];
                if !crypto::ct_eq(tok, auth_token) {
                    record_sec_audit(sec_mlog, merkle_log::SecAuditKind.AuthFail,
                                     0, slot_bound_tenant, 104, now_ms / 1000);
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
                let did_ps, ps_c = try_dispatch_node_pubsub(ring, pubsub, sl, g, slot_tls, slot_tls_hs, buf[rpos..], tx);
                if did_ps { rpos += ps_c; continue; }
                let c2, q2 = gfork_wire::dispatch_resp_pipeline_ver_with(kv, core, dev, s, buf[rpos..], slot_resp_ver, now_ms, tx, rsc, true);
                rpos += c2;
                if q2 || c2 == 0 { return rpos, q2; }
            }
            return rpos, false;
        }
        if buf.len > 0 && buf[0] == '*' {
            var rpos: i64 = 0;
            while rpos < buf.len && buf[rpos] == '*' {
                let did_ps, ps_c = try_dispatch_node_pubsub(ring, pubsub, sl, g, slot_tls, slot_tls_hs, buf[rpos..], tx);
                if did_ps {
                    rpos += ps_c;
                    continue;
                }
                let c2, q2 = gfork_wire::dispatch_resp_pipeline_ver_with(kv, core, dev, s, buf[rpos..], slot_resp_ver, now_ms, tx, rsc, true);
                rpos += c2;
                if q2 || c2 == 0 { return rpos, q2; }
            }
            return rpos, false;
        }
        return gfork_wire::dispatch_auto_pipeline_with(kv, core, dev, s, buf, tx, wsc, rsc);
    }
    let peer_auth_enforced = cfg.tls_ca.len > 0 || cfg.peer_token.len > 0 || cfg.auth_token.len > 0;
    var pos: i64 = 0;
    while pos < buf.len {
        if buf.len - pos < gfork_wire::REQ_HDR_BYTES { break; }
        if buf[pos] != 0x4B || buf[pos + 1] != 0x47 {
            if auth_token.len > 0 && !slot_authed {
                gfork_wire::encode_resp(gfork_wire::ST_ERR, 0, kv.global_lsn, "NOAUTH", tx);
                return pos, true;
            }
            if cfg.multi_tenant {
                gfork_wire::encode_resp(gfork_wire::ST_ERR, 0, kv.global_lsn, "TENANT_REQUIRED", tx);
                return pos, true;
            }
            let c, q = gfork_wire::dispatch_auto_pipeline_with(kv, core, dev, s, buf[pos..], tx, wsc, rsc);
            return pos + c, q;
        }
        let op = buf[pos + 2];
        let fl = buf[pos + 3];
        let req_id = binary::u32le(buf, pos + 4);
        let klen = binary::u32le(buf, pos + 8) as i64;
        let vlen = binary::u32le(buf, pos + 12) as i64;
        if (fl & ~gfork_wire::WIRE_FLAG_MASK) != 0 || (fl & gfork_wire::WIRE_FLAG_MORE) != 0 ||
           klen > gfork_wire::MAX_WIRE_KEY || vlen > gfork_wire::MAX_WIRE_VAL {
            let emsg: const u8[:] = if (fl & gfork_wire::WIRE_FLAG_MORE) != 0 { "UNSUPPORTED_MORE" } else { "BAD_HDR" };
            gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, kv.global_lsn, emsg, tx);
            return pos + gfork_wire::REQ_HDR_BYTES, true;
        }
        let ext_sz = if (fl & gfork_wire::WIRE_FLAG_EXT) != 0 { gfork_wire::EXT_HDR_BYTES } else { 0 };
        let total = gfork_wire::REQ_HDR_BYTES + ext_sz + klen + vlen;
        if buf.len - pos < total { break; }
        let koff = pos + gfork_wire::REQ_HDR_BYTES + ext_sz;
        let key = buf[koff..koff + klen];
        let val = buf[koff + klen..pos + total];
        if op == gfork_wire::OP_AUTH {
            let supplied = if val.len > 0 { val } else { key };
            // When mTLS (`--tls-ca`) is active, NEVER let `OP_AUTH(peer_token)` elevate a non-peer cert to `slot_is_peer`!
            if cfg.peer_token.len > 0 && crypto::ct_eq(supplied, cfg.peer_token[..]) {
                if cfg.tls_ca.len == 0 || slot_is_peer {
                    slot_authed = true;
                    slot_is_peer = true;
                    gfork_wire::encode_resp(gfork_wire::ST_OK, req_id, kv.global_lsn, "OK", tx);
                    pos += total;
                    continue;
                }
                record_sec_audit(sec_mlog, merkle_log::SecAuditKind.AuthFail,
                                 0, slot_bound_tenant, 110, now_ms / 1000);
                gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, kv.global_lsn, "PEER_MTLS_REQUIRED", tx);
                return pos + total, true;
            }
            if auth_token.len > 0 {
                if crypto::ct_eq(supplied, auth_token) {
                    slot_authed = true;
                    gfork_wire::encode_resp(gfork_wire::ST_OK, req_id, kv.global_lsn, "OK", tx);
                    pos += total;
                    continue;
                }
            } else if cfg.peer_token.len == 0 {
                slot_authed = true;
                gfork_wire::encode_resp(gfork_wire::ST_OK, req_id, kv.global_lsn, "OK", tx);
                pos += total;
                continue;
            }
            record_sec_audit(sec_mlog, merkle_log::SecAuditKind.AuthFail,
                             0, slot_bound_tenant, 105, now_ms / 1000);
            gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, kv.global_lsn, "AUTH_FAILED", tx);
            return pos + total, true;
        }
        if auth_token.len > 0 && !slot_authed {
            gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, kv.global_lsn, "NOAUTH", tx);
            return pos + total, true;
        }
        // CP-203: Wire `DbrRope` backpressure admission (sheds low-priority ops under Red WAL pressure).
        if !gfork_wire::wire_admit_request(rope, op, req_id) {
            gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, kv.global_lsn, "OVERLOADED", tx);
            pos += total;
            continue;
        }
        if is_cluster_op(op, vsr_enabled) {
            // `53B-SEC-CLUSTER` (CLU-03): Separate client auth from peer identity!
            if peer_auth_enforced && !slot_is_peer {
                record_sec_audit(sec_mlog, merkle_log::SecAuditKind.AuthFail,
                                 0, slot_bound_tenant, 106, now_ms / 1000);
                gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, kv.global_lsn, "PEER_AUTH_REQUIRED", tx);
                pos += total;
                continue;
            }
            if op == gfork_wire::OP_PEER_ADMIT {
                if !admit_on {
                    slot_peer_admitted = true;
                    gfork_wire::encode_resp(gfork_wire::ST_OK, req_id, kv.global_lsn, "ADMITTED", tx);
                    pos += total;
                    continue;
                }
                if key.len != 4 {
                    gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, kv.global_lsn, "BAD_ADMIT_KEY", tx);
                    pos += total;
                    continue;
                }
                let claimed_id = binary::u32le(key, 0) as i64;
                if slot_peer_id >= 0 && claimed_id != slot_peer_id {
                    record_sec_audit(sec_mlog, merkle_log::SecAuditKind.CertAdmitFail,
                                     claimed_id as! u64, 0, 201, now_ms / 1000);
                    gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, kv.global_lsn, "PEER_ID_MISMATCH", tx);
                    pos += total;
                    continue;
                }
                var aerr: u8[>..] = [];
                if cert_admit::vsr_admit_node_join(val, admit_pol, aerr) {
                    slot_peer_admitted = true;
                    gfork_wire::encode_resp(gfork_wire::ST_OK, req_id, kv.global_lsn, "ADMITTED", tx);
                } else {
                    record_sec_audit(sec_mlog, merkle_log::SecAuditKind.CertAdmitFail,
                                     claimed_id as! u64, 0, 202, now_ms / 1000);
                    gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, kv.global_lsn, "CERT_ADMIT_DENIED", tx);
                }
                pos += total;
                continue;
            }
            if admit_on && !slot_peer_admitted {
                record_sec_audit(sec_mlog, merkle_log::SecAuditKind.CertAdmitFail,
                                 (if slot_peer_id >= 0 { slot_peer_id } else { 0 }) as! u64,
                                 0, 203, now_ms / 1000);
                gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, kv.global_lsn, "CERT_ADMIT_REQUIRED", tx);
                pos += total;
                continue;
            }
            if op == gfork_wire::OP_WAL_PUSH {
                let _ = learner::learner_handle_wal_push(lr, kv, core, dev, s, req_id, val, tx);
            } else {
                let pre_tx = tx.len;
                let _, ns = gfork_wire::dispatch_vsr_cluster_req(rep, core, dev, mlog, vnet, s, tr, time::mono_from_ns(clock_ns()),
                                                                 op, req_id, key, val, tx, slot_peer_id);
                if tx.len > pre_tx && find(tx[pre_tx..], "PEER_ID_MISMATCH") >= 0 {
                    record_sec_audit(sec_mlog, merkle_log::SecAuditKind.AuthFail,
                                     (if slot_peer_id >= 0 { slot_peer_id } else { 0 }) as! u64,
                                     0, 107, now_ms / 1000);
                }
                let _ = apply_vsr_committed_to_kv(rep, kv, core, dev, mlog, s);
                if ns >= 0 { need_sync_out = ns; }
            }
            pos += total;
            continue;
        }
        // Stage 45B (`CP-030`): When VSR cluster mode is enabled, route ALL client writes (`OP_SET`/`OP_DEL`, incl. LZ4!)
        // through batched/pipelined `gfork_vsr::propose_batch_durable` on the primary (redirecting backups with `ST_MOVED`)!
        if vsr_enabled && (op == gfork_wire::OP_SET || op == gfork_wire::OP_DEL) {
            if !gfork_vsr::is_primary(rep) {
                var mpay: u8[>..] = [];
                var paddr: u8[>..] = [];
                let prim_id = gfork_vsr::primary_of_cluster(rep.state.view, rep.n_replicas, rep.witness_mask);
                for pi in 0..pp.count {
                    if pp.peer_ids[pi] == prim_id {
                        let ph = csr::csr_get(peer_hosts, pi);
                        format(paddr, ph, ":", cfg.peer_ports[pi]);
                        break;
                    }
                }
                gfork_wire::encode_moved_payload(rep.state.view, prim_id as! u32, paddr[..], mpay);
                gfork_wire::encode_resp(gfork_wire::ST_MOVED, req_id, rep.state.commit_no, mpay[..], tx);
                pos += total;
                continue;
            }
            var b_rids: u32[>..] = [];
            var b_ops: u8[>..] = [];
            var b_pay: u8[>..] = [];
            var lz4_dec: u8[>..] = [];
            var scoped_k: u8[>..] = [];
            // Leave 256 B headroom below `VSR_MAX_KV` (4 MiB) for `vsr_persist_prepare` WAL record + VSR2 header framing!
            let max_vsr_pay = gfork_vsr::VSR_MAX_KV - 256;
            var scan = pos;
            while scan + gfork_wire::REQ_HDR_BYTES <= buf.len && buf[scan] == 0x4B && buf[scan + 1] == 0x47 && b_rids.len < gfork_core::WORKER_RING_CAP {
                let nop = buf[scan + 2];
                let nfl = buf[scan + 3];
                if (nop != gfork_wire::OP_SET && nop != gfork_wire::OP_DEL) ||
                   (nfl & ~gfork_wire::WIRE_FLAG_MASK) != 0 || (nfl & gfork_wire::WIRE_FLAG_MORE) != 0 { break; }
                let nrid = binary::u32le(buf, scan + 4);
                let nkl = binary::u32le(buf, scan + 8) as i64;
                let nvl = binary::u32le(buf, scan + 12) as i64;
                let nesz = if (nfl & gfork_wire::WIRE_FLAG_EXT) != 0 { gfork_wire::EXT_HDR_BYTES } else { 0 };
                if nkl > gfork_wire::MAX_WIRE_KEY || nvl > gfork_wire::MAX_WIRE_VAL { break; }
                let ntot = gfork_wire::REQ_HDR_BYTES + nesz + nkl + nvl;
                if buf.len - scan < ntot { break; }
                let nkoff = scan + gfork_wire::REQ_HDR_BYTES + nesz;
                let raw_nk = buf[nkoff..nkoff + nkl];
                if gfork_wire::wire_is_reserved_key(raw_nk) {
                    if b_rids.len > 0 { break; }
                    gfork_wire::encode_resp(gfork_wire::ST_ERR, nrid, rep.state.commit_no, "RESERVED_KEY", tx);
                    scan += ntot;
                    break;
                }
                if cfg.multi_tenant {
                    var ntid: u64 = 0;
                    if nesz > 0 {
                        let neh, ok_neh = gfork_wire::decode_ext_hdr(buf, scan + gfork_wire::REQ_HDR_BYTES);
                        if ok_neh { ntid = neh.tenant_id; }
                    }
                    if ntid == 0 {
                        if b_rids.len > 0 { break; }
                        gfork_wire::encode_resp(gfork_wire::ST_ERR, nrid, rep.state.commit_no, "TENANT_REQUIRED", tx);
                        scan += ntot;
                        break;
                    }
                    if slot_bound_tenant != 0 && ntid != slot_bound_tenant {
                        if b_rids.len > 0 { break; }
                        record_sec_audit(sec_mlog, merkle_log::SecAuditKind.AuthFail,
                                         0, ntid, 108, now_ms / 1000);
                        gfork_wire::encode_resp(gfork_wire::ST_ERR, nrid, rep.state.commit_no, "TENANT_MISMATCH", tx);
                        scan += ntot;
                        break;
                    }
                    if raw_nk.len > 65535 - 19 {
                        if b_rids.len > 0 { break; }
                        gfork_wire::encode_resp(gfork_wire::ST_ERR, nrid, rep.state.commit_no, "KEY_TOO_LARGE", tx);
                        scan += ntot;
                        break;
                    }
                    gfork_wire::wire_scope_tenant_key(ntid, raw_nk, scoped_k);
                }
                let nk = if cfg.multi_tenant { scoped_k[..] } else { raw_nk };
                let raw_v = buf[nkoff + nkl..scan + ntot];
                let is_lz4 = (nfl & gfork_wire::WIRE_FLAG_LZ4) != 0;
                if is_lz4 {
                    lz4_dec.clear();
                    if !gfork_wire::wire_decompress_lz4(raw_v, lz4_dec) {
                        if b_rids.len > 0 { break; }
                        gfork_wire::encode_resp(gfork_wire::ST_ERR, nrid, rep.state.commit_no, "BAD_LZ4", tx);
                        scan += ntot;
                        break;
                    }
                }
                let nv = if is_lz4 { lz4_dec[..] } else { raw_v };
                if 9 + nk.len + nv.len > max_vsr_pay - b_pay.len {
                    if b_rids.len > 0 { break; }
                    gfork_wire::encode_resp(gfork_wire::ST_ERR, nrid, rep.state.commit_no, "VAL_TOO_LARGE", tx);
                    scan += ntot;
                    break;
                }
                b_rids.push(nrid);
                b_ops.push(nop);
                b_pay.push(nop);
                binary::write_u32le(b_pay, nk.len as! u32); b_pay.append(nk);
                binary::write_u32le(b_pay, nv.len as! u32); b_pay.append(nv);
                scan += ntot;
            }
            if b_rids.len == 0 { pos = scan; continue; }
            let op_no, _ = gfork_vsr::propose_batch_durable(rep, core, dev, vnet, s, 0, "__vsr_kv_batch__", b_pay[..],
                                                            time_ns() as! u64, tr, time::mono_from_ns(clock_ns()));
            if op_no == 0 {
                for r in b_rids { gfork_wire::encode_resp(gfork_wire::ST_ERR, r, rep.state.commit_no, "VSR_PROPOSE_FAIL", tx); }
                pos = scan;
                continue;
            }
            peer_pool_flush(pp, cfg, peer_hosts, kv, rep, core, dev, mlog, sec_mlog, vnet, s, tr);
            if rep.state.commit_no < op_no {
                for r in b_rids { gfork_wire::encode_resp(gfork_wire::ST_ERR, r, rep.state.commit_no, "QUORUM_TIMEOUT", tx); }
                pos = scan;
                continue;
            }
            // Single canonical apply path shared with backups (`rep.defer_apply = true` -> single `rep.applied_no` watermark!).
            let cok = apply_vsr_committed_to_kv(rep, kv, core, dev, mlog, s) && rep.applied_no >= op_no;
            let clsn = kv.global_lsn;
            for bi in 0..b_rids.len {
                if cok {
                    let rbody: const u8[:] = if b_ops[bi] == gfork_wire::OP_SET { "OK" } else { "1" };
                    gfork_wire::encode_resp(gfork_wire::ST_OK, b_rids[bi], clsn, rbody, tx);
                } else {
                    gfork_wire::encode_resp(gfork_wire::ST_ERR, b_rids[bi], kv.global_lsn, "IO", tx);
                }
            }
            pos = scan;
            continue;
        }
        // Stage 53B (P0-10): Enforce `vsr_read_index_ready` on ALL linearizable read ops (`--linearizable-reads` or `WIRE_FLAG_EXT.min_lsn > 0`)!
        pure fn is_lin_read_op(rop: u8) -> bool {
            return rop == gfork_wire::OP_GET || rop == gfork_wire::OP_SCAN_RANGE ||
                   rop == gfork_wire::OP_SCATTER_OP || rop == gfork_wire::OP_DOC_GET ||
                   rop == gfork_wire::OP_CRDT_GET || rop == gfork_wire::OP_BIT_GET ||
                   rop == gfork_wire::OP_BIT_COUNT || rop == gfork_wire::OP_GRAPH_NEIGHBORS ||
                   rop == gfork_wire::OP_GRAPH_WCOJ || rop == gfork_wire::OP_SEARCH_QUERY ||
                   rop == gfork_wire::OP_STREAM_CONSUME || rop == gfork_wire::OP_IMMU_GET ||
                   rop == gfork_wire::OP_IMMU_CHECKPOINT || rop == gfork_wire::OP_IMMU_INCLUSION ||
                   rop == gfork_wire::OP_IMMU_CONSISTENCY || rop == gfork_wire::OP_IMMU_NONEXIST ||
                   rop == gfork_wire::OP_IMMU_RANGE;
        }
        if vsr_enabled && is_lin_read_op(op) {
            var want_lin = cfg.linearizable_reads;
            if !want_lin && (fl & gfork_wire::WIRE_FLAG_EXT) != 0 {
                let eh_r, ok_ehr = gfork_wire::decode_ext_hdr(buf, pos + gfork_wire::REQ_HDR_BYTES);
                if ok_ehr && eh_r.min_lsn > 0 { want_lin = true; }
            }
            if want_lin && !gfork_vsr::vsr_read_index_ready(rep, time::mono_from_ns(clock_ns())) {
                gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, rep.state.commit_no, "READ_INDEX_STALE", tx);
                pos += total;
                continue;
            }
        }
        // Coalesce contiguous standard KV binary frames up to the next cluster/auth/linearizable-read op!
        var kv_end = pos + total;
        while kv_end + gfork_wire::REQ_HDR_BYTES <= buf.len && buf[kv_end] == 0x4B && buf[kv_end + 1] == 0x47 {
            let nop = buf[kv_end + 2];
            let nfl = buf[kv_end + 3];
            if nop == gfork_wire::OP_AUTH || is_cluster_op(nop, vsr_enabled) || (nfl & ~gfork_wire::WIRE_FLAG_MASK) != 0 { break; }
            if vsr_enabled && (nop == gfork_wire::OP_SET || nop == gfork_wire::OP_DEL) { break; }
            if vsr_enabled && is_lin_read_op(nop) && (cfg.linearizable_reads || (nfl & gfork_wire::WIRE_FLAG_EXT) != 0) { break; }
            let nkl = binary::u32le(buf, kv_end + 8) as i64;
            let nvl = binary::u32le(buf, kv_end + 12) as i64;
            let nesz = if (nfl & gfork_wire::WIRE_FLAG_EXT) != 0 { gfork_wire::EXT_HDR_BYTES } else { 0 };
            if nkl > gfork_wire::MAX_WIRE_KEY || nvl > gfork_wire::MAX_WIRE_VAL { break; }
            let ntot = gfork_wire::REQ_HDR_BYTES + nesz + nkl + nvl;
            if buf.len - kv_end < ntot { break; }
            kv_end += ntot;
        }
        wsc.multi_tenant = cfg.multi_tenant;
        wsc.bound_tenant_id = slot_bound_tenant;
        wsc.is_peer = slot_is_peer;
        let c, q = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, buf[pos..kv_end], tx, wsc);
        pos += c;
        if q || c == 0 { return pos, q; }
    }
    return pos, false;
}

fn close_node_slot(ring: i64, pubsub: gfork_wire::PubSubHub&, sl: i64, g: i64,
                   slot_tls: u64[:], slot_tls_hs: bool[:], slot_gen: i64[:], slot_closing: bool[:],
                   rem_off: i64[:], rem_len: i64[:], rem_live: i64&,
                   active_conns: i64&, handled: i64&, do_submit_close: bool) {
    gfork_wire::pubsub_remove_slot(pubsub, sl, g);
    clear_slot_rem(sl, rem_off, rem_len, rem_live);
    if slot_tls[sl] != 0 {
        tls_crypto::raw_conn_free(slot_tls[sl]);
        slot_tls[sl] = 0;
    }
    slot_tls_hs[sl] = false;
    slot_gen[sl] = -1;
    slot_closing[sl] = false;
    active_conns = max(0, active_conns - 1);
    handled += 1;
    if do_submit_close { io_ring::submit_close(ring, sl, g); }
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
                 dev: D&, s: sim::Sim&, cfg: const NodeConfig&, peer_hosts: const csr::CsrBytes&,
                 admit_pol: const cert_admit::CertAdmitPolicy&, admit_on: bool,
                 rep: gfork_vsr::VsrReplica&, mlog: merkle_log::MerkleLog&,
                 sec_mlog: merkle_log::MerkleLog&,
                 vnet: gfork_vsr::VsrNet&, tr: trace_ir::TraceLog&,
                 lr: learner::WalLearner&, vsr_enabled: bool,
                 reloader: tls_crypto::TlsCertReloader&, has_reloader: bool, tls_ctx_h: u64 = 0) {
    let max_conns = cfg.max_conns;
    var cur_tls_ctx: u64 = if has_reloader { reloader.ctx_h } else { tls_ctx_h };
    var kinds: i64[>..] = [];
    var slots: i64[>..] = [];
    var gens:  i64[>..] = [];
    var aux:   i64[>..] = [];
    var lens:  i64[>..] = [];
    var tx:    u8[>..]  = [];
    var tx_tls: u8[>..] = [];
    var tls_plain: u8[>..] = [];
    var scratch: u8[>..] = [];
    // Flat partial-frame remainder slab indexed per slot (0 copy on full-frame fast path,
    // watermark-compacted so 1 slow client cannot grow `rem_slab` unboundedly).
    var rem_slab: u8[>..] = [];
    var rem_off:  i64[NODE_MAX_SLOTS] = [0; NODE_MAX_SLOTS];
    var rem_len:  i64[NODE_MAX_SLOTS] = [0; NODE_MAX_SLOTS];
    var slot_gen:           i64[NODE_MAX_SLOTS]  = [-1; NODE_MAX_SLOTS];
    var slot_closing:       bool[NODE_MAX_SLOTS] = [false; NODE_MAX_SLOTS];
    var slot_authed:        bool[NODE_MAX_SLOTS] = [false; NODE_MAX_SLOTS];
    var slot_is_peer:       bool[NODE_MAX_SLOTS] = [false; NODE_MAX_SLOTS];
    var slot_peer_id:       i64[NODE_MAX_SLOTS]  = [-1; NODE_MAX_SLOTS];
    var slot_peer_admitted: bool[NODE_MAX_SLOTS] = [false; NODE_MAX_SLOTS];
    var slot_bound_tenant:  u64[NODE_MAX_SLOTS]  = [0; NODE_MAX_SLOTS];
    var slot_resp_ver:      i64[NODE_MAX_SLOTS]  = [2; NODE_MAX_SLOTS];
    var slot_last_ns:       i64[NODE_MAX_SLOTS]  = [0; NODE_MAX_SLOTS];
    var slot_tls:           u64[NODE_MAX_SLOTS]  = [0; NODE_MAX_SLOTS];
    var slot_tls_hs:        bool[NODE_MAX_SLOTS] = [false; NODE_MAX_SLOTS];
    defer {
        for sl in 0..NODE_MAX_SLOTS {
            if slot_tls[sl] != 0 { tls_crypto::raw_conn_free(slot_tls[sl]); slot_tls[sl] = 0; }
        }
    }
    var pubsub = gfork_wire::PubSubHub {};
    var wsc = gfork_wire::WireScratch {};
    if cfg.ed25519_key.len > 0 {
        // P1-10: Fail-closed explicit `--ed25519-key` loader (accepts 64B raw sk||pk OR 128-char hex) + secure_zero!
        var kraw: u8[>..] = [];
        defer secure_zero(kraw[..]);
        let r_ok = read_file(cfg.ed25519_key[..], kraw);
        var loaded_k = false;
        if r_ok {
            if kraw.len == 64 {
                copy_from(wsc.immu_ed_sk[..], kraw[0..32]);
                copy_from(wsc.immu_ed_pk[..], kraw[32..64]);
                wsc.has_immu_key = true;
                loaded_k = true;
            } else {
                var hlen = kraw.len;
                while hlen > 0 && (kraw[hlen - 1] == '\n' || kraw[hlen - 1] == '\r' || kraw[hlen - 1] == ' ') { hlen -= 1; }
                if hlen == 128 {
                    var dec_ok = true;
                    var kb64: u8[64] = [0; 64];
                    defer secure_zero(kb64[..]);
                    for hi in 0..64 {
                        let c0 = kraw[hi * 2];
                        let c1 = kraw[hi * 2 + 1];
                        let n0: i64 = if c0 >= '0' && c0 <= '9' { c0 - '0' }
                                      else if c0 >= 'a' && c0 <= 'f' { c0 - 'a' + 10 }
                                      else if c0 >= 'A' && c0 <= 'F' { c0 - 'A' + 10 } else { -1 };
                        let n1: i64 = if c1 >= '0' && c1 <= '9' { c1 - '0' }
                                      else if c1 >= 'a' && c1 <= 'f' { c1 - 'a' + 10 }
                                      else if c1 >= 'A' && c1 <= 'F' { c1 - 'A' + 10 } else { -1 };
                        if n0 < 0 || n1 < 0 { dec_ok = false; break; }
                        kb64[hi] = ((n0 << 4) | n1) as! u8;
                    }
                    if dec_ok {
                        copy_from(wsc.immu_ed_sk[..], kb64[0..32]);
                        copy_from(wsc.immu_ed_pk[..], kb64[32..64]);
                        wsc.has_immu_key = true;
                        loaded_k = true;
                    }
                }
            }
        }
        req(loaded_k, "gfork_node: invalid --ed25519-key (expected 64B raw or 128-hex sk||pk)");
    } else if cfg.tamper_evident {
        var kpr: u8[>..] = []; var kpu: u8[>..] = [];
        defer secure_zero(kpr[..]);
        if tls_crypto::keygen_ed25519(kpr, kpu) == 1 && kpr.len == 32 && kpu.len == 32 {
            copy_from(wsc.immu_ed_sk[..], kpr[0..32]);
            copy_from(wsc.immu_ed_pk[..], kpu[0..32]);
            wsc.has_immu_key = true;
        }
    }
    var rsc = gfork_wire::RespScratch {};
    var rope = ilp::DbrRope {};
    var rem_live: i64 = 0;
    var handled:  i64 = 0;
    var active_conns: i64 = 0;
    var pp = PeerPool {};
    peer_pool_init(pp, cfg);
    defer peer_pool_close(pp);
    let max_active = if cfg.max_active_conns > 0 && cfg.max_active_conns <= NODE_MAX_SLOTS { cfg.max_active_conns } else { NODE_MAX_SLOTS };
    let idle_ns = if cfg.idle_timeout_ms > 0 { cfg.idle_timeout_ms * time::NS_PER_MS } else { 0 };
    var last_sweep_ns = clock_ns();
    var last_reload_ns = last_sweep_ns;
    var pending_sync_peer: i64 = -1;
    var defer_flush = false;

    while (max_conns == 0 || handled < max_conns) && signal_fired() == 0 {
        let run_sync_peer = pending_sync_peer;
        pending_sync_peer = -1;
        let run_flush = defer_flush;
        defer_flush = false;
        let wait_ms = if run_sync_peer >= 0 || run_flush { 0 } else { 50 };
        let n = io_ring::wait(ring, kinds, slots, gens, aux, lens, wait_ms);
        if n < 0 { break; }
        let now_ns = clock_ns();
        let _ = gfork_kv::kv_tick_async_wal(kv, core, dev, s, now_ns);
        ilp::dbr_publish_permille(rope, gfork_core::wal_pressure_permille(core));
        var did_tx = false;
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
                if slot_tls[sl] != 0 { tls_crypto::raw_conn_free(slot_tls[sl]); slot_tls[sl] = 0; }
                slot_tls_hs[sl] = false;
                if cur_tls_ctx != 0 {
                    slot_tls[sl] = tls_crypto::raw_conn_new(cur_tls_ctx, 1, "", "");
                    if slot_tls[sl] == 0 {
                        io_ring::submit_close(ring, sl, g);
                        continue;
                    }
                }
                slot_gen[sl] = g;
                slot_closing[sl] = false;
                slot_authed[sl] = cfg.auth_token.len == 0;
                slot_is_peer[sl] = false;
                slot_peer_id[sl] = -1;
                slot_peer_admitted[sl] = !admit_on;
                slot_bound_tenant[sl] = 0;
                slot_resp_ver[sl] = 2;
                slot_last_ns[sl] = now_ns;
                active_conns += 1;
                if !io_ring::submit_recv(ring, sl, g) {
                    close_node_slot(ring, pubsub, sl, g, slot_tls[..], slot_tls_hs[..], slot_gen[..], slot_closing[..],
                                    rem_off[..], rem_len[..], rem_live, active_conns, handled, true);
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
                tx_tls.clear();
                var quit = false;
                var over_limit = false;
                var sa = slot_authed[sl];
                var sp = slot_is_peer[sl];
                var spid = slot_peer_id[sl];
                var sadm = slot_peer_admitted[sl];
                var sbtn = slot_bound_tenant[sl];
                var srv = slot_resp_ver[sl];
                var need_sync: i64 = -1;
                // Wall-clock milliseconds (`time_ns() / NS_PER_MS`) so durable `SET EX`/`EXPIRE` survive restarts!
                let now_ms = time_ns() / time::NS_PER_MS;
                if slot_tls[sl] != 0 {
                    let th = slot_tls[sl];
                    tls_plain.clear();
                    var feed_ok = true;
                    io_ring::with_rx_slice(lease) { v =>
                        if tls_crypto::raw_feed_net(th, v) < 0 { feed_ok = false; }
                    };
                    io_ring::release(lease);
                    if !feed_ok { quit = true; }
                    if !quit && !slot_tls_hs[sl] {
                        let hs = tls_crypto::raw_handshake(th);
                        let _ = tls_crypto::raw_drain_net(th, tx_tls);
                        if hs < 0 { quit = true; }
                        else if hs == 1 {
                            slot_tls_hs[sl] = true;
                            // `53B-SEC-CLUSTER` (CLU-02/CLU-03/POL-05): Bind mTLS peer identity & multi-tenant SPIFFE domain!
                            if cfg.tls_ca.len > 0 {
                                var sp_uri: u8[>..] = [];
                                if tls_crypto::raw_conn_peer_spiffe_uri(th, sp_uri) {
                                    let pid = parse_spiffe_peer_id(sp_uri[..], cfg.peer_spiffe_prefix[..]);
                                    if pid >= 0 {
                                        let valid_peer_id = pid < rep.n_replicas && pid != cfg.node_id;
                                        var pin_ok = valid_peer_id;
                                        if pin_ok && cfg.peer_pin_set[pid] {
                                            var psha: u8[>..] = [];
                                            pin_ok = tls_crypto::raw_conn_peer_cert_sha256(th, psha) == 1 &&
                                                     psha.len == 32 && crypto::ct_eq(psha[..], cfg.peer_pins[pid][..]);
                                        }
                                        if pin_ok {
                                            sp = true;
                                            spid = pid;
                                            sa = true;
                                        } else {
                                            record_sec_audit(sec_mlog, merkle_log::SecAuditKind.AuthFail,
                                                             pid as! u64, 0, 109, now_ms / 1000);
                                            quit = true;
                                        }
                                    } else if cfg.multi_tenant {
                                        let tid = spiffe_trust_domain_tenant(sp_uri[..]);
                                        if tid != 0 {
                                            sbtn = tid;
                                        } else {
                                            record_sec_audit(sec_mlog, merkle_log::SecAuditKind.AuthFail,
                                                             0, 0, 111, now_ms / 1000);
                                            quit = true;
                                        }
                                    }
                                } else if cfg.multi_tenant {
                                    // Fail closed: multi-tenant mTLS clients MUST carry a verified SPIFFE URI!
                                    record_sec_audit(sec_mlog, merkle_log::SecAuditKind.AuthFail,
                                                     0, 0, 112, now_ms / 1000);
                                    quit = true;
                                }
                            }
                        }
                    }
                    if slot_tls_hs[sl] && !quit {
                        while true {
                            let rn = tls_crypto::raw_read_app(th, tls_plain, 16384);
                            if rn > 0 {
                                if tls_plain.len > gfork_wire::MAX_RX_BUF { over_limit = true; break; }
                                continue;
                            }
                            let _ = tls_crypto::raw_drain_net(th, tx_tls);
                            if rn != -2 { quit = true; }
                            break;
                        }
                        if !over_limit && (tls_plain.len > 0 || rem_len[sl] > 0) {
                            scratch.clear();
                            if rem_len[sl] > 0 {
                                let ro = rem_off[sl]; let rl = rem_len[sl];
                                scratch.append(rem_slab[ro..ro + rl]);
                                clear_slot_rem(sl, rem_off[..], rem_len[..], rem_live);
                            }
                            scratch.append(tls_plain[..]);
                            if scratch.len > gfork_wire::MAX_RX_BUF {
                                over_limit = true;
                            } else {
                                let c, q = dispatch_node_frame(ring, pubsub, sl, g, slot_tls[..], slot_tls_hs[..],
                                                               pp, cfg, peer_hosts, admit_pol, admit_on,
                                                               kv, core, dev, s, rep, mlog, sec_mlog, vnet, tr, lr, vsr_enabled,
                                                               cfg.auth_token[..], sa, sp, spid, sadm, sbtn, srv,
                                                               now_ms, active_conns, need_sync, wsc, rsc, rope, scratch[..], tx);
                                if q { quit = true; }
                                if !quit && c < scratch.len {
                                    save_slot_rem(sl, scratch[c..], rem_slab, rem_off[..], rem_len[..], rem_live);
                                }
                                if tx.len > 0 {
                                    if !tls_write_all_and_drain(th, tx[..], tx_tls) { quit = true; }
                                }
                            }
                        }
                    }
                    tx.clear();
                    tx.append(tx_tls[..]);
                } else if rem_len[sl] == 0 {
                    // Zero-copy fast path: dispatch directly over the kernel RX buffer slice!
                    io_ring::with_rx_slice(lease) { v =>
                        if v.len > gfork_wire::MAX_RX_BUF {
                            over_limit = true;
                        } else {
                            let c, q = dispatch_node_frame(ring, pubsub, sl, g, slot_tls[..], slot_tls_hs[..],
                                                           pp, cfg, peer_hosts, admit_pol, admit_on,
                                                           kv, core, dev, s, rep, mlog, sec_mlog, vnet, tr, lr, vsr_enabled,
                                                           cfg.auth_token[..], sa, sp, spid, sadm, sbtn, srv,
                                                           now_ms, active_conns, need_sync, wsc, rsc, rope, v, tx);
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
                        let c, q = dispatch_node_frame(ring, pubsub, sl, g, slot_tls[..], slot_tls_hs[..],
                                                       pp, cfg, peer_hosts, admit_pol, admit_on,
                                                       kv, core, dev, s, rep, mlog, sec_mlog, vnet, tr, lr, vsr_enabled,
                                                       cfg.auth_token[..], sa, sp, spid, sadm, sbtn, srv,
                                                       now_ms, active_conns, need_sync, wsc, rsc, rope, scratch[..], tx);
                        quit = q;
                        if !quit && c < scratch.len {
                            save_slot_rem(sl, scratch[c..], rem_slab, rem_off[..], rem_len[..], rem_live);
                        }
                    }
                }
                if need_sync >= 0 && vsr_enabled {
                    pending_sync_peer = need_sync;
                }
                slot_authed[sl] = sa;
                slot_is_peer[sl] = sp;
                slot_peer_id[sl] = spid;
                slot_peer_admitted[sl] = sadm;
                slot_bound_tenant[sl] = sbtn;
                slot_resp_ver[sl] = srv;
                compact_rem_slab(rem_slab, scratch, rem_off[..], rem_len[..], rem_live);
                if over_limit {
                    close_node_slot(ring, pubsub, sl, g, slot_tls[..], slot_tls_hs[..], slot_gen[..], slot_closing[..],
                                    rem_off[..], rem_len[..], rem_live, active_conns, handled, true);
                } else if quit {
                    if tx.len > 0 && tx.len <= gfork_wire::MAX_RX_BUF {
                        gfork_wire::pubsub_remove_slot(pubsub, sl, g);
                        clear_slot_rem(sl, rem_off[..], rem_len[..], rem_live);
                        if slot_tls[sl] != 0 { tls_crypto::raw_conn_free(slot_tls[sl]); slot_tls[sl] = 0; }
                        slot_tls_hs[sl] = false;
                        slot_closing[sl] = true;
                        did_tx = true;
                        if !io_ring::submit_send_close(ring, sl, g, tx[..]) {
                            close_node_slot(ring, pubsub, sl, g, slot_tls[..], slot_tls_hs[..], slot_gen[..], slot_closing[..],
                                            rem_off[..], rem_len[..], rem_live, active_conns, handled, true);
                        }
                    } else {
                        close_node_slot(ring, pubsub, sl, g, slot_tls[..], slot_tls_hs[..], slot_gen[..], slot_closing[..],
                                        rem_off[..], rem_len[..], rem_live, active_conns, handled, true);
                    }
                } else if tx.len > 0 {
                    did_tx = true;
                    if !io_ring::submit_send_recv(ring, sl, g, tx[..]) {
                        close_node_slot(ring, pubsub, sl, g, slot_tls[..], slot_tls_hs[..], slot_gen[..], slot_closing[..],
                                        rem_off[..], rem_len[..], rem_live, active_conns, handled, true);
                    }
                } else {
                    if !io_ring::submit_recv(ring, sl, g) {
                        close_node_slot(ring, pubsub, sl, g, slot_tls[..], slot_tls_hs[..], slot_gen[..], slot_closing[..],
                                        rem_off[..], rem_len[..], rem_live, active_conns, handled, true);
                    }
                }
            } else if k == io_ring::EV_CLOSE {
                if slot_gen[sl] == g {
                    close_node_slot(ring, pubsub, sl, g, slot_tls[..], slot_tls_hs[..], slot_gen[..], slot_closing[..],
                                    rem_off[..], rem_len[..], rem_live, active_conns, handled, false);
                    compact_rem_slab(rem_slab, scratch, rem_off[..], rem_len[..], rem_live);
                }
            }
        }
        // Periodic VSR sync, heartbeat/view-change tick, and outbound peer flush.
        // Defer sync & first-round outbound flush by 1 zero-ms `io_ring::wait` whenever we just queued `tx` SQEs
        // so Linux `io_uring` flushes our `OP_VSR_MSG` reply to the peer BEFORE any blocking outbound peer RPC!
        if vsr_enabled {
            if run_sync_peer >= 0 {
                let _ = peer_sync_from_peer(pp, cfg, peer_hosts, run_sync_peer, kv, rep, core, dev, mlog, vnet, s, tr);
            }
            gfork_vsr::tick_monotonic_mono_durable(rep, core, dev, time::mono_from_ns(now_ns), vnet, s, tr);
            if vnet.queue.len > 0 {
                if did_tx && !run_flush {
                    defer_flush = true;
                } else {
                    peer_pool_flush(pp, cfg, peer_hosts, kv, rep, core, dev, mlog, sec_mlog, vnet, s, tr);
                }
            }
        }
        // Periodic hot TLS cert reload (1 Hz mtime + POSIX SIGHUP): rotates BOTH listener & outbound `PeerPool.tls_ctx`!
        if has_reloader && now_ns - last_reload_ns >= 1000 * time::NS_PER_MS {
            last_reload_ns = now_ns;
            if tls_crypto::tls_reloader_poll(reloader) {
                cur_tls_ctx = reloader.ctx_h;
                peer_pool_reload_tls(pp, cfg);
                let rc_u32 = clamp(reloader.reload_count, 0, 0x7FFFFFFF) as! u32;
                let aid: u64 = if cfg.node_id >= 0 { cfg.node_id as! u64 } else { 0 };
                record_sec_audit(sec_mlog, merkle_log::SecAuditKind.KeyRotate,
                                 aid, 0, rc_u32, time_ns() / time::NS_PER_SEC);
            }
        }
        // Periodic idle-connection sweep (`--idle-timeout-ms`, also reclaims stalled half-open closing slots).
        if idle_ns > 0 && now_ns - last_sweep_ns >= 1000 * time::NS_PER_MS {
            last_sweep_ns = now_ns;
            for sl in 0..NODE_MAX_SLOTS {
                if slot_gen[sl] >= 0 && (now_ns - slot_last_ns[sl]) >= idle_ns {
                    let g = slot_gen[sl];
                    close_node_slot(ring, pubsub, sl, g, slot_tls[..], slot_tls_hs[..], slot_gen[..], slot_closing[..],
                                    rem_off[..], rem_len[..], rem_live, active_conns, handled, true);
                }
            }
        }
    }
}

fn main() {
    var cfg = NodeConfig {};
    var peer_hosts = csr::CsrBytes {};
    cfg.host.append("127.0.0.1");
    cfg.dir.append(".");
    cfg.durability.append("quorum");
    cfg.peer_spiffe_prefix.append("spiffe://gfork.cluster/node/");
    let av = args();
    parse_node_args(cfg, peer_hosts, av[..]);
    defer { secure_zero(cfg.auth_token[..]); secure_zero(cfg.peer_token[..]); }
    let tls_enabled = cfg.tls_cert.len > 0 || cfg.tls_key.len > 0 || cfg.tls_ca.len > 0;
    req(!(cfg.unix_path.len > 0 && tls_enabled), "gfork_node: --unix cannot be combined with TLS flags");
    if cfg.self_bin.len > 0 {
        req(file_exists(cfg.self_bin[..]), "gfork_node: --self-bin file does not exist");
    }
    // `53B-SEC-CLUSTER` (CLU-03): Fail closed when binding non-loopback `--host` without BOTH TLS & auth!
    if cfg.unix_path.len == 0 && !is_loopback_host(cfg.host[..]) && !cfg.allow_insecure_bind {
        let has_auth = cfg.auth_token.len > 0 || cfg.tls_ca.len > 0;
        if !tls_enabled || !has_auth {
            eprint("gfork_node: refusing non-loopback bind (", cfg.host[..],
                   ") without TLS + auth (set --tls-cert/--tls-key + GFORK_AUTH_TOKEN/--auth-token-file/--tls-ca, or --allow-insecure-bind)\n");
            exit(2);
        }
    }
    var tls_reloader = tls_crypto::TlsCertReloader {};
    var tls_ctx_h: u64 = 0;
    if tls_enabled {
        req(cfg.tls_cert.len > 0 && cfg.tls_key.len > 0, "gfork_node: --tls-cert and --tls-key are both required for TLS");
        req(tls_crypto::tls_reloader_init(tls_reloader, cfg.tls_cert[..], cfg.tls_key[..], cfg.tls_ca[..], false),
            "gfork_node: failed to initialize TLS 1.3 server context");
        tls_ctx_h = tls_reloader.ctx_h;
    }
    defer { if tls_enabled { tls_crypto::tls_reloader_close(tls_reloader); } }
    var admit_pol = cert_admit::CertAdmitPolicy { require_signature: true, .. };
    let admit_on = cfg.admit_pub_key.len > 0;
    if admit_on {
        req(read_file(cfg.admit_pub_key[..], admit_pol.trusted_pub_pem), "gfork_node: failed to read --admit-pub-key");
        if cfg.admit_spec_lock.len > 0 { admit_pol.expected_spec_lock.append(cfg.admit_spec_lock[..]); }
    }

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
        tamper_evident:   cfg.tamper_evident,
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
    merkle_log::init_log(mlog);
    var sec_mlog = merkle_log::MerkleLog {};
    merkle_log::init_log(sec_mlog);
    var vnet = gfork_vsr::VsrNet {};
    gfork_vsr::net_init(vnet, n_replicas);
    var tr = trace_ir::TraceLog { enabled: false };
    var lr = learner::WalLearner {};
    learner::learner_init(lr, cfg.node_id);
    if vsr_enabled {
        let ok_vr = if use_disk {
            gfork_vsr::vsr_recover(rep, core, dev, s, cfg.node_id, n_replicas, 2, cfg.tamper_evident, cfg.is_witness, cfg.witness_mask, time::mono_from_ns(clock_ns()))
        } else {
            gfork_vsr::replica_init_durable(rep, cfg.node_id, n_replicas, 2, cfg.tamper_evident, cfg.is_witness, cfg.witness_mask, time::mono_from_ns(clock_ns()));
            true
        };
        req(ok_vr, "gfork_node: vsr_recover failed");
        rep.defer_apply = true;
        // Stage 53B (P0-10): Replay already-applied `<= applied_no` durable `_vsr/op/*` entries into BOTH `kv` & `core`,
        // then apply any committed tail `[applied_no + 1 .. commit_no]` cleanly via `apply_vsr_committed_to_kv`!
        replay_vsr_applied_to_kv_mem(rep, kv, core);
        let ok_tail = if use_disk {
            apply_vsr_committed_to_kv(rep, kv, core, dev, mlog, s)
        } else {
            apply_vsr_committed_to_kv(rep, kv, core, sdev, mlog, s)
        };
        req(ok_tail, "gfork_node: vsr boot apply tail failed");
        // Stagger per-replica view-change timeout by node_id to avoid simultaneous lockstep SVC collisions.
        rep.view_change_timeout_ms = 500 + cfg.node_id * 60;
    }

    if cfg.unix_path.len > 0 {
        // Sequential local AF_UNIX server loop (v1 sidecar transport; bounded RX, wall-clock TTL, signal-aware).
        let ulisten, uok = tcp::listen_unix(cfg.unix_path[..]);
        req(uok, "gfork_node: tcp::listen_unix failed");
        defer {
            let _ = tcp::close(ulisten);
            let _ = delete_file(cfg.unix_path[..]);
            if use_disk { storage_sim::direct_close(dev); }
        }
        print("READY unix=", cfg.unix_path[..], " lsn=", kv.global_lsn, " node=", cfg.node_id, "\n");
        flush_stdout();
        var pubsub = gfork_wire::PubSubHub {};
        var wsc = gfork_wire::WireScratch {};
        var rsc = gfork_wire::RespScratch {};
        let rope = ilp::DbrRope {};
        var pp = PeerPool {};
        var slot_tls: u64[1] = [0];
        var slot_tls_hs: bool[1] = [false];
        var rx: u8[>..] = [];
        var tx: u8[>..] = [];
        var accepted: i64 = 0;
        let recv_timeout_ms = if cfg.idle_timeout_ms > 0 { cfg.idle_timeout_ms } else { 30000 };
        while signal_fired() == 0 && (cfg.max_conns <= 0 || accepted < cfg.max_conns) {
            let cfd, cok = tcp::accept(ulisten, 500);
            if !cok { continue; }
            accepted += 1;
            var authed = cfg.auth_token.len == 0;
            var is_peer = false;
            var peer_id: i64 = -1;
            var peer_admitted = !admit_on;
            var bound_tenant: u64 = 0;
            var resp_ver: i64 = 2;
            rx.clear();
            while signal_fired() == 0 {
                let nr = tcp::recv(cfd, rx, recv_timeout_ms);
                if nr <= 0 || rx.len > gfork_wire::MAX_RX_BUF { break; }
                tx.clear();
                var need_sync: i64 = -1;
                let now_ms = time_ns() / time::NS_PER_MS;
                var cons: i64 = 0;
                var quit = false;
                if use_disk {
                    let c, q = dispatch_node_frame(0, pubsub, 0, 0, slot_tls[..], slot_tls_hs[..], pp, cfg, peer_hosts,
                                                   admit_pol, admit_on,
                                                   kv, core, dev, s, rep, mlog, sec_mlog, vnet, tr, lr, false,
                                                   cfg.auth_token[..], authed, is_peer, peer_id, peer_admitted, bound_tenant,
                                                   resp_ver, now_ms, 1, need_sync, wsc, rsc, rope, rx[..], tx);
                    cons = c;
                    quit = q;
                } else {
                    let c, q = dispatch_node_frame(0, pubsub, 0, 0, slot_tls[..], slot_tls_hs[..], pp, cfg, peer_hosts,
                                                   admit_pol, admit_on,
                                                   kv, core, sdev, s, rep, mlog, sec_mlog, vnet, tr, lr, false,
                                                   cfg.auth_token[..], authed, is_peer, peer_id, peer_admitted, bound_tenant,
                                                   resp_ver, now_ms, 1, need_sync, wsc, rsc, rope, rx[..], tx);
                    cons = c;
                    quit = q;
                }
                if tx.len > 0 {
                    if !tcp::send(cfd, tx[..], 5000) { break; }
                }
                if cons >= rx.len {
                    rx.clear();
                } else if cons > 0 {
                    let rem = rx.len - cons;
                    for k in 0..rem { rx[k] = rx[cons + k]; }
                    rx.resize(rem, 0);
                }
                if quit { break; }
            }
            let _ = tcp::close(cfd);
        }
        return;
    }

    let rx_bufs = if TARGET_OS == "windows" { 1024 } else { 512 };
    let ring = io_ring::ring_new(NODE_MAX_SLOTS, rx_bufs, 8192);
    req(ring > 0, "gfork_node: io_ring::ring_new failed");
    defer io_ring::ring_free(ring);
    let _ = io_ring::set_tx_cap(ring, gfork_wire::MAX_RX_BUF);
    let multi_workers = cfg.workers > 1 && !vsr_enabled && !use_disk && tls_ctx_h == 0;
    let lfd = io_ring::listen(ring, cfg.host[..], cfg.port, multi_workers);
    let bound_port = io_ring::local_port(ring);
    req(lfd >= 0 && bound_port > 0, "gfork_node: io_ring::listen failed");

    // CP-147b share-nothing `SO_REUSEPORT` multi-worker mode for volatile benchmarks.
    var worker_ids: i64[>..] = [];
    if multi_workers {
        let _ = pin_thread(0);
        for wi in 1..cfg.workers {
            let wid = thread_spawn(share_nothing_worker, wi, bound_port, cfg.host[..], cfg.auth_token[..],
                                   cfg.peer_token[..], cfg.admit_pub_key[..], cfg.admit_spec_lock[..],
                                   cfg.multi_tenant, cfg.shards, cfg.ordered, cfg.max_conns, cfg.max_active_conns,
                                   cfg.idle_timeout_ms, cfg.max_memory_bytes);
            worker_ids.push(wid);
        }
    }
    print("READY port=", bound_port, " lsn=", kv.global_lsn, " node=", cfg.node_id,
          " peers=", cfg.peer_ports.len, " workers=", if multi_workers { cfg.workers } else { 1 },
          if cfg.tamper_evident { " tamper_evident=1" } else { "" },
          " numa=", numa_node(), "\n");
    flush_stdout();

    if use_disk {
        serve_loop(ring, kv, core, dev, s, cfg, peer_hosts, admit_pol, admit_on, rep, mlog, sec_mlog, vnet, tr, lr, vsr_enabled, tls_reloader, tls_enabled, tls_ctx_h);
        storage_sim::direct_close(dev);
    } else {
        serve_loop(ring, kv, core, sdev, s, cfg, peer_hosts, admit_pol, admit_on, rep, mlog, sec_mlog, vnet, tr, lr, vsr_enabled, tls_reloader, tls_enabled, tls_ctx_h);
    }
    for wid in worker_ids { thread_wait(wid); }
}

thread_fn share_nothing_worker(wid: i64, port: i64, host: u8[], auth_token: u8[],
                               peer_token: u8[], admit_pub_key: u8[], admit_spec_lock: u8[],
                               multi_tenant: bool, shards: i64, ordered: bool,
                               max_conns: i64, max_active_conns: i64, idle_timeout_ms: i64, max_memory_bytes: i64) {
    let _ = pin_thread(wid);
    var cfg = NodeConfig {
        port:             port,
        shards:           shards,
        workers:          2,
        ordered:          ordered,
        multi_tenant:     multi_tenant,
        max_conns:        max_conns,
        max_active_conns: max_active_conns,
        idle_timeout_ms:  idle_timeout_ms,
        max_memory_bytes: max_memory_bytes,
        node_id:          wid,
    };
    cfg.host.append(host[..]);
    cfg.auth_token.append(auth_token[..]);
    cfg.peer_token.append(peer_token[..]);
    cfg.admit_pub_key.append(admit_pub_key[..]);
    cfg.admit_spec_lock.append(admit_spec_lock[..]);
    cfg.durability.append("volatile");
    defer { secure_zero(cfg.auth_token[..]); secure_zero(cfg.peer_token[..]); }
    var admit_pol = cert_admit::CertAdmitPolicy { require_signature: true, .. };
    let admit_on = cfg.admit_pub_key.len > 0;
    if admit_on {
        if !read_file(cfg.admit_pub_key[..], admit_pol.trusted_pub_pem) { return; }
        if cfg.admit_spec_lock.len > 0 { admit_pol.expected_spec_lock.append(cfg.admit_spec_lock[..]); }
    }
    var peer_hosts = csr::CsrBytes {};
    let kcfg = gfork_kv::KvConfig {
        n_shards:         shards,
        durability:       gfork_kv::Durability.Volatile,
        ordered:          ordered,
        tamper_evident:   false,
        wal_zone_bytes:   DEFAULT_WAL_BYTES,
        disk_cap_bytes:   DEFAULT_DISK_BYTES,
        max_memory_bytes: max_memory_bytes,
    };
    var s = sim::Sim {};
    sim::init_seed(s, (1 + wid) as! u64, 10000);
    var kv = gfork_kv::GforkKV {};
    var core = gfork_core::GforkCore {};
    var sdev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(sdev, 65536);
    if !gfork_kv::kv_open_sim(kv, core, sdev, s, kcfg) { return; }
    var rep = gfork_vsr::VsrReplica {};
    var mlog = merkle_log::MerkleLog {};
    merkle_log::init_log(mlog);
    var sec_mlog = merkle_log::MerkleLog {};
    merkle_log::init_log(sec_mlog);
    var vnet = gfork_vsr::VsrNet {};
    gfork_vsr::net_init(vnet, 3);
    var tr = trace_ir::TraceLog { enabled: false };
    var lr = learner::WalLearner {};
    learner::learner_init(lr, wid);
    let rx_bufs = if TARGET_OS == "windows" { 512 } else { 256 };
    let ring = io_ring::ring_new(NODE_MAX_SLOTS, rx_bufs, 8192);
    if ring <= 0 { return; }
    defer io_ring::ring_free(ring);
    let _ = io_ring::set_tx_cap(ring, gfork_wire::MAX_RX_BUF);
    if io_ring::listen(ring, cfg.host[..], port, true) < 0 { return; }
    var dummy_rel = tls_crypto::TlsCertReloader {};
    serve_loop(ring, kv, core, sdev, s, cfg, peer_hosts, admit_pol, admit_on, rep, mlog, sec_mlog, vnet, tr, lr, false, dummy_rel, false, 0);
}
