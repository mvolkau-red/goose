// Stage 37A-3: Thin Pure-Goose PostgreSQL v3 Wire Protocol Client (`stdlib/pgwire.goose`).
// - RFC 5802 / RFC 7677 SCRAM-SHA-256 authentication with constant-time `crypto::ct_eq` server
//   signature verification, SIMD constant-time-alphabet `stdlib/base64.goose`, and secret zeroization.
// - Simple Query (`Q`) & Parameterized Extended Query (`Parse`/`Bind`/`Describe`/`Execute`/`Sync`)
//   for zero-SQL-injection CDC sink upserts (`cdc_upsert_kv`).
// - Fail-closed framing: single monotonic deadline, embedded-NUL rejection, cleartext downgrade
//   blocked by default (`allow_cleartext = false`), strict row/column bounds & result memory cap.
import std;
import base64;
import binary;
import crypto;
import tcp;

namespace pgwire;

const MAX_MSG_BYTES:    i64 = 16777216; // 16 MiB per wire message
const MAX_RESULT_BYTES: i64 = 67108864; // 64 MiB per query result set
const MAX_SCRAM_ITERS:  i64 = 200000;
const MAX_HANDSHAKE_MSGS: i64 = 64;
const PG_BIGINT_MAX:    u64 = 9223372036854775807;

// Stage 43B (`A1`): PostgreSQL TLS modes (`SSLRequest` 80877103).
const SSL_DISABLE:     i64 = 0;
const SSL_PREFER:      i64 = 1;
const SSL_REQUIRE:     i64 = 2;
const SSL_VERIFY_FULL: i64 = 3;
const SSL_REQUEST_CODE: u32 = 80877103;
const MAX_CDC_PIPE_BYTES: i64 = 24576; // <32 KiB per flush window avoids TCP send/recv deadlock!

// Zero-cost plaintext transport placeholder (`0` stdlib -> packages imports!).
// Pass `tls_crypto::TlsBio` to `*_with<T>` for live TLS 1.2/1.3 `SSLRequest` encryption!
struct NoTls {
    _unused: u8 = 0,
}

pure fn ::tls_is_real(t: const pgwire::NoTls&) -> bool { let _ = t._unused; return false; }
fn ::tls_start(t: pgwire::NoTls&, host: const u8[:], verify_peer: bool, ca_pem: const u8[:]) -> bool {
    let _ = t._unused; let _ = host.len; let _ = verify_peer; let _ = ca_pem.len;
    return false;
}
fn ::tls_handshake(t: pgwire::NoTls&) -> i32 { let _ = t._unused; return -1; }
fn ::tls_feed_net(t: pgwire::NoTls&, data: const u8[:]) -> i64 { let _ = t._unused; let _ = data.len; return -1; }
fn ::tls_drain_net(t: pgwire::NoTls&, out: u8[>..]&) -> i64 { let _ = t._unused; let _ = out.len; return 0; }
fn ::tls_write_app(t: pgwire::NoTls&, plain: const u8[:]) -> i64 { let _ = t._unused; let _ = plain.len; return -1; }
fn ::tls_read_app(t: pgwire::NoTls&, out: u8[>..]&, max_bytes: i64) -> i64 {
    let _ = t._unused; let _ = out.len; let _ = max_bytes;
    return -1;
}
fn ::tls_close(t: pgwire::NoTls&) { let _ = t._unused; }

pure fn has_nul(s: const u8[:]) -> bool {
    return find_byte(s, 0) >= 0;
}

// ---- PBKDF2-HMAC-SHA256 (32-byte DK, RFC 2898 / RFC 7677) ----

fn pbkdf2_hmac_sha256_32(password: const u8[:], salt: const u8[:], iters: i64) -> u8[32] {
    if iters < 1 { return [0; 32]; }
    var salt1: u8[>..] = [];
    salt1.append(salt);
    binary::write_u32be(salt1, 1);
    var u = crypto::hmac_sha256(password, salt1[..]);
    var out = u;
    for _ in 1..iters {
        u = crypto::hmac_sha256(password, u[..]);
        for j in 0..32 { out[j] ^= u[j]; }
    }
    secure_zero(u[..]);
    return out;
}

// ---- Connection, Config & Query Result ----

struct PgConfig {
    host:            u8[] = "127.0.0.1",
    port:            i64  = 5432,
    user:            u8[] = "postgres",
    password:        u8[] = "",
    database:        u8[] = "postgres",
    timeout_ms:      i64  = 10000,
    allow_cleartext: bool = false, // false = blocks MITM cleartext password downgrade!
    ssl_mode:        i64  = SSL_DISABLE,
    ca_pem:          u8[] = "",
}

root struct PgConn {
    sock:             i64     = -1,
    open:             bool    = false,
    tls_active:       bool    = false,
    timeout_ms:       i64     = 10000,
    max_result_bytes: i64     = MAX_RESULT_BYTES,
    rx:               u8[>..] = [],
    rx_pos:           i64     = 0,
    tls_rx_tmp:       u8[>..] = [],
    tls_tx_tmp:       u8[>..] = [],
    prepared_table:   u8[>..] = [],
    prepared_up:      bool    = false,
    prepared_del:     bool    = false,
    last_err:         u8[>..] = [],
}

struct PgCell {
    is_null: bool = false,
    off:     i64  = 0,
    len:     i64  = 0,
}

root struct QueryResult {
    ok:       bool         = false,
    ncols:    i64          = 0,
    nrows:    i64          = 0,
    col_off:  i64[>..]     = [],
    col_len:  i64[>..]     = [],
    cells:    PgCell[>..]  = [],
    arena:    u8[>..]      = [],
    cmd_tag:  u8[>..]      = [],
    err:      u8[>..]      = [],
}

fn reset_result(r: QueryResult&) {
    r.ok = false;
    r.ncols = 0;
    r.nrows = 0;
    r.col_off.clear();
    r.col_len.clear();
    r.cells.clear();
    r.arena.clear();
    r.cmd_tag.clear();
    r.err.clear();
}

fn set_err(c: PgConn&, msg: const u8[:]) -> bool {
    c.last_err.clear();
    c.last_err.append(msg);
    return false;
}

fn cell_text(r: const QueryResult&, row: i64, col: i64) -> const u8[:], bool {
    if row < 0 || row >= r.nrows || col < 0 || col >= r.ncols { return "", false; }
    let idx = row * r.ncols + col;
    if idx < 0 || idx >= r.cells.len { return "", false; }
    let cell = r.cells[idx];
    if cell.is_null { return "", false; }
    return r.arena[cell.off..cell.off + cell.len], true;
}

fn close_with<T>(c: PgConn&, tls: T&) {
    if c.tls_active {
        ::tls_close(tls);
    }
    if c.open && c.sock >= 0 {
        let _ = tcp::close(c.sock);
    }
    c.sock = -1;
    c.open = false;
    c.tls_active = false;
    c.rx.clear();
    c.rx_pos = 0;
    c.tls_rx_tmp.clear();
    c.tls_tx_tmp.clear();
    c.prepared_table.clear();
    c.prepared_up = false;
    c.prepared_del = false;
}

fn close(c: PgConn&) {
    var nt = NoTls {};
    close_with(c, nt);
}

fn flush_tls_out<T>(c: PgConn&, tls: T&) -> bool {
    loop {
        c.tls_tx_tmp.clear();
        let n = ::tls_drain_net(tls, c.tls_tx_tmp);
        if n < 0 { close_with(c, tls); return set_err(c, "pgwire: TLS drain error"); }
        if c.tls_tx_tmp.len == 0 { return true; }
        if !tcp::send(c.sock, c.tls_tx_tmp[..], c.timeout_ms) {
            close_with(c, tls);
            return set_err(c, "pgwire: TLS send failed");
        }
    }
    return true;
}

// Reads at least `n` decrypted/plaintext bytes under a single monotonic deadline (prevents Slowloris reset).
fn read_exact_with<T>(c: PgConn&, tls: T&, n: i64) -> bool {
    if !c.open || n < 0 { return false; }
    let deadline_ns = clock_ns() + (if c.timeout_ms > 0 { c.timeout_ms } else { 1000 }) * 1000000;
    while c.rx.len - c.rx_pos < n {
        if c.rx_pos > 0 && c.rx_pos == c.rx.len {
            c.rx.clear();
            c.rx_pos = 0;
        } else if c.rx_pos > 65536 {
            let rem_len = c.rx.len - c.rx_pos;
            move_from(c.rx[..rem_len], c.rx[c.rx_pos..]);
            c.rx.resize(rem_len, 0);
            c.rx_pos = 0;
        }
        if c.tls_active {
            // Drain any already-buffered TLS plaintext before touching the socket!
            // `tls_read_app` contract: >0 bytes read, 0 = clean EOF (close_notify), -2 = WANT_READ/WRITE, -1 = error.
            let got_app = ::tls_read_app(tls, c.rx, 16384);
            if got_app == -1 || got_app < -2 { close_with(c, tls); return set_err(c, "pgwire: TLS read error"); }
            if got_app == 0 { close_with(c, tls); return set_err(c, "pgwire: TLS peer closed"); }
            if c.rx.len - c.rx_pos >= n { return true; }
            if got_app > 0 { continue; }
            // `got_app == -2` (WANT_READ / WANT_WRITE): flush any pending TLS control records first.
            if !flush_tls_out(c, tls) { return false; }
            let rem_ns = deadline_ns - clock_ns();
            if rem_ns <= 0 { close_with(c, tls); return set_err(c, "pgwire: read timeout"); }
            var rem_ms = rem_ns / 1000000;
            if rem_ms < 1 { rem_ms = 1; }
            c.tls_rx_tmp.clear();
            let got = tcp::recv(c.sock, c.tls_rx_tmp, rem_ms);
            if got <= 0 {
                close_with(c, tls);
                return set_err(c, "pgwire: connection closed or read error");
            }
            if ::tls_feed_net(tls, c.tls_rx_tmp[..]) < 0 {
                close_with(c, tls);
                return set_err(c, "pgwire: TLS feed error");
            }
            if !flush_tls_out(c, tls) { return false; }
        } else {
            let rem_ns = deadline_ns - clock_ns();
            if rem_ns <= 0 { close_with(c, tls); return set_err(c, "pgwire: read timeout"); }
            var rem_ms = rem_ns / 1000000;
            if rem_ms < 1 { rem_ms = 1; }
            let got = tcp::recv(c.sock, c.rx, rem_ms);
            if got <= 0 {
                close_with(c, tls);
                return set_err(c, "pgwire: connection closed or read error");
            }
        }
    }
    return true;
}

fn read_exact(c: PgConn&, n: i64) -> bool {
    var nt = NoTls {};
    return read_exact_with(c, nt, n);
}

// Stage 43B: Zero-copy backend message reader returning `(tag, off_in_rx, plen, ok)` directly in `c.rx`!
fn read_msg_span_with<T>(c: PgConn&, tls: T&) -> u8, i64, i64, bool {
    if !read_exact_with(c, tls, 5) { return 0, 0, 0, false; }
    let tag = c.rx[c.rx_pos];
    let raw_len = binary::u32be(c.rx[..], c.rx_pos + 1);
    let mlen = raw_len as i64;
    if mlen < 4 || mlen > MAX_MSG_BYTES {
        close_with(c, tls);
        let _ = set_err(c, "pgwire: invalid message length");
        return 0, 0, 0, false;
    }
    c.rx_pos += 5;
    let plen = mlen - 4;
    if plen > 0 {
        if !read_exact_with(c, tls, plen) { return 0, 0, 0, false; }
    }
    let off = c.rx_pos;
    c.rx_pos += plen;
    return tag, off, plen, true;
}

// Reads one backend protocol message `(tag, payload)` (fails closed and closes conn on framing error).
fn read_msg_with<T>(c: PgConn&, tls: T&, payload_out: u8[>..]&) -> u8, bool {
    payload_out.clear();
    let tag, off, plen, ok = read_msg_span_with(c, tls);
    if !ok { return 0, false; }
    if plen > 0 { payload_out.append(c.rx[off..off + plen]); }
    return tag, true;
}

fn read_msg(c: PgConn&, payload_out: u8[>..]&) -> u8, bool {
    var nt = NoTls {};
    return read_msg_with(c, nt, payload_out);
}

fn parse_error_field(payload: const u8[:], out: u8[>..]&) {
    out.clear();
    var p: i64 = 0;
    while p < payload.len && payload[p] != 0 {
        let ftype = payload[p];
        p += 1;
        let start = p;
        while p < payload.len && payload[p] != 0 { p += 1; }
        if ftype == 'M' {
            out.append(payload[start..p]);
            return;
        }
        if p < payload.len { p += 1; }
    }
}

fn send_raw_with<T>(c: PgConn&, tls: T&, data: const u8[:]) -> bool {
    if !c.open { return false; }
    if !c.tls_active {
        if !tcp::send(c.sock, data, c.timeout_ms) {
            close_with(c, tls);
            return set_err(c, "pgwire: send failed");
        }
        return true;
    }
    let deadline_ns = clock_ns() + (if c.timeout_ms > 0 { c.timeout_ms } else { 1000 }) * 1000000;
    var off: i64 = 0;
    while off < data.len {
        let w = ::tls_write_app(tls, data[off..]);
        if w == -2 {
            if !flush_tls_out(c, tls) { return false; }
            let rem_ns = deadline_ns - clock_ns();
            if rem_ns <= 0 { close_with(c, tls); return set_err(c, "pgwire: TLS write timeout"); }
            var rem_ms = rem_ns / 1000000;
            if rem_ms < 1 { rem_ms = 1; }
            c.tls_rx_tmp.clear();
            let got = tcp::recv(c.sock, c.tls_rx_tmp, rem_ms);
            if got <= 0 { close_with(c, tls); return set_err(c, "pgwire: TLS write peer closed"); }
            if ::tls_feed_net(tls, c.tls_rx_tmp[..]) < 0 { close_with(c, tls); return set_err(c, "pgwire: TLS feed error"); }
            continue;
        }
        if w <= 0 {
            close_with(c, tls);
            return set_err(c, "pgwire: TLS write error");
        }
        off += w;
        if !flush_tls_out(c, tls) { return false; }
    }
    return true;
}

fn send_raw(c: PgConn&, data: const u8[:]) -> bool {
    var nt = NoTls {};
    return send_raw_with(c, nt, data);
}

fn send_msg_with<T>(c: PgConn&, tls: T&, tag: u8, payload: const u8[:]) -> bool {
    if payload.len > MAX_MSG_BYTES - 4 { return set_err(c, "pgwire: outbound frame too large"); }
    var buf: u8[>..] = [];
    buf.push(tag);
    binary::write_u32be(buf, (payload.len + 4) as! u32);
    buf.append(payload);
    let ok = send_raw_with(c, tls, buf[..]);
    if tag == 'p' { secure_zero(buf[..]); }
    return ok;
}

fn send_msg(c: PgConn&, tag: u8, payload: const u8[:]) -> bool {
    var nt = NoTls {};
    return send_msg_with(c, nt, tag, payload);
}

// ---- SCRAM-SHA-256 Handshake (RFC 5802 / RFC 7677) ----

pure fn parse_pos_int(s: const u8[:]) -> i64, bool {
    if s.len == 0 || s.len > 9 { return 0, false; }
    var v: i64 = 0;
    for b in s {
        if b < '0' || b > '9' { return 0, false; }
        v = v * 10 + (b - '0');
    }
    return v, true;
}

fn scram_sha256_auth_with<T>(c: PgConn&, tls: T&, password: const u8[:]) -> bool {
    var rnd: u8[18] = [0; 18];
    if !random_bytes(rnd[..]) { close_with(c, tls); return set_err(c, "pgwire: CSPRNG failed"); }
    var cnonce: u8[>..] = [];
    base64::encode(cnonce, rnd[..]);
    secure_zero(rnd[..]);

    var client_first_bare: u8[>..] = [];
    client_first_bare.append("n=,r=");
    client_first_bare.append(cnonce[..]);

    var client_first: u8[>..] = [];
    client_first.append("n,,");
    client_first.append(client_first_bare[..]);

    var sasl_init: u8[>..] = [];
    sasl_init.append("SCRAM-SHA-256");
    sasl_init.push(0);
    binary::write_u32be(sasl_init, client_first.len as! u32);
    sasl_init.append(client_first[..]);
    if !send_msg_with(c, tls, 'p', sasl_init[..]) { return false; }

    var pl: u8[>..] = [];
    let tag1, ok1 = read_msg_with(c, tls, pl);
    if !ok1 || tag1 != 'R' || pl.len < 4 || binary::u32be(pl[..], 0) != 11 {
        if tag1 == 'E' { parse_error_field(pl[..], c.last_err); }
        close_with(c, tls);
        return false;
    }
    let srv_first = pl[4..];

    var snonce: u8[>..] = [];
    var salt_b64: u8[>..] = [];
    var iters: i64 = 0;
    var p: i64 = 0;
    while p < srv_first.len {
        var end = p;
        while end < srv_first.len && srv_first[end] != ',' { end += 1; }
        if end - p >= 2 && srv_first[p + 1] == '=' {
            let k = srv_first[p];
            let v = srv_first[p + 2..end];
            if k == 'r' { snonce.clear(); snonce.append(v); }
            else if k == 's' { salt_b64.clear(); salt_b64.append(v); }
            else if k == 'i' {
                let it, ok_i = parse_pos_int(v);
                if !ok_i { close_with(c, tls); return set_err(c, "pgwire: bad SCRAM iteration count"); }
                iters = it;
            }
        }
        p = end + 1;
    }
    if snonce.len <= cnonce.len || snonce[..cnonce.len] != cnonce[..] {
        close_with(c, tls);
        return set_err(c, "pgwire: SCRAM server nonce mismatch");
    }
    if iters < 1 || iters > MAX_SCRAM_ITERS {
        close_with(c, tls);
        return set_err(c, "pgwire: SCRAM iteration count out of range");
    }
    var salt: u8[>..] = [];
    if !base64::decode(salt, salt_b64[..]) || salt.len < 8 {
        close_with(c, tls);
        return set_err(c, "pgwire: invalid SCRAM salt");
    }

    var salted = pbkdf2_hmac_sha256_32(password, salt[..], iters);
    var client_key = crypto::hmac_sha256(salted[..], "Client Key");
    var stored_key = crypto::sha256(client_key[..]);

    var client_final_no_proof: u8[>..] = [];
    client_final_no_proof.append("c=biws,r=");
    client_final_no_proof.append(snonce[..]);

    var auth_msg: u8[>..] = [];
    auth_msg.append(client_first_bare[..]);
    auth_msg.push(',');
    auth_msg.append(srv_first);
    auth_msg.push(',');
    auth_msg.append(client_final_no_proof[..]);

    var client_sig = crypto::hmac_sha256(stored_key[..], auth_msg[..]);
    var proof: u8[32] = [0; 32];
    for i in 0..32 { proof[i] = client_key[i] ^ client_sig[i]; }

    var proof_b64: u8[>..] = [];
    base64::encode(proof_b64, proof[..]);

    var client_final: u8[>..] = [];
    client_final.append(client_final_no_proof[..]);
    client_final.append(",p=");
    client_final.append(proof_b64[..]);

    var server_key = crypto::hmac_sha256(salted[..], "Server Key");
    var expected_srv_sig = crypto::hmac_sha256(server_key[..], auth_msg[..]);
    var expected_v: u8[>..] = [];
    expected_v.append("v=");
    base64::encode(expected_v, expected_srv_sig[..]);

    // Zeroize secret key material on stack (DSE-proof barrier via `secure_zero`)!
    secure_zero(salted[..]);
    secure_zero(client_key[..]);
    secure_zero(stored_key[..]);
    secure_zero(client_sig[..]);
    secure_zero(proof[..]);
    secure_zero(server_key[..]);
    secure_zero(expected_srv_sig[..]);

    if !send_msg_with(c, tls, 'p', client_final[..]) { return false; }

    let tag2, ok2 = read_msg_with(c, tls, pl);
    if !ok2 || tag2 != 'R' || pl.len < 4 || binary::u32be(pl[..], 0) != 12 {
        if tag2 == 'E' { parse_error_field(pl[..], c.last_err); }
        close_with(c, tls);
        return false;
    }
    let srv_final = pl[4..];
    if !crypto::ct_eq(srv_final, expected_v[..]) {
        close_with(c, tls);
        return set_err(c, "pgwire: SCRAM server signature verification failed");
    }
    return true;
}

// ---- Connect & Handshake (PostgreSQL `SSLRequest` + Generic Memory-BIO TLS + SCRAM-SHA-256) ----

fn negotiate_ssl_with<T>(c: PgConn&, tls: T&, cfg: const PgConfig&) -> bool {
    if cfg.ssl_mode < SSL_DISABLE || cfg.ssl_mode > SSL_VERIFY_FULL {
        close_with(c, tls);
        return set_err(c, "pgwire: invalid ssl_mode");
    }
    if cfg.ssl_mode == SSL_DISABLE { return true; }
    if !::tls_is_real(tls) {
        if cfg.ssl_mode >= SSL_REQUIRE {
            close_with(c, tls);
            return set_err(c, "pgwire: SSL required but no TLS transport supplied");
        }
        return true; // SSL_PREFER with NoTls degrades cleanly to plaintext
    }
    var req: u8[8] = [0; 8];
    binary::put_u32be(req[..], 0, 8);
    binary::put_u32be(req[..], 4, SSL_REQUEST_CODE);
    if !tcp::send(c.sock, req[..], c.timeout_ms) {
        close_with(c, tls);
        return set_err(c, "pgwire: SSLRequest send failed");
    }
    if !read_exact_with(c, tls, 1) { return false; }
    let reply = c.rx[c.rx_pos];
    c.rx_pos += 1;
    if reply == 'N' {
        if cfg.ssl_mode >= SSL_REQUIRE {
            close_with(c, tls);
            return set_err(c, "pgwire: server rejected SSLRequest (ssl_mode requires TLS)");
        }
        return true; // SSL_PREFER -> continue plaintext
    }
    if reply != 'S' {
        close_with(c, tls);
        return set_err(c, "pgwire: unexpected SSLRequest response byte");
    }
    let verify_peer = cfg.ssl_mode >= SSL_VERIFY_FULL;
    if !::tls_start(tls, cfg.host[..], verify_peer, cfg.ca_pem[..]) {
        close_with(c, tls);
        return set_err(c, "pgwire: TLS client context init failed");
    }
    c.tls_active = true;
    // Feed any trailing bytes already received on the socket into TLS BIO!
    if c.rx_pos < c.rx.len {
        let extra = c.rx[c.rx_pos..];
        if ::tls_feed_net(tls, extra) < 0 {
            close_with(c, tls);
            return set_err(c, "pgwire: TLS feed error during handshake");
        }
        c.rx.clear();
        c.rx_pos = 0;
    }
    let deadline_ns = clock_ns() + (if c.timeout_ms > 0 { c.timeout_ms } else { 1000 }) * 1000000;
    loop {
        let hs = ::tls_handshake(tls);
        if !flush_tls_out(c, tls) { return false; }
        if hs == 1 { return true; }
        if hs < 0 {
            close_with(c, tls);
            return set_err(c, "pgwire: TLS handshake failed");
        }
        let rem_ns = deadline_ns - clock_ns();
        if rem_ns <= 0 {
            close_with(c, tls);
            return set_err(c, "pgwire: TLS handshake timeout");
        }
        var rem_ms = rem_ns / 1000000;
        if rem_ms < 1 { rem_ms = 1; }
        c.tls_rx_tmp.clear();
        let got = tcp::recv(c.sock, c.tls_rx_tmp, rem_ms);
        if got <= 0 {
            close_with(c, tls);
            return set_err(c, "pgwire: TLS peer closed during handshake");
        }
        if ::tls_feed_net(tls, c.tls_rx_tmp[..]) < 0 {
            close_with(c, tls);
            return set_err(c, "pgwire: TLS feed failed during handshake");
        }
    }
    return false;
}

fn connect_with<T>(c: PgConn&, tls: T&, cfg: const PgConfig&) -> bool {
    close_with(c, tls);
    c.last_err.clear();
    c.timeout_ms = cfg.timeout_ms;
    c.max_result_bytes = MAX_RESULT_BYTES;
    if has_nul(cfg.user[..]) || has_nul(cfg.database[..]) {
        return set_err(c, "pgwire: embedded NUL in startup config");
    }
    let sock, ok = tcp::connect(cfg.host[..], cfg.port, cfg.timeout_ms);
    if !ok { return set_err(c, "pgwire: tcp connect failed"); }
    c.sock = sock;
    c.open = true;

    if !negotiate_ssl_with(c, tls, cfg) { return false; }

    // StartupMessage (protocol 3.0 = 196608)
    var startup: u8[>..] = [];
    binary::write_u32be(startup, 0); // length placeholder
    binary::write_u32be(startup, 196608);
    startup.append("user"); startup.push(0); startup.append(cfg.user[..]); startup.push(0);
    startup.append("database"); startup.push(0); startup.append(cfg.database[..]); startup.push(0);
    startup.push(0);
    if startup.len > MAX_MSG_BYTES { close_with(c, tls); return set_err(c, "pgwire: startup frame too large"); }
    binary::put_u32be(startup[..], 0, startup.len as! u32);
    if !send_raw_with(c, tls, startup[..]) { return false; }

    var pl: u8[>..] = [];
    var authed = false;
    var scram_started = false;
    for _ in 0..MAX_HANDSHAKE_MSGS {
        let tag, rok = read_msg_with(c, tls, pl);
        if !rok { return false; }
        if tag == 'R' {
            if pl.len < 4 { close_with(c, tls); return set_err(c, "pgwire: short auth frame"); }
            let code = binary::u32be(pl[..], 0);
            if code == 0 {
                authed = true;
            } else if code == 10 {
                if authed || scram_started { close_with(c, tls); return set_err(c, "pgwire: unexpected SASL challenge"); }
                var has_scram = false;
                var mp: i64 = 4;
                while mp < pl.len && pl[mp] != 0 {
                    let st = mp;
                    while mp < pl.len && pl[mp] != 0 { mp += 1; }
                    if pl[st..mp] == "SCRAM-SHA-256" { has_scram = true; }
                    if mp < pl.len { mp += 1; }
                }
                if !has_scram {
                    close_with(c, tls);
                    return set_err(c, "pgwire: server does not offer SCRAM-SHA-256");
                }
                scram_started = true;
                if !scram_sha256_auth_with(c, tls, cfg.password[..]) { close_with(c, tls); return false; }
            } else if code == 3 {
                if authed || !cfg.allow_cleartext || has_nul(cfg.password[..]) {
                    close_with(c, tls);
                    return set_err(c, "pgwire: cleartext auth blocked (set allow_cleartext=true to permit)");
                }
                var pw: u8[>..] = [];
                pw.append(cfg.password[..]);
                pw.push(0);
                let sok = send_msg_with(c, tls, 'p', pw[..]);
                secure_zero(pw[..]);
                if !sok { close_with(c, tls); return false; }
            } else {
                close_with(c, tls);
                return set_err(c, "pgwire: unsupported auth method");
            }
        } else if tag == 'Z' {
            if !authed {
                close_with(c, tls);
                return set_err(c, "pgwire: ReadyForQuery received before AuthenticationOk");
            }
            return true;
        } else if tag == 'E' {
            parse_error_field(pl[..], c.last_err);
            close_with(c, tls);
            return false;
        } else if tag == 'S' || tag == 'K' || tag == 'N' {
            // ParameterStatus / BackendKeyData / NoticeResponse
        } else {
            close_with(c, tls);
            return set_err(c, "pgwire: unexpected handshake message");
        }
    }
    close_with(c, tls);
    return set_err(c, "pgwire: handshake exceeded frame limit");
}

fn connect(c: PgConn&, cfg: PgConfig) -> bool {
    var nt = NoTls {};
    return connect_with(c, nt, cfg);
}

// ---- Query Response Collector (Zero-Copy `read_msg_span_with` + Strict Bounds + Memory Cap) ----

fn collect_query_response_with<T>(c: PgConn&, tls: T&, res: QueryResult&) -> bool {
    reset_result(res);
    var got_err = false;
    while true {
        let tag, off, plen, rok = read_msg_span_with(c, tls);
        if !rok {
            res.err.clear();
            res.err.append(c.last_err[..]);
            return false;
        }
        let pl = c.rx[off..off + plen];
        if tag == 'T' {
            if pl.len < 2 { close_with(c, tls); res.err.append("pgwire: truncated RowDescription"); return false; }
            let nf = binary::u16be(pl, 0) as i64;
            res.ncols = nf;
            res.col_off.clear();
            res.col_len.clear();
            var p: i64 = 2;
            for _ in 0..nf {
                let st = p;
                while p < pl.len && pl[p] != 0 { p += 1; }
                if p >= pl.len || p + 19 > pl.len {
                    close_with(c, tls);
                    res.err.append("pgwire: truncated RowDescription column");
                    return false;
                }
                let co = res.arena.len;
                let cl = p - st;
                if co + cl > c.max_result_bytes {
                    close_with(c, tls);
                    res.err.append("pgwire: result size limit exceeded");
                    return false;
                }
                res.arena.append(pl[st..p]);
                res.col_off.push(co);
                res.col_len.push(cl);
                p += 19; // NUL + 18B metadata
            }
        } else if tag == 'D' {
            if pl.len < 2 { close_with(c, tls); res.err.append("pgwire: truncated DataRow"); return false; }
            let nc = binary::u16be(pl, 0) as i64;
            if nc != res.ncols {
                close_with(c, tls);
                res.err.append("pgwire: DataRow column count mismatch");
                return false;
            }
            if (res.cells.len + nc) * 24 + (res.nrows + 1) * 8 + res.arena.len > c.max_result_bytes {
                close_with(c, tls);
                res.err.append("pgwire: result size limit exceeded");
                return false;
            }
            var p: i64 = 2;
            for _ in 0..nc {
                if p + 4 > pl.len {
                    close_with(c, tls);
                    res.err.append("pgwire: truncated DataRow field length");
                    return false;
                }
                let raw_len = binary::u32be(pl, p) as! i32;
                p += 4;
                if raw_len == -1 {
                    res.cells.push(PgCell { is_null: true, off: 0, len: 0 });
                } else if raw_len < -1 {
                    close_with(c, tls);
                    res.err.append("pgwire: invalid negative DataRow field length");
                    return false;
                } else {
                    let fl = raw_len as i64;
                    if p + fl > pl.len {
                        close_with(c, tls);
                        res.err.append("pgwire: truncated DataRow field payload");
                        return false;
                    }
                    if res.arena.len + fl > c.max_result_bytes {
                        close_with(c, tls);
                        res.err.append("pgwire: result size limit exceeded");
                        return false;
                    }
                    let coff = res.arena.len;
                    res.arena.append(pl[p..p + fl]);
                    res.cells.push(PgCell { is_null: false, off: coff, len: fl });
                    p += fl;
                }
            }
            res.nrows += 1;
        } else if tag == 'C' {
            var end = pl.len;
            if end > 0 && pl[end - 1] == 0 { end -= 1; }
            res.cmd_tag.clear();
            res.cmd_tag.append(pl[..end]);
        } else if tag == 'E' {
            parse_error_field(pl, res.err);
            got_err = true;
        } else if tag == 'G' || tag == 'H' {
            // Fail closed on COPY subprotocol instead of deadlocking waiting for 'Z'!
            close_with(c, tls);
            res.err.append("pgwire: COPY protocol not supported");
            return false;
        } else if tag == 'Z' {
            res.ok = !got_err;
            return res.ok;
        }
        // Ignore ParseComplete('1'), BindComplete('2'), NoData('n'), Notice('N'), ParameterStatus('S')
    }
    return false;
}

fn collect_query_response(c: PgConn&, res: QueryResult&) -> bool {
    var nt = NoTls {};
    return collect_query_response_with(c, nt, res);
}

// ---- Simple Query (`Q`) ----

fn query_simple_with<T>(c: PgConn&, tls: T&, sql: const u8[:], res: QueryResult&) -> bool {
    if !c.open { return false; }
    if has_nul(sql) { return set_err(c, "pgwire: embedded NUL in SQL"); }
    var pl: u8[>..] = [];
    pl.append(sql);
    pl.push(0);
    if !send_msg_with(c, tls, 'Q', pl[..]) { return false; }
    return collect_query_response_with(c, tls, res);
}

fn query_simple(c: PgConn&, sql: const u8[:], res: QueryResult&) -> bool {
    var nt = NoTls {};
    return query_simple_with(c, nt, sql, res);
}

// ---- Extended Query (Parameterized Parse + Bind + Describe + Execute + Sync — 0 SQLi!) ----

fn append_bind_exec(batch: u8[>..]&, stmt_name: const u8[:], params: const (const u8[:])[:],
                    with_describe: bool) -> bool {
    if params.len > 65535 { return false; }
    batch.push('B');
    let b_len_off = batch.len;
    binary::write_u32be(batch, 0);
    batch.push(0); // portal ""
    batch.append(stmt_name); batch.push(0);
    binary::write_u16be(batch, 0); // all params text format
    binary::write_u16be(batch, params.len as! u16);
    for pr in params {
        if pr.len > MAX_MSG_BYTES { return false; }
        binary::write_u32be(batch, pr.len as! u32);
        batch.append(pr);
    }
    binary::write_u16be(batch, 0); // all results text format
    let b_sz = batch.len - b_len_off;
    if b_sz > MAX_MSG_BYTES { return false; }
    binary::put_u32be(batch[..], b_len_off, b_sz as! u32);
    if with_describe {
        batch.push('D'); binary::write_u32be(batch, 6); batch.push('P'); batch.push(0);
    }
    batch.push('E'); binary::write_u32be(batch, 9); batch.push(0); binary::write_u32be(batch, 0);
    return true;
}

fn query_params_with<T>(c: PgConn&, tls: T&, sql: const u8[:], params: const (const u8[:])[:], res: QueryResult&) -> bool {
    if !c.open { return false; }
    if has_nul(sql) { return set_err(c, "pgwire: embedded NUL in SQL"); }
    if params.len > 65535 { return set_err(c, "pgwire: too many parameters"); }
    var batch: u8[>..] = [];

    // 1. Parse ('P'): unnamed statement, SQL, 0 explicit param OIDs
    batch.push('P');
    let p_len_off = batch.len;
    binary::write_u32be(batch, 0);
    batch.push(0); // stmt ""
    batch.append(sql); batch.push(0);
    binary::write_u16be(batch, 0);
    let p_sz = batch.len - p_len_off;
    if p_sz > MAX_MSG_BYTES { return set_err(c, "pgwire: Parse frame too large"); }
    binary::put_u32be(batch[..], p_len_off, p_sz as! u32);

    // 2-4. Bind + Describe + Execute
    if !append_bind_exec(batch, "", params, true) { return set_err(c, "pgwire: Bind frame too large"); }
    // 5. Sync ('S')
    batch.push('S'); binary::write_u32be(batch, 4);

    if !send_raw_with(c, tls, batch[..]) { return false; }
    return collect_query_response_with(c, tls, res);
}

fn query_params(c: PgConn&, sql: const u8[:], params: const (const u8[:])[:], res: QueryResult&) -> bool {
    var nt = NoTls {};
    return query_params_with(c, nt, sql, params, res);
}

// Stage 43E (`CP-216`): Zero-copy `const for` streaming PostgreSQL row decoder!
// Decodes every `'D'` DataRow directly from `c.rx` into a stack `var row: Row` (0 `PgCell`, 0 arena copy).
fn collect_query_rows_with<Row, T, F>(c: PgConn&, tls: T&) -> i64, bool
    #requires is_struct<Row>, "pgwire::collect_query_rows_with requires a struct Row type" {
    var expected_cols: i64 = 0;
    const for <N, A, FTy> in fields<Row> { expected_cols += 1; }
    var nrows: i64 = 0;
    var got_err = false;
    while true {
        let tag, off, plen, rok = read_msg_span_with(c, tls);
        if !rok { return nrows, false; }
        let pl = c.rx[off..off + plen];
        if tag == 'T' {
            if pl.len < 2 { close_with(c, tls); let _ = set_err(c, "pgwire: truncated RowDescription"); return nrows, false; }
            let nc = binary::u16be(pl, 0) as i64;
            if nc != expected_cols {
                close_with(c, tls);
                let _ = set_err(c, "pgwire: RowDescription column count mismatch");
                return nrows, false;
            }
        } else if tag == 'D' {
            if pl.len < 2 { close_with(c, tls); let _ = set_err(c, "pgwire: truncated DataRow"); return nrows, false; }
            let nc = binary::u16be(pl, 0) as i64;
            if nc != expected_cols {
                close_with(c, tls);
                let _ = set_err(c, "pgwire: DataRow column count mismatch");
                return nrows, false;
            }
            var p: i64 = 2;
            var row = default<Row>();
            var decode_ok = true;
            const for <N, A, FTy> in fields<Row> {
                if decode_ok {
                    if p + 4 > pl.len {
                        decode_ok = false;
                    } else {
                        let raw_len = binary::u32be(pl, p) as! i32;
                        p += 4;
                        if raw_len == -1 {
                            // NULL -> field keeps default value
                        } else if raw_len < -1 || p + (raw_len as i64) > pl.len {
                            decode_ok = false;
                        } else {
                            let fl = raw_len as i64;
                            let cell = pl[p..p + fl];
                            p += fl;
                            const if is_int<FTy> {
                                let iv, iok = parse_int(cell);
                                if !iok { decode_ok = false; } else { row.A = iv as! FTy; }
                            } else const if is_float<FTy> {
                                let fv, fok = parse_flt(cell);
                                if !fok { decode_ok = false; } else { row.A = fv as! FTy; }
                            } else const if same<FTy, bool> {
                                if cell == "t" || cell == "true" || cell == "1" || cell == "T" {
                                    row.A = true;
                                } else if cell == "f" || cell == "false" || cell == "0" || cell == "F" {
                                    row.A = false;
                                } else {
                                    decode_ok = false;
                                }
                            } else const if same<FTy, const u8[:]> {
                                row.A = cell;
                            } else {
                                #assert false, "pgwire::query_rows<Row>: unsupported field type";
                            }
                        }
                    }
                }
            }
            if !decode_ok {
                close_with(c, tls);
                let _ = set_err(c, "pgwire: malformed DataRow field");
                return nrows, false;
            }
            F(row);
            nrows += 1;
        } else if tag == 'E' {
            parse_error_field(pl, c.last_err);
            got_err = true;
        } else if tag == 'G' || tag == 'H' {
            close_with(c, tls);
            let _ = set_err(c, "pgwire: COPY protocol not supported");
            return nrows, false;
        } else if tag == 'Z' {
            return nrows, !got_err;
        }
    }
    return nrows, false;
}

fn query_rows_simple_with<Row, T, F>(c: PgConn&, tls: T&, sql: const u8[:]) -> i64, bool
    #requires is_struct<Row>, "pgwire::query_rows_simple_with requires a struct Row type" {
    if !c.open { return 0, false; }
    if has_nul(sql) { let _ = set_err(c, "pgwire: embedded NUL in SQL"); return 0, false; }
    var pl: u8[>..] = [];
    pl.append(sql);
    pl.push(0);
    if !send_msg_with(c, tls, 'Q', pl[..]) { return 0, false; }
    return collect_query_rows_with<Row>(c, tls) { row => F(row); };
}

fn query_rows_simple<Row, F>(c: PgConn&, sql: const u8[:]) -> i64, bool
    #requires is_struct<Row>, "pgwire::query_rows_simple requires a struct Row type" {
    var nt = NoTls {};
    return query_rows_simple_with<Row>(c, nt, sql) { row => F(row); };
}

fn query_rows_params_with<Row, T, F>(c: PgConn&, tls: T&, sql: const u8[:],
                                     params: const (const u8[:])[:]) -> i64, bool
    #requires is_struct<Row>, "pgwire::query_rows_params_with requires a struct Row type" {
    if !c.open { return 0, false; }
    if has_nul(sql) { let _ = set_err(c, "pgwire: embedded NUL in SQL"); return 0, false; }
    if params.len > 65535 { let _ = set_err(c, "pgwire: too many parameters"); return 0, false; }
    var batch: u8[>..] = [];
    batch.push('P');
    let p_len_off = batch.len;
    binary::write_u32be(batch, 0);
    batch.push(0);
    batch.append(sql); batch.push(0);
    binary::write_u16be(batch, 0);
    let p_sz = batch.len - p_len_off;
    if p_sz > MAX_MSG_BYTES { let _ = set_err(c, "pgwire: Parse frame too large"); return 0, false; }
    binary::put_u32be(batch[..], p_len_off, p_sz as! u32);
    if !append_bind_exec(batch, "", params, true) { let _ = set_err(c, "pgwire: Bind frame too large"); return 0, false; }
    batch.push('S'); binary::write_u32be(batch, 4);
    if !send_raw_with(c, tls, batch[..]) { return 0, false; }
    return collect_query_rows_with<Row>(c, tls) { row => F(row); };
}

fn query_rows_params<Row, F>(c: PgConn&, sql: const u8[:], params: const (const u8[:])[:]) -> i64, bool
    #requires is_struct<Row>, "pgwire::query_rows_params requires a struct Row type" {
    var nt = NoTls {};
    return query_rows_params_with<Row>(c, nt, sql, params) { row => F(row); };
}

// Stage 43B: Named server-side prepared statement (`Parse + Sync` once, reuse for N pipelined `Bind+Execute`!).
fn prepare_stmt_with<T>(c: PgConn&, tls: T&, stmt_name: const u8[:], sql: const u8[:], res: QueryResult&) -> bool {
    if !c.open { return false; }
    if has_nul(stmt_name) || has_nul(sql) { return set_err(c, "pgwire: embedded NUL in prepare"); }
    var batch: u8[>..] = [];
    batch.push('P');
    let p_len_off = batch.len;
    binary::write_u32be(batch, 0);
    batch.append(stmt_name); batch.push(0);
    batch.append(sql); batch.push(0);
    binary::write_u16be(batch, 0);
    let p_sz = batch.len - p_len_off;
    if p_sz > MAX_MSG_BYTES { return set_err(c, "pgwire: Parse frame too large"); }
    binary::put_u32be(batch[..], p_len_off, p_sz as! u32);
    batch.push('S'); binary::write_u32be(batch, 4);
    if !send_raw_with(c, tls, batch[..]) { return false; }
    return collect_query_response_with(c, tls, res);
}

fn close_stmt_with<T>(c: PgConn&, tls: T&, stmt_name: const u8[:], res: QueryResult&) -> bool {
    if !c.open { return false; }
    if has_nul(stmt_name) { return set_err(c, "pgwire: embedded NUL in close_stmt"); }
    var batch: u8[>..] = [];
    batch.push('C');
    let c_len_off = batch.len;
    binary::write_u32be(batch, 0);
    batch.push('S'); // prepared statement
    batch.append(stmt_name); batch.push(0);
    let c_sz = batch.len - c_len_off;
    binary::put_u32be(batch[..], c_len_off, c_sz as! u32);
    batch.push('S'); binary::write_u32be(batch, 4);
    if !send_raw_with(c, tls, batch[..]) { return false; }
    return collect_query_response_with(c, tls, res);
}

// ---- Validated CDC Sink Upsert & Pipelined Batch Helpers ----

pure fn is_safe_pg_ident(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 63 { return false; }
    let c0 = s[0];
    if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_') { return false; }
    for b in s {
        if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_') {
            return false;
        }
    }
    return true;
}

fn cdc_prepare_table_with<T>(c: PgConn&, tls: T&, table_name: const u8[:], res: QueryResult&) -> bool {
    if !is_safe_pg_ident(table_name) { return set_err(c, "pgwire: unsafe SQL identifier"); }
    if c.prepared_up && c.prepared_del && c.prepared_table[..] == table_name { return true; }
    if c.prepared_up {
        let _ = close_stmt_with(c, tls, "_gs_up", res);
        c.prepared_up = false;
    }
    if c.prepared_del {
        let _ = close_stmt_with(c, tls, "_gs_del", res);
        c.prepared_del = false;
    }
    var up_sql: u8[>..] = [];
    up_sql.append("INSERT INTO \"");
    up_sql.append(table_name);
    up_sql.append("\" (k, v, lsn) VALUES ($1, $2, $3::bigint) ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v, lsn = EXCLUDED.lsn WHERE \"");
    up_sql.append(table_name);
    up_sql.append("\".lsn < EXCLUDED.lsn");
    if !prepare_stmt_with(c, tls, "_gs_up", up_sql[..], res) { return false; }
    c.prepared_up = true;

    var del_sql: u8[>..] = [];
    del_sql.append("DELETE FROM \"");
    del_sql.append(table_name);
    del_sql.append("\" WHERE k = $1 AND lsn < $2::bigint");
    if !prepare_stmt_with(c, tls, "_gs_del", del_sql[..], res) { return false; }
    c.prepared_del = true;

    c.prepared_table.clear();
    c.prepared_table.append(table_name);
    return true;
}

// Deadlock-safe windowed pipelined CDC batch (`N` `Bind+Execute` ops under ONE `Sync`!).
struct PgCdcOp {
    op:    u8  = 1, // 1 = PUT, 2 = DEL
    lsn:   u64 = 0,
    k_off: i64 = 0,
    k_len: i64 = 0,
    v_off: i64 = 0,
    v_len: i64 = 0,
}

root struct PgCdcBatch {
    max_window: i64          = 64,
    ops:        PgCdcOp[>..] = [],
    arena:      u8[>..]      = [],
}

fn cdc_batch_clear(b: PgCdcBatch&) {
    b.ops.clear();
    b.arena.clear();
}

fn cdc_batch_put(b: PgCdcBatch&, key: const u8[:], val: const u8[:], lsn: u64) -> bool {
    if lsn > PG_BIGINT_MAX { return false; }
    let ko = b.arena.len;
    b.arena.append(key);
    let vo = b.arena.len;
    b.arena.append(val);
    b.ops.push(PgCdcOp { op: 1, lsn: lsn, k_off: ko, k_len: key.len, v_off: vo, v_len: val.len });
    return true;
}

fn cdc_batch_del(b: PgCdcBatch&, key: const u8[:], lsn: u64) -> bool {
    if lsn > PG_BIGINT_MAX { return false; }
    let ko = b.arena.len;
    b.arena.append(key);
    b.ops.push(PgCdcOp { op: 2, lsn: lsn, k_off: ko, k_len: key.len, v_off: 0, v_len: 0 });
    return true;
}

// Flushes queued CDC ops in bounded (<24 KiB / `max_window`) pipelined windows: 1 `Sync` RTT per window!
fn cdc_flush_batch_with<T>(c: PgConn&, tls: T&, table_name: const u8[:], b: PgCdcBatch&, res: QueryResult&) -> bool {
    if b.ops.len == 0 { return true; }
    if !cdc_prepare_table_with(c, tls, table_name, res) { return false; }
    let win = if b.max_window > 0 { b.max_window } else { 64 };
    var wire: u8[>..] = [];
    var lsn_s: u8[>..] = [];
    var idx: i64 = 0;
    while idx < b.ops.len {
        wire.clear();
        var cnt: i64 = 0;
        while idx < b.ops.len && cnt < win {
            let item = b.ops[idx];
            if cnt > 0 && wire.len + item.k_len + item.v_len + 64 > MAX_CDC_PIPE_BYTES { break; }
            lsn_s.clear();
            format(lsn_s, item.lsn);
            let k = b.arena[item.k_off..item.k_off + item.k_len];
            if item.op == 1 {
                let v = b.arena[item.v_off..item.v_off + item.v_len];
                let prms: (const u8[:])[3] = [k, v, lsn_s[..]];
                if !append_bind_exec(wire, "_gs_up", prms[..], false) {
                    return set_err(c, "pgwire: pipelined Bind too large");
                }
            } else {
                let prms: (const u8[:])[2] = [k, lsn_s[..]];
                if !append_bind_exec(wire, "_gs_del", prms[..], false) {
                    return set_err(c, "pgwire: pipelined Bind too large");
                }
            }
            cnt += 1;
            idx += 1;
        }
        wire.push('S'); binary::write_u32be(wire, 4);
        if !send_raw_with(c, tls, wire[..]) { return false; }
        if !collect_query_response_with(c, tls, res) { return false; }
    }
    cdc_batch_clear(b);
    return true;
}

fn cdc_flush_batch(c: PgConn&, table_name: const u8[:], b: PgCdcBatch&, res: QueryResult&) -> bool {
    var nt = NoTls {};
    return cdc_flush_batch_with(c, nt, table_name, b, res);
}

// Idempotent LSN-guarded CDC upsert: only updates when `EXCLUDED.lsn > table.lsn`!
fn cdc_upsert_kv_with<T>(c: PgConn&, tls: T&, table_name: const u8[:], key: const u8[:], val: const u8[:],
                         lsn: u64, res: QueryResult&) -> bool {
    if !is_safe_pg_ident(table_name) { return set_err(c, "pgwire: unsafe SQL identifier"); }
    if lsn > PG_BIGINT_MAX { return set_err(c, "pgwire: LSN exceeds signed Postgres BIGINT max"); }
    var sql: u8[>..] = [];
    sql.append("INSERT INTO \"");
    sql.append(table_name);
    sql.append("\" (k, v, lsn) VALUES ($1, $2, $3::bigint) ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v, lsn = EXCLUDED.lsn WHERE \"");
    sql.append(table_name);
    sql.append("\".lsn < EXCLUDED.lsn");
    var lsn_s: u8[>..] = [];
    format(lsn_s, lsn);
    let prms: (const u8[:])[3] = [key, val, lsn_s[..]];
    return query_params_with(c, tls, sql[..], prms[..], res);
}

fn cdc_upsert_kv(c: PgConn&, table_name: const u8[:], key: const u8[:], val: const u8[:],
                 lsn: u64, res: QueryResult&) -> bool {
    var nt = NoTls {};
    return cdc_upsert_kv_with(c, nt, table_name, key, val, lsn, res);
}

// Idempotent LSN-guarded CDC delete: only deletes when existing `table.lsn < lsn`!
fn cdc_delete_kv_with<T>(c: PgConn&, tls: T&, table_name: const u8[:], key: const u8[:], lsn: u64, res: QueryResult&) -> bool {
    if !is_safe_pg_ident(table_name) { return set_err(c, "pgwire: unsafe SQL identifier"); }
    if lsn > PG_BIGINT_MAX { return set_err(c, "pgwire: LSN exceeds signed Postgres BIGINT max"); }
    var sql: u8[>..] = [];
    sql.append("DELETE FROM \"");
    sql.append(table_name);
    sql.append("\" WHERE k = $1 AND lsn < $2::bigint");
    var lsn_s: u8[>..] = [];
    format(lsn_s, lsn);
    let prms: (const u8[:])[2] = [key, lsn_s[..]];
    return query_params_with(c, tls, sql[..], prms[..], res);
}

fn cdc_delete_kv(c: PgConn&, table_name: const u8[:], key: const u8[:], lsn: u64, res: QueryResult&) -> bool {
    var nt = NoTls {};
    return cdc_delete_kv_with(c, nt, table_name, key, lsn, res);
}

// Automated `GforkCore` WAL -> Postgres CDC adapter matching `learner::learner_apply_wal_chunk_with<F>`!
// Filters internal tables (`table_id >= 61` = STREAM/TX/CURSOR) automatically; routes `OP_PUT=1` to
// `cdc_upsert_kv` and `OP_DEL=2` to `cdc_delete_kv` with strict LSN monotonicity!
fn cdc_apply_wal_op(c: PgConn&, table_name: const u8[:], op: u8, table_id: u8,
                    lsn: u64, key: const u8[:], val: const u8[:], res: QueryResult&) -> bool {
    if table_id >= 61 { return true; }
    if op == 1 { return cdc_upsert_kv(c, table_name, key, val, lsn, res); }
    if op == 2 { return cdc_delete_kv(c, table_name, key, lsn, res); }
    return true;
}
