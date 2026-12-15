// Stage 34B: Pipelined Binary Wire Codec (`0x474B`) + Optional Thin RESP3 Front-End
// (`stdlib/gfork_wire.goose`).
//
// Provides dual-mode networked access over `GforkKV` (supporting P1..P16 pipelining):
//   1. Native binary wire framing (`0x474B` magic "GK", 16-byte request header,
//      20-byte response header with causal `lsn: u64` for Read-Your-Writes)
//   2. Optional ~160-LOC RESP3 front-end (`PING`, `GET`, `SET`, `DEL`, `MGET`, `EXISTS`,
//      `INCR`, `SUBSCRIBE`, `PUBLISH`, `QUIT`) with Cold-key fallback & strict bounds
//   3. Cross-platform TCP connection loop (`packages/tcp`) with bounded RX DoS caps
import std, sim, storage_sim, gfork_core, gfork_kv, tcp;

namespace gfork_wire;

const WIRE_MAGIC:     u16 = 0x474B; // "GK"
const REQ_HDR_BYTES:  i64 = 16;
const RESP_HDR_BYTES: i64 = 20;
const MAX_WIRE_KEY:   i64 = 65536;
const MAX_WIRE_VAL:   i64 = 65536;
const MAX_RX_BUF:     i64 = 1048576;
const I64_MAX:        i64 = 9223372036854775807;

const OP_PING: u8 = 1;
const OP_GET:  u8 = 2;
const OP_SET:  u8 = 3;
const OP_DEL:  u8 = 4;
const OP_INCR: u8 = 6;
const OP_LSN:  u8 = 7;
const OP_QUIT: u8 = 8;

const ST_OK:        u8 = 0;
const ST_NOT_FOUND: u8 = 1;
const ST_ERR:       u8 = 2;

const RESP_INVALID:    i64 = -1;
const RESP_INCOMPLETE: i64 = 0;
const RESP_OK:         i64 = 1;

inline fn put_u16_le(dst: u8[:], off: i64, v: u16) {
    dst[off + 0] = (v & 255) as! u8;
    dst[off + 1] = ((v >> 8) & 255) as! u8;
}

inline fn put_u32_le(dst: u8[:], off: i64, v: u32) {
    dst[off + 0] = (v & 255) as! u8;
    dst[off + 1] = ((v >> 8) & 255) as! u8;
    dst[off + 2] = ((v >> 16) & 255) as! u8;
    dst[off + 3] = ((v >> 24) & 255) as! u8;
}

inline fn put_u64_le(dst: u8[:], off: i64, v: u64) {
    for b in 0..8 { dst[off + b] = ((v >> (b * 8)) & 255) as! u8; }
}

// ============================================================================
// 1. Native Binary Wire Codec (P1..P16 Pipelining, DoS-Bounded)
// ============================================================================

fn encode_req(op: u8, req_id: u32, key: const u8[:], val: const u8[:], out: u8[>..]&) {
    let base = out.len;
    out.resize(base + REQ_HDR_BYTES, 0);
    put_u16_le(out[..], base + 0, WIRE_MAGIC);
    out[base + 2] = op;
    out[base + 3] = 0;
    put_u32_le(out[..], base + 4, req_id);
    put_u32_le(out[..], base + 8, key.len as! u32);
    put_u32_le(out[..], base + 12, val.len as! u32);
    if key.len > 0 { out.append(key); }
    if val.len > 0 { out.append(val); }
}

fn encode_resp(status: u8, req_id: u32, lsn: u64, val: const u8[:], out: u8[>..]&) {
    let base = out.len;
    out.resize(base + RESP_HDR_BYTES, 0);
    put_u16_le(out[..], base + 0, WIRE_MAGIC);
    out[base + 2] = status;
    out[base + 3] = 0;
    put_u32_le(out[..], base + 4, req_id);
    put_u64_le(out[..], base + 8, lsn);
    put_u32_le(out[..], base + 16, val.len as! u32);
    if val.len > 0 { out.append(val); }
}

fn decode_resp(buf: const u8[:], pos: i64&, status: u8&, req_id: u32&, lsn: u64&,
               val_off: i64&, val_len: i64&) -> bool {
    if pos < 0 || pos + RESP_HDR_BYTES > buf.len { return false; }
    let magic: u16 = buf[pos] | ((buf[pos + 1] as u16) << 8);
    if magic != WIRE_MAGIC { return false; }
    status = buf[pos + 2];
    req_id = load_le32(buf, pos + 4) as! u32;
    lsn = load_le64(buf, pos + 8);
    let vlen = (load_le32(buf, pos + 16) as! u32) as i64;
    if vlen < 0 || vlen > MAX_WIRE_VAL || vlen > buf.len - (pos + RESP_HDR_BYTES) { return false; }
    val_off = pos + RESP_HDR_BYTES;
    val_len = vlen;
    pos += RESP_HDR_BYTES + vlen;
    return true;
}

// Dispatches a pipelined batch of 1..N binary requests in a single buffer!
// Returns `(consumed_bytes, close_connection)`.
fn dispatch_wire_pipeline<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                             rx: const u8[:], tx: u8[>..]&) -> i64, bool {
    var pos: i64 = 0;
    var val_tmp: u8[>..] = [];
    while pos + REQ_HDR_BYTES <= rx.len {
        let magic: u16 = rx[pos] | ((rx[pos + 1] as u16) << 8);
        if magic != WIRE_MAGIC { return pos, true; }
        let op = rx[pos + 2];
        let req_id = load_le32(rx, pos + 4) as! u32;
        let klen = (load_le32(rx, pos + 8) as! u32) as i64;
        let vlen = (load_le32(rx, pos + 12) as! u32) as i64;
        if klen < 0 || vlen < 0 || klen > MAX_WIRE_KEY || vlen > MAX_WIRE_VAL {
            encode_resp(ST_ERR, req_id, kv.global_lsn, "FRAME_TOO_LARGE", tx);
            return pos, true;
        }
        let need = REQ_HDR_BYTES + klen + vlen;
        if need > rx.len - pos { break; }
        let key = rx[pos + REQ_HDR_BYTES..pos + REQ_HDR_BYTES + klen];
        let val = rx[pos + REQ_HDR_BYTES + klen..pos + need];
        pos += need;
        if op == OP_PING {
            encode_resp(ST_OK, req_id, kv.global_lsn, "PONG", tx);
        } else if op == OP_LSN {
            encode_resp(ST_OK, req_id, kv.global_lsn, "", tx);
        } else if op == OP_GET {
            let view, vhit = gfork_kv::kv_get_view(kv, key);
            if vhit {
                encode_resp(ST_OK, req_id, kv.global_lsn, view, tx);
            } else {
                val_tmp.clear();
                let found, ok = gfork_kv::kv_get(kv, core, dev, s, key, val_tmp);
                if !ok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); }
                else if !found { encode_resp(ST_NOT_FOUND, req_id, kv.global_lsn, "", tx); }
                else { encode_resp(ST_OK, req_id, kv.global_lsn, val_tmp[..], tx); }
            }
        } else if op == OP_SET {
            let lsn, ok = gfork_kv::kv_put(kv, core, dev, s, key, val);
            encode_resp(if ok { ST_OK } else { ST_ERR }, req_id, lsn, if ok { "OK" } else { "ERR" }, tx);
        } else if op == OP_DEL {
            let existed = gfork_kv::kv_exists(kv, key);
            let lsn, ok = gfork_kv::kv_del(kv, core, dev, s, key);
            encode_resp(if ok { ST_OK } else { ST_ERR }, req_id, lsn, if ok && existed { "1" } else { "0" }, tx);
        } else if op == OP_INCR {
            val_tmp.clear();
            let found, io_ok = gfork_kv::kv_get(kv, core, dev, s, key, val_tmp);
            if !io_ok {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx);
                continue;
            }
            var cur: i64 = 0;
            if found {
                let pv, pok = parse_int(val_tmp[..]);
                if !pok {
                    encode_resp(ST_ERR, req_id, kv.global_lsn, "NOT_INT", tx);
                    continue;
                }
                cur = pv;
            }
            if cur == I64_MAX {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "OVERFLOW", tx);
                continue;
            }
            cur += 1;
            let ns = str(cur);
            let lsn, ok = gfork_kv::kv_put(kv, core, dev, s, key, ns[..]);
            encode_resp(if ok { ST_OK } else { ST_ERR }, req_id, lsn, if ok { ns[..] } else { "IO" }, tx);
        } else if op == OP_QUIT {
            encode_resp(ST_OK, req_id, kv.global_lsn, "BYE", tx);
            return pos, true;
        } else {
            encode_resp(ST_ERR, req_id, kv.global_lsn, "UNKNOWN_OP", tx);
        }
    }
    return pos, false;
}

// ============================================================================
// 2. Optional Thin RESP3 Front-End (Tri-State Parser, DoS-Bounded, Cold-Safe)
// ============================================================================

pure fn ascii_eq_ci(a: const u8[:], upper_lit: const u8[:]) -> bool {
    if a.len != upper_lit.len { return false; }
    for i in 0..a.len {
        let c = a[i];
        let u = if c >= 'a' && c <= 'z' { c - 32 } else { c };
        if u != upper_lit[i] { return false; }
    }
    return true;
}

fn resp_find_crlf(buf: const u8[:], start: i64) -> i64 {
    var i = start;
    while i + 1 < buf.len {
        if buf[i] == '\r' && buf[i + 1] == '\n' { return i; }
        i += 1;
    }
    return -1;
}

fn resp_write_bulk(out: u8[>..]&, v: const u8[:]) {
    format(out, "$", v.len, "\r\n");
    out.append(v);
    out.append("\r\n");
}

// Tri-state RESP array frame parser: returns `RESP_OK` (1), `RESP_INCOMPLETE` (0), or `RESP_INVALID` (-1).
// Caps bulk lengths to `MAX_WIRE_VAL` before adding offsets (zero signed `i64` overflow) and
// validates trailing `\r\n` terminators.
fn parse_resp_frame(rx: const u8[:], pos: i64&, arg_offs: i64[>..]&, arg_lens: i64[>..]&) -> i64 {
    arg_offs.clear();
    arg_lens.clear();
    if pos >= rx.len { return RESP_INCOMPLETE; }
    if rx[pos] != '*' { return RESP_INVALID; }
    let e0 = resp_find_crlf(rx, pos + 1);
    if e0 < 0 { return if rx.len - pos > 32 { RESP_INVALID } else { RESP_INCOMPLETE }; }
    let argc, ok = parse_int(rx[pos + 1..e0]);
    if !ok || argc <= 0 || argc > 256 { return RESP_INVALID; }
    var p = e0 + 2;
    for _ in 0..argc {
        if p >= rx.len { return RESP_INCOMPLETE; }
        if rx[p] != '$' { return RESP_INVALID; }
        let e1 = resp_find_crlf(rx, p + 1);
        if e1 < 0 { return if rx.len - p > 32 { RESP_INVALID } else { RESP_INCOMPLETE }; }
        let alen, aok = parse_int(rx[p + 1..e1]);
        if !aok || alen < 0 || alen > MAX_WIRE_VAL { return RESP_INVALID; }
        let data_start = e1 + 2;
        if alen + 2 > rx.len - data_start { return RESP_INCOMPLETE; }
        if rx[data_start + alen] != '\r' || rx[data_start + alen + 1] != '\n' { return RESP_INVALID; }
        arg_offs.push(data_start);
        arg_lens.push(alen);
        p = data_start + alen + 2;
    }
    pos = p;
    return RESP_OK;
}

// Dispatches pipelined RESP3 commands directly over `GforkKV` (Cold-safe `EXISTS`/`MGET`/`INCR`).
fn dispatch_resp3_pipeline<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                              rx: const u8[:], tx: u8[>..]&) -> i64, bool {
    var pos: i64 = 0;
    var aoff: i64[>..] = [];
    var alen: i64[>..] = [];
    var val_tmp: u8[>..] = [];
    var mget_ents: i64[>..] = [];
    while pos < rx.len {
        var next_pos = pos;
        let pst = parse_resp_frame(rx, next_pos, aoff, alen);
        if pst == RESP_INCOMPLETE { break; }
        if pst == RESP_INVALID {
            tx.append("-ERR protocol\r\n");
            return pos, true;
        }
        pos = next_pos;
        let cmd = rx[aoff[0]..aoff[0] + alen[0]];
        if ascii_eq_ci(cmd, "PING") {
            tx.append("+PONG\r\n");
        } else if ascii_eq_ci(cmd, "GET") && aoff.len >= 2 {
            let k = rx[aoff[1]..aoff[1] + alen[1]];
            let view, vhit = gfork_kv::kv_get_view(kv, k);
            if vhit {
                resp_write_bulk(tx, view);
            } else {
                val_tmp.clear();
                let found, ok = gfork_kv::kv_get(kv, core, dev, s, k, val_tmp);
                if !ok { tx.append("-ERR io\r\n"); }
                else if !found { tx.append("_\r\n"); }
                else { resp_write_bulk(tx, val_tmp[..]); }
            }
        } else if ascii_eq_ci(cmd, "SET") && aoff.len >= 3 {
            let k = rx[aoff[1]..aoff[1] + alen[1]];
            let v = rx[aoff[2]..aoff[2] + alen[2]];
            let _, ok = gfork_kv::kv_put(kv, core, dev, s, k, v);
            tx.append(if ok { "+OK\r\n" } else { "-ERR write\r\n" });
        } else if ascii_eq_ci(cmd, "DEL") && aoff.len >= 2 {
            var removed: i64 = 0;
            var io_err = false;
            for i in 1..aoff.len {
                let k = rx[aoff[i]..aoff[i] + alen[i]];
                if gfork_kv::kv_exists(kv, k) {
                    let _, ok = gfork_kv::kv_del(kv, core, dev, s, k);
                    if !ok { io_err = true; break; }
                    removed += 1;
                }
            }
            if io_err { tx.append("-ERR io\r\n"); } else { format(tx, ":", removed, "\r\n"); }
        } else if ascii_eq_ci(cmd, "EXISTS") && aoff.len >= 2 {
            var cnt: i64 = 0;
            for i in 1..aoff.len {
                let k = rx[aoff[i]..aoff[i] + alen[i]];
                if gfork_kv::kv_exists(kv, k) { cnt += 1; }
            }
            format(tx, ":", cnt, "\r\n");
        } else if ascii_eq_ci(cmd, "MGET") && aoff.len >= 2 {
            let n = aoff.len - 1;
            gfork_kv::kv_mget_indices(kv, rx, aoff[1..], alen[1..], mget_ents);
            var body: u8[>..] = [];
            var io_err = false;
            for i in 0..n {
                let ei = mget_ents[i];
                if ei < 0 {
                    body.append("_\r\n");
                } else if !kv.ents[ei].is_cold {
                    resp_write_bulk(body, gfork_kv::entry_val(kv, ei));
                } else {
                    val_tmp.clear();
                    let k = rx[aoff[1 + i]..aoff[1 + i] + alen[1 + i]];
                    let found, ok = gfork_kv::kv_get(kv, core, dev, s, k, val_tmp);
                    if !ok { io_err = true; break; }
                    if found { resp_write_bulk(body, val_tmp[..]); } else { body.append("_\r\n"); }
                }
            }
            if io_err {
                tx.append("-ERR io\r\n");
            } else {
                format(tx, "*", n, "\r\n");
                tx.append(body[..]);
            }
        } else if ascii_eq_ci(cmd, "INCR") && aoff.len >= 2 {
            let k = rx[aoff[1]..aoff[1] + alen[1]];
            val_tmp.clear();
            let found, io_ok = gfork_kv::kv_get(kv, core, dev, s, k, val_tmp);
            if !io_ok {
                tx.append("-ERR io\r\n");
                continue;
            }
            var cur: i64 = 0;
            if found {
                let pv, pok = parse_int(val_tmp[..]);
                if !pok {
                    tx.append("-ERR value is not an integer\r\n");
                    continue;
                }
                cur = pv;
            }
            if cur == I64_MAX {
                tx.append("-ERR integer overflow\r\n");
                continue;
            }
            cur += 1;
            let ns = str(cur);
            let _, ok = gfork_kv::kv_put(kv, core, dev, s, k, ns[..]);
            if ok { format(tx, ":", cur, "\r\n"); } else { tx.append("-ERR incr\r\n"); }
        } else if ascii_eq_ci(cmd, "PUBLISH") && aoff.len >= 3 {
            let ch = rx[aoff[1]..aoff[1] + alen[1]];
            let msg = rx[aoff[2]..aoff[2] + alen[2]];
            let _, ok = gfork_kv::kv_put(kv, core, dev, s, ch, msg);
            if ok { tx.append(":1\r\n"); } else { tx.append("-ERR publish\r\n"); }
        } else if ascii_eq_ci(cmd, "SUBSCRIBE") && aoff.len >= 2 {
            let ch = rx[aoff[1]..aoff[1] + alen[1]];
            tx.append("*3\r\n$9\r\nsubscribe\r\n");
            resp_write_bulk(tx, ch);
            tx.append(":1\r\n");
        } else if ascii_eq_ci(cmd, "QUIT") {
            tx.append("+OK\r\n");
            return pos, true;
        } else {
            tx.append("-ERR unknown command\r\n");
        }
    }
    return pos, false;
}

// Auto-detects binary (`0x474B`) vs RESP3 (`*`) with DoS-bounded RX buffering & 1-byte read handling.
fn serve_connection<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, conn: i64) {
    var rx: u8[>..] = [];
    var tx: u8[>..] = [];
    while true {
        let n = tcp::recv(conn, rx, 10000);
        if n <= 0 { break; }
        if rx.len > MAX_RX_BUF { break; }
        if rx.len == 1 && rx[0] == 0x4B { continue; } // Wait for 2nd magic byte (`0x47`)
        tx.clear();
        var consumed: i64 = 0;
        var quit = false;
        if rx.len >= 2 && rx[0] == 0x4B && rx[1] == 0x47 {
            let c, q = dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
            consumed = c;
            quit = q;
        } else if rx.len >= 1 && rx[0] == '*' {
            let c, q = dispatch_resp3_pipeline(kv, core, dev, s, rx[..], tx);
            consumed = c;
            quit = q;
        } else {
            break;
        }
        if tx.len > 0 {
            if !tcp::send(conn, tx[..], 10000) { break; }
        }
        if consumed > 0 {
            if consumed >= rx.len {
                rx.clear();
            } else {
                var rem: u8[>..] = [];
                rem.append(rx[consumed..]);
                rx.clear();
                rx.append(rem[..]);
            }
        }
        if quit { break; }
    }
    let _ = tcp::close(conn);
}
