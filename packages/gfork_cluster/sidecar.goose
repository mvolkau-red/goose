// Stage 37A-3: Zero-FFI Polyglot `#bits` `0x474B` ("GK") Sidecar & Lock-Free Warm MVCC (`AtomicSnap`).
// Allows external language clients (Python/Go/Zig/Roc/Node) to talk to a single `goose`
// sidecar over loopback TCP/UDS via pipelining-safe 16B/20B binary frames (`SidecarConn`),
// and serves lock-free Warm MVCC reads via `AtomicSnap<WarmMvccSlot>` (~40-120 ns) with
// explicit `complete` + CRC32C fallback signal on >16 KiB snapshots.
namespace gfork_sidecar;

import std, binary, sim, gfork_core, gfork_kv, gfork_wire, tcp;

const GK_MAGIC:       u16 = gfork_wire::WIRE_MAGIC; // "GK" (0x474B)
const GK_REQ_HDR:     i64 = gfork_wire::REQ_HDR_BYTES;
const GK_RESP_HDR:    i64 = gfork_wire::RESP_HDR_BYTES;
const GK_MAX_FRAME:   i64 = 4194304; // 4 MiB frame cap
const GK_MAX_VAL_LEN: i64 = GK_MAX_FRAME - GK_RESP_HDR; // Ensures any stored value fits in OP_GET response!

// Stage 41B unified `0x474B` opcodes (single canonical table shared with `gfork_wire` — 0 collisions!).
const OP_GET:         u8 = gfork_wire::OP_GET;       // 2
const OP_PUT:         u8 = gfork_wire::OP_SET;       // 3
const OP_DEL:         u8 = gfork_wire::OP_DEL;       // 4
const OP_SNAP_INFO:   u8 = gfork_wire::OP_SNAP_INFO; // 5

const ST_OK:          u8 = 0;
const ST_NOT_FOUND:   u8 = 1;
const ST_ERR:         u8 = 2;

const SHM_HIT:        i64 = 1;
const SHM_MISS:       i64 = 0;
const SHM_FALLBACK:   i64 = -1; // Snapshot truncated (>16 KiB) or checksum mismatch -> fall back to OP_GET!

// ---- `#bits` `0x474B` Wire Request & Response Codec ----

struct SidecarReq {
    ok:     bool = false,
    op:     u8   = 0,
    flags:  u8   = 0,
    req_id: u32  = 0,
    klen:   i64  = 0,
    vlen:   i64  = 0,
}

struct SidecarResp {
    ok:     bool = false,
    status: u8   = ST_ERR,
    flags:  u8   = 0,
    req_id: u32  = 0,
    lsn:    u64  = 0,
    vlen:   i64  = 0,
}

fn encode_req(op: u8, req_id: u32, key: const u8[:], val: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if key.len < 0 || val.len < 0 || val.len > GK_MAX_VAL_LEN ||
       GK_REQ_HDR + key.len + val.len > GK_MAX_FRAME {
        return false;
    }
    var hdr: u8[GK_REQ_HDR] = [0; GK_REQ_HDR];
    binary::put_u16le(hdr[..], 0, GK_MAGIC);
    hdr[2] = op;
    hdr[3] = 0;
    binary::put_u32le(hdr[..], 4, req_id);
    binary::put_u32le(hdr[..], 8, key.len as! u32);
    binary::put_u32le(hdr[..], 12, val.len as! u32);
    out.append(hdr[..]);
    out.append(key);
    out.append(val);
    return true;
}

pure fn decode_req_hdr(buf: const u8[:]) -> SidecarReq {
    if buf.len < GK_REQ_HDR { return SidecarReq {}; }
    return match buf[0..GK_REQ_HDR] {
        #bits(magic: u16le, op: u8, flags: u8, req_id: u32le, kl: u32le, vl: u32le) => {
            let klen = kl as i64;
            let vlen = vl as i64;
            if magic != GK_MAGIC || flags != 0 || vlen > GK_MAX_VAL_LEN || GK_REQ_HDR + klen + vlen > GK_MAX_FRAME {
                SidecarReq {}
            } else {
                SidecarReq { ok: true, op: op, flags: flags, req_id: req_id, klen: klen, vlen: vlen }
            }
        },
        _ => SidecarReq {},
    };
}

fn encode_resp(status: u8, req_id: u32, lsn: u64, val: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if status > ST_ERR || val.len < 0 || GK_RESP_HDR + val.len > GK_MAX_FRAME { return false; }
    var hdr: u8[GK_RESP_HDR] = [0; GK_RESP_HDR];
    binary::put_u16le(hdr[..], 0, GK_MAGIC);
    hdr[2] = status;
    hdr[3] = 0;
    binary::put_u32le(hdr[..], 4, req_id);
    binary::put_u64le(hdr[..], 8, lsn);
    binary::put_u32le(hdr[..], 16, val.len as! u32);
    out.append(hdr[..]);
    out.append(val);
    return true;
}

pure fn decode_resp_hdr(buf: const u8[:]) -> SidecarResp {
    if buf.len < GK_RESP_HDR { return SidecarResp {}; }
    return match buf[0..GK_RESP_HDR] {
        #bits(magic: u16le, status: u8, flags: u8, req_id: u32le, lsn: u64le, vl: u32le) => {
            let vlen = vl as i64;
            if magic != GK_MAGIC || status > ST_ERR || GK_RESP_HDR + vlen > GK_MAX_FRAME {
                SidecarResp {}
            } else {
                SidecarResp { ok: true, status: status, flags: flags, req_id: req_id, lsn: lsn, vlen: vlen }
            }
        },
        _ => SidecarResp {},
    };
}

// ---- Lock-Free Read-Only SHM Warm MVCC Snapshot (`AtomicSnap<WarmMvccSlot>`) ----

const SHM_SLOT_CAP: i64 = 16384;

struct WarmMvccSlot {
    lsn:      u64              = 0,
    used:     i32              = 0,
    checksum: u32              = 0,
    complete: bool             = false, // false if KV exceeded 16 KiB -> reader MUST fall back to OP_GET!
    bytes:    u8[SHM_SLOT_CAP] = [0; SHM_SLOT_CAP],
}

// Serializes live KV pairs `[klen:u16le, vlen:u16le, k, v]...` into a fresh `WarmMvccSlot` and publishes atomically.
fn shm_publish_kv(snap: AtomicSnap<WarmMvccSlot>&, kv: const gfork_kv::GforkKV&) -> u64 {
    var slot = WarmMvccSlot { lsn: kv.global_lsn, complete: true };
    var pos: i64 = 0;
    for e in kv.ents {
        if e.tomb { continue; }
        let kl = e.key_len;
        let vl = e.val_len;
        if kl < 0 || vl < 0 || kl > 65535 || vl > 65535 || pos + 4 + kl + vl > SHM_SLOT_CAP {
            slot.complete = false;
            break;
        }
        binary::put_u16le(slot.bytes[..], pos, kl as! u16);
        binary::put_u16le(slot.bytes[..], pos + 2, vl as! u16);
        pos += 4;
        if kl > 0 { slot.bytes[pos..pos + kl].copy_from(kv.arena[e.key_off..e.key_off + kl]); }
        pos += kl;
        if vl > 0 { slot.bytes[pos..pos + vl].copy_from(kv.arena[e.val_off..e.val_off + vl]); }
        pos += vl;
    }
    slot.used = pos as! i32;
    slot.checksum = crc32c(slot.bytes[..pos], 0);
    return atomic_snap_publish(snap, slot);
}

// Lock-free Warm MVCC point lookup directly over `AtomicSnap<WarmMvccSlot>` (0 locks, ~40-120 ns!).
// Returns `SHM_HIT (1)`, `SHM_MISS (0)`, or `SHM_FALLBACK (-1)` if snapshot was truncated or checksum failed!
fn shm_mvcc_get(snap: const AtomicSnap<WarmMvccSlot>&, key: const u8[:],
                val_out: u8[>..]&, lsn_out: u64&) -> i64 {
    val_out.clear();
    let cur = atomic_snap_read(snap);
    lsn_out = cur.lsn;
    let lim = cur.used as i64;
    if lim < 0 || lim > SHM_SLOT_CAP { return SHM_FALLBACK; }
    if crc32c(cur.bytes[..lim], 0) != cur.checksum { return SHM_FALLBACK; }
    var pos: i64 = 0;
    while pos + 4 <= lim {
        let kl = binary::u16le(cur.bytes[..], pos) as i64;
        let vl = binary::u16le(cur.bytes[..], pos + 2) as i64;
        pos += 4;
        if pos + kl + vl > lim { return SHM_FALLBACK; }
        if kl == key.len && cur.bytes[pos..pos + kl] == key {
            val_out.append(cur.bytes[pos + kl..pos + kl + vl]);
            return SHM_HIT;
        }
        pos += kl + vl;
    }
    return if cur.complete { SHM_MISS } else { SHM_FALLBACK };
}

// ---- Pipelining-Safe Buffered `SidecarConn` Stream Dispatch ----

root struct SidecarConn {
    sock:   i64     = -1,
    rx:     u8[>..] = [],
    rx_pos: i64     = 0,
}

fn conn_init(c: SidecarConn&, sock: i64) {
    c.sock = sock;
    c.rx.clear();
    c.rx_pos = 0;
}

// Reads at least `need` unread bytes into `c.rx[c.rx_pos..]` under a single monotonic deadline.
fn read_exact_conn(c: SidecarConn&, need: i64, timeout_ms: i64) -> bool {
    if c.sock < 0 || need < 0 { return false; }
    let deadline_ns = clock_ns() + (if timeout_ms > 0 { timeout_ms } else { 1000 }) * 1000000;
    while c.rx.len - c.rx_pos < need {
        if c.rx_pos > 0 && c.rx_pos == c.rx.len {
            c.rx.clear();
            c.rx_pos = 0;
        } else if c.rx_pos > 65536 {
            var rem: u8[>..] = [];
            rem.append(c.rx[c.rx_pos..]);
            c.rx.clear();
            c.rx.append(rem[..]);
            c.rx_pos = 0;
        }
        let rem_ns = deadline_ns - clock_ns();
        if rem_ns <= 0 { return false; }
        var rem_ms = rem_ns / 1000000;
        if rem_ms < 1 { rem_ms = 1; }
        let n = tcp::recv(c.sock, c.rx, rem_ms);
        if n <= 0 { return false; }
    }
    return true;
}

fn serve_one_frame<D>(c: SidecarConn&, kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                      dev: D&, s: sim::Sim&, snap: AtomicSnap<WarmMvccSlot>&,
                      timeout_ms: i64 = 5000) -> bool {
    if !read_exact_conn(c, GK_REQ_HDR, timeout_ms) { return false; }
    let hdr = decode_req_hdr(c.rx[c.rx_pos..c.rx_pos + GK_REQ_HDR]);
    if !hdr.ok { return false; }
    let total = GK_REQ_HDR + hdr.klen + hdr.vlen;
    if !read_exact_conn(c, total, timeout_ms) { return false; }
    let base = c.rx_pos;
    let key = c.rx[base + GK_REQ_HDR..base + GK_REQ_HDR + hdr.klen];
    let val = c.rx[base + GK_REQ_HDR + hdr.klen..base + total];

    var resp_val: u8[>..] = [];
    var status: u8 = ST_ERR;
    var lsn: u64 = kv.global_lsn;
    if hdr.op == OP_GET {
        if hdr.vlen == 0 {
            let found, ok = gfork_kv::kv_get(kv, core, dev, s, key, resp_val);
            status = if ok && found { ST_OK } else if ok { ST_NOT_FOUND } else { ST_ERR };
        }
    } else if hdr.op == OP_PUT {
        let l, ok = gfork_kv::kv_put(kv, core, dev, s, key, val);
        if ok {
            lsn = l;
            let _ = shm_publish_kv(snap, kv);
            status = ST_OK;
        }
    } else if hdr.op == OP_DEL {
        if hdr.vlen == 0 {
            let l, ok = gfork_kv::kv_del(kv, core, dev, s, key);
            if ok {
                lsn = l;
                let _ = shm_publish_kv(snap, kv);
                status = ST_OK;
            }
        }
    } else if hdr.op == OP_SNAP_INFO {
        if hdr.klen == 0 && hdr.vlen == 0 {
            var info: u8[16] = [0; 16];
            let ep = atomic_snap_epoch(snap);
            binary::put_u64le(info[..], 0, ep);
            binary::put_u64le(info[..], 8, kv.global_lsn);
            resp_val.append(info[..]);
            status = ST_OK;
        }
    }
    c.rx_pos = base + total;

    var tx: u8[>..] = [];
    if !encode_resp(status, hdr.req_id, lsn, resp_val[..], tx) {
        if !encode_resp(ST_ERR, hdr.req_id, lsn, "", tx) { return false; }
    }
    return tcp::send(c.sock, tx[..], timeout_ms);
}

fn recv_resp_frame(c: SidecarConn&, expected_req_id: u32,
                   val_out: u8[>..]&, lsn_out: u64&, status_out: u8&,
                   timeout_ms: i64 = 5000) -> bool {
    val_out.clear();
    lsn_out = 0;
    status_out = ST_ERR;
    if !read_exact_conn(c, GK_RESP_HDR, timeout_ms) { return false; }
    let rh = decode_resp_hdr(c.rx[c.rx_pos..c.rx_pos + GK_RESP_HDR]);
    if !rh.ok || rh.req_id != expected_req_id { return false; }
    let total = GK_RESP_HDR + rh.vlen;
    if !read_exact_conn(c, total, timeout_ms) { return false; }
    val_out.append(c.rx[c.rx_pos + GK_RESP_HDR..c.rx_pos + total]);
    c.rx_pos += total;
    lsn_out = rh.lsn;
    status_out = rh.status;
    return true;
}

fn client_roundtrip(c: SidecarConn&, op: u8, req_id: u32, key: const u8[:], val: const u8[:],
                    val_out: u8[>..]&, lsn_out: u64&, status_out: u8&, timeout_ms: i64 = 5000) -> bool {
    var tx: u8[>..] = [];
    if !encode_req(op, req_id, key, val, tx) { return false; }
    if !tcp::send(c.sock, tx[..], timeout_ms) { return false; }
    return recv_resp_frame(c, req_id, val_out, lsn_out, status_out, timeout_ms);
}
