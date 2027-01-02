// Phase 35 / Stage 35B Track 2: Non-Voting WAL Learner Replicas (`packages/gfork_cluster/learner.goose`).
//   - Linear horizontal read & SSE scaling (`100k+` SSE tabs/node) with **0% write-quorum latency tax**
//     (learners NEVER vote in VSR `PrepareOk` quorums!).
//   - Generic `<D>` over BOTH `SimBlockDev` (fault-injected VOPR) and `DirectIoRing` (live NVMe).
//   - Two-phase atomic `learner_apply_wal_chunk`: pre-validates EVERY frame's CRC32C chain and
//     contiguous LSN BEFORE mutating learner state; skips internal `table_id >= TX_TABLE_ID` records.
//   - Live TCP `learner_pull_tcp` (recv-first loop, fast-fail bad magic, `rid == req_id` check),
//     stale-key-pruning `learner_resync_from_core`, and causal `min_lsn` Read-Your-Writes!
namespace learner;

import std, os, sim, time, binary, ilp, lz4, zstd, gfork_core, gfork_kv, gfork_wire, tcp, string_dictionary;

// Stage 43D: Cross-AZ `OP_WAL_PUSH` compression modes (HARD BAN on compressing localhost `SharedPage<u8>`!).
enum WalCompressMode {
    None, // 0: raw WAL frames
    Lz4,  // 1: 10G intra-region cross-AZ (>= 1 KiB, auto-bail if ratio < 1.25x!)
    Zstd, // 2: WAN cross-region (>= 1 KiB, auto-bail if ratio < 1.25x!)
}

const WAL_PUSH_COMP_MIN: i64 = 1024;

fn encode_wal_push_val(base_lsn: u64, start_pos: i64, raw_frames: const u8[:],
                       mode: WalCompressMode, val_out: u8[>..]&) -> bool {
    val_out.clear();
    if start_pos < 0 || start_pos >= 0x4000000000000000 || raw_frames.len == 0 || 16 + raw_frames.len > gfork_wire::MAX_WIRE_VAL { return false; }
    if mode != WalCompressMode.None && raw_frames.len >= WAL_PUSH_COMP_MIN {
        var cbuf: u8[>..] = [];
        let tag: u64 = if mode == WalCompressMode.Lz4 {
            lz4::compress_block(raw_frames, cbuf);
            1
        } else {
            zstd::compress(raw_frames, cbuf);
            2
        };
        if (cbuf.len + 4) * 5 < raw_frames.len * 4 && 20 + cbuf.len <= gfork_wire::MAX_WIRE_VAL {
            binary::write_u64le(val_out, base_lsn);
            binary::write_u64le(val_out, (start_pos as! u64) | (tag << 62));
            binary::write_u32le(val_out, raw_frames.len as! u32);
            val_out.append(cbuf[..]);
            return true;
        }
    }
    binary::write_u64le(val_out, base_lsn);
    binary::write_u64le(val_out, start_pos as! u64);
    val_out.append(raw_frames);
    return true;
}

enum LearnerReadStatus {
    Hit,
    NotFound,
    Stale,
    IoErr,
}

enum LearnerPullStatus {
    Ok,
    NeedResync,
    CrcErr,
    NetErr,
    IoErr,
}

struct VerifiedFrame {
    off:       i64 = 0,
    total_len: i64 = 0,
    key_len:   i64 = 0,
    op:        u8  = 0,
    table_id:  u8  = 0,
    lsn:       u64 = 0,
    frame_crc: u32 = 0,
}

struct WalLearner {
    id:               i64  = 0,
    is_voting:        bool = false, // Strictly non-voting: 0% VSR write-quorum tax!
    applied_lsn:      u64  = 0,
    wal_base_lsn:     u64  = 0,
    wal_pos:          i64  = 0,
    wal_crc:          u32  = 0,
    frames_applied:   i64  = 0,
    resyncs:          i64  = 0,
    crc_errors:       i64  = 0,
    last_sync_mono_ms: i64 = 0, // Stage 53B: bounded-staleness wall/mono watermark
}

fn learner_init(lr: WalLearner&, id: i64) {
    lr.id = id;
    lr.is_voting = false;
    lr.applied_lsn = 0;
    lr.wal_base_lsn = 0;
    lr.wal_pos = 0;
    lr.wal_crc = 0;
    lr.frames_applied = 0;
    lr.resyncs = 0;
    lr.crc_errors = 0;
    lr.last_sync_mono_ms = 0;
}

// Generic atomic two-phase CRC32C-validated WAL chunk consumer (reused by KV, Search, Columns, & #view).
// Phase 1 pre-validates every frame (CRC32C chain, strict contiguity, overflow-safe LSN) BEFORE mutating `lr`.
// Phase 2 invokes `F(op: u8, table_id: u8, lsn: u64, key: const u8[:], val: const u8[:]) -> bool`
// for every frame with `lsn > lr.applied_lsn` (aborting immediately with `IoErr` on `false`).
fn learner_apply_wal_chunk_with<F>(lr: WalLearner&, raw: const u8[:],
                                   base_lsn: u64, start_pos: i64) -> LearnerPullStatus, i64 {
    var chk_base = lr.wal_base_lsn;
    var chk_pos = lr.wal_pos;
    var chk_crc = lr.wal_crc;
    if base_lsn < chk_base {
        return LearnerPullStatus.Ok, 0;
    }
    if base_lsn != chk_base {
        if lr.applied_lsn < base_lsn {
            lr.resyncs += 1;
            return LearnerPullStatus.NeedResync, 0;
        }
        chk_base = base_lsn;
        chk_pos = 0;
        chk_crc = 0;
    }
    var skip: i64 = 0;
    if start_pos != chk_pos {
        if base_lsn == chk_base && start_pos >= 0 && start_pos < chk_pos {
            let s_off = chk_pos - start_pos;
            if raw.len <= s_off { return LearnerPullStatus.Ok, 0; }
            skip = s_off;
        } else {
            lr.resyncs += 1;
            return LearnerPullStatus.NeedResync, 0;
        }
    }

    var frames: VerifiedFrame[>..] = [];
    var v_off: i64 = skip;
    var v_crc = chk_crc;
    var v_lsn = lr.applied_lsn;
    var prev_lsn: u64 = 0;
    var has_prev = false;
    while v_off < raw.len {
        let fr = gfork_core::decode_wal_frame(raw[v_off..], v_crc);
        if !fr.ok || fr.total_len <= 0 || fr.total_len > raw.len - v_off {
            lr.crc_errors += 1;
            return LearnerPullStatus.CrcErr, 0;
        }
        if has_prev && (prev_lsn == gfork_core::U64_MAX || fr.lsn != prev_lsn + 1) {
            lr.resyncs += 1;
            return LearnerPullStatus.NeedResync, 0;
        }
        if fr.lsn > v_lsn {
            if v_lsn == gfork_core::U64_MAX || fr.lsn != v_lsn + 1 {
                lr.resyncs += 1;
                return LearnerPullStatus.NeedResync, 0;
            }
            v_lsn = fr.lsn;
        }
        frames.push(VerifiedFrame {
            off: v_off, total_len: fr.total_len, key_len: fr.key_len,
            op: fr.op, table_id: fr.table_id, lsn: fr.lsn, frame_crc: fr.frame_crc,
        });
        prev_lsn = fr.lsn;
        has_prev = true;
        v_crc = fr.frame_crc;
        v_off += fr.total_len;
    }

    lr.wal_base_lsn = chk_base;
    lr.wal_pos = chk_pos;
    lr.wal_crc = chk_crc;
    var applied: i64 = 0;
    for fr in frames {
        let k_off = fr.off + gfork_core::WAL_REC_HDR;
        let k_end = k_off + fr.key_len;
        let v_end = fr.off + fr.total_len;
        if fr.lsn > lr.applied_lsn {
            if !F(fr.op, fr.table_id, fr.lsn, raw[k_off..k_end], raw[k_end..v_end]) {
                return LearnerPullStatus.IoErr, applied;
            }
            lr.applied_lsn = fr.lsn;
            lr.frames_applied += 1;
            applied += 1;
        }
        lr.wal_crc = fr.frame_crc;
        lr.wal_pos += fr.total_len;
    }
    lr.last_sync_mono_ms = clock_ns() / 1000000;
    return LearnerPullStatus.Ok, applied;
}

fn learner_apply_kv_op<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                          dev: D&, s: sim::Sim&, op: u8, tid: u8,
                          k: const u8[:], v: const u8[:]) -> bool {
    if tid >= gfork_core::STREAM_TABLE_ID { return true; }
    if op == gfork_core::OP_PUT {
        let _, ok = gfork_kv::kv_put(kv, core, dev, s, k, v);
        return ok;
    }
    if op == gfork_core::OP_DEL {
        let _, ok = gfork_kv::kv_del(kv, core, dev, s, k);
        return ok;
    }
    return true;
}

// Atomically validates AND applies a contiguous chunk of raw CRC32C-chained WAL frames to `GforkKV`.
// Stage 53B: Mirrors `lr.applied_lsn` into `kv.global_lsn` so learner KV LSN never drifts behind applied WAL!
fn learner_apply_wal_chunk<D>(lr: WalLearner&, kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                              dev: D&, s: sim::Sim&,
                              raw: const u8[:], base_lsn: u64, start_pos: i64) -> LearnerPullStatus, i64 {
    let st, applied = learner_apply_wal_chunk_with(lr, raw, base_lsn, start_pos) { op, tid, _, k, v =>
        learner_apply_kv_op(kv, core, dev, s, op, tid, k, v)
    };
    if lr.applied_lsn > kv.global_lsn { kv.global_lsn = lr.applied_lsn; }
    return st, applied;
}

// Generic simulation WAL pull invoking `F(op, table_id, lsn, key, val) -> bool` on every new committed frame
// (shared by `GforkKV`, `#record` + `#view` DBSP engines, `GforkColumns`, and CDC consumers!).
fn learner_pull_sim_with<F>(lr: WalLearner&, primary_core: const gfork_core::GforkCore&) -> LearnerPullStatus, i64 {
    if lr.applied_lsn < primary_core.wal_archive_base_lsn ||
       (primary_core.wal_archive_base_crc != 0 && lr.wal_base_lsn != primary_core.wal_archive_base_lsn) {
        lr.resyncs += 1;
        return LearnerPullStatus.NeedResync, 0;
    }
    let start_pos = if lr.wal_base_lsn != primary_core.wal_archive_base_lsn { 0 } else { lr.wal_pos };
    if start_pos < 0 || start_pos > primary_core.wal_archive.len {
        lr.resyncs += 1;
        return LearnerPullStatus.NeedResync, 0;
    }
    return learner_apply_wal_chunk_with(lr, primary_core.wal_archive[start_pos..],
                                        primary_core.wal_archive_base_lsn, start_pos) { op, tid, lsn, k, v =>
        F(op, tid, lsn, k, v)
    };
}

// Local / simulation WAL pull from a primary `GforkCore` (zero VSR quorum overhead!).
fn learner_pull_sim<D>(lr: WalLearner&, kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                       dev: D&, s: sim::Sim&,
                       primary_core: const gfork_core::GforkCore&) -> LearnerPullStatus, i64 {
    return learner_pull_sim_with(lr, primary_core) { op, tid, _, k, v =>
        learner_apply_kv_op(kv, core, dev, s, op, tid, k, v)
    };
}

// Live TCP WAL pull over `gfork_wire::OP_WAL_TAIL` (`packages/tcp`).
// Calls `tcp::recv` first, fails fast on bad magic or oversized payload, and verifies `rid == req_id`.
fn learner_pull_tcp<D>(lr: WalLearner&, kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                       dev: D&, s: sim::Sim&, conn: i64, req_id: u32) -> LearnerPullStatus, i64 {
    var key24: u8[>..] = [];
    binary::write_u64le(key24, lr.applied_lsn);
    binary::write_u64le(key24, lr.wal_pos as! u64);
    binary::write_u64le(key24, lr.wal_base_lsn);
    var tx: u8[>..] = [];
    gfork_wire::encode_req(gfork_wire::OP_WAL_TAIL, req_id, key24[..], "", tx);
    if !tcp::send(conn, tx[..], 5000) { return LearnerPullStatus.NetErr, 0; }

    var rx: u8[>..] = [];
    var status: u8 = 0;
    var rid: u32 = 0;
    var rlsn: u64 = 0;
    var voff: i64 = 0;
    var vlen: i64 = 0;
    var pos: i64 = 0;
    var decoded = false;
    for _ in 0..512 {
        let n = tcp::recv(conn, rx, 5000);
        if n <= 0 || rx.len > gfork_wire::MAX_RX_BUF { break; }
        if rx.len >= 2 && (rx[0] != 0x4B || rx[1] != 0x47) { break; }
        if rx.len >= gfork_wire::RESP_HDR_BYTES {
            let hdr_vlen = binary::u32le(rx[..], 16);
            if hdr_vlen > gfork_wire::MAX_WIRE_VAL { break; }
        }
        pos = 0;
        if gfork_wire::decode_resp(rx[..], pos, status, rid, rlsn, voff, vlen) {
            decoded = true;
            break;
        }
    }
    if !decoded || rid != req_id || pos != rx.len { return LearnerPullStatus.NetErr, 0; }
    let payload = rx[voff..voff + vlen];
    if status != gfork_wire::ST_OK {
        if payload == "NEED_RESYNC" {
            lr.resyncs += 1;
            return LearnerPullStatus.NeedResync, 0;
        }
        return LearnerPullStatus.NetErr, 0;
    }
    if payload.len < 16 { return LearnerPullStatus.NetErr, 0; }
    let base_lsn = binary::u64le(payload, 0);
    let start_pos = binary::u64le(payload, 8) as i64;
    return learner_apply_wal_chunk(lr, kv, core, dev, s, payload[16..], base_lsn, start_pos);
}

// Stage 41B Credit-Paced Primary -> Learner WAL Push over `gfork_wire::OP_WAL_PUSH`!
// Consumes 1 credit from `cw` before pushing `(base_lsn, start_pos, raw_frames)` over TCP,
// releases the credit strictly upon receiving learner ack `ST_OK`, and returns `(ok, learner_applied_lsn)`.
fn learner_push_tcp(conn: i64, req_id: u32, cw: ilp::CreditWindow&, rope: ilp::DbrRope&,
                    base_lsn: u64, start_pos: i64, raw_frames: const u8[:],
                    timeout_ms: i64 = 3000, compress: WalCompressMode = WalCompressMode.None) -> bool, u64 {
    if raw_frames.len == 0 || 16 + raw_frames.len > gfork_wire::MAX_WIRE_VAL { return false, 0; }
    let dec = ilp::credit_decide(cw, ilp::OverflowPolicy.BlockCredit, rope, "/wal_push", false, req_id);
    if dec != ilp::PushDecision.Admitted { return false, 0; }
    var val: u8[>..] = [];
    if !encode_wal_push_val(base_lsn, start_pos, raw_frames, compress, val) {
        let _ = ilp::credit_release_rope(cw, rope, 1);
        return false, 0;
    }
    var tx: u8[>..] = [];
    gfork_wire::encode_req(gfork_wire::OP_WAL_PUSH, req_id, "", val[..], tx);
    if !tcp::send(conn, tx[..], timeout_ms) {
        let _ = ilp::credit_release_rope(cw, rope, 1);
        return false, 0;
    }
    var rx: u8[>..] = [];
    var status: u8 = 0; var rid: u32 = 0; var rlsn: u64 = 0; var voff: i64 = 0; var vlen: i64 = 0;
    var pos: i64 = 0;
    var decoded = false;
    for _ in 0..512 {
        let n = tcp::recv(conn, rx, timeout_ms);
        if n <= 0 || rx.len > gfork_wire::MAX_RX_BUF { break; }
        if rx.len >= 2 && (rx[0] != 0x4B || rx[1] != 0x47) { break; }
        if rx.len >= gfork_wire::RESP_HDR_BYTES {
            let hdr_vlen = binary::u32le(rx[..], 16) as i64;
            if hdr_vlen > gfork_wire::MAX_WIRE_VAL { break; }
        }
        pos = 0;
        if gfork_wire::decode_resp(rx[..], pos, status, rid, rlsn, voff, vlen) {
            decoded = true;
            break;
        }
    }
    let _ = ilp::credit_release_rope(cw, rope, 1);
    if !decoded || rid != req_id || pos != rx.len || status != gfork_wire::ST_OK { return false, 0; }
    return true, rlsn;
}

// Stage 43B: Pipelined N-in-flight `CreditWindow`-paced primary -> learner WAL push (eliminates 1-RTT lockstep!).
root struct WalPushPipeline {
    in_flight_rids: u32[>..] = [],
    rx_buf:         u8[>..]  = [],
    last_acked_lsn: u64      = 0,
    submitted:      i64      = 0,
    acked:          i64      = 0,
}

fn push_pipe_init(p: WalPushPipeline&) {
    p.in_flight_rids.clear();
    p.rx_buf.clear();
    p.last_acked_lsn = 0;
    p.submitted = 0;
    p.acked = 0;
}

// Submits one `OP_WAL_PUSH` frame without blocking for its ACK (up to `cw.max_in_flight` in flight!).
fn push_pipe_submit(p: WalPushPipeline&, conn: i64, req_id: u32,
                    cw: ilp::CreditWindow&, rope: ilp::DbrRope&,
                    base_lsn: u64, start_pos: i64, raw_frames: const u8[:],
                    timeout_ms: i64 = 3000, compress: WalCompressMode = WalCompressMode.None) -> bool {
    if raw_frames.len == 0 || 16 + raw_frames.len > gfork_wire::MAX_WIRE_VAL { return false; }
    let dec = ilp::credit_decide(cw, ilp::OverflowPolicy.BlockCredit, rope, "/wal_push", false, req_id);
    if dec != ilp::PushDecision.Admitted { return false; }
    var val: u8[>..] = [];
    if !encode_wal_push_val(base_lsn, start_pos, raw_frames, compress, val) {
        let _ = ilp::credit_release_rope(cw, rope, 1);
        return false;
    }
    var tx: u8[>..] = [];
    gfork_wire::encode_req(gfork_wire::OP_WAL_PUSH, req_id, "", val[..], tx);
    if !tcp::send(conn, tx[..], timeout_ms) {
        let _ = ilp::credit_release_rope(cw, rope, 1);
        return false;
    }
    p.in_flight_rids.push(req_id);
    p.submitted += 1;
    return true;
}

// Drains `want_acks` (or all in-flight if `want_acks <= 0`) ACKs from `conn`, releasing credits strictly in order!
fn push_pipe_drain_acks(p: WalPushPipeline&, conn: i64,
                        cw: ilp::CreditWindow&, rope: ilp::DbrRope&,
                        want_acks: i64 = 0, timeout_ms: i64 = 3000) -> i64, bool {
    let target = if want_acks <= 0 || want_acks > p.in_flight_rids.len { p.in_flight_rids.len } else { want_acks };
    if target == 0 { return 0, true; }
    var got: i64 = 0;
    var status: u8 = 0; var rid: u32 = 0; var rlsn: u64 = 0; var voff: i64 = 0; var vlen: i64 = 0;
    while got < target {
        var pos: i64 = 0;
        var decoded = false;
        if p.rx_buf.len >= gfork_wire::RESP_HDR_BYTES {
            decoded = gfork_wire::decode_resp(p.rx_buf[..], pos, status, rid, rlsn, voff, vlen);
        }
        if !decoded {
            let n = tcp::recv(conn, p.rx_buf, timeout_ms);
            if n <= 0 || p.rx_buf.len > gfork_wire::MAX_RX_BUF { return got, false; }
            if p.rx_buf.len >= 2 && (p.rx_buf[0] != 0x4B || p.rx_buf[1] != 0x47) { return got, false; }
            continue;
        }
        let rem = p.rx_buf.len - pos;
        if rem > 0 { copy_from(p.rx_buf[..rem], p.rx_buf[pos..pos + rem]); }
        p.rx_buf.pop_n(pos);
        let expect_rid = p.in_flight_rids[0];
        let rrem = p.in_flight_rids.len - 1;
        for i in 0..rrem { p.in_flight_rids[i] = p.in_flight_rids[i + 1]; }
        let _ = p.in_flight_rids.pop();
        let _ = ilp::credit_release_rope(cw, rope, 1);
        if rid != expect_rid || status != gfork_wire::ST_OK { return got, false; }
        if rlsn > p.last_acked_lsn { p.last_acked_lsn = rlsn; }
        p.acked += 1;
        got += 1;
    }
    return got, true;
}

// Learner-side handler for `gfork_wire::OP_WAL_PUSH` (val = `[base_lsn:8][start_pos:8][raw_wal_frames]`).
fn learner_handle_wal_push<D>(lr: WalLearner&, kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                              dev: D&, s: sim::Sim&, req_id: u32, val: const u8[:], tx: u8[>..]&) -> bool {
    if val.len < 16 {
        gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, lr.applied_lsn, "BAD_WAL_PUSH", tx);
        return false;
    }
    let base_lsn = binary::u64le(val, 0);
    let raw_sp = binary::u64le(val, 8);
    let ctag = raw_sp >> 62;
    let start_pos = (raw_sp & 0x3FFFFFFFFFFFFFFF) as i64;
    var dec_buf: u8[>..] = [];
    if ctag != 0 {
        if ctag == 3 || val.len < 20 {
            gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, lr.applied_lsn, "BAD_WAL_COMP", tx);
            return false;
        }
        let orig_len: i64 = binary::u32le(val, 16);
        if orig_len <= 0 || orig_len > gfork_wire::MAX_WIRE_VAL {
            gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, lr.applied_lsn, "BAD_WAL_COMP", tx);
            return false;
        }
        let dok = if ctag == 1 {
            lz4::decompress_block(val[20..], dec_buf, orig_len) && dec_buf.len == orig_len
        } else {
            zstd::decompress(val[20..], dec_buf, orig_len) && dec_buf.len == orig_len
        };
        if !dok {
            gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, lr.applied_lsn, "BAD_WAL_COMP", tx);
            return false;
        }
    }
    let frames = if ctag != 0 { dec_buf[..] } else { val[16..] };
    let st, _ = learner_apply_wal_chunk(lr, kv, core, dev, s, frames, base_lsn, start_pos);
    if st == LearnerPullStatus.Ok {
        gfork_wire::encode_resp(gfork_wire::ST_OK, req_id, lr.applied_lsn, "PUSH_ACK", tx);
        return true;
    }
    if st == LearnerPullStatus.NeedResync {
        gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, lr.applied_lsn, "NEED_RESYNC", tx);
        return false;
    }
    gfork_wire::encode_resp(gfork_wire::ST_ERR, req_id, lr.applied_lsn, "BAD_WAL_CRC", tx);
    return false;
}

// Causal RYW wait helper: invokes `Poll()` until `lr.applied_lsn >= min_lsn` or `timeout_ms` elapses!
fn wait_for_lsn<Poll>(lr: WalLearner&, min_lsn: u64, timeout_ms: i64) -> bool {
    if lr.applied_lsn >= min_lsn { return true; }
    let t0 = time::mono_from_ns(clock_ns());
    let lim = if timeout_ms < 0 { 0 } else { timeout_ms };
    loop {
        Poll();
        if lr.applied_lsn >= min_lsn { return true; }
        if time::mono_elapsed_ms(time::mono_from_ns(clock_ns()), t0) >= lim { return false; }
        sleep_ms(1);
    }
}

// Full point-in-time snapshot catch-up when a learner falls behind primary `rotate_wal`.
// Pre-validates primary's WAL archive (failing closed on corruption), prunes stale/deleted keys
// from existing `kv`, skips internal `TX_TABLE_ID` records, and advances cursor cleanly!
fn learner_resync_from_core<DP, DL>(lr: WalLearner&, kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                                    dev: DL&, s: sim::Sim&,
                                    primary_core: const gfork_core::GforkCore&, primary_dev: DP&) -> bool {
    let target_lsn = primary_core.bounds.tail;
    var snap = gfork_core::TempSnap {};
    if !gfork_core::snap_as_of(primary_core, primary_dev, s, target_lsn, snap) || !snap.valid {
        return false;
    }
    // Pre-validate primary's current WAL archive up to `target_lsn` BEFORE mutating learner state.
    var new_pos: i64 = 0;
    var new_crc: u32 = primary_core.wal_archive_base_crc;
    while new_pos < primary_core.wal_archive.len {
        let fr = gfork_core::decode_wal_frame(primary_core.wal_archive[new_pos..], new_crc);
        if !fr.ok || fr.total_len <= 0 { return false; }
        if fr.lsn > target_lsn { break; }
        new_crc = fr.frame_crc;
        new_pos += fr.total_len;
    }

    // O(N + M) stale-key detection using SwissTable `string_dictionary` (eliminates O(N*M) scan!).
    var live_set = string_dictionary<u8> {};
    for rec in snap.recs {
        if rec.deleted || rec.table_id >= gfork_core::STREAM_TABLE_ID { continue; }
        let _ = insert(live_set, snap.arena[rec.k_off..rec.k_off + rec.k_len], 1 as u8);
    }
    var stale_keys: u8[>..] = [];
    var stale_offs: i64[>..] = [];
    var stale_lens: i64[>..] = [];
    for ei in 0..kv.ents.len {
        let ent = kv.ents[ei];
        if ent.tomb { continue; }
        let ek = gfork_kv::entry_key(kv, ei);
        if !contains(live_set, ek) {
            stale_offs.push(stale_keys.len);
            stale_lens.push(ek.len);
            stale_keys.append(ek);
        }
    }
    for si in 0..stale_offs.len {
        let sk = stale_keys[stale_offs[si]..stale_offs[si] + stale_lens[si]];
        let _, ok_d = gfork_kv::kv_del(kv, core, dev, s, sk);
        if !ok_d { return false; }
    }

    for rec in snap.recs {
        if rec.deleted || rec.table_id >= gfork_core::STREAM_TABLE_ID { continue; }
        let k = snap.arena[rec.k_off..rec.k_off + rec.k_len];
        let v = snap.arena[rec.v_off..rec.v_off + rec.v_len];
        let _, ok = gfork_kv::kv_put(kv, core, dev, s, k, v);
        if !ok { return false; }
    }
    lr.applied_lsn = target_lsn;
    if target_lsn > kv.global_lsn { kv.global_lsn = target_lsn; }
    lr.last_sync_mono_ms = clock_ns() / 1000000;
    lr.wal_base_lsn = primary_core.wal_archive_base_lsn;
    lr.wal_pos = new_pos;
    lr.wal_crc = new_crc;
    return true;
}

// Causal Read-Your-Writes + optional bounded-staleness (`max_staleness_ms`) read on a non-voting WAL learner:
// returns `Stale` immediately if `lr.applied_lsn < min_lsn` OR staleness exceeds `max_staleness_ms`!
fn learner_get_ryw<D>(lr: const WalLearner&, kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                      dev: D&, s: sim::Sim&, key: const u8[:], min_lsn: u64,
                      out: u8[>..]&, max_staleness_ms: i64 = 0, now_mono_ms: i64 = 0) -> LearnerReadStatus, u64 {
    out.clear();
    if lr.applied_lsn < min_lsn {
        return LearnerReadStatus.Stale, lr.applied_lsn;
    }
    if max_staleness_ms > 0 {
        let now_m = if now_mono_ms > 0 { now_mono_ms } else { clock_ns() / 1000000 };
        if lr.last_sync_mono_ms == 0 || (now_m - lr.last_sync_mono_ms) > max_staleness_ms {
            return LearnerReadStatus.Stale, lr.applied_lsn;
        }
    }
    let found, ok = gfork_kv::kv_get(kv, core, dev, s, key, out);
    if !ok { return LearnerReadStatus.IoErr, lr.applied_lsn; }
    if !found { return LearnerReadStatus.NotFound, lr.applied_lsn; }
    return LearnerReadStatus.Hit, lr.applied_lsn;
}

// ---- Stage 37C: In-Process O(Delta) `SharedPage<u8>` WAL Learner Transport ----
// Unifies in-process multi-core `web_rt` read replicas and cross-node TCP WAL learners on ONE
// CRC32C-verified protocol (`learner_apply_wal_chunk`): 0 O(N) full-state copy, 0 ABA/UAF races!
// Shared page wire header (28 bytes): `[u32le "GWAL"][u64le base_lsn][u64le start_pos][u64le payload_len][raw WAL bytes...]`.
const SHARED_WAL_HDR_BYTES: i64 = gfork_core::SHARED_WAL_HDR_BYTES;

// Packs a raw WAL delta slice into an immutable atomic-refcounted `linear SharedPage<u8>` (delegates to `gfork_core`).
fn learner_pack_shared_chunk(raw: const u8[:], base_lsn: u64, start_pos: i64) -> linear SharedPage<u8>, bool {
    return gfork_core::pack_shared_wal_delta(raw, base_lsn, start_pos);
}

// Generic zero-copy `linear SharedPage<u8>` WAL delta consumer delegating to `learner_apply_wal_chunk_with<F>`.
fn learner_apply_shared_page_with<F>(lr: WalLearner&,
                                     page: linear SharedPage<u8>) -> LearnerPullStatus, i64 {
    defer shared_release(page);
    let view = shared_view(page);
    let nbytes = view.len;
    if nbytes < SHARED_WAL_HDR_BYTES { return LearnerPullStatus.CrcErr, 0; }
    if binary::u32le(view, 0) != gfork_core::SHARED_WAL_MAGIC { return LearnerPullStatus.CrcErr, 0; }
    let base_lsn = binary::u64le(view, 4);
    let start_u  = binary::u64le(view, 12);
    let pay_u    = binary::u64le(view, 20);
    if start_u > 0x7FFFFFFFFFFFFFFF || pay_u == 0 || pay_u > ((nbytes - SHARED_WAL_HDR_BYTES) as! u64) {
        return LearnerPullStatus.CrcErr, 0;
    }
    let start_pos = start_u as! i64;
    let pay_len   = pay_u as! i64;
    return learner_apply_wal_chunk_with(lr, view[SHARED_WAL_HDR_BYTES..SHARED_WAL_HDR_BYTES + pay_len], base_lsn, start_pos, F);
}

// Applies one immutable `linear SharedPage<u8>` WAL delta page to a KV learner and releases the page.
fn learner_apply_shared_page<D>(lr: WalLearner&, kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                                dev: D&, s: sim::Sim&,
                                page: linear SharedPage<u8>) -> LearnerPullStatus, i64 {
    return learner_apply_shared_page_with(lr, page) { op, tid, _, k, v =>
        learner_apply_kv_op(kv, core, dev, s, op, tid, k, v)
    };
}

// Per-worker cursor state eliminating slow-worker Head-of-Line (HoL) freeze in SharedPage broadcast.
struct WorkerWalCursor {
    tid:          i64  = -1,
    base_lsn:     u64  = 0,
    sent_lsn:     u64  = 0,
    pos:          i64  = 0,
    need_catchup: bool = false,
    misses:       i64  = 0,
}

root struct SharedBroadcaster {
    workers: WorkerWalCursor[>..] = [],
}

fn broadcaster_init(b: SharedBroadcaster&, worker_tids: const i64[:],
                    base_lsn: u64 = 0, pos: i64 = 0) {
    let p = if pos < 0 { 0 } else { pos };
    b.workers.clear();
    for tid in worker_tids {
        b.workers.push(WorkerWalCursor { tid: tid, base_lsn: base_lsn, sent_lsn: base_lsn, pos: p });
    }
}

// Re-attaches a slow worker after it has caught up from WAL/resync to `(base_lsn, pos)` (optional `sent_lsn`).
fn broadcaster_reattach(b: SharedBroadcaster&, tid: i64, base_lsn: u64, pos: i64,
                        sent_lsn: u64 = 0) -> bool {
    if pos < 0 { return false; }
    let eff_lsn = if sent_lsn > base_lsn { sent_lsn } else { base_lsn };
    for i in 0..b.workers.len {
        if b.workers[i].tid == tid {
            b.workers[i].base_lsn = base_lsn;
            b.workers[i].sent_lsn = eff_lsn;
            b.workers[i].pos = pos;
            b.workers[i].need_catchup = false;
            return true;
        }
    }
    return false;
}

#if TARGET_OS != "wasi" {
// Broadcasts new primary WAL archive bytes per-worker without slow-worker HoL freeze:
//   - Healthy workers at the same `pos` share ONE frozen `SharedPage<u8>` (O(1) `shared_clone`).
//   - Each accepting worker advances its OWN `(pos, sent_lsn)` independently (`sent += 1`).
//   - A worker that lags across WAL rotation (`sent_lsn < cur_base`), has an invalid cursor, or hits
//     a full mailbox (`shared_mput == false`) is detached (`need_catchup = true`) so healthy workers
//     keep streaming at O(delta) with zero quadratic re-broadcasts!
fn learner_broadcast_hub(b: SharedBroadcaster&, primary_core: const gfork_core::GforkCore&) -> i64 {
    if b.workers.len == 0 { return 0; }
    let cur_base = primary_core.wal_archive_base_lsn;
    let cur_tail = primary_core.bounds.tail;
    let cur_len = primary_core.wal_archive.len;
    var sent: i64 = 0;

    // Normalize rotation & cursor bounds fail-closed first.
    for i in 0..b.workers.len {
        if b.workers[i].need_catchup { continue; }
        if b.workers[i].base_lsn != cur_base {
            if primary_core.wal_archive_base_crc != 0 || b.workers[i].sent_lsn < cur_base {
                b.workers[i].need_catchup = true;
                b.workers[i].misses += 1;
            } else {
                b.workers[i].base_lsn = cur_base;
                b.workers[i].pos = 0;
            }
        } else if b.workers[i].pos < 0 || b.workers[i].pos > cur_len {
            b.workers[i].need_catchup = true;
            b.workers[i].misses += 1;
        }
    }

    // Group active workers sharing identical `pos` so 1 pack serves the entire synced cohort.
    var visited: u8[>..] = [];
    visited.resize(b.workers.len, 0);
    for i in 0..b.workers.len {
        if visited[i] != 0 || b.workers[i].need_catchup { continue; }
        let p = b.workers[i].pos;
        if p >= cur_len { visited[i] = 1; continue; }
        let sp, ok = learner_pack_shared_chunk(primary_core.wal_archive[p..], cur_base, p);
        defer shared_release(sp);
        if !ok {
            for j in i..b.workers.len {
                if !b.workers[j].need_catchup && b.workers[j].pos == p { visited[j] = 1; }
            }
            continue;
        }
        for j in i..b.workers.len {
            if visited[j] != 0 || b.workers[j].need_catchup || b.workers[j].pos != p { continue; }
            visited[j] = 1;
            let c = shared_clone(sp);
            if shared_bytes(c) == 0 {
                shared_release(c);
                continue;
            }
            if shared_mput(b.workers[j].tid, c) {
                b.workers[j].pos = cur_len;
                if cur_tail > b.workers[j].sent_lsn { b.workers[j].sent_lsn = cur_tail; }
                sent += 1;
            } else {
                b.workers[j].need_catchup = true;
                b.workers[j].misses += 1;
            }
        }
    }
    return sent;
}

// Legacy single-cursor broadcast helper preserved for backward compatibility.
fn learner_broadcast_shared(primary_core: const gfork_core::GforkCore&,
                            from_base_lsn: u64&, from_pos: i64&,
                            worker_tids: const i64[:]) -> i64 {
    if worker_tids.len == 0 { return 0; }
    if from_base_lsn != primary_core.wal_archive_base_lsn {
        if primary_core.wal_archive_base_crc != 0 { return 0; }
        from_base_lsn = primary_core.wal_archive_base_lsn;
        from_pos = 0;
    }
    if from_pos < 0 || from_pos >= primary_core.wal_archive.len { return 0; }
    let raw = primary_core.wal_archive[from_pos..];
    let sp, ok = learner_pack_shared_chunk(raw, primary_core.wal_archive_base_lsn, from_pos);
    defer shared_release(sp);
    if !ok { return 0; }
    var sent: i64 = 0;
    for tid in worker_tids {
        let c = shared_clone(sp);
        if shared_bytes(c) == 0 {
            shared_release(c);
            continue;
        }
        if shared_mput(tid, c) { sent += 1; }
    }
    if sent == worker_tids.len { from_pos = primary_core.wal_archive.len; }
    return sent;
}

// Generic non-blocking worker-side drain invoking callback `F(op, table_id, lsn, k, v) -> bool`.
fn learner_drain_shared_with<F>(lr: WalLearner&, max_pages: i64 = 64) -> LearnerPullStatus, i64 {
    var total: i64 = 0;
    let lim = if max_pages < 1 { 1 } else { max_pages };
    for _ in 0..lim {
        let pg, ok = shared_mpoll<u8>();
        if !ok {
            shared_release(pg);
            break;
        }
        let st, applied = learner_apply_shared_page_with(lr, pg, F);
        total += applied;
        if st != LearnerPullStatus.Ok { return st, total; }
    }
    return LearnerPullStatus.Ok, total;
}

// Non-blocking worker-side drain: pops up to `max_pages` frozen WAL delta `SharedPage<u8>`s from
// the current thread's mailbox and applies each atomically through `learner_apply_wal_chunk`.
fn learner_drain_shared<D>(lr: WalLearner&, kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                           dev: D&, s: sim::Sim&, max_pages: i64 = 64) -> LearnerPullStatus, i64 {
    return learner_drain_shared_with(lr, max_pages) { op, tid, _, k, v =>
        learner_apply_kv_op(kv, core, dev, s, op, tid, k, v)
    };
}
}
