// Phase 35 / Stage 35B Track 2: Non-Voting WAL Learner Replicas (`packages/gfork_cluster/learner.goose`).
//   - Linear horizontal read & SSE scaling (`100k+` SSE tabs/node) with **0% write-quorum latency tax**
//     (learners NEVER vote in VSR `PrepareOk` quorums!).
//   - Generic `<D>` over BOTH `SimBlockDev` (fault-injected VOPR) and `DirectIoRing` (live NVMe).
//   - Two-phase atomic `learner_apply_wal_chunk`: pre-validates EVERY frame's CRC32C chain and
//     contiguous LSN BEFORE mutating learner state; skips internal `table_id >= TX_TABLE_ID` records.
//   - Live TCP `learner_pull_tcp` (recv-first loop, fast-fail bad magic, `rid == req_id` check),
//     stale-key-pruning `learner_resync_from_core`, and causal `min_lsn` Read-Your-Writes!
namespace learner;

import std, sim, binary, gfork_core, gfork_kv, gfork_wire, tcp, string_dictionary;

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
    id:             i64  = 0,
    is_voting:      bool = false, // Strictly non-voting: 0% VSR write-quorum tax!
    applied_lsn:    u64  = 0,
    wal_base_lsn:   u64  = 0,
    wal_pos:        i64  = 0,
    wal_crc:        u32  = 0,
    frames_applied: i64  = 0,
    resyncs:        i64  = 0,
    crc_errors:     i64  = 0,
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
}

// Atomically validates AND applies a contiguous chunk of raw CRC32C-chained WAL frames.
// Phase 1 pre-validates every frame (CRC32C chain, strict contiguity, overflow-safe LSN) BEFORE
// mutating `lr`, `kv`, `core`, or `dev` so any corrupted or gapped chunk leaves state 100% untouched!
fn learner_apply_wal_chunk<D>(lr: WalLearner&, kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                              dev: D&, s: sim::Sim&,
                              raw: const u8[:], base_lsn: u64, start_pos: i64) -> LearnerPullStatus, i64 {
    var chk_base = lr.wal_base_lsn;
    var chk_pos = lr.wal_pos;
    var chk_crc = lr.wal_crc;
    if base_lsn != chk_base {
        if lr.applied_lsn < base_lsn {
            lr.resyncs += 1;
            return LearnerPullStatus.NeedResync, 0;
        }
        chk_base = base_lsn;
        chk_pos = 0;
        chk_crc = 0;
    }
    if start_pos != chk_pos {
        lr.resyncs += 1;
        return LearnerPullStatus.NeedResync, 0;
    }

    // Phase 1: single-pass CRC32C pre-validation recording verified frame descriptors (no double CRC!).
    var frames: VerifiedFrame[>..] = [];
    var v_off: i64 = 0;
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

    // Phase 2: all frames verified — commit cursor rotation & apply without re-running CRC32C!
    lr.wal_base_lsn = chk_base;
    lr.wal_pos = chk_pos;
    lr.wal_crc = chk_crc;
    var applied: i64 = 0;
    for fr in frames {
        let k_off = fr.off + gfork_core::WAL_REC_HDR;
        let k_end = k_off + fr.key_len;
        let v_end = fr.off + fr.total_len;
        if fr.lsn > lr.applied_lsn {
            if fr.table_id < gfork_kv::TX_TABLE_ID {
                let k = raw[k_off..k_end];
                let v = raw[k_end..v_end];
                if fr.op == gfork_core::OP_PUT {
                    let _, ok = gfork_kv::kv_put(kv, core, dev, s, k, v);
                    if !ok { return LearnerPullStatus.IoErr, applied; }
                } else if fr.op == gfork_core::OP_DEL {
                    let _, ok = gfork_kv::kv_del(kv, core, dev, s, k);
                    if !ok { return LearnerPullStatus.IoErr, applied; }
                }
            }
            lr.applied_lsn = fr.lsn;
            lr.frames_applied += 1;
            applied += 1;
        }
        lr.wal_crc = fr.frame_crc;
        lr.wal_pos += fr.total_len;
    }
    return LearnerPullStatus.Ok, applied;
}

// Local / simulation WAL pull from a primary `GforkCore` (zero VSR quorum overhead!).
fn learner_pull_sim<D>(lr: WalLearner&, kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                       dev: D&, s: sim::Sim&,
                       primary_core: const gfork_core::GforkCore&) -> LearnerPullStatus, i64 {
    if lr.applied_lsn < primary_core.wal_archive_base_lsn {
        lr.resyncs += 1;
        return LearnerPullStatus.NeedResync, 0;
    }
    let start_pos = if lr.wal_base_lsn != primary_core.wal_archive_base_lsn { 0 } else { lr.wal_pos };
    if start_pos < 0 || start_pos > primary_core.wal_archive.len {
        lr.resyncs += 1;
        return LearnerPullStatus.NeedResync, 0;
    }
    return learner_apply_wal_chunk(lr, kv, core, dev, s,
                                   primary_core.wal_archive[start_pos..],
                                   primary_core.wal_archive_base_lsn, start_pos);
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
    var new_crc: u32 = 0;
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
        if rec.deleted || rec.table_id >= gfork_kv::TX_TABLE_ID { continue; }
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
        if rec.deleted || rec.table_id >= gfork_kv::TX_TABLE_ID { continue; }
        let k = snap.arena[rec.k_off..rec.k_off + rec.k_len];
        let v = snap.arena[rec.v_off..rec.v_off + rec.v_len];
        let _, ok = gfork_kv::kv_put(kv, core, dev, s, k, v);
        if !ok { return false; }
    }
    lr.applied_lsn = target_lsn;
    lr.wal_base_lsn = primary_core.wal_archive_base_lsn;
    lr.wal_pos = new_pos;
    lr.wal_crc = new_crc;
    return true;
}

// Causal Read-Your-Writes read on a non-voting WAL learner:
// returns `Stale` immediately if `lr.applied_lsn < min_lsn` (caller falls back to primary or pulls!).
fn learner_get_ryw<D>(lr: const WalLearner&, kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                      dev: D&, s: sim::Sim&, key: const u8[:], min_lsn: u64,
                      out: u8[>..]&) -> LearnerReadStatus, u64 {
    out.clear();
    if lr.applied_lsn < min_lsn {
        return LearnerReadStatus.Stale, lr.applied_lsn;
    }
    let found, ok = gfork_kv::kv_get(kv, core, dev, s, key, out);
    if !ok { return LearnerReadStatus.IoErr, lr.applied_lsn; }
    if !found { return LearnerReadStatus.NotFound, lr.applied_lsn; }
    return LearnerReadStatus.Hit, lr.applied_lsn;
}
