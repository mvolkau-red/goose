// Stage 34C Track 3 — Fourneau `GforkKV` Dogfood (`bench/fourneau/conduit_kv.goose`):
//   - Flat worker-local session & JWT revocation store (CRC32C hash-chained WAL + bounded DoS cap)
//   - O(1) 2-generation sliding-window rate-limiter (open-addressed probing prevents hash-collision bypass)
//   - Transactional outbox `_cursors/auth_audit` & `_dlq/auth_audit` counters
//   - Zero overhead on Conduit dragrace hot routes (fast-path `G_REVOKED_CNT == 0` skips lookup!)
namespace conduit_kv;

import std, os, binary, crc32, gfork_records;

const MAX_TOK_LEN: i64 = 512;
const MAX_REVOKED: i64 = 65536;
const RATE_SLOTS:  i64 = 256;

struct RevokeWal {
    lsn:      u64     = 0,
    last_crc: u32     = 0,
    frames:   u8[>..] = [],
}

// Flat 2-generation sliding-window rate-limit slot (compatible with §11.2 `thread_fn`).
struct RateSlot {
    key:      u64 = 0,
    cur_cnt:  u32 = 0,
    prev_cnt: u32 = 0,
    gen:      u32 = 0,
}

struct FlatRateWindow {
    gen:         u32           = 1,
    window_ns:   i64           = 1000000000,
    last_rot_ns: i64           = 0,
    slots:       RateSlot[>..] = [],
}

var G_SESS_ARENA:  gfork_records::VarArena = gfork_records::VarArena { .. };
var G_REVOKED_IDX: gfork_records::StrIdx   = gfork_records::StrIdx { .. };
var G_REVOKED_CNT: i64                     = 0;
var G_REVOKE_WAL:  RevokeWal               = RevokeWal { .. };
var G_RATE_WIN:    FlatRateWindow          = FlatRateWindow { .. };
var G_AUDIT_CUR:   u64                     = 0;
var G_DLQ_COUNT:   i64                     = 0;

fn wal_record(op: u8, data: const u8[:]) -> u64 {
    G_REVOKE_WAL.lsn += 1;
    if G_REVOKE_WAL.frames.len > 1048576 {
        G_REVOKE_WAL.frames.clear();
        G_REVOKE_WAL.last_crc = 0;
    }
    var hdr: u8[13] = [0; 13];
    binary::put_u64le(hdr[..], 0, G_REVOKE_WAL.lsn);
    hdr[8] = op;
    binary::put_u32le(hdr[..], 9, data.len as! u32);
    var c = crc32::crc32c_update(G_REVOKE_WAL.last_crc, hdr[..]);
    if data.len > 0 { c = crc32::crc32c_update(c, data); }
    G_REVOKE_WAL.last_crc = c;
    var trl: u8[4] = [0; 4];
    binary::put_u32le(trl[..], 0, c);
    G_REVOKE_WAL.frames.append(hdr[..]);
    if data.len > 0 { G_REVOKE_WAL.frames.append(data); }
    G_REVOKE_WAL.frames.append(trl[..]);
    return G_REVOKE_WAL.lsn;
}

// Records a newly minted JWT session & advances `_cursors/auth_audit` returning causal `X-Gfork-LSN`.
fn record_session(token: const u8[:]) -> u64 {
    let lsn = wal_record(1, token);
    G_AUDIT_CUR = lsn;
    return lsn;
}

// Idempotently revokes a JWT token (bounded DoS cap + CRC32C WAL) returning causal `X-Gfork-LSN`.
fn revoke_token(token: const u8[:]) -> u64, bool {
    if token.len == 0 || token.len > MAX_TOK_LEN || G_REVOKED_CNT >= MAX_REVOKED {
        G_DLQ_COUNT += 1;
        return G_REVOKE_WAL.lsn, false;
    }
    if gfork_records::str_idx_get(G_REVOKED_IDX, G_SESS_ARENA, token) >= 0 {
        return G_REVOKE_WAL.lsn, false; // Already revoked (idempotent)
    }
    let h = gfork_records::arena_put(G_SESS_ARENA, token);
    gfork_records::str_idx_put(G_REVOKED_IDX, G_SESS_ARENA, h, 1);
    G_REVOKED_CNT += 1;
    let lsn = wal_record(2, token);
    G_AUDIT_CUR = lsn;
    return lsn, true;
}

fn is_token_revoked(token: const u8[:]) -> bool {
    if G_REVOKED_CNT == 0 || token.len == 0 { return false; }
    return gfork_records::str_idx_get(G_REVOKED_IDX, G_SESS_ARENA, token) >= 0;
}

// O(1) 2-generation sliding-window rate check (`max_per_sec` per client key).
// Open-addressed linear probing (8 probes) prevents trivial 2-key hash-collision bypasses.
fn rate_allow(client_key: const u8[:], max_per_sec: u32) -> bool {
    if max_per_sec == 0 { return false; }
    if G_RATE_WIN.slots.len == 0 {
        G_RATE_WIN.slots.resize(RATE_SLOTS, RateSlot { .. });
        G_RATE_WIN.last_rot_ns = clock_ns();
    }
    let now = clock_ns();
    if now - G_RATE_WIN.last_rot_ns >= G_RATE_WIN.window_ns {
        let steps = (now - G_RATE_WIN.last_rot_ns) / G_RATE_WIN.window_ns;
        let step_u: u32 = if steps > 2 { 2 } else { steps as! u32 };
        G_RATE_WIN.gen += step_u;
        if G_RATE_WIN.gen == 0 { G_RATE_WIN.gen = 1; }
        G_RATE_WIN.last_rot_ns = now;
    }
    let cur_g = G_RATE_WIN.gen;
    let prev_g: u32 = if cur_g == 1 { 0 } else { cur_g - 1 };
    let kh = gfork_records::hash_bytes(client_key);
    let base = (kh as! i64) & (RATE_SLOTS - 1);
    var free_idx: i64 = -1;
    for p in 0..8 {
        let idx = (base + p) & (RATE_SLOTS - 1);
        let sl = G_RATE_WIN.slots[idx];
        if sl.gen == cur_g && sl.key == kh {
            let eff = sl.cur_cnt + (sl.prev_cnt >> 1);
            if eff >= max_per_sec { return false; }
            G_RATE_WIN.slots[idx].cur_cnt = sl.cur_cnt + 1;
            return true;
        }
        if sl.gen != 0 && sl.gen == prev_g && sl.key == kh {
            let eff = sl.cur_cnt >> 1;
            if eff >= max_per_sec { return false; }
            G_RATE_WIN.slots[idx] = RateSlot { key: kh, cur_cnt: 1, prev_cnt: sl.cur_cnt, gen: cur_g };
            return true;
        }
        if free_idx < 0 && (sl.gen == 0 || (sl.gen != cur_g && sl.gen != prev_g)) { free_idx = idx; }
    }
    if free_idx < 0 { return false; } // Table hot-bucket saturated: fail-closed!
    G_RATE_WIN.slots[free_idx] = RateSlot { key: kh, cur_cnt: 1, prev_cnt: 0, gen: cur_g };
    return true;
}

fn audit_cursor_lsn() -> u64 { return G_AUDIT_CUR; }
fn dlq_count() -> i64 { return G_DLQ_COUNT; }
fn wal_frames_len() -> i64 { return G_REVOKE_WAL.frames.len; }
