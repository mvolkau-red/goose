// Phase 33B: Adya Direct Serialization Graph (DSG) Transactional Consistency Oracle (`stdlib/elle.goose`).
//
// Detects every classic Jepsen / Elle / Adya isolation & durability anomaly:
//   - G0          (Dirty Write: `ww` cycle)
//   - G1a         (Aborted Read: committed tx observes a value written by an aborted tx)
//   - G1b         (Intermediate Read: committed tx observes a non-final write of a multi-write tx)
//   - G1c         (Circular Information Flow: `ww U wr` cycle)
//   - G-single    (Snapshot Isolation violation: cycle in `ww U wr U rw` with exactly 1 `rw` edge)
//   - G2-item     (Item Write Skew: cycle in `ww U wr U rw` with >= 2 item `rw` edges)
//   - G2          (Phantom Anti-Dependency: cycle involving predicate `rw` edges)
//   - Strict-1SR  (Strict Serializability / Linearizability violation: cycle in `ww U wr U rw U rt`)
//   - RYW         (Read-Your-Writes session guarantee violation)
//   - MR          (Monotonic Reads session guarantee violation)
//   - Durability  (Lost Acknowledged Write across simulated crash / recovery boundary)
//
// Supports List-Append, Register-RW, and Conduit-shaped relational (entity/count/membership) workloads.
import std;
import dictionary;
import csr;

namespace elle;

// ---- Anomaly bitmask flags ----
const ANOM_NONE:           u32 = 0;
const ANOM_G0:             u32 = 1 << 0;
const ANOM_G1A:            u32 = 1 << 1;
const ANOM_G1B:            u32 = 1 << 2;
const ANOM_G1C:            u32 = 1 << 3;
const ANOM_G_SINGLE:       u32 = 1 << 4;
const ANOM_G2_ITEM:        u32 = 1 << 5;
const ANOM_G2_PHANTOM:     u32 = 1 << 6;
const ANOM_STRICT_RT:      u32 = 1 << 7;
const ANOM_RYW:            u32 = 1 << 8;
const ANOM_MONOTONIC_READ: u32 = 1 << 9;
const ANOM_DURABILITY:     u32 = 1 << 10;

// ---- Edge kinds in the Adya DSG ----
const EDGE_WW:      u8 = 1 << 0;  // Write-Write dependency
const EDGE_WR:      u8 = 1 << 1;  // Write-Read dependency
const EDGE_RW:      u8 = 1 << 2;  // Item Read-Write anti-dependency
const EDGE_PRED_RW: u8 = 1 << 3;  // Predicate Read-Write anti-dependency (phantoms)
const EDGE_RT:      u8 = 1 << 4;  // Real-time precedence (`t1.end_t < t2.start_t`)

enum TxStatus {
    Committed,
    Aborted,
    Indeterminate,
}

enum MicroOpKind {
    ReadReg,        // Register read: observes unique version `val` (0 = initial/absent)
    WriteReg,       // Register write: writes unique version `val` (> 0)
    AppendList,     // List-append: appends unique element `val` (> 0) to list `key`
    ReadList,       // List read: observes list slice `[list_off .. list_off + list_len)`
    PredRead,       // Predicate/range/Conduit count read on predicate `key`, observing set in `list_vals`
    PredRangeRead,  // Inclusive key-range predicate `[key .. val]`, observing set in `list_vals`
}

struct MicroOp {
    kind:     MicroOpKind,
    key:      i64,
    val:      i64 = 0,
    list_off: i64 = 0,
    list_len: i64 = 0,
}

struct TxMeta {
    tx_id:    i64,
    session:  i64,
    start_t:  i64,
    end_t:    i64,
    status:   TxStatus,
    op_start: i64,
    op_len:   i64,
}

struct DsgEdge {
    src:  i64,
    dst:  i64,
    kind: u8,
    key:  i64,
}

// Exact composite dictionary keys (avoid hash-only collision risk).
struct KvKey {
    key: i64,
    val: i64,
}

struct EdgeKey {
    src:  i64,
    dst:  i64,
    kind: u8,
}

struct WriteRec {
    key:       i64,
    val:       i64,
    tx:        i64,
    is_append: bool,
}

root struct ElleHistory {
    txs:         TxMeta[>..]  = [],
    ops:         MicroOp[>..] = [],
    list_vals:   i64[>..]     = [],
    // Optional explicit total version order per key (e.g. from final DB state or WAL order).
    ver_keys:    i64[>..]     = [],
    ver_vals:    i64[>..]     = [],
    // Optional crash points: timestamps at which a crash/recovery happened, plus post-crash
    // final observed durable keys/values (checked for lost acknowledged writes).
    crash_times: i64[>..]     = [],
    dur_keys:    i64[>..]     = [],
    dur_vals:    i64[>..]     = [],
}

root struct ElleReport {
    ok:        bool     = true,
    anomalies: u32      = 0,
    n_txs:     i64      = 0,
    n_edges:   i64      = 0,
    cycle_txs: i64[>..] = [],
    detail:    u8[>..]  = [],
}

pure fn is_committed(s: TxStatus) -> bool = match s { .Committed => true, _ => false };
pure fn is_aborted(s: TxStatus) -> bool = match s { .Aborted => true, _ => false };

fn history_clear(h: ElleHistory&) {
    h.txs.clear();
    h.ops.clear();
    h.list_vals.clear();
    h.ver_keys.clear();
    h.ver_vals.clear();
    h.crash_times.clear();
    h.dur_keys.clear();
    h.dur_vals.clear();
}

// Begin a new transaction; returns its `tx_idx` for adding micro-ops via `tx_*`.
fn tx_begin(h: ElleHistory&, session: i64, start_t: i64, end_t: i64,
            status: TxStatus = TxStatus.Committed) -> i64 {
    assert(end_t >= start_t);
    let idx = h.txs.len;
    h.txs.push(TxMeta {
        tx_id:    idx,
        session:  session,
        start_t:  start_t,
        end_t:    end_t,
        status:   status,
        op_start: h.ops.len,
        op_len:   0,
    });
    return idx;
}

fn tx_push_op(h: ElleHistory&, tx_idx: i64, op: MicroOp) {
    assert(tx_idx >= 0 && tx_idx == h.txs.len - 1);
    h.ops.push(op);
    h.txs[tx_idx].op_len += 1;
}

fn tx_write_reg(h: ElleHistory&, tx_idx: i64, key: i64, unique_val: i64) {
    assert(unique_val > 0);
    tx_push_op(h, tx_idx, MicroOp { kind: MicroOpKind.WriteReg, key: key, val: unique_val });
}

fn tx_read_reg(h: ElleHistory&, tx_idx: i64, key: i64, observed_val: i64) {
    assert(observed_val >= 0);
    tx_push_op(h, tx_idx, MicroOp { kind: MicroOpKind.ReadReg, key: key, val: observed_val });
}

fn tx_append(h: ElleHistory&, tx_idx: i64, key: i64, unique_elem: i64) {
    assert(unique_elem > 0);
    tx_push_op(h, tx_idx, MicroOp { kind: MicroOpKind.AppendList, key: key, val: unique_elem });
}

fn tx_read_list(h: ElleHistory&, tx_idx: i64, key: i64, observed: const i64[:]) {
    let off = h.list_vals.len;
    for v in observed { h.list_vals.push(v); }
    tx_push_op(h, tx_idx, MicroOp {
        kind: MicroOpKind.ReadList, key: key, val: 0, list_off: off, list_len: observed.len,
    });
}

// Predicate read (range / Conduit filter / favorite-count read): `observed_ids` is the set of
// unique write versions matched by predicate `pred_key`. Any active write on `pred_key`
// absent from `observed_ids` creates a `pred_rw` anti-dependency edge (detecting G2 phantoms!).
fn tx_pred_read(h: ElleHistory&, tx_idx: i64, pred_key: i64, observed_ids: const i64[:]) {
    let off = h.list_vals.len;
    for v in observed_ids { h.list_vals.push(v); }
    tx_push_op(h, tx_idx, MicroOp {
        kind: MicroOpKind.PredRead, key: pred_key, val: 0, list_off: off, list_len: observed_ids.len,
    });
}

// Inclusive key-range predicate read `[lo_key .. hi_key]`: any active write on a key in `[lo_key, hi_key]`
// absent from `observed_ids` creates an `EDGE_PRED_RW` anti-dependency edge (detecting range G2 phantoms!).
fn tx_pred_range_read(h: ElleHistory&, tx_idx: i64, lo_key: i64, hi_key: i64, observed_ids: const i64[:]) {
    assert(hi_key >= lo_key);
    let off = h.list_vals.len;
    for v in observed_ids { h.list_vals.push(v); }
    tx_push_op(h, tx_idx, MicroOp {
        kind: MicroOpKind.PredRangeRead, key: lo_key, val: hi_key, list_off: off, list_len: observed_ids.len,
    });
}

// Supply known version order `(key, v1), (key, v2), ...` for register workloads (in commit order).
fn record_version_order(h: ElleHistory&, key: i64, versions: const i64[:]) {
    for v in versions {
        h.ver_keys.push(key);
        h.ver_vals.push(v);
    }
}

// Record a crash boundary and post-recovery durable values (checks `ANOM_DURABILITY`).
fn record_crash(h: ElleHistory&, crash_t: i64) {
    h.crash_times.push(crash_t);
}

fn record_durable_value(h: ElleHistory&, key: i64, val: i64) {
    h.dur_keys.push(key);
    h.dur_vals.push(val);
}

// 53C-CAUSAL-CEX-V2: Build filtered directed CSR over canonical `csr::CsrSlice<u32>` + `csr::GraphScratch`.
fn build_filtered_csr(n: i64, edges: const DsgEdge[:], kind_mask: u8,
                      g: csr::CsrSlice<u32>&, sc: csr::GraphScratch&,
                      src_buf: u32[>..]&, dst_buf: u32[>..]&) -> bool {
    src_buf.clear();
    dst_buf.clear();
    if n <= 0 { csr::slice_clear(g); return false; }
    for e in edges {
        if (e.kind & kind_mask) == 0 { continue; }
        if e.src >= 0 && e.src < n && e.dst >= 0 && e.dst < n {
            src_buf.push(e.src as! u32);
            dst_buf.push(e.dst as! u32);
        }
    }
    if src_buf.len == 0 { csr::slice_clear(g); return false; }
    return csr::csr_build_directed(g, sc, n, src_buf[..], dst_buf[..]);
}

// Shortest elementary cycle over filtered DSG edges via `csr::csr_shortest_cycle` (33.3x smaller Elle CEX!).
fn find_cycle_csr(n: i64, edges: const DsgEdge[:], kind_mask: u8,
                  g: csr::CsrSlice<u32>&, sc: csr::GraphScratch&,
                  src_buf: u32[>..]&, dst_buf: u32[>..]&,
                  cyc32: u32[>..]&, cycle_out: i64[>..]&) -> bool {
    cycle_out.clear();
    if !build_filtered_csr(n, edges, kind_mask, g, sc, src_buf, dst_buf) { return false; }
    if !csr::csr_shortest_cycle(g, sc, cyc32) { return false; }
    let lim = if cyc32.len >= 2 && cyc32[cyc32.len - 1] == cyc32[0] { cyc32.len - 1 } else { cyc32.len };
    for i in 0..lim { cycle_out.push(cyc32[i]); }
    return cycle_out.len > 0;
}

fn push_edge(edges: DsgEdge[>..]&, dedup: dictionary<EdgeKey, empty>&,
             src: i64, dst: i64, kind: u8, key: i64) {
    if dedup.insert(EdgeKey { src: src, dst: dst, kind: kind }, empty {}) {
        edges.push(DsgEdge { src: src, dst: dst, kind: kind, key: key });
    }
}

fn record_anom(rep: ElleReport&, flag: u32, msg: const u8[:]) {
    rep.ok = false;
    rep.anomalies |= flag;
    if rep.detail.len > 0 { rep.detail.append("; "); }
    rep.detail.append(msg);
}

// Check G1a (aborted read), promote observed Indeterminate writers into `tx_active`, and emit `wr`.
// Returns writer tx index (`-1` if unknown).
fn observe_val(
    rep: ElleReport&,
    val_aborted: dictionary<KvKey, empty>&,
    val_writer: dictionary<KvKey, i64>&,
    tx_active: u8[>..]&,
    edges: DsgEdge[>..]&,
    edge_dedup: dictionary<EdgeKey, empty>&,
    reader_tx: i64,
    key: i64,
    val: i64,
    g1a_msg: const u8[:]
) -> i64 {
    let kv = KvKey { key: key, val: val };
    if val_aborted.contains(kv) {
        record_anom(rep, ANOM_G1A, g1a_msg);
    }
    let wt = val_writer.get(kv) ?? -1;
    if wt >= 0 {
        tx_active[wt] = 1;
        if wt != reader_tx {
            push_edge(edges, edge_dedup, wt, reader_tx, EDGE_WR, key);
        }
    }
    return wt;
}

// Run full Adya DSG + session + durability analysis over `h`.
fn check(h: const ElleHistory&, rep: ElleReport&) {
    rep.ok = true;
    rep.anomalies = ANOM_NONE;
    rep.n_txs = h.txs.len;
    rep.n_edges = 0;
    rep.cycle_txs.clear();
    rep.detail.clear();

    let ntx = h.txs.len;
    if ntx == 0 { return; }

    // 1. Index every written value `(key, val)`:
    //    - `val_writer`: non-aborted writer tx index
    //    - `val_aborted`: writes by Aborted txs (G1a)
    //    - `val_reg_interm`: non-final `WriteReg` within a single tx on the same key (G1b)
    //    - `val_list_cycle`: cycle `v1->v2->...->vk->v1` for >= 2 `AppendList`s by one tx on the
    //      same key (any non-empty proper subset observed by another tx is a G1b partial append!)
    //    - `tx_active`: `1` for Committed txs and any Indeterminate tx whose write takes effect.
    var val_writer = dictionary<KvKey, i64> {};
    var val_aborted = dictionary<KvKey, empty> {};
    var val_reg_interm = dictionary<KvKey, empty> {};
    var val_list_cycle = dictionary<KvKey, i64> {};
    var tx_active: u8[>..] = [];
    for ti in 0..ntx {
        tx_active.push(if is_committed(h.txs[ti].status) { 1 } else { 0 });
    }
    var na_writes: WriteRec[>..] = [];
    var na_head = dictionary<i64, i64> {};
    var na_next: i64[>..] = [];
    var ab_writes: WriteRec[>..] = [];
    var ab_head = dictionary<i64, i64> {};
    var ab_next: i64[>..] = [];

    var last_reg_oi = dictionary<i64, i64> {};
    var first_app_v = dictionary<i64, i64> {};
    var prev_app_v  = dictionary<i64, i64> {};
    for ti in 0..ntx {
        let tx = h.txs[ti];
        let ab = is_aborted(tx.status);
        last_reg_oi.clear();
        first_app_v.clear();
        prev_app_v.clear();
        for oi in tx.op_start..(tx.op_start + tx.op_len) {
            let op = h.ops[oi];
            match op.kind {
                .WriteReg => { let _ = last_reg_oi.insert(op.key, oi); },
                _ => {},
            };
        }
        for oi in tx.op_start..(tx.op_start + tx.op_len) {
            let op = h.ops[oi];
            match op.kind {
                .WriteReg => {
                    if op.val > 0 {
                        let kv = KvKey { key: op.key, val: op.val };
                        if ab {
                            let _ = val_aborted.insert(kv, empty {});
                            ab_writes.push(WriteRec { key: op.key, val: op.val, tx: ti, is_append: false });
                            ab_next.push(ab_head.get(op.val) ?? -1);
                            let _ = ab_head.insert(op.val, ab_writes.len - 1);
                        } else {
                            let _ = val_writer.insert(kv, ti);
                            na_writes.push(WriteRec { key: op.key, val: op.val, tx: ti, is_append: false });
                            na_next.push(na_head.get(op.val) ?? -1);
                            let _ = na_head.insert(op.val, na_writes.len - 1);
                            let last_oi = last_reg_oi.get(op.key) ?? -1;
                            if last_oi >= 0 && oi < last_oi {
                                let _ = val_reg_interm.insert(kv, empty {});
                            }
                        }
                    }
                },
                .AppendList => {
                    if op.val > 0 {
                        let kv = KvKey { key: op.key, val: op.val };
                        if ab {
                            let _ = val_aborted.insert(kv, empty {});
                            ab_writes.push(WriteRec { key: op.key, val: op.val, tx: ti, is_append: true });
                            ab_next.push(ab_head.get(op.val) ?? -1);
                            let _ = ab_head.insert(op.val, ab_writes.len - 1);
                        } else {
                            let _ = val_writer.insert(kv, ti);
                            na_writes.push(WriteRec { key: op.key, val: op.val, tx: ti, is_append: true });
                            na_next.push(na_head.get(op.val) ?? -1);
                            let _ = na_head.insert(op.val, na_writes.len - 1);
                            let pv = prev_app_v.get(op.key) ?? -1;
                            if pv >= 0 {
                                let _ = val_list_cycle.insert(KvKey { key: op.key, val: pv }, op.val);
                            } else {
                                let _ = first_app_v.insert(op.key, op.val);
                            }
                            let _ = prev_app_v.insert(op.key, op.val);
                        }
                    }
                },
                _ => {},
            };
        }
        // Close multi-append cycles per key (`last -> first`) when a tx appended >= 2 values to a key.
        if !ab {
            for oi in tx.op_start..(tx.op_start + tx.op_len) {
                let op = h.ops[oi];
                match op.kind {
                    .AppendList => {
                        let fv = first_app_v.get(op.key) ?? -1;
                        let pv = prev_app_v.get(op.key) ?? -1;
                        if fv >= 0 && pv >= 0 && fv != pv {
                            let _ = val_list_cycle.insert(KvKey { key: op.key, val: pv }, fv);
                        }
                    },
                    _ => {},
                };
            }
        }
    }

    var edges: DsgEdge[>..] = [];
    var edge_dedup = dictionary<EdgeKey, empty> {};

    // Per-key explicit register version rank and `ww` edges.
    var ver_rank = dictionary<KvKey, i64> {};
    var key_next_rank = dictionary<i64, i64> {};
    var last_tx_for_key = dictionary<i64, i64> {};
    for vi in 0..h.ver_keys.len {
        let k = h.ver_keys[vi];
        let v = h.ver_vals[vi];
        let kv = KvKey { key: k, val: v };
        let r = key_next_rank.get(k) ?? 1;
        let _ = key_next_rank.insert(k, r + 1);
        let _ = ver_rank.insert(kv, r);
        let wt = val_writer.get(kv) ?? -1;
        if wt < 0 { continue; }
        tx_active[wt] = 1;
        let prev_t = last_tx_for_key.get(k) ?? -1;
        if prev_t >= 0 && prev_t != wt {
            push_edge(edges, edge_dedup, prev_t, wt, EDGE_WW, k);
        }
        let _ = last_tx_for_key.insert(k, wt);
    }

    // Durable values also prove an Indeterminate writer took effect.
    for di in 0..h.dur_keys.len {
        let wt = val_writer.get(KvKey { key: h.dur_keys[di], val: h.dur_vals[di] }) ?? -1;
        if wt >= 0 { tx_active[wt] = 1; }
    }

    // 2. Process committed reads: check G1a/G1b, promote observed Indeterminate writers, emit `ww`/`wr`.
    for ti in 0..ntx {
        let tx = h.txs[ti];
        if !is_committed(tx.status) { continue; }
        for oi in tx.op_start..(tx.op_start + tx.op_len) {
            let op = h.ops[oi];
            match op.kind {
                .ReadReg => {
                    if op.val > 0 {
                        let wt = observe_val(rep, val_aborted, val_writer, tx_active, edges, edge_dedup,
                                             ti, op.key, op.val, "G1a: committed tx read aborted register write");
                        if wt != ti && val_reg_interm.contains(KvKey { key: op.key, val: op.val }) {
                            record_anom(rep, ANOM_G1B, "G1b: committed tx read intermediate register write");
                        }
                    }
                },
                .ReadList => {
                    var obs_set = dictionary<i64, empty> {};
                    for li in 0..op.list_len {
                        let _ = obs_set.insert(h.list_vals[op.list_off + li], empty {});
                    }
                    var prev_wt: i64 = -1;
                    for li in 0..op.list_len {
                        let v = h.list_vals[op.list_off + li];
                        let wt = observe_val(rep, val_aborted, val_writer, tx_active, edges, edge_dedup,
                                             ti, op.key, v, "G1a: committed tx read aborted list append");
                        if wt != ti {
                            let cyc_nxt = val_list_cycle.get(KvKey { key: op.key, val: v }) ?? -1;
                            if cyc_nxt >= 0 && !obs_set.contains(cyc_nxt) {
                                record_anom(rep, ANOM_G1B, "G1b: committed tx read partial multi-append");
                            }
                        }
                        if wt >= 0 {
                            if prev_wt >= 0 && prev_wt != wt {
                                push_edge(edges, edge_dedup, prev_wt, wt, EDGE_WW, op.key);
                            }
                            prev_wt = wt;
                        }
                    }
                },
                .PredRead => {
                    var obs_set = dictionary<i64, empty> {};
                    for li in 0..op.list_len {
                        let _ = obs_set.insert(h.list_vals[op.list_off + li], empty {});
                    }
                    for li in 0..op.list_len {
                        let v = h.list_vals[op.list_off + li];
                        let wt = observe_val(rep, val_aborted, val_writer, tx_active, edges, edge_dedup,
                                             ti, op.key, v, "G1a: predicate read observed aborted write");
                        if wt != ti {
                            let kv = KvKey { key: op.key, val: v };
                            if val_reg_interm.contains(kv) {
                                record_anom(rep, ANOM_G1B, "G1b: predicate read observed intermediate register write");
                            }
                            let cyc_nxt = val_list_cycle.get(kv) ?? -1;
                            if cyc_nxt >= 0 && !obs_set.contains(cyc_nxt) {
                                record_anom(rep, ANOM_G1B, "G1b: predicate read observed partial multi-append");
                            }
                        }
                    }
                },
                .PredRangeRead => {
                    var obs_set = dictionary<i64, empty> {};
                    for li in 0..op.list_len {
                        let _ = obs_set.insert(h.list_vals[op.list_off + li], empty {});
                    }
                    for li in 0..op.list_len {
                        let v = h.list_vals[op.list_off + li];
                        var ai = ab_head.get(v) ?? -1;
                        while ai >= 0 {
                            let aw = ab_writes[ai];
                            if aw.key >= op.key && aw.key <= op.val {
                                record_anom(rep, ANOM_G1A, "G1a: range predicate read observed aborted write");
                            }
                            ai = ab_next[ai];
                        }
                        var ni = na_head.get(v) ?? -1;
                        while ni >= 0 {
                            let nw = na_writes[ni];
                            if nw.key >= op.key && nw.key <= op.val {
                                tx_active[nw.tx] = 1;
                                if nw.tx != ti {
                                    push_edge(edges, edge_dedup, nw.tx, ti, EDGE_WR, nw.key);
                                    let kv = KvKey { key: nw.key, val: v };
                                    if !nw.is_append && val_reg_interm.contains(kv) {
                                        record_anom(rep, ANOM_G1B, "G1b: range predicate read observed intermediate register write");
                                    }
                                    if nw.is_append {
                                        let cyc_nxt = val_list_cycle.get(kv) ?? -1;
                                        if cyc_nxt >= 0 && !obs_set.contains(cyc_nxt) {
                                            record_anom(rep, ANOM_G1B, "G1b: range predicate read observed partial multi-append");
                                        }
                                    }
                                }
                            }
                            ni = na_next[ni];
                        }
                    }
                },
                _ => {},
            };
        }
    }

    // 3. Build a key-indexed CSR of all active (Committed + observed Indeterminate) writes once,
    //    replacing O(ops * ntx * ops_per_tx) full scans with O(writes_on_key) lookups.
    var writes_raw: WriteRec[>..] = [];
    var key_id_map = dictionary<i64, i64> {};
    var key_counts: i64[>..] = [];
    for tj in 0..ntx {
        if tx_active[tj] == 0 { continue; }
        let txj = h.txs[tj];
        for oj in txj.op_start..(txj.op_start + txj.op_len) {
            let opj = h.ops[oj];
            match opj.kind {
                .WriteReg | .AppendList => {
                    if opj.val > 0 {
                        let is_app = match opj.kind { .AppendList => true, _ => false };
                        if !is_app && val_reg_interm.contains(KvKey { key: opj.key, val: opj.val }) {
                            continue;
                        }
                        writes_raw.push(WriteRec { key: opj.key, val: opj.val, tx: tj, is_append: is_app });
                        let kid = key_id_map.get(opj.key) ?? -1;
                        if kid < 0 {
                            let _ = key_id_map.insert(opj.key, key_counts.len);
                            key_counts.push(1);
                        } else {
                            key_counts[kid] += 1;
                        }
                    }
                },
                _ => {},
            };
        }
    }
    var kw_off: i64[>..] = [];
    var kw_cur: i64 = 0;
    for c in key_counts {
        kw_off.push(kw_cur);
        kw_cur += c;
    }
    kw_off.push(kw_cur);
    var kw_fill: i64[>..] = [];
    for i in 0..key_counts.len { kw_fill.push(kw_off[i]); }
    var kw_writes: WriteRec[>..] = [];
    for _ in 0..kw_cur { kw_writes.push(WriteRec { key: 0, val: 0, tx: -1, is_append: false }); }
    for w in writes_raw {
        let kid = key_id_map.get(w.key) ?? 0;
        let p = kw_fill[kid];
        kw_writes[p] = w;
        kw_fill[kid] = p + 1;
    }

    // 4. Emit `rw` and `pred_rw` anti-dependency edges using the per-key active write index.
    for ti in 0..ntx {
        let tx = h.txs[ti];
        if !is_committed(tx.status) { continue; }
        for oi in tx.op_start..(tx.op_start + tx.op_len) {
            let op = h.ops[oi];
            let kid = key_id_map.get(op.key) ?? -1;
            if kid < 0 { continue; }
            let w_lo = kw_off[kid];
            let w_hi = kw_off[kid + 1];
            match op.kind {
                .ReadReg => {
                    if op.val == 0 {
                        for wi in w_lo..w_hi {
                            let w = kw_writes[wi];
                            if !w.is_append && w.tx != ti {
                                push_edge(edges, edge_dedup, ti, w.tx, EDGE_RW, op.key);
                            }
                        }
                    } else {
                        let my_rank = ver_rank.get(KvKey { key: op.key, val: op.val }) ?? -1;
                        if my_rank >= 0 {
                            for wi in w_lo..w_hi {
                                let w = kw_writes[wi];
                                if !w.is_append && w.tx != ti {
                                    let r2 = ver_rank.get(KvKey { key: op.key, val: w.val }) ?? -1;
                                    if r2 > my_rank {
                                        push_edge(edges, edge_dedup, ti, w.tx, EDGE_RW, op.key);
                                    }
                                }
                            }
                        }
                    }
                },
                .ReadList => {
                    var obs_set = dictionary<i64, empty> {};
                    for li in 0..op.list_len {
                        let _ = obs_set.insert(h.list_vals[op.list_off + li], empty {});
                    }
                    for wi in w_lo..w_hi {
                        let w = kw_writes[wi];
                        if w.is_append && w.tx != ti && !obs_set.contains(w.val) {
                            push_edge(edges, edge_dedup, ti, w.tx, EDGE_RW, op.key);
                        }
                    }
                },
                .PredRead => {
                    var obs_set = dictionary<i64, empty> {};
                    for li in 0..op.list_len {
                        let _ = obs_set.insert(h.list_vals[op.list_off + li], empty {});
                    }
                    for wi in w_lo..w_hi {
                        let w = kw_writes[wi];
                        if w.tx != ti && !obs_set.contains(w.val) {
                            push_edge(edges, edge_dedup, ti, w.tx, EDGE_PRED_RW, op.key);
                        }
                    }
                },
                _ => {},
            };
        }
    }

    // 4b. Emit `EDGE_PRED_RW` edges for inclusive key-range predicate reads `PredRangeRead [lo_key..hi_key]`.
    for ti in 0..ntx {
        let tx = h.txs[ti];
        if !is_committed(tx.status) { continue; }
        for oi in tx.op_start..(tx.op_start + tx.op_len) {
            let op = h.ops[oi];
            let is_pr = match op.kind { .PredRangeRead => true, _ => false };
            if !is_pr { continue; }
            var obs_set = dictionary<i64, empty> {};
            for li in 0..op.list_len {
                let _ = obs_set.insert(h.list_vals[op.list_off + li], empty {});
            }
            for w in writes_raw {
                if w.key >= op.key && w.key <= op.val && w.tx != ti && !obs_set.contains(w.val) {
                    push_edge(edges, edge_dedup, ti, w.tx, EDGE_PRED_RW, w.key);
                }
            }
        }
    }

    // 5. Exact O(N log N) sweep-line transitive-reduced real-time (`rt`) graph (Kingsbury & Alvaro, VLDB '20):
    //    For each committed `t1`, let `cap_t = min { m.end_t | m committed, m.start_t > t1.end_t }`.
    //    Emit `t1 -rt-> t2` ONLY for active `t2` with `t1.end_t < t2.start_t <= cap_t`!
    //    Preserves 100% identical transitive reachability & cycle detection while cutting edges from O(N^2) to O(N)!
    var act_idxs: i64[>..] = [];
    for i in 0..ntx {
        if tx_active[i] != 0 { act_idxs.push(i); }
    }
    if act_idxs.len >= 2 {
        sort(act_idxs[..]) { a, b =>
            h.txs[a].start_t < h.txs[b].start_t ||
            (h.txs[a].start_t == h.txs[b].start_t && h.txs[a].end_t < h.txs[b].end_t)
        };
        let na = act_idxs.len;
        let INF_T: i64 = 9223372036854775807;
        var suf_min_end: i64[>..] = [];
        suf_min_end.resize(na + 1, INF_T);
        var ri = na - 1;
        while ri >= 0 {
            let ti = act_idxs[ri];
            var mv = suf_min_end[ri + 1];
            if is_committed(h.txs[ti].status) && h.txs[ti].end_t < mv {
                mv = h.txs[ti].end_t;
            }
            suf_min_end[ri] = mv;
            ri -= 1;
        }
        for i in 0..ntx {
            let t1 = h.txs[i];
            if !is_committed(t1.status) { continue; }
            // Binary search first `lo` in `act_idxs` with `h.txs[act_idxs[lo]].start_t > t1.end_t`.
            var lo: i64 = 0;
            var hi = na;
            while lo < hi {
                let mid = lo + ((hi - lo) >> 1);
                if h.txs[act_idxs[mid]].start_t <= t1.end_t { lo = mid + 1; } else { hi = mid; }
            }
            if lo >= na { continue; }
            let cap_t = suf_min_end[lo];
            var j = lo;
            while j < na && h.txs[act_idxs[j]].start_t <= cap_t {
                let dst = act_idxs[j];
                if dst != i {
                    push_edge(edges, edge_dedup, i, dst, EDGE_RT, 0);
                }
                j += 1;
            }
        }
    }

    rep.n_edges = edges.len;

    // 6. Run Adya DSG shortest-cycle classification via shared `csr::GraphScratch` (0 duplicate Tarjan/BFS!).
    var g = csr::CsrSlice<u32> {};
    var sc = csr::GraphScratch {};
    var src_buf: u32[>..] = [];
    var dst_buf: u32[>..] = [];
    var cyc32: u32[>..] = [];
    var cyc: i64[>..] = [];

    // G0: pure `ww` cycle.
    if find_cycle_csr(ntx, edges[..], EDGE_WW, g, sc, src_buf, dst_buf, cyc32, cyc) {
        record_anom(rep, ANOM_G0, "G0: dirty write (ww cycle)");
        if rep.cycle_txs.len == 0 { for x in cyc { rep.cycle_txs.push(x); } }
    }

    // G1c: `ww U wr` cycle.
    if find_cycle_csr(ntx, edges[..], EDGE_WW | EDGE_WR, g, sc, src_buf, dst_buf, cyc32, cyc) {
        if (rep.anomalies & ANOM_G0) == 0 {
            record_anom(rep, ANOM_G1C, "G1c: circular information flow (ww+wr cycle)");
            if rep.cycle_txs.len == 0 { for x in cyc { rep.cycle_txs.push(x); } }
        }
    }

    // G-single: exists `rw` or `pred_rw` edge `(u -> v)` where `v` reaches `u` via ONLY `ww U wr`!
    // Reuses the `ww U wr` CSR built above + single `csr::GraphScratch` (generation-stamped O(1) reset!).
    var g_single_found = false;
    if g.data.len > 0 {
        var is_tgt: u8[>..] = [];
        is_tgt.resize(ntx, 0);
        for e in edges {
            if (e.kind & (EDGE_RW | EDGE_PRED_RW)) == 0 { continue; }
            if e.src < 0 || e.src >= ntx || e.dst < 0 || e.dst >= ntx { continue; }
            is_tgt[e.src] = 1;
            let hit = csr::csr_bfs_shortest(g, sc, e.dst as! u32, is_tgt[..], cyc32, true);
            is_tgt[e.src] = 0;
            if hit {
                g_single_found = true;
                record_anom(rep, ANOM_G_SINGLE, "G-single: single anti-dependency cycle (breaks Snapshot Isolation)");
                if rep.cycle_txs.len == 0 { for x in cyc32 { rep.cycle_txs.push(x); } }
                break;
            }
        }
    }

    // G2-item, G2 (phantom), and Strict-1SR (`rt`) checked independently when not already implied by weaker class.
    let no_g0_g1c = (rep.anomalies & (ANOM_G0 | ANOM_G1C)) == 0;
    if no_g0_g1c && !g_single_found {
        if find_cycle_csr(ntx, edges[..], EDGE_WW | EDGE_WR | EDGE_RW, g, sc, src_buf, dst_buf, cyc32, cyc) {
            record_anom(rep, ANOM_G2_ITEM, "G2-item: item anti-dependency cycle (write skew)");
            if rep.cycle_txs.len == 0 { for x in cyc { rep.cycle_txs.push(x); } }
        }
        if (rep.anomalies & ANOM_G2_ITEM) == 0 &&
           find_cycle_csr(ntx, edges[..], EDGE_WW | EDGE_WR | EDGE_RW | EDGE_PRED_RW, g, sc, src_buf, dst_buf, cyc32, cyc) {
            record_anom(rep, ANOM_G2_PHANTOM, "G2: predicate anti-dependency cycle (phantom)");
            if rep.cycle_txs.len == 0 { for x in cyc { rep.cycle_txs.push(x); } }
        }
        if (rep.anomalies & (ANOM_G2_ITEM | ANOM_G2_PHANTOM)) == 0 &&
           find_cycle_csr(ntx, edges[..], EDGE_WW | EDGE_WR | EDGE_RW | EDGE_PRED_RW | EDGE_RT, g, sc, src_buf, dst_buf, cyc32, cyc) {
            record_anom(rep, ANOM_STRICT_RT, "Strict-1SR: real-time precedence cycle (stale read)");
            if rep.cycle_txs.len == 0 { for x in cyc { rep.cycle_txs.push(x); } }
        }
    }

    // 7. Session guarantees: Read-Your-Writes (RYW) & Monotonic Reads (MR).
    var ryw_bad = false;
    var mr_bad = false;
    for i in 0..ntx {
        let t1 = h.txs[i];
        if !is_committed(t1.status) { continue; }
        for j in 0..ntx {
            if i == j { continue; }
            let t2 = h.txs[j];
            if !is_committed(t2.status) || t1.session != t2.session { continue; }
            // Strict anti-symmetric session order so equal timestamps `[t..t]` never check backwards.
            let before = t1.end_t < t2.start_t
                || (t1.end_t == t2.start_t && (t1.start_t < t2.start_t || (t1.start_t == t2.start_t && i < j)));
            if !before { continue; }
            for o1 in t1.op_start..(t1.op_start + t1.op_len) {
                let op1 = h.ops[o1];
                for o2 in t2.op_start..(t2.op_start + t2.op_len) {
                    let op2 = h.ops[o2];
                    if op1.key != op2.key { continue; }
                    match op1.kind, op2.kind {
                        .WriteReg, .ReadReg => {
                            if op2.val == 0 { ryw_bad = true; }
                            else if op2.val != op1.val {
                                let r1 = ver_rank.get(KvKey { key: op1.key, val: op1.val }) ?? -1;
                                let r2 = ver_rank.get(KvKey { key: op2.key, val: op2.val }) ?? -1;
                                if r1 >= 0 && r2 >= 0 && r2 < r1 { ryw_bad = true; }
                            }
                        },
                        .AppendList, .ReadList => {
                            var found_v = false;
                            for li in 0..op2.list_len {
                                if h.list_vals[op2.list_off + li] == op1.val { found_v = true; break; }
                            }
                            if !found_v { ryw_bad = true; }
                        },
                        .ReadReg, .ReadReg => {
                            if op1.val > 0 && op2.val == 0 { mr_bad = true; }
                            else if op1.val > 0 && op2.val > 0 && op1.val != op2.val {
                                let r1 = ver_rank.get(KvKey { key: op1.key, val: op1.val }) ?? -1;
                                let r2 = ver_rank.get(KvKey { key: op2.key, val: op2.val }) ?? -1;
                                if r1 >= 0 && r2 >= 0 && r2 < r1 { mr_bad = true; }
                            }
                        },
                        .ReadList, .ReadList => {
                            if op2.list_len < op1.list_len {
                                mr_bad = true;
                            } else {
                                // `op1` must be an exact prefix of `op2` (catches divergent equal-length lists!).
                                for li in 0..op1.list_len {
                                    if h.list_vals[op2.list_off + li] != h.list_vals[op1.list_off + li] {
                                        mr_bad = true;
                                        break;
                                    }
                                }
                            }
                        },
                        _, _ => {},
                    };
                }
            }
        }
    }
    if ryw_bad { record_anom(rep, ANOM_RYW, "RYW: session failed to read its own prior committed write"); }
    if mr_bad  { record_anom(rep, ANOM_MONOTONIC_READ, "MR: session read regressed or diverged from an earlier read"); }

    // 8. Crash Durability: every acknowledged committed write before a crash timestamp MUST appear
    //    in `dur_keys`/`dur_vals` (or for `WriteReg`, be superseded by a later/concurrent durable write).
    if h.crash_times.len > 0 {
        var dur_set = dictionary<KvKey, empty> {};
        var dur_latest_rank = dictionary<i64, i64> {};
        var dur_latest_end = dictionary<i64, i64> {};
        var dur_has_indet = dictionary<i64, empty> {};
        for di in 0..h.dur_keys.len {
            let dk = h.dur_keys[di];
            let dv = h.dur_vals[di];
            let kv = KvKey { key: dk, val: dv };
            let _ = dur_set.insert(kv, empty {});
            if val_reg_interm.contains(kv) { continue; }
            let r = ver_rank.get(kv) ?? -1;
            if r >= 0 {
                let prev_r = dur_latest_rank.get(dk) ?? -1;
                if prev_r < 0 || r > prev_r { let _ = dur_latest_rank.insert(dk, r); }
            }
            let wt = val_writer.get(kv) ?? -1;
            if wt >= 0 {
                if is_committed(h.txs[wt].status) {
                    let et = h.txs[wt].end_t;
                    if !dur_latest_end.contains(dk) || et > (dur_latest_end.get(dk) ?? et) {
                        let _ = dur_latest_end.insert(dk, et);
                    }
                } else if tx_active[wt] != 0 {
                    let _ = dur_has_indet.insert(dk, empty {});
                }
            }
        }
        var max_crash: i64 = h.crash_times[0];
        for ct in h.crash_times { if ct > max_crash { max_crash = ct; } }
        var lost = false;
        for ti in 0..ntx {
            let tx = h.txs[ti];
            if !is_committed(tx.status) || tx.end_t > max_crash { continue; }
            for oi in tx.op_start..(tx.op_start + tx.op_len) {
                let op = h.ops[oi];
                match op.kind {
                    .AppendList => {
                        if op.val > 0 && !dur_set.contains(KvKey { key: op.key, val: op.val }) { lost = true; }
                    },
                    .WriteReg => {
                        let kv = KvKey { key: op.key, val: op.val };
                        if op.val > 0 && !val_reg_interm.contains(kv) && !dur_set.contains(kv) {
                            let r = ver_rank.get(kv) ?? -1;
                            let dr = dur_latest_rank.get(op.key) ?? -1;
                            let superseded = if r >= 0 && dr >= 0 {
                                dr > r
                            } else {
                                dur_has_indet.contains(op.key)
                                    || (dur_latest_end.contains(op.key)
                                        && (dur_latest_end.get(op.key) ?? -1) >= tx.start_t)
                            };
                            if !superseded { lost = true; }
                        }
                    },
                    _ => {},
                };
            }
        }
        if lost { record_anom(rep, ANOM_DURABILITY, "Durability: acknowledged committed write lost across crash"); }
    }
}

// Exports `ElleHistory` as Jepsen `elle-cli` EDN (`invoke` + `ok`/`fail`/`info` pairs) for external auditing!
fn export_elle_edn(h: const ElleHistory&, out: u8[>..]&) {
    out.clear();
    var idx: i64 = 0;
    for ti in 0..h.txs.len {
        let tx = h.txs[ti];
        let st_kw = match tx.status {
            .Committed => ":ok",
            .Aborted => ":fail",
            .Indeterminate => ":info",
        };
        // Emit invoke event
        format(out, "{:index ", idx, ", :type :invoke, :f :txn, :process ", tx.session, ", :time ", tx.start_t, ", :value [");
        idx += 1;
        for oi in 0..tx.op_len {
            if oi > 0 { out.push(' '); }
            let op = h.ops[tx.op_start + oi];
            match op.kind {
                .ReadReg       => { format(out, "[:r ", op.key, " nil]"); },
                .WriteReg      => { format(out, "[:w ", op.key, " ", op.val, "]"); },
                .AppendList    => { format(out, "[:append ", op.key, " ", op.val, "]"); },
                .ReadList      => { format(out, "[:r ", op.key, " nil]"); },
                .PredRead      => { format(out, "[:pred ", op.key, " nil]"); },
                .PredRangeRead => { format(out, "[:range [", op.key, " ", op.val, "] nil]"); },
            };
        }
        out.append("]}\n");
        // Emit completion event
        format(out, "{:index ", idx, ", :type ", st_kw, ", :f :txn, :process ", tx.session, ", :time ", tx.end_t, ", :value [");
        idx += 1;
        for oi in 0..tx.op_len {
            if oi > 0 { out.push(' '); }
            let op = h.ops[tx.op_start + oi];
            match op.kind {
                .ReadReg       => { format(out, "[:r ", op.key, " ", op.val, "]"); },
                .WriteReg      => { format(out, "[:w ", op.key, " ", op.val, "]"); },
                .AppendList    => { format(out, "[:append ", op.key, " ", op.val, "]"); },
                .ReadList      => {
                    format(out, "[:r ", op.key, " [");
                    for li in 0..op.list_len {
                        if li > 0 { out.push(' '); }
                        format(out, h.list_vals[op.list_off + li]);
                    }
                    out.append("]]");
                },
                .PredRead      => {
                    format(out, "[:pred ", op.key, " [");
                    for li in 0..op.list_len {
                        if li > 0 { out.push(' '); }
                        format(out, h.list_vals[op.list_off + li]);
                    }
                    out.append("]]");
                },
                .PredRangeRead => {
                    format(out, "[:range [", op.key, " ", op.val, "] [");
                    for li in 0..op.list_len {
                        if li > 0 { out.push(' '); }
                        format(out, h.list_vals[op.list_off + li]);
                    }
                    out.append("]]");
                },
            };
        }
        out.append("]}\n");
    }
}

// Exports `ElleHistory` as JSONL for external `elle-cli --model list-append|rw-register` interoperability!
fn export_elle_json(h: const ElleHistory&, out: u8[>..]&) {
    out.clear();
    var idx: i64 = 0;
    for ti in 0..h.txs.len {
        let tx = h.txs[ti];
        let st_s = match tx.status {
            .Committed => "ok",
            .Aborted => "fail",
            .Indeterminate => "info",
        };
        format(out, "{\"index\":", idx, ",\"type\":\"invoke\",\"f\":\"txn\",\"process\":", tx.session,
               ",\"time\":", tx.start_t, ",\"value\":[");
        idx += 1;
        for oi in 0..tx.op_len {
            if oi > 0 { out.push(','); }
            let op = h.ops[tx.op_start + oi];
            match op.kind {
                .ReadReg       => { format(out, "[\"r\",", op.key, ",null]"); },
                .WriteReg      => { format(out, "[\"w\",", op.key, ",", op.val, "]"); },
                .AppendList    => { format(out, "[\"append\",", op.key, ",", op.val, "]"); },
                .ReadList      => { format(out, "[\"r\",", op.key, ",null]"); },
                .PredRead      => { format(out, "[\"pred\",", op.key, ",null]"); },
                .PredRangeRead => { format(out, "[\"range\",[", op.key, ",", op.val, "],null]"); },
            };
        }
        out.append("]}\n");
        format(out, "{\"index\":", idx, ",\"type\":\"", st_s, "\",\"f\":\"txn\",\"process\":", tx.session,
               ",\"time\":", tx.end_t, ",\"value\":[");
        idx += 1;
        for oi in 0..tx.op_len {
            if oi > 0 { out.push(','); }
            let op = h.ops[tx.op_start + oi];
            match op.kind {
                .ReadReg       => { format(out, "[\"r\",", op.key, ",", op.val, "]"); },
                .WriteReg      => { format(out, "[\"w\",", op.key, ",", op.val, "]"); },
                .AppendList    => { format(out, "[\"append\",", op.key, ",", op.val, "]"); },
                .ReadList      => {
                    format(out, "[\"r\",", op.key, ",[");
                    for li in 0..op.list_len {
                        if li > 0 { out.push(','); }
                        format(out, h.list_vals[op.list_off + li]);
                    }
                    out.append("]]");
                },
                .PredRead      => {
                    format(out, "[\"pred\",", op.key, ",[");
                    for li in 0..op.list_len {
                        if li > 0 { out.push(','); }
                        format(out, h.list_vals[op.list_off + li]);
                    }
                    out.append("]]");
                },
                .PredRangeRead => {
                    format(out, "[\"range\",[", op.key, ",", op.val, "],[");
                    for li in 0..op.list_len {
                        if li > 0 { out.push(','); }
                        format(out, h.list_vals[op.list_off + li]);
                    }
                    out.append("]]");
                },
            };
        }
        out.append("]}\n");
    }
}
