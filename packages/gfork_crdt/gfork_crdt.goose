// Stage 41C: Everyday Z3-Proved δ-State CRDTs (`packages/gfork_crdt/`).
// Single dependency cone: `std`, `os`, `binary`, `blake3`, `vsimd`, `comptime` (0 HTTP/S3/cluster/web deps!).
//   - Clamped `Hlc64` (+5 s max future-drift clamp, past deltas allowed for partition-heal SEC, `(hlc, replica)` tie-break)
//   - Bounded-epoch `DotContext` / `DotKernel<V>` (max 64 server/region/shard leases, zero persistent tombstones)
//   - 6 everyday δ-CRDTs: `GCounter`/`PNCounter` (AVX2 `max_u64x4` join), clamped-HLC `LWWReg<T>`,
//     `MVReg<T>`, `AWSet<K>`, `EWFlag`/`DWFlag`, and recursive `AWMap<K, V>`
//   - Canonical non-malleable `binary::*leb128` + `#bits` delta-group framing + zero-copy `SharedPage<u8>` freeze
//   - Compile-time transitive `#check #run gfork_crdt::forbid_crdt_on_strong_invariants()` safety gate
namespace gfork_crdt;

import std, os, binary, blake3, vsimd, comptime;

const MAX_REPLICAS:     i64 = 64;
const MAX_CLOUD_DOTS:   i64 = 64;
const MAX_HLC_DRIFT_MS: u64 = 5000;
const MAX_HLC_MS:       u64 = 0xFFFFFFFFFFFF; // 48-bit physical ms
const U64_MAX:          u64 = 0xFFFFFFFFFFFFFFFF;
const CRDT_DELTA_MAGIC: u16 = 0x5243; // "CR" LE

const KIND_GCOUNTER:  u8 = 1;
const KIND_PNCOUNTER: u8 = 2;
const KIND_LWWREG:    u8 = 3;
const KIND_MVREG:     u8 = 4;
const KIND_AWSET:     u8 = 5;
const KIND_EWFLAG:    u8 = 6;
const KIND_DWFLAG:    u8 = 7;
const KIND_AWMAP:     u8 = 8;

// ============================================================================
// 1. Clamped 64-Bit Hybrid Logical Clock (`Hlc64`: `[ms:48][logical:16]`)
// ============================================================================

pure fn hlc_pack(ms: u64, logical: u16) -> u64 {
    return ((ms & MAX_HLC_MS) << 16) | logical;
}
pure fn hlc_ms(h: u64) -> u64 { return h >> 16; }
pure fn hlc_logical(h: u64) -> u16 { return (h & 0xFFFF) as! u16; }

pure fn hlc_tick(local: u64, phys_ms: u64) -> u64, bool {
    if phys_ms > MAX_HLC_MS { return local, false; }
    let lms = hlc_ms(local);
    if phys_ms > lms {
        return hlc_pack(phys_ms, 0), true;
    }
    let llog = hlc_logical(local);
    if llog == 0xFFFF { return local, false; }
    return hlc_pack(lms, llog + 1), true;
}

// Fail-closed ingress future-drift clamp: rejects remote HLCs > `phys_ms + max_drift_ms` (future-clock poison!),
// while allowing arbitrarily delayed past deltas so partition-healed replicas always achieve SEC convergence.
pure fn hlc_within_drift(remote: u64, phys_ms: u64, max_drift_ms: u64 = MAX_HLC_DRIFT_MS) -> bool {
    if phys_ms > MAX_HLC_MS { return false; }
    let rms = hlc_ms(remote);
    if rms > phys_ms && (rms - phys_ms) > max_drift_ms { return false; }
    return true;
}

pure fn hlc_recv(local: u64, remote: u64, phys_ms: u64, max_drift_ms: u64 = MAX_HLC_DRIFT_MS) -> u64, bool {
    if !hlc_within_drift(remote, phys_ms, max_drift_ms) {
        return local, false;
    }
    let lms = hlc_ms(local);
    let rms = hlc_ms(remote);
    let llog = hlc_logical(local);
    let rlog = hlc_logical(remote);
    var m = phys_ms;
    if lms > m { m = lms; }
    if rms > m { m = rms; }
    var next_log: u16 = 0;
    if m == lms && m == rms {
        let hi = if llog >= rlog { llog } else { rlog };
        if hi == 0xFFFF { return local, false; }
        next_log = hi + 1;
    } else if m == lms {
        if llog == 0xFFFF { return local, false; }
        next_log = llog + 1;
    } else if m == rms {
        if rlog == 0xFFFF { return local, false; }
        next_log = rlog + 1;
    }
    return hlc_pack(m, next_log), true;
}

// ============================================================================
// 2. Bounded-Epoch `DotContext` & `DotKernel<V>` (Zero Persistent Tombstones)
// ============================================================================

struct Dot {
    replica: u16 = 0,
    seq:     u64 = 0,
}

struct DotContext {
    vv:           u64[64] = [0; 64],
    cloud:        Dot[64] = [Dot {}; 64],
    cloud_len:    i64 = 0,
    epoch:        u32 = 0,
    max_replicas: u16 = 64,
}

pure fn ctx_limit(ctx: const DotContext&) -> i64 {
    let lim = ctx.max_replicas as i64;
    if lim <= 0 || lim > MAX_REPLICAS { return MAX_REPLICAS; }
    return lim;
}

pure fn ctx_contains(ctx: const DotContext&, replica: u16, seq: u64) -> bool {
    let r = replica as i64;
    if r < 0 || r >= ctx_limit(ctx) || seq == 0 || ctx.cloud_len < 0 || ctx.cloud_len > MAX_CLOUD_DOTS {
        return false;
    }
    if seq <= ctx.vv[r] { return true; }
    for i in 0..ctx.cloud_len {
        if ctx.cloud[i].replica == replica && ctx.cloud[i].seq == seq { return true; }
    }
    return false;
}

fn ctx_compact(ctx: DotContext&) {
    if ctx.cloud_len < 0 || ctx.cloud_len > MAX_CLOUD_DOTS { return; }
    let lim = ctx_limit(ctx);
    var changed = true;
    while changed {
        changed = false;
        var i: i64 = 0;
        while i < ctx.cloud_len {
            let d = ctx.cloud[i];
            let r = d.replica as i64;
            if r < 0 || r >= lim || d.seq == 0 || d.seq <= ctx.vv[r] {
                ctx.cloud_len -= 1;
                if i < ctx.cloud_len { ctx.cloud[i] = ctx.cloud[ctx.cloud_len]; }
                changed = true;
            } else if d.seq == ctx.vv[r] + 1 {
                ctx.vv[r] = d.seq;
                ctx.cloud_len -= 1;
                if i < ctx.cloud_len { ctx.cloud[i] = ctx.cloud[ctx.cloud_len]; }
                changed = true;
            } else {
                i += 1;
            }
        }
    }
}

fn ctx_add_dot(ctx: DotContext&, replica: u16, seq: u64) -> bool {
    let r = replica as i64;
    if r < 0 || r >= ctx_limit(ctx) || seq == 0 || ctx.cloud_len < 0 || ctx.cloud_len > MAX_CLOUD_DOTS {
        return false;
    }
    if seq <= ctx.vv[r] { return true; }
    if seq == ctx.vv[r] + 1 {
        ctx.vv[r] = seq;
        ctx_compact(ctx);
        return true;
    }
    for i in 0..ctx.cloud_len {
        if ctx.cloud[i].replica == replica && ctx.cloud[i].seq == seq { return true; }
    }
    if ctx.cloud_len >= MAX_CLOUD_DOTS { return false; }
    ctx.cloud[ctx.cloud_len] = Dot { replica: replica, seq: seq };
    ctx.cloud_len += 1;
    ctx_compact(ctx);
    return true;
}

fn ctx_next_dot(ctx: DotContext&, replica: u16) -> Dot, bool {
    let r = replica as i64;
    if r < 0 || r >= ctx_limit(ctx) || ctx.vv[r] == U64_MAX || ctx.cloud_len < 0 || ctx.cloud_len > MAX_CLOUD_DOTS {
        return Dot {}, false;
    }
    ctx.vv[r] += 1;
    let d = Dot { replica: replica, seq: ctx.vv[r] };
    ctx_compact(ctx);
    return d, true;
}

// Atomic vectorized AVX2 `max_u64x4` join over 64-replica version vectors + bounded out-of-order cloud merge.
// Performs full work on a stack copy `tmp` and commits to `dst` ONLY after all validations succeed!
fn ctx_join(dst: DotContext&, src: const DotContext&) -> bool {
    if dst.cloud_len < 0 || dst.cloud_len > MAX_CLOUD_DOTS ||
       src.cloud_len < 0 || src.cloud_len > MAX_CLOUD_DOTS {
        return false;
    }
    if dst.epoch != 0 && src.epoch != 0 && dst.epoch != src.epoch { return false; }
    let dlim = ctx_limit(dst);
    let slim = ctx_limit(src);
    for r in slim..MAX_REPLICAS {
        if src.vv[r] != 0 { return false; }
    }
    for j in 0..src.cloud_len {
        let d = src.cloud[j];
        let r = d.replica as i64;
        if r < 0 || r >= slim || d.seq == 0 { return false; }
    }
    var tmp = dst;
    if tmp.epoch == 0 && src.epoch != 0 { tmp.epoch = src.epoch; }
    let wlim = if dlim >= slim { dlim } else { slim };
    tmp.max_replicas = wlim as! u16;
    var i: i64 = 0;
    while i < MAX_REPLICAS {
        let va = vsimd::load_u64x4(tmp.vv[..], i);
        let vb = vsimd::load_u64x4(src.vv[..], i);
        vsimd::store_u64x4(tmp.vv[..], i, vsimd::max_u64x4(va, vb));
        i += 4;
    }
    ctx_compact(tmp);
    for j in 0..src.cloud_len {
        let d = src.cloud[j];
        if !ctx_add_dot(tmp, d.replica, d.seq) { return false; }
    }
    dst = tmp;
    return true;
}

struct DotEntry<V> {
    replica: u16 = 0,
    seq:     u64 = 0,
    val:     V,
}

struct DotKernel<V> {
    ctx:     DotContext = DotContext {},
    entries: DotEntry<V>[>..] = [],
}

fn dk_has_dot<V>(k: const DotKernel<V>&, replica: u16, seq: u64) -> bool {
    for e in k.entries {
        if e.replica == replica && e.seq == seq { return true; }
    }
    return false;
}

fn dk_add<V>(k: DotKernel<V>&, replica: u16, val: V, delta_out: DotKernel<V>&) -> bool {
    let r = replica as i64;
    if r < 0 || r >= ctx_limit(k.ctx) || k.ctx.vv[r] == U64_MAX { return false; }
    let next_seq = k.ctx.vv[r] + 1;
    var tmp_dctx = DotContext { epoch: k.ctx.epoch, max_replicas: k.ctx.max_replicas };
    if !ctx_add_dot(tmp_dctx, replica, next_seq) { return false; }
    let d, ok = ctx_next_dot(k.ctx, replica);
    if !ok { return false; }
    let e = DotEntry<V> { replica: d.replica, seq: d.seq, val: val };
    k.entries.push(e);
    delta_out.ctx = tmp_dctx;
    delta_out.entries.clear();
    delta_out.entries.push(e);
    return true;
}

// Atomically removes ALL active dots with ZERO persistent tombstones (only observed dots enter `delta_out.ctx`).
fn dk_rmv_all<V>(k: DotKernel<V>&, delta_out: DotKernel<V>&) -> bool {
    var tmp_dctx = DotContext { epoch: k.ctx.epoch, max_replicas: k.ctx.max_replicas };
    for e in k.entries {
        if !ctx_add_dot(tmp_dctx, e.replica, e.seq) { return false; }
    }
    k.entries.clear();
    delta_out.ctx = tmp_dctx;
    delta_out.entries.clear();
    return true;
}

// Atomically clears all observed dots and inserts a single new dot (shared by MVReg/EWFlag/DWFlag!).
// Zero state mutation on invalid replica, counter overflow, or delta-cloud overflow.
fn dk_replace_all<V>(k: DotKernel<V>&, replica: u16, val: V, delta_out: DotKernel<V>&) -> bool {
    let r = replica as i64;
    if r < 0 || r >= ctx_limit(k.ctx) || k.ctx.vv[r] == U64_MAX { return false; }
    let next_seq = k.ctx.vv[r] + 1;
    var tmp_dctx = DotContext { epoch: k.ctx.epoch, max_replicas: k.ctx.max_replicas };
    for e in k.entries {
        if !ctx_add_dot(tmp_dctx, e.replica, e.seq) { return false; }
    }
    if !ctx_add_dot(tmp_dctx, replica, next_seq) { return false; }
    let d, ok = ctx_next_dot(k.ctx, replica);
    if !ok { return false; }
    let ne = DotEntry<V> { replica: d.replica, seq: d.seq, val: val };
    k.entries.clear();
    k.entries.push(ne);
    delta_out.ctx = tmp_dctx;
    delta_out.entries.clear();
    delta_out.entries.push(ne);
    return true;
}

// Exact Almeida-Shoker-Baquero δ-CRDT `DotKernel` join (fail-closed on untrusted/malformed `src`!).
fn dk_join<V>(dst: DotKernel<V>&, src: const DotKernel<V>&) -> bool {
    // Reject malformed untrusted `src` whose entries violate `dom(entries) ⊆ ctx` or carry duplicate dots!
    for i in 0..src.entries.len {
        let e = src.entries[i];
        if !ctx_contains(src.ctx, e.replica, e.seq) { return false; }
        for j in 0..i {
            if src.entries[j].replica == e.replica && src.entries[j].seq == e.seq { return false; }
        }
    }
    let orig_dst_ctx = dst.ctx;
    var next_ctx = dst.ctx;
    if !ctx_join(next_ctx, src.ctx) { return false; }
    var kept: DotEntry<V>[>..] = [];
    for e in dst.entries {
        if dk_has_dot(src, e.replica, e.seq) || !ctx_contains(src.ctx, e.replica, e.seq) {
            kept.push(e);
        }
    }
    for e in src.entries {
        if !ctx_contains(orig_dst_ctx, e.replica, e.seq) && !dk_has_dot(dst, e.replica, e.seq) {
            kept.push(e);
        }
    }
    dst.entries.clear();
    for e in kept { dst.entries.push(e); }
    dst.ctx = next_ctx;
    return true;
}

// ============================================================================
// 3. The 6 Everyday δ-CRDTs
// ============================================================================

// ---- 3.1 GCounter & PNCounter (AVX2 `max_u64x4` join) ----
struct GCounter {
    slots: u64[64] = [0; 64],
}

fn gcounter_inc(c: GCounter&, replica: u16, by: u64, delta_out: GCounter&) -> bool {
    let r = replica as i64;
    if r < 0 || r >= MAX_REPLICAS || c.slots[r] > U64_MAX - by { return false; }
    c.slots[r] += by;
    delta_out = GCounter {};
    delta_out.slots[r] = c.slots[r];
    return true;
}

fn gcounter_join(dst: GCounter&, src: const GCounter&) {
    var i: i64 = 0;
    while i < MAX_REPLICAS {
        let va = vsimd::load_u64x4(dst.slots[..], i);
        let vb = vsimd::load_u64x4(src.slots[..], i);
        vsimd::store_u64x4(dst.slots[..], i, vsimd::max_u64x4(va, vb));
        i += 4;
    }
}

// High-throughput bulk AVX2 elementwise `u64` max join (`dst[i] = max(dst[i], src[i])`).
fn gcounter_merge_bulk_avx2(dst: u64[:], src: const u64[:]) {
    let n = if dst.len < src.len { dst.len } else { src.len };
    var i: i64 = 0;
    while i + 4 <= n {
        let va = vsimd::load_u64x4(dst, i);
        let vb = vsimd::load_u64x4(src, i);
        vsimd::store_u64x4(dst, i, vsimd::max_u64x4(va, vb));
        i += 4;
    }
    while i < n {
        if src[i] > dst[i] { dst[i] = src[i]; }
        i += 1;
    }
}

pure fn gcounter_value(c: const GCounter&) -> u64 {
    var sum: u64 = 0;
    for i in 0..MAX_REPLICAS {
        if sum > U64_MAX - c.slots[i] { return U64_MAX; }
        sum += c.slots[i];
    }
    return sum;
}

struct PNCounter {
    p: GCounter = GCounter {},
    n: GCounter = GCounter {},
}

fn pncounter_inc(c: PNCounter&, replica: u16, by: u64, delta_out: PNCounter&) -> bool {
    delta_out = PNCounter {};
    return gcounter_inc(c.p, replica, by, delta_out.p);
}

fn pncounter_dec(c: PNCounter&, replica: u16, by: u64, delta_out: PNCounter&) -> bool {
    delta_out = PNCounter {};
    return gcounter_inc(c.n, replica, by, delta_out.n);
}

fn pncounter_join(dst: PNCounter&, src: const PNCounter&) {
    gcounter_join(dst.p, src.p);
    gcounter_join(dst.n, src.n);
}

pure fn pncounter_value(c: const PNCounter&) -> i64 {
    let pv = gcounter_value(c.p);
    let nv = gcounter_value(c.n);
    if pv >= nv {
        let d = pv - nv;
        return if d > 9223372036854775807 { 9223372036854775807 } else { d as! i64 };
    }
    let d = nv - pv;
    return if d >= 9223372036854775808 { -9223372036854775807 - 1 } else { -(d as! i64) };
}

// ---- 3.2 Clamped-HLC LWWReg<T> ----
struct LWWReg<T> {
    val:     T,
    hlc:     u64 = 0,
    replica: u16 = 0,
}

fn lww_set<T>(r: LWWReg<T>&, replica: u16, phys_ms: u64, val: T, delta_out: LWWReg<T>&) -> bool {
    let nh, ok = hlc_tick(r.hlc, phys_ms);
    if !ok { return false; }
    r.val = val;
    r.hlc = nh;
    r.replica = replica;
    delta_out = r;
    return true;
}

// Pure deterministic total-order semilattice join on `(hlc, replica)` (associative, commutative, idempotent).
fn lww_join<T>(dst: LWWReg<T>&, src: const LWWReg<T>&) {
    if src.hlc > dst.hlc || (src.hlc == dst.hlc && src.replica > dst.replica) {
        dst.val = src.val;
        dst.hlc = src.hlc;
        dst.replica = src.replica;
    }
}

// Ingress-clamped merge: rejects remote timestamps drifting > `max_drift_ms` ahead of `phys_ms`!
fn lww_recv_join<T>(dst: LWWReg<T>&, src: const LWWReg<T>&, phys_ms: u64,
                    max_drift_ms: u64 = MAX_HLC_DRIFT_MS) -> bool {
    if !hlc_within_drift(src.hlc, phys_ms, max_drift_ms) { return false; }
    lww_join(dst, src);
    return true;
}

// ---- 3.3 MVReg<T> (Multi-Value Register) ----
struct MVReg<T> {
    dk: DotKernel<T> = DotKernel<T> {},
}

fn mvreg_write<T>(r: MVReg<T>&, replica: u16, val: T, delta_out: MVReg<T>&) -> bool {
    return dk_replace_all(r.dk, replica, val, delta_out.dk);
}

fn mvreg_join<T>(dst: MVReg<T>&, src: const MVReg<T>&) -> bool {
    return dk_join(dst.dk, src.dk);
}

pure fn mvreg_len<T>(r: const MVReg<T>&) -> i64 { return r.dk.entries.len; }

// ---- 3.4 AWSet<K> (Add-Wins Observed-Remove Set — ZERO Persistent Tombstones, 100% Atomic!) ----
struct AWSet<K> {
    dk: DotKernel<K> = DotKernel<K> {},
}

fn awset_add<K>(s: AWSet<K>&, replica: u16, key: K, delta_out: AWSet<K>&) -> bool {
    let r = replica as i64;
    if r < 0 || r >= ctx_limit(s.dk.ctx) || s.dk.ctx.vv[r] == U64_MAX { return false; }
    let next_seq = s.dk.ctx.vv[r] + 1;
    var tmp_dctx = DotContext { epoch: s.dk.ctx.epoch, max_replicas: s.dk.ctx.max_replicas };
    for e in s.dk.entries {
        if e.val == key && !ctx_add_dot(tmp_dctx, e.replica, e.seq) { return false; }
    }
    if !ctx_add_dot(tmp_dctx, replica, next_seq) { return false; }
    let d, ok = ctx_next_dot(s.dk.ctx, replica);
    if !ok { return false; }
    var i: i64 = 0;
    while i < s.dk.entries.len {
        if s.dk.entries[i].val == key {
            let last = s.dk.entries.len - 1;
            if i < last { s.dk.entries[i] = s.dk.entries[last]; }
            s.dk.entries.pop();
        } else {
            i += 1;
        }
    }
    let ne = DotEntry<K> { replica: d.replica, seq: d.seq, val: key };
    s.dk.entries.push(ne);
    delta_out.dk.ctx = tmp_dctx;
    delta_out.dk.entries.clear();
    delta_out.dk.entries.push(ne);
    return true;
}

fn awset_remove<K>(s: AWSet<K>&, key: K, delta_out: AWSet<K>&) -> bool {
    var tmp_dctx = DotContext { epoch: s.dk.ctx.epoch, max_replicas: s.dk.ctx.max_replicas };
    for e in s.dk.entries {
        if e.val == key && !ctx_add_dot(tmp_dctx, e.replica, e.seq) { return false; }
    }
    var i: i64 = 0;
    while i < s.dk.entries.len {
        if s.dk.entries[i].val == key {
            let last = s.dk.entries.len - 1;
            if i < last { s.dk.entries[i] = s.dk.entries[last]; }
            s.dk.entries.pop();
        } else {
            i += 1;
        }
    }
    delta_out.dk.ctx = tmp_dctx;
    delta_out.dk.entries.clear();
    return true;
}

fn awset_join<K>(dst: AWSet<K>&, src: const AWSet<K>&) -> bool {
    return dk_join(dst.dk, src.dk);
}

pure fn awset_contains<K>(s: const AWSet<K>&, key: K) -> bool {
    for e in s.dk.entries {
        if e.val == key { return true; }
    }
    return false;
}

pure fn awset_len<K>(s: const AWSet<K>&) -> i64 {
    var cnt: i64 = 0;
    for i in 0..s.dk.entries.len {
        var dup = false;
        for j in 0..i {
            if s.dk.entries[j].val == s.dk.entries[i].val { dup = true; break; }
        }
        if !dup { cnt += 1; }
    }
    return cnt;
}

// ---- 3.5 EWFlag (Enable-Wins) & DWFlag (Disable-Wins) — ZERO Persistent Tombstones! ----
struct EWFlag {
    dk: DotKernel<u8> = DotKernel<u8> {},
}

fn ewflag_enable(f: EWFlag&, replica: u16, delta_out: EWFlag&) -> bool {
    return dk_replace_all(f.dk, replica, 1, delta_out.dk);
}

fn ewflag_disable(f: EWFlag&, delta_out: EWFlag&) -> bool {
    return dk_rmv_all(f.dk, delta_out.dk);
}

fn ewflag_join(dst: EWFlag&, src: const EWFlag&) -> bool { return dk_join(dst.dk, src.dk); }
pure fn ewflag_read(f: const EWFlag&) -> bool { return f.dk.entries.len > 0; }

struct DWFlag {
    dk: DotKernel<u8> = DotKernel<u8> {},
}

fn dwflag_disable(f: DWFlag&, replica: u16, delta_out: DWFlag&) -> bool {
    return dk_replace_all(f.dk, replica, 1, delta_out.dk);
}

fn dwflag_enable(f: DWFlag&, delta_out: DWFlag&) -> bool {
    return dk_rmv_all(f.dk, delta_out.dk);
}

fn dwflag_join(dst: DWFlag&, src: const DWFlag&) -> bool { return dk_join(dst.dk, src.dk); }
pure fn dwflag_read(f: const DWFlag&) -> bool { return f.dk.entries.len == 0; }

// ---- 3.6 Recursive AWMap<K, V> (Backed by `DotKernel<AWMapKV<K, V>>`, Zero Duplication!) ----
struct AWMapKV<K, V> {
    key: K,
    val: V,
}

struct AWMap<K, V> {
    dk: DotKernel<AWMapKV<K, V>> = DotKernel<AWMapKV<K, V>> {},
}

fn awmap_put<K, V>(m: AWMap<K, V>&, replica: u16, key: K, val: V, delta_out: AWMap<K, V>&) -> bool {
    let r = replica as i64;
    if r < 0 || r >= ctx_limit(m.dk.ctx) || m.dk.ctx.vv[r] == U64_MAX { return false; }
    let next_seq = m.dk.ctx.vv[r] + 1;
    var tmp_dctx = DotContext { epoch: m.dk.ctx.epoch, max_replicas: m.dk.ctx.max_replicas };
    for e in m.dk.entries {
        if e.val.key == key && !ctx_add_dot(tmp_dctx, e.replica, e.seq) { return false; }
    }
    if !ctx_add_dot(tmp_dctx, replica, next_seq) { return false; }
    let d, ok = ctx_next_dot(m.dk.ctx, replica);
    if !ok { return false; }
    var i: i64 = 0;
    while i < m.dk.entries.len {
        if m.dk.entries[i].val.key == key {
            let last = m.dk.entries.len - 1;
            if i < last { m.dk.entries[i] = m.dk.entries[last]; }
            m.dk.entries.pop();
        } else {
            i += 1;
        }
    }
    let ne = DotEntry<AWMapKV<K, V>> { replica: d.replica, seq: d.seq, val: AWMapKV<K, V> { key: key, val: val } };
    m.dk.entries.push(ne);
    delta_out.dk.ctx = tmp_dctx;
    delta_out.dk.entries.clear();
    delta_out.dk.entries.push(ne);
    return true;
}

fn awmap_remove<K, V>(m: AWMap<K, V>&, key: K, delta_out: AWMap<K, V>&) -> bool {
    var tmp_dctx = DotContext { epoch: m.dk.ctx.epoch, max_replicas: m.dk.ctx.max_replicas };
    for e in m.dk.entries {
        if e.val.key == key && !ctx_add_dot(tmp_dctx, e.replica, e.seq) { return false; }
    }
    var i: i64 = 0;
    while i < m.dk.entries.len {
        if m.dk.entries[i].val.key == key {
            let last = m.dk.entries.len - 1;
            if i < last { m.dk.entries[i] = m.dk.entries[last]; }
            m.dk.entries.pop();
        } else {
            i += 1;
        }
    }
    delta_out.dk.ctx = tmp_dctx;
    delta_out.dk.entries.clear();
    return true;
}

fn awmap_join<K, V>(dst: AWMap<K, V>&, src: const AWMap<K, V>&) -> bool {
    return dk_join(dst.dk, src.dk);
}

// Reads and recursively folds all concurrent live values for `key` via value-semilattice join `F(acc, v)`.
fn awmap_get_merged<K, V, F>(m: const AWMap<K, V>&, key: K, out: V&) -> bool {
    var found = false;
    for e in m.dk.entries {
        if e.val.key == key {
            if !found {
                out = e.val.val;
                found = true;
            } else {
                F(out, e.val.val);
            }
        }
    }
    return found;
}

// ============================================================================
// 4. Canonical Non-Malleable `binary::*leb128` + `#bits` Wire Codec & `SharedPage`
// ============================================================================

// Canonical ULEB128 reader: rejects overlong/padded encodings (`n > 1 && last_byte == 0`) so BLAKE3 digests are unique!
fn read_uleb128_canon(raw: const u8[:], at: i64) -> u64, i64, bool {
    let v, n, ok = binary::read_uleb128(raw, at);
    if !ok || (n > 1 && raw[at + n - 1] == 0) { return 0, 0, false; }
    return v, n, true;
}

fn encode_dot_context(ctx: const DotContext&, out: u8[>..]&) {
    var norm = ctx;
    if norm.cloud_len < 0 || norm.cloud_len > MAX_CLOUD_DOTS { norm.cloud_len = 0; }
    ctx_compact(norm);
    let lim = ctx_limit(norm);
    binary::write_uleb128(out, norm.epoch);
    binary::write_uleb128(out, lim as! u64);
    var nz: u64 = 0;
    for i in 0..lim { if norm.vv[i] != 0 { nz += 1; } }
    binary::write_uleb128(out, nz);
    for i in 0..lim {
        if norm.vv[i] != 0 {
            binary::write_uleb128(out, i as! u64);
            binary::write_uleb128(out, norm.vv[i]);
        }
    }
    // Emit cloud dots in canonical deduplicated ascending `(replica, seq)` order for deterministic BLAKE3 digests!
    let cl = norm.cloud_len;
    var sorted: Dot[64] = [Dot {}; 64];
    for i in 0..cl { sorted[i] = norm.cloud[i]; }
    for i in 1..cl {
        let cur = sorted[i];
        var j = i;
        while j > 0 && (sorted[j - 1].replica > cur.replica ||
                        (sorted[j - 1].replica == cur.replica && sorted[j - 1].seq > cur.seq)) {
            sorted[j] = sorted[j - 1];
            j -= 1;
        }
        sorted[j] = cur;
    }
    var ulen: i64 = 0;
    for i in 0..cl {
        if ulen == 0 || sorted[i].replica != sorted[ulen - 1].replica || sorted[i].seq != sorted[ulen - 1].seq {
            sorted[ulen] = sorted[i];
            ulen += 1;
        }
    }
    binary::write_uleb128(out, ulen as! u64);
    for i in 0..ulen {
        binary::write_uleb128(out, sorted[i].replica);
        binary::write_uleb128(out, sorted[i].seq);
    }
}

fn decode_dot_context(raw: const u8[:], pos: i64&, out: DotContext&) -> bool {
    var p = pos;
    var tmp = DotContext {};
    let ep, n0, ok0 = read_uleb128_canon(raw, p);
    if !ok0 || ep > 0xFFFFFFFF { return false; }
    p += n0;
    let mr, n1, ok1 = read_uleb128_canon(raw, p);
    if !ok1 || mr == 0 || mr > (MAX_REPLICAS as u64) { return false; }
    p += n1;
    tmp.epoch = ep as! u32;
    tmp.max_replicas = mr as! u16;
    let nz, n2, ok2 = read_uleb128_canon(raw, p);
    if !ok2 || nz > mr { return false; }
    p += n2;
    var prev_r: i64 = -1;
    var k: u64 = 0;
    while k < nz {
        let r, nr, okr = read_uleb128_canon(raw, p);
        if !okr || r >= mr || (r as! i64) <= prev_r { return false; }
        prev_r = r as! i64;
        p += nr;
        let v, nv, okv = read_uleb128_canon(raw, p);
        if !okv || v == 0 { return false; }
        p += nv;
        tmp.vv[r as! i64] = v;
        k += 1;
    }
    let cl, n3, ok3 = read_uleb128_canon(raw, p);
    if !ok3 || cl > (MAX_CLOUD_DOTS as u64) { return false; }
    p += n3;
    var prev_cr: i64 = -1;
    var prev_csq: u64 = 0;
    var c: u64 = 0;
    while c < cl {
        let r, nr, okr = read_uleb128_canon(raw, p);
        if !okr || r >= mr { return false; }
        p += nr;
        let sq, ns, oks = read_uleb128_canon(raw, p);
        if !oks || sq == 0 { return false; }
        p += ns;
        let ri = r as! i64;
        // Strict canonical cloud order + must be strictly uncompacted (`sq >= vv[ri] + 2`)!
        if ri < prev_cr || (ri == prev_cr && sq <= prev_csq) { return false; }
        if sq <= tmp.vv[ri] || sq - 1 == tmp.vv[ri] { return false; }
        prev_cr = ri;
        prev_csq = sq;
        tmp.cloud[tmp.cloud_len] = Dot { replica: r as! u16, seq: sq };
        tmp.cloud_len += 1;
        c += 1;
    }
    out = tmp;
    pos = p;
    return true;
}

fn encode_gcounter_delta(c: const GCounter&, out: u8[>..]&) {
    var nz: u64 = 0;
    for i in 0..MAX_REPLICAS { if c.slots[i] != 0 { nz += 1; } }
    binary::write_uleb128(out, nz);
    for i in 0..MAX_REPLICAS {
        if c.slots[i] != 0 {
            binary::write_uleb128(out, i as! u64);
            binary::write_uleb128(out, c.slots[i]);
        }
    }
}

fn decode_gcounter_delta(raw: const u8[:], pos: i64&, out: GCounter&) -> bool {
    var p = pos;
    var tmp = GCounter {};
    let nz, n0, ok0 = read_uleb128_canon(raw, p);
    if !ok0 || nz > (MAX_REPLICAS as u64) { return false; }
    p += n0;
    var prev_r: i64 = -1;
    var k: u64 = 0;
    while k < nz {
        let r, nr, okr = read_uleb128_canon(raw, p);
        if !okr || r >= (MAX_REPLICAS as u64) || (r as! i64) <= prev_r { return false; }
        prev_r = r as! i64;
        p += nr;
        let v, nv, okv = read_uleb128_canon(raw, p);
        if !okv || v == 0 { return false; }
        p += nv;
        tmp.slots[r as! i64] = v;
        k += 1;
    }
    out = tmp;
    pos = p;
    return true;
}

// `#bits`-framed δ-CRDT delta-group envelope: `[magic:u16le("CR")][kind:u8][flags:u8][epoch:u32le][plen:u32le][body]`.
fn encode_delta_group(kind: u8, flags: u8, epoch: u32, payload: const u8[:], out: u8[>..]&) -> bool {
    if payload.len > 0x7FFFFFFF { return false; }
    let base = out.len;
    out.resize(base + 12, 0);
    binary::put_u16le(out[..], base + 0, CRDT_DELTA_MAGIC);
    out[base + 2] = kind;
    out[base + 3] = flags;
    binary::put_u32le(out[..], base + 4, epoch);
    binary::put_u32le(out[..], base + 8, payload.len as! u32);
    if payload.len > 0 { out.append(payload); }
    return true;
}

struct DecodedDeltaGroup {
    kind:  u8 = 0,
    flags: u8 = 0,
    epoch: u32 = 0,
    off:   i64 = 0,
    len:   i64 = 0,
    ok:    bool = false,
}

// Zero-copy `#bits` pattern-matched delta-group decoder (rejects malformed magic/length/trailing bytes!).
fn decode_delta_group(raw: const u8[:]) -> DecodedDeltaGroup {
    return match raw {
        #bits(magic: u16le == CRDT_DELTA_MAGIC, kind: u8, flags: u8, epoch: u32le, plen: u32le, body: bytes(plen)) =>
            DecodedDeltaGroup { kind: kind, flags: flags, epoch: epoch, off: 12, len: body.len, ok: true },
        _ => DecodedDeltaGroup {},
    };
}

fn delta_digest32(raw: const u8[:]) -> u8[32] {
    return blake3::hash(raw);
}

#if TARGET_OS != "wasi" {
// Freezes a `#bits` delta-group ONCE into an immutable zero-copy `linear SharedPage<u8>`
// for `gfork_wire`/SSE/WS/S3 fan-out (zero per-subscriber memcpy!).
fn freeze_delta_shared(kind: u8, flags: u8, epoch: u32, payload: const u8[:]) -> linear SharedPage<u8>, bool {
    var framed: u8[>..] = [];
    if !encode_delta_group(kind, flags, epoch, payload, framed) || framed.len <= 0 {
        return shared_empty<u8>(), false;
    }
    var pb, ok = page_alloc<u8>(framed.len);
    if !ok {
        page_free(pb);
        return shared_empty<u8>(), false;
    }
    if !page_write_bytes(pb, 0, framed[..]) {
        page_free(pb);
        return shared_empty<u8>(), false;
    }
    return freeze_shared(pb);
}

fn read_delta_shared(page: const SharedPage<u8>&, out: u8[>..]&) -> DecodedDeltaGroup {
    out.clear();
    let nb = shared_bytes(page);
    if nb < 12 { return DecodedDeltaGroup {}; }
    out.resize(nb, 0);
    if !shared_read_bytes(page, 0, out[..]) {
        out.clear();
        return DecodedDeltaGroup {};
    }
    return decode_delta_group(out[..]);
}
}

// ============================================================================
// 5. Transitive Compile-Time Hard Invariant Ban (`forbid_crdt_on_strong_invariants`)
// ============================================================================

pure fn is_crdt_base_name(s: const u8[:]) -> bool {
    return s == "GCounter" || s == "PNCounter" || s == "LWWReg" || s == "MVReg" ||
           s == "AWSet" || s == "EWFlag" || s == "DWFlag" || s == "AWMap" ||
           s == "AWMapKV" || s == "DotKernel" || s == "DotEntry" || s == "DotContext";
}

pure fn is_strong_invariant_note(nm: const u8[:]) -> bool {
    let s = ct_short_name(nm);
    return s == "financial" || s == "inventory" || s == "auth_revocation" ||
           s == "strong_invariant" || s == "sealed_invariant";
}

pure fn is_ident_char(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

// Scans EVERY qualified identifier token inside `ty` (catching arrays `T[4]`, dynamic `T[>..]`,
// slices `T[:]`, refs `T&`, generic args `Opt<T>`, and multi-segment namespaces `a::b::T`!)
// and returns true if any token is a CRDT base type OR matches `tainted_names` in `owner`'s namespace.
fn ty_contains_tainted(owner: const u8[:], ty: const u8[:], tainted_names: const (const u8[:])[:]) -> bool {
    var i: i64 = 0;
    while i < ty.len {
        let c = ty[i];
        if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
            let start = i;
            while i < ty.len {
                if is_ident_char(ty[i]) {
                    i += 1;
                } else if i + 1 < ty.len && ty[i] == ':' && ty[i + 1] == ':' {
                    i += 2;
                } else {
                    break;
                }
            }
            let tok = ty[start..i];
            let short = ct_short_name(tok);
            if is_crdt_base_name(short) { return true; }
            for tn in tainted_names {
                if ct_same_ns_match(owner, tn, tok) { return true; }
            }
        } else {
            i += 1;
        }
    }
    return false;
}

pure fn find_last_dot(s: const u8[:]) -> i64 {
    var i = s.len - 1;
    while i >= 0 {
        if s[i] == '.' { return i; }
        i -= 1;
    }
    return -1;
}

fn push_unique_name(list: (const u8[:])[>..]&, nm: const u8[:]) -> bool {
    for x in list { if x == nm { return false; } }
    list.push(nm);
    return true;
}

// Fails compilation if ANY financial/inventory/auth-revocation or `sealed struct ... invariant`
// struct (or directly annotated field) transitively contains a CRDT via direct fields, arrays/slices,
// wrapper structs, `type` aliases, generic arguments, or enum variants!
fn forbid_crdt_on_strong_invariants() {
    let pool = decl_pool();
    let structs = decl_structs();
    let fields = decl_fields();
    let aliases = decl_aliases();
    let clauses = decl_clauses();
    let notes = decl_notes();

    // Fixed-point taint propagation across aliases, structs, and enum variants (`Enum.Variant` -> `Enum`).
    var tainted: (const u8[:])[>..] = [];
    var changed = true;
    while changed {
        changed = false;
        for a in aliases {
            let anm = decl_str(pool, a.name);
            let atgt = decl_str(pool, a.target);
            if ty_contains_tainted(anm, atgt, tainted[..]) {
                if push_unique_name(tainted, anm) { changed = true; }
            }
        }
        for f in fields {
            let own = decl_str(pool, f.owner);
            let dot = find_byte(own, '.');
            let base_own = if dot >= 0 { own[..dot] } else { own };
            let fty = decl_str(pool, f.ty);
            if !ty_contains_tainted(base_own, fty, tainted[..]) { continue; }
            if push_unique_name(tainted, base_own) { changed = true; }
        }
    }

    var banned: bool[>..] = [];
    banned.resize(structs.len, false);
    for c in clauses {
        if c.ensures == CLAUSE_INVARIANT && c.fn_ < 0 {
            let si = -c.fn_ - 1;
            if si >= 0 && si < banned.len { banned[si] = true; }
        }
    }
    for n in notes {
        if !is_strong_invariant_note(decl_str(pool, n.name)) { continue; }
        let owner = decl_str(pool, n.owner);
        let dot = find_last_dot(owner);
        if dot >= 0 {
            // Field-level strong-invariant note (`Struct.field` or `Enum.Variant.field`)!
            let sname = owner[..dot];
            let fname = owner[dot + 1..];
            let fdot = find_byte(sname, '.');
            let ns_owner = if fdot >= 0 { sname[..fdot] } else { sname };
            for f in fields {
                if decl_str(pool, f.owner) == sname && decl_str(pool, f.name) == fname {
                    let fty = decl_str(pool, f.ty);
                    if ty_contains_tainted(ns_owner, fty, tainted[..]) {
                        check_error(decl_str(pool, f.file), f.line,
                                    str("CRDT field `", fname, ": ", fty,
                                        "` is forbidden on strong-invariant struct `", sname,
                                        "` (use VSR/GforkLedger for financial, inventory, auth-revocation, or sealed invariants)"));
                    }
                }
            }
        } else {
            for si in 0..structs.len {
                if decl_str(pool, structs[si].name) == owner { banned[si] = true; }
            }
        }
    }
    for si in 0..structs.len {
        if !banned[si] { continue; }
        let sname = decl_str(pool, structs[si].name);
        for f in fields {
            if decl_str(pool, f.owner) != sname { continue; }
            let fty = decl_str(pool, f.ty);
            if ty_contains_tainted(sname, fty, tainted[..]) {
                check_error(decl_str(pool, f.file), f.line,
                            str("CRDT field `", decl_str(pool, f.name), ": ", fty,
                                "` is forbidden on strong-invariant struct `", sname,
                                "` (use VSR/GforkLedger for financial, inventory, auth-revocation, or sealed invariants)"));
            }
        }
    }
}
