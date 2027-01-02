// Stage 41C: Everyday Z3-Proved δ-State CRDTs (`packages/gfork_crdt/`).
// Single dependency cone: `std`, `os`, `binary`, `blake3`, `vsimd`, `comptime` (0 HTTP/S3/cluster/web deps!).
//   - Clamped `Hlc64` (+5 s max future-drift clamp, past deltas allowed for partition-heal SEC, `(hlc, replica)` tie-break)
//   - Bounded-epoch `DotContext` / `DotKernel<V>` (max 64 server/region/shard leases, zero persistent tombstones)
//   - 6 everyday δ-CRDTs: `GCounter`/`PNCounter` (AVX2 `max_u64x4` join), clamped-HLC `LWWReg<T>`,
//     `MVReg<T>`, `AWSet<K>`, `EWFlag`/`DWFlag`, and recursive `AWMap<K, V>`
//   - Canonical non-malleable `binary::*leb128` + `#bits` delta-group framing + zero-copy `SharedPage<u8>` freeze
//   - Compile-time transitive `#check #run gfork_crdt::forbid_crdt_on_strong_invariants()` safety gate
namespace gfork_crdt;

import std, os, binary, blake3, vsimd, comptime, gfork_pack.pac, gfork_pack.riblt;

const MAX_REPLICAS:     i64 = 64;
const MAX_CLOUD_DOTS:   i64 = 512;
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
    vv:           u64[64]  = [0; 64],
    cloud:        Dot[512] = [Dot {}; 512],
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

simd fn ctx_join_vv(dst: u64[:], src: const u64[:]) {
    var i: i64 = 0;
    while i < MAX_REPLICAS {
        let va = vsimd::load_u64x4(dst, i);
        let vb = vsimd::load_u64x4(src, i);
        vsimd::store_u64x4(dst, i, vsimd::max_u64x4(va, vb));
        i += 4;
    }
}

// Atomic vectorized AVX2 `max_u64x4` join over 64-replica version vectors + bounded out-of-order cloud merge.
// Zero-copy in-place fast path when `src.cloud_len == 0`; rollback copy `tmp` only when cloud dots must merge!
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
    let wlim = if dlim >= slim { dlim } else { slim };
    if src.cloud_len == 0 {
        if dst.epoch == 0 && src.epoch != 0 { dst.epoch = src.epoch; }
        dst.max_replicas = wlim as! u16;
        ctx_join_vv(dst.vv[..], src.vv[..]);
        if dst.cloud_len > 0 { ctx_compact(dst); }
        return true;
    }
    var tmp = dst;
    if tmp.epoch == 0 && src.epoch != 0 { tmp.epoch = src.epoch; }
    tmp.max_replicas = wlim as! u16;
    ctx_join_vv(tmp.vv[..], src.vv[..]);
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

pure fn dot_lt(r1: u16, s1: u64, r2: u16, s2: u64) -> bool {
    return r1 < r2 || (r1 == r2 && s1 < s2);
}

// O(N log N) deterministic sort helper on `(replica, seq)` for `DotEntry<V>` slices (`std::sort`).
fn dk_sort_entries<V>(a: DotEntry<V>[:]) {
    sort(a) { x, y => dot_lt(x.replica, x.seq, y.replica, y.seq) };
}

// Exact Almeida-Shoker-Baquero δ-CRDT `DotKernel` join (fail-closed on untrusted/malformed `src`!).
// Stage 43C: O(N log N) sorted-dot merge (eliminates O(N^2) duplicate check & `dk_has_dot` scans!).
fn dk_join<V>(dst: DotKernel<V>&, src: const DotKernel<V>&) -> bool {
    // Copy & sort `src.entries` on `(replica, seq)` so duplicate-dot validation is strictly O(N)!
    var s_sorted: DotEntry<V>[>..] = [];
    for e in src.entries {
        if !ctx_contains(src.ctx, e.replica, e.seq) { return false; }
        s_sorted.push(e);
    }
    dk_sort_entries(s_sorted[..]);
    for i in 1..s_sorted.len {
        if s_sorted[i].replica == s_sorted[i - 1].replica && s_sorted[i].seq == s_sorted[i - 1].seq {
            return false;
        }
    }
    let orig_dst_ctx = dst.ctx;
    var next_ctx = dst.ctx;
    if !ctx_join(next_ctx, src.ctx) { return false; }

    var d_sorted: DotEntry<V>[>..] = [];
    for e in dst.entries { d_sorted.push(e); }
    dk_sort_entries(d_sorted[..]);

    // Linear two-pointer merge over `d_sorted` and `s_sorted`:
    //   - Dot in BOTH: keep (idempotent)
    //   - Dot only in `dst`: keep iff `!ctx_contains(src.ctx, d)`
    //   - Dot only in `src`: keep iff `!ctx_contains(orig_dst_ctx, d)`
    var kept: DotEntry<V>[>..] = [];
    var di: i64 = 0;
    var si: i64 = 0;
    while di < d_sorted.len && si < s_sorted.len {
        let de = d_sorted[di];
        let se = s_sorted[si];
        if de.replica == se.replica && de.seq == se.seq {
            kept.push(de);
            di += 1;
            si += 1;
        } else if dot_lt(de.replica, de.seq, se.replica, se.seq) {
            if !ctx_contains(src.ctx, de.replica, de.seq) { kept.push(de); }
            di += 1;
        } else {
            if !ctx_contains(orig_dst_ctx, se.replica, se.seq) { kept.push(se); }
            si += 1;
        }
    }
    while di < d_sorted.len {
        let de = d_sorted[di];
        if !ctx_contains(src.ctx, de.replica, de.seq) { kept.push(de); }
        di += 1;
    }
    while si < s_sorted.len {
        let se = s_sorted[si];
        if !ctx_contains(orig_dst_ctx, se.replica, se.seq) { kept.push(se); }
        si += 1;
    }
    dst.entries.clear();
    for e in kept { dst.entries.push(e); }
    dst.ctx = next_ctx;
    return true;
}

// Stage 43C: Anti-entropy causal diff (`ctx_diff` & `dk_diff`).
// O(MAX_REPLICAS * cloud_len + max_dots) DoS-safe missing-dot count & bounded sample (0 hangs even on vv=U64_MAX!).
fn ctx_diff(local: const DotContext&, remote: const DotContext&,
            missing_out: Dot[>..]&, max_dots: i64 = 256) -> i64 {
    missing_out.clear();
    let lim = ctx_limit(local);
    let rlim = ctx_limit(remote);
    let r_cl = if remote.cloud_len > 0 && remote.cloud_len <= MAX_CLOUD_DOTS { remote.cloud_len } else { 0 };
    let l_cl = if local.cloud_len > 0 && local.cloud_len <= MAX_CLOUD_DOTS { local.cloud_len } else { 0 };
    let cap_dots = if max_dots < 0 { 0 } else { max_dots };
    var total_u: u64 = 0;
    for r in 0..lim {
        let lv = local.vv[r];
        let rv = if r < rlim { remote.vv[r] } else { 0 };
        if lv > rv {
            // Count distinct remote cloud dots strictly inside `(rv, lv]` in O(remote.cloud_len)!
            var in_cloud: u64 = 0;
            for ci in 0..r_cl {
                let d = remote.cloud[ci];
                if d.replica == r && d.seq > rv && d.seq <= lv {
                    var dup = false;
                    for prev in 0..ci {
                        if remote.cloud[prev].replica == d.replica && remote.cloud[prev].seq == d.seq {
                            dup = true; break;
                        }
                    }
                    if !dup { in_cloud += 1; }
                }
            }
            let diff_r = (lv - rv) - in_cloud;
            if total_u > U64_MAX - diff_r { total_u = U64_MAX; } else { total_u += diff_r; }
            var sq = rv + 1;
            while sq <= lv && missing_out.len < cap_dots {
                if !ctx_contains(remote, r as! u16, sq) {
                    missing_out.push(Dot { replica: r as! u16, seq: sq });
                }
                if sq == U64_MAX { break; }
                sq += 1;
            }
        }
    }
    for i in 0..l_cl {
        let d = local.cloud[i];
        if !ctx_contains(remote, d.replica, d.seq) {
            if total_u < U64_MAX { total_u += 1; }
            if missing_out.len < cap_dots { missing_out.push(d); }
        }
    }
    return if total_u > 9223372036854775807 { 9223372036854775807 } else { total_u as! i64 };
}

// Builds an exact anti-entropy δ-sync payload from `local` to a peer whose causal frontier is `remote_ctx`:
// heals arbitrarily large (>64-packet-drop) gaps in ONE round-trip without overflowing `MAX_CLOUD_DOTS`.
// Note: whenever `delta_out.ctx = local.ctx`, ALL live `local.entries` MUST accompany `local.ctx` so
// `dk_join(remote, delta_out)` never misinterprets shared live entries as tombstones!
fn dk_diff<V>(local: const DotKernel<V>&, remote_ctx: const DotContext&, delta_out: DotKernel<V>&) -> bool {
    delta_out.entries.clear();
    delta_out.ctx = DotContext {};
    var any_change = false;
    let lim = ctx_limit(local.ctx);
    let rlim = ctx_limit(remote_ctx);
    for r in 0..lim {
        let rv = if r < rlim { remote_ctx.vv[r] } else { 0 };
        if local.ctx.vv[r] > rv { any_change = true; break; }
    }
    if !any_change {
        for i in 0..local.ctx.cloud_len {
            let d = local.ctx.cloud[i];
            if !ctx_contains(remote_ctx, d.replica, d.seq) { any_change = true; break; }
        }
    }
    if !any_change {
        for e in local.entries {
            if !ctx_contains(remote_ctx, e.replica, e.seq) { any_change = true; break; }
        }
    }
    if !any_change {
        // Implicit tombstones: `local` has removed dots (`|local.ctx| > local.entries.len`) that `remote`
        // may still keep live even when `local.ctx <= remote_ctx` — must still ship `local` for SEC!
        var ctx_dots: u64 = 0;
        for r in 0..lim {
            let v = local.ctx.vv[r];
            if ctx_dots > U64_MAX - v { ctx_dots = U64_MAX; break; }
            ctx_dots += v;
        }
        let l_cl = if local.ctx.cloud_len > 0 && local.ctx.cloud_len <= MAX_CLOUD_DOTS { local.ctx.cloud_len } else { 0 };
        for i in 0..l_cl {
            let d = local.ctx.cloud[i];
            let r = d.replica as i64;
            let vv_r = if r >= 0 && r < lim { local.ctx.vv[r] } else { 0 };
            if d.seq > vv_r {
                var dup = false;
                for prev in 0..i {
                    if local.ctx.cloud[prev].replica == d.replica && local.ctx.cloud[prev].seq == d.seq {
                        dup = true; break;
                    }
                }
                if !dup && ctx_dots < U64_MAX { ctx_dots += 1; }
            }
        }
        if ctx_dots > (local.entries.len as! u64) { any_change = true; }
    }
    if !any_change { return false; }
    // Minimal delta fast path: ship ONLY unseen live entries + removed dots (preventing full-state O(N) storms!)
    // Falls back to full-state `local` only if minimal delta dots overflow `MAX_CLOUD_DOTS`.
    var min_ctx = DotContext { epoch: local.ctx.epoch, max_replicas: local.ctx.max_replicas };
    var min_entries: DotEntry<V>[>..] = [];
    var min_ok = true;
    var total_vv: u64 = 0;
    for r in 0..lim {
        if local.ctx.vv[r] > 4096 - total_vv { min_ok = false; break; }
        total_vv += local.ctx.vv[r];
    }
    if min_ok && total_vv <= 4096 {
        // 1. Add all live entries unseen by `remote_ctx`
        for e in local.entries {
            if !ctx_contains(remote_ctx, e.replica, e.seq) {
                if !ctx_add_dot(min_ctx, e.replica, e.seq) { min_ok = false; break; }
                min_entries.push(e);
            }
        }
        // 2. Add any removed dots (`d in local.ctx \ dots(local.entries)`) so remote deletes them without shipping live duplicates!
        if min_ok {
            for r in 0..lim {
                let lim_s = local.ctx.vv[r];
                var s_i: u64 = 1;
                while s_i <= lim_s {
                    var is_live = false;
                    for e in local.entries {
                        if (e.replica as i64) == r && e.seq == s_i { is_live = true; break; }
                    }
                    if !is_live {
                        if !ctx_add_dot(min_ctx, r as! u16, s_i) { min_ok = false; break; }
                    }
                    s_i += 1;
                }
                if !min_ok { break; }
            }
        }
        if min_ok {
            let l_cl = if local.ctx.cloud_len > 0 && local.ctx.cloud_len <= MAX_CLOUD_DOTS { local.ctx.cloud_len } else { 0 };
            for i in 0..l_cl {
                let d = local.ctx.cloud[i];
                var is_live = false;
                for e in local.entries {
                    if e.replica == d.replica && e.seq == d.seq { is_live = true; break; }
                }
                if !is_live {
                    if !ctx_add_dot(min_ctx, d.replica, d.seq) { min_ok = false; break; }
                }
            }
        }
    } else {
        min_ok = false;
    }
    if min_ok {
        delta_out.ctx = min_ctx;
        for e in min_entries { delta_out.entries.push(e); }
        return true;
    }
    delta_out.ctx = local.ctx;
    for e in local.entries { delta_out.entries.push(e); }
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

simd fn gcounter_join(dst: GCounter&, src: const GCounter&) {
    var i: i64 = 0;
    while i < MAX_REPLICAS {
        let va = vsimd::load_u64x4(dst.slots[..], i);
        let vb = vsimd::load_u64x4(src.slots[..], i);
        vsimd::store_u64x4(dst.slots[..], i, vsimd::max_u64x4(va, vb));
        i += 4;
    }
}

// High-throughput bulk AVX2 elementwise `u64` max join (`dst[i] = max(dst[i], src[i])`).
simd fn gcounter_merge_bulk_avx2(dst: u64[:], src: const u64[:]) {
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

// Stage 52B (`CP-205`, `CP-195r`): Dotted Roaring/`PAC` `AWSet<u32>` + `RIBLT` Set Reconciliation!
// Maintains exact causal `DotKernel<u32>` semantics (zero sequential-delete resurrection, strict Add-Wins!)
// synchronized with canonical `PAC1` wire bytes (exact BLAKE3 digest + O(d) `riblt` reconciliation!).
root struct PacAwSet {
    dk:        DotKernel<u32> = DotKernel<u32> {},
    live_wire: u8[>..]        = [],
}

fn pac_awset_sync_wire(s: PacAwSet&) {
    var ids: u32[>..] = [];
    for e in s.dk.entries { ids.push(e.val); }
    if ids.len > 1 {
        sort(ids[..]) { a, b => a < b };
        var w: i64 = 1;
        for i in 1..ids.len {
            if ids[i] != ids[w - 1] { ids[w] = ids[i]; w += 1; }
        }
        ids.resize(w, 0);
    }
    var p = pac::Pac {};
    pac::pac_from_sorted(ids[..], p);
    pac::pac_encode(p, s.live_wire);
}

fn pac_awset_add(s: PacAwSet&, replica: u16, id: u32) -> bool {
    let d, ok = ctx_next_dot(s.dk.ctx, replica);
    if !ok { return false; }
    var i: i64 = 0;
    while i < s.dk.entries.len {
        if s.dk.entries[i].val == id {
            let last = s.dk.entries.len - 1;
            if i < last { s.dk.entries[i] = s.dk.entries[last]; }
            s.dk.entries.pop();
        } else {
            i += 1;
        }
    }
    s.dk.entries.push(DotEntry<u32> { replica: d.replica, seq: d.seq, val: id });
    let _ = pac::pac_wire_apply(s.live_wire, pac::PAC_DELTA_ADD, id);
    return true;
}

fn pac_awset_remove(s: PacAwSet&, id: u32) {
    var i: i64 = 0;
    while i < s.dk.entries.len {
        if s.dk.entries[i].val == id {
            let last = s.dk.entries.len - 1;
            if i < last { s.dk.entries[i] = s.dk.entries[last]; }
            s.dk.entries.pop();
        } else {
            i += 1;
        }
    }
    let _ = pac::pac_wire_apply(s.live_wire, pac::PAC_DELTA_DEL, id);
}

fn pac_awset_contains(s: const PacAwSet&, id: u32) -> bool {
    return pac::pac_wire_contains(s.live_wire[..], id);
}

// Exact causal Add-Wins join via `dk_join`, keeping `live_wire` canonical `PAC1`!
fn pac_awset_join(dst: PacAwSet&, src: const PacAwSet&) -> bool {
    if !dk_join(dst.dk, src.dk) { return false; }
    pac_awset_sync_wire(dst);
    return true;
}

// Encodes all live `u32` IDs into `n_syms` `gfork_pack.riblt::CodedSymbol`s for O(d) 1-RTT set reconciliation!
fn pac_awset_to_riblt(s: const PacAwSet&, n_syms: i64, out_syms: riblt::CodedSymbol[>..]&) {
    var ids: u32[>..] = [];
    let _ = pac::pac_wire_to_u32s(s.live_wire[..], ids);
    var keys64: u64[>..] = [];
    for id in ids { keys64.push(id); }
    riblt::encode_prefix(keys64[..], n_syms, out_syms);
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
    if cl > 1 {
        sort(sorted[0..cl]) { x, y => x.replica < y.replica || (x.replica == y.replica && x.seq < y.seq) };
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

// ---- Stage 43C: Complete Canonical Non-Malleable Wire Codecs for ALL 8 δ-CRDT Types ----

pure fn zigzag_enc64(v: i64) -> u64 {
    let uv = v as! u64;
    let sign = (v >> 63) as! u64;
    return (uv << 1) ^ sign;
}

pure fn zigzag_dec64(u: u64) -> i64 {
    return (if (u & 1) != 0 { ~(u >> 1) } else { u >> 1 }) as! i64;
}

fn write_sleb64_canon(out: u8[>..]&, v: i64) {
    binary::write_uleb128(out, zigzag_enc64(v));
}

fn read_sleb64_canon(raw: const u8[:], at: i64) -> i64, i64, bool {
    let u, n, ok = read_uleb128_canon(raw, at);
    if !ok { return 0, 0, false; }
    return zigzag_dec64(u), n, true;
}

fn encode_pncounter_delta(c: const PNCounter&, out: u8[>..]&) {
    encode_gcounter_delta(c.p, out);
    encode_gcounter_delta(c.n, out);
}

fn decode_pncounter_delta(raw: const u8[:], pos: i64&, out: PNCounter&) -> bool {
    var p = pos;
    var tmp = PNCounter {};
    if !decode_gcounter_delta(raw, p, tmp.p) { return false; }
    if !decode_gcounter_delta(raw, p, tmp.n) { return false; }
    out = tmp;
    pos = p;
    return true;
}

fn encode_lww_i64(r: const LWWReg<i64>&, out: u8[>..]&) {
    binary::write_uleb128(out, r.hlc);
    binary::write_uleb128(out, r.replica);
    write_sleb64_canon(out, r.val);
}

fn decode_lww_i64(raw: const u8[:], pos: i64&, out: LWWReg<i64>&) -> bool {
    var p = pos;
    let h, n0, ok0 = read_uleb128_canon(raw, p);
    if !ok0 { return false; }
    p += n0;
    let rep, n1, ok1 = read_uleb128_canon(raw, p);
    if !ok1 || rep > 0xFFFF { return false; }
    p += n1;
    let v, n2, ok2 = read_sleb64_canon(raw, p);
    if !ok2 { return false; }
    p += n2;
    out = LWWReg<i64> { val: v, hlc: h, replica: rep as! u16 };
    pos = p;
    return true;
}

fn encode_dk_i64(dk: const DotKernel<i64>&, out: u8[>..]&) {
    encode_dot_context(dk.ctx, out);
    var sorted: DotEntry<i64>[>..] = [];
    for e in dk.entries { sorted.push(e); }
    dk_sort_entries(sorted[..]);
    binary::write_uleb128(out, sorted.len as! u64);
    for e in sorted {
        binary::write_uleb128(out, e.replica);
        binary::write_uleb128(out, e.seq);
        write_sleb64_canon(out, e.val);
    }
}

fn decode_dk_i64(raw: const u8[:], pos: i64&, out: DotKernel<i64>&) -> bool {
    var p = pos;
    var tmp = DotKernel<i64> {};
    if !decode_dot_context(raw, p, tmp.ctx) { return false; }
    let cnt, n0, ok0 = read_uleb128_canon(raw, p);
    if !ok0 || cnt > 65536 { return false; }
    p += n0;
    var prev_r: i64 = -1;
    var prev_s: u64 = 0;
    var i: u64 = 0;
    while i < cnt {
        let r, nr, okr = read_uleb128_canon(raw, p);
        if !okr || r >= (ctx_limit(tmp.ctx) as! u64) { return false; }
        p += nr;
        let sq, ns, oks = read_uleb128_canon(raw, p);
        if !oks || sq == 0 { return false; }
        p += ns;
        let ri = r as! i64;
        if ri < prev_r || (ri == prev_r && sq <= prev_s) { return false; }
        if !ctx_contains(tmp.ctx, r as! u16, sq) { return false; }
        let v, nv, okv = read_sleb64_canon(raw, p);
        if !okv { return false; }
        p += nv;
        prev_r = ri;
        prev_s = sq;
        tmp.entries.push(DotEntry<i64> { replica: r as! u16, seq: sq, val: v });
        i += 1;
    }
    out.ctx = tmp.ctx;
    out.entries.clear();
    for e in tmp.entries { out.entries.push(e); }
    pos = p;
    return true;
}

fn encode_mvreg_i64(r: const MVReg<i64>&, out: u8[>..]&) { encode_dk_i64(r.dk, out); }
fn decode_mvreg_i64(raw: const u8[:], pos: i64&, out: MVReg<i64>&) -> bool { return decode_dk_i64(raw, pos, out.dk); }

fn encode_awset_i64(s: const AWSet<i64>&, out: u8[>..]&) { encode_dk_i64(s.dk, out); }
fn decode_awset_i64(raw: const u8[:], pos: i64&, out: AWSet<i64>&) -> bool { return decode_dk_i64(raw, pos, out.dk); }

fn encode_dk_flag(dk: const DotKernel<u8>&, out: u8[>..]&) {
    encode_dot_context(dk.ctx, out);
    var sorted: DotEntry<u8>[>..] = [];
    for e in dk.entries { sorted.push(e); }
    dk_sort_entries(sorted[..]);
    binary::write_uleb128(out, sorted.len as! u64);
    for e in sorted {
        binary::write_uleb128(out, e.replica);
        binary::write_uleb128(out, e.seq);
    }
}

fn decode_dk_flag(raw: const u8[:], pos: i64&, out: DotKernel<u8>&) -> bool {
    var p = pos;
    var tmp = DotKernel<u8> {};
    if !decode_dot_context(raw, p, tmp.ctx) { return false; }
    let cnt, n0, ok0 = read_uleb128_canon(raw, p);
    if !ok0 || cnt > 65536 { return false; }
    p += n0;
    var prev_r: i64 = -1;
    var prev_s: u64 = 0;
    var i: u64 = 0;
    while i < cnt {
        let r, nr, okr = read_uleb128_canon(raw, p);
        if !okr || r >= (ctx_limit(tmp.ctx) as! u64) { return false; }
        p += nr;
        let sq, ns, oks = read_uleb128_canon(raw, p);
        if !oks || sq == 0 { return false; }
        p += ns;
        let ri = r as! i64;
        if ri < prev_r || (ri == prev_r && sq <= prev_s) { return false; }
        if !ctx_contains(tmp.ctx, r as! u16, sq) { return false; }
        prev_r = ri;
        prev_s = sq;
        tmp.entries.push(DotEntry<u8> { replica: r as! u16, seq: sq, val: 1 });
        i += 1;
    }
    out.ctx = tmp.ctx;
    out.entries.clear();
    for e in tmp.entries { out.entries.push(e); }
    pos = p;
    return true;
}

fn encode_ewflag(f: const EWFlag&, out: u8[>..]&) { encode_dk_flag(f.dk, out); }
fn decode_ewflag(raw: const u8[:], pos: i64&, out: EWFlag&) -> bool { return decode_dk_flag(raw, pos, out.dk); }

fn encode_dwflag(f: const DWFlag&, out: u8[>..]&) { encode_dk_flag(f.dk, out); }
fn decode_dwflag(raw: const u8[:], pos: i64&, out: DWFlag&) -> bool { return decode_dk_flag(raw, pos, out.dk); }

fn encode_awmap_i64(m: const AWMap<i64, i64>&, out: u8[>..]&) {
    encode_dot_context(m.dk.ctx, out);
    var sorted: DotEntry<AWMapKV<i64, i64>>[>..] = [];
    for e in m.dk.entries { sorted.push(e); }
    dk_sort_entries(sorted[..]);
    binary::write_uleb128(out, sorted.len as! u64);
    for e in sorted {
        binary::write_uleb128(out, e.replica);
        binary::write_uleb128(out, e.seq);
        write_sleb64_canon(out, e.val.key);
        write_sleb64_canon(out, e.val.val);
    }
}

fn decode_awmap_i64(raw: const u8[:], pos: i64&, out: AWMap<i64, i64>&) -> bool {
    var p = pos;
    var tmp = AWMap<i64, i64> {};
    if !decode_dot_context(raw, p, tmp.dk.ctx) { return false; }
    let cnt, n0, ok0 = read_uleb128_canon(raw, p);
    if !ok0 || cnt > 65536 { return false; }
    p += n0;
    var prev_r: i64 = -1;
    var prev_s: u64 = 0;
    var i: u64 = 0;
    while i < cnt {
        let r, nr, okr = read_uleb128_canon(raw, p);
        if !okr || r >= (ctx_limit(tmp.dk.ctx) as! u64) { return false; }
        p += nr;
        let sq, ns, oks = read_uleb128_canon(raw, p);
        if !oks || sq == 0 { return false; }
        p += ns;
        let ri = r as! i64;
        if ri < prev_r || (ri == prev_r && sq <= prev_s) { return false; }
        if !ctx_contains(tmp.dk.ctx, r as! u16, sq) { return false; }
        let k, nk, okk = read_sleb64_canon(raw, p);
        if !okk { return false; }
        p += nk;
        let v, nv, okv = read_sleb64_canon(raw, p);
        if !okv { return false; }
        p += nv;
        prev_r = ri;
        prev_s = sq;
        tmp.dk.entries.push(DotEntry<AWMapKV<i64, i64>> {
            replica: r as! u16, seq: sq, val: AWMapKV<i64, i64> { key: k, val: v },
        });
        i += 1;
    }
    out.dk.ctx = tmp.dk.ctx;
    out.dk.entries.clear();
    for e in tmp.dk.entries { out.dk.entries.push(e); }
    pos = p;
    return true;
}

// Convenience anti-entropy diff wrappers for every dot-based CRDT.
fn mvreg_diff<T>(local: const MVReg<T>&, remote: const MVReg<T>&, delta_out: MVReg<T>&) -> bool {
    return dk_diff(local.dk, remote.dk.ctx, delta_out.dk);
}
fn awset_diff<K>(local: const AWSet<K>&, remote: const AWSet<K>&, delta_out: AWSet<K>&) -> bool {
    return dk_diff(local.dk, remote.dk.ctx, delta_out.dk);
}
fn ewflag_diff(local: const EWFlag&, remote: const EWFlag&, delta_out: EWFlag&) -> bool {
    return dk_diff(local.dk, remote.dk.ctx, delta_out.dk);
}
fn dwflag_diff(local: const DWFlag&, remote: const DWFlag&, delta_out: DWFlag&) -> bool {
    return dk_diff(local.dk, remote.dk.ctx, delta_out.dk);
}
fn awmap_diff<K, V>(local: const AWMap<K, V>&, remote: const AWMap<K, V>&, delta_out: AWMap<K, V>&) -> bool {
    return dk_diff(local.dk, remote.dk.ctx, delta_out.dk);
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
    if payload.len > 0x7FFFFFFF { return shared_empty<u8>(), false; }
    var hdr: u8[12] = [0; 12];
    binary::put_u16le(hdr[..], 0, CRDT_DELTA_MAGIC);
    hdr[2] = kind;
    hdr[3] = flags;
    binary::put_u32le(hdr[..], 4, epoch);
    binary::put_u32le(hdr[..], 8, payload.len as! u32);
    return build_shared<u8>(12 + payload.len) { pb =>
        page_write_bytes(pb, 0, hdr[..]) && (payload.len == 0 || page_write_bytes(pb, 12, payload))
    };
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
           s == "AWSet" || s == "PacAwSet" || s == "EWFlag" || s == "DWFlag" ||
           s == "AWMap" || s == "AWMapKV" || s == "DotKernel" || s == "DotEntry" ||
           s == "DotContext";
}

pure fn is_non_monotone_crdt_name(s: const u8[:]) -> bool {
    return s == "PNCounter" || s == "LWWReg" || s == "MVReg" || s == "AWSet" ||
           s == "PacAwSet" || s == "EWFlag" || s == "DWFlag" || s == "AWMap" ||
           s == "AWMapKV" || s == "DotKernel";
}

const TY_MATCH_ALL_CRDT:        i64 = 0;
const TY_MATCH_NON_MONO_ONLY:   i64 = 1;
const TY_MATCH_NON_MONO_ESCROW: i64 = 2;
const TY_MATCH_LIST_ONLY:       i64 = 3;

pure fn is_strong_invariant_note(nm: const u8[:]) -> bool {
    let s = ct_short_name(nm);
    return s == "financial" || s == "inventory" || s == "auth_revocation" ||
           s == "strong_invariant" || s == "sealed_invariant";
}

pure fn is_ident_char(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

// Unified qualified-identifier scanner over `ty` (catching arrays `T[4]`, dynamic `T[>..]`,
// slices `T[:]`, refs `T&`, generic args `Opt<T>`, and multi-segment namespaces `a::b::T`!).
fn ty_contains_match(owner: const u8[:], ty: const u8[:],
                     tainted_names: const (const u8[:])[:], mode: i64) -> bool {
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
            if mode == TY_MATCH_ALL_CRDT && is_crdt_base_name(short) { return true; }
            if (mode == TY_MATCH_NON_MONO_ONLY || mode == TY_MATCH_NON_MONO_ESCROW) &&
               is_non_monotone_crdt_name(short) {
                return true;
            }
            if mode == TY_MATCH_NON_MONO_ESCROW && short == "EscrowCounter" { return true; }
            for tn in tainted_names {
                if ct_same_ns_match(owner, tn, tok) { return true; }
            }
        } else {
            i += 1;
        }
    }
    return false;
}

fn ty_contains_tainted(owner: const u8[:], ty: const u8[:], tainted_names: const (const u8[:])[:]) -> bool {
    return ty_contains_match(owner, ty, tainted_names, TY_MATCH_ALL_CRDT);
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
    propagate_type_taint(pool, aliases, fields, TY_MATCH_ALL_CRDT, tainted);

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

// ============================================================================
// Stage 51A (`CP-197b`): Positive-Rights `EscrowCounter` (Balegas/O'Neil Escrow)
// ============================================================================
// Guarantees `global_stock >= 0` across arbitrary network partitions & live right
// rebalances with ZERO WAN consensus RTTs on locally-funded decrements!
// Mathematical invariant (monotone join-semilattice):
//   local_rights(r) = granted[r] + sum_j xfer[j][r] - sum_j xfer[r][j] - consumed[r] >= 0
//   global_stock    = sum_r granted[r] - sum_r consumed[r] = sum_r local_rights(r) >= 0

const ESCROW_MAX_REPLICAS: i64 = 16;
// Per-entry cap (`< 2^58`) so summing across all 16 replicas NEVER overflows signed `i64` (`16 * 2^58 = 2^62 < I64_MAX`)!
const ESCROW_MAX_VAL:      u64 = 0x03FFFFFFFFFFFFFF;

struct EscrowCounter {
    n_replicas: i64       = 0,
    granted:    u64[16]   = [0; 16],   // monotone G-Counter of added stock per replica
    consumed:   u64[16]   = [0; 16],   // monotone G-Counter of consumed stock per replica
    xfer:       u64[256]  = [0; 256],  // monotone `xfer[from * 16 + to]` cumulative rights sent `from -> to`
}

pure fn escrow_init(n_replicas: i64, initial_stock: u64, owner_replica: i64 = 0) -> EscrowCounter, bool {
    var ec = EscrowCounter {};
    if n_replicas <= 0 || n_replicas > ESCROW_MAX_REPLICAS { return ec, false; }
    if owner_replica < 0 || owner_replica >= n_replicas || initial_stock > ESCROW_MAX_VAL { return ec, false; }
    ec.n_replicas = n_replicas;
    ec.granted[owner_replica] = initial_stock;
    return ec, true;
}

// Exact local spendable rights at replica `r` (strictly >= 0 whenever `escrow_consume`/`escrow_transfer` used).
pure fn escrow_local_rights(ec: const EscrowCounter&, r: i64) -> i64 {
    if r < 0 || r >= ec.n_replicas || ec.n_replicas > ESCROW_MAX_REPLICAS { return 0; }
    var avail: i64 = ec.granted[r] as! i64;
    for j in 0..ec.n_replicas {
        if j != r {
            avail += ec.xfer[j * ESCROW_MAX_REPLICAS + r] as! i64;
            avail -= ec.xfer[r * ESCROW_MAX_REPLICAS + j] as! i64;
        }
    }
    avail -= ec.consumed[r] as! i64;
    return avail;
}

pure fn escrow_total_stock(ec: const EscrowCounter&) -> i64 {
    if ec.n_replicas <= 0 || ec.n_replicas > ESCROW_MAX_REPLICAS { return 0; }
    var tot: i64 = 0;
    for r in 0..ec.n_replicas {
        tot += (ec.granted[r] as! i64) - (ec.consumed[r] as! i64);
    }
    return tot;
}

// Locally grant positive stock at replica `r` (always safe, monotone).
fn escrow_grant(ec: EscrowCounter&, r: i64, amount: u64) -> bool {
    if r < 0 || r >= ec.n_replicas || ec.n_replicas > ESCROW_MAX_REPLICAS { return false; }
    if ec.granted[r] > ESCROW_MAX_VAL || amount > (ESCROW_MAX_VAL - ec.granted[r]) { return false; }
    ec.granted[r] += amount;
    return true;
}

// Locally consume `amount` units at replica `r` iff `local_rights(r) >= amount` (0 coordination RTT!).
fn escrow_consume(ec: EscrowCounter&, r: i64, amount: u64) -> bool {
    if r < 0 || r >= ec.n_replicas || ec.n_replicas > ESCROW_MAX_REPLICAS { return false; }
    if amount == 0 { return true; }
    let avail = escrow_local_rights(ec, r);
    if avail < 0 || (avail as! u64) < amount { return false; }
    if ec.consumed[r] > ESCROW_MAX_VAL || amount > (ESCROW_MAX_VAL - ec.consumed[r]) { return false; }
    ec.consumed[r] += amount;
    return true;
}

// Non-blocking rights transfer from `from_r` to `to_r` (safe even across asymmetric partitions!).
fn escrow_transfer(ec: EscrowCounter&, from_r: i64, to_r: i64, amount: u64) -> bool {
    if from_r < 0 || from_r >= ec.n_replicas || to_r < 0 || to_r >= ec.n_replicas || from_r == to_r {
        return false;
    }
    if amount == 0 { return true; }
    let avail = escrow_local_rights(ec, from_r);
    if avail < 0 || (avail as! u64) < amount { return false; }
    let idx = from_r * ESCROW_MAX_REPLICAS + to_r;
    if ec.xfer[idx] > ESCROW_MAX_VAL || amount > (ESCROW_MAX_VAL - ec.xfer[idx]) { return false; }
    ec.xfer[idx] += amount;
    return true;
}

// Commutative, associative, idempotent pointwise-max CRDT join (preserves `global_stock >= 0`!).
// Rejects malformed/out-of-range `src` entries atomically before mutating `dst`.
fn escrow_merge(dst: EscrowCounter&, src: const EscrowCounter&) -> bool {
    if dst.n_replicas != src.n_replicas || dst.n_replicas <= 0 || dst.n_replicas > ESCROW_MAX_REPLICAS {
        return false;
    }
    for r in 0..dst.n_replicas {
        if src.granted[r] > ESCROW_MAX_VAL || src.consumed[r] > ESCROW_MAX_VAL { return false; }
        let row = r * ESCROW_MAX_REPLICAS;
        for c in 0..dst.n_replicas {
            if src.xfer[row + c] > ESCROW_MAX_VAL { return false; }
        }
    }
    for r in 0..dst.n_replicas {
        if src.granted[r] > dst.granted[r] { dst.granted[r] = src.granted[r]; }
        if src.consumed[r] > dst.consumed[r] { dst.consumed[r] = src.consumed[r]; }
        let row = r * ESCROW_MAX_REPLICAS;
        for c in 0..dst.n_replicas {
            if src.xfer[row + c] > dst.xfer[row + c] { dst.xfer[row + c] = src.xfer[row + c]; }
        }
    }
    return true;
}

pure fn escrow_invariant_ok(ec: const EscrowCounter&) -> bool {
    if ec.n_replicas <= 0 || ec.n_replicas > ESCROW_MAX_REPLICAS { return false; }
    for r in 0..ec.n_replicas {
        if ec.granted[r] > ESCROW_MAX_VAL || ec.consumed[r] > ESCROW_MAX_VAL { return false; }
        let row = r * ESCROW_MAX_REPLICAS;
        for c in 0..ec.n_replicas {
            if ec.xfer[row + c] > ESCROW_MAX_VAL { return false; }
        }
    }
    if escrow_total_stock(ec) < 0 { return false; }
    for r in 0..ec.n_replicas {
        if escrow_local_rights(ec, r) < 0 { return false; }
    }
    return true;
}

// ============================================================================
// 6. Stage 54B (`54B-OPT-CBF-CALM`): Static CALM Monotonicity & Escrow Auto-Classifier
// ============================================================================
// Fail-closed algebraic classifier separating:
//   - `CALM_TIER_MONOTONE`   (2): purely monotone/inflationary ops -> 0 coordination RTTs (CALM Theorem!)
//   - `CALM_TIER_ESCROW`     (1): monotone + bounded non-negative subtraction -> `EscrowCounter` rights!
//   - `CALM_TIER_STRONG_VSR` (0): ANY non-monotone op (`Delete`/`Overwrite`/`Reset`/`NegatedRead`/
//                                 `UniqueCheck`/`ThresholdBranch`/`ExternalEffect`), empty ops, or
//                                 strong invariant -> REQUIRES VSR consensus (NEVER elide!)

const CALM_TIER_STRONG_VSR: i64 = 0;
const CALM_TIER_ESCROW:     i64 = 1;
const CALM_TIER_MONOTONE:   i64 = 2;

enum CalmOpKind {
    // Strictly associative, commutative, idempotent, inflationary join-semilattice ops (CALM-safe!):
    AddOnly,
    JoinMerge,
    MaxMonotone,
    // Bounded non-negative rights (EscrowCounter-eligible, NOT coordination-free raw CALM!):
    EscrowGrant,
    EscrowConsume,
    EscrowTransfer,
    // Non-monotone / coordination-requiring (STRICTLY FORBIDS CALM and Escrow -> StrongVSR!):
    Delete,
    Overwrite,
    Reset,
    NegatedRead,
    UniqueCheck,
    ThresholdBranch,
    ExternalEffect,
}

struct CalmOpReport {
    tier:            i64        = CALM_TIER_STRONG_VSR,
    calm_safe:       bool       = false,
    escrow_eligible: bool       = false,
    has_strong_inv:  bool       = false,
    reject_idx:      i64        = -1,
    reject_op:       CalmOpKind = CalmOpKind.ExternalEffect,
    proof_digest:    u8[32]     = [0; 32],
}

pure fn calm_op_tag_byte(op: CalmOpKind) -> u8 {
    return match op {
        .AddOnly         => 1,
        .JoinMerge       => 2,
        .MaxMonotone     => 3,
        .EscrowGrant     => 4,
        .EscrowConsume   => 5,
        .EscrowTransfer  => 6,
        .Delete          => 7,
        .Overwrite       => 8,
        .Reset           => 9,
        .NegatedRead     => 10,
        .UniqueCheck     => 11,
        .ThresholdBranch => 12,
        .ExternalEffect  => 13,
    };
}

pure fn calm_op_is_monotone(op: CalmOpKind) -> bool {
    // Strictly associative, commutative, idempotent, inflationary join-semilattice ops!
    // Note: `EscrowGrant` (`+= amount`) is NOT idempotent under raw retry -> classified under Escrow!
    return op == CalmOpKind.AddOnly || op == CalmOpKind.JoinMerge || op == CalmOpKind.MaxMonotone;
}

pure fn calm_op_is_escrow(op: CalmOpKind) -> bool {
    return op == CalmOpKind.EscrowGrant || op == CalmOpKind.EscrowConsume || op == CalmOpKind.EscrowTransfer;
}

// Fail-closed static CALM & EscrowCounter classifier over a concrete step's operation list.
// NEVER approves CALM if `ops.len == 0`, `has_strong_inv == true`, or ANY op is non-monotone!
fn calm_classify_ops(ops: const CalmOpKind[:], has_strong_inv: bool = false,
                     op_tag: const u8[:] = "") -> CalmOpReport {
    var rep = CalmOpReport { has_strong_inv: has_strong_inv, .. };
    if ops.len == 0 || has_strong_inv {
        return rep;
    }
    var uses_escrow = false;
    for i in 0..ops.len {
        let op = ops[i];
        if calm_op_is_monotone(op) {
            continue;
        }
        if calm_op_is_escrow(op) {
            uses_escrow = true;
            continue;
        }
        // Any non-monotone op (Delete, Overwrite, Reset, NegatedRead, UniqueCheck, ThresholdBranch, ExternalEffect):
        // immediately fail closed to StrongVSR with exact first offending op index!
        rep.tier = CALM_TIER_STRONG_VSR;
        rep.calm_safe = false;
        rep.escrow_eligible = false;
        rep.reject_idx = i;
        rep.reject_op = op;
        return rep;
    }
    var buf: u8[>..] = [];
    buf.append("gfork.calm.static.v1|");
    if uses_escrow {
        rep.tier = CALM_TIER_ESCROW;
        rep.calm_safe = false;
        rep.escrow_eligible = true;
        buf.append("ESCROW|");
    } else {
        rep.tier = CALM_TIER_MONOTONE;
        rep.calm_safe = true;
        rep.escrow_eligible = false;
        buf.append("MONOTONE|");
    }
    binary::write_u32le(buf, op_tag.len as! u32);
    if op_tag.len > 0 { buf.append(op_tag); }
    buf.push('|');
    for op in ops { buf.push(calm_op_tag_byte(op)); }
    rep.proof_digest = blake3::hash(buf[..]);
    return rep;
}

fn propagate_type_taint(pool: const u8[:], aliases: const DeclAlias[:],
                        fields: const DeclField[:], mode: i64,
                        tainted: (const u8[:])[>..]&) {
    var changed = true;
    while changed {
        changed = false;
        for a in aliases {
            let anm = decl_str(pool, a.name);
            let atgt = decl_str(pool, a.target);
            if ty_contains_match(anm, atgt, tainted[..], mode) {
                if push_unique_name(tainted, anm) { changed = true; }
            }
        }
        for f in fields {
            let own = decl_str(pool, f.owner);
            let dot = find_byte(own, '.');
            let base_own = if dot >= 0 { own[..dot] } else { own };
            let fty = decl_str(pool, f.ty);
            if !ty_contains_match(base_own, fty, tainted[..], mode) { continue; }
            if push_unique_name(tainted, base_own) { changed = true; }
        }
    }
}

// Compile-time `#check #run gfork_crdt::verify_calm_annotated_structs()` verifier:
// Checks every struct annotated with `#calm` / `#calm_monotone` (or `#calm_escrow`) and fails compilation if:
//   1. It is attached to a non-struct target (enum/field) — fail closed instead of silently ignoring!
//   2. It directly OR transitively has a `sealed invariant` or strong-invariant note (struct- or field-level!).
//   3. It transitively embeds any non-monotone CRDT (`PNCounter`, `LWWReg`, `MVReg`, `AWSet`, `PacAwSet`,
//      `EWFlag`, `DWFlag`, `AWMap`, `DotKernel`), or `EscrowCounter` on `#calm`/`#calm_monotone`.
fn verify_calm_annotated_structs() {
    let pool = decl_pool();
    let structs = decl_structs();
    let fields = decl_fields();
    let aliases = decl_aliases();
    let clauses = decl_clauses();
    let notes = decl_notes();

    var nm_tainted: (const u8[:])[>..] = [];
    propagate_type_taint(pool, aliases, fields, TY_MATCH_NON_MONO_ONLY, nm_tainted);

    var mono_tainted: (const u8[:])[>..] = [];
    propagate_type_taint(pool, aliases, fields, TY_MATCH_NON_MONO_ESCROW, mono_tainted);

    // Seed strong-invariant taint from `sealed struct ... invariant` AND struct-/field-level strong notes,
    // then propagate transitively across aliases, wrapper structs, generics, and enum variants!
    var strong_tainted: (const u8[:])[>..] = [];
    for c in clauses {
        if c.ensures == CLAUSE_INVARIANT && c.fn_ < 0 {
            let si = -c.fn_ - 1;
            if si >= 0 && si < structs.len {
                let _ = push_unique_name(strong_tainted, decl_str(pool, structs[si].name));
            }
        }
    }
    for n in notes {
        if !is_strong_invariant_note(decl_str(pool, n.name)) { continue; }
        let ow = decl_str(pool, n.owner);
        let dot = find_byte(ow, '.');
        let base_ow = if dot >= 0 { ow[..dot] } else { ow };
        let _ = push_unique_name(strong_tainted, base_ow);
    }
    propagate_type_taint(pool, aliases, fields, TY_MATCH_LIST_ONLY, strong_tainted);

    for n in notes {
        let nm = ct_short_name(decl_str(pool, n.name));
        let is_calm = nm == "calm" || nm == "calm_monotone";
        let is_esc = nm == "calm_escrow";
        if !is_calm && !is_esc { continue; }
        let ow = decl_str(pool, n.owner);
        var matched_si: i64 = -1;
        for si in 0..structs.len {
            if decl_str(pool, structs[si].name) == ow { matched_si = si; break; }
        }
        if matched_si < 0 {
            check_error(decl_str(pool, n.file), n.line,
                        str("CALM annotation `#", nm, "` on `", ow, "` must target a struct"));
            continue;
        }
        var is_strong = false;
        for st in strong_tainted {
            if st == ow { is_strong = true; break; }
        }
        if is_strong {
            check_error(decl_str(pool, structs[matched_si].file), structs[matched_si].line,
                        str("CALM annotation `#", nm, "` is forbidden on strong-invariant struct `", ow,
                            "` (use VSR consensus!)"));
        }
        let mode = if is_esc { TY_MATCH_NON_MONO_ONLY } else { TY_MATCH_NON_MONO_ESCROW };
        for f in fields {
            if decl_str(pool, f.owner) != ow { continue; }
            let fty = decl_str(pool, f.ty);
            let bad_crdt = if is_esc {
                ty_contains_match(ow, fty, nm_tainted[..], mode)
            } else {
                ty_contains_match(ow, fty, mono_tainted[..], mode)
            };
            if bad_crdt {
                check_error(decl_str(pool, f.file), f.line,
                            str("non-monotone field `", decl_str(pool, f.name), ": ", fty,
                                "` violates `#", nm, "` on struct `", ow, "`"));
            }
        }
    }
}
