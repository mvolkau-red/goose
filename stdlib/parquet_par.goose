// Multi-threaded Row-Group parallel Parquet decoder (`stdlib/parquet_par.goose`).
// Kept separate from `stdlib/parquet.goose` (mirroring `stdlib/fs_par.goose`) so pure/WASI/JIT
// callers of `parquet` never pull in `thread_fn` roots.
namespace parquet_par;

import std, parquet, os;

fn eval_rg_gb_u32(bytes: const u8[:], cm: const parquet::ReadColChunkMeta&, nullable: bool,
                  thresh: u32, num_groups: i64, scratch: u32[>..]&,
                  sums: u64[:], counts: i64[:]) -> bool {
    if !parquet::decode_u32_col_chunk(bytes, cm, nullable, scratch) { return false; }
    if scratch.len != cm.num_values { return false; }
    let ng: u32 = num_groups as! u32;
    for v in scratch {
        if v > thresh {
            let g: i64 = v % ng;
            sums[g] += v;
            counts[g] += 1;
        }
    }
    return true;
}

#if TARGET_OS != "wasi" {
    struct RgWorkJob {
        ki:         i64                       = 0,
        reply_to:   i64                       = -1,
        mode:       u8                        = 0, // 0 = decode, 1 = filter_groupby
        cm:         parquet::ReadColChunkMeta = parquet::ReadColChunkMeta {},
        nullable:   bool                      = false,
        thresh:     u32                       = 0,
        num_groups: i64                       = 8,
        page_h:     u64                       = 0, // owned SharedPage<u8> raw handle (zero per-chunk copy!)
        page_tot:   i64                       = 0,
        page_off:   i64                       = 0,
        page_len:   i64                       = 0,
        bytes:      u8[>..]                   = [],
    }

    struct RgDecodeRes {
        ki:   i64      = 0,
        ok:   bool     = false,
        vals: u32[>..] = [],
    }

    struct RgGbRes {
        ki:     i64     = 0,
        ok:     bool    = false,
        sums:   u64[64] = [0; 64],
        counts: i64[64] = [0; 64],
    }

    thread_fn rg_worker(default_reply: i64) {
        var scratch: u32[>..] = [];
        loop {
            let job = mget<RgWorkJob>();
            if job.ki < 0 { break; }
            let dst_tid = if job.reply_to >= -1 { job.reply_to } else { default_reply };
            if job.page_h != 0 {
                let sp = shared_from_raw<u8>(job.page_h, job.page_tot);
                let view = shared_view(sp)[job.page_off..job.page_off + job.page_len];
                if job.mode == 0 {
                    let ok = parquet::decode_u32_col_chunk(view, job.cm, job.nullable, scratch);
                    let good = ok && scratch.len == job.cm.num_values;
                    if !good { scratch.clear(); }
                    let _ = mput(dst_tid, RgDecodeRes { ki: job.ki, ok: good, vals: copy(scratch) });
                } else {
                    var res = RgGbRes { ki: job.ki, ok: false };
                    res.ok = eval_rg_gb_u32(view, job.cm, job.nullable,
                                            job.thresh, job.num_groups, scratch,
                                            res.sums[..], res.counts[..]);
                    let _ = mput(dst_tid, res);
                }
                shared_release(sp);
            } else if job.mode == 0 {
                let ok = parquet::decode_u32_col_chunk(job.bytes[..], job.cm, job.nullable, scratch);
                let good = ok && scratch.len == job.cm.num_values;
                if !good { scratch.clear(); }
                let _ = mput(dst_tid, RgDecodeRes { ki: job.ki, ok: good, vals: copy(scratch) });
            } else {
                var res = RgGbRes { ki: job.ki, ok: false };
                res.ok = eval_rg_gb_u32(job.bytes[..], job.cm, job.nullable,
                                        job.thresh, job.num_groups, scratch,
                                        res.sums[..], res.counts[..]);
                let _ = mput(dst_tid, res);
            }
        }
    }

    fn freeze_raw_chunks(raw: const u8[:]) -> linear SharedPage<u8>, bool {
        if raw.len <= 0 { return shared_empty<u8>(), false; }
        return build_shared<u8>(raw.len) { pb => page_write_bytes(pb, 0, raw) };
    }

    // Dispatches row-group jobs for partitions `slot != 0` across `wids` via zero-copy `SharedPage`
    // (with owned-buffer fallback if `freeze_raw_chunks` fails). Returns `(sent, all_ok)`.
    fn dispatch_rg_jobs(wids: const i64[:], nw: i64, nk: i64, reply_to: i64, mode: u8,
                        raw_chunks: const u8[:], cms: const parquet::ReadColChunkMeta[:],
                        col_null: bool, chunk_offs: const i64[:], chunk_lens: const i64[:],
                        thresh: u32, num_groups: i64) -> i64, bool {
        var sent: i64 = 0;
        var all_ok = true;
        let sp, sp_ok = freeze_raw_chunks(raw_chunks);
        var cbuf: u8[>..] = [];
        for ki in 0..nk {
            let slot = ki % nw;
            if slot == 0 { continue; }
            let coff = chunk_offs[ki];
            let clen = chunk_lens[ki];
            if sp_ok {
                let ph = shared_into_raw(shared_clone(sp));
                if mput(wids[slot - 1], RgWorkJob {
                    ki: ki, reply_to: reply_to, mode: mode, cm: cms[ki], nullable: col_null,
                    thresh: thresh, num_groups: num_groups,
                    page_h: ph, page_tot: raw_chunks.len, page_off: coff, page_len: clen,
                }) {
                    sent += 1;
                } else {
                    shared_release(shared_from_raw<u8>(ph, raw_chunks.len));
                    all_ok = false;
                }
            } else {
                cbuf.clear();
                cbuf.append(raw_chunks[coff..coff + clen]);
                if mput(wids[slot - 1], RgWorkJob {
                    ki: ki, reply_to: reply_to, mode: mode, cm: cms[ki], nullable: col_null,
                    thresh: thresh, num_groups: num_groups, bytes: copy(cbuf),
                }) {
                    sent += 1;
                } else {
                    all_ok = false;
                }
            }
        }
        shared_release(sp);
        return sent, all_ok;
    }
}

// Stage 43B: Persistent Parquet Row-Group worker pool (eliminates per-query thread spawn/join!).
root struct RgPool {
    wids:   i64[>..] = [],
    active: bool     = false,
}

fn rg_pool_init(pool: RgPool&, n_workers: i64 = 0) {
    rg_pool_shutdown(pool);
    #if TARGET_OS != "wasi" {
        let hw = hardware_threads();
        var want = if n_workers > 0 { n_workers } else { hw - 1 };
        if want > 15 { want = 15; }
        if want < 0 { want = 0; }
        let self_tid = worker_id();
        for _ in 0..want {
            pool.wids.push(thread_spawn(rg_worker, self_tid));
        }
        pool.active = true;
    }
}

fn rg_pool_shutdown(pool: RgPool&) {
    #if TARGET_OS != "wasi" {
        var signaled: bool[>..] = [];
        for w in 0..pool.wids.len {
            signaled.push(mput(pool.wids[w], RgWorkJob { ki: -1 }));
        }
        for w in 0..pool.wids.len {
            if signaled[w] { thread_wait(pool.wids[w]); }
        }
    }
    pool.wids.clear();
    pool.active = false;
}

// Multi-RG parallel decoder for a u32 column chunk buffer (deterministic RG-indexed output).
// Spawns `min(hardware_threads(), nk) - 1` worker threads so each worker has its own full ZSTD/RLE
// data stack, while the caller thread concurrently decodes partition 0.
fn decode_u32_col_chunks(raw_chunks: const u8[:], meta: const parquet::ParquetFileMeta&,
                         val_ci: i64, kept_rgs: const i64[:],
                         chunk_offs: const i64[:], chunk_lens: const i64[:],
                         out_row_offs: const i64[:], out_vals: u32[:]) -> bool {
    let nk = kept_rgs.len;
    if nk == 0 { return true; }
    if val_ci < 0 || val_ci >= meta.schema.len { return false; }
    if chunk_offs.len != nk || chunk_lens.len != nk || out_row_offs.len != nk { return false; }
    let col_null = meta.schema[val_ci].nullable;
    var cms: parquet::ReadColChunkMeta[>..] = [];
    cms.resize(nk, parquet::ReadColChunkMeta {});
    var prev_end: i64 = 0;
    var monotonic = true;
    for ki in 0..nk {
        let rgi = kept_rgs[ki];
        if rgi < 0 || rgi >= meta.rgs.len { return false; }
        let rg = meta.rgs[rgi];
        if rg.col_start < 0 || val_ci >= rg.col_count ||
           rg.col_start >= meta.cols.len || val_ci >= meta.cols.len - rg.col_start {
            return false;
        }
        let cm = meta.cols[rg.col_start + val_ci];
        let coff = chunk_offs[ki];
        let clen = chunk_lens[ki];
        let roff = out_row_offs[ki];
        if coff < 0 || clen < 0 || coff > raw_chunks.len || clen > raw_chunks.len - coff { return false; }
        if cm.num_values < 0 || roff < 0 || roff > out_vals.len || cm.num_values > out_vals.len - roff { return false; }
        if roff < prev_end { monotonic = false; }
        prev_end = roff + cm.num_values;
        cms[ki] = cm;
    }
    if !monotonic {
        for a in 0..nk {
            let a0 = out_row_offs[a];
            let a1 = a0 + cms[a].num_values;
            for b in (a + 1)..nk {
                let b0 = out_row_offs[b];
                let b1 = b0 + cms[b].num_values;
                if a0 < b1 && b0 < a1 { return false; }
            }
        }
    }

    #if TARGET_OS != "wasi" {
        let hw = hardware_threads();
        var nw = if hw > 16 { 16 } else if hw < 1 { 1 } else { hw };
        if nw > nk { nw = nk; }
        if nw > 1 {
            let reply_to = worker_id();
            var wids: i64[>..] = [];
            for _ in 1..nw {
                wids.push(thread_spawn(rg_worker, reply_to));
            }
            let sent, d_ok = dispatch_rg_jobs(wids[..], nw, nk, reply_to, 0, raw_chunks, cms[..],
                                              col_null, chunk_offs, chunk_lens, 0, 8);
            var all_ok = d_ok;
            var local: u32[>..] = [];
            var ki0: i64 = 0;
            while ki0 < nk {
                let coff = chunk_offs[ki0];
                let clen = chunk_lens[ki0];
                let ok = parquet::decode_u32_col_chunk(raw_chunks[coff..coff + clen], cms[ki0], col_null, local);
                if !ok || local.len != cms[ki0].num_values {
                    all_ok = false;
                } else {
                    let roff = out_row_offs[ki0];
                    out_vals[roff..roff + local.len].copy_from(local[..]);
                }
                ki0 += nw;
            }
            for _ in 0..sent {
                let res = mget<RgDecodeRes>();
                if !res.ok || res.ki < 0 || res.ki >= nk || res.vals.len != cms[res.ki].num_values {
                    all_ok = false;
                } else {
                    let roff = out_row_offs[res.ki];
                    out_vals[roff..roff + res.vals.len].copy_from(res.vals[..]);
                }
            }
            for w in 0..wids.len {
                let _ = mput(wids[w], RgWorkJob { ki: -1 });
            }
            for w in 0..wids.len {
                thread_wait(wids[w]);
            }
            return all_ok;
        }
    }

    var local: u32[>..] = [];
    for ki in 0..nk {
        let coff = chunk_offs[ki];
        let clen = chunk_lens[ki];
        if !parquet::decode_u32_col_chunk(raw_chunks[coff..coff + clen], cms[ki], col_null, local) { return false; }
        if local.len != cms[ki].num_values { return false; }
        let roff = out_row_offs[ki];
        out_vals[roff..roff + local.len].copy_from(local[..]);
    }
    return true;
}

// Track 37C-Perf-3: Fused Multi-RG Parallel Decode -> Filter (`v > thresh`) -> GroupBy (`v % num_groups`)
// with 0 full-column materialization and <= 1 KiB cross-thread tile traffic per RG!
fn filter_groupby_u32_chunks(raw_chunks: const u8[:], meta: const parquet::ParquetFileMeta&,
                             val_ci: i64, kept_rgs: const i64[:],
                             chunk_offs: const i64[:], chunk_lens: const i64[:],
                             thresh: u32, num_groups: i64,
                             out_sums: u64[>..]&, out_counts: i64[>..]&) -> bool {
    out_sums.clear();
    out_counts.clear();
    if num_groups <= 0 || num_groups > 64 { return false; }
    out_sums.resize(num_groups, 0);
    out_counts.resize(num_groups, 0);
    let nk = kept_rgs.len;
    if nk == 0 { return true; }
    if val_ci < 0 || val_ci >= meta.schema.len { return false; }
    if chunk_offs.len != nk || chunk_lens.len != nk { return false; }
    let col_null = meta.schema[val_ci].nullable;
    var cms: parquet::ReadColChunkMeta[>..] = [];
    cms.resize(nk, parquet::ReadColChunkMeta {});
    for ki in 0..nk {
        let rgi = kept_rgs[ki];
        if rgi < 0 || rgi >= meta.rgs.len { return false; }
        let rg = meta.rgs[rgi];
        if rg.col_start < 0 || val_ci >= rg.col_count ||
           rg.col_start >= meta.cols.len || val_ci >= meta.cols.len - rg.col_start {
            return false;
        }
        let coff = chunk_offs[ki];
        let clen = chunk_lens[ki];
        if coff < 0 || clen < 0 || coff > raw_chunks.len || clen > raw_chunks.len - coff { return false; }
        cms[ki] = meta.cols[rg.col_start + val_ci];
    }

    #if TARGET_OS != "wasi" {
        let hw = hardware_threads();
        var nw = if hw > 16 { 16 } else if hw < 1 { 1 } else { hw };
        if nw > nk { nw = nk; }
        if nw > 1 {
            let reply_to = worker_id();
            var wids: i64[>..] = [];
            for _ in 1..nw { wids.push(thread_spawn(rg_worker, reply_to)); }
            let sent, d_ok = dispatch_rg_jobs(wids[..], nw, nk, reply_to, 1, raw_chunks, cms[..],
                                              col_null, chunk_offs, chunk_lens, thresh, num_groups);
            var all_ok = d_ok;
            var l_sums: u64[64] = [0; 64];
            var l_cnts: i64[64] = [0; 64];
            var scratch: u32[>..] = [];
            var ki0: i64 = 0;
            while ki0 < nk {
                let coff = chunk_offs[ki0];
                let clen = chunk_lens[ki0];
                if !eval_rg_gb_u32(raw_chunks[coff..coff + clen], cms[ki0], col_null,
                                   thresh, num_groups, scratch, l_sums[..], l_cnts[..]) {
                    all_ok = false;
                }
                ki0 += nw;
            }
            for g in 0..num_groups {
                out_sums[g] += l_sums[g];
                out_counts[g] += l_cnts[g];
            }
            for _ in 0..sent {
                let res = mget<RgGbRes>();
                if !res.ok {
                    all_ok = false;
                } else {
                    for g in 0..num_groups {
                        out_sums[g] += res.sums[g];
                        out_counts[g] += res.counts[g];
                    }
                }
            }
            for w in 0..wids.len { let _ = mput(wids[w], RgWorkJob { ki: -1 }); }
            for w in 0..wids.len { thread_wait(wids[w]); }
            return all_ok;
        }
    }

    var local: u32[>..] = [];
    for ki in 0..nk {
        let coff = chunk_offs[ki];
        let clen = chunk_lens[ki];
        if !eval_rg_gb_u32(raw_chunks[coff..coff + clen], cms[ki], col_null,
                           thresh, num_groups, local, out_sums[..], out_counts[..]) {
            return false;
        }
    }
    return true;
}

// Persistent-pool multi-RG parallel u32 decoder (zero per-query thread spawn/join!).
fn decode_u32_col_chunks_pool(pool: const RgPool&, raw_chunks: const u8[:],
                              meta: const parquet::ParquetFileMeta&, val_ci: i64,
                              kept_rgs: const i64[:], chunk_offs: const i64[:],
                              chunk_lens: const i64[:], out_row_offs: const i64[:],
                              out_vals: u32[:]) -> bool {
    let nk = kept_rgs.len;
    if nk == 0 { return true; }
    if val_ci < 0 || val_ci >= meta.schema.len { return false; }
    if chunk_offs.len != nk || chunk_lens.len != nk || out_row_offs.len != nk { return false; }
    let col_null = meta.schema[val_ci].nullable;
    var cms: parquet::ReadColChunkMeta[>..] = [];
    cms.resize(nk, parquet::ReadColChunkMeta {});
    var prev_end: i64 = 0;
    var monotonic = true;
    for ki in 0..nk {
        let rgi = kept_rgs[ki];
        if rgi < 0 || rgi >= meta.rgs.len { return false; }
        let rg = meta.rgs[rgi];
        if rg.col_start < 0 || val_ci >= rg.col_count ||
           rg.col_start >= meta.cols.len || val_ci >= meta.cols.len - rg.col_start { return false; }
        let cm = meta.cols[rg.col_start + val_ci];
        let coff = chunk_offs[ki];
        let clen = chunk_lens[ki];
        let roff = out_row_offs[ki];
        if coff < 0 || clen < 0 || coff > raw_chunks.len || clen > raw_chunks.len - coff { return false; }
        if cm.num_values < 0 || roff < 0 || roff > out_vals.len || cm.num_values > out_vals.len - roff { return false; }
        if roff < prev_end { monotonic = false; }
        prev_end = roff + cm.num_values;
        cms[ki] = cm;
    }
    if !monotonic {
        for a in 0..nk {
            let a0 = out_row_offs[a];
            let a1 = a0 + cms[a].num_values;
            for b in (a + 1)..nk {
                let b0 = out_row_offs[b];
                let b1 = b0 + cms[b].num_values;
                if a0 < b1 && b0 < a1 { return false; }
            }
        }
    }
    #if TARGET_OS != "wasi" {
        if pool.active && pool.wids.len > 0 && nk > 1 {
            var nw = pool.wids.len + 1;
            if nw > nk { nw = nk; }
            let reply_to = worker_id();
            let sent, d_ok = dispatch_rg_jobs(pool.wids[..], nw, nk, reply_to, 0, raw_chunks, cms[..],
                                              col_null, chunk_offs, chunk_lens, 0, 8);
            var all_ok = d_ok;
            var local: u32[>..] = [];
            var ki0: i64 = 0;
            while ki0 < nk {
                let coff = chunk_offs[ki0];
                let clen = chunk_lens[ki0];
                let ok = parquet::decode_u32_col_chunk(raw_chunks[coff..coff + clen], cms[ki0], col_null, local);
                if !ok || local.len != cms[ki0].num_values { all_ok = false; }
                else {
                    let roff = out_row_offs[ki0];
                    out_vals[roff..roff + local.len].copy_from(local[..]);
                }
                ki0 += nw;
            }
            for _ in 0..sent {
                let res = mget<RgDecodeRes>();
                if !res.ok || res.ki < 0 || res.ki >= nk || res.vals.len != cms[res.ki].num_values {
                    all_ok = false;
                } else {
                    let roff = out_row_offs[res.ki];
                    out_vals[roff..roff + res.vals.len].copy_from(res.vals[..]);
                }
            }
            return all_ok;
        }
    }
    var local: u32[>..] = [];
    for ki in 0..nk {
        let coff = chunk_offs[ki];
        let clen = chunk_lens[ki];
        if !parquet::decode_u32_col_chunk(raw_chunks[coff..coff + clen], cms[ki], col_null, local) { return false; }
        if local.len != cms[ki].num_values { return false; }
        let roff = out_row_offs[ki];
        out_vals[roff..roff + local.len].copy_from(local[..]);
    }
    return true;
}

// Persistent-pool fused Decode -> Filter -> GroupBy (zero per-query thread spawn/join!).
fn filter_groupby_u32_chunks_pool(pool: const RgPool&, raw_chunks: const u8[:],
                                  meta: const parquet::ParquetFileMeta&, val_ci: i64,
                                  kept_rgs: const i64[:], chunk_offs: const i64[:],
                                  chunk_lens: const i64[:], thresh: u32, num_groups: i64,
                                  out_sums: u64[>..]&, out_counts: i64[>..]&) -> bool {
    out_sums.clear();
    out_counts.clear();
    if num_groups <= 0 || num_groups > 64 { return false; }
    out_sums.resize(num_groups, 0);
    out_counts.resize(num_groups, 0);
    let nk = kept_rgs.len;
    if nk == 0 { return true; }
    if val_ci < 0 || val_ci >= meta.schema.len { return false; }
    if chunk_offs.len != nk || chunk_lens.len != nk { return false; }
    let col_null = meta.schema[val_ci].nullable;
    var cms: parquet::ReadColChunkMeta[>..] = [];
    cms.resize(nk, parquet::ReadColChunkMeta {});
    for ki in 0..nk {
        let rgi = kept_rgs[ki];
        if rgi < 0 || rgi >= meta.rgs.len { return false; }
        let rg = meta.rgs[rgi];
        if rg.col_start < 0 || val_ci >= rg.col_count ||
           rg.col_start >= meta.cols.len || val_ci >= meta.cols.len - rg.col_start { return false; }
        let coff = chunk_offs[ki];
        let clen = chunk_lens[ki];
        if coff < 0 || clen < 0 || coff > raw_chunks.len || clen > raw_chunks.len - coff { return false; }
        cms[ki] = meta.cols[rg.col_start + val_ci];
    }
    #if TARGET_OS != "wasi" {
        if pool.active && pool.wids.len > 0 && nk > 1 {
            var nw = pool.wids.len + 1;
            if nw > nk { nw = nk; }
            let reply_to = worker_id();
            let sent, d_ok = dispatch_rg_jobs(pool.wids[..], nw, nk, reply_to, 1, raw_chunks, cms[..],
                                              col_null, chunk_offs, chunk_lens, thresh, num_groups);
            var all_ok = d_ok;
            var l_sums: u64[64] = [0; 64];
            var l_cnts: i64[64] = [0; 64];
            var scratch: u32[>..] = [];
            var ki0: i64 = 0;
            while ki0 < nk {
                let coff = chunk_offs[ki0];
                let clen = chunk_lens[ki0];
                if !eval_rg_gb_u32(raw_chunks[coff..coff + clen], cms[ki0], col_null,
                                   thresh, num_groups, scratch, l_sums[..], l_cnts[..]) {
                    all_ok = false;
                }
                ki0 += nw;
            }
            for g in 0..num_groups {
                out_sums[g] += l_sums[g];
                out_counts[g] += l_cnts[g];
            }
            for _ in 0..sent {
                let res = mget<RgGbRes>();
                if !res.ok { all_ok = false; }
                else {
                    for g in 0..num_groups {
                        out_sums[g] += res.sums[g];
                        out_counts[g] += res.counts[g];
                    }
                }
            }
            return all_ok;
        }
    }
    var local: u32[>..] = [];
    for ki in 0..nk {
        let coff = chunk_offs[ki];
        let clen = chunk_lens[ki];
        if !eval_rg_gb_u32(raw_chunks[coff..coff + clen], cms[ki], col_null,
                           thresh, num_groups, local, out_sums[..], out_counts[..]) {
            return false;
        }
    }
    return true;
}
