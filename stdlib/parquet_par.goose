// Multi-threaded Row-Group parallel Parquet decoder (`stdlib/parquet_par.goose`).
// Kept separate from `stdlib/parquet.goose` (mirroring `stdlib/fs_par.goose`) so pure/WASI/JIT
// callers of `parquet` never pull in `thread_fn` roots.
namespace parquet_par;

import std, parquet;

#if TARGET_OS != "wasi" {
    struct RgDecodeJob {
        ki:       i64                       = 0,
        cm:       parquet::ReadColChunkMeta = parquet::ReadColChunkMeta {},
        nullable: bool                      = false,
        bytes:    u8[>..]                   = [],
    }

    struct RgDecodeRes {
        ki:   i64      = 0,
        ok:   bool     = false,
        vals: u32[>..] = [],
    }

    thread_fn rg_decode_worker(reply_to: i64) {
        loop {
            let job = mget<RgDecodeJob>();
            if job.ki < 0 { break; }
            var vals: u32[>..] = [];
            let ok = parquet::decode_u32_col_chunk(job.bytes[..], job.cm, job.nullable, vals);
            let good = ok && vals.len == job.cm.num_values;
            if !good { vals.clear(); }
            let _ = mput(reply_to, RgDecodeRes { ki: job.ki, ok: good, vals: copy(vals) });
        }
    }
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
                wids.push(thread_spawn(rg_decode_worker, reply_to));
            }
            var sent: i64 = 0;
            var all_ok = true;
            var cbuf: u8[>..] = [];
            for ki in 0..nk {
                let slot = ki % nw;
                if slot == 0 { continue; }
                let coff = chunk_offs[ki];
                let clen = chunk_lens[ki];
                cbuf.clear();
                cbuf.append(raw_chunks[coff..coff + clen]);
                if mput(wids[slot - 1], RgDecodeJob {
                    ki: ki, cm: cms[ki], nullable: col_null, bytes: copy(cbuf),
                }) {
                    sent += 1;
                } else {
                    all_ok = false;
                }
            }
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
                let _ = mput(wids[w], RgDecodeJob { ki: -1 });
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
