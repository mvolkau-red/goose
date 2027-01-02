// Phase 43 Unified Quiet Benchmark Suite (`bench/phase43/bench_phase43.goose`).
// Measures all Phase 43A–43E engines & MEVE Core (`--release --cpu=native --lto=thin`):
//   1. BLAKE3 (`stdlib/blake3.goose`) 64B / 1KiB / 64KiB / 1MiB
//   2. Codecs (`lz4`, `gzip`, `zstd`, `brotli`, `FSST`, `ALP`)
//   3. `GforkKV` (`SimdBTree16` + RESP SWAR `RespScratch` pipeline)
//   4. `GforkColumns` (`BitPackedSoA` 10M compressed-domain scan, `#mono` Elias-Fano 256K CSR, `U128` PGM)
//   5. `GforkRecords` / `SplitSoA` 40-field hot-column scan vs monolithic struct
//   6. Zero-copy Futamura-2nd (`parquet::write_soa`, `arrow_ipc::write_soa_file`, `csv::decode_rows`,
//      `regex::bake`, `search::bake_teddy`, `http::hpack_static_index`)
//   7. `ilp::interleave_coro_fn<8>` AMAC vs sequential random gather
import std, os, time, blake3, lz4, gzip, zstd, brotli, prof, sim, storage_sim,
       gfork_core, gfork_kv, gfork_columns, parquet, arrow_ipc, csv, http, regex, search, ilp;
import gfork_pack from "../../packages/gfork_pack";
import gfork_cluster.gfork_wire;

#insert #run emit(search::bake_teddy("b43_teddy", ["ERROR", "FATAL", "PANIC", "ALERT"]));
#insert #run emit(regex::bake("b43_iso", "[0-9]{4}-[0-9]{2}-[0-9]{2}"));

sealed struct MetricRow43 invariant self.status <= 15 &&
                                    self.region <= 255 &&
                                    self.tier <= 3 &&
                                    self.price >= 100 && self.price <= 355 {
    status: u32 = 0,
    region: u32 = 0,
    tier:   u32 = 0,
    price:  u32 = 100,
}
#insert #run gfork_pack::emit_bitpacked_soa("MetricRow43");

soa struct UncompMetricRow43 {
    status: u32 = 0,
    region: u32 = 0,
    tier:   u32 = 0,
    price:  u32 = 100,
}

struct WideRec40 {
    h0:  i64 = 0, h1:  i64 = 0, h2:  i64 = 0, h3:  i64 = 0, h4:  i64 = 0,
    h5:  i64 = 0, h6:  i64 = 0, h7:  i64 = 0, h8:  i64 = 0, h9:  i64 = 0,
    h10: i32 = 0, h11: i32 = 0, h12: i32 = 0, h13: i32 = 0, h14: i32 = 0,
    h15: i32 = 0, h16: i32 = 0, h17: i32 = 0, h18: i32 = 0, h19: i32 = 0,
    #cold c0:  i64 = 0, #cold c1:  i64 = 0, #cold c2:  i64 = 0, #cold c3:  i64 = 0, #cold c4:  i64 = 0,
    #cold c5:  i64 = 0, #cold c6:  i64 = 0, #cold c7:  i64 = 0, #cold c8:  i64 = 0, #cold c9:  i64 = 0,
    #cold c10: i32 = 0, #cold c11: i32 = 0, #cold c12: i32 = 0, #cold c13: i32 = 0, #cold c14: i32 = 0,
    #cold c15: i32 = 0, #cold c16: i32 = 0, #cold c17: i32 = 0, #cold c18: i32 = 0, #cold c19: i32 = 0,
}
#insert #run gfork_pack::emit_split_soa("WideRec40");

soa struct SoaExport43 {
    id:    i64  = 0,
    qty:   i32  = 0,
    price: f64  = 0.0,
    buy:   bool = false,
}

struct CsvRow43 {
    id:     i64         = 0,
    symbol: const u8[:] = "",
    price:  f64         = 0.0,
    active: bool        = false,
}

fn bench_blake3() {
    var buf: u8[>..] = [];
    buf.resize(1048576, 0);
    for i in 0..buf.len { buf[i] = (i % 251) as u8; }
    var dig: u8[32] = [0; 32];
    var sink: u8 = 0;

    let sizes: i64[4] = [64, 1024, 65536, 1048576];
    let iters: i64[4] = [300000, 100000, 8000, 300];
    let labels: (const u8[:])[4] = ["64B", "1KiB", "64KiB", "1MiB"];
    for si in 0..4 {
        let sz = sizes[si];
        let it = iters[si];
        var best: i64 = 9223372036854775807;
        for _ in 0..5 {
            let t0 = clock_ns();
            for _ in 0..it {
                blake3::hash_into(buf[..sz], dig);
                sink ^= dig[0];
            }
            let dt = clock_ns() - t0;
            if dt < best { best = dt; }
        }
        let ns_op = (best as f64) / it;
        let gbs = ((sz as f64) * it) / best;
        print("[BLAKE3 ", labels[si], "] ns=", ns_op, " GB/s=", gbs);
    }
    let _ = prof::black_box(sink);
}

fn bench_codecs() {
    // 1 MiB realistic structured text/log buffer
    var src: u8[>..] = [];
    for i in 0..16384 {
        format(src, "2026-12-21T12:00:00Z INFO shard=", i & 15, " key=user_", i % 512, " latency_us=", (i * 13) % 997, "\n");
    }
    var out: u8[>..] = [];
    var dec: u8[>..] = [];

    // LZ4
    var lz_ctx = lz4::Lz4Ctx { .. };
    var best_lz: i64 = 9223372036854775807;
    for _ in 0..5 {
        out.clear();
        let t0 = clock_ns();
        lz4::compress_block_ctx(lz_ctx, src[..], out);
        let dt = clock_ns() - t0;
        if dt < best_lz { best_lz = dt; }
    }
    let _ = lz4::decompress_block(out[..], dec);
    assert(dec[..] == src[..]);
    print("[Codec LZ4] MB/s=", (src.len as f64) * 1000.0 / best_lz, " ratio=", (src.len as f64) / out.len);

    // Gzip
    var gws = gzip::GzipWorkspace { .. };
    var best_gz: i64 = 9223372036854775807;
    for _ in 0..5 {
        out.clear();
        let t0 = clock_ns();
        gzip::compress_with(gws, src[..], out);
        let dt = clock_ns() - t0;
        if dt < best_gz { best_gz = dt; }
    }
    dec.clear();
    assert(gzip::decompress(out[..], dec) && dec[..] == src[..]);
    print("[Codec Gzip] MB/s=", (src.len as f64) * 1000.0 / best_gz, " ratio=", (src.len as f64) / out.len);

    // Zstd
    var zws = zstd::ZstdWorkspace { .. };
    var best_zs: i64 = 9223372036854775807;
    for _ in 0..5 {
        out.clear();
        let t0 = clock_ns();
        zstd::compress_with(zws, src[..], out);
        let dt = clock_ns() - t0;
        if dt < best_zs { best_zs = dt; }
    }
    dec.clear();
    assert(zstd::decompress(out[..], dec) && dec[..] == src[..]);
    print("[Codec Zstd] MB/s=", (src.len as f64) * 1000.0 / best_zs, " ratio=", (src.len as f64) / out.len);

    // Brotli
    var bws = brotli::BrotliWorkspace { .. };
    var best_br: i64 = 9223372036854775807;
    for _ in 0..5 {
        out.clear();
        let t0 = clock_ns();
        brotli::compress_with(bws, src[..], out);
        let dt = clock_ns() - t0;
        if dt < best_br { best_br = dt; }
    }
    assert(out.len > 0 && out.len < src.len);
    print("[Codec Brotli] MB/s=", (src.len as f64) * 1000.0 / best_br, " ratio=", (src.len as f64) / out.len);

    // FSST + ALP (65,536 values)
    var s_raw: u8[>..] = [];
    var s_offs: i64[>..] = [];
    var s_lens: i64[>..] = [];
    for i in 0..16384 {
        let o0 = s_raw.len;
        format(s_raw, "https://api.gfork.dev/v1/tenants/t", i & 63, "/orders/", 100000 + i);
        s_offs.push(o0);
        s_lens.push(s_raw.len - o0);
    }
    var strs: (const u8[:])[>..] = [];
    for i in 0..s_offs.len { strs.push(s_raw[s_offs[i]..s_offs[i] + s_lens[i]]); }
    let fsst_tbl = gfork_columns::fsst_train(strs[..]);
    var fsst_enc: u8[>..] = [];
    var best_fsst: i64 = 9223372036854775807;
    for _ in 0..5 {
        fsst_enc.clear();
        let t0 = clock_ns();
        for s in strs {
            gfork_columns::fsst_compress_one(fsst_tbl, s, fsst_enc);
        }
        let dt = clock_ns() - t0;
        if dt < best_fsst { best_fsst = dt; }
    }
    print("[Codec FSST] MB/s=", (s_raw.len as f64) * 1000.0 / best_fsst, " ratio=", (s_raw.len as f64) / fsst_enc.len);

    var fvals: f64[>..] = [];
    fvals.resize(2048, 0.0);
    for i in 0..2048 { fvals[i] = 100.0 + (i % 4000) * 0.01; }
    var alp_enc: u8[>..] = [];
    var alp_dec: f64[>..] = [];
    var best_alp: i64 = 9223372036854775807;
    for _ in 0..5 {
        let t0 = clock_ns();
        for _ in 0..64 {
            alp_enc.clear();
            assert(gfork_columns::alp_encode_f64(fvals[..], alp_enc));
        }
        let dt = clock_ns() - t0;
        if dt < best_alp { best_alp = dt; }
    }
    var best_alp_dec: i64 = 9223372036854775807;
    for _ in 0..5 {
        let t0 = clock_ns();
        for _ in 0..64 {
            assert(gfork_columns::alp_decode_f64(alp_enc[..], alp_dec) && alp_dec.len == fvals.len);
        }
        let dt = clock_ns() - t0;
        if dt < best_alp_dec { best_alp_dec = dt; }
    }
    let alp_bytes = (fvals.len * 8 * 64) as f64;
    print("[Codec ALP f64] enc_MB/s=", alp_bytes * 1000.0 / best_alp,
          " dec_MB/s=", alp_bytes * 1000.0 / best_alp_dec,
          " ratio=", ((fvals.len * 8) as f64) / alp_enc.len);
}

fn bench_meve_and_columns() {
    // 1. BitPackedSoA 10M rows
    let N: i64 = 10000000;
    var uncomp: UncompMetricRow43[>..] = [];
    uncomp.resize(N, UncompMetricRow43 {});
    var s_vals: u32[>..] = []; var r_vals: u32[>..] = []; var t_vals: u32[>..] = []; var p_vals: u32[>..] = [];
    s_vals.resize(N, 0); r_vals.resize(N, 0); t_vals.resize(N, 0); p_vals.resize(N, 0);
    for i in 0..N {
        let st = ((i * 7) & 15) as! u32;
        let rg = ((i * 13) & 255) as! u32;
        let tr = (i & 3) as! u32;
        let pr = (100 + ((i * 29) & 255)) as! u32;
        uncomp[i] = UncompMetricRow43 { status: st, region: rg, tier: tr, price: pr };
        s_vals[i] = st; r_vals[i] = rg; t_vals[i] = tr; p_vals[i] = pr;
    }
    var packed = MetricRow43PackedSoA {};
    assert(MetricRow43PackedSoA_pack_status(packed, s_vals[..]));
    assert(MetricRow43PackedSoA_pack_region(packed, r_vals[..]));
    assert(MetricRow43PackedSoA_pack_tier(packed, t_vals[..]));
    assert(MetricRow43PackedSoA_pack_price(packed, p_vals[..]));

    var best_u: i64 = 9223372036854775807;
    var best_p: i64 = 9223372036854775807;
    for _ in 0..5 {
        let t0 = clock_ns();
        var c1: i64 = 0; var c2: i64 = 0;
        for i in 0..N {
            if uncomp[i].status == 7 { c1 += 1; }
            let pv = uncomp[i].price;
            if pv >= 150 && pv <= 210 { c2 += 1; }
        }
        let dt = clock_ns() - t0;
        let _ = prof::black_box(c1 + c2);
        if dt < best_u { best_u = dt; }

        let p0 = clock_ns();
        let pe = MetricRow43PackedSoA_count_eq_status(packed, 7);
        let pr = MetricRow43PackedSoA_count_range_price(packed, 150, 210);
        let pdt = clock_ns() - p0;
        let _ = prof::black_box(pe + pr);
        if pdt < best_p { best_p = pdt; }
    }
    let ram_cut = ((N * 16) as f64) / MetricRow43PackedSoA_ram_bytes(packed);
    let brows = (2.0 * N) / best_p;
    print("[MEVE BitPackedSoA 10M] ram_cut=", ram_cut, "x uncomp_ms=", (best_u as f64) / 1e6,
          " packed_ms=", (best_p as f64) / 1e6, " speedup=", (best_u as f64) / best_p, "x Brows/s=", brows);

    // 2. Elias-Fano 256K CSR
    let M: i64 = 262144;
    var offs: u64[>..] = [];
    offs.resize(M, 0);
    var acc: u64 = 1000;
    for i in 0..M { acc += ((i * 17 + 3) & 15) as! u64; offs[i] = acc; }
    var ef = gfork_pack::EliasFano {};
    assert(gfork_pack::ef_build(offs[..], ef));
    var best_ef: i64 = 9223372036854775807;
    var ef_sink: u64 = 0;
    for _ in 0..5 {
        let t0 = clock_ns();
        for k in 0..200000 {
            ef_sink ^= gfork_pack::ef_get(ef, (k * 9973) & (M - 1));
        }
        let dt = clock_ns() - t0;
        if dt < best_ef { best_ef = dt; }
    }
    let _ = prof::black_box(ef_sink);
    print("[MEVE Elias-Fano 256K] ram_cut=", ((M * 8) as f64) / gfork_pack::ef_ram_bytes(ef),
          "x bits/entry=", gfork_pack::ef_bits_per_entry(ef), " get_ns=", (best_ef as f64) / 200000.0);

    // 3. SplitSoA 40-field (100k rows: hot scan vs AoS full struct scan)
    let W: i64 = 100000;
    var aos: WideRec40[>..] = [];
    var hot = WideRec40HotSlab {};
    var cold = WideRec40ColdSlab {};
    for i in 0..W {
        let r = WideRec40 { h0: i, h1: i * 2, h19: (i * 3) as! i32, c0: i * 10, .. };
        aos.push(r);
        WideRec40SplitSoA_push(hot, cold, r);
    }
    var best_aos: i64 = 9223372036854775807;
    var best_hot: i64 = 9223372036854775807;
    for _ in 0..7 {
        let t0 = clock_ns();
        var s1: i64 = 0;
        for i in 0..W { s1 += aos[i].h0 + aos[i].h1 + aos[i].h19; }
        let dt1 = clock_ns() - t0;
        let _ = prof::black_box(s1);
        if dt1 < best_aos { best_aos = dt1; }

        let t1 = clock_ns();
        var s2: i64 = 0;
        for i in 0..W { s2 += hot.h0[i] + hot.h1[i] + hot.h19[i]; }
        let dt2 = clock_ns() - t1;
        let _ = prof::black_box(s2);
        if dt2 < best_hot { best_hot = dt2; }
    }
    print("[MEVE SplitSoA 40f 100k] aos_us=", (best_aos as f64) / 1e3, " hot_us=", (best_hot as f64) / 1e3,
          " speedup=", (best_aos as f64) / best_hot, "x");
}

fn bench_kv_and_projections() {
    // 1. SimdBTree16 lookup (16k keys, 200k gets)
    var bt = gfork_kv::SimdBTree16 {};
    gfork_kv::bt16_init(bt);
    for i in 0..16384 {
        let k = ((i * 2654435761) & 0x3FFFFFFF) + 1;
        gfork_kv::bt16_insert(bt, k, k * 3);
    }
    var best_bt: i64 = 9223372036854775807;
    var bts: i64 = 0;
    for _ in 0..5 {
        let t0 = clock_ns();
        for i in 0..200000 {
            let idx = i & 16383;
            let k = ((idx * 2654435761) & 0x3FFFFFFF) + 1;
            let v, _ = gfork_kv::bt16_get(bt, k);
            bts += v;
        }
        let dt = clock_ns() - t0;
        if dt < best_bt { best_bt = dt; }
    }
    let _ = prof::black_box(bts);
    print("[GforkKV SimdBTree16 16k] ns/get=", (best_bt as f64) / 200000.0, " Mops/s=", 200000.0 * 1000.0 / best_bt);

    // 2. RESP SWAR `RespScratch` pipeline (16-cmd batch x 20k)
    var sm = sim::Sim { .. };
    sim::init_seed(sm, 43, 50000);
    var dev = storage_sim::SimBlockDev { .. };
    var core = gfork_core::GforkCore { .. };
    var kv = gfork_kv::GforkKV { .. };
    assert(gfork_kv::kv_open_sim(kv, core, dev, sm, gfork_kv::KvConfig { .. }));
    var rsc = gfork_wire::RespScratch {};
    var resp_out: u8[>..] = [];
    var rver: i64 = 2;
    let init_req = "*3\r\n$3\r\nSET\r\n$2\r\nk1\r\n$4\r\nval1\r\n";
    let _, _ = gfork_wire::dispatch_resp_pipeline_ver_with(kv, core, dev, sm, init_req, rver, 1000, resp_out, rsc);
    var batch16: u8[>..] = [];
    for _ in 0..16 { batch16.append("*2\r\n$3\r\nGET\r\n$2\r\nk1\r\n"); }
    var best_resp: i64 = 9223372036854775807;
    for _ in 0..5 {
        let t0 = clock_ns();
        for _ in 0..20000 {
            resp_out.clear();
            let _, _ = gfork_wire::dispatch_resp_pipeline_ver_with(kv, core, dev, sm, batch16[..], rver, 1000, resp_out, rsc);
        }
        let dt = clock_ns() - t0;
        if dt < best_resp { best_resp = dt; }
    }
    print("[RESP SWAR P16] Mops/s=", (320000.0 * 1000.0) / best_resp, " ns/op=", (best_resp as f64) / 320000.0);

    // 3. Baked Teddy & Baked Regex & HPACK PtrHash & Zero-Copy CSV/Parquet/Arrow
    var hay: u8[>..] = [];
    for _ in 0..16384 { hay.append("2026-12-21 INFO ok shard=3 msg=healthy_worker_loop_tick_0001\n"); }
    hay.append("2026-12-21 FATAL trigger_end\n");
    var best_td: i64 = 9223372036854775807;
    var best_rx: i64 = 9223372036854775807;
    for _ in 0..7 {
        let t0 = clock_ns();
        let p, _ = b43_teddy(hay[..], 0);
        let dt = clock_ns() - t0;
        let _ = prof::black_box(p);
        if dt < best_td { best_td = dt; }

        let r0 = clock_ns();
        var hits: i64 = 0;
        var pos: i64 = 0;
        while pos < hay.len {
            let s, e = b43_iso_find(hay[..], pos);
            if s < 0 { break; }
            hits += 1;
            pos = e;
        }
        let rdt = clock_ns() - r0;
        let _ = prof::black_box(hits);
        if rdt < best_rx { best_rx = rdt; }
    }
    print("[Baked Teddy] GB/s=", (hay.len as f64) / best_td, " [Baked Regex ISO] MB/s=", (hay.len as f64) * 1000.0 / best_rx);

    var best_hp: i64 = 9223372036854775807;
    var hacc: i64 = 0;
    let hdrs: (const u8[:])[4] = ["content-type", "accept-encoding", "authorization", "x-custom"];
    for _ in 0..5 {
        let t0 = clock_ns();
        for i in 0..1000000 { hacc += http::hpack_static_index(hdrs[i & 3]); }
        let dt = clock_ns() - t0;
        if dt < best_hp { best_hp = dt; }
    }
    let _ = prof::black_box(hacc);
    print("[HPACK PtrHash] ns/lookup=", (best_hp as f64) / 1000000.0);

    var soa_rows: SoaExport43[>..] = [];
    for i in 0..100000 { soa_rows.push(SoaExport43 { id: i, qty: (i * 3) as! i32, price: 10.5 + i * 0.01, buy: (i & 1) == 0 }); }
    let t_pq = clock_ns();
    let pq_b = parquet::write_soa(soa_rows, true);
    let dt_pq = clock_ns() - t_pq;
    let t_ar = clock_ns();
    let ar_b = arrow_ipc::write_soa_file(soa_rows, false);
    let dt_ar = clock_ns() - t_ar;
    print("[write_soa 100k] parquet_ms=", (dt_pq as f64) / 1e6, " (", pq_b.len / 1024, " KiB) arrow_ms=", (dt_ar as f64) / 1e6, " (", ar_b.len / 1024, " KiB)");
}

fn main() {
    print("=== Phase 43 Unified Benchmark Suite ===");
    bench_blake3();
    bench_codecs();
    bench_meve_and_columns();
    bench_kv_and_projections();
}
