// Stage 53C (`53C-PERF-ON-FLOOR`): Comprehensive 98/2 Verification Suite
// Covers Phase A (AVX2 Adler-32 + vsimd shadows, binary LE/BE, O(1) gzip/zstd gen-tag reset),
// Phase B (sort_simd 15 sites, parquet nullable AVX2 compaction + write_soa, arrow_ipc write_soa,
// http_client LUT_HTTP_CTL fast-skip), and Phase C (streaming tar_extract_fd, GftblSlab,
// causal_slice_to pre-ddmin sm_shrink_trace_causal, #policy x PropGraph ReBAC fusion).
import std, os, fs, binary, blake3, crc32, gzip, zstd, sort_simd, gfork_columns, parquet, arrow_ipc;
import http_client, comptime, trace_ir, csr, gfork_records;
import gfork_pack.tar_util, gfork_pack.pac, gfork_mem.ppr_graph, gfork_sm.verify;

#policy(read = "owner && acr >= 2", write = "owner")
struct RebacDoc {
    id:        i64 = 0,
    tenant_id: u64 = 0,
}

#policy(read = "owner", write = "false")
struct ReadOnlyLedger {
    id:        i64 = 0,
    tenant_id: u64 = 0,
}

#policy(read = "super_admin", write = "owner && role(editor)")
struct AdminSecretDoc {
    id:        i64 = 0,
    tenant_id: u64 = 0,
}

#insert(whole_program, assemble) #run gfork_records::emit_policies_and_migrations();

soa struct PerfRow {
    a_i32: i32,
    a_u32: u32,
    a_i64: i64,
    a_u64: u64,
    a_f32: f32,
    a_f64: f64,
    a_dec: U128,
    a_str: const u8[:],
}

fn t1_adler32_avx2_parity() {
    // Empty + all edge lengths across 1..12000 (incl. 31, 32, 33, 5119, 5120, 5121, 5552, 10240)
    let empty: u8[0] = [];
    assert(crc32::adler32(empty[..]) == 1);
    assert(crc32::adler32(empty[..]) == crc32::adler32_pure_ref(1, empty[..]));

    var buf: u8[>..] = [];
    buf.resize(12000, 0);
    for i in 0..12000 { buf[i] = ((i * 131 + 17) & 255) as! u8; }

    let lens: i64[18] = [1, 2, 7, 15, 16, 31, 32, 33, 63, 64, 65, 255, 1024, 5119, 5120, 5121, 5552, 12000];
    for ln in lens {
        let fast = crc32::adler32(buf[..ln]);
        let refv = crc32::adler32_pure_ref(1, buf[..ln]);
        assert(fast == refv);
    }

    // Worst-case all-0xFF overflow stress across 2.5 chunks (>12000 bytes)
    var ff: u8[>..] = [];
    ff.resize(12000, 255);
    assert(crc32::adler32(ff[..]) == crc32::adler32_pure_ref(1, ff[..]));
    assert(crc32::adler32(ff[..5120]) == crc32::adler32_pure_ref(1, ff[..5120]));
    assert(crc32::adler32(ff[..5552]) == crc32::adler32_pure_ref(1, ff[..5552]));

    // Streaming split-chunk equivalence + non-default `init = 0xFFFFFFFF` (`a, b >= 65521`) edge cases
    let s1 = crc32::adler32_update(1, buf[..3333]);
    let s2 = crc32::adler32_update(s1, buf[3333..8777]);
    let s3 = crc32::adler32_update(s2, buf[8777..12000]);
    assert(s3 == crc32::adler32(buf[..12000]));
    let init_lens: i64[5] = [0, 1, 31, 32, 5120];
    for ln in init_lens {
        assert(crc32::adler32_update(0xFFFFFFFF, buf[..ln]) == crc32::adler32_pure_ref(0xFFFFFFFF, buf[..ln]));
    }
}

fn t2_binary_roundtrip() {
    var b: u8[>..] = [];
    binary::write_u16le(b, 0x1234);
    binary::write_u16be(b, 0x5678);
    binary::write_u32le(b, 0x89ABCDEF);
    binary::write_u32be(b, 0xCAFEBABE);
    binary::write_i32le(b, -123456789);
    binary::write_u64le(b, 0x0123456789ABCDEF);
    binary::write_u64be(b, 0xFEDCBA9876543210);
    binary::write_i64le(b, -987654321012345);
    binary::write_f32le(b, -3.25);
    binary::write_f64le(b, 2.718281828459045);

    var r = binary::reader(b[..]);
    assert(binary::read_u16le(r) == 0x1234);
    assert(binary::read_u16be(r) == 0x5678);
    assert(binary::read_u32le(r) == 0x89ABCDEF);
    assert(binary::read_u32be(r) == 0xCAFEBABE);
    assert(binary::read_i32le(r) == -123456789);
    assert(binary::read_u64le(r) == 0x0123456789ABCDEF);
    assert(binary::read_u64be(r) == 0xFEDCBA9876543210);
    assert(binary::read_i64le(r) == -987654321012345);
    assert(binary::read_f32le(r) == -3.25);
    assert(binary::read_f64le(r) == 2.718281828459045);
    assert(r.pos == b.len);

    var raw4: u8[4] = [0; 4];
    binary::put_u32be(raw4[..], 0, 0x0A0B0C0D);
    assert(binary::u32be(raw4[..], 0) == 0x0A0B0C0D);
}

fn t3_gzip_zstd_gen_tag_reset_and_wrap() {
    var payload1: u8[>..] = [];
    var payload2: u8[>..] = [];
    for i in 0..200 {
        payload1.append("gfork_perf_on_floor_alpha_0123456789_");
        payload2.append("gfork_second_distinct_payload_xyz9876_");
    }

    // Gzip: repeated compress + explicit u16 gen wraparound (65534 -> 65535 -> 0 -> 1) + tag clear verification!
    var gws = gzip::GzipWorkspace {};
    gws.gen = 65534;
    for k in 0..8192 { gws.tag[k] = 77; }
    var gcomp: u8[>..] = [];
    var gdec: u8[>..] = [];
    for iter in 0..5 {
        let src = if (iter & 1) == 0 { payload1[..] } else { payload2[..] };
        gcomp.clear();
        gdec.clear();
        gzip::compress_with(gws, src, gcomp);
        assert(gzip::decompress(gcomp[..], gdec));
        assert(gdec[..] == src);
        if iter == 1 {
            // Wraparound occurred (`65535 -> 0 -> 1`): no bucket may retain stale sentinel `77`!
            for k in 0..8192 { assert(gws.tag[k] != 77); }
        }
    }
    assert(gws.gen == 4);

    // Zstd: repeated compress + explicit u16 gen wraparound + tag clear verification!
    var zws = zstd::ZstdWorkspace {};
    zws.gen = 65534;
    for k in 0..4096 { zws.tag[k] = 77; }
    var zcomp: u8[>..] = [];
    var zdec: u8[>..] = [];
    for iter in 0..5 {
        let src = if (iter & 1) == 0 { payload1[..] } else { payload2[..] };
        zcomp.clear();
        zdec.clear();
        zstd::compress_with(zws, src, zcomp);
        assert(zstd::decompress(zcomp[..], zdec));
        assert(zdec[..] == src);
        if iter == 1 {
            for k in 0..4096 { assert(zws.tag[k] != 77); }
        }
    }
    assert(zws.gen == 4);

    var zenc = zstd::ZstdEncoder {};
    zenc.gen = 65535;
    zcomp.clear(); zdec.clear();
    zstd::compress_with_enc(zenc, payload1[..], zcomp);
    assert(zstd::decompress(zcomp[..], zdec) && zdec[..] == payload1[..]);
    zcomp.clear(); zdec.clear();
    zstd::compress_with_enc(zenc, payload2[..], zcomp);
    assert(zstd::decompress(zcomp[..], zdec) && zdec[..] == payload2[..]);

    // Dict -> non-dict order + hlen switching (<=2048 <-> >2048) + multi-block (>65536 B) on same workspace/encoder!
    var dict = zstd::ZstdDict { .. };
    assert(zstd::zstd_dict_load(payload1[..256], dict));
    zcomp.clear(); zdec.clear();
    zstd::compress_with_dict_ws(zws, payload1[..], dict, zcomp);
    assert(zstd::decompress_with_dict(zcomp[..], dict, zdec) && zdec[..] == payload1[..]);
    // Immediately switch from dict mode back to non-dict small (hlen=1024), medium (hlen=4096), and >64KiB multi-block!
    var big_p: u8[>..] = [];
    for _ in 0..2200 { big_p.append("multiblock_zstd_payload_abc1234567890_"); }
    assert(big_p.len > 65536);
    let sizes: i64[4] = [3, 512, 4096, big_p.len];
    for sz in sizes {
        zcomp.clear(); zdec.clear();
        zstd::compress_with(zws, big_p[..sz], zcomp);
        assert(zstd::decompress(zcomp[..], zdec) && zdec[..] == big_p[..sz]);
        zcomp.clear(); zdec.clear();
        zstd::compress_with_enc(zenc, big_p[..sz], zcomp);
        assert(zstd::decompress(zcomp[..], zdec) && zdec[..] == big_p[..sz]);
    }
    // Empty-dict `compress_with_dict_ws` gen-tag path + one-shot tiny bypass
    var empty_dict = zstd::ZstdDict { .. };
    zcomp.clear(); zdec.clear();
    zstd::compress_with_dict_ws(zws, payload2[..], empty_dict, zcomp);
    assert(zstd::decompress(zcomp[..], zdec) && zdec[..] == payload2[..]);
    var tiny_out: u8[>..] = []; var tiny_dec: u8[>..] = [];
    gzip::compress("abc", tiny_out);
    assert(gzip::decompress(tiny_out[..], tiny_dec) && tiny_dec[..] == "abc");
    tiny_out.clear(); tiny_dec.clear();
    zstd::compress("abc", tiny_out);
    assert(zstd::decompress(tiny_out[..], tiny_dec) && tiny_dec[..] == "abc");
}

fn t4_parquet_nullable_compact_and_soa_writers() {
    // Nullable table across all 6 numeric types (130 rows = 3 u64 validity words, odd tail, sparse/dense masks)
    let nrows: i64 = 130;
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "c_i32", gfork_columns::ColType.I32, true);
    gfork_columns::table_add_col(tbl, "c_u32", gfork_columns::ColType.U32, true);
    gfork_columns::table_add_col(tbl, "c_i64", gfork_columns::ColType.I64, true);
    gfork_columns::table_add_col(tbl, "c_u64", gfork_columns::ColType.U64, true);
    gfork_columns::table_add_col(tbl, "c_f32", gfork_columns::ColType.F32, true);
    gfork_columns::table_add_col(tbl, "c_f64", gfork_columns::ColType.F64, true);

    var vi32: i32[>..] = []; var vu32: u32[>..] = [];
    var vi64: i64[>..] = []; var vu64: u64[>..] = [];
    var vf32: f32[>..] = []; var vf64: f64[>..] = [];
    var vm: u64[3] = [0; 3];
    for r in 0..nrows {
        // Dense 8-bit valid run at 16..32, all-null 8-bit run at 40..48, mixed elsewhere
        let valid = (r >= 16 && r < 32) || (!(r >= 40 && r < 48) && (r % 3) != 0);
        if valid { vm[r >> 6] |= (1 as u64) << ((r & 63) as! u64); }
        vi32.push((r * 7 - 500) as! i32);
        vu32.push((r * 11 + 3) as! u32);
        vi64.push(r * -100000 + 7);
        vu64.push((r as! u64) * 999999 + 1);
        vf32.push(r * 0.5 - 10.0);
        vf64.push(r * 1.25 + 0.125);
    }
    gfork_columns::push_rg_header(tbl, nrows);
    gfork_columns::append_i32_chunk(tbl, vi32[..], vm[..], true);
    gfork_columns::append_u32_chunk(tbl, vu32[..], vm[..], true);
    gfork_columns::append_i64_chunk(tbl, vi64[..], vm[..], true);
    gfork_columns::append_u64_chunk(tbl, vu64[..], vm[..], true);
    gfork_columns::append_f32_chunk(tbl, vf32[..], vm[..], true);
    gfork_columns::append_f64_chunk(tbl, vf64[..], vm[..], true);

    let pq_bytes = parquet::write_table(tbl, true);
    var rt = gfork_columns::Table {};
    assert(parquet::read_table(pq_bytes[..], rt));
    assert(rt.rg_rows.len == 1 && rt.rg_rows[0] == nrows);
    let c0 = gfork_columns::chunk_at(rt, 0, 0);
    let c1 = gfork_columns::chunk_at(rt, 0, 1);
    let c2 = gfork_columns::chunk_at(rt, 0, 2);
    let c3 = gfork_columns::chunk_at(rt, 0, 3);
    let c4 = gfork_columns::chunk_at(rt, 0, 4);
    let c5 = gfork_columns::chunk_at(rt, 0, 5);
    for r in 0..nrows {
        let want_v = ((vm[r >> 6] >> ((r & 63) as! u64)) & 1) != 0;
        assert(gfork_columns::chunk_is_valid(rt, c0, r) == want_v);
        assert(gfork_columns::chunk_is_valid(rt, c1, r) == want_v);
        assert(gfork_columns::chunk_is_valid(rt, c2, r) == want_v);
        assert(gfork_columns::chunk_is_valid(rt, c3, r) == want_v);
        assert(gfork_columns::chunk_is_valid(rt, c4, r) == want_v);
        assert(gfork_columns::chunk_is_valid(rt, c5, r) == want_v);
        if want_v {
            assert(rt.i32s[c0.off + r] == vi32[r]);
            assert(rt.u32s[c1.off + r] == vu32[r]);
            assert(rt.i64s[c2.off + r] == vi64[r]);
            assert(rt.u64s[c3.off + r] == vu64[r]);
            assert(rt.f32s[c4.off + r] == vf32[r]);
            assert(rt.f64s[c5.off + r] == vf64[r]);
        }
    }

    // `parquet::write_soa` and `arrow_ipc::write_soa_file` pre-sized bulk writer round-trips (incl. 0 rows & non-zero U128.hi)!
    var empty_rows: PerfRow[>..] = [];
    let pq_empty = parquet::write_soa(empty_rows, false);
    var rt_pq0 = gfork_columns::Table {};
    assert(parquet::read_table(pq_empty[..], rt_pq0) && rt_pq0.rg_rows.len == 1 && rt_pq0.rg_rows[0] == 0);
    let ipc_empty = arrow_ipc::write_soa_file(empty_rows);
    var rt_ipc0 = gfork_columns::Table {};
    assert(arrow_ipc::read_file(ipc_empty[..], rt_ipc0) && rt_ipc0.rg_rows.len == 1 && rt_ipc0.rg_rows[0] == 0);

    let big_d0 = U128 { lo: 0x1122334455667788, hi: 0xFEDCBA9876543210 };
    let big_d1 = U128 { lo: 0x0102030405060708, hi: 0xCAFEBABEDEADBEEF };
    var rows: PerfRow[>..] = [];
    rows.push(PerfRow { a_i32: -42, a_u32: 77, a_i64: -999999, a_u64: 123456789012, a_f32: 1.5, a_f64: -3.75, a_dec: big_d0, a_str: "alpha" });
    rows.push(PerfRow { a_i32: 100, a_u32: 0,  a_i64: 424242,  a_u64: 987654321098, a_f32: -2.25, a_f64: 9.5, a_dec: big_d1, a_str: "beta_long" });

    let pq_soa = parquet::write_soa(rows, false);
    var rt_pq = gfork_columns::Table {};
    assert(parquet::read_table(pq_soa[..], rt_pq));
    assert(rt_pq.rg_rows.len == 1 && rt_pq.rg_rows[0] == 2);
    assert(rt_pq.i32s[gfork_columns::chunk_at(rt_pq, 0, 0).off + 0] == -42);
    assert(rt_pq.u64s[gfork_columns::chunk_at(rt_pq, 0, 3).off + 1] == 987654321098);
    assert(rt_pq.f64s[gfork_columns::chunk_at(rt_pq, 0, 5).off + 1] == 9.5);
    assert(u128_eq(rt_pq.decs[gfork_columns::chunk_at(rt_pq, 0, 6).off + 1], big_d1));

    let ipc_soa = arrow_ipc::write_soa_file(rows);
    var rt_ipc = gfork_columns::Table {};
    assert(arrow_ipc::read_file(ipc_soa[..], rt_ipc));
    assert(rt_ipc.rg_rows.len == 1 && rt_ipc.rg_rows[0] == 2);
    assert(rt_ipc.i32s[gfork_columns::chunk_at(rt_ipc, 0, 0).off + 1] == 100);
    assert(rt_ipc.u64s[gfork_columns::chunk_at(rt_ipc, 0, 3).off + 0] == 123456789012);
    assert(rt_ipc.f32s[gfork_columns::chunk_at(rt_ipc, 0, 4).off + 0] == 1.5);
    assert(u128_eq(rt_ipc.decs[gfork_columns::chunk_at(rt_ipc, 0, 6).off + 0], big_d0));
}

fn t5_http_header_value_lut_exhaustive() {
    // Exhaustive 0..256 byte check in both short (<16B) and AVX2 (>=64B) strings!
    var long_buf: u8[>..] = [];
    long_buf.resize(80, 'a');
    long_buf[5] = ':';
    long_buf[20] = '\t';
    long_buf[65] = ':';
    assert(http_client::is_valid_header_value(long_buf[..]));

    var short_b: u8[1] = [0];
    for bi in 0..256 {
        let b = bi as! u8;
        let want_ok = !((b < 0x20 && b != '\t') || b == 0x7f);
        short_b[0] = b;
        assert(http_client::is_valid_header_value(short_b[..]) == want_ok);
        long_buf[47] = b;
        assert(http_client::is_valid_header_value(long_buf[..]) == want_ok);
    }
    long_buf[47] = 'z';
    long_buf[0] = '\r';
    assert(!http_client::is_valid_header_value(long_buf[..]));
    long_buf[0] = 'x';
    long_buf[79] = '\n';
    assert(!http_client::is_valid_header_value(long_buf[..]));
}

fn t6_sort_simd_wired_callsites() {
    // `pac` + `sm_populate_transition_csr`
    var pac_ids: u32[>..] = [99, 5, 42, 5, 1, 77, 42, 3, 1000, 7];
    var p = pac::Pac {};
    pac::pac_from_u32s(pac_ids[..], p);
    assert(pac::pac_card(p) == 8);
    assert(pac::pac_contains(p, 1) && pac::pac_contains(p, 42) && pac::pac_contains(p, 1000) && !pac::pac_contains(p, 2));

    var tcsr = csr::CsrSlice<u32> {};
    let sp: i64[5] = [0, 0, 0, 1, 1];
    let cm: i64[5] = [0, 0, 0, 1, 1];
    let dp: i64[5] = [2, 1, 2, 0, 2];
    let uniq = sm::sm_populate_transition_csr(3, 2, sp[..], cm[..], dp[..], tcsr);
    assert(uniq == 4);
    let r0 = csr::slice_get(tcsr, 0);
    assert(r0.len == 2 && r0[0] == 1 && r0[1] == 2);
}

fn t7_tar_extract_fd_streaming() {
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var base: u8[>..] = [];
    fs::join(base, td[..], str("gfork_p53c_tar_", pid(), "_", clock_ns()));
    let _ = fs::make_dirs(base[..]);
    defer { let _ = fs::remove_tree(base[..]); }

    // Build POSIX tar with nested subdir + >100B PAX long path!
    var long_path: u8[>..] = [];
    long_path.append("deep/nested/pax_dir_");
    for _ in 0..9 { long_path.append("0123456789_"); }
    long_path.append("leaf.txt");
    assert(long_path.len > 100);

    var tar_buf: u8[>..] = [];
    assert(tar_util::tar_append_file(tar_buf, "hello.txt", "world_payload_123"));
    assert(tar_util::tar_append_file(tar_buf, long_path[..], "pax_long_content_ok"));
    tar_util::tar_finish(tar_buf);

    var tar_p: u8[>..] = [];
    fs::join(tar_p, base[..], "sample.tar");
    assert(write_file(tar_p[..], tar_buf[..]));

    // 1. Plain streaming extraction
    var dst1: u8[>..] = [];
    fs::join(dst1, base[..], "out_plain");
    assert(tar_util::tar_extract_fd(tar_p[..], dst1[..]));
    var f1: u8[>..] = []; var p1: u8[>..] = [];
    fs::join(p1, dst1[..], "hello.txt");
    assert(read_file(p1[..], f1) && f1[..] == "world_payload_123");
    var f2: u8[>..] = []; var p2: u8[>..] = [];
    fs::join(p2, dst1[..], long_path[..]);
    assert(read_file(p2[..], f2) && f2[..] == "pax_long_content_ok");

    // 2. Fail-closed max_bytes zip-bomb cap (writes ZERO files!)
    var dst_cap: u8[>..] = [];
    fs::join(dst_cap, base[..], "out_cap");
    assert(!tar_util::tar_extract_fd(tar_p[..], dst_cap[..], 10));
    var cap_f: u8[>..] = [];
    fs::join(cap_f, dst_cap[..], "hello.txt");
    assert(!file_exists(cap_f[..]));

    // 3. `.tar.zst` auto-detect fallback + tight compressed `max_bytes` fail-closed!
    var zst_buf: u8[>..] = [];
    zstd::compress(tar_buf[..], zst_buf);
    var zst_p: u8[>..] = [];
    fs::join(zst_p, base[..], "sample.tar.zst");
    assert(write_file(zst_p[..], zst_buf[..]));
    var dst2: u8[>..] = [];
    fs::join(dst2, base[..], "out_zst");
    assert(tar_util::tar_extract_fd(zst_p[..], dst2[..]));
    f1.clear(); p1.clear();
    fs::join(p1, dst2[..], "hello.txt");
    assert(read_file(p1[..], f1) && f1[..] == "world_payload_123");
    var dst_zcap: u8[>..] = [];
    fs::join(dst_zcap, base[..], "out_zcap");
    assert(!tar_util::tar_extract_fd(zst_p[..], dst_zcap[..], 10));

    // 4. Plain `.tar` zero-byte-file flood against tight `max_bytes` MUST fail closed before scanning!
    var flood_buf: u8[>..] = [];
    for fi in 0..8 {
        var nm: u8[>..] = [];
        format(nm, "z", fi, ".txt");
        assert(tar_util::tar_append_file(flood_buf, nm[..], ""));
    }
    tar_util::tar_finish(flood_buf);
    var flood_p: u8[>..] = [];
    fs::join(flood_p, base[..], "flood.tar");
    assert(write_file(flood_p[..], flood_buf[..]));
    var dst_fl: u8[>..] = [];
    fs::join(dst_fl, base[..], "out_flood");
    assert(!tar_util::tar_extract_fd(flood_p[..], dst_fl[..], 100));

    // 5. Tar-slip (`../escape.txt`) raw header MUST fail closed via `tar_extract_fd`!
    var slip_buf: u8[>..] = [];
    tar_util::tar_write_hdr_raw(slip_buf, "../escape.txt", 3, '0');
    slip_buf.append("bad");
    slip_buf.resize(slip_buf.len + 509, 0);
    tar_util::tar_finish(slip_buf);
    var slip_p: u8[>..] = [];
    fs::join(slip_p, base[..], "slip.tar");
    assert(write_file(slip_p[..], slip_buf[..]));
    var dst_sl: u8[>..] = [];
    fs::join(dst_sl, base[..], "out_slip");
    assert(!tar_util::tar_extract_fd(slip_p[..], dst_sl[..]));
}

fn t8_gftbl_slab_indexed() {
    // Craft a minimal valid `GFTBLv1\0` slab containing table 7 (`DT_FN`, 1 row = 48 B)
    var pay: u8[>..] = [];
    binary::write_u32le(pay, 5); // pool = "hello"
    pay.append("hello");
    binary::write_u32le(pay, 1); // ntab = 1
    pay.push(7);                 // DT_FN
    binary::write_u32le(pay, 48);
    binary::write_u64le(pay, 0); binary::write_u64le(pay, 5);
    binary::write_u64le(pay, 1); binary::write_u64le(pay, 0);
    binary::write_u64le(pay, 0); binary::write_u64le(pay, 42);

    var slab: u8[>..] = [];
    slab.append("GFTBLv1\0");
    let dig = blake3::hash(pay[..]);
    slab.append(dig[..]);
    slab.append(pay[..]);

    var gs = GftblSlab {};
    assert(gftbl_load_slab(slab[..], dig, gs));
    assert(gftbl_has_tab(gs, 7) && !gftbl_has_tab(gs, 12));
    assert(gftbl_pool(slab[..], gs) == "hello");
    let tfn, ok_fn = gftbl_tab(slab[..], gs, 7, GFTBL_W_FN);
    assert(ok_fn && tfn.len == 48 && gftbl_str(gftbl_pool(slab[..], gs), tfn, 0) == "hello");
    // Missing table returns empty + ok; wrong stride returns empty + false!
    let tmiss, ok_miss = gftbl_tab(slab[..], gs, 12, 6);
    assert(ok_miss && tmiss.len == 0);
    let tbad, ok_bad = gftbl_tab(slab[..], gs, 7, 5);
    assert(!ok_bad && tbad.len == 0);

    // Fail-closed on duplicate table ID!
    var pay_dup: u8[>..] = [];
    binary::write_u32le(pay_dup, 0);
    binary::write_u32le(pay_dup, 2);
    pay_dup.push(7); binary::write_u32le(pay_dup, 0);
    pay_dup.push(7); binary::write_u32le(pay_dup, 0);
    var slab_dup: u8[>..] = [];
    slab_dup.append("GFTBLv1\0");
    let dig_d = blake3::hash(pay_dup[..]);
    slab_dup.append(dig_d[..]);
    slab_dup.append(pay_dup[..]);
    assert(!gftbl_load_slab(slab_dup[..], dig_d, gs));
}

fn t9_sm_shrink_trace_causal() {
    var log = trace_ir::TraceLog {};
    // Emit 1500 events: 4 causally linked events (indices 10, 420, 999, 1499) + 1496 unrelated noise events!
    for i in 0..1500 {
        let lsn = (i + 1) as! u64;
        var cause: u64 = 0;
        if i == 420 { cause = 11; }        // depends on idx 10 (lsn 11)
        else if i == 999 { cause = 421; }  // depends on idx 420 (lsn 421)
        else if i == 1499 { cause = 1000; } // depends on idx 999 (lsn 1000)
        trace_ir::record(log, lsn, lsn, 1, lsn, trace_ir::EventKind.Call, "cli", "srv", "op", 0, cause);
    }

    // Bug requires BOTH idx 10 and idx 1499 present.
    var calls: i64 = 0;
    var min_idxs: i64[>..] = [];
    let ok = sm::sm_shrink_trace_causal(log, 1499, min_idxs) { cand =>
        calls += 1;
        var has_10 = false; var has_1499 = false;
        for idx in cand {
            if idx == 10 { has_10 = true; }
            if idx == 1499 { has_1499 = true; }
        }
        !(has_10 && has_1499)
    };
    assert(ok && min_idxs.len == 2 && min_idxs[0] == 10 && min_idxs[1] == 1499);
    // Compare against raw ddmin over all 1500 events (causal cone 1500 -> 4 saves >2x oracle queries!)
    var full_idxs: i64[>..] = [];
    full_idxs.resize(1500, 0);
    for i in 0..1500 { full_idxs[i] = i; }
    var raw_calls: i64 = 0;
    var raw_min: i64[>..] = [];
    let ok_raw = sim::shrink_ops_ddmin(full_idxs[..], raw_min) { cand =>
        raw_calls += 1;
        var has_10 = false; var has_1499 = false;
        for idx in cand {
            if idx == 10 { has_10 = true; }
            if idx == 1499 { has_1499 = true; }
        }
        !(has_10 && has_1499)
    };
    assert(ok_raw && raw_min.len == 2 && calls < raw_calls && calls <= 25);

    // Fallback when bug involves an event NOT connected by causal edges (idx 555 + idx 1499).
    var min2: i64[>..] = [];
    let ok2 = sm::sm_shrink_trace_causal(log, 1499, min2) { cand =>
        var has_555 = false; var has_1499 = false;
        for idx in cand {
            if idx == 555 { has_555 = true; }
            if idx == 1499 { has_1499 = true; }
        }
        !(has_555 && has_1499)
    };
    assert(ok2 && min2.len == 2 && min2[0] == 555 && min2[1] == 1499);

    // Non-reproducing trace where causal cone covers all events (`c_len == n`) returns `false` with 1 oracle call & empty `out_idxs`!
    var tiny_log = trace_ir::TraceLog {};
    trace_ir::record(tiny_log, 1, 1, 1, 1, trace_ir::EventKind.Call, "a", "b", "x", 0, 0);
    trace_ir::record(tiny_log, 2, 2, 1, 2, trace_ir::EventKind.Call, "a", "b", "y", 0, 1);
    var nc: i64 = 0;
    var empty_out: i64[>..] = [99];
    let ok3 = sm::sm_shrink_trace_causal(tiny_log, 1, empty_out) { cand =>
        let _ = cand;
        nc += 1;
        true
    };
    assert(!ok3 && nc == 1 && empty_out.len == 0);
}

fn t10_policy_prop_graph_rebac_fusion() {
    // Nodes: 0=userA, 1=userB, 2=groupEng, 3=doc100
    // Labels: 1=MEMBER_OF, 2=CAN_READ, 3=CAN_WRITE
    var pg = gfork_mem::PropGraph {};
    gfork_mem::prop_graph_init(pg, 4);
    gfork_mem::prop_graph_apply_mem(pg, 0, 2, 1, false, 1); // userA --MEMBER_OF--> groupEng
    gfork_mem::prop_graph_apply_mem(pg, 2, 3, 2, false, 2); // groupEng --CAN_READ--> doc100
    gfork_mem::prop_graph_compact_cold(pg);

    // 1. Same-tenant short-circuit with acr=2 succeeds even without graph edge (userB)
    assert(RebacDoc_can_read_rebac(10, 3, 1, pg, 1, 2, 5, 10, 0, 2));
    // 2. Cross-tenant 2-hop ReBAC allow for userA with acr=2 succeeds!
    assert(RebacDoc_can_read_rebac(10, 3, 0, pg, 1, 2, 5, 99, 0, 2));
    // 3. Cross-tenant userA with acr=1 DENIED (policy `acr >= 2` cannot be bypassed by ReBAC!)
    assert(!RebacDoc_can_read_rebac(10, 3, 0, pg, 1, 2, 5, 99, 0, 1));
    // 4. Anonymous (`sub_len == 0`) DENIED even with valid graph edge & acr=2!
    assert(!RebacDoc_can_read_rebac(10, 3, 0, pg, 1, 2, 0, 99, 0, 2));
    // 5. Cross-tenant userB without ReBAC edge DENIED!
    assert(!RebacDoc_can_read_rebac(10, 3, 1, pg, 1, 2, 5, 99, 0, 2));
    // 6. Live revocation immediately denies userA!
    gfork_mem::prop_graph_apply_mem(pg, 0, 2, 1, true, 3);
    assert(!RebacDoc_can_read_rebac(10, 3, 0, pg, 1, 2, 5, 99, 0, 2));
    // 7. `ALWAYS_DENY` (`write = "false"`) CANNOT be overridden even with direct CAN_WRITE edge!
    gfork_mem::prop_graph_apply_mem(pg, 0, 3, 3, false, 4);
    assert(!ReadOnlyLedger_can_write_rebac(10, 3, 0, pg, 1, 3, 5, 10, 1, 3));
    // 8. `super_admin` policy CANNOT be escalated by a ReBAC graph edge (only bit 0 allows)!
    gfork_mem::prop_graph_apply_mem(pg, 0, 3, 2, false, 5);
    assert(!AdminSecretDoc_can_read_rebac(10, 3, 0, pg, 1, 2, 5, 99, 4, 3));
    assert(AdminSecretDoc_can_read_rebac(10, 3, 0, pg, 1, 2, 5, 99, 1, 1));
    // 9. `owner && role(editor)` + `min_acr` enforced on ReBAC writes (`role(editor)` = bit 1 = 2; missing role denied)!
    assert(!AdminSecretDoc_can_write_rebac(10, 3, 0, pg, 1, 3, 5, 99, 0, 2));
    assert(AdminSecretDoc_can_write_rebac(10, 3, 0, pg, 1, 3, 5, 99, 2, 2, 0, 2));
    assert(!AdminSecretDoc_can_write_rebac(10, 3, 0, pg, 1, 3, 5, 99, 2, 1, 0, 2));
}

fn main() {
    t1_adler32_avx2_parity();
    t2_binary_roundtrip();
    t3_gzip_zstd_gen_tag_reset_and_wrap();
    t4_parquet_nullable_compact_and_soa_writers();
    t5_http_header_value_lut_exhaustive();
    t6_sort_simd_wired_callsites();
    t7_tar_extract_fd_streaming();
    t8_gftbl_slab_indexed();
    t9_sm_shrink_trace_causal();
    t10_policy_prop_graph_rebac_fusion();
    print("PHASE53C_PERF_ON_FLOOR_VERIFY: 10/10 PASS\n");
}
