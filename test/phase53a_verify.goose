// Stage 53A Comprehensive Verification Suite (`test/phase53a_verify.goose`):
// Wave 1 (`53A-NT2`, `53A-SYN2`, `CP-209`/`CP-210b` C++ hooks):
//   1. `53A-NT2`: `gs_copy_nt_bytes` 256 KiB crossover + 64 B alignment + overlap safety,
//      `gs_secure_zero` / `gs_zero_nt_bytes` (<256K & >=256K unaligned), `GOOSE_NO_HW=nt|aes|sha`
//      isolation (proving `aes|sha` never disables `AVX2`/`SSSE3`/`PCLMUL`!).
//   2. `53A-SYN2`: `mix64`/`fnv1a_64`/`riblt`, `gjq` strict vs `--unchecked-skip` (`>= 64 B`),
//      `gawk` `vsimd::match_byte64_in` single-char field split on `>= 128 B` lines.
//   3. `CP-209` / `CP-210b` C++ CLI hooks: `goose store --help` delegation, `goose dev --help`,
//      `goose dev` `--stdlib` + extra-arg rejection, `goose query --help`, `goose help sdlc`.

import std, os, fs, proc, vsimd, json, http, sse, ws, zstd, gzip, compress_core, log, time, trace_ir, cap, web_rt, http_client, gfork_query, gfork_core, gfork_kv, gfork_records, gfork_views, parquet, gfork_columns, comptime, blake3, binary, pgwire, prof, sim, storage_sim, cli, app, oidc, sort_simd, gfork_crdt;
#import checks, gfork_bridge.glue;
import gfork_pack.riblt;
import gfork_opt, gfork_cluster.flow, gfork_cluster.gfork_stream, gfork_cluster.s3_log, gfork_cluster.gfork_vsr, gfork_mem.code_index, gfork_mem.sem_merge, gfork_mem.sync, gfork_evolve.eggmind, gfork_bridge.formal_oracle, gfork_bridge.glue;

// `53A-CAP1`: Compile-time verified pure checkfree leaf + attenuated `cap::fs_read_file` caller!
pure checkfree fn cap1_pure_leaf(a: i64, b: i64) -> i64 {
    return (a ^ b) & 0xFFFF;
}

fn cap1_attenuated_reader(fcap: const cap::Fs&, rel: const u8[:], out: u8[>..]&) -> bool {
    return cap::fs_read_file(fcap, rel, out);
}

export fn p53a_distinct_copy(dst: distinct u8[:], src: distinct const u8[:]) -> i64 {
    let n = min(dst.len, src.len);
    for i in 0..n { dst[i] = src[i]; }
    return n;
}

#check #run {
    var z_out: u8[>..] = [];
    var j_out: u8[>..] = [];
    var r_out: u8[>..] = [];
    var w_out: u8[>..] = [];
    let oz = gfork_glue::emit_zig(z_out);
    let oj = gfork_glue::emit_wasm_js(j_out);
    let or_ = gfork_glue::emit_roc(r_out);
    let ow = gfork_glue::emit_wit(w_out);
    if !oz { check_error("test/phase53a_verify.goose", 30, "emit_zig failed"); }
    if !oj { check_error("test/phase53a_verify.goose", 30, "emit_wasm_js failed"); }
    if !or_ { check_error("test/phase53a_verify.goose", 30, "emit_roc failed"); }
    if !ow { check_error("test/phase53a_verify.goose", 30, "emit_wit failed"); }
    if find(z_out[..], "distinct slice overlap") < 0 { check_error("test/phase53a_verify.goose", 30, "zig missing distinct"); }
    if find(j_out[..], "distinct slice overlap") < 0 { check_error("test/phase53a_verify.goose", 30, "js missing distinct"); }
    if find(r_out[..], "@distinct") < 0 { check_error("test/phase53a_verify.goose", 30, "roc missing @distinct"); }
    if find(w_out[..], "@distinct") < 0 { check_error("test/phase53a_verify.goose", 30, "wit missing @distinct"); }
};
#check #run checks::cap_budget("cap1_pure_leaf", cap::CAP_NONE);
#check #run checks::cap_budget("cap1_attenuated_reader", cap::CAP_ALLOC | cap::CAP_IMPURE | cap::CAP_EXTERN | cap::CAP_ABORT);
#check #run checks::noabort_strict("cap1_pure_leaf");

#record(table_id = 5)
struct WinGrpRec {
    #pk id:    i64 = 0,
    acct:      i64 = 0,
    cents:     i64 = 0,
    ts_ms:     i64 = 0,
}

#view(table = "WinGrpRec", op = "group_sum", field = "cents", group_by = "acct", window_ms = "1000", time_field = "ts_ms", allowed_lateness_ms = "500")
struct WinGrpSumView {}

#insert #run { gfork_records::emit_records(); gfork_views::emit_views(); };

// Compile-time instantiation harness proving BOTH `serve_worker_proactor` and `serve_worker_tls` typecheck cleanly!
fn __verify_web_worker_instantiations(run_live: bool) {
    if !run_live { return; }
    web_rt::serve_worker_loop(0, -1, "127.0.0.1", 0, -1, "", false, true, false, 0, web_rt::DB_GFORK) { ctx =>
        let _ = web_rt::ctx_path(ctx);
        web_rt::send_bytes(ctx, http::open_response(ctx.conn_fd), ctx.wbuf, 200, "text/plain", "ok");
    };
}

extern fn copy_nt_slice(dst: u8[:], src: const u8[:]) = "gs_copy_nt";

fn pass(name: const u8[:]) {
    print("  PASS: ", name);
}

// ============================================================================
// 1. `53A-NT2`: `copy_nt`, `secure_zero`/`zero_nt`, & `GOOSE_NO_HW=nt|aes|sha`
// ============================================================================
fn test_1_runtime_nt2() {
    // 1a. `copy_nt` across small (<256 KiB), boundary (256 KiB), & large (>256 KiB) with unaligned offsets!
    let sizes: i64[5] = [17, 4096, 262143, 262144, 300013];
    let offs: i64[4] = [0, 1, 17, 63];
    for sz in sizes {
        var src: u8[>..] = [];
        var dst: u8[>..] = [];
        src.resize(sz + 64, 0);
        dst.resize(sz + 64, 0xAA);
        for i in 0..src.len { src[i] = ((i * 131 + 17) & 255) as! u8; }
        for off in offs {
            for i in 0..dst.len { dst[i] = 0xAA; }
            copy_nt_slice(dst[off..off + sz], src[off..off + sz]);
            // Guard bytes before/after slice MUST remain untouched `0xAA`!
            if off > 0 { assert(dst[off - 1] == 0xAA); }
            if off + sz < dst.len { assert(dst[off + sz] == 0xAA); }
            assert(dst[off..off + sz] == src[off..off + sz]);
        }
    }
    // Overlapping `copy_nt` MUST stay memory-safe (`memmove` fallback!)
    var ov: u8[>..] = [];
    ov.resize(300000, 0);
    for i in 0..ov.len { ov[i] = ((i * 7 + 3) & 255) as! u8; }
    var exp_ov: u8[>..] = [];
    exp_ov.append(ov[0..280000]);
    copy_nt_slice(ov[1000..281000], ov[0..280000]);
    assert(ov[1000..281000] == exp_ov[..]);

    // 1b. `secure_zero` (`gs_zero_nt_bytes` >=256 KiB & 8B volatile <256 KiB) with unaligned bounds!
    let zsizes: i64[5] = [1, 17, 4096, 262144, 300019];
    for sz in zsizes {
        var buf: u8[>..] = [];
        buf.resize(sz + 64, 0x5A);
        for off in offs {
            for i in 0..buf.len { buf[i] = 0x5A; }
            secure_zero(buf[off..off + sz]);
            if off > 0 { assert(buf[off - 1] == 0x5A); }
            if off + sz < buf.len { assert(buf[off + sz] == 0x5A); }
            for i in off..(off + sz) { assert(buf[i] == 0); }
        }
    }

    // 1c. `vsimd::caps()` + `GOOSE_NO_HW=nt|aes|sha` subprocess isolation!
    var exe: u8[>..] = [];
    assert(env("GOOSE_BIN", exe) && exe.len > 0);
    let caps_now = vsimd::caps();
    #if TARGET_ARCH == "x86_64" || TARGET_ARCH == "aarch64" {
        assert((caps_now & vsimd::CAP_NT) != 0);
    }

    // Spawn tiny probe via `goose run` under `GOOSE_NO_HW=nt` and `GOOSE_NO_HW=aes,sha`!
    let probe_path = ".work/p53a_caps_probe.goose";
    assert(fs::make_dirs(".work"));
    let probe_src = "import std, vsimd;\nfn main() {\n    let c = vsimd::caps();\n    print(\"NT=\", if (c & vsimd::CAP_NT) != 0 { 1 } else { 0 },\n          \" AVX2=\", if (c & vsimd::CAP_AVX2) != 0 { 1 } else { 0 },\n          \" SSSE3=\", if (c & vsimd::CAP_SSSE3) != 0 { 1 } else { 0 });\n    var a: u8[>..] = []; a.resize(270000, 7);\n    secure_zero(a[..]);\n    assert(a[0] == 0 && a[269999] == 0);\n}\n";
    assert(write_file(probe_path, probe_src));
    let exe_s: const u8[:] = exe[..];
    var std_v: u8[>..] = [];
    let _ = env("GOOSE_STDLIB", std_v);
    let std_env = if std_v.len > 0 { str("GOOSE_STDLIB=", std_v[..]) } else { str("GOOSE_STDLIB=stdlib") };
    var env_nt: u8[>..] = [];
    env_nt.append(std_env[..]); env_nt.push(0);
    env_nt.append("GOOSE_NO_HW=nt"); env_nt.push(0);
    let r_nt = proc::run([exe_s, "run", probe_path], "", env_nt[..]);
    assert(r_nt.code == 0 && find_bytes(r_nt.out[..], "NT=0") >= 0);

    var env_as: u8[>..] = [];
    env_as.append(std_env[..]); env_as.push(0);
    env_as.append("GOOSE_NO_HW=aes,sha"); env_as.push(0);
    let r_as = proc::run([exe_s, "run", probe_path], "", env_as[..]);
    assert(r_as.code == 0 && find_bytes(r_as.out[..], "NT=1") >= 0);
    // `aes,sha` MUST NOT strip `SSSE3` or `AVX2` (curing the old `runtime.h:664` bug!)
    if (caps_now & vsimd::CAP_SSSE3) != 0 {
        assert(find_bytes(r_as.out[..], "SSSE3=1") >= 0);
    }
    if (caps_now & vsimd::CAP_AVX2) != 0 {
        assert(find_bytes(r_as.out[..], "AVX2=1") >= 0);
    }
    let _ = delete_file(probe_path);

    pass("1_runtime_nt2_256k_64b_zero_nt_and_goose_no_hw");
}

// ============================================================================
// 2. `53A-SYN2`: `mix64`/`fnv1a_64`, `gjq --unchecked-skip`, `gawk` SIMD
// ============================================================================
fn test_2_syn2_cli_and_hash_dedup() {
    assert(riblt::riblt_hash64(123456789) == mix64(123456789));
    assert(fnv1a_64("hello") == 0xa430d84680aabd0b);
    assert(gfork_query::name_bit_hash("users") == ((1 as u64) << (fnv1a_64("users") & 63)));

    var exe: u8[>..] = [];
    assert(env("GOOSE_BIN", exe) && exe.len > 0);
    let exe_s: const u8[:] = exe[..];
    let ok_json = "{\"big\":{\"k0\":\"0123456789abcdef0123456789abcdef\",\"k1\":[1,2,3,4,5,6,7,8,9,10],\"s\":\"esc \\\" { } [ ]\"},\"id\":42}\n";
    let bad_json = "{\"a\":[INVALID_0123456789abcdef0123456789abcdef0123456789abcdef0123456789],\"b\":2}\n";
    assert(fs::make_dirs(".work"));
    let p_ok = ".work/p53a_ok.ndjson";
    let p_bad = ".work/p53a_bad.ndjson";
    assert(write_file(p_ok, ok_json));
    assert(write_file(p_bad, bad_json));
    let r1 = proc::run([exe_s, "run", "tools/cli/gjq.goose", "--", "-r", ".id", p_ok]);
    assert(r1.code == 0 && r1.out[..] == "42\n");
    let r2 = proc::run([exe_s, "run", "tools/cli/gjq.goose", "--", "--unchecked-skip", "-r", ".id", p_ok]);
    assert(r2.code == 0 && r2.out[..] == "42\n");
    // Default `gjq` MUST remain RFC-8259-strict and reject `bad_json`!
    let r3 = proc::run([exe_s, "run", "tools/cli/gjq.goose", "--", "-r", ".b", p_bad]);
    assert(r3.code != 0);

    // Direct `vsimd::match_byte64_in` check + `gawk` single-char delimiter SIMD on >= 128 B line!
    let csv_line = "f1_0123456789abcdef0123,f2_0123456789abcdef0123,f3_0123456789abcdef0123,f4_0123456789abcdef0123,f5_0123456789abcdef0123,TARGET_VAL\n";
    assert(csv_line.len >= 128 && vsimd::match_byte64_in(csv_line, 0, ',') == (((1 as u64) << 23) | ((1 as u64) << 47)));
    let p_csv = ".work/p53a_gawk.csv";
    assert(write_file(p_csv, csv_line));
    let gawk_bin = if TARGET_OS == "windows" { ".work/p53a_gawk.exe" } else { ".work/p53a_gawk" };
    let rb = proc::run([exe_s, "build", "-o", gawk_bin, "tools/cli/gawk.goose"]);
    assert(rb.code == 0);
    let r4 = proc::run([gawk_bin, "-F,", "{print $6}", p_csv]);
    assert(r4.code == 0 && r4.out[..] == "TARGET_VAL\n");

    let _ = delete_file(p_ok);
    let _ = delete_file(p_bad);
    let _ = delete_file(p_csv);
    let _ = delete_file(gawk_bin);
    pass("2_syn2_mix64_fnv1a_gjq_unchecked_skip_and_gawk_simd");
}

// ============================================================================
// 3. `CP-209` / `CP-210b` C++ CLI Hooks (`--help` delegation, `dev`, `query`, `sdlc`)
// ============================================================================
fn test_3_cpp_cli_dx_hooks() {
    var exe: u8[>..] = [];
    assert(env("GOOSE_BIN", exe) && exe.len > 0);
    let exe_s: const u8[:] = exe[..];
    // `goose store --help` MUST route directly to `tools/store.goose` (showing `--max-bytes` / `--fix`)!
    let r_st = proc::run([exe_s, "store", "--help"]);
    assert(r_st.code == 0 && find_bytes(r_st.out[..], "--max-bytes") >= 0 && find_bytes(r_st.out[..], "--fix") >= 0);

    // `goose dev --help` MUST show `--stdlib` and `--interval-ms`!
    let r_dh = proc::run([exe_s, "dev", "--help"]);
    assert(r_dh.code == 0 && find_bytes(r_dh.out[..], "--stdlib") >= 0);

    // `goose dev` MUST reject missing option value and unexpected extra positional argument with exit code 2!
    let r_dm = proc::run([exe_s, "dev", "--stdlib"]);
    assert(r_dm.code == 2 && find_bytes(r_dm.err[..], "requires a value") >= 0);
    let r_de = proc::run([exe_s, "dev", "--once", "a.goose", "b.goose"]);
    assert(r_de.code == 2 && find_bytes(r_de.err[..], "unexpected extra argument") >= 0);

    // `goose query --help` MUST list `goals` and `tables`!
    let r_qh = proc::run([exe_s, "query", "--help"]);
    assert(r_qh.code == 0 && find_bytes(r_qh.out[..], "goals") >= 0 && find_bytes(r_qh.out[..], "tables") >= 0);

    // `goose sdlc --help` (fallback when tool absent) & `goose tla check --help` MUST both exit 0!
    let r_sh = proc::run([exe_s, "sdlc", "--help"]);
    assert(r_sh.code == 0 && find_bytes(r_sh.out[..], "goose sdlc verify") >= 0);
    let r_th = proc::run([exe_s, "tla", "check", "--help"]);
    assert(r_th.code == 0 && find_bytes(r_th.out[..], "goose tla") >= 0);

    pass("3_cpp_cli_dx_hooks_help_routing_dev_query_and_sdlc");
}

// ============================================================================
// 4. Wave 2: `-4 stdlib/` Diet (`pgwire` blessed pkg, `gfork_kv` ckpt, `parquet`,
//    `GftblSlab` shared reader, `tar_util`, & `prof::metal_caps()` dedup)
// ============================================================================
fn test_4_wave2_stdlib_diet_and_shared_helpers() {
    // 4a. Verify all 4 retired `stdlib/` files are gone and `pgwire` resolves from `packages/gfork_bridge/`!
    assert(!file_exists("stdlib/pgwire.goose"));
    assert(!file_exists("stdlib/parquet_par.goose"));
    assert(!file_exists("stdlib/fs_par.goose"));
    assert(!file_exists("stdlib/gfork_ckpt.goose"));
    assert(file_exists("packages/gfork_bridge/pgwire.goose"));
    assert(!file_exists("docs/design/stage48c_synergy_handoff.md"));
    assert(!file_exists("docs/design/addressed_queues_check.sh"));
    assert(!file_exists("scripts/upstream_watch.goose"));
    var pg_c = pgwire::PgConn {};
    assert(!pg_c.open);

    // 4b. `gfork_kv::kv_ckpt_put_at` / `kv_ckpt_get_at` (superseding `stdlib/gfork_ckpt.goose`)
    let ck_dir = ".work/p53a_ckpt";
    let _ = fs::make_dirs(ck_dir);
    let ck_file = str(ck_dir, "/w2.gforkkv");
    if file_exists(ck_file[..]) { let _ = delete_file(ck_file[..]); }
    var got: u8[>..] = [];
    // Missing file returns (found=false, ok=true).
    let fm, okm = gfork_kv::kv_ckpt_get_at(ck_dir, "w2", "k_big", got);
    assert(okm && !fm && got.len == 0);
    var big: u8[>..] = [];
    for i in 0..10240 { big.push(((i * 29 + 5) & 255) as! u8); }
    assert(gfork_kv::kv_ckpt_put_at(ck_dir, "w2", "k_big", big[..]));
    let f1, ok1 = gfork_kv::kv_ckpt_get_at(ck_dir, "w2", "k_big", got);
    assert(ok1 && f1 && got[..] == big[..]);
    // Corrupt checkpoint image MUST fail closed (ok=false)!
    var raw_ck: u8[>..] = [];
    assert(read_file(ck_file[..], raw_ck) && raw_ck.len > 64);
    raw_ck[0] ^= 255;
    assert(write_file(ck_file[..], raw_ck[..]));
    let fc, okc = gfork_kv::kv_ckpt_get_at(ck_dir, "w2", "k_big", got);
    assert(!okc && !fc);
    let _ = delete_file(ck_file[..]);
    let _ = delete_dir(ck_dir);

    // 4c. `parquet::decode_u32_col_chunks` + `filter_groupby_u32_chunks` (superseding `parquet_par.goose`)
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "x", gfork_columns::ColType.U32, false);
    var exp_s: u64[4] = [0; 4];
    var exp_c: i64[4] = [0; 4];
    for rg in 0..2 {
        var col: u32[>..] = [];
        for j in 0..64 {
            let v = ((rg * 64 + j) * 3 + 1) as! u32;
            col.push(v);
            if v > 50 {
                let g = (v % 4) as i64;
                exp_s[g] += v;
                exp_c[g] += 1;
            }
        }
        gfork_columns::push_rg_header(tbl, col.len);
        gfork_columns::append_u32_chunk(tbl, col[..]);
    }
    let pqb = parquet::write_table(tbl, true);
    var meta = parquet::ParquetFileMeta {};
    assert(parquet::parse_footer_meta(pqb[..], meta));
    let kept: i64[2] = [0, 1];
    var co: i64[2] = [0; 2];
    var cl: i64[2] = [0; 2];
    let ro: i64[2] = [0, 64];
    for rg in 0..2 {
        let cm = meta.cols[meta.rgs[rg].col_start];
        co[rg] = if cm.has_dict_off { cm.dict_page_off } else { cm.data_page_off };
        cl[rg] = cm.total_comp_size;
    }
    var dec: u32[128] = [0; 128];
    assert(parquet::decode_u32_col_chunks(pqb[..], meta, 0, kept[..], co[..], cl[..], ro[..], dec[..]));
    assert(dec[0] == 1 && dec[127] == 127 * 3 + 1);
    // Negative cases: overlapping `out_row_offs`, bad `rgi`, and clean-on-error `filter_groupby_u32_chunks`!
    let bad_ro: i64[2] = [0, 32];
    assert(!parquet::decode_u32_col_chunks(pqb[..], meta, 0, kept[..], co[..], cl[..], bad_ro[..], dec[..]));
    let bad_kept: i64[2] = [0, 99];
    assert(!parquet::decode_u32_col_chunks(pqb[..], meta, 0, bad_kept[..], co[..], cl[..], ro[..], dec[..]));
    var ps: u64[>..] = [];
    var pc: i64[>..] = [];
    assert(parquet::filter_groupby_u32_chunks(pqb[..], meta, 0, kept[..], co[..], cl[..], 50, 4, ps, pc));
    for g in 0..4 { assert(ps[g] == exp_s[g] && pc[g] == exp_c[g]); }
    // Corrupt 2nd chunk after 1st chunk succeeds -> MUST fail closed & leave `ps`/`pc` empty!
    var pq_corrupt: u8[>..] = [];
    pq_corrupt.append(pqb[..]);
    for j in 0..cl[1] { pq_corrupt[co[1] + j] = 255; }
    assert(!parquet::filter_groupby_u32_chunks(pq_corrupt[..], meta, 0, kept[..], co[..], cl[..], 50, 4, ps, pc));
    assert(ps.len == 0 && pc.len == 0);

    // 4d. Shared `comptime::gftbl_parse_slab` roundtrip + fail-closed edge cases!
    var pay: u8[>..] = [];
    binary::write_u32le(pay, 5); // pool_len = 5 ("hello")
    pay.append("hello");
    binary::write_u32le(pay, 1); // ntab = 1
    pay.push(7);                 // DT_FN
    binary::write_u32le(pay, 16); // 2 i64 words = 16 B
    binary::write_u64le(pay, 0);  // str off
    binary::write_u64le(pay, 5);  // str len
    let dig = blake3::hash(pay[..]);
    var slab: u8[>..] = [];
    slab.append("GFTBLv1\0");
    for k in 0..32 { slab.push(dig[k]); }
    slab.append(pay[..]);
    var poff: i64 = 0;
    var plen: i64 = 0;
    var tabs: GftblTable[>..] = [];
    assert(gftbl_parse_slab(slab[..], dig, poff, plen, tabs) && tabs.len == 1 && tabs[0].id == 7);
    let pool = slab[poff..poff + plen];
    let tab0 = slab[tabs[0].off..tabs[0].off + tabs[0].len];
    assert(gftbl_str(pool, tab0, 0) == "hello");
    // Fail-closed negative checks: bad magic, truncated (<48 B), tampered digest, trailing byte w/ valid digest, non-8B blen, ntab>32!
    assert(!gftbl_parse_slab(slab[0..40], dig, poff, plen, tabs));
    var bad_mag: u8[>..] = []; bad_mag.append(slab[..]); bad_mag[0] = 'X';
    assert(!gftbl_parse_slab(bad_mag[..], dig, poff, plen, tabs));
    var tam: u8[>..] = []; tam.append(slab[..]); tam[tam.len - 1] ^= 1;
    let tam_dig = blake3::hash(tam[40..]);
    assert(!gftbl_parse_slab(tam[..], tam_dig, poff, plen, tabs));
    // Trailing garbage with valid digest MUST fail closed!
    var trail_pay: u8[>..] = []; trail_pay.append(pay[..]); trail_pay.push(0);
    let td = blake3::hash(trail_pay[..]);
    var trail_slab: u8[>..] = []; trail_slab.append("GFTBLv1\0");
    for k in 0..32 { trail_slab.push(td[k]); }
    trail_slab.append(trail_pay[..]);
    assert(!gftbl_parse_slab(trail_slab[..], td, poff, plen, tabs));
    // Non-8B-aligned table blen & ntab > 32 with valid digest MUST fail closed!
    var mis_pay: u8[>..] = [];
    binary::write_u32le(mis_pay, 0); binary::write_u32le(mis_pay, 1); mis_pay.push(7);
    binary::write_u32le(mis_pay, 7); for _ in 0..7 { mis_pay.push(0); }
    let md = blake3::hash(mis_pay[..]);
    var mis_slab: u8[>..] = []; mis_slab.append("GFTBLv1\0");
    for k in 0..32 { mis_slab.push(md[k]); }
    mis_slab.append(mis_pay[..]);
    assert(!gftbl_parse_slab(mis_slab[..], md, poff, plen, tabs));
    var nt_pay: u8[>..] = [];
    binary::write_u32le(nt_pay, 0); binary::write_u32le(nt_pay, 33);
    let ntd = blake3::hash(nt_pay[..]);
    var nt_slab: u8[>..] = []; nt_slab.append("GFTBLv1\0");
    for k in 0..32 { nt_slab.push(ntd[k]); }
    nt_slab.append(nt_pay[..]);
    assert(!gftbl_parse_slab(nt_slab[..], ntd, poff, plen, tabs));

    // 4e. Shared `prof::metal_caps()` presence flags (`METAL_FLAG_*`), fallback `default_bytes`, & fail-closed Zen PEXT!
    let mp_missing = ".work/p53a_missing_metal.json";
    if file_exists(mp_missing) { let _ = delete_file(mp_missing); }
    let mc_miss = prof::metal_caps(mp_missing);
    assert(mc_miss.flags == 0);
    // Missing profile MUST honor caller's `default_bytes` (65536 != 32768)!
    assert(gfork_opt::load_local_metal_l1_bytes(65536, mp_missing) == 65536);
    // Populated profile without `pext_cyc` sets L1D but NOT `METAL_FLAG_PEXT` (fail-closed PEXT!).
    let mp_tmp = ".work/p53a_metal_tmp.json";
    assert(write_file(mp_tmp, "{\"l1_kib\":48,\"vendor\":\"GenuineIntel\"}"));
    let mc_no_pext = prof::metal_caps(mp_tmp);
    assert((mc_no_pext.flags & prof::METAL_FLAG_LOADED) != 0);
    assert((mc_no_pext.flags & prof::METAL_FLAG_L1D) != 0);
    assert((mc_no_pext.flags & prof::METAL_FLAG_PEXT) == 0);
    assert(mc_no_pext.is_intel == 1);
    assert(gfork_opt::load_local_metal_l1_bytes(65536, mp_tmp) == 49152);
    // Populated profile with Zen 2 slow `pext_cyc: 106.7` sets `METAL_FLAG_PEXT` and reports >10.0.
    assert(write_file(mp_tmp, "{\"l1d_kb\":32,\"pext_cyc\":106.7}"));
    let mc_zen = prof::metal_caps(mp_tmp);
    assert((mc_zen.flags & prof::METAL_FLAG_PEXT) != 0 && mc_zen.pext_cyc > 10.0);
    let _ = delete_file(mp_tmp);

    var exe: u8[>..] = [];
    assert(env("GOOSE_BIN", exe) && exe.len > 0);
    let exe_s: const u8[:] = exe[..];
    let tools_chk: (const u8[:])[5] = [
        "tools/sympathy.goose", "tools/conformance_scan.goose",
        "tools/upgrade_check.goose", "tools/tune.goose", "build.goose",
    ];
    for tf in tools_chk {
        let rc = proc::run([exe_s, "check", tf]);
        assert(rc.code == 0);
    }

    pass("4_wave2_stdlib_diet_pgwire_ckpt_parquet_gftbl_and_metal_caps");
}

// ============================================================================
// 5. Wave 3a: `zstd::ZstdDict` Precomputed `init_htab`, Epoch `KeyedDeltaRing`
//    (`>=3x` wire cut + catch-up), Per-Slot Z-Set Coalescing + Tenant DRR Router,
//    & `gfork_views` (`window_ms+group_by`, `allowed_lateness_ms`, `Codec!=Plain`, Cold Rebuild)
// ============================================================================
fn test_5_wave3_zstd_dict_delta_ring_zset_and_views() {
    // 5a. `ZstdDict.init_htab` precomputation parity + speedup + Epoch `KeyedDeltaRing` (`K=64`) wire cut!
    var raw_dict: u8[>..] = [];
    for i in 0..256 {
        format(raw_dict, "event: ticker\ndata: {\"sym\":\"GFORK\",\"px\":", 10000 + i, ",\"vol\":", i * 7, "}\n\n");
    }
    var dict = zstd::ZstdDict { .. };
    assert(zstd::zstd_dict_load(raw_dict[..], dict) && dict.init_htab_ready && dict.dict_take > 0);
    var ws = zstd::ZstdWorkspace { .. };
    var comp: u8[>..] = [];
    var dec: u8[>..] = [];
    let tick0 = "event: ticker\ndata: {\"sym\":\"GFORK\",\"px\":10042,\"vol\":294}\n\n";
    zstd::compress_with_dict_ws(ws, tick0, dict, comp);
    assert(zstd::decompress_with_dict(comp[..], dict, dec) && dec[..] == tick0);
    // Warm speedup check: 32 frames with precomputed `init_htab` vs 32 frames with uncached dict (`init_htab_ready=false`).
    var slow_dict = zstd::ZstdDict { .. };
    slow_dict.content.append(raw_dict[..]);
    let t0 = clock_ns();
    for k in 0..32 {
        comp.clear();
        zstd::compress_with_dict_ws(ws, tick0, dict, comp);
    }
    let dt_fast = max(1, clock_ns() - t0);
    var slow_ws = zstd::ZstdWorkspace { .. };
    let t1 = clock_ns();
    for k in 0..32 {
        comp.clear();
        zstd::compress_with_dict_ws(slow_ws, tick0, slow_dict, comp);
    }
    let dt_slow = max(1, clock_ns() - t1);
    assert(dt_slow > dt_fast * 3); // Precomputed `init_htab` + cached `dict_win` eliminates per-frame 64K dict hashing!

    // Epoch `KeyedDeltaRing` (`K=64`): `>= 3x` tighter wire than independent per-frame compression + bit-exact decompression!
    var ring = sse::KeyedDeltaRing {};
    sse::delta_ring_init(ring, 64);
    var indep_wire: i64 = 0;
    var full_stream: u8[>..] = [];
    var expected_raw: u8[>..] = [];
    var tw: u8[>..] = [];
    for k in 0..64 {
        let ev = str("id: ", k + 1, "\nevent: quote\ndata: {\"sym\":\"GFORK\",\"px\":", 10000 + (k & 3), ",\"bid\":9999,\"ask\":10001,\"venue\":\"XNAS\"}\n\n");
        expected_raw.append(ev[..]);
        sse::delta_ring_push(ring, (k + 1) as! u64, ev[..], tw);
        full_stream.append(tw[..]);
        comp.clear();
        zstd::compress_with(ws, ev[..], comp);
        indep_wire += comp.len;
    }
    assert(ring.tick_in_epoch == 64 && ring.last_lsn == 64);
    // Epoch streaming Zstd MUST be >= 3x tighter than independent per-frame Zstd!
    assert(indep_wire >= ring.wire_bytes * 3);
    // Late joiner catchup produces a valid Zstd stream covering all 64 ticks!
    var cu_wire: u8[>..] = [];
    var cu_lsn: u64 = 0;
    assert(sse::delta_ring_catchup(ring, 0, cu_wire, cu_lsn) && cu_lsn == 64);
    var cu_end = copy(cu_wire);
    var finish_copy = copy(ring.zst);
    zstd::zstd_stream_finish(finish_copy, cu_end);
    dec.clear();
    assert(zstd::decompress(cu_end[..], dec) && dec[..] == expected_raw[..]);
    // Epoch rotation at tick 65 (`epochs_rotated == 1`) + mid-epoch fresh-stream catchup MUST emit epoch prefix!
    sse::delta_ring_push(ring, 65, "id: 65\nevent: quote\ndata: {\"px\":10099}\n\n", tw);
    assert(ring.epochs_rotated == 1 && ring.tick_in_epoch == 1 && ring.first_lsn == 65);
    assert(sse::delta_ring_catchup(ring, 65, cu_wire, cu_lsn, true) && cu_wire.len > 0); // fresh stream mid-epoch!
    assert(sse::delta_ring_catchup(ring, 65, cu_wire, cu_lsn, false) && cu_wire.len == 0); // already-synced stream!

    // `flow::sse_catchup_and_subscribe_wal` + `flow::sse_catchup_and_subscribe_ring` (including truncation fail-closed!)
    var s_st = sim::Sim {};
    sim::init_seed(s_st, 9, 10000);
    var st_dev = storage_sim::SimBlockDev {};
    var st_core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(st_core, st_dev, s_st, gfork_core::CoreConfig { wal_zone_bytes: 65536, disk_cap_bytes: 4194304, .. }));
    var st_obj = gfork_core::ContentStore {};
    var part = gfork_stream::StreamPartition {};
    gfork_stream::partition_init(part, "ticks");
    for k in 1..6 {
        let pmsg = str("ev", k);
        let _, ok_p, _ = gfork_stream::produce_wal(part, st_core, st_dev, s_st, 0, 0, pmsg[..]);
        assert(ok_p);
    }
    var sh_s = sse::SharedStream {};
    var rep_sse: u8[>..] = [];
    let sl_w, rep_n, _ = flow::sse_catchup_and_subscribe_wal(part, st_core, st_dev, s_st, st_obj, sh_s, "identity", 0, 16, rep_sse);
    assert(sl_w >= 0 && rep_n == 5 && find_bytes(rep_sse[..], "data: ev5") >= 0);
    // Ring handoff: `ring2.first_lsn == 6` bridges cleanly after WAL offsets 1..5, and fails closed if `max_replay == 2` truncates!
    var ring2 = sse::KeyedDeltaRing {};
    sse::delta_ring_init(ring2, 8);
    sse::delta_ring_push(ring2, 6, "id: 6\ndata: live6\n\n", tw);
    var rwire: u8[>..] = [];
    let ok_trunc, _, _ = flow::sse_catchup_and_subscribe_ring(part, st_core, st_dev, s_st, st_obj, ring2, 0, 2, rwire);
    assert(!ok_trunc); // Truncated WAL catchup MUST fail closed!
    let ok_bridge, n_br, hl_br = flow::sse_catchup_and_subscribe_ring(part, st_core, st_dev, s_st, st_obj, ring2, 0, 16, rwire);
    assert(ok_bridge && n_br == 5 && hl_br == 6 && rwire.len > 0);

    // 5b. Per-slot `CreditWindow` + Z-Set additive coalescing (`0` healthy starved, `0` evictions!) + Tenant DRR isolation!
    var hub = sse::ZSetSubHub {};
    let fast_s = sse::zset_hub_subscribe(hub, 4, 0);
    let slow_s = sse::zset_hub_subscribe(hub, 2, 0);
    var batch: sse::ZSetDelta[>..] = [];
    // Publish 10 updates to key 7; ack fast_s every tick, NEVER ack slow_s during burst!
    for i in 1..11 {
        let _ = sse::zset_hub_publish(hub, 7, 1, 10, i as! u64);
        let got_f = sse::zset_hub_ack_and_flush(hub, fast_s, 1, batch);
        assert(got_f == 1 && batch[0].key == 7 && batch[0].d_sum == 10);
    }
    assert(hub.evictions == 0);
    assert(hub.subs[fast_s].delivered == 10);
    // Slow subscriber received first 2 immediately + coalesced remaining 8 into ONE Z-set delta `(d_cnt=8, d_sum=80)`!
    assert(sse::zset_hub_pending_count(hub, slow_s) == 1 && hub.pending[0].slot == slow_s && hub.pending[0].d_cnt == 8 && hub.pending[0].d_sum == 80);
    // Zero-weight cancellation: retracting (-8, -80) cancels pending entry cleanly to 0!
    let _ = sse::zset_hub_publish(hub, 7, -8, -80, 11);
    assert(sse::zset_hub_pending_count(hub, slow_s) == 0);
    // Private `#policy(read="owner")` Tenant DRR Router: tenant 101 NEVER sees tenant 202 events; cross-tenant denied!
    var trt = sse::TenantPushRouter {};
    sse::tenant_router_init(trt, 4096);
    assert(sse::tenant_router_subscribe(trt, 0, 8) == -1); // tenant 0 rejected fail-closed!
    let t1_s = sse::tenant_router_subscribe(trt, 101, 8);
    let t2_s = sse::tenant_router_subscribe(trt, 202, 8);
    assert(sse::tenant_router_publish(trt, 101, 202, false, 1, 1, 50, 1) == -1); // cross-tenant viewer denied!
    assert(sse::tenant_router_publish(trt, 101, 101, false, 1, 1, 50, 1) == 1);
    assert(sse::tenant_router_ack_and_flush(trt, t1_s, 1, batch) == 1 && batch[0].d_sum == 50);
    assert(sse::tenant_router_ack_and_flush(trt, t2_s, 1, batch) == 0); // tenant 202 got 0 bytes!

    // 5c. `gfork_views`: `window_ms+group_by`, `allowed_lateness_ms` Z-set retractions, `Codec!=Plain`, Cold rebuild!
    var wg = gfork_views::WindowGroupState {};
    gfork_views::window_group_init(wg, 1000, 500);
    var vd: gfork_views::ViewDelta[>..] = [];
    assert(gfork_views::window_group_apply_delta(wg, 1200, 42, 1, 100, 1, vd));
    assert(vd.len == 1 && !vd[0].is_retraction);
    let _ = gfork_views::window_group_advance_watermark(wg, 2000);
    // ts=1600 is `< watermark(2000)` but `>= watermark - allowed_lateness(1500)` -> accepted as Z-set retraction!
    assert(gfork_views::window_group_apply_delta(wg, 1600, 42, 1, 25, 2, vd));
    assert(wg.late_retractions == 1 && vd.len == 2 && vd[1].is_retraction);
    let gc, gs = gfork_views::window_group_get(wg, 1, 42);
    assert(gc == 2 && gs == 125);
    // ts=1400 is `< 1500` -> hard dropped!
    assert(!gfork_views::window_group_apply_delta(wg, 1400, 42, 1, 99, 3, vd) && wg.late_dropped == 1);
    // Advancing watermark to 3000 evicts bucket 1 (`(3000 - 500)/1000 == 2 > 1`)!
    assert(gfork_views::window_group_advance_watermark(wg, 3000) == 1);
    let gc2, _ = gfork_views::window_group_get(wg, 1, 42);
    assert(gc2 == 0);

    // Columnar `Codec.Dict` + `Codec.Alp` DBSP group fold + `col_group_apply_rg` (`Plain`+`Alp`)!
    var ctbl = gfork_columns::Table {};
    gfork_columns::table_add_col(ctbl, "dept", gfork_columns::ColType.Str, false);
    gfork_columns::table_add_col(ctbl, "amt", gfork_columns::ColType.F64, false);
    gfork_columns::table_add_col(ctbl, "gid", gfork_columns::ColType.I64, false);
    gfork_columns::push_rg_header(ctbl, 4);
    let depts: (const u8[:])[4] = ["eng", "ops", "eng", "ops"];
    gfork_columns::append_str_chunk(ctbl, depts[..]);
    let amts: f64[4] = [10.0, 20.0, 30.0, 40.0];
    assert(gfork_columns::append_f64_chunk_alp(ctbl, amts[..]));
    let gids: i64[4] = [1, 2, 1, 2];
    gfork_columns::append_i64_chunk(ctbl, gids[..]);
    var sgv = gfork_views::StrGroupViewState {};
    assert(gfork_views::col_str_group_apply_rg(sgv, ctbl, 0, 0, 1, 1, 1));
    assert(gfork_views::str_group_get_sum(sgv, "eng") == 40 && gfork_views::str_group_get_sum(sgv, "ops") == 60);
    var igv = gfork_views::GroupViewState {};
    assert(gfork_views::col_group_apply_rg(igv, ctbl, 0, 2, 1, 1, 1));
    assert(gfork_views::group_get_sum(igv, 1) == 40 && gfork_views::group_get_sum(igv, 2) == 60);
    // Declarative `#view(window_ms + group_by + allowed_lateness_ms)` generated state & helpers!
    var wgv = WinGrpSumViewState {};
    assert(WinGrpSumView_on_insert(wgv, 1200, 7, 50, 1));
    let _ = WinGrpSumView_advance_watermark(wgv, 2000);
    assert(WinGrpSumView_on_insert(wgv, 1600, 7, 25, 2)); // within 500ms allowed_lateness_ms!
    assert(WinGrpSumView_get(wgv, 1, 7) == 75);
    assert(!WinGrpSumView_on_insert(wgv, 1400, 7, 99, 3)); // past allowed_lateness_ms!

    // Cold-tier `view_rebuild_from_core_cold` across flushed Cold `O_DIRECT` segments + Hot!
    var s = sim::Sim {};
    sim::init_seed(s, 3, 10000);
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, gfork_core::CoreConfig { wal_zone_bytes: 65536, disk_cap_bytes: 4194304, .. }));
    assert(gfork_core::enqueue_put(core, 0, 1, "k1", "10", 0));
    assert(gfork_core::enqueue_put(core, 0, 1, "k2", "20", 0));
    assert(gfork_core::commit_batch(core, dev, s).ok);
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s)); // Flushes k1, k2 into Cold segment!
    assert(gfork_core::enqueue_put(core, 0, 1, "k2", "25", 0)); // Overwrite k2 in Hot!
    assert(gfork_core::enqueue_del(core, 0, 1, "k1", 0));       // Delete k1 in Hot!
    assert(gfork_core::enqueue_put(core, 0, 1, "k3", "30", 0)); // New k3 in Hot!
    assert(gfork_core::commit_batch(core, dev, s).ok);
    var rb_sum: i64 = 0;
    let rb_cnt, rb_ok = gfork_views::view_rebuild_from_core_cold(core, dev, s, 1) { _k, v, _lsn =>
        let iv, ok_i = parse_int(v);
        if ok_i { rb_sum += iv; }
    };
    assert(rb_ok && rb_cnt == 2 && rb_sum == 55); // k1 deleted, k2=25 (overrode cold 20), k3=30!

    pass("5_wave3_zstd_dict_delta_ring_zset_tenant_drr_and_views");
}

// ============================================================================
// 6. Wave 3b: `web_rt` Reactive Seams (Idle-Sweep Exemption, H2 Headers,
//    `open_live_sse`, Masked WS Decode, `206 Range`/`304`, Multipart Blobs,
//    Async RYW Park/Resume, `DB_GFORK` Writer Actor) & Pack 2 `demo6` E2E
// ============================================================================
fn test_6_wave3_web_rt_reactive_and_pack2_doc_graph() {
    // 6a. `should_evict_conn` exempts `CONN_SSE`/`CONN_WS` while still evicting idle `CONN_HTTP`!
    let sl_http = web_rt::ConnSlot { fd: 1, seen_data: true, last_rx_sec: 1, conn_mode: web_rt::CONN_HTTP, .. };
    let sl_sse  = web_rt::ConnSlot { fd: 2, seen_data: true, last_rx_sec: 1, conn_mode: web_rt::CONN_SSE, .. };
    let sl_ws   = web_rt::ConnSlot { fd: 3, seen_data: true, last_rx_sec: 1, conn_mode: web_rt::CONN_WS, .. };
    assert(web_rt::should_evict_conn(sl_http, 0, 100, 10, 60));
    assert(!web_rt::should_evict_conn(sl_sse, 0, 100, 10, 60));
    assert(!web_rt::should_evict_conn(sl_ws, 0, 100, 10, 60));

    // 6b. HTTP/2 preserves `X-Gfork-LSN` & `Last-Event-ID` via `hpack_decode_req` + `web_rt::req_header`!
    var hblk: u8[>..] = [];
    http::hpack_encode_request(hblk, "GET", "/live");
    http::hpack_encode_int(hblk, 0, 4, 0); http::hpack_encode_str(hblk, "x-gfork-lsn"); http::hpack_encode_str(hblk, "777");
    http::hpack_encode_int(hblk, 0, 4, 0); http::hpack_encode_str(hblk, "last-event-id"); http::hpack_encode_str(hblk, "42");
    var ht = http::HpackTable { .. };
    var wctx = web_rt::Ctx { is_h2: true, .. };
    assert(http::hpack_decode_req(ht, hblk[..], wctx.h2_req));
    assert(web_rt::req_header(wctx, "X-Gfork-LSN") == "777");
    assert(web_rt::req_header(wctx, "Last-Event-ID") == "42");
    assert(web_rt::req_gfork_lsn(wctx) == 777); // H2 `X-Gfork-LSN` parsed cleanly!
    __verify_web_worker_instantiations(false);

    // 6c. `open_live_sse` keeps stream open (`CONN_SSE`, NO `0\r\n\r\n` terminator)!
    var sctx = web_rt::Ctx { is_h2: false, gfork_lsn: 99, .. };
    var sw: u8[>..] = [];
    web_rt::open_live_sse(sctx, http::open_response(1), sw, http::ENC_ZSTD, "id: 99\ndata: hi\n\n");
    assert(sctx.upgrade_mode == web_rt::CONN_SSE);
    assert(find_bytes(sw[..], "X-Gfork-LSN: 99") >= 0 && find_bytes(sw[..], "0\r\n\r\n") < 0);

    // 6d. RFC 6455 §5.1 inbound masked WS decode (rejects unmasked `-1`, unmasks masked, auto-PONG on PING, CLOSE=-2)!
    var unmasked: u8[>..] = [];
    ws::write_frame(unmasked, ws::OP_TEXT, "hello", true, false);
    var op_out: u8 = 0; var pay_out: u8[>..] = []; var rply: u8[>..] = [];
    assert(web_rt::ws_decode_inbound(unmasked[..], op_out, pay_out, rply) == -1);
    var masked_f: u8[>..] = [];
    let mk: u8[4] = [0x37, 0xFA, 0x21, 0x3D];
    ws::write_frame(masked_f, ws::OP_TEXT, "gfork-ws-payload-0123456789abcdef-avx2!", true, true, mk);
    let used_m = web_rt::ws_decode_inbound(masked_f[..], op_out, pay_out, rply);
    assert(used_m == masked_f.len && op_out == ws::OP_TEXT && pay_out[..] == "gfork-ws-payload-0123456789abcdef-avx2!");
    var ping_f: u8[>..] = [];
    ws::write_frame(ping_f, ws::OP_PING, "hi", true, true, mk);
    rply.clear();
    assert(web_rt::ws_decode_inbound(ping_f[..], op_out, pay_out, rply) == ping_f.len);
    let pf, pused = ws::parse_frame(rply[..]);
    assert(pused == rply.len && pf.opcode == ws::OP_PONG && rply[pf.pay_off..pf.pay_off + pf.pay_len] == "hi");
    // Fragmented frame (`!fin`) & 1-byte `OP_CLOSE` rejected fail-closed (`-1`); valid `OP_CLOSE` returns `-2` + close reply!
    var frag_f: u8[>..] = [];
    ws::write_frame(frag_f, ws::OP_TEXT, "part", false, true, mk);
    assert(web_rt::ws_decode_inbound(frag_f[..], op_out, pay_out, rply) == -1);
    var bad_cl: u8[>..] = [];
    ws::write_frame(bad_cl, ws::OP_CLOSE, "x", true, true, mk);
    assert(web_rt::ws_decode_inbound(bad_cl[..], op_out, pay_out, rply) == -1);
    var ok_cl: u8[>..] = [];
    let cl2: u8[2] = [0x03, 0xE8]; // status 1000
    ws::write_frame(ok_cl, ws::OP_CLOSE, cl2[..], true, true, mk);
    rply.clear();
    assert(web_rt::ws_decode_inbound(ok_cl[..], op_out, pay_out, rply) == -2 && rply.len >= 2);

    // 6e. HTTP `206 Range` / `ETag` `304` / `416` + Multipart `/blobs/uploads` (>256 KiB)!
    let r_st, r_en, r_ok = web_rt::parse_http_range("bytes=10-19", 100);
    assert(r_ok && r_st == 10 && r_en == 19);
    let s_st, s_en, s_ok = web_rt::parse_http_range("bytes=-15", 100);
    assert(s_ok && s_st == 85 && s_en == 99);
    let _, _, b_ok = web_rt::parse_http_range("bytes=200-300", 100);
    assert(!b_ok);
    // Exercise `send_range_or_etag` directly for 304, 206, and 416!
    let rbody = "0123456789abcdefghij";
    var rctx = web_rt::Ctx { is_h2: false, keep_alive: true, .. };
    var rw: u8[>..] = [];
    rctx.rbuf.append("GET /b HTTP/1.1\r\nIf-None-Match: \"v1\"\r\n\r\n");
    web_rt::send_range_or_etag(rctx, http::open_response(1), rw, "application/octet-stream", "\"v1\"", rbody);
    assert(find_bytes(rw[..], "304 Not Modified") >= 0);
    rctx.rbuf.clear(); rw.clear();
    rctx.rbuf.append("GET /b HTTP/1.1\r\nRange: bytes=2-5\r\n\r\n");
    web_rt::send_range_or_etag(rctx, http::open_response(1), rw, "application/octet-stream", "\"v1\"", rbody);
    assert(find_bytes(rw[..], "206 Partial Content") >= 0 && find_bytes(rw[..], "Content-Range: bytes 2-5/20") >= 0 && ends_with(rw[..], "2345"));
    rctx.rbuf.clear(); rw.clear();
    rctx.rbuf.append("GET /b HTTP/1.1\r\nRange: bytes=50-60\r\n\r\n");
    web_rt::send_range_or_etag(rctx, http::open_response(1), rw, "application/octet-stream", "\"v1\"", rbody);
    assert(find_bytes(rw[..], "416 Range Not Satisfiable") >= 0);
    var bsess = web_rt::blob_upload_begin(1);
    var chunk128: u8[>..] = [];
    chunk128.resize(131072, 65); // 128 KiB
    assert(web_rt::blob_upload_part(bsess, 0, chunk128[..]));
    assert(web_rt::blob_upload_part(bsess, 1, chunk128[..]));
    assert(web_rt::blob_upload_part(bsess, 2, chunk128[0..40960])); // 296 KiB total (> 256 KiB TxBuf cap!)
    assert(!web_rt::blob_upload_part(bsess, 5, chunk128[0..16])); // out-of-order part rejected!
    var etag: u8[>..] = [];
    assert(web_rt::blob_upload_commit(bsess, etag) && bsess.data.len == 303104 && etag.len > 4);

    // 6f. Async RYW `min_lsn` park-resume + oversized-key reject + live `DB_GFORK` writer actor!
    var rep = web_rt::GforkReadReplica {};
    var parked: web_rt::GforkPendingRead[>..] = [];
    var rval: u8[>..] = [];
    let _, fresh0, pk0 = web_rt::gfork_try_read_or_park(rep, parked, 0, 1, true, false, 0, 1, "k", 5, rval);
    assert(!fresh0 && pk0 && parked.len == 1 && parked[0].min_lsn == 5);
    var big_k: u8[>..] = []; big_k.resize(200, 65);
    let _, fresh_big, pk_big = web_rt::gfork_try_read_or_park(rep, parked, 0, 1, true, false, 0, 1, big_k[..], 5, rval);
    assert(!fresh_big && !pk_big && parked.len == 1); // Oversized key rejected cleanly (never hangs!)
    let wdir = ".work/p53a_gw";
    let _ = fs::make_dirs(wdir);
    let wdb = str(wdir, "/gw.gforkkv");
    if file_exists(wdb[..]) { let _ = delete_file(wdb[..]); }
    let wtid = web_rt::start_gfork_writer(wdb[..]);
    assert(mput(wtid, web_rt::GforkWriterSub { worker_tid: -1, wake_ring: -1 }));
    var wreq = web_rt::GforkWriteReq { reply_tid: -1, tag: 42, op: gfork_core::OP_PUT, table_id: 1, k_len: 2, v_len: 3 };
    wreq.key[0] = 'k'; wreq.key[1] = '1'; wreq.val[0] = 'o'; wreq.val[1] = 'k'; wreq.val[2] = '!';
    assert(mput(wtid, wreq));
    let wack = mget<web_rt::GforkWriteAck>();
    assert(wack.ok && wack.tag == 42 && wack.lsn >= 1);
    let _ = web_rt::gfork_replica_drain(rep, 8);
    let f_rep, fresh_rep = web_rt::gfork_replica_get_ryw(rep, 1, "k1", wack.lsn, rval);
    assert(fresh_rep && f_rep && rval[..] == "ok!");
    web_rt::stop_gfork_writer(wtid);
    let _ = delete_file(wdb[..]);
    let _ = delete_dir(wdir);

    // 6g. Pack 2 (`GforkDocGraph`): build & execute `examples/demo6_doc_graph_search.goose` (O_DIRECT + TCP + 5x SIGKILL)!
    var exe: u8[>..] = [];
    assert(env("GOOSE_BIN", exe) && exe.len > 0);
    let exe_s: const u8[:] = exe[..];
    let _ = fs::make_dirs(".work");
    let demo6_bin = if TARGET_OS == "windows" { ".work/demo6_p53a.exe" } else { ".work/demo6_p53a" };
    let rb = proc::run([exe_s, "build", "examples/demo6_doc_graph_search.goose", "-o", demo6_bin]);
    assert(rb.code == 0);
    let rr = proc::run([demo6_bin]);
    let _ = delete_file(demo6_bin);
    assert(rr.code == 0 && find_bytes(rr.out[..], "demo6_doc_graph_search: PASS") >= 0);

    pass("6_wave3_web_rt_reactive_and_pack2_doc_graph_5x_sigkill");
}

struct DelayReq {
    val:      i64 = 0,
    delay_ms: i64 = 0,
    stop:     bool = false,
}
struct DelayResp {
    out: i64 = 0,
}
thread_fn delay_worker(inb: WorkerInbox<ReqEnvelope<DelayReq>>) {
    loop {
        let req, reply = worker_recv_req<DelayReq, DelayResp>(inb);
        if req.stop {
            let _ = worker_reply(reply, DelayResp { out: -1 });
            break;
        }
        if req.delay_ms > 0 { sleep_ms(req.delay_ms); }
        let _ = worker_reply(reply, DelayResp { out: req.val * 3 });
    }
}

struct LogSampleField {
    req_id: i64 = 0,
}

fn test_7_wave4a_c0_codec1_cap1_ossperf() {
    // 7a. C0 #1 (`trace_ir`): bounded flight-ring string pool never OOMs on dynamic strings.
    var tlog = trace_ir::TraceLog {};
    trace_ir::init_flight_ring(tlog, 32, 256, 16);
    for i in 0..40 {
        let lbl = str("dynamic_span_label_number_", i, "_payload");
        trace_ir::record(tlog, (i + 1) as! u64, (i + 1) as! u64, 1, (i + 1) as! u64,
                         trace_ir::EventKind.Call, "actorA", "peerB", lbl[..]);
    }
    assert(tlog.pool.len <= 256);
    assert(tlog.str_off.len <= 16);
    assert(tlog.pool_truncated > 0);
    assert(trace_ir::event_count(tlog) == 32);
    // Also verify `ring_str_cap` triggers independently when strings are short.
    var tlog2 = trace_ir::TraceLog {};
    trace_ir::init_flight_ring(tlog2, 32, 4096, 16);
    for i in 0..30 {
        let lbl = str("k", i);
        trace_ir::record(tlog2, (i + 1) as! u64, (i + 1) as! u64, 1, (i + 1) as! u64,
                         trace_ir::EventKind.Call, "a", "b", lbl[..]);
    }
    assert(tlog2.str_off.len == 16 && tlog2.pool_truncated > 0);

    // 7b. C0 #2 (`os`): `worker_call_timeout` + `req_id` correlation discards stale timed-out replies!
    let dw = spawn_worker<ReqEnvelope<DelayReq>>(delay_worker);
    let r_to, ok_to = worker_call_timeout<DelayReq, DelayResp>(dw, DelayReq { val: 7, delay_ms: 80, stop: false }, 10);
    assert(!ok_to && r_to.out == 0);
    // Sleep until slow reply arrives in our mailbox, then issue a fresh call; stale reply MUST be discarded!
    sleep_ms(110);
    let r_ok, ok_ok = worker_call_timeout<DelayReq, DelayResp>(dw, DelayReq { val: 14, delay_ms: 0, stop: false }, 500);
    assert(ok_ok && r_ok.out == 42);
    let r_stop, ok_stop = worker_call<DelayReq, DelayResp>(dw, DelayReq { val: 0, delay_ms: 0, stop: true });
    assert(ok_stop && r_stop.out == -1);
    worker_wait(dw);
    // `freeze_shared` clean success & failure paths (zero slab leak!).
    var pb_ok, p_ok = page_alloc<u8>(64);
    assert(p_ok);
    let sp_ok, f_ok = freeze_shared<u8>(pb_ok);
    assert(f_ok && shared_len(sp_ok) == 64);
    shared_release(sp_ok);
    var pb_bad, p_bad = page_alloc<u8>(0);
    assert(!p_bad);
    let sp_bad, f_bad = freeze_shared<u8>(pb_bad);
    assert(!f_bad && shared_len(sp_bad) == 0);
    shared_release(sp_bad);

    // 7c. C0 #3 (`sem_merge`): `proof_digest` commits to every merged `DeclUnit` & `MergeConflict` (not just counts!).
    let base_u: gfork_mem::DeclUnit[1] = [gfork_mem::DeclUnit { id: 10, sig_hash: 1, body_hash: 100 }];
    let ours_a: gfork_mem::DeclUnit[1] = [gfork_mem::DeclUnit { id: 10, sig_hash: 1, body_hash: 200 }];
    let ours_b: gfork_mem::DeclUnit[1] = [gfork_mem::DeclUnit { id: 10, sig_hash: 1, body_hash: 300 }];
    var mr_a = gfork_mem::SemMergeResult {};
    var mr_b = gfork_mem::SemMergeResult {};
    assert(gfork_mem::sem_merge_3way(base_u[..], ours_a[..], base_u[..], mr_a));
    assert(gfork_mem::sem_merge_3way(base_u[..], ours_b[..], base_u[..], mr_b));
    assert(mr_a.merged.len == mr_b.merged.len && mr_a.conflicts.len == mr_b.conflicts.len);
    assert(mr_a.proof_digest[..] != mr_b.proof_digest[..]);

    // 7d. C0 #4 (`s3_log` + `storage_sim`): 500/I/O error NEVER treated as EOF, and `S3Lease` fences zombie writers!
    var s3 = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(s3, 53);
    var l1 = s3_log::S3Lease {};
    assert(s3_log::s3log_acquire_lease(s3, "w4a", 1, 1000, 5000, l1));
    let i1, a1 = s3_log::s3log_append_fenced(s3, "w4a", l1, 1100, 1, 1, "entry1", 1);
    assert(a1 && i1 == 1);
    let i2, a2 = s3_log::s3log_append_fenced(s3, "w4a", l1, 1200, 1, 2, "entry2", 2);
    assert(a2 && i2 == 2);
    // Zombie writer with expired or superseded lease MUST be fenced out!
    let _, az_exp = s3_log::s3log_append_fenced(s3, "w4a", l1, 7000, 1, 3, "zombie_exp", 3);
    assert(!az_exp);
    var l2 = s3_log::S3Lease {};
    assert(s3_log::s3log_acquire_lease(s3, "w4a", 2, 7000, 5000, l2));
    assert(l2.epoch == l1.epoch + 1);
    let _, az_old = s3_log::s3log_append_fenced(s3, "w4a", l1, 1500, 1, 4, "zombie_old", 3);
    assert(!az_old);
    let i3, a3 = s3_log::s3log_append_fenced(s3, "w4a", l2, 7100, 2, 1, "entry3", 3);
    assert(a3 && i3 == 3);
    // Clean read hits `OBJ_404` -> returns `(3, true)`.
    var r_idx: u64[>..] = [];
    var r_cid: u64[>..] = [];
    var r_oid: u64[>..] = [];
    var r_off: i64[>..] = [];
    var r_len: i64[>..] = [];
    var r_slb: u8[>..]  = [];
    let cnt_ok, rok_ok = s3_log::s3log_read_from(s3, "w4a", 1, 16, r_idx, r_cid, r_oid, r_off, r_len, r_slb);
    assert(rok_ok && cnt_ok == 3);
    // Transient GET 500/I/O error (`inject_get_err_next`) MUST fail closed `(0, false)`, NOT `(0, true)`!
    s3.inject_get_err_next = true;
    let cnt_err, rok_err = s3_log::s3log_read_from(s3, "w4a", 1, 16, r_idx, r_cid, r_oid, r_off, r_len, r_slb);
    assert(!rok_err && cnt_err == 0);

    // 7e. `53A-CODEC1`: 64B/32B AVX2 UTF-8 validator & Schubfach JSON `f64` roundtrip!
    var u8_ok: u8[>..] = [];
    for _ in 0..80 { u8_ok.push('a'); } // 80B ASCII (>64B fast path)
    assert(valid_utf8(u8_ok[..]));
    // Cross-32B & cross-64B boundary 3B CJK (E4 B8 AD = U+4E2D) + 4B emoji (F0 9F 9A 80 = U+1F680).
    var u8_mix: u8[>..] = [];
    for _ in 0..30 { u8_mix.push('x'); }
    u8_mix.append([0xE4, 0xB8, 0xAD]); // spans bytes 30, 31, 32!
    for _ in 0..29 { u8_mix.push('y'); }
    u8_mix.append([0xF0, 0x9F, 0x9A, 0x80]); // spans bytes 62, 63, 64, 65!
    for _ in 0..35 { u8_mix.push('z'); }
    assert(valid_utf8(u8_mix[..]));
    // Invalid cases across AVX2 64B/32B boundaries:
    // (1) Stray continuation after 64B ASCII
    var bad1: u8[>..] = [];
    for _ in 0..64 { bad1.push('A'); }
    bad1.push(0x80);
    for _ in 0..10 { bad1.push('B'); }
    assert(!valid_utf8(bad1[..]));
    // (2) Truncated 3B sequence right at byte 63 of a 64B buffer (`prev_inc` check!)
    var bad2: u8[>..] = [];
    for _ in 0..63 { bad2.push('A'); }
    bad2.push(0xE4);
    assert(!valid_utf8(bad2[..]));
    // (3) Truncated 2B sequence at byte 31 followed by 64B pure ASCII (`err |= prev_inc` in 64B ASCII fast-path!)
    var bad3: u8[>..] = [];
    for _ in 0..31 { bad3.push('A'); }
    bad3.push(0xC2);
    for _ in 0..64 { bad3.push('B'); }
    assert(!valid_utf8(bad3[..]));
    // (4) UTF-16 surrogate U+D800 (`ED A0 80`) & >U+10FFFF (`F4 90 80 80`) & overlong (`C0 AF`)
    var bad4: u8[>..] = [];
    for _ in 0..32 { bad4.push('a'); }
    bad4.append([0xED, 0xA0, 0x80]);
    for _ in 0..32 { bad4.push('b'); }
    assert(!valid_utf8(bad4[..]));
    var bad5: u8[>..] = [];
    for _ in 0..32 { bad5.push('a'); }
    bad5.append([0xF4, 0x90, 0x80, 0x80]);
    assert(!valid_utf8(bad5[..]));
    var bad6: u8[>..] = [];
    for _ in 0..32 { bad6.push('a'); }
    bad6.append([0xC0, 0xAF]);
    assert(!valid_utf8(bad6[..]));

    // Schubfach JSON `f64` formatting + roundtrip parity across edge cases & wide exponents:
    var jbuf: u8[>..] = [];
    json::format_number(jbuf, 0.0);
    assert(jbuf[..] == "0.0");
    jbuf.clear();
    json::format_number(jbuf, float_text::f64_from_bits(0x8000000000000000)); // -0.0
    assert(jbuf[..] == "-0.0");
    jbuf.clear();
    json::format_number(jbuf, float_text::f64_from_bits(0x7FF8000000000000)); // NaN
    assert(jbuf[..] == "null");
    jbuf.clear();
    json::format_number(jbuf, float_text::f64_from_bits(0x7FF0000000000000)); // +Inf
    assert(jbuf[..] == "null");
    let fvals: f64[12] = [
        0.1, 0.30000000000000004, -42.5, 1.0, 1e-5, 1e-4, 1e15, 1e16,
        1e-250, 1e250,
        float_text::f64_from_bits(0x0000000000000001), // min positive subnormal
        float_text::f64_from_bits(0x7FEFFFFFFFFFFFFF), // DBL_MAX
    ];
    for fv in fvals {
        jbuf.clear();
        json::format_number(jbuf, fv);
        let parsed, pok = parse_flt(jbuf[..]);
        assert(pok && float_text::bits_of(parsed) == float_text::bits_of(fv));
    }

    // 7f. `53A-CAP1`: negative `goose check` proving `checks::cap_budget` & `checks::noabort_strict` reject violations!
    assert(cap1_pure_leaf(0x1234, 0x00FF) == 0x12CB);
    var exe: u8[>..] = [];
    assert(env("GOOSE_BIN", exe) && exe.len > 0);
    let exe_s: const u8[:] = exe[..];
    let _ = fs::make_dirs(".work");
    let cap_bad_src = ".work/cap1_neg_test.goose";
    assert(write_file(cap_bad_src, str(
        "import std, cap;\n",
        "#import checks;\n",
        "fn alloc_fn() -> i64 { var v: i64[>..] = []; v.push(1); return v.len; }\n",
        "#check #run checks::cap_budget(\"alloc_fn\", cap::CAP_NONE);\n",
        "fn main() { let _ = alloc_fn(); }\n"
    )));
    let r_cap = proc::run([exe_s, "check", cap_bad_src]);
    let _ = delete_file(cap_bad_src);
    assert(r_cap.code != 0 && find_bytes(r_cap.err[..], "checks::cap_budget") >= 0);

    let noab_bad_src = ".work/noab1_neg_test.goose";
    assert(write_file(noab_bad_src, str(
        "import std;\n",
        "#import checks;\n",
        "fn trap_fn(a: const i64[:], i: i64) -> i64 { return a[i]; }\n",
        "#check #run checks::noabort_strict(\"trap_fn\");\n",
        "fn main() { let x: i64[2] = [1, 2]; let _ = trap_fn(x[..], 0); }\n"
    )));
    let r_noab = proc::run([exe_s, "check", noab_bad_src]);
    let _ = delete_file(noab_bad_src);
    assert(r_noab.code != 0 && find_bytes(r_noab.err[..], "checks::noabort_strict") >= 0);

    // Negative `cap_budget`: direct `read_file` & `cap::root` rejected without `CAP_IO`, `thread_spawn` rejected without `CAP_THREAD`.
    let cap_io_src = ".work/cap1_io_neg.goose";
    assert(write_file(cap_io_src, str(
        "import std, os, cap;\n",
        "#import checks;\n",
        "fn sneak_io(p: const u8[:]) -> bool { var b: u8[>..] = []; return read_file(p, b); }\n",
        "#check #run checks::cap_budget(\"sneak_io\", cap::CAP_ALLOC | cap::CAP_IMPURE | cap::CAP_EXTERN | cap::CAP_ABORT);\n",
        "fn main() { let _ = sneak_io(\"x\"); }\n"
    )));
    let r_io = proc::run([exe_s, "check", cap_io_src]);
    let _ = delete_file(cap_io_src);
    assert(r_io.code != 0 && find_bytes(r_io.err[..], "CAP_IO") >= 0);

    let cap_th_src = ".work/cap1_th_neg.goose";
    assert(write_file(cap_th_src, str(
        "import std, os, cap;\n",
        "#import checks;\n",
        "thread_fn bg_w() {}\n",
        "fn sneak_th() { let t = thread_spawn(bg_w); thread_wait(t); }\n",
        "#check #run checks::cap_budget(\"sneak_th\", cap::CAP_ALLOC | cap::CAP_IMPURE | cap::CAP_EXTERN | cap::CAP_ABORT | cap::CAP_IO);\n",
        "fn main() { sneak_th(); }\n"
    )));
    let r_th = proc::run([exe_s, "check", cap_th_src]);
    let _ = delete_file(cap_th_src);
    assert(r_th.code != 0 && find_bytes(r_th.err[..], "EF_THREAD") >= 0);

    // Exercise `cap1_attenuated_reader` so it's live-compiled & verified with `CAP_IO` omitted!
    var att_out: u8[>..] = [];
    let att_f = cap::Fs {};
    assert(!cap1_attenuated_reader(att_f, "missing", att_out));

    // 7g. `53A-OSSPERF`: all 6 dual-silicon verified pure-Goose recipes!
    // (1a/1b) `zstd` & `gzip` tiny bypass + RLE preservation + `ZstdEncoder` 4-scratch reuse + adaptive 1024 htab:
    var zenc = zstd::ZstdEncoder { .. };
    var gws = gzip::GzipWorkspace { .. };
    var cbuf: u8[>..] = [];
    var dbuf: u8[>..] = [];
    let tiny_cases: const u8[:][5] = ["", "a", "abc", "hello123", "aaaaaaaaaaaa"];
    for tc in tiny_cases {
        cbuf.clear(); dbuf.clear();
        zstd::compress_with_enc(zenc, tc, cbuf);
        assert(zstd::decompress(cbuf[..], dbuf) && dbuf[..] == tc);
        if tc.len == 12 { assert(cbuf.len < 6 + 3 + 12); } // RLE block MUST still compress `"a"*12`!
        cbuf.clear(); dbuf.clear();
        gzip::compress_with(gws, tc, cbuf);
        assert(gzip::decompress(cbuf[..], dbuf) && dbuf[..] == tc);
    }
    var med_in: u8[>..] = [];
    for _ in 0..40 { med_in.append("{\"ticker\":\"GOOSE\",\"price\":42.5,\"qty\":100}\n"); } // ~1680 B (<=2 KiB -> 1024 htab!)
    cbuf.clear(); dbuf.clear();
    zstd::compress_with_enc(zenc, med_in[..], cbuf);
    assert(cbuf.len < med_in.len / 4 && zstd::decompress(cbuf[..], dbuf) && dbuf[..] == med_in[..]);
    var big_in: u8[>..] = [];
    for _ in 0..120 { big_in.append("{\"ticker\":\"GOOSE\",\"price\":42.5,\"qty\":100}\n"); } // >2 KiB -> 4096 htab!
    cbuf.clear(); dbuf.clear();
    zstd::compress_with_enc(zenc, big_in[..], cbuf);
    assert(cbuf.len < big_in.len / 4 && zstd::decompress(cbuf[..], dbuf) && dbuf[..] == big_in[..]);

    // (2) `compress_core::match_len_fast` Hybrid `8B peel -> 32B AVX2` across all lengths:
    let ml_tests: i64[12] = [0, 1, 5, 7, 8, 9, 31, 32, 39, 40, 71, 130];
    var msrc: u8[>..] = [];
    msrc.resize(300, 'M');
    for expected in ml_tests {
        msrc[150 + expected] = 'X';
        let got = compress_core::match_len_fast(msrc[..], 0, 150, 150);
        assert(got == expected);
        msrc[150 + expected] = 'M';
    }

    // (3) `ascii::hex_value` 256B LUT full-byte parity & `log::parse_traceparent` lowercase enforcement:
    for b in 0..256 {
        let ch = b as! u8;
        let want: i64 = if ch >= '0' && ch <= '9' { ch - '0' }
                        else if ch >= 'A' && ch <= 'F' { ch - 'A' + 10 }
                        else if ch >= 'a' && ch <= 'f' { ch - 'a' + 10 }
                        else { -1 };
        assert(ascii::hex_value(ch) == want);
    }
    let tp_good = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let tp_upper = "00-4BF92F3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let _, tp_ok1 = log::parse_traceparent(tp_good);
    let _, tp_ok2 = log::parse_traceparent(tp_upper);
    assert(tp_ok1 && !tp_ok2);

    // (4) `binary::read_uleb128` & `read_sleb128` 1B fast path + multi-byte + 10B boundary:
    var leb: u8[>..] = [];
    let u_cases: u64[6] = [0, 1, 63, 127, 128, 0xFFFFFFFFFFFFFFFF];
    for uv in u_cases {
        leb.clear();
        binary::write_uleb128(leb, uv);
        let rv, n_b, ok = binary::read_uleb128(leb[..], 0);
        assert(ok && rv == uv && n_b == leb.len);
    }
    let s_cases: i64[8] = [-64, -1, 0, 1, 63, 64, -65, -9223372036854775807 - 1];
    for sv in s_cases {
        leb.clear();
        binary::write_sleb128(leb, sv);
        let rv, n_b, ok = binary::read_sleb128(leb[..], 0);
        assert(ok && rv == sv && n_b == leb.len);
    }

    // (5) `std::format_int` negative `width<=0` zero-alloc + padded parity:
    assert(str_int(-42) == "-42");
    assert(str_int(-42, 10, 6, '0') == "-00042");
    assert(str_int(-42, 10, 6, ' ') == "   -42");
    assert(str_int(-9223372036854775807 - 1) == "-9223372036854775808");

    // (6) `web_rt::reset_buf_shrink` (>256 KiB immediate shrink) & `log::TsCache` exact parity:
    var sh_buf: u8[>..] = [];
    sh_buf.resize(300000, 'A');
    web_rt::reset_buf_shrink(sh_buf);
    assert(sh_buf.len == 0);
    sh_buf.resize(1024, 'B');
    web_rt::reset_buf_shrink(sh_buf);
    assert(sh_buf.len == 0);

    let lg = log::logger_init(log::Level.Info);
    var tc = log::TsCache {};
    var l_ref: u8[>..] = [];
    var l_cch: u8[>..] = [];
    let w1 = time::WallSec { sec: 1700000000 };
    let w2 = time::WallSec { sec: 1700000001 };
    let lf = LogSampleField { req_id: 99 };
    log::emit_msg(l_ref, lg, log::Level.Info, w1, "hello");
    log::emit_msg(l_ref, lg, log::Level.Info, w1, "world");
    log::emit(l_ref, lg, log::Level.Warn, w2, "tick", lf);
    log::emit_msg_cached(l_cch, tc, lg, log::Level.Info, w1, "hello");
    log::emit_msg_cached(l_cch, tc, lg, log::Level.Info, w1, "world");
    log::emit_cached(l_cch, tc, lg, log::Level.Warn, w2, "tick", lf);
    assert(l_ref[..] == l_cch[..]);

    pass("7_wave4a_c0_codec1_cap1_ossperf");
}

// ============================================================================
// 8. Wave 4B+4C: `53A-FUTHARK-TUNE`, `53A-NARROW-SIMD` (+ 4-Lane STLF Banks),
//    4-Law PMU Scaling Gate, Cross-Pillar Wiring (`RIBLT`, `replay`, `eggmind`
//    `.gfm` v2, `formal_oracle`, `glue` `distinct`, `wasm_check_trace`), & `CP-209` DX!
// ============================================================================
fn test_8_wave4b_4c_futhark_narrow_wiring_and_dx() {
    var exe: u8[>..] = [];
    assert(env("GOOSE_BIN", exe) && exe.len > 0);
    let exe_s: const u8[:] = exe[..];

    // 8a. `53A-FUTHARK-TUNE`: `superopt_self_test` (incl. monotonic_threshold_search) + `tune --mode=thresholds` + `sympathy`
    assert(gfork_opt::superopt_self_test());
    let r_tune = proc::run([exe_s, "run", "--cache", "tools/tune.goose", "--", "--mode=thresholds", "--json"]);
    assert(r_tune.code == 0 && find(r_tune.out[..], "\"schema\":\"gfork.tune.thresholds.v1\"") >= 0 && find(r_tune.out[..], "\"equiv_straddle_ok\":true") >= 0);
    let r_sym_ol = proc::run([exe_s, "run", "--cache", "tools/sympathy.goose", "--", "tools/init.goose", "--format=oneline", "--max-fallbacks=0"]);
    assert(r_sym_ol.code == 0 && find(r_sym_ol.out[..], "METAL-ORACLE ") >= 0);
    let r_sym_js = proc::run([exe_s, "run", "--cache", "tools/sympathy.goose", "--", "tools/init.goose", "--json"]);
    assert(r_sym_js.code == 0 && find(r_sym_js.out[..], "\"advisories\":[") >= 0 && find(r_sym_js.out[..], "\"opt_fallbacks\":[") >= 0);

    // 8b. `53A-NARROW-SIMD`: 32-wide u8 `maddubs`, 16-wide u16 `madd_i16` (incl. bit15 >=32768),
    //     `vpunpck` u32->u64, ZoneMap 24-bit & min==max skip, & 4-lane `+64B`-staggered anti-STLF banks!
    let u8_lens: i64[8] = [0, 1, 31, 32, 33, 2048, 2080, 5000];
    let u8_ths: u32[4] = [0, 127, 254, 255];
    for ln in u8_lens {
        var arr: u8[>..] = [];
        for i in 0..ln { arr.push(((i * 37 + 13) & 255) as! u8); }
        for th in u8_ths {
            var want_s: u64 = 0; var want_c: i64 = 0;
            for b in arr[..] { if b > th { want_s += b; want_c += 1; } }
            let got_s, got_c = gfork_columns::col_fl_unpack_filter_sum_u8_u32(arr[..], ln, th);
            assert(got_s == want_s && got_c == want_c);
        }
    }
    let u16_lens: i64[5] = [0, 15, 16, 17, 1000];
    let u16_ths: u32[5] = [0, 32767, 32768, 65534, 65535];
    for ln in u16_lens {
        var arr16: u16[>..] = [];
        for i in 0..ln { arr16.push(((i * 1021 + 32700) & 65535) as! u16); }
        for th in u16_ths {
            var want_s: u64 = 0; var want_c: i64 = 0;
            for v in arr16[..] { if v > th { want_s += v; want_c += 1; } }
            let got_s, got_c = gfork_columns::col_fl_unpack_filter_sum_u16_u64(arr16[..], ln, th);
            assert(got_s == want_s && got_c == want_c);
        }
    }
    // Large `u32 > 2^31` sum proving 0 32-bit overflow + ZoneMap O(1) constant skip & 24-bit zero-widening `u32x8`:
    var big32: u32[>..] = [];
    var want_big: u64 = 0;
    for i in 0..73 {
        let v: u32 = 3000000000 + (i as! u32) * 1000003;
        big32.push(v);
        want_big += v;
    }
    assert(gfork_columns::col_sum_u32_to_u64(big32[..], big32.len) == want_big);
    var cm_const = gfork_columns::ChunkMeta { len: 1000, has_null: false, .. };
    cm_const.zone = gfork_columns::ZoneMap { min_u64: 42, max_u64: 42, non_null_count: 1000, .. };
    assert(gfork_columns::col_sum_u32_zoned(big32[..], cm_const) == 42000);
    var vals24: u32[>..] = [];
    var want24: u64 = 0;
    for i in 0..2048 {
        let v: u32 = ((i * 7919) & 0xFFFFFF) as! u32;
        vals24.push(v);
        want24 += v;
    }
    var cm24 = gfork_columns::ChunkMeta { off: 0, len: 2048, has_null: false, .. };
    cm24.zone = gfork_columns::ZoneMap { min_u64: 0, max_u64: 0xFFFFFF, non_null_count: 2048, .. };
    assert(gfork_columns::col_sum_u32_zoned(vals24[..], cm24) == want24);
    // Nullable chunk MUST exclude NULL payloads (and OOB `cm.off` MUST return 0 safely, never trap!):
    let null_vals: u32[4] = [10, 99999, 20, 88888];
    let null_bm: u64[1] = [5]; // bits 0 and 2 valid -> sum = 30
    var cm_null = gfork_columns::ChunkMeta { off: 0, len: 4, valid_off: 0, has_null: true, .. };
    cm_null.zone = gfork_columns::ZoneMap { min_u64: 10, max_u64: 20, non_null_count: 2, null_count: 2, .. };
    assert(gfork_columns::col_sum_u32_zoned(null_vals[..], cm_null, null_bm[..]) == 30);
    assert(gfork_columns::col_sum_u32_zoned(null_vals[..], cm_null) == 0); // fail-closed without bitmap
    var cm_oob = gfork_columns::ChunkMeta { off: 100, len: 4, has_null: false, .. };
    cm_oob.zone = gfork_columns::ZoneMap { min_u64: 1, max_u64: 5, non_null_count: 4, .. };
    assert(gfork_columns::col_sum_u32_zoned(null_vals[..], cm_oob) == 0);

    // 4-lane `+64B`-staggered anti-STLF banks (`n = 5000 >= 4096`): `radix_sort_u32`, `argsort_radix_u32/u64`, `worker_groupby_tile64`!
    var rs_arr: u32[>..] = [];
    var rs64: u64[>..] = [];
    for i in 0..5000 {
        let v: u32 = if (i & 3) == 0 { 777 } else { ((5000 - i) * 2654435761) as! u32 };
        rs_arr.push(v);
        rs64.push((v as u64) * 4294967297);
    }
    var rs_copy = copy(rs_arr);
    radix_sort_u32(rs_copy[..]);
    for i in 1..rs_copy.len { assert(rs_copy[i - 1] <= rs_copy[i]); }
    var aidx32: i64[>..] = [];
    sort_simd::argsort_radix_u32(rs_arr[..], aidx32);
    assert(aidx32.len == 5000);
    for i in 1..aidx32.len { assert(rs_arr[aidx32[i - 1]] <= rs_arr[aidx32[i]]); }
    var aidx64: i64[>..] = [];
    sort_simd::argsort_radix_u64(rs64[..], aidx64);
    assert(aidx64.len == 5000);
    for i in 1..aidx64.len { assert(rs64[aidx64[i - 1]] <= rs64[aidx64[i]]); }

    // 8c. 4-Law PMU Scaling Gate (`verify_hw_leaves --self-test` incl. failing `O(n^2)` control):
    let r_hw = proc::run([exe_s, "run", "--cache", "tools/verify_hw_leaves.goose", "--", "--self-test"]);
    assert(r_hw.code == 0);

    // 8d. Cross-pillar runtime wiring: RIBLT (`sync`, `sem_merge`, `gfork_vsr`), `replay`, `eggmind` `.gfm` v2,
    //     `formal_oracle` (session RYW + Arrow), `glue` `distinct` (verified via `#check #run`), & `wasm_api --check-trace`!
    var rep_a = gfork_mem::MemSyncReplica {};
    var rep_b = gfork_mem::MemSyncReplica {};
    gfork_mem::sync_replica_init(rep_a, 1, 1);
    gfork_mem::sync_replica_init(rep_b, 2, 1);
    var d_ign = gfork_crdt::AWSet<u64> {};
    let _ = gfork_crdt::awset_add(rep_a.live_nodes, 1, 101, d_ign);
    let _ = gfork_crdt::awset_add(rep_a.live_nodes, 1, 102, d_ign);
    let _ = gfork_crdt::awset_add(rep_b.live_nodes, 2, 101, d_ign);
    let _ = gfork_crdt::awset_add(rep_b.live_nodes, 2, 103, d_ign);
    var sk_a: riblt::CodedSymbol[>..] = [];
    gfork_mem::sync_riblt_sketch(rep_a, 16, sk_a);
    assert(sk_a.len == 16);
    var only_a: u64[>..] = []; var only_b: u64[>..] = [];
    let _, ok_sr = gfork_mem::sync_riblt_reconcile(rep_a, rep_b, only_a, only_b);
    assert(ok_sr && only_a.len == 1 && only_a[0] == 102 && only_b.len == 1 && only_b[0] == 103);

    let ours_du: gfork_mem::DeclUnit[3] = [
        gfork_mem::DeclUnit { id: 10, .. },
        gfork_mem::DeclUnit { id: 20, .. },
        gfork_mem::DeclUnit { id: 30, .. },
    ];
    let theirs_du: gfork_mem::DeclUnit[3] = [
        gfork_mem::DeclUnit { id: 10, .. },
        gfork_mem::DeclUnit { id: 20, .. },
        gfork_mem::DeclUnit { id: 40, .. },
    ];
    var d_loc: u64[>..] = []; var d_rem: u64[>..] = [];
    let _, ok_smr = gfork_mem::sem_merge_riblt_diff_ids(ours_du[..], theirs_du[..], d_loc, d_rem);
    assert(ok_smr && d_loc.len == 1 && d_loc[0] == 30 && d_rem.len == 1 && d_rem[0] == 40);
    var c_loc = gfork_core::GforkCore {};
    var c_rem = gfork_core::GforkCore {};
    c_loc.cold_segs.push(gfork_core::ColdSegDesc { seg_id: 1, .. });
    c_loc.cold_segs.push(gfork_core::ColdSegDesc { seg_id: 2, .. });
    c_rem.cold_segs.push(gfork_core::ColdSegDesc { seg_id: 1, .. });
    c_rem.cold_segs.push(gfork_core::ColdSegDesc { seg_id: 3, .. });
    var only_lseg: u64[>..] = []; var only_rseg: u64[>..] = [];
    let _, ok_vsr = gfork_vsr::vsr_cold_riblt_catchup(c_loc, c_rem, only_lseg, only_rseg);
    assert(ok_vsr && only_lseg.len == 1 && only_lseg[0] == 2 && only_rseg.len == 1 && only_rseg[0] == 3);

    let r_rep = proc::run([exe_s, "run", "--cache", "tools/replay.goose", "--", "--selftest", "--flight-ring", "--flamegraph", "-"]);
    assert(r_rep.code == 0 && find(r_rep.out[..], "PASS") >= 0);

    var gfm_blob: u8[>..] = [];
    assert(gfork_evolve::eggmind_export_gfm_v2(gfm_blob) && gfm_blob.len > 64);
    let feat16: f32[16] = [0.25, 0.5, 0.75, 1.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.0, 0.0, 0.0, 0.0];
    let cls_v2, ok_v2 = gfork_evolve::eggmind_predict_from_gfm_v2(gfm_blob[..], feat16);
    assert(ok_v2 && cls_v2 >= 0 && cls_v2 < 4);

    // Multi-op RYW session check: write k=1 v=42 (kind=0) then read k=1 -> 10 (kind=1) in SAME session MUST fail!
    let ops_tx: i64[2] = [7, 7];
    let ops_kind: i64[2] = [0, 1];
    let ops_k: i64[2] = [1, 1];
    let ops_v: i64[2] = [42, 0];
    let ops_res_bad: i64[2] = [42, 10];
    let ops_res_ok: i64[2] = [42, 42];
    let ops_ct: i64[2] = [1, 3];
    let ops_rt: i64[2] = [2, 4];
    let d_keys: i64[1] = [1];
    let d_vals: i64[1] = [42];
    let bad_mask = formal_oracle::gfork_oracle_check_session_trace(
        ops_tx[..], ops_kind[..], ops_k[..], ops_v[..], ops_res_bad[..], ops_ct[..], ops_rt[..], 5, d_keys[..], d_vals[..]);
    assert(bad_mask != 0);
    let good_mask = formal_oracle::gfork_oracle_check_session_trace(
        ops_tx[..], ops_kind[..], ops_k[..], ops_v[..], ops_res_ok[..], ops_ct[..], ops_rt[..], 5, d_keys[..], d_vals[..]);
    assert(good_mask == 0);
    // Interleaved multi-op sessions (`[1, 2, 1]`) MUST NOT abort `elle::tx_push_op`!
    let itx: i64[3] = [1, 2, 1];
    let ikd: i64[3] = [0, 0, 1];
    let iky: i64[3] = [1, 2, 1];
    let ivl: i64[3] = [55, 66, 0];
    let irs: i64[3] = [55, 66, 55];
    let ict: i64[3] = [1, 2, 4];
    let irt: i64[3] = [2, 3, 5];
    assert(formal_oracle::check_session_trace_impl(
        itx[..], ikd[..], iky[..], ivl[..], irs[..], ict[..], irt[..], -1, d_keys[..0], d_vals[..0]) == 0);
    // Malformed `val <= 0` write MUST fail closed with `-1` (never assert-crash Elle)!
    let bad_val: i64[1] = [0];
    assert(formal_oracle::check_session_trace_impl(
        itx[..1], ikd[..1], iky[..1], bad_val[..], bad_val[..], ict[..1], irt[..1], -1, d_keys[..0], d_vals[..0]) == -1);
    // Arrow columnar 7 x n_rows LE i64 buffer adapter:
    var arrow_buf: u8[>..] = [];
    for v in ops_tx     { binary::write_u64le(arrow_buf, v as! u64); }
    for v in ops_kind   { binary::write_u64le(arrow_buf, v as! u64); }
    for v in ops_k      { binary::write_u64le(arrow_buf, v as! u64); }
    for v in ops_v      { binary::write_u64le(arrow_buf, v as! u64); }
    for v in ops_res_ok { binary::write_u64le(arrow_buf, v as! u64); }
    for v in ops_ct     { binary::write_u64le(arrow_buf, v as! u64); }
    for v in ops_rt     { binary::write_u64le(arrow_buf, v as! u64); }
    assert(formal_oracle::gfork_oracle_check_arrow_trace(arrow_buf[..], 2, 5, d_keys[..], d_vals[..]) == 0);

    let r_wt = proc::run([exe_s, "run", "--cache", "tools/tla/wasm_api.goose", "--", "--check-trace"]);
    assert(r_wt.code == 0 && find(r_wt.out[..], "\"ok\":true") >= 0);
    let r_wt_bad = proc::run([exe_s, "run", "--cache", "tools/tla/wasm_api.goose", "--", "--trace=1,0,1,42,42,0,1;2,1,1,0,10,2,3"]);
    assert(r_wt_bad.code != 0 && find(r_wt_bad.out[..], "\"ok\":false") >= 0);
    let r_wt_extra = proc::run([exe_s, "run", "--cache", "tools/tla/wasm_api.goose", "--", "--trace=1,0,1,42,42,0,1,999"]);
    assert(r_wt_extra.code != 0 && find(r_wt_extra.out[..], "invalid_trace_csv") >= 0);

    // 8e. Wave 4C (`CP-209` Pure-Goose DX): `cli::parse_common_flag`, `init.goose` multi-file + `goose test`,
    //     `flow::CommitOpts`, `app::preset_fullstack`, `oidc::bff_extract_viewer`, `<Rec>_dispatch_views_update`,
    //     and updated `examples/` compile cleanly without relative `../packages/` imports!
    assert(cli::parse_common_flag("-h") == cli::CommonFlag.Help);
    assert(cli::parse_common_flag("--help") == cli::CommonFlag.Help);
    assert(cli::parse_common_flag("--format=json") == cli::CommonFlag.FormatJson);
    assert(cli::parse_common_flag("--json") == cli::CommonFlag.FormatJson);
    assert(cli::parse_common_flag("--format=text") == cli::CommonFlag.FormatText);
    assert(cli::parse_common_flag("--other") == cli::CommonFlag.None);

    let fullstack = app::preset_fullstack();
    assert(fullstack.len == 6 && fullstack[0].name == "config" && fullstack[4].name == "oidc");

    // Multi-file `tools/init.goose` -> `lib.goose` + `main.goose` + `test/main_test.goose` + `goose test`!
    let init_dir = ".work/p53a_init_dx";
    let r_init = proc::run([exe_s, "run", "--cache", "tools/init.goose", "--", init_dir, "--force"]);
    assert(r_init.code == 0 && file_exists(".work/p53a_init_dx/lib.goose") && file_exists(".work/p53a_init_dx/test/main_test.goose"));
    let r_itest = proc::run([exe_s, "test", ".work/p53a_init_dx/test/main_test.goose"]);
    assert(r_itest.code == 0);
    let r_irun = proc::run([exe_s, "run", "--cache", ".work/p53a_init_dx/main.goose"]);
    assert(r_irun.code == 0 && find(r_irun.out[..], "2 + 3 = 5") >= 0);

    // `flow::commit_step_opts` (`CommitOpts`/`CommitRes`) + `oidc::bff_extract_viewer` fail-closed:
    var sf = sim::Sim {}; sim::init_seed(sf, 19, 10000);
    var df = storage_sim::SimBlockDev {};
    var cf = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(cf, df, sf, gfork_core::CoreConfig { wal_zone_bytes: 65536, disk_cap_bytes: 2097152, .. }));
    var kvf = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(kvf, cf, df, sf, gfork_kv::KvConfig { n_shards: 1, .. }));
    let cres1 = flow::commit_step_opts(kvf, cf, df, sf, flow::CommitOpts {
        obj_id: "ord-1", idem_id: "id-1", new_state: "paid", ..
    });
    assert(cres1.ok && cres1.applied && cres1.lsn > 0);
    let cres2 = flow::commit_step_opts(kvf, cf, df, sf, flow::CommitOpts {
        obj_id: "ord-1", idem_id: "id-1", new_state: "paid", ..
    });
    assert(cres2.ok && !cres2.applied);
    let _, vok = oidc::bff_extract_viewer(kvf, cf, df, sf, "other=1", time::WallSec { sec: 1700000000 });
    assert(!vok);

    // Generated `<Rec>_dispatch_views_update`:
    var wt_old = WinGrpRecTable {};
    var wt_new = WinGrpRecTable {};
    var wv_upd = WinGrpSumViewState {};
    let r_old = WinGrpRec_insert(wt_old, 1, 7, 100, 1000);
    assert(r_old >= 0);
    WinGrpRec_dispatch_views_insert(wv_upd, wt_old, r_old, 1);
    let r_new = WinGrpRec_insert(wt_new, 1, 7, 250, 1000);
    assert(r_new >= 0);
    WinGrpRec_dispatch_views_update(wv_upd, wt_old, r_old, wt_new, r_new, 2);
    let u_cnt, u_sum = gfork_views::window_group_get(wv_upd.inner, 1, 7);
    assert(u_cnt == 1 && u_sum == 250);

    // Verify all 6 updated `examples/` pass `goose check` cleanly without relative `../packages/` imports:
    let ex_chk: (const u8[:])[6] = [
        "examples/demo2_s3_parquet_search_scatter.goose",
        "examples/live_auction.goose",
        "examples/verified_claim_sm.goose",
        "examples/cluster_recipes/04_lakehouse_delta_parquet.goose",
        "examples/cluster_recipes/05_edge_relays_nats_mqtt_yjs.goose",
        "examples/local_first_todo_sync/todo_engine.goose",
    ];
    for ef in ex_chk {
        let rc = proc::run([exe_s, "check", ef]);
        assert(rc.code == 0);
    }

    pass("8_wave4b_4c_futhark_narrow_wiring_and_dx");
}

fn main() {
    print("=== Stage 53A Verification Suite ===");
    test_1_runtime_nt2();
    test_2_syn2_cli_and_hash_dedup();
    test_3_cpp_cli_dx_hooks();
    test_4_wave2_stdlib_diet_and_shared_helpers();
    test_5_wave3_zstd_dict_delta_ring_zset_and_views();
    test_6_wave3_web_rt_reactive_and_pack2_doc_graph();
    test_7_wave4a_c0_codec1_cap1_ossperf();
    test_8_wave4b_4c_futhark_narrow_wiring_and_dx();
    print("=== Stage 53A Verify (Wave 1+2+3+4A+4B+4C): 8/8 PASS ===");
}
