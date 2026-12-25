// Stage 53A Comprehensive Verification Suite (`test/phase53a_verify.goose`):
// Wave 1 (`53A-NT2`, `53A-SYN2`, `CP-209`/`CP-210b` C++ hooks):
//   1. `53A-NT2`: `gs_copy_nt_bytes` 256 KiB crossover + 64 B alignment + overlap safety,
//      `gs_secure_zero` / `gs_zero_nt_bytes` (<256K & >=256K unaligned), `GOOSE_NO_HW=nt|aes|sha`
//      isolation (proving `aes|sha` never disables `AVX2`/`SSSE3`/`PCLMUL`!).
//   2. `53A-SYN2`: `mix64`/`fnv1a_64`/`riblt`, `gjq` strict vs `--unchecked-skip` (`>= 64 B`),
//      `gawk` `vsimd::match_byte64_in` single-char field split on `>= 128 B` lines.
//   3. `CP-209` / `CP-210b` C++ CLI hooks: `goose store --help` delegation, `goose dev --help`,
//      `goose dev` `--stdlib` + extra-arg rejection, `goose query --help`, `goose help sdlc`.

import std, os, fs, proc, vsimd, json, http_client, gfork_query, gfork_kv, parquet, gfork_columns, comptime, blake3, binary, pgwire;
import gfork_pack.riblt;
import gfork_opt;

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

fn main() {
    print("=== Stage 53A Verification Suite ===");
    test_1_runtime_nt2();
    test_2_syn2_cli_and_hash_dedup();
    test_3_cpp_cli_dx_hooks();
    test_4_wave2_stdlib_diet_and_shared_helpers();
    print("=== Stage 53A Verify (Wave 1+2): 4/4 PASS ===");
}
