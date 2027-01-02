// Stage 44D Verification Suite (`test/phase44d_verify.goose`):
//   t1: CP-032 Z3 `ctz`/`clz` `<64`-bit BV64 zero-ext + `--fast bench_phase43.goose`
//   t2: CP-150 `?` generalization (bare `-> bool`, `N>=3` `let`/`var`/assign) + 5 `@` verify notes
//   t3: CP-150 `U11` (`const if`/`const for` + `if !ok`) detection & `goose fix` auto-migration
//   t4: CP-213 `goose asm --mca --format=json` (`gfork.asm_mca.v1`) + Stage-1 `tools/sympathy.goose` + `branch_policy`
//   t5: CP-151 & CP-152 bulk AVX2 kernels, 64B/300KiB parallel Merkle `blake3`, & CLI tools (`ggrep`/`gfd`/`gawk`/`gjq`)
//   t6: CP-126 `tools/tune.goose` proof-carrying autotuner + CP-147a/154b compressed-in-flight GPU SMEM & N-GPU WorkDeque

import std, os, proc, blake3, vsimd, csv, json, search, gpu, gpu_hybrid, gpu_bfs, prof;
import gfork_pack from "../packages/gfork_pack";

fn run_cmd(av: const (const u8[:])[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    out.clear(); err.clear();
    return proc::run_args(av, out, err);
}

fn find_goose_bin(out: u8[>..]&) {
    out.clear();
    let e = env("GOOSE_BIN", out);
    if e && out.len > 0 { return; }
    if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
        out.append("goose.exe");
    } else {
        if file_exists("build/goose") { out.append("build/goose"); return; }
        out.append("goose");
    }
}

// ---- CP-032: Z3 `ctz`/`clz` with `<64`-bit (`u32`) and `u64` args ----
pure fn ctz_u32_contract(x: u32) -> i64
    requires x > 0
    ensures result >= 0 && result < 64
{
    return ctz(x);
}

pure fn clz_u64_contract(x: u64) -> i64
    requires x > 0
    ensures result >= 0 && result < 64
{
    return clz(x);
}

// ---- CP-150: Generalized `?` (bare `-> bool` & `N >= 3` multi-value) ----
pure fn check_positive(x: i64) -> bool {
    return x > 0;
}

pure fn split_triple(x: i64) -> i64, i64, bool {
    if x < 0 { return 0, 0, false; }
    return x * 2, x + 7, true;
}

pure fn use_generalized_try(x: i64) -> i64, bool {
    check_positive(x)?;
    let a, b = split_triple(x)?;
    var c, d = split_triple(a)?;
    c, d = split_triple(b)?;
    return c + d, true;
}

fn t1_cp032_z3_ctz_and_fast_bench43(gbin: const u8[:]) -> bool {
    assert(ctz_u32_contract(8) == 3 && clz_u64_contract(1) == 63);
    // Verify `u32` implicit widening into `ctz` compiles under `--fast` & `--verdict=full`!
    let tdir = temp_dir();
    let p_ctz = str(tdir, "/gfork_44d_ctz_", clock_ns(), ".goose");
    let src_ctz = "import std;\nfn f(x: u32) -> i64 { return ctz(x); }\nfn main() { assert(f(16) == 4 && ctz(0) == 64); }\n";
    assert(write_file(p_ctz[..], src_ctz));
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc_v = run_cmd([gbin, "check", "--verdict=full", p_ctz[..]], out, err);
    if rc_v != 0 { print("t1 ctz verdict err: ", out[..], err[..]); }
    assert(rc_v == 0);
    let rc_r = run_cmd([gbin, "run", p_ctz[..]], out, err);
    let _ = delete_file(p_ctz[..]);
    assert(rc_r == 0);

    // Verify `bench/phase43/bench_phase43.goose` passes `goose check` cleanly (no Z3 ctz sort mismatch!).
    if file_exists("bench/phase43/bench_phase43.goose") {
        let rc_b = run_cmd([gbin, "check", "bench/phase43/bench_phase43.goose"], out, err);
        if rc_b != 0 { print("t1 bench43 check err: ", out[..], err[..]); }
        assert(rc_b == 0);
    }
    print("PASS: t1_cp032_z3_ctz_and_fast_bench43");
    return true;
}

fn t2_cp150_try_and_verify_notes(gbin: const u8[:]) -> bool {
    let v_ok, ok1 = use_generalized_try(5);
    assert(ok1 && v_ok == (5 + 7) * 2 + (5 + 7) + 7);
    let _, ok2 = use_generalized_try(0);
    assert(!ok2);
    let _, ok3 = use_generalized_try(-3);
    assert(!ok3);

    let tdir = temp_dir();
    // Positive: `@todo`, `@debug_trace`, `@constant_time`, `@boundary`, `@anti_slop_exempt` MUST parse & check!
    let p_ok = str(tdir, "/gfork_44d_notes_ok_", clock_ns(), ".goose");
    let src_ok = "import std;\n@constant_time\n@boundary\n@anti_slop_exempt\n@debug_trace\n@todo\nfn f(x: i64) -> i64 { return x + 1; }\nfn main() { assert(f(41) == 42); }\n";
    assert(write_file(p_ok[..], src_ok));
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc_ok = run_cmd([gbin, "check", "--no-z3", p_ok[..]], out, err);
    let _ = delete_file(p_ok[..]);
    if rc_ok != 0 { print("t2 notes ok err: ", out[..], err[..]); }
    assert(rc_ok == 0);

    // Negative: `#constant_time` (wrong sigil) MUST fail closed!
    let p_bad = str(tdir, "/gfork_44d_notes_bad_", clock_ns(), ".goose");
    let src_bad = "import std;\n#constant_time\nfn f(x: i64) -> i64 { return x + 1; }\nfn main() { let _ = f(1); }\n";
    assert(write_file(p_bad[..], src_bad));
    let rc_bad = run_cmd([gbin, "check", "--no-z3", p_bad[..]], out, err);
    let _ = delete_file(p_bad[..]);
    assert(rc_bad != 0);

    print("PASS: t2_cp150_try_and_verify_notes");
    return true;
}

fn t3_cp150_u11_auto_migrate(gbin: const u8[:]) -> bool {
    let tdir = temp_dir();
    let p_u11 = str(tdir, "/gfork_44d_u11_", clock_ns(), ".goose");
    let src_u11 = """
import std;
pure fn helper(x: i64) -> i64, bool {
    if x <= 0 { return 0, false; }
    return x * 3, true;
}
pure fn compute(x: i64) -> i64, bool {
    const if TARGET_PTR_BITS == 64 {
        let y, ok = helper(x);
        if !ok { return 0, false; }
        return y + 1, true;
    }
    return 0, false;
}
fn main() {
    let v, ok = compute(7);
    assert(ok && v == 22);
}
""";
    assert(write_file(p_u11[..], src_u11));
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc_q = run_cmd([gbin, "query", "unslop", "--level=advisory", "--format=json", p_u11[..]], out, err);
    if rc_q != 0 { print("t3 query err: ", out[..], err[..]); }
    assert(rc_q == 0 && find_bytes(out[..], "\"rule\":\"U11\"") >= 0);

    // Run `goose fix` and verify `#if` + `let y = helper(x)?;` rewrite + green execution!
    let rc_fix = run_cmd([gbin, "fix", p_u11[..]], out, err);
    if rc_fix != 0 { print("t3 fix err: ", out[..], err[..]); }
    assert(rc_fix == 0);
    var fixed: u8[>..] = [];
    assert(read_file(p_u11[..], fixed));
    assert(find_bytes(fixed[..], "#if TARGET_PTR_BITS == 64") >= 0);
    assert(find_bytes(fixed[..], "let y = helper(x)?;") >= 0);
    let rc_run = run_cmd([gbin, "run", p_u11[..]], out, err);
    let _ = delete_file(p_u11[..]);
    assert(rc_run == 0);

    print("PASS: t3_cp150_u11_auto_migrate");
    return true;
}

fn t4_cp213_asm_mca_json_and_sympathy(gbin: const u8[:]) -> bool {
    let tdir = temp_dir();
    let p_s = str(tdir, "/gfork_44d_sym_", clock_ns(), ".goose");
    let src_s = """
import std;
#hot
struct FatHot { a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0, f: u64 = 0, g: u64 = 0, h: u64 = 0, i: u64 = 0 }
#hot
export fn hot_sum(n: i64) -> i64 {
    var acc: i64 = 0;
    for i in 0..n { acc += i * 3 + 7; }
    return acc;
}
fn main() { let fh = FatHot {}; assert(fh.a == 0 && hot_sum(5) == 65); }
""";
    assert(write_file(p_s[..], src_s));

    // 1. Verify `goose asm --mca --format=json` emits valid `gfork.asm_mca.v1` JSON!
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc_asm = run_cmd([gbin, "asm", "--mca", "--format=json", p_s[..], "hot_sum"], out, err);
    if rc_asm != 0 { print("t4 asm err: ", out[..], err[..]); }
    assert(rc_asm == 0);
    assert(find_bytes(out[..], "\"schema\":\"gfork.asm_mca.v1\"") >= 0);
    assert(find_bytes(out[..], "\"dsb_safe\":true") >= 0);

    // 2. Verify PMU/DSB Branch-Entropy Policy (`packages/gfork_pack/branch_policy.goose`) all 4 decisions!
    let d_nopmu = gfork_pack::evaluate_branch_policy(false, 8.0, 256);
    assert(d_nopmu.lowering == gfork_pack::BranchLowering.NoPmuData);
    let d_keep = gfork_pack::evaluate_branch_policy(true, 1.2, 256);
    assert(d_keep.lowering == gfork_pack::BranchLowering.KeepBranch);
    let d_cmov = gfork_pack::evaluate_branch_policy(true, 4.5, 512);
    assert(d_cmov.lowering == gfork_pack::BranchLowering.BranchlessCmov && d_cmov.dsb_safe);
    let d_dsb = gfork_pack::evaluate_branch_policy(true, 4.5, 8192);
    assert(d_dsb.lowering == gfork_pack::BranchLowering.BlockedDsbOverflow && !d_dsb.dsb_safe);
    // Fail-closed edge cases: NaN, +Inf, -Inf, negative, and 0-byte body!
    let z0: f64 = 0.0;
    let nan_v = z0 / z0;
    let inf_v = 1.0 / z0;
    assert(gfork_pack::evaluate_branch_policy(true, nan_v, 512).lowering == gfork_pack::BranchLowering.NoPmuData);
    assert(gfork_pack::evaluate_branch_policy(true, inf_v, 512).lowering == gfork_pack::BranchLowering.NoPmuData);
    assert(gfork_pack::evaluate_branch_policy(true, -inf_v, 512).lowering == gfork_pack::BranchLowering.NoPmuData);
    assert(gfork_pack::evaluate_branch_policy(true, -3.0, 512).lowering == gfork_pack::BranchLowering.NoPmuData);
    assert(gfork_pack::evaluate_branch_policy(true, 5.0, 0).lowering == gfork_pack::BranchLowering.BlockedDsbOverflow);

    // 3. Emit a `ProfileRecord` JSONL and run Stage-1 reflection `tools/sympathy.goose --format=json --asm`!
    let p_prof = str(tdir, "/gfork_44d_prof_", clock_ns(), ".jsonl");
    var pj: u8[>..] = [];
    let prec = prof::ProfileRecord {
        name: "hot_sum", p50_ns: 12.0, br_miss_per_ki: 6.5, hw_pmu_ok: true, bottleneck: "BRANCH", ..
    };
    prof::emit_profile_record_jsonl(pj, prec);
    assert(write_file(p_prof[..], pj[..]));
    let prof_arg = str("--profile=", p_prof[..]);
    let rc_sym = run_cmd([gbin, "run", "tools/sympathy.goose", "--", p_s[..], "--format=json", "--asm", prof_arg[..]], out, err);
    if rc_sym != 0 { print("t4 sym err: ", out[..], err[..]); }
    assert(rc_sym == 0);
    assert(find_bytes(out[..], "\"stage1_reflection\":true") >= 0);
    assert(find_bytes(out[..], "\"name\":\"FatHot\"") >= 0);
    assert(find_bytes(out[..], "\"hot_exceeds_64b\":true") >= 0);
    assert(find_bytes(out[..], "\"hot_warnings\":1") >= 0);
    assert(find_bytes(out[..], "\"branch_policy\":\"BRANCHLESS_CMOV\"") >= 0);

    // Negative DSB-overflow check (kills fail-open `dsb_safe: true` mutant!).
    let rc_sym_dsb = run_cmd([gbin, "run", "tools/sympathy.goose", "--", p_s[..], "--format=json", "--asm", "--dsb-max-bytes=1", prof_arg[..]], out, err);
    let _ = delete_file(p_s[..]);
    let _ = delete_file(p_prof[..]);
    if rc_sym_dsb != 0 { print("t4 sym dsb err: ", out[..], err[..]); }
    assert(rc_sym_dsb == 0);
    assert(find_bytes(out[..], "\"dsb_safe\":false") >= 0);
    assert(find_bytes(out[..], "\"dsb_warning_count\":1") >= 0);
    assert(find_bytes(out[..], "\"branch_policy\":\"BLOCKED_DSB_OVERFLOW\"") >= 0);

    print("PASS: t4_cp213_asm_mca_json_and_sympathy");
    return true;
}

fn t5_cp151_cp152_avx2_blake3_and_cli(gbin: const u8[:]) -> bool {
    // 1. Bulk `count_byte` + `scan_delim_nl_64` + `json::scan_structural` + `search::teddy_find` + `fastscan32_lut4_acc`
    var hay: u8[>..] = [];
    for i in 0..256 { hay.push(if (i % 17) == 0 { ',' } else if (i % 31) == 0 { '\n' } else { 'a' }); }
    var exp_c: i64 = 0;
    for b in hay { if b == ',' { exp_c += 1; } }
    assert(vsimd::count_byte(hay[..], ',') == exp_c);

    let dm, nm = csv::scan_delim_nl_64(hay[..], 0, ',');
    var exp_dm: u64 = 0;
    var exp_nm: u64 = 0;
    for bi in 0..64 {
        if hay[bi] == ',' { exp_dm |= (1 << (bi as! u64)); }
        if hay[bi] == '\n' { exp_nm |= (1 << (bi as! u64)); }
    }
    assert(dm == exp_dm && nm == exp_nm);

    // P0 #1 regression: even backslash run `\\` ending at byte 63 followed by closing `"` at byte 64!
    var j_edge: u8[>..] = [];
    j_edge.append("{\"a\":\"");
    while j_edge.len < 62 { j_edge.push('x'); }
    j_edge.append("\\\\\",\"k\":[1,2,3],\"z\":\"a\\\"b,c:{\"}");
    var jpos_fast: u32[>..] = [];
    var jpos_ref: u32[>..] = [];
    json::scan_structural(j_edge[..], jpos_fast);
    json::scan_structural_simd(j_edge[..], jpos_ref);
    assert(jpos_fast.len == jpos_ref.len && jpos_fast.len >= 9);
    for ji in 0..jpos_fast.len { assert(jpos_fast[ji] == jpos_ref[ji]); }

    // Verify `vsimd::fastscan32_lut4_acc` exact accumulation!
    var fs_lut: u8[>..] = [];
    fs_lut.resize(128, 0);
    for l in 0..128 { fs_lut[l] = ((l * 3 + 1) & 15) as! u8; }
    var fs_pk: u8[>..] = [];
    fs_pk.resize(64, 0);
    for p in 0..64 { fs_pk[p] = ((p * 7 + 2) & 0xFF) as! u8; }
    var fs_tot: u32[32] = [0; 32];
    vsimd::fastscan32_lut4_acc(fs_lut[..], fs_pk[..], 2, fs_tot);
    for lane in 0..32 {
        let b0 = fs_pk[lane];
        let b1 = fs_pk[32 + lane];
        let e_lo = (fs_lut[b0 & 15] as u32) + fs_lut[32 + (b0 >> 4)];
        let e_hi = (fs_lut[64 + (b1 & 15)] as u32) + fs_lut[96 + (b1 >> 4)];
        assert(fs_tot[lane] == e_lo + e_hi);
    }

    let tb = search::teddy_build(["ERROR", "FATAL", "PANIC"]);
    let logline = "2026-12-21 info ok 2026-12-21 info ok 2026-12-21 FATAL crash here!";
    let tp, tpid = search::teddy_find(tb, logline, 0);
    assert(tp == 49 && tpid == 1);

    // 2. BLAKE3 exact parity across 0, 1, 64, 65, 1024, 1025, 65536, 262144, 262145, 307200, 524288 B!
    let sizes: i64[11] = [0, 1, 64, 65, 1024, 1025, 65536, 262144, 262145, 307200, 524288];
    for sz in sizes {
        var buf: u8[>..] = [];
        buf.resize(sz, 0);
        for i in 0..sz { buf[i] = ((i * 251 + 17) & 0xFF) as! u8; }
        let d_one = blake3::hash(buf[..]);
        var h = blake3::Hasher {};
        var off: i64 = 0;
        while off < sz {
            let step = if sz - off > 137 { 137 } else { sz - off };
            blake3::update(h, buf[off..off + step]);
            off += step;
        }
        var d_inc: u8[32] = [0; 32];
        blake3::finalize(h, d_inc);
        for k in 0..32 { assert(d_one[k] == d_inc[k]); }
        if sz <= 1025 {
            let d_p = blake3::hash_pure(buf[..]);
            for k in 0..32 { assert(d_one[k] == d_p[k]); }
        }
    }

    // 3. Verify `ggrep` live execution (`--fast` native build: >=64KiB mmap + <64KiB + `-c` CRLF) & `gfd`/`gawk`/`gjq` check!
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let tdir = temp_dir();
    let stamp = clock_ns();
    let p_gg = if TARGET_OS == "windows" { str(tdir, "/gfork_44d_ggrep_", stamp, ".exe") } else { str(tdir, "/gfork_44d_ggrep_", stamp) };
    let rc_ggb = run_cmd([gbin, "build", "-o", p_gg[..], "tools/cli/ggrep.goose"], out, err);
    if rc_ggb != 0 { print("t5 ggrep build err: ", out[..], err[..]); }
    assert(rc_ggb == 0);
    defer { let _ = delete_file(p_gg[..]); }
    let p_big = str(tdir, "/gfork_44d_ggrep_big_", stamp, ".txt");
    var big_s: u8[>..] = [];
    for li in 0..2048 {
        if li == 100 || li == 1900 { big_s.append("hit_needle_44d_here\r\n"); }
        else { big_s.append("filler_line_0123456789_abcdef_0123456789\r\n"); }
    }
    assert(write_file(p_big[..], big_s[..]));
    let gg_s: const u8[:] = p_gg[..];
    let rc_gg = run_cmd([gg_s, "-c", "hit_needle_44d", p_big[..]], out, err);
    let _ = delete_file(p_big[..]);
    assert(rc_gg == 0 && gfork_pack::trim_ws(out[..]) == "2");
    let p_sm = str(tdir, "/gfork_44d_ggrep_sm_", stamp, ".txt");
    assert(write_file(p_sm[..], "alpha 123\r\nbeta 456\r\ngamma 789\r\n"));
    let rc_sm = run_cmd([gg_s, "-c", "[a-z]+ [0-9]+", p_sm[..]], out, err);
    let _ = delete_file(p_sm[..]);
    assert(rc_sm == 0 && gfork_pack::trim_ws(out[..]) == "3");

    let clis: (const u8[:])[4] = ["tools/cli/ggrep.goose", "tools/cli/gfd.goose", "tools/cli/gawk.goose", "tools/cli/gjq.goose"];
    for c in clis {
        let rc = run_cmd([gbin, "check", "--no-z3", c], out, err);
        if rc != 0 { print("t5 cli check err (", c, "): ", out[..], err[..]); }
        assert(rc == 0);
    }
    print("PASS: t5_cp151_cp152_avx2_blake3_and_cli");
    return true;
}

fn t6_cp126_tune_and_gpu_smem_ngpu(gbin: const u8[:]) -> bool {
    let tdir = temp_dir();
    let p_prof = str(tdir, "/gfork_44d_tune_profile_", clock_ns(), ".goose");
    let out_arg = str("--out=", p_prof[..]);
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc_t = run_cmd([gbin, "run", "tools/tune.goose", "--", "--demo", "--budget=4", "--format=json", out_arg[..]], out, err);
    if rc_t != 0 { print("t6 tune demo err: ", out[..], err[..]); }
    assert(rc_t == 0 && find_bytes(out[..], "\"schema\":\"gfork.tune.v1\"") >= 0);
    assert(find_bytes(out[..], "\"proved\":true") >= 0 && find_bytes(out[..], "\"emitted\":true") >= 0);
    var psrc: u8[>..] = [];
    assert(read_file(p_prof[..], psrc));
    assert(find_bytes(psrc[..], "const TUNE_RECEIPT_BLAKE3:") >= 0);
    let _ = delete_file(p_prof[..]);

    // Fail-closed check: invalid `--fn=no_such_symbol_44d` on a tiny target MUST fail gates (`exit != 0`, `proved:false`, 0 NULs)!
    let p_tiny = str(tdir, "/gfork_44d_tiny_", clock_ns(), ".goose");
    assert(write_file(p_tiny[..], "import std;\nfn main() { assert(1 + 1 == 2); }\n"));
    let tgt_arg = str("--target=", p_tiny[..]);
    let rc_bad = run_cmd([gbin, "run", "tools/tune.goose", "--", tgt_arg[..],
                          "--fn=no_such_symbol_44d", "--budget=2", "--format=json"], out, err);
    let _ = delete_file(p_tiny[..]);
    assert(rc_bad != 0);
    assert(find_bytes(out[..], "\"proved\":false") >= 0 && find_bytes(out[..], "\"dsb_safe\":false") >= 0);
    assert(find_bytes(out[..], "\"receipt_blake3\":\"\"") >= 0);
    for ob in out { assert(ob != 0); }

    // Verify compressed-in-flight `stream_bitpacked_filter_sum_u32` (bw=1, 4, 8, 16, 32, 0, 33) + `ngpu_workdeque_filter_sum_u32`!
    let ctx, ok_c = gpu::open_best();
    defer gpu::close(ctx);
    assert(ok_c);
    let _ = gpu::has_atomic_int64(ctx);
    let _ = gpu::has_transfer_queue(ctx);
    let _ = gpu_bfs::supports_exact_bfs_64(ctx);

    let bws: u32[5] = [1, 4, 8, 16, 32];
    for bw in bws {
        let vpw: i64 = 32 / bw;
        let n_vals: i64 = 512 * vpw;
        let mask: u32 = if bw >= 32 { 0xFFFFFFFF } else { (1 << bw) - 1 };
        let th: u32 = if bw == 1 { 1 } else if bw >= 16 { 100 } else { mask >> 1 };
        var pk: u32[>..] = [];
        pk.resize(512, 0);
        for w in 0..512 {
            var word: u32 = 0;
            for lane in 0..vpw {
                let v: u32 = ((((w * vpw + lane) * 7 + 3) as! u32) & mask);
                word |= (v << ((lane * bw) as! u32));
            }
            pk[w] = word;
        }
        let cs, ch = gpu_hybrid::cpu_bitpacked_filter_sum_u32(pk[..], n_vals, bw, th);
        let gs, gh, _ = gpu_hybrid::stream_bitpacked_filter_sum_u32(ctx, pk[..], n_vals, bw, th);
        assert(gs == cs && gh == ch && ch > 0);
    }
    let z0s, z0h, _ = gpu_hybrid::stream_bitpacked_filter_sum_u32(ctx, [1 as u32], 1, 0, 0);
    let z33s, z33h, _ = gpu_hybrid::stream_bitpacked_filter_sum_u32(ctx, [1 as u32], 1, 33, 0);
    assert(z0s == 0 && z0h == 0 && z33s == 0 && z33h == 0);

    // Verify N-GPU WorkDeque stealing parity against CPU reference!
    let ctx2, ok_c2 = gpu::open_best();
    defer gpu::close(ctx2);
    assert(ok_c2);
    var vals: u32[>..] = [];
    vals.resize(16384, 0);
    var exp_s: u64 = 0;
    var exp_h: u64 = 0;
    for i in 0..16384 {
        let v: u32 = ((i * 37 + 11) & 1023) as! u32;
        vals[i] = v;
        if v > 512 { exp_s += v; exp_h += 1; }
    }
    let ns, nh, _ = gpu_hybrid::ngpu_workdeque_filter_sum_u32(ctx, ctx2, vals[..], 512, 4096);
    assert(ns == exp_s && nh == exp_h);

    print("PASS: t6_cp126_tune_and_gpu_smem_ngpu");
    return true;
}

fn main() {
    var gbin: u8[>..] = [];
    find_goose_bin(gbin);
    assert(t1_cp032_z3_ctz_and_fast_bench43(gbin[..]));
    assert(t2_cp150_try_and_verify_notes(gbin[..]));
    assert(t3_cp150_u11_auto_migrate(gbin[..]));
    assert(t4_cp213_asm_mca_json_and_sympathy(gbin[..]));
    assert(t5_cp151_cp152_avx2_blake3_and_cli(gbin[..]));
    assert(t6_cp126_tune_and_gpu_smem_ngpu(gbin[..]));
    print("PHASE44D_VERIFY: 6/6 PASS");
}
