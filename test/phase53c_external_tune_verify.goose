// Stage 53C (`53C-EXTERNAL-TUNE`): Comprehensive 98/2 End-to-End Verification Suite
// Tests:
//   1. `tools/tune.goose --self-test` (9/9) + `gfork_opt::superopt_self_test()` + `gfork_mem::mem_49a_self_test()`
//   2. `stdlib/cas.goose` worktree `.git` (`gitdir:`/`commondir` + `worktrees/` fallback) + `is_cold_judge()` + `format_cold_judge_env()`
//   3. `stdlib/gpu_vopr.goose` Stage-A `preflight_cfg()` + prime-stride `104729` audit determinism
//   4. `tools/tune.goose --oracle-cmd` persistent NDJSON `gfork.oracle.v1` (`eval`, `eval_batch` K-variant batching, `pair`, `quit`)
//      + `QdArchive` + `pareto_hv` + `GFORK_FINAL_COLD=1` cold confirmation + `--out=<file>.json` portable profile + `judge_manifest_blake3`
//   5. Host-fingerprinted `opt_eval1` CAS warm hit (`cas_hits >= 1`) vs `GFORK_FINAL_COLD=1` 100% cold miss (`cas_hits == 0`)
//   6. `tools/tune.goose --mode=thresholds --oracle-cmd` (`pair` verb + fresh cold confirm) + built-in `--mode=thresholds`
//   7. Fail-closed negative gates: B-C-B `DRIFT_ABORT`, Stage-A invalid `--gpu-block=33`, missing `--fixtures`
//   8. `goose check --no-z3` standalone leaf check on `tools/tune.goose`

import std, os, fs, proc, cas, gpu_vopr;
import gfork_opt from "../packages/gfork_opt";
import gfork_mem from "../packages/gfork_mem";

fn run_g(gbin: const u8[:], argv_rest: const (const u8[:])[:], out_s: u8[>..]&, err_s: u8[>..]&,
         env_nul: const u8[:] = "") -> i64 {
    out_s.clear(); err_s.clear();
    var argv: (const u8[:])[>..] = [];
    argv.push(gbin);
    for a in argv_rest { argv.push(a); }
    return proc::run_args(argv[..], out_s, err_s, "", env_nul, 120000);
}

fn main() {
    var gbin: u8[>..] = [];
    if !env("GOOSE_BIN", gbin) || gbin.len == 0 {
        resolve_goose_bin(gbin);
    }
    var td: u8[>..] = [];
    assert(temp_dir(td));
    var work: u8[>..] = [];
    format(work, td[..], "/gfork_p53c_ext_tune_", pid(), "_", clock_ns());
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    var so: u8[>..] = [];
    var se: u8[>..] = [];

    // 1. Core package self-tests: `superopt_self_test` (TabuSet multiset, host-fp CAS, B-C-B) & `mem_49a_self_test` (11-lang, noise ratio, 32-line clones)
    assert(gfork_opt::superopt_self_test());
    assert(gfork_mem::mem_49a_self_test());
    assert(run_g(gbin[..], ["run", "--no-z3", "tools/tune.goose", "--", "--self-test", "--format=json"], so, se) == 0 &&
           find_bytes(so[..], "\"pass\":true") >= 0);
    print("PASS [1/8]: superopt_self_test + mem_49a_self_test (11-lang/ratio-gate/window-clones) + tune --self-test (9/9)");

    // 2. `stdlib/cas.goose`: worktree `.git` (`gitdir:`/`commondir` + `worktrees/` fallback) & cold-judge env bypass
    let wt_base = fs::join(work[..], "wt_test");
    let main_r  = fs::join(wt_base[..], "repo_main");
    let wt1     = fs::join(wt_base[..], "wt_commondir");
    let wt2     = fs::join(wt_base[..], "wt_fallback");
    let gd1     = fs::join(main_r[..], ".git/worktrees/wt1");
    let gd2     = fs::join(main_r[..], ".git/worktrees/wt2");
    assert(fs::make_dirs(fs::join(main_r[..], ".gfork/cas")[..]));
    assert(fs::make_dirs(gd1[..]));
    assert(fs::make_dirs(gd2[..]));
    assert(fs::make_dirs(wt1[..]));
    assert(fs::make_dirs(wt2[..]));
    assert(write_file(fs::join(main_r[..], ".gfork/store.v1")[..], "store_id=wt_verify\n"));
    assert(write_file(fs::join(gd1[..], "commondir")[..], "../..\n"));
    assert(write_file(fs::join(wt1[..], ".git")[..], str("gitdir: ", gd1[..], "\n")[..]));
    // wt2 intentionally has NO `commondir` -> exercises `worktrees/` parent fallback!
    assert(write_file(fs::join(wt2[..], ".git")[..], str("gitdir: ", gd2[..], "\n")[..]));
    var cas1: u8[>..] = [];
    var cas2: u8[>..] = [];
    assert(cas::walk_up_gfork_store(wt1[..], cas1) && find_bytes(cas1[..], "repo_main/.gfork/cas") >= 0);
    assert(cas::walk_up_gfork_store(wt2[..], cas2) && find_bytes(cas2[..], "repo_main/.gfork/cas") >= 0);
    assert(cas1[..] == cas2[..]);
    var cold_env: u8[>..] = [];
    let cold_empty = fs::join(work[..], "cold_empty");
    assert(fs::make_dirs(cold_empty[..]));
    cas::format_cold_judge_env(cold_empty[..], cold_env);
    assert(find_bytes(cold_env[..], "GFORK_FINAL_COLD=1") >= 0 &&
           find_bytes(cold_env[..], "GOOSE_NO_Z3_CACHE=1") >= 0 &&
           find_bytes(cold_env[..], "GOOSE_CAS_DIR=") >= 0);
    print("PASS [2/8]: stdlib/cas.goose worktree .git (commondir + worktrees fallback) & cold-judge env");

    // 3. `stdlib/gpu_vopr.goose`: Stage-A preflight_cfg + prime-stride 104729 non-winner audit
    var gerr: u8[>..] = [];
    assert(gpu_vopr::preflight_cfg(gpu_vopr::GpuVoprCfg { num_seeds: 8192, block_x: 256, .. }, 1024, gerr));
    assert(!gpu_vopr::preflight_cfg(gpu_vopr::GpuVoprCfg { num_seeds: 8192, block_x: 48, .. }, 1024, gerr));
    assert(!gpu_vopr::preflight_cfg(gpu_vopr::GpuVoprCfg { num_seeds: 8192, block_x: 512, .. }, 256, gerr));
    let a0 = gpu_vopr::audit_seed_for_wave(gpu_vopr::GpuVoprCfg { base_seed: 100, num_seeds: 4096, .. }, 0);
    let a1 = gpu_vopr::audit_seed_for_wave(gpu_vopr::GpuVoprCfg { base_seed: 100, num_seeds: 4096, .. }, 1);
    let a2 = gpu_vopr::audit_seed_for_wave(gpu_vopr::GpuVoprCfg { base_seed: 100, num_seeds: 4096, .. }, 2);
    assert(a0 == 200 && a1 == 100 + ((100 + 104729) % 4096) && a1 != a2);
    print("PASS [3/8]: stdlib/gpu_vopr.goose Stage-A preflight_cfg + prime-stride 104729 audit");

    // Build a fast pure-Goose persistent NDJSON `gfork.oracle.v1` mock worker binary (0 external Python/Node deps!)
    let worker_src = fs::join(work[..], "mock_oracle.goose");
    let worker_ext = if TARGET_OS == "windows" { ".exe" } else { "" };
    let worker_bin = fs::join(work[..], str("mock_oracle", worker_ext)[..]);
    let worker_code = """
import std, os, json;
fn main() {
    var drift_mode = false;
    let av = args();
    for a in av { if a == "--drift" { drift_mode = true; } }
    var cold_v: u8[>..] = [];
    let is_cold = env("GFORK_FINAL_COLD", cold_v) && cold_v[..] == "1";
    var b_eval_calls: i64 = 0;
    var line: u8[>..] = [];
    while read_line(line) {
        if line.len == 0 { continue; }
        var jr = json::reader(line[..]);
        var op: u8[>..] = [];
        var sc: u8[>..] = [];
        var cfg0: f64 = 1.0; var cfg1: f64 = 128.0; var cfg2: f64 = 0.0; var cfg3: f64 = 0.0;
        var n_pairs: i64 = 8; var sz_n: i64 = 256;
        var is_canary = false;
        var var_costs: f64[>..] = [];
        var var_szs: f64[>..] = [];
        json::each_member(jr) { key =>
            if key == "op" { op.clear(); op.append(json::read_string(jr, sc)); }
            else if key == "canary" { is_canary = json::read_bool(jr); }
            else if key == "n" { n_pairs = json::read_int(jr); }
            else if key == "size" { sz_n = json::read_int(jr); }
            else if key == "cfg" {
                var ci: i64 = 0;
                json::each_element(jr) {
                    let v = json::read_number(jr);
                    if ci == 0 { cfg0 = v; } else if ci == 1 { cfg1 = v; }
                    else if ci == 2 { cfg2 = v; } else if ci == 3 { cfg3 = v; }
                    ci += 1;
                };
            } else if key == "variants" {
                json::each_element(jr) {
                    var vi: i64 = 0; var u: f64 = 1.0; var t: f64 = 128.0; var br: f64 = 0.0;
                    json::each_element(jr) {
                        let v = json::read_number(jr);
                        if vi == 0 { u = v; } else if vi == 1 { t = v; } else if vi == 3 { br = v; }
                        vi += 1;
                    };
                    var_costs.push(100.0 / max(1.0, u) + t * 0.05 - br * 5.0);
                    var_szs.push(u * 40.0 + (if br > 0.5 { 10.0 } else { 30.0 }));
                };
            } else { json::skip(jr); }
        };
        let _ = json::finish(jr);
        line.clear();
        if op[..] == "quit" { break; }
        var resp: u8[>..] = [];
        if op[..] == "eval" {
            if is_canary || cfg0 <= 0.0 {
                write_stdout("{\"ok\":true,\"exact\":false,\"cost\":1e12}\n");
                continue;
            }
            var c0 = 100.0 / max(1.0, cfg0) + cfg1 * 0.05 - cfg3 * 5.0;
            if drift_mode && is_cold {
                b_eval_calls += 1;
                if (b_eval_calls % 3) == 0 { c0 = c0 * 2.0; }
            }
            let c1 = cfg0 * 40.0 + (if cfg3 > 0.5 { 10.0 } else { 30.0 });
            format(resp, "{\"ok\":true,\"exact\":true,\"objs\":[", c0, ",", c1, "],\"bd\":[", cfg0 * 10.0, ",", cfg1, "]}\n");
            write_stdout(resp[..]);
        } else if op[..] == "eval_batch" {
            resp.append("{\"ok\":true,\"results\":[");
            for k in 0..var_costs.len {
                if k > 0 { resp.push(','); }
                format(resp, "{\"ok\":true,\"exact\":true,\"objs\":[", var_costs[k], ",", var_szs[k], "],\"bd\":[", k * 25.0 + 10.0, ",", var_szs[k], "]}");
            }
            resp.append("]}\n");
            write_stdout(resp[..]);
        } else if op[..] == "pair" {
            let np = clamp(n_pairs, 4, 16);
            let base_c: f64 = sz_n * 2.0;
            let cand_c: f64 = 200.0 + sz_n * 0.5;
            resp.append("{\"ok\":true,\"a\":[");
            for k in 0..np { if k > 0 { resp.push(','); } format(resp, base_c + k * 0.01); }
            resp.append("],\"b\":[");
            for k in 0..np { if k > 0 { resp.push(','); } format(resp, cand_c + k * 0.01); }
            resp.append("]}\n");
            write_stdout(resp[..]);
        }
    }
}
""";
    assert(write_file(worker_src[..], worker_code));
    assert(run_g(gbin[..], ["build", "--no-z3", "-o", worker_bin[..], worker_src[..]], so, se) == 0);

    // 4. Persistent NDJSON `gfork.oracle.v1` + `--batch-k=4` + `--fixtures=` + `--out=best.json` + cold confirmation!
    let fix_file = fs::join(work[..], "fixture.dat");
    assert(write_file(fix_file[..], "deterministic_fixture_v1\n"));
    let out_json = fs::join(work[..], "best_profile.json");
    let iso_cas  = fs::join(work[..], "iso_cas");
    assert(fs::make_dirs(iso_cas[..]));
    var iso_env: u8[>..] = [];
    iso_env.append("GFORK_STORE="); iso_env.push(0);
    iso_env.append("GOOSE_CAS_DIR="); iso_env.append(iso_cas[..]); iso_env.push(0);

    let ocmd_flag = str("--oracle-cmd=", worker_bin[..]);
    let fix_flag  = str("--fixtures=", fix_file[..]);
    let out_flag  = str("--out=", out_json[..]);
    let rc_o1 = run_g(gbin[..], ["run", "--no-z3", "tools/tune.goose", "--",
                                 ocmd_flag[..], fix_flag[..], out_flag[..],
                                 "--batch-k=4", "--budget=8", "--format=json"], so, se, iso_env[..]);
    assert(rc_o1 == 0);
    assert(find_bytes(so[..], "\"proved\":true") >= 0 &&
           find_bytes(so[..], "\"cold_confirmed\":true") >= 0 &&
           find_bytes(so[..], "\"drift_abort\":false") >= 0 &&
           find_bytes(so[..], "\"batch_calls\":0") < 0 &&
           find_bytes(so[..], "\"qd_filled\":0") < 0 &&
           find_bytes(so[..], "\"judge_manifest_blake3\":\"") >= 0);
    var prof_txt: u8[>..] = [];
    assert(read_file(out_json[..], prof_txt) &&
           find_bytes(prof_txt[..], "\"schema\":\"gfork.tune.profile.v1\"") >= 0 &&
           find_bytes(prof_txt[..], "\"judge_manifest_blake3\":\"") >= 0 &&
           find_bytes(prof_txt[..], "\"receipt_blake3\":\"") >= 0);
    print("PASS [4/8]: persistent NDJSON gfork.oracle.v1 + K-variant batching + QdArchive + cold confirm + best.json");

    // 5. Warm `opt_eval1` CAS hit (`cas_hits >= 1`) vs `GFORK_FINAL_COLD=1` 100% cold miss (`cas_hits == 0`)!
    let rc_warm = run_g(gbin[..], ["run", "--no-z3", "tools/tune.goose", "--",
                                   ocmd_flag[..], fix_flag[..],
                                   "--batch-k=4", "--budget=8", "--format=json"], so, se, iso_env[..]);
    assert(rc_warm == 0 && find_bytes(so[..], "\"cas_hits\":0") < 0);
    var cold_run_env: u8[>..] = [];
    cold_run_env.append(iso_env[..]);
    cold_run_env.append("GFORK_FINAL_COLD=1"); cold_run_env.push(0);
    let rc_cold = run_g(gbin[..], ["run", "--no-z3", "tools/tune.goose", "--",
                                   ocmd_flag[..], fix_flag[..],
                                   "--batch-k=4", "--budget=8", "--format=json"], so, se, cold_run_env[..]);
    assert(rc_cold == 0 && find_bytes(so[..], "\"cas_hits\":0") >= 0);
    print("PASS [5/8]: host-fingerprinted opt_eval1 warm CAS hit vs GFORK_FINAL_COLD=1 100% cold miss");

    // 6. `--mode=thresholds --oracle-cmd` (`pair` verb bisection near analytic 133 + fresh cold confirm)!
    let rc_th = run_g(gbin[..], ["run", "--no-z3", "tools/tune.goose", "--",
                                 "--mode=thresholds", ocmd_flag[..], "--lo=16", "--hi=1024",
                                 "--format=json"], so, se, iso_env[..]);
    assert(rc_th == 0 && find_bytes(so[..], "\"ok\":true") >= 0 &&
           find_bytes(so[..], "\"cold_confirmed\":true") >= 0 &&
           find_bytes(so[..], "\"cand_wins_hi\":true") >= 0);
    print("PASS [6/8]: --mode=thresholds --oracle-cmd (NDJSON pair bisection + fresh cold confirmation)");

    // 7. Fail-closed negative gates: B-C-B DRIFT_ABORT, invalid Stage-A `--gpu-block=33`, missing `--fixtures`!
    let ocmd_drift = str("--oracle-cmd=", worker_bin[..], " --drift");
    let rc_drift = run_g(gbin[..], ["run", "--no-z3", "tools/tune.goose", "--",
                                    ocmd_drift[..], "--budget=4", "--max-drift=0.05", "--format=json"], so, se, iso_env[..]);
    assert(rc_drift != 0 && find_bytes(so[..], "\"drift_abort\":true") >= 0);
    let rc_gbad = run_g(gbin[..], ["run", "--no-z3", "tools/tune.goose", "--",
                                   "--demo", "--gpu-block=33", "--format=json"], so, se, iso_env[..]);
    assert(rc_gbad != 0 && find_bytes(se[..], "Stage-A preflight failed") >= 0);
    let rc_fbad = run_g(gbin[..], ["run", "--no-z3", "tools/tune.goose", "--",
                                   "--demo", "--fixtures=nonexistent_fixture_53c.dat", "--format=json"], so, se, iso_env[..]);
    assert(rc_fbad != 0 && find_bytes(se[..], "Stage-A preflight failed") >= 0);
    print("PASS [7/8]: fail-closed negative gates (DRIFT_ABORT + invalid gpu_vopr preflight + missing fixture)");

    // 8. `goose check --no-z3` standalone clean check on `tools/tune.goose`
    assert(run_g(gbin[..], ["check", "--no-z3", "tools/tune.goose"], so, se) == 0);
    print("PASS [8/8]: goose check --no-z3 tools/tune.goose clean");
    print("PASS: phase53c_external_tune_verify (8/8 tracks passed)");
}
