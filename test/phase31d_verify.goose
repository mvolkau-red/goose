// Phase 31D Verification Suite:
//   1. `--audit --format=json` (+ native C package `c_sources` & deterministic `c_hash`)
//   2. `--verdict` `surviving_traps` breakdown (`bounds`, `div`, `overflow`, `assert`, `abort`) in JSON, SARIF 2.1.0 & text
//   3. `--comptime-trace` sorted duration + peak RSS summary footer
//   4. `--profile checked` (`-O3` speed + `GS_DEBUG=1` overflow/contract traps ON + fail-closed conflict guards)
//   5. `stdlib/prof.goose` JSON baseline save/compare + `--max-regress` + CLI parser
//   6. `docs/agents.md`, `docs/llms.txt` & 31C/31D living doc-sync integrity
import std, os, fs, proc, test, prof, json;

pure fn cs(s: const u8[:]) -> const u8[:] = s

fn main() {
    var r = test::begin(20261214);
    var exe: u8[>..] = [];
    let av = args();
    if av.len > 1 { exe.append(av[1]); }
    else if !env("GOOSE_BIN", exe) || exe.len == 0 { exe.clear(); exe.append("build/goose"); }
    let exe_s: const u8[:] = exe[..];

    var td: u8[>..] = []; let ok_td = temp_dir(td);
    assert(ok_td);
    var wdir: u8[>..] = [];
    fs::join(wdir, td[..], str("goose_p31d_", pid())[..]);
    let _ = fs::remove_tree(wdir[..]);
    assert(fs::make_dirs(wdir[..]));
    var ghome: u8[>..] = [];
    fs::join(ghome, wdir[..], "ghome");
    assert(fs::make_dirs(ghome[..]));
    let env_s = str("GOOSE_HOME=", ghome[..]);

    // ---- Test 1: `--audit --format=json` with native C package metadata ----
    {
        var ap: u8[>..] = [];
        fs::join(ap, wdir[..], "audit_sample.goose");
        let _ = write_file(ap[..], """
import std, cuda_rt;
trusted fn my_helper(x: i64) -> i64 = x + 1
fn main() {
    let n = cuda_rt::available();
    let _ = my_helper(n);
}
""");
        let rj = proc::run([exe_s, "check", "--audit", "--format=json", ap[..]], "", env_s[..]);
        let rt = proc::run([exe_s, "check", "--audit", ap[..]], "", env_s[..]);
        let rs_bad = proc::run([exe_s, "check", "--audit", "--format=sarif", ap[..]], "", env_s[..]);
        let rboth_bad = proc::run([exe_s, "check", "--audit", "--verdict", "--format=json", ap[..]], "", env_s[..]);
        let oj = str(rj.out[..], rj.err[..]);
        let ot = str(rt.out[..], rt.err[..]);
        var jr = json::reader(oj[..]);
        json::skip(jr);
        let audit_json_valid = json::finish(jr);
        test::check(r, "1_audit_format_json_and_native_packages",
                    rj.code == 0 && rt.code == 0 && rs_bad.code != 0 && rboth_bad.code != 0 &&
                    audit_json_valid &&
                    test::contains(oj[..], "\"extern_count\":") &&
                    test::contains(oj[..], "\"trusted_count\":") &&
                    test::contains(oj[..], "\"my_helper\"") &&
                    test::contains(oj[..], "\"native_packages\":[") &&
                    test::contains(oj[..], "\"cuda_rt\"") &&
                    test::contains(oj[..], "\"c_hash\":\"") &&
                    test::contains(oj[..], "\"c_sources\":[") &&
                    test::contains(oj[..], "\"c_headers\":[") &&
                    test::contains(oj[..], "cuda_rt.c") &&
                    test::contains(ot[..], "audit:"),
                    str("rc=", rj.code, "/", rt.code, "/", rs_bad.code, "/", rboth_bad.code,
                        " valid=", audit_json_valid, " out=", oj[..]));
    }

    // ---- Test 2: `--verdict` `surviving_traps` in JSON, SARIF 2.1.0 & text ----
    {
        var tp: u8[>..] = [];
        fs::join(tp, wdir[..], "traps_sample.goose");
        let _ = write_file(tp[..], """
import std, os;
fn risky(xs: const i64[:], i: i64, a: i64, b: i64) -> i64 {
    assert(a > 0);
    if b == 999 { abort("boom"); }
    let s = a + b;
    let q = s / b;
    return xs[i] + q;
}
fn main() {
    let arr: i64[3] = [1, 2, 3];
    let av = args();
    let _ = risky(arr[..], av.len, av.len - 2, av.len - 3);
}
""");
        let vj = proc::run([exe_s, "check", "--verdict", "--format=json", tp[..]], "", env_s[..]);
        let vs = proc::run([exe_s, "check", "--verdict", "--format=sarif", tp[..]], "", env_s[..]);
        let vt = proc::run([exe_s, "check", "--verdict", tp[..]], "", env_s[..]);

        // Zero-trap clean program must report `surviving_traps.total == 0`
        var cp: u8[>..] = [];
        fs::join(cp, wdir[..], "clean_traps.goose");
        let _ = write_file(cp[..], """
pure fn add_u(a: u64, b: u64) -> u64 = a + b
fn main() { let _ = add_u(1, 2); }
""");
        let vc = proc::run([exe_s, "check", "--verdict", "--format=json", cp[..]], "", env_s[..]);
        // Unary negation & checked narrowing casts must also be reported as overflow traps.
        var up: u8[>..] = [];
        fs::join(up, wdir[..], "unary_cast_traps.goose");
        let _ = write_file(up[..], """
import std, os;
fn neg_and_narrow(x: i64) -> i32 {
    let y = -x;
    return y as i32;
}
fn main() {
    let av = args();
    let _ = neg_and_narrow(av.len - 2);
}
""");
        let vu = proc::run([exe_s, "check", "--verdict", "--format=json", up[..]], "", env_s[..]);
        let vu_s = str(vu.out[..], vu.err[..]);

        let vj_s = str(vj.out[..], vj.err[..]);
        let vs_s = str(vs.out[..], vs.err[..]);
        let vt_s = str(vt.out[..], vt.err[..]);
        let vc_s = str(vc.out[..], vc.err[..]);

        test::check(r, "2_verdict_surviving_traps_json_sarif_and_text",
                    vj.code == 0 && vs.code == 0 && vt.code == 0 && vc.code == 0 && vu.code == 0 &&
                    test::contains(vj_s[..], "\"surviving_traps\":{") &&
                    test::contains(vj_s[..], "\"kind\":\"bounds\"") &&
                    test::contains(vj_s[..], "\"kind\":\"div\"") &&
                    test::contains(vj_s[..], "\"kind\":\"overflow\"") &&
                    test::contains(vj_s[..], "\"kind\":\"assert\"") &&
                    test::contains(vj_s[..], "\"kind\":\"abort\"") &&
                    test::contains(vs_s[..], "\"survivingTrapsTotal\":") &&
                    test::contains(vs_s[..], "\"goose/trap/bounds\"") &&
                    test::contains(vs_s[..], "\"goose/trap/div\"") &&
                    test::contains(vs_s[..], "\"goose/trap/overflow\"") &&
                    test::contains(vs_s[..], "\"goose/trap/assert\"") &&
                    test::contains(vs_s[..], "\"goose/trap/abort\"") &&
                    test::contains(vt_s[..], "traps:") &&
                    test::contains(vc_s[..], "\"surviving_traps\":{\"total\":0,") &&
                    test::contains(vu_s[..], "\"overflow\":3,"),
                    str("vj=", vj_s[..], " vc=", vc_s[..], " vu=", vu_s[..]));
    }

    // ---- Test 3: `--comptime-trace` sorted duration + peak RSS summary footer ----
    {
        var ctl: u8[>..] = [];
        fs::join(ctl, wdir[..], "ct_work.goose");
        let _ = write_file(ctl[..], """
namespace ct_work;
pure fn work(n: i64) -> i64 {
    var s: i64 = 0;
    for i in 0..n { s += (i * 3) ^ 7; }
    return s;
}
fn check_ok() {}
""");
        var ctp: u8[>..] = [];
        fs::join(ctp, wdir[..], "ct_trace_sample.goose");
        let _ = write_file(ctp[..], """
import std, comptime, ct_work;
let BAKED = #run ct_work::work(20000);
#check #run ct_work::check_ok();
fn main() { assert(BAKED != 0); }
""");
        let rc = proc::run([exe_s, "check", "--comptime-trace", ctp[..]], "", env_s[..]);
        let rc2 = proc::run([exe_s, "check", "--comptime-trace", ctp[..]], "", env_s[..]);
        let cerr = rc.err[..];
        let cerr2 = rc2.err[..];
        test::check(r, "3_comptime_trace_summary_footer",
                    rc.code == 0 && rc2.code == 0 &&
                    test::contains(cerr, "[comptime] summary (2 block(s),") &&
                    test::contains(cerr, "MiB | jit") &&
                    test::contains(cerr2, "[comptime] summary (2 block(s),") &&
                    test::contains(cerr2, "MiB | cached") &&
                    test::contains(cerr2, "ct_work::check_ok"),
                    str("code=", rc.code, "/", rc2.code, " err1=", cerr, " err2=", cerr2));
    }

    // ---- Test 4: `--profile checked` (-O3 + GS_DEBUG=1 + runtime contracts ON + fail-closed guards) ----
    {
        var pp: u8[>..] = [];
        fs::join(pp, wdir[..], "prof_checked.goose");
        let _ = write_file(pp[..], """
import std, os;
fn req_pos(x: i64) -> i64 requires x > 0 { return x + 1; }
fn add_signed(a: i64, b: i64) -> i64 { return a + b; }
fn main() {
    let av = args();
    if av.len > 1 && av[1] == "ovf" {
        let big: i64 = 9223372036854775807;
        let _ = add_signed(big, 1);
    } else if av.len > 1 && av[1] == "req" {
        let _ = req_pos(0);
    } else {
        var acc: u64 = 0;
        for i in 0..1000000 { acc += (i as u64) * 3; }
        print("dbg=", BUILD_DEBUG, " acc=", acc);
    }
}
""");
        var bin_chk: u8[>..] = [];
        fs::join(bin_chk, wdir[..], "prof_chk_bin");
        let b_chk = proc::run([exe_s, "build", "--profile", "checked", pp[..], "-o", bin_chk[..]], "", env_s[..]);
        var bin_real: u8[>..] = [];
        bin_real.append(bin_chk[..]);
        if !file_exists(bin_real[..]) && file_exists(str(bin_chk[..], ".exe")[..]) { bin_real.append(".exe"); }

        let r_ok = proc::run([cs(bin_real[..])], "", env_s[..]);
        let r_ovf = proc::run([cs(bin_real[..]), "ovf"], "", env_s[..]);
        let r_req = proc::run([cs(bin_real[..]), "req"], "", env_s[..]);

        // Fail-closed guards: `--profile checked --contracts=off`, `--profile checked --debug`,
        // `--profile bogus`, `--profile fast` on non-build verb, conflicting `--profile`, and idempotent dup.
        let r_bad_off = proc::run([exe_s, "build", "--profile=checked", "--contracts=off", pp[..], "-o", bin_chk[..]], "", env_s[..]);
        let r_bad_dbg = proc::run([exe_s, "build", "--profile=checked", "--debug", pp[..], "-o", bin_chk[..]], "", env_s[..]);
        let r_bad_val = proc::run([exe_s, "build", "--profile=bogus", pp[..], "-o", bin_chk[..]], "", env_s[..]);
        let r_bad_verb = proc::run([exe_s, "check", "--profile=fast", pp[..]], "", env_s[..]);
        let r_bad_conf = proc::run([exe_s, "build", "--profile=checked", "--profile=release", pp[..], "-o", bin_chk[..]], "", env_s[..]);
        let r_bad_def = proc::run([exe_s, "build", "--profile=checked", "-DGS_DEBUG=0", pp[..], "-o", bin_chk[..]], "", env_s[..]);
        let r_dup_ok = proc::run([exe_s, "build", "--profile=checked", "--profile=checked", "-DGS_DEBUG=1", pp[..], "-o", bin_chk[..]], "", env_s[..]);

        test::check(r, "4_profile_checked_o3_gs_debug_contracts_and_guards",
                    b_chk.code == 0 && r_ok.code == 0 &&
                    test::contains(r_ok.out[..], "dbg=true") &&
                    r_ovf.code != 0 && r_req.code != 0 &&
                    r_bad_off.code != 0 && r_bad_dbg.code != 0 && r_bad_val.code != 0 &&
                    r_bad_verb.code != 0 && r_bad_conf.code != 0 && r_bad_def.code != 0 && r_dup_ok.code == 0,
                    str("b=", b_chk.code, " ok=", r_ok.code, "(", trim(r_ok.out[..]), ")",
                        " ovf=", r_ovf.code, " req=", r_req.code,
                        " guards=", r_bad_off.code, "/", r_bad_dbg.code, "/", r_bad_val.code,
                        "/", r_bad_verb.code, "/", r_bad_conf.code, "/", r_bad_def.code, "/", r_dup_ok.code,
                        " berr=", b_chk.err[..]));
    }

    // ---- Test 5: `stdlib/prof.goose` JSON baseline save/compare + `--max-regress` + CLI parser ----
    {
        var bp: u8[>..] = [];
        fs::join(bp, wdir[..], "baseline.json");
        let base_m: prof::Metric[2] = [
            prof::Metric { name: "throughput", unit: "M/s", value: 100.0, higher_is_better: true },
            prof::Metric { name: "p99_ms", unit: "ms", value: 10.0, higher_is_better: false },
        ];
        let saved = prof::save_baseline(bp[..], base_m[..]);
        let ok_cand: prof::Metric[2] = [
            prof::Metric { name: "throughput", unit: "M/s", value: 98.0, higher_is_better: true },
            prof::Metric { name: "p99_ms", unit: "ms", value: 10.2, higher_is_better: false },
        ];
        var rep_ok: u8[>..] = [];
        let pass_ok = prof::check_baseline(bp[..], ok_cand[..], 5.0, rep_ok);

        let bad_cand: prof::Metric[2] = [
            prof::Metric { name: "throughput", unit: "M/s", value: 85.0, higher_is_better: true },
            prof::Metric { name: "p99_ms", unit: "ms", value: 10.0, higher_is_better: false },
        ];
        var rep_bad: u8[>..] = [];
        let pass_bad = prof::check_baseline(bp[..], bad_cand[..], 5.0, rep_bad);

        // NaN, ±inf, and 0.0 throughput collapse must ALWAYS flag as regressions; whitespace JSON & object scoping must work.
        let d_zero = prof::compare(100.0, 0.0, true, 5.0);
        let nan_v = 0.0 / 0.0;
        let inf_v = 1.0 / 0.0;
        let d_nan = prof::compare(100.0, nan_v, true, 5.0);
        let d_inf = prof::compare(100.0, inf_v, true, 5.0);
        let ws_json = "{\"metrics\": [ {\"name\": \"noval\"}, {\"name\": \"ws_metric\", \"value\": 42.5} ]}";
        let ws_v, ws_ok = prof::baseline_lookup(ws_json, "ws_metric");
        let _, noval_ok = prof::baseline_lookup(ws_json, "noval");

        let fake_av: (const u8[:])[5] = ["bench", "--baseline", "b.json", "--max-regress", "7.5%"];
        var p_b: u8[>..] = [];
        var p_s: u8[>..] = [];
        var p_m: f64     = 0.0;
        prof::parse_baseline_args(fake_av[..], p_b, p_s, p_m);
        let inf_av: (const u8[:])[3] = ["bench", "--max-regress", "inf"];
        var p_b2: u8[>..] = [];
        var p_s2: u8[>..] = [];
        var p_m2: f64     = 0.0;
        prof::parse_baseline_args(inf_av[..], p_b2, p_s2, p_m2, 5.0);
        test::check(r, "5_prof_json_baseline_save_compare_and_cli_args",
                    saved && pass_ok && !pass_bad &&
                    test::contains(rep_bad[..], "REGRESSION") &&
                    d_zero.regressed && d_nan.regressed && d_inf.regressed &&
                    ws_ok && ws_v > 42.4 && ws_v < 42.6 && !noval_ok &&
                    p_b[..] == "b.json" && p_s.len == 0 && p_m > 7.4 && p_m < 7.6 &&
                    p_m2 > 4.9 && p_m2 < 5.1,
                    str("saved=", saved, " ok=", pass_ok, " bad=", pass_bad,
                        " z=", d_zero.regressed, " nan=", d_nan.regressed, " inf=", d_inf.regressed,
                        " ws=", ws_ok, "/", ws_v, " nv=", noval_ok, " p=", p_b[..], "/", p_m, "/", p_m2));
    }

    // ---- Test 6: `docs/agents.md`, `docs/llms.txt` & 31C/31D living doc-sync ----
    {
        let ag, ok_ag = read_file("docs/agents.md");
        let ll, ok_ll = read_file("docs/llms.txt");
        let cf, ok_cf = read_file("docs/gfork_cli_flags.md");
        let ct, ok_ct = read_file("docs/gfork_comptime.md");
        let vf, ok_vf = read_file("docs/gfork_verification_and_formal.md");
        test::check(r, "6_agents_md_llms_txt_and_living_doc_sync",
                    ok_ag && ok_ll && ok_cf && ok_ct && ok_vf &&
                    test::contains(ag[..], "4-Sigil") &&
                    test::contains(ll[..], "agents.md") &&
                    test::contains(cf[..], "--profile") &&
                    test::contains(cf[..], "surviving_traps") &&
                    test::contains(ct[..], "ct_badge_sym") &&
                    test::contains(vf[..], "gpu_bfs.goose") &&
                    test::contains(vf[..], "@spec::model"),
                    str("files=", ok_ag, ok_ll, ok_cf, ok_ct, ok_vf));
    }

    let _ = fs::remove_tree(wdir[..]);
    let rc = test::finish(r, "phase31d_verify");
    if rc != 0 { exit(rc); }
}
