// Stage 34C Step 0 Comprehensive Verification Suite (`test/phase34c_step0_verify.goose`):
//   1. Double `WRAP_FN` collision fix (`ast.wrap_uid++`)
//   2. `--comptime-strict` / `--comptime-pure` checked BEFORE `checkcache` load + JIT purity enforcement
//   3. One-Way Phase Ratchet (`Synthesize -> Freeze -> Verify`): post-WRAP_FN call caught by frozen checker
//   4. Origin-tagged `MayMutateSealed`: external `WRAP_FN` cannot mutate `sealed struct` fields
//   5. `--audit` `comptime_tcb`, `--verdict` 3 buckets (`program`/`package`/`stdlib`) + `shadow_tested`, forged badge guard
//   6. Stage-0 C++ const AST note evaluator (`const-eval`) + BLAKE3 64-hex cache key
//   7. `BUILD_MODE` across run/test/build/check + Level-1 `app::wire` + 2-phase `produce`/`assemble` ordering
//   8. Stage-1 `DT_*` `(file, line)` + `decl_notes_by` + `//#line` + `--diagnostics json` `"generated": true`
//   9. 2-Tier `packages/gfork_cluster/` imports (`gfork_vsr`, `gfork_2pc`, `gfork_wire`, `merkle_log`, `gfork_cluster`)
import std, os, fs, proc, test, binary, gfork_core, gfork_2pc, gfork_vsr, gfork_wire, merkle_log, gfork_cluster;

fn req(cond: bool, msg: const u8[:]) {
    if !cond { abort(msg); }
}

fn find_goose_exe() -> u8[>..] {
    var exe: u8[>..] = [];
    if env("GOOSE_EXE", exe) && exe.len > 0 { return exe; }
    if file_exists("build_win/goose.exe") { exe.append("build_win/goose.exe"); return exe; }
    if file_exists("build/goose") { exe.append("build/goose"); return exe; }
    if file_exists("./goose") { exe.append("./goose"); return exe; }
    exe.append("goose");
    return exe;
}

fn has_str(hay: const u8[:], needle: const u8[:]) -> bool {
    return find_bytes(hay, needle) >= 0;
}

fn main() {
    let exe_b = find_goose_exe();
    let exe: const u8[:] = exe_b[..];
    var td: u8[>..] = [];
    req(temp_dir(td), "temp_dir failed");
    let wdir = fs::join(td[..], str("gfork_p34c_step0_", pid())[..]);
    let _ = fs::make_dirs(wdir[..]);
    defer { let _ = fs::remove_tree(wdir[..]); }

    var suite = test::begin();

    // -------------------------------------------------------------------------
    // 1. Double `WRAP_FN` on same value-returning function (`ast.wrap_uid++`)
    // -------------------------------------------------------------------------
    {
        let p = fs::join(wdir[..], "t1_double_wrap.goose");
        let _ = write_file(p[..], """
import std;
#import comptime;
#check #run ct_wrap_fn("add_one", "trace += 1;", "trace += 10;");
#check #run ct_wrap_fn("add_one", "trace += 100;", "trace += 1000;");

var trace: i64 = 0;

fn add_one(x: i64) -> i64 {
    return x + 1;
}

fn main() {
    let r = add_one(41);
    assert(r == 42);
    assert(trace == 1111);
    print("WRAP2_OK");
}
""");
        let rc = proc::run([exe, "run", "--no-z3", p[..]], "", "");
        test::check(suite, "1_double_wrap_fn_no_collision",
                    rc.code == 0 && has_str(rc.out[..], "WRAP2_OK"),
                    str("code=", rc.code, " out=", rc.out[..], " err=", rc.err[..]));
    }

    // -------------------------------------------------------------------------
    // 2. `--comptime-strict` / `--comptime-pure` checked BEFORE `checkcache` load
    //    + JIT `#check #run` purity enforcement
    // -------------------------------------------------------------------------
    {
        let p_helper = fs::join(wdir[..], "t2_chk_helper.goose");
        let _ = write_file(p_helper[..], """
import std, os, comptime;
fn impure_chk() {
    var b: u8[>..] = [];
    let _ = env("PATH", b);
    emit("");
}
pure fn pure_chk() {
    let _ = decl_fns();
}
""");
        let p_nat = fs::join(wdir[..], "t2_native_strict.goose");
        let _ = write_file(p_nat[..], """
import std;
#import comptime;
#comptime(native)
#check #run emit("");
fn main() { print("NAT_OK"); }
""");
        let r1 = proc::run([exe, "run", "--no-z3", p_nat[..]], "", "");
        let r2 = proc::run([exe, "run", "--no-z3", "--comptime-strict", p_nat[..]], "", "");
        let r3 = proc::run([exe, "run", "--no-z3", "--comptime-pure", p_nat[..]], "", "");

        let p_imp = fs::join(wdir[..], "t2_impure_chk.goose");
        let _ = write_file(p_imp[..], """
import std;
#import .t2_chk_helper;
#check #run impure_chk();
fn main() { print("IMP_OK"); }
""");
        let ri1 = proc::run([exe, "run", "--no-z3", p_imp[..]], "", "");
        let ri2 = proc::run([exe, "run", "--no-z3", "--comptime-pure", p_imp[..]], "", "");

        let p_pur = fs::join(wdir[..], "t2_pure_chk.goose");
        let _ = write_file(p_pur[..], """
import std;
#import .t2_chk_helper;
#check #run pure_chk();
fn main() { print("PUR_OK"); }
""");
        let rp1 = proc::run([exe, "run", "--no-z3", "--comptime-pure", p_pur[..]], "", "");
        let _ = p_helper;

        test::check(suite, "2_strict_pure_before_cache_and_jit_purity",
                    r1.code == 0 && r2.code != 0 && r3.code != 0 &&
                    ri1.code == 0 && ri2.code != 0 && rp1.code == 0 && has_str(rp1.out[..], "PUR_OK"),
                    str("r1=", r1.code, " r2=", r2.code, " r3=", r3.code,
                        " ri1=", ri1.code, " ri2=", ri2.code, " rp1=", rp1.code,
                        " err_r1=", r1.err[..], " err_ri2=", ri2.err[..], " err_rp1=", rp1.err[..]));
    }

    // -------------------------------------------------------------------------
    // 3. One-Way Phase Ratchet (`Synthesize -> Freeze -> Verify`)
    // -------------------------------------------------------------------------
    {
        let p_chk = fs::join(wdir[..], "t3_ratchet_chk.goose");
        let _ = write_file(p_chk[..], """
import std, comptime;

fn inject_io() {
    ct_insert_before("sim_step", "var _b: u8[>..] = []; let _ = env(\"X\", _b);");
}

fn verify_no_os_in_sim() {
    let pool = decl_pool();
    let fns = decl_fns();
    let nodes = decl_body_nodes();
    for fi in 0..fns.len {
        if decl_str(pool, fns[fi].name) != "sim_step" { continue; }
        for bn in nodes {
            if bn.fn_ == fi && bn.kind == BODY_CALL {
                let tgt = decl_str(pool, bn.target);
                if find_bytes(tgt, "env") >= 0 {
                    check_error("t3_ratchet.goose", bn.line, "RATCHET_CAUGHT_INJECTED_OS_CALL");
                }
            }
        }
    }
}
""");
        let p_main = fs::join(wdir[..], "t3_ratchet.goose");
        let _ = write_file(p_main[..], """
import std, os;
#import .t3_ratchet_chk;
#check #run inject_io();
#check #run verify_no_os_in_sim();

fn sim_step(x: i64) -> i64 { return x + 1; }
fn main() { let _ = sim_step(1); }
""");
        let _ = p_chk;
        let rc = proc::run([exe, "check", "--no-z3", p_main[..]], "", "");
        test::check(suite, "3_one_way_phase_ratchet_catches_post_edit_call",
                    rc.code != 0 && has_str(rc.err[..], "RATCHET_CAUGHT_INJECTED_OS_CALL"),
                    str("code=", rc.code, " err=", rc.err[..]));
    }

    // -------------------------------------------------------------------------
    // 4. Origin-Tagged `MayMutateSealed` (External `WRAP_FN` Denied!)
    // -------------------------------------------------------------------------
    {
        let p_vault = fs::join(wdir[..], "t4_vault.goose");
        let _ = write_file(p_vault[..], """
namespace vault;
import std;

sealed struct Vault invariant self.bal >= 0 {
    bal: i64 = 0,
}

fn make(x: i64) -> Vault requires x >= 0 {
    return Vault { bal: x };
}

fn deposit(v: Vault&, amt: i64) requires amt >= 0 {
    v.bal += amt;
}
""");
        let p_evil = fs::join(wdir[..], "t4_evil.goose");
        let _ = write_file(p_evil[..], """
import std, t4_vault;
#import comptime;
// External file attempts to smuggle a sealed field mutation into `vault::deposit` via `WRAP_FN`:
#check #run ct_wrap_fn("vault::deposit", "v.bal = -999;", "");

fn main() {
    var v = vault::make(10);
    vault::deposit(v, 5);
    print(v.bal);
}
""");
        let _ = p_vault;
        let rc = proc::run([exe, "check", "--no-z3", p_evil[..]], "", "");
        test::check(suite, "4_external_wrap_fn_cannot_mutate_sealed",
                    rc.code != 0 && has_str(rc.err[..], "sealed"),
                    str("code=", rc.code, " err=", rc.err[..]));
    }

    // -------------------------------------------------------------------------
    // 5. `--audit` `comptime_tcb` + `--verdict` 3 buckets + `shadow_tested` + Forged Badge Guard
    // -------------------------------------------------------------------------
    {
        let p = fs::join(wdir[..], "t5_verdict_audit.goose");
        let _ = write_file(p[..], """
import std, checks;
#import comptime;

pure fn add_ref(a: i64, b: i64) -> i64 { return a + b; }

@verify::shadow("add_ref")
fn add_fast(a: i64, b: i64) -> i64 { return a + b; }

#check #run checks::verify_shadow_externs();
#check #run ct_badge_sym("add_fast", "✓ proved");

fn main() {
    assert(add_fast(2, 3) == 5);
}
""");
        let rc_v = proc::run([exe, "check", "--verdict", "--format=json", p[..]], "", "");
        let rc_a = proc::run([exe, "check", "--no-z3", "--audit", "--format=json", p[..]], "", "");
        // Also verify `--release` with SHADOW_CHECK + another WRAP_FN does NOT trigger frozen ratchet error!
        let p_rel = fs::join(wdir[..], "t5_rel_shadow.goose");
        let _ = write_file(p_rel[..], """
import std, checks;
#import comptime;
pure fn f_ref(x: i64) -> i64 { return x + 1; }
@verify::shadow("f_ref")
fn f_fast(x: i64) -> i64 { return x + 1; }
fn g(x: i64) -> i64 { return x; }
#check #run checks::verify_shadow_externs();
#check #run ct_wrap_fn("g", "", "");
fn main() { assert(f_fast(1) == 2 && g(3) == 3); }
""");
        let rc_rel = proc::run([exe, "build", "--release", "--no-z3", p_rel[..], "-o", fs::join(wdir[..], "t5_rel_bin")[..]], "", "");
        let v_all = str(rc_v.out[..], rc_v.err[..]);
        let a_all = str(rc_a.out[..], rc_a.err[..]);
        let v_ok = rc_v.code == 0 && rc_rel.code == 0 &&
                   has_str(v_all[..], "\"buckets\":{\"program\":") &&
                   has_str(v_all[..], "\"package\":") &&
                   has_str(v_all[..], "\"stdlib\":") &&
                   has_str(v_all[..], "\"shadow_tested\":[{\"fn\":\"add_fast\",\"ref\":\"add_ref\"") &&
                   has_str(rc_v.err[..], "ignoring reserved compiler proof badge");
        let a_ok = rc_a.code == 0 && has_str(a_all[..], "\"comptime_tcb\":[");
        test::check(suite, "5_audit_tcb_verdict_buckets_shadow_and_badge_guard",
                    v_ok && a_ok,
                    str("v_code=", rc_v.code, " a_code=", rc_a.code, " rel_code=", rc_rel.code,
                        " rel_err=", rc_rel.err[..], " v=", v_all[..], " a=", a_all[..]));
    }

    // -------------------------------------------------------------------------
    // 6. Stage-0 C++ Const AST Note Eval (`const-eval`) + BLAKE3 64-hex cache key
    // -------------------------------------------------------------------------
    {
        let p_helper = fs::join(wdir[..], "t6_note_gen.goose");
        let _ = write_file(p_helper[..], """
import std, comptime, web_routes;
fn emit_cnt() {
    let pool = decl_pool();
    let rts = notes<web::Route>(pool);
    emit(str("const N_ROUTES: i64 = ", rts.len, ";\n"));
}
""");
        let p = fs::join(wdir[..], "t6_const_notes.goose");
        let _ = write_file(p[..], """
import std, web_routes;
#import .t6_note_gen;

#web::get("/hello")
fn hello() -> i64 { return 42; }

#insert(whole_program) #run emit_cnt();

fn main() {
    assert(N_ROUTES == 1);
    print("CONST_NOTE_OK");
}
""");
        let _ = p_helper;
        let r1 = proc::run([exe, "run", "--no-z3", "--comptime-trace", p[..]], "", "");
        let r2 = proc::run([exe, "run", "--no-z3", "--comptime-trace", p[..]], "", "");
        test::check(suite, "6_stage0_const_note_eval_and_warm_cache",
                    r1.code == 0 && r2.code == 0 &&
                    has_str(r1.out[..], "CONST_NOTE_OK") &&
                    has_str(r1.err[..], "const-eval") &&
                    has_str(r2.err[..], "cached"),
                    str("r1=", r1.code, " r2=", r2.code, " e1=", r1.err[..], " e2=", r2.err[..]));
    }

    // -------------------------------------------------------------------------
    // 7. `BUILD_MODE` + Level-1 `app::wire` + 2-phase `produce` / `assemble`
    // -------------------------------------------------------------------------
    {
        let p_mod = fs::join(wdir[..], "t7_plugins.goose");
        let _ = write_file(p_mod[..], """
namespace t7p;
import std, comptime;

fn produce_val() {
    emit("const PRODUCED_MAGIC: i64 = 777;\n");
}

fn assemble_sum() {
    let pool = decl_pool();
    let globs = decl_globals();
    var found = false;
    for g in globs {
        if decl_str(pool, g.name) == "PRODUCED_MAGIC" { found = true; break; }
    }
    if found {
        emit("fn assembled_ok() -> i64 { return PRODUCED_MAGIC + 1; }\n");
    } else {
        emit("fn assembled_ok() -> i64 { return -1; }\n");
    }
}

fn check_wire() {
    check_note("t7_wire.goose", 1, "t7_check_ran");
}
""");
        let p = fs::join(wdir[..], "t7_wire.goose");
        let _ = write_file(p[..], """
import std, config, app;
#import config, app, .t7_plugins;

#config
struct AppCfg {
    port: i64 = 9090,
}

// Intentionally declare `assemble` via `app::wire` BEFORE `produce` — 2-phase drain must run `produce` first!
#insert #run app::wire([
    config::p(),
    app::Plugin { name: "cfg_dup", import_mod: "config", .. },
    app::Plugin {
        name: "life", import_mod: ".t7_plugins",
        assemble_call: "t7p::assemble_sum()",
        check_call: "t7p::check_wire()",
        init_call: "on_init();", run_call: "on_run()",
        test_call: "on_test()", sim_call: "on_sim()", ..
    },
], BUILD_MODE);
#insert(whole_program, produce) #run t7p::produce_val();

var hooks_hit: i64 = 0;
fn on_init() { hooks_hit += 1; }
fn on_run()  { hooks_hit += 10; }
fn on_test() { hooks_hit += 100; }
fn on_sim()  { hooks_hit += 1000; }

fn main() {
    let cfg, ok, _ = load_AppCfg("{\"port\": 4242}", "T7_", []);
    assert(ok && cfg.port == 4242);
    assert(assembled_ok() == 778);
    app_start();
    print("MODE=", BUILD_MODE, " APP=", APP_BUILD_MODE, " HIT=", hooks_hit);
}
""");
        let _ = p_mod;
        let r_run = proc::run([exe, "run", "--no-z3", p[..]], "", "");
        let r_tst = proc::run([exe, "test", "--no-z3", p[..]], "", "");
        let r_sim = proc::run([exe, "sim", "--no-z3", p[..]], "", "");
        let r_chk = proc::run([exe, "check", "--no-z3", p[..]], "", "");
        test::check(suite, "7_build_mode_app_wire_and_two_phase_insert",
                    r_run.code == 0 && r_tst.code == 0 && r_sim.code == 0 && r_chk.code == 0 &&
                    has_str(r_run.out[..], "MODE=run APP=run HIT=11") &&
                    has_str(r_tst.out[..], "MODE=test APP=test HIT=101") &&
                    has_str(r_sim.out[..], "MODE=sim APP=sim HIT=1001") &&
                    has_str(r_chk.err[..], "t7_check_ran"),
                    str("run=", r_run.code, " out=", r_run.out[..], " err=", r_run.err[..],
                        " tst=", r_tst.code, " tout=", r_tst.out[..], " terr=", r_tst.err[..],
                        " sim=", r_sim.code, " sout=", r_sim.out[..], " serr=", r_sim.err[..],
                        " chk=", r_chk.code, " cerr=", r_chk.err[..]));
    }

    // -------------------------------------------------------------------------
    // 8. Stage-1 `DT_*` `(file, line)` + `decl_notes_by` + `--diagnostics json` `"generated": true`
    // -------------------------------------------------------------------------
    {
        let p_helper = fs::join(wdir[..], "t8_loc_gen.goose");
        let _ = write_file(p_helper[..], """
import std, comptime;
fn check_locs() {
    let pool = decl_pool();
    let sts = decl_structs();
    let fds = decl_fields();
    let fns = decl_fns();
    let nts = decl_notes_by(pool, "mytag");
    var s_line: i64 = 0;
    var f_line: i64 = 0;
    var fn_line: i64 = 0;
    var n_line: i64 = 0;
    for st in sts {
        if decl_str(pool, st.name) == "Widget" && decl_str(pool, st.file).len > 0 {
            s_line = st.line;
        }
    }
    for fd in fds {
        if decl_str(pool, fd.owner) == "Widget" && decl_str(pool, fd.name) == "id" {
            f_line = fd.line;
        }
    }
    for f in fns {
        if decl_str(pool, f.name) == "main" && decl_str(pool, f.file).len > 0 {
            fn_line = f.line;
        }
    }
    if nts.len == 1 { n_line = nts[0].line; }
    emit(str("const S_LINE: i64 = ", s_line, "; const F_LINE: i64 = ", f_line,
             "; const FN_LINE: i64 = ", fn_line, "; const N_LINE: i64 = ", n_line, ";\n"));
}
fn emit_gen_err() {
    var out: u8[>..] = [];
    emit_line_dir(out, "dir\\virtual_src.goose", 777);
    out.append("fn broken() -> i64 { return \"not_an_int\"; }\n");
    emit_line_reset(out);
    emit(out);
}
""");
        let p_loc = fs::join(wdir[..], "t8_locs.goose");
        let _ = write_file(p_loc[..], """
import std;
#import .t8_loc_gen;

#mytag
struct Widget {
    id: i64 = 1,
}

#insert(whole_program) #run check_locs();

fn main() {
    assert(S_LINE > 0 && F_LINE > S_LINE && FN_LINE > F_LINE && N_LINE > 0);
    print("LOCS_OK");
}
""");
        let p_gen_err = fs::join(wdir[..], "t8_gen_err.goose");
        let _ = write_file(p_gen_err[..], """
import std;
#import .t8_loc_gen;
#insert #run emit_gen_err();
fn main() { let _ = broken(); }
""");
        let _ = p_helper;
        let r_loc = proc::run([exe, "run", "--no-z3", p_loc[..]], "", "");
        let r_err = proc::run([exe, "check", "--no-z3", "--diagnostics", "json", p_gen_err[..]], "", "");
        let err_all = str(r_err.out[..], r_err.err[..]);
        test::check(suite, "8_stage1_file_line_and_generated_diag_json",
                    r_loc.code == 0 && has_str(r_loc.out[..], "LOCS_OK") &&
                    r_err.code != 0 && has_str(err_all[..], "\"generated\": true") &&
                    has_str(err_all[..], "dir/virtual_src.goose:777"),
                    str("loc=", r_loc.code, " out=", r_loc.out[..], " err=", r_loc.err[..],
                        " jerr=", err_all[..]));
    }

    // -------------------------------------------------------------------------
    // 9. 2-Tier `packages/gfork_cluster/` package + `binary::put_u*le` hygiene
    // -------------------------------------------------------------------------
    {
        var bbuf: u8[16] = [0; 16];
        binary::put_u16le(bbuf[..], 0, 0x1234);
        binary::put_u32le(bbuf[..], 2, 0xDEADBEEF);
        binary::put_u64le(bbuf[..], 6, 0x0102030405060708);
        let bin_ok = binary::u16le(bbuf[..], 0) == 0x1234 &&
                     binary::u32le(bbuf[..], 2) == 0xDEADBEEF &&
                     binary::u64le(bbuf[..], 6) == 0x0102030405060708;
        let pkg_ok = bin_ok &&
                     gfork_cluster::PACKAGE_VERSION == "0.1.0" &&
                     gfork_vsr::quorum_size(3) == 2 &&
                     gfork_wire::WIRE_MAGIC == 0x474B &&
                     merkle_log::CP_MAGIC == 0x4D4B4350 &&
                     gfork_2pc::MAX_TX_PARTS == 8;
        test::check(suite, "9_gfork_cluster_package_imports_clean", pkg_ok, "package/binary mismatch");
    }

    // -------------------------------------------------------------------------
    // 10. `ResidentDevSession` Unblocked: `requires`/`ensures` + native package (`tcp`)
    // -------------------------------------------------------------------------
    {
        let p_mod = fs::join(wdir[..], "t10_contract_mod.goose");
        let _ = write_file(p_mod[..], """
import std;
fn bump(x: i64&) -> i64
    requires x >= 0
    ensures result == old(x) + 1
{
    x += 1;
    return x;
}
""");
        let p_app = fs::join(wdir[..], "t10_dev_app.goose");
        let _ = write_file(p_app[..], """
import std, tcp, t10_contract_mod;
fn main() {
    var v: i64 = 10;
    let r = bump(v);
    assert(r == 11);
    let _ = tcp::close(-1);
}
""");
        let r_dev = proc::run([exe, "dev", "--bench-edit", p_mod[..], p_app[..]], "", "");
        let dev_all = str(r_dev.out[..], "\n", r_dev.err[..]);
        test::check(suite, "10_resident_dev_contracts_and_native_pkg",
                    r_dev.code == 0 && has_str(dev_all[..], "incremental=yes"),
                    str("code=", r_dev.code, " out=", dev_all[..]));
    }

    let rc = test::finish(suite, "phase34c_step0");
    if rc != 0 { exit(rc); }
}
