// Phase 33C Verification Suite:
//   1. `stdlib/sim.goose`: `swarm_init`/`swarm`/`swarm_enabled`, `sim::fault` (BUGGIFY, suppressed by swarm,
//      constant `false` in `--release`), fail-closed `parse_schedule_csv`, `sim::shrink_ops` (incl. `[]`) & `shrink_steps`
//   2. `goose sim --check-coverage` (pass + vacuous check fail + unreached `sometimes` fail) & `--verify-determinism`
//   3. `goose sim --explore-schedules N --explore-depth D` + auto-shrink + exact `--replay-schedule` parity
//   4. `goose query validity` (straight-line, `if` branch, aliased handle, loop back-edge, early-return clean,
//      re-acquire clean, `*` wildcard, JSON)
//   5. `checks::stdlib_coverage()` (pass, min_pct fail, zero-match filter fail, report-only note)
//   6. PTX 6.0 branchless `setp`/`selp` `match` (unit enum + int range), `#bits` in `#gpu::kernel`,
//      `gpu::warp_ballot` + `gpu::warp_alloc_u32` + negative guards (warp divergence, non-32 block, varying idx, taint)
//   7. Live GTX 1050 Ti GPU-parallel multi-seed VOPR (`4,096` seeds via `gpu_vopr::run_seeds`) sharing ONE
//      `pure fn vopr_sim_seed` between CPU & GPU, plus `#bits` full & short-input fallback and 1-byte unit-enum ABI!
import std, os, fs, proc, test, sim, gpu, gpu_vopr;

enum VoprOp {
    Write,
    Flush,
    Crash,
    Read,
}

// Pure branchless scalar `match` over unit enum + integer range (compiled on BOTH CPU & GPU PTX!).
pure fn op_from_tag(t: u32) -> VoprOp {
    return match t {
        0 => VoprOp.Write,
        1 => VoprOp.Flush,
        2 => VoprOp.Crash,
        _ => VoprOp.Read,
    };
}

pure fn op_weight(op: VoprOp, lvl: u32) -> u32 {
    let base: u32 = match op {
        .Write => 3,
        .Flush => 5,
        .Crash => 7,
        .Read  => 11,
    };
    let bonus: u32 = match lvl {
        0..=1 => 1,
        2..=5 => 2,
        _     => 4,
    };
    return base + bonus;
}

// Single shared deterministic VOPR state machine called verbatim by BOTH CPU replay & GPU `#gpu::kernel`!
// Returns `0` on pass or 1-based failing step number when the planted multi-step bug triggers.
pure fn vopr_sim_seed(seed: u64, steps: u32) -> u32 {
    var st = gpu_vopr::mix64(seed);
    var unflushed: u32 = 0;
    var acked: u32 = 0;
    var wsum: u32 = 0;
    for s in 0..steps {
        st = gpu_vopr::mix64(st);
        let tag: u32 = (st & 3) as u32;
        let op = op_from_tag(tag);
        let w = op_weight(op, unflushed);
        wsum += w;
        if tag == 0 {
            if unflushed < 7 { unflushed += 1; }
        } else if tag == 1 {
            acked = unflushed;
        } else if tag == 2 {
            if s >= 4 && unflushed == 3 && acked == 2 && (wsum & 31) == 7 {
                return s + 1;
            }
            unflushed = acked;
        } else {
            if acked > 0 && (st & 15) == 0 { acked -= 1; }
        }
    }
    return 0;
}

// GPU kernel using shared `vopr_sim_seed` (branchless `match`) + 1-atomic/warp `gpu::warp_alloc_u32`!
#gpu::kernel(256)
fn k_vopr_multi_seed(base_seed: u64, num_seeds: u32, steps: u32,
                     meta: distinct u32[:], fail_seeds: distinct u64[:], fail_steps: distinct u32[:]) {
    let tid = gpu::gid_x();
    var fail_at: u32 = 0;
    let seed = base_seed + tid;
    if tid < num_seeds {
        fail_at = vopr_sim_seed(seed, steps);
    }
    let failed = fail_at != 0;
    // Warp-uniform 1-atomic/warp compaction (0 global atomics for clean warps!).
    if 0 < meta.len {
        let slot = gpu::warp_alloc_u32(meta, 0, failed);
        if failed && slot < fail_seeds.len && slot < fail_steps.len {
            fail_seeds[slot] = seed;
            fail_steps[slot] = fail_at;
        }
    }
}

// Kernel exercising `#bits` byte-header unpack + `gpu::warp_ballot` + 1-byte unit-enum slice ABI!
#gpu::kernel(256)
fn k_bits_enum_and_ballot(hdr: const u8[:], ops: const VoprOp[:], out: distinct u32[:]) {
    let tid = gpu::gid_x();
    let v: u32 = match hdr {
        #bits(ver: u4, flags: u4, tag: u8, payload: u16be, ..) =>
            ((ver as u32) << 24) | ((flags as u32) << 16) | ((tag as u32) << 8) | ((payload as u32) & 0xff),
        _ => 0,
    };
    let mask = gpu::warp_ballot((tid & 1) == 0);
    if tid < out.len {
        var ew: u32 = 0;
        if tid < ops.len {
            ew = op_weight(ops[tid], 0);
        }
        out[tid] = (v ^ mask) + ew;
    }
}

fn run_ops_bug(ops: const i64[:]) -> bool {
    var saw_7 = false;
    for x in ops {
        if x == 7 { saw_7 = true; }
        else if x == 13 && saw_7 { return false; }
    }
    return true;
}

fn run_always_bug(ops: const i64[:]) -> bool {
    let _ = ops;
    return false;
}

fn run_never_bug(ops: const i64[:]) -> bool {
    let _ = ops;
    return true;
}

fn run_step_bug(seed: u64, k: i64) -> bool {
    let _ = seed;
    return k < 37;
}

fn cs(s: const u8[:]) -> const u8[:] = s;

fn main() {
    var t = test::begin(20261220);

    let is_win = TARGET_OS == "windows";
    var exe_buf: u8[>..] = [];
    if !env("GOOSE_BIN", exe_buf) {
        if is_win && file_exists("build_win/goose.exe") { exe_buf.append("build_win/goose.exe"); }
        else if !is_win && file_exists("/home/dadhi/goose_wsl_unity/goose") { exe_buf.append("/home/dadhi/goose_wsl_unity/goose"); }
        else { exe_buf.append("goose"); }
    }
    let exe_s = cs(exe_buf[..]);
    var wdir: u8[>..] = [];
    wdir.append(if is_win { ".work/p33c_tmp" } else { "/tmp/p33c_tmp" });
    let _ = fs::remove_tree(wdir[..]);
    let _ = fs::make_dirs(wdir[..]);
    var ghome_kv: u8[>..] = [];
    format(ghome_kv, "GOOSE_HOME=", wdir[..], "/ghome");
    let env_s = cs(ghome_kv[..]);

    // ------------------------------------------------------------------------
    // 1. `sim`: swarm_init/swarm_enabled bounds, BUGGIFY suppression & `--release` fold,
    //    fail-closed `parse_schedule_csv`, shrinkers (`[]`, pass, `-1`)
    // ------------------------------------------------------------------------
    var s1 = sim::Sim {};
    sim::init_seed(s1, 42, 200);
    let m1 = sim::swarm_init(s1, 8);
    var s1b = sim::Sim {};
    sim::init_seed(s1b, 42, 200);
    let m1b = sim::swarm_init(s1b, 8);
    let bounds_ok = !sim::swarm_enabled(s1, -1) && !sim::swarm_enabled(s1, 8) && !sim::swarm_enabled(s1, 64);

    // Swarm mask 0 must suppress BUGGIFY faults even at 1,000,000 ppm.
    sim::swarm(s1, 0, 64);
    let suppressed_ok = !sim::fault(s1, "wal_torn_write", 1000000);
    sim::swarm(s1, 0xffffffffffffffff, 64);
    var fired_cnt: i64 = 0;
    for _ in 0..50 {
        if sim::fault(s1, "wal_torn_write", 500000) { fired_cnt += 1; }
    }

    var parsed_sc: i64[>..] = [];
    let csv_ok = sim::parse_schedule_csv("0, 2, 1", parsed_sc) && parsed_sc.len == 3 && parsed_sc[1] == 2
        && !sim::parse_schedule_csv("0,foo,1", parsed_sc)
        && !sim::parse_schedule_csv("0,-1,1", parsed_sc)
        && !sim::parse_schedule_csv("0,,1", parsed_sc);

    let raw_ops: i64[10] = [1, 2, 3, 7, 4, 5, 6, 13, 8, 9];
    var min_ops: i64[>..] = [];
    let sh_ok = sim::shrink_ops(raw_ops[..], min_ops, run_ops_bug);
    var min_empty: i64[>..] = [];
    let sh_empty = sim::shrink_ops([42][..], min_empty, run_always_bug) && min_empty.len == 0;
    let sh_pass = !sim::shrink_ops([1, 2][..], min_empty, run_never_bug);
    let min_step = sim::shrink_steps(99, 100, run_step_bug);
    let no_step_bug = sim::shrink_steps(99, 10, run_step_bug) == -1 && sim::shrink_steps(99, 0, run_step_bug) == -1;

    // Build a tiny probe with `--release` to confirm `sim::fault` constant-folds to `false`!
    var rel_src: u8[>..] = [];
    fs::join(rel_src, wdir[..], "rel_fault.goose");
    let _ = write_file(rel_src[..], """
import std, sim;
fn main() {
    var s = sim::Sim {};
    sim::init_seed(s, 7, 10);
    var hits: i64 = 0;
    for _ in 0..20 {
        if sim::fault(s, "must_be_off_in_release", 1000000) { hits += 1; }
    }
    print("HITS=", hits);
}
""");
    var rel_bin: u8[>..] = [];
    fs::join(rel_bin, wdir[..], if is_win { "rel_fault.exe" } else { "rel_fault" });
    let rb = proc::run([exe_s, "build", "--release", "--no-z3", "-o", cs(rel_bin[..]), cs(rel_src[..])], "", env_s);
    var rel_ok = false;
    if rb.code == 0 {
        let rr = proc::run([cs(rel_bin[..])], "", env_s);
        rel_ok = rr.code == 0 && test::contains(rr.out[..], "HITS=0");
    }
    test::check(t, "1_sim_swarm_buggify_release_fold_csv_and_shrinkers",
        m1 != 0 && m1 == m1b && bounds_ok && suppressed_ok && fired_cnt > 0 && csv_ok
        && sh_ok && min_ops.len == 2 && min_ops[0] == 7 && min_ops[1] == 13
        && sh_empty && sh_pass && min_step == 37 && no_step_bug
        && rb.code == 0 && rel_ok);

    // ------------------------------------------------------------------------
    // 2. `goose sim --check-coverage` (pass, vacuous check fail, unreached `sometimes` fail) & `--verify-determinism`
    // ------------------------------------------------------------------------
    var cov_ok_p: u8[>..] = [];
    fs::join(cov_ok_p, wdir[..], "cov_ok.goose");
    let _ = write_file(cov_ok_p[..], """
import std, sim;
fn main() {
    var s = sim::Sim {};
    sim::init(s);
    sim::register_check(s, "inv_ok");
    sim::register_sometimes(s, "hit_recovery");
    sim::check(s, "inv_ok", true);
    sim::sometimes(s, "hit_recovery", true);
    sim::record_hash(s, sim::next_u64(s));
    if !sim::finish(s) { exit(1); }
}
""");
    var cov_bad_p: u8[>..] = [];
    fs::join(cov_bad_p, wdir[..], "cov_bad.goose");
    let _ = write_file(cov_bad_p[..], """
import std, sim;
fn main() {
    var s = sim::Sim {};
    sim::init(s);
    sim::register_check(s, "never_fired_check");
    if !sim::finish(s) { exit(1); }
}
""");
    var cov_som_p: u8[>..] = [];
    fs::join(cov_som_p, wdir[..], "cov_som_bad.goose");
    let _ = write_file(cov_som_p[..], """
import std, sim;
fn main() {
    var s = sim::Sim {};
    sim::init(s);
    sim::register_sometimes(s, "unreached_branch");
    if !sim::finish(s) { exit(1); }
}
""");
    var nondet_p: u8[>..] = [];
    fs::join(nondet_p, wdir[..], "nondet.goose");
    let _ = write_file(nondet_p[..], """
import std, sim;
fn main() {
    var s = sim::Sim {};
    sim::init(s);
    let t_ns = (clock() * 1000000000.0) as! u64;
    sim::record_hash(s, t_ns);
    print("T=", t_ns);
    if !sim::finish(s) { exit(1); }
}
""");
    let r_cov_ok = proc::run([exe_s, "sim", cs(cov_ok_p[..]), "--seed", "77", "--check-coverage"], "", env_s);
    let r_cov_bad = proc::run([exe_s, "sim", cs(cov_bad_p[..]), "--seed", "77", "--check-coverage"], "", env_s);
    let r_cov_som = proc::run([exe_s, "sim", cs(cov_som_p[..]), "--seed", "77", "--check-coverage"], "", env_s);
    let r_det_ok = proc::run([exe_s, "sim", cs(cov_ok_p[..]), "--seed", "77", "--verify-determinism"], "", env_s);
    let r_det_bad = proc::run([exe_s, "sim", cs(nondet_p[..]), "--seed", "77", "--verify-determinism"], "", env_s);
    let det_bad_all = str(r_det_bad.out[..], r_det_bad.err[..]);
    test::check(t, "2_goose_sim_check_coverage_and_verify_determinism",
        r_cov_ok.code == 0 && test::contains(r_cov_ok.out[..], "checks=1/1")
        && r_cov_bad.code != 0 && test::contains(r_cov_bad.out[..], "vacuous check")
        && r_cov_som.code != 0 && test::contains(r_cov_som.out[..], "unreached sometimes")
        && r_det_ok.code == 0 && test::contains(r_det_ok.out[..], "VERIFIED")
        && r_det_bad.code != 0 && test::contains(det_bad_all[..], "NON-DETERMINISTIC"));

    // ------------------------------------------------------------------------
    // 3. `goose sim --explore-schedules N --explore-depth D` + auto-shrink + exact `--replay-schedule`
    // ------------------------------------------------------------------------
    var exp_p: u8[>..] = [];
    fs::join(exp_p, wdir[..], "sched_bug.goose");
    let _ = write_file(exp_p[..], """
import std, sim;
fn main() {
    var s = sim::Sim {};
    sim::init(s);
    let c0 = sim::choose(s, 2);
    let c1 = sim::choose(s, 2);
    let c2 = sim::choose(s, 2);
    sim::check(s, "no_1_1_0_interleaving", !(c0 == 1 && c1 == 1 && c2 == 0));
    if !sim::finish(s) { exit(1); }
}
""");
    let r_exp = proc::run([exe_s, "sim", cs(exp_p[..]), "--seed", "5", "--explore-schedules", "32", "--explore-depth", "4"], "", env_s);
    let r_rep_bad = proc::run([exe_s, "sim", cs(exp_p[..]), "--seed", "5", "--replay-schedule", "1,1,0"], "", env_s);
    let r_rep_ok = proc::run([exe_s, "sim", cs(exp_p[..]), "--seed", "5", "--replay-schedule", "0,1,0"], "", env_s);
    test::check(t, "3_goose_sim_explore_schedules_shrink_and_replay",
        r_exp.code != 0 && test::contains(r_exp.out[..], "BUG FOUND")
        && r_rep_bad.code != 0 && r_rep_ok.code == 0);

    // ------------------------------------------------------------------------
    // 4. `goose query validity <file> <Fn|*> <sources> <invalidators>` (text & JSON)
    // ------------------------------------------------------------------------
    var qv_p: u8[>..] = [];
    fs::join(qv_p, wdir[..], "val_test.goose");
    let _ = write_file(qv_p[..], """
import std;
fn alloc_slot(n: i64) -> i64 = n + 1;
fn compact(x: i64&) { x += 1; }
fn use_slot(s: i64) -> i64 = s * 2;

fn bad_straight(n: i64&) -> i64 {
    let slot = alloc_slot(n);
    compact(n);
    return use_slot(slot);
}

fn bad_branch_alias(n: i64&, flag: bool) -> i64 {
    let slot = alloc_slot(n);
    let alias = slot;
    if flag { compact(n); }
    return use_slot(alias);
}

fn bad_loop(n: i64&) -> i64 {
    var slot = alloc_slot(n);
    var acc: i64 = 0;
    for _ in 0..3 {
        acc += use_slot(slot);
        compact(n);
    }
    return acc;
}

fn bad_loop_break(n: i64&, flag: bool) -> i64 {
    let slot = alloc_slot(n);
    for _ in 0..3 {
        if flag {
            compact(n);
            break;
        }
    }
    return use_slot(slot);
}

fn good_reacquire_and_early_ret(n: i64&, flag: bool) -> i64 {
    var slot = alloc_slot(n);
    if flag {
        compact(n);
        return 0;
    }
    let a = use_slot(slot);
    compact(n);
    slot = alloc_slot(n);
    return a + use_slot(slot);
}

fn main() {
    var x: i64 = 1;
    let _ = bad_straight(x) + bad_branch_alias(x, true) + bad_loop(x) + bad_loop_break(x, true) + good_reacquire_and_early_ret(x, false);
}
""");
    let r_qv_bad = proc::run([exe_s, "query", "validity", cs(qv_p[..]), "bad_straight", "alloc_slot", "compact"], "", env_s);
    let r_qv_br = proc::run([exe_s, "query", "validity", cs(qv_p[..]), "bad_branch_alias", "alloc_slot", "compact"], "", env_s);
    let r_qv_loop = proc::run([exe_s, "query", "validity", cs(qv_p[..]), "bad_loop", "alloc_slot", "compact", "--format=json"], "", env_s);
    let r_qv_lbrk = proc::run([exe_s, "query", "validity", cs(qv_p[..]), "bad_loop_break", "alloc_slot", "compact"], "", env_s);
    let r_qv_good = proc::run([exe_s, "query", "validity", cs(qv_p[..]), "good_reacquire_and_early_ret", "alloc_slot", "compact"], "", env_s);
    let r_qv_all = proc::run([exe_s, "query", "validity", cs(qv_p[..]), "*", "alloc_slot", "compact"], "", env_s);
    test::check(t, "4_goose_query_validity_straight_branch_alias_loop_break_earlyret_wild",
        r_qv_bad.code != 0 && test::contains(r_qv_bad.out[..], "`slot` in `bad_straight`")
        && r_qv_br.code != 0 && test::contains(r_qv_br.out[..], "`alias` in `bad_branch_alias`")
        && r_qv_loop.code != 0 && test::contains(r_qv_loop.out[..], "\"ok\":false")
        && test::contains(r_qv_loop.out[..], "\"fn\":\"bad_loop\"")
        && r_qv_lbrk.code != 0 && test::contains(r_qv_lbrk.out[..], "`slot` in `bad_loop_break`")
        && r_qv_good.code == 0 && test::contains(r_qv_good.out[..], "query validity: OK")
        && r_qv_all.code != 0 && test::contains(r_qv_all.out[..], "4 stale-handle"));

    // ------------------------------------------------------------------------
    // 5. `checks::stdlib_coverage()` (pass, min_pct fail, zero-match filter fail, report-only note)
    // ------------------------------------------------------------------------
    var sc_ok_p: u8[>..] = [];
    fs::join(sc_ok_p, wdir[..], "sc_ok.goose");
    let _ = write_file(sc_ok_p[..], """
import std, sim;
#import checks;
#check #run checks::stdlib_coverage("sim.goose", 5);
fn main() {
    var s = sim::Sim {};
    sim::init_seed(s, 1, 10);
    let _ = sim::next_u64(s);
}
""");
    var sc_bad_p: u8[>..] = [];
    fs::join(sc_bad_p, wdir[..], "sc_bad.goose");
    let _ = write_file(sc_bad_p[..], """
import std, sim;
#import checks;
#check #run checks::stdlib_coverage("sim.goose", 99);
fn main() {
    var s = sim::Sim {};
    sim::init_seed(s, 1, 10);
}
""");
    var sc_zero_p: u8[>..] = [];
    fs::join(sc_zero_p, wdir[..], "sc_zero.goose");
    let _ = write_file(sc_zero_p[..], """
import std, sim;
#import checks;
#check #run checks::stdlib_coverage("no_such_module.goose", 50);
fn main() {}
""");
    var sc_note_p: u8[>..] = [];
    fs::join(sc_note_p, wdir[..], "sc_note.goose");
    let _ = write_file(sc_note_p[..], """
import std, sim;
#import checks;
#check #run checks::stdlib_coverage("sim.goose", 0);
fn main() {
    var s = sim::Sim {};
    sim::init_seed(s, 1, 10);
}
""");
    let r_sc_ok = proc::run([exe_s, "check", cs(sc_ok_p[..])], "", env_s);
    let r_sc_bad = proc::run([exe_s, "check", cs(sc_bad_p[..])], "", env_s);
    let r_sc_zero = proc::run([exe_s, "check", cs(sc_zero_p[..])], "", env_s);
    let r_sc_note = proc::run([exe_s, "check", cs(sc_note_p[..])], "", env_s);
    let sc_bad_diag = str(r_sc_bad.out[..], r_sc_bad.err[..]);
    let sc_zero_diag = str(r_sc_zero.out[..], r_sc_zero.err[..]);
    let sc_note_diag = str(r_sc_note.out[..], r_sc_note.err[..]);
    test::check(t, "5_checks_stdlib_coverage_pass_threshold_zero_and_note",
        r_sc_ok.code == 0
        && r_sc_bad.code != 0 && test::contains(sc_bad_diag[..], "stdlib coverage")
        && r_sc_zero.code != 0 && test::contains(sc_zero_diag[..], "matched 0 stdlib")
        && r_sc_note.code == 0 && test::contains(sc_note_diag[..], "stdlib coverage"));

    // ------------------------------------------------------------------------
    // 6. PTX 6.0 branchless `setp`/`selp` `match`, `#bits` in `#gpu::kernel`, `warp_ballot`/`warp_alloc_u32` + neg guards
    // ------------------------------------------------------------------------
    let ptx_vopr = gpu_ptx(k_vopr_multi_seed);
    let ptx_bits = gpu_ptx(k_bits_enum_and_ballot);
    let ptx_ok = test::contains(ptx_vopr, "selp.b32")
        && test::contains(ptx_vopr, "vote.sync.ballot.b32")
        && test::contains(ptx_vopr, "shfl.sync.idx.b32")
        && test::contains(ptx_bits, "vote.sync.ballot.b32")
        && test::contains(ptx_bits, "ld.global.nc.u8");

    // 6a. `warp_ballot` inside varying `if` rejected!
    var neg_wp: u8[>..] = [];
    fs::join(neg_wp, wdir[..], "neg_warp_div.goose");
    let _ = write_file(neg_wp[..], """
import gpu;
#gpu::kernel(256)
fn k_bad_warp(out: u32[:]) {
    let i = gpu::gid_x();
    if i < out.len { out[i] = gpu::warp_ballot(i > 0); }
}
fn main() { let _ = gpu_ptx(k_bad_warp); }
""");
    // 6b. Stage 35B lifted the hardcoded `% 32` warp block check for portable Vulkan/Metal subgroups:
    //     non-multiple-of-32 block (`48`) with `warp_alloc_u32` is now accepted by ParCheck.
    var pos_w48: u8[>..] = [];
    fs::join(pos_w48, wdir[..], "pos_warp_48.goose");
    let _ = write_file(pos_w48[..], """
import gpu;
#gpu::kernel(48)
fn k_ok_48(meta: u32[:], out: u32[:]) {
    let i = gpu::gid_x();
    if 0 < meta.len {
        let s = gpu::warp_alloc_u32(meta, 0, i < 10);
        if i < 10 && s < out.len { out[s] = i; }
    }
}
fn main() { let _ = gpu_ptx(k_ok_48); }
""");
    // 6c. Varying counter index on `warp_alloc_u32` rejected!
    var neg_widx: u8[>..] = [];
    fs::join(neg_widx, wdir[..], "neg_warp_idx.goose");
    let _ = write_file(neg_widx[..], """
import gpu;
#gpu::kernel(256)
fn k_bad_idx(meta: u32[:]) {
    let i = gpu::gid_x();
    let idx = i & 3;
    if 3 < meta.len {
        let _ = gpu::warp_alloc_u32(meta, idx, true);
    }
}
fn main() { let _ = gpu_ptx(k_bad_idx); }
""");
    // 6d. Tainted `warp_alloc_u32` slot (`atomic_or_u32` on same counter) rejected!
    var neg_wtaint: u8[>..] = [];
    fs::join(neg_wtaint, wdir[..], "neg_warp_taint.goose");
    let _ = write_file(neg_wtaint[..], """
import gpu;
#gpu::kernel(256)
fn k_bad_taint(meta: u32[:], out: u32[:]) {
    let i = gpu::gid_x();
    if 0 < meta.len {
        let _ = gpu::atomic_or_u32(meta, 0, 1);
        let s = gpu::warp_alloc_u32(meta, 0, true);
        if s < out.len { out[s] = i; }
    }
}
fn main() { let _ = gpu_ptx(k_bad_taint); }
""");
    let r_nw = proc::run([exe_s, "check", cs(neg_wp[..])], "", env_s);
    let r_p48 = proc::run([exe_s, "check", cs(pos_w48[..])], "", env_s);
    let r_nidx = proc::run([exe_s, "check", cs(neg_widx[..])], "", env_s);
    let r_ntaint = proc::run([exe_s, "check", cs(neg_wtaint[..])], "", env_s);
    let d_nw = str(r_nw.out[..], r_nw.err[..]);
    let d_nidx = str(r_nidx.out[..], r_nidx.err[..]);
    let d_ntaint = str(r_ntaint.out[..], r_ntaint.err[..]);
    test::check(t, "6_ptx_branchless_match_bits_warp_ballot_and_4_neg_guards",
        ptx_ok
        && r_nw.code != 0 && test::contains(d_nw[..], "warp-uniform control flow")
        && r_p48.code == 0
        && r_nidx.code != 0 && test::contains(d_nidx[..], "counter index must be warp-uniform")
        && r_ntaint.code != 0 && test::contains(d_ntaint[..], "must use thread-unique index"));

    // ------------------------------------------------------------------------
    // 7. Live GTX 1050 Ti GPU-Parallel Multi-Seed VOPR (`4,096` seeds) + Bit-Exact CPU Replay
    //    + `#bits` full & short-input fallback + 1-byte unit-enum slice ABI!
    // ------------------------------------------------------------------------
    var gpu_ok = false;
    if gpu::device_count() > 0 {
        let ctx, ok_c = gpu::open(0);
        if ok_c {
            let kern, ok_k = gpu::load_ptx(ctx, ptx_vopr, "k_vopr_multi_seed");
            let kbits, ok_kb = gpu::load_ptx(ctx, ptx_bits, "k_bits_enum_and_ballot");
            if ok_k && ok_kb {
                // 7a. Run 4,096 seeds x 128 steps = 524,288 transitions in parallel on GPU!
                var rep = gpu_vopr::GpuVoprReport {};
                let cfg = gpu_vopr::GpuVoprCfg {
                    base_seed: 1, num_seeds: 4096, steps_per_seed: 128, max_failures: 256, block_x: 256,
                };
                gpu_vopr::run_seeds(ctx, kern, cfg, rep);

                var replay_match = rep.ok && !rep.truncated && rep.seeds_run == 4096
                    && rep.failed_count > 0 && rep.fail_seeds.len == rep.failed_count;
                for fi in 0..rep.fail_seeds.len {
                    let c_step = vopr_sim_seed(rep.fail_seeds[fi], 128);
                    if c_step == 0 || c_step != rep.fail_steps[fi] { replay_match = false; }
                }
                var cpu_fails: u32 = 0;
                for si in 0..4096 {
                    if vopr_sim_seed((1 + si) as u64, 128) != 0 { cpu_fails += 1; }
                }
                if cpu_fails != rep.failed_count { replay_match = false; }

                // Verify `gpu_vopr::run_seeds` bounds & truncation guards (`block_x=48`, `max_failures=1`).
                var rep_bad_bx = gpu_vopr::GpuVoprReport {};
                gpu_vopr::run_seeds(ctx, kern, gpu_vopr::GpuVoprCfg {
                    base_seed: 1, num_seeds: 256, steps_per_seed: 16, max_failures: 16, block_x: 48,
                }, rep_bad_bx);
                var rep_trunc = gpu_vopr::GpuVoprReport {};
                gpu_vopr::run_seeds(ctx, kern, gpu_vopr::GpuVoprCfg {
                    base_seed: 1, num_seeds: 4096, steps_per_seed: 128, max_failures: 1, block_x: 256,
                }, rep_trunc);
                if rep_bad_bx.ok || !rep_trunc.ok || !rep_trunc.truncated
                    || rep_trunc.fail_seeds.len != 1 || rep_trunc.failed_count != cpu_fails {
                    replay_match = false;
                }

                // 7b. Verify `#bits` (full 4B + short 2B fallback) + `warp_ballot` + 1-byte unit-enum ABI!
                let hdr_h: u8[4] = [0x3a, 0x5c, 0x12, 0x34];
                let ops_h: VoprOp[4] = [VoprOp.Write, VoprOp.Flush, VoprOp.Crash, VoprOp.Read];
                let d_hdr, ok_dh = gpu::alloc<u8>(ctx, 4);
                let d_ops, ok_dp = gpu::alloc<VoprOp>(ctx, 4);
                let d_out, ok_do = gpu::alloc<u32>(ctx, 256);
                var bits_ok = false;
                if ok_dh && ok_dp && ok_do {
                    gpu::upload_slice<u8>(ctx, d_hdr, hdr_h[..]);
                    gpu::upload_slice<VoprOp>(ctx, d_ops, ops_h[..]);
                    let bargs: u64[6] = [
                        gpu::buf_ptr<u8>(d_hdr), gpu::arg_u32(4),
                        gpu::buf_ptr<VoprOp>(d_ops), gpu::arg_u32(4),
                        gpu::buf_ptr<u32>(d_out), gpu::arg_u32(256),
                    ];
                    var pass = gpu::begin_compute(ctx);
                    gpu::dispatch(pass, kbits, 1, 1, 1, 256, 1, 1, 0, bargs[..]);
                    let _, _ = gpu::end_compute(pass);
                    var h_out: u32[256] = [0; 256];
                    gpu::readback_u32s(ctx, d_out, h_out[..]);
                    // ver=3, flags=0xa, tag=0x5c, payload&0xff=0x34 => 0x030a5c34; even-lane ballot = 0x55555555.
                    // op_weight(Write/Flush/Crash/Read, 0) = 4 / 6 / 8 / 12 (verifies exact 1-byte VoprOp stride!).
                    let base_v: u32 = 0x030a5c34 ^ 0x55555555;
                    let full_ok = h_out[0] == base_v + 4 && h_out[1] == base_v + 6
                        && h_out[2] == base_v + 8 && h_out[3] == base_v + 12 && h_out[31] == base_v;

                    // Short 2-byte header (< 4B) must hit `_ => 0` fallback cleanly (0 ^ 0x55555555 + ew)!
                    let sargs: u64[6] = [
                        gpu::buf_ptr<u8>(d_hdr), gpu::arg_u32(2),
                        gpu::buf_ptr<VoprOp>(d_ops), gpu::arg_u32(4),
                        gpu::buf_ptr<u32>(d_out), gpu::arg_u32(256),
                    ];
                    var pass2 = gpu::begin_compute(ctx);
                    gpu::dispatch(pass2, kbits, 1, 1, 1, 256, 1, 1, 0, sargs[..]);
                    let _, _ = gpu::end_compute(pass2);
                    gpu::readback_u32s(ctx, d_out, h_out[..]);
                    let short_ok = h_out[0] == (0x55555555 as u32) + 4 && h_out[3] == (0x55555555 as u32) + 12;
                    bits_ok = full_ok && short_ok;
                }
                gpu::free<u8>(d_hdr);
                gpu::free<VoprOp>(d_ops);
                gpu::free<u32>(d_out);

                print("GPU VOPR 4096 seeds x 128 steps: failed=", rep.failed_count,
                      " (cpu=", cpu_fails, ") kernel_ms=", rep.kernel_ms,
                      " seeds/s=", rep.seeds_per_s);
                gpu_ok = replay_match && bits_ok;
            }
            gpu::unload(kern);
            gpu::unload(kbits);
        }
        gpu::close(ctx);
    } else {
        print("NOTE: no CUDA device detected; skipping live GPU launch");
        gpu_ok = true;
    }
    test::check(t, "7_live_gpu_multi_seed_vopr_4096_bits_enum_abi_and_ballot", gpu_ok);

    let _ = fs::remove_tree(wdir[..]);
    exit(test::finish(t, "phase33c_verify"));
}
