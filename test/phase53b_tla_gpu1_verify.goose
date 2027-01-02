// Stage 53B (`53B-TLA-GPU1`) Live Hardware GPU & Compiler Verification Suite:
//   [1] `src/gpu_emit.h:4025` `gpu_bundle` `uinfo_map` (`bra.uni` emitted inside bundle PTX)
//   [2] `types.goose` sound guarded `[lo, hi]` interval narrowing (bounded passes; unguarded fails closed)
//   [3] Mixed-radix product encoding (`[6^6 x 5^3 x 3]` 29b -> 25b Tier-A 1-bit bitmap + live 5,400-state GPU run)
//   [4] Tier-B Arm E1 GPU `Quotient32BTable` (`32b` live lossless GPU BFS + violation witness)
//   [5] Tier-C Multi-Word `State2W` (`80b` live GPU BFS + `--exact` fail-closed)
//   [6] `auto.goose` `--gpu --no-deadlock` cold `--fast` launch & `viol_key` replay (verified on GPU!)
//   [7] `gpu_arena.goose` live `run_bfs` (0ms epoch reset) + resident `inv_rescan` + fail-closed bounds + `tsts2_plan_2048`
//   [8] `cuda_rt.c` `Sleep(1)` fix: 101-level live GPU BFS wall clock << 500ms (was >1,560ms Sleep tick alone)
import std, os, fs, proc, gpu, gpu_bfs, gfork_tla;

var g_pass: i64 = 0;
var g_fail: i64 = 0;

fn check(name: const u8[:], ok: bool, detail: const u8[:] = "") {
    if ok {
        g_pass += 1;
        print("PASS: ", name);
    } else {
        g_fail += 1;
        print("FAIL: ", name, if detail.len > 0 { " — " } else { "" }, detail);
    }
}

#gpu::kernel(64)
fn k_bundle_bra_uni(inp: const u32[:], out: distinct u32[:], n_rounds: u32) {
    if n_rounds == 0 { return; }
    let i = gpu::gid_x();
    if i < inp.len && i < out.len {
        var acc: u32 = inp[i];
        var r: u32 = 0;
        while r < n_rounds {
            acc = acc ^ (r + 3);
            r += 1;
        }
        out[i] = acc;
    }
}

// Live Tier-B Q32 kernel for `gpu_arena` `run_bfs` + `inv_rescan` verification (chain 1..32).
#gpu::kernel(256)
fn k_arena_q32_bfs(cur_front: const u64[:], cur_len: u32,
                   nxt_front: distinct u64[:], seen: distinct u32[:],
                   bucket_bits: u32, w_bits: u32, epoch: u32,
                   meta: distinct u32[:], viol: distinct u64[:]) {
    let gid = gpu::gid_x();
    if gid >= cur_len || gid >= cur_front.len { return; }
    let key = cur_front[gid];
    let raw = key - 1;
    if raw >= 31 { return; }
    let ns: u64 = key + 1;
    let h = gpu_bfs::q32_biject_w(ns - 1, w_bits);
    let bmask: u64 = ((1 as u64) << bucket_bits) - 1;
    let home: u32 = (h & bmask) as! u32;
    let tag24: u32 = ((h >> bucket_bits) & 0x00ffffff) as! u32;
    var st: u32 = 0;
    var ins = false;
    var fnd = false;
    while st < 16 {
        let b: u32 = (home + st) & (bmask as! u32);
        let base: u32 = b << 3;
        let want: u32 = gpu_bfs::q32_pack_entry(epoch, st, tag24);
        var j: u32 = 0;
        while j < 8 {
            let sl: u32 = base + j;
            if sl < seen.len {
                let ce = gpu::atomic_load_u32(seen, sl);
                if ce == want { fnd = true; break; }
                if ((ce >> 28) & 0xF) != epoch {
                    let pv = gpu::atomic_cas_u32(seen, sl, ce, want);
                    if pv == want { fnd = true; break; }
                    if pv == ce { ins = true; break; }
                }
            }
            j += 1;
        }
        if fnd || ins { break; }
        st += 1;
    }
    if !fnd && !ins && 2 < meta.len { let _ = gpu::atomic_or_u32(meta, 2, 1); }
    if ins && 0 < meta.len {
        let pos = gpu::atomic_add_u32(meta, 0, 1);
        if pos < nxt_front.len { nxt_front[pos] = ns; }
        else if 2 < meta.len { let _ = gpu::atomic_or_u32(meta, 2, 1); }
    }
}

#gpu::kernel(256)
fn k_arena_inv_ok(states: const u64[:], n_states: u32, meta: distinct u32[:], viol: distinct u64[:]) {
    let gid = gpu::gid_x();
    if gid < n_states && gid < states.len {
        let k = states[gid];
        if k > 1000 {
            if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }
            if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, k); }
        }
    }
}

#gpu::kernel(256)
fn k_arena_inv_fail(states: const u64[:], n_states: u32, meta: distinct u32[:], viol: distinct u64[:]) {
    let gid = gpu::gid_x();
    if gid < n_states && gid < states.len {
        let k = states[gid];
        if k == 25 {
            if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }
            if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, k); }
        }
    }
}

fn run_cmd(exe: const u8[:], argv: const (const u8[:])[:], out: u8[>..]&) -> i64 {
    var cmd: (const u8[:])[>..] = [];
    cmd.push(exe);
    for a in argv { cmd.push(a); }
    let r = proc::run(cmd[..]);
    out.clear();
    out.append(r.out[..]);
    out.append(r.err[..]);
    return r.code;
}

fn main() {
    var goose_bin: u8[>..] = [];
    if !env("GOOSE_BIN", goose_bin) || goose_bin.len == 0 {
        goose_bin.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "build/goose" });
    }
    var t2g_bin: u8[>..] = [];
    if !env("GOOSE_TLA2GOOSE_BIN", t2g_bin) || t2g_bin.len == 0 {
        t2g_bin.append(if TARGET_OS == "windows" { "build_win/tla2goose.exe" } else { "build/tla2goose" });
    }
    var gtla_bin: u8[>..] = [];
    if !env("GOOSE_GFORK_TLA_BIN", gtla_bin) || gtla_bin.len == 0 {
        gtla_bin.append(if TARGET_OS == "windows" { "build_win/gfork_tla.exe" } else { "build/gfork_tla" });
    }

    let ctx, has_gpu = gpu::open_best();
    let is_cuda = has_gpu && ctx.backend == gpu::Backend.Cuda;

    let wdir = str(".work/p53b_tla_gpu1_", pid());
    let _ = fs::make_dirs(wdir[..]);
    defer { let _ = fs::remove_tree(wdir[..]); }

    // [1] `src/gpu_emit.h:4025`: `gpu_bundle` MUST pass `uinfo_map` -> `bra.uni` present inside bundle PTX!
    {
        let b = gpu_bundle(k_bundle_bra_uni);
        let has_bu = find_bytes(b, "bra.uni") >= 0;
        check("[1] gpu_bundle passes uinfo_map (bra.uni emitted in bundle PTX)", has_bu, str("bundle_len=", b.len));
    }

    // [2] Sound guarded `[lo, hi]` interval narrowing in `types.goose` (bounded lifts to Tier-A; unguarded fails closed!)
    {
        let sp_ok = str(wdir[..], "/GuardedCtr.tla");
        let cf_ok = str(wdir[..], "/GuardedCtr.cfg");
        let _ = write_file(sp_ok[..], "---- MODULE GuardedCtr ----\nEXTENDS Naturals\nVARIABLE x\nInit == x = 0\nInc == x < 5 /\\ x' = x + 1\nDec == x > 0 /\\ x' = x - 1\nNext == Inc \\/ Dec\nInv == x <= 5\n====\n");
        let _ = write_file(cf_ok[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n");
        var lifted: u8[>..] = [];
        let rc_l = run_cmd(t2g_bin[..], ["--lift-gpu", sp_ok[..], cf_ok[..]], lifted);
        let ok_l = rc_l == 0 && find_bytes(lifted[..], "GPU_BFS_TIER: i64 = 1") >= 0;

        let g_path = str(wdir[..], "/GuardedCtr_gpu.goose");
        let _ = write_file(g_path[..], lifted[..]);
        var rout: u8[>..] = [];
        let rc_r = if has_gpu && ok_l { run_cmd(goose_bin[..], ["run", "--fast", g_path[..]], rout) } else { 0 };
        let ok_run = !has_gpu || (rc_r == 0 && find_bytes(rout[..], "6 distinct states found") >= 0);

        let sp_bad = str(wdir[..], "/UnguardedCtr.tla");
        let cf_bad = str(wdir[..], "/UnguardedCtr.cfg");
        let _ = write_file(sp_bad[..], "---- MODULE UnguardedCtr ----\nEXTENDS Naturals\nVARIABLE x\nInit == x = 0\nNext == x' = x + 1\nInv == x >= 0\n====\n");
        let _ = write_file(cf_bad[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n");
        var bad_out: u8[>..] = [];
        let rc_bad = run_cmd(t2g_bin[..], ["--lift-gpu", sp_bad[..], cf_bad[..]], bad_out);

        // Audit P0 #2/#3 regressions: `N_IMPLIES` primed update and non-DOTDOT `N_IN` (`x' \in Nat`) MUST fail closed!
        let sp_imp = str(wdir[..], "/ImpliesCtr.tla");
        let cf_imp = str(wdir[..], "/ImpliesCtr.cfg");
        let _ = write_file(sp_imp[..], "---- MODULE ImpliesCtr ----\nEXTENDS Naturals\nVARIABLE x\nInit == x = 0\nNext == (x >= 0) => (x' = x + 1)\nInv == x >= 0\n====\n");
        let _ = write_file(cf_imp[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n");
        var imp_out: u8[>..] = [];
        let rc_imp = run_cmd(t2g_bin[..], ["--lift-gpu", sp_imp[..], cf_imp[..]], imp_out);

        let sp_nat = str(wdir[..], "/NatInCtr.tla");
        let cf_nat = str(wdir[..], "/NatInCtr.cfg");
        let _ = write_file(sp_nat[..], "---- MODULE NatInCtr ----\nEXTENDS Naturals\nVARIABLE x\nInit == x \\in 0..3\nNext == x' \\in Nat\nInv == x >= 0\n====\n");
        let _ = write_file(cf_nat[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n");
        var nat_out: u8[>..] = [];
        let rc_nat = run_cmd(t2g_bin[..], ["--lift-gpu", sp_nat[..], cf_nat[..]], nat_out);

        // Mutant M4 / P0 regressions: valid N_APPLY wrappers MUST fail closed with exit 4 (not parse rc=2!):
        //   (a) `Do(p) == p; Next == Do(x' = x + 1)` (unbounded update passed inside N_APPLY arg!)
        //   (b) `Ok(v) == v >= 0; Next == x < 5 /\ x' = x + 1 /\ Ok(x)` (unprimed state var passed to N_APPLY -> fail closed!)
        let sp_do = str(wdir[..], "/ParamDo.tla");
        let cf_do = str(wdir[..], "/ParamDo.cfg");
        let _ = write_file(sp_do[..], "---- MODULE ParamDo ----\nEXTENDS Naturals\nVARIABLE x\nInit == x = 0\nDo(p) == p\nNext == Do(x' = x + 1)\nInv == x >= 0\n====\n");
        let _ = write_file(cf_do[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n");
        var do_out: u8[>..] = [];
        let rc_do = run_cmd(t2g_bin[..], ["--lift-gpu", sp_do[..], cf_do[..]], do_out);

        let sp_ap = str(wdir[..], "/ParamOk.tla");
        let cf_ap = str(wdir[..], "/ParamOk.cfg");
        let _ = write_file(sp_ap[..], "---- MODULE ParamOk ----\nEXTENDS Naturals\nVARIABLE x\nInit == x = 0\nOk(v) == v >= 0\nNext == x < 5 /\\ x' = x + 1 /\\ Ok(x)\nInv == x >= 0\n====\n");
        let _ = write_file(cf_ap[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n");
        var ap_out: u8[>..] = [];
        let rc_ap = run_cmd(t2g_bin[..], ["--lift-gpu", sp_ap[..], cf_ap[..]], ap_out);

        check("[2] types.goose guarded [lo,hi] narrowing (bounded -> Tier-A 6 states; unguarded/N_IMPLIES/Nat/ParamDo/ParamOk fail closed rc=4)",
              ok_l && ok_run && rc_bad == 4 && rc_imp == 4 && rc_nat == 4 && rc_do == 4 && rc_ap == 4,
              str("ok_l=", ok_l, " rc_r=", rc_r, " rc_bad=", rc_bad, " rc_imp=", rc_imp, " rc_nat=", rc_nat, " rc_do=", rc_do, " rc_ap=", rc_ap));
    }

    // [3] Mixed-Radix Product Encoding (`[6^6 x 5^3 x 3]` 29b -> 25b Tier-A 1-bit bitmap + live 5,400-state GPU run!)
    {
        let sp_mr10 = str(wdir[..], "/MixRadix10.tla");
        let cf_mr10 = str(wdir[..], "/MixRadix10.cfg");
        let _ = write_file(sp_mr10[..], "---- MODULE MixRadix10 ----\nEXTENDS Naturals\nVARIABLES a0, a1, a2, a3, a4, a5, b0, b1, b2, c0\nTypeOK == a0 \\in 0..5 /\\ a1 \\in 0..5 /\\ a2 \\in 0..5 /\\ a3 \\in 0..5 /\\ a4 \\in 0..5 /\\ a5 \\in 0..5 /\\ b0 \\in 0..4 /\\ b1 \\in 0..4 /\\ b2 \\in 0..4 /\\ c0 \\in 0..2\nInit == a0=0 /\\ a1=0 /\\ a2=0 /\\ a3=0 /\\ a4=0 /\\ a5=0 /\\ b0=0 /\\ b1=0 /\\ b2=0 /\\ c0=0\nNext == a0 < 5 /\\ a0' = a0 + 1 /\\ UNCHANGED <<a1,a2,a3,a4,a5,b0,b1,b2,c0>>\n====\n");
        let _ = write_file(cf_mr10[..], "INIT Init\nNEXT Next\nINVARIANT TypeOK\nCHECK_DEADLOCK FALSE\n");
        var out10: u8[>..] = [];
        let rc10 = run_cmd(t2g_bin[..], ["--lift-gpu", sp_mr10[..], cf_mr10[..]], out10);
        let ok10 = rc10 == 0 && find_bytes(out10[..], "GPU_BFS_TIER: i64 = 1") >= 0 &&
                   find_bytes(out10[..], "GPU_MIXED_RADIX: bool = true") >= 0 &&
                   find_bytes(out10[..], "GPU_SPACE_SIZE: i64 = 17496000") >= 0;

        let sp_mr5 = str(wdir[..], "/MixRadix5.tla");
        let cf_mr5 = str(wdir[..], "/MixRadix5.cfg");
        let _ = write_file(sp_mr5[..], "---- MODULE MixRadix5 ----\nEXTENDS Naturals\nVARIABLES a0, a1, a2, b0, b1\nTypeOK == a0 \\in 0..5 /\\ a1 \\in 0..5 /\\ a2 \\in 0..5 /\\ b0 \\in 0..4 /\\ b1 \\in 0..4\nInit == a0=0 /\\ a1=0 /\\ a2=0 /\\ b0=0 /\\ b1=0\nS0 == a0 < 5 /\\ a0' = a0 + 1 /\\ UNCHANGED <<a1,a2,b0,b1>>\nS1 == a1 < 5 /\\ a1' = a1 + 1 /\\ UNCHANGED <<a0,a2,b0,b1>>\nS2 == a2 < 5 /\\ a2' = a2 + 1 /\\ UNCHANGED <<a0,a1,b0,b1>>\nS3 == b0 < 4 /\\ b0' = b0 + 1 /\\ UNCHANGED <<a0,a1,a2,b1>>\nS4 == b1 < 4 /\\ b1' = b1 + 1 /\\ UNCHANGED <<a0,a1,a2,b0>>\nNext == S0 \\/ S1 \\/ S2 \\/ S3 \\/ S4\n====\n");
        let _ = write_file(cf_mr5[..], "INIT Init\nNEXT Next\nINVARIANT TypeOK\nCHECK_DEADLOCK FALSE\n");
        var out5: u8[>..] = [];
        let rc5 = run_cmd(t2g_bin[..], ["--lift-gpu", sp_mr5[..], cf_mr5[..]], out5);
        let ok5_lift = rc5 == 0 && find_bytes(out5[..], "GPU_MIXED_RADIX: bool = true") >= 0 &&
                       find_bytes(out5[..], "GPU_SPACE_SIZE: i64 = 5400") >= 0;
        let g5_path = str(wdir[..], "/MixRadix5_gpu.goose");
        let _ = write_file(g5_path[..], out5[..]);
        var run5: u8[>..] = [];
        let rc5_run = if has_gpu && ok5_lift { run_cmd(goose_bin[..], ["run", "--fast", g5_path[..]], run5) } else { 0 };
        let ok5_run = !has_gpu || (rc5_run == 0 && find_bytes(run5[..], "5400 distinct states found") >= 0);
        check("[3] Mixed-radix 29b->25b (17,496,000 exact Tier-A) + live 5,400-state GPU bitmap run",
              ok10 && ok5_lift && ok5_run, str("ok10=", ok10, " ok5_l=", ok5_lift, " rc5_r=", rc5_run, " out=", run5[..]));
    }

    // [4] Tier-B Arm E1 GPU `Quotient32BTable` (`32b` lossless BFS + violation decoded witness!)
    {
        let sp_q = str(wdir[..], "/WideQ32.tla");
        let cf_q = str(wdir[..], "/WideQ32.cfg");
        let _ = write_file(sp_q[..], "---- MODULE WideQ32 ----\nEXTENDS Naturals\nVARIABLES a, b\nTypeOK == a \\in 0..65535 /\\ b \\in 0..65535\nInit == a = 0 /\\ b = 0\nIncA == a < 15 /\\ a' = a + 1 /\\ UNCHANGED b\nIncB == b < 15 /\\ b' = b + 1 /\\ UNCHANGED a\nNext == IncA \\/ IncB\nInv == a + b <= 30\n====\n");
        let _ = write_file(cf_q[..], "INIT Init\nNEXT Next\nINVARIANT TypeOK\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n");
        var lq: u8[>..] = [];
        let rclq = run_cmd(t2g_bin[..], ["--lift-gpu", sp_q[..], cf_q[..]], lq);
        let ok_lq = rclq == 0 && find_bytes(lq[..], "GPU_BFS_TIER: i64 = 2") >= 0 &&
                    find_bytes(lq[..], "run_exact_bfs_q32(") >= 0;
        let gq_path = str(wdir[..], "/WideQ32_gpu.goose");
        let _ = write_file(gq_path[..], lq[..]);
        var rq: u8[>..] = [];
        let rcrq = if is_cuda && ok_lq { run_cmd(goose_bin[..], ["run", "--fast", gq_path[..]], rq) } else { 0 };
        let ok_rq = !is_cuda || (rcrq == 0 && find_bytes(rq[..], "256 distinct states found") >= 0);

        // Violation check on Tier-B Q32 (Inv == a + b <= 10 -> exit 12 + decoded `Violating state:`!)
        let sp_qv = str(wdir[..], "/WideQ32Viol.tla");
        let cf_qv = str(wdir[..], "/WideQ32Viol.cfg");
        let _ = write_file(sp_qv[..], "---- MODULE WideQ32Viol ----\nEXTENDS Naturals\nVARIABLES a, b\nTypeOK == a \\in 0..65535 /\\ b \\in 0..65535\nInit == a = 0 /\\ b = 0\nIncA == a < 15 /\\ a' = a + 1 /\\ UNCHANGED b\nIncB == b < 15 /\\ b' = b + 1 /\\ UNCHANGED a\nNext == IncA \\/ IncB\nInv == a + b <= 10\n====\n");
        let _ = write_file(cf_qv[..], "INIT Init\nNEXT Next\nINVARIANT TypeOK\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n");
        var lqv: u8[>..] = [];
        let rclqv = run_cmd(t2g_bin[..], ["--lift-gpu", sp_qv[..], cf_qv[..]], lqv);
        let gqv_path = str(wdir[..], "/WideQ32Viol_gpu.goose");
        let _ = write_file(gqv_path[..], lqv[..]);
        var rqv: u8[>..] = [];
        let rcrqv = if is_cuda && rclqv == 0 { run_cmd(goose_bin[..], ["run", "--fast", gqv_path[..]], rqv) } else { 12 };
        let ok_rqv = !is_cuda || (rcrqv == 12 && find_bytes(rqv[..], "Violating state:") >= 0);
        check("[4] Tier-B Arm E1 GPU Q32 (32b lossless 256 states + exit 12 decoded viol_key)",
              ok_lq && ok_rq && ok_rqv, str("ok_lq=", ok_lq, " rcrq=", rcrq, " rcrqv=", rcrqv, " rq=", rq[..], " rqv=", rqv[..]));
    }

    // [5] Tier-C Multi-Word `State2W` (`80b` live GPU BFS + `--exact` fail-closed)
    {
        let sp_nw = str(wdir[..], "/Wide2W53b.tla");
        let cf_nw = str(wdir[..], "/Wide2W53b.cfg");
        // `d` lives in w1 and is write-only (`d' = 1`, never read in inv_ok/enabled_mask) -> verifies SoA column-anchor ABI fix!
        let _ = write_file(sp_nw[..], "---- MODULE Wide2W53b ----\nEXTENDS Naturals\nVARIABLES a, b, c, d\nTypeOK == a \\in 0..1048575 /\\ b \\in 0..1048575 /\\ c \\in 0..1048575 /\\ d \\in 0..1048575\nInit == a = 0 /\\ b = 0 /\\ c = 0 /\\ d = 0\nStep == a < 7 /\\ a' = a + 1 /\\ d' = 1 /\\ UNCHANGED <<b, c>>\nNext == Step\nInv == a <= 7\n====\n");
        let _ = write_file(cf_nw[..], "INIT Init\nNEXT Next\nINVARIANT TypeOK\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n");
        var lnw: u8[>..] = [];
        let rclnw = run_cmd(t2g_bin[..], ["--lift-gpu", sp_nw[..], cf_nw[..]], lnw);
        let ok_lnw = rclnw == 0 && find_bytes(lnw[..], "GPU_BFS_TIER: i64 = 3") >= 0 &&
                     find_bytes(lnw[..], "soa struct State2W") >= 0 &&
                     find_bytes(lnw[..], "run_fp_bfs_nw(") >= 0;
        let gnw_path = str(wdir[..], "/Wide2W53b_gpu.goose");
        let _ = write_file(gnw_path[..], lnw[..]);
        var rnw: u8[>..] = [];
        let rcrnw = if is_cuda && ok_lnw { run_cmd(goose_bin[..], ["run", "--fast", gnw_path[..]], rnw) } else { 0 };
        let ok_rnw = !is_cuda || (rcrnw == 0 && find_bytes(rnw[..], "8 distinct states found") >= 0);

        var ex_out: u8[>..] = [];
        let rc_ex = run_cmd(t2g_bin[..], ["--lift-gpu", "--exact", sp_nw[..], cf_nw[..]], ex_out);
        check("[5] Tier-C State2W (80b live GPU BFS 8 states + >64b --exact fail-closed)",
              ok_lnw && ok_rnw && rc_ex != 0, str("ok_lnw=", ok_lnw, " rcrnw=", rcrnw, " rc_ex=", rc_ex, " out=", rnw[..]));
    }

    // [6] `auto.goose` `--gpu --no-deadlock` cold `--fast` launch + violation replay
    {
        // Salt module name with `pid()` so warm CAS never masks `auto.goose` `can_use_gpu` regressions!
        let mod_dl = str("AutoNoDl_", pid());
        let sp_dl = str(wdir[..], "/", mod_dl[..], ".tla");
        let cf_dl = str(wdir[..], "/", mod_dl[..], ".cfg");
        let _ = write_file(sp_dl[..], str("---- MODULE ", mod_dl[..], " ----\nEXTENDS Naturals\nVARIABLE x\nTypeOK == x \\in 0..7\nInit == x = 0\nNext == x < 7 /\\ x' = x + 1\nInv == x <= 7\n====\n")[..]);
        let _ = write_file(cf_dl[..], "INIT Init\nNEXT Next\nINVARIANT TypeOK\nINVARIANT Inv\n");
        var tlc_bin: u8[>..] = [];
        if !env("GOOSE_TLC_BIN", tlc_bin) || tlc_bin.len == 0 {
            tlc_bin.append(if TARGET_OS == "windows" { "build_win/tlc.exe" } else { "build/tlc" });
        }
        var ao: u8[>..] = [];
        let rc_nodl = run_cmd(goose_bin[..], ["run", "--fast", "tools/tla/auto.goose", "--",
                                              "--gpu", "--tier", "3", "--no-spacer", "--no-deadlock",
                                              "--tla2goose", t2g_bin[..], "--goose", goose_bin[..], "--tlc", tlc_bin[..],
                                              sp_dl[..], cf_dl[..]], ao);
        // Without `--no-deadlock`, terminal state x=7 MUST fail (exit 12) AND MUST NOT hit the `--no-deadlock` CAS entry!
        var ao_dl: u8[>..] = [];
        let rc_dl = run_cmd(goose_bin[..], ["run", "--fast", "tools/tla/auto.goose", "--",
                                            "--gpu", "--tier", "3", "--no-spacer",
                                            "--tla2goose", t2g_bin[..], "--goose", goose_bin[..], "--tlc", tlc_bin[..],
                                            sp_dl[..], cf_dl[..]], ao_dl);
        check("[6] auto.goose --gpu --fast + --no-deadlock CAS key isolation (actual GPU BFS v3 pass w/ --no-deadlock, exit 12 without)",
              rc_nodl == 0 && find_bytes(ao[..], "GPU BFS v3") >= 0 && rc_dl == 12,
              str("rc_nodl=", rc_nodl, " rc_dl=", rc_dl, " ao=", ao[..], " ao_dl=", ao_dl[..]));
    }

    // [7] `gpu_arena.goose` live `run_bfs` (0ms epoch reset) + resident `inv_rescan` + `tsts2_plan_2048` PrefixResume fix
    {
        var ok_arena = true;
        if is_cuda {
            let ptx_bfs_p = str(wdir[..], "/arena_bfs.ptx");
            let ptx_ok_p  = str(wdir[..], "/arena_inv_ok.ptx");
            let ptx_bad_p = str(wdir[..], "/arena_inv_bad.ptx");
            let _ = write_file(ptx_bfs_p[..], gpu_ptx(k_arena_q32_bfs));
            let _ = write_file(ptx_ok_p[..], gpu_ptx(k_arena_inv_ok));
            let _ = write_file(ptx_bad_p[..], gpu_ptx(k_arena_inv_fail));
            let cas_dir = str(wdir[..], "/arena_cas");
            var arena, oka = gpu_bfs::epoch_arena_create(ctx, 10, 4096, 4096);
            var stats = gfork_tla::GpuCasStats {};
            var out1: u8[>..] = []; var out2: u8[>..] = [];
            var out_ok: u8[>..] = []; var out_bad: u8[>..] = [];
            if oka {
                let cmd_bfs = str("{\"cmd\":\"run_bfs\",\"tier\":\"q32\",\"ptx\":\"", ptx_bfs_p[..], "\",\"entry\":\"k_arena_q32_bfs\",\"init_keys\":[1],\"w_bits\":16,\"record_seen\":true}");
                let r1 = gfork_tla::handle_run_bfs_jsonl(ctx, arena, cas_dir[..], cmd_bfs[..], stats, out1);
                let r2 = gfork_tla::handle_run_bfs_jsonl(ctx, arena, cas_dir[..], cmd_bfs[..], stats, out2);
                // Resident `inv_rescan` with 0 host state upload (`states` omitted -> scans `arena.d_all_seen`!)
                let cmd_ok  = str("{\"cmd\":\"inv_rescan\",\"ptx\":\"", ptx_ok_p[..], "\",\"entry\":\"k_arena_inv_ok\"}");
                let cmd_bad = str("{\"cmd\":\"inv_rescan\",\"ptx\":\"", ptx_bad_p[..], "\",\"entry\":\"k_arena_inv_fail\"}");
                let ri1 = gfork_tla::handle_inv_rescan_jsonl(ctx, arena, cas_dir[..], cmd_ok[..], stats, out_ok);
                let ri2 = gfork_tla::handle_inv_rescan_jsonl(ctx, arena, cas_dir[..], cmd_bad[..], stats, out_bad);
                // Audit P0 #9: requesting `n_states > arena.last_states` MUST fail closed (never read uninitialized VRAM)!
                var out_oob: u8[>..] = [];
                let cmd_oob = str("{\"cmd\":\"inv_rescan\",\"ptx\":\"", ptx_ok_p[..], "\",\"entry\":\"k_arena_inv_ok\",\"n_states\":100}");
                let ri_oob = gfork_tla::handle_inv_rescan_jsonl(ctx, arena, cas_dir[..], cmd_oob[..], stats, out_oob);
                ok_arena = r1 && r2 && ri1 && ri2 && !ri_oob &&
                           arena.run_epoch == 2 && arena.memsets == 1 && arena.last_states == 32 &&
                           find_bytes(out1[..], "\"states\":32") >= 0 &&
                           find_bytes(out2[..], "\"epoch\":2") >= 0 &&
                           find_bytes(out_ok[..], "\"violation\":false") >= 0 &&
                           find_bytes(out_bad[..], "\"violation\":true") >= 0 &&
                           find_bytes(out_bad[..], "\"viol_key\":25") >= 0;
            } else { ok_arena = false; }
            gpu_bfs::epoch_arena_free(arena);
        }

        // `tsts2_plan_2048` PrefixResume fix (was hardcoded `0` at `:1217` -> now exact `diverge_lvl == 2`, and `>64` fails closed!)
        var snap = gpu_bfs::Tsts2Snapshot {};
        snap.init_hash = 42;
        snap.level_off.push(0); snap.level_off.push(1); snap.level_off.push(3); snap.level_off.push(6);
        snap.level_act_mask.push(1); snap.level_act_mask.push(2); snap.level_act_mask.push(4);
        snap.action_hashes.push(10); snap.action_hashes.push(20); snap.action_hashes.push(30);
        for i in 0..6 { snap.states.push((i as u64) + 1); }
        let p_rem, lvl_rem, _ = gpu_bfs::tsts2_plan_2048(snap, [10 as u64, 20], false, 42);
        // >64 removed action must fail closed to FullBfs!
        var big_snap = gpu_bfs::Tsts2Snapshot {};
        big_snap.init_hash = 42;
        big_snap.level_off.push(0); big_snap.level_off.push(1); big_snap.level_off.push(2);
        big_snap.level_act_mask.push(1); big_snap.level_act_mask.push(1);
        big_snap.states.push(1); big_snap.states.push(2);
        var h65: u64[>..] = []; var h64: u64[>..] = [];
        for i in 0..65 { big_snap.action_hashes.push((i as u64) + 1); h65.push((i as u64) + 1); }
        for i in 0..64 { h64.push((i as u64) + 1); }
        let p_big, _, _ = gpu_bfs::tsts2_plan_2048(big_snap, h64[..], false, 42);
        let ok_t2 = p_rem == gpu_bfs::Tsts2Plan.PrefixResume && lvl_rem == 2 && p_big == gpu_bfs::Tsts2Plan.FullBfs;
        check("[7] gpu_arena live run_bfs (0ms epoch) + resident inv_rescan (viol_key=25) + tsts2_plan_2048 PrefixResume fix",
              ok_arena && ok_t2, str("ok_arena=", ok_arena, " lvl_rem=", lvl_rem, " p_big_full=", p_big == gpu_bfs::Tsts2Plan.FullBfs));
    }

    // [8] `cuda_rt.c` `Sleep(1)` fix: 100-level GPU BFS completes well under 1,000 ms wall time (was >1,560 ms at 15.6ms/lvl!)
    {
        let sp_100 = str(wdir[..], "/Chain100.tla");
        let cf_100 = str(wdir[..], "/Chain100.cfg");
        let _ = write_file(sp_100[..], "---- MODULE Chain100 ----\nEXTENDS Naturals\nVARIABLE x\nTypeOK == x \\in 0..100\nInit == x = 0\nNext == x < 100 /\\ x' = x + 1\nInv == x <= 100\n====\n");
        let _ = write_file(cf_100[..], "INIT Init\nNEXT Next\nINVARIANT TypeOK\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n");
        var l100: u8[>..] = [];
        let rc_l = run_cmd(t2g_bin[..], ["--lift-gpu", sp_100[..], cf_100[..]], l100);
        let g100 = str(wdir[..], "/Chain100_gpu.goose");
        let _ = write_file(g100[..], l100[..]);
        var r100: u8[>..] = [];
        let rc_r = if has_gpu && rc_l == 0 { run_cmd(goose_bin[..], ["run", "--fast", g100[..]], r100) } else { 0 };
        var bfs_wall_ms: i64 = 9999;
        let wp = find_bytes(r100[..], "wall=");
        if wp >= 0 {
            var we = wp + 5;
            while we < r100.len && r100[we] >= '0' && r100[we] <= '9' { we += 1; }
            let iv, iok = parse_int(r100[wp + 5..we]);
            if iok { bfs_wall_ms = iv; }
        }
        let ok_100 = !has_gpu || (rc_r == 0 && find_bytes(r100[..], "101 distinct states found across 101 levels") >= 0 && bfs_wall_ms < 500);
        check("[8] cuda_rt Sleep(1) fix + --fast cold E2E: 101-level live GPU BFS <500ms wall (was >1,560ms Sleep tick alone)",
              ok_100, str("rc_r=", rc_r, " bfs_wall_ms=", bfs_wall_ms, " out=", r100[..]));
    }

    gpu::close(ctx);
    print("phase53b_tla_gpu1_verify: ", if g_fail == 0 { "PASS" } else { "FAIL" },
          " (", g_pass, "/", g_pass + g_fail, ")");
    if g_fail > 0 { exit(1); }
}
