// Stage 52A-3 (`CP-206`, `T4`, `CP-181r/186r`) Verification Gate (`test/phase52a3_verify.goose`):
//   1. Cold C++ `src/comptime.h:749` `Ident::fnref` `DT_CALL_EDGE` (callback functions never misclassified as 0-caller!)
//   2. Layer-1 `oracle_denot.goose` + Layer-4 honest 17/17 `gfork_tla --self-test` + `2->1` `gfork_tla __worker`
//   3. `tla2goose --lift-sm` (real AST -> `#sm::machine`) + real proved bitfield superopt emit (eliminates `>> 0`!)
//   4. All 3 remaining TLA+ stubs closed E2E: `--mode=qd-hunt` (bug=12, safe=13 fail-closed), real `gpu_arena` TSTS2, & user-spec `endive` BV mining
//   5. `0` `tar -xf` spawns in `packages/gfork_tla/` + early `ci.yml` Phase 50A-52A gate present
import std, os, fs, proc, gpu_bfs;
import gfork_tla;

fn write_spec(dir: const u8[:], stem: const u8[:], tla: const u8[:], cfg: const u8[:]) -> u8[>..], u8[>..] {
    var tp: u8[>..] = [];
    var cp: u8[>..] = [];
    format(tp, dir, "/", stem, ".tla");
    format(cp, dir, "/", stem, ".cfg");
    assert(write_file(tp[..], tla));
    assert(write_file(cp[..], cfg));
    return tp, cp;
}

fn main() {
    let dir = ".work/t52a3";
    let _ = make_dir(".work");
    let _ = make_dir(dir);
    let tools = gfork_tla::discover_tools("");
    assert(tools.tlc.len > 0 && tools.gfork_tla.len > 0 && tools.tla2goose.len > 0);
    let tlc: const u8[:] = tools.tlc[..];
    let gtla: const u8[:] = tools.gfork_tla[..];
    let t2g: const u8[:] = tools.tla2goose[..];
    var goose: u8[>..] = [];
    resolve_goose_bin(goose);
    let goose_c: const u8[:] = goose[..];
    var passed: i64 = 0;

    // ---- Test 1: `src/comptime.h` `Ident::fnref` emits `DT_CALL_EDGE` for callbacks (and 0 for unreferenced!) ----
    {
        let cb_src = str(
            "import comptime;\n",
            "fn my_callback(x: i64) -> i64 { return x + 1; }\n",
            "fn unused_helper(x: i64) -> i64 { return x - 1; }\n",
            "fn apply_cb<F>(v: i64) -> i64 { return F(v); }\n",
            "fn main() { assert(apply_cb(41, my_callback) == 42); }\n",
            "#check #run {\n",
            "    let pool = decl_pool();\n",
            "    let fns = decl_fns();\n",
            "    var found_cb = false;\n",
            "    var found_unused = false;\n",
            "    for e in decl_call_edges() {\n",
            "        if e.caller >= 0 && e.caller < fns.len && e.callee >= 0 && e.callee < fns.len {\n",
            "            if decl_str(pool[..], fns[e.caller].name) == \"main\" &&\n",
            "               decl_str(pool[..], fns[e.callee].name) == \"my_callback\" { found_cb = true; }\n",
            "            if decl_str(pool[..], fns[e.callee].name) == \"unused_helper\" { found_unused = true; }\n",
            "        }\n",
            "    }\n",
            "    assert(found_cb && !found_unused);\n",
            "};\n"
        );
        let cbp = str(dir, "/fnref_cb.goose");
        assert(write_file(cbp[..], cb_src[..]));
        let cbp_c: const u8[:] = cbp[..];
        let rcb = proc::run([goose_c, "check", cbp_c]);
        if rcb.code != 0 {
            eprint("Test 1 fnref check failed:\n", rcb.out[..], "\n", rcb.err[..]);
            assert(false);
        }
    }
    passed += 1;
    print("[52A-3 1/5] Cold C++ Ident::fnref DT_CALL_EDGE (positive callback + negative unused) PASS\n"); flush_stdout();

    // ---- Test 2: Layer-1 `oracle_denot` + `2->1` `gfork_tla __worker` + Honest 17/17 `gfork_tla --self-test` ----
    {
        let ro = proc::run([goose_c, "run", "tools/tla/oracle_denot.goose"]);
        assert(ro.code == 0 && find(ro.out[..], "oracle_denot self-check: PASS") >= 0);

        let rw = proc::run([gtla, "__worker", "--selftest"]);
        assert(rw.code == 0 && find(rw.out[..], "parser-selftest: PASS") >= 0);

        let rst = proc::run([gtla, "--self-test"]);
        if rst.code != 0 {
            eprint("gfork_tla --self-test failed:\n", rst.out[..], "\n", rst.err[..]);
            assert(false);
        }
        assert(find(rst.out[..], "17/17 real E2E") >= 0);
    }
    passed += 1;
    print("[52A-3 2/5] Layer-1 oracle_denot (276+ models) + 2->1 gfork_tla __worker + 17/17 real E2E --self-test PASS\n"); flush_stdout();

    // ---- Test 3: `tla2goose --lift-sm` (SPECIFICATION Spec + keyword/digit sanitization + `goose check`) + Proved Bitfield Superopt ----
    {
        let sm_tla = str(
            "---- MODULE DoorLock ----\n",
            "EXTENDS Integers\n",
            "VARIABLES locked, type, in\n",
            "Init == locked = TRUE /\\ type = 0 /\\ in = 0\n",
            "Unlock == locked = TRUE /\\ locked' = FALSE /\\ type' = type /\\ in' = in\n",
            "FailTry == locked = TRUE /\\ type < 3 /\\ type' = type + 1 /\\ locked' = TRUE /\\ in' = in\n",
            "Next == Unlock \\/ FailTry\n",
            "Spec == Init /\\ [][Next]_<<locked, type, in>>\n",
            "Inv == type \\in 0..3 /\\ in \\in 0..1 /\\ locked \\in BOOLEAN\n",
            "====\n"
        );
        let sm_cfg = "SPECIFICATION Spec\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n";
        let tpsm, cpsm = write_spec(dir, "DoorLock", sm_tla[..], sm_cfg);
        var out: u8[>..] = []; var err: u8[>..] = [];
        assert(proc::run4(t2g, "--lift-sm", tpsm[..], cpsm[..], out, err) == 0);
        assert(find(out[..], "#sm::machine struct DoorLockMachine") >= 0);
        assert(find(out[..], "After_Unlock") >= 0 && find(out[..], "After_FailTry") >= 0);
        assert(find(out[..], "locked: bool = false") >= 0);
        assert(find(out[..], "type_: i64 = 0") >= 0 && find(out[..], "in_: i64 = 0") >= 0);
        // Compile-check the lifted `#sm::machine` file with real `goose check` + Stage-2 Axiom-A3 `sm::check_machines()`!
        assert(find(out[..], "pure fn decide(") >= 0 && find(out[..], "pure fn evolve(") >= 0);
        let sm_g = str(dir, "/lifted_door.goose");
        var root_p = cwd();
        for ci in 0..root_p.len { if root_p[ci] == '\\' { root_p[ci] = '/'; } }
        let sm_dir = str(root_p[..], "/packages/gfork_sm");
        var sm_full: u8[>..] = [];
        sm_full.append("import std, app;\n");
        format(sm_full, "import gfork_sm from \"", sm_dir[..], "\";\n");
        format(sm_full, "#insert #run app::wire([sm::p(\"", sm_dir[..], "\")], \"run\", \"fused\");\n");
        // Strip the bare `import gfork_sm;` line from lifted output since we bound it with absolute `from` path above.
        let imp_pos = find(out[..], "import gfork_sm;\n");
        if imp_pos >= 0 {
            sm_full.append(out[..imp_pos]);
            sm_full.append(out[imp_pos + 17..]);
        } else {
            sm_full.append(out[..]);
        }
        sm_full.append("\nfn main() { var m = DoorLockMachine {}; assert(DoorLock_step(m, DoorLockCmd.Unlock)); }\n");
        assert(write_file(sm_g[..], sm_full[..]));
        let sm_gc: const u8[:] = sm_g[..];
        let rsm = proc::run([goose_c, "check", sm_gc]);
        if rsm.code != 0 {
            eprint("lifted --lift-sm goose check failed:\n", rsm.out[..], "\n", rsm.err[..]);
            assert(false);
        }

        // Direct zero-shift bitfield unpack: variable at shift 0 omits redundant `>> 0` & emits Tier-A 1-bit bitmap!
        out.clear(); err.clear();
        assert(proc::run4(t2g, "--lift-gpu", tpsm[..], cpsm[..], out, err) == 0);
        assert(find(out[..], "GPU_BFS_TIER: i64 = 1") >= 0);
        assert(find(out[..], "(raw & ") >= 0 && find(out[..], "raw >> 0") < 0);
    }
    passed += 1;
    print("[52A-3 3/5] tla2goose --lift-sm (SPECIFICATION + kw/digit + goose check) + proved bitfield superopt PASS\n"); flush_stdout();

    // ---- Test 4: Closed TLA+ Stubs (`--mode=qd-hunt`, real `gpu_arena` TSTS2 JSONL, user-spec `endive` BV mining) ----
    {
        // 4a. `--mode=qd-hunt`: catches bug (`exit 12`), exhausted safe (`exit 13`), AND Ville frustration-stop (`exit 13`)!
        let qd_bug = str(
            "---- MODULE QdBug ----\n",
            "EXTENDS Naturals\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Next == x < 4 /\\ x' = x + 1\n",
            "Inv == x < 3\n",
            "====\n"
        );
        let qd_ok = str(
            "---- MODULE QdSafe ----\n",
            "EXTENDS Naturals\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Next == x < 3 /\\ x' = x + 1\n",
            "Inv == x <= 3\n",
            "====\n"
        );
        // 200-step chain saturates all 64 QD cells -> zero new QD cells -> Ville frustration stops with `tla/qd_hunt/frustration_stopped`!
        let qd_fr = str(
            "---- MODULE QdFrust ----\n",
            "EXTENDS Naturals\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Next == x < 400 /\\ x' = x + 1\n",
            "Inv == x <= 400\n",
            "====\n"
        );
        let cfg_in = "INIT Init\nNEXT Next\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n";
        let tpb, cpb = write_spec(dir, "QdBug", qd_bug[..], cfg_in);
        let tps, cps = write_spec(dir, "QdSafe", qd_ok[..], cfg_in);
        let tpf, cpf = write_spec(dir, "QdFrust", qd_fr[..], cfg_in);
        let tpb_c: const u8[:] = tpb[..]; let cpb_c: const u8[:] = cpb[..];
        let tps_c: const u8[:] = tps[..]; let cps_c: const u8[:] = cps[..];
        let tpf_c: const u8[:] = tpf[..]; let cpf_c: const u8[:] = cpf[..];
        let rb = proc::run([tlc, "--mode=qd-hunt", tpb_c, cpb_c]);
        assert(rb.code == 12);
        let rs = proc::run([tlc, "--mode=qd-hunt", "--format=json", tps_c, cps_c]);
        assert(rs.code == 13 && find(rs.out[..], "tla/qd_hunt/exhausted") >= 0);
        let rf = proc::run([tlc, "--mode=qd-hunt", "--format=json", tpf_c, cpf_c]);
        assert(rf.code == 13 && find(rf.out[..], "tla/qd_hunt/frustration_stopped") >= 0);

        // 4b. Real `gpu_arena` `handle_tsts2_plan_jsonl` (comment-safe, `Inv` edit -> `inv_rescan`, `Next` edit -> `full_bfs`, add -> `monotone_delta`, malformed/empty rejected!)
        let ga_v1 = str(dir, "/GaV1.tla");
        let ga_inv = str(dir, "/GaInv.tla");
        let ga_add = str(dir, "/GaAdd.tla");
        let ga_bad_next = str(dir, "/GaBadNext.tla");
        assert(write_file(ga_v1[..], "---- MODULE M ----\n(* comment ==== Fake == 1 *)\nInit == x = 0\nA == x' = 1\nB == x' = 2\nNext == A \\/ B\nInv == x <= 2\n====\n"));
        assert(write_file(ga_inv[..], "---- MODULE M ----\nInit == x = 0\nA == x' = 1\nB == x' = 2\nNext == A \\/ B\nInv == x <= 99 \\* edited inv!\n====\n"));
        assert(write_file(ga_add[..], "---- MODULE M ----\nInit == x = 0\nA == x' = 1\nB == x' = 2\nC == x' = 3\nNext == A \\/ B \\/ C\nInv == x <= 2\n====\n"));
        assert(write_file(ga_bad_next[..], "---- MODULE M ----\nInit == x = 0\nA == x' = 1\nB == x' = 2\nNext == A \\/ (x' = 99)\nInv == x <= 2\n====\n"));
        var ga_snap = gpu_bfs::Tsts2Snapshot {};
        var ga_stats = gfork_tla::GpuCasStats {};
        var ga_out: u8[>..] = [];
        // Commit v1
        assert(gfork_tla::handle_tsts2_plan_jsonl(str("{\"cmd\":\"tsts2_plan\",\"spec\":\"", ga_v1[..], "\",\"commit\":true}")[..], ga_snap, ga_stats, ga_out));
        assert(find(ga_out[..], "\"committed\":true") >= 0);
        // Edit Inv only -> `inv_rescan`!
        assert(gfork_tla::handle_tsts2_plan_jsonl(str("{\"cmd\":\"tsts2_plan\",\"spec\":\"", ga_inv[..], "\"}")[..], ga_snap, ga_stats, ga_out));
        assert(find(ga_out[..], "\"plan\":\"inv_rescan\"") >= 0);
        // Add C to Next -> `monotone_delta`!
        assert(gfork_tla::handle_tsts2_plan_jsonl(str("{\"cmd\":\"tsts2_plan\",\"spec\":\"", ga_add[..], "\"}")[..], ga_snap, ga_stats, ga_out));
        assert(find(ga_out[..], "\"plan\":\"monotone_delta\"") >= 0);
        // Replace B with inline `(x' = 99)` in Next -> MUST NOT be `inv_rescan` (`full_bfs`!)
        assert(gfork_tla::handle_tsts2_plan_jsonl(str("{\"cmd\":\"tsts2_plan\",\"spec\":\"", ga_bad_next[..], "\"}")[..], ga_snap, ga_stats, ga_out));
        assert(find(ga_out[..], "\"plan\":\"full_bfs\"") >= 0);
        // Parameterized action `Step(p)` / helper edit MUST NOT return `inv_rescan`!
        let ga_p1 = str(dir, "/GaParam1.tla");
        let ga_p2 = str(dir, "/GaParam2.tla");
        assert(write_file(ga_p1[..], "---- MODULE P ----\nInit == x = 0\nHelper == x < 3\nStep(p) == Helper /\\ x' = p\nNext == \\E p \\in {1, 2} : Step(p)\nInv == x <= 2\n====\n"));
        assert(write_file(ga_p2[..], "---- MODULE P ----\nInit == x = 0\nHelper == x < 9\nStep(p) == Helper /\\ x' = p\nNext == \\E p \\in {1, 2} : Step(p)\nInv == x <= 2\n====\n"));
        var gp_snap = gpu_bfs::Tsts2Snapshot {};
        assert(gfork_tla::handle_tsts2_plan_jsonl(str("{\"cmd\":\"tsts2_plan\",\"spec\":\"", ga_p1[..], "\",\"commit\":true}")[..], gp_snap, ga_stats, ga_out));
        assert(gfork_tla::handle_tsts2_plan_jsonl(str("{\"cmd\":\"tsts2_plan\",\"spec\":\"", ga_p2[..], "\"}")[..], gp_snap, ga_stats, ga_out));
        assert(find(ga_out[..], "\"plan\":\"full_bfs\"") >= 0);
        // Multi-level commit without `level_act_mask` populates `level_off.len - 1` masks!
        var ml_snap = gpu_bfs::Tsts2Snapshot {};
        assert(gfork_tla::handle_tsts2_plan_jsonl("{\"cmd\":\"tsts2_plan\",\"init_hash\":1,\"action_hashes\":[3],\"states\":[1,2],\"level_off\":[0,1,2],\"commit\":true}", ml_snap, ga_stats, ga_out));
        assert(ml_snap.level_act_mask.len == 2);
        // Negative: empty `tsts2_plan`, malformed JSON, bad `level_off` MUST fail closed!
        assert(!gfork_tla::handle_tsts2_plan_jsonl("{\"cmd\":\"tsts2_plan\"}", ga_snap, ga_stats, ga_out));
        assert(!gfork_tla::handle_tsts2_plan_jsonl("{not_json", ga_snap, ga_stats, ga_out));
        assert(!gfork_tla::handle_tsts2_plan_jsonl("{\"cmd\":\"tsts2_plan\",\"init_hash\":1,\"action_hashes\":[3],\"level_off\":[5,1],\"commit\":true}", ga_snap, ga_stats, ga_out));

        // 4c. User-spec `endive` BV mining via real `tlc` + multi-inv soundness!
        let user_tla = str(
            "---- MODULE UserCounter ----\n",
            "EXTENDS Integers\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Next == x' = x + 1\n",
            "InvNonNeg == x >= 0\n",
            "InvFalse == x < 0\n",
            "====\n"
        );
        let user_cfg_ok = "INIT Init\nNEXT Next\nINVARIANT InvNonNeg\nCHECK_DEADLOCK FALSE\n";
        let user_cfg_2inv = "INIT Init\nNEXT Next\nINVARIANT InvNonNeg\nINVARIANT InvFalse\nCHECK_DEADLOCK FALSE\n";
        let tpu, cpu = write_spec(dir, "UserCounter", user_tla[..], user_cfg_ok);
        let _, cpu2 = write_spec(dir, "UserCounter2", user_tla[..], user_cfg_2inv);
        // Positive: `InvNonNeg` survives real `tlc` BV filter (`mined_cands == 1`, NOT 2 — `InvFalse` killed!) and Z3 proves it!
        let rc_e, out_e = gfork_tla::prove_param_spec(tpu[..], cpu[..], 2000000, "json", tlc, 15000);
        assert(rc_e == 0 && find(out_e[..], "\"proved\":true") >= 0 && find(out_e[..], "\"mined_cands\":1") >= 0);
        // Negative: 2-invariant spec (`InvNonNeg` true, `InvFalse` false) MUST return non-zero & `"proved":false`!
        let rc_e2, out_e2 = gfork_tla::prove_param_spec(tpu[..], cpu2[..], 2000000, "json", tlc, 15000);
        assert(rc_e2 != 0 && find(out_e2[..], "\"proved\":false") >= 0);
        // Negative (kills M6a): 2-invariant spec (`InvNonNeg` proved, `InvUnk` UNKNOWN -> unsafe=0, unknown=1, mask=1)!
        let unk_tla = str(
            "---- MODULE UserCounterUnk ----\n",
            "EXTENDS Integers\n",
            "VARIABLE x\n",
            "Init == x = 0\n",
            "Next == x' = x + 1\n",
            "InvNonNeg == x >= 0\n",
            "InvUnk == x <= 100\n",
            "====\n"
        );
        let unk_cfg = "INIT Init\nNEXT Next\nINVARIANT\n  InvNonNeg\n  InvUnk\nCHECK_DEADLOCK FALSE\n";
        let tpu3, cpu3 = write_spec(dir, "UserCounterUnk", unk_tla[..], unk_cfg);
        let rc_e3, out_e3 = gfork_tla::prove_param_spec(tpu3[..], cpu3[..], 2000000, "json", tlc, 15000);
        assert(rc_e3 != 0 && find(out_e3[..], "\"proved\":false") >= 0 && find(out_e3[..], "\"unknown\":1") >= 0);
    }
    passed += 1;
    print("[52A-3 4/5] All TLA+ stubs closed E2E (qd-hunt bug/exhaust/frust, gpu_arena TSTS2, endive real BV + multi-inv) PASS\n"); flush_stdout();

    // ---- Test 5: `0` `tar -xf` spawns across ALL of `packages/gfork_tla/*.goose` + Early `ci.yml` Phase 50A-52A Gate ----
    {
        var listing: u8[>..] = [];
        assert(list_dir("packages/gfork_tla", listing));
        var scanned: i64 = 0;
        var has_extract = false;
        each_split(listing[..], '\n') { nm =>
            if ends_with(nm, ".goose") {
                var fp: u8[>..] = [];
                fs::join(fp, "packages/gfork_tla", nm);
                var src: u8[>..] = [];
                assert(read_file(fp[..], src));
                assert(find(src[..], "\"tar\", \"-xf\"") < 0);
                if find(src[..], "tar_util::tar_extract_fd") >= 0 || find(src[..], "tar_util::tar_extract_to_dir") >= 0 { has_extract = true; }
                scanned += 1;
            }
        };
        assert(scanned >= 10 && has_extract);

        var ci_src: u8[>..] = [];
        assert(read_file(".github/workflows/ci.yml", ci_src));
        assert(find(ci_src[..], "tools/tla/oracle_denot.goose") >= 0);
        assert(find(ci_src[..], "gfork_tla --self-test") >= 0);
        assert(find(ci_src[..], "test/phase52a3_verify.goose") >= 0);
    }
    passed += 1;
    print("[52A-3 5/5] Zero tar -xf spawns across all packages/gfork_tla/*.goose + early ci.yml (50A-52A) PASS\n"); flush_stdout();

    assert(passed == 5);
    print("\n=== Step 52A-3 Verify: 5/5 PASS ===\n");
}
