// End-to-end tests for Step 9 (T3 + T4b) features (`#platform script;` port of step9_features.py).
#platform script;
import test;

var exe: u8[>..] = [];
exe.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "build/goose" });
var ai: i64 = 1;
while ai < args.len {
    if args[ai] == "--exe" && ai + 1 < args.len {
        exe.clear(); exe.append(args[ai + 1]); ai += 2;
    } else {
        ai += 1;
    }
}

var tbase: u8[>..] = []; if !temp_dir(tbase) { return 1; }
let tmp = fs::join(tbase[..], "gs_step9_${pid()}");
let _ = make_dir(tmp[..]);
defer { let _ = fs::remove_tree(tmp[..]); }
var tr = test::begin();

// 1. Persistent mput/mget parallel TLA+ BFS (--workers 2 vs --workers 0)
let grid_tla = fs::join(tmp[..], "Grid.tla");
let grid_cfg = fs::join(tmp[..], "Grid.cfg");
let _ = write_file(grid_tla[..],
    "---- MODULE Grid ----\nEXTENDS Naturals\nVARIABLE x, y, z\nInit == x = 0 /\\ y = 0 /\\ z = 0\nNext == (/\\ x < 5 /\\ x' = x + 1 /\\ y' = y /\\ z' = z)\n        \\/ (/\\ y < 5 /\\ y' = y + 1 /\\ x' = x /\\ z' = z)\n        \\/ (/\\ z < 5 /\\ z' = z + 1 /\\ x' = x /\\ y' = y)\n        \\/ (/\\ x = 5 /\\ y = 5 /\\ z = 5 /\\ UNCHANGED <<x, y, z>>)\nSafe == x >= 0 /\\ y >= 0 /\\ z >= 0 /\\ x + y + z <= 15\n====\n");
let _ = write_file(grid_cfg[..], "INIT Init\nNEXT Next\nINVARIANT Safe\n");
let r0 = sh"${exe} run --cache tools/tla/tlc.goose -- --workers 0 ${grid_tla} ${grid_cfg}".run();
let r2 = sh"${exe} run --cache tools/tla/tlc.goose -- --workers 2 ${grid_tla} ${grid_cfg}".run();
test::check(tr, "step9_parallel_bfs_matches_inline",
            r0.code == 0 && r2.code == 0 &&
            find(r0.out[..], "216 distinct states found") >= 0 &&
            find(r2.out[..], "216 distinct states found") >= 0);

// 2. --emit-test counterexample replay under `goose sim`
let bug_tla = fs::join(tmp[..], "Buggy.tla");
let bug_cfg = fs::join(tmp[..], "Buggy.cfg");
let replay_f = fs::join(tmp[..], "replay_ce.goose");
let _ = write_file(bug_tla[..],
    "---- MODULE Buggy ----\nEXTENDS Naturals\nVARIABLE c\nInit == c = 0\nNext == c' = c + 1\nSmall == c < 3\n====\n");
let _ = write_file(bug_cfg[..], "INIT Init\nNEXT Next\nINVARIANT Small\n");
let rb = sh"${exe} run --cache tools/tla/tlc.goose -- --emit-test ${replay_f} ${bug_tla} ${bug_cfg}".run();
test::check(tr, "step9_tlc_emit_test", rb.code == 12 && file_exists(replay_f[..]));
let rs = sh"${exe} sim ${replay_f}".run();
test::check(tr, "step9_replay_counterexample_in_sim",
            rs.code != 0 && find(rs.out[..], "replay violating state") >= 0 &&
            find(str(rs.out[..], rs.err[..])[..], "tla_counterexample") >= 0);

// 3. tla2goose --contracts + \* @type: + Z3 inductive proof (pass + broken)
let ind_tla = fs::join(tmp[..], "BoundedCounter.tla");
let ind_cfg = fs::join(tmp[..], "BoundedCounter.cfg");
let _ = write_file(ind_tla[..],
    "---- MODULE BoundedCounter ----\nEXTENDS Naturals\n\\* @type: count : i64\n\\* @type: active : bool\nVARIABLE count, active\nInit == count = 0 /\\ active = TRUE\nInc == active /\\ count < 10 /\\ count' = count + 1 /\\ active' = TRUE\nStop == active /\\ active' = FALSE /\\ count' = count\nNext == Inc \\/ Stop\nInv == count >= 0 /\\ count <= 10\n====\n");
let _ = write_file(ind_cfg[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n");
let rc = sh"${exe} run --cache tools/tla/tla2goose.goose -- --contracts ${ind_tla} ${ind_cfg}".run();
let gen_c = fs::join(tmp[..], "inductive_contracts.goose");
let _ = write_file(gen_c[..], rc.out[..]);
test::check(tr, "step9_tla2goose_contracts_emit",
            rc.code == 0 && find(rc.out[..], "count: i64, active: bool") >= 0 &&
            find(rc.out[..], "init_preserves") >= 0);
let rz = sh"${exe} check -O0 --contracts-report ${gen_c}".run();
let outz = str(rz.out[..], rz.err[..]);
test::check(tr, "step9_z3_proves_inductive_contracts",
            rz.code == 0 && find(outz[..], "ensures proved") >= 0 && find(outz[..], "kept") < 0);

let bad_ind = fs::join(tmp[..], "BrokenCounter.tla");
let _ = write_file(bad_ind[..],
    "---- MODULE BrokenCounter ----\nEXTENDS Naturals\n\\* @type: count : i64\n\\* @type: active : bool\nVARIABLE count, active\nInit == count = 0 /\\ active = TRUE\nInc == active /\\ count <= 10 /\\ count' = count + 1 /\\ active' = TRUE\nNext == Inc\nInv == count >= 0 /\\ count <= 10\n====\n");
let rc2 = sh"${exe} run --cache tools/tla/tla2goose.goose -- --contracts ${bad_ind} ${ind_cfg}".run();
let bad_c = fs::join(tmp[..], "broken_contracts.goose");
let _ = write_file(bad_c[..], rc2.out[..]);
let rz2 = sh"${exe} check -O0 --contracts-report ${bad_c}".run();
test::check(tr, "step9_z3_flags_non_inductive_kept",
            rz2.code == 0 && find(str(rz2.out[..], rz2.err[..])[..], "kept (not proved)") >= 0);

// 4. Inline `#check #run tla::check_inline(...)` + per-handler Z3 refinement (CP-149: canonical verbatim TLA+)
let tla_ok = fs::join(tmp[..], "inline_tla_ok.goose");
let _ = write_file(tla_ok[..],
    "#import tla;\n#import comptime;\npure fn step_inc(x: i64) -> i64 { return x + 1; }\nfn main() { assert(step_inc(2) == 3); print(\"inline-tla-ok\"); }\n#check #run {\n    tla::check_inline(\"Step9Ok\",\n        \"---- MODULE Step9Ok ----\\nEXTENDS Naturals\\nVARIABLE x\\nInit == x = 0\\nNext == (x < 5 /\\\\ x' = x + 1) \\\\/ (x = 5 /\\\\ x' = 0)\\nBounded == x >= 0 /\\\\ x <= 5\\n====\\n\",\n        \"INIT Init\\nNEXT Next\\nINVARIANT Bounded\\n\");\n    ct_add_requires(\"step_inc\", \"x >= 0 && x < 5\");\n    ct_add_ensures(\"step_inc\", \"result > x && result <= 5\");\n};\n");
let r4a = sh"${exe} run -O0 --contracts-report ${tla_ok}".run();
test::check(tr, "step9_inline_tla_refines_pass",
            r4a.code == 0 && find(r4a.out[..], "inline-tla-ok") >= 0 &&
            find(str(r4a.out[..], r4a.err[..])[..], "proved") >= 0);

let tla_rbad = fs::join(tmp[..], "inline_tla_ref_bad.goose");
let _ = write_file(tla_rbad[..],
    "#import tla;\n#import comptime;\npure fn step_inc(x: i64) -> i64 { return x + 10; }\nfn main() { let _ = step_inc(2); }\n#check #run {\n    tla::check_inline(\"Step9RefBad\",\n        \"---- MODULE Step9RefBad ----\\nEXTENDS Naturals\\nVARIABLE x\\nInit == x = 0\\nNext == (x < 5 /\\\\ x' = x + 1) \\\\/ (x = 5 /\\\\ x' = 0)\\nBounded == x >= 0 /\\\\ x <= 5\\n====\\n\",\n        \"INIT Init\\nNEXT Next\\nINVARIANT Bounded\\n\");\n    ct_add_requires(\"step_inc\", \"x >= 0 && x < 5\");\n    ct_add_ensures(\"step_inc\", \"result > x && result <= 5\");\n};\n");
let r4b = sh"${exe} check -O0 --contracts-report ${tla_rbad}".run();
test::check(tr, "step9_inline_tla_refines_catch",
            r4b.code == 0 && find(str(r4b.out[..], r4b.err[..])[..], "kept (not proved)") >= 0);

let tla_bad = fs::join(tmp[..], "inline_tla_bad.goose");
let _ = write_file(tla_bad[..],
    "#import tla;\nfn main() {}\n#check #run tla::check_inline(\"Step9Bad\",\n    \"---- MODULE Step9Bad ----\\nEXTENDS Naturals\\nVARIABLE x\\nInit == x = 0\\nNext == x < 10 /\\\\ x' = x + 1\\nBounded == x <= 3\\n====\\n\",\n    \"INIT Init\\nNEXT Next\\nINVARIANT Bounded\\n\");\n");
let r4c = sh"${exe} check ${tla_bad}".run();
test::check(tr, "step9_inline_tla_invariant_violated",
            r4c.code != 0 && find(str(r4c.out[..], r4c.err[..])[..], "Bounded") >= 0);

// 5. TLC gaps: multi-binder functions, f[x,y], tuple destructuring, SelectSeq + LAMBDA
let gaps_tla = fs::join(tmp[..], "TlcGaps.tla");
let gaps_cfg = fs::join(tmp[..], "TlcGaps.cfg");
let _ = write_file(gaps_tla[..],
    "---- MODULE TlcGaps ----\nEXTENDS Naturals, Sequences\nVARIABLE ok\nPairs == {<<1, 4>>, <<2, 3>>, <<5, 0>>}\nGridFn == [x \\in {1, 2}, y \\in {3, 4} |-> x * 10 + y]\nInit == ok = TRUE\nNext == ok' = ok\nMultiBinderOk == GridFn[1, 3] = 13 /\\ GridFn[2, 4] = 24\nTupleDestrOk == (\\E <<a, b>> \\in Pairs : a = 2 /\\ b = 3)\n                /\\ {a + b : <<a, b>> \\in Pairs} = {5}\nLambdaSelectOk == SelectSeq(<<1, 2, 3, 4, 5>>, LAMBDA x : x > 2) = <<3, 4, 5>>\n====\n");
let _ = write_file(gaps_cfg[..],
    "INIT Init\nNEXT Next\nINVARIANT MultiBinderOk\nINVARIANT TupleDestrOk\nINVARIANT LambdaSelectOk\n");
let rg = sh"${exe} run --cache tools/tla/tlc.goose -- ${gaps_tla} ${gaps_cfg}".run();
test::check(tr, "step9_tlc_gaps_multibinder_tuple_lambda",
            rg.code == 0 && find(rg.out[..], "No error has been found.") >= 0);

return test::finish(tr, "step9_features");
