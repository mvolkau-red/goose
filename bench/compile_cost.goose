// Goose port of bench/compile_cost.py using `#platform script;` + `sh"..."` + `clock()`.
#platform script;

var exe: u8[>..] = [];
var label: u8[>..] = [];
var prog_only: u8[>..] = [];
var cc_bin: u8[>..] = [];
var runs: i64 = 3;
var telemetry: bool = false;
var warm_gate: bool = false;
var synth_loc: i64 = 96000;
var extra: (const u8[:])[>..] = [];

exe.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "build/goose" });
label.append("run");
cc_bin.append(if TARGET_OS == "windows" { "clang" } else { "cc" });

var ai: i64 = 1;
while ai < args.len {
    if args[ai] == "--" {
        ai += 1;
        while ai < args.len { extra.push(args[ai]); ai += 1; }
        break;
    } else if args[ai] == "--telemetry" {
        telemetry = true; ai += 1;
    } else if args[ai] == "--warm-gate" {
        warm_gate = true; ai += 1;
    } else if args[ai] == "--synth-loc" && ai + 1 < args.len {
        let n, ok = parse_int(args[ai + 1]);
        if ok && n > 0 { synth_loc = n; }
        ai += 2;
    } else if args[ai] == "--exe" && ai + 1 < args.len {
        exe.clear(); exe.append(args[ai + 1]); ai += 2;
    } else if args[ai] == "--label" && ai + 1 < args.len {
        label.clear(); label.append(args[ai + 1]); ai += 2;
    } else if args[ai] == "--prog" && ai + 1 < args.len {
        prog_only.clear(); prog_only.append(args[ai + 1]); ai += 2;
    } else if args[ai] == "--cc" && ai + 1 < args.len {
        cc_bin.clear(); cc_bin.append(args[ai + 1]); ai += 2;
    } else if args[ai] == "--runs" && ai + 1 < args.len {
        let n, ok = parse_int(args[ai + 1]);
        if ok && n > 0 { runs = n; }
        ai += 2;
    } else {
        ai += 1;
    }
}

var tmp: u8[>..] = []; if !temp_dir(tmp) { return 1; }

// Stage 53B (`53B-FAST-ITER`): 4-Scenario Warm-Edit & `z3fn11` Hit-Rate Regression Gate!
// Verifies on `tools/cli/ggrep.goose` & `tools/cli/gmem.goose` (plus isolated 2-module `dev --bench-edit`):
//   1. Plain `goose check --stats` fast default (`-O0 --no-bce --no-z3`, sub-second!)
//   2. `goose build --fast` (no Z3, runtime `--contracts=check` ON!)
//   3. `goose dev --bench-edit` isolated 2-module resident incremental warm edit (`incremental=yes`, `rc=0`)
//   4. `goose check -O2 --stats` cold + warm `z3fn11` hit-rate (`warm_miss == 0`!)
if warm_gate {
    // Scenario 3 (isolated temp 2-module project so tracked files are never mutated):
    let ddir = fs::join(tmp[..], "wg_dev_${pid()}");
    let _ = fs::make_dirs(ddir[..]);
    defer { let _ = fs::remove_tree(ddir[..]); }
    let dmod = fs::join(ddir[..], "helper.goose");
    let dmain = fs::join(ddir[..], "main.goose");
    let _ = write_file(dmod[..], "fn calc(x: i64) -> i64 {\n    return x + 1;\n}\n");
    let _ = write_file(dmain[..], "import helper;\nfn main() {\n    let v = calc(41);\n    if v == 0 { abort(\"bad\"); }\n}\n");
    let t_dv0 = clock();
    let r_dv = sh"${exe} dev --bench-edit ${dmod} ${dmain}".run();
    let dv_ms = (clock() - t_dv0) * 1000.0;
    let dv_all = str(r_dv.out[..], "\n", r_dv.err[..]);
    if r_dv.code != 0 || find(dv_all[..], "incremental=yes") < 0 {
        eprint("warm-gate FAIL [3/dev--bench-edit] (rc=${r_dv.code}):\n${dv_all}");
        return 1;
    }

    // Verify `build --fast` keeps runtime `--contracts=check` LIVE (soundness invariant!)
    let csrc = fs::join(ddir[..], "fast_req_trap.goose");
    let cbin = fs::join(ddir[..], "fast_req_trap_bin");
    let _ = write_file(csrc[..], "import os;\nfn pos(x: i64) -> i64 requires x > 0 { return x; }\nfn main() { let n = args().len - 10; let _ = pos(n); }\n");
    let r_cb = sh"${exe} build --fast -o ${cbin} ${csrc}".run();
    if r_cb.code != 0 { eprint("warm-gate FAIL [2b/build--fast-contract]:\n${r_cb.err}"); return 1; }
    let cexe = if file_exists(str(cbin[..], ".exe")[..]) { str(cbin[..], ".exe") } else { str(cbin[..]) };
    let r_cr = sh"${cexe}".run();
    let cr_all = str(r_cr.out[..], "\n", r_cr.err[..]);
    if r_cr.code == 0 || (find(cr_all[..], "requires") < 0 && find(cr_all[..], "contract") < 0 && find(cr_all[..], "abort") < 0) {
        eprint("warm-gate FAIL [2b/build--fast-contract]: expected requires trap (rc=${r_cr.code}):\n${cr_all}");
        return 1;
    }

    var wtargets: (const u8[:])[>..] = [];
    if prog_only.len > 0 {
        wtargets.push(prog_only[..]);
    } else {
        wtargets.push("tools/cli/ggrep.goose");
        wtargets.push("tools/cli/gmem.goose");
    }
    var wi: i64 = 0;
    for p in wtargets {
        wi += 1;
        if !file_exists(p) { eprint("warm-gate missing: ${p}"); return 1; }
        // Scenario 1: Plain `goose check --stats` (fast default: `-O0 --no-bce --no-z3`)
        let t_ck0 = clock();
        let r_ck = sh"${exe} check --stats ${p}".run();
        let ck_ms = (clock() - t_ck0) * 1000.0;
        let ck_all = str(r_ck.out[..], "\n", r_ck.err[..]);
        if r_ck.code != 0 || find(ck_all[..], "fast-check:") < 0 {
            eprint("warm-gate FAIL [1/check] on ${p} (rc=${r_ck.code}):\n${ck_all}");
            return 1;
        }
        // Scenario 2: `goose build --fast` (runtime contracts ON, Z3 skipped on non-GPU targets)
        let out_b = fs::join(ddir[..], "wg_fast_${wi}");
        let t_bf0 = clock();
        let r_bf = sh"${exe} build --fast --stats -o ${out_b} ${p}".run();
        let bf_ms = (clock() - t_bf0) * 1000.0;
        let bf_all = str(r_bf.out[..], "\n", r_bf.err[..]);
        if r_bf.code != 0 {
            eprint("warm-gate FAIL [2/build--fast] on ${p} (rc=${r_bf.code}):\n${bf_all}");
            return 1;
        }
        if p == "tools/cli/ggrep.goose" && (find(bf_all[..], "z3fn11:") >= 0 || find(bf_all[..], "contracts:") >= 0) {
            eprint("warm-gate FAIL [2/build--fast] unexpectedly ran Z3 on ${p}:\n${bf_all}");
            return 1;
        }
        // Scenario 4: `goose check -O2 --stats` cold + warm `z3fn11` hit-rate (`warm_miss == 0`!)
        let t_z0 = clock();
        let r_zc = sh"${exe} check -O2 --stats ${p}".run();
        let zc_ms = (clock() - t_z0) * 1000.0;
        if r_zc.code != 0 {
            eprint("warm-gate FAIL [4a/check-O2-cold] on ${p} (rc=${r_zc.code}):\n${r_zc.err}");
            return 1;
        }
        let t_z1 = clock();
        let r_zw = sh"${exe} check -O2 --stats ${p}".run();
        let zw_ms = (clock() - t_z1) * 1000.0;
        let zw_all = str(r_zw.out[..], "\n", r_zw.err[..]);
        let z_pos = find(zw_all[..], "z3fn11: ");
        var z_end = zw_all.len;
        if z_pos >= 0 {
            let nl = find_byte(zw_all[z_pos..], '\n');
            if nl >= 0 { z_end = z_pos + nl; }
        }
        let z_line = if z_pos >= 0 { zw_all[z_pos..z_end] } else { zw_all[..0] };
        if r_zw.code != 0 || z_pos < 0 || find(z_line, ", 0 miss") < 0 {
            eprint("warm-gate FAIL [4b/z3fn11-warm] on ${p} (expected `z3fn11: ..., 0 miss`):\n${zw_all}");
            return 1;
        }
        print("WARM_GATE PASS  ${p}  check=${ck_ms}ms  build_fast=${bf_ms}ms  dev_inc=${dv_ms}ms  z3_cold=${zc_ms}ms  z3_warm=${zw_ms}ms  z3fn11_warm_miss=0");
    }
    return 0;
}

if telemetry {
    var sdir: u8[>..] = [];
    var synth_main: u8[>..] = [];
    var targets: (const u8[:])[>..] = [];
    if prog_only.len > 0 {
        targets.push(prog_only[..]);
    } else {
        // Generate a deterministic multi-file synthetic Goose program (~synth_loc lines)
        // across 16 modules with structs, slices, loops, branches, and generics.
        sdir = fs::join(tmp[..], "synth_${pid()}");
        let _ = fs::make_dirs(sdir[..]);
        let nmods: i64 = 16;
        let raw_fns: i64 = synth_loc / (nmods * 12);
        let fns_per_mod: i64 = if raw_fns > 0 { raw_fns } else { 1 };
        var main_src: u8[>..] = [];
        for m in 0..nmods {
            format(main_src, "import mod_${m};\n");
            var ms: u8[>..] = [];
            format(ms, "struct Rec_${m} { a: i64, b: i64, c: i64, d: i64 }\n");
            for f in 0..fns_per_mod {
                format(ms, "fn f_${m}_${f}(x: i64, xs: const i64[:]) -> i64 {\n");
                format(ms, "    var r = Rec_${m} { a: x, b: x + 1, c: x + 2, d: x + 3 };\n");
                ms.append("    var acc: i64 = r.a + r.b;\n");
                ms.append("    var i: i64 = 0;\n");
                ms.append("    while i < xs.len {\n");
                ms.append("        if (xs[i] & 1) == 0 { acc += xs[i] + r.c; } else { acc -= r.d; }\n");
                ms.append("        i += 1;\n");
                ms.append("    }\n");
                format(ms, "    let t = (acc ^ (x * 3)) + ${f};\n");
                ms.append("    return t;\n");
                ms.append("}\n\n");
            }
            format(ms, "fn sum_mod_${m}(x: i64, xs: const i64[:]) -> i64 {\n");
            ms.append("    var s: i64 = 0;\n");
            for f in 0..fns_per_mod {
                format(ms, "    s += f_${m}_${f}(x, xs);\n");
            }
            ms.append("    return s;\n");
            ms.append("}\n");
            let _ = write_file(fs::join(sdir[..], str("mod_${m}.goose")[..])[..], ms[..]);
        }
        main_src.append("fn main() {\n    let xs: i64[4] = [1, 2, 3, 4];\n    var total: i64 = 0;\n");
        for m in 0..nmods {
            format(main_src, "    total += sum_mod_${m}(7, xs[..]);\n");
        }
        main_src.append("    if total == 0 { abort(\"zero\"); }\n}\n");
        synth_main = fs::join(sdir[..], "main.goose");
        let _ = write_file(synth_main[..], main_src[..]);

        targets.push("tools/tla/tlc.goose");
        targets.push("bench/fourneau/server.goose");
        targets.push("test/goose_in_goose/main.goose");
        targets.push(synth_main[..]);
    }
    defer if sdir.len > 0 { let _ = fs::remove_tree(sdir[..]); }

    for p in targets {
        if !file_exists(p) { print("skip ${p}: missing"); continue; }
        let out_bin = fs::join(tmp[..], "telem_bin_${pid()}");
        var best_ms: f64 = 1e9;
        var best_line: u8[>..] = [];
        for _ in 0..runs {
            let t0 = clock();
            let r = sh"${exe} build --fast --stats -o ${out_bin} ${extra} ${p}".run();
            let dt = (clock() - t0) * 1000.0;
            if r.code != 0 { eprint("${p} failed:\n${r.err}"); return 1; }
            if dt < best_ms {
                best_ms = dt;
                best_line.clear();
                // Extract the `stages: ...` line from stdout or stderr.
                let hay = str(r.out[..], "\n", r.err[..]);
                var pos: i64 = 0;
                while pos < hay.len {
                    var end = pos;
                    while end < hay.len && hay[end] != 10 { end += 1; }
                    var lend = end;
                    if lend > pos && hay[lend - 1] == 13 { lend -= 1; }
                    let ln = hay[pos..lend];
                    if ln.len >= 7 && ln[0..7] == "stages:" {
                        best_line.clear();
                        best_line.append(ln);
                    }
                    pos = end + 1;
                }
            }
        }
        let _ = delete_file(out_bin[..]);
        let _ = delete_file(str(out_bin[..], ".exe")[..]);
        print("${label}  ${p}  wall=${best_ms}ms  ${best_line}");
    }
    return 0;
}
var progs: (const u8[:])[>..] = [];
if prog_only.len > 0 {
    progs.push(prog_only[..]);
} else {
    progs.push("test/goose_in_goose/main.goose");
    progs.push("test/optimizer/contracts_z3.goose");
}

for p in progs {
    if !file_exists(p) { print("skip ${p}: missing"); continue; }
    let out_c = fs::join(tmp[..], "compile_cost_${pid()}.c");
    let out_o = str(out_c[..], ".o");
    defer {
        let _ = delete_file(out_c[..]);
        let _ = delete_file(out_o[..]);
    }
    var best_g: f64 = 1e9;
    for _ in 0..runs {
        let t0 = clock();
        let r = sh"${exe} -o ${out_c} ${extra} ${p}".run();
        let dt = clock() - t0;
        if r.code != 0 { eprint("${r.err}"); return 1; }
        if dt < best_g { best_g = dt; }
    }
    let c_text, _ = read_file(out_c[..]);
    var lines: i64 = 0;
    for b in c_text { if b == 10 { lines += 1; } }
    var best_cc: f64 = 1e9;
    for _ in 0..2 {
        let t0 = clock();
        let rc = sh"${cc_bin} -O2 -c -w ${out_c} -o ${out_o}".run();
        let dt = clock() - t0;
        if rc.code != 0 { eprint("${rc.err}"); return 1; }
        if dt < best_cc { best_cc = dt; }
    }
    print("${label}  ${p}  goose=${best_g}s  c_lines=${lines}  cc=${best_cc}s");
}
