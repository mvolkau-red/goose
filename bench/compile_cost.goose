// Goose port of bench/compile_cost.py using `#platform script;` + `sh"..."` + `clock()`.
#platform script;

var exe: u8[>..] = [];
var label: u8[>..] = [];
var prog_only: u8[>..] = [];
var cc_bin: u8[>..] = [];
var runs: i64 = 3;
var telemetry: bool = false;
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

let tmp = temp_dir() ? 1;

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
