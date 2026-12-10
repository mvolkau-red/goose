// Goose port of bench/compile_cost.py using `#platform script;` + `sh"..."` + `clock()`.
#platform script;

var exe: u8[>..] = [];
var label: u8[>..] = [];
var prog_only: u8[>..] = [];
var cc_bin: u8[>..] = [];
var runs: i64 = 3;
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
