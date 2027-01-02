// `#platform script;` port of bench/contracts_prop_vs_z3.py: compares single-compile
// `--contracts-mutate` Z3 kill counts & wall time against a single `--contracts-prop` run
// (baseline cost per mutant; multiply `prop_1run` by `mutants` for full mutant sweep).
#platform script;

var exe: u8[>..] = [];
exe.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "build/goose" });
var repeat: u8[>..] = []; repeat.append("10");
var seed: u8[>..] = []; seed.append("1");
var ai: i64 = 1;
while ai < args.len {
    if args[ai] == "--exe" && ai + 1 < args.len { exe.clear(); exe.append(args[ai + 1]); ai += 2; }
    else if args[ai] == "--repeat" && ai + 1 < args.len { repeat.clear(); repeat.append(args[ai + 1]); ai += 2; }
    else if args[ai] == "--seed" && ai + 1 < args.len { seed.clear(); seed.append(args[ai + 1]); ai += 2; }
    else { ai += 1; }
}

let fixtures: (const u8[:])[3] = [
    "test/optimizer/contracts_mutants.goose",
    "test/optimizer/contracts_z3.goose",
    "bench/contracts_prop_fixture.goose",
];

for fx in fixtures {
    if !file_exists(fx) { continue; }
    let t0 = time_ns();
    let rz = sh"${exe} --check -O0 --contracts-mutate --contracts-report ${fx}".run();
    let z3_ms = (time_ns() - t0) as f64 / 1000000.0;
    let t1 = time_ns();
    let _ = sh"${exe} --check -O0 --no-z3 ${fx}".run();
    let base_ms = (time_ns() - t1) as f64 / 1000000.0;
    let t2 = time_ns();
    let rp = sh"${exe} run --contracts-prop --repeat ${repeat} --seed ${seed} ${fx}".run();
    let prop_ms = (time_ns() - t2) as f64 / 1000000.0;

    let zout = str(rz.out[..], "\n", rz.err[..]);
    var total_m: i64 = 0;
    var killed_z3: i64 = 0;
    each_line(zout[..]) { ln =>
        if ln.len >= 7 && ln[..7] == "mutant " {
            total_m += 1;
            if find(ln, " killed") >= 0 { killed_z3 += 1; }
        }
    };
    print(fx, ": mutants=", total_m, " z3_killed=", killed_z3,
          " z3=", z3_ms, "ms (base=", base_ms, "ms) prop_1run=", prop_ms, "ms (rc=", rp.code, ")");
}
