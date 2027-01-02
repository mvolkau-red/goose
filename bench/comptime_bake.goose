// `#platform script;` port of bench/comptime_bake.py: baked `#run` table vs `#insert #run` literals.
#platform script;

var exe: u8[>..] = [];
exe.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "build/goose" });
var runs: i64 = 3;
var ai: i64 = 1;
while ai < args.len {
    if args[ai] == "--exe" && ai + 1 < args.len { exe.clear(); exe.append(args[ai + 1]); ai += 2; }
    else if args[ai] == "--runs" && ai + 1 < args.len { let v, ok = parse_int(args[ai + 1]); if ok && v > 0 { runs = v; } ai += 2; }
    else { ai += 1; }
}

let programs: (const u8[:])[4] = ["baked_u32", "literal_u32", "baked_rec", "literal_rec"];
var tbase: u8[>..] = []; if !temp_dir(tbase) { return 1; }
let tmp = fs::join(tbase[..], "gs_bake_${pid()}");
let _ = make_dir(tmp[..]);
defer { let _ = fs::remove_tree(tmp[..]); }

print("program        cold_ms  kept_ms  C_MB   cc_ms");
for name in programs {
    let sub = fs::join(tmp[..], name);
    let _ = make_dir(sub[..]);
    let home = fs::join(sub[..], "home");
    let cpath = fs::join(sub[..], "${name}.c");
    let opath = fs::join(sub[..], "${name}.o");
    let src = "bench/comptime_bake/${name}.goose";

    let t0 = time_ns();
    let rc0 = sh"${exe} -o ${cpath} ${src}".env("GOOSE_HOME", home[..]).run();
    let cold_ms = (time_ns() - t0) as f64 / 1000000.0;
    if rc0.code != 0 { eprint("failed ${name}: ${rc0.err}"); return 1; }

    var kept_ms = 1e18;
    for _ in 0..runs {
        let ts = time_ns();
        let rr = sh"${exe} -o ${cpath} ${src}".env("GOOSE_HOME", home[..]).run();
        let dt = (time_ns() - ts) as f64 / 1000000.0;
        if rr.code == 0 && dt < kept_ms { kept_ms = dt; }
    }
    let ctxt, _ = read_file(cpath[..]);
    let mb = ctxt.len as f64 / 1000000.0;
    let tc0 = time_ns();
    let rcc = sh"clang -O2 -c -w ${cpath} -o ${opath}".run();
    let cc_ms = (time_ns() - tc0) as f64 / 1000000.0;
    let mark = if rcc.code != 0 { "+" } else { " " };
    print(name, "  cold=", cold_ms, "ms  kept=", kept_ms, "ms  C=", mb, "MB  cc=", cc_ms, "ms", mark);
}
