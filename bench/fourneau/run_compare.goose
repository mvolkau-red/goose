// Goose port of bench/fourneau/run_compare.py using `#platform script;` + `sh"...".spawn()`.
#platform script;

let exe_ext: const u8[:] = if TARGET_OS == "windows" { ".exe" } else { "" };

fn run_target(compare_bin: const u8[:], name: const u8[:], cmd: proc::Cmd,
              full_verify: bool, scale: i64) -> u8[>..] {
    var child, ok = copy(cmd).spawn();
    if !ok {
        let _ = proc::wait(child);
        abort("failed to spawn ${name}");
    }
    var port: i64 = -1;
    var line: u8[>..] = [];
    while proc::read_line(child, line) {
        let t = trim(line[..]);
        if t.len > 6 && t[..6] == "READY " {
            let rest = t[6..];
            let sp = find_byte(rest, ' ');
            let pstr = if sp >= 0 { rest[..sp] } else { rest };
            let pv, pok = parse_int(pstr);
            if pok && pv > 0 { port = pv; break; }
        }
        line.clear();
    }
    if port <= 0 {
        let _ = proc::kill(child);
        abort("${name} failed to emit READY <port>");
    }
    let r = if full_verify {
        sh"${compare_bin} --port ${port} --name ${name} --scale ${scale} --full-verify".run()
    } else {
        sh"${compare_bin} --port ${port} --name ${name} --scale ${scale}".run()
    };
    let _ = proc::kill(child);
    if r.code != 0 {
        eprint("${r.err}");
        abort("${name} compare failed (exit ${r.code})");
    }
    print("${r.out}");
    var summary: u8[>..] = [];
    each_line(r.out[..]) { ln =>
        if ln.len >= 8 && ln[..8] == "SUMMARY|" {
            summary.clear();
            summary.append(ln);
        }
    };
    return summary;
}

var scale: i64 = 2;
var build_dir: u8[>..] = [];
build_dir.append(if TARGET_OS == "windows" { "build_win" } else { "build" });
var ai: i64 = 1;
while ai < args.len {
    if args[ai] == "--scale" && ai + 1 < args.len {
        let v, ok = parse_int(args[ai + 1]);
        if ok { scale = v; }
        ai += 2;
    } else if args[ai] == "--build-dir" && ai + 1 < args.len {
        build_dir.clear();
        build_dir.append(args[ai + 1]);
        ai += 2;
    } else {
        let v, ok = parse_int(args[ai]);
        if ok { scale = v; }
        ai += 1;
    }
}

let compare_bin = fs::join(build_dir[..], "fourneau_compare${exe_ext}");
let srv_bin = fs::join(build_dir[..], "fourneau_server${exe_ext}");
let ref_c = fs::join(build_dir[..], "fourneau_ref_c${exe_ext}");

let s_goose = run_target(compare_bin[..], "Goose Fourneau (-O2)",
                         sh"${srv_bin} --port 0 --allow-quit", true, scale);
var s_c: u8[>..] = [];
if file_exists(ref_c[..]) {
    s_c = run_target(compare_bin[..], "C Baseline (clang -O2)",
                     sh"${ref_c} --port 0 --allow-quit", false, scale);
}

print("\n### Comparative Summary (raw SUMMARY rows)\n");
if s_goose.len > 0 { print("${s_goose}"); }
if s_c.len > 0 { print("${s_c}"); }
