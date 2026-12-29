// `#platform script;` port of bench/par/run.py: `par for` vs sequential `for`.
#platform script;

var exe: u8[>..] = [];
exe.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "build/goose" });
var threads_csv: u8[>..] = [];
threads_csv.append("1,2,4,8");
var runs: i64 = 3;
var ai: i64 = 1;
while ai < args.len {
    if args[ai] == "--exe" && ai + 1 < args.len { exe.clear(); exe.append(args[ai + 1]); ai += 2; }
    else if args[ai] == "--threads" && ai + 1 < args.len { threads_csv.clear(); threads_csv.append(args[ai + 1]); ai += 2; }
    else if args[ai] == "--runs" && ai + 1 < args.len { let v, ok = parse_int(args[ai + 1]); if ok && v > 0 { runs = v; } ai += 2; }
    else { ai += 1; }
}

fn replace_par_for(src: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    var i: i64 = 0;
    while i < src.len {
        if i + 7 <= src.len && src[i..i + 7] == "par for" {
            out.append("for");
            i += 7;
        } else {
            out.push(src[i]);
            i += 1;
        }
    }
    return out;
}

var threads: i64[>..] = [];
var p: i64 = 0;
while p < threads_csv.len {
    var e = p;
    while e < threads_csv.len && threads_csv[e] != ',' { e += 1; }
    let v, ok = parse_int(trim(threads_csv[p..e]));
    if ok && v > 0 { threads.push(v); }
    p = e + 1;
}

var tbase: u8[>..] = []; if !temp_dir(tbase) { return 1; }
let tmp = fs::join(tbase[..], "gs_par_${pid()}");
let _ = make_dir(tmp[..]);
defer { let _ = fs::remove_tree(tmp[..]); }
let ext: const u8[:] = if TARGET_OS == "windows" { ".exe" } else { "" };

print("program      build      wall_ms");
var entries: u8[>..] = [];
if !list_dir("bench/par", entries) { eprint("cannot list bench/par"); return 1; }
each_line(entries[..]) { nm =>
    if nm.len > 6 && nm[nm.len - 6..] == ".goose" && nm != "run.goose" {
        let stem = nm[..nm.len - 6];
        let src_p = str("bench/par/", nm);
        let txt, rok = read_file(src_p[..]);
        if rok {
            let seq_p = fs::join(tmp[..], "${stem}_seq.goose");
            let _ = write_file(seq_p[..], replace_par_for(txt[..])[..]);
            let seq_bin = fs::join(tmp[..], "${stem}_seq${ext}");
            let par_bin = fs::join(tmp[..], "${stem}_par${ext}");
            let b1 = sh"${exe} build -O2 -o ${seq_bin} ${seq_p}".run();
            let b2 = sh"${exe} build -O2 -o ${par_bin} ${src_p}".run();
            if b1.code != 0 || b2.code != 0 { eprint("build failed for ${stem}"); abort("build failed"); }

            var best_seq = 1e18;
            var seq_ck: u8[>..] = [];
            for _ in 0..runs {
                let t0 = time_ns();
                let rr = sh"${seq_bin}".run();
                let dt = (time_ns() - t0) as f64 / 1000000.0;
                if rr.code != 0 { abort("run failed for ${stem} seq"); }
                if dt < best_seq { best_seq = dt; }
                let ci = find(rr.out[..], "checksum ");
                if ci >= 0 && seq_ck.len == 0 { seq_ck.append(trim(rr.out[ci..])); }
            }
            print(stem, "  seq      ", best_seq, " ms  ", seq_ck[..]);
            for nt in threads {
                var best = 1e18;
                for _ in 0..runs {
                    let t0 = time_ns();
                    let rr = sh"${par_bin}".env("GOOSE_THREADS", str(nt)[..]).run();
                    let dt = (time_ns() - t0) as f64 / 1000000.0;
                    if rr.code != 0 { abort("run failed for ${stem} par x${nt}"); }
                    if dt < best { best = dt; }
                    let ci = find(rr.out[..], "checksum ");
                    if ci >= 0 && seq_ck.len > 0 && trim(rr.out[ci..]) != seq_ck[..] {
                        abort("checksum mismatch for ${stem} par x${nt}");
                    }
                }
                print(stem, "  par x", nt, "  ", best, " ms");
            }
        }
    }
};
