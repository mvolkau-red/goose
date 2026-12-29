// `#platform script;` port of bench/vec_count.py: count vectorized loops, GS_IVDEP, and __restrict.
#platform script;

var exe: u8[>..] = [];
exe.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "build/goose" });
var label: u8[>..] = [];
label.append("run");
var ai: i64 = 1;
while ai < args.len {
    if args[ai] == "--exe" && ai + 1 < args.len { exe.clear(); exe.append(args[ai + 1]); ai += 2; }
    else if args[ai] == "--label" && ai + 1 < args.len { label.clear(); label.append(args[ai + 1]); ai += 2; }
    else { ai += 1; }
}

fn count_lines_with(text: const u8[:], needle: const u8[:]) -> i64 {
    var c: i64 = 0;
    each_line(text) { ln => if find(ln, needle) >= 0 { c += 1; } };
    return c;
}

fn count_occ(text: const u8[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 { return 0; }
    var c: i64 = 0;
    var pos: i64 = 0;
    while pos + needle.len <= text.len {
        let idx = find(text[pos..], needle);
        if idx < 0 { break; }
        c += 1;
        pos += idx + needle.len;
    }
    return c;
}

var tbase: u8[>..] = []; if !temp_dir(tbase) { return 1; }
let tmp = fs::join(tbase[..], "gs_vec_${pid()}");
let _ = make_dir(tmp[..]);
defer { let _ = fs::remove_tree(tmp[..]); }
let cpath = fs::join(tmp[..], "x.c");
let null_out: const u8[:] = if TARGET_OS == "windows" { "NUL" } else { "/dev/null" };

let dirs: (const u8[:])[4] = ["bench/research", "bench/goose", "bench/plb", "bench/plb2"];
var tot_p: i64 = 0; var tot_cl: i64 = 0; var tot_iv: i64 = 0; var tot_re: i64 = 0;
for dir in dirs {
    var entries: u8[>..] = [];
    if !list_dir(dir, entries) { continue; }
    each_line(entries[..]) { nm =>
        if nm.len > 6 && nm[nm.len - 6..] == ".goose" {
            let src = "${dir}/${nm}";
            let r = if dir == "bench/research" {
                sh"${exe} -O0 -o ${cpath} ${src}".run()
            } else {
                sh"${exe} -o ${cpath} ${src}".run()
            };
            if r.code == 0 {
                let txt, rok = read_file(cpath[..]);
                if rok {
                    let rc = sh"clang -O3 -march=x86-64-v3 -w -c ${cpath} -o ${null_out} -Rpass=loop-vectorize".run();
                    let cl = count_lines_with(str(rc.out[..], rc.err[..])[..], "remark: vectorized loop");
                    let iv = count_lines_with(txt[..], "GS_IVDEP");
                    let re = count_occ(txt[..], "void *__restrict");
                    tot_p += 1; tot_cl += cl; tot_iv += iv; tot_re += re;
                    print(src, "  clang=", cl, "  ivdep=", iv, "  restrict=", re);
                }
            }
        }
    };
}
print(label[..], ": ", tot_p, " programs  clang=", tot_cl, "  ivdep=", tot_iv, "  restrict=", tot_re);
