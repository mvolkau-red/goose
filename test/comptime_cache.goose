// Goose port of test/comptime_cache.py core CLI cache suite using `#platform script;` + `sh"..."`.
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
let tmp = fs::join(tbase[..], "gs_ctcache_${pid()}");
let home = fs::join(tmp[..], "home");
let lib = fs::join(tmp[..], "lib");
let _ = make_dir(tmp[..]);
let _ = make_dir(home[..]);
let _ = make_dir(lib[..]);
var tr = test::begin();

let _ = write_file(fs::join(lib[..], "gen.goose")[..], """
    import std, os, comptime;
    fn table(name: const u8[:], path: const u8[:]) {
        let text, ok = read_file(path);
        if !ok { abort("no data file"); }
        emit(str("const ", name, ": i64 = ", trim(text[..]), ";"));
    }
    """);
let data_p = fs::join(tmp[..], "data.txt");
let main_p = fs::join(tmp[..], "main.goose");
let _ = write_file(data_p[..], "42\n");
let _ = write_file(main_p[..], """
    import std;
    #import .lib.gen;
    #import_file "data.txt" as _d;
    #insert #run table("LIMIT", "data.txt");
    fn main() { print("LIMIT=", LIMIT); }
    """);

// 1. Cold run populates cache
let r1 = sh"${exe} run --stats ${main_p}".env("GOOSE_HOME", home[..]).run();
test::check(tr, "ct_cache_cold_run",
            r1.code == 0 && find(r1.out[..], "LIMIT=42") >= 0 && find(r1.err[..], "1 run(s), 0 cache hit(s)") >= 0);

// 2. Warm run hits cache
let r2 = sh"${exe} run --stats ${main_p}".env("GOOSE_HOME", home[..]).run();
test::check(tr, "ct_cache_warm_hit",
            r2.code == 0 && find(r2.out[..], "LIMIT=42") >= 0 && find(r2.err[..], "0 run(s), 1 cache hit(s)") >= 0);

// 3. Changing data.txt invalidates cache
let _ = write_file(data_p[..], "99\n");
let r3 = sh"${exe} run --stats ${main_p}".env("GOOSE_HOME", home[..]).run();
test::check(tr, "ct_cache_data_invalidation",
            r3.code == 0 && find(r3.out[..], "LIMIT=99") >= 0 && find(r3.err[..], "1 run(s), 0 cache hit(s)") >= 0);

// 4. --dump-comptime writes emitted source into directory
let dump_d = fs::join(tmp[..], "dumped");
let r4 = sh"${exe} check --dump-comptime ${dump_d} ${main_p}".env("GOOSE_HOME", home[..]).run();
let dumped, dok = read_file(fs::join(dump_d[..], "main.run1.goose")[..]);
test::check(tr, "ct_cache_dump_comptime", r4.code == 0 && dok && find(dumped[..], "const LIMIT: i64 = 99;") >= 0);

// 5. Missing input file causes #run abort error
let bad_p = fs::join(tmp[..], "bad.goose");
let _ = write_file(bad_p[..], """
    import std;
    #import .lib.gen;
    #insert #run table("BAD", "missing.txt");
    fn main() { print(BAD); }
    """);
let r5 = sh"${exe} check ${bad_p}".env("GOOSE_HOME", home[..]).run();
test::check(tr, "ct_cache_abort_error", r5.code != 0 && find(r5.err[..], "no data file") >= 0);

return test::finish(tr, "comptime_cache_goose");
