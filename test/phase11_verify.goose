#!/usr/bin/env -S goose run
// Phase 11 dogfood verification suite — written in pure Goose using stdlib/{proc,fs,test}.
import std;
import os;
import proc;
import fs;
import test;

fn run_goose(exe: const u8[:], cmd: const u8[:], arg: const u8[:],
             out: u8[>..]&, err: u8[>..]&) -> i64 {
    return proc::run3(exe, cmd, arg, out, err);
}

fn main() {
    var exe: u8[>..] = [];
    if arg_count() >= 2 {
        arg(1, exe);
    } else {
        exe.append("build_win/goose.exe");
    }

    var suite = test::begin(11);

    // 1. stdlib/fs path & tree helpers
    var joined: u8[>..] = [];
    fs::join(joined, "a/b/", "/c.goose");
    test::eq_str(suite, "fs::join normalizes separators", joined, "a/b/c.goose");
    test::eq_str(suite, "fs::base", fs::base("a/b/c.goose"), "c.goose");
    test::eq_str(suite, "fs::dir", fs::dir("a/b/c.goose"), "a/b");
    test::eq_str(suite, "fs::ext", fs::ext("a/b/c.goose"), ".goose");
    test::eq_str(suite, "fs::stem", fs::stem("a/b/c.goose"), "c");
    test::check(suite, "fs::glob_match wildcard",
                fs::glob_match("*.goose", "foo.goose") && !fs::glob_match("*.goose", "foo.py"));

    var tmp: u8[>..] = [];
    let mk_ok = fs::make_temp_dir("goose_p11", tmp);
    test::check(suite, "fs::make_temp_dir creates unique dir", mk_ok && is_dir(tmp));

    var sub: u8[>..] = [];
    fs::join(sub, tmp, "nested/sub");
    test::check(suite, "fs::make_dirs creates nested dirs", fs::make_dirs(sub));

    var f1: u8[>..] = [];
    fs::join(f1, sub, "hello.txt");
    var f2: u8[>..] = [];
    fs::join(f2, tmp, "copy.txt");
    var rd: u8[>..] = [];
    let cp_ok = write_file(f1, "hi-goose") && fs::copy_file(f1, f2) && read_file(f2, rd) && rd == "hi-goose";
    test::check(suite, "write_file + copy_file", cp_ok);

    var walked: u8[>..] = [];
    let walk_ok = fs::glob(tmp, "*.txt", walked);
    test::check(suite, "fs::glob finds nested files via list_dir_kinds",
                walk_ok && test::contains(walked, "hello.txt") && test::contains(walked, "copy.txt"));

    // 2. stdlib/proc subprocess capture
    var ver_out: u8[>..] = [];
    var ver_err: u8[>..] = [];
    let vrc = proc::run2(exe, "--version", ver_out, ver_err);
    test::check(suite, "proc::run2 captures goose --version", vrc == 0 && test::contains(ver_out, "goose "));

    // 3. Track 1.3: Stage 2 mailbox checks (must_use_queues + mailbox_types)
    var mb_ok: u8[>..] = [];
    fs::join(mb_ok, tmp, "mb_ok.goose");
    let _ = write_file(mb_ok, """
#import checks;
struct Ping { n: i64 }
thread_fn worker() { let p = mget<Ping>(); assert(p.n == 7); }
fn main() {
    let w = thread_spawn(worker);
    let sent = mput(w, Ping { n: 7 });
    assert(sent);
    thread_wait(w);
}
#check #run checks::must_use_queues();
#check #run checks::mailbox_types();
""");
    var out1: u8[>..] = [];
    var err1: u8[>..] = [];
    let rc1 = run_goose(exe, "run", mb_ok, out1, err1);
    test::check(suite, "Stage 2 mailbox checks allow valid mput/mget", rc1 == 0, err1);

    var mb_disc: u8[>..] = [];
    fs::join(mb_disc, tmp, "mb_disc.goose");
    let _ = write_file(mb_disc, """
#import checks;
struct Ping { n: i64 }
thread_fn worker() { let _ = mget<Ping>(); }
fn main() {
    let w = thread_spawn(worker);
    mput(w, Ping { n: 1 });
    thread_wait(w);
}
#check #run checks::must_use_queues();
""");
    var out2: u8[>..] = [];
    var err2: u8[>..] = [];
    let rc2 = run_goose(exe, "check", mb_disc, out2, err2);
    test::check(suite, "Stage 2 must_use_queues rejects discarded mput",
                rc2 != 0 && test::contains(err2, "@must_use"), err2);

    var mb_mismatch: u8[>..] = [];
    fs::join(mb_mismatch, tmp, "mb_mismatch.goose");
    let _ = write_file(mb_mismatch, """
#import checks;
struct Ping { n: i64 }
struct Pong { n: i64 }
thread_fn worker() { let _ = mget<Pong>(); }
fn main() {
    let w = thread_spawn(worker);
    let ok = mput(w, Ping { n: 1 });
    assert(ok);
    thread_wait(w);
}
#check #run checks::mailbox_types();
""");
    var out3: u8[>..] = [];
    var err3: u8[>..] = [];
    let rc3 = run_goose(exe, "check", mb_mismatch, out3, err3);
    test::check(suite, "Stage 2 mailbox_types rejects unmatched mput payload",
                rc3 != 0 && test::contains(err3, "mput sends"), err3);

    // 4. Track 1.4: coro fn holding sealed-field capability across yield
    var coro_cap: u8[>..] = [];
    fs::join(coro_cap, tmp, "coro_cap.goose");
    let _ = write_file(coro_cap, """
import cap;
coro fn ticker(c: cap::Clock) -> i64 yield i64 {
    let local_cap = c;
    yield 1;
    let _ = local_cap;
    return 42;
}
fn main() {
    var r = cap::root();
    let ck = cap::sub_clock(r, true);
    var f = ticker { c: ck };
    let v, more = resume(f);
    assert(v == 1 && more);
    let _, more2 = resume(f);
    assert(!more2 && result(f) == 42);
}
""");
    var out4: u8[>..] = [];
    var err4: u8[>..] = [];
    let rc4 = run_goose(exe, "run", coro_cap, out4, err4);
    test::check(suite, "coro fn keeps sealed-field capability across yield", rc4 == 0, err4);

    var coro_cap_bad: u8[>..] = [];
    fs::join(coro_cap_bad, tmp, "coro_cap_bad.goose");
    let _ = write_file(coro_cap_bad, """
import cap;
coro fn tamper(var c: cap::Clock) -> i64 yield i64 {
    yield 1;
    c.virtual_ms = 99;
    return 0;
}
fn main() {
    var r = cap::root();
    var f = tamper { c: cap::sub_clock(r, true) };
    let _, _ = resume(f);
}
""");
    var out4b: u8[>..] = [];
    var err4b: u8[>..] = [];
    let rc4b = run_goose(exe, "check", coro_cap_bad, out4b, err4b);
    test::check(suite, "coro fn cannot mutate sealed field across yield",
                rc4b != 0 && test::contains(err4b, "sealed"), err4b);

    // 5. Track 1.5: #insert emitted globals initialize before subsequent globals in same file
    var ins_gen: u8[>..] = [];
    fs::join(ins_gen, tmp, "ins_gen.goose");
    let _ = write_file(ins_gen, """
import comptime;
fn emit_base() { emit("const BASE_VAL: i64 = 40;\n"); }
""");
    var ins_use: u8[>..] = [];
    fs::join(ins_use, tmp, "ins_use.goose");
    let _ = write_file(ins_use, """
#import ins_gen;
#insert #run emit_base();
let DERIVED_VAL: i64 = BASE_VAL + 2;
fn main() { assert(DERIVED_VAL == 42); print(DERIVED_VAL); }
""");
    var out5: u8[>..] = [];
    var err5: u8[>..] = [];
    let rc5 = run_goose(exe, "run", ins_use, out5, err5);
    test::check(suite, "#insert const global initializes before later globals",
                rc5 == 0 && test::contains(out5, "42"), err5);

    // Cleanup temp tree
    test::check(suite, "fs::remove_tree cleans temp dir", fs::remove_tree(tmp) && !is_dir(tmp));

    let code = test::finish(suite, "Phase 11");
    if code != 0 { exit(code); }
}
