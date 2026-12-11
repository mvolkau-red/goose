#!/usr/bin/env -S goose run
// Goose-native port of test/contracts_match_laws.py (Track 3 dogfooding):
// Property-tests exact integer match exhaustiveness, ..= inclusive ranges,
// if guards, and Z3 MatchValue complement narrowing.
import std;
import os;
import proc;
import fs;
import test;

fn next_u64(state: u64&) -> u64 {
    state += 0x9e3779b97f4a7c15;
    var z = state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
    return z ^ (z >> 31);
}

fn main() {
    var exe: u8[>..] = [];
    if arg_count() >= 2 { arg(1, exe); } else { exe.append("build_win/goose.exe"); }

    var suite = test::begin(20261208);
    var tmp: u8[>..] = [];
    assert(fs::make_temp_dir("goose_laws", tmp));

    // Law 1: Random exhaustive u8 partition with `..=` always compiles and Z3 proves ensures.
    var rng: u64 = 0x123456789abcdef0;
    var src: u8[>..] = [];
    src.append("fn check_all(x: u8) -> i64 ensures result >= 0 && result < 4 {\n    match x {\n");
    let c1: i64 = (next_u64(rng) % 60) as i64 + 10;
    let c2: i64 = c1 + (next_u64(rng) % 60) as i64 + 10;
    let c3: i64 = c2 + (next_u64(rng) % 60) as i64 + 10;
    format(src, "        0..=", c1, " => 0,\n");
    format(src, "        ", c1 + 1, "..=", c2, " => 1,\n");
    format(src, "        ", c2 + 1, "..=", c3, " => 2,\n");
    format(src, "        ", c3 + 1, "..=255 => 3,\n");
    src.append("    }\n}\nfn main() {\n    for i in 0..256 {\n        let r = check_all(i as u8);\n        assert(r >= 0 && r < 4);\n    }\n}\n");

    var p1: u8[>..] = [];
    fs::join(p1, tmp, "law_exhaustive.goose");
    let _ = write_file(p1, src);
    var out1: u8[>..] = [];
    var err1: u8[>..] = [];
    let rc1 = proc::run3(exe, "run", p1, out1, err1);
    test::check(suite, "Law 1: random u8 ..= partition compiles & runs", rc1 == 0, err1);

    // Law 2: Removing any single value from an exhaustive partition MUST be rejected.
    var src2: u8[>..] = [];
    format(src2, "fn gap(x: u8) -> i64 {\n    match x {\n        0..=", c1 - 1,
           " => 0,\n        ", c1 + 1, "..=255 => 1,\n    }\n}\nfn main() { let _ = gap(0); }\n");
    var p2: u8[>..] = [];
    fs::join(p2, tmp, "law_gap.goose");
    let _ = write_file(p2, src2);
    var out2: u8[>..] = [];
    var err2: u8[>..] = [];
    let rc2 = proc::run3(exe, "check", p2, out2, err2);
    test::check(suite, "Law 2: missing 1 value in u8 match is rejected", rc2 != 0, err2);

    // Law 3: Z3 MatchValue complement narrowing proves exact lower bound in `_` arm.
    var p3: u8[>..] = [];
    fs::join(p3, tmp, "law_z3_narrow.goose");
    let _ = write_file(p3, """
fn narrow(x: u8) -> i64
    ensures result >= 100
{
    match x {
        0..=99 => 100,
        _ => x as i64,
    }
}
fn main() { assert(narrow(5) == 100 && narrow(200) == 200); }
""");
    var out3: u8[>..] = [];
    var err3: u8[>..] = [];
    let rc3 = proc::run4(exe, "check", "--contracts-test", p3, out3, err3);
    test::check(suite, "Law 3: Z3 MatchValue complement narrowing proves `_ => x >= 100`", rc3 == 0, err3);

    let _ = fs::remove_tree(tmp);
    let code = test::finish(suite, "contracts_match_laws.goose");
    if code != 0 { exit(code); }
}
