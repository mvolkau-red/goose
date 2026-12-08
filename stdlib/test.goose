// Structured test harness for Goose-native verification & test scripts.
import std;
import os;

namespace test;

struct Suite {
    passed:   i64 = 0,
    failed:   i64 = 0,
    start_ns: i64 = 0,
    seed:     u64 = 0,
}

fn begin(seed: u64 = 0) -> Suite {
    return Suite { passed: 0, failed: 0, start_ns: clock_ns(), seed: seed };
}

pure fn contains(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if hay.len < needle.len { return false; }
    var i: i64 = 0;
    while i + needle.len <= hay.len {
        if hay[i..i + needle.len] == needle { return true; }
        i += 1;
    }
    return false;
}

fn check(s: Suite&, name: const u8[:], ok: bool, detail: const u8[:] = "") {
    if ok {
        s.passed += 1;
        print("PASS: ", name);
    } else {
        s.failed += 1;
        print("FAIL: ", name);
        if detail.len > 0 { print("  ", detail); }
    }
}

fn eq_i64(s: Suite&, name: const u8[:], got: i64, want: i64) {
    if got == want {
        s.passed += 1;
        print("PASS: ", name);
    } else {
        s.failed += 1;
        print("FAIL: ", name, " (got ", got, ", want ", want, ")");
    }
}

fn eq_str(s: Suite&, name: const u8[:], got: const u8[:], want: const u8[:]) {
    if got == want {
        s.passed += 1;
        print("PASS: ", name);
    } else {
        s.failed += 1;
        print("FAIL: ", name, "\n  got:  ", got, "\n  want: ", want);
    }
}

fn format_json(s: const Suite&, name: const u8[:], out: u8[>..]&) {
    let ms = (clock_ns() - s.start_ns) / 1000000;
    format(out, "{\"suite\":\"", name, "\",\"passed\":", s.passed,
           ",\"failed\":", s.failed, ",\"elapsed_ms\":", ms,
           ",\"seed\":", s.seed, "}\n");
}

fn finish(s: const Suite&, label: const u8[:]) -> i64 {
    let total = s.passed + s.failed;
    let ms = (clock_ns() - s.start_ns) / 1000000;
    print("\n", label, " summary: ", s.passed, "/", total, " passed (", ms, " ms)");
    return if s.failed == 0 { 0 } else { 1 };
}
