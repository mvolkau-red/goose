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

fn contains(hay: const u8[:], needle: const u8[:]) -> bool {
    return find_bytes(hay, needle) >= 0;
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
    out.append("{\"suite\":\"");
    for c in name {
        if c == '"' || c == '\\' { out.push('\\'); out.push(c); }
        else if c == '\n' { out.append("\\n"); }
        else if c == '\r' { out.append("\\r"); }
        else if c == '\t' { out.append("\\t"); }
        else { out.push(c); }
    }
    format(out, "\",\"passed\":", s.passed,
           ",\"failed\":", s.failed, ",\"elapsed_ms\":", ms,
           ",\"seed\":", s.seed, "}\n");
}

fn finish(s: const Suite&, label: const u8[:]) -> i64 {
    let total = s.passed + s.failed;
    let ms = (clock_ns() - s.start_ns) / 1000000;
    print("\n", label, " summary: ", s.passed, "/", total, " passed (", ms, " ms)");
    return if s.failed == 0 { 0 } else { 1 };
}
