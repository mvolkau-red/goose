// Subprocess execution built on `os::exec_raw` (NUL-delimited argv/env).
import std;
import os;

namespace proc;

// Runs a subprocess from a slice of argument strings. Returns exit code (>= 0), -1 on spawn error, -2 on timeout.
fn run_args(av: (const u8[:])[:], out: u8[>..]&, err: u8[>..]&,
            cwd: const u8[:] = "", env: const u8[:] = "", timeout_ms: i64 = 0) -> i64 {
    var buf: u8[>..] = [];
    for a in av {
        buf.append(a);
        buf.push(0);
    }
    return exec_raw(buf, cwd, env, timeout_ms, out, err);
}

fn run2(a0: const u8[:], a1: const u8[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    return run_args([a0, a1], out, err);
}

fn run3(a0: const u8[:], a1: const u8[:], a2: const u8[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    return run_args([a0, a1, a2], out, err);
}

fn run4(a0: const u8[:], a1: const u8[:], a2: const u8[:], a3: const u8[:],
        out: u8[>..]&, err: u8[>..]&) -> i64 {
    return run_args([a0, a1, a2, a3], out, err);
}
