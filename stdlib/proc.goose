// Subprocess execution built on `os::exec_raw` (NUL-delimited argv/env).
import std;
import os;

namespace proc;

// Appends one NUL-terminated argument or `KEY=VAL` entry to a command/env buffer.
fn push_arg(buf: u8[>..]&, s: const u8[:]) {
    buf.append(s);
    buf.push(0);
}

fn push_env(buf: u8[>..]&, key: const u8[:], val: const u8[:]) {
    buf.append(key);
    buf.push('=');
    buf.append(val);
    buf.push(0);
}

// Runs a subprocess from a NUL-separated `argv` buffer.
// Returns exit code (>= 0), -1 on spawn error, -2 on timeout.
fn run(argv: const u8[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    return exec_raw(argv, "", "", 0, out, err);
}

fn run_opts(argv: const u8[:], cwd: const u8[:], env: const u8[:],
            timeout_ms: i64, out: u8[>..]&, err: u8[>..]&) -> i64 {
    return exec_raw(argv, cwd, env, timeout_ms, out, err);
}

// Runs a subprocess from a slice of argument strings (zero manual push_arg boilerplate).
fn run_args(av: (const u8[:])[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    var buf: u8[>..] = [];
    for a in av { push_arg(buf, a); }
    return exec_raw(buf, "", "", 0, out, err);
}

// Convenience helpers for common 1-to-4-argument invocations.
fn run2(a0: const u8[:], a1: const u8[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    var argv: u8[>..] = [];
    push_arg(argv, a0);
    push_arg(argv, a1);
    return exec_raw(argv, "", "", 0, out, err);
}

fn run3(a0: const u8[:], a1: const u8[:], a2: const u8[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    var argv: u8[>..] = [];
    push_arg(argv, a0);
    push_arg(argv, a1);
    push_arg(argv, a2);
    return exec_raw(argv, "", "", 0, out, err);
}

fn run4(a0: const u8[:], a1: const u8[:], a2: const u8[:], a3: const u8[:],
        out: u8[>..]&, err: u8[>..]&) -> i64 {
    var argv: u8[>..] = [];
    push_arg(argv, a0);
    push_arg(argv, a1);
    push_arg(argv, a2);
    push_arg(argv, a3);
    return exec_raw(argv, "", "", 0, out, err);
}
