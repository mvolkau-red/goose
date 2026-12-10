// Subprocess execution built on `os::exec_raw` & `os::spawn_raw` (NUL-delimited argv/env).
import std;
import os;

namespace proc;

struct Out {
    code: i64,
    out:  u8[],
    err:  u8[],
}

fn pack_argv(av: (const u8[:])[:], buf: u8[>..]&) {
    for a in av {
        assert(find_byte(a, 0) < 0);
        buf.append(a);
        buf.push(0);
    }
}

// Runs a subprocess from a slice of argument strings. Returns exit code (>= 0), -1 on spawn error, -2 on timeout.
fn run_args(av: (const u8[:])[:], out: u8[>..]&, err: u8[>..]&,
            cwd: const u8[:] = "", env: const u8[:] = "", timeout_ms: i64 = 0) -> i64 {
    var buf: u8[>..] = [];
    pack_argv(av, buf);
    return exec_raw(buf, cwd, env, timeout_ms, out, err);
}

// Returning form: runs `av` and returns `Out { code, out, err }` by value.
fn run(av: (const u8[:])[:], cwd: const u8[:] = "", env: const u8[:] = "", timeout_ms: i64 = 0) -> Out {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let code = run_args(av, out, err, cwd, env, timeout_ms);
    return Out { code: code, out: out[..], err: err[..] };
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

// Interactive child process with stdin/stdout pipes; `linear` guarantees every spawned child is waited or killed.
struct Child {
    sealed handle: i64,
}

// On failure (`ok == false`), still pass the returned `linear Child` to `wait` or `kill` (safe no-op).
trusted fn spawn(av: (const u8[:])[:], cwd: const u8[:] = "", env: const u8[:] = "") -> linear Child, bool {
    var buf: u8[>..] = [];
    pack_argv(av, buf);
    let h = spawn_raw(buf, cwd, env);
    return Child { handle: h }, h != 0;
}

trusted fn write(c: Child&, data: const u8[:]) -> i64 { child_write_raw(c.handle, data) }
trusted fn close_stdin(c: Child&) { child_close_stdin_raw(c.handle); }
trusted fn read_line(c: Child&, out: u8[>..]&) -> bool { child_read_line_raw(c.handle, out) }
trusted fn wait(c: linear Child) -> i64 { child_wait_raw(c.handle) }
trusted fn kill(c: linear Child) -> i64 { child_kill_raw(c.handle) }
