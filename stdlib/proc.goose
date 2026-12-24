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
    for a in av { sh_push_arg(buf, a); }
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

trusted fn spawn_ex(av: (const u8[:])[:], cwd: const u8[:] = "", env: const u8[:] = "",
                    capture_stderr: bool = false) -> linear Child, bool {
    var buf: u8[>..] = [];
    pack_argv(av, buf);
    let h = spawn_ex_raw(buf, cwd, env, capture_stderr);
    return Child { handle: h }, h != 0;
}

trusted fn write(c: Child&, data: const u8[:]) -> i64 { child_write_raw(c.handle, data) }
trusted fn close_stdin(c: Child&) { child_close_stdin_raw(c.handle); }
trusted fn read_line(c: Child&, out: u8[>..]&) -> bool { child_read_line_raw(c.handle, out) }
// Timeout-safe line reader (`CP-158`): returns 1 on line/final partial, 0 on EOF, -1 on timeout.
trusted fn read_line_timeout(c: Child&, out: u8[>..]&, timeout_ms: i64) -> i64 {
    return child_read_line_timeout_raw(c.handle, out, timeout_ms);
}
// Drains captured stderr (when spawned via `spawn_ex(..., capture_stderr = true)`).
trusted fn read_stderr(c: Child&, out: u8[>..]&) -> i64 { child_read_stderr_raw(c.handle, out) }
trusted fn wait(c: linear Child) -> i64 { child_wait_raw(c.handle) }
trusted fn kill(c: linear Child) -> i64 { child_kill_raw(c.handle) }
// Kills child + entire descendant process group / Win32 JobObject (`CP-158`).
trusted fn kill_tree(c: linear Child) -> i64 { child_kill_tree_raw(c.handle) }

// Process command built by `sh"..."` (never invokes a shell; argv is NUL-delimited).
struct Cmd {
    argv:       u8[],
    cwd_dir:    u8[],
    env_buf:    u8[],
    stdin_buf:  u8[],
    has_stdin:  bool = false,
    timeout_ms: i64 = 0,
}

fn sh_push_arg(argv: u8[>..]&, s: const u8[:]) {
    assert(find_byte(s, 0) < 0);
    argv.append(s);
    argv.push(0);
}

pure fn sh_is_ws(ch: u8) -> bool {
    return ch == 32 || ch == 9 || ch == 10 || ch == 13;
}

// Appends static template text into `argv` / in-progress word `cur`, supporting single-quoted
// literals ('...' groups literally; '' is an empty argument) and whitespace word splitting.
fn sh_feed_seg(argv: u8[>..]&, cur: u8[>..]&, has_word: bool&, in_quote: bool&, seg: const u8[:]) {
    for i in 0..seg.len {
        let ch = seg[i];
        if in_quote {
            if ch == 39 { // '\''
                in_quote = false;
            } else {
                cur.push(ch);
            }
        } else if ch == 39 {
            in_quote = true;
            has_word = true;
        } else if sh_is_ws(ch) {
            if has_word {
                sh_push_arg(argv, cur[..]);
                cur.clear();
                has_word = false;
            }
        } else {
            cur.push(ch);
            has_word = true;
        }
    }
}

fn sh_append_seq(argv: u8[>..]&, cur: u8[>..]&, has_word: bool&, in_quote: bool,
                 next_touches: bool, v: const u8[:]) {
    let _ = argv;
    let _ = in_quote;
    let _ = next_touches;
    cur.append(v);
    has_word = true;
}

fn sh_append_seq(argv: u8[>..]&, cur: u8[>..]&, has_word: bool&, in_quote: bool,
                 next_touches: bool, v: const (const u8[:])[:]) {
    if has_word || in_quote || next_touches {
        abort("sh literal: a slice hole cannot touch static text");
    }
    for s in v { sh_push_arg(argv, s); }
}

fn sh_append_seq(argv: u8[>..]&, cur: u8[>..]&, has_word: bool&, in_quote: bool,
                 next_touches: bool, v: const (u8[:])[:]) {
    if has_word || in_quote || next_touches {
        abort("sh literal: a slice hole cannot touch static text");
    }
    for s in v { sh_push_arg(argv, s); }
}

fn sh_append_seq(argv: u8[>..]&, cur: u8[>..]&, has_word: bool&, in_quote: bool,
                 next_touches: bool, v: const (u8[>..])[:]) {
    if has_word || in_quote || next_touches {
        abort("sh literal: a slice hole cannot touch static text");
    }
    for s in v { sh_push_arg(argv, s[..]); }
}

fn sh_append_seq(argv: u8[>..]&, cur: u8[>..]&, has_word: bool&, in_quote: bool,
                 next_touches: bool, v: const (u8[])[:]) {
    if has_word || in_quote || next_touches {
        abort("sh literal: a slice hole cannot touch static text");
    }
    for s in v { sh_push_arg(argv, s[..]); }
}

fn sh_append_hole<T>(argv: u8[>..]&, cur: u8[>..]&, has_word: bool&, in_quote: bool,
                     next_touches: bool, v: const T&) {
    const if is_slice<T> || is_array<T> {
        sh_append_seq(argv, cur, has_word, in_quote, next_touches, v[..]);
    } else {
        let _ = argv;
        let _ = in_quote;
        let _ = next_touches;
        format(cur, v);
        has_word = true;
    }
}

@must_use
fn sh::from_quote(raw: const u8[:]) -> proc::Cmd {
    var argv: u8[>..] = [];
    var cur: u8[>..] = [];
    var has_word = false;
    var in_quote = false;
    proc::sh_feed_seg(argv, cur, has_word, in_quote, raw);
    if in_quote { abort("sh literal: unterminated single quote"); }
    if has_word { proc::sh_push_arg(argv, cur[..]); }
    return proc::Cmd { argv: argv[..], cwd_dir: [], env_buf: [], stdin_buf: [] };
}

@must_use
fn sh::from_interpolation<Args>(segs: (const u8[:])[:], args: Args) -> proc::Cmd {
    var argv: u8[>..] = [];
    var cur: u8[>..] = [];
    var has_word = false;
    var in_quote = false;
    var idx: i64 = 0;
    const for <N, Acc> in fields<Args> {
        proc::sh_feed_seg(argv, cur, has_word, in_quote, segs[idx]);
        let next_seg = segs[idx + 1];
        let next_touches = (next_seg.len > 0 && !proc::sh_is_ws(next_seg[0])) ||
                           (next_seg.len == 0 && idx + 2 < segs.len);
        proc::sh_append_hole(argv, cur, has_word, in_quote, next_touches, args.Acc);
        if !in_quote && !next_touches && has_word {
            proc::sh_push_arg(argv, cur[..]);
            cur.clear();
            has_word = false;
        }
        idx += 1;
    }
    proc::sh_feed_seg(argv, cur, has_word, in_quote, segs[idx]);
    if in_quote { abort("sh literal: unterminated single quote"); }
    if has_word { proc::sh_push_arg(argv, cur[..]); }
    return proc::Cmd { argv: argv[..], cwd_dir: [], env_buf: [], stdin_buf: [] };
}

fn arg_count(c: const Cmd&) -> i64 {
    var n: i64 = 0;
    for b in c.argv { if b == 0 { n += 1; } }
    return n;
}

fn arg_at(c: const Cmd&, idx: i64) -> const u8[:] {
    var cur: i64 = 0;
    var start: i64 = 0;
    for i in 0..c.argv.len {
        if c.argv[i] == 0 {
            if cur == idx { return c.argv[start..i]; }
            cur += 1;
            start = i + 1;
        }
    }
    return "";
}

@must_use
fn cwd(c: Cmd, dir: const u8[:]) -> Cmd {
    assert(find_byte(dir, 0) < 0);
    return Cmd {
        argv: c.argv[..], cwd_dir: dir, env_buf: c.env_buf[..],
        stdin_buf: c.stdin_buf[..], has_stdin: c.has_stdin, timeout_ms: c.timeout_ms,
    };
}

@must_use
fn env(c: Cmd, key: const u8[:], val: const u8[:]) -> Cmd {
    assert(key.len > 0 && find_byte(key, 0) < 0 && find_byte(key, 61) < 0);
    assert(find_byte(val, 0) < 0);
    var eb: u8[>..] = [];
    eb.append(c.env_buf[..]);
    eb.append(key);
    eb.push(61); // '='
    eb.append(val);
    eb.push(0);
    return Cmd {
        argv: c.argv[..], cwd_dir: c.cwd_dir[..], env_buf: eb[..],
        stdin_buf: c.stdin_buf[..], has_stdin: c.has_stdin, timeout_ms: c.timeout_ms,
    };
}

@must_use
fn stdin(c: Cmd, data: const u8[:]) -> Cmd {
    return Cmd {
        argv: c.argv[..], cwd_dir: c.cwd_dir[..], env_buf: c.env_buf[..],
        stdin_buf: data, has_stdin: true, timeout_ms: c.timeout_ms,
    };
}

@must_use
fn timeout(c: Cmd, ms: i64) -> Cmd {
    return Cmd {
        argv: c.argv[..], cwd_dir: c.cwd_dir[..], env_buf: c.env_buf[..],
        stdin_buf: c.stdin_buf[..], has_stdin: c.has_stdin, timeout_ms: ms,
    };
}

trusted fn spawn_impl(c: const Cmd&, capture_stderr: bool = false) -> linear Child, bool {
    let h = spawn_ex_raw(c.argv[..], c.cwd_dir[..], c.env_buf[..], capture_stderr);
    return Child { handle: h }, h != 0;
}

fn run_impl(c: const Cmd&) -> Out {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let code = if c.has_stdin {
        exec_stdin_raw(c.argv[..], c.cwd_dir[..], c.env_buf[..], c.stdin_buf[..], c.timeout_ms, out, err)
    } else {
        exec_raw(c.argv[..], c.cwd_dir[..], c.env_buf[..], c.timeout_ms, out, err)
    };
    return Out { code: code, out: out[..], err: err[..] };
}

fn run(c: Cmd) -> Out { return run_impl(c); }

fn out(c: Cmd) -> u8[>..] {
    let r = run_impl(c);
    if r.code != 0 {
        abort(str("command failed (exit ", r.code, "): ", r.err[..]));
    }
    var res: u8[>..] = [];
    res.append(r.out[..]);
    return res;
}

fn ok(c: Cmd) -> bool {
    let r = run_impl(c);
    return r.code == 0;
}

trusted fn spawn(c: Cmd) -> linear Child, bool {
    assert(!c.has_stdin && c.timeout_ms == 0);
    return spawn_impl(c);
}
