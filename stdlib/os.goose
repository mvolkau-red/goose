// The Goose standard library: `os` (docs/stdlib.md): a thin layer over the
// C in src/runtime/runtime_os.h (spec §7.10) -- enough to write tools and
// benchmarks. Text goes into builders the caller passes (§2.2 of the
// design); two-outcome calls return a trailing bool.

import std;

// Return unused complete pages of this thread program's data stacks to the
// OS. Live values, limited-array capacity and virtual reservations remain;
// future growth still works. Call after a large workload, not for every
// temporary. False means an OS request failed.
extern fn trim_memory() -> bool = "gs_trim_memory";

// Files. Paths are UTF-8 everywhere, Windows included.
extern fn read_file(path: const u8[:], out: u8[>..]&) -> bool = "gs_os_read_file";    // appends the whole file
// Returning overload (NRVO, zero copy): reads the whole file into a fresh u8[>..].
fn read_file(path: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = read_file(path, out);
    return out, ok;
}
// Appends up to max bytes starting at a byte offset. Returns -1 on error.
extern fn read_file(path: const u8[:], offset: i64, max: i64, out: u8[>..]&) -> i64 = "gs_os_read_file_range";
extern fn write_file(path: const u8[:], data: const u8[:]) -> bool = "gs_os_write_file";
// All or nothing: a new file beside `path`, flushed to disk and renamed over it.
extern fn write_file_atomic(path: const u8[:], data: const u8[:]) -> bool = "gs_os_write_file_atomic";
extern fn append_file(path: const u8[:], data: const u8[:]) -> bool = "gs_os_append_file";
extern fn file_exists(path: const u8[:]) -> bool = "gs_os_file_exists";    // a file, not a directory
extern fn delete_file(path: const u8[:]) -> bool = "gs_os_remove_file";
// Replaces `to`, if there is one, in a single step.
extern fn rename_file(from: const u8[:], to: const u8[:]) -> bool = "gs_os_rename_file";

// Directories.
extern fn make_dir(path: const u8[:]) -> bool = "gs_os_make_dir";         // true if one is there afterwards
extern fn is_dir(path: const u8[:]) -> bool = "gs_os_is_dir";
extern fn delete_dir(path: const u8[:]) -> bool = "gs_os_remove_dir";     // an empty one
// Appends each entry's name and a '\n', sorted bytewise, "." and ".." left out.
extern fn list_dir(path: const u8[:], out: u8[>..]&) -> bool = "gs_os_list_dir";
// Same, with each line prefixed by "d " (directory) or "f " (non-directory).
extern fn list_dir_kinds(path: const u8[:], out: u8[>..]&) -> bool = "gs_os_list_dir_kinds";
// Unsorted zero-alloc directory scan: appends `<kind><name>\0` (`d`/`f`/`l`/`o`) using
// `getdents64` (Linux) / `NtQueryDirectoryFile` with `FindFirstFileExW` fallback (Windows).
extern fn read_dir_fast(path: const u8[:], out: u8[>..]&) -> bool = "gs_os_read_dir_fast";
// Single-directory disk-usage scan: appends child dir names (`name\0`), aggregates regular-file
// apparent/disk bytes & count, and appends 32B `(u64 dev, u64 ino, i64 bytes, i64 disk)` hardlink records.
extern fn read_dir_du(path: const u8[:], dirs_out: u8[>..]&, bytes_out: i64&, disk_out: i64&,
                      files_out: i64&, hardlinks_out: u8[>..]&) -> bool = "gs_os_read_dir_du";
// Linux `openat` FD-chaining helpers (return -1 / false on Windows/macOS so callers fall back).
extern fn dir_open(path: const u8[:]) -> i64 = "gs_os_dir_open";
extern fn dir_openat(parent_fd: i64, name: const u8[:]) -> i64 = "gs_os_dir_openat";
extern fn dir_close(fd: i64) = "gs_os_dir_close";
extern fn read_dir_fast_fd(fd: i64, out: u8[>..]&) -> bool = "gs_os_read_dir_fast_fd";
extern fn read_dir_du_fd(fd: i64, dirs_out: u8[>..]&, bytes_out: i64&, disk_out: i64&,
                         files_out: i64&, hardlinks_out: u8[>..]&) -> bool = "gs_os_read_dir_du_fd";
extern fn temp_dir(out: u8[>..]&) -> bool = "gs_os_temp_dir";
fn temp_dir() -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = temp_dir(out);
    return out, ok;
}
extern fn cwd(out: u8[>..]&) -> bool = "gs_os_cwd";
fn cwd() -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = cwd(out);
    return out, ok;
}

// File metadata, process identity, TTY, signals, linear File & read-only Mmap.
extern fn stat_raw(path: const u8[:], size: i64&, mtime_ns: i64&, kind: u8&) -> bool = "gs_os_stat";
struct FileInfo {
    size:     i64,
    mtime_ns: i64,
    is_file:  bool,
    is_dir:   bool,
}
fn stat(path: const u8[:]) -> FileInfo, bool {
    var sz: i64 = 0;
    var mt: i64 = 0;
    var k:  u8  = 0;
    let ok = stat_raw(path, sz, mt, k);
    return FileInfo { size: sz, mtime_ns: mt, is_file: k == 1, is_dir: k == 2 }, ok;
}

extern fn pid() -> i64 = "gs_os_pid";
extern fn is_tty(fd: i64 = 1) -> bool = "gs_os_is_tty";
extern fn on_signal() = "gs_os_signal_init";
extern fn signal_fired() -> i64 = "gs_os_signal_fired";

const FILE_READ:      i64 = 0;
const FILE_WRITE:     i64 = 1;
const FILE_APPEND:    i64 = 2;
const FILE_READWRITE: i64 = 3;

// Internal raw handle FFI (wrapped by `linear File`, `linear Mmap`, `linear proc::Child`).
extern fn file_open_raw(path: const u8[:], mode: i64) -> i64 = "gs_os_file_open";
extern fn file_read_raw(h: i64, out: u8[>..]&, max: i64) -> i64 = "gs_os_file_read";
extern fn file_write_raw(h: i64, data: const u8[:]) -> i64 = "gs_os_file_write";
extern fn file_flush_raw(h: i64) -> bool = "gs_os_file_flush";
extern fn file_close_raw(h: i64) -> bool = "gs_os_file_close";

extern fn mmap_open_raw(path: const u8[:], len: i64&) -> u64 = "gs_os_mmap_open";
extern fn mmap_close_raw(base: u64, len: i64) = "gs_os_mmap_close";
extern fn mmap_read_raw(base: u64, size: i64, off: i64, max: i64, out: u8[>..]&) -> i64 = "gs_os_mmap_read";

extern fn spawn_raw(argv_nul: const u8[:], cwd: const u8[:], env_nul: const u8[:]) -> i64 = "gs_os_spawn";
extern fn child_write_raw(h: i64, data: const u8[:]) -> i64 = "gs_os_child_write";
extern fn child_close_stdin_raw(h: i64) = "gs_os_child_close_stdin";
extern fn child_read_line_raw(h: i64, out: u8[>..]&) -> bool = "gs_os_child_read_line";
extern fn child_wait_raw(h: i64) -> i64 = "gs_os_child_wait";
extern fn child_kill_raw(h: i64) -> i64 = "gs_os_child_kill";

struct File {
    sealed handle: i64,
}
// On failure (`ok == false`), still pass the returned `linear File` to `close_file` (safe no-op).
trusted fn open_file(path: const u8[:], mode: i64 = FILE_READ) -> linear File, bool {
    let h = file_open_raw(path, mode);
    return File { handle: h }, h != 0;
}
trusted fn file_read(f: File&, out: u8[>..]&, max: i64) -> i64 { file_read_raw(f.handle, out, max) }
trusted fn file_write(f: File&, data: const u8[:]) -> i64 { file_write_raw(f.handle, data) }
trusted fn file_flush(f: File&) -> bool { file_flush_raw(f.handle) }
trusted fn close_file(f: linear File) -> bool { file_close_raw(f.handle) }

struct Mmap {
    sealed base: u64,
    sealed size: i64,
}
// On failure (`ok == false`), still pass the returned `linear Mmap` to `munmap` (safe no-op).
trusted fn mmap_ro(path: const u8[:]) -> linear Mmap, bool {
    var sz: i64 = 0;
    let b = mmap_open_raw(path, sz);
    return Mmap { base: b, size: sz }, b != 0;
}
trusted fn mmap_len(m: const Mmap&) -> i64 { m.size }
trusted fn mmap_ptr(m: const Mmap&) -> u64 { m.base }
trusted fn mmap_read(m: const Mmap&, off: i64, max: i64, out: u8[>..]&) -> i64 {
    return mmap_read_raw(m.base, m.size, off, max, out);
}
trusted fn munmap(m: linear Mmap) { mmap_close_raw(m.base, m.size); }

// Mechanical Sympathy Tier A-Tooling (Stage 34B): core pinning and THP/huge-page buffers.
extern fn pin_thread(core_id: i64) -> bool = "gs_os_pin_thread";
extern fn alloc_huge_raw(bytes: i64) -> u64 = "gs_os_alloc_huge";
extern fn free_huge_raw(ptr: u64, bytes: i64) = "gs_os_free_huge";
extern fn huge_write_raw(ptr: u64, cap: i64, off: i64, src: const u8[:]) -> bool = "gs_os_huge_write";
extern fn huge_read_raw(ptr: u64, cap: i64, off: i64, dst: u8[:]) -> bool = "gs_os_huge_read";

struct HugeBuf {
    sealed base: u64,
    sealed size: i64,
}
// On failure (`ok == false`), still pass the returned `linear HugeBuf` to `free_huge` (safe no-op).
trusted fn alloc_huge(bytes: i64) -> linear HugeBuf, bool {
    let b = alloc_huge_raw(bytes);
    return HugeBuf { base: b, size: if b != 0 { bytes } else { 0 } }, b != 0;
}
trusted fn huge_len(h: const HugeBuf&) -> i64 { h.size }
trusted fn huge_ptr(h: const HugeBuf&) -> u64 { h.base }
trusted fn huge_write(h: HugeBuf&, off: i64, src: const u8[:]) -> bool {
    if h.base == 0 || off < 0 || off > h.size || src.len > h.size - off { return false; }
    return huge_write_raw(h.base, h.size, off, src);
}
trusted fn huge_read(h: const HugeBuf&, off: i64, dst: u8[:]) -> bool {
    if h.base == 0 || off < 0 || off > h.size || dst.len > h.size - off { return false; }
    return huge_read_raw(h.base, h.size, off, dst);
}
trusted fn free_huge(h: linear HugeBuf) { free_huge_raw(h.base, h.size); }

// Subprocess spawn: NUL-separated argv, optional cwd, optional NUL-separated KEY=VAL env overrides,
// optional timeout_ms (> 0). Appends stdout/stderr; returns exit code (>= 0), -1 spawn error, -2 timeout.
extern fn exec_raw(argv_nul: const u8[:], cwd: const u8[:], env_nul: const u8[:],
                   timeout_ms: i64, out_stdout: u8[>..]&, out_stderr: u8[>..]&) -> i64 = "gs_os_exec";

// Standard streams.
extern fn read_line(out: u8[>..]&) -> bool = "gs_os_read_line";  // one line of stdin, no newline; false at end
extern fn read_stdin(out: u8[>..]&) = "gs_os_read_stdin";        // everything until end of input
extern fn read_stdin(out: u8[>..]&, max: i64) -> bool = "gs_os_read_stdin_max";  // up to max bytes; false at end
extern fn write_stdout(s: const u8[:]) = "gs_os_write_stdout";
extern fn write_stderr(s: const u8[:]) = "gs_os_write_stderr";
extern fn flush_stdout() = "gs_os_flush_stdout";

// Arguments and environment.
extern fn arg_count() -> i64 = "gs_os_arg_count";
extern fn arg(i: i64, out: u8[>..]&) = "gs_os_arg";            // appends argument i (0 = the program)
extern fn env(name: const u8[:], out: u8[>..]&) -> bool = "gs_os_getenv";

// Application resources: the entry source's directory in JIT, the executable's
// directory in AOT (Contents/Resources/ in a macOS .app). Absolute UTF-8 with
// a trailing separator, ready to concatenate. Ordinary file paths still use cwd.
// The builder form appends nothing on failure; the string form aborts on failure.
extern fn resource_dir(out: u8[>..]&) -> bool = "gs_os_resource_dir";
fn resource_dir() -> u8[>..] {
    var out: u8[>..] = [];
    if !resource_dir(out) { abort("cannot locate the application resource directory"); }
    return out;
}

// The bytes behind args(): grow-only, so the slices handed out stay valid
// however many times it is called.
var argv_text: u8[>..] = [];

fn args() -> u8[:][>..] {
    var out: u8[:][>..] = [];
    for i in arg_count() {
        let start = argv_text.len;
        arg(i, argv_text);
        out.push(argv_text[start..]);
    }
    return out;
}

// Time.
extern fn time_ns() -> i64 = "gs_os_time_ns";    // wall clock, nanoseconds since the epoch
extern fn clock_ns() -> i64 = "gs_os_clock_ns";  // monotonic, high resolution
extern fn sleep_ms(ms: i64) = "gs_os_sleep_ms";

// Mailboxes (spec 11.2): the caller's worker id, -1 in main; and a descriptor that is readable
// while the caller's mailbox is not empty, for a loop that waits on sockets and messages with
// poll (-1 on Windows). mput, mget and mpoll are builtins.
extern fn worker_id() -> i64 = "gs_worker_id";
extern fn mail_fd() -> i64 = "gs_mail_fd";

// A nanosecond count past 2^53 rounds to the nearest f64. A sleep is whole
// milliseconds, truncated: `as!`, since that drops the fraction on purpose.
fn time() -> f64 { time_ns() / 1000000000.0 }
fn clock() -> f64 { clock_ns() / 1000000000.0 }
fn sleep(seconds: f64) { sleep_ms((seconds * 1000.0) as! i64) }

// Entropy, for seeding an rng.
extern fn random_seed() -> u64 = "gs_os_random_u64";

// Fills out with cryptographically secure random bytes from the OS, for
// keys and nonces: getentropy(3), or ProcessPrng on Windows. False if the OS
// gives none, and then out is not to be used.
extern fn random_bytes(out: u8[:]) -> bool = "gs_os_random_bytes";
