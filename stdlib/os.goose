// The Goose standard library: `os` (docs/stdlib.md): a thin layer over the
// C in src/runtime/runtime_os.h (spec §7.10) -- enough to write tools and
// benchmarks. Text goes into builders the caller passes, and two-outcome
// calls return a trailing bool.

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
// Durable atomic append (O_APPEND/FILE_APPEND_DATA + fsync/FlushFileBuffers + dir sync).
extern fn append_file_sync(path: const u8[:], data: const u8[:]) -> bool = "gs_os_append_file_sync";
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
extern fn read_file_at(parent_fd: i64, name: const u8[:], out: u8[>..]&) -> bool = "gs_os_read_file_at";
// TOCTOU-free jailed file I/O (`openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` / `O_NOFOLLOW` / `NtCreateFile`).
extern fn cap_read_file_raw(root: const u8[:], rel: const u8[:], out: u8[>..]&) -> bool = "gs_os_cap_read_file";
extern fn cap_write_file_raw(root: const u8[:], rel: const u8[:], data: const u8[:]) -> bool = "gs_os_cap_write_file";
extern fn cap_mmap_shared_raw(root: const u8[:], rel: const u8[:]) -> u64 = "gs_os_cap_mmap_shared";
trusted fn cap_mmap_shared(root: const u8[:], rel: const u8[:]) -> linear SharedPage<u8>, bool {
    let h = cap_mmap_shared_raw(root, rel);
    if h == 0 { return SharedPage<u8> { handle: 0, ptr: 0, count: 0 }, false; }
    return SharedPage<u8> { handle: h, ptr: shared_page_ptr_raw(h), count: shared_page_len_raw(h) }, true;
}
extern fn read_dir_du_fd(fd: i64, dirs_out: u8[>..]&, bytes_out: i64&, disk_out: i64&,
                         files_out: i64&, hardlinks_out: u8[>..]&) -> bool = "gs_os_read_dir_du_fd";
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
extern fn spawn_ex_raw(argv_nul: const u8[:], cwd: const u8[:], env_nul: const u8[:], capture_stderr: bool) -> i64 = "gs_os_spawn_ex";
extern fn child_write_raw(h: i64, data: const u8[:]) -> i64 = "gs_os_child_write";
extern fn child_close_stdin_raw(h: i64) = "gs_os_child_close_stdin";
extern fn child_read_line_raw(h: i64, out: u8[>..]&) -> bool = "gs_os_child_read_line";
extern fn child_read_line_timeout_raw(h: i64, out: u8[>..]&, timeout_ms: i64) -> i64 = "gs_os_child_read_line_timeout";
extern fn child_read_stderr_raw(h: i64, out: u8[>..]&) -> i64 = "gs_os_child_read_stderr";
extern fn child_wait_raw(h: i64) -> i64 = "gs_os_child_wait";
extern fn child_kill_raw(h: i64) -> i64 = "gs_os_child_kill";
extern fn child_kill_tree_raw(h: i64) -> i64 = "gs_os_child_kill_tree";
extern fn proc_peak_rss_kib_raw(target_pid: i64) -> i64 = "gs_os_proc_peak_rss_kib";
extern fn proc_cpu_ticks_raw(target_pid: i64, utime_out: i64&, stime_out: i64&) -> bool = "gs_os_proc_cpu_ticks";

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
extern fn numa_node() -> i64 = "gs_os_numa_node";
extern fn alloc_huge_raw(bytes: i64) -> u64 = "gs_os_alloc_huge";
extern fn alloc_huge_numa_raw(bytes: i64, node: i64) -> u64 = "gs_os_alloc_huge_numa";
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
trusted fn alloc_huge_numa(bytes: i64, node: i64) -> linear HugeBuf, bool {
    let b = alloc_huge_numa_raw(bytes, node);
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

// CP-189a: Unprivileged hardware double-mapped `VirtualRing` (`2.25x` ring throughput, 0 wrap branches).
// Win10/11: `VirtualAlloc2` + `MapViewOfFile3` (64 KiB granularity); Linux: `memfd_create` + `mmap(MAP_FIXED)`.
// On hosts without double-mapping (WASM/constrained), falls back cleanly with `mirrored == false`.
extern fn vring_create_raw(min_bytes: i64) -> u64 = "gs_os_vring_create";
extern fn vring_free_raw(h: u64) = "gs_os_vring_free";
extern fn vring_cap_raw(h: u64) -> i64 = "gs_os_vring_cap";
extern fn vring_mirrored_raw(h: u64) -> bool = "gs_os_vring_mirrored";
extern fn vring_base_raw(h: u64) -> u64 = "gs_os_vring_base";
extern fn vring_write_raw(h: u64, off: i64, src: const u8[:]) -> bool = "gs_os_vring_write";
extern fn vring_read_raw(h: u64, off: i64, dst: u8[:]) -> bool = "gs_os_vring_read";

struct VirtualRing {
    sealed handle:   u64,
    sealed base:     u64,
    sealed cap:      i64,
    sealed mirrored: bool,
}

// On failure (`ok == false`), still pass the returned `linear VirtualRing` to `vring_free` (safe no-op).
trusted fn vring_create(min_bytes: i64) -> linear VirtualRing, bool {
    let h = vring_create_raw(min_bytes);
    if h == 0 {
        return VirtualRing { handle: 0, base: 0, cap: 0, mirrored: false }, false;
    }
    return VirtualRing {
        handle: h,
        base: vring_base_raw(h),
        cap: vring_cap_raw(h),
        mirrored: vring_mirrored_raw(h),
    }, true;
}
trusted fn vring_cap(r: const VirtualRing&) -> i64 { r.cap }
trusted fn vring_is_mirrored(r: const VirtualRing&) -> bool { r.mirrored }
trusted fn vring_write(r: VirtualRing&, off: i64, src: const u8[:]) -> bool {
    if r.handle == 0 { return false; }
    return vring_write_raw(r.handle, off, src);
}
trusted fn vring_read(r: const VirtualRing&, off: i64, dst: u8[:]) -> bool {
    if r.handle == 0 { return false; }
    return vring_read_raw(r.handle, off, dst);
}
// Returns the contiguous `2 * cap` mirrored byte span when `r.mirrored` (else `cap` bytes);
// borrow-tied to `r` via `__raw_slice_mut` / `__raw_slice` (Axiom A1: cannot outlive `vring_free(r)`!).
trusted fn vring_span(r: VirtualRing&) -> u8[:] {
    let n = if r.base == 0 { 0 } else if r.mirrored { r.cap * 2 } else { r.cap };
    return __raw_slice_mut(r, r.base, n);
}
trusted fn vring_span_const(r: const VirtualRing&) -> const u8[:] {
    let n = if r.base == 0 { 0 } else if r.mirrored { r.cap * 2 } else { r.cap };
    return __raw_slice(r, r.base, n);
}
trusted fn vring_free(r: linear VirtualRing) { vring_free_raw(r.handle); }

// Stage 37A-2: Zero-Copy Async Pipeline & CoW Slab Backbone (`linear PageBuf<T>` + `SharedPage<T>`).
// 16-byte fixed headers moving through `qput`/`qget` with 0 `memcpy` of the backing slab;
// `freeze_shared` converts unique ownership into coarse atomic-refcounted immutable sharing.
extern fn shared_page_new_raw(ptr: u64, bytes: i64) -> u64 = "gs_os_shared_page_new";
extern fn shared_page_from_static_raw(s: const u8[:]) -> u64 = "gs_os_shared_page_from_static";
extern fn mmap_open_shared_raw(path: const u8[:]) -> u64 = "gs_os_mmap_open_shared";
extern fn mmap_open_shared_ex_raw(path: const u8[:], eager: u8) -> u64 = "gs_os_mmap_open_shared_ex";
extern fn shared_page_advise_willneed_raw(h: u64) = "gs_os_shared_page_advise_willneed";
extern fn shared_page_add_refs_raw(h: u64, n: i64) -> u64 = "gs_os_shared_page_add_refs";
extern fn shared_page_clone_raw(h: u64) -> u64 = "gs_os_shared_page_clone";
extern fn shared_page_release_raw(h: u64) = "gs_os_shared_page_release";
extern fn shared_page_kind_raw(h: u64) -> i64 = "gs_os_shared_page_kind";
extern fn shared_page_release_fn_raw() -> u64 = "gs_os_shared_page_release_fn";
extern fn shared_page_ptr_raw(h: u64) -> u64 = "gs_os_shared_page_ptr";
extern fn shared_page_len_raw(h: u64) -> i64 = "gs_os_shared_page_len";
extern fn shared_page_refs_raw(h: u64) -> u64 = "gs_os_shared_page_refs";
extern fn shared_page_read_raw(h: u64, off: i64, dst: u8[:]) -> bool = "gs_os_shared_page_read";

const SP_HUGE_ALLOC:    i64 = 0;
const SP_MMAP_RO:       i64 = 1;
const SP_STATIC_RODATA: i64 = 2;
const SP_IORING_PBUF:   i64 = 3;
const SP_GPU_UMA:       i64 = 4;
const SP_SLAB_ALLOC:    i64 = 5;

struct PageBuf<T> {
    sealed base:  u64,
    sealed count: i64,
}

// 24-byte handle caching `ptr` (`CP-137`) so `shared_view` / `shared_ptr` / `shared_bytes` are 0-FFI.
struct SharedPage<T> {
    sealed handle: u64,
    sealed ptr:    u64,
    sealed count:  i64,
}

// On failure (`ok == false`), still pass the returned `linear PageBuf<T>` to `page_free` (safe no-op).
trusted fn page_alloc<T>(count: i64) -> linear PageBuf<T>, bool {
    let esz = sizeof<T>;
    if count <= 0 || esz <= 0 || count > 1099511627776 / esz {
        return PageBuf<T> { base: 0, count: 0 }, false;
    }
    let total = count * esz;
    let b = alloc_huge_raw(total);
    if b == 0 { return PageBuf<T> { base: 0, count: 0 }, false; }
    return PageBuf<T> { base: b, count: count }, true;
}

trusted fn page_len<T>(p: const PageBuf<T>&) -> i64 { p.count }
trusted fn page_bytes<T>(p: const PageBuf<T>&) -> i64 { p.count * sizeof<T> }
trusted fn page_ptr<T>(p: const PageBuf<T>&) -> u64 { p.base }

trusted fn page_slice_mut<T>(p: PageBuf<T>&) -> u8[:] {
    return __raw_slice_mut(p, p.base, page_bytes(p));
}
trusted fn page_view<T>(p: const PageBuf<T>&) -> const u8[:] {
    return __raw_slice(p, p.base, page_bytes(p));
}

trusted fn page_write_bytes<T>(p: PageBuf<T>&, byte_off: i64, src: const u8[:]) -> bool {
    let cap = page_bytes(p);
    if p.base == 0 || byte_off < 0 || byte_off > cap || src.len > cap - byte_off { return false; }
    if src.len == 0 { return true; }
    let dst = page_slice_mut(p);
    move_from(dst[byte_off..byte_off + src.len], src);
    return true;
}

trusted fn page_read_bytes<T>(p: const PageBuf<T>&, byte_off: i64, dst: u8[:]) -> bool {
    let cap = page_bytes(p);
    if p.base == 0 || byte_off < 0 || byte_off > cap || dst.len > cap - byte_off { return false; }
    if dst.len == 0 { return true; }
    let src = page_view(p);
    move_from(dst, src[byte_off..byte_off + dst.len]);
    return true;
}

trusted fn page_write_slice<T>(p: PageBuf<T>&, elem_off: i64, src: const T[:]) -> bool {
    if p.base == 0 || elem_off < 0 || elem_off > p.count || src.len > p.count - elem_off { return false; }
    return page_write_bytes(p, elem_off * sizeof<T>, bytes_of(src));
}

trusted fn page_free<T>(p: linear PageBuf<T>) {
    if p.base != 0 { free_huge_raw(p.base, page_bytes(p)); }
}

// Encapsulated zero-copy thread-queue transfer (moves 16-byte header via `mput`/`qput`
// without ever exposing a copyable non-linear handle to safe code; frees on send failure).
#if TARGET_OS != "wasi" {
trusted fn page_mput<T>(dst_tid: i64, p: linear PageBuf<T>) -> bool {
    let raw = PageBuf<T> { base: p.base, count: p.count };
    let _ .= p;
    if mput(dst_tid, raw) { return true; }
    if raw.base != 0 { free_huge_raw(raw.base, raw.count * sizeof<T>); }
    return false;
}
trusted fn page_mget<T>() -> linear PageBuf<T> {
    let raw = mget<PageBuf<T>>();
    return PageBuf<T> { base: raw.base, count: raw.count };
}
trusted fn page_qput<T>(p: linear PageBuf<T>) -> bool {
    let raw = PageBuf<T> { base: p.base, count: p.count };
    let _ .= p;
    if qput(raw) { return true; }
    if raw.base != 0 { free_huge_raw(raw.base, raw.count * sizeof<T>); }
    return false;
}
trusted fn page_qget<T>() -> linear PageBuf<T> {
    let raw = qget<PageBuf<T>>();
    return PageBuf<T> { base: raw.base, count: raw.count };
}
trusted fn shared_mput<T>(dst_tid: i64, s: linear SharedPage<T>) -> bool {
    let raw = SharedPage<T> { handle: s.handle, ptr: s.ptr, count: s.count };
    let _ .= s;
    if mput(dst_tid, raw) { return true; }
    if raw.handle != 0 { shared_page_release_raw(raw.handle); }
    return false;
}
trusted fn shared_mget<T>() -> linear SharedPage<T> {
    let raw = mget<SharedPage<T>>();
    return SharedPage<T> { handle: raw.handle, ptr: raw.ptr, count: raw.count };
}
trusted fn shared_mpoll<T>() -> linear SharedPage<T>, bool {
    let raw, ok = mpoll<SharedPage<T>>();
    if !ok { return SharedPage<T> { handle: 0, ptr: 0, count: 0 }, false; }
    return SharedPage<T> { handle: raw.handle, ptr: raw.ptr, count: raw.count }, true;
}
trusted fn shared_qput<T>(s: linear SharedPage<T>) -> bool {
    let raw = SharedPage<T> { handle: s.handle, ptr: s.ptr, count: s.count };
    let _ .= s;
    if qput(raw) { return true; }
    if raw.handle != 0 { shared_page_release_raw(raw.handle); }
    return false;
}
trusted fn shared_qget<T>() -> linear SharedPage<T> {
    let raw = qget<SharedPage<T>>();
    return SharedPage<T> { handle: raw.handle, ptr: raw.ptr, count: raw.count };
}

// Pony `tag`-inspired typed actor handle (`CP-135` + `CP-204` spawn typing + linear `ReplyRef<R>`):
// User code cannot forge `id`, send wrong `M`, or forget to reply on any path!
sealed struct WorkerRef<M> {
    id: i64,
}
sealed struct WorkerInbox<M> {
    _tag: u8 = 0,
}
// Standalone linear reply capability (NEVER embedded inside `enum`/`struct`/`mput` per `typecheck_types.h`!).
sealed struct ReplyRef<R> {
    dst_tid: i64,
    req_id:  u64 = 0,
}
fn worker_from_tid<M>(tid: i64) -> WorkerRef<M> { return WorkerRef<M> { id: tid }; }
fn worker_ref_id<M>(w: WorkerRef<M>) -> i64 { w.id }
fn worker_send<M>(dst: WorkerRef<M>, msg: M) -> bool {
    return mput(dst.id, msg);
}
fn worker_wait<M>(w: WorkerRef<M>) {
    thread_wait(w.id);
}
fn worker_inbox_recv<M>(inb: const WorkerInbox<M>&) -> M {
    let _ = inb._tag;
    return mget<M>();
}
fn worker_inbox_poll<M>(inb: const WorkerInbox<M>&) -> M, bool {
    let _ = inb._tag;
    return mpoll<M>();
}
// Closes the unchecked `worker_from_tid<M>` seam: binds `M` directly via `WorkerInbox<M>`!
// Call as `spawn_worker<MsgType>(my_thread_fn)` or `spawn_worker_arg<MsgType>(arg, my_thread_fn)`!
fn spawn_worker<M, F: fn(WorkerInbox<M>)>() -> WorkerRef<M> {
    return WorkerRef<M> { id: thread_spawn(F, WorkerInbox<M> {}) };
}
fn spawn_worker_arg<M, A, F: fn(WorkerInbox<M>, A)>(arg: A) -> WorkerRef<M> {
    return WorkerRef<M> { id: thread_spawn(F, WorkerInbox<M> {}, arg) };
}
// Standalone tuple request/reply (`let req, reply = worker_recv_req<Req, R>(inb)`):
// `linear ReplyRef<R>` guarantees compile-time reply on every branch without embedding linear values in `mput`!
// Every call carries a monotonic `req_id` so late/stale replies after timeouts are discarded safely.
var _worker_req_seq: u64 = 0;
fn next_worker_req_id() -> u64 {
    _worker_req_seq += 1;
    let tid_tag = ((worker_id() + 2) as! u64) << 48;
    let id = tid_tag | (_worker_req_seq & 0xFFFFFFFFFFFF);
    return if id == 0 { 1 } else { id };
}
struct ReqEnvelope<Req> {
    caller_tid: i64,
    req_id:     u64 = 0,
    payload:    Req,
}
struct ReplyEnvelope<R> {
    req_id:  u64 = 0,
    payload: R,
}
fn worker_call<Req, R>(dst: WorkerRef<ReqEnvelope<Req>>, req: Req) -> R, bool {
    let rid = next_worker_req_id();
    if !mput(dst.id, ReqEnvelope<Req> { caller_tid: worker_id(), req_id: rid, payload: req }) {
        var z: R = R {};
        return z, false;
    }
    loop {
        let rep = mget<ReplyEnvelope<R>>();
        if rep.req_id == rid { return rep.payload, true; }
    }
}
fn worker_call_timeout<Req, R>(dst: WorkerRef<ReqEnvelope<Req>>, req: Req, timeout_ms: i64) -> R, bool {
    let rid = next_worker_req_id();
    if !mput(dst.id, ReqEnvelope<Req> { caller_tid: worker_id(), req_id: rid, payload: req }) {
        var z: R = R {};
        return z, false;
    }
    if timeout_ms <= 0 {
        loop {
            let rep, ok = mpoll<ReplyEnvelope<R>>();
            if !ok { var z: R = R {}; return z, false; }
            if rep.req_id == rid { return rep.payload, true; }
        }
    }
    let max_ms: i64 = 0x7fffffffffffffff / 2000000;
    let clamped_ms = if timeout_ms > max_ms { max_ms } else { timeout_ms };
    let start_ns = clock_ns();
    let lim_ns = clamped_ms * 1000000;
    loop {
        let rem_ns = lim_ns - (clock_ns() - start_ns);
        if rem_ns <= 0 {
            var z: R = R {};
            return z, false;
        }
        let rem_ms = (rem_ns + 999999) / 1000000;
        let rep, ok = mget<ReplyEnvelope<R>>(rem_ms);
        if !ok {
            var z: R = R {};
            return z, false;
        }
        if rep.req_id == rid { return rep.payload, true; }
    }
}
trusted fn worker_recv_req<Req, R>(inb: const WorkerInbox<ReqEnvelope<Req>>&) -> Req, linear ReplyRef<R> {
    let _ = inb._tag;
    let env = mget<ReqEnvelope<Req>>();
    return env.payload, ReplyRef<R> { dst_tid: env.caller_tid, req_id: env.req_id };
}
trusted fn worker_reply<R>(r: linear ReplyRef<R>, val: R) -> bool {
    let tid = r.dst_tid;
    let rid = r.req_id;
    let _ .= r;
    // Note: in Goose, `tid == -1` is the main thread's mailbox (`mput(-1, val)`).
    if tid < -1 { return false; }
    return mput(tid, ReplyEnvelope<R> { req_id: rid, payload: val });
}
}

// Zero-copy freeze: transfers slab ownership from `linear PageBuf<T>` into an immutable `SharedPage<T>`.
trusted fn freeze_shared<T>(p: linear PageBuf<T>) -> linear SharedPage<T>, bool {
    let base = p.base;
    let cnt = p.count;
    let total = page_bytes(p);
    let h = shared_page_new_raw(base, total);
    if h == 0 {
        page_free(p);
        return shared_empty<T>(), false;
    }
    let _ .= p;
    return SharedPage<T> { handle: h, ptr: base, count: cnt }, true;
}

// Pony `recover iso -> val` ergonomic builder (`CP-135`): allocates `var pb`, invokes `F(pb)` to fill,
// frees on error, and freezes into `linear SharedPage<T>` with zero temp copies.
trusted fn build_shared<T, F>(count: i64) -> linear SharedPage<T>, bool {
    var pb, ok = page_alloc<T>(count);
    if !ok {
        page_free(pb);
        return shared_empty<T>(), false;
    }
    if !F(pb) {
        page_free(pb);
        return shared_empty<T>(), false;
    }
    return freeze_shared<T>(pb);
}

trusted fn shared_clone<T>(s: const SharedPage<T>&) -> linear SharedPage<T> {
    let h = shared_page_clone_raw(s.handle);
    return SharedPage<T> { handle: h, ptr: if h != 0 { s.ptr } else { 0 }, count: if h != 0 { s.count } else { 0 } };
}

trusted fn shared_empty<T>() -> linear SharedPage<T> {
    return SharedPage<T> { handle: 0, ptr: 0, count: 0 };
}

trusted fn shared_release<T>(s: linear SharedPage<T>) {
    if s.handle != 0 { shared_page_release_raw(s.handle); }
}

trusted fn shared_into_raw<T>(s: linear SharedPage<T>) -> u64 {
    let h = s.handle;
    let _ .= s;
    return h;
}

trusted fn shared_from_raw<T>(h: u64, count: i64) -> linear SharedPage<T> {
    if h == 0 { return SharedPage<T> { handle: 0, ptr: 0, count: 0 }; }
    return SharedPage<T> { handle: h, ptr: shared_page_ptr_raw(h), count: count };
}

trusted fn shared_len<T>(s: const SharedPage<T>&) -> i64 { s.count }
trusted fn shared_bytes<T>(s: const SharedPage<T>&) -> i64 { s.count * sizeof<T> }
trusted fn shared_ptr<T>(s: const SharedPage<T>&) -> u64 { s.ptr }
trusted fn shared_refs<T>(s: const SharedPage<T>&) -> u64 { shared_page_refs_raw(s.handle) }
trusted fn shared_kind<T>(s: const SharedPage<T>&) -> i64 { shared_page_kind_raw(s.handle) }
trusted fn shared_release_fn_ptr() -> u64 { shared_page_release_fn_raw() }

// Zero-copy read-only mmap backed by unified `linear SharedPage<u8>` (0 `memcpy`, auto-unmapped on last release).
trusted fn mmap_open_shared(path: const u8[:]) -> linear SharedPage<u8>, bool {
    let h = mmap_open_shared_ex_raw(path, 1);
    if h == 0 { return SharedPage<u8> { handle: 0, ptr: 0, count: 0 }, false; }
    return SharedPage<u8> { handle: h, ptr: shared_page_ptr_raw(h), count: shared_page_len_raw(h) }, true;
}

// Lazy-fault mmap (`CP-014b`): skips eager `MADV_WILLNEED` until header validation passes.
trusted fn mmap_open_shared_lazy(path: const u8[:]) -> linear SharedPage<u8>, bool {
    let h = mmap_open_shared_ex_raw(path, 0);
    if h == 0 { return SharedPage<u8> { handle: 0, ptr: 0, count: 0 }, false; }
    return SharedPage<u8> { handle: h, ptr: shared_page_ptr_raw(h), count: shared_page_len_raw(h) }, true;
}

trusted fn mmap_advise_willneed(s: const SharedPage<u8>&) {
    if s.handle != 0 { shared_page_advise_willneed_raw(s.handle); }
}

// Wraps static/rodata bytes (`#embed_file`, string literal, `#run` slice) into a zero-copy
// `linear SharedPage<u8>`. Compile-time checked via `__require_static` (rejects stack/heap/global slices).
trusted fn shared_from_static(s: const u8[:]) -> linear SharedPage<u8>, bool {
    __require_static(s);
    let h = shared_page_from_static_raw(s);
    if h == 0 { return SharedPage<u8> { handle: 0, ptr: 0, count: 0 }, false; }
    return SharedPage<u8> { handle: h, ptr: shared_page_ptr_raw(h), count: s.len }, true;
}

// Zero-copy borrow of a `SharedPage<T>`'s raw bytes as a provenance-bound `const u8[:]` (Axiom A1, 0-FFI).
// Attempting to use the returned slice after `shared_release(page)` is a compile-time error!
trusted fn shared_view<T>(s: const SharedPage<T>&) -> const u8[:] {
    return __raw_slice(s, s.ptr, s.count * sizeof<T>);
}

// Scoped zero-copy borrow callback over a `SharedPage<T>`'s raw bytes (Axiom A1).
trusted fn with_shared_slice<T, F>(s: const SharedPage<T>&) {
    let v = shared_view(s);
    F(v);
}

trusted fn shared_read_bytes<T>(s: const SharedPage<T>&, byte_off: i64, dst: u8[:]) -> bool {
    return shared_page_read_raw(s.handle, byte_off, dst);
}

// Subprocess spawn: NUL-separated argv, optional cwd, optional NUL-separated KEY=VAL env overrides,
// optional timeout_ms (> 0). Appends stdout/stderr; returns exit code (>= 0), -1 spawn error, -2 timeout.
extern fn exec_raw(argv_nul: const u8[:], cwd: const u8[:], env_nul: const u8[:],
                   timeout_ms: i64, out_stdout: u8[>..]&, out_stderr: u8[>..]&) -> i64 = "gs_os_exec";
extern fn exec_stdin_raw(argv_nul: const u8[:], cwd: const u8[:], env_nul: const u8[:],
                         stdin_buf: const u8[:], timeout_ms: i64,
                         out_stdout: u8[>..]&, out_stderr: u8[>..]&) -> i64 = "gs_os_exec_stdin";

// Standard streams.
extern fn read_line(out: u8[>..]&) -> bool = "gs_os_read_line";  // one line of stdin, no newline; false at end
extern fn read_stdin(out: u8[>..]&) = "gs_os_read_stdin";        // everything until end of input
extern fn read_stdin(out: u8[>..]&, max: i64) -> bool = "gs_os_read_stdin_max";  // up to max bytes; false at end
extern fn write_stdout(s: const u8[:]) = "gs_os_write_stdout";
extern fn write_stderr(s: const u8[:]) = "gs_os_write_stderr";
extern fn flush_stdout() = "gs_os_flush_stdout";
extern fn try_write_stdout(s: const u8[:]) -> i64 = "gs_os_try_write_stdout";
extern fn try_flush_stdout() -> i32 = "gs_os_try_flush_stdout";

// Arguments and environment.
extern fn arg_count() -> i64 = "gs_os_arg_count";
extern fn arg(i: i64, out: u8[>..]&) = "gs_os_arg";            // appends argument i (0 = the program)
extern fn env(name: const u8[:], out: u8[>..]&) -> bool = "gs_os_getenv";
fn env(name: const u8[:]) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = env(name, out);
    return out, ok;
}
// Returns env var `name` or `fallback` if unset or empty.
fn env_or(name: const u8[:], fallback: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    if env(name, out) && out.len > 0 { return out; }
    out.clear();
    out.append(fallback);
    return out;
}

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

// The separator of the entries of a list of paths such as PATH's: ';' on
// Windows, where ':' follows a drive letter, else ':'.
extern fn list_sep() -> u8 = "gs_os_list_sep";

// The directory for temporary files, with no trailing separator unless it
// is a root: $TMPDIR, else /tmp; on Windows GetTempPathW's (TMP, TEMP, ...).
// The builder form appends nothing on failure; the string form aborts.
extern fn temp_dir(out: u8[>..]&) -> bool = "gs_os_temp_dir";
fn temp_dir() -> u8[>..] {
    var out: u8[>..] = [];
    if !temp_dir(out) { abort("cannot locate the temporary directory"); }
    return out;
}

// The user's home directory: $HOME, %USERPROFILE% on Windows; false, with
// nothing appended, where it is not set.
extern fn home_dir(out: u8[>..]&) -> bool = "gs_os_home_dir";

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

// Stage 49C (`CP-186a`): Unified Goose compiler binary resolver (replaces 10x duplicated `find_goose_bin`).
fn resolve_goose_bin(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 { return; }
    if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
        out.append("goose.exe");
    } else {
        if file_exists("build/goose") { out.append("build/goose"); return; }
        out.append("goose");
    }
}
