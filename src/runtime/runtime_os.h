/* Goose runtime: the OS primitives behind stdlib/os.goose (spec В§7.10),
   and std's slice_pool's span tree, as runtime_ext.h declares them, which
   this follows. */

#include <errno.h>
#include <limits.h>
#include <time.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <fcntl.h>
#include <dirent.h>
#include <unistd.h>
#if !defined(__wasi__) && !defined(__wasm__)
#include <dlfcn.h>
#include <poll.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#endif
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#if defined(__linux__) || defined(__wasi__)
#include <sys/random.h>
#endif
#if defined(__linux__)
#include <sys/resource.h>
#ifndef __TINYC__
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/perf_event.h>
#ifdef __has_include
#if __has_include(<linux/filter.h>) && __has_include(<linux/seccomp.h>) && __has_include(<linux/audit.h>)
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#define GS_HAS_LINUX_SECCOMP 1
#endif
#endif
#endif
#elif defined(__APPLE__)
#include <sys/resource.h>
#endif
#endif

/* Paths are UTF-8 on every platform, and reach the C APIs NUL-terminated in
   a buffer of GS_OS_PATH_MAX characters. A path that would not fit, that
   holds a NUL byte (where C would end it) or, on Windows, that is not UTF-8
   is refused: cut short or read another way, it could name another file. */
#define GS_OS_PATH_MAX 4096
/* Keep C shadow-stack usage tiny on WebAssembly (wasm-ld defaults to 64 KiB unless raised). */
#if defined(__wasm__) || defined(__wasi__)
#define GS_OS_IO_BUF 4096
#else
#define GS_OS_IO_BUF 65536
#endif

#ifdef _WIN32
/* Windows names files in UTF-16, which its wide APIs take as it is; the
   narrow ones read their bytes in the ANSI code page. */
typedef wchar_t gs_os_char;
#define gs_os_fopen(p, mode) _wfopen(p, L##mode)
/* Vista's; TinyCC's winnls.h predates it. */
#ifndef WC_ERR_INVALID_CHARS
#define WC_ERR_INVALID_CHARS 0x80
#endif
#else
typedef char gs_os_char;
#define gs_os_fopen(p, mode) fopen(p, mode)
#endif

/* The native form of a path, or of an environment variable's name, in buf
   (GS_OS_PATH_MAX characters): its length, or -1 where it is refused. */
static int gs_os_native(sl_u8 s, gs_os_char *buf) {
    if (s.len >= GS_OS_PATH_MAX || (s.len > 0 && memchr(s.data, 0, (size_t)s.len)))
        return -1;
    int n = (int)s.len;
#ifdef _WIN32
    /* A UTF-16 path has no more units than its UTF-8 form has bytes. */
    if (n > 0) {
        n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)s.data, n, buf,
                                GS_OS_PATH_MAX - 1);
        if (n == 0) return -1;
    }
#else
    gs_memcpy(buf, s.data, (size_t)n);
#endif
    buf[n] = 0;
    return n;
}

#ifdef _WIN32
/* Appends n UTF-16 units as UTF-8; where they are not valid UTF-16, appends
   nothing and returns 0. */
static int gs_os_append_wide(gs_rref out, const wchar_t *w, int n) {
    if (n <= 0) return 1;
    int k = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, n, NULL, 0, NULL, NULL);
    char *s = k > 0 ? (char *)malloc((size_t)k) : NULL;
    int ok = s && WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, n, s, k, NULL, NULL) == k;
    if (ok) gs_bld_append(out, s, k);
    free(s);
    return ok;
}

/* Moves `from` to `to`, replacing `to` if there is one, in one step.
   Another process, such as a virus scanner reading a file just written, can
   hold either open for a moment: while `to` is open anywhere it cannot be
   replaced (ERROR_ACCESS_DENIED), nor `from` moved while it is open without
   delete sharing (ERROR_SHARING_VIOLATION). Those failures are tried again
   for about a second, unless `to` is a directory or read-only, which no
   wait changes. */
static int gs_os_replace(const wchar_t *from, const wchar_t *to) {
    for (DWORD wait = 0;; wait = wait ? wait * 2 : 1) {
        if (MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return 1;
        DWORD e = GetLastError(), a = GetFileAttributesW(to);
        if ((e != ERROR_ACCESS_DENIED && e != ERROR_SHARING_VIOLATION && e != ERROR_LOCK_VIOLATION) || wait > 512 ||
            (a != INVALID_FILE_ATTRIBUTES && (a & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_READONLY))))
            return 0;
        Sleep(wait);
    }
}
#else
/* An fsync that reaches the disk: on macOS a plain one stops at the drive's
   cache. */
static int gs_os_fsync(int fd) {
    #ifdef F_FULLFSYNC
        if (fcntl(fd, F_FULLFSYNC) == 0) return 1;
    #endif
    return fsync(fd) == 0;
}

/* A rename or append is durable once the directory holding the name is synced
   (what MOVEFILE_WRITE_THROUGH / FlushFileBuffers waits for on Windows). */
static int gs_os_sync_dir(const char *path) {
    char dir[GS_OS_PATH_MAX];
    const char *slash = strrchr(path, '/');
    size_t n = slash ? (size_t)(slash - path) : 0;
    if (slash && n == 0) n = 1;
    if (n) memcpy(dir, path, n);
    else dir[n++] = '.';
    dir[n] = 0;
    int dflags = O_RDONLY;
#ifdef O_CLOEXEC
    dflags |= O_CLOEXEC;
#endif
    int fd = open(dir, dflags);
    if (fd < 0) return 0;
    int ok = gs_os_fsync(fd);
    close(fd);
    return ok;
}
#endif

#ifdef MADV_HUGEPAGE
static int gs_os_no_thp(void) {
    static int cached = -1;
#if defined(__GNUC__) || defined(__clang__)
    int v = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
#else
    int v = cached;
#endif
    if (v < 0) {
        const char *e = getenv("GOOSE_NO_THP");
        v = (e && e[0] && !(e[0] == '0' && e[1] == 0)) ? 1 : 0;
#if defined(__GNUC__) || defined(__clang__)
        __atomic_store_n(&cached, v, __ATOMIC_RELEASE);
#else
        cached = v;
#endif
    }
    return v;
}
#endif

/* What a native path names: 0 nothing that can be reached, 1 something
   other than a directory, 2 a directory. */
static int gs_os_kind(const gs_os_char *p) {
#ifdef _WIN32
    DWORD a = GetFileAttributesW(p);
    if (a == INVALID_FILE_ATTRIBUTES) return 0;
    return (a & FILE_ATTRIBUTE_DIRECTORY) ? 2 : 1;
#else
    struct stat st;
    if (stat(p, &st) != 0) return 0;
    return S_ISDIR(st.st_mode) ? 2 : 1;
#endif
}

static FILE *gs_os_open_read(sl_u8 path) {
    gs_os_char p[GS_OS_PATH_MAX];
#ifdef GS_HOSTED_JIT
    /* A #run's cache entry lists every file it reads, and the compiler may refuse one
       (comptime.h): then the open fails. */
    if (gs_jit_hooks.readfile && !gs_jit_hooks.readfile(path.data, path.len)) return NULL;
#endif
    if (gs_os_native(path, p) < 0) return NULL;
    return gs_os_fopen(p, "rb");
}

/* A size hint from the open file, not its path. A zero-size regular file
   can still yield bytes (procfs), and a file can shrink or grow while read,
   so this is never used as an end-of-file test. */
static int64_t gs_os_regular_size(FILE *f) {
#ifdef _WIN32
    struct _stat64 st;
    if (_fstat64(_fileno(f), &st) != 0 || (st.st_mode & _S_IFMT) != _S_IFREG) return 0;
#else
    struct stat st;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode)) return 0;
#endif
    return st.st_size > 0 ? (int64_t)st.st_size : 0;
}

/* Read a known-size part straight into the builder's unused data stack.
   A kernel read cannot rely on Goose's userspace fault handler: stay
   entirely inside the usable region (not its guard gap), and on Windows
   commit each destination chunk explicitly. If the hint won't fit, or
   committing it fails, leave the rest to the ordinary buffered path,
   which reports a stack overflow only if bytes really overrun the stack. */
static int64_t gs_os_read_direct(FILE *f, int64_t max, gs_rref out) {
    gs_region *region = NULL;
    for (long i = 0; i < gs_nregions; i++) {
        if (gs_regions[i].stack == out.stk) {
            region = &gs_regions[i];
            break;
        }
    }
    if (!region) return 0;
    uintptr_t used = (uintptr_t)out.stk->top - (uintptr_t)region->base;
    if (used > region->usable || (uint64_t)max > region->usable - used) return 0;
    int64_t got = 0;
    while (got < max) {
        int64_t left = max - got;
        size_t want = left < (1 << 20) ? (size_t)left : (1u << 20);
#ifdef _WIN32
        uintptr_t at = (uintptr_t)out.stk->top, page = gs_page_size;
        uintptr_t start = at / page * page;
        size_t span = (size_t)((at - start + want + page - 1) / page * page);
        /* There may be decommitted pages below the commit mark after a
           trim, so commit this range even when it is below the mark. */
        if (!VirtualAlloc((void *)start, span, MEM_COMMIT, PAGE_READWRITE)) break;
        if (start + span > (uintptr_t)region->committed)
            region->committed = (uint8_t *)(start + span);
#endif
        size_t n = fread(out.stk->top, 1, want, f);
        out.stk->top += n;
        out.hdr->len += (int64_t)n;
        got += (int64_t)n;
        if (n < want) break;
    }
    return got;
}

/* Appends up to max bytes from offset. On a read error, roll back the
   builder. Read the first chunk the old way: small reads pay no extra
   stat or region lookup, and streams with no useful size keep working. */
static int64_t gs_os_read_stream(FILE *f, int64_t offset, int64_t max, gs_rref out) {
    int64_t len = out.hdr->len;
    uint8_t *top = out.stk->top;
    uint8_t buf[GS_OS_IO_BUF];
    int64_t got = 0;
    while (got < max) {
        int64_t left = max - got;
        size_t want = left < (int64_t)sizeof buf ? (size_t)left : sizeof buf;
        size_t n = fread(buf, 1, want, f);
        if (n == 0) break;
        gs_bld_append(out, buf, (int64_t)n);
        got += (int64_t)n;
        if (got == (int64_t)sizeof buf && n == sizeof buf && got < max) {
            int64_t size = gs_os_regular_size(f);
            if (size > offset && size - offset > got) {
                int64_t rest = size - offset - got;
                if (rest > max - got) rest = max - got;
                got += gs_os_read_direct(f, rest, out);
            }
        }
    }
    if (ferror(f)) {
        out.hdr->len = len;
        out.stk->top = top;
        return -1;
    }
    return got;
}

/* Appends the whole file; on a failure, nothing. */
GS_API uint8_t gs_os_read_file(sl_u8 path, gs_rref out) {
    FILE *f = gs_os_open_read(path);
    if (!f) return 0;
    int64_t got = gs_os_read_stream(f, 0, INT64_MAX, out);
    fclose(f);
    return got >= 0;
}

GS_API int64_t gs_os_read_file_range(sl_u8 path, int64_t offset, int64_t max, gs_rref out) {
    if (offset < 0 || max < 0) return -1;
    FILE *f = gs_os_open_read(path);
    if (!f) return -1;
#ifdef _WIN32
    int seek_ok = _fseeki64(f, offset, SEEK_SET) == 0;
#else
    off_t pos = (off_t)offset;
    int seek_ok = (int64_t)pos == offset && fseeko(f, pos, SEEK_SET) == 0;
#endif
    int64_t got = seek_ok ? gs_os_read_stream(f, offset, max, out) : -1;
    fclose(f);
    return got;
}

/* write_file and append_file. */
static uint8_t gs_os_put_file(sl_u8 path, sl_u8 data, int append) {
    gs_os_char p[GS_OS_PATH_MAX];
    if (gs_os_native(path, p) < 0) return 0;
    FILE *f = append ? gs_os_fopen(p, "ab") : gs_os_fopen(p, "wb");
    if (!f) return 0;
    size_t n = (size_t)(data.len < 0 ? 0 : data.len);
    int ok = fwrite(data.data, 1, n, f) == n;
    if (fclose(f) != 0) ok = 0;
    return ok ? 1 : 0;
}

GS_API uint8_t gs_os_write_file(sl_u8 path, sl_u8 data) { return gs_os_put_file(path, data, 0); }

GS_API uint8_t gs_os_append_file(sl_u8 path, sl_u8 data) { return gs_os_put_file(path, data, 1); }

/* Durable append (M1 Dan Luu durability fix): atomic O_APPEND / FILE_APPEND_DATA
   + fsync/FlushFileBuffers + parent directory sync so concurrent or crash-interrupted
   appends never tear or vanish before inbox unlink. */
GS_API uint8_t gs_os_append_file_sync(sl_u8 path, sl_u8 data) {
    gs_os_char p[GS_OS_PATH_MAX];
    if (gs_os_native(path, p) < 0) return 0;
    int64_t len = data.len < 0 ? 0 : data.len;
    if (len > 0 && !data.data) return 0;
#ifdef _WIN32
    HANDLE h = CreateFileW(p, FILE_APPEND_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int ok = 1;
    int64_t off = 0;
    while (off < len) {
        DWORD chunk = (len - off) > 0x40000000LL ? 0x40000000u : (DWORD)(len - off);
        DWORD wr = 0;
        if (!WriteFile(h, data.data + off, chunk, &wr, NULL) || wr == 0) { ok = 0; break; }
        off += (int64_t)wr;
    }
    if (ok && !FlushFileBuffers(h)) ok = 0;
    if (!CloseHandle(h)) ok = 0;
    return ok ? 1 : 0;
#elif defined(__wasi__) || defined(__wasm__)
    return gs_os_put_file(path, data, 1);
#else
    int flags = O_WRONLY | O_CREAT | O_APPEND;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = open(p, flags, 0644);
    if (fd < 0) return 0;
    int ok = 1;
    int64_t off = 0;
    while (off < len) {
        size_t chunk = (len - off) > (1LL << 30) ? ((size_t)1u << 30) : (size_t)(len - off);
        ssize_t wr = write(fd, data.data + off, chunk);
        if (wr < 0) {
            if (errno == EINTR) continue;
            ok = 0; break;
        }
        if (wr == 0) { ok = 0; break; }
        off += (int64_t)wr;
    }
    if (ok && !gs_os_fsync(fd)) ok = 0;
    if (close(fd) != 0) ok = 0;
    if (ok && !gs_os_sync_dir(p)) ok = 0;
    return ok ? 1 : 0;
#endif
}

GS_API uint8_t gs_os_file_exists(sl_u8 path) {
    gs_os_char p[GS_OS_PATH_MAX];
    return gs_os_native(path, p) >= 0 && gs_os_kind(p) == 1;
}

GS_API uint8_t gs_os_remove_file(sl_u8 path) {
    gs_os_char p[GS_OS_PATH_MAX];
    if (gs_os_native(path, p) < 0) return 0;
#ifdef _WIN32
    return DeleteFileW(p) != 0;
#else
    /* Not remove, which takes an empty directory as well. */
    return unlink(p) == 0;
#endif
}

/* Replaces `to` if it exists, in one step: `to` names the old file or the
   moved one, never neither. */
GS_API uint8_t gs_os_rename_file(sl_u8 from, sl_u8 to) {
    gs_os_char f[GS_OS_PATH_MAX], t[GS_OS_PATH_MAX];
    if (gs_os_native(from, f) < 0 || gs_os_native(to, t) < 0) return 0;
#ifdef _WIN32
    return (uint8_t)gs_os_replace(f, t);
#else
    if (rename(f, t) != 0) return 0;
    gs_os_sync_dir(t);
    return 1;
#endif
}

/* Writes data to a new file beside path, flushes it to the disk and renames
   it over path, so that path holds either its old contents or all of the
   new ones whatever happens meanwhile; on a failure the new file is removed.
   Its name is path's with a random tag and ".tmp" added, created only if
   nothing has that name already: one that does belongs to someone else, and
   another tag is drawn. */
GS_API uint8_t gs_os_write_file_atomic(sl_u8 path, sl_u8 data) {
    gs_os_char p[GS_OS_PATH_MAX], t[GS_OS_PATH_MAX + 21];
    int n = gs_os_native(path, p);
    if (n <= 0) return 0;
    const uint8_t *d = data.data;
    int64_t left = data.len;
    for (int tries = 0; tries < 8; tries++) {
        uint64_t tag = gs_os_random_u64();
        int k = n;
        memcpy(t, p, (size_t)n * sizeof *t);
        t[k++] = '.';
        for (int s = 60; s >= 0; s -= 4) t[k++] = "0123456789abcdef"[(tag >> s) & 15];
        t[k++] = '.';
        t[k++] = 't';
        t[k++] = 'm';
        t[k++] = 'p';
        t[k] = 0;
        int ok = 1;
#ifdef _WIN32
        HANDLE h = CreateFileW(t, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) {
            if (GetLastError() == ERROR_FILE_EXISTS) continue;
            return 0;
        }
        while (ok && left > 0) {
            DWORD chunk = left > (1 << 30) ? (DWORD)1 << 30 : (DWORD)left, wrote = 0;
            ok = WriteFile(h, d, chunk, &wrote, NULL) && wrote == chunk;
            d += chunk;
            left -= chunk;
        }
        ok = ok && FlushFileBuffers(h);
        if (!CloseHandle(h)) ok = 0;
        ok = ok && gs_os_replace(t, p);
        if (!ok) DeleteFileW(t);
#else
        int fd = open(t, O_WRONLY | O_CREAT | O_EXCL, 0666);
        if (fd < 0) {
            if (errno == EEXIST) continue;
            return 0;
        }
#if !defined(__wasi__) && !defined(__wasm__)
        /* The permissions of the file it replaces, which write_file leaves
           as they are, rather than the umask's. */
        struct stat st;
        if (stat(p, &st) == 0) ok = fchmod(fd, st.st_mode & 0777) == 0;
#endif
        while (ok && left > 0) {
            ssize_t w = write(fd, d, left > (1 << 30) ? (size_t)1 << 30 : (size_t)left);
            if (w < 0 && errno == EINTR) continue;
            ok = w > 0;
            if (ok) {
                d += w;
                left -= w;
            }
        }
        ok = ok && gs_os_fsync(fd);
        if (close(fd) != 0) ok = 0;
        ok = ok && rename(t, p) == 0;
        if (ok) gs_os_sync_dir(p);
        else unlink(t);
#endif
        return ok ? 1 : 0;
    }
    return 0;
}

/* True where path is a directory afterwards, one that was there already
   included. */
GS_API uint8_t gs_os_make_dir(sl_u8 path) {
    gs_os_char p[GS_OS_PATH_MAX];
    if (gs_os_native(path, p) < 0) return 0;
#ifdef _WIN32
    if (CreateDirectoryW(p, NULL)) return 1;
#else
    if (mkdir(p, 0777) == 0) return 1;
#endif
    return gs_os_kind(p) == 2;
}

GS_API uint8_t gs_os_is_dir(sl_u8 path) {
    gs_os_char p[GS_OS_PATH_MAX];
    return gs_os_native(path, p) >= 0 && gs_os_kind(p) == 2;
}

/* An empty directory. */
GS_API uint8_t gs_os_remove_dir(sl_u8 path) {
    gs_os_char p[GS_OS_PATH_MAX];
    if (gs_os_native(path, p) < 0) return 0;
#ifdef _WIN32
    return RemoveDirectoryW(p) != 0;
#else
    return rmdir(p) == 0;
#endif
}

/* The names a listing collects before sorting them: NUL-terminated, one
   after another. */
typedef struct {
    char *text;
    size_t len, cap, count;
} gs_os_names;

/* A name with a newline in it cannot be a line of the listing, and is left
   out. */
static int gs_os_names_add(gs_os_names *ns, const char *name, size_t n) {
    if (memchr(name, '\n', n)) return 1;
    if (ns->len + n + 1 > ns->cap) {
        size_t cap = ns->cap ? ns->cap * 2 : 4096;
        while (cap < ns->len + n + 1) cap *= 2;
        char *text = (char *)realloc(ns->text, cap);
        if (!text) return 0;
        ns->text = text;
        ns->cap = cap;
    }
    memcpy(ns->text + ns->len, name, n);
    ns->text[ns->len + n] = 0;
    ns->len += n + 1;
    ns->count++;
    return 1;
}

static int gs_os_name_order(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* Appends the names in bytewise order, each followed by a newline. */
static int gs_os_names_put(gs_os_names *ns, gs_rref out) {
    if (!ns->count) return 1;
    const char **v = (const char **)malloc(ns->count * sizeof *v);
    if (!v) return 0;
    size_t i = 0;
    for (size_t at = 0; at < ns->len; at += strlen(ns->text + at) + 1) v[i++] = ns->text + at;
    qsort(v, ns->count, sizeof *v, gs_os_name_order);
    for (i = 0; i < ns->count; i++) {
        gs_bld_append(out, v[i], (int64_t)strlen(v[i]));
        gs_bld_append(out, "\n", 1);
    }
    free(v);
    return 1;
}

#ifdef _WIN32
/* Opens a Windows directory wildcard scan (`FindFirstFileExW(FindExInfoBasic)` when available).
   Sets `*empty_dir = 1` when the directory exists and is simply empty (`ERROR_FILE_NOT_FOUND`). */
static HANDLE gs_os_win_find_first(gs_os_char *p, int n, WIN32_FIND_DATAW *e, int *empty_dir) {
    *empty_dir = 0;
    int dirlen = n;
    if (p[n - 1] != '/' && p[n - 1] != '\\' && p[n - 1] != ':') p[n++] = '\\';
    p[n++] = '*';
    p[n] = 0;
    #if defined(FIND_FIRST_EX_LARGE_FETCH)
        HANDLE h = FindFirstFileExW(p, FindExInfoBasic, e, FindExSearchNameMatch, NULL,
                                    FIND_FIRST_EX_LARGE_FETCH);
    #else
        HANDLE h = FindFirstFileW(p, e);
    #endif
    if (h == INVALID_HANDLE_VALUE) {
        int empty = GetLastError() == ERROR_FILE_NOT_FOUND;
        p[dirlen] = 0;
        if (empty && gs_os_kind(p) == 2) *empty_dir = 1;
    }
    return h;
}
#endif

/* Appends the name of every entry of a directory but "." and "..", sorted
   so that a listing does not depend on the file system; when `with_kinds` is
   set, each line is prefixed with "d " (directory) or "f " (non-directory). */
static uint8_t gs_os_list_dir_impl(sl_u8 path, gs_rref out, int with_kinds) {
    gs_os_char p[GS_OS_PATH_MAX + 2];
    int n = gs_os_native(path, p);
    if (n <= 0) return 0;
    gs_os_names ns = { 0 };
    int ok = 1;
#ifdef _WIN32
    WIN32_FIND_DATAW e;
    int empty_dir = 0;
    HANDLE h = gs_os_win_find_first(p, n, &e, &empty_dir);
    if (h == INVALID_HANDLE_VALUE) return (uint8_t)empty_dir;
    do {
        const wchar_t *w = e.cFileName;
        if (w[0] == '.' && (!w[1] || (w[1] == '.' && !w[2]))) continue;
        char name[1028];
        int pfx = 0;
        if (with_kinds) {
            name[0] = (e.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 'd' : 'f';
            name[1] = ' ';
            pfx = 2;
        }
        int k = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, -1, name + pfx,
                                    (int)(sizeof name - (size_t)pfx), NULL, NULL);
        if (k > 1 && !gs_os_names_add(&ns, name, (size_t)(pfx + k - 1))) ok = 0;
    } while (ok && FindNextFileW(h, &e));
    if (ok && GetLastError() != ERROR_NO_MORE_FILES) ok = 0;
    FindClose(h);
#else
    DIR *d = opendir(p);
    if (!d) return 0;
    for (;;) {
        errno = 0;
        struct dirent *e = readdir(d);
        if (!e) {
            ok = errno == 0;
            break;
        }
        const char *w = e->d_name;
        if (w[0] == '.' && (!w[1] || (w[1] == '.' && !w[2]))) continue;
        if (with_kinds) {
            int isd = 0;
            #ifdef DT_DIR
                if (e->d_type == DT_DIR) isd = 1;
                else if (e->d_type == DT_UNKNOWN || e->d_type == DT_LNK) {
                    char full[GS_OS_PATH_MAX];
                    int m = snprintf(full, sizeof full, "%s/%s", p, w);
                    if (m > 0 && m < (int)sizeof full) isd = gs_os_kind(full) == 2;
                }
            #else
                char full[GS_OS_PATH_MAX];
                int m = snprintf(full, sizeof full, "%s/%s", p, w);
                if (m > 0 && m < (int)sizeof full) isd = gs_os_kind(full) == 2;
            #endif
            size_t wl = strlen(w);
            char sbuf[512];
            char *buf = (wl + 3 <= sizeof sbuf) ? sbuf : (char *)malloc(wl + 3);
            if (!buf) { ok = 0; break; }
            buf[0] = isd ? 'd' : 'f';
            buf[1] = ' ';
            memcpy(buf + 2, w, wl + 1);
            if (!gs_os_names_add(&ns, buf, wl + 2)) ok = 0;
            if (buf != sbuf) free(buf);
            if (!ok) break;
        } else {
            if (!gs_os_names_add(&ns, w, strlen(w))) { ok = 0; break; }
        }
    }
    closedir(d);
#endif
    ok = ok && gs_os_names_put(&ns, out);
    free(ns.text);
    return ok ? 1 : 0;
}

GS_API uint8_t gs_os_list_dir(sl_u8 path, gs_rref out) { return gs_os_list_dir_impl(path, out, 0); }
GS_API uint8_t gs_os_list_dir_kinds(sl_u8 path, gs_rref out) { return gs_os_list_dir_impl(path, out, 1); }

#ifdef _WIN32
/* Hardened Windows `NtQueryDirectoryFile` (`FileIdBothDirectoryInformation`, class 37):
   dynamically resolved from `ntdll.dll` (zero extra link libs), 32 KiB aligned stack buffer,
   explicit `SYNCHRONIZE` open flag, `FileNameLength / 2` wide chars (NOT NUL-terminated),
   and clean fallback to `FindFirstFileExW` on non-NTFS / unsupported info class! */
typedef struct {
    ULONG_PTR Status;
    ULONG_PTR Information;
} gs_nt_iosb;

typedef struct {
    ULONG         NextEntryOffset;
    ULONG         FileIndex;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER EndOfFile;
    LARGE_INTEGER AllocationSize;
    ULONG         FileAttributes;
    ULONG         FileNameLength;
    ULONG         EaSize;
    signed char   ShortNameLength;
    wchar_t       ShortName[12];
    LARGE_INTEGER FileId;
    wchar_t       FileName[1];
} gs_file_id_both_dir_info;

typedef LONG (WINAPI *gs_nt_qdf_fn)(
    HANDLE FileHandle, HANDLE Event, void *ApcRoutine, void *ApcContext,
    gs_nt_iosb *IoStatusBlock, void *FileInformation, ULONG Length,
    ULONG FileInformationClass, BOOLEAN ReturnSingleEntry, void *FileName,
    BOOLEAN RestartScan);

static gs_nt_qdf_fn gs_os_get_nt_qdf(void) {
    static volatile LONG state = 0; /* 0 = init, 1 = busy, 2 = ready */
    static gs_nt_qdf_fn fn = NULL;
    if (InterlockedCompareExchange(&state, 0, 0) == 2) return fn;
    if (InterlockedCompareExchange(&state, 1, 0) == 0) {
        HMODULE nt = GetModuleHandleW(L"ntdll.dll");
        if (nt) fn = (gs_nt_qdf_fn)(void *)GetProcAddress(nt, "NtQueryDirectoryFile");
        InterlockedExchange(&state, 2);
    } else {
        while (InterlockedCompareExchange(&state, 0, 0) != 2) Sleep(0);
    }
    return fn;
}

/* Returns: 1 = succeeded, 0 = failed (open/io error), -1 = unsupported -> fallback to FindFirstFileExW. */
static int gs_os_win_nt_scan(const wchar_t *p, int du_mode, gs_rref out,
                             int64_t *bytes_out, int64_t *disk_out, int64_t *files_out) {
    gs_nt_qdf_fn qdf = gs_os_get_nt_qdf();
    if (!qdf) return -1;
    HANDLE h = CreateFileW(p, FILE_LIST_DIRECTORY | SYNCHRONIZE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    uint64_t buf_q[4096];
    uint8_t *buf = (uint8_t *)buf_q;
    int64_t tot_b = 0, tot_d = 0, tot_f = 0;
    BOOLEAN first = TRUE;
    int rc = 1;
    for (;;) {
        gs_nt_iosb iosb;
        iosb.Status = 0;
        iosb.Information = 0;
        LONG st = qdf(h, NULL, NULL, NULL, &iosb, buf, (ULONG)sizeof(buf_q),
                      37u /* FileIdBothDirectoryInformation */, FALSE, NULL, first);
        if (st == (LONG)0x80000006L /* STATUS_NO_MORE_FILES */ ||
            st == (LONG)0xC000000FL /* STATUS_NO_SUCH_FILE */) {
            break;
        }
        if (st < 0) {
            if (first && (st == (LONG)0xC0000003L /* STATUS_INVALID_INFO_CLASS */ ||
                          st == (LONG)0xC00000BBL /* STATUS_NOT_SUPPORTED */ ||
                          st == (LONG)0xC0000002L /* STATUS_NOT_IMPLEMENTED */ ||
                          st == (LONG)0xC000000DL /* STATUS_INVALID_PARAMETER */)) {
                rc = -1;
            } else {
                rc = 0;
            }
            break;
        }
        first = FALSE;
        size_t avail = (size_t)iosb.Information;
        if (avail == 0) break;
        if (avail > sizeof(buf_q)) avail = sizeof(buf_q);
        size_t hdr_min = offsetof(gs_file_id_both_dir_info, FileName);
        size_t off = 0;
        while (off + hdr_min <= avail) {
            const gs_file_id_both_dir_info *info = (const gs_file_id_both_dir_info *)(buf + off);
            size_t fn_bytes = (size_t)info->FileNameLength;
            if ((fn_bytes & 1u) != 0 || fn_bytes > avail - off - hdr_min) { rc = 0; break; }
            int wlen = (int)(fn_bytes / 2u);
            const wchar_t *w = info->FileName;
            int is_dot = (wlen == 1 && w[0] == L'.') || (wlen == 2 && w[0] == L'.' && w[1] == L'.');
            if (wlen > 0 && !is_dot) {
                DWORD attr = info->FileAttributes;
                if (!du_mode) {
                    char rec[1028];
                    rec[0] = (attr & FILE_ATTRIBUTE_REPARSE_POINT) ? 'l'
                           : (attr & FILE_ATTRIBUTE_DIRECTORY)     ? 'd' : 'f';
                    int k = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, wlen, rec + 1,
                                                (int)(sizeof rec - 2), NULL, NULL);
                    if (k > 0) {
                        rec[1 + k] = '\0';
                        gs_bld_append(out, rec, (int64_t)(k + 2));
                    }
                } else if (!(attr & FILE_ATTRIBUTE_REPARSE_POINT)) {
                    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
                        char name[1028];
                        int k = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, wlen, name,
                                                    (int)(sizeof name - 1), NULL, NULL);
                        if (k > 0) {
                            name[k] = '\0';
                            gs_bld_append(out, name, (int64_t)(k + 1));
                        }
                    } else {
                        int64_t sz = info->EndOfFile.QuadPart > 0 ? (int64_t)info->EndOfFile.QuadPart : 0;
                        int64_t dk = info->AllocationSize.QuadPart > 0 ? (int64_t)info->AllocationSize.QuadPart : sz;
                        tot_b += sz;
                        tot_d += dk;
                        tot_f += 1;
                    }
                }
            }
            if (info->NextEntryOffset == 0) break;
            if (info->NextEntryOffset < hdr_min || info->NextEntryOffset > avail - off) { rc = 0; break; }
            off += (size_t)info->NextEntryOffset;
        }
        if (rc != 1) break;
    }
    CloseHandle(h);
    if (rc == 1 && du_mode) {
        *bytes_out = tot_b;
        *disk_out = tot_d;
        *files_out = tot_f;
    }
    return rc;
}
#endif

#if defined(__linux__) && defined(SYS_getdents64)
static uint8_t gs_os_read_dir_fast_fd_impl(int fd, gs_rref out) {
    char buf[32768];
    int ok = 1;
    for (;;) {
        long nr = syscall(SYS_getdents64, fd, buf, (size_t)sizeof buf);
        if (nr < 0) {
            if (errno == EINTR) continue;
            ok = 0;
            break;
        }
        if (nr == 0) break;
        for (long off = 0; off + 20 <= nr; ) {
            uint16_t reclen = 0;
            memcpy(&reclen, buf + off + 16, sizeof reclen);
            if (reclen < 20 || off + (long)reclen > nr) { ok = 0; break; }
            uint8_t d_type = (uint8_t)buf[off + 18];
            const char *w = buf + off + 19;
            size_t max_w = (size_t)(reclen - 19);
            size_t wl = strnlen(w, max_w);
            off += (long)reclen;
            if (wl == 0 || wl >= max_w) continue;
            if (w[0] == '.' && (wl == 1 || (wl == 2 && w[1] == '.'))) continue;
            char kind = 'o';
            if (d_type == DT_REG) kind = 'f';
            else if (d_type == DT_DIR) kind = 'd';
            else if (d_type == DT_LNK) kind = 'l';
            else if (d_type == DT_UNKNOWN) {
                struct stat st;
                if (fstatat(fd, w, &st, AT_SYMLINK_NOFOLLOW) == 0) {
                    if (S_ISREG(st.st_mode)) kind = 'f';
                    else if (S_ISDIR(st.st_mode)) kind = 'd';
                    else if (S_ISLNK(st.st_mode)) kind = 'l';
                }
            }
            gs_bld_append(out, &kind, 1);
            gs_bld_append(out, w, (int64_t)(wl + 1)); /* includes trailing NUL */
        }
        if (!ok) break;
    }
    return (uint8_t)ok;
}
#endif

/* Unsorted zero-alloc directory scan appending `<kind><name>\0` directly into `out`.
   `<kind>` is `'d'` (directory), `'f'` (regular file), `'l'` (symlink/reparse), or `'o'` (other).
   Uses raw Linux `getdents64` (32 KiB stack buf) and Windows `NtQueryDirectoryFile` (32 KiB stack buf,
   with automatic `FindFirstFileExW(FindExInfoBasic)` fallback on non-NTFS). */
GS_API uint8_t gs_os_read_dir_fast(sl_u8 path, gs_rref out) {
    gs_os_char p[GS_OS_PATH_MAX + 2];
    int n = gs_os_native(path, p);
    if (n <= 0) return 0;
#ifdef _WIN32
    int64_t db0 = 0, dd0 = 0, df0 = 0;
    int nt_rc = gs_os_win_nt_scan(p, 0, out, &db0, &dd0, &df0);
    if (nt_rc >= 0) return (uint8_t)nt_rc;
    WIN32_FIND_DATAW e;
    int empty_dir = 0;
    HANDLE h = gs_os_win_find_first(p, n, &e, &empty_dir);
    if (h == INVALID_HANDLE_VALUE) return (uint8_t)empty_dir;
    do {
        const wchar_t *w = e.cFileName;
        if (w[0] == '.' && (!w[1] || (w[1] == '.' && !w[2]))) continue;
        char rec[1028];
        DWORD attr = e.dwFileAttributes;
        rec[0] = (attr & FILE_ATTRIBUTE_REPARSE_POINT) ? 'l'
               : (attr & FILE_ATTRIBUTE_DIRECTORY)     ? 'd' : 'f';
        int k = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, -1, rec + 1,
                                    (int)(sizeof rec - 1), NULL, NULL);
        if (k > 1) gs_bld_append(out, rec, k + 1); /* includes kind byte + trailing NUL */
    } while (FindNextFileW(h, &e));
    int ok = GetLastError() == ERROR_NO_MORE_FILES;
    FindClose(h);
    return (uint8_t)(ok ? 1 : 0);
#elif defined(__linux__) && defined(SYS_getdents64)
    int fd = open(p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return 0;
    uint8_t ok = gs_os_read_dir_fast_fd_impl(fd, out);
    close(fd);
    return ok;
#else
    DIR *d = opendir(p);
    if (!d) return 0;
    int ok = 1;
    for (;;) {
        errno = 0;
        struct dirent *e = readdir(d);
        if (!e) { ok = errno == 0; break; }
        const char *w = e->d_name;
        if (w[0] == '.' && (!w[1] || (w[1] == '.' && !w[2]))) continue;
        char kind = 'o';
        int need_stat = 1;
        #ifdef DT_DIR
            if (e->d_type == DT_REG) { kind = 'f'; need_stat = 0; }
            else if (e->d_type == DT_DIR) { kind = 'd'; need_stat = 0; }
            else if (e->d_type == DT_LNK) { kind = 'l'; need_stat = 0; }
            else if (e->d_type != DT_UNKNOWN) { need_stat = 0; }
        #endif
        if (need_stat) {
            char full[GS_OS_PATH_MAX];
            int m = snprintf(full, sizeof full, "%s/%s", p, w);
            struct stat st;
            if (m > 0 && m < (int)sizeof full && lstat(full, &st) == 0) {
                if (S_ISREG(st.st_mode)) kind = 'f';
                else if (S_ISDIR(st.st_mode)) kind = 'd';
                else if (S_ISLNK(st.st_mode)) kind = 'l';
            }
        }
        size_t wl = strlen(w);
        gs_bld_append(out, &kind, 1);
        gs_bld_append(out, w, (int64_t)(wl + 1));
    }
    closedir(d);
    return (uint8_t)ok;
#endif
}

/* Single-directory disk-usage scan: appends child directory names (`name\0`) to `dirs_out`,
   accumulates non-hardlinked regular file bytes/disk-bytes/count, and appends exact 32-byte
   records (`u64 dev, u64 ino, i64 bytes, i64 disk`) to `hardlinks_out` for `st_nlink > 1`. */
#ifndef _WIN32
static void gs_os_du_account_reg(const struct stat *st, int64_t *tot_b, int64_t *tot_d,
                                 int64_t *tot_f, gs_rref hardlinks_out) {
    int64_t sz = st->st_size > 0 ? (int64_t)st->st_size : 0;
    int64_t dk = st->st_blocks > 0 ? (int64_t)st->st_blocks * 512 : 0;
    if (st->st_nlink > 1) {
        uint64_t rec[4];
        rec[0] = (uint64_t)st->st_dev;
        rec[1] = (uint64_t)st->st_ino;
        rec[2] = (uint64_t)sz;
        rec[3] = (uint64_t)dk;
        gs_bld_append(hardlinks_out, (const char *)rec, (int64_t)sizeof rec);
    } else {
        *tot_b += sz;
        *tot_d += dk;
        *tot_f += 1;
    }
}
#endif

#if defined(__linux__) && defined(SYS_getdents64)
static uint8_t gs_os_read_dir_du_fd_impl(int fd, gs_rref dirs_out, int64_t *bytes_out,
                                         int64_t *disk_out, int64_t *files_out, gs_rref hardlinks_out) {
    char buf[32768];
    int64_t tot_b = 0, tot_d = 0, tot_f = 0;
    struct stat dst;
    if (fstat(fd, &dst) == 0 && S_ISDIR(dst.st_mode) && dst.st_blocks > 0) {
        tot_d += (int64_t)dst.st_blocks * 512;
    }
    int ok = 1;
    for (;;) {
        long nr = syscall(SYS_getdents64, fd, buf, (size_t)sizeof buf);
        if (nr < 0) {
            if (errno == EINTR) continue;
            ok = 0;
            break;
        }
        if (nr == 0) break;
        for (long off = 0; off + 20 <= nr; ) {
            uint16_t reclen = 0;
            memcpy(&reclen, buf + off + 16, sizeof reclen);
            if (reclen < 20 || off + (long)reclen > nr) { ok = 0; break; }
            uint8_t d_type = (uint8_t)buf[off + 18];
            const char *w = buf + off + 19;
            size_t max_w = (size_t)(reclen - 19);
            size_t wl = strnlen(w, max_w);
            off += (long)reclen;
            if (wl == 0 || wl >= max_w) continue;
            if (w[0] == '.' && (wl == 1 || (wl == 2 && w[1] == '.'))) continue;
            if (d_type == DT_DIR) {
                gs_bld_append(dirs_out, w, (int64_t)(wl + 1));
                continue;
            }
            if (d_type != DT_REG && d_type != DT_UNKNOWN) continue;
            struct stat st;
            if (fstatat(fd, w, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
            if (S_ISDIR(st.st_mode)) {
                gs_bld_append(dirs_out, w, (int64_t)(wl + 1));
            } else if (S_ISREG(st.st_mode)) {
                gs_os_du_account_reg(&st, &tot_b, &tot_d, &tot_f, hardlinks_out);
            }
        }
        if (!ok) break;
    }
    *bytes_out = tot_b;
    *disk_out = tot_d;
    *files_out = tot_f;
    return (uint8_t)ok;
}
#endif

/* `53B-SEC-DPOP-DSSE` (CAP-02) + `54A-CAP-CONFINEMENT-STACK` (`EXP-OI1`):
   TOCTOU-free jailed file I/O for `cap::Fs` + Win32 DOS/8.3/magic-root/hardlink hardening.
   Linux: `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` with
   component-wise `openat(..., O_NOFOLLOW | O_CLOEXEC)` fallback on pre-5.6 kernels & POSIX.
   Windows: handle-chained `NtCreateFile(RootDirectory = cur_dir, FILE_OPEN_REPARSE_POINT)`
   + `GetFileType == FILE_TYPE_DISK` + `GetFileInformationByHandle` (`nNumberOfLinks > 1`
   rejected on write ONLY, keeping read open for Nix/Git hardlinked stores — 0 extra syscalls!). */
static int gs_os_is_win_dos_reserved(const uint8_t *s, int64_t n) {
    /* Strip trailing spaces/dots, stop at first dot, then strip trailing spaces before dot (`CON .txt`). */
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '.')) n--;
    int64_t base = n;
    for (int64_t i = 0; i < n; i++) {
        if (s[i] == '.') { base = i; break; }
    }
    while (base > 0 && s[base - 1] == ' ') base--;
    if (base < 3 || base > 7) return 0;
    uint8_t u[8];
    for (int64_t i = 0; i < base; i++) {
        uint8_t c = s[i];
        u[i] = (c >= 'a' && c <= 'z') ? (uint8_t)(c - 32) : c;
    }
    if (base == 3) {
        return (u[0] == 'C' && u[1] == 'O' && u[2] == 'N') ||
               (u[0] == 'P' && u[1] == 'R' && u[2] == 'N') ||
               (u[0] == 'A' && u[1] == 'U' && u[2] == 'X') ||
               (u[0] == 'N' && u[1] == 'U' && u[2] == 'L');
    }
    if (base == 4 && u[3] >= '1' && u[3] <= '9') {
        return (u[0] == 'C' && u[1] == 'O' && u[2] == 'M') ||
               (u[0] == 'L' && u[1] == 'P' && u[2] == 'T');
    }
    if (base == 6 && u[0] == 'C' && u[1] == 'O' && u[2] == 'N' && u[3] == 'I' && u[4] == 'N' && u[5] == '$') return 1;
    if (base == 7 && u[0] == 'C' && u[1] == 'O' && u[2] == 'N' && u[3] == 'O' && u[4] == 'U' && u[5] == 'T' && u[6] == '$') return 1;
    return 0;
}

#ifdef _WIN32
static int gs_os_is_win_short83(const uint8_t *s, int64_t n) {
    for (int64_t i = 1; i + 1 < n; i++) {
        if (s[i] == '~' && s[i + 1] >= '0' && s[i + 1] <= '9') {
            int64_t j = i + 1;
            while (j < n && s[j] >= '0' && s[j] <= '9') j++;
            if (j == n || s[j] == '.') return 1;
        }
    }
    return 0;
}
#endif

static int gs_os_ascii_ieq_prefix(const uint8_t *s, int64_t n, const char *pfx) {
    int64_t plen = 0;
    while (pfx[plen]) plen++;
    if (n < plen) return 0;
    for (int64_t i = 0; i < plen; i++) {
        uint8_t a = s[i], b = (uint8_t)pfx[i];
        if (a >= 'A' && a <= 'Z') a = (uint8_t)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (uint8_t)(b + 32);
        if (a != b) return 0;
    }
    return n == plen || s[plen] == '/' || s[plen] == '\\';
}

static int gs_os_cap_root_safe(sl_u8 root) {
    if (root.len <= 0 || root.len >= GS_OS_PATH_MAX) return 0;
    /* Block Windows extended/device/NT/UNC prefixes (`\\?\`, `\\.\`, `\??\`, `//`, `\\`). */
    if (root.len >= 2 && (root.data[0] == '\\' || root.data[0] == '/') &&
        (root.data[1] == '\\' || root.data[1] == '/' || root.data[1] == '?')) {
        return 0;
    }
    /* Reject NUL, duplicate separators (`//`/`\\`), and `.`/`..` segments (preventing `/./proc`, `/tmp/../proc`). */
    for (int64_t i = 0; i < root.len; i++) {
        uint8_t c = root.data[i];
        if (c == 0) return 0;
        if ((c == '/' || c == '\\') && i + 1 < root.len &&
            (root.data[i + 1] == '/' || root.data[i + 1] == '\\')) {
            return 0;
        }
    }
    int64_t pos = 0;
    while (pos < root.len) {
        if (root.data[pos] == '/' || root.data[pos] == '\\') { pos++; continue; }
        int64_t st = pos;
        while (pos < root.len && root.data[pos] != '/' && root.data[pos] != '\\') pos++;
        int64_t sl = pos - st;
        if ((sl == 1 && root.data[st] == '.') || (sl == 2 && root.data[st] == '.' && root.data[st + 1] == '.')) {
            /* Allow standalone `"."` root? No: require explicit non-dot path except `"."` itself if len == 1. */
            if (!(root.len == 1 && sl == 1)) return 0;
        }
    }
    /* Block macOS volfs / APFS data shadow root and POSIX virtual pseudo-roots. */
    if (gs_os_ascii_ieq_prefix(root.data, root.len, "/.vol") ||
        gs_os_ascii_ieq_prefix(root.data, root.len, "/system/volumes/data") ||
        gs_os_ascii_ieq_prefix(root.data, root.len, "/proc") ||
        gs_os_ascii_ieq_prefix(root.data, root.len, "/dev") ||
        gs_os_ascii_ieq_prefix(root.data, root.len, "/sys")) {
        return 0;
    }
    return 1;
}

static int gs_os_cap_rel_safe(sl_u8 rel) {
    if (rel.len <= 0 || rel.len >= GS_OS_PATH_MAX) return 0;
    if (rel.data[0] == '/' || rel.data[0] == '\\') return 0;
    if (rel.data[rel.len - 1] == '/' || rel.data[rel.len - 1] == '\\') return 0;
    int64_t pos = 0;
    while (pos < rel.len) {
        while (pos < rel.len && (rel.data[pos] == '/' || rel.data[pos] == '\\')) pos++;
        if (pos >= rel.len) break;
        int64_t st = pos;
        while (pos < rel.len && rel.data[pos] != '/' && rel.data[pos] != '\\') {
            uint8_t c = rel.data[pos];
            if (c == 0 || c == ':') return 0;
            pos++;
        }
        int64_t sl = pos - st;
        if (sl == 2 && rel.data[st] == '.' && rel.data[st + 1] == '.') return 0;
        if (gs_os_is_win_dos_reserved(rel.data + st, sl)) return 0;
#ifdef _WIN32
        if (!(sl == 1 && rel.data[st] == '.') &&
            (rel.data[st + sl - 1] == '.' || rel.data[st + sl - 1] == ' ')) {
            return 0;
        }
        if (gs_os_is_win_short83(rel.data + st, sl)) return 0;
#endif
    }
    return 1;
}

#ifndef _WIN32
#if defined(__linux__) && defined(SYS_openat2) && !defined(__TINYC__)
struct gs_os_open_how { uint64_t flags, mode, resolve; };
#define GS_RESOLVE_NO_MAGICLINKS 0x02ULL
#define GS_RESOLVE_NO_SYMLINKS   0x04ULL
#define GS_RESOLVE_BENEATH       0x08ULL
#endif

static int gs_os_open_jailed_posix(sl_u8 root, sl_u8 rel, int for_write) {
    if (!gs_os_cap_root_safe(root) || !gs_os_cap_rel_safe(rel)) return -1;
    for (int64_t i = 0; i < rel.len; i++) {
        if (rel.data[i] == '\\') return -1;
    }
    char croot[GS_OS_PATH_MAX + 2], crel[GS_OS_PATH_MAX + 2];
    if (gs_os_native(root, croot) <= 0 || gs_os_native(rel, crel) <= 0) return -1;
    int dirfd = open(croot, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) return -1;
    int fd = -1;
    int oflags = for_write ? (O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY)
                           : (O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
#if defined(__linux__) && defined(SYS_openat2) && !defined(__TINYC__)
    {
        struct gs_os_open_how how;
        how.flags = (uint64_t)oflags;
        how.mode = for_write ? 0666ULL : 0ULL;
        how.resolve = GS_RESOLVE_BENEATH | GS_RESOLVE_NO_SYMLINKS | GS_RESOLVE_NO_MAGICLINKS;
        fd = (int)syscall(SYS_openat2, dirfd, crel, &how, (size_t)sizeof(how));
        if (fd >= 0 || errno != ENOSYS) {
            close(dirfd);
            if (fd < 0) return -1;
            struct stat st;
            if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (for_write && st.st_nlink > 1)) {
                close(fd);
                return -1;
            }
            return fd;
        }
    }
#endif
    /* Fallback: component-by-component `openat(..., O_NOFOLLOW | O_CLOEXEC)`. */
    int cur = dirfd;
    const char *p = crel;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *e = p;
        while (*e && *e != '/') e++;
        size_t slen = (size_t)(e - p);
        const char *look = e;
        while (*look == '/') look++;
        int has_more = (*look != '\0');
        if (slen == 1 && p[0] == '.') { p = look; continue; }
        if (slen == 0 || slen >= GS_OS_PATH_MAX || (slen == 2 && p[0] == '.' && p[1] == '.')) {
            close(cur); return -1;
        }
        char seg[GS_OS_PATH_MAX + 2];
        gs_memcpy(seg, p, slen);
        seg[slen] = 0;
        if (has_more) {
            int nxt = openat(cur, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            close(cur);
            if (nxt < 0) return -1;
            cur = nxt;
            p = look;
        } else {
            fd = for_write ? openat(cur, seg, oflags, 0666) : openat(cur, seg, oflags);
            close(cur);
            if (fd < 0) return -1;
            struct stat st;
            if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (for_write && st.st_nlink > 1)) {
                close(fd);
                return -1;
            }
            return fd;
        }
    }
    close(cur);
    return -1;
}
#else
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    wchar_t *Buffer;
} gs_nt_ustr;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    gs_nt_ustr *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} gs_nt_obj_attr;

typedef LONG (WINAPI *gs_nt_create_file_fn)(
    HANDLE *FileHandle, ULONG DesiredAccess, gs_nt_obj_attr *ObjectAttributes,
    gs_nt_iosb *IoStatusBlock, LARGE_INTEGER *AllocationSize, ULONG FileAttributes,
    ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions,
    void *EaBuffer, ULONG EaLength);

static gs_nt_create_file_fn gs_os_get_nt_create_file(void) {
    static volatile LONG state = 0;
    static gs_nt_create_file_fn fn = NULL;
    if (InterlockedCompareExchange(&state, 0, 0) == 2) return fn;
    if (InterlockedCompareExchange(&state, 1, 0) == 0) {
        HMODULE nt = GetModuleHandleW(L"ntdll.dll");
        if (nt) fn = (gs_nt_create_file_fn)(void *)GetProcAddress(nt, "NtCreateFile");
        InterlockedExchange(&state, 2);
    } else {
        while (InterlockedCompareExchange(&state, 0, 0) != 2) Sleep(0);
    }
    return fn;
}

static HANDLE gs_os_open_jailed_win32(sl_u8 root, sl_u8 rel, int for_write) {
    if (!gs_os_cap_root_safe(root) || !gs_os_cap_rel_safe(rel)) return INVALID_HANDLE_VALUE;
    gs_nt_create_file_fn nt_create = gs_os_get_nt_create_file();
    if (!nt_create) return INVALID_HANDLE_VALUE;

    wchar_t wroot[GS_OS_PATH_MAX + 2];
    int rlen = gs_os_native(root, wroot);
    if (rlen <= 0) return INVALID_HANDLE_VALUE;
    /* Reject bare root slashes ("\\" / "/") or drive-relative ("C:") without path. */
    if ((rlen == 1 && (wroot[0] == L'\\' || wroot[0] == L'/')) ||
        (rlen == 2 && wroot[1] == L':')) {
        return INVALID_HANDLE_VALUE;
    }
    /* Strip trailing slashes except for drive roots like "C:\\". */
    while (rlen > 1 && (wroot[rlen - 1] == L'\\' || wroot[rlen - 1] == L'/')) {
        if (rlen == 3 && wroot[1] == L':') break;
        wroot[--rlen] = 0;
    }
    HANDLE cur = CreateFileW(wroot, FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                             OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (cur == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    BY_HANDLE_FILE_INFORMATION ri;
    if (!GetFileInformationByHandle(cur, &ri) ||
        !(ri.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (ri.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        CloseHandle(cur);
        return INVALID_HANDLE_VALUE;
    }

    wchar_t wrel[GS_OS_PATH_MAX + 2];
    int qlen = gs_os_native(rel, wrel);
    if (qlen <= 0) { CloseHandle(cur); return INVALID_HANDLE_VALUE; }
    int pos = 0;
    while (pos < qlen) {
        while (pos < qlen && (wrel[pos] == L'/' || wrel[pos] == L'\\')) pos++;
        if (pos >= qlen) break;
        int start = pos;
        while (pos < qlen && wrel[pos] != L'/' && wrel[pos] != L'\\') pos++;
        int slen = pos - start;
        int look = pos;
        while (look < qlen && (wrel[look] == L'/' || wrel[look] == L'\\')) look++;
        int has_more = (look < qlen);
        if (slen == 1 && wrel[start] == L'.') { pos = look; continue; }
        if (slen <= 0 || slen > 32000 ||
            (slen == 2 && wrel[start] == L'.' && wrel[start + 1] == L'.') ||
            wrel[start + slen - 1] == L'.' || wrel[start + slen - 1] == L' ') {
            CloseHandle(cur);
            return INVALID_HANDLE_VALUE;
        }
        gs_nt_ustr uname;
        uname.Length = (USHORT)(slen * (int)sizeof(wchar_t));
        uname.MaximumLength = uname.Length;
        uname.Buffer = wrel + start;
        gs_nt_obj_attr oa;
        oa.Length = (ULONG)sizeof(oa);
        oa.RootDirectory = cur;
        oa.ObjectName = &uname;
        oa.Attributes = 0x00000040UL; /* OBJ_CASE_INSENSITIVE */
        oa.SecurityDescriptor = NULL;
        oa.SecurityQualityOfService = NULL;
        gs_nt_iosb iosb;
        iosb.Status = 0;
        iosb.Information = 0;
        HANDLE nxt = INVALID_HANDLE_VALUE;
        if (has_more) {
            /* FILE_OPEN=1, FILE_DIRECTORY_FILE=0x01 | FILE_SYNCHRONOUS_IO_NONALERT=0x20 | FILE_OPEN_REPARSE_POINT=0x00200000 */
            LONG st = nt_create(&nxt, FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                1UL, 0x00200021UL, NULL, 0);
            CloseHandle(cur);
            if (st < 0 || nxt == INVALID_HANDLE_VALUE || nxt == NULL) return INVALID_HANDLE_VALUE;
            BY_HANDLE_FILE_INFORMATION di;
            if (!GetFileInformationByHandle(nxt, &di) ||
                !(di.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                (di.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                CloseHandle(nxt);
                return INVALID_HANDLE_VALUE;
            }
            cur = nxt;
            pos = look;
        } else {
            /* FILE_OPEN=1, FILE_OPEN_IF=3; FILE_NON_DIRECTORY_FILE=0x40 | FILE_SYNCHRONOUS_IO_NONALERT=0x20 | FILE_OPEN_REPARSE_POINT=0x00200000 */
            ULONG access = for_write ? (FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
                                     : (FILE_GENERIC_READ | FILE_READ_ATTRIBUTES | SYNCHRONIZE);
            ULONG disp = for_write ? 3UL : 1UL;
            LONG st = nt_create(&nxt, access, &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                disp, 0x00200060UL, NULL, 0);
            CloseHandle(cur);
            if (st < 0 || nxt == INVALID_HANDLE_VALUE || nxt == NULL) return INVALID_HANDLE_VALUE;
            BY_HANDLE_FILE_INFORMATION fi;
            if (GetFileType(nxt) != FILE_TYPE_DISK ||
                !GetFileInformationByHandle(nxt, &fi) ||
                (fi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) ||
                (for_write && fi.nNumberOfLinks > 1)) {
                CloseHandle(nxt);
                return INVALID_HANDLE_VALUE;
            }
            if (for_write) {
                LARGE_INTEGER zero;
                zero.QuadPart = 0;
                if (!SetFilePointerEx(nxt, zero, NULL, FILE_BEGIN) || !SetEndOfFile(nxt)) {
                    CloseHandle(nxt);
                    return INVALID_HANDLE_VALUE;
                }
            }
            return nxt;
        }
    }
    CloseHandle(cur);
    return INVALID_HANDLE_VALUE;
}
#endif

GS_API uint8_t gs_os_cap_read_file(sl_u8 root, sl_u8 rel, gs_rref out) {
#ifdef GS_HOSTED_JIT
    if (gs_jit_hooks.readfile) return 0;
#endif
#ifdef _WIN32
    HANDLE hf = gs_os_open_jailed_win32(root, rel, 0);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    int64_t old_len = out.hdr->len;
    uint8_t *old_top = out.stk->top;
    uint8_t buf[GS_OS_IO_BUF];
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(hf, buf, (DWORD)sizeof(buf), &got, NULL)) {
            CloseHandle(hf);
            out.hdr->len = old_len;
            out.stk->top = old_top;
            return 0;
        }
        if (got == 0) break;
        gs_bld_append(out, buf, (int64_t)got);
    }
    CloseHandle(hf);
    return 1;
#else
    int fd = gs_os_open_jailed_posix(root, rel, 0);
    if (fd < 0) return 0;
    int64_t old_len = out.hdr->len;
    uint8_t *old_top = out.stk->top;
    uint8_t buf[GS_OS_IO_BUF];
    for (;;) {
        ssize_t got = read(fd, buf, sizeof(buf));
        if (got < 0) {
            if (errno == EINTR) continue;
            close(fd);
            out.hdr->len = old_len;
            out.stk->top = old_top;
            return 0;
        }
        if (got == 0) break;
        gs_bld_append(out, buf, (int64_t)got);
    }
    close(fd);
    return 1;
#endif
}

GS_API uint8_t gs_os_cap_write_file(sl_u8 root, sl_u8 rel, sl_u8 data) {
#ifdef _WIN32
    HANDLE hf = gs_os_open_jailed_win32(root, rel, 1);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    int64_t off = 0, len = data.len < 0 ? 0 : data.len;
    int ok = 1;
    while (off < len) {
        DWORD chunk = (len - off > 0x40000000LL) ? 0x40000000U : (DWORD)(len - off);
        DWORD wrote = 0;
        if (!WriteFile(hf, data.data + off, chunk, &wrote, NULL) || wrote == 0) { ok = 0; break; }
        off += (int64_t)wrote;
    }
    if (!CloseHandle(hf)) ok = 0;
    return ok ? 1 : 0;
#else
    int fd = gs_os_open_jailed_posix(root, rel, 1);
    if (fd < 0) return 0;
    if (ftruncate(fd, 0) != 0) { close(fd); return 0; }
    int64_t off = 0, len = data.len < 0 ? 0 : data.len;
    int ok = 1;
    while (off < len) {
        ssize_t wrote = write(fd, data.data + off, (size_t)(len - off));
        if (wrote < 0) { if (errno == EINTR) continue; ok = 0; break; }
        if (wrote == 0) { ok = 0; break; }
        off += (int64_t)wrote;
    }
    if (close(fd) != 0) ok = 0;
    return ok ? 1 : 0;
#endif
}

/* `54A-CAP-CONFINEMENT-STACK` (`EXP-OI1` T6): Single-component entry kind lookup (`'d'`/`'f'`/`'l'`/`0`/`255`).
   Win32: `NtQueryDirectoryFile(ReturnSingleEntry=TRUE, FileName=&uname)` — O(log N) 1-syscall NTFS B-tree
   lookup using exact kernel `$UpCase` folding matching BOTH long `FileName` and 8.3 `ShortName[12]`. */
GS_API uint8_t gs_os_cap_entry_kind(sl_u8 dir, sl_u8 name) {
    if (dir.len <= 0 || name.len <= 0 || name.len >= GS_OS_PATH_MAX) return 255;
    if ((name.len == 1 && name.data[0] == '.') ||
        (name.len == 2 && name.data[0] == '.' && name.data[1] == '.')) return 255;
    for (int64_t i = 0; i < name.len; i++) {
        uint8_t c = name.data[i];
        if (c == 0 || c == '/' || c == '\\' || c == ':') return 255;
#ifdef _WIN32
        if (c == '*' || c == '?' || c == '<' || c == '>' || c == '"') return 255;
#endif
    }
#ifdef _WIN32
    wchar_t wdir[GS_OS_PATH_MAX + 2], wname[GS_OS_PATH_MAX + 2];
    int dlen = gs_os_native(dir, wdir);
    int nlen = gs_os_native(name, wname);
    if (dlen <= 0 || nlen <= 0 || nlen > 32766) return 255;
    gs_nt_qdf_fn qdf = gs_os_get_nt_qdf();
    if (!qdf) return 255;
    HANDLE h = CreateFileW(wdir, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return 255;
    BY_HANDLE_FILE_INFORMATION dfi;
    if (!GetFileInformationByHandle(h, &dfi) ||
        !(dfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (dfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        CloseHandle(h);
        return 255;
    }
    gs_nt_ustr uname;
    uname.Length = (USHORT)(nlen * (int)sizeof(wchar_t));
    uname.MaximumLength = uname.Length;
    uname.Buffer = wname;
    uint64_t buf_q[128]; /* 1 KiB: fits single FileIdBothDirectoryInformation entry (max ~624 B). */
    gs_nt_iosb iosb;
    iosb.Status = 0;
    iosb.Information = 0;
    LONG st = qdf(h, NULL, NULL, NULL, &iosb, buf_q, (ULONG)sizeof(buf_q),
                  37u /* FileIdBothDirectoryInformation */, TRUE, &uname, TRUE);
    CloseHandle(h);
    if (st == (LONG)0xC000000FL || st == (LONG)0x80000006L) return 0; /* NO_SUCH_FILE / NO_MORE_FILES */
    if (st < 0 || (size_t)iosb.Information < offsetof(gs_file_id_both_dir_info, FileName)) return 255;
    const gs_file_id_both_dir_info *info = (const gs_file_id_both_dir_info *)buf_q;
    DWORD attr = info->FileAttributes;
    return (attr & FILE_ATTRIBUTE_REPARSE_POINT) ? (uint8_t)'l'
         : (attr & FILE_ATTRIBUTE_DIRECTORY)     ? (uint8_t)'d' : (uint8_t)'f';
#else
    char cdir[GS_OS_PATH_MAX + 2], cname[GS_OS_PATH_MAX + 2];
    if (gs_os_native(dir, cdir) <= 0 || gs_os_native(name, cname) <= 0) return 255;
    int dfd = open(cdir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return 255;
    struct stat st;
    int rc = fstatat(dfd, cname, &st, AT_SYMLINK_NOFOLLOW);
    int err = errno;
    close(dfd);
    if (rc != 0) return (err == ENOENT) ? 0 : 255;
    if (S_ISLNK(st.st_mode)) return (uint8_t)'l';
    if (S_ISDIR(st.st_mode)) return (uint8_t)'d';
    if (S_ISREG(st.st_mode)) return (uint8_t)'f';
    return (uint8_t)'o';
#endif
}

/* `54A-CAP-CONFINEMENT-STACK`: 0%-tax kernel process confinement lowering `cap::ConfinementProfile`
   into Linux Landlock v1..v4 (FS + v4 Net) and `!allow_extern`/`!allow_thread` `seccomp-bpf`.
   Status bits: 1=NO_NEW_PRIVS, 2=LANDLOCK_FS, 4=LANDLOCK_NET, 8=SECCOMP_NO_EXEC, 16=UNSUPPORTED. */
GS_API uint64_t gs_os_confine_process(sl_u8 fs_root, uint8_t allow_write, uint8_t allow_io,
                                      uint8_t allow_extern, uint8_t allow_thread) {
#if defined(__linux__) && !defined(__TINYC__)
    uint64_t mask = 0;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return 16ULL;
    mask |= 1ULL;

    /* 1. Linux Landlock (ABI v1..v4 via direct syscall numbers: 444/445/446 on x86_64 & aarch64).
       Only install when FS is jailed (`fs_root.len > 0`) or unjailed I/O is disallowed (`!allow_io`). */
#if defined(__x86_64__) || defined(__aarch64__)
    if (!allow_io || fs_root.len > 0) {
        struct gs_ll_ruleset_attr {
            uint64_t handled_access_fs;
            uint64_t handled_access_net;
        };
        struct gs_ll_path_beneath {
            uint64_t allowed_access;
            int32_t  parent_fd;
        } __attribute__((packed));
        const long nr_create   = 444L;
        const long nr_add_rule = 445L;
        const long nr_restrict = 446L;
        long abi = syscall(nr_create, (void *)NULL, (size_t)0, 1U /* LANDLOCK_CREATE_RULESET_VERSION */);
        if (abi >= 1) {
            /* ABI v1 baseline FS rights (bits 0..12 = 0x1FFF), v2 adds REFER (bit 13), v3 adds TRUNCATE (bit 14). */
            uint64_t fs_ro = (1ULL << 2) | (1ULL << 3); /* READ_FILE | READ_DIR */
            uint64_t fs_all = 0x1FFFULL;
            if (abi >= 2) fs_all |= (1ULL << 13);
            if (abi >= 3) fs_all |= (1ULL << 14);
            /* RW inside jail: regular files/dirs only (no EXECUTE/MAKE_CHAR/SOCK/FIFO/BLOCK/SYM). */
            uint64_t fs_rw = fs_all & ~((1ULL << 0) | (1ULL << 6) | (1ULL << 9) | (1ULL << 10) | (1ULL << 11) | (1ULL << 12));
            struct gs_ll_ruleset_attr rattr;
            memset(&rattr, 0, sizeof(rattr));
            rattr.handled_access_fs = fs_all;
            size_t attr_sz = sizeof(uint64_t);
            int want_net_block = (abi >= 4 && !allow_io);
            if (want_net_block) {
                rattr.handled_access_net = (1ULL << 0) | (1ULL << 1); /* BIND_TCP | CONNECT_TCP */
                attr_sz = sizeof(rattr);
            }
            int rs_fd = (int)syscall(nr_create, &rattr, attr_sz, 0U);
            if (rs_fd >= 0) {
                int rules_ok = 1;
                if (fs_root.len > 0) {
                    char croot[GS_OS_PATH_MAX + 2];
                    if (gs_os_cap_root_safe(fs_root) && gs_os_native(fs_root, croot) > 0) {
#ifdef O_PATH
                        int pfd = open(croot, O_PATH | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
#else
                        int pfd = open(croot, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
#endif
                        if (pfd >= 0) {
                            struct gs_ll_path_beneath pb;
                            pb.allowed_access = allow_write ? fs_rw : fs_ro;
                            pb.parent_fd = pfd;
                            if (syscall(nr_add_rule, rs_fd, 1U /* PATH_BENEATH */, &pb, 0U) != 0)
                                rules_ok = 0;
                            close(pfd);
                        } else {
                            rules_ok = 0;
                        }
                    } else {
                        rules_ok = 0;
                    }
                }
                if (rules_ok && syscall(nr_restrict, rs_fd, 0U) == 0) {
                    mask |= 2ULL;
                    if (want_net_block) mask |= 4ULL;
                }
                close(rs_fd);
            }
        }
    }
#endif

    /* 2. Linux `seccomp-bpf` (`!allow_extern` blocks execve/ptrace/bpf/kexec/mount; `!allow_thread` blocks clone/fork/vfork/clone3). */
#if defined(GS_HAS_LINUX_SECCOMP) && (defined(__x86_64__) || defined(__aarch64__))
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS SECCOMP_RET_KILL
#endif
    if (!allow_extern || !allow_thread) {
#if defined(__x86_64__)
        const uint32_t expected_arch = AUDIT_ARCH_X86_64;
        const uint32_t deny_base[] = {
            59u,  /* execve */
            322u, /* execveat */
            101u, /* ptrace */
            311u, /* process_vm_writev */
            321u, /* bpf */
            246u, /* kexec_load */
            320u, /* kexec_file_load */
            175u, /* init_module */
            313u, /* finit_module */
            165u, /* mount */
            166u, /* umount2 */
            155u, /* pivot_root */
            161u  /* chroot */
        };
        const uint32_t deny_thr[] = { 56u /* clone */, 57u /* fork */, 58u /* vfork */, 435u /* clone3 */ };
#else
        const uint32_t expected_arch = AUDIT_ARCH_AARCH64;
        const uint32_t deny_base[] = {
            221u, /* execve */
            281u, /* execveat */
            117u, /* ptrace */
            271u, /* process_vm_writev */
            280u, /* bpf */
            104u, /* kexec_load */
            294u, /* kexec_file_load */
            105u, /* init_module */
            273u, /* finit_module */
            40u,  /* mount */
            39u,  /* umount2 */
            41u,  /* pivot_root */
            51u   /* chroot */
        };
        const uint32_t deny_thr[] = { 220u /* clone */, 435u /* clone3 */ };
#endif
        struct sock_filter flt[64];
        size_t n = 0;
        /* Load & verify arch (fail-closed KILL on wrong ABI). */
        flt[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, arch));
        flt[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, expected_arch, 1, 0);
        flt[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
        /* Load syscall nr. */
        flt[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr));
#if defined(__x86_64__)
        /* Reject x32 ABI syscalls (`nr & __X32_SYSCALL_BIT` >= 0x40000000) fail-closed. */
        flt[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000u, 0, 1);
        flt[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
#endif
        size_t n_base = allow_extern ? 0u : (sizeof(deny_base) / sizeof(deny_base[0]));
        size_t n_thr  = allow_thread ? 0u : (sizeof(deny_thr) / sizeof(deny_thr[0]));
        size_t total_deny = n_base + n_thr;
        for (size_t i = 0; i < n_base; i++) {
            uint8_t jt = (uint8_t)(total_deny - i); /* jump to EPERM */
            flt[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, deny_base[i], jt, 0);
        }
        for (size_t i = 0; i < n_thr; i++) {
            uint8_t jt = (uint8_t)(n_thr - i); /* jump to EPERM */
            flt[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, deny_thr[i], jt, 0);
        }
        flt[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
        flt[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
        struct sock_fprog prog;
        prog.len = (unsigned short)n;
        prog.filter = flt;
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0) {
            mask |= 8ULL;
        }
    }
#else
    (void)allow_extern; (void)allow_thread;
#endif
    return mask;
#else
    (void)fs_root; (void)allow_write; (void)allow_io; (void)allow_extern; (void)allow_thread;
    return 16ULL;
#endif
}

/* Linux `openat` FD-chaining directory helpers (returns -1 / 0 on non-Linux so callers fall back
   cleanly to path-based `read_dir_fast` / `read_dir_du`). */
GS_API int64_t gs_os_dir_open(sl_u8 path) {
#if defined(__linux__) && defined(SYS_getdents64)
    gs_os_char p[GS_OS_PATH_MAX + 2];
    int n = gs_os_native(path, p);
    if (n <= 0) return -1;
    int fd = open(p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    return fd >= 0 ? (int64_t)fd : -1;
#else
    (void)path;
    return -1;
#endif
}

GS_API int64_t gs_os_dir_openat(int64_t parent_fd, sl_u8 name) {
#if defined(__linux__) && defined(SYS_getdents64)
    if (parent_fd < 0 || parent_fd > INT_MAX) return -1;
    gs_os_char cname[GS_OS_PATH_MAX + 2];
    int n = gs_os_native(name, cname);
    if (n <= 0) return -1;
    int fd = openat((int)parent_fd, cname, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    return fd >= 0 ? (int64_t)fd : -1;
#else
    (void)parent_fd;
    (void)name;
    return -1;
#endif
}

GS_API void gs_os_dir_close(int64_t fd) {
#if defined(__linux__) && defined(SYS_getdents64)
    if (fd >= 0 && fd <= INT_MAX) close((int)fd);
#else
    (void)fd;
#endif
}

GS_API uint8_t gs_os_read_dir_fast_fd(int64_t fd, gs_rref out) {
#if defined(__linux__) && defined(SYS_getdents64)
    if (fd < 0 || fd > INT_MAX) return 0;
    (void)lseek((int)fd, 0, SEEK_SET);
    return gs_os_read_dir_fast_fd_impl((int)fd, out);
#else
    (void)fd;
    (void)out;
    return 0;
#endif
}

GS_API uint8_t gs_os_read_file_at(int64_t parent_fd, sl_u8 name, gs_rref out) {
#ifdef GS_HOSTED_JIT
    if (gs_jit_hooks.readfile) return 0;
#endif
#if defined(__linux__) && defined(SYS_getdents64)
    if (parent_fd < 0 || parent_fd > INT_MAX) return 0;
    gs_os_char cname[GS_OS_PATH_MAX + 2];
    int n = gs_os_native(name, cname);
    if (n <= 0) return 0;
    int fd = openat((int)parent_fd, cname, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return 0;
    int64_t old_len = out.hdr->len;
    uint8_t *old_top = out.stk->top;
    int err = 0;
    struct stat st;
    int64_t fsz = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) ? (int64_t)st.st_size : 0;
    int done_eof = 0;
    if (fsz > 0) {
        gs_region *region = NULL;
        for (long i = 0; i < gs_nregions; i++) {
            if (gs_regions[i].stack == out.stk) { region = &gs_regions[i]; break; }
        }
        if (region) {
            uintptr_t used = (uintptr_t)out.stk->top - (uintptr_t)region->base;
            if (used <= region->usable && (uint64_t)fsz + 1u <= region->usable - used) {
                int64_t want_tot = fsz + 1;
                int64_t got = 0;
                while (got < want_tot) {
                    int64_t rem = want_tot - got;
                    size_t chunk = rem > (1 << 20) ? (size_t)(1u << 20) : (size_t)rem;
                    ssize_t r;
                    do { r = read(fd, out.stk->top, chunk); } while (r < 0 && errno == EINTR);
                    if (r < 0) { err = 1; break; }
                    if (r == 0) { done_eof = 1; break; }
                    out.stk->top += r;
                    out.hdr->len += (int64_t)r;
                    got += (int64_t)r;
                    // shortcut: regular local-FS short read at exact fstat size indicates EOF in 1 syscall
                    // (concurrently growing NFS/FUSE files would require a second read returning 0).
                    if ((size_t)r < chunk && got == fsz) { done_eof = 1; break; }
                }
            }
        }
    }
    if (!err && !done_eof) {
        uint8_t buf[16384];
        for (;;) {
            ssize_t r;
            do { r = read(fd, buf, sizeof buf); } while (r < 0 && errno == EINTR);
            if (r < 0) { err = 1; break; }
            if (r == 0) break;
            gs_bld_append(out, buf, (int64_t)r);
        }
    }
    close(fd);
    if (err) {
        out.hdr->len = old_len;
        out.stk->top = old_top;
        return 0;
    }
    return 1;
#else
    (void)parent_fd;
    (void)name;
    (void)out;
    return 0;
#endif
}

GS_API uint8_t gs_os_read_dir_du_fd(int64_t fd, gs_rref dirs_out, int64_t *bytes_out,
                                    int64_t *disk_out, int64_t *files_out, gs_rref hardlinks_out) {
    *bytes_out = 0;
    *disk_out = 0;
    *files_out = 0;
#if defined(__linux__) && defined(SYS_getdents64)
    if (fd < 0 || fd > INT_MAX) return 0;
    (void)lseek((int)fd, 0, SEEK_SET);
    return gs_os_read_dir_du_fd_impl((int)fd, dirs_out, bytes_out, disk_out, files_out, hardlinks_out);
#else
    (void)fd; (void)dirs_out; (void)hardlinks_out;
    return 0;
#endif
}

GS_API uint8_t gs_os_read_dir_du(sl_u8 path, gs_rref dirs_out, int64_t *bytes_out,
                                 int64_t *disk_out, int64_t *files_out, gs_rref hardlinks_out) {
    *bytes_out = 0;
    *disk_out = 0;
    *files_out = 0;
    gs_os_char p[GS_OS_PATH_MAX + 2];
    int n = gs_os_native(path, p);
    if (n <= 0) return 0;
#ifdef _WIN32
    (void)hardlinks_out;
    int nt_rc = gs_os_win_nt_scan(p, 1, dirs_out, bytes_out, disk_out, files_out);
    if (nt_rc >= 0) return (uint8_t)nt_rc;
    WIN32_FIND_DATAW e;
    int empty_dir = 0;
    HANDLE h = gs_os_win_find_first(p, n, &e, &empty_dir);
    if (h == INVALID_HANDLE_VALUE) return (uint8_t)empty_dir;
    int64_t tot_b = 0, tot_d = 0, tot_f = 0;
    do {
        const wchar_t *w = e.cFileName;
        if (w[0] == '.' && (!w[1] || (w[1] == '.' && !w[2]))) continue;
        DWORD attr = e.dwFileAttributes;
        if (attr & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (attr & FILE_ATTRIBUTE_DIRECTORY) {
            char name[1028];
            int k = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, -1, name,
                                        (int)sizeof name, NULL, NULL);
            if (k > 1) gs_bld_append(dirs_out, name, k); /* includes NUL */
        } else {
            uint64_t usz = ((uint64_t)e.nFileSizeHigh << 32) | (uint64_t)e.nFileSizeLow;
            uint64_t udk = (usz > UINT64_MAX - 4095) ? usz : ((usz + 4095) & ~(uint64_t)4095);
            tot_b += (int64_t)usz;
            tot_d += (int64_t)udk;
            tot_f += 1;
        }
    } while (FindNextFileW(h, &e));
    int ok = GetLastError() == ERROR_NO_MORE_FILES;
    FindClose(h);
    *bytes_out = tot_b;
    *disk_out = tot_d;
    *files_out = tot_f;
    return (uint8_t)(ok ? 1 : 0);
#elif defined(__linux__) && defined(SYS_getdents64)
    int fd = open(p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return 0;
    uint8_t ok = gs_os_read_dir_du_fd_impl(fd, dirs_out, bytes_out, disk_out, files_out, hardlinks_out);
    close(fd);
    return ok;
#else
    DIR *d = opendir(p);
    if (!d) return 0;
    int64_t tot_b = 0, tot_d = 0, tot_f = 0;
    struct stat dst;
    if (lstat(p, &dst) == 0 && S_ISDIR(dst.st_mode) && dst.st_blocks > 0) {
        tot_d += (int64_t)dst.st_blocks * 512;
    }
    int ok = 1;
    for (;;) {
        errno = 0;
        struct dirent *e = readdir(d);
        if (!e) { ok = errno == 0; break; }
        const char *w = e->d_name;
        if (w[0] == '.' && (!w[1] || (w[1] == '.' && !w[2]))) continue;
        char full[GS_OS_PATH_MAX];
        int m = snprintf(full, sizeof full, "%s/%s", p, w);
        struct stat st;
        if (m <= 0 || m >= (int)sizeof full || lstat(full, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            gs_bld_append(dirs_out, w, (int64_t)(strlen(w) + 1));
        } else if (S_ISREG(st.st_mode)) {
            gs_os_du_account_reg(&st, &tot_b, &tot_d, &tot_f, hardlinks_out);
        }
    }
    closedir(d);
    *bytes_out = tot_b;
    *disk_out = tot_d;
    *files_out = tot_f;
    return (uint8_t)ok;
#endif
}

GS_API uint8_t gs_os_temp_dir(gs_rref out) {
#ifdef _WIN32
    wchar_t buf[GS_OS_PATH_MAX];
    DWORD n = GetTempPathW(GS_OS_PATH_MAX, buf);
    if (n == 0 || n >= GS_OS_PATH_MAX) return 0;
    while (n > 1 && (buf[n - 1] == L'\\' || buf[n - 1] == L'/') && !(n == 3 && buf[1] == L':')) n--;
    return (uint8_t)gs_os_append_wide(out, buf, (int)n);
#else
    const char *t = getenv("TMPDIR");
    if (!t || !*t) t = "/tmp";
    size_t n = strlen(t);
    while (n > 1 && t[n - 1] == '/') n--;
    gs_bld_append(out, t, (int64_t)n);
    return 1;
#endif
}

GS_API uint8_t gs_os_cwd(gs_rref out) {
#ifdef _WIN32
    wchar_t buf[GS_OS_PATH_MAX];
    DWORD n = GetCurrentDirectoryW(GS_OS_PATH_MAX, buf);
    if (n == 0 || n >= GS_OS_PATH_MAX) return 0;
    return (uint8_t)gs_os_append_wide(out, buf, (int)n);
#else
    char buf[GS_OS_PATH_MAX];
    if (!getcwd(buf, sizeof buf)) return 0;
    gs_bld_append(out, buf, (int64_t)strlen(buf));
    return 1;
#endif
}

#ifdef _WIN32
/* Appends one UTF-8 argument quoted per CommandLineToArgvW rules. Returns 1 on success, 0 on OOM. */
static int gs_win_append_arg(wchar_t **buf, size_t *len, size_t *cap, const char *arg, size_t alen) {
    int wn = alen ? MultiByteToWideChar(CP_UTF8, 0, arg, (int)alen, NULL, 0) : 0;
    wchar_t *w = NULL;
    if (wn > 0) {
        w = (wchar_t *)malloc((size_t)wn * sizeof(wchar_t));
        if (!w) return 0;
        MultiByteToWideChar(CP_UTF8, 0, arg, (int)alen, w, wn);
    }
    int needq = (wn == 0);
    for (int i = 0; i < wn; i++)
        if (w[i] == L' ' || w[i] == L'\t' || w[i] == L'\n' || w[i] == L'\v' || w[i] == L'"') { needq = 1; break; }
    size_t worst = *len + (size_t)wn * 2 + 8;
    if (worst > *cap) {
        size_t nc = *cap ? *cap * 2 : 256;
        while (nc < worst) nc *= 2;
        wchar_t *nb = (wchar_t *)realloc(*buf, nc * sizeof(wchar_t));
        if (!nb) { free(w); return 0; }
        *buf = nb;
        *cap = nc;
    }
    if (*len > 0) (*buf)[(*len)++] = L' ';
    if (needq) (*buf)[(*len)++] = L'"';
    for (int i = 0; i < wn; ) {
        int bs = 0;
        while (i < wn && w[i] == L'\\') { bs++; i++; }
        if (i == wn) {
            int emit = needq ? bs * 2 : bs;
            while (emit-- > 0) (*buf)[(*len)++] = L'\\';
        } else if (w[i] == L'"') {
            int emit = bs * 2 + 1;
            while (emit-- > 0) (*buf)[(*len)++] = L'\\';
            (*buf)[(*len)++] = L'"';
            i++;
        } else {
            while (bs-- > 0) (*buf)[(*len)++] = L'\\';
            (*buf)[(*len)++] = w[i++];
        }
    }
    if (needq) (*buf)[(*len)++] = L'"';
    (*buf)[*len] = 0;
    free(w);
    return 1;
}

static wchar_t *gs_win_build_env(sl_u8 env_nul) {
    if (env_nul.len <= 0) return NULL;
    /* Collect override keys (KEY=VAL), then merge with parent environment block. */
    size_t cap = 4096, len = 0;
    wchar_t *out = (wchar_t *)malloc(cap * sizeof(wchar_t));
    if (!out) return NULL;
    /* Parse parent entries, skipping keys overridden by env_nul. */
    LPWCH parent = GetEnvironmentStringsW();
    for (const wchar_t *p = parent; p && *p; ) {
        size_t elen = wcslen(p);
        const wchar_t *eq = wcschr(p, L'=');
        int overridden = 0;
        if (eq && eq > p) {
            size_t klen = (size_t)(eq - p);
            for (int64_t off = 0; off < env_nul.len; ) {
                const char *s = (const char *)env_nul.data + off;
                int64_t end = off;
                while (end < env_nul.len && env_nul.data[end] != 0) end++;
                int64_t slen = end - off;
                off = end + 1;
                const char *seq = (const char *)memchr(s, '=', (size_t)slen);
                if (!seq) continue;
                int wk = MultiByteToWideChar(CP_UTF8, 0, s, (int)(seq - s), NULL, 0);
                if (wk == (int)klen) {
                    wchar_t kb[256];
                    wchar_t *kp = wk < 256 ? kb : (wchar_t *)malloc((size_t)wk * sizeof(wchar_t));
                    if (!kp) {
                        if (parent) FreeEnvironmentStringsW(parent);
                        free(out);
                        return NULL;
                    }
                    MultiByteToWideChar(CP_UTF8, 0, s, (int)(seq - s), kp, wk);
                    if (_wcsnicmp(p, kp, klen) == 0) overridden = 1;
                    if (kp != kb) free(kp);
                    if (overridden) break;
                }
            }
        }
        if (!overridden) {
            while (len + elen + 4 > cap) {
                size_t nc = cap * 2;
                wchar_t *no = (wchar_t *)realloc(out, nc * sizeof(wchar_t));
                if (!no) {
                    if (parent) FreeEnvironmentStringsW(parent);
                    free(out);
                    return NULL;
                }
                out = no; cap = nc;
            }
            memcpy(out + len, p, (elen + 1) * sizeof(wchar_t));
            len += elen + 1;
        }
        p += elen + 1;
    }
    if (parent) FreeEnvironmentStringsW(parent);
    for (int64_t off = 0; off < env_nul.len; ) {
        const char *s = (const char *)env_nul.data + off;
        int64_t end = off;
        while (end < env_nul.len && env_nul.data[end] != 0) end++;
        int64_t slen = end - off;
        off = end + 1;
        if (slen <= 0) continue;
        const char *eq = (const char *)memchr(s, '=', (size_t)slen);
        if (!eq || eq == s) continue;
        int wn = MultiByteToWideChar(CP_UTF8, 0, s, (int)slen, NULL, 0);
        if (wn <= 0) continue;
        while (len + (size_t)wn + 4 > cap) {
            size_t nc = cap * 2;
            wchar_t *no = (wchar_t *)realloc(out, nc * sizeof(wchar_t));
            if (!no) { free(out); return NULL; }
            out = no; cap = nc;
        }
        MultiByteToWideChar(CP_UTF8, 0, s, (int)slen, out + len, wn);
        len += (size_t)wn;
        out[len++] = 0;
    }
    out[len++] = 0;
    return out;
}
#endif

/* Spawns a child process from NUL-separated `argv_nul`, optional `cwd`,
   optional NUL-separated `KEY=VAL` `env_nul`, optional `timeout_ms` (> 0).
   Appends captured stdout/stderr into `out_stdout`/`out_stderr`.
   Returns child exit code (>= 0), -1 on spawn error, -2 on timeout. */
#if !defined(_WIN32) && !defined(__wasi__) && !defined(__wasm__)
extern char **environ;
static char **gs_posix_build_envp(sl_u8 env_nul, char **owned_buf_out);
#endif
#ifdef _WIN32
typedef struct {
    HANDLE         in_w;
    const uint8_t *data;
    int64_t        len;
    volatile LONG  stop;
} gs_win_stdin_arg;

static DWORD WINAPI gs_win_stdin_feeder(LPVOID p) {
    gs_win_stdin_arg *a = (gs_win_stdin_arg *)p;
    int64_t off = 0;
    while (off < a->len && InterlockedCompareExchange(&a->stop, 0, 0) == 0) {
        int64_t rem = a->len - off;
        DWORD chunk = rem > 65536 ? 65536u : (DWORD)rem;
        DWORD wrn = 0;
        if (!WriteFile(a->in_w, a->data + off, chunk, &wrn, NULL) || wrn == 0) break;
        off += (int64_t)wrn;
    }
    CloseHandle(a->in_w);
    return 0;
}
#endif

static void gs_os_ignore_sigpipe_once(void) {
#if !defined(_WIN32) && !defined(__wasi__) && !defined(__wasm__) && !defined(GS_HOSTED_LIB)
    static volatile int gs_sp_state = 0; /* 0=init, 1=installing, 2=done */
    if (gs_sp_state == 2) return;
#if defined(__GNUC__) || defined(__clang__)
    if (__sync_bool_compare_and_swap(&gs_sp_state, 0, 1)) {
        signal(SIGPIPE, SIG_IGN);
        __sync_synchronize();
        gs_sp_state = 2;
    } else {
        while (gs_sp_state != 2) { __sync_synchronize(); }
    }
#else
    signal(SIGPIPE, SIG_IGN);
    gs_sp_state = 2;
#endif
#endif
}

static int gs_os_is_epipe_err(void) {
#if defined(_WIN32)
    DWORD e = GetLastError();
#ifdef EPIPE
    return (e == ERROR_BROKEN_PIPE || e == ERROR_NO_DATA || errno == EPIPE);
#else
    return (e == ERROR_BROKEN_PIPE || e == ERROR_NO_DATA);
#endif
#elif !defined(__wasi__) && !defined(__wasm__)
    return (errno == EPIPE);
#else
    return 0;
#endif
}

static int64_t gs_os_exec_core(sl_u8 argv_nul, sl_u8 cwd, sl_u8 env_nul, sl_u8 stdin_buf,
                               int has_stdin, int64_t timeout_ms,
                               gs_rref out_stdout, gs_rref out_stderr) {
    if (argv_nul.len <= 0) return -1;
#ifdef _WIN32
    wchar_t *cmd = NULL;
    size_t clen = 0, ccap = 0;
    for (int64_t off = 0; off < argv_nul.len; ) {
        int64_t end = off;
        while (end < argv_nul.len && argv_nul.data[end] != 0) end++;
        if (!gs_win_append_arg(&cmd, &clen, &ccap, (const char *)argv_nul.data + off, (size_t)(end - off))) {
            free(cmd); return -1;
        }
        off = end + 1;
    }
    if (!cmd || clen == 0) { free(cmd); return -1; }
    wchar_t wcwd[GS_OS_PATH_MAX];
    const wchar_t *cwdp = NULL;
    if (cwd.len > 0) {
        if (gs_os_native(cwd, wcwd) < 0) { free(cmd); return -1; }
        cwdp = wcwd;
    }
    SECURITY_ATTRIBUTES sa = { sizeof(SECURITY_ATTRIBUTES), NULL, TRUE };
    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL, err_r = NULL, err_w = NULL;
    if (!CreatePipe(&out_r, &out_w, &sa, 0) || !CreatePipe(&err_r, &err_w, &sa, 0) ||
        (has_stdin && !CreatePipe(&in_r, &in_w, &sa, 0))) {
        if (in_r) CloseHandle(in_r); if (in_w) CloseHandle(in_w);
        if (out_r) CloseHandle(out_r); if (out_w) CloseHandle(out_w);
        if (err_r) CloseHandle(err_r); if (err_w) CloseHandle(err_w);
        free(cmd);
        return -1;
    }
    if (in_w) SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = has_stdin ? in_r : GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = out_w;
    si.hStdError = err_w;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    wchar_t *envblk = gs_win_build_env(env_nul);
    if (env_nul.len > 0 && !envblk) {
        free(cmd);
        if (in_r) CloseHandle(in_r); if (in_w) CloseHandle(in_w);
        CloseHandle(out_r); CloseHandle(out_w);
        CloseHandle(err_r); CloseHandle(err_w);
        return -1;
    }
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE,
                             envblk ? CREATE_UNICODE_ENVIRONMENT : 0,
                             envblk, cwdp, &si, &pi);
    free(envblk);
    free(cmd);
    if (in_r) CloseHandle(in_r);
    CloseHandle(out_w);
    CloseHandle(err_w);
    if (!ok) {
        if (in_w) CloseHandle(in_w);
        CloseHandle(out_r);
        CloseHandle(err_r);
        return -1;
    }
    CloseHandle(pi.hThread);
    uint64_t deadline = timeout_ms > 0 ? gs_win_tick64() + (uint64_t)timeout_ms : 0;
    int timed_out = 0;
    HANDLE hFeed = NULL;
    gs_win_stdin_arg feed_arg;
    if (in_w) {
        if (stdin_buf.len > 0 && stdin_buf.data) {
            feed_arg.in_w = in_w;
            feed_arg.data = stdin_buf.data;
            feed_arg.len = stdin_buf.len;
            feed_arg.stop = 0;
            hFeed = CreateThread(NULL, 0, gs_win_stdin_feeder, &feed_arg, 0, NULL);
            if (!hFeed) { CloseHandle(in_w); }
            in_w = NULL;
        } else {
            CloseHandle(in_w);
            in_w = NULL;
        }
    }
    uint8_t buf[8192];
    for (;;) {
        int any = 0;
        DWORD avail = 0, got = 0;
        if (PeekNamedPipe(out_r, NULL, 0, NULL, &avail, NULL) && avail > 0) {
            if (ReadFile(out_r, buf, sizeof buf, &got, NULL) && got > 0) {
                gs_bld_append(out_stdout, buf, (int64_t)got);
                any = 1;
            }
        }
        if (PeekNamedPipe(err_r, NULL, 0, NULL, &avail, NULL) && avail > 0) {
            if (ReadFile(err_r, buf, sizeof buf, &got, NULL) && got > 0) {
                gs_bld_append(out_stderr, buf, (int64_t)got);
                any = 1;
            }
        }
        DWORD wr = WaitForSingleObject(pi.hProcess, any ? 0 : 2);
        if (wr == WAIT_OBJECT_0) break;
        if (timeout_ms > 0 && gs_win_tick64() >= deadline) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 2000);
            timed_out = 1;
            break;
        }
    }
    if (hFeed) {
        InterlockedExchange(&feed_arg.stop, 1);
        typedef BOOL (WINAPI *gs_csi_fn)(HANDLE);
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        gs_csi_fn f_csi = k32 ? (gs_csi_fn)(void *)GetProcAddress(k32, "CancelSynchronousIo") : NULL;
        while (WaitForSingleObject(hFeed, 50) != WAIT_OBJECT_0) {
            if (f_csi) f_csi(hFeed);
        }
        CloseHandle(hFeed);
    }
    /* Final drain after process exits; on timeout use non-blocking PeekNamedPipe so
       an inherited grandchild handle cannot block ReadFile indefinitely. */
    DWORD got = 0, avail = 0;
    if (!timed_out) {
        while (ReadFile(out_r, buf, sizeof buf, &got, NULL) && got > 0)
            gs_bld_append(out_stdout, buf, (int64_t)got);
        while (ReadFile(err_r, buf, sizeof buf, &got, NULL) && got > 0)
            gs_bld_append(out_stderr, buf, (int64_t)got);
    } else {
        while (PeekNamedPipe(out_r, NULL, 0, NULL, &avail, NULL) && avail > 0) {
            DWORD want = avail > sizeof buf ? (DWORD)sizeof buf : avail;
            if (!ReadFile(out_r, buf, want, &got, NULL) || got == 0) break;
            gs_bld_append(out_stdout, buf, (int64_t)got);
        }
        while (PeekNamedPipe(err_r, NULL, 0, NULL, &avail, NULL) && avail > 0) {
            DWORD want = avail > sizeof buf ? (DWORD)sizeof buf : avail;
            if (!ReadFile(err_r, buf, want, &got, NULL) || got == 0) break;
            gs_bld_append(out_stderr, buf, (int64_t)got);
        }
    }
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(out_r);
    CloseHandle(err_r);
    CloseHandle(pi.hProcess);
    return timed_out ? -2 : (int64_t)code;
#elif defined(__wasi__) || defined(__wasm__)
    (void)argv_nul; (void)cwd; (void)env_nul; (void)stdin_buf; (void)has_stdin; (void)timeout_ms;
    (void)out_stdout; (void)out_stderr;
    return -1;
#else
    /* Build NULL-terminated argv array. */
    size_t argc = 0, acap = 16;
    char **argv = (char **)malloc(acap * sizeof(char *));
    if (!argv) return -1;
    for (int64_t off = 0; off < argv_nul.len; ) {
        int64_t end = off;
        while (end < argv_nul.len && argv_nul.data[end] != 0) end++;
        if (argc + 2 > acap) {
            size_t ncap = acap * 2;
            char **nargv = (char **)realloc(argv, ncap * sizeof(char *));
            if (!nargv) {
                for (size_t i = 0; i < argc; i++) free(argv[i]);
                free(argv);
                return -1;
            }
            argv = nargv; acap = ncap;
        }
        size_t n = (size_t)(end - off);
        argv[argc] = (char *)malloc(n + 1);
        if (!argv[argc]) {
            for (size_t i = 0; i < argc; i++) free(argv[i]);
            free(argv);
            return -1;
        }
        memcpy(argv[argc], argv_nul.data + off, n);
        argv[argc][n] = 0;
        argc++;
        off = end + 1;
    }
    argv[argc] = NULL;
    if (argc == 0) { free(argv); return -1; }
    char cwdp[GS_OS_PATH_MAX];
    int has_cwd = 0;
    if (cwd.len > 0) {
        if (gs_os_native(cwd, cwdp) < 0) {
            for (size_t i = 0; i < argc; i++) free(argv[i]);
            free(argv);
            return -1;
        }
        has_cwd = 1;
    }
    int inp[2] = { -1, -1 }, outp[2], errp[2];
    if (pipe(outp) != 0) {
        for (size_t i = 0; i < argc; i++) free(argv[i]);
        free(argv);
        return -1;
    }
    if (pipe(errp) != 0) {
        close(outp[0]); close(outp[1]);
        for (size_t i = 0; i < argc; i++) free(argv[i]);
        free(argv);
        return -1;
    }
    if (has_stdin && pipe(inp) != 0) {
        close(outp[0]); close(outp[1]); close(errp[0]); close(errp[1]);
        for (size_t i = 0; i < argc; i++) free(argv[i]);
        free(argv);
        return -1;
    }
    if (has_stdin) { fcntl(inp[0], F_SETFD, FD_CLOEXEC); fcntl(inp[1], F_SETFD, FD_CLOEXEC); }
    fcntl(outp[0], F_SETFD, FD_CLOEXEC); fcntl(outp[1], F_SETFD, FD_CLOEXEC);
    fcntl(errp[0], F_SETFD, FD_CLOEXEC); fcntl(errp[1], F_SETFD, FD_CLOEXEC);
    char *ebuf = NULL;
    char **envp = gs_posix_build_envp(env_nul, &ebuf);
    if (env_nul.len > 0 && !envp) {
        if (has_stdin) { close(inp[0]); close(inp[1]); }
        close(outp[0]); close(outp[1]); close(errp[0]); close(errp[1]);
        for (size_t i = 0; i < argc; i++) free(argv[i]);
        free(argv);
        return -1;
    }
    if (has_stdin) gs_os_ignore_sigpipe_once();
    pid_t pid = fork();
    if (pid < 0) {
        if (has_stdin) { close(inp[0]); close(inp[1]); }
        close(outp[0]); close(outp[1]); close(errp[0]); close(errp[1]);
        free(envp); free(ebuf);
        for (size_t i = 0; i < argc; i++) free(argv[i]);
        free(argv);
        return -1;
    }
    if (pid == 0) {
        signal(SIGPIPE, SIG_DFL);
        if (has_stdin) {
            if (inp[0] != STDIN_FILENO) { if (dup2(inp[0], STDIN_FILENO) < 0) _exit(127); }
            else fcntl(STDIN_FILENO, F_SETFD, 0);
            if (inp[0] > 2) close(inp[0]);
            if (inp[1] > 2) close(inp[1]);
        }
        int out_fd = outp[1], err_fd = errp[1];
        if (err_fd == STDOUT_FILENO) { err_fd = dup(err_fd); if (err_fd < 0) _exit(127); }
        if (out_fd != STDOUT_FILENO) { if (dup2(out_fd, STDOUT_FILENO) < 0) _exit(127); }
        else fcntl(STDOUT_FILENO, F_SETFD, 0);
        if (err_fd != STDERR_FILENO) { if (dup2(err_fd, STDERR_FILENO) < 0) _exit(127); }
        else fcntl(STDERR_FILENO, F_SETFD, 0);
        if (outp[0] > 2) close(outp[0]);
        if (outp[1] > 2) close(outp[1]);
        if (errp[0] > 2) close(errp[0]);
        if (errp[1] > 2) close(errp[1]);
        if (err_fd > 2 && err_fd != errp[1]) close(err_fd);
        if (has_cwd && chdir(cwdp) != 0) _exit(127);
        if (envp) environ = envp;
        execvp(argv[0], argv);
        _exit(127);
    }
    free(envp);
    free(ebuf);
    if (has_stdin) close(inp[0]);
    close(outp[1]);
    close(errp[1]);
    for (size_t i = 0; i < argc; i++) free(argv[i]);
    free(argv);
    int open_in = 0;
    int64_t in_off = 0;
    if (has_stdin) {
        if (stdin_buf.len > 0 && stdin_buf.data) {
            fcntl(inp[1], F_SETFL, fcntl(inp[1], F_GETFL) | O_NONBLOCK);
            open_in = 1;
        } else {
            close(inp[1]);
            inp[1] = -1;
        }
    }
    fcntl(outp[0], F_SETFL, fcntl(outp[0], F_GETFL) | O_NONBLOCK);
    fcntl(errp[0], F_SETFL, fcntl(errp[0], F_GETFL) | O_NONBLOCK);
    struct timespec ts0;
    clock_gettime(CLOCK_MONOTONIC, &ts0);
    int64_t start_ms = (int64_t)ts0.tv_sec * 1000 + ts0.tv_nsec / 1000000;
    int open_out = 1, open_err = 1, timed_out = 0;
    uint8_t buf[8192];
    while (open_out || open_err || open_in) {
        struct pollfd pfds[3];
        int nf = 0, ii = -1, oi = -1, ei = -1;
        if (open_in)  { ii = nf; pfds[nf].fd = inp[1];  pfds[nf].events = POLLOUT; pfds[nf].revents = 0; nf++; }
        if (open_out) { oi = nf; pfds[nf].fd = outp[0]; pfds[nf].events = POLLIN;  pfds[nf].revents = 0; nf++; }
        if (open_err) { ei = nf; pfds[nf].fd = errp[0]; pfds[nf].events = POLLIN;  pfds[nf].revents = 0; nf++; }
        int wait_ms = 50;
        if (timeout_ms > 0) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            int64_t elapsed = ((int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000) - start_ms;
            if (elapsed >= timeout_ms) { timed_out = 1; break; }
            int64_t rem = timeout_ms - elapsed;
            if (rem < wait_ms) wait_ms = (int)rem;
        }
        int pr = poll(pfds, (nfds_t)nf, wait_ms);
        if (pr < 0 && errno == EINTR) continue;
        if (ii >= 0) {
            if (pfds[ii].revents & (POLLERR | POLLHUP)) {
                close(inp[1]); inp[1] = -1; open_in = 0;
            } else if (pfds[ii].revents & POLLOUT) {
                ssize_t w = write(inp[1], stdin_buf.data + in_off, (size_t)(stdin_buf.len - in_off));
                if (w > 0) {
                    in_off += (int64_t)w;
                    if (in_off >= stdin_buf.len) { close(inp[1]); inp[1] = -1; open_in = 0; }
                } else if (w == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    close(inp[1]); inp[1] = -1; open_in = 0;
                }
            }
        }
        if (oi >= 0 && (pfds[oi].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = read(outp[0], buf, sizeof buf);
            if (r > 0) gs_bld_append(out_stdout, buf, (int64_t)r);
            else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) open_out = 0;
        }
        if (ei >= 0 && (pfds[ei].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = read(errp[0], buf, sizeof buf);
            if (r > 0) gs_bld_append(out_stderr, buf, (int64_t)r);
            else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) open_err = 0;
        }
    }
    if (inp[1] >= 0) { close(inp[1]); inp[1] = -1; }
    if (timed_out) kill(pid, SIGKILL);
    close(outp[0]);
    close(errp[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (timed_out) return -2;
    if (WIFEXITED(status)) return (int64_t)WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + (int64_t)WTERMSIG(status);
    return -1;
#endif
}

GS_API int64_t gs_os_exec(sl_u8 argv_nul, sl_u8 cwd, sl_u8 env_nul, int64_t timeout_ms,
                          gs_rref out_stdout, gs_rref out_stderr) {
    sl_u8 empty = { NULL, 0 };
    return gs_os_exec_core(argv_nul, cwd, env_nul, empty, 0, timeout_ms, out_stdout, out_stderr);
}

GS_API int64_t gs_os_exec_stdin(sl_u8 argv_nul, sl_u8 cwd, sl_u8 env_nul, sl_u8 stdin_buf,
                                int64_t timeout_ms, gs_rref out_stdout, gs_rref out_stderr) {
    return gs_os_exec_core(argv_nul, cwd, env_nul, stdin_buf, 1, timeout_ms, out_stdout, out_stderr);
}

/* ---- Phase 22B OS primitives: stat, pid, is_tty, signal, linear File, mmap_ro, linear Child ---- */

GS_API uint8_t gs_os_stat(sl_u8 path, int64_t *size_out, int64_t *mtime_ns_out, uint8_t *kind_out) {
    gs_os_char p[GS_OS_PATH_MAX];
    if (gs_os_native(path, p) < 0) return 0;
#ifdef _WIN32
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExW(p, GetFileExInfoStandard, &d)) return 0;
    uint64_t sz = ((uint64_t)d.nFileSizeHigh << 32) | (uint64_t)d.nFileSizeLow;
    uint64_t ft = ((uint64_t)d.ftLastWriteTime.dwHighDateTime << 32) | (uint64_t)d.ftLastWriteTime.dwLowDateTime;
    const uint64_t EPOCH_DIFF = 116444736000000000ULL;
    int64_t mt = ft >= EPOCH_DIFF ? (int64_t)((ft - EPOCH_DIFF) * 100ULL) : 0;
    if (size_out) *size_out = (int64_t)sz;
    if (mtime_ns_out) *mtime_ns_out = mt;
    if (kind_out) *kind_out = (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 2 : 1;
    return 1;
#else
    struct stat st;
    if (stat(p, &st) != 0) return 0;
    if (size_out) *size_out = (int64_t)st.st_size;
#ifdef __APPLE__
    int64_t mt = (int64_t)st.st_mtimespec.tv_sec * 1000000000LL + (int64_t)st.st_mtimespec.tv_nsec;
#else
    int64_t mt = (int64_t)st.st_mtim.tv_sec * 1000000000LL + (int64_t)st.st_mtim.tv_nsec;
#endif
    if (mtime_ns_out) *mtime_ns_out = mt;
    if (kind_out) *kind_out = S_ISDIR(st.st_mode) ? 2 : (S_ISREG(st.st_mode) ? 1 : 3);
    return 1;
#endif
}

GS_API int64_t gs_os_pid(void) {
#ifdef _WIN32
    return (int64_t)GetCurrentProcessId();
#elif defined(__wasi__) || defined(__wasm__)
    return 1;
#else
    return (int64_t)getpid();
#endif
}

#if !defined(_WIN32) && !defined(__wasi__) && !defined(__wasm__)
/* Build a merged NULL-terminated envp in the parent BEFORE fork() so the child
   never calls malloc()/setenv() after fork() (async-signal-safe in MT programs). */
static char **gs_posix_build_envp(sl_u8 env_nul, char **owned_buf_out) {
    *owned_buf_out = NULL;
    if (env_nul.len <= 0) return NULL;
    size_t nbase = 0;
    if (environ) while (environ[nbase]) nbase++;
    char *ebuf = (char *)malloc((size_t)env_nul.len + 1);
    if (!ebuf) return NULL;
    memcpy(ebuf, env_nul.data, (size_t)env_nul.len);
    ebuf[env_nul.len] = 0;
    size_t nadd = 0;
    for (int64_t i = 0; i < env_nul.len; ) {
        int64_t e = i;
        while (e < env_nul.len && ebuf[e] != 0) e++;
        if (e > i) nadd++;
        i = e + 1;
    }
    char **envp = (char **)malloc((nbase + nadd + 1) * sizeof(char *));
    if (!envp) { free(ebuf); return NULL; }
    size_t n = 0;
    for (size_t i = 0; i < nbase; i++) envp[n++] = environ[i];
    for (int64_t i = 0; i < env_nul.len; ) {
        int64_t e = i;
        while (e < env_nul.len && ebuf[e] != 0) e++;
        if (e > i) {
            char *kv = ebuf + i;
            char *eq = strchr(kv, '=');
            if (eq && eq > kv) {
                size_t klen = (size_t)(eq - kv + 1);
                size_t j = 0;
                for (; j < n; j++) {
                    if (strncmp(envp[j], kv, klen) == 0) { envp[j] = kv; break; }
                }
                if (j == n) envp[n++] = kv;
            }
        }
        i = e + 1;
    }
    envp[n] = NULL;
    *owned_buf_out = ebuf;
    return envp;
}
#endif

GS_API uint8_t gs_os_is_tty(int64_t fd) {
#ifdef _WIN32
    if (fd < 0 || fd > 2) return 0;
    DWORD id = fd == 0 ? STD_INPUT_HANDLE : (fd == 1 ? STD_OUTPUT_HANDLE : STD_ERROR_HANDLE);
    HANDLE h = GetStdHandle(id);
    DWORD mode = 0;
    return (h && h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode)) ? 1 : 0;
#else
    if (fd < 0 || fd > INT_MAX) return 0;
    return isatty((int)fd) ? 1 : 0;
#endif
}

#ifdef _WIN32
static volatile LONG gs_sig_caught = 0;
static volatile LONG gs_sig_installed = 0;
static BOOL WINAPI gs_win_ctrl_handler(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT) { InterlockedExchange(&gs_sig_caught, 2); return TRUE; }
    if (type == CTRL_CLOSE_EVENT || type == CTRL_SHUTDOWN_EVENT) { InterlockedExchange(&gs_sig_caught, 15); return TRUE; }
    return FALSE;
}
#elif defined(__wasi__) || defined(__wasm__)
static volatile int gs_sig_caught = 0;
#else
static volatile sig_atomic_t gs_sig_caught = 0;
static void gs_posix_sig_handler(int sig) { gs_sig_caught = sig; }
#endif

GS_API void gs_os_signal_init(void) {
#ifdef _WIN32
    InterlockedExchange(&gs_sig_caught, 0);
    if (InterlockedCompareExchange(&gs_sig_installed, 1, 0) == 0)
        SetConsoleCtrlHandler(gs_win_ctrl_handler, TRUE);
#elif defined(__wasi__) || defined(__wasm__)
    gs_sig_caught = 0;
#else
    gs_sig_caught = 0;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = gs_posix_sig_handler;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
#endif
}

GS_API int64_t gs_os_signal_fired(void) {
#ifdef _WIN32
    return (int64_t)InterlockedCompareExchange(&gs_sig_caught, 0, 0);
#else
    return (int64_t)gs_sig_caught;
#endif
}

/* mode: 0 = rb, 1 = wb, 2 = ab, 3 = r+b */
GS_API int64_t gs_os_file_open(sl_u8 path, int64_t mode) {
#ifdef GS_HOSTED_JIT
    if ((mode == 0 || mode == 3) && gs_jit_hooks.readfile && !gs_jit_hooks.readfile(path.data, path.len))
        return 0;
#endif
    gs_os_char p[GS_OS_PATH_MAX];
    if (gs_os_native(path, p) < 0) return 0;
    FILE *f = NULL;
    if (mode == 0) f = gs_os_fopen(p, "rb");
    else if (mode == 1) f = gs_os_fopen(p, "wb");
    else if (mode == 2) f = gs_os_fopen(p, "ab");
    else if (mode == 3) f = gs_os_fopen(p, "r+b");
    return (int64_t)(uintptr_t)f;
}

GS_API int64_t gs_os_file_read(int64_t h, gs_rref out, int64_t max) {
    if (!h || max < 0) return -1;
    FILE *f = (FILE *)(uintptr_t)h;
#if defined(_WIN32) && defined(__TINYC__)
    fpos_t fp = 0;
    int64_t off = fgetpos(f, &fp) == 0 ? (int64_t)fp : -1;
#elif defined(_WIN32)
    int64_t off = _ftelli64(f);
#else
    int64_t off = (int64_t)ftello(f);
#endif
    if (off < 0) off = INT64_MAX;
    return gs_os_read_stream(f, off, max, out);
}

GS_API int64_t gs_os_file_write(int64_t h, sl_u8 data) {
    if (!h) return -1;
    if (data.len <= 0) return 0;
    FILE *f = (FILE *)(uintptr_t)h;
    size_t n = fwrite(data.data, 1, (size_t)data.len, f);
    if (n < (size_t)data.len && ferror(f)) return -1;
    return (int64_t)n;
}

GS_API uint8_t gs_os_file_flush(int64_t h) {
    if (!h) return 0;
    return fflush((FILE *)(uintptr_t)h) == 0 ? 1 : 0;
}

GS_API uint8_t gs_os_file_close(int64_t h) {
    if (!h) return 1;
    return fclose((FILE *)(uintptr_t)h) == 0 ? 1 : 0;
}

static const uint8_t gs_empty_mmap_sentinel = 0;

GS_API uint64_t gs_os_mmap_open(sl_u8 path, int64_t *len_out) {
#ifdef GS_HOSTED_JIT
    if (gs_jit_hooks.readfile && !gs_jit_hooks.readfile(path.data, path.len)) return 0;
#endif
    gs_os_char p[GS_OS_PATH_MAX];
    if (gs_os_native(path, p) < 0) return 0;
#ifdef _WIN32
    HANDLE fh = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fh == INVALID_HANDLE_VALUE) return 0;
    LARGE_INTEGER li;
#ifdef __TINYC__
    DWORD fhi = 0, flo = GetFileSize(fh, &fhi);
    if (flo == INVALID_FILE_SIZE && GetLastError() != NO_ERROR) { CloseHandle(fh); return 0; }
    li.LowPart = flo;
    li.HighPart = (LONG)fhi;
#else
    if (!GetFileSizeEx(fh, &li)) { CloseHandle(fh); return 0; }
#endif
    if (li.QuadPart < 0 || (uint64_t)li.QuadPart > (uint64_t)(SIZE_MAX >> 1)) { CloseHandle(fh); return 0; }
    if (li.QuadPart == 0) {
        CloseHandle(fh);
        if (len_out) *len_out = 0;
        return (uint64_t)(uintptr_t)&gs_empty_mmap_sentinel;
    }
    HANDLE mh = CreateFileMappingW(fh, NULL, PAGE_READONLY, 0, 0, NULL);
    CloseHandle(fh);
    if (!mh) return 0;
    void *view = MapViewOfFile(mh, FILE_MAP_READ, 0, 0, 0);
    CloseHandle(mh);
    if (!view) return 0;
    if (len_out) *len_out = (int64_t)li.QuadPart;
    return (uint64_t)(uintptr_t)view;
#elif defined(__wasi__) || defined(__wasm__)
    (void)len_out;
    return 0;
#else
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uint64_t)st.st_size > (uint64_t)(SIZE_MAX >> 1)) { close(fd); return 0; }
    if (st.st_size == 0) {
        close(fd);
        if (len_out) *len_out = 0;
        return (uint64_t)(uintptr_t)&gs_empty_mmap_sentinel;
    }
    void *view = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (view == MAP_FAILED) return 0;
    if (len_out) *len_out = (int64_t)st.st_size;
    return (uint64_t)(uintptr_t)view;
#endif
}

GS_API void gs_os_mmap_close(uint64_t base, int64_t len) {
    if (!base || len <= 0 || base == (uint64_t)(uintptr_t)&gs_empty_mmap_sentinel) return;
#ifdef _WIN32
    UnmapViewOfFile((LPCVOID)(uintptr_t)base);
#elif defined(__wasi__) || defined(__wasm__)
    (void)base; (void)len;
#else
    munmap((void *)(uintptr_t)base, (size_t)len);
#endif
}

GS_API int64_t gs_os_mmap_read(uint64_t base, int64_t size, int64_t off, int64_t max, gs_rref out) {
    if (!base || off < 0 || max < 0 || off >= size) return 0;
    int64_t avail = size - off;
    int64_t n = max < avail ? max : avail;
    if (n > 0) gs_bld_append(out, (const uint8_t *)(uintptr_t)base + off, n);
    return n;
}

typedef struct gs_child {
#ifdef _WIN32
    HANDLE proc;
    HANDLE in_w;
    HANDLE out_r;
    HANDLE err_r;
    HANDLE job;
#else
    pid_t pid;
    int in_w;
    int out_r;
    int err_r;
    uint8_t pgid_ok;
#endif
    uint8_t rbuf[4096];
    size_t rpos;
    size_t rlen;
} gs_child;

GS_API int64_t gs_os_spawn_ex(sl_u8 argv_nul, sl_u8 cwd, sl_u8 env_nul, uint8_t capture_stderr) {
    if (argv_nul.len <= 0) return 0;
    gs_child *ch = (gs_child *)calloc(1, sizeof(gs_child));
    if (!ch) return 0;
#ifdef _WIN32
    wchar_t *cmd = NULL;
    size_t clen = 0, ccap = 0;
    for (int64_t off = 0; off < argv_nul.len; ) {
        int64_t end = off;
        while (end < argv_nul.len && argv_nul.data[end] != 0) end++;
        if (!gs_win_append_arg(&cmd, &clen, &ccap, (const char *)argv_nul.data + off, (size_t)(end - off))) {
            free(cmd); free(ch); return 0;
        }
        off = end + 1;
    }
    if (!cmd || clen == 0) { free(cmd); free(ch); return 0; }
    wchar_t wcwd[GS_OS_PATH_MAX];
    const wchar_t *cwdp = NULL;
    if (cwd.len > 0) {
        if (gs_os_native(cwd, wcwd) < 0) { free(cmd); free(ch); return 0; }
        cwdp = wcwd;
    }
    SECURITY_ATTRIBUTES sa = { sizeof(SECURITY_ATTRIBUTES), NULL, TRUE };
    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL, err_r = NULL, err_w = NULL;
    if (!CreatePipe(&in_r, &in_w, &sa, 0) || !CreatePipe(&out_r, &out_w, &sa, 0) ||
        (capture_stderr && !CreatePipe(&err_r, &err_w, &sa, 0))) {
        if (in_r) CloseHandle(in_r); if (in_w) CloseHandle(in_w);
        if (out_r) CloseHandle(out_r); if (out_w) CloseHandle(out_w);
        if (err_r) CloseHandle(err_r); if (err_w) CloseHandle(err_w);
        free(cmd); free(ch);
        return 0;
    }
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    if (err_r) SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_r;
    si.hStdOutput = out_w;
    si.hStdError = capture_stderr ? err_w : GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    wchar_t *envblk = gs_win_build_env(env_nul);
    if (env_nul.len > 0 && !envblk) {
        free(cmd); free(ch);
        CloseHandle(in_r); CloseHandle(in_w);
        CloseHandle(out_r); CloseHandle(out_w);
        if (err_r) CloseHandle(err_r); if (err_w) CloseHandle(err_w);
        return 0;
    }
    HANDLE job = NULL;
    typedef HANDLE (WINAPI *gs_cjo_fn)(LPSECURITY_ATTRIBUTES, LPCWSTR);
    typedef BOOL   (WINAPI *gs_sijo_fn)(HANDLE, int, LPVOID, DWORD);
    typedef BOOL   (WINAPI *gs_apjo_fn)(HANDLE, HANDLE);
    HMODULE k32_j = GetModuleHandleW(L"kernel32.dll");
    gs_cjo_fn  fn_cjo  = k32_j ? (gs_cjo_fn)GetProcAddress(k32_j, "CreateJobObjectW") : NULL;
    gs_sijo_fn fn_sijo = k32_j ? (gs_sijo_fn)GetProcAddress(k32_j, "SetInformationJobObject") : NULL;
    gs_apjo_fn fn_apjo = k32_j ? (gs_apjo_fn)GetProcAddress(k32_j, "AssignProcessToJobObject") : NULL;
    if (fn_cjo && fn_sijo && fn_apjo) {
        job = fn_cjo(NULL, NULL);
        if (job) {
            /* Layout-exact JOBOBJECT_EXTENDED_LIMIT_INFORMATION (class 9) for MSVC/Clang/MinGW/TCC. */
            typedef struct {
                int64_t  PerProcessUserTimeLimit;
                int64_t  PerJobUserTimeLimit;
                DWORD    LimitFlags;
                SIZE_T   MinimumWorkingSetSize;
                SIZE_T   MaximumWorkingSetSize;
                DWORD    ActiveProcessLimit;
                ULONG_PTR Affinity;
                DWORD    PriorityClass;
                DWORD    SchedulingClass;
            } gs_win_jbli;
            typedef struct {
                gs_win_jbli BasicLimitInformation;
                uint64_t    IoInfo[6];
                SIZE_T      ProcessMemoryLimit;
                SIZE_T      JobMemoryLimit;
                SIZE_T      PeakProcessMemoryUsed;
                SIZE_T      PeakJobMemoryUsed;
            } gs_win_jeli;
            gs_win_jeli jeli;
            memset(&jeli, 0, sizeof(jeli));
            jeli.BasicLimitInformation.LimitFlags = 0x2000u; /* JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE */
            if (!fn_sijo(job, 9, &jeli, (DWORD)sizeof(jeli))) {
                CloseHandle(job);
                job = NULL;
            }
        }
    }
    DWORD cflags = (envblk ? CREATE_UNICODE_ENVIRONMENT : 0) | (job ? CREATE_SUSPENDED : 0);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, cflags, envblk, cwdp, &si, &pi);
    free(envblk);
    free(cmd);
    CloseHandle(in_r);
    CloseHandle(out_w);
    if (err_w) CloseHandle(err_w);
    if (!ok) {
        if (job) CloseHandle(job);
        CloseHandle(in_w);
        CloseHandle(out_r);
        if (err_r) CloseHandle(err_r);
        free(ch);
        return 0;
    }
    if (job) {
        if (!fn_apjo(job, pi.hProcess)) {
            CloseHandle(job);
            job = NULL;
        }
        ResumeThread(pi.hThread);
    }
    CloseHandle(pi.hThread);
    ch->proc = pi.hProcess;
    ch->in_w = in_w;
    ch->out_r = out_r;
    ch->err_r = err_r;
    ch->job = job;
    return (int64_t)(uintptr_t)ch;
#elif defined(__wasi__) || defined(__wasm__)
    (void)cwd; (void)env_nul; (void)capture_stderr;
    free(ch);
    return 0;
#else
    ch->in_w = -1;
    ch->out_r = -1;
    ch->err_r = -1;
    char *abuf = (char *)malloc((size_t)argv_nul.len + 1);
    if (!abuf) { free(ch); return 0; }
    memcpy(abuf, argv_nul.data, (size_t)argv_nul.len);
    abuf[argv_nul.len] = 0;
    size_t argc = 0;
    for (int64_t i = 0; i < argv_nul.len; ) {
        argc++;
        while (i < argv_nul.len && abuf[i] != 0) i++;
        i++;
    }
    char **argv = (char **)malloc((argc + 1) * sizeof(char *));
    if (!argv) { free(abuf); free(ch); return 0; }
    size_t ai = 0;
    for (int64_t i = 0; i < argv_nul.len; ) {
        argv[ai++] = abuf + i;
        while (i < argv_nul.len && abuf[i] != 0) i++;
        i++;
    }
    argv[ai] = NULL;
    char *ebuf = NULL;
    char **envp = gs_posix_build_envp(env_nul, &ebuf);
    if (env_nul.len > 0 && !envp) { free(argv); free(abuf); free(ch); return 0; }
    int pin[2], pout[2], perr[2] = { -1, -1 };
    if (pipe(pin) != 0) { free(envp); free(ebuf); free(argv); free(abuf); free(ch); return 0; }
    if (pipe(pout) != 0) {
        close(pin[0]); close(pin[1]);
        free(envp); free(ebuf); free(argv); free(abuf); free(ch); return 0;
    }
    if (capture_stderr && pipe(perr) != 0) {
        close(pin[0]); close(pin[1]); close(pout[0]); close(pout[1]);
        free(envp); free(ebuf); free(argv); free(abuf); free(ch); return 0;
    }
    fcntl(pin[0], F_SETFD, FD_CLOEXEC);  fcntl(pin[1], F_SETFD, FD_CLOEXEC);
    fcntl(pout[0], F_SETFD, FD_CLOEXEC); fcntl(pout[1], F_SETFD, FD_CLOEXEC);
    if (capture_stderr) {
        fcntl(perr[0], F_SETFD, FD_CLOEXEC);
        fcntl(perr[1], F_SETFD, FD_CLOEXEC);
    }
    char cwd_c[GS_OS_PATH_MAX];
    int has_cwd = 0;
    if (cwd.len > 0) {
        if (gs_os_native(cwd, cwd_c) < 0) {
            close(pin[0]); close(pin[1]); close(pout[0]); close(pout[1]);
            if (capture_stderr) { close(perr[0]); close(perr[1]); }
            free(envp); free(ebuf); free(argv); free(abuf); free(ch); return 0;
        }
        has_cwd = 1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(pin[0]); close(pin[1]); close(pout[0]); close(pout[1]);
        if (capture_stderr) { close(perr[0]); close(perr[1]); }
        free(envp); free(ebuf); free(argv); free(abuf); free(ch); return 0;
    }
    if (pid == 0) {
        signal(SIGPIPE, SIG_DFL);
        (void)setpgid(0, 0);
        int in_fd = pin[0], out_fd = pout[1], err_fd = perr[1];
        if (out_fd == 0) { out_fd = dup(out_fd); if (out_fd < 0) _exit(127); }
        if (capture_stderr && (err_fd == 0 || err_fd == 1)) {
            err_fd = fcntl(err_fd, F_DUPFD, 3);
            if (err_fd < 0) _exit(127);
        }
        if (in_fd != 0) { if (dup2(in_fd, 0) < 0) _exit(127); }
        else fcntl(0, F_SETFD, 0);
        if (out_fd != 1) { if (dup2(out_fd, 1) < 0) _exit(127); }
        else fcntl(1, F_SETFD, 0);
        if (capture_stderr) {
            if (err_fd != 2) { if (dup2(err_fd, 2) < 0) _exit(127); }
            else fcntl(2, F_SETFD, 0);
        }
        if (pin[0] > 2) close(pin[0]);
        if (pin[1] > 2) close(pin[1]);
        if (pout[0] > 2) close(pout[0]);
        if (pout[1] > 2) close(pout[1]);
        if (perr[0] > 2) close(perr[0]);
        if (perr[1] > 2) close(perr[1]);
        if (out_fd > 2 && out_fd != pout[1]) close(out_fd);
        if (capture_stderr && err_fd > 2 && err_fd != perr[1]) close(err_fd);
        if (has_cwd && chdir(cwd_c) != 0) _exit(127);
        if (envp) environ = envp;
        execvp(argv[0], argv);
        _exit(127);
    }
    (void)setpgid(pid, pid);
    free(envp);
    free(ebuf);
    free(argv);
    free(abuf);
    close(pin[0]);
    close(pout[1]);
    if (capture_stderr) close(perr[1]);
    ch->pid = pid;
    ch->in_w = pin[1];
    ch->out_r = pout[0];
    ch->err_r = capture_stderr ? perr[0] : -1;
    ch->pgid_ok = 1;
    return (int64_t)(uintptr_t)ch;
#endif
}

GS_API int64_t gs_os_spawn(sl_u8 argv_nul, sl_u8 cwd, sl_u8 env_nul) {
    return gs_os_spawn_ex(argv_nul, cwd, env_nul, 0);
}

GS_API int64_t gs_os_child_write(int64_t h, sl_u8 data) {
    if (!h) return -1;
    gs_child *ch = (gs_child *)(uintptr_t)h;
    if (data.len <= 0) return 0;
#ifdef _WIN32
    if (!ch->in_w) return -1;
    DWORD chunk = data.len > 0x7FFFFFFFLL ? 0x7FFFFFFFu : (DWORD)data.len;
    DWORD wrote = 0;
    if (!WriteFile(ch->in_w, data.data, chunk, &wrote, NULL)) return -1;
    return (int64_t)wrote;
#else
    if (ch->in_w < 0) return -1;
    gs_os_ignore_sigpipe_once();
    ssize_t n;
    do {
        n = write(ch->in_w, data.data, (size_t)data.len);
    } while (n < 0 && errno == EINTR);
    return (int64_t)n;
#endif
}

GS_API void gs_os_child_close_stdin(int64_t h) {
    if (!h) return;
    gs_child *ch = (gs_child *)(uintptr_t)h;
#ifdef _WIN32
    if (ch->in_w) { CloseHandle(ch->in_w); ch->in_w = NULL; }
#else
    if (ch->in_w >= 0) { close(ch->in_w); ch->in_w = -1; }
#endif
}

GS_API uint8_t gs_os_child_read_line(int64_t h, gs_rref out) {
    if (!h) return 0;
    gs_child *ch = (gs_child *)(uintptr_t)h;
    int64_t start = out.hdr->len;
    int got_any = 0;
    for (;;) {
        if (ch->rpos < ch->rlen) {
            got_any = 1;
            const uint8_t *cur = ch->rbuf + ch->rpos;
            size_t avail = ch->rlen - ch->rpos;
            const uint8_t *nl = (const uint8_t *)memchr(cur, '\n', avail);
            if (nl) {
                size_t take = (size_t)(nl - cur);
                if (take > 0) gs_bld_append(out, cur, (int64_t)take);
                ch->rpos += take + 1;
                if (out.hdr->len > start && out.hdr->base[out.hdr->len - 1] == '\r') {
                    out.hdr->len--;
                    out.stk->top--;
                }
                return 1;
            }
            gs_bld_append(out, cur, (int64_t)avail);
            ch->rpos = ch->rlen = 0;
        }
#ifdef _WIN32
        DWORD n = 0;
        if (!ch->out_r || !ReadFile(ch->out_r, ch->rbuf, sizeof(ch->rbuf), &n, NULL) || n == 0) break;
        ch->rpos = 0;
        ch->rlen = (size_t)n;
#else
        if (ch->out_r < 0) break;
        ssize_t n;
        do {
            n = read(ch->out_r, ch->rbuf, sizeof(ch->rbuf));
        } while (n < 0 && errno == EINTR);
        if (n <= 0) break;
        ch->rpos = 0;
        ch->rlen = (size_t)n;
#endif
    }
    return got_any ? 1 : 0;
}

/* Timeout-safe child line reader (`CP-158`): returns 1 on line/final partial, 0 on EOF, -1 on timeout. */
/* Streaming line read with timeout (`CP-158`): returns 1 on line/EOF-with-data, 0 on clean EOF,
   -1 on timeout. Any partial bytes received before timeout remain appended to `out` so callers
   can resume reading or inspect partial output. */
GS_API int64_t gs_os_child_read_line_timeout(int64_t h, gs_rref out, int64_t timeout_ms) {
    if (!h) return 0;
    if (timeout_ms <= 0) return (int64_t)gs_os_child_read_line(h, out);
    if (timeout_ms > INT64_MAX / 2000000LL) timeout_ms = INT64_MAX / 2000000LL;
    gs_child *ch = (gs_child *)(uintptr_t)h;
    int64_t start = out.hdr->len;
    int got_any = 0;
    int64_t deadline = gs_os_clock_ns() + timeout_ms * 1000000LL;
#ifdef _WIN32
    int empty_spins = 0;
#endif
    for (;;) {
        if (ch->rpos < ch->rlen) {
#ifdef _WIN32
            empty_spins = 0;
#endif
            got_any = 1;
            const uint8_t *cur = ch->rbuf + ch->rpos;
            size_t avail = ch->rlen - ch->rpos;
            const uint8_t *nl = (const uint8_t *)memchr(cur, '\n', avail);
            if (nl) {
                size_t take = (size_t)(nl - cur);
                if (take > 0) gs_bld_append(out, cur, (int64_t)take);
                ch->rpos += take + 1;
                if (out.hdr->len > start && out.hdr->base[out.hdr->len - 1] == '\r') {
                    out.hdr->len--;
                    out.stk->top--;
                }
                return 1;
            }
            gs_bld_append(out, cur, (int64_t)avail);
            ch->rpos = ch->rlen = 0;
        }
        int64_t rem_ns = deadline - gs_os_clock_ns();
        if (rem_ns <= 0) return -1;
#ifdef _WIN32
        if (!ch->out_r) break;
        DWORD avail_b = 0;
        if (!PeekNamedPipe(ch->out_r, NULL, 0, NULL, &avail_b, NULL)) {
            break; /* ERROR_BROKEN_PIPE => EOF */
        }
        if (avail_b == 0) {
            if (empty_spins <= 64) empty_spins++;
            if (empty_spins > 64 && rem_ns >= 1000000LL) {
                gs_os_sleep_ms(1);
            } else {
                Sleep(0);
            }
            continue;
        }
        empty_spins = 0;
        DWORD want = avail_b < (DWORD)sizeof(ch->rbuf) ? avail_b : (DWORD)sizeof(ch->rbuf);
        DWORD n = 0;
        if (!ReadFile(ch->out_r, ch->rbuf, want, &n, NULL) || n == 0) break;
        ch->rpos = 0;
        ch->rlen = (size_t)n;
#elif defined(__wasi__) || defined(__wasm__)
        break;
#else
        if (ch->out_r < 0) break;
        int64_t rem_ms64 = (rem_ns + 999999LL) / 1000000LL;
        if (rem_ms64 < 1) rem_ms64 = 1;
        if (rem_ms64 > INT_MAX) rem_ms64 = INT_MAX;
        int rem_ms = (int)rem_ms64;
        struct pollfd pfd;
        pfd.fd = ch->out_r;
        pfd.events = POLLIN | POLLHUP | POLLERR;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, rem_ms);
        if (pr == 0) return -1;
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        ssize_t n;
        do {
            n = read(ch->out_r, ch->rbuf, sizeof(ch->rbuf));
        } while (n < 0 && errno == EINTR);
        if (n <= 0) break;
        ch->rpos = 0;
        ch->rlen = (size_t)n;
#endif
    }
    return got_any ? 1 : 0;
}

/* Drains any available/remaining captured stderr bytes into `out` (returns bytes read, or -1 if uncaptured). */
GS_API int64_t gs_os_child_read_stderr(int64_t h, gs_rref out) {
    if (!h) return -1;
    gs_child *ch = (gs_child *)(uintptr_t)h;
    int64_t total = 0;
    uint8_t buf[4096];
#ifdef _WIN32
    if (!ch->err_r) return -1;
    for (;;) {
        DWORD avail = 0;
        if (!PeekNamedPipe(ch->err_r, NULL, 0, NULL, &avail, NULL)) break;
        if (avail == 0) {
            if (WaitForSingleObject(ch->proc, 0) == WAIT_TIMEOUT) break;
            /* Process exited: check once more in case data flushed right before exit. */
            if (!PeekNamedPipe(ch->err_r, NULL, 0, NULL, &avail, NULL) || avail == 0) break;
        }
        DWORD want = avail < (DWORD)sizeof(buf) ? avail : (DWORD)sizeof(buf);
        DWORD n = 0;
        if (!ReadFile(ch->err_r, buf, want, &n, NULL) || n == 0) break;
        gs_bld_append(out, buf, (int64_t)n);
        total += (int64_t)n;
    }
    return total;
#elif defined(__wasi__) || defined(__wasm__)
    (void)ch; (void)out; (void)buf;
    return -1;
#else
    if (ch->err_r < 0) return -1;
    for (;;) {
        struct pollfd pfd;
        pfd.fd = ch->err_r;
        pfd.events = POLLIN | POLLHUP | POLLERR;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 0);
        if (pr <= 0) break;
        ssize_t n;
        do {
            n = read(ch->err_r, buf, sizeof(buf));
        } while (n < 0 && errno == EINTR);
        if (n <= 0) break;
        gs_bld_append(out, buf, (int64_t)n);
        total += (int64_t)n;
    }
    return total;
#endif
}

static int64_t gs_os_child_finish(int64_t h, int do_kill, int kill_tree) {
    if (!h) return -1;
    gs_child *ch = (gs_child *)(uintptr_t)h;
#ifdef _WIN32
    if (ch->in_w) CloseHandle(ch->in_w);
    if (ch->out_r) CloseHandle(ch->out_r);
    if (ch->err_r) CloseHandle(ch->err_r);
    if (do_kill) {
        if (kill_tree && ch->job) {
            typedef BOOL (WINAPI *gs_tjo_fn)(HANDLE, UINT);
            HMODULE k32_t = GetModuleHandleW(L"kernel32.dll");
            gs_tjo_fn fn_tjo = k32_t ? (gs_tjo_fn)GetProcAddress(k32_t, "TerminateJobObject") : NULL;
            if (fn_tjo) fn_tjo(ch->job, 1);
        }
        TerminateProcess(ch->proc, 1);
    }
    WaitForSingleObject(ch->proc, INFINITE);
    DWORD code = 0;
    GetExitCodeProcess(ch->proc, &code);
    CloseHandle(ch->proc);
    if (ch->job) CloseHandle(ch->job);
    free(ch);
    return (int64_t)code;
#elif defined(__wasi__) || defined(__wasm__)
    (void)do_kill; (void)kill_tree;
    free(ch);
    return -1;
#else
    if (ch->in_w >= 0) close(ch->in_w);
    if (ch->out_r >= 0) close(ch->out_r);
    if (ch->err_r >= 0) close(ch->err_r);
    if (do_kill) {
        if (kill_tree && ch->pgid_ok && ch->pid > 1) kill(-ch->pid, SIGKILL);
        kill(ch->pid, SIGKILL);
    }
    int status = 0;
    while (waitpid(ch->pid, &status, 0) < 0 && errno == EINTR) {}
    free(ch);
    if (WIFEXITED(status)) return (int64_t)WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + (int64_t)WTERMSIG(status);
    return -1;
#endif
}

GS_API int64_t gs_os_child_wait(int64_t h) { return gs_os_child_finish(h, 0, 0); }
GS_API int64_t gs_os_child_kill(int64_t h) { return gs_os_child_finish(h, 1, 0); }
GS_API int64_t gs_os_child_kill_tree(int64_t h) { return gs_os_child_finish(h, 1, 1); }

/* Cross-OS Win32 process peak RSS (KiB) & CPU ticks (10ms) parity (`CP-158`). */
GS_API int64_t gs_os_proc_peak_rss_kib(int64_t target_pid) {
    if (target_pid <= 0) return 0;
#ifdef _WIN32
    typedef struct {
        DWORD  cb;
        DWORD  PageFaultCount;
        SIZE_T PeakWorkingSetSize;
        SIZE_T WorkingSetSize;
        SIZE_T QuotaPeakPagedPoolUsage;
        SIZE_T QuotaPagedPoolUsage;
        SIZE_T QuotaPeakNonPagedPoolUsage;
        SIZE_T QuotaNonPagedPoolUsage;
        SIZE_T PagefileUsage;
        SIZE_T PeakPagefileUsage;
    } gs_win_pmc;
    typedef BOOL (WINAPI *gs_gpmi_fn)(HANDLE, gs_win_pmc *, DWORD);
    static void * volatile fn_p = NULL;
    static volatile LONG resolved = 0;
    if (InterlockedCompareExchange(&resolved, 0, 0) == 0) {
        void *p = NULL;
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        if (k32) p = (void *)GetProcAddress(k32, "K32GetProcessMemoryInfo");
        if (!p) {
            HMODULE psapi = LoadLibraryW(L"psapi.dll");
            if (psapi) p = (void *)GetProcAddress(psapi, "GetProcessMemoryInfo");
        }
        InterlockedExchangePointer(&fn_p, p);
        InterlockedExchange(&resolved, 1);
    }
    gs_gpmi_fn fn = (gs_gpmi_fn)InterlockedCompareExchangePointer(&fn_p, NULL, NULL);
    if (!fn) return 0;
    int self = ((DWORD)target_pid == GetCurrentProcessId());
#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#endif
    HANDLE hp = self ? GetCurrentProcess()
                     : OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)target_pid);
    if (!hp) return 0;
    gs_win_pmc pmc;
    memset(&pmc, 0, sizeof(pmc));
    pmc.cb = (DWORD)sizeof(pmc);
    int64_t kib = 0;
    if (fn(hp, &pmc, (DWORD)sizeof(pmc))) kib = (int64_t)(pmc.PeakWorkingSetSize / 1024u);
    if (!self) CloseHandle(hp);
    return kib;
#elif defined(__APPLE__)
    if ((pid_t)target_pid == getpid()) {
        struct rusage ru;
        if (getrusage(RUSAGE_SELF, &ru) == 0) return (int64_t)(ru.ru_maxrss / 1024);
    }
    return 0;
#else
    return -1; /* Linux uses /proc/<pid>/status in stdlib/prof.goose */
#endif
}

GS_API uint8_t gs_os_proc_cpu_ticks(int64_t target_pid, int64_t *utime_out, int64_t *stime_out) {
    if (utime_out) *utime_out = 0;
    if (stime_out) *stime_out = 0;
    if (target_pid <= 0) return 0;
#ifdef _WIN32
    int self = ((DWORD)target_pid == GetCurrentProcessId());
    HANDLE hp = self ? GetCurrentProcess()
                     : OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)target_pid);
    if (!hp) return 0;
    FILETIME ft_c, ft_e, ft_k, ft_u;
    BOOL ok = GetProcessTimes(hp, &ft_c, &ft_e, &ft_k, &ft_u);
    if (!self) CloseHandle(hp);
    if (!ok) return 0;
    uint64_t k100 = ((uint64_t)ft_k.dwHighDateTime << 32) | (uint64_t)ft_k.dwLowDateTime;
    uint64_t u100 = ((uint64_t)ft_u.dwHighDateTime << 32) | (uint64_t)ft_u.dwLowDateTime;
    if (utime_out) *utime_out = (int64_t)(u100 / 100000ULL); /* 10ms ticks matching Linux CLK_TCK=100 */
    if (stime_out) *stime_out = (int64_t)(k100 / 100000ULL);
    return 1;
#else
    return 0;
#endif
}

/* Returns bytes written on success, -2 on broken pipe (EPIPE), -1 on other I/O error. */
GS_API int64_t gs_os_try_write_stdout(sl_u8 s) {
    if (s.len <= 0) return 0;
    gs_os_ignore_sigpipe_once();
    size_t off = 0;
    size_t rem = (size_t)s.len;
    while (rem > 0) {
        errno = 0;
        size_t n = fwrite(s.data + off, 1, rem, stdout);
        off += n;
        rem -= n;
        if (rem == 0) break;
        if (ferror(stdout)) {
            int ep = gs_os_is_epipe_err();
            int ein = (errno == EINTR);
            clearerr(stdout);
            if (ein) continue;
            return ep ? -2 : -1;
        }
        return -1;
    }
    return (int64_t)off;
}

/* Returns 1 on success, -1 on broken pipe (EPIPE), 0 on other I/O error. */
GS_API int32_t gs_os_try_flush_stdout(void) {
    gs_os_ignore_sigpipe_once();
    for (;;) {
        errno = 0;
        if (fflush(stdout) == 0 && !ferror(stdout)) return 1;
        int ep = gs_os_is_epipe_err();
        int ein = (errno == EINTR);
        clearerr(stdout);
        if (ein) continue;
        return ep ? -1 : 0;
    }
}

GS_API void gs_os_write_stdout(sl_u8 s) {
    if (s.len <= 0) return;
    int64_t rc = gs_os_try_write_stdout(s);
#ifndef GS_HOSTED_LIB
    if (rc == -2) _exit(141);
#else
    (void)rc;
#endif
}

GS_API void gs_os_write_stderr(sl_u8 s) {
    if (s.len > 0) fwrite(s.data, 1, (size_t)s.len, stderr);
}

GS_API void gs_os_flush_stdout(void) {
    int32_t rc = gs_os_try_flush_stdout();
#ifndef GS_HOSTED_LIB
    if (rc < 0) _exit(141);
#else
    (void)rc;
#endif
}

/* comptime.emit: the text a `#insert #run` splices in while the compiler runs
   the program; standard output anywhere else, so that a generator is also an
   ordinary program. */
/* Every so many loop iterations of a program the compiler runs for a `#run` (GS_CT_TICK):
   ends it where the host says its time is up. */
GS_API void gs_ct_check(void) {
#ifdef GS_HOSTED_JIT
    if (gs_jit_hooks.expired && gs_jit_hooks.expired())
        gs_failf(NULL, 0, "the compile-time run exceeded its budget");
#endif
}

GS_API void gs_ct_depth_fail(void) {
    gs_failf(NULL, 0, "infinite comptime recursion detected (call depth limit exceeded)");
}

GS_API void gs_ct_progress(sl_u8 label, int64_t done, int64_t total) {
    const char *lbl = (label.data && label.len > 0) ? (const char *)label.data : "";
    int llen = (label.data && label.len > 0) ? (int)label.len : 0;
#ifdef GS_HOSTED_JIT
    if (gs_jit_hooks.progress) {
        gs_jit_hooks.progress((const uint8_t *)lbl, (int64_t)llen, done, total);
        return;
    }
#endif
    if (total > 0)
        fprintf(stderr, "[comptime] %.*s: %lld/%lld\n", llen, lbl, (long long)done, (long long)total);
    else
        fprintf(stderr, "[comptime] %.*s: %lld\n", llen, lbl, (long long)done);
    fflush(stderr);
}

#ifndef GS_HOSTED_JIT
/* Native `#comptime(native)` check transport via GOOSE_CT_TABLES_FILE / OUT_FILE / FAIL_FILE. */
#if GS_NEED_THREADS && !defined(__wasi__) && !defined(__wasm__)
static gs_mutex gs_ct_io_mu = GS_MUTEX_INIT;
#define GS_CT_IO_LOCK()   gs_mutex_lock(&gs_ct_io_mu)
#define GS_CT_IO_UNLOCK() gs_mutex_unlock(&gs_ct_io_mu)
#else
#define GS_CT_IO_LOCK()   ((void)0)
#define GS_CT_IO_UNLOCK() ((void)0)
#endif
static uint8_t *gs_ct_tbl_buf = NULL;
static size_t gs_ct_tbl_len = 0;
static int gs_ct_tbl_loaded = 0;
static const uint8_t *gs_ct_tbl_decls_ptr = NULL;
static int64_t gs_ct_tbl_decls_len = 0;
static const uint8_t *gs_ct_tbl_ptrs[64];
static int64_t gs_ct_tbl_lens[64];
static int64_t gs_ct_tbl_count = 0;
static FILE *gs_ct_out_fp = NULL;
static int gs_ct_out_init = 0;
static int gs_ct_atexit_reg = 0;
static int gs_ct_used_decls = 0;
static int gs_ct_used_full = 0;
static uint64_t gs_ct_used_mask = 0;

static void gs_ct_close_out(void) {
    if (gs_ct_out_fp) {
        fflush(gs_ct_out_fp);
        fclose(gs_ct_out_fp);
        gs_ct_out_fp = NULL;
    }
    const char *mpath = getenv("GOOSE_CT_MASK_FILE");
    if (mpath && *mpath) {
        FILE *mf = fopen(mpath, "wb");
        if (mf) {
            fprintf(mf, "%d %d %llx\n", gs_ct_used_decls, gs_ct_used_full, (unsigned long long)gs_ct_used_mask);
            fclose(mf);
        }
    }
}

static void gs_ct_reg_atexit(void) {
    if (!gs_ct_atexit_reg) {
        gs_ct_atexit_reg = 1;
        atexit(gs_ct_close_out);
    }
}

static uint64_t gs_ct_rd_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)p[i]) << (8 * i);
    return v;
}

static void gs_ct_native_load_tables(void) {
    GS_CT_IO_LOCK();
    if (gs_ct_tbl_loaded) { GS_CT_IO_UNLOCK(); return; }
    const char *path = getenv("GOOSE_CT_TABLES_FILE");
    if (!path || !*path) { gs_ct_tbl_loaded = 1; GS_CT_IO_UNLOCK(); return; }
    FILE *f = fopen(path, "rb");
    if (!f) { gs_ct_tbl_loaded = 1; GS_CT_IO_UNLOCK(); return; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); gs_ct_tbl_loaded = 1; GS_CT_IO_UNLOCK(); return; }
    long sz = ftell(f);
    if (sz < 16 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); gs_ct_tbl_loaded = 1; GS_CT_IO_UNLOCK(); return; }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) { fclose(f); gs_ct_tbl_loaded = 1; GS_CT_IO_UNLOCK(); return; }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf); fclose(f); gs_ct_tbl_loaded = 1; GS_CT_IO_UNLOCK(); return;
    }
    fclose(f);
    gs_ct_tbl_buf = buf;
    gs_ct_tbl_len = (size_t)sz;
    size_t pos = 0;
    uint64_t tlen = gs_ct_rd_u64(buf + pos); pos += 8;
    if (tlen > gs_ct_tbl_len - pos || gs_ct_tbl_len - pos - (size_t)tlen < 8) {
        gs_ct_tbl_loaded = 1; GS_CT_IO_UNLOCK(); return;
    }
    gs_ct_tbl_decls_ptr = buf + pos;
    gs_ct_tbl_decls_len = (int64_t)tlen;
    pos += (size_t)tlen;
    uint64_t cnt = gs_ct_rd_u64(buf + pos); pos += 8;
    if (cnt > 64) cnt = 64;
    for (uint64_t i = 0; i < cnt; i++) {
        if (gs_ct_tbl_len - pos < 8) break;
        uint64_t n = gs_ct_rd_u64(buf + pos); pos += 8;
        if (n > gs_ct_tbl_len - pos) break;
        gs_ct_tbl_ptrs[i] = buf + pos;
        gs_ct_tbl_lens[i] = (int64_t)n;
        gs_ct_tbl_count = (int64_t)(i + 1);
        pos += (size_t)n;
    }
    gs_ct_tbl_loaded = 1;
    gs_ct_reg_atexit();
    GS_CT_IO_UNLOCK();
}
#endif

/* comptime.fail: ends the program with an error at a place of the generator's input. */
GS_API void gs_ct_fail(sl_u8 msg, sl_u8 file, int64_t line) {
    const char *mptr = (msg.data && msg.len > 0) ? (const char *)msg.data : "";
    int mlen = (msg.data && msg.len > 0) ? (int)msg.len : 0;
    const char *fptr = (file.data && file.len > 0) ? (const char *)file.data : "";
    int flen = (file.data && file.len > 0) ? (int)file.len : 0;
#ifdef GS_HOSTED_JIT
    if (gs_jit_hooks.failat) {
        gs_jit_hooks.failat(mptr, (int64_t)mlen, fptr, (int64_t)flen, line);
        gs_end(1);
    }
#else
    {
        GS_CT_IO_LOCK();
        gs_ct_close_out();
        const char *fpath = getenv("GOOSE_CT_FAIL_FILE");
        if (fpath && *fpath) {
            FILE *ff = fopen(fpath, "wb");
            if (ff) {
                fprintf(ff, "%.*s\t%lld\t%.*s\n", flen, fptr, (long long)line, mlen, mptr);
                fclose(ff);
            }
            GS_CT_IO_UNLOCK();
            gs_end(1);
        }
        GS_CT_IO_UNLOCK();
    }
#endif
    fprintf(stderr, "%.*s:%lld: error: %.*s\n", flen, fptr, (long long)line, mlen, mptr);
    gs_end(1);
}

GS_API void gs_ct_decls(gs_rref out) {
#ifdef GS_HOSTED_JIT
    int64_t n = 0;
    const char *text = gs_jit_hooks.decls ? gs_jit_hooks.decls(&n) : NULL;
    if (text && n > 0) gs_bld_append(out, text, n);
#else
    gs_ct_native_load_tables();
    GS_CT_IO_LOCK();
    gs_ct_used_decls = 1;
    gs_ct_used_full = 1;
    GS_CT_IO_UNLOCK();
    if (gs_ct_tbl_decls_ptr && gs_ct_tbl_decls_len > 0)
        gs_bld_append(out, gs_ct_tbl_decls_ptr, gs_ct_tbl_decls_len);
#endif
}

/* comptime.decl_*: table `which` of the declarations parsed so far, as an image (a varint byte
   count, then the element region) that `from_bytes` reads; nothing where no compiler runs the
   program. */
GS_API void gs_ct_table(int64_t which, gs_rref out) {
#ifdef GS_HOSTED_JIT
    int64_t n = 0;
    const char *bytes = gs_jit_hooks.table ? gs_jit_hooks.table(which, &n) : NULL;
    if (bytes) {
        uint8_t prefix[10];
        int64_t pn = gs_uleb_write(prefix, (uint64_t)n);
        gs_bld_append(out, prefix, pn);
        if (n > 0) gs_bld_append(out, bytes, n);
    }
#else
    gs_ct_native_load_tables();
    GS_CT_IO_LOCK();
    gs_ct_used_decls = 1;
    if (which > 0 && which < 64) gs_ct_used_mask |= (1ULL << (uint64_t)which);
    GS_CT_IO_UNLOCK();
    if (which >= 0 && which < gs_ct_tbl_count) {
        int64_t n = gs_ct_tbl_lens[which];
        uint8_t prefix[10];
        int64_t pn = gs_uleb_write(prefix, (uint64_t)n);
        gs_bld_append(out, prefix, pn);
        if (n > 0) gs_bld_append(out, gs_ct_tbl_ptrs[which], n);
    }
#endif
}

GS_API void gs_ct_emit(sl_u8 s) {
#ifdef GS_HOSTED_JIT
    if (gs_jit_hooks.emit) {
        gs_jit_hooks.emit(s.data, s.len);
        return;
    }
#else
    {
        GS_CT_IO_LOCK();
        if (!gs_ct_out_init) {
            gs_ct_out_init = 1;
            const char *opath = getenv("GOOSE_CT_OUT_FILE");
            if (opath && *opath) { gs_ct_out_fp = fopen(opath, "ab"); gs_ct_reg_atexit(); }
        }
        if (gs_ct_out_fp) {
            if (s.data && s.len > 0) {
                fwrite(s.data, 1, (size_t)s.len, gs_ct_out_fp);
                fflush(gs_ct_out_fp);
            }
            GS_CT_IO_UNLOCK();
            return;
        }
        GS_CT_IO_UNLOCK();
    }
#endif
    gs_os_write_stdout(s);
}

/* fgetc takes the stream's lock for every byte; read_line takes it once
   per line and reads the bytes without it. */
#if defined(_WIN32) && defined(__TINYC__)
#define gs_os_lock_stdin() ((void)0)
#define gs_os_unlock_stdin() ((void)0)
#define gs_os_getc_stdin() fgetc(stdin)
#elif defined(_WIN32)
#define gs_os_lock_stdin() _lock_file(stdin)
#define gs_os_unlock_stdin() _unlock_file(stdin)
#define gs_os_getc_stdin() _getc_nolock(stdin)
#elif defined(__wasi__) || defined(__wasm__)
#define gs_os_lock_stdin() ((void)0)
#define gs_os_unlock_stdin() ((void)0)
#define gs_os_getc_stdin() getc(stdin)
#else
#define gs_os_lock_stdin() flockfile(stdin)
#define gs_os_unlock_stdin() funlockfile(stdin)
#define gs_os_getc_stdin() getc_unlocked(stdin)
#endif

/* One line of stdin, without its newline or a carriage return before it;
   false at end of input. */
GS_API uint8_t gs_os_read_line(gs_rref out) {
    gs_os_lock_stdin();
    int c = gs_os_getc_stdin();
    if (c == EOF) { gs_os_unlock_stdin(); return 0; }
    int64_t start = out.hdr->len;
    while (c != EOF && c != '\n') {
        uint8_t b = (uint8_t)c;
        gs_bld_append(out, &b, 1);
        c = gs_os_getc_stdin();
    }
    gs_os_unlock_stdin();
    if (c == '\n' && out.hdr->len > start && out.hdr->base[out.hdr->len - 1] == '\r') {
        out.hdr->len--;
        out.stk->top--;
    }
    return 1;
}

/* All of stdin. */
GS_API void gs_os_read_stdin(gs_rref out) {
    uint8_t buf[GS_OS_IO_BUF];
    for (;;) {
        size_t n = fread(buf, 1, sizeof buf, stdin);
        if (n == 0) break;
        gs_bld_append(out, buf, (int64_t)n);
    }
}

/* Up to max bytes of stdin; false when none were left. */
GS_API uint8_t gs_os_read_stdin_max(gs_rref out, int64_t max) {
    uint8_t buf[GS_OS_IO_BUF];
    int64_t got = 0;
    while (got < max) {
        size_t want = max - got < (int64_t)sizeof buf ? (size_t)(max - got) : sizeof buf;
        size_t n = fread(buf, 1, want, stdin);
        if (n == 0) break;
        gs_bld_append(out, buf, (int64_t)n);
        got += (int64_t)n;
    }
    return got > 0;
}

GS_API int64_t gs_os_arg_count(void) { return gs_argc; }

/* The application's resource directory (resource_dir(), below) in native
   form with its final separator, NUL-terminated in buf (GS_OS_PATH_MAX
   characters): its length, or 0 where it is not known. JIT supplies its
   entry source directory; AOT discovers the running executable. */
static int gs_os_resource_native(gs_os_char *buf) {
#ifdef GS_JIT_RESOURCE_DIR
    sl_u8 dir = { (uint8_t *)GS_JIT_RESOURCE_DIR, (int64_t)strlen(GS_JIT_RESOURCE_DIR) };
    int n = gs_os_native(dir, buf);
    return n < 0 ? 0 : n;
#elif defined(_WIN32)
    DWORD n = GetModuleFileNameW(NULL, buf, GS_OS_PATH_MAX);
    if (!n || n >= GS_OS_PATH_MAX) return 0;
    while (n && buf[n - 1] != L'\\' && buf[n - 1] != L'/') --n;
    buf[n] = 0;
    return (int)n;
#else
    char *path = buf;
    size_t n;
    #ifdef __APPLE__
        uint32_t capacity = GS_OS_PATH_MAX;
        if (_NSGetExecutablePath(path, &capacity) != 0) return 0;
        /* Resolve the loader's possible relative path and symlinks. */
        char *resolved = realpath(path, NULL);
        if (!resolved) return 0;
        n = strlen(resolved);
        if (n >= (size_t)GS_OS_PATH_MAX) { free(resolved); return 0; }
        memcpy(path, resolved, n + 1);
        free(resolved);
    #elif defined(__linux__) || defined(__FTLC__)
        /* ftlc's C library answers this path on every system. */
        ssize_t count = readlink("/proc/self/exe", path, (size_t)GS_OS_PATH_MAX);
        if (count <= 0 || (size_t)count >= (size_t)GS_OS_PATH_MAX) return 0;
        n = (size_t)count;
    #else
        return 0;
    #endif
    while (n && path[n - 1] != '/') --n;
    if (!n) return 0;
    #ifdef __APPLE__
        const char suffix[] = ".app/Contents/MacOS/";
        size_t suffixlen = sizeof suffix - 1;
        if (n >= suffixlen && !memcmp(path + n - suffixlen, suffix, suffixlen)) {
            n -= sizeof "MacOS/" - 1;
            if (n + sizeof "Resources/" - 1 >= (size_t)GS_OS_PATH_MAX) return 0;
            memcpy(path + n, "Resources/", sizeof "Resources/" - 1);
            n += sizeof "Resources/" - 1;
        }
    #endif
    path[n] = 0;
    return (int)n;
#endif
}

/* Application resources, independent of cwd and argv[0]. Append only on
   success, including a final path separator. */
GS_API uint8_t gs_os_resource_dir(gs_rref out) {
    gs_os_char path[GS_OS_PATH_MAX];
    int n = gs_os_resource_native(path);
    if (!n) return 0;
#ifdef _WIN32
    return (uint8_t)gs_os_append_wide(out, path, n);
#else
    gs_bld_append(out, path, (int64_t)n);
    return 1;
#endif
}

/* Host-compiled SIMD kernels exported to TinyCC JIT + HTTP/HTML fast scanners. */
GS_API uint32_t gs_jit_match_byte16(sl_u8 s, int64_t i, uint8_t b) {
    return gs_match_byte16(s, i, b);
}

GS_API uint32_t gs_jit_match_high_bit16(sl_u8 s, int64_t i) {
    return gs_match_high_bit16(s, i);
}

#ifdef GS_SCAN_AVX2
static GS_AVX2 int64_t gs_html_escape_scan_avx2(const uint8_t *p, int64_t n, int64_t *pos_out) {
    __m256i vlt = _mm256_set1_epi8('<');
    __m256i vgt = _mm256_set1_epi8('>');
    __m256i vam = _mm256_set1_epi8('&');
    __m256i vdq = _mm256_set1_epi8('"');
    __m256i vsq = _mm256_set1_epi8('\'');
    int64_t i = 0;
    for (; i + 32 <= n; i += 32) {
        __m256i v = _mm256_loadu_si256((const __m256i *)(p + i));
        __m256i m = _mm256_or_si256(
            _mm256_or_si256(_mm256_cmpeq_epi8(v, vlt), _mm256_cmpeq_epi8(v, vgt)),
            _mm256_or_si256(_mm256_cmpeq_epi8(v, vam),
                            _mm256_or_si256(_mm256_cmpeq_epi8(v, vdq), _mm256_cmpeq_epi8(v, vsq))));
        uint32_t bits = (uint32_t)_mm256_movemask_epi8(m);
        if (bits) return i + gs_ctz((uint64_t)bits);
    }
    *pos_out = i;
    return -1;
}
#endif

/* Returns the index of the first HTML-escapable byte (<, >, &, ", ') in `s`,
   or `s.len` if the entire slice needs no escaping (32B AVX2 / 16B SSE2/NEON). */
GS_API int64_t gs_html_escape_scan(sl_u8 s) {
    const uint8_t *p = s.data;
    int64_t n = s.len, i = 0;
#ifdef GS_SCAN_AVX2
    if (n >= 32 && gs_cpu_avx2) {
        int64_t r = gs_html_escape_scan_avx2(p, n, &i);
        GS_AVX2_END();
        if (r >= 0) return r;
    }
#endif
#if !defined(__TINYC__) && (defined(__x86_64__) || defined(_M_X64))
    __m128i vlt = _mm_set1_epi8('<');
    __m128i vgt = _mm_set1_epi8('>');
    __m128i vam = _mm_set1_epi8('&');
    __m128i vdq = _mm_set1_epi8('"');
    __m128i vsq = _mm_set1_epi8('\'');
    for (; i + 16 <= n; i += 16) {
        __m128i v = _mm_loadu_si128((const __m128i *)(p + i));
        __m128i m = _mm_or_si128(
            _mm_or_si128(_mm_cmpeq_epi8(v, vlt), _mm_cmpeq_epi8(v, vgt)),
            _mm_or_si128(_mm_cmpeq_epi8(v, vam),
                         _mm_or_si128(_mm_cmpeq_epi8(v, vdq), _mm_cmpeq_epi8(v, vsq))));
        uint32_t bits = (uint32_t)_mm_movemask_epi8(m);
        if (bits) return i + gs_ctz((uint64_t)bits);
    }
#elif !defined(__TINYC__) && (defined(__aarch64__) || defined(_M_ARM64)) && !defined(__ARM_BIG_ENDIAN)
    uint8x16_t vlt = vdupq_n_u8('<');
    uint8x16_t vgt = vdupq_n_u8('>');
    uint8x16_t vam = vdupq_n_u8('&');
    uint8x16_t vdq = vdupq_n_u8('"');
    uint8x16_t vsq = vdupq_n_u8('\'');
    for (; i + 16 <= n; i += 16) {
        uint8x16_t v = vld1q_u8(p + i);
        uint8x16_t m = vorrq_u8(
            vorrq_u8(vceqq_u8(v, vlt), vceqq_u8(v, vgt)),
            vorrq_u8(vceqq_u8(v, vam), vorrq_u8(vceqq_u8(v, vdq), vceqq_u8(v, vsq))));
        uint32_t bits = gs_neon_pack16(m);
        if (bits) return i + gs_ctz((uint64_t)bits);
    }
#endif
    for (; i < n; i++) {
        uint8_t c = p[i];
        if (c == '<' || c == '>' || c == '&' || c == '"' || c == '\'') return i;
    }
    return n;
}

/* Returns the byte offset of the first "\r\n" in `s`, or -1 if none. */
GS_API int64_t gs_http_find_crlf(sl_u8 s) {
    const uint8_t *p = s.data;
    int64_t n = s.len, i = 0;
    while (i + 1 < n) {
        const uint8_t *q = (const uint8_t *)memchr(p + i, '\r', (size_t)(n - 1 - i));
        if (!q) return -1;
        int64_t off = (int64_t)(q - p);
        if (p[off + 1] == '\n') return off;
        i = off + 1;
    }
    return -1;
}

/* 16-byte SIMD table lookup (`pshufb` / `vqtbl1q_u8` / portable fallback).
   Uses runtime CPUID (`gs_cpu_ssse3` + `GS_SSSE3`) on x86-64 so MSVC and default
   x86-64 builds execute hardware `pshufb` without requiring `-mssse3` globally.
   For each byte k < min(idx.len, out.len):
     out[k] = (idx[k] & 0x80) ? 0 : lut[idx[k] & 15]
   Requires lut.len >= 16. */
#ifdef GS_SCAN_SSE2
static GS_SSSE3 int64_t gs_lut16_ssse3(const uint8_t *lut, const uint8_t *idx, uint8_t *out, int64_t n) {
    int64_t i = 0;
    __m128i v_lut = _mm_loadu_si128((const __m128i *)lut);
    for (; i + 16 <= n; i += 16) {
        __m128i v_idx = _mm_loadu_si128((const __m128i *)(idx + i));
        __m128i v_res = _mm_shuffle_epi8(v_lut, v_idx);
        _mm_storeu_si128((__m128i *)(out + i), v_res);
    }
    return i;
}
#endif
GS_API void gs_lut16(sl_u8 lut, sl_u8 idx, sl_u8 out) {
    if (lut.len < 16) return;
    int64_t n = idx.len < out.len ? idx.len : out.len;
    int64_t i = 0;
#ifdef GS_SCAN_SSE2
    if (n >= 16 && gs_cpu_ssse3) i = gs_lut16_ssse3(lut.data, idx.data, out.data, n);
#elif !defined(__TINYC__) && (defined(__aarch64__) || defined(_M_ARM64)) && !defined(__ARM_BIG_ENDIAN)
    uint8x16_t v_lut = vld1q_u8(lut.data);
    uint8x16_t v_mask = vdupq_n_u8(0x8F);
    for (; i + 16 <= n; i += 16) {
        uint8x16_t v_idx = vandq_u8(vld1q_u8(idx.data + i), v_mask);
        vst1q_u8(out.data + i, vqtbl1q_u8(v_lut, v_idx));
    }
#endif
    for (; i < n; i++) {
        uint8_t b = idx.data[i];
        out.data[i] = (b & 0x80u) ? 0u : lut.data[b & 15u];
    }
}

/* 2x16-byte nibble-LUT byte-class scanner (32B AVX2 `vpshufb` / 16B SSSE3 `pshufb` / NEON / scalar).
   Returns index of first byte `b` in `s` where `(lo[b & 15] & hi[b >> 4]) != 0`, or -1. */
#ifdef GS_SCAN_AVX2
static GS_AVX2 int64_t gs_nibble_find32_avx2(const uint8_t *lo, const uint8_t *hi,
                                             const uint8_t *p, int64_t n, int64_t *pos_out) {
    __m256i vlo = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)lo));
    __m256i vhi = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)hi));
    __m256i v0f = _mm256_set1_epi8(0x0F);
    __m256i vzero = _mm256_setzero_si256();
    int64_t i = 0;
    for (; i + 32 <= n; i += 32) {
        __m256i v = _mm256_loadu_si256((const __m256i *)(p + i));
        __m256i ml = _mm256_shuffle_epi8(vlo, _mm256_and_si256(v, v0f));
        __m256i mh = _mm256_shuffle_epi8(vhi, _mm256_and_si256(_mm256_srli_epi16(v, 4), v0f));
        __m256i hit = _mm256_and_si256(ml, mh);
        uint32_t mask = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(hit, vzero)) ^ 0xFFFFFFFFu;
        if (mask) return i + gs_ctz((uint64_t)mask);
    }
    *pos_out = i;
    return -1;
}
#endif
#ifdef GS_SCAN_SSE2
static GS_SSSE3 int64_t gs_nibble_find16_ssse3(const uint8_t *lo, const uint8_t *hi,
                                               const uint8_t *p, int64_t n, int64_t i, int64_t *pos_out) {
    __m128i vlo = _mm_loadu_si128((const __m128i *)lo);
    __m128i vhi = _mm_loadu_si128((const __m128i *)hi);
    __m128i v0f = _mm_set1_epi8(0x0F);
    __m128i vzero = _mm_setzero_si128();
    for (; i + 16 <= n; i += 16) {
        __m128i v = _mm_loadu_si128((const __m128i *)(p + i));
        __m128i ml = _mm_shuffle_epi8(vlo, _mm_and_si128(v, v0f));
        __m128i mh = _mm_shuffle_epi8(vhi, _mm_and_si128(_mm_srli_epi16(v, 4), v0f));
        __m128i hit = _mm_and_si128(ml, mh);
        uint32_t mask = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(hit, vzero)) ^ 0xFFFFu;
        if (mask) return i + gs_ctz((uint64_t)mask);
    }
    *pos_out = i;
    return -1;
}
#endif
GS_API int64_t gs_nibble_find16(sl_u8 lo, sl_u8 hi, sl_u8 s) {
    if (lo.len < 16 || hi.len < 16) return -1;
    int64_t i = 0;
#ifdef GS_SCAN_AVX2
    if (s.len >= 32 && gs_cpu_avx2) {
        int64_t r = gs_nibble_find32_avx2(lo.data, hi.data, s.data, s.len, &i);
        GS_AVX2_END();
        if (r >= 0) return r;
    }
#endif
#ifdef GS_SCAN_SSE2
    if (i + 16 <= s.len && gs_cpu_ssse3) {
        int64_t r = gs_nibble_find16_ssse3(lo.data, hi.data, s.data, s.len, i, &i);
        if (r >= 0) return r;
    }
#elif !defined(__TINYC__) && (defined(__aarch64__) || defined(_M_ARM64)) && !defined(__ARM_BIG_ENDIAN)
    if (s.len >= 16) {
        uint8x16_t vlo = vld1q_u8(lo.data);
        uint8x16_t vhi = vld1q_u8(hi.data);
        uint8x16_t v0f = vdupq_n_u8(0x0F);
        uint8x16_t vzero = vdupq_n_u8(0);
        for (; i + 16 <= s.len; i += 16) {
            uint8x16_t v = vld1q_u8(s.data + i);
            uint8x16_t hit = vandq_u8(vqtbl1q_u8(vlo, vandq_u8(v, v0f)),
                                      vqtbl1q_u8(vhi, vshrq_n_u8(v, 4)));
            uint32_t mask = (uint32_t)gs_neon_pack16(vmvnq_u8(vceqq_u8(hit, vzero)));
            if (mask) return i + gs_ctz((uint64_t)mask);
        }
    }
#endif
    for (; i < s.len; i++) {
        uint8_t b = s.data[i];
        if (lo.data[b & 15u] & hi.data[b >> 4]) return i;
    }
    return -1;
}

/* Keiser-Lemire 3-table SIMD UTF-8 validator (Unicode Table 3-7, `simdutf`):
   16-byte ASCII fast path + SSSE3 `pshufb` / NEON `vqtbl1q_u8` + scalar fallback (<16B / non-SIMD). */
#ifdef GS_SCAN_SSE2
static GS_SSSE3 uint8_t gs_valid_utf8_ssse3(const uint8_t *p, int64_t n) {
    const __m128i zero = _mm_setzero_si128();
    const __m128i b1h = _mm_setr_epi8(
        0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
        (char)0x80, (char)0x80, (char)0x80, (char)0x80,
        0x21, 0x01, 0x15, 0x49);
    const __m128i b1l = _mm_setr_epi8(
        (char)0xE7, (char)0xA3, (char)0x83, (char)0x83,
        (char)0x8B, (char)0xCB, (char)0xCB, (char)0xCB,
        (char)0xCB, (char)0xCB, (char)0xCB, (char)0xCB,
        (char)0xCB, (char)0xDB, (char)0xCB, (char)0xCB);
    const __m128i b2h = _mm_setr_epi8(
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        (char)0xE6, (char)0xAE, (char)0xBA, (char)0xBA,
        0x01, 0x01, 0x01, 0x01);
    const __m128i mask0f = _mm_set1_epi8(0x0F);
    const __m128i mask80 = _mm_set1_epi8((char)0x80);
    const __m128i th_e0 = _mm_set1_epi8((char)0xDF);
    const __m128i th_f0 = _mm_set1_epi8((char)0xEF);
    const __m128i max_end = _mm_setr_epi8(
        (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF,
        (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF,
        (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF,
        (char)0xFF, (char)0xEF, (char)0xDF, (char)0xBF);
    __m128i prev = zero, err = zero, prev_inc = zero;
    for (int64_t i = 0; i < n; i += 16) {
        __m128i cur;
        if (GS_LIKELY(i + 16 <= n)) {
            cur = _mm_loadu_si128((const __m128i *)(p + i));
        } else {
            uint8_t tail[16];
            memset(tail, 0, 16);
            memcpy(tail, p + i, (size_t)(n - i));
            cur = _mm_loadu_si128((const __m128i *)tail);
        }
        if (_mm_movemask_epi8(cur) == 0) {
            err = _mm_or_si128(err, prev_inc);
        } else {
            __m128i prev1 = _mm_alignr_epi8(cur, prev, 15);
            __m128i prev2 = _mm_alignr_epi8(cur, prev, 14);
            __m128i prev3 = _mm_alignr_epi8(cur, prev, 13);
            __m128i sc = _mm_and_si128(
                _mm_and_si128(
                    _mm_shuffle_epi8(b1h, _mm_and_si128(_mm_srli_epi16(prev1, 4), mask0f)),
                    _mm_shuffle_epi8(b1l, _mm_and_si128(prev1, mask0f))),
                _mm_shuffle_epi8(b2h, _mm_and_si128(_mm_srli_epi16(cur, 4), mask0f)));
            __m128i is_23 = _mm_or_si128(_mm_subs_epu8(prev2, th_e0), _mm_subs_epu8(prev3, th_f0));
            __m128i must23 = _mm_and_si128(_mm_cmpgt_epi8(is_23, zero), mask80);
            err = _mm_or_si128(err, _mm_xor_si128(sc, must23));
            prev_inc = _mm_subs_epu8(cur, max_end);
        }
        prev = cur;
    }
    err = _mm_or_si128(err, prev_inc);
    return _mm_movemask_epi8(_mm_cmpeq_epi8(err, zero)) == 0xFFFF ? 1 : 0;
}
static GS_AVX2 uint8_t gs_valid_utf8_avx2(const uint8_t *p, int64_t n) {
    const __m256i zero = _mm256_setzero_si256();
    const __m256i b1h = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
        (char)0x80, (char)0x80, (char)0x80, (char)0x80, 0x21, 0x01, 0x15, 0x49));
    const __m256i b1l = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        (char)0xE7, (char)0xA3, (char)0x83, (char)0x83, (char)0x8B, (char)0xCB, (char)0xCB, (char)0xCB,
        (char)0xCB, (char)0xCB, (char)0xCB, (char)0xCB, (char)0xCB, (char)0xDB, (char)0xCB, (char)0xCB));
    const __m256i b2h = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        (char)0xE6, (char)0xAE, (char)0xBA, (char)0xBA, 0x01, 0x01, 0x01, 0x01));
    const __m256i mask0f = _mm256_set1_epi8(0x0F);
    const __m256i mask80 = _mm256_set1_epi8((char)0x80);
    const __m256i th_e0 = _mm256_set1_epi8((char)0xDF);
    const __m256i th_f0 = _mm256_set1_epi8((char)0xEF);
    const __m256i max_end = _mm256_setr_epi8(
        (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF,
        (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF,
        (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF,
        (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF, (char)0xFF, (char)0xEF, (char)0xDF, (char)0xBF);
    __m256i prev = zero, err = zero, prev_inc = zero;
    #define GS_UTF8_AVX2_STEP(cur_) do { \
        if (_mm256_movemask_epi8((cur_)) == 0) { \
            err = _mm256_or_si256(err, prev_inc); \
            prev_inc = zero; \
        } else { \
            __m256i p16_ = _mm256_permute2x128_si256(prev, (cur_), 0x21); \
            __m256i prev1_ = _mm256_alignr_epi8((cur_), p16_, 15); \
            __m256i prev2_ = _mm256_alignr_epi8((cur_), p16_, 14); \
            __m256i prev3_ = _mm256_alignr_epi8((cur_), p16_, 13); \
            __m256i sc_ = _mm256_and_si256( \
                _mm256_and_si256( \
                    _mm256_shuffle_epi8(b1h, _mm256_and_si256(_mm256_srli_epi16(prev1_, 4), mask0f)), \
                    _mm256_shuffle_epi8(b1l, _mm256_and_si256(prev1_, mask0f))), \
                _mm256_shuffle_epi8(b2h, _mm256_and_si256(_mm256_srli_epi16((cur_), 4), mask0f))); \
            __m256i is_23_ = _mm256_or_si256(_mm256_subs_epu8(prev2_, th_e0), _mm256_subs_epu8(prev3_, th_f0)); \
            __m256i must23_ = _mm256_and_si256(_mm256_cmpgt_epi8(is_23_, zero), mask80); \
            err = _mm256_or_si256(err, _mm256_xor_si256(sc_, must23_)); \
            prev_inc = _mm256_subs_epu8((cur_), max_end); \
        } \
        prev = (cur_); \
    } while (0)
    int64_t i = 0;
    for (; i + 64 <= n; i += 64) {
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(p + i));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(p + i + 32));
        if (_mm256_movemask_epi8(_mm256_or_si256(v0, v1)) == 0) {
            err = _mm256_or_si256(err, prev_inc);
            prev_inc = zero;
            prev = v1;
        } else {
            GS_UTF8_AVX2_STEP(v0);
            GS_UTF8_AVX2_STEP(v1);
        }
    }
    for (; i < n; i += 32) {
        __m256i cur;
        if (GS_LIKELY(i + 32 <= n)) {
            cur = _mm256_loadu_si256((const __m256i *)(p + i));
        } else {
            uint8_t tail[32];
            memset(tail, 0, 32);
            memcpy(tail, p + i, (size_t)(n - i));
            cur = _mm256_loadu_si256((const __m256i *)tail);
        }
        GS_UTF8_AVX2_STEP(cur);
    }
    #undef GS_UTF8_AVX2_STEP
    err = _mm256_or_si256(err, prev_inc);
    return _mm256_testz_si256(err, err) ? 1 : 0;
}
#endif
GS_API uint8_t gs_valid_utf8(sl_u8 s) {
    const uint8_t *p = s.data;
    int64_t n = s.len;
#ifdef GS_SCAN_SSE2
    if (n >= 32 && gs_cpu_avx2) {
        uint8_t ok = gs_valid_utf8_avx2(p, n);
        GS_AVX2_END();
        return ok;
    }
    if (n >= 16 && gs_cpu_ssse3) return gs_valid_utf8_ssse3(p, n);
#elif !defined(__TINYC__) && (defined(__aarch64__) || defined(_M_ARM64)) && !defined(__ARM_BIG_ENDIAN)
    if (n >= 16) {
        static const uint8_t t1h[16] = { 0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x80,0x80,0x80,0x80,0x21,0x01,0x15,0x49 };
        static const uint8_t t1l[16] = { 0xE7,0xA3,0x83,0x83,0x8B,0xCB,0xCB,0xCB,0xCB,0xCB,0xCB,0xCB,0xCB,0xDB,0xCB,0xCB };
        static const uint8_t t2h[16] = { 0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0xE6,0xAE,0xBA,0xBA,0x01,0x01,0x01,0x01 };
        static const uint8_t tend[16] = { 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xEF,0xDF,0xBF };
        const uint8x16_t b1h = vld1q_u8(t1h), b1l = vld1q_u8(t1l), b2h = vld1q_u8(t2h), max_end = vld1q_u8(tend);
        const uint8x16_t m0f = vdupq_n_u8(0x0F), m80 = vdupq_n_u8(0x80), th_e0 = vdupq_n_u8(0xDF), th_f0 = vdupq_n_u8(0xEF);
        uint8x16_t prev = vdupq_n_u8(0), err = vdupq_n_u8(0), prev_inc = vdupq_n_u8(0);
        for (int64_t i = 0; i < n; i += 16) {
            uint8x16_t cur;
            if (GS_LIKELY(i + 16 <= n)) {
                cur = vld1q_u8(p + i);
            } else {
                uint8_t tail[16];
                memset(tail, 0, 16);
                memcpy(tail, p + i, (size_t)(n - i));
                cur = vld1q_u8(tail);
            }
            if (vmaxvq_u8(cur) < 0x80) {
                err = vorrq_u8(err, prev_inc);
            } else {
                uint8x16_t prev1 = vextq_u8(prev, cur, 15), prev2 = vextq_u8(prev, cur, 14), prev3 = vextq_u8(prev, cur, 13);
                uint8x16_t sc = vandq_u8(vandq_u8(vqtbl1q_u8(b1h, vshrq_n_u8(prev1, 4)),
                                                  vqtbl1q_u8(b1l, vandq_u8(prev1, m0f))),
                                         vqtbl1q_u8(b2h, vshrq_n_u8(cur, 4)));
                uint8x16_t is_23 = vorrq_u8(vqsubq_u8(prev2, th_e0), vqsubq_u8(prev3, th_f0));
                uint8x16_t must23 = vandq_u8(vtstq_u8(is_23, is_23), m80);
                err = vorrq_u8(err, veorq_u8(sc, must23));
                prev_inc = vqsubq_u8(cur, max_end);
            }
            prev = cur;
        }
        err = vorrq_u8(err, prev_inc);
        return vmaxvq_u8(err) == 0 ? 1 : 0;
    }
#endif
    int64_t i = 0;
    while (i < n) {
        while (i + 16 <= n) {
            uint64_t a, b;
            memcpy(&a, p + i, 8);
            memcpy(&b, p + i + 8, 8);
            if (((a | b) & 0x8080808080808080ULL) != 0) break;
            i += 16;
        }
        if (i >= n) return 1;
        uint8_t c = p[i];
        if (c < 0x80) { i++; continue; }
        int64_t k = 0;
        uint8_t lo = 0x80, hi = 0xBF;
        if (c >= 0xC2 && c <= 0xDF) k = 2;
        else if (c >= 0xE0 && c <= 0xEF) { k = 3; if (c == 0xE0) lo = 0xA0; else if (c == 0xED) hi = 0x9F; }
        else if (c >= 0xF0 && c <= 0xF4) { k = 4; if (c == 0xF0) lo = 0x90; else if (c == 0xF4) hi = 0x8F; }
        else return 0;
        if (i + k > n) return 0;
        if (p[i + 1] < lo || p[i + 1] > hi) return 0;
        for (int64_t j = 2; j < k; j++) if (p[i + j] < 0x80 || p[i + j] > 0xBF) return 0;
        i += k;
    }
    return 1;
}

/* CP-151: Runtime capability bridge & 6 coarse bulk AVX2 `GS_API` macro-kernels for TinyCC `--fast` / JIT. */
GS_API uint64_t gs_hw_caps_rt(void) {
    return gs_hw_caps_detect();
}

#ifdef GS_SCAN_AVX2
static GS_AVX2 int64_t gs_avx2_count_byte_hw(const uint8_t *p, int64_t n, uint8_t target, int64_t *pos_out) {
    __m256i vt = _mm256_set1_epi8((char)target);
    int64_t i = 0, cnt = 0;
    for (; i + 32 <= n; i += 32) {
        uint32_t m = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(p + i)), vt));
        cnt += gs_popcount((uint64_t)m);
    }
    *pos_out = i;
    return cnt;
}
static GS_AVX2 uint64_t gs_avx2_scan_delim_nl_64_hw(const uint8_t *p, uint8_t sep, uint64_t *nl_out) {
    __m256i v0 = _mm256_loadu_si256((const __m256i *)p);
    __m256i v1 = _mm256_loadu_si256((const __m256i *)(p + 32));
    __m256i vs = _mm256_set1_epi8((char)sep);
    __m256i vn = _mm256_set1_epi8('\n');
    uint64_t dm = (uint64_t)(uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, vs))
                | ((uint64_t)(uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, vs)) << 32);
    *nl_out = (uint64_t)(uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, vn))
            | ((uint64_t)(uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, vn)) << 32);
    return dm;
}
static GS_AVX2 int64_t gs_avx2_json_scan_structural_hw(const uint8_t *p, int64_t n, uint32_t *out, int64_t cap,
                                                       int64_t *off_out, uint64_t *prev_esc_out, uint64_t *prev_str_out) {
    static const uint8_t lo_a[32] = {
        0,0,0,0,0,0,0,0,0,0,1,2,4,8,0,0, 0,0,0,0,0,0,0,0,0,0,1,2,4,8,0,0
    };
    static const uint8_t hi_a[32] = {
        0,0,4,1,0,10,0,10,0,0,0,0,0,0,0,0, 0,0,4,1,0,10,0,10,0,0,0,0,0,0,0,0
    };
    __m256i lo_lut = _mm256_loadu_si256((const __m256i *)lo_a);
    __m256i hi_lut = _mm256_loadu_si256((const __m256i *)hi_a);
    __m256i v_bs = _mm256_set1_epi8('\\');
    __m256i v_qt = _mm256_set1_epi8('"');
    __m256i v_0f = _mm256_set1_epi8(0x0F);
    __m256i v_zero = _mm256_setzero_si256();
    uint64_t prev_escaped = 0, prev_in_str = 0;
    int64_t off = 0, w = 0;
    for (; off + 64 <= n; off += 64) {
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(p + off));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(p + off + 32));
        uint64_t bs = (uint64_t)(uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, v_bs))
                    | ((uint64_t)(uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, v_bs)) << 32);
        uint64_t qt = (uint64_t)(uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, v_qt))
                    | ((uint64_t)(uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, v_qt)) << 32);
        uint64_t escaped = prev_escaped;
        if (bs != 0) {
            uint64_t starts = bs & ~(bs << 1);
            uint64_t even_starts = starts & 0x5555555555555555ULL;
            uint64_t odd_starts  = starts & 0xAAAAAAAAAAAAAAAAULL;
            uint64_t even_carries = bs + even_starts;
            uint64_t odd_carries  = bs + odd_starts;
            uint64_t next_e = (odd_carries < bs) ? 1ULL : 0ULL;
            uint64_t even_ends = even_carries & ~bs;
            uint64_t odd_ends  = odd_carries & ~bs;
            uint64_t odd_esc = (even_ends & 0xAAAAAAAAAAAAAAAAULL) | (odd_ends & 0x5555555555555555ULL);
            if (prev_escaped) {
                uint64_t run0 = (bs + 1ULL) & ~bs;
                if (bs & 1ULL) {
                    odd_esc ^= run0;
                    if (run0 == 0ULL) next_e ^= 1ULL;
                }
            }
            escaped = odd_esc | prev_escaped;
            prev_escaped = next_e;
        } else {
            prev_escaped = 0;
        }
        uint64_t uqt = qt & ~escaped;
        uint64_t in_str = uqt;
        in_str ^= in_str << 1; in_str ^= in_str << 2; in_str ^= in_str << 4;
        in_str ^= in_str << 8; in_str ^= in_str << 16; in_str ^= in_str << 32;
        in_str ^= prev_in_str;
        prev_in_str = (uint64_t)((int64_t)in_str >> 63);
        __m256i s0 = _mm256_and_si256(_mm256_shuffle_epi8(lo_lut, _mm256_and_si256(v0, v_0f)),
                                      _mm256_shuffle_epi8(hi_lut, _mm256_and_si256(_mm256_srli_epi16(v0, 4), v_0f)));
        __m256i s1 = _mm256_and_si256(_mm256_shuffle_epi8(lo_lut, _mm256_and_si256(v1, v_0f)),
                                      _mm256_shuffle_epi8(hi_lut, _mm256_and_si256(_mm256_srli_epi16(v1, 4), v_0f)));
        uint64_t st_raw = (uint64_t)(uint32_t)(~_mm256_movemask_epi8(_mm256_cmpeq_epi8(s0, v_zero)))
                        | ((uint64_t)(uint32_t)(~_mm256_movemask_epi8(_mm256_cmpeq_epi8(s1, v_zero))) << 32);
        uint64_t st = st_raw & ~in_str;
        while (st) {
            if (w >= cap) return -1;
            out[w++] = (uint32_t)(off + gs_ctz(st));
            st &= st - 1;
        }
    }
    *off_out = off;
    *prev_esc_out = prev_escaped;
    *prev_str_out = prev_in_str;
    return w;
}
static GS_AVX2 int64_t gs_avx2_teddy_find_hw(const uint8_t *lo0, const uint8_t *hi0,
                                             const uint8_t *lo1, const uint8_t *hi1, int64_t fp_len,
                                             const uint8_t *hay, int64_t len, int64_t at, uint64_t *mask_out) {
    __m256i vlo0 = _mm256_loadu_si256((const __m256i *)lo0);
    __m256i vhi0 = _mm256_loadu_si256((const __m256i *)hi0);
    __m256i vlo1 = fp_len >= 2 ? _mm256_loadu_si256((const __m256i *)lo1) : _mm256_setzero_si256();
    __m256i vhi1 = fp_len >= 2 ? _mm256_loadu_si256((const __m256i *)hi1) : _mm256_setzero_si256();
    __m256i v0f = _mm256_set1_epi8(0x0F);
    __m256i vz = _mm256_setzero_si256();
    int64_t simd_end = len - (31 + fp_len);
    for (int64_t off = at; off <= simd_end; off += 32) {
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(hay + off));
        __m256i cand = _mm256_and_si256(_mm256_shuffle_epi8(vlo0, _mm256_and_si256(v0, v0f)),
                                        _mm256_shuffle_epi8(vhi0, _mm256_and_si256(_mm256_srli_epi16(v0, 4), v0f)));
        if (fp_len >= 2) {
            __m256i v1 = _mm256_loadu_si256((const __m256i *)(hay + off + 1));
            __m256i c1 = _mm256_and_si256(_mm256_shuffle_epi8(vlo1, _mm256_and_si256(v1, v0f)),
                                          _mm256_shuffle_epi8(vhi1, _mm256_and_si256(_mm256_srli_epi16(v1, 4), v0f)));
            cand = _mm256_and_si256(cand, c1);
        }
        uint32_t hit = (uint32_t)(~_mm256_movemask_epi8(_mm256_cmpeq_epi8(cand, vz)));
        if (hit) {
            *mask_out = (uint64_t)hit;
            return off;
        }
    }
    *mask_out = 0;
    return -1;
}
static GS_AVX2 void gs_avx2_fastscan32_lut4_acc_hw(const uint8_t *lut32, const uint8_t *packed,
                                                   int64_t cbytes, uint32_t *totals) {
    static const int8_t ev_a[32] = { 1,0,1,0,1,0,1,0,1,0,1,0,1,0,1,0, 1,0,1,0,1,0,1,0,1,0,1,0,1,0,1,0 };
    static const int8_t od_a[32] = { 0,1,0,1,0,1,0,1,0,1,0,1,0,1,0,1, 0,1,0,1,0,1,0,1,0,1,0,1,0,1,0,1 };
    __m256i mask_lo = _mm256_set1_epi8(0x0F);
    __m256i mask_even = _mm256_loadu_si256((const __m256i *)ev_a);
    __m256i mask_odd  = _mm256_loadu_si256((const __m256i *)od_a);
    for (int64_t b = 0; b < cbytes; ) {
        int64_t b_end = b + 256;
        if (b_end > cbytes) b_end = cbytes;
        __m256i acc_even = _mm256_setzero_si256();
        __m256i acc_odd  = _mm256_setzero_si256();
        for (; b < b_end; b += 2) {
            __m256i c0 = _mm256_loadu_si256((const __m256i *)(packed + b * 32));
            __m256i c1 = _mm256_loadu_si256((const __m256i *)(packed + (b + 1) * 32));
            const uint8_t *lb = lut32 + b * 64;
            __m256i s0 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(lb)),      _mm256_and_si256(c0, mask_lo));
            __m256i s1 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(lb + 32)), _mm256_and_si256(_mm256_srli_epi16(c0, 4), mask_lo));
            __m256i s2 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(lb + 64)), _mm256_and_si256(c1, mask_lo));
            __m256i s3 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(lb + 96)), _mm256_and_si256(_mm256_srli_epi16(c1, 4), mask_lo));
            __m256i acc_u8 = _mm256_add_epi8(_mm256_add_epi8(s0, s1), _mm256_add_epi8(s2, s3));
            acc_even = _mm256_add_epi16(acc_even, _mm256_maddubs_epi16(acc_u8, mask_even));
            acc_odd  = _mm256_add_epi16(acc_odd,  _mm256_maddubs_epi16(acc_u8, mask_odd));
        }
        int16_t ev[16], od[16];
        _mm256_storeu_si256((__m256i *)ev, acc_even);
        _mm256_storeu_si256((__m256i *)od, acc_odd);
        for (int k = 0; k < 16; k++) {
            totals[k * 2]     += (uint32_t)(uint16_t)ev[k];
            totals[k * 2 + 1] += (uint32_t)(uint16_t)od[k];
        }
    }
}
static GS_AVX2 void gs_avx2_blake3_transpose8(__m256i r0, __m256i r1, __m256i r2, __m256i r3,
                                              __m256i r4, __m256i r5, __m256i r6, __m256i r7, __m256i *out) {
    __m256i t0 = _mm256_unpacklo_epi32(r0, r1), t1 = _mm256_unpackhi_epi32(r0, r1);
    __m256i t2 = _mm256_unpacklo_epi32(r2, r3), t3 = _mm256_unpackhi_epi32(r2, r3);
    __m256i t4 = _mm256_unpacklo_epi32(r4, r5), t5 = _mm256_unpackhi_epi32(r4, r5);
    __m256i t6 = _mm256_unpacklo_epi32(r6, r7), t7 = _mm256_unpackhi_epi32(r6, r7);
    __m256i s0 = _mm256_unpacklo_epi64(t0, t2), s1 = _mm256_unpackhi_epi64(t0, t2);
    __m256i s2 = _mm256_unpacklo_epi64(t1, t3), s3 = _mm256_unpackhi_epi64(t1, t3);
    __m256i s4 = _mm256_unpacklo_epi64(t4, t6), s5 = _mm256_unpackhi_epi64(t4, t6);
    __m256i s6 = _mm256_unpacklo_epi64(t5, t7), s7 = _mm256_unpackhi_epi64(t5, t7);
    out[0] = _mm256_permute2x128_si256(s0, s4, 0x20); out[1] = _mm256_permute2x128_si256(s1, s5, 0x20);
    out[2] = _mm256_permute2x128_si256(s2, s6, 0x20); out[3] = _mm256_permute2x128_si256(s3, s7, 0x20);
    out[4] = _mm256_permute2x128_si256(s0, s4, 0x31); out[5] = _mm256_permute2x128_si256(s1, s5, 0x31);
    out[6] = _mm256_permute2x128_si256(s2, s6, 0x31); out[7] = _mm256_permute2x128_si256(s3, s7, 0x31);
}
static GS_AVX2 void gs_avx2_blake3_hash8_hw(const uint8_t *blk8k, uint64_t base_counter,
                                            const uint32_t *key8, uint32_t flags, uint32_t *out_cvs64) {
    static const uint8_t r16_a[32] = { 2,3,0,1,6,7,4,5,10,11,8,9,14,15,12,13, 2,3,0,1,6,7,4,5,10,11,8,9,14,15,12,13 };
    static const uint8_t r8_a[32]  = { 1,2,3,0,5,6,7,4,9,10,11,8,13,14,15,12, 1,2,3,0,5,6,7,4,9,10,11,8,13,14,15,12 };
    static const uint8_t sched[7][16] = {
        {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},
        {2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8},
        {3,4,10,12,13,2,7,14,6,5,9,0,11,15,8,1},
        {10,7,12,9,14,3,13,15,4,0,11,2,5,8,1,6},
        {12,13,9,11,15,10,14,8,7,2,5,3,0,1,6,4},
        {9,14,11,5,8,12,15,1,13,3,0,10,2,6,4,7},
        {11,15,5,0,1,9,8,6,14,10,2,12,3,4,7,13}
    };
    __m256i rot16 = _mm256_loadu_si256((const __m256i *)r16_a);
    __m256i rot8  = _mm256_loadu_si256((const __m256i *)r8_a);
    __m256i cv[8];
    for (int i = 0; i < 8; i++) cv[i] = _mm256_set1_epi32((int)key8[i]);
    uint32_t tlo_a[8], thi_a[8];
    for (int l = 0; l < 8; l++) {
        uint64_t c = base_counter + (uint64_t)l;
        tlo_a[l] = (uint32_t)c;
        thi_a[l] = (uint32_t)(c >> 32);
    }
    __m256i t_lo = _mm256_loadu_si256((const __m256i *)tlo_a);
    __m256i t_hi = _mm256_loadu_si256((const __m256i *)thi_a);
    __m256i m[16];
    #define GS_B3_G(a,b,c,d,mx,my) do { \
        a = _mm256_add_epi32(_mm256_add_epi32(a, b), mx); \
        d = _mm256_shuffle_epi8(_mm256_xor_si256(d, a), rot16); \
        c = _mm256_add_epi32(c, d); \
        b = _mm256_xor_si256(b, c); b = _mm256_or_si256(_mm256_srli_epi32(b, 12), _mm256_slli_epi32(b, 20)); \
        a = _mm256_add_epi32(_mm256_add_epi32(a, b), my); \
        d = _mm256_shuffle_epi8(_mm256_xor_si256(d, a), rot8); \
        c = _mm256_add_epi32(c, d); \
        b = _mm256_xor_si256(b, c); b = _mm256_or_si256(_mm256_srli_epi32(b, 7), _mm256_slli_epi32(b, 25)); \
    } while (0)
    for (int blk = 0; blk < 16; blk++) {
        int boff = blk * 64;
        gs_avx2_blake3_transpose8(
            _mm256_loadu_si256((const __m256i *)(blk8k + 0*1024 + boff)),
            _mm256_loadu_si256((const __m256i *)(blk8k + 1*1024 + boff)),
            _mm256_loadu_si256((const __m256i *)(blk8k + 2*1024 + boff)),
            _mm256_loadu_si256((const __m256i *)(blk8k + 3*1024 + boff)),
            _mm256_loadu_si256((const __m256i *)(blk8k + 4*1024 + boff)),
            _mm256_loadu_si256((const __m256i *)(blk8k + 5*1024 + boff)),
            _mm256_loadu_si256((const __m256i *)(blk8k + 6*1024 + boff)),
            _mm256_loadu_si256((const __m256i *)(blk8k + 7*1024 + boff)), &m[0]);
        gs_avx2_blake3_transpose8(
            _mm256_loadu_si256((const __m256i *)(blk8k + 0*1024 + boff + 32)),
            _mm256_loadu_si256((const __m256i *)(blk8k + 1*1024 + boff + 32)),
            _mm256_loadu_si256((const __m256i *)(blk8k + 2*1024 + boff + 32)),
            _mm256_loadu_si256((const __m256i *)(blk8k + 3*1024 + boff + 32)),
            _mm256_loadu_si256((const __m256i *)(blk8k + 4*1024 + boff + 32)),
            _mm256_loadu_si256((const __m256i *)(blk8k + 5*1024 + boff + 32)),
            _mm256_loadu_si256((const __m256i *)(blk8k + 6*1024 + boff + 32)),
            _mm256_loadu_si256((const __m256i *)(blk8k + 7*1024 + boff + 32)), &m[8]);
        uint32_t f = flags | (blk == 0 ? 1u : 0u) | (blk == 15 ? 2u : 0u);
        __m256i v0 = cv[0], v1 = cv[1], v2 = cv[2], v3 = cv[3];
        __m256i v4 = cv[4], v5 = cv[5], v6 = cv[6], v7 = cv[7];
        __m256i v8  = _mm256_set1_epi32((int)0x6A09E667u);
        __m256i v9  = _mm256_set1_epi32((int)0xBB67AE85u);
        __m256i v10 = _mm256_set1_epi32((int)0x3C6EF372u);
        __m256i v11 = _mm256_set1_epi32((int)0xA54FF53Au);
        __m256i v12 = t_lo, v13 = t_hi, v14 = _mm256_set1_epi32(64), v15 = _mm256_set1_epi32((int)f);
        for (int r = 0; r < 7; r++) {
            const uint8_t *sc = sched[r];
            GS_B3_G(v0, v4, v8,  v12, m[sc[0]],  m[sc[1]]);
            GS_B3_G(v1, v5, v9,  v13, m[sc[2]],  m[sc[3]]);
            GS_B3_G(v2, v6, v10, v14, m[sc[4]],  m[sc[5]]);
            GS_B3_G(v3, v7, v11, v15, m[sc[6]],  m[sc[7]]);
            GS_B3_G(v0, v5, v10, v15, m[sc[8]],  m[sc[9]]);
            GS_B3_G(v1, v6, v11, v12, m[sc[10]], m[sc[11]]);
            GS_B3_G(v2, v7, v8,  v13, m[sc[12]], m[sc[13]]);
            GS_B3_G(v3, v4, v9,  v14, m[sc[14]], m[sc[15]]);
        }
        cv[0] = _mm256_xor_si256(v0, v8);  cv[1] = _mm256_xor_si256(v1, v9);
        cv[2] = _mm256_xor_si256(v2, v10); cv[3] = _mm256_xor_si256(v3, v11);
        cv[4] = _mm256_xor_si256(v4, v12); cv[5] = _mm256_xor_si256(v5, v13);
        cv[6] = _mm256_xor_si256(v6, v14); cv[7] = _mm256_xor_si256(v7, v15);
    }
    #undef GS_B3_G
    __m256i out_t[8];
    gs_avx2_blake3_transpose8(cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], out_t);
    for (int l = 0; l < 8; l++) _mm256_storeu_si256((__m256i *)(out_cvs64 + l * 8), out_t[l]);
}
#endif

GS_API int64_t gs_avx2_count_byte(sl_u8 s, uint8_t target) {
    int64_t i = 0, cnt = 0;
#ifdef GS_SCAN_AVX2
    if (s.len >= 32 && gs_cpu_avx2) {
        cnt = gs_avx2_count_byte_hw(s.data, s.len, target, &i);
        GS_AVX2_END();
    }
#endif
    for (; i < s.len; i++) if (s.data[i] == target) cnt++;
    return cnt;
}

GS_API uint64_t gs_avx2_scan_delim_nl_64(sl_u8 s, int64_t off, uint8_t sep, uint64_t *nl_out) {
    if (!nl_out) return 0;
    if (off < 0 || off >= s.len) { *nl_out = 0; return 0; }
#ifdef GS_SCAN_AVX2
    if (s.len - off >= 64 && gs_cpu_avx2) {
        uint64_t r = gs_avx2_scan_delim_nl_64_hw(s.data + off, sep, nl_out);
        GS_AVX2_END();
        return r;
    }
#endif
    uint64_t dm = 0, nm = 0;
    int64_t lim = s.len - off;
    if (lim > 64) lim = 64;
    for (int64_t i = 0; i < lim; i++) {
        uint8_t c = s.data[off + i];
        if (c == sep) dm |= (1ULL << i);
        if (c == '\n') nm |= (1ULL << i);
    }
    *nl_out = nm;
    return dm;
}

GS_API int64_t gs_avx2_json_scan_structural(sl_u8 text, uint32_t *out, int64_t out_cap) {
    int64_t off = 0, w = 0;
    uint64_t prev_esc = 0, prev_str = 0;
    if (!out || out_cap < 0) return -1;
#ifdef GS_SCAN_AVX2
    if (text.len >= 64 && gs_cpu_avx2) {
        w = gs_avx2_json_scan_structural_hw(text.data, text.len, out, out_cap, &off, &prev_esc, &prev_str);
        GS_AVX2_END();
        if (w < 0) return -1;
    }
#endif
    int in_s = prev_str != 0;
    int esc = prev_esc != 0 && in_s;
    for (; off < text.len; off++) {
        uint8_t c = text.data[off];
        if (esc) esc = 0;
        else if (c == '\\' && in_s) esc = 1;
        else if (c == '"') in_s = !in_s;
        else if (!in_s && (c == '{' || c == '}' || c == '[' || c == ']' || c == ':' || c == ',')) {
            if (w >= out_cap) return -1;
            out[w++] = (uint32_t)off;
        }
    }
    return w;
}

GS_API int64_t gs_avx2_teddy_find(sl_u8 lo0, sl_u8 hi0, sl_u8 lo1, sl_u8 hi1, int64_t fp_len,
                                  sl_u8 hay, int64_t at, uint64_t *mask_out) {
    if (!mask_out) return -1;
    *mask_out = 0;
    if (at < 0 || fp_len < 1 || fp_len > 2 || lo0.len < 32 || hi0.len < 32 ||
        (fp_len >= 2 && (lo1.len < 32 || hi1.len < 32))) return -1;
#ifdef GS_SCAN_AVX2
    if (hay.len - at >= 31 + fp_len && gs_cpu_avx2) {
        int64_t r = gs_avx2_teddy_find_hw(lo0.data, hi0.data, lo1.data, hi1.data, fp_len,
                                          hay.data, hay.len, at, mask_out);
        GS_AVX2_END();
        return r;
    }
#endif
    return -2;
}

GS_API void gs_avx2_fastscan32_lut4_acc(sl_u8 lut32, sl_u8 packed, int64_t cbytes, uint32_t *totals32) {
    if (!totals32 || cbytes < 0 || (cbytes & 1) != 0 || packed.len / 32 < cbytes || lut32.len / 64 < cbytes) return;
    memset(totals32, 0, 32 * sizeof(uint32_t));
    if (cbytes == 0) return;
#ifdef GS_SCAN_AVX2
    if (gs_cpu_avx2) {
        gs_avx2_fastscan32_lut4_acc_hw(lut32.data, packed.data, cbytes, totals32);
        GS_AVX2_END();
        return;
    }
#endif
    for (int64_t b = 0; b < cbytes; b++) {
        const uint8_t *p = packed.data + b * 32;
        const uint8_t *l0 = lut32.data + b * 64;
        const uint8_t *l1 = l0 + 32;
        for (int k = 0; k < 32; k++) {
            uint8_t lane = (uint8_t)(k & 16);
            totals32[k] += (uint32_t)l0[lane + (p[k] & 15)] + (uint32_t)l1[lane + (p[k] >> 4)];
        }
    }
}

GS_API void gs_avx2_blake3_hash8(sl_u8 blk8k, uint64_t base_counter, const uint32_t *key8, uint32_t flags, uint32_t *out_cvs64) {
    if (!key8 || !out_cvs64 || blk8k.len < 8192) return;
#ifdef GS_SCAN_AVX2
    if (gs_cpu_avx2) {
        gs_avx2_blake3_hash8_hw(blk8k.data, base_counter, key8, flags, out_cvs64);
        GS_AVX2_END();
        return;
    }
#endif
    static const uint32_t iv[4] = { 0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au };
    static const uint8_t sc[7][16] = {
        {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},
        {2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8},
        {3,4,10,12,13,2,7,14,6,5,9,0,11,15,8,1},
        {10,7,12,9,14,3,13,15,4,0,11,2,5,8,1,6},
        {12,13,9,11,15,10,14,8,7,2,5,3,0,1,6,4},
        {9,14,11,5,8,12,15,1,13,3,0,10,2,6,4,7},
        {11,15,5,0,1,9,8,6,14,10,2,12,3,4,7,13}
    };
    #define GS_B3_SG(v,a,b,c,d,mx,my) do { \
        v[a] += v[b] + mx; v[d] = gs_rotr32(v[d] ^ v[a], 16); \
        v[c] += v[d];      v[b] = gs_rotr32(v[b] ^ v[c], 12); \
        v[a] += v[b] + my; v[d] = gs_rotr32(v[d] ^ v[a], 8);  \
        v[c] += v[d];      v[b] = gs_rotr32(v[b] ^ v[c], 7);  \
    } while (0)
    for (int l = 0; l < 8; l++) {
        uint32_t cv[8];
        memcpy(cv, key8, 32);
        uint64_t cnt = base_counter + (uint64_t)l;
        for (int blk = 0; blk < 16; blk++) {
            uint32_t mw[16];
            memcpy(mw, blk8k.data + l * 1024 + blk * 64, 64);
            uint32_t v[16];
            memcpy(v, cv, 32);
            v[8] = iv[0]; v[9] = iv[1]; v[10] = iv[2]; v[11] = iv[3];
            v[12] = (uint32_t)cnt; v[13] = (uint32_t)(cnt >> 32); v[14] = 64u;
            v[15] = flags | (blk == 0 ? 1u : 0u) | (blk == 15 ? 2u : 0u);
            for (int r = 0; r < 7; r++) {
                GS_B3_SG(v, 0,4,8,12,  mw[sc[r][0]],  mw[sc[r][1]]);
                GS_B3_SG(v, 1,5,9,13,  mw[sc[r][2]],  mw[sc[r][3]]);
                GS_B3_SG(v, 2,6,10,14, mw[sc[r][4]],  mw[sc[r][5]]);
                GS_B3_SG(v, 3,7,11,15, mw[sc[r][6]],  mw[sc[r][7]]);
                GS_B3_SG(v, 0,5,10,15, mw[sc[r][8]],  mw[sc[r][9]]);
                GS_B3_SG(v, 1,6,11,12, mw[sc[r][10]], mw[sc[r][11]]);
                GS_B3_SG(v, 2,7,8,13,  mw[sc[r][12]], mw[sc[r][13]]);
                GS_B3_SG(v, 3,4,9,14,  mw[sc[r][14]], mw[sc[r][15]]);
            }
            for (int k = 0; k < 8; k++) cv[k] = v[k] ^ v[k + 8];
        }
        memcpy(out_cvs64 + l * 8, cv, 32);
    }
    #undef GS_B3_SG
}

/* The shortest digits of a finite double (runtime_ext.h). */
GS_API int64_t gs_f64_digits(double x, sl_u8 dig, int64_t *point) {
    uint64_t b, frac;
    char buf[20];
    int k, n, bexp;
    if (x != x || isinf(x) || x == 0) return 0;
    memcpy(&b, &x, sizeof b);
    bexp = (int)(b >> 52) & 0x7FF;
    frac = b & (((uint64_t)1 << 52) - 1);
    n = gs_float_digits(bexp ? frac | (uint64_t)1 << 52 : frac, (bexp ? bexp - 1 : 0) - 1074,
                        53, -1074, buf, &k);
    if (n > dig.len) n = (int)dig.len;
    memcpy(dig.data, buf, (size_t)n);
    *point = k;
    return n;
}

/* ---- Dynamic externs: the libraries the program's extern blocks name ---- */

/* The spelling this platform opens for a library, UTF-8 in buf (GS_OS_PATH_MAX
   bytes): the sidecar's for the platform, else the block's name. A last
   component without a dot takes the platform's library form (SDL2 is
   SDL2.dll, libSDL2.dylib, libSDL2.so); a spelling with a separator, unless
   absolute, is under the resource directory; a bare one goes to the loader's
   search as it is. 0 where it does not fit or the resource directory is not
   known. */
static int gs_dl_spelling(const gs_dllib *lib, char *buf) {
#ifdef _WIN32
    const char *s = lib->onwindows, *prefix = "", *suffix = ".dll";
#elif defined(__APPLE__)
    const char *s = lib->onmacos, *prefix = "lib", *suffix = ".dylib";
#else
    const char *s = lib->onlinux, *prefix = "lib", *suffix = ".so";
#endif
    if (!s) s = lib->name;
    size_t len = strlen(s), dir = 0;
    for (size_t i = 0; i < len; i++) {
        int sep = s[i] == '/';
#ifdef _WIN32
        sep = sep || s[i] == '\\';
#endif
        if (sep) dir = i + 1;
    }
    const char *leaf = s + dir;
    int bare = !strchr(leaf, '.');
    int absolute = s[0] == '/';
#ifdef _WIN32
    int drive = (s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z');
    absolute = absolute || s[0] == '\\' || (len >= 2 && drive && s[1] == ':');
#endif
    char root[GS_OS_PATH_MAX];
    root[0] = 0;
    if (dir && !absolute) {
        gs_os_char native[GS_OS_PATH_MAX];
        int n = gs_os_resource_native(native);
        if (!n) return 0;
#ifdef _WIN32
        n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, native, n, root, GS_OS_PATH_MAX - 1,
                                NULL, NULL);
        if (n <= 0) return 0;
        root[n] = 0;
#else
        memcpy(root, native, (size_t)n + 1);
#endif
    }
    int n = snprintf(buf, GS_OS_PATH_MAX, "%s%.*s%s%s%s", root, (int)dir, s, bare ? prefix : "",
                     leaf, bare ? suffix : "");
    return n > 0 && n < GS_OS_PATH_MAX ? n : 0;
}

GS_API void gs_dl_bind(const gs_dllib *libs, int64_t nlibs, const gs_dlbind *binds,
                       int64_t nbinds) {
    for (int64_t l = 0; l < nlibs; l++) {
        char spelling[GS_OS_PATH_MAX], msg[GS_OS_PATH_MAX + 512];
        if (!gs_dl_spelling(&libs[l], spelling)) {
            snprintf(msg, sizeof msg, "cannot load %s: its path does not fit or is not known",
                     libs[l].name);
            gs_panic(msg);
        }
#ifdef _WIN32
        sl_u8 utf8 = { (uint8_t *)spelling, (int64_t)strlen(spelling) };
        wchar_t wide[GS_OS_PATH_MAX];
        HMODULE h = NULL;
        if (gs_os_native(utf8, wide) >= 0) {
            /* A path, the resource directory's or an absolute one: the
               libraries it depends on are looked for beside it first, as
               a library shipped with its dependencies under lib/ needs.
               That search wants backslashes. A bare name keeps the
               loader's own search. */
            int path = 0;
            for (wchar_t *c = wide; *c; c++)
                if (*c == L'/' || *c == L'\\') { *c = L'\\'; path = 1; }
            h = path ? LoadLibraryExW(wide, NULL, LOAD_WITH_ALTERED_SEARCH_PATH) : LoadLibraryW(wide);
        }
        if (!h) {
            snprintf(msg, sizeof msg, "cannot load %s (%s): Windows error %u", libs[l].name,
                     spelling, (unsigned)GetLastError());
            gs_panic(msg);
        }
#elif defined(__wasi__) || defined(__wasm__)
        (void)binds; (void)nbinds;
        snprintf(msg, sizeof msg, "cannot load %s: dynamic loading is unsupported on WASI", libs[l].name);
        gs_panic(msg);
#else
        void *h = dlopen(spelling, RTLD_NOW | RTLD_LOCAL);
        if (!h) {
            const char *why = dlerror();
            snprintf(msg, sizeof msg, "cannot load %s (%s): %s", libs[l].name, spelling,
                     why ? why : "unknown error");
            gs_panic(msg);
        }
#endif
#if !defined(__wasi__) && !defined(__wasm__)
        for (int64_t b = 0; b < nbinds; b++) {
            if (binds[b].lib != l) continue;
#ifdef _WIN32
            void *f = (void *)GetProcAddress(h, binds[b].sym);
#else
            void *f = dlsym(h, binds[b].sym);
#endif
            if (!f) {
                snprintf(msg, sizeof msg, "%s (%s) has no symbol %s", libs[l].name, spelling,
                         binds[b].sym);
                gs_panic(msg);
            }
            *binds[b].slot = f;
        }
#endif
    }
}

GS_API void gs_os_arg(int64_t i, gs_rref out) {
    if (i < 0 || i >= gs_argc) return;
    const char *a = gs_argv[i];
#ifdef _WIN32
    /* main's argv is in the ANSI code page. The program gets it in UTF-8,
       the encoding of its paths, by way of UTF-16, which holds every
       character of the code page. */
    int n = MultiByteToWideChar(CP_ACP, 0, a, -1, NULL, 0);
    wchar_t *w = n > 0 ? (wchar_t *)malloc((size_t)n * sizeof *w) : NULL;
    int ok = w && MultiByteToWideChar(CP_ACP, 0, a, -1, w, n) == n &&
             gs_os_append_wide(out, w, n - 1);
    free(w);
    if (ok) return;
#endif
    gs_bld_append(out, a, (int64_t)strlen(a));
}

GS_API uint8_t gs_os_getenv(sl_u8 name, gs_rref out) {
    gs_os_char nm[GS_OS_PATH_MAX];
    if (gs_os_native(name, nm) < 0) return 0;
#ifdef _WIN32
    /* The environment holds UTF-16, which getenv would hand out in the ANSI
       code page. A value can change size between the calls. */
    wchar_t small[512], *v = small;
    DWORD cap = 512, len;
    for (;;) {
        SetLastError(0);
        len = GetEnvironmentVariableW(nm, v, cap);
        if (len < cap) break;
        if (v != small) free(v);
        cap = len;
        v = (wchar_t *)malloc(cap * sizeof *v);
        if (!v) return 0;
    }
    /* Zero is also the length of an empty value. */
    int ok = (len > 0 || GetLastError() != ERROR_ENVVAR_NOT_FOUND) &&
             gs_os_append_wide(out, v, (int)len);
    if (v != small) free(v);
    return ok ? 1 : 0;
#else
    const char *v = getenv(nm);
    if (!v) return 0;
    gs_bld_append(out, v, (int64_t)strlen(v));
    return 1;
#endif
}

/* os.list_sep: the separator of the entries of a list of paths such as
   PATH's (on Windows ':' follows a drive letter). */
GS_API uint8_t gs_os_list_sep(void) {
#ifdef _WIN32
    return ';';
#else
    return ':';
#endif
}

/* os.home_dir: the user's home directory, $HOME, or %USERPROFILE% on
   Windows; false, with nothing appended, where it is not set or empty. */
GS_API uint8_t gs_os_home_dir(gs_rref out) {
#ifdef _WIN32
    static const char name[] = "USERPROFILE";
#else
    static const char name[] = "HOME";
#endif
    sl_u8 n = { (uint8_t *)name, (int64_t)sizeof name - 1 };
    int64_t before = out.hdr->len;
    return gs_os_getenv(n, out) && out.hdr->len > before;
}

/* Wall-clock time in nanoseconds since the Unix epoch. */
GS_API int64_t gs_os_time_ns(void) {
    /* Neither branch uses C11's timespec_get: the Microsoft C runtime tcc
       links against does not have it, and glibc hides it from a compiler
       announcing C99, which tcc also is. */
#ifdef _WIN32
    /* Windows counts 100 ns ticks from 1601; the offset to the Unix epoch is
       a constant. */
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    return (int64_t)(t - 116444736000000000ull) * 100;
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
#endif
}

/* A monotonic clock in nanoseconds, for measuring intervals.
   Win32 M3 (Bruce Dawson): cache QPC frequency once & use exact integer math
   (avoids >53-bit double precision loss & redundant syscall, 1.41x faster). */
GS_API int64_t gs_os_clock_ns(void) {
#ifdef _WIN32
    static volatile LONGLONG gs_qpc_freq = 0;
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    LONGLONG freq_s = __atomic_load_n(&gs_qpc_freq, __ATOMIC_ACQUIRE);
#elif defined(_MSC_VER) && defined(_M_ARM64)
    LONGLONG freq_s = (LONGLONG)__ldar64((volatile unsigned __int64 *)&gs_qpc_freq);
#elif defined(_MSC_VER) && defined(_M_X64)
    LONGLONG freq_s = __iso_volatile_load64((const volatile __int64 *)&gs_qpc_freq);
    _ReadWriteBarrier();
#else
    LONGLONG freq_s = InterlockedCompareExchange64(&gs_qpc_freq, 0, 0);
#endif
    if (freq_s <= 0) {
        LARGE_INTEGER f;
        QueryPerformanceFrequency(&f);
        freq_s = f.QuadPart > 0 ? f.QuadPart : 10000000LL;
        InterlockedExchange64(&gs_qpc_freq, freq_s);
    }
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    uint64_t q = c.QuadPart > 0 ? (uint64_t)c.QuadPart : 0ULL;
    uint64_t freq = (uint64_t)freq_s;
    if (freq == 10000000ULL) return (int64_t)(q * 100ULL);
    if (freq <= 9000000000ULL) {
        return (int64_t)((q / freq) * 1000000000ULL + ((q % freq) * 1000000000ULL) / freq);
    }
    return (int64_t)((double)q * 1e9 / (double)freq);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
#endif
}

#ifdef _WIN32
/* High-resolution WaitableTimer (Win10 1803+) avoiding 15.6 ms Sleep(1) quantization
   with zero system-wide timeBeginPeriod(1) battery pollution. Resolves both kernel32
   entry points dynamically so TinyCC needs no extra imports, caches pre-1803 fallback
   on ERROR_INVALID_PARAMETER, and requests least-privilege TIMER_MODIFY_STATE|SYNCHRONIZE. */
static int gs_win_sleep_hires_ms(int64_t ms) {
    typedef HANDLE (WINAPI *gs_cwte_fn)(LPSECURITY_ATTRIBUTES, LPCWSTR, DWORD, DWORD);
    typedef BOOL (WINAPI *gs_swt_fn)(HANDLE, const LARGE_INTEGER *, LONG, PVOID, PVOID, BOOL);
    static volatile LONG state = 0; /* 0 = init, 1 = busy, 2 = ready, 3 = unsupported */
    static gs_cwte_fn f_cwte = NULL;
    static gs_swt_fn f_swt = NULL;
    LONG st = InterlockedCompareExchange(&state, 0, 0);
    if (st == 3) return 0;
    if (st != 2) {
        if (InterlockedCompareExchange(&state, 1, 0) == 0) {
            HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
            if (k32) {
                f_cwte = (gs_cwte_fn)(void *)GetProcAddress(k32, "CreateWaitableTimerExW");
                f_swt = (gs_swt_fn)(void *)GetProcAddress(k32, "SetWaitableTimer");
            }
            InterlockedExchange(&state, (f_cwte && f_swt) ? 2 : 3);
        } else {
            while ((st = InterlockedCompareExchange(&state, 0, 0)) == 1) Sleep(0);
            if (st != 2) return 0;
        }
    }
    if (!f_cwte || !f_swt) return 0;
    /* CREATE_WAITABLE_TIMER_MANUAL_RESET (0x1) | CREATE_WAITABLE_TIMER_HIGH_RESOLUTION (0x2) */
    HANDLE h = f_cwte(NULL, NULL, 0x00000003u, TIMER_MODIFY_STATE | SYNCHRONIZE);
    if (!h) {
        if (GetLastError() == ERROR_INVALID_PARAMETER) InterlockedExchange(&state, 3);
        return 0;
    }
    LARGE_INTEGER due;
    due.QuadPart = -(ms * 10000LL); /* 100 ns units, negative = relative */
    int ok = f_swt(h, &due, 0, NULL, NULL, FALSE) != 0;
    if (ok) WaitForSingleObject(h, INFINITE);
    CloseHandle(h);
    return ok;
}
#endif

GS_API void gs_os_sleep_ms(int64_t ms) {
    if (ms <= 0) return;
#ifdef _WIN32
    /* Use high-res waitable timer up to 1e9 ms (~11.5 d; prevents ms * 10000LL overflow). */
    if (ms <= 1000000000LL && gs_win_sleep_hires_ms(ms)) return;
    /* Sleep takes 32 bits, the largest of them meaning INFINITE: a longer
       sleep goes in parts. */
    while (ms > 0) {
        DWORD part = ms > 0x7fffffff ? 0x7fffffff : (DWORD)ms;
        Sleep(part);
        ms -= part;
    }
#else
    /* A signal whose handler runs ends nanosleep early (EINTR), SA_RESTART
       or not: a profiler's SIGPROF, a SIGCHLD handler. The sleep goes on to
       a deadline on the monotonic clock rather than for what nanosleep says
       is left, which loses the time each handler takes. */
    struct timespec end, now, ts;
    ts.tv_sec = (time_t)(ms / 1000);
    ts.tv_nsec = (long)((ms % 1000) * 1000000);
    clock_gettime(CLOCK_MONOTONIC, &end);
    end.tv_sec += ts.tv_sec;
    end.tv_nsec += ts.tv_nsec;
    if (end.tv_nsec >= 1000000000) {
        end.tv_sec++;
        end.tv_nsec -= 1000000000;
    }
    while (nanosleep(&ts, NULL) != 0 && errno == EINTR) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        ts.tv_sec = end.tv_sec - now.tv_sec;
        ts.tv_nsec = end.tv_nsec - now.tv_nsec;
        if (ts.tv_nsec < 0) {
            ts.tv_sec--;
            ts.tv_nsec += 1000000000;
        }
        if (ts.tv_sec < 0) break;
    }
#endif
}

/* Cryptographically secure random bytes from the OS into p[0..n): 1, or 0
   if it gives none. Windows: ProcessPrng (bcryptprimitives.dll, Windows 10
   and later, what Go and Rust use), else RtlGenRandom (advapi32.dll's
   SystemFunction036), each looked up when first needed, so that a program
   links no library beyond the runtime's (TinyCC's .def files list neither).
   Apple: arc4random_buf(3), which never fails; the iOS SDK declares no
   getentropy. Elsewhere getentropy(3), 256 bytes a call, else /dev/urandom. */
#ifdef _WIN32
typedef BOOL (WINAPI *gs_os_process_prng)(PBYTE, SIZE_T);
typedef BOOLEAN (WINAPI *gs_os_rtl_gen_random)(PVOID, ULONG);

/* A function of a system DLL: from the copy already loaded, else from one
   loaded out of System32 only, as Go does. bcryptprimitives.dll is not a
   KnownDLL, so a plain LoadLibraryW would look in the application's
   directory first, and a DLL placed there would supply the program's keys. */
static FARPROC gs_os_system_proc(const wchar_t *dll, const char *name) {
    HMODULE h = GetModuleHandleW(dll);
    if (!h) h = LoadLibraryExW(dll, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    return h ? GetProcAddress(h, name) : NULL;
}

static int gs_os_entropy(uint8_t *p, size_t n) {
    /* The function pointers themselves are published, with full barriers,
       so a thread that sees one sees it whole (ARM64 too). Workers racing
       the first call each look it up and find the same function. */
    static PVOID volatile prng_fn, rtl_fn;
    gs_os_process_prng prng = (gs_os_process_prng)InterlockedCompareExchangePointer(&prng_fn, NULL, NULL);
    gs_os_rtl_gen_random rtl = (gs_os_rtl_gen_random)InterlockedCompareExchangePointer(&rtl_fn, NULL, NULL);
    if (!prng && !rtl) {
        prng = (gs_os_process_prng)gs_os_system_proc(L"bcryptprimitives.dll", "ProcessPrng");
        if (prng) InterlockedExchangePointer(&prng_fn, (PVOID)prng);
        else {
            rtl = (gs_os_rtl_gen_random)gs_os_system_proc(L"advapi32.dll", "SystemFunction036");
            if (rtl) InterlockedExchangePointer(&rtl_fn, (PVOID)rtl);
        }
    }
    /* ProcessPrng always returns TRUE. */
    if (prng) return prng(p, n) ? 1 : 0;
    if (!rtl) return 0;
    while (n > 0) {
        ULONG part = n > 0x40000000u ? 0x40000000u : (ULONG)n;
        if (!rtl(p, part)) return 0;
        p += part;
        n -= part;
    }
    return 1;
}
#elif defined(__APPLE__)
static int gs_os_entropy(uint8_t *p, size_t n) {
    arc4random_buf(p, n);
    return 1;
}
#else
static int gs_os_entropy(uint8_t *p, size_t n) {
    size_t done = 0;
#if !defined(__ANDROID__) || !defined(__ANDROID_API__) || __ANDROID_API__ >= 28
    /* getentropy waits until the kernel's generator is seeded. When it
       fails (a kernel before Linux 3.17, or a sandbox that denies
       getrandom) there is no fallback: early in boot /dev/urandom answers
       before the generator is seeded (random(4)), and those bytes could
       become a key or a nonce. */
    while (done < n) {
        size_t part = n - done > 256 ? 256 : n - done;
        if (getentropy(p + done, part) != 0) return 0;
        done += part;
    }
    return 1;
#else
    /* Bionic declares getentropy from API 28 on, and Android targets
       before that see nothing to declare. An app starts long after boot,
       when the generator behind /dev/urandom has been seeded. */
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return 0;
    while (done < n) {
        size_t got = fread(p + done, 1, n - done, f);
        if (got == 0) break;
        done += got;
    }
    fclose(f);
    return done == n;
#endif
}
#endif

GS_API uint8_t gs_os_random_bytes(sl_u8 out) {
    if (out.len <= 0) return 1;
    return (uint8_t)gs_os_entropy(out.data, (size_t)out.len);
}

/* Entropy for seeding a PRNG: the OS's, as random_bytes takes it; if it
   gives none, a splitmix64 mix of the clocks, the process id and an
   address, which is not cryptographic. */
static uint64_t gs_os_mix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15u;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9u;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebu;
    return x ^ (x >> 31);
}

GS_API uint64_t gs_os_random_u64(void) {
    uint64_t v = 0;
    if (gs_os_entropy((uint8_t *)&v, sizeof v)) return v;
    /* Which call this is, counted atomically: workers calling at once each
       get a count of their own. */
#ifdef _WIN32
    static volatile LONG64 counter;
    uint64_t count = (uint64_t)InterlockedIncrement64(&counter);
#else
    static uint64_t counter;
    uint64_t count = __atomic_add_fetch(&counter, 1, __ATOMIC_SEQ_CST);
#endif
    uint64_t seed = (uint64_t)gs_os_time_ns();
    seed = gs_os_mix64(seed ^ (uint64_t)gs_os_clock_ns());
#ifdef _WIN32
    seed = gs_os_mix64(seed ^ (uint64_t)GetCurrentProcessId());
#endif
    seed = gs_os_mix64(seed ^ (uint64_t)(uintptr_t)&counter);
    return gs_os_mix64(seed ^ count);
}

/* ---------------------------------------------------------------------------
   std's slice_pool (stdlib/slice_pool_internal.goose) keeps the span tree
   of runtime_impl.h's gs_spans_* in nodes of its own and a `tree` field for
   the header, both of which the program can write. These are those
   functions, taking the nodes as its externs pass them and the header
   apart from them, as `hd`, and with everything read from the tree checked
   before it is used: a node number must be one of the nodes past node 0
   (GS_SPBADNUM), an entry count must fit the node it is read from as a leaf
   or inner node, a height must fit a path, and an entry moved into or out
   of a node must be one it has room for or holds. A node reached at two
   levels of a path, or one the chain hands out while it is in the tree,
   keeps every access inside the nodes: each count these write fits a leaf,
   and the counts that index an inner node's children are checked where
   they are read. Sums of stored indices and counts wrap. A check that fails
   aborts (GS_E_SPANTREE); a wrong tree that passes them hands out wrong
   spans, which slice_pool checks against its length. New nodes start
   zeroed, as a pushed `node { .. }` would. reusable[]'s freelist is out of
   the program's reach, so it keeps the unchecked functions, and this copy
   goes when reusable[] does. It is here, not beside them, because the
   externs take a gs_rref, which runtime_ext.h defines. */

typedef struct {
    gs_sphead *hd;
    uint8_t *base;
    int64_t *n;
    uint8_t **top;
    gs_stack *stk;
    const gs_loc *at;    /* The call that a corrupt tree is reported at. */
    int64_t h, node[GS_SPAN_DEPTH], pos[GS_SPAN_DEPTH];
} gs_spcpath;

#define GS_SPCHEAD(p) ((p)->hd)
#define GS_SPSUM(a, b) ((int64_t)((uint64_t)(a) + (uint64_t)(b)))

/* Macros rather than functions, which TinyCC would call at every level. */
#define GS_SPBADNUM(p, i) ((uint64_t)(i) - 1 >= (uint64_t)*(p)->n - 1)
#define GS_SPBADIN(p, i) (GS_SPBADNUM(p, i) || (uint64_t)GS_SPINNER(p, i)->n - 1 >= GS_SPAN_FAN)
#define GS_SPBADLEAF(p, i) (GS_SPBADNUM(p, i) || (uint64_t)GS_SPLEAF(p, i)->n > GS_SPAN_LEAF)
#define GS_SPBADH(h) ((uint64_t)(h) >= GS_SPAN_DEPTH)

static GS_NORETURN void gs_spc_corrupt(const gs_spcpath *p) {
    gs_abort(GS_E_SPANTREE, p->at->file, p->at->line);
}

#define GS_SPSTART(p, tree, nodes, loc) \
    ((p)->hd = (gs_sphead *)(tree), (p)->base = (nodes).hdr->base, (p)->n = &(nodes).hdr->len, \
     (p)->top = &(nodes).stk->top, (p)->stk = (nodes).stk, (p)->at = (loc))

static int64_t gs_spc_newnode(gs_spcpath *p) {
    int64_t i = GS_SPCHEAD(p)->chain;
    if (i) {
        if (GS_SPBADNUM(p, i)) gs_spc_corrupt(p);
        GS_SPCHEAD(p)->chain = GS_SPLEAF(p, i)->link;
        return i;
    }
    GS_RESERVE(p->stk, *p->top, GS_SPAN_NODE);
    i = (*p->n)++;
    memset(GS_SPLEAF(p, i), 0, GS_SPAN_NODE);
    *p->top += GS_SPAN_NODE;
    return i;
}

static void gs_spc_dropnode(gs_spcpath *p, int64_t i) {
    GS_SPLEAF(p, i)->link = GS_SPCHEAD(p)->chain;
    GS_SPCHEAD(p)->chain = i;
}

static void gs_spc_open(const gs_spcpath *p, gs_spleaf *lf, int64_t s) {
    int64_t j;
    if ((uint64_t)lf->n >= GS_SPAN_LEAF || (uint64_t)s > (uint64_t)lf->n) gs_spc_corrupt(p);
    for (j = lf->n; j > s; j--) {
        lf->idx[j] = lf->idx[j - 1];
        lf->cnt[j] = lf->cnt[j - 1];
    }
    lf->n++;
}

static void gs_spc_close(const gs_spcpath *p, gs_spleaf *lf, int64_t s) {
    int64_t j;
    if ((uint64_t)s >= (uint64_t)lf->n) gs_spc_corrupt(p);
    lf->n--;
    for (j = s; j < lf->n; j++) {
        lf->idx[j] = lf->idx[j + 1];
        lf->cnt[j] = lf->cnt[j + 1];
    }
}

static void gs_spc_openin(const gs_spcpath *p, gs_spinner *in, int64_t s) {
    int64_t j;
    if ((uint64_t)in->n >= GS_SPAN_FAN || (uint64_t)s > (uint64_t)in->n) gs_spc_corrupt(p);
    for (j = in->n; j > s; j--) {
        in->key[j] = in->key[j - 1];
        in->max[j] = in->max[j - 1];
        in->child[j] = in->child[j - 1];
    }
    in->n++;
}

static void gs_spc_closein(const gs_spcpath *p, gs_spinner *in, int64_t s) {
    int64_t j;
    if (in->n > GS_SPAN_FAN || (uint64_t)s >= (uint64_t)in->n) gs_spc_corrupt(p);
    in->n--;
    for (j = s; j < in->n; j++) {
        in->key[j] = in->key[j + 1];
        in->max[j] = in->max[j + 1];
        in->child[j] = in->child[j + 1];
    }
}

static int64_t gs_spc_max(gs_spcpath *p, int64_t i, int leaf, int64_t stop) {
    return leaf ? gs_sp_most(GS_SPLEAF(p, i)->cnt, GS_SPLEAF(p, i)->n, stop)
                : gs_sp_most(GS_SPINNER(p, i)->max, GS_SPINNER(p, i)->n, stop);
}

static int64_t gs_spc_key(gs_spcpath *p, int64_t i, int leaf) {
    return leaf ? GS_SPLEAF(p, i)->idx[0] : GS_SPINNER(p, i)->key[0];
}

static void gs_spc_fix(gs_spcpath *p, int64_t l, int64_t was, int64_t now) {
    for (; l > 0; l--) {
        gs_spinner *in = GS_SPINNER(p, p->node[l - 1]);
        int64_t k = p->pos[l - 1], c = p->node[l], m = in->max[k];
        int leaf = l == p->h;
        int64_t key = gs_spc_key(p, c, leaf);
        int64_t nm = now >= m ? now : was < m ? m : gs_spc_max(p, c, leaf, was);
        if (in->key[k] == key && nm == m) return;
        in->key[k] = key;
        in->max[k] = nm;
        was = m;
        now = nm;
    }
}

static int64_t gs_spc_find(gs_spcpath *p, int64_t idx) {
    int64_t l, i = GS_SPCHEAD(p)->root, k;
    gs_spleaf *lf;
    p->h = GS_SPCHEAD(p)->height;
    if (GS_SPBADH(p->h)) gs_spc_corrupt(p);
    for (l = 0; l < p->h; l++) {
        gs_spinner *in;
        if (GS_SPBADIN(p, i)) gs_spc_corrupt(p);
        in = GS_SPINNER(p, i);
        for (k = 1; k < in->n && in->key[k] <= idx; k++) {}
        p->node[l] = i;
        p->pos[l] = k - 1;
        i = in->child[k - 1];
    }
    p->node[p->h] = i;
    if (GS_SPBADLEAF(p, i)) gs_spc_corrupt(p);
    lf = GS_SPLEAF(p, i);
    for (k = 0; k < lf->n && lf->idx[k] <= idx; k++) {}
    p->pos[p->h] = k - 1;
    return k - 1;
}

static void gs_spc_newroot(gs_spcpath *p, int64_t a, int64_t b, int leaf) {
    int64_t r = gs_spc_newnode(p);
    gs_spinner *rn = GS_SPINNER(p, r);
    rn->n = 2;
    rn->key[0] = gs_spc_key(p, a, leaf);
    rn->max[0] = gs_spc_max(p, a, leaf, INT64_MAX);
    rn->child[0] = a;
    rn->key[1] = gs_spc_key(p, b, leaf);
    rn->max[1] = gs_spc_max(p, b, leaf, INT64_MAX);
    rn->child[1] = b;
    GS_SPCHEAD(p)->root = r;
    GS_SPCHEAD(p)->height++;
}

static void gs_spc_addchild(gs_spcpath *p, int64_t l, int64_t k, int64_t child, int leaf) {
    for (;;) {
        gs_spinner *in = GS_SPINNER(p, p->node[l]), *o = in;
        int64_t key = gs_spc_key(p, child, leaf), max = gs_spc_max(p, child, leaf, INT64_MAX);
        int64_t s = k, nn = 0;
        if (in->n == GS_SPAN_FAN) {
            int64_t half = GS_SPAN_FAN / 2;
            gs_spinner *r;
            nn = gs_spc_newnode(p);
            if (nn == p->node[l]) gs_spc_corrupt(p);
            r = GS_SPINNER(p, nn);
            r->n = in->n - half;
            memcpy(r->key, in->key + half, (size_t)r->n * 8);
            memcpy(r->max, in->max + half, (size_t)r->n * 8);
            memcpy(r->child, in->child + half, (size_t)r->n * 8);
            in->n = half;
            if (k > half) {
                o = r;
                s = k - half;
            }
        }
        gs_spc_openin(p, o, s);
        o->key[s] = key;
        o->max[s] = max;
        o->child[s] = child;
        if (!nn) {
            gs_spc_fix(p, l, 0, max);
            return;
        }
        if (l == 0) {
            gs_spc_newroot(p, p->node[0], nn, 0);
            return;
        }
        gs_spc_fix(p, l, INT64_MAX, 0);
        child = nn;
        leaf = 0;
        k = p->pos[l - 1] + 1;
        l--;
    }
}

static void gs_spc_insert(gs_spcpath *p, int64_t k, int64_t idx, int64_t cnt) {
    gs_spleaf *lf = GS_SPLEAF(p, p->node[p->h]), *o = lf;
    int64_t s = k, nn = 0;
    if (lf->n == GS_SPAN_LEAF) {
        int64_t half = GS_SPAN_LEAF / 2;
        gs_spleaf *r;
        nn = gs_spc_newnode(p);
        if (nn == p->node[p->h]) gs_spc_corrupt(p);
        r = GS_SPLEAF(p, nn);
        r->n = lf->n - half;
        memcpy(r->idx, lf->idx + half, (size_t)r->n * 8);
        memcpy(r->cnt, lf->cnt + half, (size_t)r->n * 8);
        lf->n = half;
        if (k > half) {
            o = r;
            s = k - half;
        }
    }
    gs_spc_open(p, o, s);
    o->idx[s] = idx;
    o->cnt[s] = cnt;
    if (!nn) {
        gs_spc_fix(p, p->h, 0, cnt);
    } else if (p->h == 0) {
        gs_spc_newroot(p, p->node[0], nn, 1);
    } else {
        gs_spc_fix(p, p->h, INT64_MAX, 0);
        gs_spc_addchild(p, p->h - 1, p->pos[p->h - 1] + 1, nn, 1);
    }
}

static void gs_spc_delete(gs_spcpath *p, int64_t k) {
    gs_spleaf *lf = GS_SPLEAF(p, p->node[p->h]);
    int64_t c = lf->cnt[k], l;
    gs_spc_close(p, lf, k);
    if (lf->n > 0 || p->h == 0) {
        gs_spc_fix(p, p->h, c, 0);
        return;
    }
    gs_spc_dropnode(p, p->node[p->h]);
    for (l = p->h - 1;; l--) {
        gs_spinner *in = GS_SPINNER(p, p->node[l]);
        int64_t e = p->pos[l], m = in->max[e];
        gs_spc_closein(p, in, e);
        if (in->n > 0) {
            gs_spc_fix(p, l, m, 0);
            break;
        }
        /* A root of one child, which the functions never leave. */
        if (l == 0) gs_spc_corrupt(p);
        gs_spc_dropnode(p, p->node[l]);
    }
    while (GS_SPCHEAD(p)->height > 0) {
        int64_t r = GS_SPCHEAD(p)->root;
        if (GS_SPBADNUM(p, r)) gs_spc_corrupt(p);
        if (GS_SPINNER(p, r)->n != 1) break;
        GS_SPCHEAD(p)->root = GS_SPINNER(p, r)->child[0];
        GS_SPCHEAD(p)->height--;
        gs_spc_dropnode(p, r);
    }
}

static void gs_spc_take(gs_spcpath *p, int64_t k, int64_t cnt) {
    gs_spleaf *lf = GS_SPLEAF(p, p->node[p->h]);
    int64_t c = lf->cnt[k];
    if (c <= cnt) {
        gs_spc_delete(p, k);
        return;
    }
    lf->idx[k] = GS_SPSUM(lf->idx[k], cnt);
    lf->cnt[k] = c - cnt;
    gs_spc_fix(p, p->h, c, c - cnt);
}

GS_API int64_t gs_slice_pool_place(gs_rref nodes, void *tree, int64_t len, int64_t cnt,
                                   const gs_loc *at) {
    gs_spcpath p;
    int64_t l, i, k = 0, j, m, c, now, idx, before[GS_SPAN_DEPTH];
    gs_spleaf *lf = NULL;
    if (cnt == 0 || nodes.hdr->len == 0) return len;
    GS_SPSTART(&p, tree, nodes, at);
    p.h = GS_SPCHEAD(&p)->height;
    if (GS_SPBADH(p.h)) gs_spc_corrupt(&p);
    i = GS_SPCHEAD(&p)->root;
    for (l = 0; l < p.h; l++) {
        gs_spinner *in;
        if (GS_SPBADIN(&p, i)) gs_spc_corrupt(&p);
        in = GS_SPINNER(&p, i);
        for (k = 0, m = 0; k < in->n && in->max[k] < cnt; k++)
            if (in->max[k] > m) m = in->max[k];
        if (k == in->n) break;
        p.node[l] = i;
        p.pos[l] = k;
        before[l] = m;
        i = in->child[k];
    }
    if (l == p.h) {
        if (GS_SPBADLEAF(&p, i)) gs_spc_corrupt(&p);
        lf = GS_SPLEAF(&p, i);
        for (k = 0, m = 0; k < lf->n && lf->cnt[k] < cnt; k++)
            if (lf->cnt[k] > m) m = lf->cnt[k];
        before[l] = m;
    }
    if (l < p.h || k == lf->n) {
        for (l = 0, i = GS_SPCHEAD(&p)->root; l < p.h; l++) {
            gs_spinner *in;
            if (GS_SPBADIN(&p, i)) gs_spc_corrupt(&p);
            in = GS_SPINNER(&p, i);
            p.node[l] = i;
            p.pos[l] = in->n - 1;
            i = in->child[in->n - 1];
        }
        p.node[p.h] = i;
        if (GS_SPBADLEAF(&p, i)) gs_spc_corrupt(&p);
        lf = GS_SPLEAF(&p, i);
        k = lf->n - 1;
        if (k < 0 || GS_SPSUM(lf->idx[k], lf->cnt[k]) != len) return len;
        idx = lf->idx[k];
        gs_spc_take(&p, k, cnt);
        return idx;
    }
    p.node[p.h] = i;
    p.pos[p.h] = k;
    idx = lf->idx[k];
    c = lf->cnt[k];
    if (c > cnt) {
        lf->idx[k] = GS_SPSUM(idx, cnt);
        lf->cnt[k] = now = c - cnt;
        j = k + 1;
    } else if (lf->n > 1 || p.h == 0) {
        gs_spc_close(&p, lf, k);
        now = 0;
        j = k;
    } else {
        gs_spc_delete(&p, k);
        return idx;
    }
    for (l = p.h; l > 0; l--) {
        gs_spinner *in = GS_SPINNER(&p, p.node[l - 1]);
        int64_t e = p.pos[l - 1], mx = in->max[e], nm = mx;
        int64_t key = gs_spc_key(&p, p.node[l], l == p.h);
        if (c == mx) {
            const int64_t *v = l == p.h ? lf->cnt : GS_SPINNER(&p, p.node[l])->max;
            int64_t w = l == p.h ? lf->n : GS_SPINNER(&p, p.node[l])->n;
            nm = before[l] > now ? before[l] : now;
            for (; j < w && nm < c; j++)
                if (v[j] > nm) nm = v[j];
        }
        if (in->key[e] == key && nm == mx) break;
        in->key[e] = key;
        in->max[e] = nm;
        c = mx;
        now = nm;
        j = e + 1;
    }
    return idx;
}

typedef struct {
    gs_spleaf *lf, *nl;
    int64_t k, nk;
    gs_spcpath *np;
} gs_spcnear;

static void gs_spc_near(gs_spcpath *p, gs_spcpath *q, int64_t idx, int64_t end, gs_spcnear *s) {
    int64_t l;
    s->k = gs_spc_find(p, idx);
    s->lf = GS_SPLEAF(p, p->node[p->h]);
    s->nl = NULL;
    s->nk = -1;
    s->np = p;
    if (s->k + 1 < s->lf->n) {
        s->nl = s->lf;
        s->nk = s->k + 1;
        return;
    }
    for (l = p->h - 1; l >= 0 && p->pos[l] + 1 >= GS_SPINNER(p, p->node[l])->n; l--) {}
    if (l < 0 || GS_SPINNER(p, p->node[l])->key[p->pos[l] + 1] != end) return;
    q->hd = p->hd;
    q->base = p->base;
    q->n = p->n;
    q->top = p->top;
    q->stk = p->stk;
    q->at = p->at;
    q->h = p->h;
    memcpy(q->node, p->node, (size_t)(l + 1) * 8);
    memcpy(q->pos, p->pos, (size_t)(l + 1) * 8);
    for (q->pos[l]++; l < q->h; l++) {
        int64_t c = GS_SPINNER(q, q->node[l])->child[q->pos[l]];
        if (l + 1 < q->h ? GS_SPBADIN(q, c) : GS_SPBADLEAF(q, c)) gs_spc_corrupt(q);
        q->node[l + 1] = c;
        q->pos[l + 1] = 0;
    }
    s->np = q;
    s->nl = GS_SPLEAF(q, q->node[q->h]);
    s->nk = 0;
}

static void gs_spc_release(gs_spcpath *p, gs_spcnear *s, int64_t idx, int64_t cnt) {
    gs_spleaf *lf = s->lf, *nl = s->nl;
    int64_t k = s->k, nk = s->nk;
    int prev = k >= 0 && GS_SPSUM(lf->idx[k], lf->cnt[k]) == idx;
    int next = nl && idx + cnt == nl->idx[nk];
    if (prev) {
        int64_t c = lf->cnt[k], m = GS_SPSUM(GS_SPSUM(c, cnt), next ? nl->cnt[nk] : 0);
        lf->cnt[k] = m;
        if (next && nl == lf) gs_spc_close(p, lf, nk);
        gs_spc_fix(p, p->h, c, m);
        if (next && nl != lf) gs_spc_delete(s->np, nk);
    } else if (next) {
        int64_t c = nl->cnt[nk];
        nl->idx[nk] = idx;
        nl->cnt[nk] = GS_SPSUM(c, cnt);
        gs_spc_fix(s->np, s->np->h, c, nl->cnt[nk]);
    } else {
        gs_spc_insert(p, k + 1, idx, cnt);
    }
}

GS_API void gs_slice_pool_free(gs_rref nodes, void *tree, int64_t idx, int64_t cnt,
                               const gs_loc *at) {
    gs_spcpath p, q;
    gs_spcnear s;
    if (cnt <= 0) return;
    GS_SPSTART(&p, tree, nodes, at);
    if (*p.n == 0) {
        /* Node 0 stays zero, the chain's end. */
        GS_RESERVE(p.stk, p.base, GS_SPAN_NODE);
        memset(p.base, 0, GS_SPAN_NODE);
        *p.n = 1;
        *p.top = p.base + GS_SPAN_NODE;
        p.hd->chain = 0;
        p.hd->height = 0;
        p.hd->root = gs_spc_newnode(&p);
    }
    gs_spc_near(&p, &q, idx, idx + cnt, &s);
    gs_spc_release(&p, &s, idx, cnt);
}

GS_API int64_t gs_slice_pool_regrow(gs_rref nodes, void *tree, int64_t len, int64_t idx,
                                    int64_t ol, int64_t cnt, const gs_loc *at) {
    gs_spcpath p, q;
    gs_spcnear s;
    int64_t end = idx + ol;
    if (nodes.hdr->len == 0) {
        gs_slice_pool_free(nodes, tree, idx, ol, at);
        return gs_slice_pool_place(nodes, tree, len, cnt, at);
    }
    GS_SPSTART(&p, tree, nodes, at);
    gs_spc_near(&p, &q, idx, end, &s);
    if (s.nl && s.nl->idx[s.nk] == end &&
        (s.nl->cnt[s.nk] >= cnt - ol || GS_SPSUM(end, s.nl->cnt[s.nk]) == len)) {
        gs_spc_take(s.np, s.nk, cnt - ol);
        return idx;
    }
    gs_spc_release(&p, &s, idx, ol);
    return gs_slice_pool_place(nodes, tree, len, cnt, at);
}

/* slice_pool's trim: returns the complete pages inside every free span to
   the OS (gs_discard_pages), which reads them back as zeros. `items` is the
   pool's array viewed as bytes and `elem` its element size, so the span
   (idx, cnt) covers bytes [idx * elem, (idx + cnt) * elem). Free spans never
   touch, since a free merges with its neighbours, so each span is whole: a
   page is kept only where it also holds a live element, at either end.

   The walk visits each node once, so a tree whose children lead back to
   nodes already seen is corrupt, as is a span outside the array; both abort
   before anything is discarded past them. Pages are discarded below the
   array's stack top only, so gs_trim_memory's commit mark is not moved.
   0 means an OS request failed. */
GS_API uint8_t gs_slice_pool_trim(gs_rref nodes, void *tree, sl_u8 items, int64_t elem,
                                  const gs_loc *at) {
    gs_spcpath p;
    uintptr_t page = (uintptr_t)gs_page_size;
    int64_t count, visits = 0, l = 0;
    int ok = 1;
    if (nodes.hdr->len == 0 || items.len <= 0 || elem <= 0 || page == 0) return 1;
    count = items.len / elem;
    GS_SPSTART(&p, tree, nodes, at);
    p.h = GS_SPCHEAD(&p)->height;
    if (GS_SPBADH(p.h)) gs_spc_corrupt(&p);
    p.node[0] = GS_SPCHEAD(&p)->root;
    p.pos[0] = 0;
    if (p.h ? GS_SPBADIN(&p, p.node[0]) : GS_SPBADLEAF(&p, p.node[0])) gs_spc_corrupt(&p);
    while (l >= 0) {
        if (l == p.h) {
            gs_spleaf *lf = GS_SPLEAF(&p, p.node[l]);
            if (++visits >= *p.n) gs_spc_corrupt(&p);
            for (int64_t k = 0; k < lf->n; k++) {
                int64_t idx = lf->idx[k], cnt = lf->cnt[k];
                if (idx < 0 || cnt <= 0 || idx > count || cnt > count - idx) gs_spc_corrupt(&p);
                uintptr_t lo = (uintptr_t)items.data + (uintptr_t)(idx * elem);
                uintptr_t hi = (uintptr_t)items.data + (uintptr_t)((idx + cnt) * elem);
                uintptr_t start = (lo + page - 1) / page * page;
                uintptr_t end = hi / page * page;
                if (start < end && !gs_discard_pages(start, (size_t)(end - start))) ok = 0;
            }
            l--;
            continue;
        }
        gs_spinner *in = GS_SPINNER(&p, p.node[l]);
        if (p.pos[l] == 0 && ++visits >= *p.n) gs_spc_corrupt(&p);
        if (p.pos[l] >= in->n) {
            l--;
            continue;
        }
        int64_t c = in->child[p.pos[l]++];
        if (l + 1 < p.h ? GS_SPBADIN(&p, c) : GS_SPBADLEAF(&p, c)) gs_spc_corrupt(&p);
        l++;
        p.node[l] = c;
        p.pos[l] = 0;
    }
    return (uint8_t)ok;
}

/* =========================================================================
   Mechanical Sympathy Tier A-Tooling (Stage 34B):
   - gs_rdtscp(): serialized hardware cycle counter (x86-64 / ARM64 / fallback)
   - gs_pmu_begin/end(): Linux perf_event_open + getrusage (or Win32 K32 page faults)
   - gs_os_pin_thread(): Linux sched_setaffinity / Windows SetThreadAffinityMask
   - gs_os_alloc_huge/free_huge/read/write(): THP-hinted / page-aligned zeroed buffer
   ========================================================================= */

#if !defined(__TINYC__) && (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
static int gs_x86_has_rdtscp(void) {
    return (gs_hw_caps() & GS_CAP_RDTSCP) != 0;
}
#endif

GS_API uint64_t gs_rdtscp(void) {
#if !defined(__TINYC__) && (defined(__x86_64__) || defined(_M_X64))
#if defined(_MSC_VER) && !defined(__clang__)
    unsigned aux = 0;
    return (uint64_t)__rdtscp(&aux);
#else
    uint32_t lo = 0, hi = 0;
    if (gs_x86_has_rdtscp()) {
        __asm__ volatile("rdtscp" : "=a"(lo), "=d"(hi) :: "rcx");
    } else {
        __asm__ volatile("lfence; rdtsc" : "=a"(lo), "=d"(hi));
    }
    return ((uint64_t)hi << 32) | (uint64_t)lo;
#endif
#elif !defined(__TINYC__) && defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))
    uint64_t v = 0;
    __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(v));
    return v;
#else
    return (uint64_t)gs_os_clock_ns();
#endif
}

typedef struct {
    int64_t  t0_ns;
    uint64_t c0;
    int64_t  minflt0;
    int64_t  majflt0;
#if defined(__linux__) && !defined(__TINYC__)
    int      fds[4]; /* cycles, instructions, branch_misses, cache_misses */
    int      hw_ok;
#endif
} gs_pmu_ctx;

static void gs_os_page_faults(int64_t *minflt, int64_t *majflt) {
    *minflt = 0;
    *majflt = 0;
#if defined(__linux__) || defined(__APPLE__)
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) == 0) {
        *minflt = (int64_t)ru.ru_minflt;
        *majflt = (int64_t)ru.ru_majflt;
    }
#elif defined(_WIN32)
    typedef struct {
        DWORD cb; DWORD PageFaultCount;
        SIZE_T PeakWorkingSetSize, WorkingSetSize, QuotaPeakPagedPoolUsage, QuotaPagedPoolUsage;
        SIZE_T QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage, PagefileUsage, PeakPagefileUsage;
    } gs_pmc_t;
    typedef BOOL (WINAPI *gs_k32_pmi_fn)(HANDLE, gs_pmc_t *, DWORD);
    static void *volatile pmi_ptr = NULL;
    void *raw = InterlockedCompareExchangePointer(&pmi_ptr, NULL, NULL);
    if (!raw) {
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        void *resolved = k32 ? (void *)(uintptr_t)GetProcAddress(k32, "K32GetProcessMemoryInfo") : NULL;
        void *sentinel = resolved ? resolved : (void *)(uintptr_t)1;
        void *prev = InterlockedCompareExchangePointer(&pmi_ptr, sentinel, NULL);
        raw = prev ? prev : sentinel;
    }
    if (raw && raw != (void *)(uintptr_t)1) {
        gs_k32_pmi_fn pmi_fn = (gs_k32_pmi_fn)(uintptr_t)raw;
        gs_pmc_t pmc;
        memset(&pmc, 0, sizeof(pmc));
        pmc.cb = (DWORD)sizeof(pmc);
        if (pmi_fn(GetCurrentProcess(), &pmc, pmc.cb)) *minflt = (int64_t)pmc.PageFaultCount;
    }
#endif
}

#if defined(__linux__) && !defined(__TINYC__)
static int gs_perf_open_hw(uint64_t config, int group_fd) {
    struct perf_event_attr pe;
    memset(&pe, 0, sizeof(pe));
    pe.type = PERF_TYPE_HARDWARE;
    pe.size = (uint32_t)sizeof(pe);
    pe.config = config;
    pe.disabled = (group_fd < 0) ? 1 : 0;
    pe.exclude_kernel = 1;
    pe.exclude_hv = 1;
    if (group_fd < 0) pe.read_format = PERF_FORMAT_GROUP;
#ifdef PERF_FLAG_FD_CLOEXEC
    unsigned long flags = PERF_FLAG_FD_CLOEXEC;
#else
    unsigned long flags = 0;
#endif
    return (int)syscall(SYS_perf_event_open, &pe, 0, -1, group_fd, flags);
}
#endif

static void gs_pmu_ctx_init(gs_pmu_ctx *ctx) {
    memset(ctx, 0, sizeof(*ctx));
#if defined(__linux__) && !defined(__TINYC__)
    static const uint64_t cfgs[4] = {
        PERF_COUNT_HW_CPU_CYCLES,
        PERF_COUNT_HW_INSTRUCTIONS,
        PERF_COUNT_HW_BRANCH_MISSES,
        PERF_COUNT_HW_CACHE_MISSES
    };
    for (int i = 0; i < 4; i++) ctx->fds[i] = -1;
    ctx->hw_ok = 1;
    for (int i = 0; i < 4; i++) {
        int gfd = (i == 0) ? -1 : ctx->fds[0];
        ctx->fds[i] = gs_perf_open_hw(cfgs[i], gfd);
        if (ctx->fds[i] < 0) {
            ctx->hw_ok = 0;
            for (int j = 0; j < i; j++) {
                if (ctx->fds[j] >= 0) { close(ctx->fds[j]); ctx->fds[j] = -1; }
            }
            break;
        }
    }
#endif
}

static void gs_pmu_ctx_destroy(gs_pmu_ctx *ctx) {
    if (!ctx) return;
#if defined(__linux__) && !defined(__TINYC__)
    for (int i = 3; i >= 0; i--) {
        if (ctx->fds[i] >= 0) { close(ctx->fds[i]); ctx->fds[i] = -1; }
    }
    ctx->hw_ok = 0;
#endif
}

/* Reusable PMU group (Stage 37C-Perf): opens 1 PERF_FORMAT_GROUP leader + 3 siblings ONCE;
   each begin/end does ioctl(RESET/ENABLE/DISABLE) + 1 atomic read() with 0 calloc / 0 FD churn! */
GS_API int64_t gs_pmu_group_open(void) {
    gs_pmu_ctx *ctx = (gs_pmu_ctx *)calloc(1, sizeof(gs_pmu_ctx));
    if (!ctx) return 0;
    gs_pmu_ctx_init(ctx);
    return (int64_t)(uintptr_t)ctx;
}

GS_API void gs_pmu_group_begin(int64_t handle) {
    gs_pmu_ctx *ctx = (gs_pmu_ctx *)(uintptr_t)handle;
    if (!ctx) return;
    gs_os_page_faults(&ctx->minflt0, &ctx->majflt0);
#if defined(__linux__) && !defined(__TINYC__)
    if (ctx->hw_ok && ctx->fds[0] >= 0) {
        (void)ioctl(ctx->fds[0], PERF_EVENT_IOC_RESET, PERF_IOC_FLAG_GROUP);
        (void)ioctl(ctx->fds[0], PERF_EVENT_IOC_ENABLE, PERF_IOC_FLAG_GROUP);
    }
#endif
    ctx->t0_ns = gs_os_clock_ns();
    ctx->c0 = gs_rdtscp();
}

/* Writes 8 int64_t little-endian values into out64 (must be >= 64 bytes):
   [0]=elapsed_ns, [1]=cycles, [2]=instructions, [3]=branch_misses,
   [4]=cache_misses, [5]=minor_faults, [6]=major_faults, [7]=hw_pmu_ok (0/1). */
GS_API void gs_pmu_group_end(int64_t handle, sl_u8 out64) {
    uint64_t c1 = gs_rdtscp();
    int64_t t1_ns = gs_os_clock_ns();
    int64_t vals[8];
    memset(vals, 0, sizeof(vals));
    gs_pmu_ctx *ctx = (gs_pmu_ctx *)(uintptr_t)handle;
    if (ctx) {
#if defined(__linux__) && !defined(__TINYC__)
        int all_read = 0;
        uint64_t grp[5] = { 0, 0, 0, 0, 0 }; /* nr, cycles, insns, br_miss, cache_miss */
        if (ctx->hw_ok && ctx->fds[0] >= 0) {
            (void)ioctl(ctx->fds[0], PERF_EVENT_IOC_DISABLE, PERF_IOC_FLAG_GROUP);
            if (read(ctx->fds[0], grp, sizeof(grp)) == (ssize_t)sizeof(grp) && grp[0] == 4) {
                all_read = 1;
            }
        }
#endif
        int64_t minflt1 = 0, majflt1 = 0;
        gs_os_page_faults(&minflt1, &majflt1);
        vals[0] = t1_ns >= ctx->t0_ns ? (t1_ns - ctx->t0_ns) : 0;
        vals[1] = c1 >= ctx->c0 ? (int64_t)(c1 - ctx->c0) : 0;
        vals[5] = minflt1 >= ctx->minflt0 ? (minflt1 - ctx->minflt0) : 0;
        vals[6] = majflt1 >= ctx->majflt0 ? (majflt1 - ctx->majflt0) : 0;
#if defined(__linux__) && !defined(__TINYC__)
        if (all_read) {
            if (grp[1] > 0) vals[1] = (int64_t)grp[1];
            vals[2] = (int64_t)grp[2];
            vals[3] = (int64_t)grp[3];
            vals[4] = (int64_t)grp[4];
            vals[7] = 1;
        }
#endif
    }
    if (out64.data && out64.len >= 64) memcpy(out64.data, vals, 64);
}

GS_API void gs_pmu_group_close(int64_t handle) {
    gs_pmu_ctx *ctx = (gs_pmu_ctx *)(uintptr_t)handle;
    if (!ctx) return;
    gs_pmu_ctx_destroy(ctx);
    free(ctx);
}

/* Legacy one-shot wrapper: per-call PmuGroup (zero thread-exit FD leak, safe when nested;
   hot loops use `gs_pmu_group_open`/`begin`/`end`/`close` directly for 0 FD/calloc churn). */
GS_API int64_t gs_pmu_begin(void) {
    int64_t h = gs_pmu_group_open();
    gs_pmu_group_begin(h);
    return h;
}

GS_API void gs_pmu_end(int64_t handle, sl_u8 out64) {
    gs_pmu_group_end(handle, out64);
    gs_pmu_group_close(handle);
}

/* Stage 37C-Perf-2 Wave 1: Process I/O syscall & byte accounting (`/proc/self/io` on Linux,
   `GetProcessIoCounters` on Windows). Writes 6 little-endian int64_t counters into out48:
   [0]=rchar, [1]=wchar, [2]=syscr, [3]=syscw, [4]=read_bytes, [5]=write_bytes. */
GS_API uint8_t gs_os_proc_io(sl_u8 out48) {
    if (!out48.data || out48.len < 48) return 0;
    int64_t vals[6] = { 0, 0, 0, 0, 0, 0 };
    uint8_t ok = 0;
#if defined(__linux__)
    FILE *fp = fopen("/proc/self/io", "r");
    if (fp) {
        char line[128];
        while (fgets(line, (int)sizeof(line), fp)) {
            char key[32];
            unsigned long long v = 0;
            if (sscanf(line, "%31[^:]: %llu", key, &v) == 2) {
                if (strcmp(key, "rchar") == 0) vals[0] = (int64_t)v;
                else if (strcmp(key, "wchar") == 0) vals[1] = (int64_t)v;
                else if (strcmp(key, "syscr") == 0) vals[2] = (int64_t)v;
                else if (strcmp(key, "syscw") == 0) vals[3] = (int64_t)v;
                else if (strcmp(key, "read_bytes") == 0) vals[4] = (int64_t)v;
                else if (strcmp(key, "write_bytes") == 0) vals[5] = (int64_t)v;
            }
        }
        fclose(fp);
        ok = 1;
    }
#elif defined(_WIN32)
    IO_COUNTERS ic;
#ifdef __TINYC__
    typedef BOOL (WINAPI *gs_gio_fn)(HANDLE, PIO_COUNTERS);
    gs_gio_fn p_gio = (gs_gio_fn)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetProcessIoCounters");
    if (p_gio && p_gio(GetCurrentProcess(), &ic)) {
#else
    if (GetProcessIoCounters(GetCurrentProcess(), &ic)) {
#endif
        vals[0] = (int64_t)ic.ReadTransferCount;
        vals[1] = (int64_t)ic.WriteTransferCount;
        vals[2] = (int64_t)ic.ReadOperationCount;
        vals[3] = (int64_t)ic.WriteOperationCount;
        vals[4] = (int64_t)ic.ReadTransferCount;
        vals[5] = (int64_t)ic.WriteTransferCount;
        ok = 1;
    }
#endif
    if (out48.data && out48.len >= 48) memcpy(out48.data, vals, 48);
    return ok;
}

GS_API uint8_t gs_os_pin_thread(int64_t core_id) {
    if (core_id < 0) return 0;
#if defined(__linux__) && !defined(__TINYC__)
    if (core_id >= 1024) return 0;
    /* Cpuset-safe nth-allowed-CPU pinning: snapshot initial process/cpuset mask ONCE
       so re-pinning a thread (e.g., pin(0) -> pin(1)) or spawning from a pinned parent
       never narrows the allowed set, using a 2-pass bit select (0 B stack array!). */
    static unsigned long base_mask[1024 / (8 * sizeof(unsigned long))];
    static long base_words = 0;
    static int base_state = 0; /* 0 = init, 1 = busy, 2 = ready */
    if (__atomic_load_n(&base_state, __ATOMIC_ACQUIRE) != 2) {
        int expected = 0;
        if (__atomic_compare_exchange_n(&base_state, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            memset(base_mask, 0, sizeof(base_mask));
            long got = syscall(SYS_sched_getaffinity, 0, sizeof(base_mask), base_mask);
            base_words = got > 0 ? got / (long)sizeof(unsigned long) : 0;
            __atomic_store_n(&base_state, 2, __ATOMIC_RELEASE);
        } else {
            while (__atomic_load_n(&base_state, __ATOMIC_ACQUIRE) != 2) {}
        }
    }
    unsigned long bits = (unsigned long)(8 * sizeof(unsigned long));
    int64_t target = core_id;
    long words = base_words;
    if (words > 0) {
        int64_t n_al = 0;
        for (long wi = 0; wi < words; wi++) {
            for (unsigned long w = base_mask[wi]; w; w &= w - 1) n_al++;
        }
        if (n_al > 0) {
            int64_t want = core_id % n_al;
            int64_t seen = 0;
            for (long wi = 0; wi < words; wi++) {
                unsigned long w = base_mask[wi];
                for (unsigned long b = 0; b < bits && w; b++) {
                    if (w & (1UL << b)) {
                        if (seen == want) { target = (int64_t)((unsigned long)wi * bits + b); wi = words; break; }
                        seen++;
                        w &= ~(1UL << b);
                    }
                }
            }
        }
    }
    unsigned long mask[1024 / (8 * sizeof(unsigned long))];
    memset(mask, 0, sizeof(mask));
    mask[(unsigned long)target / bits] = 1UL << ((unsigned long)target % bits);
    return syscall(SYS_sched_setaffinity, 0, sizeof(mask), mask) == 0 ? 1 : 0;
#elif defined(_WIN32)
    DWORD_PTR proc_m = 0, sys_m = 0;
    if (GetProcessAffinityMask(GetCurrentProcess(), &proc_m, &sys_m) && proc_m != 0) {
        unsigned allowed[64];
        unsigned n_al = 0;
        for (unsigned b = 0; b < (unsigned)(sizeof(DWORD_PTR) * 8) && n_al < 64; b++) {
            if (proc_m & (((DWORD_PTR)1) << b)) allowed[n_al++] = b;
        }
        if (n_al > 0) {
            DWORD_PTR mask = ((DWORD_PTR)1) << allowed[(unsigned)(core_id % n_al)];
            return SetThreadAffinityMask(GetCurrentThread(), mask) != 0 ? 1 : 0;
        }
    }
    if (core_id >= (int64_t)(sizeof(DWORD_PTR) * 8)) return 0;
    DWORD_PTR mask = ((DWORD_PTR)1) << (unsigned)core_id;
    return SetThreadAffinityMask(GetCurrentThread(), mask) != 0 ? 1 : 0;
#else
    return 0;
#endif
}

/* Stage 37A-2 / Wave 3A / Step 44-0 (`CP-137` + `CP-014b`): Unified linear zero-copy slab backing
   `SharedPage<T>`. 64-byte cache-line-isolated atomic-refcounted descriptor dispatching teardown by
   backing kind. Slabs `< 2 MiB` embed the 64B header inline ahead of the 64B-aligned payload
   (`GS_SP_SLAB_ALLOC = 5`, 0 OS VM syscalls & 0 separate header alloc). */
#define GS_HUGE_SLAB_THRESHOLD ((int64_t)(2 * 1024 * 1024))
#define GS_SP_HUGE_ALLOC    0u
#define GS_SP_MMAP_RO       1u
#define GS_SP_STATIC_RODATA 2u
#define GS_SP_IORING_PBUF   3u
#define GS_SP_GPU_UMA       4u
#define GS_SP_SLAB_ALLOC    5u

typedef struct {
    uint64_t ptr;
    int64_t  bytes;
    volatile uint64_t refs;
    uint32_t kind;
    uint32_t pad;
    void    *raw_base;
    uint64_t pad2[3];
} gs_shared_page;
_Static_assert(sizeof(gs_shared_page) <= 64, "gs_shared_page must fit in 64B slab header");

#if (defined(__linux__) || defined(__APPLE__)) && !defined(__wasi__) && !defined(__wasm__)
static size_t gs_huge_cached_pg(void) {
    static size_t cached = 0;
    if (!cached) {
        long ps = sysconf(_SC_PAGESIZE);
        cached = (ps > 4096) ? (size_t)ps : (size_t)4096;
    }
    return cached;
}
#endif

GS_API int64_t gs_os_numa_node(void) {
#if defined(__linux__) && !defined(__TINYC__) && defined(SYS_getcpu)
    unsigned cpu = 0, node = 0;
    if (syscall(SYS_getcpu, &cpu, &node, NULL) == 0) return (int64_t)node;
    return 0;
#elif defined(_WIN32) && !defined(__TINYC__)
    typedef struct { WORD Group; BYTE Number; BYTE Reserved; } gs_win_pn;
    typedef VOID (WINAPI *gs_gcpn_fn)(gs_win_pn *);
    typedef BOOL (WINAPI *gs_gnpn_fn)(gs_win_pn *, USHORT *);
    static void * volatile f_cpu_p = NULL;
    static void * volatile f_node_p = NULL;
    static volatile LONG inited = 0;
    if (InterlockedCompareExchange(&inited, 0, 0) == 0) {
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        if (k32) {
            InterlockedExchangePointer(&f_cpu_p, (void *)GetProcAddress(k32, "GetCurrentProcessorNumberEx"));
            InterlockedExchangePointer(&f_node_p, (void *)GetProcAddress(k32, "GetNumaProcessorNodeEx"));
        }
        InterlockedExchange(&inited, 1);
    }
    gs_gcpn_fn f_cpu = (gs_gcpn_fn)InterlockedCompareExchangePointer(&f_cpu_p, NULL, NULL);
    gs_gnpn_fn f_node = (gs_gnpn_fn)InterlockedCompareExchangePointer(&f_node_p, NULL, NULL);
    if (f_cpu && f_node) {
        gs_win_pn pn;
        USHORT node = 0;
        memset(&pn, 0, sizeof(pn));
        f_cpu(&pn);
        if (f_node(&pn, &node)) return (int64_t)node;
    }
    return 0;
#else
    return 0;
#endif
}

GS_API uint64_t gs_os_alloc_huge(int64_t bytes) {
    if (bytes <= 0 || bytes > ((int64_t)1 << 40)) return 0;
    if (bytes < GS_HUGE_SLAB_THRESHOLD) {
        /* Inline 64B gs_shared_page header + 64B-aligned payload in one heap allocation. */
        size_t total = (size_t)bytes + 128u;
        void *raw = malloc(total);
        if (!raw) return 0;
        uintptr_t hdr_addr = ((uintptr_t)raw + 63u) & ~(uintptr_t)63u;
        gs_shared_page *sp = (gs_shared_page *)hdr_addr;
        uint8_t *payload = (uint8_t *)(hdr_addr + 64u);
        sp->ptr = (uint64_t)(uintptr_t)payload;
        sp->bytes = bytes;
        sp->refs = 1;
        sp->kind = GS_SP_SLAB_ALLOC;
        sp->pad = 0;
        sp->raw_base = raw;
        sp->pad2[0] = sp->pad2[1] = sp->pad2[2] = 0;
        memset(payload, 0, (size_t)bytes);
        return (uint64_t)(uintptr_t)payload;
    }
#if (defined(__linux__) || defined(__APPLE__)) && !defined(__wasi__) && !defined(__wasm__)
    size_t pg = gs_huge_cached_pg();
    if ((uint64_t)bytes > (uint64_t)(SIZE_MAX - (pg - 1u))) return 0;
    size_t sz = ((size_t)bytes + (pg - 1u)) & ~(pg - 1u);
    int mflags = MAP_PRIVATE |
#ifdef MAP_ANONYMOUS
        MAP_ANONYMOUS;
#else
        MAP_ANON;
#endif
    void *p = mmap(NULL, sz, PROT_READ | PROT_WRITE, mflags, -1, 0);
    if (p == MAP_FAILED) return 0;
#ifdef MADV_HUGEPAGE
    if (!gs_os_no_thp()) (void)madvise(p, sz, MADV_HUGEPAGE);
#endif
    return (uint64_t)(uintptr_t)p;
#elif defined(_WIN32)
    if ((uint64_t)bytes > (uint64_t)(SIZE_MAX - 4095u)) return 0;
    size_t sz = ((size_t)bytes + 4095u) & ~(size_t)4095u;
    void *p = VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    return (uint64_t)(uintptr_t)p;
#else
    if ((uint64_t)bytes > (uint64_t)(SIZE_MAX - 4095u)) return 0;
    size_t sz = ((size_t)bytes + 4095u) & ~(size_t)4095u;
    void *p = calloc(1, sz);
    return (uint64_t)(uintptr_t)p;
#endif
}

GS_API uint64_t gs_os_alloc_huge_numa(int64_t bytes, int64_t node) {
    if (bytes <= 0 || bytes > ((int64_t)1 << 40)) return 0;
    if (node < 0 || bytes < GS_HUGE_SLAB_THRESHOLD) return gs_os_alloc_huge(bytes);
#if defined(__linux__) && !defined(__TINYC__) && defined(SYS_mbind)
    uint64_t ptr = gs_os_alloc_huge(bytes);
    if (!ptr) return 0;
    if ((uint64_t)node < (uint64_t)(sizeof(unsigned long) * 8u)) {
        size_t pg = gs_huge_cached_pg();
        size_t sz = ((size_t)bytes + (pg - 1u)) & ~(pg - 1u);
        unsigned long mask = 1UL << (unsigned)node;
        /* MPOL_PREFERRED = 1; best-effort NUMA locality hint (zero failure on single-node/container). */
        (void)syscall(SYS_mbind, (void *)(uintptr_t)ptr, sz, 1, &mask, (unsigned long)(node + 2), 0UL);
    }
    return ptr;
#elif defined(_WIN32) && !defined(__TINYC__)
    typedef LPVOID (WINAPI *gs_va_numa_fn)(HANDLE, LPVOID, SIZE_T, DWORD, DWORD, DWORD);
    static void * volatile f_numa_p = NULL;
    static volatile LONG inited = 0;
    if (InterlockedCompareExchange(&inited, 0, 0) == 0) {
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        if (k32) InterlockedExchangePointer(&f_numa_p, (void *)GetProcAddress(k32, "VirtualAllocExNuma"));
        InterlockedExchange(&inited, 1);
    }
    gs_va_numa_fn f_numa = (gs_va_numa_fn)InterlockedCompareExchangePointer(&f_numa_p, NULL, NULL);
    if (f_numa && node <= 0xFFFF) {
        if ((uint64_t)bytes > (uint64_t)(SIZE_MAX - 4095u)) return 0;
        size_t sz = ((size_t)bytes + 4095u) & ~(size_t)4095u;
        void *p = f_numa(GetCurrentProcess(), NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE, (DWORD)node);
        if (p) return (uint64_t)(uintptr_t)p;
    }
    return gs_os_alloc_huge(bytes);
#else
    return gs_os_alloc_huge(bytes);
#endif
}

GS_API void gs_os_free_huge(uint64_t ptr, int64_t bytes) {
    if (!ptr || bytes <= 0) return;
    if (bytes < GS_HUGE_SLAB_THRESHOLD) {
        gs_shared_page *sp = (gs_shared_page *)((uintptr_t)ptr - 64u);
        free(sp->raw_base);
        return;
    }
#if (defined(__linux__) || defined(__APPLE__)) && !defined(__wasi__) && !defined(__wasm__)
    size_t pg = gs_huge_cached_pg();
    if ((uint64_t)bytes > (uint64_t)(SIZE_MAX - (pg - 1u))) return;
    size_t sz = ((size_t)bytes + (pg - 1u)) & ~(pg - 1u);
    munmap((void *)(uintptr_t)ptr, sz);
#elif defined(_WIN32)
    (void)bytes;
    VirtualFree((void *)(uintptr_t)ptr, 0, MEM_RELEASE);
#else
    (void)bytes;
    free((void *)(uintptr_t)ptr);
#endif
}

GS_API uint8_t gs_os_huge_write(uint64_t ptr, int64_t cap, int64_t off, sl_u8 src) {
    if (!ptr || off < 0 || cap < 0 || off > cap || src.len < 0 || src.len > cap - off) return 0;
    if (src.len > 0) {
        if (!src.data) return 0;
        memcpy((uint8_t *)(uintptr_t)ptr + off, src.data, (size_t)src.len);
    }
    return 1;
}

GS_API uint8_t gs_os_huge_read(uint64_t ptr, int64_t cap, int64_t off, sl_u8 dst) {
    if (off < 0 || cap < 0 || off > cap || dst.len < 0 || dst.len > cap - off) return 0;
    if (dst.len > 0) {
        if (!ptr || !dst.data) return 0;
        memcpy(dst.data, (const uint8_t *)(uintptr_t)ptr + off, (size_t)dst.len);
    }
    return 1;
}

static uint64_t gs_sp_fetch_add(volatile uint64_t *p, uint64_t delta) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    return __atomic_fetch_add(p, delta, __ATOMIC_RELAXED);
#elif defined(_MSC_VER) && (defined(_M_X64) || defined(_M_ARM64))
    return (uint64_t)_InterlockedExchangeAdd64((volatile __int64 *)p, (__int64)delta);
#elif defined(__TINYC__) && defined(__x86_64__)
    uint64_t v = delta;
    __asm__ __volatile__("lock xaddq %0, (%1)" : "+r"(v) : "r"(p) : "memory", "cc");
    return v;
#else
    uint64_t prev = *p;
    *p = prev + delta;
    return prev;
#endif
}

static uint64_t gs_sp_sub_fetch(volatile uint64_t *p, uint64_t delta) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    return __atomic_sub_fetch(p, delta, __ATOMIC_ACQ_REL);
#elif defined(_MSC_VER) && (defined(_M_X64) || defined(_M_ARM64))
    return (uint64_t)_InterlockedExchangeAdd64((volatile __int64 *)p, -(__int64)delta) - delta;
#elif defined(__TINYC__) && defined(__x86_64__)
    uint64_t neg = (uint64_t)(-(int64_t)delta);
    __asm__ __volatile__("lock xaddq %0, (%1)" : "+r"(neg) : "r"(p) : "memory", "cc");
    return neg - delta;
#else
    return (*p -= delta);
#endif
}

static uint64_t gs_sp_load(const volatile uint64_t *p) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
#elif defined(_MSC_VER) && defined(_M_ARM64)
    return (uint64_t)__ldar64((const volatile unsigned __int64 *)p);
#elif defined(_MSC_VER) && defined(_M_X64)
    uint64_t v = (uint64_t)__iso_volatile_load64((const volatile __int64 *)p);
    _ReadWriteBarrier();
    return v;
#else
    return *p;
#endif
}

/* Takes ownership of `(ptr, bytes)` allocated by `gs_os_alloc_huge`.
   For `< 2 MiB`, reuses the inline 64B header ahead of `ptr` with zero heap allocation! */
GS_API uint64_t gs_os_shared_page_new(uint64_t ptr, int64_t bytes) {
    if (!ptr || bytes <= 0) return 0;
    if (bytes < GS_HUGE_SLAB_THRESHOLD) {
        gs_shared_page *sp = (gs_shared_page *)((uintptr_t)ptr - 64u);
        sp->bytes = bytes;
        return (uint64_t)(uintptr_t)sp;
    }
    gs_shared_page *sp = (gs_shared_page *)calloc(1, sizeof(gs_shared_page));
    if (!sp) return 0; // Caller (`os::freeze_shared`) owns freeing `ptr` when `h == 0`.
    sp->ptr = ptr;
    sp->bytes = bytes;
    sp->refs = 1;
    sp->kind = GS_SP_HUGE_ALLOC;
    return (uint64_t)(uintptr_t)sp;
}

GS_API uint64_t gs_os_shared_page_from_static(sl_u8 s) {
    if (s.len < 0 || (s.len > 0 && !s.data)) return 0;
    gs_shared_page *sp = (gs_shared_page *)calloc(1, sizeof(gs_shared_page));
    if (!sp) return 0;
    sp->ptr = s.len > 0 ? (uint64_t)(uintptr_t)s.data : 0;
    sp->bytes = s.len;
    sp->refs = 1;
    sp->kind = GS_SP_STATIC_RODATA;
    return (uint64_t)(uintptr_t)sp;
}

GS_API uint64_t gs_os_mmap_open_shared_ex(sl_u8 path, uint8_t eager) {
    int64_t sz = 0;
    uint64_t base = gs_os_mmap_open(path, &sz);
    if (!base) return 0;
    gs_shared_page *sp = (gs_shared_page *)calloc(1, sizeof(gs_shared_page));
    if (!sp) {
        gs_os_mmap_close(base, sz);
        return 0;
    }
    sp->ptr = (sz > 0 && base != (uint64_t)(uintptr_t)&gs_empty_mmap_sentinel) ? base : 0;
    sp->bytes = sz;
    sp->refs = 1;
    sp->kind = GS_SP_MMAP_RO;
#if !defined(_WIN32) && !defined(__wasi__) && !defined(__wasm__)
    if (sp->ptr && sz > 0) {
#ifdef MADV_WILLNEED
        if (eager) (void)madvise((void *)(uintptr_t)sp->ptr, (size_t)sz, MADV_WILLNEED);
#endif
#ifdef MADV_HUGEPAGE
        if (sz >= 2 * 1024 * 1024 && !gs_os_no_thp()) (void)madvise((void *)(uintptr_t)sp->ptr, (size_t)sz, MADV_HUGEPAGE);
#endif
    }
#else
    (void)eager;
#endif
    return (uint64_t)(uintptr_t)sp;
}

GS_API uint64_t gs_os_mmap_open_shared(sl_u8 path) {
    return gs_os_mmap_open_shared_ex(path, 1);
}

GS_API uint64_t gs_os_cap_mmap_shared(sl_u8 root, sl_u8 rel) {
#ifdef GS_HOSTED_JIT
    if (gs_jit_hooks.readfile) return 0;
#endif
#if defined(__wasi__) || defined(__wasm__)
    (void)root; (void)rel;
    return 0;
#elif defined(_WIN32)
    HANDLE fh = gs_os_open_jailed_win32(root, rel, 0);
    if (fh == INVALID_HANDLE_VALUE) return 0;
    LARGE_INTEGER li;
#ifdef __TINYC__
    DWORD fhi = 0, flo = GetFileSize(fh, &fhi);
    if (flo == INVALID_FILE_SIZE && GetLastError() != NO_ERROR) { CloseHandle(fh); return 0; }
    li.LowPart = flo; li.HighPart = (LONG)fhi;
#else
    if (!GetFileSizeEx(fh, &li)) { CloseHandle(fh); return 0; }
#endif
    if (li.QuadPart < 0 || (uint64_t)li.QuadPart > (uint64_t)(SIZE_MAX >> 1)) { CloseHandle(fh); return 0; }
    uint64_t base = 0;
    int64_t sz = (int64_t)li.QuadPart;
    if (sz == 0) {
        CloseHandle(fh);
        base = (uint64_t)(uintptr_t)&gs_empty_mmap_sentinel;
    } else {
        HANDLE mh = CreateFileMappingW(fh, NULL, PAGE_READONLY, 0, 0, NULL);
        CloseHandle(fh);
        if (!mh) return 0;
        void *view = MapViewOfFile(mh, FILE_MAP_READ, 0, 0, 0);
        CloseHandle(mh);
        if (!view) return 0;
        base = (uint64_t)(uintptr_t)view;
    }
    gs_shared_page *sp = (gs_shared_page *)calloc(1, sizeof(gs_shared_page));
    if (!sp) { gs_os_mmap_close(base, sz); return 0; }
    sp->ptr = (sz > 0 && base != (uint64_t)(uintptr_t)&gs_empty_mmap_sentinel) ? base : 0;
    sp->bytes = sz;
    sp->refs = 1;
    sp->kind = GS_SP_MMAP_RO;
    return (uint64_t)(uintptr_t)sp;
#else
    int fd = gs_os_open_jailed_posix(root, rel, 0);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uint64_t)st.st_size > (uint64_t)(SIZE_MAX >> 1)) { close(fd); return 0; }
    uint64_t base = 0;
    int64_t sz = (int64_t)st.st_size;
    if (sz == 0) {
        close(fd);
        base = (uint64_t)(uintptr_t)&gs_empty_mmap_sentinel;
    } else {
        void *view = mmap(NULL, (size_t)sz, PROT_READ, MAP_PRIVATE, fd, 0);
        close(fd);
        if (view == MAP_FAILED) return 0;
        base = (uint64_t)(uintptr_t)view;
    }
    gs_shared_page *sp = (gs_shared_page *)calloc(1, sizeof(gs_shared_page));
    if (!sp) { gs_os_mmap_close(base, sz); return 0; }
    sp->ptr = (sz > 0 && base != (uint64_t)(uintptr_t)&gs_empty_mmap_sentinel) ? base : 0;
    sp->bytes = sz;
    sp->refs = 1;
    sp->kind = GS_SP_MMAP_RO;
    return (uint64_t)(uintptr_t)sp;
#endif
}

GS_API void gs_os_shared_page_advise_willneed(uint64_t h) {
    if (!h) return;
    const gs_shared_page *sp = (const gs_shared_page *)(uintptr_t)h;
#if !defined(_WIN32) && !defined(__wasi__) && !defined(__wasm__) && defined(MADV_WILLNEED)
    if (sp->kind == GS_SP_MMAP_RO && sp->ptr && sp->bytes > 0)
        (void)madvise((void *)(uintptr_t)sp->ptr, (size_t)sp->bytes, MADV_WILLNEED);
#else
    (void)sp;
#endif
}

GS_API uint64_t gs_os_shared_page_add_refs(uint64_t h, int64_t n) {
    if (!h || n <= 0) return 0;
    gs_shared_page *sp = (gs_shared_page *)(uintptr_t)h;
    uint64_t prev = gs_sp_fetch_add(&sp->refs, (uint64_t)n);
    if (prev == 0 || prev > (UINT64_MAX >> 1) - (uint64_t)n) gs_panic("shared_page refcount overflow");
    return h;
}

GS_API uint64_t gs_os_shared_page_clone(uint64_t h) {
    return gs_os_shared_page_add_refs(h, 1);
}

GS_API void gs_os_shared_page_release(uint64_t h) {
    if (!h) return;
    gs_shared_page *sp = (gs_shared_page *)(uintptr_t)h;
    if (gs_sp_sub_fetch(&sp->refs, 1) == 0) {
        switch (sp->kind) {
            case GS_SP_SLAB_ALLOC:
                free(sp->raw_base);
                return;
            case GS_SP_HUGE_ALLOC:
                gs_os_free_huge(sp->ptr, sp->bytes);
                break;
            case GS_SP_MMAP_RO:
                gs_os_mmap_close(sp->ptr, sp->bytes);
                break;
            case GS_SP_STATIC_RODATA:
            default:
                break;
        }
        free(sp);
    }
}

GS_API int64_t gs_os_shared_page_kind(uint64_t h) {
    if (!h) return -1;
    return (int64_t)((const gs_shared_page *)(uintptr_t)h)->kind;
}

GS_API uint64_t gs_os_shared_page_release_fn(void) {
    return (uint64_t)(uintptr_t)&gs_os_shared_page_release;
}

GS_API uint64_t gs_os_shared_page_ptr(uint64_t h) {
    if (!h) return 0;
    return ((const gs_shared_page *)(uintptr_t)h)->ptr;
}

GS_API int64_t gs_os_shared_page_len(uint64_t h) {
    if (!h) return 0;
    return ((const gs_shared_page *)(uintptr_t)h)->bytes;
}

GS_API uint64_t gs_os_shared_page_refs(uint64_t h) {
    if (!h) return 0;
    return gs_sp_load(&((const gs_shared_page *)(uintptr_t)h)->refs);
}

GS_API uint8_t gs_os_shared_page_read(uint64_t h, int64_t off, sl_u8 dst) {
    if (!h) return 0;
    const gs_shared_page *sp = (const gs_shared_page *)(uintptr_t)h;
    return gs_os_huge_read(sp->ptr, sp->bytes, off, dst);
}

/* CP-189a: Unprivileged hardware double-mapped VirtualRing (2.25x ring throughput, 0 wrap branches).
   Win10/11: VirtualAlloc2 + MapViewOfFile3 resolved dynamically from kernelbase.dll (64 KiB granularity).
   Linux/WSL2: memfd_create + ftruncate + mmap(MAP_SHARED|MAP_FIXED).
   WASM/other: safe heap fallback with mirrored == 0. */
typedef struct {
    uint8_t *base;
    int64_t  cap;
    uint8_t  mirrored;
#ifdef _WIN32
    HANDLE   section;
    void    *view2;
#endif
} gs_vring;

#ifdef _WIN32
typedef PVOID (WINAPI *gs_pfn_VirtualAlloc2)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, void *, ULONG);
typedef PVOID (WINAPI *gs_pfn_MapViewOfFile3)(HANDLE, HANDLE, PVOID, ULONG64, SIZE_T, ULONG, ULONG, void *, ULONG);
#ifndef MEM_RESERVE_PLACEHOLDER
#define MEM_RESERVE_PLACEHOLDER 0x00040000
#endif
#ifndef MEM_PRESERVE_PLACEHOLDER
#define MEM_PRESERVE_PLACEHOLDER 0x00000002
#endif
#ifndef MEM_REPLACE_PLACEHOLDER
#define MEM_REPLACE_PLACEHOLDER 0x00004000
#endif
#endif

GS_API uint64_t gs_os_vring_create(int64_t min_bytes) {
    if (min_bytes <= 0 || min_bytes > (1LL << 29)) return 0;
    int64_t gran = 65536;
#if defined(__linux__) && !defined(__wasi__) && !defined(__wasm__)
    long ps = sysconf(_SC_PAGESIZE);
    if (ps > gran) gran = (int64_t)ps;
#endif
    int64_t cap = ((min_bytes + gran - 1) / gran) * gran;
    if (cap <= 0 || cap > (1LL << 30)) return 0;
    gs_vring *vr = (gs_vring *)calloc(1, sizeof(gs_vring));
    if (!vr) return 0;
    vr->cap = cap;
#ifdef _WIN32
    static volatile LONG gs_vring_api_state = 0;
    static gs_pfn_VirtualAlloc2 gs_pVA2 = NULL;
    static gs_pfn_MapViewOfFile3 gs_pMV3 = NULL;
    if (InterlockedCompareExchange(&gs_vring_api_state, 1, 0) == 0) {
        HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
        if (!kb) kb = LoadLibraryW(L"kernelbase.dll");
        if (kb) {
            gs_pVA2 = (gs_pfn_VirtualAlloc2)(void *)GetProcAddress(kb, "VirtualAlloc2");
            gs_pMV3 = (gs_pfn_MapViewOfFile3)(void *)GetProcAddress(kb, "MapViewOfFile3");
        }
        InterlockedExchange(&gs_vring_api_state, 2);
    } else {
        while (InterlockedCompareExchange(&gs_vring_api_state, 2, 2) != 2) Sleep(0);
    }
    gs_pfn_VirtualAlloc2 pVA2 = gs_pVA2;
    gs_pfn_MapViewOfFile3 pMV3 = gs_pMV3;
    if (pVA2 && pMV3) {
        for (int attempt = 0; attempt < 4; attempt++) {
            uint8_t *ph = (uint8_t *)pVA2(NULL, NULL, (SIZE_T)(cap * 2),
                                          MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, NULL, 0);
            if (!ph) break;
            if (!VirtualFree(ph, (SIZE_T)cap, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER)) {
                VirtualFree(ph, 0, MEM_RELEASE);
                continue;
            }
            HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                                            (DWORD)((uint64_t)cap >> 32), (DWORD)((uint64_t)cap & 0xFFFFFFFFu), NULL);
            if (!sec) {
                VirtualFree(ph, 0, MEM_RELEASE);
                VirtualFree(ph + cap, 0, MEM_RELEASE);
                break;
            }
            void *v1 = pMV3(sec, NULL, ph, 0, (SIZE_T)cap, MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0);
            if (!v1) {
                CloseHandle(sec);
                VirtualFree(ph, 0, MEM_RELEASE);
                VirtualFree(ph + cap, 0, MEM_RELEASE);
                continue;
            }
            void *v2 = pMV3(sec, NULL, ph + cap, 0, (SIZE_T)cap, MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0);
            if (!v2) {
                UnmapViewOfFile(v1);
                CloseHandle(sec);
                VirtualFree(ph + cap, 0, MEM_RELEASE);
                continue;
            }
            vr->base = (uint8_t *)v1;
            vr->view2 = v2;
            vr->section = sec;
            vr->mirrored = 1;
            return (uint64_t)(uintptr_t)vr;
        }
    }
#elif defined(__linux__) && !defined(__wasi__) && !defined(__wasm__) && !defined(__TINYC__)
#ifdef SYS_memfd_create
    int fd = (int)syscall(SYS_memfd_create, "gs_vring", 1u /* MFD_CLOEXEC */);
    if (fd >= 0) {
        int fr;
        do { fr = ftruncate(fd, (off_t)cap); } while (fr != 0 && errno == EINTR);
        if (fr == 0) {
            void *span = mmap(NULL, (size_t)(cap * 2), PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (span != MAP_FAILED) {
                void *v1 = mmap(span, (size_t)cap, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0);
                void *v2 = (v1 != MAP_FAILED)
                    ? mmap((uint8_t *)span + cap, (size_t)cap, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0)
                    : MAP_FAILED;
                if (v1 != MAP_FAILED && v2 != MAP_FAILED) {
                    close(fd);
                    vr->base = (uint8_t *)span;
                    vr->mirrored = 1;
                    return (uint64_t)(uintptr_t)vr;
                }
                munmap(span, (size_t)(cap * 2));
            }
        }
        close(fd);
    }
#endif
#endif
    vr->base = (uint8_t *)calloc(1, (size_t)cap);
    if (!vr->base) { free(vr); return 0; }
    vr->mirrored = 0;
    return (uint64_t)(uintptr_t)vr;
}

GS_API void gs_os_vring_free(uint64_t h) {
    if (!h) return;
    gs_vring *vr = (gs_vring *)(uintptr_t)h;
    if (vr->mirrored) {
#ifdef _WIN32
        if (vr->base) UnmapViewOfFile(vr->base);
        if (vr->view2) UnmapViewOfFile(vr->view2);
        if (vr->section) CloseHandle(vr->section);
#elif !defined(__wasi__) && !defined(__wasm__)
        if (vr->base) munmap(vr->base, (size_t)(vr->cap * 2));
#endif
    } else {
        free(vr->base);
    }
    free(vr);
}

GS_API int64_t gs_os_vring_cap(uint64_t h) {
    return h ? ((const gs_vring *)(uintptr_t)h)->cap : 0;
}

GS_API uint8_t gs_os_vring_mirrored(uint64_t h) {
    return h ? ((const gs_vring *)(uintptr_t)h)->mirrored : 0;
}

GS_API uint8_t gs_os_vring_write(uint64_t h, int64_t off, sl_u8 src) {
    if (!h || off < 0 || src.len < 0 || (src.len > 0 && !src.data)) return 0;
    gs_vring *vr = (gs_vring *)(uintptr_t)h;
    if (vr->cap <= 0 || src.len > vr->cap) return 0;
    if (src.len == 0) return 1;
    int64_t pos = off % vr->cap;
    if (vr->mirrored || pos + src.len <= vr->cap) {
        memcpy(vr->base + pos, src.data, (size_t)src.len);
    } else {
        int64_t first = vr->cap - pos;
        memcpy(vr->base + pos, src.data, (size_t)first);
        memcpy(vr->base, src.data + first, (size_t)(src.len - first));
    }
    return 1;
}

GS_API uint8_t gs_os_vring_read(uint64_t h, int64_t off, sl_u8 dst) {
    if (!h || off < 0 || dst.len < 0 || (dst.len > 0 && !dst.data)) return 0;
    const gs_vring *vr = (const gs_vring *)(uintptr_t)h;
    if (vr->cap <= 0 || dst.len > vr->cap) return 0;
    if (dst.len == 0) return 1;
    int64_t pos = off % vr->cap;
    if (vr->mirrored || pos + dst.len <= vr->cap) {
        memcpy(dst.data, vr->base + pos, (size_t)dst.len);
    } else {
        int64_t first = vr->cap - pos;
        memcpy(dst.data, vr->base + pos, (size_t)first);
        memcpy(dst.data + first, vr->base, (size_t)(dst.len - first));
    }
    return 1;
}

GS_API sl_u8 gs_os_vring_span(uint64_t h) {
    if (!h) return (sl_u8){ NULL, 0 };
    gs_vring *vr = (gs_vring *)(uintptr_t)h;
    return (sl_u8){ vr->base, vr->mirrored ? (vr->cap * 2) : vr->cap };
}

GS_API uint64_t gs_os_vring_base(uint64_t h) {
    if (!h) return 0;
    gs_vring *vr = (gs_vring *)(uintptr_t)h;
    return (uint64_t)(uintptr_t)vr->base;
}

/* Stage 53C (`53C-MATH-NOERRNO`): Opt-in `goose dev` overlapped readiness handoff.
   If `GOOSE_DEV_READY_FD` is present in the environment, writes `'R'` once and closes the
   inherited write fd/HANDLE (at most once per process; rejects negative/overflow/stdio fds). */
GS_API uint8_t gs_os_dev_signal_ready(void) {
    const char *v = getenv("GOOSE_DEV_READY_FD");
    if (!v || v[0] < '0' || v[0] > '9') return 0;
    errno = 0;
    char *end = NULL;
    unsigned long long fd_val = strtoull(v, &end, 10);
    if (errno == ERANGE || !end || *end != '\0') return 0;
#ifdef _WIN32
    HANDLE h = (HANDLE)(uintptr_t)fd_val;
    if (!h || h == INVALID_HANDLE_VALUE) return 0;
    static volatile long signaled = 0;
    if (InterlockedExchange(&signaled, 1) != 0) return 0;
    DWORD nw = 0;
    BOOL ok = WriteFile(h, "R", 1, &nw, NULL);
    CloseHandle(h);
    return (ok && nw == 1) ? 1 : 0;
#elif defined(__wasi__) || defined(__wasm__)
    (void)fd_val;
    return 0;
#else
    if (fd_val < 3 || fd_val > (unsigned long long)INT_MAX) return 0;
    static int signaled = 0;
    if (__atomic_exchange_n(&signaled, 1, __ATOMIC_ACQ_REL) != 0) return 0;
    int fd = (int)fd_val;
    ssize_t n;
    do {
        n = write(fd, "R", 1);
    } while (n < 0 && errno == EINTR);
    close(fd);
    return (n == 1) ? 1 : 0;
#endif
}
