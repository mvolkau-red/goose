// Quarantined read-only mmap bridge for `bench/twelve_dollar/` ONLY (kept OUT of `stdlib/`!).
// Enforces `off + dst.len <= mapped_len` before every copy. Within single-process
// `wal_autocheckpoint=0` + 2-phase `quiescent_checkpoint(PASSIVE)`, files never shrink
// beneath active readers so mapped reads are bounds-safe and SIGBUS-free.
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
typedef struct {
    HANDLE file_h;
    HANDLE map_h;
    const uint8_t *base;
    int64_t len;
} td_mmap_t;
#else
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
typedef struct {
    int fd;
    const uint8_t *base;
    int64_t len;
} td_mmap_t;
#endif

typedef struct { const uint8_t *data; int64_t len; } td_sl_u8;

static int td_copy_cpath(td_sl_u8 path, char out[4096]) {
    if (!path.data || path.len <= 0 || path.len >= 4090) return 0;
    if (memchr(path.data, 0, (size_t)path.len) != NULL) return 0;
    memcpy(out, path.data, (size_t)path.len);
    out[path.len] = '\0';
    return 1;
}

int64_t td_mmap_open(td_sl_u8 path) {
    char cpath[4096];
    if (!td_copy_cpath(path, cpath)) return 0;

    td_mmap_t *m = (td_mmap_t *)calloc(1, sizeof(td_mmap_t));
    if (!m) return 0;

#ifdef _WIN32
    HANDLE fh = CreateFileA(cpath, GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fh == INVALID_HANDLE_VALUE) { free(m); return 0; }
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(fh, &sz) || sz.QuadPart <= 0) {
        CloseHandle(fh);
        free(m);
        return 0;
    }
    HANDLE mh = CreateFileMappingA(fh, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!mh) { CloseHandle(fh); free(m); return 0; }
    const void *p = MapViewOfFile(mh, FILE_MAP_READ, 0, 0, 0);
    if (!p) { CloseHandle(mh); CloseHandle(fh); free(m); return 0; }
    m->file_h = fh;
    m->map_h = mh;
    m->base = (const uint8_t *)p;
    m->len = (int64_t)sz.QuadPart;
#else
    int fd = open(cpath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { free(m); return 0; }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        close(fd);
        free(m);
        return 0;
    }
    void *p = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) {
        close(fd);
        free(m);
        return 0;
    }
    // Only advise `.db` (not ephemeral `-wal` remaps that re-open on every write batch!).
    int is_wal = path.len >= 4 && memcmp(path.data + path.len - 4, "-wal", 4) == 0;
    if (!is_wal) {
        (void)madvise(p, (size_t)st.st_size, MADV_WILLNEED);
#ifdef MADV_HUGEPAGE
        if (st.st_size >= 2 * 1024 * 1024) {
            (void)madvise(p, (size_t)st.st_size, MADV_HUGEPAGE);
        }
#endif
    }
    m->fd = fd;
    m->base = (const uint8_t *)p;
    m->len = (int64_t)st.st_size;
#endif
    return (int64_t)(uintptr_t)m;
}

void td_mmap_close(int64_t h) {
    if (h == 0) return;
    td_mmap_t *m = (td_mmap_t *)(uintptr_t)h;
#ifdef _WIN32
    if (m->base) UnmapViewOfFile(m->base);
    if (m->map_h) CloseHandle(m->map_h);
    if (m->file_h && m->file_h != INVALID_HANDLE_VALUE) CloseHandle(m->file_h);
#else
    if (m->base && m->len > 0) munmap((void *)m->base, (size_t)m->len);
    if (m->fd >= 0) close(m->fd);
#endif
    free(m);
}

int64_t td_mmap_len(int64_t h) {
    if (h == 0) return 0;
    const td_mmap_t *m = (const td_mmap_t *)(uintptr_t)h;
    return m->len;
}

// Bounds-checked copy: enforces `0 <= off <= m->len` and `dst.len <= m->len - off` even when `dst.len == 0`.
uint8_t td_mmap_read(int64_t h, int64_t off, td_sl_u8 dst) {
    if (h == 0 || off < 0 || dst.len < 0) return 0;
    const td_mmap_t *m = (const td_mmap_t *)(uintptr_t)h;
    if (off > m->len || dst.len > m->len - off) return 0;
    if (dst.len == 0) return 1;
    if (!dst.data) return 0;
    memcpy((uint8_t *)dst.data, m->base + off, (size_t)dst.len);
    return 1;
}

// Bounds-checked zero-copy scalar & varint readers into the mapped region (0 4 KiB page copies per B-tree hop!).
int64_t td_mmap_u16be(int64_t h, int64_t off) {
    if (h == 0 || off < 0) return -1;
    const td_mmap_t *m = (const td_mmap_t *)(uintptr_t)h;
    if (off > m->len || m->len - off < 2) return -1;
    const uint8_t *p = m->base + off;
    return ((int64_t)p[0] << 8) | (int64_t)p[1];
}

int64_t td_mmap_u32be(int64_t h, int64_t off) {
    if (h == 0 || off < 0) return -1;
    const td_mmap_t *m = (const td_mmap_t *)(uintptr_t)h;
    if (off > m->len || m->len - off < 4) return -1;
    const uint8_t *p = m->base + off;
    return ((int64_t)p[0] << 24) | ((int64_t)p[1] << 16) | ((int64_t)p[2] << 8) | (int64_t)p[3];
}

int64_t td_mmap_varint(int64_t h, int64_t off, int64_t end_off, int64_t *out_val) {
    if (h == 0 || off < 0 || !out_val) return 0;
    const td_mmap_t *m = (const td_mmap_t *)(uintptr_t)h;
    int64_t lim = end_off < m->len ? end_off : m->len;
    if (off >= lim) return 0;
    const uint8_t *p = m->base + off;
    int64_t avail = lim - off;
    uint64_t v = 0;
    for (int64_t i = 0; i < 8; i++) {
        if (i >= avail) return 0;
        uint8_t byte = p[i];
        v = (v << 7) | (uint64_t)(byte & 0x7Fu);
        if ((byte & 0x80u) == 0) {
            *out_val = (int64_t)v;
            return i + 1;
        }
    }
    if (avail < 9) return 0;
    v = (v << 8) | (uint64_t)p[8];
    *out_val = (int64_t)v;
    return 9;
}

int64_t td_mmap_file_size(td_sl_u8 path) {
    char cpath[4096];
    if (!td_copy_cpath(path, cpath)) return -1;
#ifdef _WIN32
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExA(cpath, GetFileExInfoStandard, &fad)) return -1;
    return (int64_t)(((uint64_t)fad.nFileSizeHigh << 32) | (uint64_t)fad.nFileSizeLow);
#else
    struct stat st;
    if (stat(cpath, &st) != 0) return -1;
    return (int64_t)st.st_size;
#endif
}
