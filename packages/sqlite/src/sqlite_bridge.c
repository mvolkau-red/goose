/* Vendored SQLite3 C bridge with per-connection prepared statement cache, per-stmt i64 bind dedup & WAL tuning. */
#include "goose.h"
#include "sqlite3.h"
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifdef __linux__
#include <errno.h>
#include <unistd.h>
#endif

#pragma pack(push, 1)
typedef struct { const uint8_t *data; int64_t len; } sql_bytes;
#pragma pack(pop)

#define SQL_STMT_CACHE 64
#define SQL_REG_SLOTS  64

typedef struct {
    sqlite3_stmt *stmt;
    uint8_t bind_mask;
    int64_t bind_vals[8];
} sql_stmt_wrap;

typedef struct {
    uint64_t hash;
    char *sql;
    int64_t sqllen;
    sql_stmt_wrap wrap;
} sql_cached_stmt;

typedef struct {
    sqlite3 *db;
    sql_cached_stmt cache[SQL_STMT_CACHE];
    sql_stmt_wrap reg[SQL_REG_SLOTS];
    int cache_used;
    int cache_next;
    int last_hit;
} sql_conn;

static inline sqlite3_stmt *sql_raw(int64_t h) {
    sql_stmt_wrap *w = (sql_stmt_wrap *)(uintptr_t)h;
    return w ? w->stmt : NULL;
}

static uint64_t sql_fnv1a(const uint8_t *p, int64_t n) {
    uint64_t h = 14695981039346656037ULL;
    for (int64_t i = 0; i < n; i++) { h ^= p[i]; h *= 1099511628211ULL; }
    return h ? h : 1;
}

static char *sql_cstr(sql_bytes b) {
    char *s = (char *)malloc((size_t)b.len + 1);
    if (!s) return NULL;
    if (b.len > 0) memcpy(s, b.data, (size_t)b.len);
    s[b.len] = 0;
    return s;
}

static char *sql_to_cstr(sql_bytes b, char *sbuf, size_t scap) {
    if (b.len < 0) return NULL;
    if ((size_t)b.len < scap) {
        if (b.len > 0) memcpy(sbuf, b.data, (size_t)b.len);
        sbuf[b.len] = 0;
        return sbuf;
    }
    return sql_cstr(b);
}

int64_t goose_sql_open(sql_bytes path, int64_t readonly) {
    char sbuf[512];
    char *p = sql_to_cstr(path, sbuf, sizeof sbuf);
    if (!p) return 0;
    sqlite3 *db = NULL;
    int flags = readonly ? (SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX)
                         : (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX);
    int rc = sqlite3_open_v2(p, &db, flags, NULL);
    if (p != sbuf) free(p);
    if (rc != SQLITE_OK || !db) {
        if (db) sqlite3_close_v2(db);
        return 0;
    }
    sqlite3_busy_timeout(db, 5000);
    if (!readonly) {
        sqlite3_exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA temp_store=MEMORY; PRAGMA foreign_keys=ON;", NULL, NULL, NULL);
    } else {
        sqlite3_exec(db, "PRAGMA query_only=ON; PRAGMA temp_store=MEMORY;", NULL, NULL, NULL);
    }
    sql_conn *c = (sql_conn *)calloc(1, sizeof(sql_conn));
    if (!c) { sqlite3_close_v2(db); return 0; }
    c->db = db;
    c->last_hit = -1;
    return (int64_t)(uintptr_t)c;
}

void goose_sql_close(int64_t h) {
    sql_conn *c = (sql_conn *)(uintptr_t)h;
    if (!c) return;
    for (int i = 0; i < c->cache_used; i++) {
        if (c->cache[i].wrap.stmt) sqlite3_finalize(c->cache[i].wrap.stmt);
        free(c->cache[i].sql);
    }
    for (int i = 0; i < SQL_REG_SLOTS; i++) {
        if (c->reg[i].stmt) sqlite3_finalize(c->reg[i].stmt);
    }
    sqlite3_close_v2(c->db);
    free(c);
}

uint8_t goose_sql_exec(int64_t h, sql_bytes sql) {
    sql_conn *c = (sql_conn *)(uintptr_t)h;
    if (!c) return 0;
    char sbuf[512];
    char *s = sql_to_cstr(sql, sbuf, sizeof sbuf);
    if (!s) return 0;
    int rc = sqlite3_exec(c->db, s, NULL, NULL, NULL);
    if (s != sbuf) free(s);
    return rc == SQLITE_OK ? 1 : 0;
}

static int64_t sql_reuse_stmt(sql_conn *c, int idx) {
    c->last_hit = idx;
    sqlite3_reset(c->cache[idx].wrap.stmt);
    return (int64_t)(uintptr_t)&c->cache[idx].wrap;
}

int64_t goose_sql_prepare(int64_t h, sql_bytes sql) {
    sql_conn *c = (sql_conn *)(uintptr_t)h;
    if (!c || !sql.data || sql.len <= 0 || sql.len > 2147483647) return 0;
    /* MRU fast-path: skip FNV-1a hash on repeated hot query (verified by exact memcmp). */
    int lh = c->last_hit;
    if (lh >= 0 && lh < c->cache_used && c->cache[lh].wrap.stmt &&
        c->cache[lh].sqllen == sql.len &&
        memcmp(c->cache[lh].sql, sql.data, (size_t)sql.len) == 0) {
        return sql_reuse_stmt(c, lh);
    }
    uint64_t hh = sql_fnv1a(sql.data, sql.len);
    for (int i = 0; i < c->cache_used; i++) {
        if (c->cache[i].hash == hh && c->cache[i].sqllen == sql.len &&
            memcmp(c->cache[i].sql, sql.data, (size_t)sql.len) == 0) {
            return sql_reuse_stmt(c, i);
        }
    }
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v3(c->db, (const char *)sql.data, (int)sql.len, SQLITE_PREPARE_PERSISTENT, &st, NULL);
    if (rc != SQLITE_OK || !st) return 0;
    char *dup = sql_cstr(sql);
    if (!dup) { sqlite3_finalize(st); return 0; }
    int slot = c->cache_next;
    if (slot == c->last_hit && SQL_STMT_CACHE > 1) slot = (slot + 1) % SQL_STMT_CACHE;
    c->cache_next = (slot + 1) % SQL_STMT_CACHE;
    if (slot >= c->cache_used) c->cache_used = slot + 1;
    if (c->cache[slot].wrap.stmt) sqlite3_finalize(c->cache[slot].wrap.stmt);
    free(c->cache[slot].sql);
    c->cache[slot].hash = hh;
    c->cache[slot].sql = dup;
    c->cache[slot].sqllen = sql.len;
    c->cache[slot].wrap.stmt = st;
    c->cache[slot].wrap.bind_mask = 0;
    c->last_hit = slot;
    return (int64_t)(uintptr_t)&c->cache[slot].wrap;
}

uint8_t goose_sql_bind_i64(int64_t st, int64_t idx, int64_t v) {
    sql_stmt_wrap *w = (sql_stmt_wrap *)(uintptr_t)st;
    if (!w || !w->stmt) return 0;
    if (idx >= 1 && idx <= 8) {
        uint8_t bit = (uint8_t)(1u << (idx - 1));
        if ((w->bind_mask & bit) && w->bind_vals[idx - 1] == v) return 1;
        if (sqlite3_bind_int64(w->stmt, (int)idx, (sqlite3_int64)v) != SQLITE_OK) return 0;
        w->bind_vals[idx - 1] = v;
        w->bind_mask |= bit;
        return 1;
    }
    return sqlite3_bind_int64(w->stmt, (int)idx, (sqlite3_int64)v) == SQLITE_OK ? 1 : 0;
}

uint8_t goose_sql_bind_f64(int64_t st, int64_t idx, double v) {
    sql_stmt_wrap *w = (sql_stmt_wrap *)(uintptr_t)st;
    if (!w || !w->stmt) return 0;
    if (idx >= 1 && idx <= 8) w->bind_mask &= (uint8_t)~(1u << (idx - 1));
    return sqlite3_bind_double(w->stmt, (int)idx, v) == SQLITE_OK ? 1 : 0;
}

static uint8_t goose_sql_bind_text_impl(int64_t st, int64_t idx, sql_bytes v, sqlite3_destructor_type dtor) {
    sql_stmt_wrap *w = (sql_stmt_wrap *)(uintptr_t)st;
    if (!w || !w->stmt || v.len < 0 || v.len > 2147483647) return 0;
    if (idx >= 1 && idx <= 8) w->bind_mask &= (uint8_t)~(1u << (idx - 1));
    const char *p = v.data ? (const char *)v.data : "";
    return sqlite3_bind_text(w->stmt, (int)idx, p, (int)v.len, dtor) == SQLITE_OK ? 1 : 0;
}

uint8_t goose_sql_bind_text(int64_t st, int64_t idx, sql_bytes v) {
    return goose_sql_bind_text_impl(st, idx, v, SQLITE_TRANSIENT);
}

uint8_t goose_sql_bind_text_static(int64_t st, int64_t idx, sql_bytes v) {
    return goose_sql_bind_text_impl(st, idx, v, SQLITE_STATIC);
}

void goose_sql_stmt_reset(int64_t st) {
    sqlite3_stmt *raw = sql_raw(st);
    if (!raw) return;
    sqlite3_reset(raw);
}

void goose_sql_clear_bindings(int64_t st) {
    sql_stmt_wrap *w = (sql_stmt_wrap *)(uintptr_t)st;
    if (!w || !w->stmt) return;
    w->bind_mask = 0;
    sqlite3_clear_bindings(w->stmt);
}

void goose_sql_wake_fd(int64_t fd) {
#ifdef __linux__
    if (fd >= 0) {
        uint64_t one = 1;
        while (write((int)fd, &one, sizeof(one)) < 0 && errno == EINTR) {}
    }
#else
    (void)fd;
#endif
}

int64_t goose_sql_step(int64_t st) {
    sqlite3_stmt *raw = sql_raw(st);
    if (!raw) return -1;
    int rc = sqlite3_step(raw);
    if (rc == SQLITE_ROW) return 1;
    if (rc == SQLITE_DONE) return 0;
    return -rc;
}

int64_t goose_sql_col_i64(int64_t st, int64_t col) {
    sqlite3_stmt *raw = sql_raw(st);
    if (!raw) return 0;
    return (int64_t)sqlite3_column_int64(raw, (int)col);
}

double goose_sql_col_f64(int64_t st, int64_t col) {
    sqlite3_stmt *raw = sql_raw(st);
    if (!raw) return 0.0;
    return sqlite3_column_double(raw, (int)col);
}

void goose_sql_col_text(int64_t st, int64_t col, gs_rref out) {
    sqlite3_stmt *raw = sql_raw(st);
    if (!raw) return;
    const unsigned char *p = sqlite3_column_text(raw, (int)col);
    int n = sqlite3_column_bytes(raw, (int)col);
    if (p && n > 0) gs_bld_append(out, p, (int64_t)n);
}

/* Direct zero-intermediate-copy SQLite column text inspection & JSON emission —
   valid strictly inside scoped `sqlite::with_row` / `sqlite::each_row` callbacks. */
int64_t goose_sql_col_text_len(int64_t st, int64_t col) {
    sqlite3_stmt *raw = sql_raw(st);
    if (!raw || col < 0 || col > INT_MAX) return 0;
    const unsigned char *p = sqlite3_column_text(raw, (int)col);
    if (!p) return 0;
    int n = sqlite3_column_bytes(raw, (int)col);
    return n > 0 ? (int64_t)n : 0;
}

uint8_t goose_sql_col_text_eq(int64_t st, int64_t col, sql_bytes expected) {
    sqlite3_stmt *raw = sql_raw(st);
    if (!raw || col < 0 || col > INT_MAX || expected.len < 0) return 0;
    const unsigned char *p = sqlite3_column_text(raw, (int)col);
    if (!p) return 0;
    int n = sqlite3_column_bytes(raw, (int)col);
    if ((int64_t)n != expected.len) return 0;
    if (n == 0) return 1;
    return (expected.data && memcmp(p, expected.data, (size_t)n) == 0) ? 1 : 0;
}

void goose_sql_col_text_json(int64_t st, int64_t col, gs_rref out) {
    sqlite3_stmt *raw = sql_raw(st);
    if (!raw || col < 0 || col > INT_MAX ||
        sqlite3_column_type(raw, (int)col) == SQLITE_NULL) {
        gs_bld_append(out, "null", 4);
        return;
    }
    const unsigned char *p = sqlite3_column_text(raw, (int)col);
    int n = p ? sqlite3_column_bytes(raw, (int)col) : 0;
    static const char hex[] = "0123456789abcdef";
    gs_bld_append(out, "\"", 1);
    int run = 0;
    for (int i = 0; i < n; i++) {
        unsigned char c = p[i];
        if (c == '"' || c == '\\' || c < 0x20) {
            if (i > run) gs_bld_append(out, p + run, (int64_t)(i - run));
            if (c == '"') gs_bld_append(out, "\\\"", 2);
            else if (c == '\\') gs_bld_append(out, "\\\\", 2);
            else if (c == '\b') gs_bld_append(out, "\\b", 2);
            else if (c == '\f') gs_bld_append(out, "\\f", 2);
            else if (c == '\n') gs_bld_append(out, "\\n", 2);
            else if (c == '\r') gs_bld_append(out, "\\r", 2);
            else if (c == '\t') gs_bld_append(out, "\\t", 2);
            else {
                char u[6] = { '\\', 'u', '0', '0', hex[(c >> 4) & 15], hex[c & 15] };
                gs_bld_append(out, u, 6);
            }
            run = i + 1;
        }
    }
    if (n > run) gs_bld_append(out, p + run, (int64_t)(n - run));
    gs_bld_append(out, "\"", 1);
}

int64_t goose_sql_last_insert_rowid(int64_t h) {
    sql_conn *c = (sql_conn *)(uintptr_t)h;
    return c ? (int64_t)sqlite3_last_insert_rowid(c->db) : 0;
}

int64_t goose_sql_changes(int64_t h) {
    sql_conn *c = (sql_conn *)(uintptr_t)h;
    return c ? (int64_t)sqlite3_changes(c->db) : 0;
}

/* O(1) persistent statement registry (`SQLITE_PREPARE_PERSISTENT`): zero hash/memcmp per query. */
uint8_t goose_sql_reg_stmt(int64_t h, int64_t slot, sql_bytes sql) {
    sql_conn *c = (sql_conn *)(uintptr_t)h;
    if (!c || !sql.data || slot < 0 || slot >= SQL_REG_SLOTS || sql.len <= 0 || sql.len > 2147483647) return 0;
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v3(c->db, (const char *)sql.data, (int)sql.len, SQLITE_PREPARE_PERSISTENT, &st, NULL);
    if (rc != SQLITE_OK || !st) return 0;
    if (c->reg[slot].stmt) sqlite3_finalize(c->reg[slot].stmt);
    c->reg[slot].stmt = st;
    c->reg[slot].bind_mask = 0;
    return 1;
}

int64_t goose_sql_get_stmt(int64_t h, int64_t slot) {
    sql_conn *c = (sql_conn *)(uintptr_t)h;
    if (!c || slot < 0 || slot >= SQL_REG_SLOTS || !c->reg[slot].stmt) return 0;
    sqlite3_reset(c->reg[slot].stmt);
    return (int64_t)(uintptr_t)&c->reg[slot];
}

uint8_t goose_sql_col_is_null(int64_t st, int64_t col) {
    sqlite3_stmt *raw = sql_raw(st);
    if (!raw) return 1;
    return sqlite3_column_type(raw, (int)col) == SQLITE_NULL ? 1 : 0;
}

void goose_sql_errmsg(int64_t h, gs_rref out) {
    sql_conn *c = (sql_conn *)(uintptr_t)h;
    if (!c) return;
    const char *m = sqlite3_errmsg(c->db);
    if (m) gs_bld_append(out, m, (int64_t)strlen(m));
}
