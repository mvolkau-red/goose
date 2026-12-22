/* Stage 47B: Zero-Copy Apache Arrow C Data Interface (`packages/gfork_bridge/src/arrow_c.c`).
 * Zero `libarrow` C++ deps & zero direct `gs_os_*` link deps (works in both single-TU `--release`
 * and separate-runtime builds via `shared_release_fn_ptr()` callback!). */
#include "goose.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
static volatile LONG64 g_arrow_live_exports = 0;
static inline int64_t arrow_live_inc(void) { return (int64_t)InterlockedIncrement64(&g_arrow_live_exports); }
static inline int64_t arrow_live_dec(void) { return (int64_t)InterlockedDecrement64(&g_arrow_live_exports); }
static inline int64_t arrow_live_get(void) { return (int64_t)InterlockedCompareExchange64(&g_arrow_live_exports, 0, 0); }
#elif !defined(__TINYC__) && (defined(__GNUC__) || defined(__clang__))
static int64_t g_arrow_live_exports = 0;
static inline int64_t arrow_live_inc(void) { return __atomic_add_fetch(&g_arrow_live_exports, 1, __ATOMIC_ACQ_REL); }
static inline int64_t arrow_live_dec(void) { return __atomic_sub_fetch(&g_arrow_live_exports, 1, __ATOMIC_ACQ_REL); }
static inline int64_t arrow_live_get(void) { return __atomic_load_n(&g_arrow_live_exports, __ATOMIC_ACQUIRE); }
#else
static volatile int64_t g_arrow_live_exports = 0;
static inline int64_t arrow_live_inc(void) { return ++g_arrow_live_exports; }
static inline int64_t arrow_live_dec(void) { return --g_arrow_live_exports; }
static inline int64_t arrow_live_get(void) { return g_arrow_live_exports; }
#endif

#ifndef ARROW_C_DATA_INTERFACE
#define ARROW_C_DATA_INTERFACE
#define ARROW_FLAG_NULLABLE 2

struct ArrowSchema {
    const char *format;
    const char *name;
    const char *metadata;
    int64_t flags;
    int64_t n_children;
    struct ArrowSchema **children;
    struct ArrowSchema *dictionary;
    void (*release)(struct ArrowSchema *);
    void *private_data;
};

struct ArrowArray {
    int64_t length;
    int64_t null_count;
    int64_t offset;
    int64_t n_buffers;
    int64_t n_children;
    const void **buffers;
    struct ArrowArray **children;
    struct ArrowArray *dictionary;
    void (*release)(struct ArrowArray *);
    void *private_data;
};
#endif

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__TINYC__) && UINTPTR_MAX == UINT64_MAX
_Static_assert(sizeof(struct ArrowSchema) == 72, "ArrowSchema ABI size mismatch");
_Static_assert(sizeof(struct ArrowArray) == 80, "ArrowArray ABI size mismatch");
#endif

#pragma pack(push, 1)
typedef struct { const uint8_t *data; int64_t len; } arrow_bytes;
#pragma pack(pop)

typedef void (*arrow_sp_release_fn)(uint64_t);

typedef struct {
    char *fmt;
    char *name;
} arrow_schema_priv;

typedef struct {
    const void *bufs[3];
    uint64_t sp_handles[3];
    arrow_sp_release_fn rel_fn;
    int n_handles;
} arrow_array_priv;

static void arrow_release_schema(struct ArrowSchema *s) {
    if (!s || !s->release) return;
    arrow_schema_priv *priv = (arrow_schema_priv *)s->private_data;
    if (priv) {
        free(priv->fmt);
        free(priv->name);
        free(priv);
    }
    s->private_data = NULL;
    s->release = NULL;
}

static void arrow_release_array(struct ArrowArray *a) {
    if (!a || !a->release) return;
    arrow_array_priv *priv = (arrow_array_priv *)a->private_data;
    if (priv) {
        if (priv->rel_fn) {
            for (int i = 0; i < priv->n_handles; i++) {
                if (priv->sp_handles[i]) priv->rel_fn(priv->sp_handles[i]);
            }
        }
        free(priv);
    }
    arrow_live_dec();
    a->private_data = NULL;
    a->release = NULL;
}

static char *arrow_dup_bytes(arrow_bytes s) {
    if (s.len < 0 || (s.len > 0 && !s.data) || (uint64_t)s.len >= (uint64_t)SIZE_MAX) return NULL;
    size_t n = (size_t)s.len;
    char *p = (char *)malloc(n + 1u);
    if (!p) return NULL;
    if (n > 0) memcpy(p, s.data, n);
    p[n] = '\0';
    return p;
}

static int arrow_init_schema(struct ArrowSchema *schema, arrow_bytes fmt, arrow_bytes name, uint8_t nullable) {
    memset(schema, 0, sizeof(*schema));
    arrow_schema_priv *sp = (arrow_schema_priv *)calloc(1, sizeof(*sp));
    if (!sp) return 0;
    sp->fmt = arrow_dup_bytes(fmt);
    sp->name = arrow_dup_bytes(name);
    if (!sp->fmt || !sp->name) {
        free(sp->fmt);
        free(sp->name);
        free(sp);
        return 0;
    }
    schema->format = sp->fmt;
    schema->name = sp->name;
    schema->flags = nullable ? ARROW_FLAG_NULLABLE : 0;
    schema->release = arrow_release_schema;
    schema->private_data = sp;
    return 1;
}

/* Takes ownership of caller-retained `sp_data_h` / `sp_valid_h` handles on success (caller releases on 0). */
uint8_t goose_arrow_export_primitive(uint64_t schema_ptr, uint64_t array_ptr,
                                     arrow_bytes fmt, arrow_bytes name,
                                     uint64_t sp_data_h, uint64_t data_ptr,
                                     uint64_t sp_valid_h, uint64_t valid_ptr,
                                     uint64_t rel_fn_ptr,
                                     int64_t length, int64_t null_count) {
    if (!schema_ptr || !array_ptr || !rel_fn_ptr || length < 0) return 0;
    if (fmt.len <= 0 || !fmt.data) return 0;
    if (null_count < -1 || null_count > length) return 0;
    if (null_count > 0 && !valid_ptr) return 0;
    if ((sp_valid_h != 0) != (valid_ptr != 0)) return 0;
    if (data_ptr && !sp_data_h) return 0;
    if (length > 0 && (!sp_data_h || !data_ptr)) return 0;
    struct ArrowSchema *schema = (struct ArrowSchema *)(uintptr_t)schema_ptr;
    struct ArrowArray *array = (struct ArrowArray *)(uintptr_t)array_ptr;

    if (!arrow_init_schema(schema, fmt, name, (uint8_t)(sp_valid_h != 0 || null_count > 0))) return 0;

    arrow_array_priv *ap = (arrow_array_priv *)calloc(1, sizeof(*ap));
    if (!ap) {
        arrow_release_schema(schema);
        return 0;
    }
    ap->rel_fn = (arrow_sp_release_fn)(uintptr_t)rel_fn_ptr;
    if (sp_valid_h) ap->sp_handles[ap->n_handles++] = sp_valid_h;
    if (sp_data_h)  ap->sp_handles[ap->n_handles++] = sp_data_h;
    ap->bufs[0] = (const void *)(uintptr_t)valid_ptr;
    ap->bufs[1] = (const void *)(uintptr_t)data_ptr;

    memset(array, 0, sizeof(*array));
    array->length = length;
    array->null_count = null_count;
    array->offset = 0;
    array->n_buffers = 2;
    array->buffers = ap->bufs;
    array->release = arrow_release_array;
    array->private_data = ap;
    arrow_live_inc();
    return 1;
}

/* Takes ownership of caller-retained `sp_offs_h` / `sp_data_h` / `sp_valid_h` on success (caller releases on 0). */
uint8_t goose_arrow_export_utf8(uint64_t schema_ptr, uint64_t array_ptr,
                                arrow_bytes name,
                                uint64_t sp_offs_h, uint64_t offs_ptr,
                                uint64_t sp_data_h, uint64_t data_ptr,
                                uint64_t sp_valid_h, uint64_t valid_ptr,
                                uint64_t rel_fn_ptr,
                                int64_t length, int64_t null_count) {
    if (!schema_ptr || !array_ptr || !rel_fn_ptr || !sp_offs_h || !offs_ptr || length < 0) return 0;
    if (null_count < -1 || null_count > length) return 0;
    if (null_count > 0 && !valid_ptr) return 0;
    if ((sp_valid_h != 0) != (valid_ptr != 0)) return 0;
    if (data_ptr && !sp_data_h) return 0;
    struct ArrowSchema *schema = (struct ArrowSchema *)(uintptr_t)schema_ptr;
    struct ArrowArray *array = (struct ArrowArray *)(uintptr_t)array_ptr;

    arrow_bytes fmt = { (const uint8_t *)"u", 1 };
    if (!arrow_init_schema(schema, fmt, name, (uint8_t)(sp_valid_h != 0 || null_count > 0))) return 0;

    arrow_array_priv *ap = (arrow_array_priv *)calloc(1, sizeof(*ap));
    if (!ap) {
        arrow_release_schema(schema);
        return 0;
    }
    ap->rel_fn = (arrow_sp_release_fn)(uintptr_t)rel_fn_ptr;
    if (sp_valid_h) ap->sp_handles[ap->n_handles++] = sp_valid_h;
    ap->sp_handles[ap->n_handles++] = sp_offs_h;
    if (sp_data_h)  ap->sp_handles[ap->n_handles++] = sp_data_h;
    ap->bufs[0] = (const void *)(uintptr_t)valid_ptr;
    ap->bufs[1] = (const void *)(uintptr_t)offs_ptr;
    ap->bufs[2] = (const void *)(uintptr_t)data_ptr;

    memset(array, 0, sizeof(*array));
    array->length = length;
    array->null_count = null_count;
    array->offset = 0;
    array->n_buffers = 3;
    array->buffers = ap->bufs;
    array->release = arrow_release_array;
    array->private_data = ap;
    arrow_live_inc();
    return 1;
}

void goose_arrow_release_schema(uint64_t schema_ptr) {
    if (!schema_ptr) return;
    struct ArrowSchema *s = (struct ArrowSchema *)(uintptr_t)schema_ptr;
    if (s->release) s->release(s);
}

void goose_arrow_release_array(uint64_t array_ptr) {
    if (!array_ptr) return;
    struct ArrowArray *a = (struct ArrowArray *)(uintptr_t)array_ptr;
    if (a->release) a->release(a);
}

int64_t goose_arrow_live_exports(void) {
    return arrow_live_get();
}
