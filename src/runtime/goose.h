/* goose.h -- for C compiled on its own, a package's or a program's sidecar
   C (docs/packages.md): the Goose values an extern fn hands it that C
   cannot spell from the layouts alone (spec §7.10, C.2). A `T[>..]&`
   parameter arrives as a gs_rref, the resizable's header and its data
   stack. C may write its elements and append whole ones at the stack's
   top, moving the top and the header's count together, as gs_bld_append
   does for the bytes of a `u8[>..]&`; nothing else of it is C's to touch.

   The compiler writes this header beside every native part it builds and
   puts it on that part's include path, `#include "goose.h"`, and builds
   the part again whenever the header changes. The generated program
   defines all of it itself (runtime.h, runtime_ext.h), and GOOSE_H with
   it, so an --include header may include this one too. */

#ifndef GOOSE_H
#define GOOSE_H

#include <stdint.h>
#include <string.h>

#ifndef GS_GROW_CHECK
#if defined(__wasm__) || defined(__wasi__) || defined(GS_HOSTED_LIB)
#define GS_GROW_CHECK 1
#else
#define GS_GROW_CHECK 0
#endif
#endif

typedef struct gs_stack {
    uint8_t *top;
#if GS_GROW_CHECK
    uint8_t *lim;
#endif
} gs_stack;

#if GS_GROW_CHECK
extern void gs_grow_or_overflow(gs_stack *stk, const uint8_t *top, uint64_t need);
#endif

#pragma pack(push, 1)
typedef struct { uint8_t *base; int64_t len; } gs_rhdr;
typedef struct { gs_rhdr *hdr; gs_stack *stk; } gs_rref;
#pragma pack(pop)

/* Appends n bytes to the u8[>..] a builder reference points at: the
   resizable's elements top its stack, so the bytes go at the stack top and
   the header's count grows. */
static inline void gs_bld_append(gs_rref b, const void *p, int64_t n) {
    if (n <= 0) return;
#if GS_GROW_CHECK
    {
        uintptr_t gs_t_ = (uintptr_t)b.stk->top;
        uintptr_t gs_l_ = (uintptr_t)b.stk->lim;
        if (gs_t_ > gs_l_ || (uint64_t)n > (uint64_t)(gs_l_ - gs_t_))
            gs_grow_or_overflow(b.stk, b.stk->top, (uint64_t)n);
    }
#endif
    memcpy(b.stk->top, p, (size_t)n);
    b.stk->top += n;
    b.hdr->len += n;
}

#endif
