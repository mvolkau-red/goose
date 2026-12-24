/* Phase 39B: Fork-owned vendored `cute_spirv.h` WGSL emitter bridge (`src/gpu_wgsl.c`).
   Compiled into `goose_shaderc` alongside upstream `src/shaderc.c` (which defines
   CKIT_IMPLEMENTATION and CUTE_SPIRV_IMPLEMENTATION), leaving upstream shader files untouched. */

#include "gpu_wgsl.h"
#include "gfx_blob.h"
#include "ckit.h"
#include "cute_spirv.h"

#include <stdlib.h>
#include <string.h>

static char *wgsl_strdup(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = (char *)malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}

static char *wgsl_format_error(const char *msg, const char *path) {
    const char *src = msg ? msg : "cute_spirv WGSL compilation failed";
    if (path && *path && strncmp(src, "shader:", 7) == 0) {
        size_t plen = strlen(path);
        size_t rlen = strlen(src + 6); /* includes ':' */
        char *out = (char *)malloc(plen + rlen + 1);
        if (out) {
            memcpy(out, path, plen);
            memcpy(out + plen, src + 6, rlen + 1);
            return out;
        }
    }
    return wgsl_strdup(src);
}

gs_shaderc_result gs_shaderc_compile_wgsl(const char *source, const char *path, int stage) {
    gs_shaderc_result res;
    memset(&res, 0, sizeof(res));
    if (!source) {
        res.error = wgsl_strdup("null shader source");
        return res;
    }
    CSPV_Stage cs = CSPV_STAGE_COMPUTE;
    if (stage == GS_GFX_STAGE_VERTEX) cs = CSPV_STAGE_VERTEX;
    else if (stage == GS_GFX_STAGE_FRAGMENT) cs = CSPV_STAGE_FRAGMENT;
    else if (stage != GS_GFX_STAGE_COMPUTE) {
        res.error = wgsl_strdup("unsupported shader stage for WGSL emission");
        return res;
    }

    CSPV_Options opts;
    memset(&opts, 0, sizeof(opts));
    opts.emit_wgsl = true;

    CSPV_Result r = cspv_compile_ex(source, cs, &opts);
    if (!r.success || !r.wgsl) {
        res.error = wgsl_format_error(r.error_message, path);
        cspv_free(&r);
        return res;
    }
    size_t n = strlen(r.wgsl);
    res.blob = (unsigned char *)malloc(n + 1);
    if (!res.blob) {
        res.error = wgsl_strdup("out of memory copying WGSL output");
        cspv_free(&r);
        return res;
    }
    memcpy(res.blob, r.wgsl, n + 1);
    res.size = n;
    cspv_free(&r);
    return res;
}
