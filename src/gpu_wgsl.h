/* Phase 39B: Fork-owned vendored `cute_spirv.h` WGSL emitter bridge header (`src/gpu_wgsl.h`). */
#pragma once
#include "shaderc.h"

#ifdef __cplusplus
extern "C" {
#endif

gs_shaderc_result gs_shaderc_compile_wgsl(const char *source, const char *path, int stage);

#ifdef __cplusplus
}
#endif
