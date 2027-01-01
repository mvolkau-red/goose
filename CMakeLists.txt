cmake_minimum_required(VERSION 3.27)
project(goose C CXX)

include(GNUInstallDirs)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# One C runtime for the compiler, TinyCC, SDL and the gfx library, and the
# one `cl game.c` links by default, so a program can link the same archives.
# The non-debug variant even in Debug builds: a /MTd archive does not link
# cleanly into a plain /MT program.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")

option(GOOSE_UNITY_BUILD "Compile the compiler as a single translation unit" OFF)

set(goose_core_tu_sources
    src/tu_ast.cpp
    src/tu_parser.cpp
    src/tu_tc_types.cpp
    src/tu_tc_exprs.cpp
    src/tu_tc_flow.cpp
    src/tu_tc_calls.cpp
    src/tu_tc_builtins.cpp
    src/tu_optimize.cpp
    src/tu_bce.cpp
    src/tu_z3.cpp
    src/tu_cg_values.cpp
    src/tu_cg_stmts.cpp
    src/tu_cg_nodes.cpp
    src/tu_cg_emit.cpp
    src/tu_comptime.cpp
)

set(goose_headers
    src/process.h
    src/progress.h
    src/buildfile.h
    src/toolchain.h
    src/build.h
    src/packages.h
    src/json.h
    src/native.h
    src/lsp_rpc.h
    src/lsp_analysis.h
    src/lsp_workspace.h
    src/lsp_features.h
    src/lsp_editing.h
    src/lsp_hover_builtin.h
    src/lsp.h
    src/format.h
    src/builtin.h
    src/includes.h
    src/tu_common.h
    src/ast_ops.h
    src/passes.h
    src/utils.h
    src/blake3.h
    src/cas.h
    src/diagnostics.h
    src/ast_hash.h
    src/small_vector.h
    src/flat_map.h
    src/lexer.h
    src/stdlib_cache.h
    src/runtime_filter.h
    src/ast.h
    src/dump.h
    src/clone.h
    src/parser.h
    src/resolve.h
    src/expansion_bind.h
    src/typecheck_expansion.h
    src/builtins.h
    src/typecheck.h
    src/typecheck_templates.h
    src/type_queries.h
    src/typecheck_types.h
    src/typecheck_exprs.h
    src/typecheck_flow.h
    src/typecheck_fill.h
    src/typecheck_linear.h
    src/typecheck_coro.h
    src/typecheck_calls.h
    src/typecheck_builtins.h
    src/typecheck_nodes.h
    src/optimize.h
    src/optimize_basecase.h
    src/optimize_tre.h
    src/optimize_loops.h
    src/optimize_reassoc.h
    src/bce.h
    src/loopdep.h
    src/claims.h
    src/claims_since.h
    src/codegen_deadloops.h
    src/par.h
    src/audit.h
    src/comptime_iface.h
    src/comptime.h
    src/unslop.h
    src/unslop_structural.h
    src/query.h
    src/purity.h
    src/propgen.h
    src/z3prove.h
    src/codegen.h
    src/codegen_types.h
    src/codegen_frames.h
    src/codegen_values.h
    src/codegen_construct.h
    src/codegen_stmts.h
    src/codegen_calls.h
    src/codegen_builtins.h
    src/codegen_soa.h
    src/codegen_render.h
    src/codegen_emit.h
    src/codegen_stacks.h
    src/codegen_merge.h
    src/codegen_coro.h
    src/codegen_spmd.h
    src/codegen_nodes.h
    src/codegen_debugmap.h
    src/runtime_inline.h
    src/jit.h
    src/runtime/runtime.h
    src/runtime/runtime_impl.h
    src/runtime/runtime_threads.h
    src/runtime/runtime_ext.h
    src/runtime/runtime_os.h
    src/runtime/runtime_lanes.h
    src/runtime/goose.h
    src/gfx.h
)

set(goose_support_sources
    src/runtime_inline.cpp
    src/tu_runtime_lanes.cpp
    src/process.cpp
    src/version.cpp
    src/progress.cpp
)

add_executable(goose
    src/main.cpp
    ${goose_headers}
)

if(GOOSE_UNITY_BUILD)
    target_sources(goose PRIVATE ${goose_support_sources} src/jit_runtime.c src/jit_runtime.h)
    target_compile_definitions(goose PRIVATE GOOSE_UNITY=1)
else()
    target_sources(goose PRIVATE src/tu_lsp.cpp src/jit_runtime.h)
endif()

# Keep argv, CRT file access, filesystem paths and Win32's narrow APIs in
# the same encoding as Goose strings. Windows 10 1903+ applies this before
# the C runtime constructs argv; setlocale() in main would be too late.
if(MSVC)
    target_sources(goose PRIVATE src/goose.manifest)
elseif(WIN32)
    enable_language(RC)
    target_sources(goose PRIVATE src/goose.rc)
    set_property(SOURCE src/goose.rc APPEND PROPERTY OBJECT_DEPENDS
                 "${CMAKE_CURRENT_SOURCE_DIR}/src/goose.manifest")
endif()

# The compiler's version (src/version.cpp): GOOSE_VERSION where given, as a
# release gives its tag, else `git describe` of this tree at each build.
set(GOOSE_VERSION "" CACHE STRING "The compiler's version; empty for git describe")
option(GOOSE_VERSION_FAST "Use fast git rev-parse --short HEAD instead of git describe (avoids WSL2 9P stalls)" OFF)
set(goose_version_h "${CMAKE_CURRENT_BINARY_DIR}/version/goose_version.h")
add_custom_target(goose_version
    COMMAND "${CMAKE_COMMAND}" "-DSRC=${CMAKE_CURRENT_SOURCE_DIR}" "-DOUT=${goose_version_h}"
            "-DVERSION=${GOOSE_VERSION}" "-DFAST=${GOOSE_VERSION_FAST}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/version.cmake"
    BYPRODUCTS "${goose_version_h}")
add_dependencies(goose goose_version)
target_include_directories(goose PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/version")

# The compile runs on a thread of its own, with a larger stack (main.cpp).
find_package(Threads REQUIRED)
target_link_libraries(goose PRIVATE Threads::Threads)
# The library the process runner (process.cpp) is built on.
target_include_directories(goose PRIVATE third_party/subprocess)

# A program run in-process runs on the main thread (main.cpp), whose stack the
# executable sets: 64 MB reserved, as for the compile thread, where Windows
# would give it 1 MB and macOS 8 MB. Only what a program's depth reaches is
# committed. On Windows this is also the reserve of every thread started
# without a size of its own (SDL's, a GPU driver's). Linux has no link
# option for the main thread's stack. The soft RLIMIT_STACK, commonly 8 MB,
# is raised to this same 64 MB at process start, in goose's main and in a
# built program's, before the runtime records the stack bounds. A limit
# already higher is left as it is, and the hard limit is not crossed.
set(goose_main_stack 67108864)
if(MSVC)
    target_link_options(goose PRIVATE "/STACK:${goose_main_stack}")
elseif(MINGW)
    # Statically link the runtime to avoid shipping libgcc, libstdc++, and libwinpthread DLLs.
    target_link_options(goose PRIVATE "LINKER:--stack,${goose_main_stack}" -static -static-libgcc -static-libstdc++)
elseif(APPLE)
    math(EXPR goose_main_stack_hex "${goose_main_stack}" OUTPUT_FORMAT HEXADECIMAL)
    target_link_options(goose PRIVATE "LINKER:-stack_size,${goose_main_stack_hex}")
endif()

# The shader compiler behind embed_shader: third-party C (third_party/
# cute_spirv), always built, so a gfx program typechecks and emits the same C
# with or without SDL.
add_library(goose_shaderc STATIC src/shaderc.c src/gpu_wgsl.c src/shaderc.h src/gfx_blob.h)
target_include_directories(goose_shaderc PRIVATE third_party/cute_spirv)
if(MSVC)
    # ckit.h uses typeof and C11 atomics, which MSVC has only in its latest C
    # mode. /W0 as for TinyCC: third-party warnings are not ours to act on.
    target_compile_options(goose_shaderc PRIVATE /W0 /std:clatest /experimental:c11atomics)
else()
    set_target_properties(goose_shaderc PROPERTIES C_STANDARD 11 C_EXTENSIONS ON)
    target_compile_options(goose_shaderc PRIVATE -w)
endif()
target_link_libraries(goose PRIVATE goose_shaderc)

# The in-process C backend: TinyCC, vendored under third_party/tinycc and
# built into every compiler (cmake/libtcc.cmake).
include(cmake/libtcc.cmake)
target_link_libraries(goose PRIVATE libtcc)
add_dependencies(goose tcc_runtime)

# Z3, optional: proves requires/ensures at compile time (src/z3prove.h,
# docs/design/contracts_smt_comptime.md). Without it every contract stays a run-time check.
set(GOOSE_Z3_DIR "" CACHE PATH "A Z3 release (include/z3.h, bin/ or lib/ libz3); empty for none")
if(GOOSE_Z3_DIR)
    find_path(GOOSE_Z3_INCLUDE z3.h PATHS "${GOOSE_Z3_DIR}/include" NO_DEFAULT_PATH REQUIRED)
    find_library(GOOSE_Z3_LIB z3 PATHS "${GOOSE_Z3_DIR}/bin" "${GOOSE_Z3_DIR}/lib"
                 "${GOOSE_Z3_DIR}/lib/${CMAKE_LIBRARY_ARCHITECTURE}" NO_DEFAULT_PATH REQUIRED)
    target_include_directories(goose PRIVATE "${GOOSE_Z3_INCLUDE}")
    target_link_libraries(goose PRIVATE "${GOOSE_Z3_LIB}")
    target_compile_definitions(goose PRIVATE GOOSE_Z3=1)
    if(MSVC)
        # CP-174 (GI-09): delay-load libz3.dll on MSVC/clang-cl so missing DLL prints diagnostic instead of OS loader abort.
        target_link_libraries(goose PRIVATE delayimp)
        target_link_options(goose PRIVATE "/DELAYLOAD:libz3.dll")
    endif()
endif()

# `value` as a C string literal in `out`. Paths reach the compiler as such
# literals in generated headers rather than as -D definitions, which CMake
# drops when they hold a '#' (a checkout under ~/#projects, say).
function(goose_c_string out value)
    string(REPLACE "\\" "\\\\" value "${value}")
    string(REPLACE "\"" "\\\"" value "${value}")
    set(${out} "\"${value}\"" PARENT_SCOPE)
endfunction()

# A packager sets this to where it installs tcclib/, so the binary names no
# build directory. A tcclib/ beside the compiler still wins (src/jit.h).
set(GOOSE_TCC_LIB_PATH "${TCC_STAGE}" CACHE PATH "TinyCC's runtime directory")
# Likewise where it installs stdlib/. The compiler looks there after the
# directories around its executable (StdlibDirs in src/main.cpp); empty, it
# names no such directory.
set(GOOSE_STDLIB_PATH "${CMAKE_CURRENT_SOURCE_DIR}/stdlib" CACHE PATH "The standard library's directory")
goose_c_string(goose_tcc_lib_path "${GOOSE_TCC_LIB_PATH}")
goose_c_string(goose_stdlib_path "${GOOSE_STDLIB_PATH}")
# Installed paths are relative to the executable, so --prefix and a
# relocated install tree work without changing the build-tree defaults.
set(goose_install_tcc "${CMAKE_INSTALL_LIBDIR}/goose/tcclib")
set(goose_install_stdlib "${CMAKE_INSTALL_DATADIR}/goose/stdlib")
file(RELATIVE_PATH goose_tcc_rel "${CMAKE_INSTALL_FULL_BINDIR}"
     "${CMAKE_INSTALL_FULL_LIBDIR}/goose/tcclib")
file(RELATIVE_PATH goose_stdlib_rel "${CMAKE_INSTALL_FULL_BINDIR}"
     "${CMAKE_INSTALL_FULL_DATADIR}/goose/stdlib")
goose_c_string(goose_install_tcc_path "${goose_tcc_rel}")
goose_c_string(goose_install_stdlib_path "${goose_stdlib_rel}")
install(TARGETS goose RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
install(DIRECTORY "${TCC_STAGE}/" DESTINATION "${goose_install_tcc}")
install(DIRECTORY stdlib/ DESTINATION "${goose_install_stdlib}")
file(CONFIGURE OUTPUT "${CMAKE_BINARY_DIR}/generated/build_paths.h" CONTENT
     "// Generated by CMakeLists.txt: the paths this compiler was configured with.\n#pragma once\n\n#define GOOSE_TCC_LIB_PATH @goose_tcc_lib_path@\n#define GOOSE_STDLIB_PATH @goose_stdlib_path@\n#define GOOSE_INSTALL_TCC_LIB_PATH @goose_install_tcc_path@\n#define GOOSE_INSTALL_STDLIB_PATH @goose_install_stdlib_path@\n"
     @ONLY)
target_include_directories(goose PRIVATE "${CMAKE_BINARY_DIR}/generated")

# C headers included explicitly by a program see the same small host interface
# as generated C. These paths precede TinyCC's own compiler headers.
foreach(header stdint.h string.h stdlib.h math.h)
    configure_file(src/runtime/jit_c.h "${TCC_STAGE}/goose/include/${header}" COPYONLY)
endforeach()

# Register the functions declared by the separate-runtime interface. Reading
# the headers at configure time keeps this table in step with that interface.
set(jit_symbols "")
foreach(header runtime.h runtime_ext.h)
    set(path "${CMAKE_CURRENT_SOURCE_DIR}/src/runtime/${header}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${path}")
    file(STRINGS "${path}" declarations REGEX "^GS_API ")
    foreach(declaration IN LISTS declarations)
        if(declaration MATCHES "(gs_[A-Za-z0-9_]+)\\(")
            string(APPEND jit_symbols "GS_JIT_SYMBOL(${CMAKE_MATCH_1})\n")
        endif()
    endforeach()
endforeach()
file(CONFIGURE OUTPUT "${CMAKE_BINARY_DIR}/jit_symbols.inc" CONTENT "${jit_symbols}" @ONLY)
# goose run -g walks an abort's stack from inside this file's runtime
# out to the program's frames by frame pointer (gs_jit_trace). MSVC's
# frames are unwound with their unwind data instead.
if(NOT MSVC)
    set_source_files_properties(src/jit_runtime.c PROPERTIES
        COMPILE_OPTIONS "-fno-omit-frame-pointer;-Wno-unused-function")
endif()
target_include_directories(goose PRIVATE "${CMAKE_BINARY_DIR}")
set_property(TARGET goose PROPERTY C_STANDARD 11)

# The blessed packages GOOSE_BUILTIN_LIBS names (src/blessed.txt; `all`, or
# a list of their names), compiled into the compiler (cmake/package.cmake),
# so that their programs run with nothing else installed. Empty by default:
# the compiler builds alone, and a program importing one of them has it
# fetched and built into GOOSE_HOME on first use.
set(GOOSE_BUILTIN_LIBS "" CACHE STRING
    "Blessed packages to compile into the compiler: all, or a list of their names")
include(cmake/package.cmake)
goose_builtin_packages("${GOOSE_BUILTIN_LIBS}")
if(MSVC AND TARGET goose_gfx)
    # The system DLLs static SDL brings into goose with the gfx package:
    # delay-loaded, so that a compiler run which never opens a window does
    # not load them.
    foreach(dll IN ITEMS user32 gdi32 winmm imm32 ole32 oleaut32 version setupapi shell32)
        target_link_options(goose PRIVATE "/DELAYLOAD:${dll}.dll")
    endforeach()
    target_link_libraries(goose PRIVATE delayimp)
endif()

if(MSVC)
    # /bigobj: the compiler is one translation unit of header-inline
    # functions, past the object format's default COMDAT section limit.
    target_compile_options(goose PRIVATE /W4 /permissive- /utf-8 /EHsc /bigobj)
    target_compile_definitions(goose PRIVATE _CRT_SECURE_NO_WARNINGS)
else()
    # -Wmissing-field-initializers (in -Wextra) fires on every aggregate
    # initialised with a prefix of its fields, which is deliberate throughout:
    # the rest are value-initialised.
    target_compile_options(goose PRIVATE -Wall -Wextra -Wno-missing-field-initializers)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND NOT CMAKE_DISABLE_PRECOMPILE_HEADERS AND NOT MINGW)
        target_compile_options(goose PRIVATE "$<$<COMPILE_LANGUAGE:CXX>:SHELL:-Xclang -fno-pch-timestamp>")
    endif()
endif()

# Opt-in release PGO + LTO (OFF by default for fast local dev; inherited by goose_core/goose_support/PCH).
set(GOOSE_PGO "OFF" CACHE STRING "Compiler PGO mode: OFF, GEN, or USE")
set(GOOSE_PGO_DIR "${CMAKE_CURRENT_BINARY_DIR}/pgo" CACHE PATH "PGO profile directory or merged .profdata file")
set(GOOSE_LTO "OFF" CACHE STRING "Compiler LTO mode: OFF, ON, thin, or full")
string(TOUPPER "${GOOSE_PGO}" _goose_pgo)
string(TOLOWER "${GOOSE_LTO}" _goose_lto)
if(NOT _goose_pgo MATCHES "^(OFF|GEN|USE)$")
    message(FATAL_ERROR "GOOSE_PGO must be OFF, GEN, or USE (got '${GOOSE_PGO}')")
endif()
if(NOT _goose_lto MATCHES "^(off|on|thin|full)$")
    message(FATAL_ERROR "GOOSE_LTO must be OFF, ON, thin, or full (got '${GOOSE_LTO}')")
endif()
if(NOT _goose_pgo STREQUAL "OFF")
    if(MINGW AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "GOOSE_PGO is unsupported on MinGW-Clang (missing libclang_rt.profile)")
    endif()
    if(MSVC AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        if(_goose_pgo STREQUAL "GEN")
            target_compile_options(goose PRIVATE /GL)
            target_link_options(goose PRIVATE /LTCG "/GENPROFILE:PGD=${GOOSE_PGO_DIR}/goose.pgd")
        else()
            target_compile_options(goose PRIVATE /GL)
            target_link_options(goose PRIVATE /LTCG "/USEPROFILE:PGD=${GOOSE_PGO_DIR}/goose.pgd")
        endif()
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        if(_goose_pgo STREQUAL "GEN")
            target_compile_options(goose PRIVATE "-fprofile-generate=${GOOSE_PGO_DIR}")
            target_link_options(goose PRIVATE "-fprofile-generate=${GOOSE_PGO_DIR}")
        else()
            target_compile_options(goose PRIVATE "-fprofile-use=${GOOSE_PGO_DIR}" -Wno-profile-instr-unprofiled -Wno-profile-instr-out-of-date)
            target_link_options(goose PRIVATE "-fprofile-use=${GOOSE_PGO_DIR}")
        endif()
    else()
        if(_goose_pgo STREQUAL "GEN")
            target_compile_options(goose PRIVATE "-fprofile-generate=${GOOSE_PGO_DIR}" -fprofile-update=atomic "-fprofile-prefix-path=${CMAKE_BINARY_DIR}")
            target_link_options(goose PRIVATE "-fprofile-generate=${GOOSE_PGO_DIR}")
        else()
            target_compile_options(goose PRIVATE "-fprofile-use=${GOOSE_PGO_DIR}" -fprofile-correction -Wno-missing-profile "-fprofile-prefix-path=${CMAKE_BINARY_DIR}")
            target_link_options(goose PRIVATE "-fprofile-use=${GOOSE_PGO_DIR}")
        endif()
    endif()
endif()
if(NOT _goose_lto STREQUAL "off")
    if(MSVC AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_compile_options(goose PRIVATE /GL)
        target_link_options(goose PRIVATE /LTCG)
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        if(_goose_lto STREQUAL "full")
            target_compile_options(goose PRIVATE -flto=full)
            target_link_options(goose PRIVATE -flto=full)
        else()
            target_compile_options(goose PRIVATE -flto=thin)
            target_link_options(goose PRIVATE -flto=thin)
        endif()
    else()
        target_compile_options(goose PRIVATE -flto=auto)
        target_link_options(goose PRIVATE -flto=auto)
    endif()
endif()

if(NOT GOOSE_UNITY_BUILD)
    # Compile the 14 shared compiler TUs, the PCH, and the 5 non-PCH support files once,
    # reusing them across `goose` and `goose_lsp_test` instead of compiling twice.
    add_library(goose_core OBJECT ${goose_core_tu_sources})
    add_library(goose_support OBJECT ${goose_support_sources} src/jit_runtime.c)
    set_property(TARGET goose_support PROPERTY C_STANDARD 11)
    add_dependencies(goose_support goose_version tcc_runtime)
    foreach(tgt goose_core goose_support)
        foreach(prop INCLUDE_DIRECTORIES COMPILE_DEFINITIONS COMPILE_OPTIONS)
            set_property(TARGET ${tgt} PROPERTY ${prop} "$<TARGET_PROPERTY:goose,${prop}>")
        endforeach()
    endforeach()
    target_precompile_headers(goose_core PRIVATE $<$<COMPILE_LANGUAGE:CXX>:${CMAKE_CURRENT_SOURCE_DIR}/src/includes.h>)
    target_precompile_headers(goose REUSE_FROM goose_core)
    target_sources(goose PRIVATE $<TARGET_OBJECTS:goose_core> $<TARGET_OBJECTS:goose_support>)
endif()

option(GOOSE_BUILD_LSP_TESTS "Build deterministic language server tests" OFF)
if(GOOSE_BUILD_LSP_TESTS)
    if(GOOSE_UNITY_BUILD)
        get_target_property(goose_lsp_sources goose SOURCES)
        list(REMOVE_ITEM goose_lsp_sources src/main.cpp)
        add_executable(goose_lsp_test test/lsp_server.cpp ${goose_lsp_sources})
    else()
        add_executable(goose_lsp_test
            test/lsp_server.cpp
            $<TARGET_OBJECTS:goose_support>
            $<TARGET_OBJECTS:goose_core>
        )
        target_precompile_headers(goose_lsp_test REUSE_FROM goose_core)
    endif()
    foreach(prop INCLUDE_DIRECTORIES COMPILE_DEFINITIONS COMPILE_OPTIONS LINK_OPTIONS LINK_LIBRARIES)
        set_property(TARGET goose_lsp_test PROPERTY ${prop} "$<TARGET_PROPERTY:goose,${prop}>")
    endforeach()
    set_property(TARGET goose_lsp_test PROPERTY C_STANDARD 11)
    add_dependencies(goose_lsp_test tcc_runtime goose_version)
    enable_testing()
    add_test(NAME lsp_call_hierarchy COMMAND goose_lsp_test
        "${CMAKE_CURRENT_SOURCE_DIR}/stdlib" "${CMAKE_CURRENT_BINARY_DIR}/lsp_calls.goose")
endif()
