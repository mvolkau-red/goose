# Writes OUT, a header defining:
#   - GOOSE_VERSION: display version (GOOSE_VERSION cache var, fast `git rev-parse --short HEAD`
#     when FAST=ON to avoid 30-127s WSL2 9P `git describe` stalls, else `git describe`, else archive).
#   - GOOSE_COMPILER_SEM_HASH: deterministic 32-hex SHA-256 over `src/*.{h,cpp,c}` only, decoupling
#     all CAS keys from display-only `CompilerVersion()` (`<sha>-dirty`) so doc/test/commit churn
#     never causes false CAS invalidation.
if(NOT VERSION AND EXISTS "${SRC}/.git")
    if(FAST)
        execute_process(COMMAND git rev-parse --short HEAD
                        WORKING_DIRECTORY "${SRC}"
                        OUTPUT_VARIABLE VERSION OUTPUT_STRIP_TRAILING_WHITESPACE
                        RESULT_VARIABLE result ERROR_QUIET)
    else()
        execute_process(COMMAND git describe --tags --always --dirty
                        WORKING_DIRECTORY "${SRC}"
                        OUTPUT_VARIABLE VERSION OUTPUT_STRIP_TRAILING_WHITESPACE
                        RESULT_VARIABLE result ERROR_QUIET)
    endif()
    if(NOT result EQUAL 0 OR NOT VERSION)
        set(VERSION "")
    endif()
endif()
if(NOT VERSION AND EXISTS "${SRC}/cmake/archive-version.txt")
    file(READ "${SRC}/cmake/archive-version.txt" archived)
    string(STRIP "${archived}" archived)
    if(archived AND NOT archived MATCHES "^\\$Format:")
        set(VERSION "${archived}")
    endif()
endif()
if(NOT VERSION)
    set(VERSION "unknown")
endif()

# Compute semantic compiler hash strictly over `src/*.{h,cpp,c}` (sorted relative paths + file SHA-256).
file(GLOB_RECURSE sem_files LIST_DIRECTORIES false
     "${SRC}/src/*.h" "${SRC}/src/*.cpp" "${SRC}/src/*.c")
list(SORT sem_files)
set(sem_acc "")
foreach(sf IN LISTS sem_files)
    file(RELATIVE_PATH rel "${SRC}" "${sf}")
    file(SHA256 "${sf}" fhash)
    string(APPEND sem_acc "${rel}:${fhash}\n")
endforeach()
string(SHA256 sem_full "${sem_acc}")
string(SUBSTRING "${sem_full}" 0 32 SEM_HASH)

set(text "#define GOOSE_VERSION \"${VERSION}\"\n#define GOOSE_COMPILER_SEM_HASH \"${SEM_HASH}\"\n")
set(old "")
if(EXISTS "${OUT}")
    file(READ "${OUT}" old)
endif()
if(NOT old STREQUAL text)
    file(WRITE "${OUT}" "${text}")
endif()
