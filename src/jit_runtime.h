#pragma once

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

/* What a hosted run reports to the compiler while it is set (goose_jit_hooks):
   the text `comptime.emit` gives, a file `os.read_file` opens (which the compiler may refuse), the declarations
   `comptime.decls` asks for, and the message of an abort or failed check, which then is
   not printed. */
typedef struct {
    void (*emit)(const uint8_t *text, int64_t len);
    int (*readfile)(const uint8_t *path, int64_t len);   /* 0 refuses the read */
    void (*fail)(const void *msg, int64_t len, const char *file, int line);
    const char *(*decls)(int64_t *len);   /* comptime.decls: the table, once per run */
    void (*failat)(const void *msg, int64_t mlen, const void *file, int64_t flen, int64_t line);
    int (*expired)(void);                 /* a loop asks now and then: over the time limit? */
    const char *(*table)(int64_t which, int64_t *len);   /* comptime.decl_*: a flat table of the declarations */
    void (*progress)(const uint8_t *label, int64_t len, int64_t done, int64_t total);
} GooseJitHooks;
void goose_jit_hooks(const GooseJitHooks *hooks);

typedef struct {
    const char *name;
    const void *address;
} GooseJitSymbol;

const GooseJitSymbol *goose_jit_symbols(void);
/* `walk` is TinyCC's _tcc_backtrace under goose run -g, which an
   abort then prints the Goose frames with; NULL otherwise. Sets
   `*workers_alive` non-zero if detached workers remain active on return
   so the caller does not unmap JIT code out from under them. */
int goose_jit_run(int (*entry)(int, char **), void (*cleanup)(void),
                  int argc, char **argv, const char *resource_dir, void *walk,
                  int *workers_alive);

#ifdef __cplusplus
}
#endif
