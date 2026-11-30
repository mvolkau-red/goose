// The standard library's `comptime` module (docs/goose_spec.md, compile-time
// execution): what a program run by `#insert #run f(args);` hands back to the
// compiler. The text goes in as the declarations the directive stands for.
// Run any other way, the same program prints it to standard output, so a
// generator is an ordinary program until it is put behind a `#run`:
// `goose gen.goose > spec.goose` and `#insert #run gen();` give the same text.

// Appends text to what the directive splices in. Call it as often as you like;
// the pieces join in order, so a piece need not be a whole declaration.
extern fn emit(text: const u8[:]) = "gs_ct_emit";

// Appends the declarations the compiler has parsed before the directive, one row per
// line, its columns separated by tabs (docs/goose_spec.md 11.4): `struct name`, `field owner
// name type`, `enum name`, `variant enum name`, `type name target`, `global kind name type`,
// `fn name params returns flags`, `requires fn clause`, `ensures fn clause`, with types as
// `--dump` writes them. Appends nothing where no compiler runs the program. A run that
// asked for them runs again whenever a row changes.
extern fn decls(out: u8[>..]&) = "gs_ct_decls";

// Ends the run with an error at a place of the generator's own input (a line of the
// specification, say) instead of one in the generator: the compiler reports
// `file:line: error: msg` as the primary error, with the directive as a note. Where no
// compiler runs the program, it prints that line to standard error and exits with 1.
extern fn fail(msg: const u8[:], file: const u8[:], line: i64) = "gs_ct_fail";

// The same declarations as flat structs, one array per kind (docs/goose_spec.md 11.4), for
// a generator that would rather read fields than split rows. A string is a span of the pool
// that `decl_pool()` gives, which `decl_str` reads; an `owner` or `fn` field is the index of
// a row of `decl_fns()` (for params, returns and clauses) in file order. All of it is empty
// where no compiler runs the program, and asking for any of it makes the run depend on the
// declarations, as `decls` does.
struct DeclStr { off: i64, len: i64 }
struct DeclStruct { name: DeclStr }
// The field of a struct, or of an enum's variant (`owner` is `Enum.Variant`).
struct DeclField { owner: DeclStr, name: DeclStr, ty: DeclStr }
struct DeclEnum { name: DeclStr }
struct DeclVariant { owner: DeclStr, name: DeclStr }
struct DeclAlias { name: DeclStr, target: DeclStr }
// `kind`: 0 for `let`, 1 for `var`, 2 for `const`.
struct DeclGlobal { kind: i64, name: DeclStr, ty: DeclStr }
// `flags`: the DECL_* bits.
struct DeclFn { name: DeclStr, flags: i64 }
struct DeclParam { fn_: i64, name: DeclStr, ty: DeclStr, isvar: i64 }
struct DeclRet { fn_: i64, ty: DeclStr }
// `ensures`: 0 for a `requires` clause, 1 for an `ensures` clause.
struct DeclClause { fn_: i64, ensures: i64, text: DeclStr }

const DECL_EXTERN = 1;
const DECL_CHECKFREE = 2;
const DECL_INLINE = 4;
const DECL_RECURSIVE = 8;
const DECL_SIMD = 16;
const DECL_THREAD = 32;
const DECL_GENERIC = 64;

extern fn decl_image(which: i64, out: u8[>..]&) = "gs_ct_table";

fn decl_pool() -> u8[>..] {
    var raw: u8[>..] = [];
    decl_image(0, raw);
    let a, ok = from_bytes<u8[>..]>(raw);
    return a;
}
fn decl_str(pool: const u8[:], s: DeclStr) -> const u8[:] { return pool[s.off..s.off + s.len]; }

fn decl_structs() -> DeclStruct[>..] {
    var raw: u8[>..] = [];
    decl_image(1, raw);
    let a, ok = from_bytes<DeclStruct[>..]>(raw);
    return a;
}
fn decl_fields() -> DeclField[>..] {
    var raw: u8[>..] = [];
    decl_image(2, raw);
    let a, ok = from_bytes<DeclField[>..]>(raw);
    return a;
}
fn decl_enums() -> DeclEnum[>..] {
    var raw: u8[>..] = [];
    decl_image(3, raw);
    let a, ok = from_bytes<DeclEnum[>..]>(raw);
    return a;
}
fn decl_variants() -> DeclVariant[>..] {
    var raw: u8[>..] = [];
    decl_image(4, raw);
    let a, ok = from_bytes<DeclVariant[>..]>(raw);
    return a;
}
fn decl_aliases() -> DeclAlias[>..] {
    var raw: u8[>..] = [];
    decl_image(5, raw);
    let a, ok = from_bytes<DeclAlias[>..]>(raw);
    return a;
}
fn decl_globals() -> DeclGlobal[>..] {
    var raw: u8[>..] = [];
    decl_image(6, raw);
    let a, ok = from_bytes<DeclGlobal[>..]>(raw);
    return a;
}
fn decl_fns() -> DeclFn[>..] {
    var raw: u8[>..] = [];
    decl_image(7, raw);
    let a, ok = from_bytes<DeclFn[>..]>(raw);
    return a;
}
fn decl_params() -> DeclParam[>..] {
    var raw: u8[>..] = [];
    decl_image(8, raw);
    let a, ok = from_bytes<DeclParam[>..]>(raw);
    return a;
}
fn decl_rets() -> DeclRet[>..] {
    var raw: u8[>..] = [];
    decl_image(9, raw);
    let a, ok = from_bytes<DeclRet[>..]>(raw);
    return a;
}
fn decl_clauses() -> DeclClause[>..] {
    var raw: u8[>..] = [];
    decl_image(10, raw);
    let a, ok = from_bytes<DeclClause[>..]>(raw);
    return a;
}
