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
// Declaration/field `@note` metadata (`owner` is `qname` or `Struct.field`).
struct DeclNote { owner: DeclStr, name: DeclStr, args: DeclStr }

// Deterministic unique identifier generator per compile-time run (`__gs_<prefix>_<n>`).
var gs_gensym_counter: i64 = 0;
fn gensym(prefix: const u8[:]) -> u8[>..] {
    let n = gs_gensym_counter;
    gs_gensym_counter += 1;
    var out: u8[>..] = [];
    format(out, "__gs_", prefix, "_", n);
    return out;
}

const DECL_EXTERN = 1;
const DECL_CHECKFREE = 2;
const DECL_INLINE = 4;
const DECL_RECURSIVE = 8;
const DECL_SIMD = 16;
const DECL_THREAD = 32;
const DECL_GENERIC = 64;
const DECL_PURE = 128;

extern fn decl_image(which: i64, out: u8[>..]&) = "gs_ct_table";

// The rows of table `which`, which the compiler gives as an image (a varint byte count, then the elements).
fn decl_rows<T>(which: i64) -> T[>..] {
    var raw: u8[>..] = [];
    decl_image(which, raw);
    let a, ok = from_bytes<T[>..]>(raw);
    assert(ok);
    return a;
}

fn decl_pool() -> u8[>..] { return decl_rows<u8>(0); }
fn decl_str(pool: const u8[:], s: DeclStr) -> const u8[:] { return pool[s.off..s.off + s.len]; }

fn decl_structs() -> DeclStruct[>..] { return decl_rows<DeclStruct>(1); }
fn decl_fields() -> DeclField[>..] { return decl_rows<DeclField>(2); }
fn decl_enums() -> DeclEnum[>..] { return decl_rows<DeclEnum>(3); }
fn decl_variants() -> DeclVariant[>..] { return decl_rows<DeclVariant>(4); }
fn decl_aliases() -> DeclAlias[>..] { return decl_rows<DeclAlias>(5); }
fn decl_globals() -> DeclGlobal[>..] { return decl_rows<DeclGlobal>(6); }
fn decl_fns() -> DeclFn[>..] { return decl_rows<DeclFn>(7); }
fn decl_params() -> DeclParam[>..] { return decl_rows<DeclParam>(8); }
fn decl_rets() -> DeclRet[>..] { return decl_rows<DeclRet>(9); }
fn decl_clauses() -> DeclClause[>..] { return decl_rows<DeclClause>(10); }
fn decl_notes() -> DeclNote[>..] { return decl_rows<DeclNote>(11); }

// Stage 1 lazy post-Purity flat SoA reflection tables (available in `#check #run`).
struct CallEdgeRow { caller: i64, callee: i64, file: DeclStr, line: i64, discarded: i64 }
struct EffectRow { fn_: i64, kind: i64, detail: DeclStr, file: DeclStr, line: i64 }
struct FnLocRow { fn_: i64, file: DeclStr, line: i64, flags: i64 }
struct BodyNodeRow { fn_: i64, kind: i64, target: DeclStr, line: i64 }

const EFFECT_PURE = 0;
const EFFECT_IMPURE = 1;
const EFFECT_EXTERN = 2;
const EFFECT_TRUSTED = 3;
const EFFECT_THREAD = 4;

const FN_LOC_TRUSTED = 1;
const FN_LOC_STDLIB = 2;
const FN_LOC_EXPORT = 4;
const FN_LOC_EXTERN = 8;

const BODY_CALL = 1;
const BODY_LOOP = 2;
const BODY_RETURN = 3;
const BODY_IF = 4;
const BODY_MATCH = 5;

fn decl_call_edges() -> CallEdgeRow[>..] { return decl_rows<CallEdgeRow>(12); }
fn decl_effects() -> EffectRow[>..] { return decl_rows<EffectRow>(13); }
fn decl_fn_locs() -> FnLocRow[>..] { return decl_rows<FnLocRow>(14); }
fn decl_body_nodes() -> BodyNodeRow[>..] { return decl_rows<BodyNodeRow>(15); }

// Stage 1 resolved type & field byte layouts (exact `#pragma pack(1)` + `pad` ABI).
// `is_soa` is a bitmask: bit 0 (`LAYOUT_SOA`) = `soa struct`, bit 1 (`LAYOUT_CORO`) = coroutine frame.
const LAYOUT_SOA:  i64 = 1;
const LAYOUT_CORO: i64 = 2;
struct DeclLayoutRow { owner: DeclStr, size: i64, align: i64, is_soa: i64 }
struct FieldLayoutRow { owner: DeclStr, name: DeclStr, byte_offset: i64, size: i64, align: i64 }

fn decl_layouts() -> DeclLayoutRow[>..] { return decl_rows<DeclLayoutRow>(16); }
fn decl_field_layouts() -> FieldLayoutRow[>..] { return decl_rows<FieldLayoutRow>(17); }

// Escapes tabs, newlines, CRs and backslashes for single-line directive transport.
fn ct_escape_field(s: const u8[:], out: u8[>..]&) {
    for c in s {
        if c == '\\' { out.append("\\\\"); }
        else if c == '\n' { out.append("\\n"); }
        else if c == '\t' { out.append("\\t"); }
        else if c == '\r' { out.append("\\r"); }
        else { out.push(c); }
    }
}

// Escapes a byte slice as the interior of a Goose double-quoted string literal.
fn ct_escape_quoted(s: const u8[:], out: u8[>..]&) {
    for i in 0..s.len {
        let c = s[i];
        if c == '"' { out.append("\\\""); }
        else if c == '\\' { out.append("\\\\"); }
        else if c == '\n' { out.append("\\n"); }
        else if c == '\r' { out.append("\\r"); }
        else if c == '\t' { out.append("\\t"); }
        else if c == 0 { out.append("\\0"); }
        else if c == '$' && i + 1 < s.len && s[i + 1] == '{' { out.append("$$"); }
        else { out.push(c); }
    }
}

fn emit_diag_cmd(kind: const u8[:], file: const u8[:], line: i64, msg: const u8[:]) {
    var b: u8[>..] = [];
    format(b, kind, "\t", file, "\t", line, "\t");
    ct_escape_field(msg, b);
    b.push('\n');
    emit(b);
}

fn emit_fn_cmd(kind: const u8[:], fn_qname: const u8[:], payload: const u8[:]) {
    var b: u8[>..] = [];
    format(b, kind, "\t", fn_qname, "\t");
    ct_escape_field(payload, b);
    b.push('\n');
    emit(b);
}

fn emit_edit_cmd(kind: const u8[:], file: const u8[:], start: i64, end: i64, replacement: const u8[:]) {
    var b: u8[>..] = [];
    format(b, kind, "\t", file, "\t", start, "\t", end, "\t");
    ct_escape_field(replacement, b);
    b.push('\n');
    emit(b);
}

// Stage 2 `#check #run` structured diagnostic & contract injection emitters.
fn check_error(file: const u8[:], line: i64, msg: const u8[:]) { emit_diag_cmd("ERROR", file, line, msg); }
fn check_warn(file: const u8[:], line: i64, msg: const u8[:]) { emit_diag_cmd("WARN", file, line, msg); }
fn check_note(file: const u8[:], line: i64, msg: const u8[:]) { emit_diag_cmd("NOTE", file, line, msg); }
fn ct_add_requires(fn_qname: const u8[:], expr: const u8[:]) { emit_fn_cmd("REQUIRES", fn_qname, expr); }
fn ct_add_ensures(fn_qname: const u8[:], expr: const u8[:]) { emit_fn_cmd("ENSURES", fn_qname, expr); }

// Stage 3 bounded pre-Optimizer instrumentation emitters (max 1 re-check before Optimizer).
fn ct_insert_before(fn_qname: const u8[:], stmt_code: const u8[:]) { emit_fn_cmd("INSERT_BEFORE", fn_qname, stmt_code); }

fn ct_wrap_fn(fn_qname: const u8[:], before_stmt: const u8[:], after_stmt: const u8[:]) {
    var b: u8[>..] = [];
    format(b, "WRAP_FN\t", fn_qname, "\t");
    ct_escape_field(before_stmt, b);
    b.push('\t');
    ct_escape_field(after_stmt, b);
    b.push('\n');
    emit(b);
}

fn ct_register_mutant(fn_qname: const u8[:], mutant_id: const u8[:], guard_expr: const u8[:], mutant_stmt: const u8[:]) {
    var b: u8[>..] = [];
    format(b, "REGISTER_MUTANT\t", fn_qname, "\t", mutant_id, "\t");
    ct_escape_field(guard_expr, b);
    b.push('\t');
    ct_escape_field(mutant_stmt, b);
    b.push('\n');
    emit(b);
}

// `goose fix --codemod` SourceEdit emitters (validated non-overlapping & formatted via `goose format`).
fn ct_edit_bytes(file: const u8[:], start_byte: i64, end_byte: i64, replacement: const u8[:]) {
    emit_edit_cmd("EDIT_BYTES", file, start_byte, end_byte, replacement);
}

fn ct_edit_lines(file: const u8[:], start_line: i64, end_line: i64, replacement: const u8[:]) {
    emit_edit_cmd("EDIT_LINES", file, start_line, end_line, replacement);
}
