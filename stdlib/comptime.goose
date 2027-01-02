// The standard library's `comptime` module (docs/goose_spec.md, compile-time
// execution): what a program run by `#insert #run f(args);` hands back to the
// compiler. The text goes in as the declarations the directive stands for.
// Run any other way, the same program prints it to standard output, so a
// generator is an ordinary program until it is put behind a `#run`:
// `goose gen.goose > spec.goose` and `#insert #run gen();` give the same text.
import std;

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

// Reports structured live progress during a `#run` / `#check #run` directive (stderr heartbeat).
extern fn progress(label: const u8[:], done: i64, total: i64) = "gs_ct_progress";
fn progress(label: const u8[:], done: i64) { progress(label, done, 0); }

extern fn ct_getenv(name: const u8[:], out: u8[>..]&) -> bool = "gs_os_getenv";

// Returns the persistent checkpoint directory assigned to a `#comptime(native)` check (or empty).
fn checkpoint_dir() -> u8[>..] {
    var out: u8[>..] = [];
    let _ = ct_getenv("GOOSE_CT_CKPT_DIR", out);
    return out;
}

// The same declarations as flat structs, one array per kind (docs/goose_spec.md 11.4), for
// a generator that would rather read fields than split rows. A string is a span of the pool
// that `decl_pool()` gives, which `decl_str` reads; an `owner` or `fn` field is the index of
// a row of `decl_fns()` (for params, returns and clauses) in file order. All of it is empty
// where no compiler runs the program, and asking for any of it makes the run depend on the
// declarations, as `decls` does.
struct DeclStr { off: i64, len: i64 }
struct DeclStruct { name: DeclStr, file: DeclStr, line: i64 }
// The field of a struct, or of an enum's variant (`owner` is `Enum.Variant`).
struct DeclField { owner: DeclStr, name: DeclStr, ty: DeclStr, file: DeclStr, line: i64 }
struct DeclEnum { name: DeclStr }
struct DeclVariant { owner: DeclStr, name: DeclStr }
struct DeclAlias { name: DeclStr, target: DeclStr }
// `kind`: 0 for `let`, 1 for `var`, 2 for `const`.
struct DeclGlobal { kind: i64, name: DeclStr, ty: DeclStr }
// `flags`: the DECL_* bits.
struct DeclFn { name: DeclStr, flags: i64, file: DeclStr, line: i64 }
// `isvar` bitmask: bit 0 (`PARAM_IS_VAR`) = `var`, bit 1 (`PARAM_IS_DISTINCT`) = `distinct` (CP-192a E4).
const PARAM_IS_VAR:      i64 = 1;
const PARAM_IS_DISTINCT: i64 = 2;
struct DeclParam { fn_: i64, name: DeclStr, ty: DeclStr, isvar: i64 }
pure fn param_is_var(p: const DeclParam&) -> bool = (p.isvar & PARAM_IS_VAR) != 0;
pure fn param_is_distinct(p: const DeclParam&) -> bool = (p.isvar & PARAM_IS_DISTINCT) != 0;
struct DeclRet { fn_: i64, ty: DeclStr }
// `ensures`: 0 for a `requires` clause, 1 for an `ensures` clause, 2 for a struct `invariant` (`fn_` is `-(struct_idx + 1)`).
const CLAUSE_REQUIRES  = 0;
const CLAUSE_ENSURES   = 1;
const CLAUSE_INVARIANT = 2;
struct DeclClause { fn_: i64, ensures: i64, text: DeclStr }
// Declaration/field `#note` / `@note` metadata (`owner` is `qname` or `Struct.field`).
struct DeclNote { owner: DeclStr, name: DeclStr, args: DeclStr, file: DeclStr, line: i64 }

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

fn decl_notes_by(pool: const u8[:], name: const u8[:]) -> DeclNote[>..] {
    let all = decl_notes();
    var out: DeclNote[>..] = [];
    for n in all {
        if decl_str(pool, n.name) == name { out.push(n); }
    }
    return out;
}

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
const EFFECT_MASK = 5;  // `row.line` holds the transitive Axiom A3 bitmask (`EF_*`), `row.detail` its CSV summary.
const EFFECT_EXPORT_CNAME = 6; // `row.detail` holds the exact exported C symbol (`sf->cname`) for `export fn`.

// Transitive Axiom A3 effect bits (matching `src/purity.h` `enum EffectBit`).
const EF_ALLOC:     i64 = 1;
const EF_BLOCKING:  i64 = 2;
const EF_OS_TIME:   i64 = 4;
const EF_FS:        i64 = 8;
const EF_NET:       i64 = 16;
const EF_THREAD:    i64 = 32;
const EF_EXTERN:    i64 = 64;
const EF_TRUSTED:   i64 = 128;
const EF_ABORT:     i64 = 256;
const EF_AS_NARROW: i64 = 512;
const EF_IMPURE:    i64 = 1024;
const EF_SUSPEND:   i64 = 2048;
const EF_DEBUG:     i64 = 4096;
const EF_PURE:      i64 = 2147483648;

const FN_LOC_TRUSTED = 1;
const FN_LOC_STDLIB = 2;
const FN_LOC_EXPORT = 4;
const FN_LOC_EXTERN = 8;
const FN_LOC_PKG = 16;
const FN_LOC_CHECKFREE = 32;        // Axiom A3: `(effects & EF_ABORT) == 0`
const FN_LOC_NONBLOCKING_PURE = 64; // Axiom A3: pure + no Abort/Blocking/Fs/Net/Thread/Suspend (C# [SuppressGCTransition] / Panama critical(true))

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

// Stage 0 evaluated typed/structural `#expr`/`@expr` & standalone `#!expr`/`@!expr` note tables (Phase 27C P2).
const NT_STRUCT: i64 = 0;
const NT_I64:    i64 = 1;
const NT_F64:    i64 = 2;
const NT_BOOL:   i64 = 3;
const NT_STR:    i64 = 4;
const NT_OTHER:  i64 = 5;

struct DeclNoteVal {
    owner:     DeclStr,
    name:      DeclStr,
    type_name: DeclStr,
    kind:      i64,
    ival:      i64,
    sval:      DeclStr,
    field_off: i64,
    field_len: i64,
    file:      DeclStr,
    line:      i64,
}

struct DeclNoteField {
    note_idx: i64,
    name:     DeclStr,
    kind:     i64,
    ival:     i64,
    sval:     DeclStr,
}

fn decl_note_vals() -> DeclNoteVal[>..] { return decl_rows<DeclNoteVal>(18); }
fn decl_note_fields() -> DeclNoteField[>..] { return decl_rows<DeclNoteField>(19); }

const FIELD_READ:  i64 = 1;
const FIELD_WRITE: i64 = 2;

struct FieldAccessRow {
    fn_:    i64,
    owner:  DeclStr,
    field:  DeclStr,
    access: i64,
    line:   i64,
}

fn decl_field_accesses() -> FieldAccessRow[>..] { return decl_rows<FieldAccessRow>(20); }

// Stage 50A-2 (`CP-192a` E5): Per-function reactive claim ledger (`DT_CLAIM`, table 21).
struct DeclClaimRow {
    fn_name:        DeclStr,
    abort_mask:     i64,
    kept_check_cnt: i64,
    would_hold:     i64,
    distinct_mask:  i64,
    simd_lowered:   i64,
}
fn decl_claims() -> DeclClaimRow[>..] { return decl_rows<DeclClaimRow>(21); }

struct NoteEntry<T> {
    owner: const u8[:],
    name:  const u8[:],
    val:   T,
    file:  const u8[:] = "",
    line:  i64         = 0,
}

fn note_field_str(pool: const u8[:], fields: const DeclNoteField[:], n: DeclNoteVal, fname: const u8[:], fallback: const u8[:]) -> const u8[:] {
    for i in n.field_off..n.field_off + n.field_len {
        if fields[i].kind == NT_STR && decl_str(pool, fields[i].name) == fname { return decl_str(pool, fields[i].sval); }
    }
    return fallback;
}

fn note_field_i64(pool: const u8[:], fields: const DeclNoteField[:], n: DeclNoteVal, fname: const u8[:], fallback: i64) -> i64 {
    for i in n.field_off..n.field_off + n.field_len {
        if fields[i].kind == NT_I64 && decl_str(pool, fields[i].name) == fname { return fields[i].ival; }
    }
    return fallback;
}

fn note_field_bool(pool: const u8[:], fields: const DeclNoteField[:], n: DeclNoteVal, fname: const u8[:], fallback: bool) -> bool {
    for i in n.field_off..n.field_off + n.field_len {
        if fields[i].kind == NT_BOOL && decl_str(pool, fields[i].name) == fname { return fields[i].ival != 0; }
    }
    return fallback;
}

fn note_field_f64(pool: const u8[:], fields: const DeclNoteField[:], n: DeclNoteVal, fname: const u8[:], fallback: f64) -> f64 {
    for i in n.field_off..n.field_off + n.field_len {
        if fields[i].kind == NT_F64 && decl_str(pool, fields[i].name) == fname {
            let v, ok = parse_flt(decl_str(pool, fields[i].sval));
            if ok { return v; }
        }
    }
    return fallback;
}

fn note_field_enum(pool: const u8[:], fields: const DeclNoteField[:], n: DeclNoteVal, fname: const u8[:]) -> const u8[:] {
    for i in n.field_off..n.field_off + n.field_len {
        if (fields[i].kind == NT_OTHER || fields[i].kind == NT_STR) && decl_str(pool, fields[i].name) == fname {
            let s = decl_str(pool, fields[i].sval);
            var dot: i64 = -1;
            for j in 0..s.len { if s[j] == '.' { dot = j; } }
            return if dot >= 0 { s[dot + 1..] } else { s };
        }
    }
    return "";
}

fn notes<T>(pool: const u8[:]) -> NoteEntry<T>[>..] {
    let vals = decl_note_vals();
    let flds = decl_note_fields();
    let want = typename<T>;
    var out: NoteEntry<T>[>..] = [];
    for nv in vals {
        if decl_str(pool, nv.type_name) != want { continue; }
        var v = default<T>();
        const if is_struct<T> {
            const for <FN, FA, FTy> in fields<T> {
                const if same<FTy, const u8[:]> {
                    v.FA = note_field_str(pool, flds, nv, FN, v.FA);
                } else const if same<FTy, bool> {
                    v.FA = note_field_bool(pool, flds, nv, FN, v.FA);
                } else const if is_int<FTy> {
                    v.FA = note_field_i64(pool, flds, nv, FN, v.FA as! i64) as! FTy;
                } else const if is_float<FTy> {
                    v.FA = note_field_f64(pool, flds, nv, FN, v.FA as f64) as FTy;
                } else const if is_enum<FTy> {
                    let ev = note_field_enum(pool, flds, nv, FN);
                    if ev.len > 0 {
                        const for <VN, VT> in variants<FTy> {
                            const if field_count<VT> == 0 {
                                if ev == VN { v.FA = VT; }
                            }
                        }
                    }
                } else {
                    #assert false, "comptime::notes<T>: unsupported struct field type";
                }
            }
        } else const if same<T, const u8[:]> {
            v = decl_str(pool, nv.sval);
        } else const if same<T, bool> {
            v = nv.ival != 0;
        } else const if is_int<T> {
            v = nv.ival as! T;
        } else const if is_float<T> {
            let fv, ok = parse_flt(decl_str(pool, nv.sval));
            if ok { v = fv as T; }
        } else {
            #assert false, "comptime::notes<T>: unsupported note type";
        }
        out.push(NoteEntry<T> { owner: decl_str(pool, nv.owner), name: decl_str(pool, nv.name), val: v,
                                file: decl_str(pool, nv.file), line: nv.line });
    }
    return out;
}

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

// Emits a sanitized `//#line <line> "<file>"` directive for code generators (normalizes `\` -> `/`,
// skips empty/`<unknown>`/`line <= 0` or paths containing `"`, `\n`, `\r`).
fn emit_line_dir(out: u8[>..]&, file: const u8[:], line: i64) {
    if file.len == 0 || line <= 0 || file == "<unknown>" { return; }
    for b in file {
        if b == '"' || b == '\n' || b == '\r' { return; }
    }
    format(out, "//#line ", line, " \"");
    for b in file {
        out.push(if b == '\\' { '/' } else { b });
    }
    out.append("\"\n");
}

// Resets subsequent generated lines back to the emitted file's own location.
fn emit_line_reset(out: u8[>..]&) {
    out.append("//#line 0 \"\"\n");
}

pure fn ct_escape_field_str(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for c in s {
        if c == '\\' { out.append("\\\\"); }
        else if c == '\n' { out.append("\\n"); }
        else if c == '\t' { out.append("\\t"); }
        else if c == '\r' { out.append("\\r"); }
        else { out.push(c); }
    }
    return out;
}

pure fn ct_i64_dec(v: i64) -> u8[>..] {
    var out: u8[>..] = [];
    if v == 0 { out.push('0'); return out; }
    var u: u64 = 0;
    if v < 0 { out.push('-'); u = ((-(v + 1)) as! u64) + 1; } else { u = v as! u64; }
    var rev: u8[24] = [0; 24];
    var n: i64 = 0;
    while u > 0 { rev[n] = '0' + ((u % 10) as! u8); u /= 10; n += 1; }
    while n > 0 { n -= 1; out.push(rev[n]); }
    return out;
}

fn emit_diag_cmd(kind: const u8[:], file: const u8[:], line: i64, msg: const u8[:]) {
    var b: u8[>..] = [];
    b.append(kind); b.push('\t'); b.append(file); b.push('\t');
    let ls = ct_i64_dec(line); b.append(ls[..]); b.push('\t');
    let esc = ct_escape_field_str(msg); b.append(esc[..]);
    b.push('\n');
    emit(b);
}

fn emit_fn_cmd(kind: const u8[:], fn_qname: const u8[:], payload: const u8[:]) {
    var b: u8[>..] = [];
    b.append(kind); b.push('\t'); b.append(fn_qname); b.push('\t');
    let esc = ct_escape_field_str(payload); b.append(esc[..]);
    b.push('\n');
    emit(b);
}

fn emit_edit_cmd(kind: const u8[:], file: const u8[:], start: i64, end: i64, replacement: const u8[:]) {
    var b: u8[>..] = [];
    b.append(kind); b.push('\t'); b.append(file); b.push('\t');
    let ss = ct_i64_dec(start); b.append(ss[..]); b.push('\t');
    let es = ct_i64_dec(end); b.append(es[..]); b.push('\t');
    let esc = ct_escape_field_str(replacement); b.append(esc[..]);
    b.push('\n');
    emit(b);
}

// Stage 2 `#check #run` structured diagnostic & contract injection emitters.
fn check_error(file: const u8[:], line: i64, msg: const u8[:]) { emit_diag_cmd("ERROR", file, line, msg); }
fn check_warn(file: const u8[:], line: i64, msg: const u8[:]) { emit_diag_cmd("WARN", file, line, msg); }
fn check_note(file: const u8[:], line: i64, msg: const u8[:]) { emit_diag_cmd("NOTE", file, line, msg); }
fn ct_badge(file: const u8[:], line: i64, text: const u8[:]) { emit_diag_cmd("BADGE", file, line, text); }
fn ct_badge_sym(sym_qname: const u8[:], text: const u8[:]) { emit_fn_cmd("BADGE_SYM", sym_qname, text); }
fn ct_add_requires(fn_qname: const u8[:], expr: const u8[:]) { emit_fn_cmd("REQUIRES", fn_qname, expr); }
fn ct_add_ensures(fn_qname: const u8[:], expr: const u8[:]) { emit_fn_cmd("ENSURES", fn_qname, expr); }
fn ct_shadow_check(fn_qname: const u8[:], ref_qname: const u8[:]) { emit_fn_cmd("SHADOW_CHECK", fn_qname, ref_qname); }
fn ct_shadow_check_fallback(fn_qname: const u8[:], ref_qname: const u8[:], fallback_qname: const u8[:], sample_every: i64 = 64) {
    var b: u8[>..] = [];
    format(b, "SHADOW_CHECK\t", fn_qname, "\t");
    ct_escape_field(ref_qname, b);
    b.push('\t');
    ct_escape_field(fallback_qname, b);
    format(b, "\t", sample_every, "\n");
    emit(b);
}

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

// Shared Stage-1/Stage-2 comptime note-argument & namespace-scoped reflection helpers
// (eliminates verbatim duplication across `gfork_views`, `gfork_query`, etc.).
pure fn ct_trim(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b = s.len;
    while a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\n' || s[a] == '\r') { a += 1; }
    while b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\n' || s[b - 1] == '\r') { b -= 1; }
    return s[a..b];
}

pure fn ct_unquote(s0: const u8[:]) -> const u8[:] {
    let s = ct_trim(s0);
    if s.len >= 2 && s[0] == '"' && s[s.len - 1] == '"' { return s[1..s.len - 1]; }
    return s;
}

pure fn ct_short_name(q: const u8[:]) -> const u8[:] {
    var last: i64 = -1;
    for i in 0..q.len {
        if i + 1 < q.len && q[i] == ':' && q[i + 1] == ':' { last = i + 2; }
    }
    return if last >= 0 { q[last..] } else { q };
}

pure fn ct_ns_prefix(q: const u8[:]) -> const u8[:] {
    var last: i64 = -1;
    for i in 0..q.len {
        if i + 1 < q.len && q[i] == ':' && q[i + 1] == ':' { last = i; }
    }
    return if last >= 0 { q[..last] } else { q[0..0] };
}

pure fn ct_is_valid_ident(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    let c0 = s[0];
    if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_') { return false; }
    for b in s {
        let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_';
        if !ok { return false; }
    }
    return true;
}

// ============================================================================
// Canonical Zero-Alloc Goose Source Lexer (`53C-WEB-PE-HYGIENE-V2`)
// Handles nested `/* /* */ */` block comments, `//` line comments, `"..."`,
// `'...'`, `"""..."""` literals, and balanced delimiters without regex drift.
// ============================================================================

// Advances past a Goose string/char literal starting at `pos` (`"`, `'`, or `"""`).
pure fn ct_skip_goose_string(src: const u8[:], pos: i64) -> i64 {
    if pos < 0 || pos >= src.len { return pos; }
    let q = src[pos];
    if q == '"' && pos + 2 < src.len && src[pos + 1] == '"' && src[pos + 2] == '"' {
        // Goose `"""..."""` triple-quoted strings are raw (no backslash escapes; next `"""` closes).
        var i = pos + 3;
        while i + 2 < src.len {
            if src[i] == '"' && src[i + 1] == '"' && src[i + 2] == '"' { return i + 3; }
            i += 1;
        }
        return src.len;
    }
    if q == '"' || q == '\'' {
        var i = pos + 1;
        while i < src.len {
            if src[i] == '\\' && i + 1 < src.len { i += 2; continue; }
            if src[i] == q { return i + 1; }
            i += 1;
        }
        return src.len;
    }
    return pos;
}

// Skips whitespace, `//` line comments, and arbitrarily nested `/* /* */ */` block comments.
pure fn ct_skip_goose_ws_comments(src: const u8[:], pos: i64) -> i64 {
    var i = pos;
    while i < src.len {
        while i < src.len && (src[i] == ' ' || src[i] == '\t' || src[i] == '\r' || src[i] == '\n') { i += 1; }
        if i + 1 < src.len && src[i] == '/' && src[i + 1] == '/' {
            i += 2;
            while i < src.len && src[i] != '\n' { i += 1; }
            continue;
        }
        if i + 1 < src.len && src[i] == '/' && src[i + 1] == '*' {
            i += 2;
            var depth: i64 = 1;
            while i + 1 < src.len && depth > 0 {
                if src[i] == '/' && src[i + 1] == '*' { depth += 1; i += 2; }
                else if src[i] == '*' && src[i + 1] == '/' { depth -= 1; i += 2; }
                else { i += 1; }
            }
            if depth > 0 { return src.len; }
            continue;
        }
        break;
    }
    return i;
}

// Returns byte offset right after a leading `namespace ...;` declaration (skipping leading comments, including nested `/* */`), or 0.
pure fn ct_after_leading_namespace(src: const u8[:]) -> i64 {
    var i = ct_skip_goose_ws_comments(src, 0);
    if i + 10 <= src.len && src[i..i + 9] == "namespace" &&
       (src[i + 9] == ' ' || src[i + 9] == '\t' || src[i + 9] == '\r' || src[i + 9] == '\n') {
        i += 9;
        while i < src.len && src[i] != ';' {
            let nxt = ct_skip_goose_ws_comments(src, i);
            if nxt > i { i = nxt; continue; }
            i += 1;
        }
        if i < src.len && src[i] == ';' {
            i += 1;
            if i < src.len && src[i] == '\r' { i += 1; }
            if i < src.len && src[i] == '\n' { i += 1; }
            return i;
        }
    }
    return 0;
}

// Scans balanced `open_ch ... close_ch` starting at `open_pos`, skipping Goose comments & string/char literals.
// Returns index of matching `close_ch`, or -1 if unterminated.
pure fn ct_skip_goose_delim(src: const u8[:], open_pos: i64, open_ch: u8, close_ch: u8) -> i64 {
    if open_pos < 0 || open_pos >= src.len || src[open_pos] != open_ch { return -1; }
    var i = open_pos + 1;
    var depth: i64 = 1;
    while i < src.len && depth > 0 {
        let ws = ct_skip_goose_ws_comments(src, i);
        if ws > i { i = ws; continue; }
        let c = src[i];
        if c == '"' || c == '\'' {
            i = ct_skip_goose_string(src, i);
            continue;
        }
        if c == open_ch { depth += 1; }
        else if c == close_ch {
            depth -= 1;
            if depth == 0 { return i; }
        }
        i += 1;
    }
    return -1;
}

// Replaces non-`[A-Za-z0-9_]` bytes with `_`. When `collapse_sep == true`, collapses `::` to a single `_`.
fn ct_sanitize_ident(s: const u8[:], out: u8[>..]&, collapse_sep: bool = false) {
    var i: i64 = 0;
    while i < s.len {
        let b = s[i];
        let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_';
        if ok {
            out.push(b);
            i += 1;
        } else if collapse_sep && b == ':' && i + 1 < s.len && s[i + 1] == ':' {
            out.push('_');
            i += 2;
        } else {
            out.push('_');
            i += 1;
        }
    }
}

// Finds the end of one comma-separated note argument starting at `start`, tracking string/char
// escapes (exact backslash parity!) and `()` / `[]` / `{}` nesting depth.
// Returns `(end_pos, balanced_ok)`.
pure fn ct_note_scan_seg(args: const u8[:], start: i64) -> i64, bool {
    var j = start;
    var in_q: u8 = 0;
    var depth: i64 = 0;
    while j < args.len {
        let c = args[j];
        if in_q != 0 {
            if c == '\\' && j + 1 < args.len { j += 2; continue; }
            if c == in_q { in_q = 0; }
            j += 1;
            continue;
        }
        if c == '"' || c == '\'' { in_q = c; j += 1; continue; }
        if c == '(' || c == '[' || c == '{' { depth += 1; j += 1; continue; }
        if c == ')' || c == ']' || c == '}' {
            if depth <= 0 { return j, false; }
            depth -= 1;
            j += 1;
            continue;
        }
        if c == ',' && depth == 0 { return j, true; }
        j += 1;
    }
    return j, (in_q == 0 && depth == 0);
}

// Finds top-level `=` or single `:` (ignoring `::`) key/value separator inside one note segment.
pure fn ct_note_find_sep(seg: const u8[:]) -> i64 {
    var in_q: u8 = 0;
    var depth: i64 = 0;
    var i: i64 = 0;
    while i < seg.len {
        let c = seg[i];
        if in_q != 0 {
            if c == '\\' && i + 1 < seg.len { i += 2; continue; }
            if c == in_q { in_q = 0; }
            i += 1;
            continue;
        }
        if c == '"' || c == '\'' { in_q = c; i += 1; continue; }
        if c == '(' || c == '[' || c == '{' { depth += 1; i += 1; continue; }
        if c == ')' || c == ']' || c == '}' { if depth > 0 { depth -= 1; } i += 1; continue; }
        if depth == 0 {
            if c == '=' { return i; }
            if c == ':' {
                if i + 1 < seg.len && seg[i + 1] == ':' { i += 2; continue; }
                if i > 0 && seg[i - 1] == ':' { i += 1; continue; }
                return i;
            }
        }
        i += 1;
    }
    return -1;
}

pure fn ct_note_arg(args: const u8[:], key: const u8[:]) -> const u8[:], bool {
    var i: i64 = 0;
    while i < args.len {
        let j, ok_s = ct_note_scan_seg(args, i);
        if !ok_s { return args[0..0], false; }
        let seg = ct_trim(args[i..j]);
        let sep = ct_note_find_sep(seg);
        if sep > 0 && ct_trim(seg[..sep]) == key {
            return ct_unquote(seg[sep + 1..]), true;
        }
        i = j + 1;
    }
    return args[0..0], false;
}

// Canonical fail-closed note key validator: rejects bare tokens, unknown keys, duplicate keys,
// empty values, unclosed quotes, unbalanced brackets, and trailing tokens after a quoted value.
// Returns `""` on success or the first offending key/token slice on error.
fn ct_note_check_keys(args: const u8[:], allowed: const (const u8[:])[:]) -> const u8[:] {
    var seen: bool[>..] = [];
    seen.resize(allowed.len, false);
    var i: i64 = 0;
    while i < args.len {
        while i < args.len && (args[i] == ' ' || args[i] == '\t' || args[i] == '\n' || args[i] == '\r' || args[i] == ',') {
            i += 1;
        }
        if i >= args.len { break; }
        let j, ok_s = ct_note_scan_seg(args, i);
        let seg = ct_trim(args[i..j]);
        let sep = ct_note_find_sep(seg);
        if sep == 0 { return "="; }
        if sep < 0 { return if seg.len > 0 { seg } else { "=" }; }
        let k = ct_trim(seg[..sep]);
        if k.len == 0 { return "="; }
        if !ok_s { return k; }
        var matched: i64 = -1;
        for ai in 0..allowed.len {
            if allowed[ai] == k { matched = ai; break; }
        }
        if matched < 0 { return k; }
        if seen[matched] { return k; }
        seen[matched] = true;
        let val = ct_trim(seg[sep + 1..]);
        if val.len == 0 { return k; }
        if val[0] == '"' || val[0] == '\'' {
            // Ensure nothing trails after the closing quote of a quoted value.
            let q = val[0];
            var p: i64 = 1;
            while p < val.len && val[p] != q {
                if val[p] == '\\' && p + 1 < val.len { p += 2; continue; }
                p += 1;
            }
            if p >= val.len { return k; }
            if p + 1 < val.len { return val[p + 1..p + 2]; }
        } else if ct_note_find_sep(val) >= 0 {
            return "=";
        }
        i = j + 1;
    }
    return args[0..0];
}

pure fn ct_same_ns_match(owner: const u8[:], cand: const u8[:], target: const u8[:]) -> bool {
    if cand == target { return true; }
    return ct_ns_prefix(cand) == ct_ns_prefix(owner) && ct_short_name(cand) == target;
}

pure fn ct_has_struct_in_ns(pool: const u8[:], sts: const DeclStruct[:], owner: const u8[:], target: const u8[:]) -> bool {
    for st in sts {
        if ct_same_ns_match(owner, decl_str(pool, st.name), target) { return true; }
    }
    return false;
}

pure fn ct_has_note_in_ns(pool: const u8[:], notes: const DeclNote[:], owner: const u8[:], target: const u8[:]) -> bool {
    for n in notes {
        if ct_same_ns_match(owner, decl_str(pool, n.owner), target) { return true; }
    }
    return false;
}

// ---- Stage 42D Shared `comptime::PtrHash` Kit (canonical `.rodata` MPHF solver & emitters) ----
// Shared by `stdlib/web_routes.goose` (Tier-2 exact + `:param` routing) and `packages/gfork_sm/core.goose`
// (`#sm::machine` verb dispatch), eliminating copy-pasted PtrHash builders with `0%` runtime delta!

pure inline fn ptrhash_avalanche(v: u64) -> u64 {
    var x = v;
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccd;
    x ^= x >> 33;
    return x;
}

pure inline fn ptrhash_fnv1a(s: const u8[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for b in s {
        h ^= b;
        h *= 1099511628211;
    }
    return ptrhash_avalanche(h);
}

pure inline fn ptrhash_fnv1a2(a: const u8[:], b: const u8[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for x in a { h ^= x; h *= 1099511628211; }
    h ^= 0x1f; h *= 1099511628211;
    for x in b { h ^= x; h *= 1099511628211; }
    return ptrhash_avalanche(h);
}

pure inline fn ptrhash_slot(h: u64, pilot: u8, mask: u64) -> i64 {
    var x = h ^ (((pilot as u64) + 1) * 0x9e3779b97f4a7c15);
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9;
    x ^= x >> 27;
    return (x & mask) as i64;
}

pure fn ptrhash_next_pow2(n: i64) -> i64 {
    var p: i64 = 1;
    while p < n && p < 65536 { p <<= 1; }
    return p;
}

// Greedy bucket-size-descending 8-bit pilot PtrHash solver (`O(1)` lookup, zero heap alloc at runtime!).
// Returns `false` on empty input, hash collision, or table size > 65536.
fn ptrhash_solve(hashes: const u64[:], out_nb: i64&, out_m: i64&,
                 out_pilots: u8[>..]&, out_slots: i64[>..]&) -> bool {
    let k = hashes.len;
    if k <= 0 || k > 32767 { return false; }
    for i in 0..k {
        for j in i + 1..k {
            if hashes[i] == hashes[j] { return false; }
        }
    }
    let nb = ptrhash_next_pow2(if (k + 1) / 2 > 4 { (k + 1) / 2 } else { 4 });
    let bmask = (nb - 1) as u64;
    var bcnt: i64[>..] = [];
    bcnt.resize(nb, 0);
    var max_sz: i64 = 0;
    for h in hashes {
        let bi = (h & bmask) as i64;
        bcnt[bi] += 1;
        if bcnt[bi] > max_sz { max_sz = bcnt[bi]; }
    }
    var m = ptrhash_next_pow2(if k + k / 2 + 4 > 16 { k + k / 2 + 4 } else { 16 });
    while m <= 65536 {
        let mmask = (m - 1) as u64;
        out_pilots.clear(); out_pilots.resize(nb, 0);
        out_slots.clear();  out_slots.resize(m, -1);
        var ok_all = true;
        var sz = max_sz;
        while sz >= 1 && ok_all {
            for bi in 0..nb {
                if bcnt[bi] != sz { continue; }
                var keys: i64[>..] = [];
                for ki in 0..k {
                    if ((hashes[ki] & bmask) as i64) == bi { keys.push(ki); }
                }
                var found = false;
                for pv in 0..256 {
                    let p8 = pv as! u8;
                    var clash = false;
                    var placed: i64[>..] = [];
                    for ki in keys {
                        let sl = ptrhash_slot(hashes[ki], p8, mmask);
                        if out_slots[sl] >= 0 { clash = true; break; }
                        for prev in placed { if prev == sl { clash = true; break; } }
                        if clash { break; }
                        placed.push(sl);
                    }
                    if !clash {
                        out_pilots[bi] = p8;
                        for idx in 0..keys.len { out_slots[placed[idx]] = keys[idx]; }
                        found = true;
                        break;
                    }
                }
                if !found { ok_all = false; break; }
            }
            sz -= 1;
        }
        if ok_all {
            out_nb = nb;
            out_m = m;
            return true;
        }
        m <<= 1;
    }
    return false;
}

fn ptrhash_emit_u8_const(out: u8[>..]&, cname: const u8[:], arr: const u8[:]) {
    format(out, "const ", cname, ": u8[", arr.len, "] = [");
    for i in 0..arr.len {
        if i > 0 { out.append(", "); }
        format(out, arr[i] as i64);
    }
    out.append("];\n");
}

fn ptrhash_emit_i16_const(out: u8[>..]&, cname: const u8[:], arr: const i64[:]) {
    format(out, "const ", cname, ": i16[", arr.len, "] = [");
    for i in 0..arr.len {
        assert(arr[i] >= -32768 && arr[i] <= 32767);
        if i > 0 { out.append(", "); }
        format(out, arr[i]);
    }
    out.append("];\n");
}

// ---- Shared Stage 43E Comptime SWAR, `.rodata` Array & 3-Tier Static Dispatch Kit (`CP-215`) ----

pure inline fn ct_ascii_lower8(w: u64) -> u64 {
    let h8: u64 = 0x8080808080808080;
    let m = w & ~h8;
    let is_upper = ~w & (m + 0x3F3F3F3F3F3F3F3F) & ~(m + 0x2525252525252525) & h8;
    return w | (is_upper >> 2);
}

// Packs up to 8 bytes little-endian into a single `u64` (0-padded high bytes; caller checks `s.len <= 8`).
pure inline fn swar_pack_u64(s: const u8[:]) -> u64 {
    let n = s.len;
    if n == 8 { return load_le64(s, 0); }
    var w: u64 = 0;
    var i: i64 = 0;
    if n >= 4 {
        w = load_le32(s, 0);
        i = 4;
    }
    while i < n {
        w |= (s[i] as u64) << ((i * 8) as! u64);
        i += 1;
    }
    return w;
}

// Case-insensitive ASCII `swar_pack_u64` (lowercases `'A'..'Z'` branchlessly in 1 SWAR op).
pure inline fn swar_pack_ci_u64(s: const u8[:]) -> u64 {
    return ct_ascii_lower8(swar_pack_u64(s));
}

// Case-insensitive ASCII FNV-1a hash matching the exact runtime loop emitted by `emit_static_dispatch` Tier-2!
pure inline fn ptrhash_fnv1a_ci(s: const u8[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for b in s {
        var c = b;
        if c >= 'A' && c <= 'Z' { c += 32; }
        h ^= c;
        h *= 1099511628211;
    }
    return ptrhash_avalanche(h);
}

// Generic `.rodata` const array emitter unifying `i8`/`u8`/`i16`/`u16`/`i32`/`u32`/`i64`/`u64`/`bool`/`f32`/`f64`.
fn emit_const_val<T>(out: u8[>..]&, cname: const u8[:], arr: const T[:]) {
    var tnm: const u8[:] = "";
    const if same<T, i8> { tnm = "i8"; }
    else const if same<T, u8> { tnm = "u8"; }
    else const if same<T, i16> { tnm = "i16"; }
    else const if same<T, u16> { tnm = "u16"; }
    else const if same<T, i32> { tnm = "i32"; }
    else const if same<T, u32> { tnm = "u32"; }
    else const if same<T, i64> { tnm = "i64"; }
    else const if same<T, u64> { tnm = "u64"; }
    else const if same<T, bool> { tnm = "bool"; }
    else const if same<T, f32> { tnm = "f32"; }
    else const if same<T, f64> { tnm = "f64"; }
    else { #assert false, "emit_const_val<T>: unsupported element type"; }
    format(out, "const ", cname, ": ", tnm, "[", arr.len, "] = [");
    for i in 0..arr.len {
        if i > 0 { out.append(", "); }
        const if same<T, bool> {
            out.append(if arr[i] { "true" } else { "false" });
        } else const if same<T, f32> || same<T, f64> || same<T, u64> || same<T, i64> {
            format(out, arr[i]);
        } else {
            format(out, arr[i] as i64);
        }
    }
    out.append("];\n");
}

fn emit_const_u8_array(out: u8[>..]&, cname: const u8[:], arr: const u8[:]) { emit_const_val<u8>(out, cname, arr); }
fn emit_const_u16_array(out: u8[>..]&, cname: const u8[:], arr: const u16[:]) { emit_const_val<u16>(out, cname, arr); }
fn emit_const_u32_array(out: u8[>..]&, cname: const u8[:], arr: const u32[:]) { emit_const_val<u32>(out, cname, arr); }
fn emit_const_i32_array(out: u8[>..]&, cname: const u8[:], arr: const i32[:]) { emit_const_val<i32>(out, cname, arr); }

fn emit_escaped_str_lit(out: u8[>..]&, s: const u8[:]) {
    out.push('"');
    ct_escape_quoted(s, out);
    out.push('"');
}

// 1-line 3-tier static string->index dispatcher (`0..N-1` or `-1` on miss):
//   - Tier 0 (`max_len <= 8`): single `swar_pack[_ci]_u64` + `match` (0 loops, 0 hash!)
//   - Tier 1 (`N <= 24`): direct `match` (exact) or length-bucketed `eq_ignore_ascii_case` (CI)
//   - Tier 2 (`N > 24`): PtrHash `.rodata` `PILOTS`/`SLOTS` + packed `KEYS_DATA`/`KEYS_OFF` (1 verify, 0 ladders!)
fn emit_static_dispatch(out: u8[>..]&, fn_name: const u8[:], keys: const (const u8[:])[:],
                        case_insensitive: bool = false) -> bool {
    let n = keys.len;
    if n <= 0 {
        format(out, "pure fn ", fn_name, "(s: const u8[:]) -> i64 { return -1; }\n");
        return true;
    }
    var max_len: i64 = 0;
    var has_nul = false;
    for k in keys {
        if k.len > max_len { max_len = k.len; }
        if find_byte(k, 0) >= 0 { has_nul = true; }
    }
    // Tier 0: SWAR <= 8 B (no embedded NUL so packed u64 uniquely encodes length + bytes)
    if max_len <= 8 && !has_nul {
        var vals: u64[>..] = [];
        var unique = true;
        for i in 0..n {
            let v = if case_insensitive { swar_pack_ci_u64(keys[i]) } else { swar_pack_u64(keys[i]) };
            for j in 0..i { if vals[j] == v { unique = false; break; } }
            vals.push(v);
        }
        if unique {
            format(out, "pure fn ", fn_name, "(s: const u8[:]) -> i64 {\n");
            out.append("    let n = s.len;\n    if n > 8 { return -1; }\n    var w: u64 = 0;\n");
            if case_insensitive {
                out.append("    for i in 0..n { var b = s[i]; if b >= 'A' && b <= 'Z' { b += 32; } w |= (b as u64) << ((i as u64) * 8); }\n");
            } else {
                out.append("    for i in 0..n { w |= (s[i] as u64) << ((i as u64) * 8); }\n");
            }
            out.append("    return match w {\n");
            for i in 0..n {
                format(out, "        ", vals[i], " => if n == ", keys[i].len, " { ", i, " } else { -1 },\n");
            }
            out.append("        _ => -1,\n    };\n}\n");
            return true;
        }
    }
    // Tier 1: N <= 24 direct `match` (safe when keys lack match-pattern `{`/`}`/`$` metachars) or length-bucketed `if`
    if n <= 24 {
        format(out, "pure fn ", fn_name, "(s: const u8[:]) -> i64 {\n");
        var has_pat_meta = false;
        if !case_insensitive {
            for k in keys {
                if find_byte(k, '{') >= 0 || find_byte(k, '}') >= 0 || find_byte(k, '$') >= 0 {
                    has_pat_meta = true;
                    break;
                }
            }
        }
        if !case_insensitive && !has_pat_meta {
            out.append("    return match s {\n");
            for i in 0..n {
                out.append("        ");
                emit_escaped_str_lit(out, keys[i]);
                format(out, " => ", i, ",\n");
            }
            out.append("        _ => -1,\n    };\n}\n");
        } else {
            var first_b = true;
            for L in 0..(max_len + 1) {
                var any = false;
                for i in 0..n { if keys[i].len == L { any = true; break; } }
                if !any { continue; }
                format(out, if first_b { "    if s.len == " } else { "    else if s.len == " }, L, " {\n");
                first_b = false;
                for i in 0..n {
                    if keys[i].len == L {
                        if case_insensitive {
                            out.append("        if eq_ignore_ascii_case(s, ");
                            emit_escaped_str_lit(out, keys[i]);
                            format(out, ") { return ", i, "; }\n");
                        } else {
                            out.append("        if s == ");
                            emit_escaped_str_lit(out, keys[i]);
                            format(out, " { return ", i, "; }\n");
                        }
                    }
                }
                out.append("    }\n");
            }
            out.append("    return -1;\n}\n");
        }
        return true;
    }
    // Tier 2: N > 24 PtrHash + packed `.rodata` key table (single O(1) verification, 0 `match sl` ladders!)
    var hashes: u64[>..] = [];
    for k in keys {
        hashes.push(if case_insensitive { ptrhash_fnv1a_ci(k) } else { ptrhash_fnv1a(k) });
    }
    var nb: i64 = 0;
    var m: i64 = 0;
    var pilots: u8[>..] = [];
    var slots: i64[>..] = [];
    if !ptrhash_solve(hashes[..], nb, m, pilots, slots) { return false; }
    var kdata: u8[>..] = [];
    var koffs: u32[>..] = [];
    for k in keys {
        koffs.push(kdata.len as! u32);
        kdata.append(k);
    }
    koffs.push(kdata.len as! u32);
    let p_nm = str(fn_name, "_PILOTS");
    let s_nm = str(fn_name, "_SLOTS");
    let d_nm = str(fn_name, "_KDATA");
    let o_nm = str(fn_name, "_KOFFS");
    ptrhash_emit_u8_const(out, p_nm, pilots[..]);
    ptrhash_emit_i16_const(out, s_nm, slots[..]);
    ptrhash_emit_u8_const(out, d_nm, kdata[..]);
    emit_const_u32_array(out, o_nm, koffs[..]);
    let eq_fn = if case_insensitive { "eq_ignore_ascii_case" } else { "==" };
    format(out, "pure fn ", fn_name, "(s: const u8[:]) -> i64 {\n");
    out.append("    var h: u64 = 14695981039346656037;\n");
    if case_insensitive {
        out.append("    for b in s { var c = b; if c >= 'A' && c <= 'Z' { c += 32; } h ^= c; h *= 1099511628211; }\n");
    } else {
        out.append("    for b in s { h ^= b; h *= 1099511628211; }\n");
    }
    out.append("    h ^= h >> 33; h *= 0xff51afd7ed558ccd; h ^= h >> 33;\n");
    format(out, "    let p = ", p_nm, "[(h & ", nb - 1, ") as i64];\n");
    out.append("    var sx = h ^ (((p as u64) + 1) * 0x9e3779b97f4a7c15);\n");
    out.append("    sx ^= sx >> 30; sx *= 0xbf58476d1ce4e5b9; sx ^= sx >> 27;\n");
    format(out, "    let idx: i64 = ", s_nm, "[(sx & ", m - 1, ") as i64];\n");
    out.append("    if idx < 0 { return -1; }\n");
    format(out, "    let lo = ", o_nm, "[idx] as i64;\n");
    format(out, "    let hi = ", o_nm, "[idx + 1] as i64;\n");
    format(out, "    let k = ", d_nm, "[lo..hi];\n");
    if case_insensitive {
        format(out, "    return if ", eq_fn, "(s, k) { idx } else { -1 };\n}\n");
    } else {
        out.append("    return if s == k { idx } else { -1 };\n}\n");
    }
    return true;
}

// ============================================================================
// Stage 53A: Shared Fail-Closed `GFTBLv1\0` Binary Reflection Slab Reader
// Replaces duplicated BLAKE3+frame parsers in `code_index`, `sympathy`, & `conformance_scan`.
// ============================================================================
struct GftblTable {
    id:  u8  = 0,
    off: i64 = 0, // byte offset inside `slab`
    len: i64 = 0, // byte length (multiple of 8)
}

fn gftbl_parse_slab(slab: const u8[:], payload_digest: const u8[32]&,
                    pool_off: i64&, pool_len: i64&, tabs: GftblTable[>..]&) -> bool {
    tabs.clear();
    pool_off = 0;
    pool_len = 0;
    if slab.len < 48 || slab[0..8] != "GFTBLv1\0" { return false; }
    for k in 0..32 {
        if payload_digest[k] != slab[8 + k] { return false; }
    }
    let pay = slab[40..];
    let plen = (load_le32(pay, 0) as! u32) as i64;
    if plen < 0 || 4 + plen + 4 > pay.len { return false; }
    var pos = 4 + plen;
    let ntab = (load_le32(pay, pos) as! u32) as i64;
    pos += 4;
    if ntab < 0 || ntab > 32 { return false; }
    for _ in 0..ntab {
        if pos + 5 > pay.len { tabs.clear(); return false; }
        let dt = pay[pos];
        let blen = (load_le32(pay, pos + 1) as! u32) as i64;
        pos += 5;
        if blen < 0 || blen > pay.len - pos || (blen & 7) != 0 { tabs.clear(); return false; }
        tabs.push(GftblTable { id: dt, off: 40 + pos, len: blen });
        pos += blen;
    }
    if pos != pay.len { tabs.clear(); return false; }
    pool_off = 44;
    pool_len = plen;
    return true;
}

// Stage 53C (`53C-PERF-ON-FLOOR`): Indexed O(1) `GFTBLv1\0` slab view eliminating per-tool
// `for t in tabs { if t.id == ... }` table-dispatch loops and duplicate stride-validation boilerplate.
struct GftblSlab {
    pool_off: i64     = 0,
    pool_len: i64     = 0,
    tab_off:  i64[32] = [0; 32],
    tab_len:  i64[32] = [0; 32],
    present:  u32     = 0,
}

fn gftbl_load_slab(slab: const u8[:], payload_digest: const u8[32]&, out: GftblSlab&) -> bool {
    out = GftblSlab {};
    var po: i64 = 0;
    var pl: i64 = 0;
    var tabs: GftblTable[>..] = [];
    if !gftbl_parse_slab(slab, payload_digest, po, pl, tabs) { return false; }
    out.pool_off = po;
    out.pool_len = pl;
    for t in tabs {
        let tid = t.id as i64;
        if tid >= 32 { out = GftblSlab {}; return false; }
        let bit = (1 as u32) << (tid as! u32);
        if (out.present & bit) != 0 { out = GftblSlab {}; return false; }
        out.tab_off[tid] = t.off;
        out.tab_len[tid] = t.len;
        out.present |= bit;
    }
    return true;
}

pure inline fn gftbl_pool(slab: const u8[:], gs: const GftblSlab&) -> const u8[:] {
    if gs.pool_off < 0 || gs.pool_len < 0 || gs.pool_off > slab.len || gs.pool_len > slab.len - gs.pool_off {
        return slab[0..0];
    }
    return slab[gs.pool_off..gs.pool_off + gs.pool_len];
}

pure inline fn gftbl_has_tab(gs: const GftblSlab&, dt: i64) -> bool {
    if dt < 0 || dt >= 32 { return false; }
    return ((gs.present >> (dt as! u32)) & 1) != 0;
}

// Returns `(slice, ok)` for table `dt` validated against `stride_w * 8` byte alignment and `slab` bounds.
// Missing table returns `(empty, true)`; misaligned or out-of-bounds table returns `(empty, false)`.
pure inline fn gftbl_tab(slab: const u8[:], gs: const GftblSlab&, dt: i64, stride_w: i64 = 1) -> const u8[:], bool {
    if dt < 0 || dt >= 32 || stride_w <= 0 || stride_w > 1048576 { return slab[0..0], false; }
    let ln = gs.tab_len[dt];
    if ln == 0 { return slab[0..0], true; }
    let off = gs.tab_off[dt];
    if off < 0 || ln < 0 || off > slab.len || ln > slab.len - off { return slab[0..0], false; }
    if (ln % (stride_w * 8)) != 0 { return slab[0..0], false; }
    return slab[off..off + ln], true;
}

pure inline fn gftbl_i64(tab: const u8[:], word_idx: i64) -> i64 {
    return load_le64(tab, word_idx * 8) as! i64;
}

pure inline fn gftbl_str(pool: const u8[:], tab: const u8[:], word_idx: i64) -> const u8[:] {
    let off = gftbl_i64(tab, word_idx);
    let ln = gftbl_i64(tab, word_idx + 1);
    if off < 0 || ln < 0 || off > pool.len || ln > pool.len - off { return pool[0..0]; }
    return pool[off..off + ln];
}

// Typed `GFTBLv1` row views (exact `src/comptime.h` 8-byte word strides, eliminating brittle magic word offsets!).
const GFTBL_W_STRUCT:       i64 = 5;
const GFTBL_W_FIELD:        i64 = 9;
const GFTBL_W_FN:           i64 = 6;
const GFTBL_W_PARAM:        i64 = 6;
const GFTBL_W_RET:          i64 = 3;
const GFTBL_W_NOTE:         i64 = 9;
const GFTBL_W_LAYOUT:       i64 = 5;
const GFTBL_W_FIELD_LAYOUT: i64 = 7;
const GFTBL_W_FIELD_ACCESS: i64 = 7;
const GFTBL_W_CALL_EDGE:    i64 = 6;
const GFTBL_W_EFFECT:       i64 = 7;
const GFTBL_W_BODY_NODE:    i64 = 5;

const GFTBL_DT_FN:          i64 = 7;
const GFTBL_DT_CALL_EDGE:   i64 = 12;
const GFTBL_DT_EFFECT:      i64 = 13;
const GFTBL_DT_BODY_NODE:   i64 = 15;

pure inline fn gftbl_row_count(tab: const u8[:], stride_w: i64) -> i64 {
    if stride_w <= 0 { return 0; }
    return tab.len / (stride_w * 8);
}

pure inline fn gftbl_dstr(tab: const u8[:], w: i64) -> DeclStr {
    return DeclStr { off: gftbl_i64(tab, w), len: gftbl_i64(tab, w + 1) };
}

pure fn gftbl_read_struct(tab: const u8[:], row: i64) -> DeclStruct, bool {
    if row < 0 || row >= gftbl_row_count(tab, GFTBL_W_STRUCT) {
        return DeclStruct { name: DeclStr { off: 0, len: 0 }, file: DeclStr { off: 0, len: 0 }, line: 0 }, false;
    }
    let w = row * GFTBL_W_STRUCT;
    return DeclStruct { name: gftbl_dstr(tab, w), file: gftbl_dstr(tab, w + 2), line: gftbl_i64(tab, w + 4) }, true;
}

pure fn gftbl_read_field(tab: const u8[:], row: i64) -> DeclField, bool {
    let z = DeclStr { off: 0, len: 0 };
    if row < 0 || row >= gftbl_row_count(tab, GFTBL_W_FIELD) {
        return DeclField { owner: z, name: z, ty: z, file: z, line: 0 }, false;
    }
    let w = row * GFTBL_W_FIELD;
    return DeclField { owner: gftbl_dstr(tab, w), name: gftbl_dstr(tab, w + 2), ty: gftbl_dstr(tab, w + 4),
                       file: gftbl_dstr(tab, w + 6), line: gftbl_i64(tab, w + 8) }, true;
}

pure fn gftbl_read_fn(tab: const u8[:], row: i64) -> DeclFn, bool {
    let z = DeclStr { off: 0, len: 0 };
    if row < 0 || row >= gftbl_row_count(tab, GFTBL_W_FN) {
        return DeclFn { name: z, flags: 0, file: z, line: 0 }, false;
    }
    let w = row * GFTBL_W_FN;
    return DeclFn { name: gftbl_dstr(tab, w), flags: gftbl_i64(tab, w + 2),
                    file: gftbl_dstr(tab, w + 3), line: gftbl_i64(tab, w + 5) }, true;
}

pure fn gftbl_read_param(tab: const u8[:], row: i64) -> DeclParam, bool {
    let z = DeclStr { off: 0, len: 0 };
    if row < 0 || row >= gftbl_row_count(tab, GFTBL_W_PARAM) {
        return DeclParam { fn_: -1, name: z, ty: z, isvar: 0 }, false;
    }
    let w = row * GFTBL_W_PARAM;
    return DeclParam { fn_: gftbl_i64(tab, w), name: gftbl_dstr(tab, w + 1),
                       ty: gftbl_dstr(tab, w + 3), isvar: gftbl_i64(tab, w + 5) }, true;
}

pure fn gftbl_read_ret(tab: const u8[:], row: i64) -> DeclRet, bool {
    let z = DeclStr { off: 0, len: 0 };
    if row < 0 || row >= gftbl_row_count(tab, GFTBL_W_RET) { return DeclRet { fn_: -1, ty: z }, false; }
    let w = row * GFTBL_W_RET;
    return DeclRet { fn_: gftbl_i64(tab, w), ty: gftbl_dstr(tab, w + 1) }, true;
}

pure fn gftbl_read_note(tab: const u8[:], row: i64) -> DeclNote, bool {
    let z = DeclStr { off: 0, len: 0 };
    if row < 0 || row >= gftbl_row_count(tab, GFTBL_W_NOTE) {
        return DeclNote { owner: z, name: z, args: z, file: z, line: 0 }, false;
    }
    let w = row * GFTBL_W_NOTE;
    return DeclNote { owner: gftbl_dstr(tab, w), name: gftbl_dstr(tab, w + 2), args: gftbl_dstr(tab, w + 4),
                      file: gftbl_dstr(tab, w + 6), line: gftbl_i64(tab, w + 8) }, true;
}

pure fn gftbl_read_layout(tab: const u8[:], row: i64) -> DeclLayoutRow, bool {
    let z = DeclStr { off: 0, len: 0 };
    if row < 0 || row >= gftbl_row_count(tab, GFTBL_W_LAYOUT) {
        return DeclLayoutRow { owner: z, size: 0, align: 0, is_soa: 0 }, false;
    }
    let w = row * GFTBL_W_LAYOUT;
    return DeclLayoutRow { owner: gftbl_dstr(tab, w), size: gftbl_i64(tab, w + 2),
                           align: gftbl_i64(tab, w + 3), is_soa: gftbl_i64(tab, w + 4) }, true;
}

pure fn gftbl_read_field_layout(tab: const u8[:], row: i64) -> FieldLayoutRow, bool {
    let z = DeclStr { off: 0, len: 0 };
    if row < 0 || row >= gftbl_row_count(tab, GFTBL_W_FIELD_LAYOUT) {
        return FieldLayoutRow { owner: z, name: z, byte_offset: 0, size: 0, align: 0 }, false;
    }
    let w = row * GFTBL_W_FIELD_LAYOUT;
    return FieldLayoutRow { owner: gftbl_dstr(tab, w), name: gftbl_dstr(tab, w + 2),
                            byte_offset: gftbl_i64(tab, w + 4), size: gftbl_i64(tab, w + 5),
                            align: gftbl_i64(tab, w + 6) }, true;
}

pure fn gftbl_read_field_access(tab: const u8[:], row: i64) -> FieldAccessRow, bool {
    let z = DeclStr { off: 0, len: 0 };
    if row < 0 || row >= gftbl_row_count(tab, GFTBL_W_FIELD_ACCESS) {
        return FieldAccessRow { fn_: -1, owner: z, field: z, access: 0, line: 0 }, false;
    }
    let w = row * GFTBL_W_FIELD_ACCESS;
    return FieldAccessRow { fn_: gftbl_i64(tab, w), owner: gftbl_dstr(tab, w + 1),
                            field: gftbl_dstr(tab, w + 3), access: gftbl_i64(tab, w + 5),
                            line: gftbl_i64(tab, w + 6) }, true;
}

// ============================================================================
// Stage 53C (`53C-COMPTIME-DX-SINGULARITY`): Lean Flat CSR `DeclIndex`
// Eliminates O(N^2) reflection scans across comptime plugins (0 nested `root struct`).
// ============================================================================

root struct DeclIndex {
    st_mask:       u64     = 0,
    st_head:       i64[>..] = [],
    st_next:       i64[>..] = [],
    st_short_head: i64[>..] = [],
    st_short_next: i64[>..] = [],
    fn_mask:       u64     = 0,
    fn_head:       i64[>..] = [],
    fn_next:       i64[>..] = [],
    fn_short_head: i64[>..] = [],
    fn_short_next: i64[>..] = [],
    fld_off:       i64[>..] = [],
    fld_idx:       i64[>..] = [],
    prm_off:       i64[>..] = [],
    prm_idx:       i64[>..] = [],
    ret_off:       i64[>..] = [],
    ret_idx:       i64[>..] = [],
    note_mask:     u64     = 0,
    note_head:     i64[>..] = [],
    note_next:     i64[>..] = [],
}

pure fn ct_ht_pow2(n: i64) -> i64 {
    var p: i64 = 16;
    while p < n * 2 && p < 1048576 { p <<= 1; }
    return p;
}

// Reusable O(N + B) flat CSR builder grouping row indices `0..row_keys.len` by dense integer bucket `0..n_buckets`.
fn ct_build_csr_by_id(n_buckets: i64, row_keys: const i64[:], offs: i64[>..]&, idxs: i64[>..]&) {
    offs.clear();
    idxs.clear();
    offs.resize(n_buckets + 1, 0);
    for k in row_keys {
        if k >= 0 && k < n_buckets { offs[k + 1] += 1; }
    }
    for i in 0..n_buckets { offs[i + 1] += offs[i]; }
    let tot = offs[n_buckets];
    idxs.resize(tot, 0);
    var cur: i64[>..] = [];
    cur.resize(n_buckets, 0);
    for i in 0..n_buckets { cur[i] = offs[i]; }
    for ri in 0..row_keys.len {
        let k = row_keys[ri];
        if k >= 0 && k < n_buckets {
            idxs[cur[k]] = ri;
            cur[k] += 1;
        }
    }
}

fn decl_index_build(di: DeclIndex&, pool: const u8[:],
                    sts: const DeclStruct[:] = [], fds: const DeclField[:] = [],
                    fns: const DeclFn[:] = [], params: const DeclParam[:] = [],
                    rets: const DeclRet[:] = [], notes: const DeclNote[:] = []) {
    di.st_head.clear(); di.st_next.clear(); di.st_short_head.clear(); di.st_short_next.clear();
    di.fn_head.clear(); di.fn_next.clear(); di.fn_short_head.clear(); di.fn_short_next.clear();
    di.fld_off.clear(); di.fld_idx.clear();
    di.prm_off.clear(); di.prm_idx.clear();
    di.ret_off.clear(); di.ret_idx.clear();
    di.note_head.clear(); di.note_next.clear();
    // 1. Structs hash chains (by exact qname & by short name).
    let sc = ct_ht_pow2(sts.len);
    di.st_mask = (sc - 1) as! u64;
    di.st_head.resize(sc, -1);
    di.st_next.resize(sts.len, -1);
    di.st_short_head.resize(sc, -1);
    di.st_short_next.resize(sts.len, -1);
    var i = sts.len - 1;
    while i >= 0 {
        let nm = decl_str(pool, sts[i].name);
        let b0 = (ptrhash_fnv1a(nm) & di.st_mask) as i64;
        di.st_next[i] = di.st_head[b0];
        di.st_head[b0] = i;
        let sn = ct_short_name(nm);
        let b1 = (ptrhash_fnv1a(sn) & di.st_mask) as i64;
        di.st_short_next[i] = di.st_short_head[b1];
        di.st_short_head[b1] = i;
        i -= 1;
    }
    // 2. Fields CSR grouped by struct index `si`.
    var fld_owners: i64[>..] = [];
    fld_owners.resize(fds.len, -1);
    for fi in 0..fds.len {
        let own = decl_str(pool, fds[fi].owner);
        let si = di_find_struct_exact(di, pool, sts, own);
        fld_owners[fi] = si;
    }
    ct_build_csr_by_id(sts.len, fld_owners[..], di.fld_off, di.fld_idx);
    // 3. Functions hash chains (by exact qname & by short name, preserving declaration order!).
    let fc = ct_ht_pow2(fns.len);
    di.fn_mask = (fc - 1) as! u64;
    di.fn_head.resize(fc, -1);
    di.fn_next.resize(fns.len, -1);
    di.fn_short_head.resize(fc, -1);
    di.fn_short_next.resize(fns.len, -1);
    var fi = fns.len - 1;
    while fi >= 0 {
        let nm = decl_str(pool, fns[fi].name);
        let b0 = (ptrhash_fnv1a(nm) & di.fn_mask) as i64;
        di.fn_next[fi] = di.fn_head[b0];
        di.fn_head[b0] = fi;
        let sn = ct_short_name(nm);
        let b1 = (ptrhash_fnv1a(sn) & di.fn_mask) as i64;
        di.fn_short_next[fi] = di.fn_short_head[b1];
        di.fn_short_head[b1] = fi;
        fi -= 1;
    }
    // 4. Params & Rets CSR grouped by `fn_`.
    var prm_k: i64[>..] = [];
    prm_k.resize(params.len, -1);
    for pi in 0..params.len { prm_k[pi] = params[pi].fn_; }
    ct_build_csr_by_id(fns.len, prm_k[..], di.prm_off, di.prm_idx);
    var ret_k: i64[>..] = [];
    ret_k.resize(rets.len, -1);
    for ri in 0..rets.len { ret_k[ri] = rets[ri].fn_; }
    ct_build_csr_by_id(fns.len, ret_k[..], di.ret_off, di.ret_idx);
    // 5. Notes hash chain by `owner` (`"Struct"` or `"Struct.field"` or `"fn"`).
    let nc = ct_ht_pow2(notes.len);
    di.note_mask = (nc - 1) as! u64;
    di.note_head.resize(nc, -1);
    di.note_next.resize(notes.len, -1);
    var ni = notes.len - 1;
    while ni >= 0 {
        let own = decl_str(pool, notes[ni].owner);
        let b = (ptrhash_fnv1a(own) & di.note_mask) as i64;
        di.note_next[ni] = di.note_head[b];
        di.note_head[b] = ni;
        ni -= 1;
    }
}

pure fn di_find_struct_exact(di: const DeclIndex&, pool: const u8[:], sts: const DeclStruct[:],
                             qname: const u8[:]) -> i64 {
    if di.st_head.len == 0 { return -1; }
    var cur = di.st_head[(ptrhash_fnv1a(qname) & di.st_mask) as i64];
    while cur >= 0 {
        if decl_str(pool, sts[cur].name) == qname { return cur; }
        cur = di.st_next[cur];
    }
    return -1;
}

pure fn di_find_struct(di: const DeclIndex&, pool: const u8[:], sts: const DeclStruct[:],
                       owner: const u8[:], target: const u8[:]) -> i64 {
    if find_bytes(target, "::") < 0 && di.st_short_head.len > 0 {
        let ons = ct_ns_prefix(owner);
        if ons.len > 0 {
            var cur = di.st_short_head[(ptrhash_fnv1a(target) & di.st_mask) as i64];
            while cur >= 0 {
                let nm = decl_str(pool, sts[cur].name);
                if ct_ns_prefix(nm) == ons && ct_short_name(nm) == target { return cur; }
                cur = di.st_short_next[cur];
            }
        }
    }
    return di_find_struct_exact(di, pool, sts, target);
}

pure fn di_find_fn_exact(di: const DeclIndex&, pool: const u8[:], fns: const DeclFn[:],
                         qname: const u8[:]) -> i64 {
    if di.fn_head.len == 0 { return -1; }
    var cur = di.fn_head[(ptrhash_fnv1a(qname) & di.fn_mask) as i64];
    while cur >= 0 {
        if decl_str(pool, fns[cur].name) == qname { return cur; }
        cur = di.fn_next[cur];
    }
    return -1;
}

pure fn di_find_fn_in_ns(di: const DeclIndex&, pool: const u8[:], fns: const DeclFn[:],
                         owner: const u8[:], target: const u8[:]) -> i64 {
    if find_bytes(target, "::") < 0 && di.fn_short_head.len > 0 {
        let ons = ct_ns_prefix(owner);
        if ons.len > 0 {
            var cur = di.fn_short_head[(ptrhash_fnv1a(target) & di.fn_mask) as i64];
            while cur >= 0 {
                let nm = decl_str(pool, fns[cur].name);
                if ct_ns_prefix(nm) == ons && ct_short_name(nm) == target { return cur; }
                cur = di.fn_short_next[cur];
            }
        }
    }
    return di_find_fn_exact(di, pool, fns, target);
}

pure fn di_has_note(di: const DeclIndex&, pool: const u8[:], notes: const DeclNote[:],
                    owner: const u8[:], note_name: const u8[:]) -> bool {
    if di.note_head.len == 0 { return false; }
    var cur = di.note_head[(ptrhash_fnv1a(owner) & di.note_mask) as i64];
    while cur >= 0 {
        if decl_str(pool, notes[cur].owner) == owner && decl_str(pool, notes[cur].name) == note_name {
            return true;
        }
        cur = di.note_next[cur];
    }
    return false;
}

pure inline fn di_struct_fields(di: const DeclIndex&, si: i64) -> i64, i64 {
    if si < 0 || si + 1 >= di.fld_off.len { return 0, 0; }
    return di.fld_off[si], di.fld_off[si + 1];
}

pure inline fn di_fn_params(di: const DeclIndex&, fi: i64) -> i64, i64 {
    if fi < 0 || fi + 1 >= di.prm_off.len { return 0, 0; }
    return di.prm_off[fi], di.prm_off[fi + 1];
}

pure inline fn di_fn_rets(di: const DeclIndex&, fi: i64) -> i64, i64 {
    if fi < 0 || fi + 1 >= di.ret_off.len { return 0, 0; }
    return di.ret_off[fi], di.ret_off[fi + 1];
}
