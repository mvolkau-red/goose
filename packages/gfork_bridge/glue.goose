// Stage 36B: Comptime Foreign Glue Generator (`packages/gfork_bridge/glue.goose`).
//
// Zero-C++ pure-Goose Stage-2 (`#check #run`) reflection generator that reads
// `export fn` signatures (`decl_fn_locs` `FN_LOC_EXPORT`, `decl_params`, `decl_rets`)
// and `#record` struct schemas (`decl_notes`, `decl_structs`, `decl_fields`) to emit
// zero-drift Zig (`gfork.zig`, `align(1)` matching `#pragma pack(push, 1)`) and
// Roc (`Gfork.roc`, `hosted [...]`) bindings matching Gfork's exact C-ABI.
namespace gfork_glue;

import std, comptime, os;

pure fn trim_ws(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b: i64 = s.len;
    while a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n') { a += 1; }
    while b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n') { b -= 1; }
    return s[a..b];
}

pure fn base_ident(q: const u8[:]) -> const u8[:] {
    var i: i64 = q.len;
    while i >= 2 {
        if q[i - 2] == ':' && q[i - 1] == ':' { return q[i..]; }
        i -= 1;
    }
    return q;
}

pure fn is_const_u8_slice(raw: const u8[:]) -> bool {
    let t = trim_ws(raw);
    return t == "const u8[:]" || t == "const u8[]";
}

pure fn is_mut_u8_slice(raw: const u8[:]) -> bool {
    let t = trim_ws(raw);
    return t == "u8[:]" || t == "u8[]";
}

pure fn is_any_u8_slice(raw: const u8[:]) -> bool {
    return is_const_u8_slice(raw) || is_mut_u8_slice(raw);
}

pure fn is_ident_name(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    for b in s {
        let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == ':';
        if !ok { return false; }
    }
    return true;
}

pure fn map_zig_scalar(t: const u8[:]) -> const u8[:], bool {
    if t == "i8" { return "i8", true; }
    if t == "i16" { return "i16", true; }
    if t == "i32" { return "i32", true; }
    if t == "i64" { return "i64", true; }
    if t == "u8" { return "u8", true; }
    if t == "u16" { return "u16", true; }
    if t == "u32" { return "u32", true; }
    if t == "u64" { return "u64", true; }
    if t == "f32" { return "f32", true; }
    if t == "f64" { return "f64", true; }
    if t == "bool" { return "bool", true; }
    return "", false;
}

fn append_zig_type(out: u8[>..]&, raw: const u8[:], file: const u8[:], line: i64) -> bool {
    let t = trim_ws(raw);
    if is_const_u8_slice(t) { out.append("SliceU8"); return true; }
    if is_mut_u8_slice(t) { out.append("MutSliceU8"); return true; }
    if t.len >= 4 && ends_with(t, "[:]") {
        var inner = trim_ws(t[..t.len - 3]);
        var is_const = false;
        if inner.len > 6 && inner[0..6] == "const " {
            is_const = true;
            inner = trim_ws(inner[6..]);
        }
        let isc, iok = map_zig_scalar(inner);
        if iok {
            out.append(if is_const { "ConstSlice(" } else { "Slice(" });
            out.append(isc);
            out.push(')');
            return true;
        }
    }
    let sc, ok = map_zig_scalar(t);
    if ok { out.append(sc); return true; }
    if t.len >= 2 && t[t.len - 1] == '&' {
        var inner = trim_ws(t[..t.len - 1]);
        var is_const = false;
        if inner.len > 6 && inner[0..6] == "const " {
            is_const = true;
            inner = trim_ws(inner[6..]);
        }
        let isc, iok = map_zig_scalar(inner);
        if iok {
            out.append(if is_const { "*const " } else { "*" });
            out.append(isc);
            return true;
        }
        if is_ident_name(inner) {
            out.append(if is_const { "*const " } else { "*" });
            out.append(base_ident(inner));
            return true;
        }
    }
    if is_ident_name(t) { out.append(base_ident(t)); return true; }
    check_error(file, line, str("gfork_glue: unsupported C-ABI type for Zig binding: `", t, "`"));
    return false;
}

pure fn map_roc_type(raw: const u8[:]) -> const u8[:], bool {
    let t = trim_ws(raw);
    if is_any_u8_slice(t) { return "List U8", true; }
    if t == "const i64[:]" || t == "i64[:]" { return "List I64", true; }
    if t == "i8" { return "I8", true; }
    if t == "i16" { return "I16", true; }
    if t == "i32" { return "I32", true; }
    if t == "i64" { return "I64", true; }
    if t == "u8" { return "U8", true; }
    if t == "u16" { return "U16", true; }
    if t == "u32" { return "U32", true; }
    if t == "u64" { return "U64", true; }
    if t == "f32" { return "F32", true; }
    if t == "f64" { return "F64", true; }
    if t == "bool" { return "Bool", true; }
    if is_ident_name(t) { return base_ident(t), true; }
    return "", false;
}

fn is_record_struct(pool: const u8[:], notes: const DeclNote[:], sname: const u8[:]) -> bool {
    for n in notes {
        if decl_str(pool, n.owner) == sname && decl_str(pool, n.name) == "record" {
            return true;
        }
    }
    return false;
}

// Emits a complete, zero-drift `gfork.zig` binding module from live Stage-2 reflection tables.
// Every struct field carries `align(1)` to match Goose's `#pragma pack(push, 1)` C-ABI!
fn emit_zig(out: u8[>..]&) -> bool {
    var ok_all = true;
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let params = decl_params();
    let rets = decl_rets();
    let structs = decl_structs();
    let fields = decl_fields();
    let notes = decl_notes();

    out.append("// Auto-generated by packages/gfork_bridge/glue.goose from Goose reflection tables.\n");
    out.append("pub fn ConstSlice(comptime T: type) type { return extern struct { data: [*]const T align(1), len: i64 align(1) }; }\n");
    out.append("pub fn Slice(comptime T: type) type { return extern struct { data: [*]T align(1), len: i64 align(1) }; }\n");
    out.append("pub const SliceU8 = extern struct {\n");
    out.append("    data: [*]const u8 align(1),\n");
    out.append("    len: i64 align(1),\n");
    out.append("    pub fn from(s: []const u8) SliceU8 { return .{ .data = s.ptr, .len = @intCast(s.len) }; }\n");
    out.append("};\n\n");
    out.append("pub const MutSliceU8 = extern struct {\n");
    out.append("    data: [*]u8 align(1),\n");
    out.append("    len: i64 align(1),\n");
    out.append("    pub fn from(s: []u8) MutSliceU8 { return .{ .data = s.ptr, .len = @intCast(s.len) }; }\n");
    out.append("};\n\n");
    out.append("pub extern \"c\" fn goose_init(argc: c_int, argv: ?[*]?[*:0]u8) void;\n");
    out.append("pub extern \"c\" fn goose_thread_attach() void;\n");
    out.append("pub extern \"c\" fn goose_thread_detach() void;\n");
    out.append("pub extern \"c\" fn goose_exit() void;\n\n");

    // Emit `extern struct` definitions for `#record`-annotated structs with `align(1)`.
    for si in 0..structs.len {
        let sname = decl_str(pool, structs[si].name);
        if !is_record_struct(pool, notes[..], sname) { continue; }
        let sfile = decl_str(pool, structs[si].file);
        out.append("pub const ");
        out.append(base_ident(sname));
        out.append(" = extern struct {\n");
        for fi in 0..fields.len {
            if decl_str(pool, fields[fi].owner) != sname { continue; }
            out.append("    ");
            out.append(decl_str(pool, fields[fi].name));
            out.append(": ");
            if !append_zig_type(out, decl_str(pool, fields[fi].ty), sfile, fields[fi].line) { ok_all = false; }
            out.append(" align(1),\n");
        }
        out.append("};\n\n");
    }

    // Emit `extern "c"` declarations + ergonomic Zig slice wrappers for every `export fn`.
    for i in 0..fns.len {
        if i >= locs.len || (locs[i].flags & FN_LOC_EXPORT) == 0 { continue; }
        let fname = base_ident(decl_str(pool, fns[i].name));
        let ffile = decl_str(pool, locs[i].file);
        let fline = locs[i].line;

        var ret_idx: i64 = -1;
        var ret_cnt: i64 = 0;
        for ri in 0..rets.len {
            if rets[ri].fn_ == i {
                if ret_idx < 0 { ret_idx = ri; }
                ret_cnt += 1;
            }
        }
        let ret_ty = if ret_idx >= 0 { decl_str(pool, rets[ret_idx].ty) } else { "" };
        let has_slice_ret = ret_cnt == 1 && is_const_u8_slice(ret_ty);

        out.append("pub extern \"c\" fn ");
        out.append(fname);
        out.append("(");
        var need_comma = false;
        var any_slice_param = false;
        for pi in 0..params.len {
            if params[pi].fn_ != i { continue; }
            if need_comma { out.append(", "); }
            let pt = decl_str(pool, params[pi].ty);
            if is_any_u8_slice(pt) { any_slice_param = true; }
            if (params[pi].isvar & 2) != 0 && ends_with(pt, "&") {
                out.append("noalias ");
            } else if (params[pi].isvar & 2) != 0 && ends_with(pt, "[:]") {
                out.append("/* noalias distinct */ ");
            }
            out.append(decl_str(pool, params[pi].name));
            out.append(": ");
            if !append_zig_type(out, pt, ffile, fline) { ok_all = false; }
            need_comma = true;
        }
        if has_slice_ret {
            if need_comma { out.append(", "); }
            out.append("out_len: *i64");
        }
        out.append(") ");
        if ret_cnt == 0 {
            out.append("void");
        } else if has_slice_ret {
            out.append("?[*]const u8");
        } else {
            if !append_zig_type(out, ret_ty, ffile, fline) { ok_all = false; }
        }
        out.append(";\n");

        if any_slice_param || has_slice_ret {
            out.append("pub inline fn ");
            out.append(fname);
            out.append("_slice(");
            need_comma = false;
            for pi in 0..params.len {
                if params[pi].fn_ != i { continue; }
                if need_comma { out.append(", "); }
                let pn = decl_str(pool, params[pi].name);
                let pt = decl_str(pool, params[pi].ty);
                out.append(pn);
                out.append(": ");
                if is_const_u8_slice(pt) { out.append("[]const u8"); }
                else if is_mut_u8_slice(pt) { out.append("[]u8"); }
                else if !append_zig_type(out, pt, ffile, fline) { ok_all = false; }
                need_comma = true;
            }
            out.append(") ");
            if ret_cnt == 0 { out.append("void"); }
            else if has_slice_ret { out.append("[]const u8"); }
            else if !append_zig_type(out, ret_ty, ffile, fline) { ok_all = false; }
            out.append(" {\n");
            // `CP-204r`: Emit runtime `distinct` slice overlap checks in Zig `*_slice` wrappers!
            var z_sl_idx: i64[>..] = [];
            for pi in 0..params.len {
                if params[pi].fn_ == i && is_any_u8_slice(decl_str(pool, params[pi].ty)) { z_sl_idx.push(pi); }
            }
            for ai in 0..z_sl_idx.len {
                for bi in (ai + 1)..z_sl_idx.len {
                    let pa = params[z_sl_idx[ai]];
                    let pb = params[z_sl_idx[bi]];
                    if (pa.isvar & 2) == 0 && (pb.isvar & 2) == 0 { continue; }
                    let na = decl_str(pool, pa.name);
                    let nb = decl_str(pool, pb.name);
                    out.append("    if ("); out.append(na); out.append(".len > 0 and "); out.append(nb); out.append(".len > 0) {\n");
                    out.append("        const _a0 = @intFromPtr("); out.append(na); out.append(".ptr);\n");
                    out.append("        const _b0 = @intFromPtr("); out.append(nb); out.append(".ptr);\n");
                    out.append("        if (_a0 < _b0 + "); out.append(nb); out.append(".len and _b0 < _a0 + "); out.append(na);
                    out.append(".len) @panic(\"distinct slice overlap: "); out.append(na); out.append(" and "); out.append(nb); out.append("\");\n    }\n");
                }
            }
            if has_slice_ret { out.append("    var n: i64 = 0;\n    const p = "); }
            else if ret_cnt > 0 { out.append("    return "); }
            else { out.append("    "); }
            out.append(fname);
            out.append("(");
            need_comma = false;
            for pi in 0..params.len {
                if params[pi].fn_ != i { continue; }
                if need_comma { out.append(", "); }
                let pn = decl_str(pool, params[pi].name);
                let pt = decl_str(pool, params[pi].ty);
                if is_const_u8_slice(pt) {
                    out.append("SliceU8.from(");
                    out.append(pn);
                    out.append(")");
                } else if is_mut_u8_slice(pt) {
                    out.append("MutSliceU8.from(");
                    out.append(pn);
                    out.append(")");
                } else {
                    out.append(pn);
                }
                need_comma = true;
            }
            if has_slice_ret {
                if need_comma { out.append(", "); }
                out.append("&n");
            }
            out.append(");\n");
            if has_slice_ret {
                out.append("    if (p == null or n <= 0) return &.{};\n");
                out.append("    return p.?[0..@intCast(n)];\n");
            }
            out.append("}\n");
        }
    }
    return ok_all;
}

// Emits a zero-drift Roc hosted module (`Gfork.roc`) from live Stage-2 reflection tables.
fn emit_roc(out: u8[>..]&) -> bool {
    var ok_all = true;
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let params = decl_params();
    let rets = decl_rets();
    let structs = decl_structs();
    let fields = decl_fields();
    let notes = decl_notes();

    out.append("# Auto-generated by packages/gfork_bridge/glue.goose from Goose reflection tables.\n");
    out.append("hosted [\n");
    for i in 0..fns.len {
        if i >= locs.len || (locs[i].flags & FN_LOC_EXPORT) == 0 { continue; }
        out.append("    ");
        out.append(base_ident(decl_str(pool, fns[i].name)));
        out.append("!,\n");
    }
    for si in 0..structs.len {
        let sname = decl_str(pool, structs[si].name);
        if is_record_struct(pool, notes[..], sname) {
            out.append("    ");
            out.append(base_ident(sname));
            out.append(",\n");
        }
    }
    out.append("]\n\n");

    for si in 0..structs.len {
        let sname = decl_str(pool, structs[si].name);
        if !is_record_struct(pool, notes[..], sname) { continue; }
        let sfile = decl_str(pool, structs[si].file);
        out.append(base_ident(sname));
        out.append(" : {\n");
        for fi in 0..fields.len {
            if decl_str(pool, fields[fi].owner) != sname { continue; }
            let rt, ok = map_roc_type(decl_str(pool, fields[fi].ty));
            if !ok {
                ok_all = false;
                check_error(sfile, fields[fi].line, str("gfork_glue: unsupported Roc field type: `", decl_str(pool, fields[fi].ty), "`"));
                continue;
            }
            out.append("    ");
            out.append(decl_str(pool, fields[fi].name));
            out.append(" : ");
            out.append(rt);
            out.append(",\n");
        }
        out.append("}\n\n");
    }

    for i in 0..fns.len {
        if i >= locs.len || (locs[i].flags & FN_LOC_EXPORT) == 0 { continue; }
        let fname = base_ident(decl_str(pool, fns[i].name));
        let ffile = decl_str(pool, locs[i].file);
        let fline = locs[i].line;
        var has_roc_dist = false;
        for pi in 0..params.len {
            if params[pi].fn_ == i && (params[pi].isvar & 2) != 0 { has_roc_dist = true; break; }
        }
        if has_roc_dist {
            out.append("# @distinct: non-overlapping slice contract enforced by host boundary\n");
        }
        out.append(fname);
        out.append("! : ");
        var pc: i64 = 0;
        for pi in 0..params.len {
            if params[pi].fn_ != i { continue; }
            if pc > 0 { out.append(", "); }
            let rt, ok = map_roc_type(decl_str(pool, params[pi].ty));
            if !ok {
                ok_all = false;
                check_error(ffile, fline, str("gfork_glue: unsupported Roc param type: `", decl_str(pool, params[pi].ty), "`"));
            } else {
                out.append(rt);
            }
            pc += 1;
        }
        if pc == 0 { out.append("{}"); }
        out.append(" => ");
        var ret_idx: i64 = -1;
        for ri in 0..rets.len {
            if rets[ri].fn_ == i { ret_idx = ri; break; }
        }
        if ret_idx < 0 {
            out.append("{}");
        } else {
            let rt, ok = map_roc_type(decl_str(pool, rets[ret_idx].ty));
            if !ok {
                ok_all = false;
                check_error(ffile, fline, str("gfork_glue: unsupported Roc return type: `", decl_str(pool, rets[ret_idx].ty), "`"));
            } else {
                out.append(rt);
            }
        }
        out.append("\n");
    }
    return ok_all;
}

// Writes `gfork.zig` and `Gfork.roc` to the requested output paths when invoked from `#check #run`.
fn write_glue(zig_path: const u8[:], roc_path: const u8[:]) {
    if zig_path.len > 0 {
        var zb: u8[>..] = [];
        if emit_zig(zb) && !write_file(zig_path, zb) {
            check_error(zig_path, 1, str("gfork_glue: failed to write ", zig_path));
        }
    }
    if roc_path.len > 0 {
        var rb: u8[>..] = [];
        if emit_roc(rb) && !write_file(roc_path, rb) {
            check_error(roc_path, 1, str("gfork_glue: failed to write ", roc_path));
        }
    }
}

// ---- Stage W2: Zero-C++ WebAssembly JS / TypeScript / WIT Emitters ----

pure fn is_i64_like(raw: const u8[:]) -> bool {
    let t = trim_ws(raw);
    return t == "i64" || t == "u64";
}

pure fn is_mut_i64_slice(raw: const u8[:]) -> bool {
    let t = trim_ws(raw);
    return t == "i64[:]" || t == "i64[]";
}

pure fn is_any_i64_slice(raw: const u8[:]) -> bool {
    let t = trim_ws(raw);
    return t == "const i64[:]" || t == "const i64[]" || is_mut_i64_slice(t);
}

pure fn map_ts_type(raw: const u8[:]) -> const u8[:], bool {
    let t = trim_ws(raw);
    if is_const_u8_slice(t) { return "Uint8Array | string", true; }
    if is_mut_u8_slice(t) { return "Uint8Array", true; }
    if is_any_i64_slice(t) { return "BigInt64Array", true; }
    if t == "i8" || t == "i16" || t == "i32" || t == "u8" || t == "u16" || t == "u32" ||
       t == "f32" || t == "f64" { return "number", true; }
    if t == "i64" || t == "u64" { return "bigint", true; }
    if t == "bool" { return "boolean", true; }
    return "", false;
}

pure fn map_ts_ret_type(raw: const u8[:]) -> const u8[:], bool {
    let t = trim_ws(raw);
    if is_any_u8_slice(t) { return "Uint8Array", true; }
    return map_ts_type(t);
}

pure fn map_wit_type(raw: const u8[:]) -> const u8[:], bool {
    let t = trim_ws(raw);
    if is_any_u8_slice(t) { return "list<u8>", true; }
    if t == "const i64[:]" || t == "i64[:]" { return "list<s64>", true; }
    if t == "i8" { return "s8", true; }
    if t == "i16" { return "s16", true; }
    if t == "i32" { return "s32", true; }
    if t == "i64" { return "s64", true; }
    if t == "u8" { return "u8", true; }
    if t == "u16" { return "u16", true; }
    if t == "u32" { return "u32", true; }
    if t == "u64" { return "u64", true; }
    if t == "f32" { return "f32", true; }
    if t == "f64" { return "f64", true; }
    if t == "bool" { return "bool", true; }
    return "", false;
}

fn append_js_escaped(out: u8[>..]&, s: const u8[:]) {
    for b in s {
        if b == '\\' { out.append("\\\\"); }
        else if b == '"' { out.append("\\\""); }
        else if b == '\n' { out.append("\\n"); }
        else if b == '\r' { out.append("\\r"); }
        else { out.push(b); }
    }
}

pure fn is_wit_keyword(s: const u8[:]) -> bool {
    return s == "use" || s == "type" || s == "func" || s == "u8" || s == "u16" || s == "u32" ||
           s == "u64" || s == "s8" || s == "s16" || s == "s32" || s == "s64" || s == "f32" ||
           s == "f64" || s == "char" || s == "bool" || s == "string" || s == "tuple" ||
           s == "list" || s == "option" || s == "result" || s == "own" || s == "borrow" ||
           s == "record" || s == "flags" || s == "variant" || s == "enum" || s == "resource" ||
           s == "interface" || s == "world" || s == "package" || s == "import" || s == "export" ||
           s == "include" || s == "with" || s == "as" || s == "from" || s == "static" ||
           s == "constructor" || s == "future" || s == "stream" || s == "async";
}

fn append_wit_ident(out: u8[>..]&, name: const u8[:]) {
    var k: u8[>..] = [];
    var prev_dash = true;
    for b in name {
        if b == '_' || b == '-' {
            if !prev_dash { k.push('-'); prev_dash = true; }
        } else if b >= 'A' && b <= 'Z' {
            k.push(b + 32);
            prev_dash = false;
        } else if b >= 'a' && b <= 'z' {
            k.push(b);
            prev_dash = false;
        } else if b >= '0' && b <= '9' {
            if prev_dash && k.len > 0 && k[k.len - 1] == '-' { k.pop(); }
            k.push(b);
            prev_dash = false;
        }
    }
    while k.len > 0 && k[k.len - 1] == '-' { k.pop(); }
    if k.len == 0 { out.append("item"); return; }
    if k[0] >= '0' && k[0] <= '9' { out.push('x'); }
    if is_wit_keyword(k[..]) { out.push('%'); }
    out.append(k[..]);
}

// Emits zero-dep ESM JS wrapper (`gfork.mjs`) for wasm32 reactor modules (12-byte packed SliceU8 ABI).
// Works in both browsers (`fetch`/`instantiateStreaming`) and Node.js (`fs.readFile`).
fn emit_wasm_js(out: u8[>..]&, wasm_url: const u8[:] = "./gfork.wasm") -> bool {
    var ok_all = true;
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let params = decl_params();
    let rets = decl_rets();

    out.append("// Auto-generated by packages/gfork_bridge/glue.goose from Goose reflection tables (wasm32 reactor ABI).\n");
    out.append("const __gs_enc = new TextEncoder();\n");
    out.append("function __gs_toBytes(v) { return typeof v === \"string\" ? __gs_enc.encode(v) : (v instanceof Uint8Array ? v : new Uint8Array(v)); }\n\n");
    out.append("export async function loadGfork(source = new URL(\"");
    append_js_escaped(out, wasm_url);
    out.append("\", import.meta.url), imports = {}, options = {}) {\n");
    out.append("  let __gs_mem = null;\n");
    out.append("  const __gs_dec = new TextDecoder();\n");
    out.append("  const __gs_wasi = {\n");
    out.append("    proc_exit(code) { throw new Error(\"gfork wasm exit \" + code); },\n");
    out.append("    fd_write(fd, iovs, iovsLen, nwritten) {\n");
    out.append("      if (!__gs_mem) return 21;\n");
    out.append("      if (fd !== 1 && fd !== 2) return 8;\n");
    out.append("      const blen = __gs_mem.buffer.byteLength;\n");
    out.append("      const iovBase = iovs >>> 0, iovCnt = iovsLen >>> 0, nwPtr = nwritten >>> 0;\n");
    out.append("      if (nwPtr + 4 > blen || iovBase + iovCnt * 8 > blen) return 21;\n");
    out.append("      const dv = new DataView(__gs_mem.buffer), u8 = new Uint8Array(__gs_mem.buffer);\n");
    out.append("      let total = 0, txt = \"\";\n");
    out.append("      for (let i = 0; i < iovCnt; i++) {\n");
    out.append("        const p = dv.getUint32(iovBase + i * 8, true), n = dv.getUint32(iovBase + i * 8 + 4, true);\n");
    out.append("        if (p + n > blen) return 21;\n");
    out.append("        txt += __gs_dec.decode(u8.subarray(p, p + n)); total += n;\n");
    out.append("      }\n");
    out.append("      if (txt && fd === 2) console.error(txt);\n");
    out.append("      dv.setUint32(nwPtr, total >>> 0, true); return 0;\n");
    out.append("    },\n");
    out.append("    fd_close() { return 0; }, fd_seek() { return 8; }, fd_fdstat_get() { return 0; },\n");
    out.append("    fd_prestat_get() { return 8; }, fd_prestat_dir_name() { return 8; }, path_open() { return 44; },\n");
    out.append("    args_sizes_get(c, b) { if (!__gs_mem) return 21; const cp = c >>> 0, bp = b >>> 0, bl = __gs_mem.buffer.byteLength; if (cp + 4 > bl || bp + 4 > bl) return 21; const dv = new DataView(__gs_mem.buffer); dv.setUint32(cp, 0, true); dv.setUint32(bp, 0, true); return 0; },\n");
    out.append("    args_get() { return 0; },\n");
    out.append("    environ_sizes_get(c, b) { if (!__gs_mem) return 21; const cp = c >>> 0, bp = b >>> 0, bl = __gs_mem.buffer.byteLength; if (cp + 4 > bl || bp + 4 > bl) return 21; const dv = new DataView(__gs_mem.buffer); dv.setUint32(cp, 0, true); dv.setUint32(bp, 0, true); return 0; },\n");
    out.append("    environ_get() { return 0; },\n");
    out.append("    clock_time_get(id, prec, out) { if (!__gs_mem) return 21; const op = out >>> 0; if (op + 8 > __gs_mem.buffer.byteLength) return 21; new DataView(__gs_mem.buffer).setBigUint64(op, BigInt(Date.now()) * 1000000n, true); return 0; },\n");
    out.append("    random_get(p, n) {\n");
    out.append("      if (!__gs_mem) return 21;\n");
    out.append("      if (!globalThis.crypto?.getRandomValues) return 52;\n");
    out.append("      const base = p >>> 0, len = n >>> 0;\n");
    out.append("      if (base + len > __gs_mem.buffer.byteLength) return 21;\n");
    out.append("      for (let off = 0; off < len; off += 65536) {\n");
    out.append("        globalThis.crypto.getRandomValues(new Uint8Array(__gs_mem.buffer, base + off, Math.min(65536, len - off)));\n");
    out.append("      }\n");
    out.append("      return 0;\n");
    out.append("    },\n");
    out.append("  };\n");
    out.append("  const __gs_imp = { ...imports, wasi_snapshot_preview1: { ...__gs_wasi, ...(imports.wasi_snapshot_preview1 || {}) } };\n");
    out.append("  let __gs_inst;\n");
    out.append("  if (source instanceof WebAssembly.Module) {\n");
    out.append("    __gs_inst = await WebAssembly.instantiate(source, __gs_imp);\n");
    out.append("  } else if (source instanceof Uint8Array || source instanceof ArrayBuffer || ArrayBuffer.isView(source)) {\n");
    out.append("    __gs_inst = (await WebAssembly.instantiate(source, __gs_imp)).instance;\n");
    out.append("  } else if (typeof source === \"string\" || source instanceof URL) {\n");
    out.append("    const isFile = (typeof process !== \"undefined\" && process.versions?.node) && (typeof source === \"string\" ? !source.startsWith(\"http\") : source.protocol === \"file:\");\n");
    out.append("    if (isFile) {\n");
    out.append("      const fs = await import(\"node:fs/promises\");\n");
    out.append("      const srcPath = (typeof source === \"string\" && source.startsWith(\"file:\")) ? new URL(source) : source;\n");
    out.append("      const bytes = await fs.readFile(srcPath);\n");
    out.append("      __gs_inst = (await WebAssembly.instantiate(bytes, __gs_imp)).instance;\n");
    out.append("    } else {\n");
    out.append("      const resp = await fetch(source);\n");
    out.append("      __gs_inst = WebAssembly.instantiateStreaming ? (await WebAssembly.instantiateStreaming(resp, __gs_imp)).instance : (await WebAssembly.instantiate(await resp.arrayBuffer(), __gs_imp)).instance;\n");
    out.append("    }\n");
    out.append("  } else {\n");
    out.append("    throw new TypeError(\"loadGfork: expected URL, path, Uint8Array, ArrayBuffer, or WebAssembly.Module\");\n");
    out.append("  }\n");
    out.append("  const __gs_ex = __gs_inst.exports;\n");
    out.append("  __gs_mem = __gs_ex.memory;\n");
    out.append("  let __gs_scratchBase = 0, __gs_scratchCap = 0;\n");
    out.append("  function __gs_ensureScratch(need) {\n");
    out.append("    if (need <= __gs_scratchCap) return;\n");
    out.append("    if (__gs_scratchCap > 0 && __gs_scratchBase + __gs_scratchCap === __gs_mem.buffer.byteLength) {\n");
    out.append("      const extraPages = Math.max(1, Math.ceil((need - __gs_scratchCap) / 65536));\n");
    out.append("      __gs_mem.grow(extraPages);\n");
    out.append("      __gs_scratchCap += extraPages * 65536;\n");
    out.append("      return;\n");
    out.append("    }\n");
    out.append("    const pages = Math.max(1, Math.ceil(need / 65536));\n");
    out.append("    __gs_scratchBase = __gs_mem.grow(pages) * 65536;\n");
    out.append("    __gs_scratchCap = pages * 65536;\n");
    out.append("  }\n");
    out.append("  const __gs_initScratch = Math.max(65536, Number(options?.scratchBytes) || 65536);\n");
    out.append("  if (__gs_mem) __gs_ensureScratch(__gs_initScratch);\n");
    out.append("  if (typeof __gs_ex._initialize === \"function\") __gs_ex._initialize();\n");
    out.append("  if (typeof __gs_ex.goose_init === \"function\") __gs_ex.goose_init(0, 0);\n");
    out.append("  return {\n");
    out.append("    memory: __gs_mem,\n");
    out.append("    exports: __gs_ex,\n");
    out.append("    dispose() { if (typeof __gs_ex.goose_exit === \"function\") __gs_ex.goose_exit(); },\n");

    for i in 0..fns.len {
        if i >= locs.len || (locs[i].flags & FN_LOC_EXPORT) == 0 { continue; }
        let fname = base_ident(decl_str(pool, fns[i].name));
        let ffile = decl_str(pool, locs[i].file);
        let fline = locs[i].line;

        var ret_idx: i64 = -1;
        var ret_cnt: i64 = 0;
        for ri in 0..rets.len {
            if rets[ri].fn_ == i {
                if ret_idx < 0 { ret_idx = ri; }
                ret_cnt += 1;
            }
        }
        let ret_ty = if ret_idx >= 0 { trim_ws(decl_str(pool, rets[ret_idx].ty)) } else { "" };
        let has_slice_ret = ret_cnt == 1 && is_any_u8_slice(ret_ty);
        if ret_cnt > 1 {
            ok_all = false;
            check_error(ffile, fline, str("gfork_glue: export fn `", fname, "` has multiple returns (unsupported in WASM C-ABI)"));
            continue;
        }
        if ret_cnt == 1 {
            let _, rok = map_ts_ret_type(ret_ty);
            if !rok {
                ok_all = false;
                check_error(ffile, fline, str("gfork_glue: unsupported WASM JS return type `", ret_ty, "` in `", fname, "`"));
                continue;
            }
        }

        out.append("    ");
        out.append(fname);
        out.append("(");
        var need_comma = false;
        var any_slice_param = false;
        for pi in 0..params.len {
            if params[pi].fn_ != i { continue; }
            let pn = decl_str(pool, params[pi].name);
            let pt = trim_ws(decl_str(pool, params[pi].ty));
            let _, pok = map_ts_type(pt);
            if !pok {
                ok_all = false;
                check_error(ffile, fline, str("gfork_glue: unsupported WASM JS param type `", pt, "` in `", fname, "`"));
            }
            if is_any_u8_slice(pt) || is_any_i64_slice(pt) { any_slice_param = true; }
            if need_comma { out.append(", "); }
            out.append(pn);
            need_comma = true;
        }
        out.append(") {\n");
        // `CP-204r`: Runtime `distinct` slice overlap guard in WASM JS glue (covers both `u8[:]` & `i64[:]`)!
        var w_sl_idx: i64[>..] = [];
        for pi in 0..params.len {
            let pt = trim_ws(decl_str(pool, params[pi].ty));
            if params[pi].fn_ == i && (is_any_u8_slice(pt) || is_any_i64_slice(pt)) { w_sl_idx.push(pi); }
        }
        for ai in 0..w_sl_idx.len {
            for bi in (ai + 1)..w_sl_idx.len {
                let pa = params[w_sl_idx[ai]];
                let pb = params[w_sl_idx[bi]];
                if (pa.isvar & 2) == 0 && (pb.isvar & 2) == 0 { continue; }
                let na = decl_str(pool, pa.name);
                let nb = decl_str(pool, pb.name);
                out.append("      if (ArrayBuffer.isView("); out.append(na); out.append(") && ArrayBuffer.isView("); out.append(nb);
                out.append(") && "); out.append(na); out.append(".byteLength > 0 && "); out.append(nb);
                out.append(".byteLength > 0 && "); out.append(na); out.append(".buffer === "); out.append(nb);
                out.append(".buffer && "); out.append(na); out.append(".byteOffset < "); out.append(nb);
                out.append(".byteOffset + "); out.append(nb); out.append(".byteLength && "); out.append(nb);
                out.append(".byteOffset < "); out.append(na); out.append(".byteOffset + "); out.append(na);
                out.append(".byteLength) throw new RangeError(\"distinct slice overlap: ");
                out.append(na); out.append(" and "); out.append(nb); out.append("\");\n");
            }
        }

        if any_slice_param || has_slice_ret {
            out.append("      let __gs_need = 16;\n");
            for pi in 0..params.len {
                if params[pi].fn_ != i { continue; }
                let pn = decl_str(pool, params[pi].name);
                let pt = trim_ws(decl_str(pool, params[pi].ty));
                if is_any_u8_slice(pt) {
                    out.append("      const __gs_b_");
                    out.append(pn);
                    out.append(" = __gs_toBytes(");
                    out.append(pn);
                    out.append("); __gs_need += 16 + __gs_b_");
                    out.append(pn);
                    out.append(".length;\n");
                } else if is_any_i64_slice(pt) {
                    out.append("      const __gs_b_");
                    out.append(pn);
                    out.append(" = new Uint8Array(");
                    out.append(pn);
                    out.append(".buffer, ");
                    out.append(pn);
                    out.append(".byteOffset, ");
                    out.append(pn);
                    out.append(".byteLength); __gs_need += 24 + __gs_b_");
                    out.append(pn);
                    out.append(".length;\n");
                }
            }
            out.append("      __gs_ensureScratch(__gs_need);\n");
            out.append("      const __gs_dv = new DataView(__gs_mem.buffer);\n");
            out.append("      const __gs_u8 = new Uint8Array(__gs_mem.buffer);\n");
            out.append("      let __gs_off = __gs_scratchBase;\n");
            if has_slice_ret {
                out.append("      const __gs_outLenPtr = __gs_off; __gs_off += 8;\n");
            }
            for pi in 0..params.len {
                if params[pi].fn_ != i { continue; }
                let pn = decl_str(pool, params[pi].name);
                let pt = trim_ws(decl_str(pool, params[pi].ty));
                if is_any_u8_slice(pt) {
                    out.append("      const __gs_s_");
                    out.append(pn);
                    out.append(" = __gs_off; __gs_off += 12;\n");
                    out.append("      const __gs_p_");
                    out.append(pn);
                    out.append(" = __gs_off; __gs_u8.set(__gs_b_");
                    out.append(pn);
                    out.append(", __gs_p_");
                    out.append(pn);
                    out.append("); __gs_off += __gs_b_");
                    out.append(pn);
                    out.append(".length;\n");
                    out.append("      __gs_dv.setUint32(__gs_s_");
                    out.append(pn);
                    out.append(", __gs_p_");
                    out.append(pn);
                    out.append(", true); __gs_dv.setBigInt64(__gs_s_");
                    out.append(pn);
                    out.append(" + 4, BigInt(__gs_b_");
                    out.append(pn);
                    out.append(".length), true);\n");
                } else if is_any_i64_slice(pt) {
                    out.append("      const __gs_s_");
                    out.append(pn);
                    out.append(" = __gs_off; __gs_off = (__gs_off + 19) & ~7;\n");
                    out.append("      const __gs_p_");
                    out.append(pn);
                    out.append(" = __gs_off; __gs_u8.set(__gs_b_");
                    out.append(pn);
                    out.append(", __gs_p_");
                    out.append(pn);
                    out.append("); __gs_off += __gs_b_");
                    out.append(pn);
                    out.append(".length;\n");
                    out.append("      __gs_dv.setUint32(__gs_s_");
                    out.append(pn);
                    out.append(", __gs_p_");
                    out.append(pn);
                    out.append(", true); __gs_dv.setBigInt64(__gs_s_");
                    out.append(pn);
                    out.append(" + 4, BigInt(");
                    out.append(pn);
                    out.append(".length), true);\n");
                }
            }
        }

        if ret_cnt == 0 { out.append("      __gs_ex."); }
        else { out.append("      const __gs_r = __gs_ex."); }
        out.append(fname);
        out.append("(");
        need_comma = false;
        for pi in 0..params.len {
            if params[pi].fn_ != i { continue; }
            if need_comma { out.append(", "); }
            let pn = decl_str(pool, params[pi].name);
            let pt = trim_ws(decl_str(pool, params[pi].ty));
            if is_any_u8_slice(pt) || is_any_i64_slice(pt) {
                out.append("__gs_s_");
                out.append(pn);
            } else if is_i64_like(pt) {
                out.append("BigInt(");
                out.append(pn);
                out.append(")");
            } else if pt == "bool" {
                out.append(pn);
                out.append(" ? 1 : 0");
            } else {
                out.append(pn);
            }
            need_comma = true;
        }
        if has_slice_ret {
            if need_comma { out.append(", "); }
            out.append("__gs_outLenPtr");
        }
        out.append(");\n");

        // Copy back mutations for any mutable `u8[:]` / `i64[:]` slice parameters.
        for pi in 0..params.len {
            if params[pi].fn_ != i { continue; }
            let pn = decl_str(pool, params[pi].name);
            let pt = trim_ws(decl_str(pool, params[pi].ty));
            if is_mut_u8_slice(pt) {
                out.append("      if (");
                out.append(pn);
                out.append(" instanceof Uint8Array) ");
                out.append(pn);
                out.append(".set(new Uint8Array(__gs_mem.buffer, __gs_p_");
                out.append(pn);
                out.append(", __gs_b_");
                out.append(pn);
                out.append(".length));\n");
            } else if is_mut_i64_slice(pt) {
                out.append("      if (");
                out.append(pn);
                out.append(" instanceof BigInt64Array) new Uint8Array(");
                out.append(pn);
                out.append(".buffer, ");
                out.append(pn);
                out.append(".byteOffset, ");
                out.append(pn);
                out.append(".byteLength).set(new Uint8Array(__gs_mem.buffer, __gs_p_");
                out.append(pn);
                out.append(", __gs_b_");
                out.append(pn);
                out.append(".length));\n");
            }
        }

        if has_slice_ret {
            out.append("      const __gs_ptr = __gs_r >>> 0;\n");
            out.append("      const __gs_rlen = Number(new DataView(__gs_mem.buffer).getBigInt64(__gs_outLenPtr, true));\n");
            out.append("      if (__gs_ptr === 0 || __gs_rlen <= 0) return new Uint8Array(0);\n");
            out.append("      if (__gs_ptr + __gs_rlen > __gs_mem.buffer.byteLength) throw new RangeError(\"gfork wasm: returned slice out of bounds\");\n");
            out.append("      return new Uint8Array(__gs_mem.buffer, __gs_ptr, __gs_rlen).slice();\n");
        } else if ret_cnt == 1 && ret_ty == "bool" {
            out.append("      return __gs_r !== 0;\n");
        } else if ret_cnt == 1 && ret_ty == "u64" {
            out.append("      return BigInt.asUintN(64, __gs_r);\n");
        } else if ret_cnt == 1 && ret_ty == "u32" {
            out.append("      return __gs_r >>> 0;\n");
        } else if ret_cnt == 1 {
            out.append("      return __gs_r;\n");
        }
        out.append("    },\n");
    }
    out.append("  };\n}\n");
    return ok_all;
}

// Emits zero-drift TypeScript declarations (`gfork.d.ts`) matching `emit_wasm_js`.
fn emit_wasm_dts(out: u8[>..]&) -> bool {
    var ok_all = true;
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let params = decl_params();
    let rets = decl_rets();

    out.append("// Auto-generated by packages/gfork_bridge/glue.goose from Goose reflection tables.\n");
    out.append("export interface GforkLoadOptions {\n");
    out.append("  scratchBytes?: number;\n");
    out.append("}\n\n");
    out.append("export interface GforkInstance {\n");
    out.append("  readonly memory: WebAssembly.Memory;\n");
    out.append("  readonly exports: WebAssembly.Exports;\n");
    out.append("  dispose(): void;\n");
    for i in 0..fns.len {
        if i >= locs.len || (locs[i].flags & FN_LOC_EXPORT) == 0 { continue; }
        let fname = base_ident(decl_str(pool, fns[i].name));
        let ffile = decl_str(pool, locs[i].file);
        let fline = locs[i].line;
        var ret_idx: i64 = -1;
        var ret_cnt: i64 = 0;
        for ri in 0..rets.len {
            if rets[ri].fn_ == i {
                if ret_idx < 0 { ret_idx = ri; }
                ret_cnt += 1;
            }
        }
        if ret_cnt > 1 {
            ok_all = false;
            check_error(ffile, fline, str("gfork_glue: export fn `", fname, "` has multiple returns (unsupported in WASM C-ABI)"));
            continue;
        }
        out.append("  ");
        out.append(fname);
        out.append("(");
        var need_comma = false;
        for pi in 0..params.len {
            if params[pi].fn_ != i { continue; }
            let pn = decl_str(pool, params[pi].name);
            let pt = decl_str(pool, params[pi].ty);
            let tt, ok = map_ts_type(pt);
            if !ok {
                ok_all = false;
                check_error(ffile, fline, str("gfork_glue: unsupported TS param type `", pt, "`"));
            }
            if need_comma { out.append(", "); }
            out.append(pn);
            out.append(": ");
            out.append(if ok { tt } else { "unknown" });
            need_comma = true;
        }
        out.append("): ");
        if ret_idx < 0 {
            out.append("void");
        } else {
            let rt, ok = map_ts_ret_type(decl_str(pool, rets[ret_idx].ty));
            if !ok {
                ok_all = false;
                check_error(ffile, fline, str("gfork_glue: unsupported TS return type `", decl_str(pool, rets[ret_idx].ty), "`"));
            }
            out.append(if ok { rt } else { "unknown" });
        }
        out.append(";\n");
    }
    out.append("}\n\n");
    out.append("export function loadGfork(\n");
    out.append("  source?: URL | string | Uint8Array | ArrayBuffer | WebAssembly.Module,\n");
    out.append("  imports?: WebAssembly.Imports,\n");
    out.append("  options?: GforkLoadOptions\n");
    out.append("): Promise<GforkInstance>;\n");
    return ok_all;
}

// Emits a WIT interface (`gfork.wit`) for external WASI 0.2/0.3 Component Model composition.
fn emit_wit(out: u8[>..]&, pkg_name: const u8[:] = "gfork:app") -> bool {
    var ok_all = true;
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let params = decl_params();
    let rets = decl_rets();

    out.append("// Auto-generated by packages/gfork_bridge/glue.goose from Goose reflection tables.\n");
    out.append("package ");
    out.append(pkg_name);
    out.append(";\n\ninterface exports {\n");
    for i in 0..fns.len {
        if i >= locs.len || (locs[i].flags & FN_LOC_EXPORT) == 0 { continue; }
        let fname = base_ident(decl_str(pool, fns[i].name));
        let ffile = decl_str(pool, locs[i].file);
        let fline = locs[i].line;
        var ret_idx: i64 = -1;
        var ret_cnt: i64 = 0;
        for ri in 0..rets.len {
            if rets[ri].fn_ == i {
                if ret_idx < 0 { ret_idx = ri; }
                ret_cnt += 1;
            }
        }
        if ret_cnt > 1 {
            ok_all = false;
            check_error(ffile, fline, str("gfork_glue: export fn `", fname, "` has multiple returns (unsupported in WIT)"));
            continue;
        }
        var has_wit_dist = false;
        for pi in 0..params.len {
            if params[pi].fn_ == i && (params[pi].isvar & 2) != 0 { has_wit_dist = true; break; }
        }
        if has_wit_dist {
            out.append("  /// @distinct: non-overlapping list<u8> contract enforced by Component Model value semantics\n");
        }
        out.append("  ");
        append_wit_ident(out, fname);
        out.append(": func(");
        var need_comma = false;
        for pi in 0..params.len {
            if params[pi].fn_ != i { continue; }
            let pn = decl_str(pool, params[pi].name);
            let pt = decl_str(pool, params[pi].ty);
            let wt, ok = map_wit_type(pt);
            if !ok {
                ok_all = false;
                check_error(ffile, fline, str("gfork_glue: unsupported WIT param type `", pt, "`"));
            }
            if need_comma { out.append(", "); }
            append_wit_ident(out, pn);
            out.append(": ");
            out.append(if ok { wt } else { "u32" });
            need_comma = true;
        }
        out.append(")");
        if ret_idx >= 0 {
            let wt, ok = map_wit_type(decl_str(pool, rets[ret_idx].ty));
            if !ok {
                ok_all = false;
                check_error(ffile, fline, str("gfork_glue: unsupported WIT return type `", decl_str(pool, rets[ret_idx].ty), "`"));
            }
            out.append(" -> ");
            out.append(if ok { wt } else { "u32" });
        }
        out.append(";\n");
    }
    out.append("}\n\nworld gfork-module {\n  export exports;\n}\n");
    return ok_all;
}

fn write_wasm_glue(js_path: const u8[:], dts_path: const u8[:], wit_path: const u8[:],
                   wasm_url: const u8[:] = "./gfork.wasm") {
    if js_path.len > 0 {
        var jb: u8[>..] = [];
        if emit_wasm_js(jb, wasm_url) && !write_file(js_path, jb) {
            check_error(js_path, 1, str("gfork_glue: failed to write ", js_path));
        }
    }
    if dts_path.len > 0 {
        var db: u8[>..] = [];
        if emit_wasm_dts(db) && !write_file(dts_path, db) {
            check_error(dts_path, 1, str("gfork_glue: failed to write ", dts_path));
        }
    }
    if wit_path.len > 0 {
        var wb: u8[>..] = [];
        if emit_wit(wb) && !write_file(wit_path, wb) {
            check_error(wit_path, 1, str("gfork_glue: failed to write ", wit_path));
        }
    }
}

// ---- Stage 47B: Canonical `gfork_abi.v1` JSON Emitter (Zero Per-Language C++ in `src/`) ----

fn append_json_escaped(out: u8[>..]&, s: const u8[:]) {
    for b in s {
        if b == '\\' { out.append("\\\\"); }
        else if b == '"' { out.append("\\\""); }
        else if b == '\n' { out.append("\\n"); }
        else if b == '\r' { out.append("\\r"); }
        else if b == '\t' { out.append("\\t"); }
        else if b < 32 {
            let hx = "0123456789abcdef";
            out.append("\\u00");
            out.push(hx[((b >> 4) & 15) as i64]);
            out.push(hx[(b & 15) as i64]);
        } else {
            out.push(b);
        }
    }
}

pure fn strip_ref_const(raw: const u8[:]) -> const u8[:] {
    let t0 = trim_ws(raw);
    let t1 = if t0.len >= 1 && t0[t0.len - 1] == '&' { trim_ws(t0[..t0.len - 1]) } else { t0 };
    return if t1.len > 6 && t1[0..6] == "const " { trim_ws(t1[6..]) } else { t1 };
}

pure fn is_typed_const_slice(raw: const u8[:]) -> bool {
    let t = trim_ws(raw);
    if t.len < 9 || t[0..6] != "const " { return false; }
    return (t.len >= 3 && t[t.len - 3..] == "[:]") || (t.len >= 2 && t[t.len - 2..] == "[]");
}

pure fn is_typed_mut_slice(raw: const u8[:]) -> bool {
    let t = trim_ws(raw);
    if t.len >= 6 && t[0..6] == "const " { return false; }
    return (t.len >= 3 && t[t.len - 3..] == "[:]") || (t.len >= 2 && t[t.len - 2..] == "[]");
}

pure fn slice_elem_type(raw: const u8[:]) -> const u8[:] {
    let t0 = trim_ws(raw);
    let t = if t0.len > 6 && t0[0..6] == "const " { trim_ws(t0[6..]) } else { t0 };
    if t.len >= 3 && t[t.len - 3..] == "[:]" { return trim_ws(t[..t.len - 3]); }
    if t.len >= 2 && t[t.len - 2..] == "[]" { return trim_ws(t[..t.len - 2]); }
    return t;
}

fn find_export_cname(pool: const u8[:], effs: const EffectRow[:], fn_idx: i64, fallback: const u8[:]) -> const u8[:] {
    for ef in effs {
        if ef.fn_ == fn_idx && ef.kind == EFFECT_EXPORT_CNAME {
            let nm = decl_str(pool, ef.detail);
            if nm.len > 0 { return nm; }
        }
    }
    return fallback;
}

fn find_effect_mask(effs: const EffectRow[:], fn_idx: i64) -> i64 {
    for ef in effs {
        if ef.fn_ == fn_idx && ef.kind == EFFECT_MASK { return ef.line; }
    }
    return 0;
}

fn find_struct_layout(pool: const u8[:], layouts: const DeclLayoutRow[:], sname: const u8[:]) -> i64, i64, bool {
    for ly in layouts {
        if decl_str(pool, ly.owner) == sname { return ly.size, ly.align, true; }
    }
    let bn = base_ident(sname);
    for ly in layouts {
        if base_ident(decl_str(pool, ly.owner)) == bn { return ly.size, ly.align, true; }
    }
    return 0, 1, false;
}

fn find_field_layout(pool: const u8[:], flayouts: const FieldLayoutRow[:], sname: const u8[:], fname: const u8[:]) -> i64, i64, i64, bool {
    for fl in flayouts {
        if decl_str(pool, fl.owner) == sname && decl_str(pool, fl.name) == fname {
            return fl.byte_offset, fl.size, fl.align, true;
        }
    }
    let bn = base_ident(sname);
    for fl in flayouts {
        if base_ident(decl_str(pool, fl.owner)) == bn && decl_str(pool, fl.name) == fname {
            return fl.byte_offset, fl.size, fl.align, true;
        }
    }
    return 0, 0, 1, false;
}

// Emits canonical deterministic `gfork_abi.v1` JSON from Stage-2 reflection tables, including
// Axiom A3 `is_checkfree` & `is_nonblocking_pure` proofs (for C# `[SuppressGCTransition]` and
// JDK 22+ Panama `Linker.Option.critical(true)`), flat C-ABI parameter descriptors, and exact POD layouts.
fn emit_abi_v1(out: u8[>..]&, lib_name: const u8[:] = "gfork", symbol_prefix: const u8[:] = "") -> bool {
    let pool     = decl_pool();
    let fns      = decl_fns();
    let locs     = decl_fn_locs();
    let effs     = decl_effects();
    let params   = decl_params();
    let rets     = decl_rets();
    let structs  = decl_structs();
    let fields   = decl_fields();
    let notes    = decl_notes();
    let layouts  = decl_layouts();
    let flayouts = decl_field_layouts();

    // Collect struct names referenced directly by any `export fn` signature (in addition to `#record` structs).
    var ref_structs: (const u8[:])[>..] = [];
    for i in 0..fns.len {
        if i >= locs.len || (locs[i].flags & FN_LOC_EXPORT) == 0 { continue; }
        for pi in 0..params.len {
            if params[pi].fn_ != i { continue; }
            let bt = base_ident(strip_ref_const(slice_elem_type(decl_str(pool, params[pi].ty))));
            if bt.len > 0 { ref_structs.push(bt); }
        }
        for ri in 0..rets.len {
            if rets[ri].fn_ != i { continue; }
            let bt = base_ident(strip_ref_const(slice_elem_type(decl_str(pool, rets[ri].ty))));
            if bt.len > 0 { ref_structs.push(bt); }
        }
    }
    // Fixed-point closure: transitively include nested struct types referenced by fields of exported structs.
    var grew = true;
    while grew {
        grew = false;
        for fi in 0..fields.len {
            let fow = base_ident(decl_str(pool, fields[fi].owner));
            var ow_in = false;
            for rn in ref_structs { if rn == fow { ow_in = true; break; } }
            if !ow_in { continue; }
            let ft = base_ident(strip_ref_const(slice_elem_type(decl_str(pool, fields[fi].ty))));
            if ft.len == 0 { continue; }
            var already = false;
            for rn in ref_structs { if rn == ft { already = true; break; } }
            if !already {
                ref_structs.push(ft);
                grew = true;
            }
        }
    }

    out.append("{\n  \"schema\": \"gfork_abi.v1\",\n  \"lib_name\": \"");
    append_json_escaped(out, lib_name);
    out.append("\",\n  \"symbol_prefix\": \"");
    append_json_escaped(out, symbol_prefix);
    out.append("\",\n  \"flat_c_abi\": true,\n  \"structs\": [");

    var s_emitted: i64 = 0;
    for si in 0..structs.len {
        let sname = decl_str(pool, structs[si].name);
        let bname = base_ident(sname);
        let is_rec = is_record_struct(pool, notes[..], sname);
        var is_ref = is_rec;
        if !is_ref {
            for rn in ref_structs {
                if rn == bname { is_ref = true; break; }
            }
        }
        if !is_ref { continue; }
        let ssz, sal, has_ly = find_struct_layout(pool, layouts[..], sname);
        if !is_rec && (!has_ly || ssz <= 0) { continue; }
        if s_emitted > 0 { out.append(","); }
        out.append("\n    {\n      \"name\": \"");
        append_json_escaped(out, bname);
        out.append("\",\n      \"qualified_name\": \"");
        append_json_escaped(out, sname);
        out.append("\",\n      \"c_name\": \"");
        append_json_escaped(out, bname);
        out.append("_g\",\n      \"is_record\": ");
        out.append(if is_rec { "true" } else { "false" });
        format(out, ",\n      \"size\": ", ssz, ",\n      \"align\": ", sal, ",\n      \"fields\": [");
        var f_emitted: i64 = 0;
        for fi in 0..fields.len {
            if decl_str(pool, fields[fi].owner) != sname { continue; }
            let fnm = decl_str(pool, fields[fi].name);
            let fty = trim_ws(decl_str(pool, fields[fi].ty));
            let foff, fsz, fal, _ = find_field_layout(pool, flayouts[..], sname, fnm);
            if f_emitted > 0 { out.append(","); }
            out.append("\n        {\"name\": \"");
            append_json_escaped(out, fnm);
            out.append("\", \"c_name\": \"");
            append_json_escaped(out, fnm);
            out.append("_g\", \"type\": \"");
            append_json_escaped(out, fty);
            format(out, "\", \"byte_offset\": ", foff, ", \"size\": ", fsz, ", \"align\": ", fal, "}");
            f_emitted += 1;
        }
        if f_emitted > 0 { out.append("\n      "); }
        out.append("]\n    }");
        s_emitted += 1;
    }
    if s_emitted > 0 { out.append("\n  "); }
    out.append("],\n  \"exports\": [");

    var e_emitted: i64 = 0;
    for i in 0..fns.len {
        if i >= locs.len || (locs[i].flags & FN_LOC_EXPORT) == 0 { continue; }
        let qname = decl_str(pool, fns[i].name);
        let bname = base_ident(qname);
        let raw_cname = find_export_cname(pool, effs[..], i, bname);
        var cname: u8[>..] = [];
        if symbol_prefix.len > 0 && !(raw_cname.len >= symbol_prefix.len && raw_cname[..symbol_prefix.len] == symbol_prefix) {
            cname.append(symbol_prefix);
        }
        cname.append(raw_cname);
        let is_cf = (locs[i].flags & FN_LOC_CHECKFREE) != 0;
        let is_nbp = (locs[i].flags & FN_LOC_NONBLOCKING_PURE) != 0;
        let emask = find_effect_mask(effs[..], i);

        if e_emitted > 0 { out.append(","); }
        out.append("\n    {\n      \"name\": \"");
        append_json_escaped(out, bname);
        out.append("\",\n      \"c_name\": \"");
        append_json_escaped(out, cname[..]);
        out.append("\",\n      \"is_checkfree\": ");
        out.append(if is_cf { "true" } else { "false" });
        out.append(",\n      \"is_nonblocking_pure\": ");
        out.append(if is_nbp { "true" } else { "false" });
        format(out, ",\n      \"effect_mask\": ", emask, ",\n      \"params\": [");

        var p_emitted: i64 = 0;
        for pi in 0..params.len {
            if params[pi].fn_ != i { continue; }
            let pn = decl_str(pool, params[pi].name);
            let pt = trim_ws(decl_str(pool, params[pi].ty));
            let csl = is_typed_const_slice(pt);
            let msl = is_typed_mut_slice(pt);
            let is_dist = (params[pi].isvar & 2) != 0;
            if p_emitted > 0 { out.append(","); }
            out.append("\n        {\"name\": \"");
            append_json_escaped(out, pn);
            out.append("\", \"type\": \"");
            append_json_escaped(out, pt);
            out.append("\", \"is_const_slice\": ");
            out.append(if csl { "true" } else { "false" });
            out.append(", \"is_mut_slice\": ");
            out.append(if msl { "true" } else { "false" });
            out.append(", \"is_distinct\": ");
            out.append(if is_dist { "true" } else { "false" });
            if csl || msl {
                out.append(", \"elem_type\": \"");
                append_json_escaped(out, slice_elem_type(pt));
                out.push('"');
            }
            out.push('}');
            p_emitted += 1;
        }
        if p_emitted > 0 { out.append("\n      "); }
        out.append("],\n      \"returns\": [");

        var r_emitted: i64 = 0;
        for ri in 0..rets.len {
            if rets[ri].fn_ != i { continue; }
            let rt = trim_ws(decl_str(pool, rets[ri].ty));
            let csl = is_typed_const_slice(rt);
            let msl = is_typed_mut_slice(rt);
            if r_emitted > 0 { out.append(","); }
            out.append("\n        {\"type\": \"");
            append_json_escaped(out, rt);
            out.append("\", \"is_const_slice\": ");
            out.append(if csl { "true" } else { "false" });
            out.append(", \"is_mut_slice\": ");
            out.append(if msl { "true" } else { "false" });
            if csl || msl {
                out.append(", \"elem_type\": \"");
                append_json_escaped(out, slice_elem_type(rt));
                out.push('"');
            }
            out.push('}');
            r_emitted += 1;
        }
        if r_emitted > 0 { out.append("\n      "); }
        out.append("]\n    }");
        e_emitted += 1;
    }
    if e_emitted > 0 { out.append("\n  "); }
    out.append("]\n}\n");
    return true;
}

fn write_abi_v1(out_path: const u8[:], lib_name: const u8[:] = "gfork", symbol_prefix: const u8[:] = "") {
    if out_path.len == 0 { return; }
    var buf: u8[>..] = [];
    if emit_abi_v1(buf, lib_name, symbol_prefix) && !write_file(out_path, buf[..]) {
        check_error(out_path, 1, str("gfork_glue: failed to write ", out_path));
    }
}
