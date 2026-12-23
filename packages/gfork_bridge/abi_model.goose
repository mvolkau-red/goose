// Stage 47C: Shared `gfork_abi.v1` JSON Parser & Case/Type Helpers (`packages/gfork_bridge/abi_model.goose`).
// Used by all 6 pure-Goose polyglot SDK emitters (`emit_{csharp,java,python,ts,go,rust}.goose`).
namespace abi_model;

import json, csr;

struct AbiField {
    struct_idx:  i64 = -1,
    name_idx:    i64 = -1,
    cname_idx:   i64 = -1,
    type_idx:    i64 = -1,
    byte_offset: i64 = 0,
    size:        i64 = 0,
    align:       i64 = 1,
}

struct AbiStruct {
    name_idx:  i64  = -1,
    cname_idx: i64  = -1,
    is_record: bool = false,
    size:      i64  = 0,
    align:     i64  = 1,
}

struct AbiParam {
    fn_idx:         i64  = -1,
    name_idx:       i64  = -1,
    type_idx:       i64  = -1,
    elem_type_idx:  i64  = -1,
    is_const_slice: bool = false,
    is_mut_slice:   bool = false,
    is_distinct:    bool = false,
}

struct AbiRet {
    fn_idx:         i64  = -1,
    type_idx:       i64  = -1,
    elem_type_idx:  i64  = -1,
    is_const_slice: bool = false,
    is_mut_slice:   bool = false,
}

struct AbiExport {
    name_idx:            i64  = -1,
    cname_idx:           i64  = -1,
    is_checkfree:        bool = false,
    is_nonblocking_pure: bool = false,
    effect_mask:         i64  = 0,
}

root struct AbiModel {
    lib_name:      u8[>..]        = [],
    symbol_prefix: u8[>..]        = [],
    flat_c_abi:    bool           = true,
    structs:       AbiStruct[>..] = [],
    fields:        AbiField[>..]  = [],
    exports:       AbiExport[>..] = [],
    params:        AbiParam[>..]  = [],
    rets:          AbiRet[>..]    = [],
}

fn sget(pool: const csr::CsrBytes&, idx: i64) -> const u8[:] {
    if idx < 0 || idx >= csr::csr_len(pool) { return ""; }
    return csr::csr_get(pool, idx);
}

fn spush(pool: csr::CsrBytes&, s: const u8[:]) -> i64 {
    return csr::csr_push(pool, s);
}

fn parse_abi_v1(raw: const u8[:], m: AbiModel&, pool: csr::CsrBytes&) -> bool {
    m.lib_name.clear();
    m.symbol_prefix.clear();
    m.flat_c_abi = true;
    m.structs.clear();
    m.fields.clear();
    m.exports.clear();
    m.params.clear();
    m.rets.clear();
    csr::csr_clear(pool);

    var r = json::reader(raw);
    if json::peek(r) != '{' { return false; }
    var sb: u8[>..] = [];
    var ok_schema = false;

    json::each_member(r) { key =>
        if key == "schema" {
            sb.clear();
            if json::read_string(r, sb) == "gfork_abi.v1" { ok_schema = true; }
        } else if key == "lib_name" {
            sb.clear();
            m.lib_name.append(json::read_string(r, sb));
        } else if key == "symbol_prefix" {
            sb.clear();
            m.symbol_prefix.append(json::read_string(r, sb));
        } else if key == "flat_c_abi" {
            m.flat_c_abi = json::read_bool(r);
        } else if key == "structs" {
            json::each_element(r) {
                let sidx = m.structs.len;
                var st = AbiStruct {};
                json::each_member(r) { sk =>
                    if sk == "name" { sb.clear(); st.name_idx = spush(pool, json::read_string(r, sb)); }
                    else if sk == "c_name" { sb.clear(); st.cname_idx = spush(pool, json::read_string(r, sb)); }
                    else if sk == "is_record" { st.is_record = json::read_bool(r); }
                    else if sk == "size" { st.size = json::read_int(r); }
                    else if sk == "align" { st.align = json::read_int(r); }
                    else if sk == "fields" {
                        json::each_element(r) {
                            var fl = AbiField { struct_idx: sidx };
                            json::each_member(r) { fk =>
                                if fk == "name" { sb.clear(); fl.name_idx = spush(pool, json::read_string(r, sb)); }
                                else if fk == "c_name" { sb.clear(); fl.cname_idx = spush(pool, json::read_string(r, sb)); }
                                else if fk == "type" { sb.clear(); fl.type_idx = spush(pool, json::read_string(r, sb)); }
                                else if fk == "byte_offset" { fl.byte_offset = json::read_int(r); }
                                else if fk == "size" { fl.size = json::read_int(r); }
                                else if fk == "align" { fl.align = json::read_int(r); }
                                else { json::skip(r); }
                            };
                            m.fields.push(fl);
                        };
                    } else { json::skip(r); }
                };
                m.structs.push(st);
            };
        } else if key == "exports" {
            json::each_element(r) {
                let fidx = m.exports.len;
                var ex = AbiExport {};
                json::each_member(r) { ek =>
                    if ek == "name" { sb.clear(); ex.name_idx = spush(pool, json::read_string(r, sb)); }
                    else if ek == "c_name" { sb.clear(); ex.cname_idx = spush(pool, json::read_string(r, sb)); }
                    else if ek == "is_checkfree" { ex.is_checkfree = json::read_bool(r); }
                    else if ek == "is_nonblocking_pure" { ex.is_nonblocking_pure = json::read_bool(r); }
                    else if ek == "effect_mask" { ex.effect_mask = json::read_int(r); }
                    else if ek == "params" {
                        json::each_element(r) {
                            var pm = AbiParam { fn_idx: fidx };
                            json::each_member(r) { pk =>
                                if pk == "name" { sb.clear(); pm.name_idx = spush(pool, json::read_string(r, sb)); }
                                else if pk == "type" { sb.clear(); pm.type_idx = spush(pool, json::read_string(r, sb)); }
                                else if pk == "elem_type" { sb.clear(); pm.elem_type_idx = spush(pool, json::read_string(r, sb)); }
                                else if pk == "is_const_slice" { pm.is_const_slice = json::read_bool(r); }
                                else if pk == "is_mut_slice" { pm.is_mut_slice = json::read_bool(r); }
                                else if pk == "is_distinct" { pm.is_distinct = json::read_bool(r); }
                                else { json::skip(r); }
                            };
                            m.params.push(pm);
                        };
                    } else if ek == "returns" {
                        json::each_element(r) {
                            var rt = AbiRet { fn_idx: fidx };
                            json::each_member(r) { rk =>
                                if rk == "type" { sb.clear(); rt.type_idx = spush(pool, json::read_string(r, sb)); }
                                else if rk == "elem_type" { sb.clear(); rt.elem_type_idx = spush(pool, json::read_string(r, sb)); }
                                else if rk == "is_const_slice" { rt.is_const_slice = json::read_bool(r); }
                                else if rk == "is_mut_slice" { rt.is_mut_slice = json::read_bool(r); }
                                else { json::skip(r); }
                            };
                            m.rets.push(rt);
                        };
                    } else { json::skip(r); }
                };
                m.exports.push(ex);
            };
        } else {
            json::skip(r);
        }
    };
    return ok_schema && json::finish(r);
}

fn to_pascal(s: const u8[:], out: u8[>..]&) {
    out.clear();
    var cap = true;
    for c in s {
        if c == '_' || c == '-' || c == '.' || c == ' ' {
            cap = true;
            continue;
        }
        if cap && c >= 'a' && c <= 'z' {
            out.push(c - 32);
        } else {
            out.push(c);
        }
        cap = false;
    }
    if out.len == 0 { out.append("Gfork"); }
}

fn to_camel(s: const u8[:], out: u8[>..]&) {
    to_pascal(s, out);
    if out.len > 0 && out[0] >= 'A' && out[0] <= 'Z' {
        out[0] = out[0] + 32;
    }
}

pure fn strip_ref(t: const u8[:]) -> const u8[:], bool, bool {
    var a: i64 = 0;
    var b = t.len;
    while a < b && (t[a] == ' ' || t[a] == '\t') { a += 1; }
    while b > a && (t[b - 1] == ' ' || t[b - 1] == '\t') { b -= 1; }
    var is_ref = false;
    var is_const = false;
    if b > a && t[b - 1] == '&' {
        is_ref = true;
        b -= 1;
        while b > a && (t[b - 1] == ' ' || t[b - 1] == '\t') { b -= 1; }
    }
    if b - a > 6 && t[a..a + 6] == "const " {
        is_const = true;
        a += 6;
        while a < b && (t[a] == ' ' || t[a] == '\t') { a += 1; }
    }
    return t[a..b], is_ref, is_const;
}

pure fn is_scalar(t: const u8[:]) -> bool {
    return t == "i8" || t == "i16" || t == "i32" || t == "i64"
        || t == "u8" || t == "u16" || t == "u32" || t == "u64"
        || t == "f32" || t == "f64" || t == "bool";
}

// Single return value index (or -1 if void)
fn first_ret_idx(m: const AbiModel&, fn_idx: i64) -> i64 {
    for i in 0..m.rets.len {
        if m.rets[i].fn_idx == fn_idx { return i; }
    }
    return -1;
}

fn ret_count(m: const AbiModel&, fn_idx: i64) -> i64 {
    var n: i64 = 0;
    for r in m.rets {
        if r.fn_idx == fn_idx { n += 1; }
    }
    return n;
}

fn has_any_slice_param(m: const AbiModel&, fn_idx: i64) -> bool {
    for pm in m.params {
        if pm.fn_idx == fn_idx && (pm.is_const_slice || pm.is_mut_slice) { return true; }
    }
    return false;
}

fn is_slice_ret(m: const AbiModel&, ridx: i64) -> bool {
    return ridx >= 0 && (m.rets[ridx].is_const_slice || m.rets[ridx].is_mut_slice);
}

pure fn scalar_size(t: const u8[:]) -> i64 {
    if t == "i8" || t == "u8" || t == "bool" { return 1; }
    if t == "i16" || t == "u16" { return 2; }
    if t == "i32" || t == "u32" || t == "f32" { return 4; }
    if t == "i64" || t == "u64" || t == "f64" { return 8; }
    return 0;
}

fn has_struct(m: const AbiModel&, pool: const csr::CsrBytes&, name: const u8[:]) -> bool {
    for st in m.structs {
        if sget(pool, st.name_idx) == name { return true; }
    }
    return false;
}

fn has_byval_struct_sig(m: const AbiModel&, pool: const csr::CsrBytes&) -> bool {
    for pm in m.params {
        if pm.is_const_slice || pm.is_mut_slice { continue; }
        let base, is_ref, _ = strip_ref(sget(pool, pm.type_idx));
        if !is_ref && has_struct(m, pool, base) { return true; }
    }
    for rt in m.rets {
        if rt.is_const_slice || rt.is_mut_slice { continue; }
        let base, is_ref, _ = strip_ref(sget(pool, rt.type_idx));
        if !is_ref && has_struct(m, pool, base) { return true; }
    }
    return false;
}

fn validate_exports(m: const AbiModel&, pool: const csr::CsrBytes&) -> bool {
    for fi in 0..m.exports.len {
        if ret_count(m, fi) > 1 {
            let fnm = sget(pool, m.exports[fi].name_idx);
            eprint("goose bindgen: multi-return export `", fnm, "` is unsupported in flat C-ABI");
            return false;
        }
    }
    return true;
}
