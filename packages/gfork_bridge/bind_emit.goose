// Stage 47C: Umbrella Dispatcher for Pure-Goose Polyglot SDK Emitters (`packages/gfork_bridge/bind_emit.goose`).
namespace bind_emit;

import os, csr;
import abi_model, emit_csharp, emit_java, emit_python, emit_ts, emit_go, emit_rust;

fn emit_lang(lang: const u8[:], abi_path: const u8[:], out_dir: const u8[:], extra_out: u8[>..]&) -> bool {
    var abi_raw: u8[>..] = [];
    if !read_file(abi_path, abi_raw) { return false; }
    var model = abi_model::AbiModel {};
    var pool = csr::CsrBytes {};
    if !abi_model::parse_abi_v1(abi_raw[..], model, pool) { return false; }
    if !abi_model::validate_exports(model, pool) { return false; }

    var ok = true;
    var p_out: u8[>..] = [];
    if lang == "csharp" || lang == "all" {
        p_out.clear();
        if emit_csharp::emit(model, pool, out_dir, p_out) {
            if extra_out.len > 0 { extra_out.append(", "); }
            extra_out.append(p_out[..]);
        } else { ok = false; }
    }
    if lang == "java" || lang == "all" {
        p_out.clear();
        if emit_java::emit(model, pool, out_dir, p_out) {
            if extra_out.len > 0 { extra_out.append(", "); }
            extra_out.append(p_out[..]);
        } else { ok = false; }
    }
    if lang == "python" || lang == "all" {
        p_out.clear();
        if emit_python::emit(model, pool, out_dir, p_out) {
            if extra_out.len > 0 { extra_out.append(", "); }
            extra_out.append(p_out[..]);
        } else { ok = false; }
    }
    if lang == "ts" || lang == "all" {
        p_out.clear();
        if emit_ts::emit(model, pool, out_dir, p_out) {
            if extra_out.len > 0 { extra_out.append(", "); }
            extra_out.append(p_out[..]);
        } else { ok = false; }
    }
    if lang == "go" || lang == "all" {
        p_out.clear();
        if emit_go::emit(model, pool, out_dir, p_out) {
            if extra_out.len > 0 { extra_out.append(", "); }
            extra_out.append(p_out[..]);
        } else { ok = false; }
    }
    if lang == "rust" || lang == "all" {
        p_out.clear();
        if emit_rust::emit(model, pool, out_dir, p_out) {
            if extra_out.len > 0 { extra_out.append(", "); }
            extra_out.append(p_out[..]);
        } else { ok = false; }
    }
    return ok;
}
