// Stage 50A-1 (`CP-182`): `vsimd`-accelerated shared TLA+ text, comment, EXTENDS/INSTANCE & `.cfg` utilities.
// Single canonical source of truth unifying duplicated comment strippers, EXTENDS walkers, and `.cfg`
// parsers across `tools/tla/auto.goose` and `packages/gfork_tla/{core,review,shrink}.goose`.
// Soundness: nested `(* (* ... *) *)` comments are tracked via an explicit depth counter (NEVER XOR-clmul!).
import std;
import vsimd;
import csr;

namespace tla_text;

pure inline fn is_ident(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

pure fn is_std_mod(nm: const u8[:]) -> bool {
    return nm == "Naturals" || nm == "Integers" || nm == "Reals" || nm == "Sequences" ||
           nm == "FiniteSets" || nm == "TLC" || nm == "TLCExt" || nm == "Bags" || nm == "BagsExt" ||
           nm == "Json" || nm == "Randomization" || nm == "SequencesExt" || nm == "FiniteSetsExt" ||
           nm == "Functions" || nm == "Relation" || nm == "Graphs";
}

pure fn is_cfg_keyword(tok: const u8[:]) -> bool {
    return tok == "SPECIFICATION" || tok == "INIT" || tok == "NEXT"
        || tok == "CONSTANT" || tok == "CONSTANTS"
        || tok == "INVARIANT" || tok == "INVARIANTS"
        || tok == "PROPERTY" || tok == "PROPERTIES"
        || tok == "CONSTRAINT" || tok == "CONSTRAINTS"
        || tok == "ACTION_CONSTRAINT" || tok == "ACTION_CONSTRAINTS"
        || tok == "SYMMETRY" || tok == "VIEW" || tok == "CHECK_DEADLOCK"
        || tok == "ALIAS" || tok == "POSTCONDITION" || tok == "TERMINAL"
        || tok == "OVERRIDE" || tok == "CHECK_COVERAGE";
}

// 32-byte SIMD scan for the next byte in `{\n, \r, ", (, \}` starting at `pos`.
// Guarantees zero page-over-read past `src.len` (scalar tail for final `< 32` bytes).
pure fn find_special_tla(src: const u8[:], pos: i64) -> i64 {
    var i = pos;
    let v_nl = vsimd::splat_u8x32('\n');
    let v_cr = vsimd::splat_u8x32('\r');
    let v_qt = vsimd::splat_u8x32('"');
    let v_lp = vsimd::splat_u8x32('(');
    let v_bs = vsimd::splat_u8x32('\\');
    while i + 32 <= src.len {
        let blk = vsimd::load_u8x32(src, i);
        let bits = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(blk, v_nl))
                 | vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(blk, v_cr))
                 | vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(blk, v_qt))
                 | vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(blk, v_lp))
                 | vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(blk, v_bs));
        if bits != 0 { return i + ctz(bits); }
        i += 32;
    }
    while i < src.len {
        let c = src[i];
        if c == '\n' || c == '\r' || c == '"' || c == '(' || c == '\\' { return i; }
        i += 1;
    }
    return src.len;
}

// 32-byte SIMD scan inside block comments for `{\n, (, *}`.
pure fn find_special_blk(src: const u8[:], pos: i64) -> i64 {
    var i = pos;
    let v_nl = vsimd::splat_u8x32('\n');
    let v_lp = vsimd::splat_u8x32('(');
    let v_st = vsimd::splat_u8x32('*');
    while i + 32 <= src.len {
        let blk = vsimd::load_u8x32(src, i);
        let bits = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(blk, v_nl))
                 | vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(blk, v_lp))
                 | vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(blk, v_st));
        if bits != 0 { return i + ctz(bits); }
        i += 32;
    }
    while i < src.len {
        let c = src[i];
        if c == '\n' || c == '(' || c == '*' { return i; }
        i += 1;
    }
    return src.len;
}

// Comment-stripped TLA+/.cfg normalizer preserving indentation, string literals,
// semantic `\* @...` annotation comments, and (optionally) verbatim PlusCal `(* --algorithm ... *)` blocks.
fn normalize_tla(src: const u8[:], out: u8[>..]&, preserve_pcal: bool = true) {
    out.clear();
    var line: u8[>..] = [];
    var block_depth: i64 = 0;
    var i: i64 = 0;
    while i < src.len {
        line.clear();
        var in_str = false;
        while i < src.len && src[i] != '\n' {
            if block_depth > 0 {
                let nxt = find_special_blk(src, i);
                if nxt > i {
                    let nsp = nxt - i;
                    for _ in 0..nsp { line.push(' '); }
                    i = nxt;
                    if i >= src.len || src[i] == '\n' { break; }
                }
                let c = src[i];
                if c == '(' && i + 1 < src.len && src[i + 1] == '*' {
                    block_depth += 1;
                    line.push(' '); line.push(' ');
                    i += 2;
                    continue;
                }
                if c == '*' && i + 1 < src.len && src[i + 1] == ')' {
                    block_depth -= 1;
                    line.push(' '); line.push(' ');
                    i += 2;
                    continue;
                }
                line.push(' ');
                i += 1;
                continue;
            }
            if in_str {
                let c = src[i];
                if c == '\r' { i += 1; continue; }
                line.push(c);
                if c == '\\' && i + 1 < src.len && src[i + 1] != '\n' {
                    i += 1;
                    if src[i] != '\r' { line.push(src[i]); }
                    i += 1;
                    continue;
                }
                if c == '"' { in_str = false; }
                i += 1;
                continue;
            }
            // SIMD fast bulk copy of plain code run until next special byte!
            let nxt = find_special_tla(src, i);
            if nxt > i {
                line.append(src[i..nxt]);
                i = nxt;
                if i >= src.len || src[i] == '\n' { break; }
            }
            let c = src[i];
            if c == '\r' { i += 1; continue; }
            if c == '"' {
                in_str = true;
                line.push(c);
                i += 1;
                continue;
            }
            if c == '(' && i + 1 < src.len && src[i + 1] == '*' {
                if preserve_pcal {
                    var scan = i + 2;
                    var bdep: i64 = 1;
                    while scan < src.len && bdep > 0 {
                        let snext = find_special_blk(src, scan);
                        scan = snext;
                        if scan >= src.len { break; }
                        if src[scan] == '(' && scan + 1 < src.len && src[scan + 1] == '*' { bdep += 1; scan += 2; continue; }
                        if src[scan] == '*' && scan + 1 < src.len && src[scan + 1] == ')' { bdep -= 1; scan += 2; continue; }
                        scan += 1;
                    }
                    let blk = src[i..scan];
                    if find_bytes(blk, "--algorithm") >= 0 || find_bytes(blk, "--fair") >= 0 {
                        while i < scan {
                            if src[i] == '\r' { i += 1; continue; }
                            if src[i] == '\n' {
                                var le0 = line.len;
                                while le0 > 0 && (line[le0 - 1] == ' ' || line[le0 - 1] == '\t') { le0 -= 1; }
                                if le0 > 0 { out.append(line[..le0]); out.push('\n'); }
                                line.clear();
                                i += 1;
                                continue;
                            }
                            line.push(src[i]);
                            i += 1;
                        }
                        continue;
                    }
                }
                block_depth += 1;
                line.push(' '); line.push(' ');
                i += 2;
                continue;
            }
            if c == '\\' && i + 1 < src.len && src[i + 1] == '*' {
                var k = i + 2;
                while k < src.len && (src[k] == ' ' || src[k] == '\t') { k += 1; }
                if k < src.len && src[k] == '@' {
                    while i < src.len && src[i] != '\n' {
                        if src[i] != '\r' { line.push(src[i]); }
                        i += 1;
                    }
                    break;
                }
                while i < src.len && src[i] != '\n' { i += 1; }
                break;
            }
            line.push(c);
            i += 1;
        }
        if i < src.len && src[i] == '\n' { i += 1; }
        var le = line.len;
        while le > 0 && (line[le - 1] == ' ' || line[le - 1] == '\t') { le -= 1; }
        if le > 0 {
            out.append(line[..le]);
            out.push('\n');
        }
    }
}

// Extracts module names referenced by `EXTENDS M1, M2` or `[LOCAL] INSTANCE M` from comment-stripped TLA+ text.
fn extract_deps_norm(norm: const u8[:], skip_std: bool, out_mods: csr::CsrBytes&) {
    csr::csr_clear(out_mods);
    var i: i64 = 0;
    while i < norm.len {
        if norm[i] == '"' {
            i += 1;
            while i < norm.len && norm[i] != '"' {
                if norm[i] == '\\' && i + 1 < norm.len { i += 2; continue; }
                i += 1;
            }
            if i < norm.len { i += 1; }
            continue;
        }
        if is_ident(norm[i]) {
            let s = i;
            while i < norm.len && is_ident(norm[i]) { i += 1; }
            let tok = norm[s..i];
            if tok == "EXTENDS" {
                var p = i;
                loop {
                    while p < norm.len && (norm[p] == ' ' || norm[p] == '\t' || norm[p] == '\n') { p += 1; }
                    if p >= norm.len || !is_ident(norm[p]) { break; }
                    let ms = p;
                    while p < norm.len && is_ident(norm[p]) { p += 1; }
                    let mn = norm[ms..p];
                    if mn == "VARIABLES" || mn == "VARIABLE" || mn == "CONSTANTS" || mn == "CONSTANT"
                        || mn == "LOCAL" || mn == "ASSUME" || mn == "THEOREM" || mn == "RECURSIVE" { break; }
                    if (!skip_std || !is_std_mod(mn)) && csr::csr_find(out_mods, mn) < 0 {
                        let _ = csr::csr_push(out_mods, mn);
                    }
                    while p < norm.len && (norm[p] == ' ' || norm[p] == '\t' || norm[p] == '\n') { p += 1; }
                    if p < norm.len && norm[p] == ',' { p += 1; continue; }
                    break;
                }
                i = p;
                continue;
            }
            if tok == "INSTANCE" {
                var p = i;
                while p < norm.len && (norm[p] == ' ' || norm[p] == '\t' || norm[p] == '\n') { p += 1; }
                if p < norm.len && is_ident(norm[p]) {
                    let ms = p;
                    while p < norm.len && is_ident(norm[p]) { p += 1; }
                    let mn = norm[ms..p];
                    if (!skip_std || !is_std_mod(mn)) && csr::csr_find(out_mods, mn) < 0 {
                        let _ = csr::csr_push(out_mods, mn);
                    }
                }
                i = p;
                continue;
            }
            continue;
        }
        i += 1;
    }
}

fn extract_deps_raw(raw_src: const u8[:], skip_std: bool, out_mods: csr::CsrBytes&) {
    var norm: u8[>..] = [];
    normalize_tla(raw_src, norm, false);
    extract_deps_norm(norm[..], skip_std, out_mods);
}

// Split normalized `.cfg` into non-invariant graph directives (`graph_cfg_out`)
// and ordered `.cfg` invariant names (`inv_buf`, `inv_s`, `inv_e`).
fn split_cfg_invariants(norm_cfg: const u8[:], graph_cfg_out: u8[>..]&,
                        inv_buf: u8[>..]&, inv_s: i64[>..]&, inv_e: i64[>..]&) {
    graph_cfg_out.clear();
    inv_buf.clear();
    inv_s.clear();
    inv_e.clear();
    var in_inv = false;
    var i: i64 = 0;
    while i < norm_cfg.len {
        let ls = i;
        while i < norm_cfg.len && norm_cfg[i] != '\n' { i += 1; }
        let le = i;
        if i < norm_cfg.len { i += 1; }
        var p = ls;
        while p < le && (norm_cfg[p] == ' ' || norm_cfg[p] == '\t') { p += 1; }
        if p >= le { continue; }
        if p + 1 < le && norm_cfg[p] == '\\' && norm_cfg[p + 1] == '*' {
            graph_cfg_out.append(norm_cfg[ls..le]);
            graph_cfg_out.push('\n');
            continue;
        }
        let w0 = p;
        while p < le && is_ident(norm_cfg[p]) { p += 1; }
        let w = norm_cfg[w0..p];
        if w == "INVARIANT" || w == "INVARIANTS" {
            in_inv = true;
            while p < le {
                while p < le && (norm_cfg[p] == ' ' || norm_cfg[p] == '\t') { p += 1; }
                if p >= le || (p + 1 < le && norm_cfg[p] == '\\' && norm_cfg[p + 1] == '*') { break; }
                let ns = p;
                while p < le && is_ident(norm_cfg[p]) { p += 1; }
                if p > ns {
                    let nm = norm_cfg[ns..p];
                    if is_cfg_keyword(nm) {
                        in_inv = false;
                        graph_cfg_out.append(norm_cfg[ns..le]);
                        graph_cfg_out.push('\n');
                        break;
                    }
                    inv_s.push(inv_buf.len);
                    inv_buf.append(nm);
                    inv_e.push(inv_buf.len);
                } else {
                    p += 1;
                }
            }
            continue;
        }
        if is_cfg_keyword(w) {
            in_inv = false;
            graph_cfg_out.append(norm_cfg[ls..le]);
            graph_cfg_out.push('\n');
            continue;
        }
        if in_inv {
            var q = ls;
            while q < le {
                while q < le && (norm_cfg[q] == ' ' || norm_cfg[q] == '\t') { q += 1; }
                if q >= le || (q + 1 < le && norm_cfg[q] == '\\' && norm_cfg[q + 1] == '*') { break; }
                let ns = q;
                while q < le && is_ident(norm_cfg[q]) { q += 1; }
                if q > ns {
                    let nm = norm_cfg[ns..q];
                    if is_cfg_keyword(nm) {
                        in_inv = false;
                        graph_cfg_out.append(norm_cfg[ns..le]);
                        graph_cfg_out.push('\n');
                        break;
                    }
                    inv_s.push(inv_buf.len);
                    inv_buf.append(nm);
                    inv_e.push(inv_buf.len);
                } else {
                    q += 1;
                }
            }
            continue;
        }
        graph_cfg_out.append(norm_cfg[ls..le]);
        graph_cfg_out.push('\n');
    }
}
