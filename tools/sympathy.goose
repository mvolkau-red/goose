// Stage 43E MEVE Core: `goose query sympathy` CLI (`tools/sympathy.goose`)
// Usage:
//   goose run tools/sympathy.goose -- <file.goose> [--format=text|json] [--profile=<jsonl>] [--dsb-max-bytes=4096]
//
// Audits:
//   1. Struct `allocated_bytes` vs `z3_entropy_bits` & padding waste + `>64 B` `#hot` struct warnings
//   2. `>4 KiB` DSB (uop-cache) hot loop-body heuristic warnings
//   3. 7-class `prof::triage_bottleneck` roofline guidance when `--profile=<jsonl>` is provided
// Zero C++ edits, 100% pure Goose.

import std, os, json;
import gfork_pack from "../packages/gfork_pack";

struct SymStructInfo {
    name_off:        i64  = 0,
    name_len:        i64  = 0,
    line:            i64  = 1,
    is_hot:          bool = false,
    alloc_bytes:     i64  = 0,
    sum_field_bytes: i64  = 0,
    pad_bytes:       i64  = 0,
    z3_entropy_bits: i64  = 0,
    n_fields:        i64  = 0,
    n_cold:          i64  = 0,
    n_mono:          i64  = 0,
}

struct SymLoopWarn {
    name_off:  i64 = 0,
    name_len:  i64 = 0,
    line:      i64 = 1,
    est_bytes: i64 = 0,
}

pure fn scalar_size_align(ty: const u8[:]) -> i64, i64 {
    if ty == "bool" || ty == "u8" || ty == "i8" { return 1, 1; }
    if ty == "u16" || ty == "i16" { return 2, 2; }
    if ty == "u32" || ty == "i32" || ty == "f32" { return 4, 4; }
    if ty == "u64" || ty == "i64" || ty == "f64" { return 8, 8; }
    if ty == "u128" || ty == "i128" { return 16, 16; }
    if ends_with(ty, "[>..]") || ends_with(ty, "[:]") { return 16, 8; }
    return 8, 8;
}

pure fn type_size_align(ty0: const u8[:]) -> i64, i64 {
    let ty = gfork_pack::trim_ws(ty0);
    if ends_with(ty, "[>..]") || ends_with(ty, "[:]") { return 16, 8; }
    let lb = find_byte(ty, '[');
    let rb = find_byte(ty, ']');
    if lb > 0 && rb > lb + 1 {
        let cnt, ok = parse_int(ty[lb + 1..rb]);
        if ok && cnt > 0 {
            let es, ea = scalar_size_align(gfork_pack::trim_ws(ty[..lb]));
            return es * cnt, ea;
        }
    }
    return scalar_size_align(ty);
}

pure fn align_up(off: i64, al: i64) -> i64 {
    let a = if al <= 1 { 1 } else { al };
    return ((off + a - 1) / a) * a;
}

fn scan_source(src: const u8[:], dsb_max_bytes: i64, names: u8[>..]&,
               structs_out: SymStructInfo[>..]&, loops_out: SymLoopWarn[>..]&) {
    var line_no: i64 = 0;
    var pending_hot = false;
    var in_struct = false;
    var cur = SymStructInfo {};
    var cur_inv: u8[>..] = [];
    var cur_off: i64 = 0;
    var cur_max_align: i64 = 1;
    var cur_fnames: (const u8[:])[>..] = [];
    var cur_ftys: (const u8[:])[>..] = [];

    // Track `#hot` / `simd fn` loop body byte-size estimates (~48 B machine code per source line).
    var in_hot_fn = false;
    var hot_fn_name: u8[>..] = [];
    var hot_fn_line: i64 = 1;
    var hot_fn_depth: i64 = 0;
    var loop_lines: i64 = 0;
    var in_loop = false;
    var loop_depth: i64 = 0;
    var loop_start_line: i64 = 1;

    each_split(src, '\n') { raw =>
        line_no += 1;
        let ln0 = if raw.len > 0 && raw[raw.len - 1] == '\r' { raw[..raw.len - 1] } else { raw };
        let cm = find_bytes(ln0, "//");
        let ln = gfork_pack::trim_ws(if cm >= 0 { ln0[..cm] } else { ln0 });
        if ln.len > 0 {
            if ln == "#hot" || ln == "@hot" || starts_with(ln, "#hot ") || starts_with(ln, "@hot ") {
                pending_hot = true;
            } else if in_struct {
                if starts_with(ln, "}") {
                    cur.alloc_bytes = align_up(cur_off, cur_max_align);
                    cur.pad_bytes = if cur.alloc_bytes > cur.sum_field_bytes { cur.alloc_bytes - cur.sum_field_bytes } else { 0 };
                    var zbits: i64 = 0;
                    for fi in 0..cur_fnames.len {
                        let _, bw, _ = gfork_pack::resolve_field_pack_spec(cur_inv[..], cur_fnames[fi], cur_ftys[fi]);
                        zbits += bw;
                    }
                    cur.z3_entropy_bits = zbits;
                    structs_out.push(cur);
                    in_struct = false;
                    cur = SymStructInfo {};
                    cur_inv.clear();
                    cur_fnames.clear();
                    cur_ftys.clear();
                } else {
                    each_split(ln, ',') { raw_f =>
                        var fln = gfork_pack::trim_ws(raw_f);
                        if fln.len > 0 {
                            if starts_with(fln, "#cold ") { cur.n_cold += 1; fln = gfork_pack::trim_ws(fln[6..]); }
                            if starts_with(fln, "#mono ") { cur.n_mono += 1; fln = gfork_pack::trim_ws(fln[6..]); }
                            if starts_with(fln, "sealed ") { fln = gfork_pack::trim_ws(fln[7..]); }
                            let col = find_byte(fln, ':');
                            if col > 0 {
                                let fnm = gfork_pack::trim_ws(fln[..col]);
                                var rest = gfork_pack::trim_ws(fln[col + 1..]);
                                let eqp = find_byte(rest, '=');
                                if eqp >= 0 { rest = gfork_pack::trim_ws(rest[..eqp]); }
                                let fsz, fal = type_size_align(rest);
                                cur_off = align_up(cur_off, fal) + fsz;
                                if fal > cur_max_align { cur_max_align = fal; }
                                cur.sum_field_bytes += fsz;
                                cur.n_fields += 1;
                                cur_fnames.push(fnm);
                                cur_ftys.push(rest);
                            }
                        }
                    };
                }
            } else {
                let sp = find_bytes(ln, "struct ");
                if sp >= 0 && (sp == 0 || starts_with(ln, "sealed ") || starts_with(ln, "soa ") || starts_with(ln, "root ")) && find_byte(ln, '{') >= 0 {
                    let after = gfork_pack::trim_ws(ln[sp + 7..]);
                    var ne: i64 = 0;
                    while ne < after.len && after[ne] != ' ' && after[ne] != '{' && after[ne] != '<' { ne += 1; }
                    let noff = names.len;
                    names.append(after[..ne]);
                    cur = SymStructInfo { name_off: noff, name_len: ne, line: line_no, is_hot: pending_hot };
                    cur_inv.clear();
                    let inv_p = find_bytes(after, "invariant ");
                    let lb_p = find_byte(after, '{');
                    if inv_p >= 0 && lb_p > inv_p + 10 {
                        cur_inv.append(gfork_pack::trim_ws(after[inv_p + 10..lb_p]));
                    }
                    cur_off = 0;
                    cur_max_align = 1;
                    cur_fnames.clear();
                    cur_ftys.clear();
                    in_struct = true;
                    pending_hot = false;
                } else {
                    if !in_hot_fn {
                        let fp = find_bytes(ln, "fn ");
                        if fp >= 0 && (pending_hot || starts_with(ln, "simd fn ")) {
                            let after = gfork_pack::trim_ws(ln[fp + 3..]);
                            var ne: i64 = 0;
                            while ne < after.len && after[ne] != '(' && after[ne] != '<' && after[ne] != ' ' { ne += 1; }
                            hot_fn_name.clear();
                            hot_fn_name.append(after[..ne]);
                            hot_fn_line = line_no;
                            in_hot_fn = true;
                            hot_fn_depth = 0;
                            in_loop = false;
                            loop_lines = 0;
                            pending_hot = false;
                        } else {
                            pending_hot = false;
                        }
                    }
                    if in_hot_fn {
                        if !in_loop && (starts_with(ln, "while ") || starts_with(ln, "for ") || starts_with(ln, "loop ")) {
                            in_loop = true;
                            loop_depth = hot_fn_depth;
                            loop_lines = 0;
                            loop_start_line = line_no;
                        }
                        for ch in ln {
                            if ch == '{' { hot_fn_depth += 1; }
                            else if ch == '}' { hot_fn_depth -= 1; }
                        }
                        if in_loop {
                            loop_lines += 1;
                            if hot_fn_depth <= loop_depth {
                                let est = loop_lines * 48;
                                if est > dsb_max_bytes {
                                    let loff = names.len;
                                    names.append(hot_fn_name[..]);
                                    loops_out.push(SymLoopWarn { name_off: loff, name_len: hot_fn_name.len, line: loop_start_line, est_bytes: est });
                                }
                                in_loop = false;
                            }
                        }
                        if hot_fn_depth <= 0 && find_byte(ln, '}') >= 0 {
                            in_hot_fn = false;
                        }
                    }
                }
            }
        }
    };
}

pure fn bottleneck_advice(cls: const u8[:]) -> const u8[:] {
    if cls == "ALLOC" { return "Hoist scratch vectors / embed fixed POD workspaces (0 heap allocs/op)"; }
    if cls == "BRANCH" { return "Replace branch chains with SWAR/branchless CMOV or PtrHash table"; }
    if cls == "LLC_LAT" { return "Apply ilp::interleave_coro_fn<8> AMAC prefetching + BitPackedSoA"; }
    if cls == "MEM_BW" { return "Compress hot columns via gfork_pack::emit_bitpacked_soa or SplitSoA"; }
    if cls == "GPU_OVHD" { return "Raise gpu_min_morsels (>= 64) or batch kernels to amortize PCIe/WDDM"; }
    if cls == "WAIT" { return "Check USL beta retrograde scaling and cap workers via SafetyCtrl"; }
    return "Vectorize hot inner loops with vsimd / AVX2 FMA";
}

fn main() {
    let av = args();
    var target: u8[>..] = [];
    var prof_path: u8[>..] = [];
    var as_json = false;
    var dsb_max: i64 = 4096;
    var max_hot: i64 = 64;
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        if a == "--format=json" { as_json = true; i += 1; continue; }
        if a == "--format=text" { as_json = false; i += 1; continue; }
        if starts_with(a, "--profile=") { prof_path.clear(); prof_path.append(a[10..]); i += 1; continue; }
        if a == "--profile" && i + 1 < av.len { prof_path.clear(); prof_path.append(av[i + 1]); i += 2; continue; }
        if starts_with(a, "--dsb-max-bytes=") {
            let v, ok = parse_int(a[16..]);
            if ok && v > 0 { dsb_max = v; }
            i += 1; continue;
        }
        if starts_with(a, "--max-hot-bytes=") {
            let v, ok = parse_int(a[16..]);
            if ok && v > 0 { max_hot = v; }
            i += 1; continue;
        }
        if a == "--asm" {
            eprint("sympathy: --asm inspection is not yet implemented; using source-level DSB heuristic");
            i += 1; continue;
        }
        if !starts_with(a, "-") && target.len == 0 { target.append(a); }
        i += 1;
    }
    if target.len == 0 {
        eprint("usage: goose run tools/sympathy.goose -- <file.goose> [--format=text|json] [--profile=<jsonl>]");
        exit(2);
    }
    var src: u8[>..] = [];
    if !read_file(target[..], src) {
        eprint("sympathy: cannot read `", target[..], "`");
        exit(1);
    }

    var names: u8[>..] = [];
    var structs: SymStructInfo[>..] = [];
    var loops: SymLoopWarn[>..] = [];
    scan_source(src[..], dsb_max, names, structs, loops);

    var prof_recs: u8[>..] = [];
    let has_prof = prof_path.len > 0 && read_file(prof_path[..], prof_recs);

    var out: u8[>..] = [];
    var n_hot_warns: i64 = 0;
    if as_json {
        out.append("{\"tool\":\"goose-query-sympathy\",\"file\":");
        json::format_string(out, target[..]);
        out.append(",\"structs\":[");
        for si in 0..structs.len {
            let s = structs[si];
            let warn = s.is_hot && s.alloc_bytes > max_hot;
            if warn { n_hot_warns += 1; }
            if si > 0 { out.push(','); }
            out.append("{\"name\":");
            json::format_string(out, names[s.name_off..s.name_off + s.name_len]);
            format(out, ",\"line\":", s.line,
                   ",\"is_hot\":", if s.is_hot { "true" } else { "false" },
                   ",\"allocated_bytes\":", s.alloc_bytes,
                   ",\"pad_bytes\":", s.pad_bytes,
                   ",\"z3_entropy_bits\":", s.z3_entropy_bits,
                   ",\"hot_exceeds_64b\":", if warn { "true" } else { "false" }, "}");
        }
        out.append("],\"dsb_warnings\":[");
        for li in 0..loops.len {
            if li > 0 { out.push(','); }
            out.append("{\"fn\":");
            json::format_string(out, names[loops[li].name_off..loops[li].name_off + loops[li].name_len]);
            format(out, ",\"line\":", loops[li].line, ",\"est_bytes\":", loops[li].est_bytes, "}");
        }
        out.append("],\"roofline\":[");
        if has_prof {
            var r_cnt: i64 = 0;
            each_split(prof_recs[..], '\n') { rln =>
                let t = gfork_pack::trim_ws(rln);
                if t.len > 0 && t[0] == '{' {
                    let bpos = find_bytes(t, "\"bottleneck\":\"");
                    if bpos >= 0 {
                        let s0 = bpos + 14;
                        let q1 = find_byte(t[s0..], '"');
                        if q1 > 0 {
                            let cls = t[s0..s0 + q1];
                            if r_cnt > 0 { out.push(','); }
                            out.append("{\"class\":");
                            json::format_string(out, cls);
                            out.append(",\"advice\":");
                            json::format_string(out, bottleneck_advice(cls));
                            out.push('}');
                            r_cnt += 1;
                        }
                    }
                }
            };
        }
        format(out, "],\"hot_warnings\":", n_hot_warns, ",\"dsb_warning_count\":", loops.len, "}\n");
    } else {
        format(out, "sympathy audit: ", target[..], " (structs=", structs.len, ")\n");
        for s in structs {
            let ent_b = (s.z3_entropy_bits + 7) >> 3;
            let warn = s.is_hot && s.alloc_bytes > max_hot;
            if warn { n_hot_warns += 1; }
            format(out, "  ", if warn { "[WARN >64B HOT] " } else { "[OK] " },
                   names[s.name_off..s.name_off + s.name_len], " (line ", s.line, "): allocated_bytes=", s.alloc_bytes,
                   " pad=", s.pad_bytes, " z3_entropy_bits=", s.z3_entropy_bits,
                   " (", ent_b, " B) fields=", s.n_fields, " cold=", s.n_cold, " mono=", s.n_mono, "\n");
        }
        for lw in loops {
            format(out, "  [WARN >DSB] ", names[lw.name_off..lw.name_off + lw.name_len], " (line ", lw.line,
                   "): est_loop_bytes=", lw.est_bytes, " > ", dsb_max, " B\n");
        }
        if has_prof {
            out.append("  roofline triage:\n");
            each_split(prof_recs[..], '\n') { rln =>
                let t = gfork_pack::trim_ws(rln);
                if t.len > 0 && t[0] == '{' {
                    let bpos = find_bytes(t, "\"bottleneck\":\"");
                    if bpos >= 0 {
                        let s0 = bpos + 14;
                        let q1 = find_byte(t[s0..], '"');
                        if q1 > 0 {
                            let cls = t[s0..s0 + q1];
                            format(out, "    class=", cls, " -> ", bottleneck_advice(cls), "\n");
                        }
                    }
                }
            };
        }
        format(out, "summary: hot_warnings=", n_hot_warns, " dsb_warnings=", loops.len, "\n");
    }
    write_stdout(out[..]);
}
