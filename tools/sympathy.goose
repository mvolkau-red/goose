// Stage 43E / 44D (`CP-150`, `CP-213`): `goose query sympathy` CLI (`tools/sympathy.goose`)
// Usage:
//   goose run tools/sympathy.goose -- <file.goose> [--format=text|json] [--profile=<jsonl>] [--asm] [--dsb-max-bytes=4096]
//
// Powered 100% by Stage-1 compiler reflection (`decl_layouts`, `decl_field_layouts`, `decl_fields`,
// `decl_field_accesses`, `decl_notes`, `decl_clauses`, `decl_fns`), `goose asm --mca --format=json`
// (`gfork.asm_mca.v1`), `prof::triage_bottleneck`, and `gfork_pack::evaluate_branch_policy`!
// Zero regex source scraping, zero C++ edits, 100% pure Goose.

import std, os, proc, json;
import gfork_pack from "../packages/gfork_pack";

struct SymStructInfo {
    name_off:        i64  = 0,
    name_len:        i64  = 0,
    is_hot:          bool = false,
    alloc_bytes:     i64  = 0,
    pad_bytes:       i64  = 0,
    z3_entropy_bits: i64  = 0,
    n_fields:        i64  = 0,
    n_cold:          i64  = 0,
    n_mono:          i64  = 0,
    hot_cold_hits:   i64  = 0,
}

struct SymAsmFn {
    name_off:    i64  = 0,
    name_len:    i64  = 0,
    code_bytes:  i64  = 0,
    dsb_safe:    bool = true,
    ipc:         f64  = 0.0,
    rthroughput: f64  = 0.0,
    mca_ok:      bool = false,
}

fn run_cmd(av: const (const u8[:])[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    out.clear(); err.clear();
    return proc::run_args(av, out, err);
}

fn find_goose_bin(out: u8[>..]&) {
    out.clear();
    let e = env("GOOSE_BIN", out);
    if e && out.len > 0 { return; }
    if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
        out.append("goose.exe");
    } else {
        if file_exists("build/goose") { out.append("build/goose"); return; }
        out.append("goose");
    }
}

pure fn parse_json_i64(s: const u8[:], key: const u8[:]) -> i64, bool {
    let p = find_bytes(s, key);
    if p < 0 { return 0, false; }
    var i = p + key.len;
    while i < s.len && (s[i] == ' ' || s[i] == '\t' || s[i] == ':') { i += 1; }
    var e = i;
    if e < s.len && s[e] == '-' { e += 1; }
    while e < s.len && s[e] >= '0' && s[e] <= '9' { e += 1; }
    if e <= i { return 0, false; }
    return parse_int(s[i..e]);
}

fn parse_json_f64(s: const u8[:], key: const u8[:]) -> f64, bool {
    let p = find_bytes(s, key);
    if p < 0 { return 0.0, false; }
    var i = p + key.len;
    while i < s.len && (s[i] == ' ' || s[i] == '\t' || s[i] == ':') { i += 1; }
    var e = i;
    if e < s.len && s[e] == '-' { e += 1; }
    while e < s.len && ((s[e] >= '0' && s[e] <= '9') || s[e] == '.' || s[e] == 'e' || s[e] == 'E' || s[e] == '+' || s[e] == '-') {
        if (s[e] == '+' || s[e] == '-') && e > i && s[e - 1] != 'e' && s[e - 1] != 'E' { break; }
        e += 1;
    }
    if e <= i { return 0.0, false; }
    return parse_flt(s[i..e]);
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

// Run a Stage-1 compiler reflection probe (`decl_layouts`, `decl_field_layouts`, `decl_fields`,
// `decl_field_accesses`, `decl_notes`, `decl_clauses`, `decl_fns`) on `<target.goose>`.
fn run_stage1_reflection(gbin: const u8[:], target: const u8[:], orig_src: const u8[:],
                         names: u8[>..]&, structs_out: SymStructInfo[>..]&,
                         hot_fns_out: (const u8[:])[>..]&, hot_fn_names: u8[>..]&) -> bool {
    var cwd_b: u8[>..] = [];
    if !cwd(cwd_b) { return false; }
    var cwd_fwd: u8[>..] = [];
    for b in cwd_b { cwd_fwd.push(if b == '\\' { '/' } else { b }); }

    let has_gpack = find_bytes(orig_src, "import gfork_pack") >= 0;
    let has_ct = find_bytes(orig_src, "comptime") >= 0;
    var probe_src: u8[>..] = [];
    // Insert reflection imports right after leading comments / `namespace ...;` line!
    var injected = false;
    var in_blk_c = false;
    var p_pos: i64 = 0;
    while p_pos < orig_src.len {
        let nl = find_byte(orig_src[p_pos..], '\n');
        let le = if nl >= 0 { p_pos + nl + 1 } else { orig_src.len };
        let ln = orig_src[p_pos..le];
        let trimmed = gfork_pack::trim_ws(ln);
        if !injected {
            if in_blk_c {
                if find_bytes(trimmed, "*/") >= 0 { in_blk_c = false; }
            } else if starts_with(trimmed, "/*") {
                if find_bytes(trimmed[2..], "*/") < 0 { in_blk_c = true; }
            } else if trimmed.len > 0 && !starts_with(trimmed, "//") && !starts_with(trimmed, "namespace ") {
                if !has_ct { probe_src.append("import comptime;\n"); }
                if !has_gpack {
                    probe_src.append("import gfork_pack from \"");
                    probe_src.append(cwd_fwd[..]);
                    probe_src.append("/packages/gfork_pack\";\n");
                }
                injected = true;
            }
        }
        probe_src.append(ln);
        p_pos = le;
    }
    if !injected {
        if !has_ct { probe_src.append("import comptime;\n"); }
        if !has_gpack {
            probe_src.append("import gfork_pack from \"");
            probe_src.append(cwd_fwd[..]);
            probe_src.append("/packages/gfork_pack\";\n");
        }
    }
    probe_src.append("\n#check #run gfork_pack::dump_sympathy_tsv();\n");

    // Place probe beside `target` when possible so relative `import ... from "../..."` still resolves!
    var last_sep: i64 = -1;
    for k in 0..target.len {
        if target[k] == '/' || target[k] == '\\' { last_sep = k; }
    }
    let stamp = clock_ns();
    var ppath: u8[>..] = [];
    if last_sep >= 0 {
        format(ppath, target[..last_sep], "/.gfork_sym_probe_", stamp, ".goose");
    } else {
        format(ppath, ".gfork_sym_probe_", stamp, ".goose");
    }
    if !write_file(ppath[..], probe_src[..]) {
        ppath.clear();
        let tdir = temp_dir();
        format(ppath, tdir, "/gfork_sympathy_probe_", stamp, ".goose");
        if !write_file(ppath[..], probe_src[..]) { return false; }
    }
    defer { let _ = delete_file(ppath[..]); }
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = run_cmd([gbin, "check", "--no-z3", ppath[..]], out, err);
    if rc != 0 { return false; }

    var combined: u8[>..] = [];
    combined.append(out[..]);
    combined.append("\n");
    combined.append(err[..]);
    var h_offs: i64[>..] = [];
    var h_lens: i64[>..] = [];
    each_split(combined[..], '\n') { raw =>
        let ln = if raw.len > 0 && raw[raw.len - 1] == '\r' { raw[..raw.len - 1] } else { raw };
        if starts_with(ln, "SYM_S\t") {
            var cols: (const u8[:])[>..] = [];
            each_split(ln[6..], '\t') { c => cols.push(c); };
            if cols.len >= 9 {
                let noff = names.len;
                names.append(cols[0]);
                let ih, _ = parse_int(cols[1]);
                let ab, _ = parse_int(cols[2]);
                let pb, _ = parse_int(cols[3]);
                let zb, _ = parse_int(cols[4]);
                let nf, _ = parse_int(cols[5]);
                let nc, _ = parse_int(cols[6]);
                let nm, _ = parse_int(cols[7]);
                let hc, _ = parse_int(cols[8]);
                structs_out.push(SymStructInfo {
                    name_off: noff, name_len: cols[0].len, is_hot: ih != 0,
                    alloc_bytes: ab, pad_bytes: pb, z3_entropy_bits: zb,
                    n_fields: nf, n_cold: nc, n_mono: nm, hot_cold_hits: hc,
                });
            }
        } else if starts_with(ln, "SYM_F\t") {
            let fnm = gfork_pack::trim_ws(ln[6..]);
            if fnm.len > 0 {
                h_offs.push(hot_fn_names.len);
                h_lens.push(fnm.len);
                hot_fn_names.append(fnm);
            }
        }
    };
    for i in 0..h_offs.len {
        hot_fns_out.push(hot_fn_names[h_offs[i]..h_offs[i] + h_lens[i]]);
    }
    return true;
}

fn inspect_asm_mca(gbin: const u8[:], target: const u8[:], fn_name: const u8[:],
                   dsb_max: i64, names: u8[>..]&, out_list: SymAsmFn[>..]&) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = run_cmd([gbin, "asm", "--mca", "--format=json", target, fn_name], out, err);
    if rc != 0 || find_bytes(out[..], "\"schema\":\"gfork.asm_mca.v1\"") < 0 { return; }
    let cb, ok_cb = parse_json_i64(out[..], "\"code_bytes\":");
    let ipc, _ = parse_json_f64(out[..], "\"ipc\":");
    let rtp, _ = parse_json_f64(out[..], "\"block_rthroughput\":");
    let mca_ok = find_bytes(out[..], "\"mca_ok\":true") >= 0;
    let noff = names.len;
    names.append(fn_name);
    out_list.push(SymAsmFn {
        name_off: noff, name_len: fn_name.len,
        code_bytes: if ok_cb && cb > 0 { cb } else { 0 },
        dsb_safe: ok_cb && cb > 0 && cb <= dsb_max,
        ipc: ipc, rthroughput: rtp, mca_ok: mca_ok,
    });
}

fn main() {
    let av = args();
    var target: u8[>..] = [];
    var prof_path: u8[>..] = [];
    var asm_fns_cli: (const u8[:])[>..] = [];
    var as_json = false;
    var use_asm = false;
    var verify_gates = false;
    var fail_vec = false;
    var dsb_max: i64 = gfork_pack::DEFAULT_DSB_MAX_BYTES;
    var max_hot: i64 = 64;
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        if a == "--format=json" { as_json = true; i += 1; continue; }
        if a == "--format=text" { as_json = false; i += 1; continue; }
        if a == "--asm" { use_asm = true; i += 1; continue; }
        if a == "--verify-gates" { verify_gates = true; i += 1; continue; }
        if a == "--fail-on-vec-missed" { verify_gates = true; fail_vec = true; i += 1; continue; }
        if starts_with(a, "--asm-fn=") { use_asm = true; asm_fns_cli.push(a[9..]); i += 1; continue; }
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
        if !starts_with(a, "-") && target.len == 0 { target.append(a); }
        i += 1;
    }
    if target.len == 0 {
        eprint("usage: goose run tools/sympathy.goose -- <file.goose> [--format=text|json] [--profile=<jsonl>] [--asm] [--verify-gates] [--fail-on-vec-missed]");
        exit(2);
    }
    var src: u8[>..] = [];
    if !read_file(target[..], src) {
        eprint("sympathy: cannot read `", target[..], "`");
        exit(1);
    }

    var gbin: u8[>..] = [];
    find_goose_bin(gbin);

    var names: u8[>..] = [];
    var structs: SymStructInfo[>..] = [];
    var hot_fns: (const u8[:])[>..] = [];
    var hot_fn_names: u8[>..] = [];
    let refl_ok = run_stage1_reflection(gbin[..], target[..], src[..], names, structs, hot_fns, hot_fn_names);

    var asm_results: SymAsmFn[>..] = [];
    if use_asm {
        for fnm in asm_fns_cli { inspect_asm_mca(gbin[..], target[..], fnm, dsb_max, names, asm_results); }
        if asm_fns_cli.len == 0 {
            for fnm in hot_fns { inspect_asm_mca(gbin[..], target[..], fnm, dsb_max, names, asm_results); }
        }
    }

    // CP-034 / CP-172: Optional `goose asm --verify-gates [--fail-on-vec-missed]` (PTX `.local` 0 B spill + vec-missed gate).
    var gates_json: u8[>..] = [];
    var gates_json_valid = false;
    var gates_ok = true;
    if verify_gates {
        var gerr: u8[>..] = [];
        var gav: (const u8[:])[>..] = [gbin[..], "asm", "--verify-gates", "--format=json"];
        if fail_vec { gav.push("--fail-on-vec-missed"); }
        gav.push(target[..]);
        let grc = run_cmd(gav[..], gates_json, gerr);
        let gtrim = gfork_pack::trim_ws(gates_json[..]);
        var verdict_pass = false;
        if gtrim.len > 0 && gtrim[0] == '{' {
            var jr = json::reader(gtrim);
            var vbuf: u8[>..] = [];
            json::each_member(jr) { key =>
                if key == "verdict" {
                    vbuf.clear();
                    let v = json::read_string(jr, vbuf);
                    if v == "PASS" { verdict_pass = true; }
                } else {
                    json::skip(jr);
                }
            };
            gates_json_valid = json::finish(jr);
        }
        gates_ok = (grc == 0) && gates_json_valid && verdict_pass;
    }

    var prof_recs: u8[>..] = [];
    let has_prof = prof_path.len > 0 && read_file(prof_path[..], prof_recs);

    var n_hot_warns: i64 = 0;
    var n_dsb_warns: i64 = 0;
    for ar in asm_results { if !ar.dsb_safe { n_dsb_warns += 1; } }

    var out: u8[>..] = [];
    if as_json {
        out.append("{\"tool\":\"goose-query-sympathy\",\"stage1_reflection\":");
        out.append(if refl_ok { "true" } else { "false" });
        out.append(",\"file\":");
        json::format_string(out, target[..]);
        out.append(",\"structs\":[");
        for si in 0..structs.len {
            let s = structs[si];
            let warn = s.is_hot && s.alloc_bytes > max_hot;
            if warn { n_hot_warns += 1; }
            if si > 0 { out.push(','); }
            out.append("{\"name\":");
            json::format_string(out, names[s.name_off..s.name_off + s.name_len]);
            format(out, ",\"is_hot\":", if s.is_hot { "true" } else { "false" },
                   ",\"allocated_bytes\":", s.alloc_bytes,
                   ",\"pad_bytes\":", s.pad_bytes,
                   ",\"z3_entropy_bits\":", s.z3_entropy_bits,
                   ",\"hot_cold_hits\":", s.hot_cold_hits,
                   ",\"hot_exceeds_64b\":", if warn { "true" } else { "false" }, "}");
        }
        out.append("],\"asm_mca\":[");
        for ai in 0..asm_results.len {
            let ar = asm_results[ai];
            if ai > 0 { out.push(','); }
            out.append("{\"fn\":");
            json::format_string(out, names[ar.name_off..ar.name_off + ar.name_len]);
            format(out, ",\"code_bytes\":", ar.code_bytes,
                   ",\"dsb_safe\":", if ar.dsb_safe { "true" } else { "false" },
                   ",\"mca_ok\":", if ar.mca_ok { "true" } else { "false" },
                   ",\"ipc\":", ar.ipc, ",\"block_rthroughput\":", ar.rthroughput, "}");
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
                            let br_ki, ok_br = parse_json_f64(t, "\"br_miss_per_ki\":");
                            let pmu_ok = find_bytes(t, "\"hw_pmu_ok\":true") >= 0;
                            let est_b = if asm_results.len > 0 { asm_results[0].code_bytes } else { 0 };
                            let bdec = gfork_pack::evaluate_branch_policy(
                                pmu_ok && ok_br, br_ki, est_b,
                                gfork_pack::BranchEntropyPolicy { max_dsb_bytes: dsb_max, .. });
                            if r_cnt > 0 { out.push(','); }
                            out.append("{\"class\":");
                            json::format_string(out, cls);
                            out.append(",\"advice\":");
                            json::format_string(out, bottleneck_advice(cls));
                            out.append(",\"branch_policy\":");
                            json::format_string(out, gfork_pack::branch_lowering_name(bdec.lowering));
                            out.push('}');
                            r_cnt += 1;
                        }
                    }
                }
            };
        }
        format(out, "],\"hot_warnings\":", n_hot_warns, ",\"dsb_warning_count\":", n_dsb_warns,
               ",\"asm_gates_ok\":", if gates_ok { "true" } else { "false" });
        if verify_gates && gates_json_valid {
            out.append(",\"asm_gates\":");
            out.append(gfork_pack::trim_ws(gates_json[..]));
        }
        out.append("}\n");
    } else {
        format(out, "sympathy audit: ", target[..], " (stage1_reflection=", refl_ok, " structs=", structs.len, ")\n");
        for s in structs {
            let ent_b = (s.z3_entropy_bits + 7) >> 3;
            let warn = s.is_hot && s.alloc_bytes > max_hot;
            if warn { n_hot_warns += 1; }
            format(out, "  ", if warn { "[WARN >64B HOT] " } else { "[OK] " },
                   names[s.name_off..s.name_off + s.name_len], ": allocated_bytes=", s.alloc_bytes,
                   " pad=", s.pad_bytes, " z3_entropy_bits=", s.z3_entropy_bits,
                   " (", ent_b, " B) fields=", s.n_fields, " cold=", s.n_cold,
                   " mono=", s.n_mono, " hot_cold_hits=", s.hot_cold_hits, "\n");
        }
        for ar in asm_results {
            format(out, "  ", if ar.dsb_safe { "[DSB OK] " } else { "[WARN >DSB] " },
                   names[ar.name_off..ar.name_off + ar.name_len],
                   ": code_bytes=", ar.code_bytes, " ipc=", ar.ipc, " rthroughput=", ar.rthroughput, "\n");
        }
        if verify_gates {
            format(out, "  [ASM GATES] ", if gates_ok { "PASS" } else { "FAIL" },
                   if fail_vec { " (--fail-on-vec-missed)" } else { "" }, "\n");
        }
        format(out, "summary: hot_warnings=", n_hot_warns, " dsb_warnings=", n_dsb_warns,
               " asm_gates_ok=", gates_ok, "\n");
    }
    write_stdout(out[..]);
    if verify_gates && !gates_ok { exit(1); }
}
