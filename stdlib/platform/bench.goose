// Goose standard platform: `#platform bench;` (Stage 37C-Perf / Stage 38B 4-sigil `#bench`)
// Mirrors `stdlib/platform/test.goose`:
//   - Discovers every `#bench` or `#bench(zero_alloc = true)` / `#bench::cfg(...)` function
//     (also accepts legacy `@bench` for backward compatibility).
//   - Enforces `#bench(zero_alloc = true)` statically at compile time via Axiom A3
//     `#assert !effects<F>().has(Alloc)`!
//   - Drives `prof::bench_run` + `prof::parse_baseline_args` (`--filter`, `--save-baseline`,
//     `--baseline`, `--max-regress`, `--alloc`, `--deterministic`) and prints a formatted table.
namespace bench;

import std, comptime;

struct Params {
    filter: const u8[:] = "",
}

struct BenchCfg {
    zero_alloc: bool = false,
}

pure fn cfg(zero_alloc: bool = false) -> BenchCfg = BenchCfg { zero_alloc }

fn prelude(p: Params) {
    let _ = p;
    emit("import std, os, prof;\n");
}

fn entry(p: Params) {
    let pool = decl_pool();
    let fns = decl_fns();
    let notes = decl_notes();
    let nvals = decl_note_vals();
    let nfields = decl_note_fields();
    let nf = fns.len;
    var di = DeclIndex {};
    decl_index_build(di, pool, [], [], fns);

    var is_bench: bool[>..] = [];
    var zero_alloc: bool[>..] = [];
    is_bench.resize(nf, false);
    zero_alloc.resize(nf, false);

    let allowed_keys: (const u8[:])[1] = ["zero_alloc"];
    for n in notes {
        let nm = decl_str(pool, n.name);
        let ow = decl_str(pool, n.owner);
        if ow.len == 0 { continue; }
        if nm == "bench" || nm == "bench_zero_alloc" {
            var za = (nm == "bench_zero_alloc");
            if nm == "bench" {
                let raw_a = ct_trim(decl_str(pool, n.args));
                if raw_a.len > 0 {
                    let bad_k = ct_note_check_keys(raw_a, allowed_keys[..]);
                    let zv, has_z = ct_note_arg(raw_a, "zero_alloc");
                    if bad_k.len > 0 || !has_z || (zv != "true" && zv != "false") {
                        fail(str("invalid #bench(...) args `", raw_a, "`; expected `zero_alloc = true|false`"),
                             decl_str(pool, n.file), n.line);
                    }
                    za = (zv == "true");
                }
            }
            var fi = di_find_fn_exact(di, pool, fns, ow);
            while fi >= 0 {
                if decl_str(pool, fns[fi].name) == ow {
                    is_bench[fi] = true;
                    if za { zero_alloc[fi] = true; }
                }
                fi = di.fn_next[fi];
            }
        }
    }
    for nv in nvals {
        let tn = decl_str(pool, nv.type_name);
        let ow = decl_str(pool, nv.owner);
        if ow.len == 0 { continue; }
        if tn == "bench::BenchCfg" || tn == "BenchCfg" {
            let za = note_field_bool(pool, nfields[..], nv, "zero_alloc", false);
            var fi = di_find_fn_exact(di, pool, fns, ow);
            while fi >= 0 {
                if decl_str(pool, fns[fi].name) == ow {
                    is_bench[fi] = true;
                    if za { zero_alloc[fi] = true; }
                }
                fi = di.fn_next[fi];
            }
        }
    }

    // Emit compile-time Axiom A3 zero-alloc assertions BEFORE `fn main()`!
    var code: u8[>..] = [];
    for i in 0..nf {
        if !is_bench[i] || !zero_alloc[i] || (fns[i].flags & (DECL_EXTERN | DECL_GENERIC | DECL_THREAD)) != 0 { continue; }
        let nm = decl_str(pool, fns[i].name);
        emit_line_dir(code, decl_str(pool, fns[i].file), fns[i].line);
        format(code, "#assert !effects<", nm, ">().has(Alloc), \"#bench(zero_alloc=true) violated by ", nm, "\";\n");
        emit_line_reset(code);
    }

    var flt_esc: u8[>..] = [];
    ct_escape_quoted(p.filter, flt_esc);

    code.append("fn main() {\n");
    code.append("    let __argv = args();\n");
    code.append("    var __av: (const u8[:])[>..] = [];\n");
    code.append("    for __s in __argv { __av.push(__s); }\n");
    code.append("    var __save_p: u8[>..] = []; var __base_p: u8[>..] = []; var __max_reg: f64 = 5.0;\n");
    code.append("    prof::parse_baseline_args(__av[..], __base_p, __save_p, __max_reg);\n");
    format(code, "    var __flt: u8[>..] = []; __flt.append(\"", flt_esc[..], "\");\n");
    code.append("    var __alloc = false; var __det = false; var __gpu = false;\n");
    code.append("    var __ai: i64 = 1;\n");
    code.append("    while __ai < __argv.len {\n");
    code.append("        let a = __argv[__ai];\n");
    code.append("        if a == \"--alloc\" { __alloc = true; __ai += 1; continue; }\n");
    code.append("        if a == \"--deterministic\" { __det = true; __ai += 1; continue; }\n");
    code.append("        if a == \"--gpu\" { __gpu = true; __ai += 1; continue; }\n");
    code.append("        if a == \"--filter\" && __ai + 1 < __argv.len { __flt.clear(); __flt.append(__argv[__ai + 1]); __ai += 2; continue; }\n");
    code.append("        if starts_with(a, \"--filter=\") { __flt.clear(); __flt.append(a[9..]); __ai += 1; continue; }\n");
    code.append("        __ai += 1;\n");
    code.append("    }\n");
    code.append("    var __metrics: prof::Metric[>..] = [];\n");
    code.append("    var __ran: i64 = 0;\n");
    code.append("    if __gpu { print(\"bench | gpu_ms | host_overhead_us | achieved_GB/s | pennycook_phi | class\"); }\n");
    code.append("    else { print(\"bench | min_ns | p50_ns | p99_ns | GB/s | bump_B/op | IPC | class\"); }\n");

    for i in 0..nf {
        if !is_bench[i] || (fns[i].flags & (DECL_EXTERN | DECL_GENERIC | DECL_THREAD)) != 0 { continue; }
        let nm = decl_str(pool, fns[i].name);
        emit_line_dir(code, decl_str(pool, fns[i].file), fns[i].line);
        format(code, "    if __flt.len == 0 || find(\"", nm, "\", __flt[..]) >= 0 {\n");
        code.append("        var __b = prof::Bench {};\n");
        format(code, "        ", nm, "(__b);\n");
        code.append("        if __gpu {\n");
        code.append("            let __gbs = if __b.bytes > 0 && __b.gpu_ms > 0.0 { (__b.bytes as f64) / (__b.gpu_ms * 1e6) } else { __b.gb_per_sec };\n");
        code.append("            __b.gb_per_sec = __gbs;\n");
        format(code, "            __metrics.push(prof::Metric { name: \"", nm, "\", unit: \"gpu_ms\", value: __b.gpu_ms, higher_is_better: false });\n");
        code.append("            let __cls = prof::bottleneck_name(prof::triage_bottleneck(__b));\n");
        format(code, "            print(\"", nm, " | \", __b.gpu_ms, \" | \", __b.host_overhead_us, \" | \", __gbs, \" | \", __b.pennycook_phi, \" | \", __cls);\n");
        code.append("        } else {\n");
        code.append("            let __use_insns = __det && __b.hw_pmu_ok && __b.insns_per_op > 0.0;\n");
        code.append("            let __metric = if __use_insns { __b.insns_per_op } else { __b.min_ns };\n");
        format(code, "            __metrics.push(prof::Metric { name: \"", nm, "\", unit: if __use_insns { \"insns\" } else { \"ns\" }, value: __metric, higher_is_better: false });\n");
        code.append("            let __cls = prof::bottleneck_name(prof::triage_bottleneck(__b));\n");
        format(code, "            print(\"", nm, " | \", __b.min_ns, \" | \", __b.p50_ns, \" | \", __b.p99_ns, \" | \", __b.gb_per_sec, \" | \", if __alloc { __b.bump_bytes_per_op } else { 0.0 }, \" | \", __b.ipc, \" | \", __cls);\n");
        code.append("        }\n");
        code.append("        __ran += 1;\n");
        code.append("    }\n");
        emit_line_reset(code);
    }

    code.append("    if __save_p.len > 0 {\n");
    code.append("        if !prof::save_baseline(__save_p[..], __metrics[..]) {\n");
    code.append("            write_stderr(str(\"bench: failed to write baseline `\", __save_p[..], \"`\\n\")[..]); exit(1);\n");
    code.append("        }\n");
    code.append("    }\n");
    code.append("    if __base_p.len > 0 {\n");
    code.append("        var __rep: u8[>..] = [];\n");
    code.append("        if !prof::check_baseline(__base_p[..], __metrics[..], __max_reg, __rep) {\n");
    code.append("            write_stderr(__rep[..]); exit(1);\n");
    code.append("        }\n");
    code.append("        write_stdout(__rep[..]);\n");
    code.append("    }\n");
    code.append("    print(\"bench: \", __ran, \" completed (closed-loop throughput micro-oracle; use open-loop oha/k6 for tail p99.9)\");\n");
    code.append("}\n");
    emit(code[..]);
}
