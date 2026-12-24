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

    var is_bench: bool[>..] = [];
    var zero_alloc: bool[>..] = [];
    is_bench.resize(nf, false);
    zero_alloc.resize(nf, false);

    for n in notes {
        let nm = decl_str(pool, n.name);
        let ow = decl_str(pool, n.owner);
        if ow.len == 0 { continue; }
        if nm == "bench" || nm == "bench_zero_alloc" {
            var za = (nm == "bench_zero_alloc");
            if nm == "bench" {
                let raw_a = trim(decl_str(pool, n.args));
                if raw_a.len > 0 {
                    let eq = find_byte(raw_a, '=');
                    let lhs = if eq > 0 { trim(raw_a[..eq]) } else { "" };
                    let rhs = if eq > 0 { trim(raw_a[eq + 1..]) } else { "" };
                    if lhs == "zero_alloc" && rhs == "true" {
                        za = true;
                    } else if lhs == "zero_alloc" && rhs == "false" {
                        za = false;
                    } else {
                        fail(str("invalid #bench(...) args `", raw_a, "`; expected `zero_alloc = true|false`"),
                             decl_str(pool, n.file), n.line);
                    }
                }
            }
            for i in 0..nf {
                if decl_str(pool, fns[i].name) == ow {
                    is_bench[i] = true;
                    if za { zero_alloc[i] = true; }
                }
            }
        }
    }
    for nv in nvals {
        let tn = decl_str(pool, nv.type_name);
        let ow = decl_str(pool, nv.owner);
        if ow.len == 0 { continue; }
        if tn == "bench::BenchCfg" || tn == "BenchCfg" {
            let za = note_field_bool(pool, nfields[..], nv, "zero_alloc", false);
            for i in 0..nf {
                if decl_str(pool, fns[i].name) == ow {
                    is_bench[i] = true;
                    if za { zero_alloc[i] = true; }
                }
            }
        }
    }

    // Emit compile-time Axiom A3 zero-alloc assertions BEFORE `fn main()`!
    for i in 0..nf {
        if !is_bench[i] || !zero_alloc[i] || (fns[i].flags & (DECL_EXTERN | DECL_GENERIC | DECL_THREAD)) != 0 { continue; }
        let nm = decl_str(pool, fns[i].name);
        emit("#assert !effects<");
        emit(nm);
        emit(">().has(Alloc), \"#bench(zero_alloc=true) violated by ");
        emit(nm);
        emit("\";\n");
    }

    var flt_esc: u8[>..] = [];
    ct_escape_quoted(p.filter, flt_esc);

    emit("fn main() {\n");
    emit("    let __argv = args();\n");
    emit("    var __av: (const u8[:])[>..] = [];\n");
    emit("    for __s in __argv { __av.push(__s); }\n");
    emit("    var __save_p: u8[>..] = []; var __base_p: u8[>..] = []; var __max_reg: f64 = 5.0;\n");
    emit("    prof::parse_baseline_args(__av[..], __base_p, __save_p, __max_reg);\n");
    emit("    var __flt: u8[>..] = []; __flt.append(\""); emit(flt_esc[..]); emit("\");\n");
    emit("    var __alloc = false; var __det = false; var __gpu = false;\n");
    emit("    var __ai: i64 = 1;\n");
    emit("    while __ai < __argv.len {\n");
    emit("        let a = __argv[__ai];\n");
    emit("        if a == \"--alloc\" { __alloc = true; __ai += 1; continue; }\n");
    emit("        if a == \"--deterministic\" { __det = true; __ai += 1; continue; }\n");
    emit("        if a == \"--gpu\" { __gpu = true; __ai += 1; continue; }\n");
    emit("        if a == \"--filter\" && __ai + 1 < __argv.len { __flt.clear(); __flt.append(__argv[__ai + 1]); __ai += 2; continue; }\n");
    emit("        if starts_with(a, \"--filter=\") { __flt.clear(); __flt.append(a[9..]); __ai += 1; continue; }\n");
    emit("        __ai += 1;\n");
    emit("    }\n");
    emit("    var __metrics: prof::Metric[>..] = [];\n");
    emit("    var __ran: i64 = 0;\n");
    emit("    if __gpu { print(\"bench | gpu_ms | host_overhead_us | achieved_GB/s | pennycook_phi | class\"); }\n");
    emit("    else { print(\"bench | min_ns | p50_ns | p99_ns | GB/s | bump_B/op | IPC | class\"); }\n");

    for i in 0..nf {
        if !is_bench[i] || (fns[i].flags & (DECL_EXTERN | DECL_GENERIC | DECL_THREAD)) != 0 { continue; }
        let nm = decl_str(pool, fns[i].name);
        emit("    if __flt.len == 0 || find(\""); emit(nm); emit("\", __flt[..]) >= 0 {\n");
        emit("        var __b = prof::Bench {};\n");
        emit("        "); emit(nm); emit("(__b);\n");
        emit("        if __gpu {\n");
        emit("            let __gbs = if __b.bytes > 0 && __b.gpu_ms > 0.0 { (__b.bytes as f64) / (__b.gpu_ms * 1e6) } else { __b.gb_per_sec };\n");
        emit("            __b.gb_per_sec = __gbs;\n");
        emit("            __metrics.push(prof::Metric { name: \""); emit(nm); emit("\", unit: \"gpu_ms\", value: __b.gpu_ms, higher_is_better: false });\n");
        emit("            let __cls = prof::bottleneck_name(prof::triage_bottleneck(__b));\n");
        emit("            print(\""); emit(nm); emit(" | \", __b.gpu_ms, \" | \", __b.host_overhead_us, \" | \", __gbs, \" | \", __b.pennycook_phi, \" | \", __cls);\n");
        emit("        } else {\n");
        emit("            let __use_insns = __det && __b.hw_pmu_ok && __b.insns_per_op > 0.0;\n");
        emit("            let __metric = if __use_insns { __b.insns_per_op } else { __b.min_ns };\n");
        emit("            __metrics.push(prof::Metric { name: \""); emit(nm); emit("\", unit: if __use_insns { \"insns\" } else { \"ns\" }, value: __metric, higher_is_better: false });\n");
        emit("            let __cls = prof::bottleneck_name(prof::triage_bottleneck(__b));\n");
        emit("            print(\""); emit(nm); emit(" | \", __b.min_ns, \" | \", __b.p50_ns, \" | \", __b.p99_ns, \" | \", __b.gb_per_sec, \" | \", if __alloc { __b.bump_bytes_per_op } else { 0.0 }, \" | \", __b.ipc, \" | \", __cls);\n");
        emit("        }\n");
        emit("        __ran += 1;\n");
        emit("    }\n");
    }

    emit("    if __save_p.len > 0 {\n");
    emit("        if !prof::save_baseline(__save_p[..], __metrics[..]) {\n");
    emit("            write_stderr(str(\"bench: failed to write baseline `\", __save_p[..], \"`\\n\")[..]); exit(1);\n");
    emit("        }\n");
    emit("    }\n");
    emit("    if __base_p.len > 0 {\n");
    emit("        var __rep: u8[>..] = [];\n");
    emit("        if !prof::check_baseline(__base_p[..], __metrics[..], __max_reg, __rep) {\n");
    emit("            write_stderr(__rep[..]); exit(1);\n");
    emit("        }\n");
    emit("        write_stdout(__rep[..]);\n");
    emit("    }\n");
    emit("    print(\"bench: \", __ran, \" completed (closed-loop throughput micro-oracle; use open-loop oha/k6 for tail p99.9)\");\n");
    emit("}\n");
}
