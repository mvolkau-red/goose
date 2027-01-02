// Stage 36B Track 3 + Stage 52A-3 (`T4` 2->1): Unified `goose tla <verb>` CLI Implementation.
namespace gfork_tla_cli;

import std;
import os;
import fs;
import path;
import proc;
import gfork_prism;
import gfork_tla;

fn print_help() {
    print("usage: goose tla <verb> [options] [Spec[.tla]|dir] [Spec.cfg]");
    print("");
    print("Verbs:");
    print("  init      Bootstrap .gfork/store.v1, 10-line CI, minimal 48-line skill & optional pre-push hook");
    print("  review    0-flag fail-closed 98/2 review (multi-.cfg, Z3, diff-scoped 8-op CAS mutants, hygiene, --finalize)");
    print("  audit     Fast Tier (<1s) static + single-BFS audit (--deep, --faults, --unfair, --trace, --base, --fail-on, --format)");
    print("  shrink    Minimal counterexample trace shrinker (--cfg for config shrink, --core for Init==empty core)");
    print("  check     Model check a spec or directory (--adaptive, --exact, --workers auto, --override K=V, --unfair, --max-states)");
    print("  prove     Unbounded Z3 safety proof (tla2goose --prove + goose --tla-prove)");
    print("  mutate    Parallel native subprocess AST mutation testing (alias for audit --deep)");
    print("  eval      Evaluate arbitrary TLA+ expression (--expr E --state JSON | --stdin-jsonl)");
    print("  step      Compute enabled Next transitions from a JSON state (--state JSON)");
    print("  blame     Report failing top-level conjuncts of an invariant (--inv Name --state JSON)");
    print("  reach     Find shortest witness trace reaching a predicate (--to Expr)");
    print("  sweep     Parameter matrix sweep (--matrix K=v1,v2,...)");
    print("  trace     Validate JSONL service trace (--trace log.jsonl [--trace-coverage]) or history (--check-history)");
    print("  imdp      Certified outward-rounded IMDP reachability from @prob_range / @prob_conformal TLA+ spec");
    print("  infer-types Unified 3-stage HM+Row+Z3 TypeOK / Apalache Snowcat type inference (--emit-typeok, --emit-apalache-types)");
    print("  repl      Persistent <1 ms/step interactive TLA+ explorer (init/step/back/eval/blame/witness/graph/hist)");
    print("  dap       In-process stdio Debug Adapter Protocol server (<0.2 ms step + O(1) stepBack)");
    print("  studio    Zero-dep dm-style hypermedia/SSE workbench (Trace/Swimlanes/AnimView/Profiler/Hist/Ego-Graph/Next-Witness)");
    print("  lsp       Pure-Goose TLA+ Language Server (diagnostics, Snowcat hover, go-to-definition, completion)");
    print("  gen-tests 7-language MBT generator (--lang goose|rust|csharp|python|go|java|ts, 100% BFS action-cover)");
    print("  gpu-arena Resident <5ms GPU BFS arena daemon (tla_ptx1/tla_cubin1/run_epoch/TSTS2)");
    print("  diff-tlc  Side-by-side exact distinct-state parity vs Java TLC (TLA2TOOLS_JAR / --jar)");
    print("  graph     Export state graph (--format=dot|mermaid)");
    print("  lift      Lift eligible safety spec to native Goose @spec::model (-o out.goose, --sm for #sm::machine)");
    print("  --self-test Run 17-gate planted fault verification (M1-M15 + dap + gen-tests)");
}

fn default_format() -> u8[>..] {
    var env_fmt: u8[>..] = [];
    if env("GOOSE_FORMAT", env_fmt) && env_fmt.len > 0 { return env_fmt; }
    env_fmt.append("text");
    return env_fmt;
}

fn set_str(dst: u8[>..]&, v: const u8[:]) {
    dst.clear();
    dst.append(v);
}

fn reject_unknown_flag(verb: const u8[:], a: const u8[:]) {
    if a.len > 0 && a[0] == '-' {
        eprint("goose tla ", verb, ": unknown option '", a, "'");
        exit(2);
    }
}

// Stage 50A-1 + 53C (`CP-181`): shared option parser supporting `--json`, `--format=json|text|agent`, `--tlc`, `--timeout`.
fn parse_common_flag(av: u8[:][:], i: i64&, fmt: u8[>..]&, tlc_bin: u8[>..]&, timeout_ms: i64&,
                     allow_fmt: bool = true) -> bool {
    let a = av[i];
    if allow_fmt {
        if a == "--json" { set_str(fmt, "json"); i += 1; return true; }
        if a == "--format" && i + 1 < av.len { set_str(fmt, av[i + 1]); i += 2; return true; }
        if starts_with(a, "--format=") { set_str(fmt, a[9..]); i += 1; return true; }
    }
    if a == "--tlc" && i + 1 < av.len { set_str(tlc_bin, av[i + 1]); i += 2; return true; }
    if a == "--timeout" && i + 1 < av.len {
        let v, ok = parse_int(av[i + 1]);
        if !ok || v <= 0 { eprint("--timeout takes positive seconds"); exit(2); }
        timeout_ms = v * 1000;
        i += 2;
        return true;
    }
    return false;
}

fn emit_audit(rep: const gfork_tla::AuditReport&, fmt: const u8[:]) {
    if fmt == "md" { print(rep.summary_md); }
    else if fmt == "json" { print(rep.summary_json); }
    else if fmt == "sarif" { print(rep.summary_sarif); }
    else { print(rep.summary_text); }
}

// Helper for `--base [ref|json]`: only consume the next token as `base_ref` if it ends with `.json`
// OR if another non-flag positional target already exists / follows (so `audit --base par_pool`
// treats `--base` as bare merge-base and `par_pool` as the spec target!).
fn has_another_positional_after(av: u8[:][:], idx: i64, already_pos: i64) -> bool {
    if already_pos > 0 { return true; }
    var j = idx + 1;
    while j < av.len {
        let a = av[j];
        if a.len > 0 && a[0] == '-' {
            if (a == "--faults" || a == "--trace" || a == "--fail-on" || a == "--format"
                || a == "--max-states" || a == "--max-mutants" || a == "--workers" || a == "-w"
                || a == "--timeout" || a == "--tlc" || a == "--lib") && j + 1 < av.len {
                j += 2;
                continue;
            }
            j += 1;
            continue;
        }
        return true;
    }
    return false;
}

fn print_verb_help(verb: const u8[:]) {
    if verb == "check" {
        print("usage: goose tla check [options] <Spec[.tla]|dir> [Spec.cfg]");
        print("  --workers N|auto       Parallel BFS workers");
        print("  --exact | --no-exact   Toggle exact state comparison");
        print("  --por | --no-deadlock  Partial-order reduction / disable deadlock check");
        print("  --coverage             Report action coverage (exit 0)");
        print("  --check-coverage       Fail (exit 12) on dead actions");
        print("  --check-machine-closed Abadi-Lamport machine-closedness check");
        print("  --symmetry-mode M      full | monotonic | ordinal");
        print("  --auto-symmetry        Zero-annotation TLX auto-symmetry & 1-WL canon");
        print("  --mode M               bfs | hunt | qd-hunt");
        print("  --max-states N         State budget (INCONCLUSIVE exit 13)");
        print("  --gpu | --adaptive | --no-adaptive | --unfair | --int32 | --format text|json|sarif");
        return;
    }
    if verb == "prove" {
        print("usage: goose tla prove <Spec> [Cfg] [--chc] [--param] [--k N] [--bmc N] [--rlimit N]");
        return;
    }
    print("usage: goose tla ", verb, " [options] <Spec[.tla]> [Spec.cfg]  (see `goose tla --help` for full verb list)");
}

fn cli_main_argv(av: u8[:][:]) {
    if av.len < 2 || av[1] == "-h" || av[1] == "--help" || av[1] == "help" {
        print_help();
        return;
    }
    let verb = av[1];
    // `-h` / `--help` on any of the 23 sub-verbs exits 0 cleanly!
    for hi in 2..av.len {
        if av[hi] == "--" { break; }
        if av[hi] == "-h" || av[hi] == "--help" {
            print_verb_help(verb);
            return;
        }
    }
    if verb == "--self-test" || verb == "--selftest" || verb == "self-test" {
        var smsg: u8[>..] = [];
        let ok = gfork_tla::run_tla_17_self_test(smsg);
        write_stdout(smsg[..]);
        if !ok { exit(1); }
        return;
    }
    var fmt = default_format();
    var tlc_bin: u8[>..] = [];
    var timeout_ms: i64 = 0;

    if verb == "init" {
        var opts = gfork_tla::InitOpts {};
        if fmt == "json" { set_str(opts.format, "json"); }
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--ci" && i + 1 < av.len { set_str(opts.ci_mode, av[i + 1]); i += 2; continue; }
            if starts_with(a, "--ci=") { set_str(opts.ci_mode, a[5..]); i += 1; continue; }
            if a == "--skill" && i + 1 < av.len { set_str(opts.skill_mode, av[i + 1]); i += 2; continue; }
            if starts_with(a, "--skill=") { set_str(opts.skill_mode, a[8..]); i += 1; continue; }
            if a == "--hook" && i + 1 < av.len { set_str(opts.hook_mode, av[i + 1]); i += 2; continue; }
            if starts_with(a, "--hook=") { set_str(opts.hook_mode, a[7..]); i += 1; continue; }
            if a == "--force" { opts.force = true; i += 1; continue; }
            if a == "--format" && i + 1 < av.len { set_str(opts.format, av[i + 1]); i += 2; continue; }
            if starts_with(a, "--format=") { set_str(opts.format, a[9..]); i += 1; continue; }
            if a == "--json" { set_str(opts.format, "json"); i += 1; continue; }
            reject_unknown_flag(verb, a);
            set_str(opts.root_dir, a);
            i += 1;
        }
        var out_msg: u8[>..] = [];
        let rc = gfork_tla::run_init(opts, out_msg);
        print(out_msg);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "review" {
        var opts = gfork_tla::ReviewOpts {};
        set_str(opts.format, fmt);
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--base" && i + 1 < av.len { set_str(opts.base_ref, av[i + 1]); i += 2; continue; }
            if starts_with(a, "--base=") { set_str(opts.base_ref, a[7..]); i += 1; continue; }
            if a == "--format" && i + 1 < av.len { set_str(opts.format, av[i + 1]); i += 2; continue; }
            if starts_with(a, "--format=") { set_str(opts.format, a[9..]); i += 1; continue; }
            if a == "--finalize" && i + 1 < av.len { set_str(opts.finalize_path, av[i + 1]); i += 2; continue; }
            if starts_with(a, "--finalize=") { set_str(opts.finalize_path, a[11..]); i += 1; continue; }
            if a == "--verify-patch" && i + 1 < av.len { set_str(opts.verify_patch, av[i + 1]); i += 2; continue; }
            if starts_with(a, "--verify-patch=") { set_str(opts.verify_patch, a[15..]); i += 1; continue; }
            if a == "--full" { opts.full = true; i += 1; continue; }
            if a == "--no-cache" { opts.no_cache = true; i += 1; continue; }
            if a == "--trace" && i + 1 < av.len { set_str(opts.trace_path, av[i + 1]); i += 2; continue; }
            if starts_with(a, "--trace=") { set_str(opts.trace_path, a[8..]); i += 1; continue; }
            if a == "--max-states" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if !ok || v <= 0 { eprint("--max-states takes positive int"); exit(2); } opts.max_states = v; i += 2; continue; }
            if a == "--timeout" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if !ok || v <= 0 { eprint("--timeout takes positive seconds"); exit(2); } opts.timeout_ms = v * 1000; i += 2; continue; }
            if a == "--tlc" && i + 1 < av.len { set_str(opts.tlc_bin, av[i + 1]); i += 2; continue; }
            if a == "--lib" && i + 1 < av.len { opts.libs.push(av[i + 1][..]); i += 2; continue; }
            reject_unknown_flag(verb, a);
            if file_exists(a) || is_dir(a) {
                opts.targets.push(a[..]);
            } else if opts.base_ref.len == 0 {
                set_str(opts.base_ref, a);
            } else {
                opts.targets.push(a[..]);
            }
            i += 1;
        }
        var rep = gfork_tla::ReviewReport {};
        let ok = gfork_tla::run_review(opts, rep);
        print(rep.summary_out);
        if !ok { exit(1); }
        return;
    }

    if verb == "audit" || verb == "mutate" {
        var opts = gfork_tla::AuditOpts { deep: verb == "mutate" };
        set_str(opts.format, fmt);
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--deep" { opts.deep = true; i += 1; continue; }
            if a == "--unfair" { opts.unfair = true; i += 1; continue; }
            if a == "--faults" && i + 1 < av.len { opts.faults.push(av[i + 1][..]); i += 2; continue; }
            if a == "--trace" && i + 1 < av.len { opts.traces.push(av[i + 1][..]); i += 2; continue; }
            if a == "--base" {
                opts.has_base = true;
                if i + 1 < av.len && av[i + 1].len > 0 && av[i + 1][0] != '-' {
                    let nxt = av[i + 1];
                    if gfork_tla::ends_with(nxt, ".json")
                        || (!file_exists(nxt) && !is_dir(nxt) && has_another_positional_after(av, i + 1, pos.len)) {
                        set_str(opts.base_ref, nxt);
                        i += 2;
                        continue;
                    }
                }
                i += 1; continue;
            }
            if starts_with(a, "--base=") { opts.has_base = true; set_str(opts.base_ref, a[7..]); i += 1; continue; }
            if a == "--fail-on" && i + 1 < av.len { set_str(opts.fail_on, av[i + 1]); i += 2; continue; }
            if starts_with(a, "--fail-on=") { set_str(opts.fail_on, a[10..]); i += 1; continue; }
            if a == "--format" && i + 1 < av.len { set_str(opts.format, av[i + 1]); i += 2; continue; }
            if starts_with(a, "--format=") { set_str(opts.format, a[9..]); i += 1; continue; }
            if a == "--max-states" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if !ok || v <= 0 { eprint("--max-states takes a positive integer"); exit(2); } opts.max_states = v; i += 2; continue; }
            if a == "--max-mutants" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if !ok || v <= 0 { eprint("--max-mutants takes a positive integer"); exit(2); } opts.max_mutants = v; i += 2; continue; }
            if a == "--int32" { opts.int32 = true; i += 1; continue; }
            if a == "--lib" && i + 1 < av.len { opts.libs.push(av[i + 1][..]); i += 2; continue; }
            if (a == "--workers" || a == "-w") && i + 1 < av.len {
                if av[i + 1] == "auto" { opts.workers = 0; i += 2; continue; }
                let v, ok = parse_int(av[i + 1]);
                if !ok || v < 0 { eprint("--workers takes a count or 'auto'"); exit(2); }
                opts.workers = v; i += 2; continue;
            }
            if a == "--timeout" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if !ok || v <= 0 { eprint("--timeout takes positive seconds"); exit(2); } opts.timeout_ms = v * 1000; i += 2; continue; }
            if a == "--tlc" && i + 1 < av.len { set_str(opts.tlc_bin, av[i + 1]); i += 2; continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        if pos.len == 0 { eprint("usage: goose tla audit [options] <Spec[.tla]|dir> [Spec.cfg]"); exit(2); }
        var rep = gfork_tla::AuditReport {};
        if is_dir(pos[0]) {
            var targets: gfork_tla::Target[>..] = [];
            gfork_tla::resolve_dir_targets(pos[0], targets);
            if targets.len == 0 { eprint("no .tla/.cfg pairs found in ", pos[0]); exit(2); }
            var all_ok = true;
            if opts.format == "json" {
                var arr: u8[>..] = [];
                arr.push('[');
                var first = true;
                for tgt in targets {
                    let ok = gfork_tla::audit(tgt.spec, tgt.cfg, opts, rep);
                    if !first { arr.push(','); }
                    first = false;
                    arr.append(rep.summary_json);
                    if !ok { all_ok = false; }
                }
                arr.push(']');
                print(arr);
            } else if opts.format == "sarif" {
                var sf: u8[>..] = [];
                sf.append("{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"gfork-tla-audit\",\"rules\":[{\"id\":\"tla/audit/error\"},{\"id\":\"tla/audit/dead-action\"},{\"id\":\"tla/audit/unreached-sometimes\"},{\"id\":\"tla/audit/post-fault-unreached\"},{\"id\":\"tla/audit/vacuous-clause\"},{\"id\":\"tla/audit/uncaught-fault\"},{\"id\":\"tla/audit/unfair-passed\"},{\"id\":\"tla/audit/surviving-mutant\"},{\"id\":\"tla/audit/trace-failed\"},{\"id\":\"tla/audit/coi-bloat\"},{\"id\":\"tla/audit/static-lint\"}]}},\"results\":[");
                var first = true;
                for tgt in targets {
                    let ok = gfork_tla::audit(tgt.spec, tgt.cfg, opts, rep);
                    if rep.sarif_results.len > 0 {
                        if !first { sf.push(','); }
                        first = false;
                        sf.append(rep.sarif_results);
                    }
                    if !ok { all_ok = false; }
                }
                sf.append("]}]}");
                print(sf);
            } else {
                for tgt in targets {
                    let ok = gfork_tla::audit(tgt.spec, tgt.cfg, opts, rep);
                    emit_audit(rep, opts.format);
                    if !ok { all_ok = false; }
                }
            }
            if !all_ok { exit(1); }
            return;
        }
        let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        let ok = gfork_tla::audit(pos[0], cfg_arg, opts, rep);
        emit_audit(rep, opts.format);
        if !ok { exit(1); }
        return;
    }

    if verb == "shrink" {
        var do_cfg = false;
        var do_core = false;
        var sim_seed: i64 = 0;
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--cfg" { do_cfg = true; i += 1; continue; }
            if a == "--core" { do_core = true; i += 1; continue; }
            if a == "--seed" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if !ok { eprint("--seed takes an integer"); exit(2); } sim_seed = v; i += 2; continue; }
            if parse_common_flag(av, i, fmt, tlc_bin, timeout_ms, false) { continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        if pos.len == 0 { eprint("usage: goose tla shrink [--cfg|--core] <Spec[.tla]> [Spec.cfg]"); exit(2); }
        let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        let tmo = if timeout_ms > 0 { timeout_ms } else { 30000 };
        var rc: i64 = 0;
        var out_buf: u8[>..] = [];
        if do_core {
            let r, o = gfork_tla::shrink_core(pos[0], cfg_arg, tlc_bin, tmo);
            rc = r; out_buf.append(o);
        } else if do_cfg {
            let r, o = gfork_tla::shrink_cfg(pos[0], cfg_arg, tlc_bin, tmo);
            rc = r; out_buf.append(o);
        } else {
            let r, o = gfork_tla::shrink_trace(pos[0], cfg_arg, tlc_bin, tmo, sim_seed);
            rc = r; out_buf.append(o);
        }
        print(out_buf);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "check" {
        var opts = gfork_tla::CheckOpts {};
        set_str(opts.format, fmt);
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--adaptive" { opts.adaptive = true; i += 1; continue; }
            if a == "--no-adaptive" { opts.adaptive = false; i += 1; continue; }
            if a == "--int32" { opts.int32 = true; i += 1; continue; }
            if a == "--gpu" || a == "--gpu=auto" { opts.gpu = true; i += 1; continue; }
            if a == "--exact" { opts.exact = true; i += 1; continue; }
            if a == "--no-exact" { opts.exact = false; i += 1; continue; }
            if a == "--por" { opts.por = true; i += 1; continue; }
            if a == "--no-deadlock" || a == "-deadlock" { opts.no_deadlock = true; i += 1; continue; }
            if a == "--coverage" { opts.coverage = true; i += 1; continue; }
            if a == "--check-coverage" { opts.coverage = true; opts.check_coverage = true; i += 1; continue; }
            if a == "--check-machine-closed" { opts.check_machine_closed = true; i += 1; continue; }
            if a == "--auto-symmetry" { opts.auto_symmetry = true; i += 1; continue; }
            if a == "--symmetry-mode" && i + 1 < av.len { set_str(opts.symmetry_mode, av[i + 1]); i += 2; continue; }
            if starts_with(a, "--symmetry-mode=") { set_str(opts.symmetry_mode, a[16..]); i += 1; continue; }
            if a == "--mode" && i + 1 < av.len { set_str(opts.mode, av[i + 1]); i += 2; continue; }
            if starts_with(a, "--mode=") { set_str(opts.mode, a[7..]); i += 1; continue; }
            if a == "--unfair" { opts.unfair = true; i += 1; continue; }
            if (a == "--workers" || a == "-w") && i + 1 < av.len { set_str(opts.workers, av[i + 1]); i += 2; continue; }
            if a == "--max-states" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if !ok || v <= 0 { eprint("--max-states takes a positive integer"); exit(2); } opts.max_states = v; i += 2; continue; }
            if a == "--budget" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if !ok || v < 0 { eprint("--budget takes non-negative ms"); exit(2); } opts.budget_ms = v; i += 2; continue; }
            if a == "--timeout" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if !ok || v <= 0 { eprint("--timeout takes positive seconds"); exit(2); } opts.timeout_ms = v * 1000; i += 2; continue; }
            if a == "--override" && i + 1 < av.len { opts.overrides.push(av[i + 1][..]); i += 2; continue; }
            if a == "--lib" && i + 1 < av.len { opts.libs.push(av[i + 1][..]); i += 2; continue; }
            if a == "--format" && i + 1 < av.len { set_str(opts.format, av[i + 1]); i += 2; continue; }
            if starts_with(a, "--format=") { set_str(opts.format, a[9..]); i += 1; continue; }
            if a == "--tlc" && i + 1 < av.len { set_str(opts.tlc_bin, av[i + 1]); i += 2; continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        if pos.len == 0 { eprint("usage: goose tla check [options] <Spec[.tla]|dir> [Spec.cfg]"); exit(2); }
        if is_dir(pos[0]) {
            var targets: gfork_tla::Target[>..] = [];
            gfork_tla::resolve_dir_targets(pos[0], targets);
            if targets.len == 0 { eprint("no .tla/.cfg pairs found in ", pos[0]); exit(2); }
            var fail_rc: i64 = 0;
            if opts.format == "json" {
                var arr: u8[>..] = [];
                arr.push('[');
                var first = true;
                for tgt in targets {
                    let rc, out = gfork_tla::check(tgt.spec, tgt.cfg, opts);
                    if !first { arr.push(','); }
                    first = false;
                    var e = out.len;
                    while e > 0 && (out[e - 1] == '\n' || out[e - 1] == '\r') { e -= 1; }
                    if e > 0 && out[0] == '{' { arr.append(out[..e]); }
                    else { arr.append("{\"verdict\":\"ERROR\",\"message\":"); gfork_tla::json_esc_into(arr, out[..e]); arr.push('}'); }
                    if rc != 0 && fail_rc == 0 { fail_rc = rc; }
                }
                arr.push(']');
                print(arr);
            } else if opts.format == "sarif" {
                var sf: u8[>..] = [];
                sf.append("{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[");
                var first = true;
                for tgt in targets {
                    let rc, out = gfork_tla::check(tgt.spec, tgt.cfg, opts);
                    let rkey = find(out, "\"runs\":[");
                    if rkey >= 0 {
                        let r0 = rkey + 8;
                        // Strip trailing `]}` (+ newline) from single-spec SARIF envelope to merge runs.
                        var r1 = out.len;
                        while r1 > r0 && (out[r1 - 1] == '\n' || out[r1 - 1] == '\r' || out[r1 - 1] == ' ') { r1 -= 1; }
                        if r1 >= r0 + 2 && out[r1 - 1] == '}' && out[r1 - 2] == ']' { r1 -= 2; }
                        if r1 > r0 {
                            if !first { sf.push(','); }
                            first = false;
                            sf.append(out[r0..r1]);
                        }
                    }
                    if rc != 0 && fail_rc == 0 { fail_rc = rc; }
                }
                sf.append("]}");
                print(sf);
            } else {
                for tgt in targets {
                    let rc, out = gfork_tla::check(tgt.spec, tgt.cfg, opts);
                    print(out);
                    if rc != 0 && fail_rc == 0 { fail_rc = rc; }
                }
            }
            if fail_rc != 0 { exit(fail_rc); }
            return;
        }
        let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        let rc, out = gfork_tla::check(pos[0], cfg_arg, opts);
        print(out);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "eval" {
        var expr: u8[>..] = [];
        var state_j: u8[>..] = [];
        var stdin_jl = false;
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--expr" && i + 1 < av.len { set_str(expr, av[i + 1]); i += 2; continue; }
            if a == "--state" && i + 1 < av.len { set_str(state_j, av[i + 1]); i += 2; continue; }
            if a == "--stdin-jsonl" { stdin_jl = true; i += 1; continue; }
            if parse_common_flag(av, i, fmt, tlc_bin, timeout_ms, false) { continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        if pos.len == 0 || expr.len == 0 { eprint("usage: goose tla eval <Spec> [Cfg] --expr <Expr> [--state <JSON>|--stdin-jsonl]"); exit(2); }
        let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        let rc, out = gfork_tla::eval_expr(pos[0], cfg_arg, expr, state_j, stdin_jl, tlc_bin, timeout_ms);
        print(out);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "step" {
        var state_j: u8[>..] = [];
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--state" && i + 1 < av.len { set_str(state_j, av[i + 1]); i += 2; continue; }
            if parse_common_flag(av, i, fmt, tlc_bin, timeout_ms, false) { continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        if pos.len == 0 || state_j.len == 0 { eprint("usage: goose tla step <Spec> [Cfg] --state <JSON>"); exit(2); }
        let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        let rc, out = gfork_tla::step_state(pos[0], cfg_arg, state_j, tlc_bin, timeout_ms);
        print(out);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "blame" {
        var inv: u8[>..] = [];
        var state_j: u8[>..] = [];
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--inv" && i + 1 < av.len { set_str(inv, av[i + 1]); i += 2; continue; }
            if a == "--state" && i + 1 < av.len { set_str(state_j, av[i + 1]); i += 2; continue; }
            if parse_common_flag(av, i, fmt, tlc_bin, timeout_ms, false) { continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        if pos.len == 0 || inv.len == 0 || state_j.len == 0 { eprint("usage: goose tla blame <Spec> [Cfg] --inv <Name> --state <JSON>"); exit(2); }
        let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        let rc, out = gfork_tla::blame_inv(pos[0], cfg_arg, inv, state_j, tlc_bin, timeout_ms);
        print(out);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "reach" {
        var pred: u8[>..] = [];
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if (a == "--to" || a == "--pred") && i + 1 < av.len { set_str(pred, av[i + 1]); i += 2; continue; }
            if parse_common_flag(av, i, fmt, tlc_bin, timeout_ms, false) { continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        if pos.len == 0 || pred.len == 0 { eprint("usage: goose tla reach <Spec> [Cfg] --to <Predicate>"); exit(2); }
        let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        let rc, out = gfork_tla::reach_pred(pos[0], cfg_arg, pred, tlc_bin, timeout_ms);
        print(out);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "sweep" {
        var mats: (const u8[:])[>..] = [];
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--matrix" && i + 1 < av.len { mats.push(av[i + 1]); i += 2; continue; }
            if parse_common_flag(av, i, fmt, tlc_bin, timeout_ms, false) { continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        if pos.len == 0 || mats.len == 0 { eprint("usage: goose tla sweep <Spec> [Cfg] --matrix K=v1,v2"); exit(2); }
        let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        let rc, out = gfork_tla::sweep_matrix(pos[0], cfg_arg, mats, tlc_bin, timeout_ms);
        print(out);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "trace" {
        var check_hist: u8[>..] = [];
        var trace_p: u8[>..] = [];
        var max_stutter: i64 = 2;
        var trace_cov = false;
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--check-history" && i + 1 < av.len { set_str(check_hist, av[i + 1]); i += 2; continue; }
            if starts_with(a, "--check-history=") { set_str(check_hist, a[16..]); i += 1; continue; }
            if a == "--trace" && i + 1 < av.len { set_str(trace_p, av[i + 1]); i += 2; continue; }
            if a == "--trace-coverage" { trace_cov = true; i += 1; continue; }
            if a == "--trace-max-stutter" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if !ok || v < 0 { eprint("--trace-max-stutter takes a count"); exit(2); } max_stutter = v; i += 2; continue; }
            if parse_common_flag(av, i, fmt, tlc_bin, timeout_ms, true) { continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        if check_hist.len > 0 {
            let hp: const u8[:] = if trace_p.len > 0 { trace_p } else if pos.len > 0 { pos[0] } else { "" };
            if hp.len == 0 { eprint("usage: goose tla trace --check-history elle|linearize <log.jsonl>"); exit(2); }
            let rc, out = gfork_tla::check_history_jsonl(hp, check_hist);
            print(out);
            if rc != 0 { exit(rc); }
            return;
        }
        if pos.len == 0 || trace_p.len == 0 { eprint("usage: goose tla trace <Spec> [Cfg] --trace <log.jsonl>"); exit(2); }
        let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        let rc, out = gfork_tla::trace_validate(pos[0], cfg_arg, trace_p, max_stutter, fmt, tlc_bin, timeout_ms, trace_cov);
        print(out);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "imdp" {
        var tgt: u8[>..] = [];
        var thr: f64 = 0.0;
        var cmp = gfork_prism::PrismCmp.CmpNone;
        var mode = gfork_prism::PrismMode.PmaxOpt;
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--target" && i + 1 < av.len { set_str(tgt, av[i + 1]); i += 2; continue; }
            if a == "--threshold" && i + 1 < av.len { let v, ok = parse_flt(av[i + 1]); if !ok { eprint("--threshold takes float"); exit(2); } thr = v; i += 2; continue; }
            if a == "--cmp" && i + 1 < av.len {
                let cv = av[i + 1];
                if cv == ">=" || cv == "ge" { cmp = .CmpGe; }
                else if cv == ">" || cv == "gt" { cmp = .CmpGt; }
                else if cv == "<=" || cv == "le" { cmp = .CmpLe; }
                else if cv == "<" || cv == "lt" { cmp = .CmpLt; }
                else { eprint("goose tla imdp: unknown --cmp '", cv, "' (expected >=, >, <=, <)"); exit(2); }
                i += 2; continue;
            }
            if a == "--mode" && i + 1 < av.len {
                let mv = av[i + 1];
                if mv == "pmin-pess" { mode = .PminPess; }
                else if mv == "pmin-opt" { mode = .PminOpt; }
                else if mv == "pmax-pess" { mode = .PmaxPess; }
                else if mv == "pmax-opt" { mode = .PmaxOpt; }
                else { eprint("goose tla imdp: unknown --mode '", mv, "' (expected pmin-pess|pmin-opt|pmax-pess|pmax-opt)"); exit(2); }
                i += 2; continue;
            }
            if parse_common_flag(av, i, fmt, tlc_bin, timeout_ms, true) { continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        if pos.len == 0 || tgt.len == 0 { eprint("usage: goose tla imdp <Spec> [Cfg] --target <substr> [--mode pmin-pess|pmax-opt] [--cmp >=|<=] [--threshold P]"); exit(2); }
        let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        let rc, out = gfork_tla::tla_imdp_check(pos[0], cfg_arg, tgt[..], mode, thr, cmp, tlc_bin, timeout_ms);
        print(out);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "infer-types" {
        var emit_tok = false;
        var emit_apa = false;
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--emit-typeok" { emit_tok = true; i += 1; continue; }
            if a == "--emit-apalache-types" { emit_apa = true; i += 1; continue; }
            if parse_common_flag(av, i, fmt, tlc_bin, timeout_ms, true) { continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        if pos.len == 0 { eprint("usage: goose tla infer-types <Spec> [Cfg] [--emit-typeok] [--emit-apalache-types] [--format=json]"); exit(2); }
        let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        let rc, out = gfork_tla::infer_types_spec(pos[0], cfg_arg, emit_tok, emit_apa, fmt, tlc_bin, timeout_ms);
        print(out);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "repl" {
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if parse_common_flag(av, i, fmt, tlc_bin, timeout_ms, false) { continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        if pos.len == 0 { eprint("usage: goose tla repl <Spec> [Cfg]"); exit(2); }
        let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        let rc = gfork_tla::run_repl(pos[0], cfg_arg, tlc_bin);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "dap" {
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if parse_common_flag(av, i, fmt, tlc_bin, timeout_ms, false) { continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        let sp: const u8[:] = if pos.len >= 1 { pos[0] } else { "" };
        let cf: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        let rc = gfork_tla::run_dap(sp, cf, tlc_bin);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "studio" {
        var port: i64 = 7474;
        var hist_expr: u8[>..] = [];
        var trace_p: u8[>..] = [];
        var dump_html = false;
        var max_reqs: i64 = 0;
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--port" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if !ok || v < 0 { eprint("--port takes non-negative int"); exit(2); } port = v; i += 2; continue; }
            if a == "--hist-expr" && i + 1 < av.len { set_str(hist_expr, av[i + 1]); i += 2; continue; }
            if a == "--trace" && i + 1 < av.len { set_str(trace_p, av[i + 1]); i += 2; continue; }
            if starts_with(a, "--trace=") { set_str(trace_p, a[8..]); i += 1; continue; }
            if a == "--dump-html" { dump_html = true; i += 1; continue; }
            if a == "--max-requests" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if !ok || v < 0 { eprint("--max-requests takes non-negative int"); exit(2); } max_reqs = v; i += 2; continue; }
            if parse_common_flag(av, i, fmt, tlc_bin, timeout_ms, false) { continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        if pos.len == 0 && trace_p.len == 0 {
            eprint("usage: goose tla studio <Spec> [Cfg] [--trace <scenario.jsonl>] [--port 7474] [--hist-expr E] [--dump-html]");
            exit(2);
        }
        let sp_arg: const u8[:] = if pos.len >= 1 { pos[0] } else { "" };
        let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        let rc = gfork_tla::run_studio(sp_arg, cfg_arg, port, hist_expr[..], dump_html, max_reqs, tlc_bin, trace_p[..]);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "lsp" {
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--stdio" { i += 1; continue; }
            if parse_common_flag(av, i, fmt, tlc_bin, timeout_ms, false) { continue; }
            reject_unknown_flag(verb, a);
            i += 1;
        }
        let rc = gfork_tla::run_lsp(tlc_bin);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "gen-tests" {
        var lang: u8[>..] = []; lang.append("goose");
        var out_p: u8[>..] = [];
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--lang" && i + 1 < av.len { set_str(lang, av[i + 1]); i += 2; continue; }
            if starts_with(a, "--lang=") { set_str(lang, a[7..]); i += 1; continue; }
            if (a == "-o" || a == "--out") && i + 1 < av.len { set_str(out_p, av[i + 1]); i += 2; continue; }
            if parse_common_flag(av, i, fmt, tlc_bin, timeout_ms, false) { continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        if pos.len == 0 { eprint("usage: goose tla gen-tests <Spec> [Cfg] [--lang goose|rust|csharp|python|go|java|ts] [-o out]"); exit(2); }
        let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        let rc, out = gfork_tla::generate_mbt_tests(pos[0], cfg_arg, lang[..], out_p[..], tlc_bin);
        if out_p.len == 0 || rc != 0 { print(out); }
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "prove" {
        var k: i64 = 4;
        var bmc: i64 = 16;
        var rlimit: i64 = 2000000;
        var param_mode = false;
        var chc_mode = false;
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--param" { param_mode = true; i += 1; continue; }
            if a == "--chc" { chc_mode = true; i += 1; continue; }
            if a == "--k" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if !ok || v <= 0 { eprint("--k takes a positive integer"); exit(2); } k = v; i += 2; continue; }
            if (a == "--bmc" || a == "--triage-depth") && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if !ok || v < 0 { eprint("--bmc/--triage-depth takes a non-negative integer"); exit(2); } bmc = v; i += 2; continue; }
            if a == "--rlimit" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if !ok || v <= 0 { eprint("--rlimit takes a positive integer"); exit(2); } rlimit = v; i += 2; continue; }
            if parse_common_flag(av, i, fmt, tlc_bin, timeout_ms, true) { continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        if pos.len == 0 { eprint("usage: goose tla prove <Spec> [Cfg] [--chc] [--param] [--k N] [--bmc N]"); exit(2); }
        let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        if chc_mode {
            let rc, out = gfork_tla::prove_chc_spec(pos[0], cfg_arg, rlimit, tlc_bin, timeout_ms);
            print(out);
            if rc != 0 { exit(rc); }
            return;
        }
        if param_mode {
            let rc, out = gfork_tla::prove_param_spec(pos[0], cfg_arg, rlimit, fmt, tlc_bin, timeout_ms);
            print(out);
            if rc != 0 { exit(rc); }
            return;
        }
        let rc, out = gfork_tla::prove_spec(pos[0], cfg_arg, k, bmc, rlimit, fmt, tlc_bin, timeout_ms);
        print(out);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "diff-tlc" {
        var jar: u8[>..] = [];
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--jar" && i + 1 < av.len { set_str(jar, av[i + 1]); i += 2; continue; }
            if parse_common_flag(av, i, fmt, tlc_bin, timeout_ms, false) { continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        if pos.len == 0 { eprint("usage: goose tla diff-tlc <Spec> [Cfg] [--jar tla2tools.jar]"); exit(2); }
        let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        let rc, out = gfork_tla::diff_tlc(pos[0], cfg_arg, jar, tlc_bin, timeout_ms);
        print(out);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "graph" {
        var gfmt: u8[>..] = [];
        gfmt.append("dot");
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if parse_common_flag(av, i, gfmt, tlc_bin, timeout_ms, true) { continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        if pos.len == 0 { eprint("usage: goose tla graph <Spec> [Cfg] [--format=dot|mermaid]"); exit(2); }
        let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        let rc, out = gfork_tla::dump_graph(pos[0], cfg_arg, gfmt, tlc_bin, timeout_ms);
        print(out);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "gpu-arena" {
        var cas_root: u8[>..] = [];
        cas_root.append(".gfork/cas");
        var bbits: i64 = 16;
        var fcap: i64 = 65536;
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--cas-root" && i + 1 < av.len { set_str(cas_root, av[i + 1]); i += 2; continue; }
            if a == "--bucket-bits" && i + 1 < av.len {
                let v, ok = parse_int(av[i + 1]);
                if !ok || v < 6 || v > 23 { eprint("error: invalid --bucket-bits (expected 6..23): ", av[i + 1]); exit(2); }
                bbits = v; i += 2; continue;
            }
            if a == "--frontier-cap" && i + 1 < av.len {
                let v, ok = parse_int(av[i + 1]);
                if !ok || v < 1024 || v > 0x7fffffff { eprint("error: invalid --frontier-cap (expected 1024..2147483647): ", av[i + 1]); exit(2); }
                fcap = v; i += 2; continue;
            }
            reject_unknown_flag(verb, a);
            i += 1;
        }
        let rc = gfork_tla::run_gpu_arena_stdio(cas_root[..], bbits, fcap);
        if rc != 0 { exit(rc); }
        return;
    }

    if verb == "lift" {
        var out_p: u8[>..] = [];
        var lift_sm = false;
        var pos: (const u8[:])[>..] = [];
        var i: i64 = 2;
        while i < av.len {
            let a = av[i];
            if a == "--sm" || a == "--lift-sm" { lift_sm = true; i += 1; continue; }
            if (a == "-o" || a == "--out") && i + 1 < av.len { set_str(out_p, av[i + 1]); i += 2; continue; }
            if parse_common_flag(av, i, fmt, tlc_bin, timeout_ms, false) { continue; }
            reject_unknown_flag(verb, a);
            pos.push(a);
            i += 1;
        }
        if pos.len == 0 { eprint("usage: goose tla lift <Spec> [Cfg] [-o out.goose] [--sm]"); exit(2); }
        if lift_sm {
            let tools = gfork_tla::discover_tools(tlc_bin);
            let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
            if tools.tla2goose.len > 0 {
                let tgt = gfork_tla::resolve_target(pos[0], cfg_arg);
                if tgt.err.len > 0 { eprint(tgt.err); exit(2); }
                var out_b: u8[>..] = [];
                var err_b: u8[>..] = [];
                var av_sm: (const u8[:])[>..] = [tools.tla2goose[..], "--lift-sm", tgt.spec[..]];
                if tgt.cfg.len > 0 { av_sm.push(tgt.cfg[..]); }
                let rc_sm = proc::run_args(av_sm, out_b, err_b, "", "", timeout_ms);
                if rc_sm != 0 {
                    if err_b.len > 0 { eprint(err_b[..]); } else if out_b.len > 0 { eprint(out_b[..]); }
                    exit(gfork_tla::norm_rc(rc_sm));
                }
                if out_p.len > 0 {
                    if !write_file(out_p[..], out_b[..]) { eprint("cannot write ", out_p[..]); exit(1); }
                } else {
                    write_stdout(out_b[..]);
                }
                return;
            }
            eprint("goose tla lift --sm: tla2goose binary not found");
            exit(2);
        }
        let cfg_arg: const u8[:] = if pos.len >= 2 { pos[1] } else { "" };
        let rc, out = gfork_tla::lift_spec(pos[0], cfg_arg, out_p, tlc_bin, timeout_ms);
        if out_p.len == 0 || rc != 0 { print(out); }
        if rc != 0 { exit(rc); }
        return;
    }

    eprint("unknown goose tla verb: ", verb, " (run `goose tla help` for available verbs)");
    exit(2);
}
