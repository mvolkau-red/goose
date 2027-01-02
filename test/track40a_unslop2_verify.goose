// Phase 40 Track 40A-Unslop-2 E2E Verification (`test/track40a_unslop2_verify.goose`):
//   [1/6] U2-Discard (proven_lossless) + 0-FP negatives + U2-Fallible (--level=advisory)
//   [2/6] todo<T>() / todo() / dbg<T>() + EF_DEBUG (goose dev POC OK, --verdict=full & --release FAIL, --allow-todo & dead if false & defensive abort OK)
//   [3/6] 95/5 Verb Collapse: daily `goose check` stderr advisory (exit 0) + `--verdict=full` Deliver gate (unslop + todo/dbg in single JSON)
//   [4/6] Zero-arg `goose fix [--check] file.goose` (applies U1/U2/U2-Discard/U3/U4 + formats + verifies + idempotent)
//   [5/6] `goose sim` auto `-O1` + hot-loop BCE (JIT + `--verify-determinism`)
//   [6/6] CLI Help Hygiene + `conduit.goose` `--verdict=full` + 7-file 0-FP gate
import std, os, fs, proc;

fn resolve_gbin(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 { return; }
    out.clear();
    #if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    } else {
        if file_exists("build/goose") { out.append("build/goose"); return; }
    }
    out.append("goose");
}

fn run_cmd(args: const (const u8[:])[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    out.clear();
    err.clear();
    return proc::run_args(args, out, err);
}

// ---- [1/6] U2-Discard (proven_lossless) + 0-FP Negatives + U2-Fallible (--level=advisory) ----
fn test_u2_discard_and_fallible(gbin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    // Use a non-test-looking path under .work/t40a_u2/ so U2-Fallible (which skips test/ paths) fires!
    let p = ".work/t40a_u2/sample_app.goose";
    let src = """
enum Status { Ok, Err }

pure fn mask8(x: u64) -> u64 { return x & 255; }
pure fn risky_div(a: i64, b: i64) -> i64 { return a / b; }
pure fn spin_while(x: u64) -> u64 {
    var k: u64 = x;
    while k > 0 { k = k >> 1; }
    return k;
}
pure fn dyn_cap(n: i64) -> i64 {
    let buf: i64[..] = [..n];
    return buf.len;
}
struct LimBox { buf: u8[..4] = [] }
pure fn check_lim_param(b: u8[..4]) -> i64 { return b.len; }
pure fn wrap_lim(s: const u8[:]) -> LimBox { return LimBox { buf: s }; }
fn mutate_it(x: i64&) -> u64 { x += 1; return x as! u64; }
fn might_fail(x: i64&, v: i64) -> i64, Status {
    if v < 0 { return 0, .Err; }
    x += 1;
    return x, .Ok;
}

fn work(a: u64, b: i64, sl: const u8[:]) -> i64 {
    var m: i64 = b;
    _ = mask8(a);
    _ = risky_div(b, 2);
    _ = spin_while(a);
    _ = dyn_cap(b);
    _ = check_lim_param(sl);
    _ = wrap_lim(sl);
    _ = mutate_it(m).mask8();
    _ = mask8((b + 1) as! u64);
    let _ = mask8(a);
    _ = might_fail(m, b);
    return m;
}

fn main() {
    let s: u8[2] = [1, 2];
    let _ = work(12, 4, s[..]);
}
""";
    assert(write_file(p, src));

    // --level=proven (default): ONLY `_ = mask8(a);` triggers U2-Discard!
    // Zero FPs on `_ = risky_div`, `_ = mutate_it`, `let _ = mask8`, `_ = might_fail`.
    let rc1 = run_cmd([gbin, "query", "unslop", p, "--format=json"], out, err);
    assert(rc1 == 0);
    assert(find(out[..], "\"total\":1") >= 0);
    assert(find(out[..], "\"proven\":1") >= 0);
    assert(find(out[..], "\"rule\":\"U2-Discard\"") >= 0);
    assert(find(out[..], "\"tier\":\"proven_lossless\"") >= 0);

    // --level=advisory: ALSO emits U2-Fallible advisory for `_ = might_fail(b);`, while proven stays 1!
    let rc2 = run_cmd([gbin, "query", "unslop", p, "--level=advisory", "--format=json"], out, err);
    assert(rc2 == 0);
    assert(find(out[..], "\"total\":2") >= 0);
    assert(find(out[..], "\"proven\":1") >= 0);
    assert(find(out[..], "\"rule\":\"U2-Fallible\"") >= 0);
    assert(find(out[..], "\"tier\":\"advisory\"") >= 0);
    print("  [1/6] U2-Discard (proven_lossless) + 0-FP negatives + U2-Fallible (--level=advisory): PASS");
}

// ---- [2/6] todo<T>() / todo() / dbg<T>() + EF_DEBUG across dev / --verdict=full / --release ----
fn test_todo_and_dbg(gbin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    // 2a. Reachable dbg<T>() inside `pure fn`: allowed in `goose dev --once`, forbidden in `--verdict=full` & `--release`!
    let p_dbg = ".work/t40a_u2/app_dbg.goose";
    let src_dbg = """
import std;
pure fn doubled(x: i64) -> i64 {
    return dbg(x) + x;
}
fn main() {
    let r = doubled(21);
    assert(r == 42);
}
""";
    assert(write_file(p_dbg, src_dbg));
    let rc_dev = run_cmd([gbin, "dev", "--once", p_dbg], out, err);
    assert(rc_dev == 0);
    assert(find(err[..], "[dbg ") >= 0 && find(err[..], "doubled") >= 0);

    let rc_vf = run_cmd([gbin, "check", "--verdict=full", "--format=json", p_dbg], out, err);
    assert(rc_vf != 0);
    assert(find(err[..], "\"verdict\":\"FAIL\"") >= 0);
    assert(find(err[..], "\"todo_dbg\":1") >= 0);
    assert(find(err[..], "goose/debug/reachable") >= 0);

    let rel_bin = ".work/t40a_u2/rel_dbg_out";
    let rc_rel_fail = run_cmd([gbin, "build", "--release", "-o", rel_bin, p_dbg], out, err);
    assert(rc_rel_fail != 0);
    assert(find(err[..], "--allow-todo") >= 0);

    let rc_rel_allow = run_cmd([gbin, "build", "--release", "--allow-todo", "-o", rel_bin, p_dbg], out, err);
    assert(rc_rel_allow == 0);
    let rc_chk_prof = run_cmd([gbin, "build", "--profile", "checked", "-o", ".work/t40a_u2/chk_dbg_out", p_dbg], out, err);
    assert(rc_chk_prof == 0);

    // 2b. Reachable todo<T>() and abort("TODO: ...") fail `--verdict=full` and `--release`!
    let p_todo = ".work/t40a_u2/app_todo.goose";
    let src_todo = """
import std, os;
pure fn compute(n: i64) -> i64 {
    if n == 1 { return todo<i64>("finish me"); }
    if n == 2 { todo("void todo"); }
    abort("TODO: other branch");
}
fn main() {
    let x = compute(args().len);
    print(x);
}
""";
    assert(write_file(p_todo, src_todo));
    let rc_td_vf = run_cmd([gbin, "check", "--verdict=full", "--format=json", p_todo], out, err);
    assert(rc_td_vf != 0);
    assert(find(err[..], "\"todo_dbg\":3") >= 0);
    assert(find(err[..], "goose/todo/reachable") >= 0);

    let rc_td_rel = run_cmd([gbin, "build", "--release", "-o", ".work/t40a_u2/rel_todo_out", p_todo], out, err);
    assert(rc_td_rel != 0);

    // 2c. Dead `if false { todo<i64>(); }` + defensive `abort("bad state")` PASS BOTH `--verdict=full` & `--release`!
    let p_safe = ".work/t40a_u2/app_safe.goose";
    let src_safe = """
import std;
fn guarded(x: i64) -> i64 {
    if false { return todo<i64>("dead"); }
    if x < 0 { abort("negative input rejected"); }
    return x + 1;
}
fn main() {
    assert(guarded(5) == 6);
}
""";
    assert(write_file(p_safe, src_safe));
    let rc_sf_vf = run_cmd([gbin, "check", "--verdict=full", p_safe], out, err);
    assert(rc_sf_vf == 0);
    let rc_sf_rel = run_cmd([gbin, "build", "--release", "-o", ".work/t40a_u2/rel_safe_out", p_safe], out, err);
    assert(rc_sf_rel == 0);

    // 2d. Global-initializer dbg/todo caught by ScanTodoAborts in `--verdict=full` & `--release` + SARIF output!
    let p_g = ".work/t40a_u2/app_global_dbg.goose";
    let src_g = """
import std;
let G_X: i64 = dbg(7);
fn main() { assert(G_X == 7); }
""";
    assert(write_file(p_g, src_g));
    let rc_g_vf = run_cmd([gbin, "check", "--verdict=full", "--format=sarif", p_g], out, err);
    assert(rc_g_vf != 0 && find(err[..], "goose/debug/reachable") >= 0);
    let rc_g_rel = run_cmd([gbin, "build", "--release", "-o", ".work/t40a_u2/rel_g_out", p_g], out, err);
    assert(rc_g_rel != 0);
    print("  [2/6] todo<T>() / dbg<T>() + EF_DEBUG (dev OK, --verdict=full & --release gate, globals, SARIF, dead/defensive OK): PASS");
}

// ---- [3/6] 95/5 Verb Collapse: Daily `goose check` advisory + `--verdict=full` unslop gate ----
fn test_verb_collapse_check_and_verdict(gbin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    let p_slop = ".work/t40a_u2/sloppy.goose";
    let src_slop = """
fn f(a: i64) -> i64 {
    var k: i64 = a + 1;
    return k;
}
fn main() { assert(f(3) == 4); }
""";
    assert(write_file(p_slop, src_slop));

    // Daily `goose check`: exit 0, emits concise advisory on stderr (stdout stays clean!).
    let rc_chk = run_cmd([gbin, "check", p_slop], out, err);
    assert(rc_chk == 0);
    assert(out.len == 0);
    assert(find(err[..], "U1") >= 0);

    // Deliver `goose check --verdict=full --format=json`: fails closed in ONE valid JSON document!
    let rc_vf = run_cmd([gbin, "check", "--verdict=full", "--format=json", p_slop], out, err);
    assert(rc_vf != 0);
    assert(find(err[..], "\"verdict\":\"FAIL\"") >= 0);
    assert(find(err[..], "\"unslop_proven\":1") >= 0);
    assert(find(err[..], "goose/unslop/proven") >= 0);
    // Ensure there is strictly ONE JSON object (no concatenated `gfork.unslop.v1` blob!).
    assert(find(err[..], "gfork.unslop.v1") < 0 && out.len == 0);
    print("  [3/6] 95/5 Verb Collapse (daily check stderr advisory + --verdict=full Deliver gate): PASS");
}

// ---- [4/6] Zero-Arg `goose fix [--check] file.goose` ----
fn test_zero_arg_fix(gbin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    let p_fix = ".work/t40a_u2/fix_me.goose";
    let src_fix = """
import math;

pure fn mask4(x: u64) -> u64 { return x & 15; }
fn pair_ret(v: i64) -> i64, i64 { return v + 1, v + 2; }

fn messy(x: i64) -> i64 {
    var ro: i64 = x + 10;
    let dead_pure: i64 = 99;
    let keep_v, drop_v = pair_ret(ro);
    _ = mask4(7);
    return keep_v;
    let after_ret: i64 = 123;
}

fn main() {
    assert(messy(5) == 16);
}
""";
    assert(write_file(p_fix, src_fix));

    // Dry-run `--check`: reports pending edits, exits 1, leaves file untouched!
    let rc_dry = run_cmd([gbin, "fix", "--check", p_fix], out, err);
    assert(rc_dry == 1);
    var after_dry: u8[>..] = [];
    assert(read_file(p_fix, after_dry));
    assert(find(after_dry[..], "import math;") >= 0);
    assert(find(after_dry[..], "var ro:") >= 0);

    // Zero-arg `goose fix file.goose`: applies U1, U2 (delete + multi `_`), U2-Discard, U3, U4, formats & verifies!
    let rc_fix = run_cmd([gbin, "fix", p_fix], out, err);
    assert(rc_fix == 0);
    var fixed: u8[>..] = [];
    assert(read_file(p_fix, fixed));
    assert(find(fixed[..], "import math;") < 0);
    assert(find(fixed[..], "var ro:") < 0 && find(fixed[..], "let ro:") >= 0);
    assert(find(fixed[..], "dead_pure") < 0);
    assert(find(fixed[..], "drop_v") < 0);
    assert(find(fixed[..], "_ = mask4(7)") < 0);
    assert(find(fixed[..], "after_ret") < 0);

    // Post-fix: 0 unslop findings, runs & passes `--verdict=full`, and `goose fix --check` exits 0!
    let rc_u = run_cmd([gbin, "query", "unslop", "--fail-on-proven", p_fix], out, err);
    assert(rc_u == 0);
    let rc_r = run_cmd([gbin, "run", p_fix], out, err);
    assert(rc_r == 0);
    let rc_vf = run_cmd([gbin, "check", "--verdict=full", p_fix], out, err);
    assert(rc_vf == 0);
    let rc_idem = run_cmd([gbin, "fix", "--check", p_fix], out, err);
    assert(rc_idem == 0);

    // Edge cases for CollectUnslopSpanEdits: multi-line U3 if-block, escaped backslash + sibling stmt,
    // same-line imports, raw `"""..."""` string + sibling stmt, same-line U3 + exempt FnDecl
    let p_edge = ".work/t40a_u2/fix_edge.goose";
    var src_edge: u8[>..] = [];
    src_edge.append("import math; import os;\n\n");
    src_edge.append("fn edge_fn(n: i64) -> i64 {\n");
    src_edge.append("    let s_dead = \"\\\\\"; let live_v: i64 = n + 1;\n");
    src_edge.append("    let raw_dead = \"\"\"\\\"\"\"; let live_raw2 = \"\\\"\";\n");
    src_edge.append("    let raw_del = \"\"\"\\\"\"\";\n");
    src_edge.append("    let _ = args().len;\n");
    src_edge.append("    return live_v + live_raw2.len;\n");
    src_edge.append("    let dead_before_fn: i64 = 1; fn helper_after() -> i64 { return 2; }\n");
    src_edge.append("}\n\n");
    src_edge.append("fn edge_u3_block(n: i64) -> i64 {\n");
    src_edge.append("    return n;\n");
    src_edge.append("    if n > 0 {\n");
    src_edge.append("        print(n);\n");
    src_edge.append("    }\n");
    src_edge.append("}\n\n");
    src_edge.append("fn main() { assert(edge_fn(2) == 4 && edge_u3_block(1) == 1); }\n");
    assert(write_file(p_edge, src_edge[..]));
    let rc_ef = run_cmd([gbin, "fix", p_edge], out, err);
    assert(rc_ef == 0);
    // Must still compile & run (live_v, live_raw2, helper_after, import os preserved; raw_del & multi-line dead `if` cleanly deleted)!
    assert(run_cmd([gbin, "run", p_edge], out, err) == 0);
    var edge_after: u8[>..] = [];
    assert(read_file(p_edge, edge_after));
    assert(find(edge_after[..], "live_v") >= 0 && find(edge_after[..], "live_raw2") >= 0);
    assert(find(edge_after[..], "raw_del") < 0);
    assert(find(edge_after[..], "helper_after") >= 0);
    assert(find(edge_after[..], "print(n)") < 0);

    // Main-less library module works identically under both `goose fix --check` and `goose fix`!
    let p_mod = ".work/t40a_u2/fix_lib_mod.goose";
    assert(write_file(p_mod, "namespace fix_lib_mod;\nfn helper(x: i64) -> i64 { var y: i64 = x + 1; return y; }\n"));
    assert(run_cmd([gbin, "fix", "--check", p_mod], out, err) == 1);
    assert(run_cmd([gbin, "fix", p_mod], out, err) == 0);
    assert(run_cmd([gbin, "fix", "--check", p_mod], out, err) == 0);
    print("  [4/6] Zero-arg `goose fix [--check]` (U1/U2/U2-Discard/U3/U4 + multi-line/escape/lib-mod + idempotent): PASS");
}

// ---- [5/6] `goose sim` Auto `-O1` + Hot-Loop BCE ----
fn test_sim_auto_o1_bce(gbin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    let p_sim = ".work/t40a_u2/sim_o1.goose";
    let src_sim = """
import sim;

fn main() {
    var s = sim::Sim {};
    sim::init(s);
    var arr: i64[64] = [0; 64];
    var sum: i64 = 0;
    for i in 0..arr.len {
        arr[i] = i * 3;
        sum += arr[i];
    }
    sim::record_hash(s, sum as! u64);
    sim::check(s, "sum_exact", sum == 6048);
    assert(sim::finish(s));
}
""";
    assert(write_file(p_sim, src_sim));
    // Single-run JIT `goose sim --stats`: auto `-O1` AND BCE elides index check!
    let rc_s1 = run_cmd([gbin, "sim", "--stats", p_sim], out, err);
    assert(rc_s1 == 0);
    var combined: u8[>..] = [];
    combined.append(out[..]);
    combined.append(err[..]);
    assert(find(combined[..], "optimized -O1:") >= 0);
    assert(find(combined[..], "bce: elided") >= 0);

    // Multi-run `--verify-determinism`: uses `--fast -O1` with BCE intact; `-g` preserves `-O0`!
    let rc_s2 = run_cmd([gbin, "sim", "--verify-determinism", p_sim], out, err);
    assert(rc_s2 == 0);
    let rc_s3 = run_cmd([gbin, "sim", "-g", "--verify-determinism", p_sim], out, err);
    assert(rc_s3 == 0);
    print("  [5/6] `goose sim` auto `-O1` + hot-loop BCE (JIT + --verify-determinism + -g): PASS");
}

// ---- [6/6] CLI Help Hygiene + `conduit.goose` Deliver Gate + 7-File 0-FP Check ----
fn test_help_and_zero_fp(gbin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    assert(run_cmd([gbin, "--help"], out, err) == 0);
    assert(find(out[..], "unslop") >= 0);
    assert(run_cmd([gbin, "query", "--help"], out, err) == 0);
    assert(find(out[..], "unslop") >= 0 && find(out[..], "--level") >= 0);
    assert(run_cmd([gbin, "fix", "--help"], out, err) == 0);
    assert(find(out[..], "--codemod") >= 0 && find(out[..], "--check") >= 0);

    // `bench/fourneau/conduit.goose` passes `--verdict=full` cleanly after removing unused `import std;`!
    let rc_c = run_cmd([gbin, "check", "--verdict=full", "bench/fourneau/conduit.goose"], out, err);
    assert(rc_c == 0);

    // Confirm `U2-Discard` adds 0 FPs on flagship packages/stdlib (0 findings on ledger, search, prism, secret, ct_sort, gpu_hybrid).
    assert(run_cmd([gbin, "query", "unslop", "--fail-on-proven", "test/phase39a_ledger_verify.goose", "--fn=gfork_ledger::*"], out, err) == 0);
    assert(run_cmd([gbin, "query", "unslop", "--fail-on-proven", "test/phase39b_search_verify.goose", "--fn=gfork_search::*"], out, err) == 0);
    assert(run_cmd([gbin, "query", "unslop", "--fail-on-proven", "test/phase40a_prism_verify.goose", "--fn=gfork_prism::*"], out, err) == 0);
    assert(run_cmd([gbin, "query", "unslop", "--fail-on-proven", "test/phase37a_track1_verify.goose", "--fn=secret::*"], out, err) == 0);
    assert(run_cmd([gbin, "query", "unslop", "--fail-on-proven", "test/phase37a_track1_verify.goose", "--fn=ct_sort::*"], out, err) == 0);
    assert(run_cmd([gbin, "query", "unslop", "--fail-on-proven", "test/phase36c_verify.goose", "--fn=gpu_hybrid::*"], out, err) == 0);
    print("  [6/6] CLI Help Hygiene + conduit.goose --verdict=full + 0-FP flagship check: PASS");
}

fn main() {
    print("Phase 40 Track 40A-Unslop-2 Verification:");
    let _ = fs::make_dirs(".work/t40a_u2");
    defer { let _ = fs::remove_tree(".work/t40a_u2"); };
    var gbin: u8[>..] = [];
    resolve_gbin(gbin);
    test_u2_discard_and_fallible(gbin[..]);
    test_todo_and_dbg(gbin[..]);
    test_verb_collapse_check_and_verdict(gbin[..]);
    test_zero_arg_fix(gbin[..]);
    test_sim_auto_o1_bce(gbin[..]);
    test_help_and_zero_fp(gbin[..]);
    print("TRACK 40A-UNSLOP-2 VERIFY: PASS (6/6)");
}
