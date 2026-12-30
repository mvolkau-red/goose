// End-to-end tests for Step 8 (M4 + T4a) features (`#platform script;` port of step8_features.py).
#platform script;
import test;

var exe: u8[>..] = [];
exe.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "build/goose" });
var ai: i64 = 1;
while ai < args.len {
    if args[ai] == "--exe" && ai + 1 < args.len {
        exe.clear(); exe.append(args[ai + 1]); ai += 2;
    } else {
        ai += 1;
    }
}

fn fwd_slashes(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for b in s { out.push(if b == '\\' { '/' } else { b }); }
    return out;
}

var tbase: u8[>..] = []; if !temp_dir(tbase) { return 1; }
let tmp = fs::join(tbase[..], "gs_step8_${pid()}");
let _ = make_dir(tmp[..]);
defer { let _ = fs::remove_tree(tmp[..]); }
let tmp_fwd = fwd_slashes(tmp[..]);
var tr = test::begin();

// 1. Stage 1 + Stage 2: @must_use pass & fail
let mu_ok = fs::join(tmp[..], "mu_ok.goose");
let _ = write_file(mu_ok[..], """
    #import checks;
    @must_use
    fn send(x: i64) -> bool { return x > 0; }
    fn main() {
        let ok = send(1);
        assert(ok);
    }
    #check #run checks::must_use();
    """);
let r1a = sh"${exe} run ${mu_ok}".run();
test::check(tr, "step8_must_use_pass", r1a.code == 0);

let mu_bad = fs::join(tmp[..], "mu_bad.goose");
let _ = write_file(mu_bad[..], """
    #import checks;
    @must_use
    fn send(x: i64) -> bool { return x > 0; }
    fn main() { send(1); }
    #check #run checks::must_use();
    """);
let r1b = sh"${exe} check ${mu_bad}".run();
test::check(tr, "step8_must_use_reject",
            r1b.code != 0 && find(str(r1b.out[..], r1b.err[..])[..], "@must_use") >= 0);

// 2. Stage 2: module effect `forbid_effects`
let dom_dir = fs::join(tmp[..], "domain");
let _ = make_dir(dom_dir[..]);
let pure_dom = fs::join(dom_dir[..], "calc.goose");
let _ = write_file(pure_dom[..], """
    #import comptime;
    #import checks;
    fn double(x: i64) -> i64 { return x * 2; }
    fn main() { let _ = double(5); }
    #check #run checks::forbid_effects("domain/", EFFECT_IMPURE);
    """);
let r2a = sh"${exe} check ${pure_dom}".run();
test::check(tr, "step8_forbid_effects_pass", r2a.code == 0);

let impure_dom = fs::join(dom_dir[..], "bad_calc.goose");
let _ = write_file(impure_dom[..], """
    #import comptime;
    #import checks;
    var g: i64 = 0;
    fn mutate(x: i64) { g = x; }
    fn main() { mutate(5); }
    #check #run checks::forbid_effects("domain/", EFFECT_IMPURE);
    """);
let r2b = sh"${exe} check ${impure_dom}".run();
test::check(tr, "step8_forbid_effects_reject",
            r2b.code != 0 && find(str(r2b.out[..], r2b.err[..])[..], "forbidden effect") >= 0);

// 3. Stage 2: API diff
let api_ok = fs::join(tmp[..], "api_ok.goose");
let _ = write_file(api_ok[..],
    "#import checks;\nfn compute(a: i64, b: i64) -> i64 { return a + b; }\nfn main() { let _ = compute(1, 2); }\n#check #run checks::api_diff(\"fn compute(i64, i64) -> i64\\n\");\n");
let r3a = sh"${exe} check ${api_ok}".run();
test::check(tr, "step8_api_diff_pass", r3a.code == 0);

let api_bad = fs::join(tmp[..], "api_bad.goose");
let _ = write_file(api_bad[..],
    "#import checks;\nfn compute(a: i64) -> i64 { return a; }\nfn main() { let _ = compute(1); }\n#check #run checks::api_diff(\"fn compute(i64, i64) -> i64\\n\");\n");
let r3b = sh"${exe} check ${api_bad}".run();
test::check(tr, "step8_api_diff_reject",
            r3b.code != 0 && find(str(r3b.out[..], r3b.err[..])[..], "breaking API change") >= 0);

// 4. Stage 2: synthetic contract injection (`ct_add_requires` / `ct_add_ensures`)
let syn_h = fs::join(tmp[..], "syn_helper.goose");
let _ = write_file(syn_h[..], """
    import comptime;
    fn add_pos() {
        ct_add_requires("inc_pos", "x >= 0");
        ct_add_ensures("inc_pos", "result > 0");
    }
    """);
let syn_ok = fs::join(tmp[..], "syn_prog.goose");
let _ = write_file(syn_ok[..], """
    #import syn_helper;
    fn inc_pos(x: i64) -> i64 { return x + 1; }
    fn main() {
        let y = inc_pos(5);
        assert(y == 6);
        print("syn-ok");
    }
    #check #run add_pos();
    """);
let r4a = sh"${exe} run ${syn_ok}".run();
test::check(tr, "step8_synthetic_contracts_pass", r4a.code == 0 && find(r4a.out[..], "syn-ok") >= 0);

let syn_bad = fs::join(tmp[..], "syn_fail.goose");
let _ = write_file(syn_bad[..], """
    #import syn_helper;
    fn inc_pos(x: i64) -> i64 { return x + 1; }
    fn main() { let _ = inc_pos(-3); }
    #check #run add_pos();
    """);
let r4b = sh"${exe} run ${syn_bad}".run();
test::check(tr, "step8_synthetic_contracts_catch",
            r4b.code != 0 && find(str(r4b.out[..], r4b.err[..])[..], "requires failed") >= 0);

// 5. Roux-style STRICT SQLite checker (`packages/sqlite/sql.goose`)
let schema_p = fs::join(tmp[..], "schema.sql");
let _ = write_file(schema_p[..],
    "CREATE TABLE users (\n    id INTEGER PRIMARY KEY,\n    name TEXT NOT NULL,\n    score REAL NOT NULL\n) STRICT;\n");
let sql_ok = fs::join(tmp[..], "sql_ok.goose");
let _ = write_file(sql_ok[..], str(
    "import std;\nimport sqlite.sql;\n#import_file \"schema.sql\" as schema_sql;\n#insert #run sql::define_query(\"get_user\", \"UserRow\", schema_sql, \"SELECT id, name, score FROM users WHERE id = :id\");\nfn main() {\n    let r = UserRow { id: 7, name: \"ada\", score: 9.5 };\n    let uid: i64 = 7;\n    let q = sql\"\"\"SELECT id, name FROM users WHERE id = $",
    "{uid}\"\"\";\n    assert(q == \"SELECT id, name FROM users WHERE id = ?1\");\n    assert(r.id == 7);\n    print(\"sql-ok \", get_user_sql());\n}\n")[..]);
let r5a = sh"${exe} run ${sql_ok}".run();
test::check(tr, "step8_sql_strict_pass", r5a.code == 0 && find(r5a.out[..], "sql-ok") >= 0);

let sql_bad = fs::join(tmp[..], "sql_bad_col.goose");
let _ = write_file(sql_bad[..], """
    import sqlite.sql;
    #import_file "schema.sql" as schema_sql;
    #insert #run sql::define_query("bad_q", "BadRow", schema_sql, "SELECT id, nonexistent FROM users WHERE id = :id");
    fn main() {}
    """);
let r5b = sh"${exe} check ${sql_bad}".run();
test::check(tr, "step8_sql_reject_unknown_col",
            r5b.code != 0 && find(str(r5b.out[..], r5b.err[..])[..], "unknown selected column") >= 0);

let loose_sql = fs::join(tmp[..], "loose.sql");
let _ = write_file(loose_sql[..], "CREATE TABLE loose (id INTEGER);\n");
let sql_ns = fs::join(tmp[..], "sql_non_strict.goose");
let _ = write_file(sql_ns[..], """
    import sqlite.sql;
    #import_file "loose.sql" as schema_sql;
    #insert #run sql::define_query("loose_q", "LooseRow", schema_sql, "SELECT id FROM loose");
    fn main() {}
    """);
let r5c = sh"${exe} check ${sql_ns}".run();
test::check(tr, "step8_sql_reject_non_strict",
            r5c.code != 0 && find(str(r5c.out[..], r5c.err[..])[..], "must be declared STRICT") >= 0);

let sql_inj = fs::join(tmp[..], "sql_inj.goose");
let _ = write_file(sql_inj[..],
    str("import sqlite.sql;\nfn main() {\n    let id = 1;\n    let _ = sql\"\"\"SELECT id FROM users WHERE id = $", "{id}; DROP TABLE users\"\"\";\n}\n")[..]);
let r5d = sh"${exe} check ${sql_inj}".run();
test::check(tr, "step8_sql_reject_injection", r5d.code != 0);

// 6. stdlib/build.goose content-addressed DAG runner
let dag_prog = fs::join(tmp[..], "dag_demo.goose");
let _ = write_file(dag_prog[..], str(
    "import std;\nimport os;\nimport build;\nfn main() {\n    let inp = \"", tmp_fwd[..],
    "/src.txt\";\n    let out1 = \"", tmp_fwd[..],
    "/a.out\";\n    let out2 = \"", tmp_fwd[..],
    "/b.out\";\n    let mf = \"", tmp_fwd[..],
    "/build.manifest\";\n    assert(write_file(inp, \"v1\"));\n    var d = build::Dag { .. };\n    let t1 = build::add_target(d, \"gen\", \"gen-cmd\");\n    let t2 = build::add_target(d, \"link\", \"link-cmd\");\n    build::add_dep(d, t2, t1);\n    build::add_input(d, t1, inp);\n    build::add_output(d, t1, out1);\n    build::add_input(d, t2, out1);\n    build::add_output(d, t2, out2);\n    var order: i64[>..] = [];\n    assert(build::plan(d, mf, order));\n    assert(order.len == 2 && order[0] == t1 && order[1] == t2);\n    assert(d.ran[t1] && d.ran[t2]);\n    assert(write_file(out1, \"a1\"));\n    build::finish_target(d, t1);\n    assert(write_file(out2, \"b1\"));\n    build::finish_target(d, t2);\n    assert(build::save_manifest(d, mf));\n    assert(build::plan(d, mf, order));\n    assert(d.skipped[t1] && d.skipped[t2]);\n    assert(write_file(inp, \"v2\"));\n    assert(build::plan(d, mf, order));\n    assert(d.ran[t1] && d.ran[t2]);\n    build::add_dep(d, t1, t2);\n    assert(!build::plan(d, mf, order));\n    print(\"dag-ok\");\n}\n")[..]);
let r6 = sh"${exe} run ${dag_prog}".run();
test::check(tr, "step8_build_dag_and_cycles", r6.code == 0 && find(r6.out[..], "dag-ok") >= 0);

return test::finish(tr, "step8_features");
