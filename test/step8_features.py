#!/usr/bin/env python3
"""Integration tests for Step 8 (M4 + T4a) features:
- Stage 1 lazy post-Purity flat SoA reflection tables (`decl_call_edges`, `decl_effects`,
  `decl_fn_locs`, `decl_body_nodes`)
- Stage 2 `#check #run` + 3 built-in checks (`checks::must_use`, `checks::forbid_effects`,
  `checks::api_diff`) + synthetic contract injection (`ct_add_requires` / `ct_add_ensures`)
- Roux-style compile-time STRICT SQLite checker (`stdlib/sql.goose`: safe value-level
  `sql\"\"\"...\"\"\"` + compile-time `sql::define_query` catching bad table/col/non-STRICT)
- `stdlib/build.goose` content-addressed DAG runner (topo order, cycle detection, cache hit
  & invalidation on input edit).
"""
import argparse
import os
import subprocess
import sys
import tempfile


def run(cmd, cwd=None):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    args = ap.parse_args()
    exe = os.path.abspath(args.exe)

    passed = 0
    failed = 0

    def check(name, cond, detail=""):
        nonlocal passed, failed
        if cond:
            print(f"PASS: {name}")
            passed += 1
        else:
            print(f"FAIL: {name}\n  {detail}")
            failed += 1

    with tempfile.TemporaryDirectory() as tmp:
        # 1. Stage 1 + Stage 2: @must_use pass & fail
        mu_ok = os.path.join(tmp, "mu_ok.goose")
        with open(mu_ok, "w") as f:
            f.write(
                '#import checks;\n'
                '@must_use\n'
                'fn send(x: i64) -> bool { return x > 0; }\n'
                'fn main() {\n'
                '    let ok = send(1);\n'
                '    assert(ok);\n'
                '}\n'
                '#check #run checks::must_use();\n'
            )
        r = run([exe, "run", mu_ok])
        check("Stage 2 @must_use allows used result", r.returncode == 0, r.stdout + r.stderr)

        mu_bad = os.path.join(tmp, "mu_bad.goose")
        with open(mu_bad, "w") as f:
            f.write(
                '#import checks;\n'
                '@must_use\n'
                'fn send(x: i64) -> bool { return x > 0; }\n'
                'fn main() {\n'
                '    send(1);\n'
                '}\n'
                '#check #run checks::must_use();\n'
            )
        r = run([exe, "check", mu_bad])
        check("Stage 2 @must_use rejects discarded result", r.returncode != 0 and "@must_use" in (r.stdout + r.stderr), r.stdout + r.stderr)

        # 2. Stage 2: module effect `forbids`
        dom_dir = os.path.join(tmp, "domain")
        os.makedirs(dom_dir)
        pure_dom = os.path.join(dom_dir, "calc.goose")
        with open(pure_dom, "w") as f:
            f.write(
                '#import comptime;\n'
                '#import checks;\n'
                'fn double(x: i64) -> i64 { return x * 2; }\n'
                'fn main() { let _ = double(5); }\n'
                '#check #run checks::forbid_effects("domain/", EFFECT_IMPURE);\n'
            )
        r = run([exe, "check", pure_dom])
        check("Stage 2 forbid_effects passes pure module", r.returncode == 0, r.stdout + r.stderr)

        impure_dom = os.path.join(dom_dir, "bad_calc.goose")
        with open(impure_dom, "w") as f:
            f.write(
                '#import comptime;\n'
                '#import checks;\n'
                'var g: i64 = 0;\n'
                'fn mutate(x: i64) { g = x; }\n'
                'fn main() { mutate(5); }\n'
                '#check #run checks::forbid_effects("domain/", EFFECT_IMPURE);\n'
            )
        r = run([exe, "check", impure_dom])
        check("Stage 2 forbid_effects rejects impure module", r.returncode != 0 and "forbidden effect" in (r.stdout + r.stderr), r.stdout + r.stderr)

        # 3. Stage 2: API diff
        api_ok = os.path.join(tmp, "api_ok.goose")
        with open(api_ok, "w") as f:
            f.write(
                '#import checks;\n'
                'fn compute(a: i64, b: i64) -> i64 { return a + b; }\n'
                'fn main() { let _ = compute(1, 2); }\n'
                '#check #run checks::api_diff("fn compute(i64, i64) -> i64\\n");\n'
            )
        r = run([exe, "check", api_ok])
        check("Stage 2 api_diff passes matching baseline", r.returncode == 0, r.stdout + r.stderr)

        api_bad = os.path.join(tmp, "api_bad.goose")
        with open(api_bad, "w") as f:
            f.write(
                '#import checks;\n'
                'fn compute(a: i64) -> i64 { return a; }\n'
                'fn main() { let _ = compute(1); }\n'
                '#check #run checks::api_diff("fn compute(i64, i64) -> i64\\n");\n'
            )
        r = run([exe, "check", api_bad])
        check("Stage 2 api_diff rejects signature change", r.returncode != 0 and "breaking API change" in (r.stdout + r.stderr), r.stdout + r.stderr)

        # 4. Stage 2: synthetic contract injection (`ct_add_requires` / `ct_add_ensures`)
        syn_helper = os.path.join(tmp, "syn_helper.goose")
        with open(syn_helper, "w") as f:
            f.write(
                'import comptime;\n'
                'fn add_pos() {\n'
                '    ct_add_requires("inc_pos", "x >= 0");\n'
                '    ct_add_ensures("inc_pos", "result > 0");\n'
                '}\n'
            )
        syn_prog = os.path.join(tmp, "syn_prog.goose")
        with open(syn_prog, "w") as f:
            f.write(
                '#import syn_helper;\n'
                'fn inc_pos(x: i64) -> i64 { return x + 1; }\n'
                'fn main() {\n'
                '    let y = inc_pos(5);\n'
                '    assert(y == 6);\n'
                '    print("syn-ok");\n'
                '}\n'
                '#check #run add_pos();\n'
            )
        r = run([exe, "run", syn_prog])
        check("Stage 2 ct_add_requires + ct_add_ensures passes valid call", r.returncode == 0 and "syn-ok" in r.stdout, r.stdout + r.stderr)

        syn_fail = os.path.join(tmp, "syn_fail.goose")
        with open(syn_fail, "w") as f:
            f.write(
                '#import syn_helper;\n'
                'fn inc_pos(x: i64) -> i64 { return x + 1; }\n'
                'fn main() { let _ = inc_pos(-3); }\n'
                '#check #run add_pos();\n'
            )
        r = run([exe, "run", syn_fail])
        check("Stage 2 injected requires catches invalid call at runtime", r.returncode != 0 and "requires failed" in (r.stdout + r.stderr), r.stdout + r.stderr)

        # 5. Roux-style STRICT SQLite checker (`stdlib/sql.goose`)
        schema_path = os.path.join(tmp, "schema.sql")
        with open(schema_path, "w") as f:
            f.write(
                "CREATE TABLE users (\n"
                "    id INTEGER PRIMARY KEY,\n"
                "    name TEXT NOT NULL,\n"
                "    score REAL NOT NULL\n"
                ") STRICT;\n"
            )
        sql_ok = os.path.join(tmp, "sql_ok.goose")
        with open(sql_ok, "w") as f:
            f.write(
                'import std;\nimport sql;\n'
                '#import_file "schema.sql" as schema_sql;\n'
                '#insert #run sql::define_query("get_user", "UserRow", schema_sql, "SELECT id, name, score FROM users WHERE id = :id");\n'
                'fn main() {\n'
                '    let r = UserRow { id: 7, name: "ada", score: 9.5 };\n'
                '    let uid: i64 = 7;\n'
                '    let q = sql"""SELECT id, name FROM users WHERE id = ${uid}""";\n'
                '    assert(q == "SELECT id, name FROM users WHERE id = ?1");\n'
                '    assert(r.id == 7);\n'
                '    print("sql-ok ", get_user_sql());\n'
                '}\n'
            )
        r = run([exe, "run", sql_ok])
        check("Roux STRICT SQLite query + typed row + sql\"\"\"...\"\"\" pass", r.returncode == 0 and "sql-ok" in r.stdout, r.stdout + r.stderr)

        sql_bad_col = os.path.join(tmp, "sql_bad_col.goose")
        with open(sql_bad_col, "w") as f:
            f.write(
                'import sql;\n'
                '#import_file "schema.sql" as schema_sql;\n'
                '#insert #run sql::define_query("bad_q", "BadRow", schema_sql, "SELECT id, nonexistent FROM users WHERE id = :id");\n'
                'fn main() {}\n'
            )
        r = run([exe, "check", sql_bad_col])
        check("Roux STRICT SQLite rejects unknown column at compile time", r.returncode != 0 and "unknown selected column" in (r.stdout + r.stderr), r.stdout + r.stderr)

        non_strict = os.path.join(tmp, "loose.sql")
        with open(non_strict, "w") as f:
            f.write("CREATE TABLE loose (id INTEGER);\n")
        sql_non_strict = os.path.join(tmp, "sql_non_strict.goose")
        with open(sql_non_strict, "w") as f:
            f.write(
                'import sql;\n'
                '#import_file "loose.sql" as schema_sql;\n'
                '#insert #run sql::define_query("loose_q", "LooseRow", schema_sql, "SELECT id FROM loose");\n'
                'fn main() {}\n'
            )
        r = run([exe, "check", sql_non_strict])
        check("Roux STRICT SQLite rejects non-STRICT table at compile time", r.returncode != 0 and "must be declared STRICT" in (r.stdout + r.stderr), r.stdout + r.stderr)

        sql_inj = os.path.join(tmp, "sql_inj.goose")
        with open(sql_inj, "w") as f:
            f.write(
                'import sql;\n'
                'fn main() {\n'
                '    let id = 1;\n'
                '    let _ = sql"""SELECT id FROM users WHERE id = ${id}; DROP TABLE users""";\n'
                '}\n'
            )
        r = run([exe, "check", sql_inj])
        check("sql\"\"\"...\"\"\" @const_check rejects multi-statement injection", r.returncode != 0, r.stdout + r.stderr)

        # 6. stdlib/build.goose content-addressed DAG runner
        dag_prog = os.path.join(tmp, "dag_demo.goose")
        with open(dag_prog, "w") as f:
            f.write(
                'import std;\nimport os;\nimport build;\n'
                'fn main() {\n'
                f'    let inp = "{os.path.join(tmp, "src.txt").replace(chr(92), "/")}";\n'
                f'    let out1 = "{os.path.join(tmp, "a.out").replace(chr(92), "/")}";\n'
                f'    let out2 = "{os.path.join(tmp, "b.out").replace(chr(92), "/")}";\n'
                f'    let mf = "{os.path.join(tmp, "build.manifest").replace(chr(92), "/")}";\n'
                '    assert(write_file(inp, "v1"));\n'
                '    var d = build::Dag { .. };\n'
                '    let t1 = build::add_target(d, "gen", "gen-cmd");\n'
                '    let t2 = build::add_target(d, "link", "link-cmd");\n'
                '    build::add_dep(d, t2, t1);\n'
                '    build::add_input(d, t1, inp);\n'
                '    build::add_output(d, t1, out1);\n'
                '    build::add_input(d, t2, out1);\n'
                '    build::add_output(d, t2, out2);\n'
                '    var order: i64[>..] = [];\n'
                '    // Cold run: both targets must run in topological order t1 -> t2\n'
                '    assert(build::plan(d, mf, order));\n'
                '    assert(order.len == 2 && order[0] == t1 && order[1] == t2);\n'
                '    assert(d.ran[t1] && d.ran[t2]);\n'
                '    assert(write_file(out1, "a1"));\n'
                '    build::finish_target(d, t1);\n'
                '    assert(write_file(out2, "b1"));\n'
                '    build::finish_target(d, t2);\n'
                '    assert(build::save_manifest(d, mf));\n'
                '    // Warm run: unchanged inputs -> both skipped\n'
                '    assert(build::plan(d, mf, order));\n'
                '    assert(d.skipped[t1] && d.skipped[t2]);\n'
                '    // Edit input -> both invalidated\n'
                '    assert(write_file(inp, "v2"));\n'
                '    assert(build::plan(d, mf, order));\n'
                '    assert(d.ran[t1] && d.ran[t2]);\n'
                '    // Cycle detection\n'
                '    build::add_dep(d, t1, t2);\n'
                '    assert(!build::plan(d, mf, order));\n'
                '    print("dag-ok");\n'
                '}\n'
            )
        r = run([exe, "run", dag_prog])
        check("stdlib/build.goose content-addressed DAG + cycle detection", r.returncode == 0 and "dag-ok" in r.stdout, r.stdout + r.stderr)

    print(f"\nStep 8 summary: {passed}/{passed + failed} passed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
