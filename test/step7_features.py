#!/usr/bin/env python3
"""Integration tests for Step 7 (M3 + T2) features:
- --audit-policy + stdlib/cap.goose capability handles
- #import_dir Tier-2 #run capability under --comptime-strict
- contextual top-level `expect <expr>;` + `@expect` + `--expects`
- `goose sim` + stdlib/sim.goose baton scheduler + V4 fire counters
- internalized tools/tla/tlc.goose: --selftest, ModelValue, Sequences, TLC :> / @@,
  CONSTRAINT / VIEW, and `--trace` / `goose sim --verify-tla` (pass + seeded fault).
"""
import argparse
import os
import subprocess
import sys
import tempfile


def run(cmd, cwd=None, env=None):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    args = ap.parse_args()
    exe = os.path.abspath(args.exe)
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    tlc = os.path.join(repo, "tools", "tla", "tlc.goose")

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
        # 1. --audit-policy: allow-extern stdlib, deny-extern *
        pol = os.path.join(tmp, "audit.policy")
        with open(pol, "w") as f:
            f.write("# Only stdlib may call externs\nallow-extern stdlib\ndeny-extern *\n")

        good_cap = os.path.join(tmp, "good_cap.goose")
        with open(good_cap, "w") as f:
            f.write(
                'import std;\nimport cap;\n'
                'fn main() {\n'
                '    var r = cap::root();\n'
                '    var fs = cap::Fs { .. };\n'
                f'    cap::sub_fs(r, "{tmp.replace(chr(92), "/")}", true, fs);\n'
                '    assert(cap::fs_write_file(fs, "ok.txt", "hello-cap"));\n'
                '    var buf: u8[>..] = [];\n'
                '    assert(cap::fs_read_file(fs, "ok.txt", buf));\n'
                '    assert(buf == "hello-cap");\n'
                '    assert(!cap::fs_read_file(fs, "../escape.txt", buf));\n'
                '    var ro = cap::Fs { .. };\n'
                '    cap::narrow_fs(fs, ".", false, ro);\n'
                '    assert(!cap::fs_write_file(ro, "no.txt", "x"));\n'
                '    var clk = cap::sub_clock(r, true);\n'
                '    cap::clock_advance_ms(clk, 25);\n'
                '    assert(cap::clock_now_ms(clk) == 25);\n'
                '    var rng = cap::sub_rng(r, 42);\n'
                '    let a = cap::rng_u64(rng);\n'
                '    var rng2 = cap::sub_rng(r, 42);\n'
                '    assert(a == cap::rng_u64(rng2));\n'
                '    var net = cap::Net { .. };\n'
                '    cap::sub_net(r, "api.example.com", net);\n'
                '    assert(cap::net_allowed(net, "api.example.com/v1"));\n'
                '    assert(!cap::net_allowed(net, "evil.example.org"));\n'
                '    print("cap-ok");\n'
                '}\n'
            )
        r = run([exe, "run", "--audit-policy", pol, good_cap])
        check("audit-policy + cap.goose pass", r.returncode == 0 and "cap-ok" in r.stdout, r.stdout + r.stderr)

        bad_ext = os.path.join(tmp, "bad_ext.goose")
        with open(bad_ext, "w") as f:
            f.write('extern fn my_puts(s: const u8[:]) = "puts";\nfn main() { my_puts("hi"); }\n')
        r = run([exe, "check", "--audit-policy", pol, bad_ext])
        check("audit-policy rejects user extern", r.returncode != 0 and "audit-policy" in (r.stdout + r.stderr), r.stdout + r.stderr)

        # 2. #import_dir Tier-2 #run capability under --comptime-strict
        data_dir = os.path.join(tmp, "data")
        os.makedirs(data_dir)
        with open(os.path.join(data_dir, "msg.txt"), "w") as f:
            f.write("from-dir")
        outside = os.path.join(tmp, "secret.txt")
        with open(outside, "w") as f:
            f.write("nope")

        dir_helper = os.path.join(tmp, "dir_helper.goose")
        with open(dir_helper, "w") as f:
            f.write(
                'import std;\nimport os;\nimport comptime;\n'
                'fn gen_ok() {\n'
                '    var s: u8[>..] = [];\n'
                f'    assert(read_file("{os.path.join(data_dir, "msg.txt").replace(chr(92), "/")}", s));\n'
                '    emit(str("fn greeting() -> const u8[:] { return \\"", s, "\\"; }\\n"));\n'
                '}\n'
                'fn gen_bad() {\n'
                '    var s: u8[>..] = [];\n'
                f'    let _ = read_file("{outside.replace(chr(92), "/")}", s);\n'
                '    emit("fn noop() {}\\n");\n'
                '}\n'
            )

        dir_ok = os.path.join(tmp, "dir_ok.goose")
        with open(dir_ok, "w") as f:
            f.write(
                'import dir_helper;\n'
                '#import_dir "data";\n'
                '#insert #run gen_ok();\n'
                'fn main() { print(greeting()); }\n'
            )
        r = run([exe, "run", "--comptime-strict", dir_ok])
        check("#import_dir allowed under --comptime-strict", r.returncode == 0 and "from-dir" in r.stdout, r.stdout + r.stderr)

        dir_bad = os.path.join(tmp, "dir_bad.goose")
        with open(dir_bad, "w") as f:
            f.write(
                'import dir_helper;\n'
                '#import_dir "data";\n'
                '#insert #run gen_bad();\n'
                'fn main() {}\n'
            )
        r = run([exe, "check", "--comptime-strict", dir_bad])
        check("#import_dir rejects file outside dir under --comptime-strict", r.returncode != 0, r.stdout + r.stderr)

        # 3. contextual `expect <expr>;` + `--expects`
        exp_ok = os.path.join(tmp, "exp_ok.goose")
        with open(exp_ok, "w") as f:
            f.write(
                'pure fn add(a: i64, b: i64) -> i64 { return a + b; }\n'
                'expect add(2, 3) == 5;\n'
                'expect add(-1, 1) == 0;\n'
                'fn main() {\n'
                '    let expect = 42;\n'
                '    print("exp=", expect);\n'
                '}\n'
            )
        r = run([exe, "run", "--expects", exp_ok])
        check("expect + contextual ident passes", r.returncode == 0 and "exp=42" in r.stdout, r.stdout + r.stderr)

        exp_fail = os.path.join(tmp, "exp_fail.goose")
        with open(exp_fail, "w") as f:
            f.write('expect 1 + 1 == 3;\nfn main() {}\n')
        r = run([exe, "check", "--expects", exp_fail])
        check("failing expect caught with --expects", r.returncode != 0 and "expect failed" in (r.stdout + r.stderr), r.stdout + r.stderr)

        # 4. `goose sim` + stdlib/sim.goose + V4 fire counters + determinism
        sim_prog = os.path.join(tmp, "sim_demo.goose")
        with open(sim_prog, "w") as f:
            f.write(
                'import std;\nimport sim;\n'
                'expect 2 * 3 == 6;\n'
                'fn main() {\n'
                '    var s = sim::Sim { .. };\n'
                '    sim::init(s);\n'
                '    sim::register_check(s, "monotonic");\n'
                '    sim::schedule(s, 10, 1, 1, sim::next_range(s, 1, 100));\n'
                '    sim::schedule(s, 5, 2, 1, sim::next_range(s, 1, 100));\n'
                '    var actor: i64 = 0; var kind: i64 = 0; var payload: i64 = 0;\n'
                '    var prev_t: i64 = 0;\n'
                '    var sum: i64 = 0;\n'
                '    while sim::next_event(s, actor, kind, payload) {\n'
                '        sim::check(s, "monotonic", s.now_ms >= prev_t);\n'
                '        prev_t = s.now_ms;\n'
                '        sum += actor * 1000 + payload;\n'
                '    }\n'
                '    assert(sim::verify_fired(s));\n'
                '    print("sum=", sum, " t=", s.now_ms);\n'
                '}\n'
            )
        r1 = run([exe, "sim", "--seed", "77", "--steps", "100", sim_prog])
        r2 = run([exe, "sim", "--seed", "77", "--steps", "100", sim_prog])
        check("goose sim deterministic across runs", r1.returncode == 0 and r1.stdout == r2.stdout and "t=10" in r1.stdout, r1.stdout + r1.stderr)

        vac_prog = os.path.join(tmp, "vacuous.goose")
        with open(vac_prog, "w") as f:
            f.write(
                'import std;\nimport sim;\n'
                'fn main() {\n'
                '    var s = sim::Sim { .. };\n'
                '    sim::init(s);\n'
                '    sim::register_check(s, "never_fired");\n'
                '    assert(sim::verify_fired(s));\n'
                '}\n'
            )
        r = run([exe, "sim", vac_prog])
        check("V4 verify_fired rejects 0-fire vacuous check", r.returncode != 0 and "vacuous check" in (r.stdout + r.stderr), r.stdout + r.stderr)

        # 5. tools/tla/tlc.goose: --selftest
        r = run([exe, "run", tlc, "--", "--selftest"])
        check("tlc --selftest passes", r.returncode == 0 and "selftest ok" in r.stdout, r.stdout + r.stderr)

        # 6. tools/tla/tlc.goose: ModelValue distinct from string, Sequences, TLC :>/@@, CONSTRAINT, VIEW
        feat_tla = os.path.join(tmp, "FeatSpec.tla")
        feat_cfg = os.path.join(tmp, "FeatSpec.cfg")
        with open(feat_tla, "w") as f:
            f.write(
                '---- MODULE FeatSpec ----\n'
                'EXTENDS Naturals, Sequences, TLC\n'
                'CONSTANT M1\n'
                'VARIABLE q, m\n'
                'Init == q = <<1, 2>> /\\ m = (M1 :> 10) @@ ("M1" :> 20)\n'
                'Next == (/\\ Len(q) < 4 /\\ q\' = Tail(q) \\o <<Head(q) + 1, 9>> /\\ m\' = m)\n'
                '        \\/ (/\\ Len(q) >= 3 /\\ q\' = q /\\ m\' = m)\n'
                'ModelValDistinct == M1 /= "M1" /\\ m[M1] = 10 /\\ m["M1"] = 20\n'
                'SeqOpsOk == SubSeq(<<10, 20, 30, 40>>, 2, 3) = <<20, 30>>\n'
                'BoundLen == Len(q) <= 3\n'
                'StateView == Len(q)\n'
                '====\n'
            )
        with open(feat_cfg, "w") as f:
            f.write(
                'CONSTANT M1 = M1\n'
                'INIT Init\n'
                'NEXT Next\n'
                'CONSTRAINT BoundLen\n'
                'VIEW StateView\n'
                'INVARIANT ModelValDistinct\n'
                'INVARIANT SeqOpsOk\n'
            )
        r = run([exe, "run", tlc, "--", feat_tla, feat_cfg])
        check("tlc ModelValue + Sequences + TLC :>/@@ + CONSTRAINT/VIEW", r.returncode == 0 and "No error has been found." in r.stdout, r.stdout + r.stderr)

        # 7. End-to-end `goose sim --verify-tla`: AddressedQueues spec (clean pass + seeded fault fail!)
        aq_tla = os.path.join(tmp, "AddressedQueues.tla")
        aq_cfg = os.path.join(tmp, "AddressedQueues.cfg")
        with open(aq_tla, "w") as f:
            f.write(
                '---- MODULE AddressedQueues ----\n'
                'EXTENDS Naturals, Sequences\n'
                'VARIABLE qa, qb, delivered\n'
                'Init == qa = <<>> /\\ qb = <<>> /\\ delivered = 0\n'
                'EnqueueA == Len(qa) < 3 /\\ qa\' = Append(qa, 1) /\\ qb\' = qb /\\ delivered\' = delivered\n'
                'EnqueueB == Len(qb) < 3 /\\ qb\' = Append(qb, 2) /\\ qa\' = qa /\\ delivered\' = delivered\n'
                'DeliverA == Len(qa) > 0 /\\ qa\' = Tail(qa) /\\ qb\' = qb /\\ delivered\' = delivered + 1\n'
                'DeliverB == Len(qb) > 0 /\\ qb\' = Tail(qb) /\\ qa\' = qa /\\ delivered\' = delivered + 1\n'
                'Next == EnqueueA \\/ EnqueueB \\/ DeliverA \\/ DeliverB\n'
                'Bounded == Len(qa) <= 3 /\\ Len(qb) <= 3 /\\ delivered >= 0\n'
                '====\n'
            )
        with open(aq_cfg, "w") as f:
            f.write('INIT Init\nNEXT Next\nINVARIANT Bounded\n')

        sim_aq = os.path.join(tmp, "sim_aq.goose")
        with open(sim_aq, "w") as f:
            f.write(
                'import std;\nimport os;\nimport sim;\n'
                'fn emit_state(s: sim::Sim&, qa: i64[:], qb: i64[:], deliv: i64) {\n'
                '    var line: u8[>..] = [];\n'
                '    line.append("{\\"qa\\":[");\n'
                '    for i in 0..qa.len { if i > 0 { line.push(\',\'); } format(line, qa[i]); }\n'
                '    line.append("],\\"qb\\":[");\n'
                '    for i in 0..qb.len { if i > 0 { line.push(\',\'); } format(line, qb[i]); }\n'
                '    format(line, "],\\"delivered\\":", deliv, "}");\n'
                '    sim::trace_record(s, line);\n'
                '}\n'
                'fn main() {\n'
                '    var s = sim::Sim { .. };\n'
                '    sim::init(s);\n'
                '    var fault_buf: u8[>..] = [];\n'
                '    let inject = env("SIM_FAULT", fault_buf);\n'
                '    var qa: i64[>..] = [];\n'
                '    var qb: i64[>..] = [];\n'
                '    var delivered: i64 = 0;\n'
                '    emit_state(s, qa, qb, delivered);\n'
                '    for step in 0..8 {\n'
                '        let r = sim::next_range(s, 0, 4);\n'
                '        if r == 0 && qa.len < 3 { qa.push(1); }\n'
                '        else if r == 1 && qb.len < 3 { qb.push(2); }\n'
                '        else if r == 2 && qa.len > 0 {\n'
                '            for j in 1..qa.len { qa[j - 1] = qa[j]; }\n'
                '            qa.resize(qa.len - 1);\n'
                '            delivered += if inject && step == 5 { 2 } else { 1 };\n'
                '        } else if r == 3 && qb.len > 0 {\n'
                '            for j in 1..qb.len { qb[j - 1] = qb[j]; }\n'
                '            qb.resize(qb.len - 1);\n'
                '            delivered += 1;\n'
                '        } else if inject && step == 5 {\n'
                '            delivered += 5;\n'
                '        }\n'
                '        emit_state(s, qa, qb, delivered);\n'
                '    }\n'
                '    assert(sim::trace_flush(s));\n'
                '}\n'
            )

        trace_ok = os.path.join(tmp, "aq_ok.jsonl")
        r = run([exe, "sim", "--seed", "11", "--trace", trace_ok, "--verify-tla", aq_tla, sim_aq], cwd=repo)
        check("goose sim --verify-tla passes clean trace", r.returncode == 0 and "trace ok" in r.stdout, r.stdout + r.stderr)

        trace_bad = os.path.join(tmp, "aq_bad.jsonl")
        bad_env = os.environ.copy()
        bad_env["SIM_FAULT"] = "1"
        r = run([exe, "sim", "--seed", "11", "--trace", trace_bad, "--verify-tla", aq_tla, sim_aq], cwd=repo, env=bad_env)
        check("goose sim --verify-tla catches seeded fault", r.returncode != 0 and "trace violation" in (r.stdout + r.stderr), r.stdout + r.stderr)

    print(f"\nStep 7 summary: {passed}/{passed + failed} passed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
