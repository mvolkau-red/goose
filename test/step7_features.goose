// End-to-end tests for Step 7 (M3 + T2) features (full parity `#platform script;` port of step7_features.py).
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
let tmp = fs::join(tbase[..], "gs_step7_${pid()}");
let _ = make_dir(tmp[..]);
defer { let _ = fs::remove_tree(tmp[..]); }
let tmp_fwd = fwd_slashes(tmp[..]);
var tr = test::begin();

// 1. --audit-policy: allow stdlib externs, reject user extern + cap.goose
let pol = fs::join(tmp[..], "audit.policy");
let _ = write_file(pol[..], "# Only stdlib may call externs\nallow-extern stdlib\ndeny-extern *\n");

let good_cap = fs::join(tmp[..], "good_cap.goose");
let _ = write_file(good_cap[..], str(
    "import std;\nimport cap;\nfn main() {\n    var r = cap::root();\n    var fs = cap::Fs { .. };\n    cap::sub_fs(r, \"",
    tmp_fwd[..],
    "\", true, fs);\n    assert(cap::fs_write_file(fs, \"ok.txt\", \"hello-cap\"));\n    var buf: u8[>..] = [];\n    assert(cap::fs_read_file(fs, \"ok.txt\", buf));\n    assert(buf == \"hello-cap\");\n    assert(!cap::fs_read_file(fs, \"../escape.txt\", buf));\n    var ro = cap::Fs { .. };\n    cap::narrow_fs(fs, \".\", false, ro);\n    assert(!cap::fs_write_file(ro, \"no.txt\", \"x\"));\n    var clk = cap::sub_clock(r, true);\n    cap::clock_advance_ms(clk, 25);\n    assert(cap::clock_now_ms(clk) == 25);\n    var rng = cap::sub_rng(r, 42);\n    let a = cap::rng_u64(rng);\n    var rng2 = cap::sub_rng(r, 42);\n    assert(a == cap::rng_u64(rng2));\n    var net = cap::Net { .. };\n    cap::sub_net(r, \"api.example.com\", net);\n    assert(cap::net_allowed(net, \"api.example.com/v1\"));\n    assert(!cap::net_allowed(net, \"evil.example.org\"));\n    print(\"cap-ok\");\n}\n")[..]);
let r1 = sh"${exe} run --audit-policy ${pol} ${good_cap}".run();
test::check(tr, "step7_audit_policy_cap_pass", r1.code == 0 && find(r1.out[..], "cap-ok") >= 0);

let bad_ext = fs::join(tmp[..], "bad_ext.goose");
let _ = write_file(bad_ext[..], "extern fn my_puts(s: const u8[:]) = \"puts\";\nfn main() { my_puts(\"hi\"); }\n");
let r2 = sh"${exe} check --audit-policy ${pol} ${bad_ext}".run();
test::check(tr, "step7_audit_policy_rejects_extern",
            r2.code != 0 && find(str(r2.out[..], r2.err[..])[..], "audit-policy") >= 0);

// 2. #import_dir Tier-2 #run capability under --comptime-strict (allowed + rejected outside)
let ddir = fs::join(tmp[..], "data");
let _ = make_dir(ddir[..]);
let msg_p = fwd_slashes(fs::join(ddir[..], "msg.txt")[..]);
let _ = write_file(msg_p[..], "from-dir");
let secret_p = fwd_slashes(fs::join(tmp[..], "secret.txt")[..]);
let _ = write_file(secret_p[..], "nope");

let dh = fs::join(tmp[..], "dir_helper.goose");
let _ = write_file(dh[..], str(
    "import std;\nimport os;\nimport comptime;\nfn gen_ok() {\n    var s: u8[>..] = [];\n    assert(read_file(\"",
    msg_p[..],
    "\", s));\n    emit(str(\"fn greeting() -> const u8[:] { return \\\"\", s, \"\\\"; }\\n\"));\n}\nfn gen_bad() {\n    var s: u8[>..] = [];\n    let _ = read_file(\"",
    secret_p[..],
    "\", s);\n    emit(\"fn noop() {}\\n\");\n}\n")[..]);
let dir_ok = fs::join(tmp[..], "dir_ok.goose");
let _ = write_file(dir_ok[..], "import dir_helper;\n#import_dir \"data\";\n#insert #run gen_ok();\nfn main() { print(greeting()); }\n");
let r3 = sh"${exe} run --comptime-strict ${dir_ok}".run();
test::check(tr, "step7_import_dir_strict_pass", r3.code == 0 && find(r3.out[..], "from-dir") >= 0);

let dir_bad = fs::join(tmp[..], "dir_bad.goose");
let _ = write_file(dir_bad[..], "import dir_helper;\n#import_dir \"data\";\n#insert #run gen_bad();\nfn main() {}\n");
let r3b = sh"${exe} check --comptime-strict ${dir_bad}".run();
test::check(tr, "step7_import_dir_strict_reject_outside", r3b.code != 0);

// 3. Top-level contextual `expect` + `--expects`
let exp_ok = fs::join(tmp[..], "exp_ok.goose");
let _ = write_file(exp_ok[..], """
    pure fn add(a: i64, b: i64) -> i64 { return a + b; }
    expect add(2, 3) == 5;
    expect add(-1, 1) == 0;
    fn main() {
        let expect = 42;
        print("exp=", expect);
    }
    """);
let r4 = sh"${exe} run --expects ${exp_ok}".run();
test::check(tr, "step7_expect_contextual_pass", r4.code == 0 && find(r4.out[..], "exp=42") >= 0);

let exp_fail = fs::join(tmp[..], "exp_fail.goose");
let _ = write_file(exp_fail[..], "expect 1 + 1 == 3;\nfn main() {}\n");
let r4b = sh"${exe} check --expects ${exp_fail}".run();
test::check(tr, "step7_expect_fail_caught",
            r4b.code != 0 && find(str(r4b.out[..], r4b.err[..])[..], "expect failed") >= 0);

// 4. `goose sim` determinism + V4 verify_fired vacuous check rejection
let sim_prog = fs::join(tmp[..], "sim_demo.goose");
let _ = write_file(sim_prog[..], """
    import std;
    import sim;
    expect 2 * 3 == 6;
    fn main() {
        var s = sim::Sim { .. };
        sim::init(s);
        sim::register_check(s, "monotonic");
        sim::schedule(s, 10, 1, 1, sim::next_range(s, 1, 100));
        sim::schedule(s, 5, 2, 1, sim::next_range(s, 1, 100));
        var actor: i64 = 0; var kind: i64 = 0; var payload: i64 = 0;
        var prev_t: i64 = 0;
        var sum: i64 = 0;
        while sim::next_event(s, actor, kind, payload) {
            sim::check(s, "monotonic", s.now_ms >= prev_t);
            prev_t = s.now_ms;
            sum += actor * 1000 + payload;
        }
        assert(sim::verify_fired(s));
        print("sum=", sum, " t=", s.now_ms);
    }
    """);
let rs1 = sh"${exe} sim --seed 77 --steps 100 ${sim_prog}".run();
let rs2 = sh"${exe} sim --seed 77 --steps 100 ${sim_prog}".run();
test::check(tr, "step7_sim_deterministic",
            rs1.code == 0 && rs1.out == rs2.out && find(rs1.out[..], "t=10") >= 0);

let vac_prog = fs::join(tmp[..], "vacuous.goose");
let _ = write_file(vac_prog[..], """
    import std;
    import sim;
    fn main() {
        var s = sim::Sim { .. };
        sim::init(s);
        sim::register_check(s, "never_fired");
        assert(sim::verify_fired(s));
    }
    """);
let rvac = sh"${exe} sim ${vac_prog}".run();
test::check(tr, "step7_sim_vacuous_check_rejected",
            rvac.code != 0 && find(str(rvac.out[..], rvac.err[..])[..], "vacuous check") >= 0);

// 5. `tools/tla/tlc.goose --selftest`
let r5 = sh"${exe} run --cache tools/tla/tlc.goose -- --selftest".run();
test::check(tr, "step7_tlc_selftest", r5.code == 0 && find(r5.out[..], "selftest ok") >= 0);

// 6. tlc ModelValue distinct from string, Sequences, TLC :>/@@, CONSTRAINT, VIEW
let feat_tla = fs::join(tmp[..], "FeatSpec.tla");
let feat_cfg = fs::join(tmp[..], "FeatSpec.cfg");
let _ = write_file(feat_tla[..],
    "---- MODULE FeatSpec ----\nEXTENDS Naturals, Sequences, TLC\nCONSTANT M1\nVARIABLE q, m\nInit == q = <<1, 2>> /\\ m = (M1 :> 10) @@ (\"M1\" :> 20)\nNext == (/\\ Len(q) < 4 /\\ q' = Tail(q) \\o <<Head(q) + 1, 9>> /\\ m' = m)\n        \\/ (/\\ Len(q) >= 3 /\\ q' = q /\\ m' = m)\nModelValDistinct == M1 /= \"M1\" /\\ m[M1] = 10 /\\ m[\"M1\"] = 20\nSeqOpsOk == SubSeq(<<10, 20, 30, 40>>, 2, 3) = <<20, 30>>\nBoundLen == Len(q) <= 3\nStateView == Len(q)\n====\n");
let _ = write_file(feat_cfg[..],
    "CONSTANT M1 = M1\nINIT Init\nNEXT Next\nCONSTRAINT BoundLen\nVIEW StateView\nINVARIANT ModelValDistinct\nINVARIANT SeqOpsOk\n");
let r6 = sh"${exe} run --cache tools/tla/tlc.goose -- ${feat_tla} ${feat_cfg}".run();
test::check(tr, "step7_tlc_modelval_seq_constraint_view",
            r6.code == 0 && find(r6.out[..], "No error has been found.") >= 0);

// 7. End-to-end `goose sim --verify-tla`: AddressedQueues (clean pass + seeded fault fail)
let aq_tla = fs::join(tmp[..], "AddressedQueues.tla");
let aq_cfg = fs::join(tmp[..], "AddressedQueues.cfg");
let _ = write_file(aq_tla[..],
    "---- MODULE AddressedQueues ----\nEXTENDS Naturals, Sequences\nVARIABLE qa, qb, delivered\nInit == qa = <<>> /\\ qb = <<>> /\\ delivered = 0\nEnqueueA == Len(qa) < 3 /\\ qa' = Append(qa, 1) /\\ qb' = qb /\\ delivered' = delivered\nEnqueueB == Len(qb) < 3 /\\ qb' = Append(qb, 2) /\\ qa' = qa /\\ delivered' = delivered\nDeliverA == Len(qa) > 0 /\\ qa' = Tail(qa) /\\ qb' = qb /\\ delivered' = delivered + 1\nDeliverB == Len(qb) > 0 /\\ qb' = Tail(qb) /\\ qa' = qa /\\ delivered' = delivered + 1\nNext == EnqueueA \\/ EnqueueB \\/ DeliverA \\/ DeliverB\nBounded == Len(qa) <= 3 /\\ Len(qb) <= 3 /\\ delivered >= 0\n====\n");
let _ = write_file(aq_cfg[..], "INIT Init\nNEXT Next\nINVARIANT Bounded\n");

let sim_aq = fs::join(tmp[..], "sim_aq.goose");
let _ = write_file(sim_aq[..],
    "import std;\nimport os;\nimport sim;\nfn emit_state(s: sim::Sim&, qa: i64[:], qb: i64[:], deliv: i64) {\n    var line: u8[>..] = [];\n    line.append(\"{\\\"qa\\\":[\");\n    for i in 0..qa.len { if i > 0 { line.push(','); } format(line, qa[i]); }\n    line.append(\"],\\\"qb\\\":[\");\n    for i in 0..qb.len { if i > 0 { line.push(','); } format(line, qb[i]); }\n    format(line, \"],\\\"delivered\\\":\", deliv, \"}\");\n    sim::trace_record(s, line);\n}\nfn main() {\n    var s = sim::Sim { .. };\n    sim::init(s);\n    var fault_buf: u8[>..] = [];\n    let inject = env(\"SIM_FAULT\", fault_buf);\n    var qa: i64[>..] = [];\n    var qb: i64[>..] = [];\n    var delivered: i64 = 0;\n    emit_state(s, qa, qb, delivered);\n    for step in 0..8 {\n        let r = sim::next_range(s, 0, 4);\n        if r == 0 && qa.len < 3 { qa.push(1); }\n        else if r == 1 && qb.len < 3 { qb.push(2); }\n        else if r == 2 && qa.len > 0 {\n            for j in 1..qa.len { qa[j - 1] = qa[j]; }\n            qa.resize(qa.len - 1);\n            delivered += if inject && step == 5 { 2 } else { 1 };\n        } else if r == 3 && qb.len > 0 {\n            for j in 1..qb.len { qb[j - 1] = qb[j]; }\n            qb.resize(qb.len - 1);\n            delivered += 1;\n        } else if inject && step == 5 {\n            delivered += 5;\n        }\n        emit_state(s, qa, qb, delivered);\n    }\n    assert(sim::trace_flush(s));\n}\n");

let trace_ok = fs::join(tmp[..], "aq_ok.jsonl");
let r7a = sh"${exe} sim --seed 11 --trace ${trace_ok} --verify-tla ${aq_tla} ${sim_aq}".run();
test::check(tr, "step7_sim_verify_tla_pass", r7a.code == 0 && find(r7a.out[..], "trace ok") >= 0);

let trace_bad = fs::join(tmp[..], "aq_bad.jsonl");
let r7b = sh"${exe} sim --seed 11 --trace ${trace_bad} --verify-tla ${aq_tla} ${sim_aq}".env("SIM_FAULT", "1").run();
test::check(tr, "step7_sim_verify_tla_fault",
            r7b.code != 0 && find(str(r7b.out[..], r7b.err[..])[..], "trace violation") >= 0);

return test::finish(tr, "step7_features");
