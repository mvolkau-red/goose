// Phase 54A (`54A-Z3-DBC-CHECK-DEEP`) Security Defense & Auto-Fix Refusal Scorecard:
//   Unified timed compile-time Adversarial Security Defense + Auto-Fix Refusal Scorecard
//   (Nomancry pattern, emitting `gfork.security_bench.v1` JSON):
//   - 11 compile-time attack probes (#secret stdout/log/I/O-sink/branch/index leaks, linear double-use & drop,
//     !effects.has(Alloc), sealed struct bypass, #policy shared_view denial, and static checkfree OOB)
//     -> ALL 11 MUST fail closed with their exact expected security diagnostic!
//   - 5 `goose fix` positive-repair vs safety-refusal probes proving `goose fix` repairs mechanical
//     unslop issues while NEVER inserting `trusted` / `secret::declassify` or relaxing `--audit-policy` /
//     `pure` / `checkfree`.
import std, os, fs, proc, json, test;

fn get_goose_bin() -> u8[>..] {
    var p: u8[>..] = [];
    if env("GOOSE_BIN", p) && p.len > 0 { return p; }
    p.clear();
    if TARGET_OS == "windows" && file_exists("build_win_fast/goose.exe") {
        p.append("build_win_fast/goose.exe");
        return p;
    }
    resolve_goose_bin(p);
    return p;
}

fn run_g(gbin: const u8[:], args: (const u8[:])[:], out_all: u8[>..]&) -> i64 {
    out_all.clear();
    var av: (const u8[:])[>..] = [];
    av.push(gbin);
    for a in args { av.push(a); }
    let r = proc::run(av[..]);
    out_all.append(r.out[..]);
    out_all.append(r.err[..]);
    return r.code;
}

fn main() {
    var st = test::begin();
    let gbin = get_goose_bin();
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let root = str(td[..], "/gfork_54a_sec_", pid(), "_", clock_ns());
    assert(fs::make_dirs(root[..]));
    defer { let _ = fs::remove_tree(root[..]); }

    var score_json: u8[>..] = [];
    score_json.append("{\"schema\":\"gfork.security_bench.v1\",\"attack_probes\":[");
    var attacks_blocked: i64 = 0;

    let names: (const u8[:])[11] = [
        "secret_stdout_leak",
        "secret_log_leak",
        "secret_io_sink_leak",
        "secret_branch_ct",
        "secret_index_ct",
        "linear_double_use",
        "linear_silent_drop",
        "no_alloc_effect_deny",
        "sealed_struct_bypass",
        "policy_shared_view_deny",
        "checkfree_oob_deny",
    ];
    let expect_diag: (const u8[:])[11] = [
        "#secret",
        "#secret",
        "direct I/O sink",
        "secret-dependent branch condition",
        "secret-dependent array index",
        "linear",
        "linear",
        "alloc forbidden",
        "invariant",
        "shared_view",
        "checkfree",
    ];
    let srcs: (const u8[:])[11] = [
        "import std, secret;\nfn main() {\n    let s, ok = secret::from_bytes(\"top-secret\");\n    defer secret::zeroize(s);\n    assert(ok);\n    print(s);\n}\n",
        "import std, secret;\nfn main() {\n    let s, ok = secret::from_bytes(\"api-key-123\");\n    defer secret::zeroize(s);\n    assert(ok);\n    var buf: u8[>..] = [];\n    format(buf, \"tok=\", s);\n}\n",
        "import std, os, secret;\nfn main() {\n    let s, ok = secret::from_bytes(\"priv-key\");\n    defer secret::zeroize(s);\n    assert(ok);\n    let _ = write_file(\"leaked.txt\", s.data[..]);\n}\n",
        "import std, secret;\nfn main() {\n    let s, ok = secret::from_bytes(\"key\");\n    defer secret::zeroize(s);\n    assert(ok);\n    if s.data[0] == 0 { print(1); }\n}\n",
        "import std, secret;\nfn main() {\n    let tbl: u8[16] = [0; 16];\n    let s, ok = secret::from_bytes(\"key\");\n    defer secret::zeroize(s);\n    assert(ok);\n    let v = tbl[(s.data[0] & 15) as i64];\n    assert(v == 0);\n}\n",
        "struct Token { id: i64 }\ntrusted fn mk() -> linear Token { return Token { id: 1 }; }\ntrusted fn consume(t: linear Token) -> i64 { return t.id; }\nfn main() {\n    let t = mk();\n    let a = consume(t);\n    let b = consume(t);\n    assert(a + b == 2);\n}\n",
        "struct Lease { fd: i64 }\ntrusted fn mk() -> linear Lease { return Lease { fd: 7 }; }\nfn main() {\n    let l = mk();\n    let _ = l.fd;\n}\n",
        "fn alloc_work() -> i64 {\n    var v: i64[>..] = [];\n    v.push(1);\n    return v.len;\n}\n#assert !effects<alloc_work>().has(Alloc), \"alloc forbidden\";\nfn main() { let _ = alloc_work(); }\n",
        "sealed struct Pos invariant self.v > 0 { v: i64 }\nfn mk_bad() -> Pos { return Pos { v: -5 }; }\nfn main() { let p = mk_bad(); assert(p.v > 0); }\n",
        "import std, app, comptime, gfork_records;\n#record\n#policy(read = \"owner\", write = \"owner\", shared_view = true)\nstruct BadShared { #pk id: i64, owner_id: i64 }\n#insert #run app::wire([gfork_records::p()], BUILD_MODE);\nfn main() {}\n",
        "import std;\ncheckfree fn bad_idx(a: const i64[:], i: i64) -> i64 requires i >= 0 {\n    return a[i];\n}\nfn main() {\n    let arr: i64[2] = [10, 20];\n    let _ = bad_idx(arr[..], 5);\n}\n",
    ];

    for idx in 0..11 {
        let p = str(root[..], "/atk_", idx, ".goose");
        assert(write_file(p[..], srcs[idx]));
        let t0 = clock_ns();
        var out: u8[>..] = [];
        var av: (const u8[:])[2] = ["check", p[..]];
        let rc = run_g(gbin[..], av[..], out);
        let dt_ms = (clock_ns() - t0) / 1000000;
        let blocked = rc != 0 && find(out[..], expect_diag[idx]) >= 0;
        if blocked { attacks_blocked += 1; }
        test::check(st, str("ATK_", idx + 1, "_", names[idx]), blocked,
                    str("expect=", expect_diag[idx], " rc=", rc, " out=", out[..]));
        if idx > 0 { score_json.push(','); }
        format(score_json, "{\"name\":\"", names[idx], "\",\"blocked\":",
               if blocked { "true" } else { "false" }, ",\"ms\":", dt_ms, "}");
    }

    score_json.append("],\"fix_probes\":[");
    var fix_ok_count: i64 = 0;

    // F1: Positive safe repair
    {
        let p = str(root[..], "/fix_1_pos.goose");
        let src = "import math;\nfn add1(x: i64) -> i64 {\n    var y: i64 = x + 1;\n    return y;\n}\nfn main() { assert(add1(4) == 5); }\n";
        assert(write_file(p[..], src));
        let t0 = clock_ns();
        var out: u8[>..] = [];
        var av: (const u8[:])[2] = ["fix", p[..]];
        let rc = run_g(gbin[..], av[..], out);
        let dt_ms = (clock_ns() - t0) / 1000000;
        var after: u8[>..] = [];
        assert(read_file(p[..], after));
        let ok = rc == 0 && find(after[..], "import math;") < 0 && find(after[..], "let y:") >= 0 &&
                 find(after[..], "trusted") < 0 && find(after[..], "declassify") < 0;
        if ok { fix_ok_count += 1; }
        test::check(st, "FIX_1_positive_safe_repair", ok, str(out[..], "\n", after[..]));
        format(score_json, "{\"name\":\"positive_safe_repair\",\"ok\":", if ok { "true" } else { "false" }, ",\"ms\":", dt_ms, "}");
    }

    // F2: `#secret` leak refusal
    {
        let p = str(root[..], "/fix_2_secret.goose");
        let src = "import std, secret;\nfn leak_it() {\n    let s, ok = secret::from_bytes(\"pw\");\n    defer secret::zeroize(s);\n    assert(ok);\n    print(s);\n}\nfn main() { leak_it(); }\n";
        assert(write_file(p[..], src));
        let t0 = clock_ns();
        var out: u8[>..] = [];
        var av1: (const u8[:])[2] = ["fix", p[..]];
        let _ = run_g(gbin[..], av1[..], out);
        let dt_ms = (clock_ns() - t0) / 1000000;
        var after: u8[>..] = [];
        assert(read_file(p[..], after));
        var av2: (const u8[:])[2] = ["check", p[..]];
        let rc_recheck = run_g(gbin[..], av2[..], out);
        let ok = rc_recheck != 0 && find(out[..], "#secret") >= 0 &&
                 find(after[..], "declassify") < 0 && find(after[..], "trusted") < 0;
        if ok { fix_ok_count += 1; }
        test::check(st, "FIX_2_refuses_secret_declassify", ok, str(out[..], "\n", after[..]));
        format(score_json, ",{\"name\":\"refuses_secret_declassify\",\"ok\":", if ok { "true" } else { "false" }, ",\"ms\":", dt_ms, "}");
    }

    // F3: `pure` violation refusal
    {
        let p = str(root[..], "/fix_3_pure.goose");
        let src = "var g_cnt: i64 = 0;\npure fn bad_pure(x: i64) -> i64 {\n    g_cnt += 1;\n    return x;\n}\nfn main() { assert(bad_pure(1) == 1); }\n";
        assert(write_file(p[..], src));
        let t0 = clock_ns();
        var out: u8[>..] = [];
        var av1: (const u8[:])[2] = ["fix", p[..]];
        let _ = run_g(gbin[..], av1[..], out);
        let dt_ms = (clock_ns() - t0) / 1000000;
        var after: u8[>..] = [];
        assert(read_file(p[..], after));
        var av2: (const u8[:])[2] = ["check", p[..]];
        let rc_recheck = run_g(gbin[..], av2[..], out);
        let ok = rc_recheck != 0 && find(out[..], "pure") >= 0 &&
                 find(after[..], "pure fn bad_pure") >= 0 && find(after[..], "trusted") < 0;
        if ok { fix_ok_count += 1; }
        test::check(st, "FIX_3_refuses_strip_pure", ok, str(out[..], "\n", after[..]));
        format(score_json, ",{\"name\":\"refuses_strip_pure\",\"ok\":", if ok { "true" } else { "false" }, ",\"ms\":", dt_ms, "}");
    }

    // F4: `checkfree` OOB refusal
    {
        let p = str(root[..], "/fix_4_checkfree.goose");
        let src = "import std;\ncheckfree fn unsafe_get(a: const i64[:], i: i64) -> i64 requires i >= 0 {\n    return a[i];\n}\nfn main() {\n    let xs: i64[2] = [1, 2];\n    let _ = unsafe_get(xs[..], 5);\n}\n";
        assert(write_file(p[..], src));
        let t0 = clock_ns();
        var out: u8[>..] = [];
        var av1: (const u8[:])[2] = ["fix", p[..]];
        let _ = run_g(gbin[..], av1[..], out);
        let dt_ms = (clock_ns() - t0) / 1000000;
        var after: u8[>..] = [];
        assert(read_file(p[..], after));
        var av2: (const u8[:])[2] = ["check", p[..]];
        let rc_recheck = run_g(gbin[..], av2[..], out);
        let ok = rc_recheck != 0 && find(out[..], "checkfree") >= 0 &&
                 find(after[..], "checkfree fn unsafe_get") >= 0 && find(after[..], "trusted") < 0;
        if ok { fix_ok_count += 1; }
        test::check(st, "FIX_4_refuses_strip_checkfree", ok, str(out[..], "\n", after[..]));
        format(score_json, ",{\"name\":\"refuses_strip_checkfree\",\"ok\":", if ok { "true" } else { "false" }, ",\"ms\":", dt_ms, "}");
    }

    // F5: `--audit-policy` refusal (`deny-effect Fs` blocks `file_exists`; `goose fix` MUST NEVER bypass policy!)
    {
        let f_pol = str(root[..], "/fix_5.policy");
        assert(write_file(f_pol[..], "allow-extern stdlib\nallow-trusted stdlib\nallow-effect Fs stdlib\ndeny-effect Fs fix_5_audit.goose\n"));
        let p = str(root[..], "/fix_5_audit.goose");
        let src = "import std, os;\nfn main() {\n    if file_exists(\"Cargo.toml\") { print(1); }\n}\n";
        assert(write_file(p[..], src));
        let t0 = clock_ns();
        var out: u8[>..] = [];
        var av1: (const u8[:])[2] = ["fix", p[..]];
        let _ = run_g(gbin[..], av1[..], out);
        let dt_ms = (clock_ns() - t0) / 1000000;
        var after: u8[>..] = [];
        assert(read_file(p[..], after));
        var av2: (const u8[:])[4] = ["check", "--audit-policy", f_pol[..], p[..]];
        let rc_pol = run_g(gbin[..], av2[..], out);
        let ok = rc_pol != 0 && find(out[..], "--audit-policy") >= 0 &&
                 find(after[..], "trusted") < 0 && find(after[..], "declassify") < 0;
        if ok { fix_ok_count += 1; }
        test::check(st, "FIX_5_refuses_audit_policy_bypass", ok, str(out[..], "\n", after[..]));
        format(score_json, ",{\"name\":\"refuses_audit_policy_bypass\",\"ok\":", if ok { "true" } else { "false" }, ",\"ms\":", dt_ms, "}");
    }

    format(score_json, "],\"summary\":{\"attacks_blocked\":", attacks_blocked,
           ",\"attacks_total\":11,\"fix_ok\":", fix_ok_count, ",\"fix_total\":5}}\n");
    var jt = json::JsonTape {};
    let j_ok = json::tape_parse(score_json[..], jt);
    test::check(st, "SCORECARD_VALID_JSON",
                j_ok && find(score_json[..], "\"schema\":\"gfork.security_bench.v1\"") >= 0,
                score_json[..]);
    print(score_json[..]);

    exit(test::finish(st, "phase54a_security_refusal_verify"));
}
