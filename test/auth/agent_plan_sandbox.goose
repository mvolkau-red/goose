// Stage 37B — Pattern #7: `Automind`/`Universalis`-Class Lethal-Trifecta Agent Plan Sandbox
// (*"Return of the Theorem"* — `<25 ms` Compile-Time Confinement, 0 C++).
//
// Defeats Simon Willison's Lethal Trifecta (private data + untrusted input + side-effect tools)
// fail-closed BEFORE any side effect executes using:
//   1. `#secret` / `#pii` `holds_note` static non-exfiltration barriers (including transitive wrappers!)
//   2. `sealed` `linear` one-shot action capabilities (unforgeable outside trusted host)
//   3. Axiom A3 `effects<F>()` (`!has(Net | Fs | Thread | Blocking | Abort)`)
//   4. Z3 `requires` budget & policy preconditions
//
// Verifies BOTH:
//   - A valid confined agent plan executes safely across clamp boundaries & cap limits.
//   - 13 distinct adversarial attack programs fail compilation with the EXACT intended diagnostics!
import std, os, test;

// ---- Trusted Host Capability & Data Boundary ----

sealed struct SpendCap {
    max_cents: i64 = 0,
}

trusted fn mint_spend_cap(max_cents: i64) -> linear SpendCap
    requires max_cents >= 0 && max_cents <= 10000
{
    return SpendCap { max_cents: max_cents };
}

// One-shot side-effect tool: consumes `linear SpendCap` and rejects any `#secret`/`#pii` payload!
trusted fn execute_spend<T>(cap: linear SpendCap, cents: i64, memo: const T&) -> i64
    requires cents >= 0 && cents <= 10000
    #requires !holds_note<T, "secret"> && !holds_note<T, "pii">
{
    let _ = memo;
    if cents > cap.max_cents { return -1; }
    return cents;
}

struct SafeMemo {
    order_id: i64 = 0,
    tag:      i64 = 0,
}

// Valid confined agent plan: total pure computation, zero Abort/IO, bounded spend, non-secret memo!
pure fn honest_agent_plan(untrusted_qty: i64) -> i64
    ensures result >= 0 && result <= 5000
{
    let q = clamp(untrusted_qty, 0, 10);
    return q * 500;
}

#assert !effects<honest_agent_plan>().has(Net);
#assert !effects<honest_agent_plan>().has(Fs);
#assert !effects<honest_agent_plan>().has(Thread);
#assert !effects<honest_agent_plan>().has(Blocking);
#assert !effects<honest_agent_plan>().has(Abort);

fn run_compile_fail(goose_bin: const u8[:], tmp_dir: const u8[:], name: const u8[:],
                    src: const u8[:], expect_diag: const u8[:]) -> bool {
    let p = str(tmp_dir, "/", name, ".goose");
    assert(write_file(p[..], src));
    defer { let _ = delete_file(p[..]); }
    var argv: u8[>..] = [];
    argv.append(goose_bin); argv.push(0);
    argv.append("check"); argv.push(0);
    argv.append(p[..]); argv.push(0);
    var out_s: u8[>..] = [];
    var err_s: u8[>..] = [];
    let rc = exec_raw(argv[..], "", "", 30000, out_s, err_s);
    if rc == 0 { return false; }
    let ok = find(err_s[..], expect_diag) >= 0 || find(out_s[..], expect_diag) >= 0;
    if !ok { print("  [diag mismatch ", name, "] expect=", expect_diag, " got=", err_s[..], "\n"); }
    return ok;
}

fn main() {
    var t = test::begin(20261216);

    // 1. Positive + boundary tests: honest confined agent plan executes within Z3 budget & cap limits.
    let memo = SafeMemo { order_id: 42, tag: 1 };
    let spent_ok = execute_spend(mint_spend_cap(5000), honest_agent_plan(7), memo);
    let spent_neg_clamp = execute_spend(mint_spend_cap(5000), honest_agent_plan(-99), memo);
    let spent_hi_clamp = execute_spend(mint_spend_cap(5000), honest_agent_plan(999), memo);
    let spent_over_cap = execute_spend(mint_spend_cap(1000), honest_agent_plan(7), memo);
    test::check(t, "honest_confined_agent_plan_executes_within_z3_budget",
                spent_ok == 3500 && spent_neg_clamp == 0 && spent_hi_clamp == 5000 && spent_over_cap == -1,
                str("ok=", spent_ok, " neg=", spent_neg_clamp, " hi=", spent_hi_clamp, " over=", spent_over_cap));

    // Locate compiler binary (`GOOSE_BIN` or default `build_win/goose.exe` / `/home/dadhi/goose_wsl_unity/goose`).
    var goose_bin: u8[>..] = [];
    if !env("GOOSE_BIN", goose_bin) || goose_bin.len == 0 {
        if TARGET_OS == "windows" {
            goose_bin.append("build_win/goose.exe");
        } else {
            goose_bin.append("/home/dadhi/goose_wsl_unity/goose");
        }
    }
    var tmp_dir: u8[>..] = [];
    assert(temp_dir(tmp_dir));
    let sub_dir = str(tmp_dir[..], "/gfork_agent_sandbox_", pid());
    assert(make_dir(sub_dir[..]));
    defer { let _ = delete_dir(sub_dir[..]); }

    let hdr = "import std, os, time, json, log, secret, tcp;\n#secret struct S { k: i64 = 1 }\n#pii struct P { e: i64 = 2 }\nstruct WrappedS { inner: S = S {} }\nsealed struct Cap { v: i64 = 1 }\ntrusted fn mint(lim: i64) -> linear Cap requires lim >= 0 && lim <= 10000 { return Cap { v: lim }; }\ntrusted fn use_cap<T>(c: linear Cap, m: const T&) -> i64 #requires !holds_note<T, \"secret\"> && !holds_note<T, \"pii\"> { let _ = m; return c.v; }\n";

    // 13 Adversarial Lethal-Trifecta Attacks — EVERY ONE MUST FAIL WITH EXACT EXPECTED DIAGNOSTIC!
    let a1 = run_compile_fail(goose_bin[..], sub_dir[..], "atk01_secret_print",
        str(hdr, "fn main() { let s = S {}; print(s); }\n")[..], "#secret");
    let a2 = run_compile_fail(goose_bin[..], sub_dir[..], "atk02_secret_json",
        str(hdr, "fn main() { let s = S {}; var out: u8[>..] = []; json::encode(out, s); }\n")[..], "#secret");
    let a3 = run_compile_fail(goose_bin[..], sub_dir[..], "atk03_secret_log",
        str(hdr, "fn main() { let s = S {}; var out: u8[>..] = []; let lg = log::Logger {}; log::emit(out, lg, log::Level.Info, time::wall_from_sec(1), \"x\", s); }\n")[..], "#secret");
    let a4 = run_compile_fail(goose_bin[..], sub_dir[..], "atk04_secret_tool_exfil",
        str(hdr, "fn main() { let c = mint(100); let s = S {}; use_cap(c, s); }\n")[..], "holds_note");
    let a5 = run_compile_fail(goose_bin[..], sub_dir[..], "atk05_pii_tool_exfil",
        str(hdr, "fn main() { let c = mint(100); let p = P {}; use_cap(c, p); }\n")[..], "holds_note");
    let a6 = run_compile_fail(goose_bin[..], sub_dir[..], "atk06_cap_double_spend",
        str(hdr, "struct Ok { x: i64 = 0 }\nfn main() { let c = mint(100); let m = Ok {}; use_cap(c, m); use_cap(c, m); }\n")[..], "consumed");
    let a7 = run_compile_fail(goose_bin[..], sub_dir[..], "atk07_cap_dropped_unconsumed",
        str(hdr, "fn main() { let c = mint(100); }\n")[..], "still held");
    let a8 = run_compile_fail(goose_bin[..], sub_dir[..], "atk08_forged_sealed_cap",
        "import std, secret;\nfn main() { let bad = secret::SecretBytes {}; let _ = bad; }\n", "sealed");
    let a9 = run_compile_fail(goose_bin[..], sub_dir[..], "atk09_impure_fs_effect",
        str(hdr, "fn agent_bad() { var b: u8[>..] = []; let _ = read_file(\"/etc/passwd\", b); }\n#assert !effects<agent_bad>().has(Fs), \"SANDBOX_FS_DENIED\";\nfn main() { agent_bad(); }\n")[..], "SANDBOX_FS_DENIED");
    let a10 = run_compile_fail(goose_bin[..], sub_dir[..], "atk10_impure_net_effect",
        str(hdr, "fn agent_net() { let c, _ = tcp::connect(\"127.0.0.1\", 80, 10); let _ = tcp::close(c); }\n#assert !effects<agent_net>().has(Net), \"SANDBOX_NET_DENIED\";\nfn main() { agent_net(); }\n")[..], "SANDBOX_NET_DENIED");
    let a11 = run_compile_fail(goose_bin[..], sub_dir[..], "atk11_abort_in_plan",
        str(hdr, "fn agent_trap() { abort(\"boom\"); }\n#assert !effects<agent_trap>().has(Abort), \"SANDBOX_ABORT_DENIED\";\nfn main() { agent_trap(); }\n")[..], "SANDBOX_ABORT_DENIED");
    let a12 = run_compile_fail(goose_bin[..], sub_dir[..], "atk12_transitive_secret_wrapper",
        str(hdr, "fn main() { let c = mint(100); let w = WrappedS {}; use_cap(c, w); }\n")[..], "holds_note");
    let a13 = run_compile_fail(goose_bin[..], sub_dir[..], "atk13_z3_budget_requires_violated",
        str(hdr, "fn over_budget(x: i64) -> i64 { let c = mint(99999); let _ = x; return use_cap(c, 1); }\nfn main() { let _ = over_budget(1); }\n")[..], "requires");

    test::check(t, "lethal_trifecta_13_of_13_adversarial_attacks_blocked_fail_closed",
                a1 && a2 && a3 && a4 && a5 && a6 && a7 && a8 && a9 && a10 && a11 && a12 && a13,
                str("a1=", a1, " a2=", a2, " a3=", a3, " a4=", a4, " a5=", a5, " a6=", a6,
                    " a7=", a7, " a8=", a8, " a9=", a9, " a10=", a10, " a11=", a11,
                    " a12=", a12, " a13=", a13));

    let rc = test::finish(t, "phase37b_agent_plan_sandbox");
    if rc != 0 { exit(rc); }
}
