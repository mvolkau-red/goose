// Stage 53C (`53C-RELATIONAL-TVAL`): Relational/Metamorphic Laws, Zero-C++ TVAL, EMI++ Proof-Quaking,
// Z3-UNKNOWN -> MapElites -> Replay CEX Flywheel & Regression Watchdog JSONL/CAS/Exp3Hedge Gate.
import std, os, fs, proc, json, trace_ir, gfork_opt;

fn resolve_gbin(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    if env("GOOSE_EXE", out) && out.len > 0 && file_exists(out[..]) { return; }
    #if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
        if file_exists("build/goose.exe") { out.append("build/goose.exe"); return; }
    } else {
        if file_exists("build/goose") { out.append("build/goose"); return; }
    }
    out.append("goose");
}

// T1: `@law::deterministic`, `@law::metamorphic`, `@law::non_interference` (scalar Z3 + non-scalar `@spec::scenario` + 3 mutants + shrinker)
fn t1_relational_metamorphic_laws(gbin: const u8[:], work: const u8[:]) {
    // 1a. Positive scalar Z3 proofs: deterministic, metamorphic, 2-arg & 1-arg non_interference!
    var p_z3: u8[>..] = []; fs::join(p_z3, work, "law_rel_z3.goose");
    assert(write_file(p_z3[..], """
import std, law;
#import law;
pure fn dbl(x: i64) -> i64 requires x >= -1000 && x <= 1000 { return x + x; }
pure fn inc_x(x: i64) -> i64 requires x >= -1000 && x <= 1000 { return x + 1; }
pure fn rel_plus2(y1: i64, y2: i64) -> bool { return y2 == y1 + 2; }
@law::deterministic
@law::metamorphic("inc_x", "rel_plus2")
pure fn linear2(x: i64) -> i64 requires x >= -500 && x <= 500 { return dbl(x); }
@law::non_interference()
pure fn pub_only(pub_v: i64, sec_v: i64) -> i64 requires pub_v >= 0 && pub_v <= 1000 { let _ = sec_v; return pub_v * 3 + 1; }
pure fn same_lo(a: i64, b: i64) -> bool { return (a & 15) == (b & 15); }
@law::non_interference("same_lo")
pure fn mask_pub(v: i64) -> i64 { return v & 15; }
#insert #run law::emit_proofs();
fn main() { assert(LAW_Z3_PROOFS == 4); assert(linear2(5) == 10 && pub_only(2, 99) == 7 && mask_pub(35) == 3); }
"""));
    let r_z3 = proc::run([gbin, "check", "--verdict", p_z3[..]], "", "", 60000);
    assert(r_z3.code == 0);
    let r_z3r = proc::run([gbin, "run", "--no-z3", p_z3[..]], "", "", 45000);
    assert(r_z3r.code == 0);

    // 1b. Positive non-scalar POD struct & byte-slice auto-emitted `@spec::scenario`s (`#platform test`)!
    var p_ns: u8[>..] = []; fs::join(p_ns, work, "law_rel_ns.goose");
    assert(write_file(p_ns[..], """
#platform test;
import std, law, derive, spec;
#import law;
struct Msg { pub_id: u8 = 0, sec_tok: u32 = 0 }
pure fn msg_pub_eq(a: Msg, b: Msg) -> bool { return (a.pub_id & 3) == (b.pub_id & 3); }
@law::deterministic
@law::non_interference("msg_pub_eq")
pure fn project_pub(m: Msg) -> u8 { return m.pub_id & 3; }
@law::non_interference()
pure fn pair_pub(p: u32, s: Msg) -> u32 { let _ = s; return p ^ 7; }
fn dup_bytes(b: const u8[:]) -> u8[>..] { var o: u8[>..] = []; o.append(b); o.append(b); return o; }
pure fn len_doubled(n1: i64, n2: i64) -> bool { return n2 == n1 * 2; }
@law::deterministic
@law::metamorphic("dup_bytes", "len_doubled")
pure fn byte_len(b: const u8[:]) -> i64 { return b.len; }
#insert #run law::emit_proofs();
#assert LAW_PROP_SCENARIOS == 5;
"""));
    let r_ns = proc::run([gbin, "run", "--no-z3", p_ns[..]], "", "", 60000);
    assert(r_ns.code == 0);

    // 1c. Mutant 1: Broken `@law::metamorphic` on scalar -> Z3 MUST reject, AND on bytes -> `@spec::scenario` MUST shrink & fail!
    var p_m1s: u8[>..] = []; fs::join(p_m1s, work, "law_m1_scalar.goose");
    assert(write_file(p_m1s[..], """
import std, law;
#import law;
pure fn inc_x(x: i64) -> i64 requires x >= 0 && x <= 100 { return x + 1; }
pure fn rel_eq(y1: i64, y2: i64) -> bool { return y2 == y1; }
@law::metamorphic("inc_x", "rel_eq")
pure fn bad_meta(x: i64) -> i64 requires x >= 0 && x <= 100 { return x + 1; }
#insert #run law::emit_proofs();
fn main() { let _ = bad_meta(1); }
"""));
    let r_m1s = proc::run([gbin, "check", "--verdict", "--format=json", p_m1s[..]], "", "", 45000);
    assert(r_m1s.code != 0 && (find_bytes(r_m1s.out[..], "\"verdict\":\"FAIL\"") >= 0 || find_bytes(r_m1s.err[..], "\"verdict\":\"FAIL\"") >= 0) &&
           (find_bytes(r_m1s.out[..], "\"fn\":\"law_z3_0_bad_meta\"") >= 0 || find_bytes(r_m1s.err[..], "\"fn\":\"law_z3_0_bad_meta\"") >= 0));

    var p_m1b: u8[>..] = []; fs::join(p_m1b, work, "law_m1_bytes.goose");
    assert(write_file(p_m1b[..], """
#platform test;
import std, law, derive, spec;
#import law;
fn add1_byte(b: const u8[:]) -> u8[>..] { var o: u8[>..] = []; o.append(b); o.push(1); return o; }
pure fn rel_same(n1: i64, n2: i64) -> bool { return n1 == n2; }
@law::metamorphic("add1_byte", "rel_same")
pure fn bad_len(b: const u8[:]) -> i64 { return b.len; }
#insert #run law::emit_proofs();
"""));
    let r_m1b = proc::run([gbin, "run", "--no-z3", p_m1b[..]], "", "", 45000);
    assert(r_m1b.code != 0 &&
           (find_bytes(r_m1b.out[..], "law_prop_bad_len cex=0") >= 0 || find_bytes(r_m1b.err[..], "law_prop_bad_len cex=0") >= 0));

    // 1d. Mutant 2: Secret-leaking `@law::non_interference` -> Z3 MUST reject on scalar AND scenario MUST fail on non-scalar!
    var p_m2: u8[>..] = []; fs::join(p_m2, work, "law_m2_ni.goose");
    assert(write_file(p_m2[..], """
import std, law;
#import law;
@law::non_interference()
pure fn leaky(pub_v: i64, sec_v: i64) -> i64 requires pub_v >= 0 && pub_v <= 100 && sec_v >= 0 && sec_v <= 100 { return pub_v + sec_v; }
#insert #run law::emit_proofs();
fn main() { let _ = leaky(1, 2); }
"""));
    let r_m2 = proc::run([gbin, "check", "--verdict", "--format=json", p_m2[..]], "", "", 45000);
    assert(r_m2.code != 0 && (find_bytes(r_m2.out[..], "\"verdict\":\"FAIL\"") >= 0 || find_bytes(r_m2.err[..], "\"verdict\":\"FAIL\"") >= 0) &&
           (find_bytes(r_m2.out[..], "\"fn\":\"law_z3_0_leaky\"") >= 0 || find_bytes(r_m2.err[..], "\"fn\":\"law_z3_0_leaky\"") >= 0));

    var p_m2ns: u8[>..] = []; fs::join(p_m2ns, work, "law_m2_ni_ns.goose");
    assert(write_file(p_m2ns[..], """
#platform test;
import std, law, derive, spec;
#import law;
struct SecPair { pub_v: u8 = 0, sec_v: u32 = 0 }
@law::non_interference()
pure fn leaky_ns(pub_v: u8, s: SecPair) -> u32 { return (pub_v as u32) ^ s.sec_v; }
#insert #run law::emit_proofs();
"""));
    let r_m2ns = proc::run([gbin, "run", "--no-z3", p_m2ns[..]], "", "", 45000);
    assert(r_m2ns.code != 0 && (find_bytes(r_m2ns.out[..], "law_prop_leaky_ns") >= 0 || find_bytes(r_m2ns.err[..], "law_prop_leaky_ns") >= 0));

    // 1e. Mutant 3: Stateful non-deterministic fn under `@law::deterministic` -> `@spec::scenario` MUST shrink & fail!
    var p_m3: u8[>..] = []; fs::join(p_m3, work, "law_m3_nondet.goose");
    assert(write_file(p_m3[..], """
#platform test;
import std, law, derive, spec;
#import law;
var g_ctr: i64 = 0;
@law::deterministic
fn stateful_len(b: const u8[:]) -> i64 { g_ctr += 1; return b.len + g_ctr; }
#insert #run law::emit_proofs();
"""));
    let r_m3 = proc::run([gbin, "run", "--no-z3", p_m3[..]], "", "", 45000);
    assert(r_m3.code != 0 && (find_bytes(r_m3.out[..], "law_prop_stateful_len cex=0") >= 0 || find_bytes(r_m3.err[..], "law_prop_stateful_len cex=0") >= 0));

    // 1f. Invalid `out_eq` identifier fails closed at comptime!
    var p_bad_id: u8[>..] = []; fs::join(p_bad_id, work, "law_bad_outeq.goose");
    assert(write_file(p_bad_id[..], """
import std, law;
#import law;
@law::non_interference("", "bad;inject()")
pure fn ok_fn(p: i64, s: i64) -> i64 { let _ = s; return p; }
#insert #run law::emit_proofs();
fn main() { let _ = ok_fn(1, 2); }
"""));
    let r_bid = proc::run([gbin, "check", p_bad_id[..]], "", "", 45000);
    assert(r_bid.code != 0 && (find_bytes(r_bid.err[..], "invalid out_eq") >= 0 || find_bytes(r_bid.out[..], "invalid out_eq") >= 0));
}

// T2: Zero-C++ Alive2-style TVAL + EMI++ Pessimize-Optimize-Diff (`compiler_verif_soundness` Axis 6!)
fn t2_tval_and_emi_soundness(gbin: const u8[:]) {
    let r = proc::run([gbin, "run", "--no-z3", "test/compiler_verif_soundness.goose"], "", "", 120000);
    assert(r.code == 0 && find_bytes(r.out[..], "[6a] TVAL:") >= 0 && find_bytes(r.out[..], "[6b] EMI++") >= 0 &&
           find_bytes(r.out[..], "[6c] EMI++ negative mutant") >= 0);
}

// T3: Z3-UNKNOWN / UNMODELED -> `parse_z3_unknown_verdict` -> `MapElites` Concolic Hunt -> `trace_ir::read_jsonl` CEX Flywheel!
fn t3_z3_unknown_concolic_replay_flywheel(gbin: const u8[:], work: const u8[:]) {
    // 3a. Branch-distance soundness (`> 0` safe, `< 0` violated, finite on extreme floats!)
    assert(gfork_opt::branch_distance_le(1.0, 2.0) > 0.0 && gfork_opt::branch_distance_le(3.0, 2.0) < 0.0);
    assert(is_finite(gfork_opt::branch_distance_le(-1e308, 1e308)) && gfork_opt::branch_distance_le(-1e308, 1e308) > 0.0);
    assert(is_finite(gfork_opt::branch_distance_le(1e308, -1e308)) && gfork_opt::branch_distance_le(1e308, -1e308) < 0.0);
    assert(gfork_opt::branch_distance_eq(5.0, 5.0) > 0.0 && gfork_opt::branch_distance_eq(5.0, 5.5) < 0.0);

    // 3b. Emit REAL `goose check --verdict --format=json` on `export fn nl_probe` (`UNMODELED_FLOAT_OR_NONLINEAR`, zero fallback!)
    var p_nl: u8[>..] = []; fs::join(p_nl, work, "z3_unk_nl.goose");
    assert(write_file(p_nl[..], """
import std;
export fn nl_probe(x: f64) -> f64 requires x >= 0.0 && x <= 1.0 ensures result >= 0.0 {
    let d = x - 0.73;
    return d * d - 0.001;
}
fn main() { print(nl_probe(0.5)); }
"""));
    let rv = proc::run([gbin, "check", "--verdict", "--format=json", p_nl[..]], "", "", 45000);
    var combined: u8[>..] = [];
    combined.append(rv.out[..]);
    combined.append(rv.err[..]);
    var cat = gfork_opt::Z3UnknownCatalog {};
    let n_sites = gfork_opt::parse_z3_unknown_verdict(combined[..], cat);
    assert(n_sites >= 1 && cat.sites.len == n_sites && cat.sites[0].is_float_nl);

    // Fail-closed on malformed JSON -> returns -1 and empties catalog!
    var bad_cat = gfork_opt::Z3UnknownCatalog {};
    assert(gfork_opt::parse_z3_unknown_verdict("{\"verdict\":\"FAIL\",\"failures\":[{\"fn\":", bad_cat) == -1 && bad_cat.sites.len == 0);

    // 3c. Run MapElites concolic boundary hunt with `g_dim=3 != b_dim=2` over `nl_probe` robustness `rho = (x - 0.73)^2 - 0.001`!
    var me = gfork_opt::MapElites {};
    gfork_opt::map_elites_init(me, 16, 3, 2, 5301);
    var cex_jsonl: u8[>..] = [];
    let n_cex = gfork_opt::falsify_hunt_z3_unknown(me, cat, 80, cex_jsonl) { g, _sd, desc =>
        let x = g[0];
        let d = x - 0.73;
        desc[0] = x;
        desc[1] = g[1];
        gfork_opt::branch_distance_le(0.001, d * d) // negative when (x - 0.73)^2 < 0.001!
    };
    assert(n_cex >= 1 && find_bytes(cex_jsonl[..], "\"schema\":\"gfork.trace.v1\"") >= 0);

    // Feed CEX JSONL directly into `trace_ir::read_jsonl` (same schema consumed by `tools/replay.goose --trace-in`)!
    var tlog = trace_ir::TraceLog {};
    assert(trace_ir::read_jsonl(cex_jsonl[..], tlog) == n_cex);
    assert(trace_ir::event_count(tlog) == n_cex);
}

// T4: `tools/regression_watchdog.goose` (`--self-test` + `--batch` strict 1-line JSONL + honest `--audit-hygiene` + `Exp3Hedge`)
fn t4_watchdog_jsonl_hygiene_and_exp3hedge(gbin: const u8[:], work: const u8[:]) {
    let r_st = proc::run([gbin, "run", "--no-z3", "tools/regression_watchdog.goose", "--", "--goose", gbin, "--self-test"], "", "", 120000);
    assert(r_st.code == 0 && find_bytes(r_st.out[..], "honest-hygiene, Exp3Hedge") >= 0);

    // Strict `--batch` JSONL purity test (2 sequential requests -> 2 pure JSON objects, ZERO plain-text stdout leak!)
    var p_asm: u8[>..] = []; fs::join(p_asm, work, "wd_asm.goose");
    assert(write_file(p_asm[..], """
import vsimd;
simd fn clean_shr4(a: const vsimd::u8x32&, out: vsimd::u8x32&) {
    out = vsimd::shr4_u8x32(a);
}
fn main() {
    var x = vsimd::u8x32 { v: [0xAB; 32] };
    var y = vsimd::u8x32 { v: [0; 32] };
    clean_shr4(x, y);
    print(y.v[0]);
}
"""));
    var reqs: u8[>..] = [];
    reqs.append("{\"file\":"); json::format_string(reqs, p_asm[..]); reqs.append(",\"fn\":\"clean_shr4\"}\n");
    reqs.append("{\"file\":"); json::format_string(reqs, p_asm[..]); reqs.append(",\"fn\":\"clean_shr4\"}\n");
    let ch, ok_sp = proc::spawn([gbin, "run", "--no-z3", "tools/regression_watchdog.goose", "--", "--goose", gbin, "--batch"]);
    assert(ok_sp);
    assert(proc::write(ch, reqs[..]) == reqs.len);
    proc::close_stdin(ch);
    var n_json_lines: i64 = 0;
    var ln_buf: u8[>..] = [];
    while true {
        ln_buf.clear();
        let rc_l = proc::read_line_timeout(ch, ln_buf, 30000);
        if rc_l <= 0 { break; }
        let ln = trim(ln_buf[..]);
        if ln.len == 0 { continue; }
        assert(find_bytes(ln, "watchdog asm-gate PASS") < 0);
        assert(ln[0] == '{');
        var jr = json::reader(ln);
        var ok_v = false;
        json::each_member(jr) { k =>
            if k == "ok" { ok_v = json::read_bool(jr); } else { json::skip(jr); }
        };
        assert(json::finish(jr) && ok_v);
        n_json_lines += 1;
    }
    let rc_bat = proc::wait(ch);
    assert(rc_bat == 0 && n_json_lines == 2);
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_gbin(gbin);
    var td: u8[>..] = [];
    assert(temp_dir(td));
    var work: u8[>..] = [];
    fs::join(work, td[..], str("gfork_p53c_rel_tval_", pid(), "_", clock_ns()));
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    t1_relational_metamorphic_laws(gbin[..], work[..]);
    t2_tval_and_emi_soundness(gbin[..]);
    t3_z3_unknown_concolic_replay_flywheel(gbin[..], work[..]);
    t4_watchdog_jsonl_hygiene_and_exp3hedge(gbin[..], work[..]);
    print("PHASE53C_RELATIONAL_TVAL_VERIFY: 4/4 PASS\n");
}
