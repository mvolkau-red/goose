// Stage 53C (`53C-COMPTIME-ENGINE-PERF`): End-to-end verification for Parts A (A1-A5) & B (B1-B5):
//   Part A:
//     A1: UnescapeDirectiveField (`\n`/`\t`/`\\`) in check_error/warn/requires, nsaliases in `#run`/`#check`,
//         `#check #tag` double-import fix, `import X; #import X;` dedup
//     A2: Lazy Stage-0 typed note const-eval (`u8`/`u32`/`u64`/`i32`/`f64`/unit `enum`) + `NoteEntry<T>.file`/`.line`
//     A3: Parallel-parse unblock for `#if`, `extern`, `const` (with `needs_serial_bake` safety net)
//     A4: Multi-module `#run` & `#check` batching, unified `lex:` CAS key, file-reading `#check` cache invalidation,
//         `-D` forwarding & `dt_used_mask` precision on `#comptime(native)`
//     A5: Stale `comptime-generated/<stem>.run<K>.goose` pruning
//   Part B:
//     B1: `#for <I> in lo..hi` & `lo..=hi` (generic `const N`, empty, negative, fail-closed >4096 cap)
//     B2: Expression-position `#if` / `const if` (value, arithmetic, block tail, literal coercion, linear type, fail-closed no-match)
//     B3: `EvalParseConstNode` arithmetic (`~ + - * / % & | ^ << >>`), `TryParseTyArgs` string-literal arg,
//         `#if` & `#requires` on `enum`, `has_note`/`note_arg` on `TY_VARIANT`
//     B4: `field_count<T>`, `variant_count<E>`, `has_field<T, "f">`, `is_root<T>`, `is_soa<T>`, `is_sealed<T>`,
//         short-circuit `&&`/`||`, and `#if effects<F>().has(...)` (+ fail-closed `Abort` rejection)
//     B5: Same-file `pure fn` / `const` visibility in `#run`, `#insert #run`, and auto-baked `const X = f(...)`

import std, os, fs, proc, comptime;

// --- B3a: EvalParseConstNode arithmetic in file-scope `#if` ---
const FLAG_A: i64 = 1;
const FLAG_B: i64 = 4;
#if ((FLAG_A << FLAG_B) + 3 * 2 == 22) && ((~0 & 255) == 255) && ((17 % 5) == 2) && ((12 | 3) == 15) && ((15 ^ 5) == 10) && ((64 >> 2) == 16) && ((20 / 4) == 5) {
    const B3_ARITH_OK: i64 = 1;
} else {
    const B3_ARITH_OK: i64 = 0;
}

// --- B3c: `#if` and `#requires` on `enum`, plus B3d `@vmeta` on variants ---
enum Mode<const N: i64> #requires N >= 2, "Mode requires N >= 2" {
    @vmeta("fast_path")
    Fast { speed: i64 },
    Slow,
    #if (1 << 2) == 4 {
        @vmeta("turbo_path")
        Turbo { boost: i64 },
    }
    const if 2 + 2 == 4 {
        Eco,
    }
}

// --- B4 structs for field_count / has_field / is_root / is_soa / is_sealed ---
root struct RootBox {
    a: i64,
    b: i64,
    c: i64,
}

soa struct SoaPts {
    x: f64,
    y: f64,
}

sealed struct SealedTok {
    code: i64,
}

struct PlainRec {
    v: i64,
}

struct LinHandle {
    id: i64,
}

trusted fn consume_lin(h: linear LinHandle) -> i64 {
    return h.id;
}

// --- B5: Same-file `pure fn` & `const` directly visible in `#run`, `#insert #run`, and auto-baked `const` ---
const LOCAL_BASE: i64 = 7;

pure fn local_tri(n: i64) -> i64 {
    var s: i64 = LOCAL_BASE;
    for i in 1..n + 1 { s += i; }
    return s;
}

pure fn build_local_helper() -> u8[>..] {
    var out: u8[>..] = [];
    format(out, "fn local_generated_val() -> i64 { return ", local_tri(5), "; }\n");
    return out;
}

const BAKED_AUTO = local_tri(6);            // 7 + 21 = 28 (auto-baked from same-file pure fn)
const BAKED_RUN: i64 = #run local_tri(10);  // 7 + 55 = 62

#insert #run {
    let code = build_local_helper();
    emit(code[..]);
};

// --- B1: `#for <I> in lo..hi` / `lo..=hi` ---
fn sum_unroll<const N: i64>(xs: const i64[N]) -> i64 {
    var acc: i64 = 0;
    #for <I> in 0..N {
        acc += xs[I] * (I + 1);
    }
    return acc;
}

fn sum_inclusive() -> i64 {
    var acc: i64 = 0;
    #for <K> in 1..=4 {
        acc += K * K;
    }
    #for <E> in 5..5 {
        acc += 9999;
    }
    #for <M> in -2..=2 {
        acc += M;
    }
    return acc;
}

// --- B2: Expression-position `#if` / `const if` ---
fn pick_by_type<T>(x: T) -> i64 {
    #if is_int<T> {
        (x as i64) + 10
    } else if is_bool<T> {
        if x { 1 } else { 0 }
    } else {
        -1
    }
}

trusted fn make_linear<const FLAG: bool>() -> linear LinHandle {
    return #if FLAG { LinHandle { id: 42 } } else { LinHandle { id: 99 } };
}

// --- B3b: String-literal generic argument ---
fn tag_len<const TAG: const u8[:]>() -> i64 {
    return TAG.len;
}

// --- B3d: `has_note` / `note_arg` on `TY_VARIANT` inside `const for <VN, VT> in variants<E>` ---
fn count_vmeta_variants<E>() -> i64 {
    var cnt: i64 = 0;
    const for <VN, VT> in variants<E> {
        #if has_note<VT, "vmeta"> {
            let arg = note_arg<VT, "vmeta">;
            if arg == "\"fast_path\"" || arg == "\"turbo_path\"" { cnt += 1; }
        }
    }
    return cnt;
}

// --- B4: Short-circuit `&&`/`||` + 6 symmetric ConstQuerys ---
fn probe_short_circuit<T>() -> i64 {
    return #if is_struct<T> && field_count<T> >= 2 { 100 + field_count<T> } else { 0 };
}

fn probe_or_short_circuit<T>() -> bool {
    return #if !is_enum<T> || variant_count<T> >= 3 { true } else { false };
}

// --- B4: `#if effects<F>().has(...)` ---
fn helper_pure(a: i64, b: i64) -> i64 {
    return a + b;
}

fn helper_alloc(n: i64) -> i64 {
    var v: i64[>..] = [];
    for i in 0..n { v.push(i); }
    return v.len;
}

fn helper_impure() {
    print("");
}

fn helper_gen_eff<T>(x: T) -> i64 {
    #if is_int<T> {
        return x as i64;
    } else {
        var v: i64[>..] = [];
        v.push(1);
        return v.len;
    }
}

fn check_effects_branch() -> i64 {
    let a = #if effects<helper_alloc>().has(Alloc) { 10 } else { 0 };
    let b = #if effects<helper_pure>().has(Alloc) { 100 } else { 20 };
    let c = #if effects<helper_pure>().has(Pure) { 3 } else { 0 };
    let d = #if effects<helper_impure>().has(Pure) { 200 } else { 4 };
    let e = #if effects<helper_gen_eff<i64>>().has(Alloc) { 500 } else { 1 };
    let f = #if effects<helper_gen_eff<bool>>().has(Alloc) { 2 } else { 600 };
    return a + b + c + d + e + f;
}

fn mk_buf(s: const u8[:]) -> u8[>..] {
    var tmp: u8[>..] = [];
    tmp.append(s);
    return tmp;
}

fn test_const_if_nonscalar_fast() -> i64 {
    let rec = #if true { PlainRec { v: 77 } } else { PlainRec { v: 11 } };
    let buf = #if true { mk_buf("ok") } else { mk_buf("") };
    return rec.v + buf.len;
}

fn test_part_b_in_process() {
    // B1
    let arr: i64[4] = [10, 20, 30, 40];
    assert(sum_unroll<4>(arr) == 10 * 1 + 20 * 2 + 30 * 3 + 40 * 4);
    assert(sum_inclusive() == 1 + 4 + 9 + 16);

    // B2
    let v1 = #if TARGET_PTR_BITS == 64 { 64 } else { 32 };
    assert(v1 == TARGET_PTR_BITS);
    let v2 = 10 + #if is_int<i64> { 5 } else { 0 } + const if is_bool<i64> { 100 } else { 7 };
    assert(v2 == 22);
    let byte_v: u8 = #if true { 200 } else { 300 };
    assert(byte_v == 200);
    assert(pick_by_type(5) == 15);
    assert(pick_by_type(true) == 1);
    assert(pick_by_type(3.14) == -1);
    let h1 = make_linear<true>();
    let h2 = make_linear<false>();
    let id1 = consume_lin(h1);
    let id2 = consume_lin(h2);
    assert(id1 == 42 && id2 == 99);

    // B3
    assert(B3_ARITH_OK == 1);
    assert(tag_len<"hello_world">() == 11);
    assert(variant_count<Mode<2>> == 4);
    assert(count_vmeta_variants<Mode<2>>() == 2);

    // B4
    assert(field_count<RootBox> == 3);
    assert(field_count<SoaPts> == 2);
    // `field_count<T>` & `variant_count<E>` as array extents and `#for` range bounds!
    var fc_arr: i64[field_count<RootBox>] = [1, 2, 3];
    var vc_arr: i64[variant_count<Mode<2>>] = [10, 20, 30, 40];
    var fc_sum: i64 = 0;
    #for <I> in 0..field_count<RootBox> { fc_sum += fc_arr[I]; }
    assert(fc_sum == 6 && vc_arr.len == 4);
    assert(has_field<RootBox, "b">);
    assert(!has_field<RootBox, "nope">);
    assert(!has_field<i64, "a">);
    assert(is_root<RootBox> && !is_root<PlainRec> && !is_root<i64>);
    assert(is_soa<SoaPts> && !is_soa<PlainRec> && !is_soa<i64>);
    assert(is_sealed<SealedTok> && !is_sealed<PlainRec> && !is_sealed<i64>);
    assert(probe_short_circuit<RootBox>() == 103);
    assert(probe_short_circuit<PlainRec>() == 0);
    assert(probe_short_circuit<i64>() == 0);
    assert(probe_or_short_circuit<i64>());
    assert(probe_or_short_circuit<Mode<2>>());
    assert(check_effects_branch() == 40);
    assert(test_const_if_nonscalar_fast() == 79);

    // B5
    assert(BAKED_AUTO == 28);
    assert(BAKED_RUN == 62);
    assert(local_generated_val() == 22);
    print("PASS: part_b_in_process");
}

fn run_goose_argv(argv: const (const u8[:])[:], out_s: u8[>..]&, err_s: u8[>..]&) -> i64 {
    out_s.clear(); err_s.clear();
    return proc::run_args(argv, out_s, err_s);
}

fn run_goose1(gbin: const u8[:], path: const u8[:], out_s: u8[>..]&, err_s: u8[>..]&) -> i64 {
    let argv: (const u8[:])[2] = [gbin, path];
    return run_goose_argv(argv[..], out_s, err_s);
}

fn test_part_a_and_negatives() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let work = fs::join(td[..], str("gfork_53c_cteng_", pid(), "_", time_ns())[..]);
    assert(fs::make_dirs(work[..]));

    var so: u8[>..] = [];
    var se: u8[>..] = [];

    // --- A1: UnescapeDirectiveField (`\n`/`\t`/`\\`), nsaliases in `#run`/`#check`, `#check #tag`, `import` + `#import` dedup ---
    let f_a1_err = fs::join(work[..], "a1_unescape.goose");
    let src_a1_err = "import std, comptime;\n#check #run {\n    check_error(\"\", 0, \"row1\\nrow2\\t\\\\end\");\n};\nfn main() {}\n";
    assert(write_file(f_a1_err[..], src_a1_err));
    let rc_a1e = run_goose1(gbin[..], f_a1_err[..], so, se);
    let has_unesc = find_bytes(se[..], "row1\nrow2\t\\end") >= 0 || find_bytes(se[..], "row1\r\nrow2\t\\end") >= 0;
    if rc_a1e == 0 || !has_unesc { print("A1e_err=", se[..]); }
    assert(rc_a1e != 0);
    // Unescaped real newline, tab, and single backslash in diagnostic!
    assert(has_unesc);

    let f_a1_mod = fs::join(work[..], "a1_helper.goose");
    assert(write_file(f_a1_mod[..], "namespace a1_helper;\nimport comptime;\npure fn add_one(x: i64) -> i64 { return x + 1; }\nfn expand(f: const u8[:], l: i64, segs: const (const u8[:])[:], holes: const (const u8[:])[:]) { let _ = f; let _ = l; let _ = holes; if segs.len == 0 { check_error(\"\", 0, \"empty\"); } }\n"));
    let f_a1_ok = fs::join(work[..], "a1_ok.goose");
    let src_a1_ok = "import std, comptime;\nimport a1_helper;\n#import a1_helper;\nnamespace h = a1_helper;\n#check #run {\n    if h::add_one(4) != 5 { check_error(\"\", 0, \"bad alias in check\"); }\n};\n#check #h\"\"\"hello\"\"\";\nconst A1_V: i64 = #run h::add_one(41);\nconst A1_UNREL: i64 = #run (1 + 2);\nfn main() {\n    assert(A1_V == 42 && A1_UNREL == 3);\n    print(\"A1_OK\");\n}\n";
    assert(write_file(f_a1_ok[..], src_a1_ok));
    let rc_a1o = run_goose1(gbin[..], f_a1_ok[..], so, se);
    if rc_a1o != 0 { print("A1_err=", se[..], " out=", so[..]); }
    assert(rc_a1o == 0 && find_bytes(so[..], "A1_OK") >= 0);

    // --- A2: Stage-0 typed note const-eval (u8/u32/u64/i32/f64/enum) + TCC fallback enum + NoteEntry<T>.file/.line ---
    let f_a2 = fs::join(work[..], "a2_notes.goose");
    let src_a2 = """
import std, comptime;

enum Color { Red, Green, Blue }

pure fn pick_color() -> Color {
    var c = Color.Green;
    return c;
}

struct MetricMeta {
    tier: u8 = 1,
    port: u32 = 8080,
    mask: u64 = 0,
    delta: i32 = -5,
    rate: f64 = 0.5,
    color: Color = Color.Red,
}

@MetricMeta { tier: 3, port: 9090, mask: 4294967296, delta: -12, rate: 1.75, color: Color.Blue }
fn target_fn() {}

@MetricMeta { tier: 2, color: pick_color() }
fn target_fn_tcc() {}

#insert #run {
    let pool = decl_pool();
    let ns = notes<MetricMeta>(pool[..]);
    assert(ns.len == 2);
    var saw_blue = false;
    var saw_green = false;
    var ln_sum: i64 = 0;
    var fl_sum: i64 = 0;
    for e in ns {
        assert(e.file.len > 0 && e.line > 0);
        ln_sum += e.line;
        fl_sum += e.file.len;
        if e.val.tier == 3 {
            assert(e.val.port == 9090);
            assert(e.val.mask == 4294967296);
            assert(e.val.delta == -12);
            assert(e.val.rate > 1.74 && e.val.rate < 1.76);
            assert(e.val.color == Color.Blue);
            saw_blue = true;
        } else if e.val.tier == 2 {
            assert(e.val.color == Color.Green);
            saw_green = true;
        }
    }
    assert(saw_blue && saw_green);
    var out: u8[>..] = [];
    format(out, "const A2_LINE: i64 = ", ln_sum, ";\nconst A2_FLEN: i64 = ", fl_sum, ";\n");
    emit(out[..]);
};

fn main() {
    assert(A2_LINE > 0 && A2_FLEN > 0);
    print("A2_OK");
}
""";
    assert(write_file(f_a2[..], src_a2));
    let rc_a2 = run_goose1(gbin[..], f_a2[..], so, se);
    if rc_a2 != 0 { print("A2_err=", se[..], " out=", so[..]); }
    assert(rc_a2 == 0 && find_bytes(so[..], "A2_OK") >= 0);

    // --- A3: Parallel-parsed imported modules containing `#if`, `extern`, `const`, `const if`, `const for` ---
    let f_a3_m1 = fs::join(work[..], "a3_m1.goose");
    let src_a3_m1 = """
namespace a3_m1;
#if TARGET_PTR_BITS == 64 {
    const M1_W: i64 = 64;
} else {
    const M1_W: i64 = 32;
}
extern "c" fn strlen(s: const u8&) -> u64;
fn m1_sum<const N: i64>() -> i64 {
    var s: i64 = 0;
    #for <I> in 0..N { s += I; }
    return s;
}
""";
    let f_a3_m2 = fs::join(work[..], "a3_m2.goose");
    let src_a3_m2 = """
namespace a3_m2;
const M2_BASE: i64 = 100;
pure fn m2_dbl(x: i64) -> i64 { return x * 2 + M2_BASE; }
const M2_BAKED = m2_dbl(5);
const M2_EXPLICIT_RUN: i64 = #run m2_dbl(7);
""";
    let f_a3_main = fs::join(work[..], "a3_main.goose");
    let src_a3_main = """
import std, a3_m1, a3_m2;
fn main() {
    assert(a3_m1::M1_W == TARGET_PTR_BITS);
    assert(a3_m1::m1_sum<5>() == 10);
    assert(a3_m2::M2_BAKED == 110);
    assert(a3_m2::M2_EXPLICIT_RUN == 114);
    print("A3_OK");
}
""";
    assert(write_file(f_a3_m1[..], src_a3_m1));
    assert(write_file(f_a3_m2[..], src_a3_m2));
    assert(write_file(f_a3_main[..], src_a3_main));
    let rc_a3 = run_goose1(gbin[..], f_a3_main[..], so, se);
    if rc_a3 != 0 { print("A3_err=", se[..], " out=", so[..]); }
    assert(rc_a3 == 0 && find_bytes(so[..], "A3_OK") >= 0);

    // --- A4a: File-reading `#check #run` caches AND invalidates when read file mutates ---
    let f_a4_cfg = fs::join(work[..], "a4_rule.txt");
    assert(write_file(f_a4_cfg[..], "OK"));
    let f_a4_chk = fs::join(work[..], "a4_chk.goose");
    let src_a4_chk = """
import std, os, comptime;
#check #run {
    var b: u8[>..] = [];
    assert(read_file("a4_rule.txt", b));
    if b[..] != "OK" { check_error("", 0, "RULE_MUTATED"); }
};
fn main() { print("A4_CHK_OK"); }
""";
    assert(write_file(f_a4_chk[..], src_a4_chk));
    let rc_a4c1 = run_goose1(gbin[..], f_a4_chk[..], so, se);
    if rc_a4c1 != 0 { print("A4c1_err=", se[..]); }
    assert(rc_a4c1 == 0 && find_bytes(so[..], "A4_CHK_OK") >= 0);
    // Warm run should hit cache and pass
    let argv_trace: (const u8[:])[3] = [gbin[..], "--comptime-trace", f_a4_chk[..]];
    let rc_a4c2 = run_goose_argv(argv_trace[..], so, se);
    if rc_a4c2 != 0 || find_bytes(so[..], "A4_CHK_OK") < 0 { print("A4c2_err=", se[..], " out=", so[..]); }
    assert(rc_a4c2 == 0 && find_bytes(so[..], "A4_CHK_OK") >= 0);
    // Mutate read file -> cache MUST invalidate and fail with RULE_MUTATED!
    assert(write_file(f_a4_cfg[..], "BAD"));
    let rc_a4c3 = run_goose1(gbin[..], f_a4_chk[..], so, se);
    if rc_a4c3 == 0 || find_bytes(se[..], "RULE_MUTATED") < 0 { print("A4c3_err=", se[..], " out=", so[..]); }
    assert(rc_a4c3 != 0 && find_bytes(se[..], "RULE_MUTATED") >= 0);

    // --- A4b: `#comptime(native)` `-D` forwarding & `dt_used_mask` precision ---
    let f_a4_nat = fs::join(work[..], "a4_nat.goose");
    let src_a4_nat_1 = """
import std, comptime;
struct Alpha { x: i64 }
fn target_a() {}
#comptime(native)
#check #run {
    let fns = decl_fns();
    if fns.len == 0 { check_error("", 0, "no fns"); }
};
fn main() { print("A4_NAT_OK"); }
""";
    assert(write_file(f_a4_nat[..], src_a4_nat_1));
    let rc_n1 = run_goose1(gbin[..], f_a4_nat[..], so, se);
    if rc_n1 != 0 { print("A4n1_err=", se[..]); }
    assert(rc_n1 == 0 && find_bytes(so[..], "A4_NAT_OK") >= 0);
    // Add an unrelated struct `Beta` below `main`: `decl_fns()` only read DT_FN -> MUST hit `#comptime(native)` cache!
    let src_a4_nat_2 = """
import std, comptime;
struct Alpha { x: i64 }
fn target_a() {}
#comptime(native)
#check #run {
    let fns = decl_fns();
    if fns.len == 0 { check_error("", 0, "no fns"); }
};
fn main() { print("A4_NAT_OK"); }
struct Beta { y: i64, z: i64 }
""";
    assert(write_file(f_a4_nat[..], src_a4_nat_2));
    let argv_n2: (const u8[:])[3] = [gbin[..], "--comptime-trace", f_a4_nat[..]];
    let rc_n2 = run_goose_argv(argv_n2[..], so, se);
    if rc_n2 != 0 || find_bytes(se[..], "cached") < 0 { print("A4n2_err=", se[..], " out=", so[..]); }
    assert(rc_n2 == 0 && find_bytes(so[..], "A4_NAT_OK") >= 0 && find_bytes(se[..], "cached") >= 0);
    // With `-DGOOSE_TEST_DEFINE=1`, `#comptime(native)` cache key changes -> MUST NOT hit cache (runs fresh & passes)!
    let argv_d: (const u8[:])[4] = [gbin[..], "--comptime-trace", "-DGOOSE_TEST_DEFINE=1", f_a4_nat[..]];
    let rc_n3 = run_goose_argv(argv_d[..], so, se);
    if rc_n3 != 0 || find_bytes(so[..], "A4_NAT_OK") < 0 { print("A4n3_err=", se[..], " out=", so[..]); }
    assert(rc_n3 == 0 && find_bytes(so[..], "A4_NAT_OK") >= 0 && find_bytes(se[..], "cached") < 0);

    // --- A5: Stale `comptime-generated/<stem>.run<K>.goose` pruning ---
    let f_a5 = fs::join(work[..], "a5_prune.goose");
    let src_a5_two = """
import std, comptime;
#insert #run { emit("const P1: i64 = 1;\n"); };
#insert #run { emit("const P2: i64 = 2;\n"); };
fn main() { assert(P1 + P2 == 3); print("A5_TWO"); }
""";
    assert(write_file(f_a5[..], src_a5_two));
    let rc_a5_1 = run_goose1(gbin[..], f_a5[..], so, se);
    assert(rc_a5_1 == 0 && find_bytes(so[..], "A5_TWO") >= 0);
    let gen_dir = fs::join(work[..], "comptime-generated");
    let gen1 = fs::join(gen_dir[..], "a5_prune.run1.goose");
    let gen2 = fs::join(gen_dir[..], "a5_prune.run2.goose");
    assert(file_exists(gen1[..]) && file_exists(gen2[..]));
    // Remove second `#insert #run` -> `a5_prune.run2.goose` MUST be pruned while `run1` stays!
    let src_a5_one = """
import std, comptime;
#insert #run { emit("const P1: i64 = 1;\n"); };
fn main() { assert(P1 == 1); print("A5_ONE"); }
""";
    assert(write_file(f_a5[..], src_a5_one));
    let rc_a5_2 = run_goose1(gbin[..], f_a5[..], so, se);
    assert(rc_a5_2 == 0 && find_bytes(so[..], "A5_ONE") >= 0);
    assert(file_exists(gen1[..]) && !file_exists(gen2[..]));

    // --- Fail-Closed Negative Tests (Part B) ---
    // Neg 1: `#for <I> in 0..5000` exceeds 4096 cap
    let f_neg1 = fs::join(work[..], "neg1_range.goose");
    assert(write_file(f_neg1[..], "fn main() { var s: i64 = 0; #for <I> in 0..5000 { s += I; } }\n"));
    let rc_neg1 = run_goose1(gbin[..], f_neg1[..], so, se);
    assert(rc_neg1 != 0 && find_bytes(se[..], "4096") >= 0);

    // Neg 2: Value `#if` with no matching branch
    let f_neg2 = fs::join(work[..], "neg2_constif.goose");
    assert(write_file(f_neg2[..], "fn main() { let x: i64 = #if false { 1 }; let _ = x; }\n"));
    let rc_neg2 = run_goose1(gbin[..], f_neg2[..], so, se);
    assert(rc_neg2 != 0 && find_bytes(se[..], "matching branch") >= 0);

    // Neg 3: Enum `#requires` failure
    let f_neg3 = fs::join(work[..], "neg3_enum_req.goose");
    assert(write_file(f_neg3[..], "enum Bad<const N: i64> #requires N >= 2, \"ENUM_REQ_FAIL\" { A, B }\nfn main() { let x = Bad<1>.A; let _ = x; }\n"));
    let rc_neg3 = run_goose1(gbin[..], f_neg3[..], so, se);
    assert(rc_neg3 != 0 && find_bytes(se[..], "ENUM_REQ_FAIL") >= 0);

    // Neg 4: `#if effects<F>().has(Abort)` rejected in `#if`
    let f_neg4 = fs::join(work[..], "neg4_eff_abort.goose");
    assert(write_file(f_neg4[..], "fn f(a: i64) -> i64 { return a + 1; }\nfn main() { let x = #if effects<f>().has(Abort) { 1 } else { 0 }; let _ = x; }\n"));
    let rc_neg4 = run_goose1(gbin[..], f_neg4[..], so, se);
    assert(rc_neg4 != 0 && find_bytes(se[..], "Abort") >= 0);

    // Neg 5: `#if effects<F>()` direct & indirect cycles rejected fail-closed
    let f_neg5a = fs::join(work[..], "neg5a_eff_dir_cyc.goose");
    assert(write_file(f_neg5a[..], "fn self_cyc() -> i64 { return #if effects<self_cyc>().has(Alloc) { 1 } else { 0 }; }\nfn main() { let _ = self_cyc(); }\n"));
    let rc_neg5a = run_goose1(gbin[..], f_neg5a[..], so, se);
    assert(rc_neg5a != 0 && find_bytes(se[..], "cycle") >= 0);

    let f_neg5b = fs::join(work[..], "neg5b_eff_ind_cyc.goose");
    assert(write_file(f_neg5b[..], "recursive fn cyc_a(n: i64) -> i64 { if n <= 0 { return 0; } return #if effects<cyc_b>().has(Alloc) { 1 } else { cyc_b(n - 1) }; }\nrecursive fn cyc_b(n: i64) -> i64 { return cyc_a(n); }\nfn main() { let _ = cyc_a(1); }\n"));
    let rc_neg5b = run_goose1(gbin[..], f_neg5b[..], so, se);
    assert(rc_neg5b != 0 && find_bytes(se[..], "cycle") >= 0);

    // Neg 6: `@secret` taint cannot be laundered through expression `#if`
    let f_neg6 = fs::join(work[..], "neg6_secret_constif.goose");
    assert(write_file(f_neg6[..], "import std;\nstruct SecretBox { @secret s: i64 }\nfn main() {\n    let b = SecretBox { s: 42 };\n    let leak = #if true { b.s } else { 0 };\n    print(leak);\n}\n"));
    let rc_neg6 = run_goose1(gbin[..], f_neg6[..], so, se);
    if rc_neg6 == 0 || find_bytes(se[..], "secret") < 0 || find_bytes(se[..], "expression expected") >= 0 { print("NEG6_err=", se[..]); }
    assert(rc_neg6 != 0 && find_bytes(se[..], "secret") >= 0 && find_bytes(se[..], "expression expected") < 0);

    // A4c: Warm CAS hit parity between single `#run` and batched `#run`
    let f_cas1 = fs::join(work[..], "a4_cas_single.goose");
    assert(write_file(f_cas1[..], "import std, a1_helper;\nconst C1: i64 = #run a1_helper::add_one(700);\nfn main() { assert(C1 == 701); print(\"CAS1_OK\"); }\n"));
    let rc_cas1 = run_goose1(gbin[..], f_cas1[..], so, se);
    assert(rc_cas1 == 0 && find_bytes(so[..], "CAS1_OK") >= 0);
    let f_cas2 = fs::join(work[..], "a4_cas_batch.goose");
    assert(write_file(f_cas2[..], "import std, a1_helper;\nconst C1: i64 = #run a1_helper::add_one(700);\nconst C2: i64 = #run a1_helper::add_one(701);\nfn main() { assert(C1 == 701 && C2 == 702); print(\"CAS2_OK\"); }\n"));
    let argv_cas2: (const u8[:])[3] = [gbin[..], "--comptime-trace", f_cas2[..]];
    let rc_cas2 = run_goose_argv(argv_cas2[..], so, se);
    if rc_cas2 != 0 || find_bytes(se[..], "cached") < 0 { print("CAS2_err=", se[..], " out=", so[..]); }
    assert(rc_cas2 == 0 && find_bytes(so[..], "CAS2_OK") >= 0 && find_bytes(se[..], "cached") >= 0);

    let _ = fs::remove_tree(work[..]);
    print("PASS: part_a_and_negatives");
}

fn main() {
    test_part_b_in_process();
    test_part_a_and_negatives();
    print("PHASE53C_COMPTIME_ENGINE_PERF_ALL_PASS");
}
