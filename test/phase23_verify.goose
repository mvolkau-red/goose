// Phase 23 verification: Comptime 80/20, language surface, #platform, build + zig cc, V --fast steals.
import std, os, crc32, comptime, proc, html, build, test;

// 1. File-scope `const if` + `TARGET_OS` / `TARGET_ARCH` / `TARGET_PTR_BITS` / `HOST_*` / `BUILD_DEBUG`
const if TARGET_OS == "windows" {
    const PLATFORM_TAG: const u8[:] = "win";
} else const if TARGET_OS == "linux" {
    const PLATFORM_TAG: const u8[:] = "lin";
} else {
    const PLATFORM_TAG: const u8[:] = "other";
}

// 2. Struct-field `const if` + `#note` metadata + `const requires`
struct WireHdr {
    #pk tag: u8,
    #json("payload_len") len_u16: u16,
    #skip pad_byte: u8,
    seq: u32,
    const if TARGET_PTR_BITS == 64 {
        hi64: u64,
    },
}

struct NumericBox<T>
    const requires is_int<T> || is_float<T>, "NumericBox requires numeric type"
{
    val: T,
}

const CONST_FOUR: i64 = 4;

struct ConstBuf<const N: i64> {
    data: u8[N],
}

struct EmptyS {}
struct WithEmpty {
    e: EmptyS,
    x: i64,
}
struct RawSize<T> {
    b: u8[sizeof<T>],
}
enum MyRes {
    Ok { v: i64 },
    Err { code: i64 },
}
fn res_fail() -> MyRes { return MyRes.Err { code: 404 }; }
fn res_prop() -> MyRes {
    let v = res_fail()?;
    return MyRes.Ok { v: v + 1 };
}

// 3. 3rd binder `<N, A, Ty>` in `fields<T>` + `has_note` + `note_arg` + `sizeof`/`alignof`/`offsetof` + `is_*`
fn inspect_wire<T>(x: const T&) -> i64 {
    var score: i64 = 0;
    const for <N, A, Ty> in fields<T> {
        const if has_note<A, "pk"> { score += 100; }
        const if note_arg<A, "json"> == "\"payload_len\"" || note_arg<A, "json"> == "payload_len" {
            score += 20;
        }
        const if has_note<A, "skip"> { score += 1; }
        const if is_int<Ty> && !is_signed<Ty> { score += sizeof<Ty>; }
    }
    return score;
}

// 4. `const` value parameters (`fn count_sep<const SEP: u8>` & `fn add_k<const K: i64>`)
fn count_sep<const SEP: u8>(s: const u8[:]) -> i64 {
    var n: i64 = 0;
    for b in s {
        if b == SEP { n += 1; }
    }
    return n;
}

fn vec_scale<T, const FACTOR: i64>(x: T) -> T
    const requires is_int<T>, "vec_scale requires integer T"
{
    return x * (FACTOR as! T);
}

// 5. Batched single-JIT `#run` values + automatic pure-const baking (`const X = pure_fn(lit)`)
const AUTO_CRC: u32 = crc32::checksum("123456789");

// 5b. Stage 1 `decl_layouts()` and `decl_field_layouts()` compile-time verification
#import checks;
#check #run checks::assert_layout("WireHdr", 16, 8);

// 6. Step 3: Roc-style `-> T, E` + bare enum variants + one-rule `?`/`??`
enum ParseErr { Ok, BadNum, Overflow }
enum LoadErr { Ok, Missing, BadPort { cause: ParseErr }, BadLine { line: i64 } }

fn parse_port_e(s: const u8[:]) -> i64, ParseErr {
    if s.len == 0 { return 0, BadNum; }
    let v, ok = parse_int(s);
    if !ok { return 0, BadNum; }
    if v < 0 || v > 65535 { return 0, Overflow; }
    return v, Ok;
}

fn fake_read(path: const u8[:]) -> const u8[:], bool {
    if path == "missing" { return "", false; }
    if path == "badport" { return "99999", true; }
    if path == "badline" { return "bad", true; }
    return "8080", true;
}

fn load_port(path: const u8[:]) -> i64, LoadErr {
    let text = fake_read(path) ? Missing;
    if text == "bad" {
        let _ = parse_port_e(text) ? { e => BadLine { line: 2 } };
    }
    let port = parse_port_e(text) ? BadPort;
    return port, Ok;
}

fn load_with_early_return(path: const u8[:]) -> i64 {
    let text = fake_read(path) ? return -1;
    let port = parse_port_e(text) ? return -2;
    return port;
}

fn loop_try_helpers() -> i64 {
    let items: (const u8[:])[4] = ["10", "bad", "20", "30"];
    var sum: i64 = 0;
    for s in items {
        let v = parse_port_e(s) ? continue;
        sum += v;
    }
    var sum2: i64 = 0;
    for s in items {
        let v = parse_port_e(s) ? break;
        sum2 += v;
    }
    return sum * 1000 + sum2;
}

fn check_mode(m: ParseErr) -> i64 {
    if m == BadNum { return 1; }
    if Overflow == m { return 2; }
    return 0;
}

fn takes_slice(s: const u8[:]) -> i64 { return s.len; }

fn main() {
    var r = test::begin();

    // 23A.1: TARGET_* / file & struct `const if`
    test::check(r, "23A_target_consts_and_file_const_if",
                (TARGET_OS == "windows" && PLATFORM_TAG == "win") ||
                (TARGET_OS == "linux" && PLATFORM_TAG == "lin") ||
                (TARGET_OS != "windows" && TARGET_OS != "linux" && PLATFORM_TAG == "other"));
    test::check(r, "23A_target_ptr_bits",
                TARGET_PTR_BITS == 64 &&
                (HOST_OS == "windows" || HOST_OS == "linux" || HOST_OS == "macos"));

    // 23A.2: sizeof / alignof / offsetof (packed structs, A_LIMITED, enums, const-generic arrays)
    const assert sizeof<WireHdr> == 16, "WireHdr size must be 16";
    const assert alignof<WireHdr> == 8, "WireHdr align must be 8";
    const assert offsetof<WireHdr, tag> == 0, "tag offset 0";
    const assert offsetof<WireHdr, len_u16> == 1, "len_u16 offset 1";
    const assert offsetof<WireHdr, seq> == 4, "seq offset 4";
    const assert offsetof<WireHdr, hi64> == 8, "hi64 offset 8";
    const assert sizeof<u8[..16]> == 17, "u8[..16] has 1-byte len prefix";
    const assert sizeof<u8[..300]> == 302, "u8[..300] has 2-byte len prefix";
    const assert alignof<ParseErr> == 1, "ParseErr align must be 1";
    const assert sizeof<ConstBuf<4>> == 4 && sizeof<ConstBuf<CONST_FOUR>> == 4 && sizeof<ConstBuf<8>> == 8,
                 "ConstBuf<N> sizes must specialize cleanly";
    const assert offsetof<WithEmpty, x> == 0 && sizeof<WithEmpty> == 8, "empty struct field has 0 size";
    const assert sizeof<RawSize<i32>> == 4 && sizeof<RawSize<i64>> == 8, "sizeof<T> array specializes per T";
    let cb4 = ConstBuf<4> { data: [1, 2, 3, 4] };
    let cb22: ConstBuf<4> = ConstBuf<CONST_FOUR> { data: [1, 2, 3, 4] };
    let rs4 = RawSize<i32> { b: [1, 2, 3, 4] };
    let rs8 = RawSize<i64> { b: [1, 2, 3, 4, 5, 6, 7, 8] };
    test::check(r, "23A_sizeof_alignof_offsetof_runtime",
                sizeof<WireHdr> == 16 && alignof<WireHdr> == 8 && offsetof<WireHdr, seq> == 4 &&
                sizeof<u8[..16]> == 17 && cb4.data[3] == 4 && cb22.data[0] == 1 &&
                rs4.b[3] == 4 && rs8.b[7] == 8);

    // 23A.3: 3rd binder `<N, A, Ty>`, `has_note`, `note_arg`, `is_int`/`is_signed`
    let wh = WireHdr { tag: 1, len_u16: 2, pad_byte: 0, seq: 3, hi64: 4 };
    // pk(+100) + json(+20) + skip(+1) + unsigned sizes (1 + 2 + 1 + 4 + 8 = 16) = 137
    test::check(r, "23A_const_for_3rd_binder_notes_ty", inspect_wire(wh) == 137);

    // 23A.4: `const requires` on struct & fn + `const` value params
    let nb = NumericBox<i32> { val: 7 };
    test::check(r, "23A_const_requires_struct", nb.val == 7);
    test::check(r, "23A_const_value_params",
                count_sep<','>("a,b,c,d") == 3 &&
                count_sep<'\t'>("a\tb\tc") == 2 &&
                vec_scale<i32, 6>(7) == 42);

    // 23A.5: Batched single-JIT `#run` values + automatic pure-const baking
    let b1 = #run crc32::checksum("123456789");
    let b2 = #run crc32::checksum("hello");
    let b3 = #run crc32::adler32("Wikipedia");
    test::check(r, "23A_batched_run_and_pure_const_bake",
                b1 == 0xCBF43926 && b2 == crc32::checksum("hello") &&
                b3 == 0x11E60398 && AUTO_CRC == 0xCBF43926);

    // 23B.1: Single-line tagged literals (`html"..."`, `sh"..."`) & word/quote/slice splitting
    let user = "<alice>";
    let h = html"<b>${user}</b>";
    test::check(r, "23B_single_line_html_tag", h.raw[..] == "<b>&lt;alice&gt;</b>");

    let ver = "1.2";
    let msg = "fix: it's \"done\"";
    let srcs: (const u8[:])[2] = ["a.c", "b.c"];
    let c1 = sh"git commit -m 'fix typo' '' ${msg}";
    let c2 = sh"cc -o out -DVERSION=${ver} ${srcs}";
    let pa = "foo";
    let pb = "bar";
    let c3 = sh"echo ${pa}${pb}";
    var m_buf: u8[>..] = [];
    m_buf.append("xy");
    var m_args: (u8[:])[2] = [m_buf[0..1], m_buf[1..2]];
    let c4 = sh"echo ${m_args[..]}";
    var ex_empty: (const u8[:])[>..] = [];
    let c5 = sh"goose -o out.c ${ex_empty} main.goose";
    ex_empty.push("-O2");
    let c6 = sh"goose -o out.c ${ex_empty} main.goose";
    test::check(r, "23B_sh_word_splitting_and_holes",
                c1.arg_count() == 6 &&
                c1.arg_at(0) == "git" && c1.arg_at(1) == "commit" && c1.arg_at(2) == "-m" &&
                c1.arg_at(3) == "fix typo" && c1.arg_at(4) == "" && c1.arg_at(5) == msg &&
                c2.arg_count() == 6 &&
                c2.arg_at(3) == "-DVERSION=1.2" && c2.arg_at(4) == "a.c" && c2.arg_at(5) == "b.c" &&
                c3.arg_count() == 2 && c3.arg_at(1) == "foobar" &&
                c4.arg_count() == 3 && c4.arg_at(1) == "x" && c4.arg_at(2) == "y" &&
                c5.arg_count() == 4 && c5.arg_at(3) == "main.goose" &&
                c6.arg_count() == 5 && c6.arg_at(3) == "-O2" && c6.arg_at(4) == "main.goose");

    // 23B.2: Lazy string interpolation (`"a ${x}"`, `$${`, raw `"""`, NRVO, slice arg, unused)
    let xi: i64 = 42;
    let lazy_s = "val=${xi}, next=${xi + 1}";
    let mat_from_lazy = str(lazy_s);
    let direct_str = str("val=${xi}, next=${xi + 1}");
    let nrvo_s: u8[>..] = "SKU-${xi}";
    let esc_s = "literal $${xi}";
    let raw_s = """raw ${xi}""";
    var fmt_buf: u8[>..] = [];
    format(fmt_buf, "buf=${xi}");
    "unused pure ${xi + 99}";
    test::check(r, "23B_lazy_string_interpolation",
                mat_from_lazy[..] == "val=42, next=43" &&
                direct_str[..] == "val=42, next=43" &&
                nrvo_s[..] == "SKU-42" &&
                esc_s == """literal ${xi}""" &&
                raw_s == """raw ${xi}""" &&
                fmt_buf[..] == "buf=42" &&
                takes_slice("len=${xi}") == 6);

    // 23B.3: Bare enum variants + Roc-style `-> T, E` + `? Variant` / `? { e => }` / `? return/break/continue`
    let p_ok, e_ok = load_port("ok");
    let _, e_miss = load_port("missing");
    let _, e_port = load_port("badport");
    let _, e_line = load_port("badline");
    let port_cause_ok = match e_port {
        BadPort bp => bp.cause == Overflow,
        _ => false,
    };
    let line_num_ok = match e_line {
        BadLine bl => bl.line == 2,
        _ => false,
    };
    let prop_code = match res_prop() {
        Err er => er.code,
        Ok _ => -1,
    };
    let coal = parse_port_e("nope") ?? 777;
    var st: ParseErr = Ok;
    st = BadNum;
    test::check(r, "23B_bare_variants_and_one_rule_try",
                p_ok == 8080 && e_ok == Ok &&
                e_miss == Missing && port_cause_ok && line_num_ok && prop_code == 404 &&
                coal == 777 && st == BadNum &&
                check_mode(BadNum) == 1 && check_mode(Overflow) == 2 && check_mode(Ok) == 0 &&
                load_with_early_return("ok") == 8080 &&
                load_with_early_return("missing") == -1 &&
                load_with_early_return("badport") == -2 &&
                loop_try_helpers() == 60010);

    // 23D.1: build::Dag compile_c cache key distinction (shared vs obj)
    var bdag = build::Dag {};
    let sp_obj = build::CompileC { cc: "", src: "a.c", out_obj: "a.o", target: "", flags: "-O2", shared: false };
    let sp_shr = build::CompileC { cc: "", src: "a.c", out_obj: "a.o", target: "", flags: "-O2", shared: true };
    let lp_o = build::compile_c(bdag, "a_obj", sp_obj);
    let lp_s = build::compile_c(bdag, "a_shr", sp_shr);
    test::check(r, "23D_build_dag_compile_c_keys",
                build::target_cmd(bdag, lp_o.target) != build::target_cmd(bdag, lp_s.target) &&
                find(build::target_cmd(bdag, lp_o.target), "zig cc") >= 0);

    if test::finish(r, "phase23") != 0 { exit(1); }
}
