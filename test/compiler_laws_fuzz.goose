// L5 Goose-native differential compiler-law fuzzer:
// Deterministically generates programs exercising arithmetic, BCE array loops,
// match guards, coro fn generators, linear ownership, par for reduce, and Z3 contracts,
// then runs each under TinyCC JIT, AOT -O0, AOT -O2, and AOT -O2 --no-bce,
// asserting identical stdout and exit code across all 4 modes!
//
// Usage: goose run test/compiler_laws_fuzz.goose -- <goose_exe> [cases]
import std;
import os;
import proc;
import fs;
import test;

fn rng_next(st: u64&) -> u64 {
    st += 0x9e3779b97f4a7c15;
    var z = st;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
    return z ^ (z >> 31);
}

fn gen_program(seed: u64, out: u8[>..]&) {
    var r = seed;
    let a = ((rng_next(r) % 31) as! i64) + 1;
    let b = ((rng_next(r) % 17) as! i64) + 2;
    let c = ((rng_next(r) % 13) as! i64) - 6;
    let n = ((rng_next(r) % 24) as! i64) + 8;
    let k = ((rng_next(r) % 7) as! i64) + 1;

    out.clear();
    format(out, "// Auto-generated differential law test seed=", seed, "\n");
    out.append("import std;\n\n");
    out.append("struct Token { v: i64 }\n");
    out.append("trusted fn make_tok(v: i64) -> linear Token { return Token { v: v }; }\n");
    out.append("trusted fn consume(t: linear Token) -> i64 { return t.v; }\n\n");
    out.append("coro fn gen_seq(cnt: i64, step: i64) -> i64 {\n");
    out.append("    var x: i64 = 1;\n");
    out.append("    for i in 0..cnt {\n");
    out.append("        yield x;\n");
    out.append("        x = (x * 3 + step) % 997;\n");
    out.append("    }\n");
    out.append("    return x;\n");
    out.append("}\n\n");
    out.append("pure fn classify(x: i64) -> i64\n");
    out.append("    ensures result >= 0\n");
    out.append("{\n");
    out.append("    return match x {\n");
    out.append("        0..=10 if x % 2 == 0 => x * 2,\n");
    out.append("        0..=10 => x + 5,\n");
    out.append("        11..=50 => x - 3,\n");
    out.append("        _ if x < 0 => -x,\n");
    out.append("        _ => x % 100,\n");
    out.append("    };\n");
    out.append("}\n\n");
    out.append("fn main() {\n");
    format(out, "    let n: i64 = ", n, ";\n");
    format(out, "    let a: i64 = ", a, ";\n");
    format(out, "    let b: i64 = ", b, ";\n");
    format(out, "    let c: i64 = ", c, ";\n");
    format(out, "    let k: i64 = ", k, ";\n");
    out.append("    var arr: i64[>..] = [];\n");
    out.append("    for i in 0..n { arr.push((i * a + b) ^ (i + k)); }\n");
    out.append("    var s1: i64 = 0;\n");
    out.append("    for i in 0..arr.len { s1 += classify(arr[i] + c); }\n");
    out.append("    var g = gen_seq { cnt: n, step: a };\n");
    out.append("    var s2: i64 = 0;\n");
    out.append("    loop {\n");
    out.append("        let v, ok = resume(g);\n");
    out.append("        if !ok { break; }\n");
    out.append("        s2 = (s2 + v) % 1000003;\n");
    out.append("    }\n");
    out.append("    let s3 = par for i in 0..n reduce(+) { arr[i] + k };\n");
    out.append("    let tok = make_tok(s1 + s2 + s3);\n");
    out.append("    print(consume(tok));\n");
    out.append("}\n");
}

fn main() {
    let av = args();
    var goose: u8[>..] = [];
    if av.len > 1 { goose.append(av[1]); } else { goose.append("build_win/goose.exe"); }
    var cases: i64 = 6;
    if av.len > 2 {
        let v, ok = parse_int(av[2]);
        if ok && v > 0 { cases = v; }
    }

    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var tmp_dir: u8[>..] = [];
    fs::join(tmp_dir, td, "goose_l5_fuzz");
    let _ = make_dir(tmp_dir);

    var t = test::begin(20261208);
    var src: u8[>..] = [];

    for i in 0..cases {
        let seed: u64 = 1000 + (i as! u64) * 7919;
        gen_program(seed, src);
        var fpath: u8[>..] = [];
        fs::join(fpath, tmp_dir, str("fuzz_", i, ".goose"));
        let _ = write_file(fpath, src);

        let g_s: const u8[:] = goose;
        let fp_s: const u8[:] = fpath;
        var out_jit: u8[>..] = []; var err_jit: u8[>..] = [];
        let c_jit = proc::run_args([g_s, "run", "--no-cache", fp_s], out_jit, err_jit);

        var bin0: u8[>..] = [];
        fs::join(bin0, tmp_dir, str("fuzz_", i, "_O0.exe"));
        let b0_s: const u8[:] = bin0;
        var bo: u8[>..] = []; var be: u8[>..] = [];
        let b0 = proc::run_args([g_s, "build", "-O0", fp_s, "-o", b0_s], bo, be);
        var out_o0: u8[>..] = []; var err_o0: u8[>..] = [];
        let c_o0 = if b0 == 0 { proc::run_args([b0_s], out_o0, err_o0) } else { b0 };

        var bin2: u8[>..] = [];
        fs::join(bin2, tmp_dir, str("fuzz_", i, "_O2.exe"));
        let b2_s: const u8[:] = bin2;
        bo.clear(); be.clear();
        let b2 = proc::run_args([g_s, "build", "-O2", fp_s, "-o", b2_s], bo, be);
        var out_o2: u8[>..] = []; var err_o2: u8[>..] = [];
        let c_o2 = if b2 == 0 { proc::run_args([b2_s], out_o2, err_o2) } else { b2 };

        var bin_nb: u8[>..] = [];
        fs::join(bin_nb, tmp_dir, str("fuzz_", i, "_nobce.exe"));
        let bnb_s: const u8[:] = bin_nb;
        bo.clear(); be.clear();
        let bnb = proc::run_args([g_s, "build", "-O2", "--no-bce", fp_s, "-o", bnb_s], bo, be);
        var out_nb: u8[>..] = []; var err_nb: u8[>..] = [];
        let c_nb = if bnb == 0 { proc::run_args([bnb_s], out_nb, err_nb) } else { bnb };

        let ok = c_jit == 0 && c_o0 == 0 && c_o2 == 0 && c_nb == 0
                 && out_jit == out_o0
                 && out_o0 == out_o2
                 && out_o2 == out_nb;
        test::check(t, str("l5_diff_seed_", seed), ok,
                    str("jit=", c_jit, ":", out_jit,
                        " O0=", c_o0, ":", out_o0,
                        " O2=", c_o2, ":", out_o2,
                        " nobce=", c_nb, ":", out_nb, " err=", be));
    }

    let _ = fs::remove_tree(tmp_dir);
    let rc = test::finish(t, "compiler_laws_fuzz");
    if rc != 0 { exit(rc); }
}
