// Phase 50C-1 Verification Suite (`CP-198`: DX Singularity & Niceties Scrubbing Pack).
import std, os, fs, proc, binary, dictionary, ordered_dictionary, string_dictionary, set, str_pool, ring_buffer, linearize, http, http_client, time, json, cli, storage_sim;

var g_pass: i64 = 0;
var g_fail: i64 = 0;

fn check(name: const u8[:], ok: bool, detail: const u8[:] = "") {
    if ok { g_pass += 1; print("PASS: ", name); }
    else { g_fail += 1; print("FAIL: ", name, if detail.len > 0 { " — " } else { "" }, detail); }
}

fn run_cmd(exe: const u8[:], argv: const (const u8[:])[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    var cmd: (const u8[:])[>..] = [];
    cmd.push(exe);
    for a in argv { cmd.push(a); }
    let r = proc::run(cmd[..]);
    out.clear(); out.append(r.out[..]);
    err.clear(); err.append(r.err[..]);
    return r.code;
}

fn check_const_dicts(od: const ordered_dictionary<i64, i64>&, sd: const string_dictionary<i64>&,
                     d: const dictionary<i64, i64>&, s: const set<i64>&, sp: const str_pool::StrPool&) -> bool {
    let ov = get(od, 7);
    let sv = get(sd, "alpha");
    return len(od) == 1 && !is_empty(od) && contains(od, 7) && (ov != null && ov == 70) &&
           len(sd) == 1 && !is_empty(sd) && contains(sd, "alpha") && (sv != null && sv == 11) &&
           len(d) == 1 && !is_empty(d) &&
           len(s) == 1 && !is_empty(s) &&
           str_pool::len(sp) == 1 && !str_pool::is_empty(sp) && str_pool::contains(sp, "tok");
}

struct CliDemo {
    count: u64 = 0,
    port:  u32 = 8080,
    rate:  f64 = 1.0,
    flag:  bool = false,
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    // [1] completion zsh/fish have zero unquoted `<` or `[` syntax errors!
    let rc_z = run_cmd(gbin[..], ["completion", "zsh"], out, err);
    let ok_z = rc_z == 0 && find_bytes(out[..], "--cpu=<") < 0 && find_bytes(out[..], "--lto[=") < 0;
    let rc_f = run_cmd(gbin[..], ["completion", "fish"], out, err);
    let ok_f = rc_f == 0 && find_bytes(out[..], "<arch") < 0 && find_bytes(out[..], "[=thin") < 0;
    check("[1] goose completion zsh|fish emits clean flags (no `<` or `[` syntax breaks)", ok_z && ok_f);

    // [2] help store, help bindgen, help init, help tla (with 50A-2/50B verbs)
    let rc_hs = run_cmd(gbin[..], ["help", "store"], out, err);
    let ok_hs = rc_hs == 0 && find_bytes(out[..], "store.v1") >= 0;
    let rc_hb = run_cmd(gbin[..], ["help", "bindgen"], out, err);
    let ok_hb = rc_hb == 0 && find_bytes(out[..], "export fn") >= 0;
    let rc_hi = run_cmd(gbin[..], ["help", "init"], out, err);
    let ok_hi = rc_hi == 0 && find_bytes(out[..], "main.goose") >= 0;
    let rc_ht = run_cmd(gbin[..], ["help", "tla"], out, err);
    let ok_ht = rc_ht == 0 && find_bytes(out[..], "studio") >= 0 && find_bytes(out[..], "gpu-arena") >= 0;
    check("[2] goose help store|bindgen|init|tla non-empty & synced with 50A-2/50B verbs",
          ok_hs && ok_hb && ok_hi && ok_ht);

    // [3] goose explain G1 / G26 / G27 / --json & G0025 uses `reduce var`!
    let rc_e1 = run_cmd(gbin[..], ["explain", "G1", "--json"], out, err);
    let ok_e1 = rc_e1 == 0 && find_bytes(out[..], "\"code\":\"G0001\"") >= 0;
    let rc_e25 = run_cmd(gbin[..], ["explain", "G25"], out, err);
    let ok_e25 = rc_e25 == 0 && find_bytes(out[..], "reduce var") >= 0;
    let rc_e26 = run_cmd(gbin[..], ["explain", "G26", "--json"], out, err);
    let ok_e26 = rc_e26 == 0 && find_bytes(out[..], "\"code\":\"G0026\"") >= 0 && find_bytes(out[..], "\"fix_class\":\"proven\"") >= 0;
    let rc_e27 = run_cmd(gbin[..], ["explain", "G27"], out, err);
    let ok_e27 = rc_e27 == 0 && find_bytes(out[..], "#secret") >= 0;
    check("[3] goose explain short G1/G25/G26/G27 + --json + reduce var", ok_e1 && ok_e25 && ok_e26 && ok_e27);

    // [4] need_val() & NearestWord() "did you mean?"
    let rc_nv = run_cmd(gbin[..], ["build", "-o"], out, err);
    let ok_nv = rc_nv == 2 && find_bytes(err[..], "requires a value") >= 0;
    let rc_nw = run_cmd(gbin[..], ["build", "--relese"], out, err);
    let ok_nw = rc_nw == 2 && find_bytes(err[..], "did you mean --release?") >= 0;
    check("[4] CLI need_val() (`requires a value`) & NearestWord() (`did you mean --release?`)", ok_nv && ok_nw, err[..]);

    // [5] goose init scaffolds runnable + testable project!
    let tdir, ok_td = fs::make_temp_dir("gfork_init_50c1");
    defer { if ok_td { let _ = fs::remove_tree(tdir[..]); } }
    var ok_init = false;
    if ok_td {
        let rc_in = run_cmd(gbin[..], ["init", tdir[..], "--name", "demo50c1"], out, err);
        let p_main = str(tdir[..], "/main.goose");
        let p_test = str(tdir[..], "/test/main_test.goose");
        let rc_ir = run_cmd(gbin[..], ["run", p_main[..]], out, err);
        let ok_ir = rc_ir == 0 && find_bytes(out[..], "demo50c1: 2 + 3 = 5") >= 0;
        let rc_it = run_cmd(gbin[..], ["test", p_test[..]], out, err);
        ok_init = rc_in == 0 && ok_ir && rc_it == 0;
    }
    check("[5] goose init scaffolds runnable + testable project", ok_init, err[..]);

    // [6] format_int space-pad fix (`"   -42"` not `"-   42"`) + format_flt width/pad + string/math/hex helpers
    let s_neg_sp = str_int(-42, 10, 6, ' ');
    let s_neg_z  = str_int(-42, 10, 6, '0');
    let s_flt_p  = str_flt(-3.5, 2, 7, ' ');
    let s_flt_z  = str_flt(-3.5, 2, 7, '0');
    let s_flt_inf = str_flt(-1.0 / 0.0, 2, 8, '0');
    let rest_p, ok_sp = strip_prefix("hello_world", "hello_");
    let rest_s, ok_ss = strip_suffix("main.goose", ".goose");
    let rl, rr, ok_rs = rsplit_once("a/b/c.goose", '/');
    var hex_out: u8[>..] = [];
    let ok_dh = binary::decode_hex("deadBEEF", hex_out);
    let hval, ok_ph = binary::parse_hex_u64("0xCAFE_01"[..0]); // empty -> false
    let hval2, ok_ph2 = binary::parse_hex_u64("0xCAFE01");
    let ok_fmt = s_neg_sp[..] == "   -42" && s_neg_z[..] == "-00042" &&
                 s_flt_p[..] == "  -3.50" && s_flt_z[..] == "-003.50" && s_flt_inf[..] == "    -inf" &&
                 ok_sp && rest_p == "world" && ok_ss && rest_s == "main" &&
                 contains_bytes("abcde", "bcd") && ok_rs && rl == "a/b" && rr == "c.goose" &&
                 ascii::is_upper('Z') && ascii::is_lower('z') && ascii::is_space('\t') &&
                 ascii::to_lower('Q') == 'q' && ascii::to_upper('q') == 'Q' &&
                 div_ceil(7, 3) == 3 && abs_diff(-5, 3) == 8 && align_up(13, 8) == 16 && align_down(13, 8) == 8 &&
                 ok_dh && hex_out.len == 4 && hex_out[0] == 0xde && hex_out[3] == 0xef &&
                 !ok_ph && hval == 0 && ok_ph2 && hval2 == 0xCAFE01;
    check("[6] format_int space-pad fix + format_flt width + std/ascii/binary::decode_hex", ok_fmt,
          str("sp='", s_neg_sp[..], "' z='", s_neg_z[..], "' flt='", s_flt_p[..], "'"));

    // [7] const collection readers + unified len/is_empty/with_entry/add + non-root Ring/History/Req
    var od: ordered_dictionary<i64, i64> = ordered_dictionary<i64, i64> {};
    let _ = insert(od, 7, 70);
    var sd: string_dictionary<i64> = string_dictionary<i64> {};
    with_entry(sd, "alpha", 10) { v, ins => if ins { v += 1; } };
    var d: dictionary<i64, i64> = dictionary<i64, i64> {};
    let _ = insert(d, 1, 2);
    var st: set<i64> = set<i64> {};
    let _ = add(st, 99);
    var sp = str_pool::StrPool {};
    let _ = str_pool::intern(sp, "tok");
    let ok_col = check_const_dicts(od, sd, d, st, sp);
    str_pool::clear(sp);
    let ok_sp_clr = str_pool::is_empty(sp);
    var rg = ring_buffer::Ring<i64> {};
    ring_buffer::init(rg, 4, 0);
    let _ = ring_buffer::push(rg, 42);
    var hs = linearize::History<i64, i64> {};
    var rq = http::Req {};
    let _ = hs; let _ = rq;
    check("[7] const collection readers + unified len/is_empty/with_entry/add + non-root structs",
          ok_col && ok_sp_clr && ring_buffer::len(rg) == 1);

    // [8] One-liners: 3-arg obj_get, os::env/env_or, time::mono_now/wall_now, json write_u64/write_field, cli u64/u32/f64/--
    var s3m = storage_sim::SimS3 {};
    var et: u8[>..] = [];
    let _ = ::obj_put_if_absent(s3m, "k1", "payload123", et);
    var got: u8[>..] = [];
    let ok_og = ::obj_get(s3m, "k1", got) && got[..] == "payload123";
    let ev = env_or("GFORK_NONEXISTENT_50C1_VAR", "fallback_ok");
    let mn = time::mono_now();
    let wn = time::wall_now();
    var jbuf: u8[>..] = [];
    var jw = json::Writer { out: jbuf, indent: 0 };
    json::write_object(jw) {
        json::write_field(jw, "name", "gfork");
        json::write_field(jw, "u", 18446744073709551615 as u64);
        json::write_field(jw, "ok", true);
    };
    let cli_cfg, cli_err = cli::parse<CliDemo>(["--count=99", "--port", "9090", "--rate=2.5", "--flag", "--", "--ignored"]);
    // Compile-verify http_client::{get, post} against invalid empty URL (no network call, fail-closed false).
    var hresp1 = http_client::Response {};
    var hresp2 = http_client::Response {};
    let ok_hg = http_client::get("", hresp1);
    let ok_hp = http_client::post("", "{}", hresp2);
    let ok_ol = ok_og && !ok_hg && !ok_hp && ev[..] == "fallback_ok" && mn.ns > 0 && wn.sec > 1700000000 &&
                contains_bytes(jbuf[..], "\"u\":18446744073709551615") &&
                cli_err.len == 0 && cli_cfg.count == 99 && cli_cfg.port == 9090 && cli_cfg.rate == 2.5 && cli_cfg.flag;
    check("[8] One-liners (3-arg obj_get, env_or, mono_now, json write_u64/field, cli u64/u32/f64/--)", ok_ol, cli_err[..]);

    // [9] CLI --help symmetry on tune/sympathy/gmem
    let rc_th = run_cmd(gbin[..], ["run", "tools/tune.goose", "--", "--help"], out, err);
    let rc_sh = run_cmd(gbin[..], ["run", "tools/sympathy.goose", "--", "--help"], out, err);
    check("[9] tools/tune.goose & tools/sympathy.goose --help return exit 0", rc_th == 0 && rc_sh == 0);

    print("phase50c1_verify: ", if g_fail == 0 { "PASS" } else { "FAIL" },
          " (", g_pass, "/", g_pass + g_fail, ")");
    if g_fail > 0 { exit(1); }
}
