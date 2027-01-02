// Stage 47B-1 Verification Suite (`test/phase47b1_verify.goose`):
//   [1/6] Universal pure-Goose `goose bindgen` (`gfork_abi.v1` JSON + Axiom A3 `is_nonblocking_pure`/`is_checkfree` + `--lang=c` C11 `_Static_assert`)
//   [2/6] Zero-Copy Apache Arrow C Data (`gfork_columns::Table` -> `ArrowSchema`/`ArrowArray` -> live Python `pyarrow._import_from_c` + `live_exports == 0`)
//   [3/6] `AF_UNIX` Local Domain Sockets (`tcp::listen_unix`/`connect_unix` + live OS `gfork_node --unix` `0x474B` PUT/GET/PING RTT)
//   [4/6] `CP-162` `#import_file` runtime `.rodata` (incl. binary `\0` bytes) + relative CLI `goose build` + transitive `import pkg from "../..."`
//   [5/6] `CP-166` Universal BLAKE3 Store (`goose store init|status|verify|gc`) + upward `.gfork/store.v1` discovery from external dir + CAS receipts
//   [6/6] `CP-166` Phase 43-46 Perf Pack (`sim::probe_intern`/`fault_loc` determinism + `cas::StatMemo` + `replay_rules1` + `claims_ok1`)
import std, os, fs, proc, cas, sim, tcp, gfork_wire;

fn resolve_goose_bin(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 { return; }
    if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    } else {
        if file_exists("/home/dadhi/goose_wsl_mod/goose") { out.append("/home/dadhi/goose_wsl_mod/goose"); return; }
        if file_exists("build/goose") { out.append("build/goose"); return; }
    }
    out.append("goose");
}

fn resolve_python_bin(out: u8[>..]&) {
    out.clear();
    if env("GFORK_PYTHON", out) && out.len > 0 { return; }
    if TARGET_OS == "windows" {
        let vp = "C:/Users/Dell XPS/.venv_gfork_win/Scripts/python.exe";
        if file_exists(vp) { out.append(vp); return; }
        out.append("python");
    } else {
        let vp = "/home/dadhi/.venv_gfork/bin/python";
        if file_exists(vp) { out.append(vp); return; }
        out.append("python3");
    }
}

fn resolve_cc_bin(out: u8[>..]&) {
    out.clear();
    if env("CC", out) && out.len > 0 { return; }
    out.append("clang");
}

fn norm_slashes(s: const u8[:], out: u8[>..]&) {
    out.clear();
    for b in s { out.push(if b == '\\' { '/' } else { b }); }
}

fn run_ok(av: (const u8[:])[:], label: const u8[:], out: u8[>..]&, err: u8[>..]&) {
    let r = proc::run(av);
    out.clear();
    err.clear();
    out.append(r.out[..]);
    err.append(r.err[..]);
    if r.code != 0 {
        eprint("FAIL ", label, " rc=", r.code, "\nout=", out[..], "\nerr=", err[..]);
        assert(false);
    }
}

fn run_in_dir_ok(av: (const u8[:])[:], dir: const u8[:], label: const u8[:], out: u8[>..]&, err: u8[>..]&) {
    let r = proc::run(av, dir, "", 120000);
    out.clear();
    err.clear();
    out.append(r.out[..]);
    err.append(r.err[..]);
    if r.code != 0 {
        eprint("FAIL ", label, " rc=", r.code, "\nout=", out[..], "\nerr=", err[..]);
        assert(false);
    }
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var gbin_abs: u8[>..] = [];
    assert(fs::abs(gbin_abs, gbin[..]));
    var gbin_norm: u8[>..] = [];
    norm_slashes(gbin_abs[..], gbin_norm);

    var pybin: u8[>..] = [];
    resolve_python_bin(pybin);
    var ccbin: u8[>..] = [];
    resolve_cc_bin(ccbin);

    var repo_cwd: u8[>..] = [];
    assert(cwd(repo_cwd));
    var repo_norm: u8[>..] = [];
    norm_slashes(repo_cwd[..], repo_norm);

    var work: u8[>..] = [];
    assert(fs::make_temp_dir("gfork_p47b1", work));
    var work_norm: u8[>..] = [];
    norm_slashes(work[..], work_norm);
    defer { let _ = fs::remove_tree(work_norm[..]); }

    var out: u8[>..] = [];
    var err: u8[>..] = [];

    // =========================================================================
    // [1/6] Universal Pure-Goose `goose bindgen` (`gfork_abi.v1` + `--lang=c`)
    // =========================================================================
    let bg_src_path = str(work_norm[..], "/sample_abi.goose");
    let bg_out_dir = str(work_norm[..], "/bg_out");
    let bg_src = """
import std;

#record
struct OrderPod {
    id:     i64,
    amount: f64,
    flags:  u32,
}

export fn fast_mix(x: u64) -> u64 {
    var h = x ^ (x >> 30);
    h = h * 0xbf58476d1ce4e5b9;
    return h ^ (h >> 31);
}

export fn sum_order(o: OrderPod, tag: const u8[:]) -> i64 {
    return o.id + tag.len + o.flags;
}

fn main() {
    assert(fast_mix(7) != 0);
}
""";
    assert(write_file(bg_src_path[..], bg_src));

    let av_abi: (const u8[:])[] = [gbin_norm[..], "bindgen", bg_src_path[..], "--lang=abi", "--prefix=acme_", "--out", bg_out_dir[..]];
    run_ok(av_abi[..], "bindgen abi", out, err);
    var abi_json: u8[>..] = [];
    assert(read_file(str(bg_out_dir[..], "/sample_abi.abi.json")[..], abi_json));
    assert(find(abi_json[..], "\"schema\": \"gfork_abi.v1\"") >= 0);
    assert(find(abi_json[..], "\"flat_c_abi\": true") >= 0);
    assert(find(abi_json[..], "\"c_name\": \"acme_fast_mix\"") >= 0);
    assert(find(abi_json[..], "\"is_checkfree\": true") >= 0);
    assert(find(abi_json[..], "\"is_nonblocking_pure\": true") >= 0);
    assert(find(abi_json[..], "\"name\": \"OrderPod\"") >= 0);
    assert(find(abi_json[..], "\"size\": 20") >= 0);
    assert(find(abi_json[..], "\"is_const_slice\": true") >= 0);

    let av_chdr: (const u8[:])[] = [gbin_norm[..], "bindgen", bg_src_path[..], "--lang=c", "--prefix=acme_", "--out", bg_out_dir[..]];
    run_ok(av_chdr[..], "bindgen c header", out, err);
    let hdr_path = str(bg_out_dir[..], "/sample_abi.h");
    var hdr_txt: u8[>..] = [];
    assert(read_file(hdr_path[..], hdr_txt));
    assert(find(hdr_txt[..], "_Static_assert") >= 0);
    assert(find(hdr_txt[..], "acme_fast_mix") >= 0);
    assert(find(hdr_txt[..], "acme_sum_order") >= 0);
    let c_check_path = str(bg_out_dir[..], "/check_hdr.c");
    let c_obj_path = str(bg_out_dir[..], "/check_hdr.o");
    assert(write_file(c_check_path[..], "#include \"sample_abi.h\"\nint check_ok(void) { return (int)sizeof(OrderPod_g); }\n"));
    let av_cc: (const u8[:])[] = [ccbin[..], "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", bg_out_dir[..], "-c", c_check_path[..], "-o", c_obj_path[..]];
    run_ok(av_cc[..], "C11 _Static_assert header compile", out, err);
    print("[1/6] goose bindgen (gfork_abi.v1 + Axiom A3 + C11 _Static_assert): PASS\n");

    // =========================================================================
    // [2/6] Zero-Copy Apache Arrow C Data (`gfork_columns::Table` -> PyArrow)
    // =========================================================================
    let arrow_lib_src = str(work_norm[..], "/arrow_demo.goose");
    let dylib_ext = if TARGET_OS == "windows" { ".dll" } else { ".so" };
    let arrow_dylib = str(work_norm[..], "/libarrow_demo", dylib_ext);
    var asrc: u8[>..] = [];
    format(asrc, "import std, os, gfork_columns;\nimport arrow_c from \"", repo_norm[..], "/packages/gfork_bridge\";\n\n");
    asrc.append("""
var G_TBL: gfork_columns::Table = gfork_columns::Table {};
var G_INIT: bool = false;

fn ensure_tbl() {
    if G_INIT { return; }
    gfork_columns::table_reset(G_TBL);
    gfork_columns::table_add_col(G_TBL, "id", gfork_columns::ColType.I64, false);
    gfork_columns::table_add_col(G_TBL, "price", gfork_columns::ColType.F64, false);
    gfork_columns::table_add_col(G_TBL, "sym", gfork_columns::ColType.Str, false);
    let ids: i64[5] = [101, 202, 303, 404, 505];
    let prices: f64[5] = [1.25, 2.5, 3.75, 4.0, 5.125];
    let syms: (const u8[:])[5] = ["AAPL", "GOOG", "MSFT", "NVDA", "GFORK"];
    gfork_columns::push_rg_header(G_TBL, 5);
    gfork_columns::append_i64_chunk(G_TBL, ids[..]);
    gfork_columns::append_f64_chunk(G_TBL, prices[..]);
    gfork_columns::append_str_chunk(G_TBL, syms[..]);
    G_INIT = true;
}

export fn demo_export_col(col_idx: i64, schema_ptr: u64, array_ptr: u64) -> bool {
    ensure_tbl();
    return arrow_c::export_table_col(G_TBL, col_idx, schema_ptr, array_ptr);
}

export fn demo_live_exports() -> i64 {
    return arrow_c::live_exports();
}

fn main() { ensure_tbl(); }
""");
    assert(write_file(arrow_lib_src[..], asrc[..]));
    let av_arrow_b: (const u8[:])[] = [gbin_norm[..], "build", "--release", "--shared", "--flat-c-abi", "--no-z3",
                                       arrow_lib_src[..], "-o", arrow_dylib[..]];
    run_ok(av_arrow_b[..], "build arrow_demo dylib", out, err);

    let py_script = str(work_norm[..], "/verify_arrow.py");
    let py_code = """
import ctypes, gc, sys
import pyarrow as pa

lib = ctypes.CDLL(sys.argv[1])
lib.goose_init.argtypes = [ctypes.c_int, ctypes.c_void_p]
lib.goose_init.restype = None
lib.goose_exit.argtypes = []
lib.goose_exit.restype = None
lib.demo_export_col.argtypes = [ctypes.c_int64, ctypes.c_uint64, ctypes.c_uint64]
lib.demo_export_col.restype = ctypes.c_uint8
lib.demo_live_exports.argtypes = []
lib.demo_live_exports.restype = ctypes.c_int64

lib.goose_init(0, None)
assert lib.demo_live_exports() == 0

def import_col(idx):
    sbuf = ctypes.create_string_buffer(72)
    abuf = ctypes.create_string_buffer(80)
    sptr = ctypes.addressof(sbuf)
    aptr = ctypes.addressof(abuf)
    ok = lib.demo_export_col(idx, sptr, aptr)
    assert ok == 1, f"export_col({idx}) failed"
    return pa.Array._import_from_c(aptr, sptr)

a_id = import_col(0)
a_pr = import_col(1)
a_sy = import_col(2)
assert lib.demo_live_exports() == 3, f"expected 3 live exports, got {lib.demo_live_exports()}"
assert a_id.to_pylist() == [101, 202, 303, 404, 505], a_id.to_pylist()
assert a_pr.to_pylist() == [1.25, 2.5, 3.75, 4.0, 5.125], a_pr.to_pylist()
assert a_sy.to_pylist() == ["AAPL", "GOOG", "MSFT", "NVDA", "GFORK"], a_sy.to_pylist()
del a_id, a_pr, a_sy
gc.collect()
assert lib.demo_live_exports() == 0, f"memory leak: live_exports={lib.demo_live_exports()}"
lib.goose_exit()
print("PYARROW_OK")
""";
    assert(write_file(py_script[..], py_code));
    let av_py: (const u8[:])[] = [pybin[..], py_script[..], arrow_dylib[..]];
    run_ok(av_py[..], "pyarrow zero-copy C Data import", out, err);
    assert(find(out[..], "PYARROW_OK") >= 0);
    print("[2/6] Zero-copy Arrow C Data -> PyArrow (i64/f64/utf8, 0 leaks): PASS\n");

    // =========================================================================
    // [3/6] `AF_UNIX` Local Domain Sockets + Live `gfork_node --unix` `0x474B`
    // =========================================================================
    let uds_path = str(work_norm[..], "/gfork_kv.sock");
    let node_bin = str(work_norm[..], if TARGET_OS == "windows" { "/gfork_node.exe" } else { "/gfork_node" });
    let av_node_b: (const u8[:])[] = [gbin_norm[..], "build", "--release", "--no-z3",
                                      "bench/gfork_kv/gfork_node.goose", "-o", node_bin[..]];
    run_ok(av_node_b[..], "build gfork_node", out, err);

    let av_node: (const u8[:])[] = [node_bin[..], "--unix", uds_path[..], "--durability", "volatile", "--max-conns", "1"];
    let child, ok_sp = proc::spawn(av_node[..]);
    assert(ok_sp);
    var ready_line: u8[>..] = [];
    let got_ready = proc::read_line_timeout(child, ready_line, 10000);
    assert(got_ready > 0 && find(ready_line[..], "READY unix=") >= 0);

    let cfd, ok_c = tcp::connect_unix(uds_path[..], 5000);
    assert(ok_c);
    var req: u8[>..] = [];
    var resp: u8[>..] = [];
    // PUT k1=hello_uds
    gfork_wire::encode_req(gfork_wire::OP_SET, 1, "k1", "hello_uds", req);
    assert(tcp::send(cfd, req[..], 5000));
    resp.clear();
    let nr1 = tcp::recv(cfd, resp, 5000);
    assert(nr1 > 0);
    var rpos: i64 = 0;
    var rst: u8 = 0;
    var rrid: u32 = 0;
    var rlsn: u64 = 0;
    var rvoff: i64 = 0;
    var rvlen: i64 = 0;
    assert(gfork_wire::decode_resp(resp[..], rpos, rst, rrid, rlsn, rvoff, rvlen) && rst == gfork_wire::ST_OK);

    // GET k1
    req.clear();
    gfork_wire::encode_req(gfork_wire::OP_GET, 2, "k1", "", req);
    assert(tcp::send(cfd, req[..], 5000));
    resp.clear();
    let nr2 = tcp::recv(cfd, resp, 5000);
    assert(nr2 > 0);
    rpos = 0;
    assert(gfork_wire::decode_resp(resp[..], rpos, rst, rrid, rlsn, rvoff, rvlen) &&
           rst == gfork_wire::ST_OK && resp[rvoff..rvoff + rvlen] == "hello_uds");

    // 200 PING roundtrips to measure AF_UNIX RTT
    let t_u0 = clock_ns();
    for pi in 0..200 {
        req.clear();
        gfork_wire::encode_req(gfork_wire::OP_PING, (10 + pi) as! u32, "", "", req);
        assert(tcp::send(cfd, req[..], 5000));
        resp.clear();
        let nrp = tcp::recv(cfd, resp, 5000);
        assert(nrp > 0);
        rpos = 0;
        assert(gfork_wire::decode_resp(resp[..], rpos, rst, rrid, rlsn, rvoff, rvlen) && rst == gfork_wire::ST_OK);
    }
    let uds_us_avg = (clock_ns() - t_u0) / (200 * 1000);
    let _ = tcp::close(cfd);
    let _ = proc::wait(child);
    print("[3/6] AF_UNIX 0x474B PUT/GET/PING live gfork_node (avg=", uds_us_avg, " us): PASS\n");

    // =========================================================================
    // [4/6] `CP-162`: `#import_file` `.rodata` + Relative Transitive `import`
    // =========================================================================
    let p162_root = str(work_norm[..], "/cp162_proj");
    let p162_app_dir = str(p162_root[..], "/apps/demo");
    let p162_pkg_dir = str(p162_root[..], "/shared_lib");
    assert(fs::make_dirs(p162_app_dir[..]));
    assert(fs::make_dirs(p162_pkg_dir[..]));
    // Binary blob containing NUL byte, high bytes, quotes, backslashes!
    var blob: u8[8] = [0x47, 0x46, 0x00, 0xFF, 0x22, 0x5C, 0x0A, 0x4B];
    assert(write_file(str(p162_app_dir[..], "/magic.bin")[..], blob[..]));
    assert(write_file(str(p162_pkg_dir[..], "/shared_lib.goose")[..],
                      "namespace shared_lib;\nfn add_magic(x: i64) -> i64 { return x + 42; }\n"));
    assert(write_file(str(p162_app_dir[..], "/main.goose")[..], """
import std;
import shared_lib from "../../shared_lib";
#import_file "magic.bin" as MAGIC;
fn main() {
    assert(MAGIC.len == 8);
    assert(MAGIC[0] == 0x47 && MAGIC[2] == 0x00 && MAGIC[3] == 0xFF && MAGIC[7] == 0x4B);
    assert(shared_lib::add_magic(8) == 50);
    print("CP162_OK\n");
}
"""));
    let cp162_exe = str(work_norm[..], if TARGET_OS == "windows" { "/cp162_app.exe" } else { "/cp162_app" });
    let av_162b: (const u8[:])[] = [gbin_norm[..], "build", "--no-z3", "apps/demo/main.goose", "-o", cp162_exe[..]];
    run_in_dir_ok(av_162b[..], p162_root[..], "CP-162 relative build + #import_file", out, err);
    let av_162r: (const u8[:])[] = [cp162_exe[..]];
    run_ok(av_162r[..], "CP-162 run", out, err);
    assert(find(out[..], "CP162_OK") >= 0);
    print("[4/6] CP-162 #import_file .rodata (binary \\0) + relative import canonicalization: PASS\n");

    // =========================================================================
    // [5/6] `CP-166`: Universal BLAKE3 `goose store init|status|verify|gc`
    // =========================================================================
    let ext_repo = str(work_norm[..], "/ext_corp_repo");
    let ext_sub = str(ext_repo[..], "/specs/nested");
    assert(fs::make_dirs(ext_sub[..]));

    let av_sinit: (const u8[:])[] = [gbin_norm[..], "store", "init", ext_repo[..], "--json"];
    run_ok(av_sinit[..], "goose store init", out, err);
    assert(find(out[..], "\"created\":true") >= 0);
    assert(file_exists(str(ext_repo[..], "/.gfork/store.v1")[..]));
    var gi_txt: u8[>..] = [];
    assert(read_file(str(ext_repo[..], "/.gfork/.gitignore")[..], gi_txt));
    assert(starts_with(gi_txt[..], "*\n") && find(gi_txt[..], "!store.v1") >= 0 && find(gi_txt[..], "!sdlc.jsonl") >= 0);

    // Verify upward discovery from nested file path inside `ext_repo`!
    let nested_file = str(ext_sub[..], "/check_me.goose");
    assert(write_file(nested_file[..],
                      "import std;\nfn sq(x: i64) -> i64 requires x >= 0 && x <= 1000 ensures result >= 0 { return x * x; }\nfn main() { let _ = sq(4); }\n"));
    var disc_cas: u8[>..] = [];
    cas::discover_base_dir(nested_file[..], disc_cas);
    let expected_cas = str(ext_repo[..], "/.gfork/cas");
    assert(disc_cas[..] == expected_cas[..]);

    // Put a valid receipt + verify via `goose store status/verify/gc`!
    var rk: u8[>..] = [];
    cas::key_hex("test_store_v1", "hello_receipt", rk);
    assert(cas::put_receipt(rk[..], "selftest", true, "{\"n\":1}", disc_cas[..]));
    var rback: u8[>..] = [];
    assert(cas::get_receipt(rk[..], rback, disc_cas[..]));
    assert(find(rback[..], "\"ok\":true") >= 0);

    // Run `goose check --verdict=fast --format=json` on nested_file -> compiler auto-discovers `ext_repo/.gfork/cas`!
    let manifest_p = str(ext_sub[..], "/verdict.json");
    let av_vchk: (const u8[:])[] = [gbin_norm[..], "check", "--verdict=claims", "--format=json", nested_file[..]];
    run_ok(av_vchk[..], "goose check --verdict=claims on ext_repo", out, err);
    assert(write_file(manifest_p[..], if out.len > 0 { out[..] } else { err[..] }));

    // Run `tools/verify_claims.goose` twice on `manifest_p` -> 1st miss writes `claims_ok1` into `ext_repo/.gfork/cas`, 2nd hits cache!
    let av_vc: (const u8[:])[] = [gbin_norm[..], "run", "tools/verify_claims.goose", "--", manifest_p[..], "--json"];
    run_ok(av_vc[..], "verify_claims cold", out, err);
    assert(find(out[..], "\"ok\":true") >= 0);
    run_ok(av_vc[..], "verify_claims warm", out, err);
    assert(find(out[..], "\"ok\":true") >= 0 && find(out[..], "\"cache_hit\":true") >= 0);

    let av_sstat: (const u8[:])[] = [gbin_norm[..], "store", "status", nested_file[..], "--json"];
    run_ok(av_sstat[..], "goose store status", out, err);
    assert(find(out[..], "\"initialized\":true") >= 0);

    let av_sver: (const u8[:])[] = [gbin_norm[..], "store", "verify", nested_file[..], "--json"];
    run_ok(av_sver[..], "goose store verify clean", out, err);
    assert(find(out[..], "\"ok\":true") >= 0 && find(out[..], "\"corrupt\":0") >= 0);

    // Seed a corrupt entry and verify `--fix` removes it cleanly.
    let bad_obj = str(disc_cas[..], "/00/not_a_valid_hex_name.receipt.json");
    assert(fs::make_dirs(str(disc_cas[..], "/00")[..]));
    assert(write_file(bad_obj[..], "corrupt"));
    let av_sfix: (const u8[:])[] = [gbin_norm[..], "store", "verify", nested_file[..], "--fix", "--json"];
    run_ok(av_sfix[..], "goose store verify --fix", out, err);
    assert(find(out[..], "\"corrupt\":1") >= 0 && find(out[..], "\"fixed\":1") >= 0);
    assert(!file_exists(bad_obj[..]));

    let av_sgc: (const u8[:])[] = [gbin_norm[..], "store", "gc", nested_file[..], "--max-bytes", "0", "--json"];
    run_ok(av_sgc[..], "goose store gc", out, err);
    assert(find(out[..], "\"remaining_bytes\":0") >= 0);
    print("[5/6] CP-166 goose store init|status|verify|gc + upward discovery + claims_ok1 CAS: PASS\n");

    // =========================================================================
    // [6/6] `CP-166` Perf Pack (`sim::probe_intern` / `fault_loc` + `StatMemo`)
    // =========================================================================
    var s1 = sim::Sim {};
    var s2 = sim::Sim {};
    sim::init_seed(s1, 47001, 1000);
    sim::init_seed(s2, 47001, 1000);
    var fires1: i64 = 0;
    var fires2: i64 = 0;
    for iter in 0..500 {
        let p_id = sim::probe_intern(s1, sim::PROBE_CHECK, "hot_probe_alpha");
        let p_id2 = sim::probe_intern(s2, sim::PROBE_CHECK, "hot_probe_alpha");
        assert(p_id == p_id2);
        if sim::fault_loc(s1, 250000) { fires1 += 1; }
        if sim::fault_loc(s2, 250000) { fires2 += 1; }
    }
    assert(fires1 == fires2 && fires1 > 0 && s1.probe_kind.len == 2);

    var memo = cas::StatMemo {};
    var h1: u8[>..] = [];
    var h2: u8[>..] = [];
    assert(cas::hash_file_memo(memo, nested_file[..], h1, disc_cas[..]));
    cas::stat_memo_flush(memo);
    var memo2 = cas::StatMemo {};
    assert(cas::hash_file_memo(memo2, nested_file[..], h2, disc_cas[..]));
    assert(h1.len == 64 && h1[..] == h2[..]);
    print("[6/6] CP-166 Perf Pack (sim probe hash + alloc-free fault_loc + StatMemo): PASS\n");
    print("PHASE47B1_VERIFY: ALL 6/6 CHECKS PASSED!\n");
}
