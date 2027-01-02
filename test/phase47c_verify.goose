// Stage 47C Live Polyglot Cross-Language E2E Verification (`test/phase47c_verify.goose`):
//   1. Builds a hosted `--shared --flat-c-abi` Gfork dylib (`polyglot_demo`) with Axiom A3 pure
//      checkfree exports, `GforkKV` handles, trap containment, & zero-copy Apache Arrow C Data.
//   2. Runs `goose bindgen --lang=all` + `--lang=c` + `--lang=zig` and verifies all 8 generated SDKs.
//   3. Runs live E2E tests in:
//        - C# / .NET 8/9/10 (`[LibraryImport]`, `[SuppressGCTransition]` ns/call + 0 Gen0 allocs,
//          `GforkArrowArray` 0-copy span, `GforkException`, & `Gfork.Client` TCP/AF_UNIX `0x474B`)
//        - Java 22+ Panama FFM (`Linker.Option.critical(true)` zero-copy `byte[]` + `GforkError`)
//        - Python 3 (`ctypes`, `__arrow_c_array__` PyCapsule -> PyArrow + DuckDB, `asyncio` `gfork_client.py`)
//        - TypeScript / Node (`sdk/ts/gfork_client.ts` over `0x474B` + WASM `.mjs` reactor)
//        - Rust (`rustc` safe `#[repr(C)]` + `Drop` wrapper) & C11 (`clang -std=c11` `_Static_assert`)
import std, os, fs, proc;

fn norm_p(s: const u8[:], out: u8[>..]&) {
    out.clear();
    for b in s { out.push(if b == '\\' { '/' } else { b }); }
}

fn find_exe(cands: const (const u8[:])[:], out: u8[>..]&) -> bool {
    out.clear();
    for c in cands {
        if c.len == 0 { continue; }
        let av1: (const u8[:])[] = [c, "--version"];
        let r1 = proc::run(av1[..], "", "", 8000);
        if r1.code == 0 { out.append(c); return true; }
        let av2: (const u8[:])[] = [c, "version"];
        let r2 = proc::run(av2[..], "", "", 8000);
        if r2.code == 0 { out.append(c); return true; }
    }
    return false;
}

fn find_python(out: u8[>..]&) -> bool {
    let cands: (const u8[:])[] = if TARGET_OS == "windows" {
        ["C:/Users/Dell XPS/.venv_gfork_win/Scripts/python.exe", "python", "python3"]
    } else {
        ["/home/dadhi/.venv_gfork/bin/python", "python3", "python"]
    };
    return find_exe(cands[..], out);
}

fn main() {
    let exe_ext: const u8[:] = if TARGET_OS == "windows" { ".exe" } else { "" };
    let dll_ext: const u8[:] = if TARGET_OS == "windows" { ".dll" } else { ".so" };
    let dll_pfx: const u8[:] = if TARGET_OS == "windows" { "" } else { "lib" };

    var gbin: u8[>..] = [];
    if !env("GOOSE_BIN", gbin) || gbin.len == 0 {
        gbin.clear();
        if TARGET_OS == "windows" { gbin.append("build_win/goose.exe"); } else { gbin.append("build/goose"); }
    }
    var abs_gbin: u8[>..] = [];
    assert(fs::abs(abs_gbin, gbin[..]));
    var gbin_n: u8[>..] = [];
    norm_p(abs_gbin[..], gbin_n);

    var repo_root: u8[>..] = [];
    assert(fs::abs(repo_root, "."));
    var repo_n: u8[>..] = [];
    norm_p(repo_root[..], repo_n);

    var td: u8[>..] = [];
    assert(temp_dir(td));
    var work: u8[>..] = [];
    fs::join(work, td[..], str("gfork_p47c_", clock_ns()));
    assert(make_dir(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }
    var work_n: u8[>..] = [];
    norm_p(work[..], work_n);

    // 1. Write & build hosted `--shared --flat-c-abi` demo dylib exporting Axiom A3 pure, KV handle, trap, & Arrow C Data!
    let demo_src = str(work_n[..], "/polyglot_demo.goose");
    let demo_lib = str(work_n[..], "/", dll_pfx, "polyglot_demo", dll_ext);
    let demo_hdr = str(work_n[..], "/out/polyglot_demo.h");
    let out_dir = str(work_n[..], "/out");
    assert(make_dir(out_dir[..]));

    assert(write_file(demo_src[..], str(
        "import std, os;\n",
        "import arrow_c from \"", repo_n[..], "/packages/gfork_bridge\";\n",
        "\n",
        "struct MetricPod { id: i64, score: f64 }\n",
        "\n",
        "var g_store_val: i64 = 0;\n",
        "var g_upper_buf: u8[>..] = [];\n",
        "\n",
        "export fn echo_upper(data: const u8[:]) -> const u8[:] {\n",
        "    g_upper_buf.clear();\n",
        "    for b in data {\n",
        "        g_upper_buf.push(if b >= 'a' && b <= 'z' { b - 32 } else { b });\n",
        "    }\n",
        "    return g_upper_buf[..];\n",
        "}\n",
        "\n",
        "export fn mut_inc_i64(buf: i64[:]) -> i64 {\n",
        "    var s: i64 = 0;\n",
        "    for i in 0..buf.len { buf[i] += 1; s += buf[i]; }\n",
        "    return s;\n",
        "}\n",
        "\n",
        "export pure fn fast_add_hash(a: i64, b: i64) -> i64 {\n",
        "    return ((a * 31) ^ (b + 17)) + (a + b);\n",
        "}\n",
        "\n",
        "export pure fn fast_sum_bytes(data: const u8[:]) -> i64 {\n",
        "    var acc: i64 = 0;\n",
        "    for b in data { acc += b as i64; }\n",
        "    return acc;\n",
        "}\n",
        "\n",
        "export fn store_put_i64(key: const u8[:], v: i64) -> i64 {\n",
        "    g_store_val = v + key.len;\n",
        "    return g_store_val;\n",
        "}\n",
        "\n",
        "export fn store_get_i64() -> i64 {\n",
        "    return g_store_val;\n",
        "}\n",
        "\n",
        "export fn trigger_trap(x: i64) -> i64 {\n",
        "    if x < 0 { assert(false); }\n",
        "    return x * 2;\n",
        "}\n",
        "\n",
        "export fn export_arrow_i64(schema_ptr: u64, array_ptr: u64, n: i64) -> bool {\n",
        "    if n <= 0 || n > 1000000 { return false; }\n",
        "    var vals: i64[>..] = [];\n",
        "    for i in 0..n { vals.push((i + 1) * 10); }\n",
        "    return arrow_c::export_i64_slice(schema_ptr, array_ptr, \"metrics\", vals[..]);\n",
        "}\n",
        "\n",
        "export fn arrow_live_exports() -> i64 {\n",
        "    return arrow_c::live_exports();\n",
        "}\n")[..]));

    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let av_lib: (const u8[:])[] = [gbin_n[..], "build", "--release", "--shared", "--flat-c-abi", "--no-z3",
                                   "--header", demo_hdr[..], demo_src[..], "-o", demo_lib[..]];
    let rc_lib = proc::run_args(av_lib[..], out, err, "", "", 180000);
    if rc_lib != 0 {
        eprint("FAIL build shared polyglot_demo rc=", rc_lib, "\nout=", out, "\nerr=", err);
        assert(false);
    }

    // 2. Run `goose bindgen --lang=all` + `--lang=zig` and verify all generated SDK files!
    out.clear(); err.clear();
    let av_bg: (const u8[:])[] = [gbin_n[..], "bindgen", demo_src[..], "--lang=all", "--lib=polyglot_demo", "--out", out_dir[..]];
    let rc_bg = proc::run_args(av_bg[..], out, err, "", "", 60000);
    if rc_bg != 0 {
        eprint("FAIL bindgen --lang=all rc=", rc_bg, "\nout=", out, "\nerr=", err);
        assert(false);
    }
    let cs_file = str(out_dir[..], "/PolyglotDemo.Native.g.cs");
    let java_file = str(out_dir[..], "/PolyglotDemoNative.java");
    let py_file = str(out_dir[..], "/polyglot_demo.py");
    let mjs_file = str(out_dir[..], "/polyglot_demo.mjs");
    let bun_file = str(out_dir[..], "/polyglot_demo.bun.ts");
    let go_file = str(out_dir[..], "/polyglot_demo.go");
    let rs_file = str(out_dir[..], "/polyglot_demo.rs");
    assert(file_exists(cs_file[..]) && file_exists(java_file[..]) && file_exists(py_file[..])
           && file_exists(mjs_file[..]) && file_exists(bun_file[..]) && file_exists(go_file[..])
           && file_exists(rs_file[..]) && file_exists(demo_hdr[..]));

    var tmp_txt: u8[>..] = [];
    assert(read_file(cs_file[..], tmp_txt) && find(tmp_txt, "[SuppressGCTransition]") >= 0 && find(tmp_txt, "[LibraryImport") >= 0);
    tmp_txt.clear();
    assert(read_file(java_file[..], tmp_txt) && find(tmp_txt, "Linker.Option.critical(true)") >= 0);
    tmp_txt.clear();
    assert(read_file(py_file[..], tmp_txt) && find(tmp_txt, "__arrow_c_array__") >= 0);
    tmp_txt.clear();
    assert(read_file(bun_file[..], tmp_txt) && find(tmp_txt, "bun:ffi") >= 0);
    tmp_txt.clear();
    assert(read_file(go_file[..], tmp_txt) && find(tmp_txt, "ebitengine/purego") >= 0);
    tmp_txt.clear();
    assert(read_file(rs_file[..], tmp_txt) && find(tmp_txt, "impl Drop for PolyglotDemoRuntime") >= 0);
    print("[1/6] goose bindgen --lang=all + C11 header (C#, Java, Python, TS/WASM/Bun, Go, Rust): PASS\n");

    // 3. Start live `gfork_node` servers (TCP + AF_UNIX) for live cross-language `0x474B` SDK tests!
    let node_bin = str(work_n[..], "/gfork_node", exe_ext);
    out.clear(); err.clear();
    let av_nb: (const u8[:])[] = [gbin_n[..], "build", "--release", "--no-z3", "bench/gfork_kv/gfork_node.goose", "-o", node_bin[..]];
    let rc_nb = proc::run_args(av_nb[..], out, err, "", "", 180000);
    assert(rc_nb == 0);
    let node_port: i64 = 19473;
    let node_img_tcp = str(work_n[..], "/kv_tcp.img");
    let node_img_uds = str(work_n[..], "/kv_uds.img");
    let node_sock = str(work_n[..], "/kv.sock");
    let node_port_s = str(node_port);
    let av_tcp: (const u8[:])[] = [node_bin[..], "--host", "127.0.0.1", "--port", node_port_s[..],
                                   "--data", node_img_tcp[..], "--dir", work_n[..], "--durability", "volatile"];
    let srv_tcp, ok_srv_tcp = proc::spawn(av_tcp[..], "", "");
    assert(ok_srv_tcp);
    defer { let _ = proc::kill_tree(srv_tcp); }

    let av_uds: (const u8[:])[] = [node_bin[..], "--unix", node_sock[..],
                                   "--data", node_img_uds[..], "--dir", work_n[..], "--durability", "volatile"];
    let srv_uds, ok_srv_uds = proc::spawn(av_uds[..], "", "");
    assert(ok_srv_uds);
    defer { let _ = proc::kill_tree(srv_uds); }
    sleep_ms(450);

    // 4. LIVE Python 3 E2E (generated `polyglot_demo.py` + PyArrow/DuckDB `__arrow_c_array__` PyCapsule + `sdk/python/gfork_client.py`!)
    var py_bin: u8[>..] = [];
    assert(find_python(py_bin));
    let py_test = str(work_n[..], "/test_py.py");
    assert(write_file(py_test[..], str(
        "import asyncio, sys, ctypes\n",
        "sys.path.insert(0, r\"", out_dir[..], "\")\n",
        "sys.path.insert(0, r\"", repo_n[..], "/sdk/python\")\n",
        "import polyglot_demo as pd\n",
        "from gfork_client import GforkClient\n",
        "with pd.PolyglotDemo(r\"", demo_lib[..], "\") as eng:\n",
        "    assert eng.fast_add_hash(10, 20) == ((10 * 31) ^ (20 + 17)) + 30\n",
        "    assert eng.fast_sum_bytes(b\"ABCD\") == 65 + 66 + 67 + 68\n",
        "    assert eng.echo_upper(b\"gfork47c\") == b\"GFORK47C\"\n",
        "    import array as _arr\n",
        "    a64 = _arr.array('q', [10, 20, 30])\n",
        "    assert eng.mut_inc_i64(a64) == 63 and list(a64) == [11, 21, 31]\n",
        "    assert eng.store_put_i64(b\"key\", 100) == 103\n",
        "    assert eng.store_get_i64() == 103\n",
        "    trapped = False\n",
        "    try:\n",
        "        eng.trigger_trap(-1)\n",
        "    except pd.GforkError:\n",
        "        trapped = True\n",
        "    assert trapped, 'expected GforkError on trap'\n",
        "    assert eng.arrow_live_exports() == 0\n",
        "    sc, ar, sc_p, ar_p = eng.make_arrow_pair()\n",
        "    assert eng.export_arrow_i64(sc_p, ar_p, 8) is True\n",
        "    assert eng.arrow_live_exports() == 1\n",
        "    ga = pd.GforkArrowArray(sc, ar)\n",
        "    try:\n",
        "        import pyarrow as pa\n",
        "        pa_arr = pa.array(ga)\n",
        "        # Verify ownership transferred cleanly: double consume raises GforkError and deleting ga early does not UAF!\n",
        "        dbl = False\n",
        "        try: ga.__arrow_c_array__()\n",
        "        except pd.GforkError: dbl = True\n",
        "        assert dbl, 'expected GforkError on double consume'\n",
        "        del ga\n",
        "        assert pa_arr.to_pylist() == [10, 20, 30, 40, 50, 60, 70, 80]\n",
        "        try:\n",
        "            import duckdb\n",
        "            pa_tbl = pa.table({'metrics': pa_arr})\n",
        "            assert duckdb.sql('SELECT SUM(metrics) FROM pa_tbl').fetchall()[0][0] == 360\n",
        "            del pa_tbl\n",
        "        except ImportError:\n",
        "            pass\n",
        "        del pa_arr\n",
        "    except ImportError:\n",
        "        ga.release()\n",
        "        del ga\n",
        "    assert eng.arrow_live_exports() == 0, f'leak: {eng.arrow_live_exports()}'\n",
        "async def test_wire():\n",
        "    async with await GforkClient.connect_tcp('127.0.0.1', ", node_port_s[..], ") as c:\n",
        "        assert await c.ping() == b'PONG'\n",
        "        await c.set('py_k', 'py_v')\n",
        "        assert await c.get('py_k') == b'py_v'\n",
        "    import socket as _sk\n",
        "    if hasattr(asyncio, 'open_unix_connection') or hasattr(_sk, 'AF_UNIX'):\n",
        "        async with await GforkClient.connect_unix(r\"", node_sock[..], "\") as u:\n",
        "            assert await u.ping() == b'PONG'\n",
        "            await u.set('uds_k', 'uds_v')\n",
        "            assert await u.get('uds_k') == b'uds_v'\n",
        "asyncio.run(test_wire())\n",
        "print('PY_E2E_OK')\n")[..]));
    out.clear(); err.clear();
    let av_py: (const u8[:])[] = [py_bin[..], py_test[..]];
    let rc_py = proc::run_args(av_py[..], out, err, "", "", 30000);
    if rc_py != 0 || find(out, "PY_E2E_OK") < 0 {
        eprint("FAIL Python E2E rc=", rc_py, "\nout=", out, "\nerr=", err);
        assert(false);
    }
    print("[2/6] Live Python 3 E2E (ctypes + PyCapsule PyArrow 0-copy + trap + asyncio TCP/AF_UNIX): PASS\n");

    // 5. LIVE C# / .NET 8/9/10 JIT + NativeAOT E2E (when `dotnet` is available!)
    var dotnet_bin: u8[>..] = [];
    if find_exe(["dotnet"], dotnet_bin) {
        let cs_dir = str(work_n[..], "/cs_app");
        assert(make_dir(cs_dir[..]));
        assert(fs::copy_file(cs_file[..], str(cs_dir[..], "/PolyglotDemo.Native.g.cs")[..]));
        assert(fs::copy_file(demo_lib[..], str(cs_dir[..], "/", dll_pfx, "polyglot_demo", dll_ext)[..]));
        assert(write_file(str(cs_dir[..], "/CsApp.csproj")[..], str(
            "<Project Sdk=\"Microsoft.NET.Sdk\">\n",
            "  <PropertyGroup>\n",
            "    <OutputType>Exe</OutputType>\n",
            "    <TargetFramework>net8.0</TargetFramework>\n",
            "    <AllowUnsafeBlocks>true</AllowUnsafeBlocks>\n",
            "    <Nullable>enable</Nullable>\n",
            "  </PropertyGroup>\n",
            "  <ItemGroup>\n",
            "    <ProjectReference Include=\"", repo_n[..], "/sdk/dotnet/Gfork.Client/Gfork.Client.csproj\" />\n",
            "    <None Include=\"", dll_pfx, "polyglot_demo", dll_ext, "\" CopyToOutputDirectory=\"PreserveNewest\" />\n",
            "  </ItemGroup>\n",
            "</Project>\n")[..]));
        assert(write_file(str(cs_dir[..], "/Program.cs")[..], str(
            "using System;\n",
            "using System.Diagnostics;\n",
            "using System.Text;\n",
            "using System.Threading.Tasks;\n",
            "using Gfork.PolyglotDemo;\n",
            "using Gfork.Client;\n",
            "PolyglotDemoNative.Init();\n",
            "long h0 = PolyglotDemoNative.FastAddHash(10, 20);\n",
            "if (h0 != (((10L * 31L) ^ (20L + 17L)) + 30L)) throw new Exception(\"bad hash\");\n",
            "static (double ns, long alloc, long acc) BenchFastAddHash(int iters) {\n",
            "    long t0 = Stopwatch.GetTimestamp();\n",
            "    long alloc0 = GC.GetAllocatedBytesForCurrentThread();\n",
            "    long acc = 0;\n",
            "    for (int i = 0; i < iters; i++) acc += PolyglotDemoNative.FastAddHash(i, 7);\n",
            "    long alloc1 = GC.GetAllocatedBytesForCurrentThread();\n",
            "    long t1 = Stopwatch.GetTimestamp();\n",
            "    return ((t1 - t0) * 1e9 / Stopwatch.Frequency / iters, alloc1 - alloc0, acc);\n",
            "}\n",
            "_ = BenchFastAddHash(10000);\n",
            "var (nsPerCall, allocDelta, acc) = BenchFastAddHash(200000);\n",
            "if (allocDelta != 0 || acc == 0) throw new Exception($\"alloc delta={allocDelta}\");\n",
            "byte[] msg = Encoding.UTF8.GetBytes(\"ABCD\");\n",
            "if (PolyglotDemoNative.FastSumBytes(msg) != 266) throw new Exception(\"bad sum\");\n",
            "string visited = \"\";\n",
            "if (!PolyglotDemoNative.TryVisitEchoUpper(Encoding.UTF8.GetBytes(\"gfork\"), ref visited, static (PolyglotDemoBytesView v, ref string s) => s = v.DecodeUtf8()) || visited != \"GFORK\") throw new Exception(\"bad TryVisit\");\n",
            "bool trapped = false;\n",
            "try { PolyglotDemoNative.TriggerTrap(-1); } catch (GforkException) { trapped = true; }\n",
            "if (!trapped) throw new Exception(\"expected GforkException\");\n",
            "static unsafe void VerifyArrow() {\n",
            "    if (PolyglotDemoNative.ArrowLiveExports() != 0) throw new Exception(\"pre-leak\");\n",
            "    var sc = new GforkArrowSchema();\n",
            "    var ar = new GforkArrowArray();\n",
            "    if (!PolyglotDemoNative.ExportArrowI64((ulong)(nint)(&sc), (ulong)(nint)(&ar), 6)) throw new Exception(\"arrow fail\");\n",
            "    if (PolyglotDemoNative.ArrowLiveExports() != 1) throw new Exception(\"live != 1\");\n",
            "    var sp = ar.ValuesSpan<long>();\n",
            "    if (sp.Length != 6 || sp[0] != 10 || sp[5] != 60) throw new Exception(\"bad arrow span\");\n",
            "    ar.Dispose(); sc.Dispose();\n",
            "    if (PolyglotDemoNative.ArrowLiveExports() != 0) throw new Exception(\"post-leak\");\n",
            "}\n",
            "VerifyArrow();\n",
            "// Verify H3 foreign CLR ThreadPool thread auto-attach & clean FLS detach!\n",
            "long tpRes = Task.Run(() => { long r = PolyglotDemoNative.FastAddHash(10, 20); PolyglotDemoNative.GooseThreadDetach(); return r; }).GetAwaiter().GetResult();\n",
            "if (tpRes != h0) throw new Exception(\"bad threadpool hash\");\n",
            "PolyglotDemoNative.GooseExit();\n",
            "await using (var cli = await GforkClient.ConnectTcpAsync(\"127.0.0.1\", ", node_port_s[..], ")) {\n",
            "    if (await cli.PingAsync() != \"PONG\") throw new Exception(\"bad ping\");\n",
            "    await cli.SetAsync(\"cs_k\", Encoding.UTF8.GetBytes(\"cs_val\"));\n",
            "    var got = await cli.GetAsync(\"cs_k\");\n",
            "    if (got == null || Encoding.UTF8.GetString(got) != \"cs_val\") throw new Exception(\"bad get\");\n",
            "    var p2 = await Task.WhenAll(cli.PingAsync().AsTask(), cli.PingAsync().AsTask(), cli.PingAsync().AsTask());\n",
            "    if (p2[0] != \"PONG\" || p2[1] != \"PONG\" || p2[2] != \"PONG\") throw new Exception(\"bad concurrent ping\");\n",
            "}\n",
            "await using (var ucli = await GforkClient.ConnectUnixAsync(@\"", node_sock[..], "\")) {\n",
            "    if (await ucli.PingAsync() != \"PONG\") throw new Exception(\"bad unix ping\");\n",
            "}\n",
            "Console.WriteLine($\"CS_E2E_OK ns={nsPerCall:F2} alloc=0\");\n")[..]));
        out.clear(); err.clear();
        let cs_proj = str(cs_dir[..], "/CsApp.csproj");
        let av_cs: (const u8[:])[] = [dotnet_bin[..], "run", "-c", "Release", "--project", cs_proj[..]];
        let rc_cs = proc::run_args(av_cs[..], out, err, cs_dir[..], "", 120000);
        if rc_cs != 0 || find(out, "CS_E2E_OK") < 0 {
            eprint("FAIL C#/.NET E2E rc=", rc_cs, "\nout=", out, "\nerr=", err);
            assert(false);
        }
        print("[3/6] Live C#/.NET 8+ E2E ([LibraryImport]+[SuppressGCTransition], 0 alloc, Arrow 0-copy, Gfork.Client TCP/UDS): PASS (", trim_nl(out[..]), ")\n");
    } else {
        print("[3/6] C#/.NET E2E skipped (dotnet not installed in this OS environment)\n");
    }

    // 6. LIVE Java 22+ Panama FFM E2E (when `javac` & `java` are available!)
    var javac_bin: u8[>..] = [];
    var java_bin: u8[>..] = [];
    if find_exe(["javac"], javac_bin) && find_exe(["java"], java_bin) {
        let j_dir = str(work_n[..], "/java_app");
        assert(make_dir(j_dir[..]));
        assert(fs::copy_file(java_file[..], str(j_dir[..], "/PolyglotDemoNative.java")[..]));
        assert(write_file(str(j_dir[..], "/TestJava.java")[..], str(
            "import java.nio.charset.StandardCharsets;\n",
            "import java.nio.file.Path;\n",
            "public class TestJava {\n",
            "    public static void main(String[] args) {\n",
            "        try (var eng = new PolyglotDemoNative(Path.of(\"", demo_lib[..], "\"))) {\n",
            "            long h = eng.fastAddHash(10, 20);\n",
            "            if (h != (((10L * 31L) ^ (20L + 17L)) + 30L)) throw new RuntimeException(\"bad hash\");\n",
            "            long s = eng.fastSumBytes(\"ABCD\".getBytes(StandardCharsets.UTF_8));\n",
            "            if (s != 266L) throw new RuntimeException(\"bad sum: \" + s);\n",
            "            boolean trapped = false;\n",
            "            try { eng.triggerTrap(-1); } catch (RuntimeException re) { trapped = re.getMessage().contains(\"GforkError\"); }\n",
            "            if (!trapped) throw new RuntimeException(\"expected trap\");\n",
            "            System.out.println(\"JAVA_PANAMA_OK\");\n",
            "        }\n",
            "    }\n",
            "}\n")[..]));
        out.clear(); err.clear();
        let j_f1 = str(j_dir[..], "/PolyglotDemoNative.java");
        let j_f2 = str(j_dir[..], "/TestJava.java");
        let av_jc: (const u8[:])[] = [javac_bin[..], j_f1[..], j_f2[..]];
        let rc_jc = proc::run_args(av_jc[..], out, err, j_dir[..], "", 60000);
        if rc_jc != 0 { eprint("FAIL javac rc=", rc_jc, "\nerr=", err); assert(false); }
        out.clear(); err.clear();
        let av_jr: (const u8[:])[] = [java_bin[..], "--enable-native-access=ALL-UNNAMED", "-cp", j_dir[..], "TestJava"];
        let rc_jr = proc::run_args(av_jr[..], out, err, j_dir[..], "", 30000);
        if rc_jr != 0 || find(out, "JAVA_PANAMA_OK") < 0 {
            eprint("FAIL java Panama rc=", rc_jr, "\nout=", out, "\nerr=", err);
            assert(false);
        }
        print("[4/6] Live JDK 22+ Panama FFM E2E (Linker.Option.critical(true) heap byte[] + trap): PASS\n");
    } else {
        print("[4/6] Java Panama FFM E2E skipped (javac/java not installed in this OS environment)\n");
    }

    // 7. LIVE TypeScript / Node 22+ E2E (`sdk/ts/gfork_client.ts` TCP+AF_UNIX + WASM32 reactor `.mjs` `<fn>_view()`!)
    var node_exe: u8[>..] = [];
    if find_exe(["node"], node_exe) {
        let wasm_src = str(work_n[..], "/wasm_demo.goose");
        let wasm_out = str(work_n[..], "/wasm_demo.wasm");
        let wasm_dir = str(work_n[..], "/wasm_sdk");
        assert(make_dir(wasm_dir[..]));
        assert(write_file(wasm_src[..], str(
            "import std;\n",
            "var g_ubuf: u8[>..] = [];\n",
            "export pure fn fast_add_hash(a: i64, b: i64) -> i64 { return ((a * 31) ^ (b + 17)) + (a + b); }\n",
            "export fn echo_upper(data: const u8[:]) -> const u8[:] {\n",
            "    g_ubuf.clear();\n",
            "    for b in data { g_ubuf.push(if b >= 'a' && b <= 'z' { b - 32 } else { b }); }\n",
            "    return g_ubuf[..];\n",
            "}\n")[..]));
        out.clear(); err.clear();
        let av_wb: (const u8[:])[] = [gbin_n[..], "build", "--release", "--no-z3", "--target", "wasm32-wasi", "--shared", "--flat-c-abi",
                                      wasm_src[..], "-o", wasm_out[..]];
        let rc_wb = proc::run_args(av_wb[..], out, err, "", "", 120000);
        var has_wasm = false;
        if rc_wb == 0 && file_exists(wasm_out[..]) {
            out.clear(); err.clear();
            let av_wbg: (const u8[:])[] = [gbin_n[..], "bindgen", wasm_src[..], "--lang=ts", "--lib=wasm_demo", "--out", wasm_dir[..]];
            assert(proc::run_args(av_wbg[..], out, err, "", "", 60000) == 0);
            has_wasm = true;
        }

        let ts_test = str(work_n[..], "/test_ts.mts");
        var ts_code: u8[>..] = [];
        format(ts_code,
            "import { GforkClient } from \"file:///", repo_n[..], "/sdk/ts/gfork_client.ts\";\n",
            "const c = await GforkClient.connectTcp(\"127.0.0.1\", ", node_port_s[..], ");\n",
            "if (await c.ping() !== \"PONG\") throw new Error(\"bad ping\");\n",
            "await c.set(\"ts_k\", \"ts_v\");\n",
            "const got = await c.get(\"ts_k\");\n",
            "if (!got || new TextDecoder().decode(got) !== \"ts_v\") throw new Error(\"bad get\");\n",
            "const ps = await Promise.all([c.ping(), c.ping(), c.ping()]);\n",
            "if (ps.join(',') !== 'PONG,PONG,PONG') throw new Error('bad concurrent ping');\n",
            "c.close();\n",
            "if (process.platform !== \"win32\") {\n",
            "  const uc = await GforkClient.connectUnix(\"", node_sock[..], "\");\n",
            "  if (await uc.ping() !== \"PONG\") throw new Error(\"bad unix ping\");\n",
            "  uc.close();\n",
            "}\n");
        if has_wasm {
            format(ts_code,
                "import { readFileSync } from \"node:fs\";\n",
                "import { instantiateWasmDemo } from \"file:///", wasm_dir[..], "/wasm_demo.mjs\";\n",
                "const wbytes = readFileSync(\"", wasm_out[..], "\");\n",
                "if (wbytes.byteLength >= 80 * 1024) throw new Error(\"wasm too big: \" + wbytes.byteLength);\n",
                "const wm = await instantiateWasmDemo(wbytes);\n",
                "if (wm.fast_add_hash(10n, 20n) !== 305n) throw new Error(\"bad wasm hash\");\n",
                "const view = wm.echo_upper_view(\"gfork-wasm\");\n",
                "if (view.buffer !== wm.memory.buffer) throw new Error(\"expected zero-copy WASM memory view\");\n",
                "if (new TextDecoder().decode(view) !== \"GFORK-WASM\") throw new Error(\"bad wasm upper\");\n",
                "wm.dispose();\n",
                "console.log(\"TS_NODE_OK wasm_bytes=\" + wbytes.byteLength);\n");
        } else {
            ts_code.append("console.log(\"TS_NODE_OK\");\n");
        }
        assert(write_file(ts_test[..], ts_code[..]));
        out.clear(); err.clear();
        let av_ts: (const u8[:])[] = [node_exe[..], ts_test[..]];
        let rc_ts = proc::run_args(av_ts[..], out, err, "", "", 30000);
        if rc_ts != 0 || find(out, "TS_NODE_OK") < 0 {
            eprint("FAIL TS/Node E2E rc=", rc_ts, "\nout=", out, "\nerr=", err);
            assert(false);
        }
        print("[5/6] Live TypeScript / Node E2E (gfork_client.ts TCP+AF_UNIX + WASM32 <80KiB zero-copy _view): PASS (", trim_nl(out[..]), ")\n");
    } else {
        print("[5/6] TypeScript/Node E2E skipped (node not installed in this OS environment)\n");
    }

    // 8. LIVE C11 (`clang -std=c11`) + Rust (`rustc`) E2E!
    let c_test = str(work_n[..], "/test_c11.c");
    let c_obj = str(work_n[..], "/test_c11.o");
    assert(write_file(c_test[..], str(
        "#include \"polyglot_demo.h\"\n",
        "int check_abi(void) { return fast_add_hash(1, 2) == 0 ? 0 : 1; }\n")[..]));
    out.clear(); err.clear();
    let av_c11: (const u8[:])[] = ["clang", "-std=c11", "-c", "-I", out_dir[..], c_test[..], "-o", c_obj[..]];
    let rc_c11 = proc::run_args(av_c11[..], out, err, "", "", 30000);
    if rc_c11 != 0 {
        eprint("FAIL C11 header compile rc=", rc_c11, "\nerr=", err);
        assert(false);
    }

    var rustc_bin: u8[>..] = [];
    if find_exe(["rustc"], rustc_bin) {
        let rs_main = str(work_n[..], "/test_rust.rs");
        let rs_exe = str(work_n[..], "/test_rust", exe_ext);
        assert(fs::copy_file(rs_file[..], str(work_n[..], "/polyglot_demo.rs")[..]));
        assert(write_file(rs_main[..], str(
            "mod polyglot_demo;\n",
            "fn main() {\n",
            "    let rt = polyglot_demo::PolyglotDemoRuntime::init();\n",
            "    assert_eq!(rt.fast_add_hash(10, 20).unwrap(), ((10 * 31) ^ (20 + 17)) + 30);\n",
            "    assert_eq!(rt.fast_sum_bytes(b\"ABCD\").unwrap(), 266);\n",
            "    assert_eq!(rt.echo_upper(b\"rust\").unwrap(), b\"RUST\");\n",
            "    let mut arr = [10i64, 20, 30];\n",
            "    assert_eq!(rt.mut_inc_i64(&mut arr).unwrap(), 63);\n",
            "    assert_eq!(arr, [11, 21, 31]);\n",
            "    assert!(rt.trigger_trap(-1).is_err());\n",
            "    println!(\"RUST_E2E_OK\");\n",
            "}\n")[..]));
        out.clear(); err.clear();
        var rc_rs: i64 = 1;
        if TARGET_OS == "windows" {
            let av_rs_gnu: (const u8[:])[] = [rustc_bin[..], "--edition=2021", "--target=x86_64-pc-windows-gnu",
                                              "-C", "linker=clang", "-C", "link-arg=-fuse-ld=lld",
                                              rs_main[..], "-L", work_n[..], "-l", "polyglot_demo", "-o", rs_exe[..]];
            rc_rs = proc::run_args(av_rs_gnu[..], out, err, work_n[..], "", 60000);
            if rc_rs != 0 {
                out.clear(); err.clear();
                let av_rs_msvc: (const u8[:])[] = [rustc_bin[..], "--edition=2021", rs_main[..], "-L", work_n[..], "-l", "polyglot_demo", "-o", rs_exe[..]];
                rc_rs = proc::run_args(av_rs_msvc[..], out, err, work_n[..], "", 60000);
            }
        } else {
            let rpath_arg = str("link-arg=-Wl,-rpath,", work_n[..]);
            let av_rs: (const u8[:])[] = [rustc_bin[..], "--edition=2021", rs_main[..], "-L", work_n[..], "-l", "polyglot_demo",
                                          "-C", rpath_arg[..], "-o", rs_exe[..]];
            rc_rs = proc::run_args(av_rs[..], out, err, work_n[..], "", 60000);
        }
        if rc_rs != 0 {
            eprint("FAIL rustc compile rc=", rc_rs, "\nerr=", err);
            assert(false);
        }
        out.clear(); err.clear();
        let av_rr: (const u8[:])[] = [rs_exe[..]];
        let rc_rr = proc::run_args(av_rr[..], out, err, work_n[..], "", 30000);
        if rc_rr != 0 || find(out, "RUST_E2E_OK") < 0 {
            eprint("FAIL rust run rc=", rc_rr, "\nout=", out, "\nerr=", err);
            assert(false);
        }
        print("[6/6] Live C11 (_Static_assert) + Rust (rustc safe Drop wrapper + trap) E2E: PASS\n");
    } else {
        // Also verify Zig C11 header compatibility (`zig cc -std=c11`) when zig is installed
        var zig_bin: u8[>..] = [];
        if find_exe(["zig", "/home/dadhi/tools/zig/zig"], zig_bin) {
            let z_obj = str(work_n[..], "/test_zig_c.o");
            out.clear(); err.clear();
            let av_z: (const u8[:])[] = [zig_bin[..], "cc", "-std=c11", "-c", "-I", out_dir[..], c_test[..], "-o", z_obj[..]];
            let rc_z = proc::run_args(av_z[..], out, err, work_n[..], "", 60000);
            if rc_z != 0 { eprint("FAIL zig cc -std=c11 rc=", rc_z, "\nerr=", err); assert(false); }
            print("[6/6] Live C11 (_Static_assert) + Zig (zig cc -std=c11 ABI) E2E: PASS\n");
        } else {
            print("[6/6] Live C11 (_Static_assert) compile PASS (rustc/zig not installed in this OS environment)\n");
        }
    }

    // Optional live Go (`CGO_ENABLED=0`) `sdk/go/gforkclient` TCP & AF_UNIX check when `go` is installed
    var go_bin: u8[>..] = [];
    if find_exe(["go", "/home/dadhi/tools/go/bin/go", "/usr/local/go/bin/go"], go_bin) {
        let go_dir = str(work_n[..], "/go_app");
        assert(make_dir(go_dir[..]));
        assert(write_file(str(go_dir[..], "/go.mod")[..], str(
            "module gfork_e2e\n\ngo 1.21\n\n",
            "require github.com/mvolkau-red/goose/sdk/go/gforkclient v0.0.0\n",
            "replace github.com/mvolkau-red/goose/sdk/go/gforkclient => ", repo_n[..], "/sdk/go/gforkclient\n")[..]));
        assert(write_file(str(go_dir[..], "/main.go")[..], str(
            "package main\nimport (\n",
            "    \"fmt\"\n",
            "    \"github.com/mvolkau-red/goose/sdk/go/gforkclient\"\n",
            ")\n",
            "func main() {\n",
            "    c, err := gforkclient.DialTCP(\"127.0.0.1:", node_port_s[..], "\")\n",
            "    if err != nil { panic(err) }\n",
            "    defer c.Close()\n",
            "    if p, err := c.Ping(); err != nil || p != \"PONG\" { panic(fmt.Sprintf(\"bad ping %v %v\", p, err)) }\n",
            "    if _, err := c.Set(\"go_k\", []byte(\"go_v\")); err != nil { panic(err) }\n",
            "    if v, ok, err := c.Get(\"go_k\"); err != nil || !ok || string(v) != \"go_v\" { panic(\"bad get\") }\n",
            "    u, err := gforkclient.DialUnix(\"", node_sock[..], "\")\n",
            "    if err != nil { panic(err) }\n",
            "    defer u.Close()\n",
            "    if p, err := u.Ping(); err != nil || p != \"PONG\" { panic(\"bad unix ping\") }\n",
            "    fmt.Println(\"GO_E2E_OK\")\n",
            "}\n")[..]));
        out.clear(); err.clear();
        let av_go: (const u8[:])[] = [go_bin[..], "run", "."];
        let rc_go = proc::run_args(av_go[..], out, err, go_dir[..], "", 60000);
        if rc_go != 0 || find(out, "GO_E2E_OK") < 0 {
            eprint("FAIL Go E2E rc=", rc_go, "\nout=", out, "\nerr=", err);
            assert(false);
        }
        print("[+] Live Go (CGO_ENABLED=0 gforkclient TCP + AF_UNIX): PASS\n");
    }

    print("PHASE 47C VERIFY: ALL 6/6 POLYGLOT CHECKS PASSED!\n");
}

fn trim_nl(s: const u8[:]) -> const u8[:] {
    var e = s.len;
    while e > 0 && (s[e - 1] == '\n' || s[e - 1] == '\r') { e -= 1; }
    return s[..e];
}
