// `53C-GJQ-QUADRATIC-FIX` Verification:
// 1. Exact semantics for `from_entries` (<=16 & >16, dup overwrite, first-seen key order, aliases)
// 2. Exact semantics for `EX_OBJ_CON` (>16 pairs + dup overwrite + nested re-entrant object ctor)
// 3. Exact semantics for `BI_ADD` (`JV_STR`/`JV_ARR`/`JV_OBJ`/`JV_NUM`/`null`/mixed) & `jdoc_add` (`+` >16 keys)
// 4. Exact semantics for `jval_cmp` (`sort`/`unique` on <=16 and >16 key objects, empty obj, key/value tie-break)
// 5. Multi-chunk streaming NDJSON with >128 KiB single JSON line + UTF-8 BOM (`scan_from = max(bom, prev_len)`)
// 6. Real metal scaling gates (`--release` gjq): near-linear growth on `from_entries` (N=4k/8k),
//    `[str] | add` (N=4k/8k), `[obj] | add` (N=2k/4k), and `sort` on 100 K-key objects (K=256/512)
import std, os, fs, proc;

fn check(cond: bool, msg: const u8[:]) {
    if !cond {
        write_stderr(str("FAIL: ", msg, "\n")[..]);
        exit(1);
    }
}

fn trim_nl(s: const u8[:]) -> const u8[:] {
    var e = s.len;
    while e > 0 && (s[e - 1] == '\n' || s[e - 1] == '\r') { e -= 1; }
    return s[..e];
}

fn run_gjq_file(gjq_s: const u8[:], filt: const u8[:], fpath: const u8[:]) -> u8[>..], i64 {
    let t0 = clock_ns();
    let r = proc::run([gjq_s, "-c", filt, fpath], ".", [], 60000);
    let dt_ms = (clock_ns() - t0) / 1000000;
    if r.code != 0 {
        write_stderr(r.err[..]);
        check(false, str("gjq failed for filter: ", filt)[..]);
    }
    return copy(r.out), dt_ms;
}

fn gen_entries_json(out: u8[>..]&, n: i64) {
    out.clear();
    out.push('[');
    for i in 0..n {
        if i > 0 { out.push(','); }
        // Repeat every 1000th key to verify overwrite semantics in the >16 hash dedup path.
        let k = if i == n - 1 { 0 } else { i };
        format(out, "{\"key\":\"k", k, "\",\"value\":", i, "}");
    }
    out.push(']');
}

fn gen_str_arr_json(out: u8[>..]&, n: i64) {
    out.clear();
    out.push('[');
    for i in 0..n {
        if i > 0 { out.push(','); }
        out.append("\"abcd\"");
    }
    out.push(']');
}

fn gen_obj_arr_json(out: u8[>..]&, n: i64) {
    out.clear();
    out.push('[');
    for i in 0..n {
        if i > 0 { out.push(','); }
        format(out, "{\"k", i, "\":", i, ",\"dup\":", i, "}");
    }
    out.push(']');
}

// Generates `m` JSON objects each with `k` keys in reverse key order (maximizing sort work),
// differing in the final sorted key's value so every comparison traverses all `k` keys!
fn gen_sort_objs_json(out: u8[>..]&, m: i64, k: i64) {
    out.clear();
    out.push('[');
    for o in 0..m {
        if o > 0 { out.push(','); }
        out.push('{');
        // Pseudo-shuffled order across objects.
        let val = (o * 73 + 19) % m;
        for j in 0..k {
            if j > 0 { out.push(','); }
            let idx = k - 1 - j;
            let v = if idx == k - 1 { val } else { 1 };
            format(out, "\"k", 1000 + idx, "\":", v);
        }
        out.push('}');
    }
    out.push(']');
}

fn main() {
    var tmp_dir: u8[>..] = [];
    check(fs::make_temp_dir("gfork_gjq_quad", tmp_dir), "make_temp_dir");
    defer { let _ = fs::remove_tree(tmp_dir[..]); }

    var goose_bin: u8[>..] = [];
    if !env("GOOSE_BIN", goose_bin) || goose_bin.len == 0 {
        if TARGET_OS == "windows" { goose_bin.append("build_win/goose.exe"); }
        else { goose_bin.append("/home/dadhi/goose_wsl_mod/goose"); }
    }
    let gjq_bin = fs::join(tmp_dir[..], if TARGET_OS == "windows" { "gjq_t.exe" } else { "gjq_t" });
    let gbin_s: const u8[:] = goose_bin[..];
    let gjq_s: const u8[:] = gjq_bin[..];

    let b = proc::run([gbin_s, "build", "--release", "tools/cli/gjq.goose", "-o", gjq_s], ".", [], 180000);
    if b.code != 0 { write_stderr(b.err[..]); }
    check(b.code == 0, "build gjq --release");

    // 1. Exact semantics: from_entries (<=16 & >16, dup overwrite preserving first-seen key order)
    let f1 = fs::join(tmp_dir[..], "t1.json");
    let f1_s: const u8[:] = f1[..];
    check(write_file(f1_s, "[{\"key\":\"b\",\"value\":1},{\"Name\":\"a\",\"Value\":2},{\"Key\":\"b\",\"value\":9}]"), "w1");
    let o1, _ = run_gjq_file(gjq_s, "from_entries", f1_s);
    check(trim_nl(o1[..]) == "{\"b\":9,\"a\":2}", "from_entries <=16 dup overwrite & order");

    var big_fe: u8[>..] = [];
    gen_entries_json(big_fe, 25); // >16 pairs; last entry overwrites k0 with 24, preserving k0 at index 0
    check(write_file(f1_s, big_fe[..]), "w1_big");
    let o1b, _ = run_gjq_file(gjq_s, "from_entries | [.k0, .k1, .k23, (keys | length), keys_unsorted[0]]", f1_s);
    check(trim_nl(o1b[..]) == "[24,1,23,24,\"k0\"]", "from_entries >16 hash dedup, overwrite & first-seen order");

    // 2. Exact semantics: EX_OBJ_CON (>16 pairs, dup overwrite, first-seen order, nested re-entrancy)
    check(write_file(f1_s, "null"), "w2");
    let ctor_f = "{a:1,b:2,c:3,d:4,e:5,f:6,g:7,h:8,i:9,j:10,k:11,l:12,m:13,n:14,o:15,p:16,q:17,r:{x:1,x:2},a:99}";
    let o2, _ = run_gjq_file(gjq_s, str(ctor_f, " | [.a, .q, .r.x, (keys | length), keys_unsorted[0]]")[..], f1_s);
    check(trim_nl(o2[..]) == "[99,17,2,18,\"a\"]", "EX_OBJ_CON >16 dedup, first-seen order & nested re-entrancy");

    // 3. Exact semantics: BI_ADD (str/arr/obj/num/null/empty/bool/mixed) & jdoc_add (+ on >16-key objs)
    check(write_file(f1_s, "[null,\"ab\",null,\"cd\",\"ef\"]"), "w3s");
    let o3s, _ = run_gjq_file(gjq_s, "add", f1_s);
    check(trim_nl(o3s[..]) == "\"abcdef\"", "BI_ADD JV_STR with nulls");

    check(write_file(f1_s, "[[1,2],null,[3],[4,5]]"), "w3a");
    let o3a, _ = run_gjq_file(gjq_s, "add", f1_s);
    check(trim_nl(o3a[..]) == "[1,2,3,4,5]", "BI_ADD JV_ARR with nulls");

    check(write_file(f1_s, "[{\"b\":1,\"a\":2},null,{\"a\":7,\"c\":3}]"), "w3o");
    let o3o, _ = run_gjq_file(gjq_s, "add", f1_s);
    check(trim_nl(o3o[..]) == "{\"b\":1,\"a\":7,\"c\":3}", "BI_ADD JV_OBJ order & overwrite");

    check(write_file(f1_s, "[\"a\",1,\"b\"]"), "w3m");
    let o3m, _ = run_gjq_file(gjq_s, "add", f1_s);
    check(trim_nl(o3m[..]) == "\"b\"", "BI_ADD mixed fallback matches left-fold");

    check(write_file(f1_s, "[null,null]"), "w3n");
    let o3n, _ = run_gjq_file(gjq_s, "add", f1_s);
    check(trim_nl(o3n[..]) == "null", "BI_ADD all nulls");

    check(write_file(f1_s, "[[], [null,1,2,null], [true,true], [1,{\"a\":1}]]"), "w3e");
    let o3e, _ = run_gjq_file(gjq_s, "map(add)", f1_s);
    check(trim_nl(o3e[..]) == "[null,3,null,null]", "BI_ADD empty/num/bool/mixed-obj edge cases");

    var oadd_in: u8[>..] = [];
    oadd_in.append("[{");
    for i in 0..20 { if i > 0 { oadd_in.push(','); } format(oadd_in, "\"a", i, "\":", i); }
    oadd_in.append("},{");
    for i in 0..20 { if i > 0 { oadd_in.push(','); } format(oadd_in, "\"b", i, "\":", i); }
    oadd_in.append(",\"a0\":777}]");
    check(write_file(f1_s, oadd_in[..]), "w3p");
    let o3p, _ = run_gjq_file(gjq_s, "(.[0] + .[1]) | [.a0, .a19, .b19, (keys | length), keys_unsorted[0]]", f1_s);
    check(trim_nl(o3p[..]) == "[777,19,19,40,\"a0\"]", "jdoc_add + on >16-key objs & first-seen order");
    let o3p_add, _ = run_gjq_file(gjq_s, "[.[0], null, .[1]] | add | [.a0, (keys | length), keys_unsorted[0]]", f1_s);
    check(trim_nl(o3p_add[..]) == "[777,40,\"a0\"]", "BI_ADD >16-key JV_OBJ with null & first-seen order");

    // 4. Exact semantics: jval_cmp on <=16 and >16 key objects (sort + unique + empty obj +
    //    nested >16-key-inside->16-key work stack + prefix-key length tie-break!)
    var cmp_in: u8[>..] = [];
    cmp_in.append("[{},");
    // Obj A: 18 keys, k17=2; Obj B: 18 keys, k17=1; Obj C: dup of B; Obj D: 18 keys with key "a0" (sorts first!)
    cmp_in.push('{');
    for j in 0..18 { if j > 0 { cmp_in.push(','); } let k = 17 - j; format(cmp_in, "\"k", 10 + k, "\":", if k == 17 { 2 } else { 0 }); }
    cmp_in.append("},{");
    for j in 0..18 { if j > 0 { cmp_in.push(','); } format(cmp_in, "\"k", 10 + j, "\":", if j == 17 { 1 } else { 0 }); }
    cmp_in.append("},{");
    for j in 0..18 { if j > 0 { cmp_in.push(','); } let k = 17 - j; format(cmp_in, "\"k", 10 + k, "\":", if k == 17 { 1 } else { 0 }); }
    cmp_in.append("},{");
    cmp_in.append("\"a0\":99");
    for j in 1..18 { format(cmp_in, ",\"k", 10 + j, "\":0"); }
    cmp_in.append("}]");
    check(write_file(f1_s, cmp_in[..]), "w4");
    let o4, _ = run_gjq_file(gjq_s, "unique | map(.a0 // .k27 // -1)", f1_s);
    check(trim_nl(o4[..]) == "[-1,99,1,2]", "jval_cmp >16 keys sort+unique+empty obj exact");

    // 4b. Prefix-key length tie-break: 3-key (<=16) prefix < 17-key prefix < 18-key superset
    //     (even though shorter prefix has larger values: jq compares sorted key arrays first!).
    var pfx_in: u8[>..] = [];
    pfx_in.append("[{");
    for j in 0..18 { if j > 0 { pfx_in.push(','); } let k = 17 - j; format(pfx_in, "\"k", 10 + k, "\":1"); }
    pfx_in.append("},{");
    for j in 0..17 { if j > 0 { pfx_in.push(','); } let k = 16 - j; format(pfx_in, "\"k", 10 + k, "\":99"); }
    pfx_in.append("},{");
    for j in 0..3 { if j > 0 { pfx_in.push(','); } format(pfx_in, "\"k", 10 + j, "\":999"); }
    pfx_in.append("}]");
    check(write_file(f1_s, pfx_in[..]), "w4b");
    let o4b, _ = run_gjq_file(gjq_s, "sort | map(keys | length)", f1_s);
    check(trim_nl(o4b[..]) == "[3,17,18]", "jval_cmp prefix-key length tie-break (<=16 vs >16 & 17 vs 18)");

    // 4c. Nested >16-key objects inside >16-key objects (verifies recursive `work.resize(ma, 0)` stack!).
    var nest_in: u8[>..] = [];
    nest_in.push('[');
    for o in 0..3 {
        if o > 0 { nest_in.push(','); }
        let tag = 2 - o; // outer objects in reverse order 2, 1, 0
        nest_in.push('{');
        for j in 0..18 {
            if j > 0 { nest_in.push(','); }
            let k = 17 - j;
            if k == 10 {
                // Inner 18-key object equal across all outer objs (must NOT corrupt outer `work[ma..mb]`!)
                nest_in.append("\"k20\":{");
                for ij in 0..18 { if ij > 0 { nest_in.push(','); } format(nest_in, "\"n", 10 + (17 - ij), "\":", ij); }
                nest_in.push('}');
            } else if k == 17 {
                // Inner 18-key object differing on final key `n27`!
                nest_in.append("\"k27\":{");
                for ij in 0..18 { if ij > 0 { nest_in.push(','); } format(nest_in, "\"n", 10 + (17 - ij), "\":", if 17 - ij == 17 { tag } else { 0 }); }
                nest_in.push('}');
            } else {
                format(nest_in, "\"k", 10 + k, "\":0");
            }
        }
        nest_in.push('}');
    }
    nest_in.push(']');
    check(write_file(f1_s, nest_in[..]), "w4c");
    let o4c, _ = run_gjq_file(gjq_s, "sort | map(.k27.n27)", f1_s);
    check(trim_nl(o4c[..]) == "[0,1,2]", "jval_cmp nested >16-key recursive work stack exact");

    // 5a. Streaming NDJSON (`stream_ndjson_with` on <512 KiB file with FastPlan `FP_TAPE_GENERAL`):
    //     UTF-8 BOM + flushed >4 KiB prefix lines + carryover >128 KiB line + no-trailing-NL EOF!
    let f_nd = fs::join(tmp_dir[..], "long_ndjson.ndjson");
    let f_nd_s: const u8[:] = f_nd[..];
    var nd: u8[>..] = [];
    nd.push(0xEF); nd.push(0xBB); nd.push(0xBF);
    for li in 0..250 {
        format(nd, "{\"id\":", li, ",\"tag\":\"line_payload_pad_", li, "\"}\n");
    }
    nd.append("{\"id\":250,\"tag\":\"");
    for _ in 0..58000 { nd.push('a'); }
    nd.append("\"}\n{\"id\":251,\"tag\":\"");
    for _ in 0..150000 { nd.push('x'); }
    nd.append("\"}\n{\"id\":252,\"tag\":\"no_nl\"}");
    check(write_file(f_nd_s, nd[..]), "w5a");
    let o5, _ = run_gjq_file(gjq_s, "select(.id >= 0) | {id:.id,len:(.tag|length)}", f_nd_s);
    check(find_bytes(o5[..], "{\"id\":0,\"len\":18}\n") == 0 &&
          find_bytes(o5[..], "{\"id\":250,\"len\":58000}\n") >= 0 &&
          find_bytes(o5[..], "{\"id\":251,\"len\":150000}\n") >= 0 &&
          find_bytes(o5[..], "{\"id\":252,\"len\":5}\n") >= 0,
          "streaming NDJSON BOM + flushed prefix + carryover >128KiB + no-trailing-NL");

    // 5b. Multi-chunk `first_chunk == true` accumulation (`lnl < 0 { continue; }`, `FP_PATH` `.id`)
    nd.clear();
    nd.push(0xEF); nd.push(0xBB); nd.push(0xBF);
    nd.append("{\"id\":1,\"pad\":\"");
    for _ in 0..150000 { nd.push('z'); }
    nd.append("\"}\n{\"id\":2,\"pad\":\"ok\"}\n");
    check(write_file(f_nd_s, nd[..]), "w5b");
    let o5b, _ = run_gjq_file(gjq_s, ".id", f_nd_s);
    check(trim_nl(o5b[..]) == "1\n2", "streaming NDJSON first_chunk multi-chunk >128KiB line");

    // 5c. Non-masked `cut = scan_from + lnl + 1` check: Chunk 1 flushes >4 KiB + carryover crosses 64 KiB;
    //     Chunk 2 flushes >=65536 B containing marker before EOF hits `{broken` (exit 5).
    //     Any bad `cut` trips `ok_f=false` -> discards Chunk 2 before `process_general` exits 5!
    nd.clear();
    nd.push(0xEF); nd.push(0xBB); nd.push(0xBF);
    nd.append("{\"tag\":\"");
    for _ in 0..5000 { nd.push('p'); }
    nd.append("\"}\n{\"tag\":\"CARRY_START_");
    for _ in 0..64000 { nd.push('c'); }
    nd.append("\"}\n{\"tag\":\"CHUNK2_FLUSH_MARKER_");
    for _ in 0..70000 { nd.push('m'); }
    nd.append("\"}\n{broken");
    check(write_file(f_nd_s, nd[..]), "w5c");
    let r5c = proc::run([gjq_s, "-c", ".tag", f_nd_s], ".", [], 30000);
    check(r5c.code == 5 && find_bytes(r5c.out[..], "CHUNK2_FLUSH_MARKER_") >= 0,
          "streaming NDJSON carryover cut flushes Chunk 2 cleanly before EOF error");

    // 6. Scaling gates: near-linear growth (kills any O(n^2) regression!)
    let f_s1 = fs::join(tmp_dir[..], "scale1.json");
    let f_s2 = fs::join(tmp_dir[..], "scale2.json");
    let s1_s: const u8[:] = f_s1[..];
    let s2_s: const u8[:] = f_s2[..];

    var buf: u8[>..] = [];
    // 6a. from_entries N=4000 vs N=8000
    gen_entries_json(buf, 4000); check(write_file(s1_s, buf[..]), "fe4k");
    gen_entries_json(buf, 8000); check(write_file(s2_s, buf[..]), "fe8k");
    let r_fe4, t_fe4 = run_gjq_file(gjq_s, "from_entries | .k0", s1_s);
    let r_fe8, t_fe8 = run_gjq_file(gjq_s, "from_entries | .k0", s2_s);
    check(trim_nl(r_fe4[..]) == "3999" && trim_nl(r_fe8[..]) == "7999", "from_entries 4k/8k values");
    check(t_fe8 < 500 && t_fe8 <= t_fe4 * 3 + 40, "from_entries near-linear scaling");

    // 6b. [str] | add N=4000 vs N=8000
    gen_str_arr_json(buf, 4000); check(write_file(s1_s, buf[..]), "sa4k");
    gen_str_arr_json(buf, 8000); check(write_file(s2_s, buf[..]), "sa8k");
    let r_sa4, t_sa4 = run_gjq_file(gjq_s, "add | length", s1_s);
    let r_sa8, t_sa8 = run_gjq_file(gjq_s, "add | length", s2_s);
    check(trim_nl(r_sa4[..]) == "16000" && trim_nl(r_sa8[..]) == "32000", "str add 4k/8k values");
    check(t_sa8 < 500 && t_sa8 <= t_sa4 * 3 + 40, "str add near-linear scaling");

    // 6c. [obj] | add N=2000 vs N=4000
    gen_obj_arr_json(buf, 2000); check(write_file(s1_s, buf[..]), "oa2k");
    gen_obj_arr_json(buf, 4000); check(write_file(s2_s, buf[..]), "oa4k");
    let r_oa2, t_oa2 = run_gjq_file(gjq_s, "add | .dup", s1_s);
    let r_oa4, t_oa4 = run_gjq_file(gjq_s, "add | .dup", s2_s);
    check(trim_nl(r_oa2[..]) == "1999" && trim_nl(r_oa4[..]) == "3999", "obj add 2k/4k values");
    check(t_oa4 < 500 && t_oa4 <= t_oa2 * 3 + 40, "obj add near-linear scaling");

    // 6d. sort on 100 K-key objects (K=256 vs K=512; previously 748ms -> 3297ms O(K^2) cliff!)
    gen_sort_objs_json(buf, 100, 256); check(write_file(s1_s, buf[..]), "so256");
    gen_sort_objs_json(buf, 100, 512); check(write_file(s2_s, buf[..]), "so512");
    let r_so256, t_so256 = run_gjq_file(gjq_s, "sort | [.[0].k1255, .[99].k1255]", s1_s);
    let r_so512, t_so512 = run_gjq_file(gjq_s, "sort | [.[0].k1511, .[99].k1511]", s2_s);
    check(trim_nl(r_so256[..]) == "[0,99]" && trim_nl(r_so512[..]) == "[0,99]", "sort 100 objs 256/512 exact");
    check(t_so512 < 800 && t_so512 <= t_so256 * 3 + 60, "sort 100 K-key objs breaks O(K^2) cliff");

    var msg: u8[>..] = [];
    format(msg, "PHASE53C_GJQ_QUADRATIC_VERIFY: 6/6 PASS (fe=", t_fe4, "/", t_fe8,
           "ms str_add=", t_sa4, "/", t_sa8, "ms obj_add=", t_oa2, "/", t_oa4,
           "ms sort100=", t_so256, "/", t_so512, "ms)\n");
    write_stdout(msg[..]);
}
