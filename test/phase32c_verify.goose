// Phase 32C Verification Suite: Pure-Goose `gjq`, `gawk`, and `goose do cli-tools`.
// Builds `gjq` and `gawk` with `--profile checked` (full bounds/overflow/contracts live)
// and verifies zero-DOM streaming fast path + general jq evaluator + flags/exit-codes for `gjq`,
// lazy field splitting / superinstructions / associative arrays / regex / builtins for `gawk`,
// and `goose do cli-tools` installing all 5 native binaries into an isolated `GOOSE_HOME/bin/`.
import std, os, fs, proc, test;

fn build_tool(exe_s: const u8[:], src: const u8[:], out_bin: const u8[:], env_s: const u8[:]) -> bool {
    let r = proc::run([exe_s, "build", "--profile", "checked", src, "-o", out_bin], "", env_s);
    if r.code != 0 {
        print("BUILD FAIL ", src, ": ", r.err[..]);
        return false;
    }
    return true;
}

fn run_stdin(av: (const u8[:])[:], input: const u8[:]) -> proc::Out {
    var argv: u8[>..] = [];
    for a in av {
        argv.append(a);
        argv.push(0);
    }
    return proc::run(proc::Cmd {
        argv: argv[..], cwd_dir: [], env_buf: [], stdin_buf: input, has_stdin: true,
    });
}

fn main() {
    var t = test::begin(20261216);

    var exe: u8[>..] = [];
    let av = args();
    if av.len > 1 { exe.append(av[1]); }
    else if !env("GOOSE_EXE", exe) || exe.len == 0 {
        exe.clear();
        if !env("GOOSE_BIN", exe) || exe.len == 0 { exe.clear(); exe.append("build/goose"); }
    }
    let exe_s: const u8[:] = exe[..];
    let ext:   const u8[:] = if TARGET_OS == "windows" { ".exe" } else { "" };

    let root = str(".work/p32c_verify_tmp");
    let _ = make_dir(".work");
    let _ = fs::remove_tree(root[..]);
    let _ = make_dir(root[..]);

    var gh_val: u8[>..] = [];
    let gh_ok = env("GOOSE_HOME", gh_val) && gh_val.len > 0;
    let env_s = if gh_ok {
        str("GOOSE_HOME=", gh_val[..])
    } else {
        str("GOOSE_HOME=", root[..], "/gh")
    };
    if !gh_ok { let _ = make_dir(str(root[..], "/gh")[..]); }

    let gjq_bin = str(root[..], "/gjq", ext);
    let gawk_bin = str(root[..], "/gawk", ext);

    // ---- Test 1: Build gjq and gawk with `--profile checked` ----
    let gjq_s:  const u8[:] = gjq_bin[..];
    let gawk_s: const u8[:] = gawk_bin[..];
    let b1 = build_tool(exe_s, "tools/cli/gjq.goose", gjq_s, env_s[..]);
    let b2 = build_tool(exe_s, "tools/cli/gawk.goose", gawk_s, env_s[..]);
    test::check(t, "1_build_gjq_gawk_checked", b1 && b2);
    if !b1 || !b2 {
        let _ = fs::remove_tree(root[..]);
        exit(test::finish(t, "phase32c_verify"));
    }

    // ---- Test 2: gjq zero-DOM fast path + general evaluator + flags + exit codes ----
    let ndjson_path = str(root[..], "/events.ndjson");
    let ndjson_s: const u8[:] = ndjson_path[..];
    let ndjson_body = str(
        "{\"id\":1,\"name\":\"alpha\",\"score\":85,\"active\":true,\"meta\":{\"tag\":\"hi\\nthere\"}}\n",
        "{\"id\":2,\"name\":\"beta\",\"score\":40,\"active\":false,\"meta\":{\"tag\":\"low\"}}\n",
        "{\"id\":3,\"name\":\"gamma\",\"score\":92,\"active\":true,\"meta\":{\"tag\":\"top\"}}\n",
        "{\"id\":4,\"name\":\"delta\",\"score\":50,\"active\":true,\"meta\":{\"tag\":\"mid\"}}\n",
    );
    let _ = write_file(ndjson_s, ndjson_body[..]);

    // 2a. Zero-DOM fast path: `.name` with `-r`
    let jq_r1 = proc::run([gjq_s, "-r", ".name", ndjson_s]);
    // 2b. Zero-DOM fast path: nested `.meta.tag` with `-r` (unescaping `\n`)
    let jq_r2 = proc::run([gjq_s, "-r", ".meta.tag", ndjson_s]);
    // 2c. Zero-DOM fast path: `select(.score > 50) | .name` with `-r`
    let jq_r3 = proc::run([gjq_s, "-r", "select(.score > 50) | .name", ndjson_s]);
    // 2d. Zero-DOM fast path: `select(.active)` with `-c`
    let jq_r4 = proc::run([gjq_s, "-c", "select(.active)", ndjson_s]);
    // 2e. Zero-DOM fast path: object projection `{id: .id, n: .name}` with `-c`
    let jq_r5 = proc::run([gjq_s, "-c", "select(.score >= 85) | {id: .id, n: .name}", ndjson_s]);
    // 2f. General evaluator: `-s` slurp + `map` + `add`, `sort`, `unique`, `reverse`, `min`, `max`
    let jq_r6 = proc::run([gjq_s, "-s", "map(.score) | add", ndjson_s]);
    let jq_r7 = run_stdin([gjq_s, "-c", "sort | unique | reverse"], "[3,1,2,1,3]\n");
    // 2g. `to_entries`, `from_entries`, `-S` sorted keys, `keys`, `length`, `type`, `has`, `//`, `if..then..else..end`
    let jq_r8 = run_stdin([gjq_s, "-c", "-S", "."], "{\"z\":1,\"a\":2,\"m\":3}\n");
    let jq_r9 = run_stdin([gjq_s, "-c", "to_entries | from_entries"], "{\"k\":10,\"v\":20}\n");
    let jq_r10 = run_stdin([gjq_s, "-c", "(.missing // 99), (if .x > 5 then \"big\" else \"small\" end), has(\"x\")"], "{\"x\":7}\n");
    // 2h. `-n`, `--arg`, `--argjson`, `-R`, `-e` exit status, `-f` filter file, BOM-prefixed stdin
    let jq_r11 = proc::run([gjq_s, "-n", "-c", "--arg", "who", "gfork", "--argjson", "n", "42", "{who: $who, n: ($n + 1)}"]);
    let jq_r12 = run_stdin([gjq_s, "-R", "-c", "ascii_upcase"], "hello\nworld\n");
    let jq_r13 = run_stdin([gjq_s, "-e", ".ok"], "{\"ok\":false}\n");
    let jq_r14 = run_stdin([gjq_s, "-e", "empty"], "{}\n");
    let filt_path = str(root[..], "/f.jq");
    let filt_s: const u8[:] = filt_path[..];
    let _ = write_file(filt_s, "select(.id == 3) | .score");
    let jq_r15 = proc::run([gjq_s, "-f", filt_s, ndjson_s]);
    let jq_bad_json = run_stdin([gjq_s, "."], "{broken");
    let jq_bad_filt = run_stdin([gjq_s, ".[[[["], "{}");
    var bom_in: u8[>..] = [0xEF, 0xBB, 0xBF];
    bom_in.append("{\"v\":123}\n");
    let jq_bom = run_stdin([gjq_s, "-r", ".v"], bom_in[..]);

    // 2i. Round-1 P0/P1 regressions: duplicate keys (last-key-wins), multi-object line,
    // malformed fast-path primitives/brackets, unordered object equality, elif, multi-file -s,
    // --argjson trailing garbage rejection, and >512 KiB chunked fallback (zero duplicate output!).
    let jq_dup = run_stdin([gjq_s, "-c", ".a"], "{\"a\":1,\"a\":2}\n");
    let jq_dup_obj = run_stdin([gjq_s, "-c", "{a: 1, a: 2}"], "{}\n");
    let jq_multi_line = run_stdin([gjq_s, "-c", ".a"], "{\"a\":1} {\"a\":2}\n");
    let jq_bad_prim = run_stdin([gjq_s, "-c", "select(.a == null)"], "{\"a\":nope}\n");
    let jq_bad_brk = run_stdin([gjq_s, "-c", ".a"], "{\"a\":[1]}\n{\"a\":[1}\n");
    let jq_bad_lz = run_stdin([gjq_s, "-c", "."], "{\"a\":01}\n");
    let jq_unord = run_stdin([gjq_s, "-c", ". == {\"b\":2,\"a\":1}"], "{\"a\":1,\"b\":2}\n");
    let jq_elif = run_stdin([gjq_s, "-c", "if . == 1 then \"one\" elif . == 2 then \"two\" else \"other\" end"], "1\n2\n3\n");
    let jq_argj_bad = proc::run([gjq_s, "-n", "--argjson", "x", "42 junk", "$x"]);
    let mf1 = str(root[..], "/sl1.json");
    let mf2 = str(root[..], "/sl2.json");
    let mf1_s: const u8[:] = mf1[..];
    let mf2_s: const u8[:] = mf2[..];
    let _ = write_file(mf1_s, "1\n2\n");
    let _ = write_file(mf2_s, "3\n");
    let jq_mslurp = proc::run([gjq_s, "-s", "-c", ".", mf1_s, mf2_s]);
    // >512 KiB chunked file where chunk 1 succeeds (< 64 KiB output) and chunk 2 has pretty multiline JSON!
    let big_f = str(root[..], "/chunk_fb.ndjson");
    let big_s: const u8[:] = big_f[..];
    var big_b: u8[>..] = [];
    for k in 0..7000 {
        format(big_b, "{\"id\":", k, ",\"pad\":\"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\"}\n");
    }
    big_b.append("{\n  \"id\": 9999\n}\n");
    let _ = write_file(big_s, big_b[..]);
    let jq_chunk = proc::run([gjq_s, "-c", "select(.id == 0) | .id", big_s]);
    // 2l. Round-2 regressions: FP_OBJ identity `{whole: .}` compaction, duplicate out keys `{a:.x,a:.y}`,
    // nested malformed JSON in fast_skip_value, object key-first ordering `{a:1,b:2} < {c:1}`, container mismatch.
    let jq_id_obj = run_stdin([gjq_s, "-c", "{whole: .}"], "{ \"x\": 1 }\n");
    let jq_dup_out = run_stdin([gjq_s, "-c", "{a: .x, a: .y}"], "{\"x\":1,\"y\":2}\n");
    let jq_bad_nest = run_stdin([gjq_s, "-r", ".b"], "{\"a\":[INVALID],\"b\":2}\n");
    let jq_obj_ord = run_stdin([gjq_s, "-c", "{a:1,b:2} < {c:1}"], "null\n");
    let jq_arr_mis = run_stdin([gjq_s, "-c", ".a"], "[1, 2]\n");
    // 2m. Round-3 regressions: `has(-0.5)` false, fast-path raw-emitted nested duplicate-key dedup.
    let jq_has_neg = run_stdin([gjq_s, "-c", "has(-0.5)"], "[10, 20]\n");
    let jq_dup_sel = run_stdin([gjq_s, "-c", "select(.a == 2)"], "{\"a\":1,\"a\":2}\n");
    let jq_dup_sub = run_stdin([gjq_s, "-c", ".a"], "{\"a\":{\"x\":1,\"x\":2}}\n");

    let jq_ok = jq_r1.code == 0 && jq_r1.out[..] == "alpha\nbeta\ngamma\ndelta\n"
        && jq_r2.code == 0 && jq_r2.out[..] == "hi\nthere\nlow\ntop\nmid\n"
        && jq_r3.code == 0 && jq_r3.out[..] == "alpha\ngamma\n"
        && jq_r4.code == 0 && find_bytes(jq_r4.out[..], "\"beta\"") < 0 && find_bytes(jq_r4.out[..], "\"gamma\"") >= 0
        && jq_r5.code == 0 && jq_r5.out[..] == "{\"id\":1,\"n\":\"alpha\"}\n{\"id\":3,\"n\":\"gamma\"}\n"
        && jq_r6.code == 0 && jq_r6.out[..] == "267\n"
        && jq_r7.code == 0 && jq_r7.out[..] == "[3,2,1]\n"
        && jq_r8.code == 0 && jq_r8.out[..] == "{\"a\":2,\"m\":3,\"z\":1}\n"
        && jq_r9.code == 0 && jq_r9.out[..] == "{\"k\":10,\"v\":20}\n"
        && jq_r10.code == 0 && jq_r10.out[..] == "99\n\"big\"\ntrue\n"
        && jq_r11.code == 0 && jq_r11.out[..] == "{\"who\":\"gfork\",\"n\":43}\n"
        && jq_r12.code == 0 && jq_r12.out[..] == "\"HELLO\"\n\"WORLD\"\n"
        && jq_r13.code == 1
        && jq_r14.code == 4
        && jq_r15.code == 0 && jq_r15.out[..] == "92\n"
        && jq_bad_json.code == 5
        && jq_bad_filt.code == 3
        && jq_bom.code == 0 && jq_bom.out[..] == "123\n"
        && jq_dup.code == 0 && jq_dup.out[..] == "2\n"
        && jq_dup_obj.code == 0 && jq_dup_obj.out[..] == "{\"a\":2}\n"
        && jq_multi_line.code == 0 && jq_multi_line.out[..] == "1\n2\n"
        && jq_bad_prim.code == 5
        && jq_bad_brk.code == 5
        && jq_bad_lz.code == 5
        && jq_unord.code == 0 && jq_unord.out[..] == "true\n"
        && jq_elif.code == 0 && jq_elif.out[..] == "\"one\"\n\"two\"\n\"other\"\n"
        && jq_argj_bad.code == 2
        && jq_mslurp.code == 0 && jq_mslurp.out[..] == "[1,2,3]\n"
        && jq_chunk.code == 0 && jq_chunk.out[..] == "0\n"
        && jq_id_obj.code == 0 && jq_id_obj.out[..] == "{\"whole\":{\"x\":1}}\n"
        && jq_dup_out.code == 0 && jq_dup_out.out[..] == "{\"a\":2}\n"
        && jq_bad_nest.code == 5
        && jq_obj_ord.code == 0 && jq_obj_ord.out[..] == "true\n"
        && jq_arr_mis.code == 0 && jq_arr_mis.out[..] == "null\n"
        && jq_has_neg.code == 0 && jq_has_neg.out[..] == "false\n"
        && jq_dup_sel.code == 0 && jq_dup_sel.out[..] == "{\"a\":2}\n"
        && jq_dup_sub.code == 0 && jq_dup_sub.out[..] == "{\"x\":2}\n";
    if !jq_ok {
        print("gjq debug r1=", jq_r1.out[..], " dup=", jq_dup.out[..], " multi=", jq_multi_line.out[..],
              " badp=", jq_bad_prim.code, " badb=", jq_bad_brk.code, " badlz=", jq_bad_lz.code,
              " unord=", jq_unord.out[..], " elif=", jq_elif.out[..], " msl=", jq_mslurp.out[..],
              " chunk=", jq_chunk.out[..], " idobj=", jq_id_obj.out[..], " dupo=", jq_dup_out.out[..],
              " badn=", jq_bad_nest.code, " oord=", jq_obj_ord.out[..], " arrm=", jq_arr_mis.out[..],
              " hneg=", jq_has_neg.out[..], " dsel=", jq_dup_sel.out[..], " dsub=", jq_dup_sub.out[..]);
    }
    test::check(t, "2_gjq_fast_general_flags_exits", jq_ok);

    // ---- Test 3: gawk fields, superinstructions, associative arrays, regex, printf, builtins ----
    let csv_path = str(root[..], "/sales.csv");
    let csv_s: const u8[:] = csv_path[..];
    let _ = write_file(csv_s, "dept,qty,price\neng,3,100\nsales,5,40\neng,2,150\nops,4,50\nsales,1,60\n");

    // 3a. CSV field sum via OP_VAR_ADD_FC superinstruction + NR > 1 + BEGIN/END + -v
    let aw_r1 = proc::run([gawk_s, "-F", ",", "-v", "base=10", "NR > 1 { s += $3; q += $2 } END { print base + s, q }", csv_s]);
    // 3b. Associative array aggregation + `in` + `delete` + `for (k in arr)`
    let aw_r2 = proc::run([gawk_s, "-F", ",", "NR > 1 { tot[$1] += $2 * $3 } END { delete tot[\"ops\"]; print (\"eng\" in tot), (\"ops\" in tot), tot[\"eng\"], tot[\"sales\"] }", csv_s]);
    // 3c. Regex pattern `/^eng/` + `~` / `!~` + `$NF` + default whitespace FS
    let aw_r3 = proc::run([gawk_s, "-F", ",", "/^eng/ { print $1 \":\" $NF }", csv_s]);
    let aw_r4 = run_stdin([gawk_s, "$2 ~ /^[0-9]+$/ { print $1, $2 * 2 }"], "a 10\nb foo\nc 25\n");
    // 3d. Control flow (`if`/`else`, `while`, `for`, `next`, `exit`) + `printf`/`sprintf` + string/math builtins
    let aw_r5 = proc::run([gawk_s, "BEGIN { s = 0; for (i = 1; i <= 5; i++) s += i; printf \"%s=%03d %.2f\\n\", toupper(substr(\"hello\", 2, 3)), s, sqrt(9); exit 0 }"]);
    // 3e. `split`, `sub`, `gsub`, `index`, `length`, `tolower`, `match`, `-f` program file
    let awk_prog_path = str(root[..], "/p.awk");
    let awk_prog_s: const u8[:] = awk_prog_path[..];
    let _ = write_file(awk_prog_s, "BEGIN { n = split(\"a:b:c\", p, \":\"); s = \"foo bar foo\"; c = gsub(\"foo\", \"baz\", s); print n, p[2], c, s, index(s, \"bar\"), match(s, \"z$\") }");
    let aw_r6 = proc::run([gawk_s, "-f", awk_prog_s]);
    // 3f. Multi-file NR vs FNR + regex FS
    let f1 = str(root[..], "/f1.txt");
    let f2 = str(root[..], "/f2.txt");
    let f1_s: const u8[:] = f1[..];
    let f2_s: const u8[:] = f2[..];
    let _ = write_file(f1_s, "a::b\nc::d\n");
    let _ = write_file(f2_s, "e::f\n");
    let aw_r7 = proc::run([gawk_s, "-F", "::", "{ print NR, FNR, $1, $2 }", f1_s, f2_s]);
    // 3g. Invalid program -> exit 2
    let aw_bad = proc::run([gawk_s, "{ unclosed"]);

    // 3h. Round-1 P0/P1 regressions: >64 delete cycles (no tombstone hang), END { print $0, NF },
    // $0 mutation + rule inline prefilter, strnum "0" truthiness, sub on $2 with `&`, multi-char split,
    // ^ precedence/right-assoc/negative exp, printf negative zero-pad & large float, length(arr), RSTART/RLENGTH.
    let aw_tomb = proc::run([gawk_s, "BEGIN { for (i=1; i<=120; i++) { a[i]=i; delete a[i] } a[\"ok\"]=7; print length(a), a[\"ok\"] }"]);
    let aw_end = run_stdin([gawk_s, "END { print $0, NF }"], "first line\nsecond last ok\n");
    let aw_mut_pf = run_stdin([gawk_s, "{ $0 = \"eng,99\" } /^eng,/ { print $0 }"], "sales,1\n");
    let aw_zero_tr = run_stdin([gawk_s, "{ print ($1 ? 1 : 0) }"], "0\n");
    let aw_sub2 = run_stdin([gawk_s, "{ sub(/[a-z]+/, \"[&]\", $2); print $0 }"], "10 foo 20\n");
    let aw_split2 = proc::run([gawk_s, "BEGIN { n = split(\"a::b::c\", p, /::/); print n, p[1], p[3] }"]);
    let aw_pow = proc::run([gawk_s, "BEGIN { print 2 * 3 ^ 2, 2 ^ 3 ^ 2, 2 ^ -1 }"]);
    let aw_pf = proc::run([gawk_s, "BEGIN { printf \"%05d %.2e %.20f\\n\", -3, 1234.5, 1.5 }"]);
    let aw_match = proc::run([gawk_s, "BEGIN { p = match(\"hello 1234 world\", /[0-9]+/); print p, RSTART, RLENGTH }"]);
    let aw_brk_bad = proc::run([gawk_s, "BEGIN { break }"]);
    // 3i. Round-2 regressions: aliased `rt.strs` (no tail-truncate corruption), `for (k in a) { break }`,
    // `/[^^]/` char class, `printf "%c", 65/1`, `-v NR=10`, `{ ++NF; print NF }`, huge float `int()`.
    let aw_alias = proc::run([gawk_s, "BEGIN { a = \"hello_world\"; b = a; a = \"x\"; print a, b }"]);
    let aw_forin_brk = proc::run([gawk_s, "BEGIN { a[\"x\"]=1; a[\"y\"]=2; b[\"z\"]=3; for (k in a) { for (j in b) { break } } print \"ok\" }"]);
    let aw_caret = run_stdin([gawk_s, "/[^^]/ { print $0 }"], "^\na\n");
    let aw_pctc = proc::run([gawk_s, "BEGIN { printf \"%c\\n\", 65/1 }"]);
    let aw_vnr = run_stdin([gawk_s, "-v", "NR=10", "{ print NR }"], "x\n");
    let aw_ppnf = run_stdin([gawk_s, "{ ++NF; print NF }"], "a b c\n");
    let aw_bigint = proc::run([gawk_s, "BEGIN { x = 1e20; print int(x) > 0 }"]);
    // 3j. Round-3 regressions: `sub` on negative dynamic `$x` (no var corruption/OOB), direct `NF = 2`
    // truncation + `NF = 5`, numeric `OFS = 0` / `FS = 0` in `split`, `-v NR=-1` with `END { print $0 }`.
    let aw_sub_neg = run_stdin([gawk_s, "{ x = -1; n = sub(/.*/, \"Z\", $x); y = -1000; sub(/.*/, \"Z\", $y); print n, NR, $0 }"], "hi\n");
    let aw_set_nf = run_stdin([gawk_s, "{ NF = 2; print NF, $0 }"], "a b c\n");
    let aw_set_nf5 = run_stdin([gawk_s, "{ NF = 5; $2 = \"x y\"; print NF, $2 }"], "a b c\n");
    let aw_num_sep = proc::run([gawk_s, "BEGIN { FS = 0; OFS = 0; n = split(\"a0b0c\", p); print n, p[1], p[3] }"]);
    let aw_end_nr0 = run_stdin([gawk_s, "-v", "NR=-1", "END { print NR, $0 }"], "kept\n");

    let awk_ok = aw_r1.code == 0 && aw_r1.out[..] == "410 15\n"
        && aw_r2.code == 0 && aw_r2.out[..] == "1 0 600 260\n"
        && aw_r3.code == 0 && aw_r3.out[..] == "eng:100\neng:150\n"
        && aw_r4.code == 0 && aw_r4.out[..] == "a 20\nc 50\n"
        && aw_r5.code == 0 && aw_r5.out[..] == "ELL=015 3.00\n"
        && aw_r6.code == 0 && aw_r6.out[..] == "3 b 2 baz bar baz 5 11\n"
        && aw_r7.code == 0 && aw_r7.out[..] == "1 1 a b\n2 2 c d\n3 1 e f\n"
        && aw_bad.code == 2
        && aw_tomb.code == 0 && aw_tomb.out[..] == "1 7\n"
        && aw_end.code == 0 && aw_end.out[..] == "second last ok 3\n"
        && aw_mut_pf.code == 0 && aw_mut_pf.out[..] == "eng,99\n"
        && aw_zero_tr.code == 0 && aw_zero_tr.out[..] == "1\n"
        && aw_sub2.code == 0 && aw_sub2.out[..] == "10 [foo] 20\n"
        && aw_split2.code == 0 && aw_split2.out[..] == "3 a c\n"
        && aw_pow.code == 0 && aw_pow.out[..] == "18 512 0.5\n"
        && aw_pf.code == 0 && find_bytes(aw_pf.out[..], "-0003 1.23e+03 1.500000000000000") == 0
        && aw_match.code == 0 && aw_match.out[..] == "7 7 4\n"
        && aw_brk_bad.code == 2
        && aw_alias.code == 0 && aw_alias.out[..] == "x hello_world\n"
        && aw_forin_brk.code == 0 && aw_forin_brk.out[..] == "ok\n"
        && aw_caret.code == 0 && aw_caret.out[..] == "a\n"
        && aw_pctc.code == 0 && aw_pctc.out[..] == "A\n"
        && aw_vnr.code == 0 && aw_vnr.out[..] == "11\n"
        && aw_ppnf.code == 0 && aw_ppnf.out[..] == "4\n"
        && aw_bigint.code == 0 && aw_bigint.out[..] == "1\n"
        && aw_sub_neg.code == 0 && aw_sub_neg.out[..] == "0 1 hi\n"
        && aw_set_nf.code == 0 && aw_set_nf.out[..] == "2 a b\n"
        && aw_set_nf5.code == 0 && aw_set_nf5.out[..] == "5 x y\n"
        && aw_num_sep.code == 0 && aw_num_sep.out[..] == "30a0c\n"
        && aw_end_nr0.code == 0 && aw_end_nr0.out[..] == "0 kept\n";
    if !awk_ok {
        print("gawk debug tomb=", aw_tomb.out[..], " end=", aw_end.out[..], " mut=", aw_mut_pf.out[..],
              " ztr=", aw_zero_tr.out[..], " sub2=", aw_sub2.out[..], " sp2=", aw_split2.out[..],
              " pow=", aw_pow.out[..], " pf=", aw_pf.out[..], " mt=", aw_match.out[..], " brk=", aw_brk_bad.code,
              " alias=", aw_alias.out[..], " fbrk=", aw_forin_brk.out[..], " caret=", aw_caret.out[..],
              " pctc=", aw_pctc.out[..], " vnr=", aw_vnr.out[..], " ppnf=", aw_ppnf.out[..], " bi=", aw_bigint.out[..],
              " sneg=", aw_sub_neg.out[..], " snf=", aw_set_nf.out[..], " snf5=", aw_set_nf5.out[..],
              " nsep=", aw_num_sep.out[..], " enr0=", aw_end_nr0.out[..]);
    }
    test::check(t, "3_gawk_fields_arrays_regex_builtins", awk_ok);

    // ---- Test 4: `goose do cli-tools` installs all 5 native binaries into isolated bin dir ----
    let inst_dir = str(root[..], "/installed_bin");
    let inst_s: const u8[:] = inst_dir[..];
    let r_do = proc::run(
        [exe_s, "do", "cli-tools", "--", "--goose", exe_s, "--profile", "checked", "--out-dir", inst_s],
        "", env_s[..],
    );
    var all_installed = r_do.code == 0;
    let tools: (const u8[:])[5] = ["ggrep", "gfd", "gdu", "gjq", "gawk"];
    for nm in tools {
        let p = str(inst_s, "/", nm, ext);
        let ps: const u8[:] = p[..];
        let r_h = proc::run([ps, "--help"]);
        if r_h.code != 0 {
            print("installed tool failed --help: ", p[..], " rc=", r_h.code);
            all_installed = false;
        }
    }
    if !all_installed && r_do.code != 0 {
        print("goose do cli-tools failed rc=", r_do.code, " out=", r_do.out[..], " err=", r_do.err[..]);
    }
    test::check(t, "4_goose_do_cli_tools_all_5", all_installed);

    let _ = fs::remove_tree(root[..]);
    exit(test::finish(t, "phase32c_verify"));
}
