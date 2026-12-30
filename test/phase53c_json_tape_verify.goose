// Stage 53C (`53C-JSON-TAPE`): Comprehensive Verification Gate (`0` C/C++, `0` new stdlib):
//   1. `scan_number` pure-i64 fast-path: exact parity on 0, -0, i64::MIN/MAX, u64>i64::MAX, floats, leading-0 reject
//   2. V2 Zero-Rescan Stage-1 AVX2 (`scan_structural_v2`) + reusable flat u64 `JsonTape` (`tape_parse`):
//      strict RFC 8259 soundness across 64B chunk boundaries: out-of-string `\` (`{\a:1}`, `{\"a":1}`),
//      raw `<0x20` controls inside strings, bad escapes in skipped/read strings, trailing junk (`123abc`, `truefalse`),
//      unclosed strings/containers, escaped strings across 64B chunk boundaries, & O(1) `tape_skip`
//   3. `decode_tape<T>` / `decode_with<T>` / `decode_with_utf8_slice<T>`: bit-exact parity vs `decode<T>`
//      on nested structs, enums, arrays, escaped strings, skipped unknown subtrees (incl. bad escapes inside skipped!),
//      strict missing/duplicate/unknown field diagnostics, and reusable-tape 0-error multi-doc sweep
//   4. Zero-alloc tape predicates (`tape_pred_eq_str`, `tape_pred_cmp_i64`, `tape_pred_cmp_f64`, `tape_pred_bool`)
//      + Stage-1 `jsonb_encode` / `jsonb_encode_tape` bit-exact parity vs `jsonb_decode`
//   5. `gjq` zero-copy parallel `mmap_open_shared` NDJSON (general queries + `FP_TAPE_GENERAL` predicate early-reject
//      on >600 KiB multi-worker NDJSON file) with 100% bit-exact parity against single-line/general evaluation!

import std, os, fs, proc, test, json, binary, http;

enum KindTag {
    Empty,
    Metric { code: i32, weight: f64 },
}

struct SubMeta {
    id:     i64     = 0,
    uid:    u64     = 0,
    active: bool    = false,
    score:  f64     = 0.0,
    kind:   KindTag = KindTag.Empty,
}

root struct FeedWrap {
    total: i64       = 0,
    name:  u8[>..]   = [],
    tags:  u8[][>..] = [],
    meta:  SubMeta   = SubMeta {},
    nums:  i64[>..]  = [],
}

fn find_goose(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    if env("GOOSE_EXE", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    resolve_goose_bin(out);
}

fn bin_ext() -> const u8[:] {
    #if TARGET_OS == "windows" { return ".exe"; }
    return "";
}

fn main() {
    var gbin: u8[>..] = [];
    find_goose(gbin);
    let g_s: const u8[:] = gbin[..];

    var td: u8[>..] = [];
    assert(temp_dir(td));
    var work: u8[>..] = [];
    fs::join(work, td[..], str("gfork_p53c_jsontape_", pid(), "_", clock_ns())[..]);
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    var t = test::begin(20261230);

    // ---- 1. `scan_number` pure-i64 fast-path edge cases ----
    {
        let n0 = json::scan_number("0", 0);
        let nm0 = json::scan_number("-0", 0);
        let nmax = json::scan_number("9223372036854775807", 0);
        let nmin = json::scan_number("-9223372036854775808", 0);
        let nbig = json::scan_number("9223372036854775808", 0);
        let nflt = json::scan_number("12.5", 0);
        let nexp = json::scan_number("1e3", 0);
        let nbad = json::scan_number("01", 0);
        let ok1 = n0.is_int && n0.int == 0 && binary::bits_of_f64(n0.value) == 0 &&
                  nm0.is_int && nm0.int == 0 && (binary::bits_of_f64(nm0.value) >> 63) == 1 &&
                  nmax.is_int && nmax.int == 9223372036854775807 &&
                  nmin.is_int && nmin.int == -9223372036854775807 - 1 &&
                  !nbig.is_int && nbig.end == 19 &&
                  !nflt.is_int && nflt.value == 12.5 &&
                  !nexp.is_int && nexp.value == 1000.0 &&
                  nbad.end == 0;
        test::check(t, "1_scan_number_pure_i64_fastpath_edge_cases", ok1,
                    str("n0=", n0.int, " nm0_sign=", binary::bits_of_f64(nm0.value) >> 63,
                        " nmax=", nmax.int, " nmin=", nmin.int, " nbig_int=", nbig.is_int, " nbad=", nbad.end));
    }

    // ---- 2. Stage-1 V2 AVX2 + reusable `JsonTape` across >64B boundaries & RFC 8259 adversarial inputs ----
    {
        // Build a >200 B JSON document with escapes straddling 64-byte AVX2 chunk boundaries!
        var doc: u8[>..] = [];
        doc.append("{\"pad\":\"");
        for _ in 0..54 { doc.push('a'); }
        doc.append("\\\"cross64\\n\\u0041\", \"nested\":{\"arr\":[1, -2, 18446744073709551615, 3.25, true, false, null], \"deep\":{\"k\":\"val\\\\ok\"}}, \"tail\":42}");
        var tape = json::JsonTape {};
        let ok_p = json::tape_parse(doc[..], tape);
        let pad_i = json::tape_obj_get(tape, doc[..], 0, "pad");
        let pad_s, pad_ok = json::tape_str(tape, doc[..], pad_i);
        let pad_match = pad_ok && test::contains(pad_s, "\"cross64\nA");
        let tail_i = json::tape_obj_get(tape, doc[..], 0, "tail");
        let tail_v, tail_ok = json::tape_i64(tape, tail_i);
        let u64_i = json::tape_get_path(tape, doc[..], "$.nested.arr.2");
        let u64_v, u64_ok = json::tape_u64(tape, u64_i);
        let deep_i = json::tape_get_path(tape, doc[..], "/nested/deep/k");
        let deep_s, deep_ok = json::tape_str(tape, doc[..], deep_i);
        let deep_match = deep_ok && deep_s == "val\\ok";
        // O(1) subtree skip on `nested` MUST land directly on `"tail"` key!
        let nest_i = json::tape_obj_get(tape, doc[..], 0, "nested");
        let after_nest = json::tape_skip(tape, nest_i);
        let after_k, ak_ok = json::tape_str(tape, doc[..], after_nest);
        let ak_match = ak_ok && after_k == "tail";

        // Reuse the SAME `tape` on a second document (0 allocs on reuse!).
        let doc2: const u8[:] = "{\"x\":-99,\"y\":\"ok\"}";
        let ok_p2 = json::tape_parse(doc2, tape);
        let xv, xok = json::tape_i64(tape, json::tape_obj_get(tape, doc2, 0, "x"));

        // Adversarial RFC 8259 rejections (both <64B scalar tail AND >=64B AVX2 path!):
        var pad64: u8[>..] = [];
        for _ in 0..64 { pad64.push(' '); }
        let bad_cases: (const u8[:])[11] = [
            "{\\a:1}",
            "{\\\"a\":1}",
            "{\"a\":\"raw\nctrl\"}",
            "{\"a\":123abc}",
            "{\"a\":truefalse}",
            "{\"a\":\"\\x20\"}",
            "{\"a\":1} junk",
            "[1, 2,]",
            "{\"a\":\"unclosed",
            "{\"a\":1]",
            "tru",
        ];
        var all_rej = true;
        var bad_hit: i64 = -1;
        var big_bad: u8[>..] = [];
        for ci in 0..bad_cases.len {
            if json::tape_parse(bad_cases[ci], tape) { all_rej = false; bad_hit = ci; break; }
            big_bad.clear();
            big_bad.append(bad_cases[ci]);
            big_bad.append(pad64[..]);
            if json::tape_parse(big_bad[..], tape) { all_rej = false; bad_hit = 100 + ci; break; }
            big_bad.clear();
            big_bad.append(pad64[..]);
            big_bad.append(bad_cases[ci]);
            if json::tape_parse(big_bad[..], tape) { all_rej = false; bad_hit = 200 + ci; break; }
        }
        // Direct Stage-1 AVX2 fail-closed contract checks inside chunk 0 (`off = 0..63`):
        // stray `\` outside string (`(bs & ~in_str) != 0`) AND raw `<0x20` inside string (`(ctrl & in_str) != 0`)!
        var st_toks: u32[>..] = [];
        let s1_bs_a = !json::scan_structural_v2(str("{\"a\":\"b\"}\\", pad64[..])[..], st_toks);
        let s1_bs_b = !json::scan_structural_v2(str("{\\a:1}", pad64[..])[..], st_toks);
        let s1_ctrl = !json::scan_structural_v2(str("{\"a\":\"raw\nctrl\"}", pad64[..])[..], st_toks);
        // Invalid UTF-8 rejected when `check_utf8 = true`!
        let bad_utf8: u8[4] = ['"', 0xFF, 0xFE, '"'];
        let rej_utf8 = !json::tape_parse(bad_utf8[..], tape, true);

        // Exact 64B chunk-boundary carry torture tests:
        //   (a) `\` at byte 63 + `"` at byte 64 (escaped quote straddling chunk 0 -> chunk 1!)
        var b63a: u8[>..] = [];
        b63a.append("{\"s\":\""); // 6 bytes
        for _ in 0..57 { b63a.push('a'); } // bytes 6..62
        b63a.append("\\\"end\"}"); // `\` at 63, `"` at 64!
        let ok_b63a = json::tape_parse(b63a[..], tape);
        let s63a, sok63a = json::tape_str(tape, b63a[..], json::tape_obj_get(tape, b63a[..], 0, "s"));
        let b63a_m = ok_b63a && sok63a && s63a.len == 61 && s63a[57] == '"' && s63a[58..] == "end";

        //   (b) `\\` at bytes 62..63 + closing `"` at byte 64!
        var b63b: u8[>..] = [];
        b63b.append("{\"s\":\"");
        for _ in 0..56 { b63b.push('b'); } // bytes 6..61
        b63b.append("\\\\\",\"k\":7}"); // `\\` at 62..63, closing `"` at 64!
        let ok_b63b = json::tape_parse(b63b[..], tape);
        let kv63b, kok63b = json::tape_i64(tape, json::tape_obj_get(tape, b63b[..], 0, "k"));
        let b63b_m = ok_b63b && kok63b && kv63b == 7;

        //   (c) `\\` across bytes 63..64 + closing `"` at byte 65!
        var b63c: u8[>..] = [];
        b63c.append("{\"s\":\"");
        for _ in 0..57 { b63c.push('c'); } // bytes 6..62
        b63c.append("\\\\\",\"k\":9}"); // `\` at 63, `\` at 64, closing `"` at 65!
        let ok_b63c = json::tape_parse(b63c[..], tape);
        let kv63c, kok63c = json::tape_i64(tape, json::tape_obj_get(tape, b63c[..], 0, "k"));
        let b63c_m = ok_b63c && kok63c && kv63c == 9;

        //   (d) raw `<0x20` control byte at byte 64 right after `\` at byte 63 MUST BE REJECTED!
        var b63d: u8[>..] = [];
        b63d.append("{\"s\":\"");
        for _ in 0..57 { b63d.push('d'); }
        b63d.push('\\'); b63d.push('\n'); b63d.append("\"}");
        let b63d_rej = !json::tape_parse(b63d[..], tape);

        //   (e) UTF-16 surrogate pair `\uD83D\uDE00` straddling bytes 63..64 -> 4-byte UTF-8 F0 9F 98 80!
        var b63e: u8[>..] = [];
        b63e.append("{\"s\":\"");
        for _ in 0..55 { b63e.push('e'); } // bytes 6..60
        b63e.append("\\uD83D\\uDE00\"}");
        let ok_b63e = json::tape_parse(b63e[..], tape);
        let s63e, sok63e = json::tape_str(tape, b63e[..], json::tape_obj_get(tape, b63e[..], 0, "s"));
        let b63e_m = ok_b63e && sok63e && s63e.len == 59 &&
                     s63e[55] == 0xF0 && s63e[56] == 0x9F && s63e[57] == 0x98 && s63e[58] == 0x80;

        test::check(t, "2_stage1_v2_avx2_and_reusable_json_tape_rfc8259_soundness",
                    ok_p && pad_match &&
                    tail_ok && tail_v == 42 && u64_ok && u64_v == 18446744073709551615 &&
                    deep_match && ak_match &&
                    ok_p2 && xok && xv == -99 && all_rej && s1_bs_a && s1_bs_b && s1_ctrl && rej_utf8 &&
                    b63a_m && b63b_m && b63c_m && b63d_rej && b63e_m,
                    str("ok_p=", ok_p, " pad=", pad_match, " tail=", tail_v, " u64=", u64_ok,
                        " deep=", deep_match, " ak=", ak_match, " rej=", all_rej, " bad_hit=", bad_hit,
                        " s1=", s1_bs_a, s1_bs_b, s1_ctrl,
                        " utf8=", rej_utf8, " b63=", b63a_m, b63b_m, b63c_m, b63d_rej, b63e_m));
    }

    // ---- 3. `decode_tape<T>` / `decode_with<T>` / `decode_with_utf8_slice<T>` parity vs `decode<T>` ----
    {
        var raw: u8[>..] = [];
        raw.append("{\"total\":100, \"extra_skip\":{\"nested\":[1,2,\"esc\\n\\t\\u0042\",true,null],\"k\":99}, ");
        raw.append("\"name\":\"Ada \\\"Lovelace\\\"\",\"tags\":[\"sys\",\"\\u0067fork\"],");
        raw.append("\"meta\":{\"id\":-42,\"uid\":18446744073709551600,\"active\":true,\"score\":98.5,");
        raw.append("\"kind\":{\"Metric\":{\"code\":7,\"weight\":1.25}},\"ignored_u\":[{\"a\":\"ok\"}]},");
        raw.append("\"nums\":[10,20,30]}");

        var ref_f = FeedWrap {};
        let ok_ref, err_ref = json::decode(raw[..], ref_f, true, true);
        var tape = json::JsonTape {};
        var got_f = FeedWrap {};
        let ok_tap, err_tap = json::decode_with(raw[..], tape, got_f, true, true);
        var got2 = FeedWrap {};
        let ok_t2, _ = json::decode_tape(raw[..], got2, true, true);
        let ws, ok_w = http::validate_utf8_slice(raw[..]);
        var got3 = FeedWrap {};
        let ok_t3, _ = json::decode_with_utf8_slice(ws, tape, got3, true, true);

        var saw_gfork = false;
        for tg in got_f.tags { if tg[..] == "gfork" { saw_gfork = true; } }
        let eq_vals = ok_ref && ok_tap && ok_t2 && ok_t3 && ok_w &&
                      got_f.total == ref_f.total && got_f.meta.id == -42 &&
                      got_f.meta.uid == 18446744073709551600 &&
                      got_f.name[..] == "Ada \"Lovelace\"" &&
                      got_f.meta.active && got_f.meta.score == 98.5 &&
                      got_f.tags.len == 2 && saw_gfork &&
                      got_f.nums.len == 3 && got_f.nums[2] == 30 &&
                      got2.name[..] == got_f.name[..] &&
                      got3.meta.uid == got_f.meta.uid;

        // Mechanic Rule #3: bad escape INSIDE a skipped unknown field MUST STILL BE REJECTED!
        let bad_skip: const u8[:] = "{\"total\":1,\"bad_unknown\":\"\\q\",\"name\":\"a\",\"tags\":[],\"meta\":{\"id\":1,\"uid\":1,\"active\":false,\"score\":0,\"kind\":\"Empty\"},\"nums\":[]}";
        var tmp_f = FeedWrap {};
        let ok_bs, err_bs = json::decode_with(bad_skip, tape, tmp_f, true, true);

        // Strict unknown-field rejection & JSONPath diagnostic parity!
        var tmp_u = FeedWrap {};
        let ok_unk, err_unk = json::decode_with(raw[..], tape, tmp_u, true, false);

        // Duplicate key (`strict=true` reject / `strict=false` last-key-wins), non-finite `1e400` reject, & `-0` sign!
        let dup_j: const u8[:] = "{\"total\":1,\"total\":9,\"name\":\"ok\",\"tags\":[],\"meta\":{\"id\":1,\"uid\":1,\"active\":true,\"score\":-0,\"kind\":\"Empty\"},\"nums\":[]}";
        var d_st = FeedWrap {};
        let ok_dup_strict, _ = json::decode_with(dup_j, tape, d_st, true, false);
        var d_lx = FeedWrap {};
        let ok_dup_lax, _ = json::decode_with(dup_j, tape, d_lx, false, false);
        let neg0_sign = (binary::bits_of_f64(d_lx.meta.score) >> 63) == 1;
        let inf_j: const u8[:] = "{\"total\":1,\"name\":\"a\",\"tags\":[],\"meta\":{\"id\":1,\"uid\":1,\"active\":false,\"score\":1e400,\"kind\":\"Empty\"},\"nums\":[]}";
        var d_inf = FeedWrap {};
        let ok_inf, _ = json::decode_with(inf_j, tape, d_inf, true, false);

        test::check(t, "3_decode_tape_and_decode_with_parity_and_strict_skipped_escape",
                    eq_vals && !ok_bs && err_bs.len > 0 &&
                    !ok_unk && test::contains(err_unk[..], "unknown field") &&
                    !ok_dup_strict && ok_dup_lax && d_lx.total == 9 && neg0_sign && !ok_inf,
                    str("ref=", ok_ref, err_ref[..], " tap=", ok_tap, err_tap[..],
                        " eq=", eq_vals, " bs=", ok_bs, " unk=", ok_unk, err_unk[..],
                        " dup=", ok_dup_strict, ok_dup_lax, d_lx.total, " neg0=", neg0_sign, " inf=", ok_inf));
    }

    // ---- 4. Zero-alloc tape predicates + Stage-1 `jsonb_encode` / `jsonb_encode_tape` parity ----
    {
        var jdoc: u8[>..] = [];
        jdoc.append("{\"service\":\"payments\",\"region\":\"eu-west\",\"status\":200,\"latency_ms\":14.5,\"ok\":true,\"pad\":\"");
        for _ in 0..220 { jdoc.push('x'); }
        jdoc.append("\",\"nested\":{\"a\":1,\"b\":\"hi\\n\",\"arr\":[10,20,30]}}");
        var tape = json::JsonTape {};
        let pok = json::tape_parse(jdoc[..], tape);
        let p1 = json::tape_pred_eq_str(tape, jdoc[..], 0, "service", "payments");
        let p2 = !json::tape_pred_eq_str(tape, jdoc[..], 0, "service", "billing");
        let p3 = json::tape_pred_cmp_i64(tape, jdoc[..], 0, "status", json::TAPE_OP_GE, 200);
        let p4 = !json::tape_pred_cmp_i64(tape, jdoc[..], 0, "status", json::TAPE_OP_GT, 200);
        let p5 = json::tape_pred_cmp_f64(tape, jdoc[..], 0, "latency_ms", json::TAPE_OP_LT, 20.0);
        let p6 = json::tape_pred_bool(tape, jdoc[..], 0, "ok", true);
        let p7 = json::tape_pred_cmp_i64(tape, jdoc[..], 0, "nested.arr.1", json::TAPE_OP_EQ, 20);
        // Exact precision of `tape_pred_cmp_i64` on `TAPE_U64` (`i64::MAX + 1`) and `TAPE_F64` (`2^53` vs `2^53 + 1`)!
        let prec_j: const u8[:] = "{\"u\":9223372036854775808,\"f\":9007199254740992.0,\"neg\":-1.5}";
        var ptape = json::JsonTape {};
        let prec_ok = json::tape_parse(prec_j, ptape) &&
                      !json::tape_pred_cmp_i64(ptape, prec_j, 0, "u", json::TAPE_OP_EQ, 9223372036854775807) &&
                      json::tape_pred_cmp_i64(ptape, prec_j, 0, "u", json::TAPE_OP_GT, 9223372036854775807) &&
                      !json::tape_pred_cmp_i64(ptape, prec_j, 0, "f", json::TAPE_OP_EQ, 9007199254740993) &&
                      json::tape_pred_cmp_i64(ptape, prec_j, 0, "f", json::TAPE_OP_LT, 9007199254740993) &&
                      json::tape_pred_cmp_i64(ptape, prec_j, 0, "neg", json::TAPE_OP_LT, -1) &&
                      json::tape_pred_cmp_i64(ptape, prec_j, 0, "neg", json::TAPE_OP_GT, -2);

        // `jsonb_encode` (>=256 B uses `jsonb_encode_tape`) roundtrip parity!
        var jb1: u8[>..] = []; var jb2: u8[>..] = [];
        let e1 = json::jsonb_encode(jdoc[..], jb1);
        let e2 = json::jsonb_encode_tape(jdoc[..], tape, jb2);
        var dec_txt: u8[>..] = [];
        let d_ok = json::jsonb_decode(jb1[..], dec_txt);
        let sv, sok = json::jsonb_get_path(jb1[..], "nested.b");
        let s_str, ss_ok = json::jsonb_val_str(sv);

        test::check(t, "4_tape_predicates_and_stage1_jsonb_encode_parity",
                    pok && p1 && p2 && p3 && p4 && p5 && p6 && p7 && prec_ok &&
                    e1 && e2 && jb1[..] == jb2[..] && d_ok && sok && ss_ok && s_str == "hi\n",
                    str("pok=", pok, " preds=", p1, p2, p3, p4, p5, p6, p7, " prec=", prec_ok,
                        " jb=", e1, e2, jb1[..] == jb2[..], " d_ok=", d_ok, " ss=", ss_ok));
    }

    // ---- 5. `gjq` zero-copy parallel `mmap_open_shared` NDJSON (general + `FP_TAPE_GENERAL` early-reject) ----
    {
        var gjq_bin: u8[>..] = [];
        fs::join(gjq_bin, work[..], str("gjq", bin_ext())[..]);
        var bo: u8[>..] = []; var be: u8[>..] = [];
        let brc = proc::run_args([g_s, "build", "--fast", "--no-z3", "tools/cli/gjq.goose", "-o", gjq_bin[..]], bo, be);
        let gjq_s: const u8[:] = gjq_bin[..];

        // Generate a ~640 KiB NDJSON file (triggers >= 512 KiB parallel `mmap_open_shared` fan-out!).
        var nd_path: u8[>..] = []; fs::join(nd_path, work[..], "big.ndjson");
        var nd: u8[>..] = [];
        var exp_hits: i64 = 0;
        var exp_sum: i64 = 0;
        for i in 0..5600 {
            let env_s: const u8[:] = if (i % 7) == 0 { "prod" } else { "dev" };
            let val = i % 100;
            format(nd, "{\"id\":", i, ",\"env\":\"", env_s, "\",\"val\":", val,
                   ",\"payload\":{\"meta\":\"0123456789abcdef0123456789abcdef\",\"arr\":[1,2,3,4,5]}}\n");
            if (i % 7) == 0 && val >= 50 { exp_hits += 1; exp_sum += i + val; }
        }
        assert(nd.len >= 524288);
        assert(write_file(nd_path[..], nd[..]));

        // 5a. `FP_TAPE_GENERAL` parallel mmap: `select(.env == "prod") | select(.val >= 50) | .id + .val`
        var o_tg: u8[>..] = []; var e_tg: u8[>..] = [];
        let r_tg = if brc == 0 {
            proc::run_args([gjq_s, "select(.env == \"prod\") | select(.val >= 50) | .id + .val", nd_path[..]], o_tg, e_tg)
        } else { brc };
        var got_hits: i64 = 0;
        var got_sum: i64 = 0;
        if r_tg == 0 {
            each_split(o_tg[..], '\n') { ln =>
                let s = trim(ln);
                if s.len > 0 {
                    let v, ok = parse_int(s);
                    if ok { got_hits += 1; got_sum += v; }
                }
            };
        }

        // 5b. Pure general parallel mmap (`FP_NONE` with NO leading `select`!): `.id + .val`
        var o_gn: u8[>..] = []; var e_gn: u8[>..] = [];
        let r_gn = if brc == 0 {
            proc::run_args([gjq_s, ".id + .val", nd_path[..]], o_gn, e_gn)
        } else { brc };
        var gn_lines: i64 = 0;
        if r_gn == 0 {
            each_split(o_gn[..], '\n') { ln => if trim(ln).len > 0 { gn_lines += 1; } };
        }

        // 5c. Exact parity between `mmap` parallel path and `-s` slurp/general path on `select(.env == "prod") | keys`!
        var o_k1: u8[>..] = []; var e_k1: u8[>..] = [];
        let r_k1 = if brc == 0 {
            proc::run_args([gjq_s, "-c", "select(.env == \"prod\") | keys", nd_path[..]], o_k1, e_k1)
        } else { brc };
        var k_lines: i64 = 0;
        var k_all_eq = true;
        if r_k1 == 0 {
            each_split(o_k1[..], '\n') { ln =>
                let s = trim(ln);
                if s.len > 0 {
                    k_lines += 1;
                    if s != "[\"env\",\"id\",\"payload\",\"val\"]" { k_all_eq = false; }
                }
            };
        }

        // 5d. `FP_PATH` parallel mmap (`-c` / `-r`) still 100% exact!
        var o_fp: u8[>..] = []; var e_fp: u8[>..] = [];
        let r_fp = if brc == 0 {
            proc::run_args([gjq_s, "-r", "select(.env == \"prod\") | .id", nd_path[..]], o_fp, e_fp)
        } else { brc };
        var fp_lines: i64 = 0;
        if r_fp == 0 {
            each_split(o_fp[..], '\n') { ln => if trim(ln).len > 0 { fp_lines += 1; } };
        }

        // 5e. Bare `select(.payload.arr[2] == 3)`, duplicate keys (last-key-wins!), & `>2^53` exact `f64` vs `i64` parity!
        var edge_nd: u8[>..] = []; fs::join(edge_nd, work[..], "edge.ndjson");
        assert(write_file(edge_nd[..], str(
            "{\"k\":1,\"k\":2,\"a\":9007199254740992.0,\"payload\":{\"arr\":[1,2,3]}}\n",
            "{\"k\":2,\"k\":1,\"a\":9007199254740993,\"payload\":{\"arr\":[1,2,9]}}\n",
            "{\"k\":3,\"a\":9007199254740996.0,\"payload\":{\"arr\":[1,2,4]}}\n")[..]));
        var o_du: u8[>..] = []; var e_du: u8[>..] = [];
        let r_du = if brc == 0 { proc::run_args([gjq_s, "-c", "select(.k == 2)", edge_nd[..]], o_du, e_du) } else { brc };
        var o_p53: u8[>..] = []; var e_p53: u8[>..] = [];
        let r_p53 = if brc == 0 { proc::run_args([gjq_s, "-c", "select(.a == 9007199254740993) | .k", edge_nd[..]], o_p53, e_p53) } else { brc };
        var o_p53g: u8[>..] = []; var e_p53g: u8[>..] = [];
        let r_p53g = if brc == 0 { proc::run_args([gjq_s, "select(.a == 9007199254740993) | .k + 0", edge_nd[..]], o_p53g, e_p53g) } else { brc };
        // `9007199254740996.0` (`2^53+4`, `safe_f64_to_i64 == false`) vs `9007199254740995` (`2^53+3`, rounds to `2^53+4` as f64!):
        // exact `cmp_jnum_pair` MUST reject `==` across `FP_PATH`, `FP_TAPE_GENERAL`, AND general `-s` DOM!
        var o_p54a: u8[>..] = []; var e_p54a: u8[>..] = [];
        let r_p54a = if brc == 0 { proc::run_args([gjq_s, "-c", "select(.a == 9007199254740995) | .k", edge_nd[..]], o_p54a, e_p54a) } else { brc };
        var o_p54b: u8[>..] = []; var e_p54b: u8[>..] = [];
        let r_p54b = if brc == 0 { proc::run_args([gjq_s, "select(.a == 9007199254740995) | .k + 0", edge_nd[..]], o_p54b, e_p54b) } else { brc };
        var o_p54c: u8[>..] = []; var e_p54c: u8[>..] = [];
        let r_p54c = if brc == 0 { proc::run_args([gjq_s, "-s", ".[] | select(.a == 9007199254740995) | .k", edge_nd[..]], o_p54c, e_p54c) } else { brc };
        var o_p54g: u8[>..] = []; var e_p54g: u8[>..] = [];
        let r_p54g = if brc == 0 { proc::run_args([gjq_s, "select(.a > 9007199254740995) | .k + 0", edge_nd[..]], o_p54g, e_p54g) } else { brc };
        var o_nest: u8[>..] = []; var e_nest: u8[>..] = [];
        let r_nest = if brc == 0 { proc::run_args([gjq_s, "-c", "select(.payload.arr[2] == 3) | .k", edge_nd[..]], o_nest, e_nest) } else { brc };
        var o_arg: u8[>..] = []; var e_arg: u8[>..] = [];
        let r_arg = if brc == 0 { proc::run_args([gjq_s, "--argjson", "t", "2", "select(.k == 2) | .k + $t", edge_nd[..]], o_arg, e_arg) } else { brc };

        // 5f. UTF-8 BOM + >512 KiB mmap AND multi-line fallback after 8 KiB probe!
        var bom_nd: u8[>..] = []; fs::join(bom_nd, work[..], "bom_big.ndjson");
        var bom_buf: u8[>..] = [0xEF, 0xBB, 0xBF];
        bom_buf.append(nd[..]);
        assert(write_file(bom_nd[..], bom_buf[..]));
        var o_bom: u8[>..] = []; var e_bom: u8[>..] = [];
        let r_bom = if brc == 0 { proc::run_args([gjq_s, "select(.env == \"prod\") | .id + .val", bom_nd[..]], o_bom, e_bom) } else { brc };
        var bom_lines: i64 = 0;
        if r_bom == 0 { each_split(o_bom[..], '\n') { ln => if trim(ln).len > 0 { bom_lines += 1; } }; }

        var ml_nd: u8[>..] = []; fs::join(ml_nd, work[..], "ml_big.ndjson");
        var ml_buf: u8[>..] = [];
        ml_buf.append(nd[..]);
        ml_buf.append("{\n  \"id\": 99999,\n  \"env\": \"prod\",\n  \"val\": 1\n}\n");
        assert(write_file(ml_nd[..], ml_buf[..]));
        var o_ml: u8[>..] = []; var e_ml: u8[>..] = [];
        let r_ml = if brc == 0 { proc::run_args([gjq_s, "select(.env == \"prod\") | .id + .val", ml_nd[..]], o_ml, e_ml) } else { brc };
        var ml_lines: i64 = 0;
        if r_ml == 0 { each_split(o_ml[..], '\n') { ln => if trim(ln).len > 0 { ml_lines += 1; } }; }

        test::check(t, "5_gjq_parallel_mmap_general_ndjson_and_tape_pred_reject",
                    brc == 0 && r_tg == 0 && got_hits == exp_hits && got_sum == exp_sum &&
                    r_gn == 0 && gn_lines == 5600 &&
                    r_k1 == 0 && k_lines == 800 && k_all_eq &&
                    r_fp == 0 && fp_lines == 800 &&
                    r_du == 0 && test::contains(o_du[..], "\"k\":2") && !test::contains(o_du[..], "9007199254740993") &&
                    r_p53 == 0 && trim(o_p53[..]) == "1" &&
                    r_p53g == 0 && trim(o_p53g[..]) == "1" &&
                    r_p54a == 0 && trim(o_p54a[..]) == "" &&
                    r_p54b == 0 && trim(o_p54b[..]) == "" &&
                    r_p54c == 0 && trim(o_p54c[..]) == "" &&
                    r_p54g == 0 && trim(o_p54g[..]) == "3" &&
                    r_nest == 0 && trim(o_nest[..]) == "2" &&
                    r_arg == 0 && trim(o_arg[..]) == "4" &&
                    r_bom == 0 && bom_lines == 800 &&
                    r_ml == 0 && ml_lines == 801 && test::contains(o_ml[..], "100000"),
                    str("brc=", brc, " be=", be[..], " r_tg=", r_tg, " hits=", got_hits, "/", exp_hits,
                        " sum=", got_sum, "/", exp_sum, " r_gn=", r_gn, " gn=", gn_lines,
                        " r_k1=", r_k1, " k=", k_lines, k_all_eq, " r_fp=", r_fp, " fp=", fp_lines,
                        " p53=", trim(o_p53[..]), " nest=", trim(o_nest[..]), " arg=", trim(o_arg[..]),
                        " bom=", bom_lines, " ml=", ml_lines));
    }

    exit(test::finish(t, "phase53c_json_tape_verify"));
}
